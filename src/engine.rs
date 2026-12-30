//! Detection engine for shell-risk-lint.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::parser::{
    iter_logical_lines, iter_segments, resolve_command, tokenize, Command, LogicalLine,
};
use crate::rules::{rule_by_id, severity_rank, Rule};
use crate::secrets::{
    assignment_quote_and_value, keyvalue_quote_and_value, mask_secrets, mask_value, regexes,
};

pub const SNIPPET_LIMIT: usize = 160;

const CRITICAL_RM_PATHS: &[&str] = &[
    "/", "/etc", "/usr", "/var", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/root", "/home",
    "/opt", "/srv", "/dev", "/proc", "/sys", ".", "..", "*",
];
const HOME_RM_TARGETS: &[&str] = &["$HOME", "${HOME}", "$HOME/*", "${HOME}/*", "~", "~/*"];

const GIT_OPTIONS_WITH_ARG: &[&str] = &[
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--super-prefix",
];

const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "ash"];

struct EngineRegexes {
    pipe_to_shell: Vec<Regex>,
    device_redirect: Regex,
    wide_symbolic_mode: Regex,
}

fn engine_regexes() -> &'static EngineRegexes {
    static RE: OnceLock<EngineRegexes> = OnceLock::new();
    RE.get_or_init(|| EngineRegexes {
        pipe_to_shell: vec![
            Regex::new(
                r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:sh|bash|zsh|dash|ksh|ash|python3?|perl|ruby|node)\b",
            )
            .expect("pipe pattern 1"),
            Regex::new(
                r"\b(?:source|(?:\S*/)?(?:ba|z|da|k|a)?sh)\s+(?:-\S+\s+)*<\(\s*(?:curl|wget)\b",
            )
            .expect("pipe pattern 2"),
            Regex::new(
                r#"\b(?:\S*/)?(?:ba|z|da|k|a)?sh\s+(?:-\S+\s+)*-c\s+['"][^'"]*\b(?:curl|wget)\b"#,
            )
            .expect("pipe pattern 3"),
        ],
        device_redirect: Regex::new(
            r">\s*(/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|loop|md|dm-)\w*)",
        )
        .expect("device redirect pattern"),
        wide_symbolic_mode: Regex::new(r"^(?:a|ugo|ugoa)?(?:\+|=)rwx$")
            .expect("wide symbolic mode pattern"),
    })
}

/// One reported problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub rule: &'static Rule,
    pub message: String,
    pub snippet: String,
}

/// Aggregate counts for one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub files_scanned: usize,
    pub findings: usize,
    pub by_severity: [usize; 3],
    pub suppressed: usize,
}

impl Summary {
    fn severity_count(&self, severity: &str) -> usize {
        match severity {
            "high" => self.by_severity[2],
            "medium" => self.by_severity[1],
            "low" => self.by_severity[0],
            _ => 0,
        }
    }

    pub fn severity_slice(&self) -> [(&'static str, usize); 3] {
        [
            ("high", self.by_severity[2]),
            ("medium", self.by_severity[1]),
            ("low", self.by_severity[0]),
        ]
    }

    pub fn count_for(&self, severity: &str) -> usize {
        self.severity_count(severity)
    }
}

/// Comment-free line text with suspected secrets masked and length bounded.
pub fn make_snippet(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let masked = mask_secrets(&collapsed);
    if masked.chars().count() > SNIPPET_LIMIT {
        let head: String = masked.chars().take(SNIPPET_LIMIT - 3).collect();
        return format!("{}...", head);
    }
    masked
}

/// Column (1-based code point index) of *token* within the segment, or segment offset + fallback + 1.
fn column_of(seg_text: &str, token: &str, seg_offset: usize, fallback: usize) -> usize {
    if !token.is_empty() {
        if let Some(pos) = seg_text.find(token) {
            let char_pos = seg_text[..pos].chars().count();
            return seg_offset + char_pos + 1;
        }
    }
    seg_offset + fallback + 1
}

fn is_critical_rm_target(target: &str) -> bool {
    if HOME_RM_TARGETS.contains(&target) {
        return true;
    }
    let trimmed = target.trim_end_matches('/');
    let norm = if trimmed.is_empty() { "/" } else { trimmed };
    if HOME_RM_TARGETS.contains(&norm) || CRITICAL_RM_PATHS.contains(&norm) {
        return true;
    }
    if let Some(root_part) = norm.strip_suffix("/*") {
        let root_trimmed = root_part.trim_end_matches('/');
        let root = if root_trimmed.is_empty() {
            "/"
        } else {
            root_trimmed
        };
        return CRITICAL_RM_PATHS.contains(&root);
    }
    false
}

type Event = (&'static str, usize, String);

fn rm_events(args: &[String], column: usize) -> Vec<Event> {
    let mut recursive = false;
    let mut force = false;
    let mut targets: Vec<&str> = Vec::new();
    let mut after_separator = false;
    for arg in args {
        if after_separator {
            targets.push(arg);
            continue;
        }
        if arg == "--" {
            after_separator = true;
            continue;
        }
        if arg.starts_with("--") {
            recursive |= arg == "--recursive";
            force |= arg == "--force";
            continue;
        }
        if arg.starts_with('-') && arg.chars().count() > 1 {
            recursive |= arg[1..].contains('r') || arg[1..].contains('R');
            force |= arg[1..].contains('f');
            continue;
        }
        targets.push(arg);
    }

    let mut events: Vec<Event> = Vec::new();
    if recursive && force {
        if let Some(critical) = targets.iter().find(|t| is_critical_rm_target(t)) {
            events.push((
                "SRL001",
                column,
                format!("recursive forced rm on critical path `{}`", critical),
            ));
        }
    }
    if let Some(variable) = targets.iter().find(|t| t.contains('$') || t.contains('`')) {
        events.push((
            "SRL002",
            column,
            format!(
                "rm target depends on a variable or substitution: {}",
                mask_secrets(variable)
            ),
        ));
    }
    events
}

fn secret_events(text: &str) -> Vec<Event> {
    let re = regexes();
    let mut events: Vec<Event> = Vec::new();

    let char_start = |byte_pos: usize| text[..byte_pos].chars().count() + 1;

    if let Some(caps) = re.secret_assignment.captures(text) {
        let m = caps.get(0).unwrap();
        let (_, value) = assignment_quote_and_value(&caps);
        events.push((
            "SRL006",
            char_start(m.start()),
            format!(
                "secret variable {} assigned a literal value: {}",
                &caps[1],
                mask_value(&value)
            ),
        ));
    }
    for (label, pattern) in &re.token_literals {
        let Some(m) = pattern.find(text) else {
            continue;
        };
        if *label == "private key block" {
            events.push((
                "SRL006",
                char_start(m.start()),
                "private key material on the command line".to_string(),
            ));
        } else {
            events.push((
                "SRL006",
                char_start(m.start()),
                format!(
                    "{} literal on the command line: {}",
                    label,
                    mask_value(m.as_str())
                ),
            ));
        }
    }
    if let Some(m) = re.auth_header.find(text) {
        events.push((
            "SRL006",
            char_start(m.start()),
            "Authorization header on the command line".to_string(),
        ));
    }
    if let Some(caps) = re.url_cred.captures(text) {
        let m = caps.get(0).unwrap();
        events.push((
            "SRL006",
            char_start(m.start()),
            format!(
                "credentials embedded in URL: {}:{}@",
                &caps[1],
                mask_value(&caps[2])
            ),
        ));
    }
    if let Some(caps) = re.bearer.captures(text) {
        let m = caps.get(0).unwrap();
        events.push((
            "SRL006",
            char_start(m.start()),
            format!(
                "{} credentials on the command line: {}",
                &caps[1],
                mask_value(&caps[2])
            ),
        ));
    }
    if let Some(caps) = re.keyvalue.captures(text) {
        let m = caps.get(0).unwrap();
        let (_, value) = keyvalue_quote_and_value(&caps);
        events.push((
            "SRL006",
            char_start(m.start()),
            format!(
                "secret value in {}{}{}",
                &caps[1],
                &caps[2],
                mask_value(&value)
            ),
        ));
    }
    events
}

fn download_events(cmd: &Command, seg_text: &str, seg_offset: usize) -> Vec<Event> {
    let mut insecure: Option<&str> = None;
    for arg in &cmd.args {
        if arg == "--insecure" || arg == "--no-check-certificate" {
            insecure = Some(arg);
            break;
        }
        if cmd.name == "curl"
            && arg.starts_with('-')
            && !arg.starts_with("--")
            && arg[1..].contains('k')
        {
            insecure = Some(arg);
            break;
        }
    }
    if let Some(arg) = insecure {
        return vec![(
            "SRL013",
            column_of(seg_text, arg, seg_offset, 0),
            format!("TLS verification disabled with `{}`", arg),
        )];
    }
    if let Some(plain) = cmd
        .args
        .iter()
        .find(|arg| arg.to_lowercase().starts_with("http://"))
    {
        let head: String = plain.chars().take(80).collect();
        return vec![(
            "SRL013",
            column_of(seg_text, plain, seg_offset, 0),
            format!("plaintext http:// URL: {}", head),
        )];
    }
    Vec::new()
}

fn chmod_events(cmd: &Command, seg_text: &str, seg_offset: usize) -> Vec<Event> {
    let re = engine_regexes();
    let recursive = cmd.args.iter().any(|arg| {
        arg == "--recursive"
            || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('R'))
    });
    for arg in &cmd.args {
        if arg.starts_with('-') && arg != "-" {
            continue;
        }
        if arg == "777" || arg == "0777" || re.wide_symbolic_mode.is_match(arg) {
            let suffix = if recursive { " (recursive)" } else { "" };
            return vec![(
                "SRL009",
                column_of(seg_text, arg, seg_offset, 0),
                format!("world-writable permission mode `{}`{}", arg, suffix),
            )];
        }
    }
    Vec::new()
}

fn find_events(cmd: &Command, seg_text: &str, seg_offset: usize) -> Vec<Event> {
    let args = &cmd.args;
    let token: Option<&str> = if args.iter().any(|a| a == "-delete") {
        Some("-delete")
    } else {
        let mut found = None;
        for (i, arg) in args.iter().enumerate() {
            if matches!(arg.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                && i + 1 < args.len()
                && args[i + 1].rsplit('/').next().unwrap_or("") == "rm"
            {
                found = Some(arg.as_str());
                break;
            }
        }
        found
    };
    let Some(token) = token else {
        return Vec::new();
    };
    vec![(
        "SRL010",
        column_of(seg_text, token, seg_offset, 0),
        "find deletes matching paths without confirmation".to_string(),
    )]
}

fn git_subcommand(args: &[String]) -> (Option<&str>, &[String]) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if GIT_OPTIONS_WITH_ARG.contains(&arg) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return (Some(arg), &args[i + 1..]);
    }
    (None, &[])
}

fn git_events(cmd: &Command, seg_text: &str, seg_offset: usize) -> Vec<Event> {
    let (sub, rest) = git_subcommand(&cmd.args);
    let mut events: Vec<Event> = Vec::new();
    match sub {
        Some("push") => {
            let forced = rest.iter().find(|arg| {
                arg.as_str() == "--force"
                    || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('f'))
                    || (arg.starts_with('+') && arg.chars().count() > 1)
            });
            if let Some(forced) = forced {
                events.push((
                    "SRL008",
                    column_of(seg_text, forced, seg_offset, 0),
                    format!("force-push rewrites remote history (`{}`)", forced),
                ));
            }
        }
        Some("reset") if rest.iter().any(|a| a == "--hard") => {
            events.push((
                "SRL011",
                column_of(seg_text, "--hard", seg_offset, 0),
                "`git reset --hard` discards uncommitted changes".to_string(),
            ));
        }
        Some("clean") => {
            let forced = rest.iter().find(|arg| {
                arg.as_str() == "--force"
                    || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('f'))
            });
            if let Some(forced) = forced {
                events.push((
                    "SRL011",
                    column_of(seg_text, forced, seg_offset, 0),
                    format!("`git clean {}` deletes untracked files", forced),
                ));
            }
        }
        _ => {}
    }
    events
}

fn shell_c_events(
    cmd: &Command,
    seg_text: &str,
    seg_offset: usize,
    has_pipe_remote: bool,
) -> Vec<Event> {
    let args = &cmd.args;
    for (i, arg) in args.iter().enumerate() {
        let short_c = arg == "-c"
            || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('c'));
        if !short_c {
            continue;
        }
        if i + 1 >= args.len() {
            return Vec::new();
        }
        let script = &args[i + 1];
        if !script.contains('$') && !script.contains('`') {
            return Vec::new();
        }
        if has_pipe_remote && (script.contains("curl") || script.contains("wget")) {
            return Vec::new();
        }
        let masked = mask_secrets(script);
        let head: String = masked.chars().take(60).collect();
        return vec![(
            "SRL012",
            column_of(seg_text, script, seg_offset, 0),
            format!("shell -c string interpolates variables: {}", head),
        )];
    }
    Vec::new()
}

fn command_events(
    cmd: &Command,
    tokens: &[String],
    seg_text: &str,
    seg_offset: usize,
    has_pipe_remote: bool,
) -> Vec<Event> {
    let mut events: Vec<Event> = Vec::new();

    if let Some((index, name)) = &cmd.escalation {
        let token = tokens
            .get(*index)
            .map(|s| s.as_str())
            .unwrap_or(name.as_str());
        events.push((
            "SRL005",
            column_of(seg_text, token, seg_offset, 0),
            format!("privilege escalation via `{}`", name),
        ));
    }

    if cmd.name.is_empty() {
        return events;
    }

    let column = column_of(seg_text, &cmd.raw, seg_offset, 0);

    if (cmd.name == "su" || cmd.name == "login")
        && cmd.args.iter().any(|arg| arg == "-c" || arg == "-")
    {
        events.push((
            "SRL005",
            column,
            "privilege escalation via `su`".to_string(),
        ));
    }

    let re = regexes();
    match cmd.name.as_str() {
        "rm" => events.extend(rm_events(&cmd.args, column)),
        "eval" => events.push((
            "SRL004",
            column,
            "`eval` re-parses a dynamic string as shell code".to_string(),
        )),
        "curl" | "wget" => events.extend(download_events(cmd, seg_text, seg_offset)),
        "dd" => {
            if let Some(arg) = cmd.args.iter().find(|a| a.starts_with("of=")) {
                let target = &arg[3..];
                if !target.is_empty() && target.starts_with("/dev/") && target != "/dev/null" {
                    events.push((
                        "SRL007",
                        column,
                        format!("dd writes directly to block device {}", target),
                    ));
                }
            }
        }
        name if name.starts_with("mkfs") || name == "mke2fs" || name == "wipefs" => {
            events.push((
                "SRL007",
                column,
                format!("`{}` destroys a filesystem or its signatures", name),
            ));
        }
        "git" => events.extend(git_events(cmd, seg_text, seg_offset)),
        "chmod" => events.extend(chmod_events(cmd, seg_text, seg_offset)),
        "find" => events.extend(find_events(cmd, seg_text, seg_offset)),
        "echo" | "printf" => {
            let joined = cmd.args.join(" ");
            if let Some(m) = re.secret_var_ref.find(&joined) {
                events.push((
                    "SRL006",
                    column_of(seg_text, m.as_str(), seg_offset, 0),
                    format!("prints secret environment variable `{}`", m.as_str()),
                ));
            }
        }
        "printenv" => {
            if let Some(hit) = cmd.args.iter().find(|arg| re.secret_name.is_match(arg)) {
                events.push((
                    "SRL006",
                    column_of(seg_text, hit, seg_offset, 0),
                    format!("prints secret environment variable {}", hit),
                ));
            }
        }
        _ => {}
    }

    if SHELL_INTERPRETERS.contains(&cmd.name.as_str()) {
        events.extend(shell_c_events(cmd, seg_text, seg_offset, has_pipe_remote));
    }

    events
}

/// Return `(rule_id, column, message)` events for one logical line.
pub fn analyze_line(line: &LogicalLine) -> Vec<Event> {
    let text = line.text.as_str();
    if text.is_empty() {
        return Vec::new();
    }
    let re = engine_regexes();
    let mut events: Vec<Event> = Vec::new();

    for pattern in &re.pipe_to_shell {
        if let Some(m) = pattern.find(text) {
            let col = text[..m.start()].chars().count() + 1;
            events.push((
                "SRL003",
                col,
                format!(
                    "remote script executed by a shell/interpreter: `{}`",
                    make_snippet(m.as_str())
                ),
            ));
            break;
        }
    }

    events.extend(secret_events(text));

    if let Some(caps) = re.device_redirect.captures(text) {
        let m = caps.get(0).unwrap();
        let col = text[..m.start()].chars().count() + 1;
        events.push((
            "SRL007",
            col,
            format!("output redirected to block device {}", &caps[1]),
        ));
    }

    let has_pipe_remote = events.iter().any(|event| event.0 == "SRL003");

    for (seg_text, seg_offset) in iter_segments(text, 0, 0) {
        let tokens = tokenize(&seg_text);
        if tokens.is_empty() {
            continue;
        }
        let Some(cmd) = resolve_command(&tokens) else {
            continue;
        };
        events.extend(command_events(
            &cmd,
            &tokens,
            &seg_text,
            seg_offset,
            has_pipe_remote,
        ));
    }

    events
}

/// Accumulates findings across one or more sources.
#[derive(Debug, Default)]
pub struct Scanner {
    pub ignore_rules: HashSet<String>,
    pub findings: Vec<Finding>,
    pub suppressed: usize,
    pub files_scanned: usize,
}

impl Scanner {
    pub fn new(ignore_rules: HashSet<String>) -> Self {
        Scanner {
            ignore_rules,
            findings: Vec::new(),
            suppressed: 0,
            files_scanned: 0,
        }
    }

    pub fn scan_source(&mut self, source: &str, label: &str) -> Vec<Finding> {
        self.files_scanned += 1;
        let mut added: Vec<Finding> = Vec::new();
        for line in iter_logical_lines(source) {
            let events = analyze_line(&line);
            if events.is_empty() {
                continue;
            }
            let snippet = make_snippet(&line.text);
            let mut emitted: HashSet<&'static str> = HashSet::new();
            for (rule_id, column, message) in events {
                let Some(rule) = rule_by_id(rule_id) else {
                    continue;
                };
                if self.ignore_rules.contains(rule_id) || emitted.contains(rule_id) {
                    continue;
                }
                emitted.insert(rule_id);
                if line.ignored.contains("*") || line.ignored.contains(rule_id) {
                    self.suppressed += 1;
                    continue;
                }
                added.push(Finding {
                    file: label.to_string(),
                    line: line.number,
                    column,
                    rule,
                    message,
                    snippet: snippet.clone(),
                });
            }
        }
        added.sort_by(|a, b| (a.line, a.column, a.rule.id).cmp(&(b.line, b.column, b.rule.id)));
        self.findings.extend(added.iter().cloned());
        added
    }

    pub fn failing(&self, threshold: &str) -> Vec<Finding> {
        let rank = severity_rank(threshold);
        self.findings
            .iter()
            .filter(|finding| severity_rank(finding.rule.severity) >= rank)
            .cloned()
            .collect()
    }

    pub fn summary(&self) -> Summary {
        let mut by_severity = [0usize; 3];
        for finding in &self.findings {
            by_severity[severity_rank(finding.rule.severity) as usize] += 1;
        }
        Summary {
            files_scanned: self.files_scanned,
            findings: self.findings.len(),
            by_severity,
            suppressed: self.suppressed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(source: &str) -> Vec<Finding> {
        let mut scanner = Scanner::new(HashSet::new());
        scanner.scan_source(source, "<test>");
        scanner.findings
    }

    fn rule_ids(findings: &[Finding]) -> Vec<&'static str> {
        findings.iter().map(|f| f.rule.id).collect()
    }

    #[test]
    fn rm_rf_root_is_critical() {
        let findings = scan("rm -rf /\n");
        assert_eq!(rule_ids(&findings), vec!["SRL001"]);
        assert_eq!(findings[0].column, 1);
        assert_eq!(
            findings[0].message,
            "recursive forced rm on critical path `/`"
        );
    }

    #[test]
    fn rm_rf_variable_target() {
        let findings = scan("rm -rf \"$BUILD_DIR/\"\n");
        assert_eq!(rule_ids(&findings), vec!["SRL002"]);
        assert_eq!(
            findings[0].message,
            "rm target depends on a variable or substitution: $BUILD_DIR/"
        );
    }

    #[test]
    fn rm_rf_home_and_star_and_system_dirs() {
        for line in [
            "rm -rf ~",
            "rm -rf $HOME",
            "rm -rf \"${HOME}/*\"",
            "rm -rf /*",
            "rm -rf /etc/*",
            "rm -rf *",
            "rm -rf .",
            "rm -rf ..",
            "rm -r -f /usr",
            "rm --recursive --force /var",
        ] {
            let findings = scan(&format!("{line}\n"));
            assert!(
                rule_ids(&findings).contains(&"SRL001"),
                "line {line:?} → {:?}",
                rule_ids(&findings)
            );
        }
    }

    #[test]
    fn rm_safe_forms_do_not_trigger_srl001() {
        for line in [
            "rm -f ./logs/tool.log",
            "rm -r ./build/tmp",
            "rm -rf ./node_modules",
            "rm -rf build/",
            "rm -rf -- -weird",
        ] {
            let findings = scan(&format!("{line}\n"));
            assert!(
                !rule_ids(&findings).contains(&"SRL001"),
                "line {line:?} → {:?}",
                rule_ids(&findings)
            );
        }
    }

    #[test]
    fn pipe_remote_to_shell() {
        let findings = scan("curl -fsSL https://get.example.dev/install.sh | sudo bash\n");
        let ids = rule_ids(&findings);
        assert_eq!(ids, vec!["SRL003", "SRL005"]);
        assert_eq!(findings[0].column, 1);
        assert!(findings[0].message.contains("remote script executed"));
        assert_eq!(findings[1].column, 49);
    }

    #[test]
    fn pipe_variants() {
        for line in [
            "wget -qO- https://x.dev/i.sh | sh",
            "curl https://x.dev/i.sh | python3",
            "bash <(curl -s https://x.dev/i.sh)",
            "sh -c \"$(curl -fsSL https://x.dev/i.sh)\"",
        ] {
            let findings = scan(&format!("{line}\n"));
            assert!(
                rule_ids(&findings).contains(&"SRL003"),
                "line {line:?} → {:?}",
                rule_ids(&findings)
            );
        }
    }

    #[test]
    fn eval_and_sudo_are_flagged() {
        let findings = scan("eval \"$CMD\"\n");
        assert_eq!(rule_ids(&findings), vec!["SRL004"]);
        let findings = scan("sudo rm -rf / --no-preserve-root\n");
        assert_eq!(rule_ids(&findings), vec!["SRL005", "SRL001"]);
        assert_eq!(findings[0].column, 1);
        assert_eq!(findings[1].column, 6);
    }

    #[test]
    fn su_and_bare_sudo() {
        let ids = rule_ids(&scan("su -c whoami\n"));
        assert_eq!(ids, vec!["SRL005"]);
        let ids = rule_ids(&scan("sudo\n"));
        assert_eq!(ids, vec!["SRL005"]);
        let ids = rule_ids(&scan("/usr/bin/doas ls\n"));
        assert_eq!(ids, vec!["SRL005"]);
        let ids = rule_ids(&scan("pkexec id\n"));
        assert_eq!(ids, vec!["SRL005"]);
    }

    #[test]
    fn secret_literals_and_assignments() {
        let line = concat!(
            "export GITHUB_TOKEN=",
            "ghp_",
            "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        );
        let findings = scan(&format!("{line}\n"));
        assert_eq!(rule_ids(&findings), vec!["SRL006"]);
        assert_eq!(
            findings[0].message,
            "secret variable GITHUB_TOKEN assigned a literal value: ghp_****45"
        );
        assert_eq!(findings[0].snippet, "export GITHUB_TOKEN=ghp_****45");
        let line = concat!(
            "curl -s -H \"Authorization: Bearer ",
            "ghp_",
            "ZyXwVuTsRqPoNmLkJiHgFeDcBa987654\" https://api.github.com/user"
        );
        let findings = scan(&format!("{line}\n"));
        assert!(
            findings[0]
                .message
                .contains("GitHub token literal on the command line: ghp_****54"),
            "{}",
            findings[0].message
        );
        assert!(!findings[0].snippet.contains("ZyXwVuTs"));
    }

    #[test]
    fn secret_echo_and_printenv() {
        let findings = scan("echo \"token is $GITHUB_TOKEN\"\n");
        assert_eq!(rule_ids(&findings), vec!["SRL006"]);
        assert_eq!(
            findings[0].message,
            "prints secret environment variable `$GITHUB_TOKEN`"
        );
        assert_eq!(findings[0].column, 16);
        let findings = scan("printenv AWS_SECRET_ACCESS_KEY\n");
        assert_eq!(rule_ids(&findings), vec!["SRL006"]);
        assert_eq!(
            findings[0].message,
            "prints secret environment variable AWS_SECRET_ACCESS_KEY"
        );
    }

    #[test]
    fn disk_destroy_forms() {
        let ids = rule_ids(&scan("dd if=/dev/zero of=/dev/sda bs=1M count=16\n"));
        assert_eq!(ids, vec!["SRL007"]);
        let ids = rule_ids(&scan("mkfs.ext4 /dev/sdb1\n"));
        assert_eq!(ids, vec!["SRL007"]);
        let ids = rule_ids(&scan("mke2fs /dev/sdb1\n"));
        assert_eq!(ids, vec!["SRL007"]);
        let ids = rule_ids(&scan("wipefs -a /dev/sdb1\n"));
        assert_eq!(ids, vec!["SRL007"]);
        let ids = rule_ids(&scan("dd if=/dev/zero of=/dev/null bs=1M count=1\n"));
        assert!(ids.is_empty(), "{ids:?}");
        let ids = rule_ids(&scan("echo data > /dev/sda\n"));
        assert_eq!(ids, vec!["SRL007"]);
        let ids = rule_ids(&scan("echo data > /dev/null\n"));
        assert!(ids.is_empty());
    }

    #[test]
    fn git_rules() {
        let findings = scan("git push --force origin main\n");
        assert_eq!(rule_ids(&findings), vec!["SRL008"]);
        assert_eq!(findings[0].column, 10);
        let findings = scan("git push --force-with-lease origin main\n");
        assert!(findings.is_empty());
        let findings = scan("git push -f origin main\n");
        assert_eq!(rule_ids(&findings), vec!["SRL008"]);
        let findings = scan("git push origin +main\n");
        assert_eq!(rule_ids(&findings), vec!["SRL008"]);
        let findings = scan("git reset --hard HEAD~3\n");
        assert_eq!(rule_ids(&findings), vec!["SRL011"]);
        assert_eq!(findings[0].column, 11);
        let findings = scan("git clean -fdx\n");
        assert_eq!(rule_ids(&findings), vec!["SRL011"]);
        assert_eq!(
            findings[0].message,
            "`git clean -fdx` deletes untracked files"
        );
        let findings = scan("git clean -n\n");
        assert!(findings.is_empty());
        let findings = scan("git -C repo reset --hard\n");
        assert_eq!(rule_ids(&findings), vec!["SRL011"]);
    }

    #[test]
    fn chmod_wide_open() {
        let findings = scan("chmod -R 777 /srv/uploads\n");
        assert_eq!(rule_ids(&findings), vec!["SRL009"]);
        assert_eq!(findings[0].column, 10);
        assert_eq!(
            findings[0].message,
            "world-writable permission mode `777` (recursive)"
        );
        let findings = scan("chmod 0777 ./uploads\n");
        assert_eq!(rule_ids(&findings), vec!["SRL009"]);
        assert_eq!(findings[0].message, "world-writable permission mode `0777`");
        let findings = scan("chmod +rwx script.sh\n");
        assert_eq!(rule_ids(&findings), vec!["SRL009"]);
        let findings = scan("chmod 755 ./tool\n");
        assert!(findings.is_empty());
        let findings = scan("chmod g+rwx ./x\n");
        assert!(findings.is_empty());
    }

    #[test]
    fn find_delete_forms() {
        let findings = scan("find /var/tmp/cache -name '*.log' -delete\n");
        assert_eq!(rule_ids(&findings), vec!["SRL010"]);
        assert_eq!(findings[0].column, 35);
        let findings = scan("find . -name '*.pyc' -exec rm -f {} +\n");
        assert_eq!(rule_ids(&findings), vec!["SRL010"]);
        assert_eq!(findings[0].column, 22);
        let findings = scan("find . -name '*.pyc' -exec /bin/rm {} \\;\n");
        assert_eq!(rule_ids(&findings), vec!["SRL010"]);
        let findings = scan("find ./logs -name '*.log' -print\n");
        assert!(findings.is_empty());
    }

    #[test]
    fn shell_c_dynamic_string() {
        let findings = scan("bash -c \"echo $USER_HOME\"\n");
        assert_eq!(rule_ids(&findings), vec!["SRL012"]);
        assert_eq!(
            findings[0].message,
            "shell -c string interpolates variables: echo $USER_HOME"
        );
        let findings = scan("bash -c 'echo fixed'\n");
        assert!(findings.is_empty());
        let findings = scan("bash -c \"echo ok\"\n");
        assert!(findings.is_empty());
    }

    #[test]
    fn insecure_download() {
        let findings = scan("curl -k https://internal.example.dev/health\n");
        assert_eq!(rule_ids(&findings), vec!["SRL013"]);
        assert_eq!(findings[0].message, "TLS verification disabled with `-k`");
        let findings = scan("wget --no-check-certificate https://x.dev/f\n");
        assert_eq!(rule_ids(&findings), vec!["SRL013"]);
        assert_eq!(
            findings[0].message,
            "TLS verification disabled with `--no-check-certificate`"
        );
        let findings = scan("curl http://insecure.example.dev/x\n");
        assert_eq!(rule_ids(&findings), vec!["SRL013"]);
        assert_eq!(
            findings[0].message,
            "plaintext http:// URL: http://insecure.example.dev/x"
        );
        let findings = scan("curl -fsSL https://example.dev/x\n");
        assert!(findings.is_empty());
    }

    #[test]
    fn inline_suppression_is_counted_not_reported() {
        let source = "rm -rf \"$TMP_EXPORT_DIR\"  # shell-risk-lint: ignore=SRL002\n";
        let mut scanner = Scanner::new(HashSet::new());
        let added = scanner.scan_source(source, "<test>");
        assert!(added.is_empty());
        assert_eq!(scanner.suppressed, 1);
    }

    #[test]
    fn ignore_all_directive_suppresses_every_rule_on_the_line() {
        let source = "sudo rm -rf / # shell-risk-lint: ignore\n";
        let mut scanner = Scanner::new(HashSet::new());
        let added = scanner.scan_source(source, "<test>");
        assert!(added.is_empty());
        assert_eq!(scanner.suppressed, 2);
    }

    #[test]
    fn rule_emitted_once_per_line() {
        let findings = scan("curl -k http://a.dev/x && curl -k http://b.dev/y\n");
        let srl013: Vec<&Finding> = findings.iter().filter(|f| f.rule.id == "SRL013").collect();
        assert_eq!(srl013.len(), 1);
    }

    #[test]
    fn comments_and_shebang_are_not_flagged() {
        let source = "#!/usr/bin/env bash\n# sudo rm -rf /\necho ok\n";
        let findings = scan(source);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn command_substitution_is_analysed_recursively() {
        let findings = scan("echo $(sudo rm -rf /)\n");
        let ids = rule_ids(&findings);
        assert!(ids.contains(&"SRL005"), "{ids:?}");
        assert!(ids.contains(&"SRL001"), "{ids:?}");
    }

    #[test]
    fn threshold_and_summary() {
        let mut scanner = Scanner::new(HashSet::new());
        scanner.scan_source("chmod 777 ./x\n", "a.sh");
        let summary = scanner.summary();
        assert_eq!(summary.findings, 1);
        assert_eq!(summary.count_for("medium"), 1);
        assert_eq!(summary.count_for("high"), 0);
        assert!(scanner.failing("high").is_empty());
        assert_eq!(scanner.failing("medium").len(), 1);
        assert_eq!(scanner.failing("low").len(), 1);
    }

    #[test]
    fn ignore_rules_mute_findings() {
        let mut ignore = HashSet::new();
        ignore.insert("SRL002".to_string());
        let mut scanner = Scanner::new(ignore);
        scanner.scan_source("rm -rf \"$DIR\"\n", "a.sh");
        assert!(scanner.findings.is_empty());
        assert_eq!(scanner.suppressed, 0);
    }

    #[test]
    fn findings_are_sorted_by_line_column_rule() {
        let findings = scan("chmod 777 x\nrm -rf /\n");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[1].line, 2);
    }

    #[test]
    fn long_snippet_is_truncated_to_160_chars() {
        let long = format!("echo {}", "a".repeat(300));
        let snippet = make_snippet(&long);
        assert_eq!(snippet.chars().count(), 160);
        assert!(snippet.ends_with("..."));
    }

    #[test]
    fn unicode_columns_are_code_point_based() {
        let findings = scan("echo 한글한글 $(rm -rf /)\n");
        assert!(rule_ids(&findings).contains(&"SRL001"));
        let srl001 = findings.iter().find(|f| f.rule.id == "SRL001").unwrap();
        let col = "echo 한글한글 $(rm -rf /)"
            .chars()
            .position(|c| c == 'r')
            .unwrap()
            + 1;
        assert_eq!(srl001.column, col);
    }
}
