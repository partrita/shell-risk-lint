//! Command line interface for shell-risk-lint (argparse-compatible behaviour:
//! same options, help texts, error messages and exit codes as v0.1.0).
//! Deliberate difference: long options must be spelled out in full (argparse's
//! unambiguous-prefix abbreviation is not supported).

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::engine::Scanner;
use crate::helptext::{
    CMD_HELP, CMD_USAGE, RULES_HELP, RULES_USAGE, SCAN_HELP, SCAN_USAGE, TOP_HELP, TOP_USAGE,
    VERSION_HELP, VERSION_USAGE,
};
use crate::report::{render_report, render_rules, ScanReport};
use crate::rules::{all_rule_ids, rule_by_id};
use crate::{TOOL_NAME, VERSION};

const FORMATS: &[&str] = &["text", "json", "markdown"];
const FAIL_ON: &[&str] = &["high", "medium", "low"];

const SHELL_EXTENSIONS: &[&str] = &[".sh", ".bash", ".zsh", ".ksh", ".dash"];
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "dist",
    "build",
];

fn shebang_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^#!.*\b(?:sh|bash|zsh|dash|ksh)\b").expect("valid shebang pattern")
    })
}

/// Decode UTF-8 dropping invalid sequences (Python `errors="ignore"`).
fn decode_utf8_ignore(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                break;
            }
            Err(err) => {
                let valid = err.valid_up_to();
                out.push_str(std::str::from_utf8(&rest[..valid]).unwrap_or(""));
                match err.error_len() {
                    Some(len) => rest = &rest[valid + len..],
                    None => break,
                }
            }
        }
    }
    out
}

fn looks_like_shell_script(path: &str) -> bool {
    let Ok(mut handle) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 200];
    let mut filled = 0usize;
    while filled < 200 {
        match handle.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                if buf[..filled].contains(&b'\n') {
                    break;
                }
            }
            Err(_) => return false,
        }
    }
    let slice = &buf[..filled];
    let first_line_len = slice
        .iter()
        .position(|&b| b == b'\n')
        .map(|p| p + 1)
        .unwrap_or(slice.len());
    let text = decode_utf8_ignore(&slice[..first_line_len]);
    shebang_re().is_match(&text)
}

/// Python `pathlib.Path` textual normalisation: collapse `//` and `.` segments,
/// drop a trailing slash, keep `..`.
pub fn py_norm_path(raw: &str) -> String {
    let absolute = raw.starts_with('/');
    let parts: Vec<&str> = raw
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    let joined = parts.join("/");
    if absolute {
        format!("/{}", joined)
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

/// `PurePosixPath.suffix` of the final path component, lower-cased.
pub fn suffix_lower(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    match base.rfind('.') {
        Some(i) if i > 0 && i + 1 < base.len() => base[i..].to_lowercase(),
        _ => String::new(),
    }
}

fn join_label(dirpath: &str, name: &str) -> String {
    py_norm_path(&format!("{}/{}", dirpath, name))
}

fn walk_dir(dirpath: &str, out: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(dirpath) else {
        return;
    };
    let mut dirnames: Vec<String> = Vec::new();
    let mut filenames: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = match fs::metadata(entry.path()) {
            Ok(meta) => meta.is_dir(),
            Err(_) => false,
        };
        if is_dir {
            dirnames.push(name);
        } else {
            filenames.push(name);
        }
    }
    dirnames.sort();
    filenames.sort();
    dirnames.retain(|name| !SKIP_DIRS.contains(&name.as_str()));
    for name in &filenames {
        let candidate = join_label(dirpath, name);
        if SHELL_EXTENSIONS.contains(&suffix_lower(&candidate).as_str())
            || looks_like_shell_script(&candidate)
        {
            out.push((candidate.clone(), candidate));
        }
    }
    for name in &dirnames {
        let child = join_label(dirpath, name);
        let is_symlink = fs::symlink_metadata(&child)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if is_symlink {
            continue; // os.walk(followlinks=False) lists it but does not descend
        }
        walk_dir(&child, out);
    }
}

/// Expand file/directory arguments into an ordered list of shell files to scan.
pub fn discover_files(paths: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut found: Vec<(String, String)> = Vec::new();
    for raw in paths {
        if !Path::new(raw).exists() {
            return Err(format!("path not found: {}", raw));
        }
        if Path::new(raw).is_file() {
            found.push((raw.clone(), raw.clone()));
            continue;
        }
        if !Path::new(raw).is_dir() {
            return Err(format!("not a file or directory: {}", raw));
        }
        let base = py_norm_path(raw);
        walk_dir(&base, &mut found);
    }
    Ok(found)
}

/// Python universal-newline text mode: CRLF and CR become LF.
fn translate_newlines(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_string();
    }
    let step1 = text.replace("\r\n", "\n");
    step1.replace('\r', "\n")
}

fn read_text(path: &str, label: &str) -> Result<String, String> {
    let bytes = fs::read(path)
        .map_err(|err| format!("cannot read {}: {}", label, os_error_message(&err)))?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{}: not valid UTF-8 text", label))?;
    Ok(translate_newlines(&text))
}

fn os_error_message(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(2) => "No such file or directory".to_string(),
        Some(13) => "Permission denied".to_string(),
        Some(17) => "File exists".to_string(),
        Some(20) => "Not a directory".to_string(),
        Some(21) => "Is a directory".to_string(),
        Some(28) => "No space left on device".to_string(),
        Some(30) => "Read-only file system".to_string(),
        Some(36) => "File name too long".to_string(),
        _ => err.to_string(),
    }
}

fn parse_ignores(values: &[String]) -> Result<HashSet<String>, String> {
    let mut ids: HashSet<String> = HashSet::new();
    for value in values {
        for part in value.split(',') {
            let trimmed = part.trim();
            let rule_id = trimmed.to_uppercase();
            if rule_id.is_empty() {
                continue;
            }
            if rule_id == "ALL" {
                ids.extend(all_rule_ids().map(String::from));
                continue;
            }
            if rule_by_id(&rule_id).is_none() {
                return Err(format!(
                    "unknown rule id in --ignore: {} (run `{} rules`)",
                    trimmed, TOOL_NAME
                ));
            }
            ids.insert(rule_id);
        }
    }
    Ok(ids)
}

fn emit(text: &str, output: Option<&str>) -> Result<(), String> {
    match output {
        Some(out) => {
            let path = Path::new(out);
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|err| {
                        format!("cannot write {}: {}", out, os_error_message(&err))
                    })?;
                }
            }
            fs::write(path, text.as_bytes())
                .map_err(|err| format!("cannot write {}: {}", out, os_error_message(&err)))?;
            eprintln!("{}: wrote {}", TOOL_NAME, out);
            Ok(())
        }
        None => {
            let mut stdout = std::io::stdout();
            let _ = stdout.write_all(text.as_bytes());
            let _ = stdout.flush();
            Ok(())
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubKind {
    Scan,
    Cmd,
    Rules,
    Version,
}

impl SubKind {
    fn usage(self) -> &'static str {
        match self {
            SubKind::Scan => SCAN_USAGE,
            SubKind::Cmd => CMD_USAGE,
            SubKind::Rules => RULES_USAGE,
            SubKind::Version => VERSION_USAGE,
        }
    }

    fn help(self) -> &'static str {
        match self {
            SubKind::Scan => SCAN_HELP,
            SubKind::Cmd => CMD_HELP,
            SubKind::Rules => RULES_HELP,
            SubKind::Version => VERSION_HELP,
        }
    }

    fn prog(self) -> &'static str {
        match self {
            SubKind::Scan => "shell-risk-lint scan",
            SubKind::Cmd => "shell-risk-lint cmd",
            SubKind::Rules => "shell-risk-lint rules",
            SubKind::Version => "shell-risk-lint version",
        }
    }
}

struct SubOptions {
    format: String,
    output: Option<String>,
    ignores: Vec<String>,
    fail_on: String,
    positionals: Vec<(usize, String)>,
    extras: Vec<(usize, String)>,
}

enum SubFlow {
    Help(&'static str),
    Error { usage: &'static str, msg: String },
    Unrecognized(String),
}

fn is_negative_number(tok: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^-\d+$|^-\d*\.\d+$").expect("negative number regex"));
    re.is_match(tok)
}

fn looks_like_option(tok: &str) -> bool {
    // argparse treats a token containing a space as a positional, never an option.
    tok.starts_with('-') && tok != "-" && !is_negative_number(tok) && !tok.contains(' ')
}

fn validate_choice(name: &str, value: &str, choices: &[&str]) -> Result<(), SubFlow> {
    if choices.contains(&value) {
        Ok(())
    } else {
        Err(SubFlow::Error {
            usage: "",
            msg: format!(
                "argument {}: invalid choice: '{}' (choose from {})",
                name,
                value,
                choices.join(", ")
            ),
        })
    }
}

fn parse_sub(kind: SubKind, args: &[String]) -> Result<SubOptions, SubFlow> {
    let mut opts = SubOptions {
        format: "text".to_string(),
        output: None,
        ignores: Vec::new(),
        fail_on: "high".to_string(),
        positionals: Vec::new(),
        extras: Vec::new(),
    };
    let mut i = 0usize;
    let mut only_positional = false;
    while i < args.len() {
        let tok = args[i].as_str();
        if !only_positional && tok == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        if !only_positional && (tok == "-h" || tok == "--help") {
            return Err(SubFlow::Help(kind.help()));
        }
        let option_like = !only_positional && looks_like_option(tok);
        if option_like && tok.starts_with("--") && tok.len() > 2 {
            let (name, inline) = match tok.find('=') {
                Some(pos) => (&tok[..pos], Some(tok[pos + 1..].to_string())),
                None => (tok, None),
            };
            let known = match kind {
                SubKind::Scan | SubKind::Cmd => {
                    matches!(name, "--format" | "--output" | "--ignore" | "--fail-on")
                }
                SubKind::Rules => matches!(name, "--format" | "--output"),
                SubKind::Version => false,
            };
            if !known {
                opts.extras.push((i, tok.to_string()));
                i += 1;
                continue;
            }
            let value = match inline {
                Some(v) => {
                    i += 1;
                    v
                }
                None => {
                    if i + 1 >= args.len() || looks_like_option(&args[i + 1]) {
                        return Err(SubFlow::Error {
                            usage: kind.usage(),
                            msg: format!("argument {}: expected one argument", name),
                        });
                    }
                    let v = args[i + 1].clone();
                    i += 2;
                    v
                }
            };
            match name {
                "--format" => {
                    if let Err(mut err) = validate_choice(name, &value, FORMATS) {
                        if let SubFlow::Error { usage, .. } = &mut err {
                            *usage = kind.usage();
                        }
                        return Err(err);
                    }
                    opts.format = value;
                }
                "--output" => opts.output = Some(value),
                "--ignore" => opts.ignores.push(value),
                "--fail-on" => {
                    if let Err(mut err) = validate_choice(name, &value, FAIL_ON) {
                        if let SubFlow::Error { usage, .. } = &mut err {
                            *usage = kind.usage();
                        }
                        return Err(err);
                    }
                    opts.fail_on = value;
                }
                _ => {}
            }
            continue;
        }
        if option_like {
            opts.extras.push((i, tok.to_string()));
            i += 1;
            continue;
        }
        opts.positionals.push((i, tok.to_string()));
        i += 1;
    }

    // Required positional arguments (argparse checks these before unrecognized arguments).
    let required_name = match kind {
        SubKind::Scan => Some("FILE_OR_DIR"),
        SubKind::Cmd => Some("COMMAND"),
        _ => None,
    };
    if let Some(name) = required_name {
        if opts.positionals.is_empty() {
            return Err(SubFlow::Error {
                usage: kind.usage(),
                msg: format!("the following arguments are required: {}", name),
            });
        }
    }

    // Anything the subparser did not consume is reported by the top-level parser.
    match kind {
        SubKind::Scan => {}
        SubKind::Cmd => {
            let extra: Vec<(usize, String)> = opts.positionals.drain(1..).collect();
            opts.extras.extend(extra);
        }
        SubKind::Rules | SubKind::Version => {
            let extra: Vec<(usize, String)> = std::mem::take(&mut opts.positionals);
            opts.extras.extend(extra);
        }
    }
    if !opts.extras.is_empty() {
        opts.extras.sort_by_key(|(idx, _)| *idx);
        let joined = opts
            .extras
            .iter()
            .map(|(_, tok)| tok.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(SubFlow::Unrecognized(joined));
    }

    Ok(opts)
}

fn report_error(message: &str) -> i32 {
    eprintln!("{}: error: {}", TOOL_NAME, message);
    2
}

fn build_and_emit(
    mode: &str,
    targets: Vec<String>,
    scanner: &Scanner,
    threshold: &str,
    format: &str,
    output: Option<&str>,
) -> Result<i32, String> {
    let failing = scanner.failing(threshold);
    let passed = failing.is_empty();
    let report = ScanReport {
        mode: mode.to_string(),
        targets,
        threshold: threshold.to_string(),
        passed,
        summary: scanner.summary(),
        findings: scanner.findings.clone(),
        failing,
    };
    emit(&render_report(&report, format), output)?;
    Ok(if passed { 0 } else { 1 })
}

fn execute(kind: SubKind, opts: SubOptions) -> Result<i32, String> {
    match kind {
        SubKind::Scan => {
            let ignores = parse_ignores(&opts.ignores)?;
            let paths: Vec<String> = opts.positionals.iter().map(|(_, p)| p.clone()).collect();
            let files = discover_files(&paths)?;
            let mut scanner = Scanner::new(ignores);
            for (path, label) in &files {
                let text = read_text(path, label)?;
                scanner.scan_source(&text, label);
            }
            build_and_emit(
                "scan",
                paths,
                &scanner,
                &opts.fail_on,
                &opts.format,
                opts.output.as_deref(),
            )
        }
        SubKind::Cmd => {
            let ignores = parse_ignores(&opts.ignores)?;
            let command = opts.positionals[0].1.clone();
            let mut scanner = Scanner::new(ignores);
            scanner.scan_source(&command, "<cmd>");
            build_and_emit(
                "cmd",
                vec!["<cmd>".to_string()],
                &scanner,
                &opts.fail_on,
                &opts.format,
                opts.output.as_deref(),
            )
        }
        SubKind::Rules => {
            emit(&render_rules(&opts.format), opts.output.as_deref())?;
            Ok(0)
        }
        SubKind::Version => {
            println!("{} {}", TOOL_NAME, VERSION);
            Ok(0)
        }
    }
}

fn run_sub(kind: SubKind, args: &[String]) -> i32 {
    match parse_sub(kind, args) {
        Err(SubFlow::Help(text)) => {
            print!("{}", text);
            let _ = std::io::stdout().flush();
            0
        }
        Err(SubFlow::Error { usage, msg }) => {
            eprintln!("{}{}: error: {}", usage, kind.prog(), msg);
            2
        }
        Err(SubFlow::Unrecognized(joined)) => {
            eprintln!(
                "{}{}: error: unrecognized arguments: {}",
                TOP_USAGE, TOOL_NAME, joined
            );
            2
        }
        Ok(opts) => match execute(kind, opts) {
            Ok(code) => code,
            Err(message) => report_error(&message),
        },
    }
}

fn top_error(message: &str) -> i32 {
    eprintln!("{}{}: error: {}", TOP_USAGE, TOOL_NAME, message);
    2
}

/// Run the CLI with `args` (without argv[0]) and return the process exit code.
pub fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        return top_error("the following arguments are required: subcommand");
    }
    let first = args[0].as_str();
    if first == "-h" || first == "--help" {
        print!("{}", TOP_HELP);
        let _ = std::io::stdout().flush();
        return 0;
    }
    if first == "--version" {
        println!("{} {}", TOOL_NAME, VERSION);
        return 0;
    }
    let kind = match first {
        "scan" => SubKind::Scan,
        "cmd" => SubKind::Cmd,
        "rules" => SubKind::Rules,
        "version" => SubKind::Version,
        other => {
            if other.starts_with('-') && other != "-" {
                return top_error(&format!("unrecognized arguments: {}", args.join(" ")));
            }
            return top_error(&format!(
                "argument subcommand: invalid choice: '{}' (choose from scan, cmd, rules, version)",
                other
            ));
        }
    };
    run_sub(kind, &args[1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn norm_path_matches_pathlib_examples() {
        assert_eq!(py_norm_path("examples/"), "examples");
        assert_eq!(py_norm_path("./examples"), "examples");
        assert_eq!(py_norm_path("."), ".");
        assert_eq!(py_norm_path("./"), ".");
        assert_eq!(py_norm_path("a//b/./c.sh"), "a/b/c.sh");
        assert_eq!(py_norm_path("/tmp//x"), "/tmp/x");
        assert_eq!(py_norm_path("a/../b"), "a/../b");
    }

    #[test]
    fn suffix_matches_pureposixpath() {
        assert_eq!(suffix_lower("dir/a.sh"), ".sh");
        assert_eq!(suffix_lower("dir/a.BASH"), ".bash");
        assert_eq!(suffix_lower("dir/.hidden"), "");
        assert_eq!(suffix_lower("dir/a."), "");
        assert_eq!(suffix_lower("dir/a.b.c"), ".c");
        assert_eq!(suffix_lower("dir/noext"), "");
    }

    #[test]
    fn decode_utf8_ignore_drops_invalid_bytes() {
        assert_eq!(
            decode_utf8_ignore(b"#!/bin/bash\n\xffok"),
            "#!/bin/bash\nok"
        );
    }

    #[test]
    fn ignores_parse_comma_separated_and_upper() {
        let ids = parse_ignores(&["srl001, SRL002".to_string(), ", ".to_string()]).unwrap();
        assert!(ids.contains("SRL001"));
        assert!(ids.contains("SRL002"));
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn ignores_all_expands_to_every_rule() {
        let ids = parse_ignores(&["ALL".to_string()]).unwrap();
        assert_eq!(ids.len(), 13);
        assert!(ids.contains("SRL013"));
    }

    #[test]
    fn ignores_reject_unknown_rule() {
        let err = parse_ignores(&["BOGUS".to_string()]).unwrap_err();
        assert_eq!(
            err,
            "unknown rule id in --ignore: BOGUS (run `shell-risk-lint rules`)"
        );
    }

    #[test]
    fn negative_number_matcher_matches_argparse() {
        assert!(is_negative_number("-1"));
        assert!(is_negative_number("-0.5"));
        assert!(!is_negative_number("-x"));
        assert!(!is_negative_number("-1e5"));
        assert!(!is_negative_number("-"));
    }
}
