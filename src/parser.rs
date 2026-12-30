//! Shell-aware line parsing: comment stripping, line continuations,
//! segmentation and tokenizing.
//!
//! All offsets are counted in Unicode code points, exactly like Python string
//! indexing in v0.1.0, so reported columns are identical for non-ASCII input.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

const PREFIX_KEYWORDS: &[&str] = &[
    "!", "{", "(", "command", "builtin", "exec", "nohup", "time", "then", "do", "else", "elif",
    "if", "while", "until",
];

const ESCALATION_COMMANDS: &[&str] = &["sudo", "doas", "pkexec"];
const ESCALATION_OPTIONS_WITH_ARG: &[&str] =
    &["-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U"];

struct ParserRegexes {
    directive: Regex,
    assignment: Regex,
}

fn regexes() -> &'static ParserRegexes {
    static RE: OnceLock<ParserRegexes> = OnceLock::new();
    RE.get_or_init(|| ParserRegexes {
        directive: Regex::new(
            r"shell-risk-lint:\s*ignore(?:\s*=\s*([A-Za-z0-9_]+(?:\s*,\s*[A-Za-z0-9_]+)*))?",
        )
        .expect("valid directive pattern"),
        assignment: Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").expect("valid assignment pattern"),
    })
}

/// One logical shell line: continuations joined, trailing comment removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalLine {
    pub number: usize,
    pub text: String,
    pub ignored: HashSet<String>,
}

/// A resolved command head inside one segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub name: String,
    pub raw: String,
    pub args: Vec<String>,
    pub token_index: usize,
    pub escalation: Option<(usize, String)>,
}

/// Python `str.splitlines()` — splits on the Unicode line boundaries Python uses.
pub fn py_splitlines(source: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut iter = source.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let is_break = matches!(
            ch,
            '\n' | '\r'
                | '\u{0b}'
                | '\u{0c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if !is_break {
            continue;
        }
        let end = if ch == '\r' {
            if let Some(&(next_idx, '\n')) = iter.peek() {
                iter.next();
                next_idx + 1
            } else {
                idx + 1
            }
        } else {
            idx + ch.len_utf8()
        };
        lines.push(&source[start..idx]);
        start = end;
    }
    if start < source.len() {
        lines.push(&source[start..]);
    }
    lines
}

/// Split *line* into (code, comment).
///
/// A `#` starts a comment only at the start of the line or right after
/// whitespace, and only outside single and double quotes — so `echo "a # b"`,
/// `curl http://x/#frag` and `${#arr[@]}` keep their `#`.
pub fn strip_comment(line: &str) -> (&str, &str) {
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, &(byte_idx, ch)) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch == '#' && (i == 0 || chars[i - 1].1 == ' ' || chars[i - 1].1 == '\t') {
            return (&line[..byte_idx], &line[byte_idx..]);
        }
    }
    (line, "")
}

/// Extract the rule ids suppressed by an inline `shell-risk-lint: ignore=...` directive.
pub fn parse_directive(comment: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let re = regexes();
    let Some(caps) = re.directive.captures(comment) else {
        return out;
    };
    let spec = caps.get(1).map(|m| m.as_str()).unwrap_or("").trim();
    if spec.is_empty() || spec.to_lowercase() == "all" {
        out.insert("*".to_string());
        return out;
    }
    for part in spec.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            out.insert(trimmed.to_uppercase());
        }
    }
    out
}

/// Turn raw shell source into logical lines.
///
/// - blank lines and pure comment lines (`# ...`) are skipped;
/// - a shebang line (`#!...`) is kept as code (it never triggers a rule);
/// - a line ending with an unescaped backslash continues onto the next line;
/// - trailing comments are removed with [`strip_comment`].
pub fn iter_logical_lines(source: &str) -> Vec<LogicalLine> {
    let lines = py_splitlines(source);
    let mut result: Vec<LogicalLine> = Vec::new();
    let mut buf: Vec<String> = Vec::new();
    let mut start: Option<usize> = None;
    let mut ignored: HashSet<String> = HashSet::new();

    for (zero_idx, raw) in lines.iter().enumerate() {
        let idx = zero_idx + 1;
        if start.is_none() {
            if raw.starts_with("#!") {
                result.push(LogicalLine {
                    number: idx,
                    text: (*raw).to_string(),
                    ignored: HashSet::new(),
                });
                continue;
            }
            let stripped = raw.trim_start();
            if stripped.is_empty() || stripped.starts_with('#') {
                continue;
            }
            start = Some(idx);
            ignored = HashSet::new();
        }

        let (code, comment) = strip_comment(raw);
        ignored.extend(parse_directive(comment));
        let code_r = code.trim_end();
        let trailing = code_r.chars().count() - code_r.trim_end_matches('\\').chars().count();
        if trailing % 2 == 1 {
            let chopped: String = code_r.chars().take(code_r.chars().count() - 1).collect();
            buf.push(chopped.trim().to_string());
            continue;
        }
        let piece = if !buf.is_empty() {
            code_r.trim()
        } else {
            code_r
        };
        buf.push(piece.to_string());
        let text = buf
            .iter()
            .filter(|part| !part.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ")
            .trim()
            .to_string();
        result.push(LogicalLine {
            number: start.unwrap(),
            text,
            ignored: ignored.clone(),
        });
        buf.clear();
        start = None;
    }

    if let Some(st) = start {
        let text = buf
            .iter()
            .filter(|part| !part.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ")
            .trim()
            .to_string();
        result.push(LogicalLine {
            number: st,
            text,
            ignored,
        });
    }

    result
}

/// Return `(inner, offset)` for every `$(...)` and backtick substitution in *text*.
/// Offsets are code-point indices into *text*.
pub fn extract_substitutions(text: &str) -> Vec<(String, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let mut found: Vec<(String, usize)> = Vec::new();
    let n = chars.len();
    let mut i = 0usize;
    let mut quote: Option<char> = None;
    while i < n {
        let ch = chars[i];
        if quote == Some('\'') {
            if ch == '\'' {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '\\' {
            i += 2;
            continue;
        }
        if quote.is_none() && ch == '\'' {
            quote = Some('\'');
            i += 1;
            continue;
        }
        if quote.is_none() && ch == '"' {
            quote = Some('"');
            i += 1;
            continue;
        }
        if quote == Some('"') && ch == '"' {
            quote = None;
            i += 1;
            continue;
        }
        if ch == '$' && i + 1 < n && chars[i + 1] == '(' {
            let mut depth = 1i32;
            let mut j = i + 2;
            while j < n && depth > 0 {
                if chars[j] == '\\' {
                    j += 2;
                    continue;
                }
                if chars[j] == '(' {
                    depth += 1;
                } else if chars[j] == ')' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth == 0 {
                let inner: String = chars[i + 2..j - 1].iter().collect();
                found.push((inner, i + 2));
                i = j;
                continue;
            }
            i += 2;
            continue;
        }
        if ch == '`' {
            if let Some(rel) = chars[i + 1..].iter().position(|&c| c == '`') {
                let j = i + 1 + rel;
                let inner: String = chars[i + 1..j].iter().collect();
                found.push((inner, i + 1));
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    found
}

/// Split *text* on top-level `;`, `&&`, `||`, `|`, `&` and return `(segment, offset)`.
/// Offsets are code-point indices into *text*.
pub fn split_segments(text: &str) -> Vec<(String, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut segments: Vec<(String, usize)> = Vec::new();
    let mut quote: Option<char> = None;
    let mut depth: i32 = 0;
    let mut start = 0usize;
    let mut i = 0usize;

    let emit = |segments: &mut Vec<(String, usize)>, start: usize, end: usize| {
        let chunk: String = chars[start..end].iter().collect();
        let lead = chunk.chars().count() - chunk.trim_start().chars().count();
        let body = chunk.trim();
        if !body.is_empty() {
            segments.push((body.to_string(), start + lead));
        }
    };

    while i < n {
        let ch = chars[i];
        if quote == Some('\'') {
            if ch == '\'' {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '\\' {
            i += 2;
            continue;
        }
        if quote.is_none() && ch == '\'' {
            quote = Some('\'');
            i += 1;
            continue;
        }
        if quote.is_none() && ch == '"' {
            quote = Some('"');
            i += 1;
            continue;
        }
        if quote == Some('"') && ch == '"' {
            quote = None;
            i += 1;
            continue;
        }
        if ch == '`' {
            i = match chars[i + 1..].iter().position(|&c| c == '`') {
                Some(rel) => i + 1 + rel + 1,
                None => n,
            };
            continue;
        }
        if ch == '$' && i + 1 < n && chars[i + 1] == '(' {
            depth += 1;
            i += 2;
            continue;
        }
        if ch == ')' && depth > 0 {
            depth -= 1;
            i += 1;
            continue;
        }
        if depth == 0 && quote.is_none() && (ch == ';' || ch == '|' || ch == '&') {
            let two = i + 1 < n
                && ((chars[i] == '&' && chars[i + 1] == '&')
                    || (chars[i] == '|' && chars[i + 1] == '|')
                    || (chars[i] == ';' && chars[i + 1] == ';'));
            let op_len = if two { 2 } else { 1 };
            emit(&mut segments, start, i);
            i += op_len;
            start = i;
            continue;
        }
        i += 1;
    }

    emit(&mut segments, start, n);
    segments
}

/// Every top-level segment plus the commands nested in `$(...)` / backticks.
pub fn iter_segments(text: &str, base_offset: usize, depth: usize) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = Vec::new();
    for (segment, offset) in split_segments(text) {
        out.push((segment.clone(), base_offset + offset));
        if depth < 4 {
            for (inner, inner_offset) in extract_substitutions(&segment) {
                out.extend(iter_segments(
                    &inner,
                    base_offset + offset + inner_offset,
                    depth + 1,
                ));
            }
        }
    }
    out
}

/// Python `shlex.split(segment, posix=True)` (whitespace splitting, no comments).
/// Returns `None` when shlex would raise `ValueError` (unbalanced quote / dangling escape).
fn shlex_split(segment: &str) -> Option<Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Space,
        Word,
        Single,
        Double,
        Escape,
    }
    let chars: Vec<char> = segment.chars().collect();
    let n = chars.len();
    let mut tokens: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    let mut state = State::Space;
    let mut escaped_state = State::Word;
    let mut i = 0usize;
    let is_ws = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');

    while i < n {
        let ch = chars[i];
        i += 1;
        match state {
            State::Space => {
                if is_ws(ch) {
                    if !token.is_empty() || quoted {
                        tokens.push(std::mem::take(&mut token));
                        quoted = false;
                    }
                } else if ch == '\\' {
                    escaped_state = State::Word;
                    state = State::Escape;
                } else if ch == '\'' {
                    quoted = true;
                    state = State::Single;
                } else if ch == '"' {
                    quoted = true;
                    state = State::Double;
                } else {
                    token.push(ch);
                    state = State::Word;
                }
            }
            State::Word => {
                if is_ws(ch) {
                    tokens.push(std::mem::take(&mut token));
                    quoted = false;
                    state = State::Space;
                } else if ch == '\'' {
                    quoted = true;
                    state = State::Single;
                } else if ch == '"' {
                    quoted = true;
                    state = State::Double;
                } else if ch == '\\' {
                    escaped_state = State::Word;
                    state = State::Escape;
                } else {
                    token.push(ch);
                }
            }
            State::Single => {
                if ch == '\'' {
                    state = State::Word;
                } else {
                    token.push(ch);
                }
            }
            State::Double => {
                if ch == '"' {
                    state = State::Word;
                } else if ch == '\\' {
                    escaped_state = State::Double;
                    state = State::Escape;
                } else {
                    token.push(ch);
                }
            }
            State::Escape => {
                if escaped_state == State::Double && ch != '\\' && ch != '"' {
                    token.push('\\');
                }
                token.push(ch);
                state = escaped_state;
            }
        }
    }
    match state {
        State::Single | State::Double => return None, // No closing quotation
        State::Escape => return None,                 // No escaped character
        _ => {}
    }
    if !token.is_empty() || quoted {
        tokens.push(token);
    }
    Some(tokens)
}

/// Tokenize a shell segment, falling back to whitespace splitting on unbalanced quotes.
pub fn tokenize(segment: &str) -> Vec<String> {
    shlex_split(segment).unwrap_or_else(|| segment.split_whitespace().map(String::from).collect())
}

/// Drop unbalanced leading `(` / trailing `)` left over from subshell grouping.
fn normalize_token(tok: &str) -> String {
    let mut tok = tok;
    while let Some(rest) = tok.strip_prefix('(') {
        tok = rest;
    }
    while tok.ends_with(')') && tok.matches(')').count() > tok.matches('(').count() {
        tok = &tok[..tok.len() - 1];
    }
    tok.to_string()
}

fn is_assignment(tok: &str) -> bool {
    regexes().assignment.is_match(tok)
}

/// Find the command head of *tokens*, skipping assignments, keywords, `env` and `sudo`.
pub fn resolve_command(tokens: &[String]) -> Option<Command> {
    let mut escalation: Option<(usize, String)> = None;
    let mut i = 0usize;
    let n = tokens.len();
    while i < n {
        let tok = normalize_token(&tokens[i]);
        if is_assignment(&tok) {
            i += 1;
            continue;
        }
        if PREFIX_KEYWORDS.contains(&tok.as_str()) {
            i += 1;
            continue;
        }
        if tok == "env" {
            i += 1;
            while i < n && (tokens[i].starts_with('-') || is_assignment(&tokens[i])) {
                i += 1;
            }
            continue;
        }
        let base = tok.rsplit('/').next().unwrap_or(&tok).to_string();
        if ESCALATION_COMMANDS.contains(&base.as_str()) {
            if escalation.is_none() {
                escalation = Some((i, base.clone()));
            }
            i += 1;
            while i < n && tokens[i].starts_with('-') {
                let opt = tokens[i].as_str();
                i += 1;
                if ESCALATION_OPTIONS_WITH_ARG.contains(&opt) && i < n {
                    i += 1;
                }
            }
            continue;
        }
        return Some(Command {
            name: base,
            raw: tokens[i].clone(),
            args: tokens[i + 1..].iter().map(|a| normalize_token(a)).collect(),
            token_index: i,
            escalation,
        });
    }
    if let Some((idx, _)) = escalation.as_ref() {
        return Some(Command {
            name: String::new(),
            raw: String::new(),
            args: Vec::new(),
            token_index: *idx,
            escalation,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hs(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn strip_comment_cases() {
        let cases: &[(&str, &str, &str)] = &[
            ("# just a comment", "", "# just a comment"),
            ("   # indented comment", "   ", "# indented comment"),
            ("echo hi # trailing", "echo hi ", "# trailing"),
            (
                "echo hi\t# tab before hash",
                "echo hi\t",
                "# tab before hash",
            ),
            ("echo 'a # b'", "echo 'a # b'", ""),
            ("echo \"a # b\" # c", "echo \"a # b\" ", "# c"),
            ("curl http://x/#frag", "curl http://x/#frag", ""),
            ("echo foo#bar", "echo foo#bar", ""),
            ("echo ${#arr[@]}", "echo ${#arr[@]}", ""),
            (r"echo \# escaped", r"echo \# escaped", ""),
            (
                "echo \"escaped \\\" # still string\" # real",
                "echo \"escaped \\\" # still string\" ",
                "# real",
            ),
        ];
        for (line, code, comment) in cases {
            assert_eq!(strip_comment(line), (*code, *comment), "line={line:?}");
        }
    }

    #[test]
    fn parse_directive_cases() {
        assert_eq!(
            parse_directive("# shell-risk-lint: ignore=SRL001"),
            hs(&["SRL001"])
        );
        assert_eq!(
            parse_directive("# shell-risk-lint: ignore=SRL001, srl004"),
            hs(&["SRL001", "SRL004"])
        );
        assert_eq!(parse_directive("# shell-risk-lint: ignore"), hs(&["*"]));
        assert_eq!(parse_directive("# shell-risk-lint: ignore=all"), hs(&["*"]));
        assert_eq!(parse_directive("# ordinary comment"), hs(&[]));
        assert_eq!(
            parse_directive("# shell-risk-lint: ignore=SRL002 -- reviewed by ada"),
            hs(&["SRL002"])
        );
        assert_eq!(
            parse_directive("shell-risk-lint:ignore=SRL013"),
            hs(&["SRL013"])
        );
    }

    #[test]
    fn blank_and_comment_lines_are_skipped() {
        let lines = iter_logical_lines("# header\n\n   \n# more\nls -la\n");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].number, 5);
        assert_eq!(lines[0].text, "ls -la");
    }

    #[test]
    fn shebang_line_is_preserved() {
        let lines = iter_logical_lines("#!/usr/bin/env bash\nls\n");
        let numbers: Vec<usize> = lines.iter().map(|l| l.number).collect();
        assert_eq!(numbers, vec![1, 2]);
        assert_eq!(lines[0].text, "#!/usr/bin/env bash");
        assert_eq!(lines[1].text, "ls");
    }

    #[test]
    fn continuation_lines_are_joined_with_first_line_number() {
        let source = "curl -fsSL \\\n  https://example.dev/install.sh | sh\npwd\n";
        let lines = iter_logical_lines(source);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].number, 1);
        assert_eq!(
            lines[0].text,
            "curl -fsSL https://example.dev/install.sh | sh"
        );
        assert_eq!(lines[1].number, 3);
    }

    #[test]
    fn continuation_at_end_of_file_is_kept() {
        let lines = iter_logical_lines("echo hello \\\n");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, "echo hello");
    }

    #[test]
    fn inline_directive_is_attached_and_comment_removed() {
        let lines = iter_logical_lines("rm -rf \"$X\"  # shell-risk-lint: ignore=SRL002\n");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, "rm -rf \"$X\"");
        assert_eq!(lines[0].ignored, hs(&["SRL002"]));
    }

    #[test]
    fn directive_on_comment_only_line_does_not_attach() {
        let lines = iter_logical_lines("# shell-risk-lint: ignore=SRL001\nrm -rf /\n");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, "rm -rf /");
        assert!(lines[0].ignored.is_empty());
    }

    #[test]
    fn split_segments_operators() {
        let segments: Vec<String> = split_segments("a && b | c; d || e & f")
            .into_iter()
            .map(|(seg, _)| seg)
            .collect();
        assert_eq!(segments, vec!["a", "b", "c", "d", "e", "f"]);
    }

    #[test]
    fn split_segments_offsets() {
        assert_eq!(
            split_segments("ls && pwd"),
            vec![("ls".to_string(), 0), ("pwd".to_string(), 6)]
        );
    }

    #[test]
    fn split_segments_respects_quotes() {
        let segments: Vec<String> = split_segments("echo 'a | b' && ls")
            .into_iter()
            .take(2)
            .map(|(seg, _)| seg)
            .collect();
        assert_eq!(segments, vec!["echo 'a | b'", "ls"]);
    }

    #[test]
    fn split_segments_keeps_command_substitution_atomic() {
        let segments: Vec<String> = split_segments("echo $(rm -rf / | cat) && ls")
            .into_iter()
            .map(|(seg, _)| seg)
            .collect();
        assert_eq!(segments, vec!["echo $(rm -rf / | cat)", "ls"]);
    }

    #[test]
    fn split_segments_backticks() {
        let segments: Vec<String> = split_segments("echo `ls | wc -l` && pwd")
            .into_iter()
            .map(|(seg, _)| seg)
            .collect();
        assert_eq!(segments, vec!["echo `ls | wc -l`", "pwd"]);
    }

    #[test]
    fn extract_substitutions_cases() {
        assert_eq!(
            extract_substitutions("rm -rf $(pwd)/x"),
            vec![("pwd".to_string(), 9)]
        );
        assert_eq!(
            extract_substitutions("echo `date`"),
            vec![("date".to_string(), 6)]
        );
        assert_eq!(
            extract_substitutions("echo $(a $(b c))"),
            vec![("a $(b c)".to_string(), 7)]
        );
        assert!(extract_substitutions("echo '$(not a sub)'").is_empty());
        assert_eq!(
            extract_substitutions("echo \"$(yes)\""),
            vec![("yes".to_string(), 8)]
        );
    }

    #[test]
    fn tokenize_cases() {
        assert_eq!(tokenize("rm -rf \"/\""), vec!["rm", "-rf", "/"]);
        assert_eq!(tokenize("echo 'oops"), vec!["echo", "'oops"]);
        assert_eq!(tokenize("echo \"a\\\"b\" c"), vec!["echo", "a\"b", "c"]);
        assert_eq!(tokenize("echo a\\ b"), vec!["echo", "a b"]);
        assert_eq!(tokenize("echo \"\""), vec!["echo", ""]);
        assert!(tokenize("   ").is_empty());
    }

    #[test]
    fn resolve_command_skips_assignment() {
        let tokens: Vec<String> = ["FOO=bar", "rm", "-rf", "/"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cmd = resolve_command(&tokens).unwrap();
        assert_eq!(cmd.name, "rm");
        assert_eq!(cmd.args, vec!["-rf", "/"]);
        assert_eq!(cmd.token_index, 1);
        assert!(cmd.escalation.is_none());
    }

    #[test]
    fn resolve_command_records_escalation_and_inner_command() {
        let tokens: Vec<String> = ["sudo", "-u", "root", "rm", "-rf", "/"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cmd = resolve_command(&tokens).unwrap();
        assert_eq!(cmd.name, "rm");
        assert_eq!(cmd.args, vec!["-rf", "/"]);
        assert_eq!(cmd.escalation, Some((0, "sudo".to_string())));
    }

    #[test]
    fn resolve_command_strips_path_prefix() {
        let tokens: Vec<String> = ["/bin/rm", "-rf", "x"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cmd = resolve_command(&tokens).unwrap();
        assert_eq!(cmd.name, "rm");
        assert_eq!(cmd.raw, "/bin/rm");
    }

    #[test]
    fn resolve_command_skips_keywords_and_env() {
        let tokens: Vec<String> = ["then", "env", "FOO=1", "python3", "x.py"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cmd = resolve_command(&tokens).unwrap();
        assert_eq!(cmd.name, "python3");
        assert_eq!(cmd.args, vec!["x.py"]);
    }

    #[test]
    fn resolve_command_bare_sudo() {
        let tokens = vec!["sudo".to_string()];
        let cmd = resolve_command(&tokens).unwrap();
        assert_eq!(cmd.name, "");
        assert_eq!(cmd.escalation, Some((0, "sudo".to_string())));
    }

    #[test]
    fn resolve_command_only_assignments_is_none() {
        let tokens: Vec<String> = ["FOO=1", "BAR=2"].iter().map(|s| s.to_string()).collect();
        assert!(resolve_command(&tokens).is_none());
    }

    #[test]
    fn resolve_command_normalizes_subshell_parens() {
        let tokens: Vec<String> = ["(cd", "/tmp", "&&", "rm", "-rf", "/)"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cmd = resolve_command(&tokens).unwrap();
        assert_eq!(cmd.name, "cd");
        let tokens: Vec<String> = ["rm", "-rf", "/)"].iter().map(|s| s.to_string()).collect();
        let cmd = resolve_command(&tokens).unwrap();
        assert_eq!(cmd.args, vec!["-rf", "/"]);
    }

    #[test]
    fn splitlines_handles_python_line_boundaries() {
        assert_eq!(py_splitlines("a\nb\r\nc\rd"), vec!["a", "b", "c", "d"]);
        assert_eq!(py_splitlines("a\n"), vec!["a"]);
        assert_eq!(py_splitlines(""), Vec::<&str>::new());
        assert_eq!(py_splitlines("a\n\nb"), vec!["a", "", "b"]);
    }
}
