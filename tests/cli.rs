//! End-to-end CLI tests against the compiled binary (stdout, stderr, exit codes, files).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use shell_risk_lint::json::{self, JsonValue};

const BIN: &str = env!("CARGO_BIN_EXE_shell-risk-lint");

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("srl_cli_{}_{}_{}", std::process::id(), tag, n));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&target, content).unwrap();
        target
    }

    fn write_bytes(&self, rel: &str, content: &[u8]) -> PathBuf {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&target, content).unwrap();
        target
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("binary runs")
}

fn run_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("binary runs")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn parse(json_text: &str) -> JsonValue {
    json::parse(json_text).expect("valid JSON")
}

#[test]
fn version_subcommand_and_flag() {
    let out = run(&["version"]);
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out), "shell-risk-lint 0.2.0\n");
    assert_eq!(stderr(&out), "");
    let out = run(&["--version"]);
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out), "shell-risk-lint 0.2.0\n");
}

#[test]
fn help_texts_match_argparse() {
    for (args, needles) in [
        (
            vec!["--help"],
            vec![
                "Offline linter for risky patterns",
                "scan",
                "cmd",
                "rules",
                "version",
            ],
        ),
        (
            vec!["scan", "--help"],
            vec![
                "FILE_OR_DIR",
                "--ignore RULE",
                "--fail-on {high,medium,low}",
            ],
        ),
        (
            vec!["cmd", "--help"],
            vec!["COMMAND", "command string to analyze"],
        ),
        (vec!["rules", "--help"], vec!["--output FILE"]),
        (
            vec!["version", "--help"],
            vec!["usage: shell-risk-lint version [-h]"],
        ),
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 0, "{args:?}");
        let text = stdout(&out);
        assert!(text.starts_with("usage: shell-risk-lint"), "{text}");
        for needle in needles {
            assert!(text.contains(needle), "{args:?} missing {needle}");
        }
        assert_eq!(stderr(&out), "");
    }
}

#[test]
fn rules_text_lists_every_rule() {
    let out = run(&["rules"]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    for id in (1..=13).map(|n| format!("SRL{n:03}")) {
        assert!(text.contains(&id), "missing {id}");
    }
    assert!(text.contains("13 rules"));
    assert!(text.contains("13 rules (high 7, medium 4, low 2)"));
}

#[test]
fn rules_json_and_markdown() {
    let out = run(&["rules", "--format", "json"]);
    assert_eq!(code(&out), 0);
    let data = parse(&stdout(&out));
    assert_eq!(data.get("count"), Some(&JsonValue::Int(13)));
    let rules = data.get("rules").unwrap().as_array().unwrap();
    assert_eq!(rules[0].get("id").unwrap().as_str(), Some("SRL001"));
    for key in [
        "id",
        "name",
        "severity",
        "title",
        "description",
        "suggestion",
    ] {
        assert!(rules[0].get(key).is_some(), "missing {key}");
    }
    let out = run(&["rules", "--format", "markdown"]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("| ID | Severity | Name | Title |"));
    assert!(text.contains("`SRL013`"));
}

#[test]
fn scan_risky_file_text() {
    let dir = TempDir::new("risky");
    let script = dir.write("risky.sh", "sudo rm -rf /\n");
    let out = run(&["scan", script.to_str().unwrap()]);
    assert_eq!(code(&out), 1);
    let text = stdout(&out);
    assert!(text.contains("SRL001"));
    assert!(text.contains("SRL005"));
    assert!(text.contains("Result: FAIL"));
    assert_eq!(stderr(&out), "");
}

#[test]
fn scan_safe_file_text() {
    let dir = TempDir::new("safe");
    let script = dir.write(
        "safe.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\nrm -f ./logs/tool.log\n",
    );
    let out = run(&["scan", script.to_str().unwrap()]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("No findings."));
    assert!(text.contains("Result: PASS"));
}

#[test]
fn default_threshold_is_high() {
    let dir = TempDir::new("threshold");
    let script = dir.write("medium.sh", "chmod 777 ./uploads\n");
    let out = run(&["scan", script.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code(&out), 0);
    let data = parse(&stdout(&out));
    assert_eq!(data.get("passed"), Some(&JsonValue::Bool(true)));
    assert_eq!(
        data.get("summary").unwrap().get("findings"),
        Some(&JsonValue::Int(1))
    );
    assert_eq!(data.get("threshold").unwrap().as_str(), Some("high"));
}

#[test]
fn fail_on_lowers_threshold() {
    let dir = TempDir::new("failon");
    let script = dir.write("medium.sh", "chmod 777 ./uploads\n");
    let out = run(&[
        "scan",
        script.to_str().unwrap(),
        "--fail-on",
        "medium",
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    assert_eq!(data.get("passed"), Some(&JsonValue::Bool(false)));
    let low = dir.write("low.sh", "curl -k https://x.dev/health\n");
    let out = run(&[
        "scan",
        low.to_str().unwrap(),
        "--fail-on",
        "low",
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    let findings = data.get("findings").unwrap().as_array().unwrap();
    assert_eq!(findings[0].get("severity").unwrap().as_str(), Some("low"));
}

#[test]
fn ignore_rules_can_be_comma_separated_and_repeated() {
    let dir = TempDir::new("ignore");
    let script = dir.write("risky.sh", "sudo rm -rf /\n");
    let out = run(&[
        "scan",
        script.to_str().unwrap(),
        "--ignore",
        "SRL001,SRL005",
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 0);
    let data = parse(&stdout(&out));
    assert_eq!(
        data.get("summary").unwrap().get("findings"),
        Some(&JsonValue::Int(0))
    );
    assert_eq!(
        data.get("summary").unwrap().get("suppressed"),
        Some(&JsonValue::Int(0))
    );
    let out = run(&[
        "scan",
        script.to_str().unwrap(),
        "--ignore",
        "srl001",
        "--ignore",
        "SRL005",
    ]);
    assert_eq!(code(&out), 0);
    let out = run(&["scan", script.to_str().unwrap(), "--ignore", "ALL"]);
    assert_eq!(code(&out), 0);
}

#[test]
fn ignore_unknown_rule_is_an_error() {
    let dir = TempDir::new("badignore");
    let script = dir.write("a.sh", "echo ok\n");
    let out = run(&["scan", script.to_str().unwrap(), "--ignore", "BOGUS"]);
    assert_eq!(code(&out), 2);
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("unknown rule id in --ignore: BOGUS (run `shell-risk-lint rules`)")
    );
}

#[test]
fn scan_missing_path_is_error_two() {
    let dir = TempDir::new("missing");
    let missing = dir.path().join("nope.sh");
    let out = run(&["scan", missing.to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains("path not found"));
    assert!(stderr(&out).starts_with("shell-risk-lint: error: "));
}

#[test]
fn scan_invalid_utf8_is_error_two() {
    let dir = TempDir::new("utf8");
    let bad = dir.write_bytes("bad.sh", b"echo \xff\xfe ok\n");
    let out = run(&["scan", bad.to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(err.contains("not valid UTF-8"), "{err}");
}

#[test]
fn explicit_non_shell_extension_is_scanned() {
    let dir = TempDir::new("explicit");
    let file = dir.write("commands.txt", "curl https://x.dev/i.sh | bash\n");
    let out = run(&["scan", file.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    assert_eq!(
        data.get("summary").unwrap().get("files_scanned"),
        Some(&JsonValue::Int(1))
    );
    let findings = data.get("findings").unwrap().as_array().unwrap();
    assert_eq!(findings[0].get("rule").unwrap().as_str(), Some("SRL003"));
}

#[test]
fn directory_discovery_skips_junk_dirs_and_finds_shebangs() {
    let dir = TempDir::new("walk");
    dir.write("proj/a.sh", "echo one\n");
    dir.write("proj/sub/c.bash", "echo two\n");
    dir.write(
        "proj/sub/tool",
        "#!/usr/bin/env python3\nprint('not shell')\n",
    );
    dir.write("proj/bin/runme", "#!/bin/sh\nrm -rf /\n");
    dir.write("proj/notes.txt", "just notes\n");
    dir.write("proj/.git/hooks/pre-commit", "#!/bin/sh\nrm -rf /\n");
    dir.write("proj/node_modules/pkg/install.sh", "curl x | sh\n");
    dir.write("proj/dist/bundle.sh", "echo dist\n");
    dir.write("proj/.venv/bin/activate", "#!/bin/bash\necho hi\n");
    let proj = dir.path().join("proj");
    let out = run(&["scan", proj.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    let files: Vec<String> = data
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.get("file").unwrap().as_str().unwrap().to_string())
        .collect();
    assert!(files.iter().all(|f| f.ends_with("bin/runme")), "{files:?}");
    assert_eq!(
        data.get("summary").unwrap().get("files_scanned"),
        Some(&JsonValue::Int(3))
    );
}

#[test]
fn directory_discovery_order_is_walk_order() {
    let dir = TempDir::new("order");
    dir.write("proj/b.sh", "chmod 777 x\n");
    dir.write("proj/a.sh", "chmod 777 x\n");
    dir.write("proj/z/c.sh", "chmod 777 x\n");
    dir.write("proj/a2/d.sh", "chmod 777 x\n");
    let out = run_in(dir.path(), &["scan", "proj", "--format", "json"]);
    assert_eq!(code(&out), 0);
    let data = parse(&stdout(&out));
    let files: Vec<String> = data
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.get("file").unwrap().as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        files,
        vec!["proj/a.sh", "proj/b.sh", "proj/a2/d.sh", "proj/z/c.sh"]
    );
}

#[test]
fn scan_empty_directory() {
    let dir = TempDir::new("empty");
    let out = run(&["scan", dir.path().to_str().unwrap(), "--format", "json"]);
    assert_eq!(code(&out), 0);
    let data = parse(&stdout(&out));
    assert_eq!(
        data.get("summary").unwrap().get("files_scanned"),
        Some(&JsonValue::Int(0))
    );
    assert_eq!(data.get("findings").unwrap().as_array().unwrap().len(), 0);
    assert_eq!(data.get("passed"), Some(&JsonValue::Bool(true)));
}

#[test]
fn scan_multiple_targets_keeps_order() {
    let dir = TempDir::new("multi");
    let a = dir.write("a.sh", "chmod 777 x\n");
    let b = dir.write("b.sh", "curl -k https://x.dev/\n");
    let out = run(&[
        "scan",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 0);
    let data = parse(&stdout(&out));
    let targets: Vec<String> = data
        .get("targets")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap().to_string())
        .collect();
    assert_eq!(targets, vec![a.to_str().unwrap(), b.to_str().unwrap()]);
    let summary = data.get("summary").unwrap();
    assert_eq!(summary.get("findings"), Some(&JsonValue::Int(2)));
    let by = summary.get("by_severity").unwrap();
    assert_eq!(by.get("high"), Some(&JsonValue::Int(0)));
    assert_eq!(by.get("medium"), Some(&JsonValue::Int(1)));
    assert_eq!(by.get("low"), Some(&JsonValue::Int(1)));
}

#[test]
fn output_file_is_written_and_stdout_stays_empty() {
    let dir = TempDir::new("out");
    let script = dir.write("a.sh", "rm -rf /\n");
    let out_file = dir.path().join("nested/dir/report.json");
    let out = run(&[
        "scan",
        script.to_str().unwrap(),
        "--format",
        "json",
        "--output",
        out_file.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1);
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains(&format!("wrote {}", out_file.to_str().unwrap())));
    let data = parse(&fs::read_to_string(&out_file).unwrap());
    assert_eq!(
        data.get("summary").unwrap().get("findings"),
        Some(&JsonValue::Int(1))
    );
}

#[test]
fn output_to_directory_is_error_two() {
    let dir = TempDir::new("outdir");
    let script = dir.write("a.sh", "rm -rf /\n");
    let out = run(&[
        "scan",
        script.to_str().unwrap(),
        "--output",
        dir.path().to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("cannot write"));
}

#[test]
fn json_report_schema() {
    let dir = TempDir::new("schema");
    let script = dir.write("a.sh", "rm -rf /\n");
    let out = run(&["scan", script.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    assert_eq!(data.get("tool").unwrap().as_str(), Some("shell-risk-lint"));
    assert_eq!(data.get("version").unwrap().as_str(), Some("0.2.0"));
    assert_eq!(data.get("mode").unwrap().as_str(), Some("scan"));
    assert_eq!(data.get("threshold").unwrap().as_str(), Some("high"));
    assert_eq!(data.get("passed"), Some(&JsonValue::Bool(false)));
    let summary = data.get("summary").unwrap();
    for key in ["files_scanned", "findings", "by_severity", "suppressed"] {
        assert!(summary.get(key).is_some(), "missing summary.{key}");
    }
    let finding = &data.get("findings").unwrap().as_array().unwrap()[0];
    for key in [
        "file",
        "line",
        "column",
        "rule",
        "name",
        "severity",
        "title",
        "message",
        "snippet",
        "suggestion",
    ] {
        assert!(finding.get(key).is_some(), "missing finding.{key}");
    }
    assert_eq!(
        finding.get("file").unwrap().as_str(),
        Some(script.to_str().unwrap())
    );
    assert_eq!(finding.get("line"), Some(&JsonValue::Int(1)));
    assert!(matches!(finding.get("column"), Some(JsonValue::Int(_))));
}

#[test]
fn markdown_report_structure() {
    let dir = TempDir::new("md");
    let script = dir.write("a.sh", "rm -rf /\n");
    let out = run(&["scan", script.to_str().unwrap(), "--format", "markdown"]);
    assert_eq!(code(&out), 1);
    let text = stdout(&out);
    assert!(text.contains("# shell-risk-lint report"));
    assert!(text.contains("| HIGH | `SRL001` |"));
    assert!(text.contains("## How to fix"));
    assert!(text.contains("## Summary"));
}

#[test]
fn markdown_escapes_pipes() {
    let dir = TempDir::new("mdpipe");
    let script = dir.write("a.sh", "curl https://x.dev/i.sh | sh\n");
    let out = run(&["scan", script.to_str().unwrap(), "--format", "markdown"]);
    assert_eq!(code(&out), 1);
    assert!(stdout(&out).contains("\\|"));
}

#[test]
fn cmd_mode_risky_and_safe() {
    let out = run(&["cmd", "sudo rm -rf /", "--format", "json"]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    assert_eq!(data.get("mode").unwrap().as_str(), Some("cmd"));
    let targets: Vec<&str> = data
        .get("targets")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert_eq!(targets, vec!["<cmd>"]);
    let rules: Vec<&str> = data
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.get("rule").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(rules, vec!["SRL005", "SRL001"]);
    for f in data.get("findings").unwrap().as_array().unwrap() {
        assert_eq!(f.get("file").unwrap().as_str(), Some("<cmd>"));
    }
    let out = run(&[
        "cmd",
        "curl -fsSL https://get.example.dev/install.sh | sudo bash",
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    let rules: Vec<&str> = data
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.get("rule").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(rules, vec!["SRL003", "SRL005"]);
    let out = run(&["cmd", "pytest -q --maxfail=1"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("Result: PASS"));
}

#[test]
fn cmd_multiline_command_is_scanned_line_by_line() {
    let out = run(&[
        "cmd",
        "ls -la\ncurl https://x.dev/i.sh | sh\necho ok",
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    let findings = data.get("findings").unwrap().as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].get("line"), Some(&JsonValue::Int(2)));
}

#[test]
fn equals_form_and_repeated_format_last_wins() {
    let dir = TempDir::new("equals");
    let script = dir.write("a.sh", "echo ok\n");
    let out = run(&[
        "scan",
        "--format=json",
        script.to_str().unwrap(),
        "--format",
        "text",
    ]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("No findings."));
}

#[test]
fn crlf_files_are_translated_like_python_text_mode() {
    let dir = TempDir::new("crlf");
    let script = dir.write_bytes("a.sh", b"echo ok\r\nrm -rf /\r\necho done\r\n");
    let out = run(&["scan", script.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code(&out), 1);
    let data = parse(&stdout(&out));
    let findings = data.get("findings").unwrap().as_array().unwrap();
    assert_eq!(findings[0].get("line"), Some(&JsonValue::Int(2)));
    assert_eq!(
        findings[0].get("snippet").unwrap().as_str(),
        Some("rm -rf /")
    );
}

#[test]
fn arg_errors_exit_two_with_argparse_messages() {
    let dir = TempDir::new("argerr");
    let script = dir.write("a.sh", "echo ok\n");
    let s = script.to_str().unwrap();

    let out = run(&[]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("the following arguments are required: subcommand"));

    let out = run(&["frobnicate"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains(
        "argument subcommand: invalid choice: 'frobnicate' (choose from scan, cmd, rules, version)"
    ));

    let out = run(&["scan"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("the following arguments are required: FILE_OR_DIR"));

    let out = run(&["scan", s, "--format", "yaml"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out)
        .contains("argument --format: invalid choice: 'yaml' (choose from text, json, markdown)"));

    let out = run(&["cmd"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("the following arguments are required: COMMAND"));

    let out = run(&["rules", "--ignore", "SRL001"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("unrecognized arguments: --ignore SRL001"));

    let out = run(&["version", "extra"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("unrecognized arguments: extra"));

    let out = run(&["scan", s, "--bogus"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("unrecognized arguments: --bogus"));

    let out = run(&["scan", s, "--fail-on", "extreme"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out)
        .contains("argument --fail-on: invalid choice: 'extreme' (choose from high, medium, low)"));

    let out = run(&["scan", s, "--format"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("argument --format: expected one argument"));
}

#[test]
fn suppression_directive_is_counted() {
    let dir = TempDir::new("suppress");
    let script = dir.write(
        "a.sh",
        "rm -rf \"$TMP\"  # shell-risk-lint: ignore=SRL002\n",
    );
    let out = run(&[
        "scan",
        script.to_str().unwrap(),
        "--fail-on",
        "low",
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 0);
    let data = parse(&stdout(&out));
    let summary = data.get("summary").unwrap();
    assert_eq!(summary.get("findings"), Some(&JsonValue::Int(0)));
    assert_eq!(summary.get("suppressed"), Some(&JsonValue::Int(1)));
}

#[test]
fn secrets_never_appear_in_output() {
    let dir = TempDir::new("secrets");
    let content = format!(
        "export GITHUB_TOKEN={}\ncurl -H \"Authorization: Bearer {}\" https://api.github.com/user\n",
        concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
        concat!("ghp_", "ZyXwVuTsRqPoNmLkJiHgFeDcBa987654"),
    );
    let script = dir.write("a.sh", &content);
    for fmt in ["text", "markdown", "json"] {
        let out = run(&["scan", script.to_str().unwrap(), "--format", fmt]);
        assert_eq!(code(&out), 1);
        let text = stdout(&out);
        assert!(!text.contains("AbCdEfGhIjKlMnOpQrStUvWxYz012345"), "{fmt}");
        assert!(!text.contains("ZyXwVuTsRqPoNmLkJiHgFeDcBa987654"), "{fmt}");
        assert!(text.contains("ghp_****45"), "{fmt}");
        assert!(text.contains("ghp_****54"), "{fmt}");
    }
}

#[test]
fn non_shell_path_that_is_neither_file_nor_dir_is_reported() {
    // /dev/null exists but is a character device: neither a regular file nor a directory.
    let out = run(&["scan", "/dev/null"]);
    assert_eq!(code(&out), 2);
    assert!(
        stderr(&out).contains("not a file or directory: /dev/null"),
        "{}",
        stderr(&out)
    );
}
