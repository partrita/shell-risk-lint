//! Bundled demo checks: committed examples/ outputs must reproduce byte-for-byte with
//! the Rust binary, must not leak secrets, and must match the documented figures.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use shell_risk_lint::json::{self, JsonValue};

const BIN: &str = env!("CARGO_BIN_EXE_shell-risk-lint");
const OUTPUTS: [&str; 4] = ["report.txt", "report.md", "report.json", "safe_report.txt"];
const INPUTS: [&str; 4] = ["risky.sh", "safe.sh", "agent_commands.txt", "run_demo.sh"];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn examples() -> PathBuf {
    root().join("examples")
}

#[test]
fn run_demo_reproduces_committed_examples() {
    let work = std::env::temp_dir().join(format!("srl_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(work.join("examples")).unwrap();
    for name in INPUTS {
        fs::copy(examples().join(name), work.join("examples").join(name)).unwrap();
    }
    let output = Command::new("bash")
        .arg(work.join("examples").join("run_demo.sh"))
        .env("SHELL_RISK_LINT_BIN", BIN)
        .output()
        .expect("bash available");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "demo failed: {stdout}\n{stderr}");
    assert!(stdout.contains("examples regenerated"));
    for name in OUTPUTS {
        let fresh = fs::read_to_string(work.join("examples").join(name)).unwrap();
        let committed = fs::read_to_string(examples().join(name)).unwrap();
        assert_eq!(
            fresh, committed,
            "{name} is stale — rerun examples/run_demo.sh"
        );
    }
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn committed_reports_match_fresh_runs() {
    let cases: [(&str, &[&str]); 4] = [
        (
            "report.txt",
            &[
                "scan",
                "examples/risky.sh",
                "examples/agent_commands.txt",
                "--format",
                "text",
            ],
        ),
        (
            "report.md",
            &[
                "scan",
                "examples/risky.sh",
                "examples/agent_commands.txt",
                "--format",
                "markdown",
            ],
        ),
        (
            "report.json",
            &[
                "scan",
                "examples/risky.sh",
                "examples/agent_commands.txt",
                "--format",
                "json",
            ],
        ),
        (
            "safe_report.txt",
            &["scan", "examples/safe.sh", "--format", "text"],
        ),
    ];
    for (name, args) in cases {
        let output = Command::new(BIN)
            .current_dir(root())
            .args(args)
            .output()
            .unwrap();
        let committed = fs::read_to_string(examples().join(name)).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            committed,
            "{name} does not match a fresh run"
        );
    }
}

#[test]
fn demo_summary_counts_and_rule_coverage() {
    let text = fs::read_to_string(examples().join("report.json")).unwrap();
    let data = json::parse(&text).unwrap();
    assert_eq!(data.get("passed"), Some(&JsonValue::Bool(false)));
    assert_eq!(data.get("threshold").unwrap().as_str(), Some("high"));
    let summary = data.get("summary").unwrap();
    assert_eq!(summary.get("files_scanned"), Some(&JsonValue::Int(2)));
    assert_eq!(summary.get("findings"), Some(&JsonValue::Int(26)));
    let by = summary.get("by_severity").unwrap();
    assert_eq!(by.get("high"), Some(&JsonValue::Int(15)));
    assert_eq!(by.get("medium"), Some(&JsonValue::Int(9)));
    assert_eq!(by.get("low"), Some(&JsonValue::Int(2)));
    assert_eq!(summary.get("suppressed"), Some(&JsonValue::Int(1)));

    let findings = data.get("findings").unwrap().as_array().unwrap();
    let mut rules: Vec<String> = findings
        .iter()
        .map(|f| f.get("rule").unwrap().as_str().unwrap().to_string())
        .collect();
    rules.sort();
    rules.dedup();
    let expected: Vec<String> = (1..=13).map(|n| format!("SRL{n:03}")).collect();
    assert_eq!(rules, expected);
}

#[test]
fn demo_reports_do_not_leak_secrets_or_machine_paths() {
    let repo = root().to_string_lossy().to_string();
    for name in ["report.txt", "report.md", "report.json"] {
        let text = fs::read_to_string(examples().join(name)).unwrap();
        assert!(
            !text.contains("AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
            "{name} leaks secret one"
        );
        assert!(
            !text.contains("ZyXwVuTsRqPoNmLkJiHgFeDcBa987654"),
            "{name} leaks secret two"
        );
        assert!(text.contains("ghp_****45"), "{name}");
        assert!(text.contains("ghp_****54"), "{name}");
        assert!(!text.contains(&repo), "{name} leaks the repository path");
        assert!(
            !text.contains("/workspace"),
            "{name} leaks the workspace path"
        );
    }
}

#[test]
fn demo_suppression_is_counted_and_line_hidden() {
    let text = fs::read_to_string(examples().join("report.json")).unwrap();
    let data = json::parse(&text).unwrap();
    assert_eq!(
        data.get("summary").unwrap().get("suppressed"),
        Some(&JsonValue::Int(1))
    );
    let risky = fs::read_to_string(examples().join("risky.sh")).unwrap();
    let suppressed_line = risky
        .lines()
        .position(|line| line.contains("shell-risk-lint: ignore=SRL002"))
        .map(|idx| idx + 1)
        .unwrap();
    for finding in data.get("findings").unwrap().as_array().unwrap() {
        if finding.get("file").unwrap().as_str() == Some("examples/risky.sh") {
            assert_ne!(
                finding.get("line"),
                Some(&JsonValue::Int(suppressed_line as i64))
            );
        }
    }
}
