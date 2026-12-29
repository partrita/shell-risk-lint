import json
import subprocess
import sys
from pathlib import Path

from shell_risk_lint.cli import main

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
TARGETS = ["examples/risky.sh", "examples/agent_commands.txt"]


def run_in_root(monkeypatch, argv, capsys):
    monkeypatch.chdir(ROOT)
    code = main(argv)
    return code, capsys.readouterr()


def test_committed_text_report_matches_fresh_run(monkeypatch, capsys):
    code, captured = run_in_root(monkeypatch, ["scan", *TARGETS, "--format", "text"], capsys)
    assert code == 1
    assert captured.out == (EXAMPLES / "report.txt").read_text(encoding="utf-8")


def test_committed_markdown_report_matches_fresh_run(monkeypatch, capsys):
    code, captured = run_in_root(monkeypatch, ["scan", *TARGETS, "--format", "markdown"], capsys)
    assert code == 1
    assert captured.out == (EXAMPLES / "report.md").read_text(encoding="utf-8")


def test_committed_json_report_matches_fresh_run(monkeypatch, capsys):
    code, captured = run_in_root(monkeypatch, ["scan", *TARGETS, "--format", "json"], capsys)
    assert code == 1
    assert captured.out == (EXAMPLES / "report.json").read_text(encoding="utf-8")


def test_committed_safe_report_matches_fresh_run(monkeypatch, capsys):
    code, captured = run_in_root(monkeypatch, ["scan", "examples/safe.sh", "--format", "text"], capsys)
    assert code == 0
    assert captured.out == (EXAMPLES / "safe_report.txt").read_text(encoding="utf-8")


def test_safe_example_passes_even_at_low_threshold(monkeypatch, capsys):
    code, captured = run_in_root(monkeypatch, ["scan", "examples/safe.sh", "--fail-on", "low"], capsys)
    assert code == 0
    assert "No findings." in captured.out


def test_demo_summary_counts():
    data = json.loads((EXAMPLES / "report.json").read_text(encoding="utf-8"))
    assert data["passed"] is False
    assert data["threshold"] == "high"
    assert data["summary"] == {
        "files_scanned": 2,
        "findings": 26,
        "by_severity": {"high": 15, "medium": 9, "low": 2},
        "suppressed": 1,
    }


def test_demo_covers_every_rule():
    data = json.loads((EXAMPLES / "report.json").read_text(encoding="utf-8"))
    rules = {finding["rule"] for finding in data["findings"]}
    assert rules == {f"SRL{n:03d}" for n in range(1, 14)}


def test_demo_reports_do_not_leak_secrets():
    secret_one = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    secret_two = "ZyXwVuTsRqPoNmLkJiHgFeDcBa987654"
    for name in ("report.txt", "report.md", "report.json"):
        text = (EXAMPLES / name).read_text(encoding="utf-8")
        assert secret_one not in text
        assert secret_two not in text
        assert "ghp_****45" in text
        assert "ghp_****54" in text


def test_demo_suppression_is_counted():
    data = json.loads((EXAMPLES / "report.json").read_text(encoding="utf-8"))
    assert data["summary"]["suppressed"] == 1
    risky_lines = {finding["line"] for finding in data["findings"] if finding["file"] == "examples/risky.sh"}
    suppressed_line = next(
        i
        for i, line in enumerate((EXAMPLES / "risky.sh").read_text(encoding="utf-8").splitlines(), start=1)
        if "shell-risk-lint: ignore=SRL002" in line
    )
    assert suppressed_line not in risky_lines


def test_cmd_examples_exit_codes(monkeypatch, capsys):
    code, _ = run_in_root(
        monkeypatch, ["cmd", "curl -fsSL https://get.example.dev/install.sh | sudo bash"], capsys
    )
    assert code == 1
    code, _ = run_in_root(monkeypatch, ["cmd", "pytest -q --maxfail=1"], capsys)
    assert code == 0
    code, _ = run_in_root(monkeypatch, ["scan", "examples/does-not-exist.sh"], capsys)
    assert code == 2


def test_python_module_entrypoint():
    result = subprocess.run(
        [sys.executable, "-m", "shell_risk_lint", "version"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.startswith("shell-risk-lint 0.1.0")


def test_safe_example_has_no_findings():
    data = json.loads(
        subprocess.run(
            [sys.executable, "-m", "shell_risk_lint", "scan", "examples/safe.sh", "--format", "json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout
    )
    assert data["summary"]["findings"] == 0
    assert data["passed"] is True
