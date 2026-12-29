import json

import pytest

from shell_risk_lint import __version__
from shell_risk_lint.cli import main
from shell_risk_lint.rules import RULES


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_version_subcommand(capsys):
    code, out, err = run(["version"], capsys)
    assert code == 0
    assert out == f"shell-risk-lint {__version__}\n"
    assert err == ""


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_rules_text_lists_every_rule(capsys):
    code, out, _ = run(["rules"], capsys)
    assert code == 0
    for rule in RULES:
        assert rule.id in out
        assert rule.name in out
    assert "13 rules" in out


def test_rules_json(capsys):
    code, out, _ = run(["rules", "--format", "json"], capsys)
    assert code == 0
    data = json.loads(out)
    assert data["count"] == len(RULES) == 13
    assert data["rules"][0]["id"] == "SRL001"
    assert {"id", "name", "severity", "title", "description", "suggestion"} <= set(data["rules"][0])


def test_rules_markdown(capsys):
    code, out, _ = run(["rules", "--format", "markdown"], capsys)
    assert code == 0
    assert "| ID | Severity | Name | Title |" in out
    assert "`SRL013`" in out


def test_scan_risky_file_text(tmp_path, capsys):
    target = tmp_path / "risky.sh"
    target.write_text("#!/usr/bin/env bash\nsudo rm -rf /\n", encoding="utf-8")
    code, out, err = run(["scan", str(target)], capsys)
    assert code == 1
    assert "SRL001" in out
    assert "SRL005" in out
    assert "Result: FAIL" in out
    assert err == ""


def test_scan_safe_file_text(tmp_path, capsys):
    target = tmp_path / "safe.sh"
    target.write_text("#!/usr/bin/env bash\necho hi\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target)], capsys)
    assert code == 0
    assert "No findings." in out
    assert "Result: PASS" in out


def test_default_threshold_is_high(tmp_path, capsys):
    target = tmp_path / "medium.sh"
    target.write_text("chmod 777 ./uploads\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target), "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 0
    assert data["passed"] is True
    assert data["summary"]["findings"] == 1
    assert data["threshold"] == "high"


def test_fail_on_medium(tmp_path, capsys):
    target = tmp_path / "medium.sh"
    target.write_text("chmod 777 ./uploads\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target), "--fail-on", "medium", "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["passed"] is False


def test_fail_on_low(tmp_path, capsys):
    target = tmp_path / "low.sh"
    target.write_text("curl http://example.dev/setup.sh\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target), "--fail-on", "low", "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["findings"][0]["severity"] == "low"


def test_ignore_single_rule(tmp_path, capsys):
    target = tmp_path / "medium.sh"
    target.write_text("chmod 777 ./uploads\n", encoding="utf-8")
    code, out, _ = run(
        ["scan", str(target), "--fail-on", "medium", "--ignore", "SRL009", "--format", "json"], capsys
    )
    data = json.loads(out)
    assert code == 0
    assert data["summary"]["findings"] == 0
    assert data["summary"]["suppressed"] == 0


def test_ignore_comma_separated_rules(tmp_path, capsys):
    target = tmp_path / "two.sh"
    target.write_text("chmod 777 ./uploads\ngit reset --hard\n", encoding="utf-8")
    code, out, _ = run(
        ["scan", str(target), "--fail-on", "medium", "--ignore", "SRL009,SRL011", "--format", "json"],
        capsys,
    )
    data = json.loads(out)
    assert code == 0
    assert data["summary"]["findings"] == 0


def test_ignore_unknown_rule_is_an_error(tmp_path, capsys):
    target = tmp_path / "a.sh"
    target.write_text("ls\n", encoding="utf-8")
    code, out, err = run(["scan", str(target), "--ignore", "SRL999"], capsys)
    assert code == 2
    assert out == ""
    assert "unknown rule id" in err


def test_scan_missing_path_is_error_two(tmp_path, capsys):
    code, out, err = run(["scan", str(tmp_path / "nope.sh")], capsys)
    assert code == 2
    assert out == ""
    assert "path not found" in err


def test_scan_invalid_utf8_is_error_two(tmp_path, capsys):
    target = tmp_path / "binary.sh"
    target.write_bytes(b"\xff\xfe\x00\x01rm -rf /")
    code, out, err = run(["scan", str(target)], capsys)
    assert code == 2
    assert out == ""
    assert "not valid UTF-8" in err


def test_scan_explicit_non_shell_extension_is_scanned(tmp_path, capsys):
    target = tmp_path / "agent_commands.txt"
    target.write_text("curl https://x.dev/i.sh | sh\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target), "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["summary"]["files_scanned"] == 1
    assert data["findings"][0]["rule"] == "SRL003"


def test_scan_directory_discovery(tmp_path, capsys):
    (tmp_path / "a.sh").write_text("rm -rf /\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text("rm -rf /\n", encoding="utf-8")
    (tmp_path / "plain").write_text("echo hi\n", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "c.bash").write_text("chmod 777 x\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "tool").write_text("#!/usr/bin/env bash\nsudo ls\n", encoding="utf-8")
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "hook.sh").write_text("rm -rf /\n", encoding="utf-8")
    nm_dir = tmp_path / "node_modules"
    nm_dir.mkdir()
    (nm_dir / "pkg.sh").write_text("rm -rf /\n", encoding="utf-8")

    code, out, _ = run(["scan", str(tmp_path), "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["summary"]["files_scanned"] == 3
    files = {finding["file"] for finding in data["findings"]}
    assert {f.rsplit("/", 1)[-1] for f in files} == {"a.sh", "c.bash", "tool"}
    assert all(".git" not in f and "node_modules" not in f for f in files)


def test_scan_empty_directory(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    code, out, _ = run(["scan", str(empty), "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 0
    assert data["summary"]["files_scanned"] == 0
    assert data["findings"] == []
    assert data["passed"] is True


def test_scan_multiple_targets(tmp_path, capsys):
    a = tmp_path / "a.sh"
    b = tmp_path / "b.sh"
    a.write_text("chmod 777 x\n", encoding="utf-8")
    b.write_text("curl http://x\n", encoding="utf-8")
    code, out, _ = run(["scan", str(a), str(b), "--fail-on", "low", "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["targets"] == [str(a), str(b)]
    assert data["summary"]["findings"] == 2
    assert data["summary"]["by_severity"] == {"high": 0, "medium": 1, "low": 1}


def test_output_file_written_and_stdout_empty(tmp_path, capsys):
    target = tmp_path / "risky.sh"
    target.write_text("rm -rf /\n", encoding="utf-8")
    out_file = tmp_path / "out" / "report.json"
    code, out, err = run(["scan", str(target), "--format", "json", "--output", str(out_file)], capsys)
    assert code == 1
    assert out == ""
    assert f"wrote {out_file}" in err
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["summary"]["findings"] == 1


def test_output_to_unwritable_path_is_error_two(tmp_path, capsys):
    target = tmp_path / "risky.sh"
    target.write_text("rm -rf /\n", encoding="utf-8")
    code, out, err = run(["scan", str(target), "--output", str(tmp_path)], capsys)
    assert code == 2
    assert "cannot write" in err


def test_json_report_schema(tmp_path, capsys):
    target = tmp_path / "risky.sh"
    target.write_text("sudo rm -rf /\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target), "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["tool"] == "shell-risk-lint"
    assert data["version"] == __version__
    assert data["mode"] == "scan"
    assert data["threshold"] == "high"
    assert data["passed"] is False
    assert set(data["summary"]) == {"files_scanned", "findings", "by_severity", "suppressed"}
    finding = data["findings"][0]
    assert {"file", "line", "column", "rule", "name", "severity", "title", "message", "snippet", "suggestion"} <= set(
        finding
    )
    assert finding["file"] == str(target)
    assert finding["line"] == 1
    assert isinstance(finding["column"], int)


def test_markdown_report_structure(tmp_path, capsys):
    target = tmp_path / "risky.sh"
    target.write_text("sudo rm -rf /\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target), "--format", "markdown"], capsys)
    assert code == 1
    assert "# shell-risk-lint report" in out
    assert "| HIGH | `SRL001` |" in out
    assert "## How to fix" in out
    assert "## Summary" in out


def test_markdown_escapes_pipes(tmp_path, capsys):
    target = tmp_path / "pipe.sh"
    target.write_text("curl https://x.dev/i.sh | sh\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target), "--format", "markdown"], capsys)
    assert code == 1
    assert "\\|" in out


def test_cmd_risky(capsys):
    code, out, _ = run(["cmd", "sudo rm -rf /", "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["mode"] == "cmd"
    assert data["targets"] == ["<cmd>"]
    assert [f["rule"] for f in data["findings"]] == ["SRL005", "SRL001"]
    assert {f["file"] for f in data["findings"]} == {"<cmd>"}


def test_cmd_safe(capsys):
    code, out, _ = run(["cmd", "pytest -q --maxfail=1"], capsys)
    assert code == 0
    assert "Result: PASS" in out


def test_cmd_multiline_reports_line_numbers(capsys):
    code, out, _ = run(["cmd", "ls -la\ncurl https://x.dev/i.sh | sh", "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["findings"][0]["line"] == 2


def test_cmd_masks_secret_in_output(capsys):
    secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    code, out, err = run(["cmd", f"export GITHUB_TOKEN={secret}"], capsys)
    assert code == 1
    assert secret not in out
    assert secret not in err
    assert "ghp_****45" in out


def test_cmd_ignore_option(capsys):
    code, out, _ = run(["cmd", "sudo ls", "--ignore", "SRL005"], capsys)
    assert code == 0
    assert "Result: PASS" in out


def test_unknown_subcommand_is_argparse_error():
    with pytest.raises(SystemExit) as exc:
        main(["bogus"])
    assert exc.value.code == 2


def test_scan_without_paths_is_argparse_error():
    with pytest.raises(SystemExit) as exc:
        main(["scan"])
    assert exc.value.code == 2


def test_invalid_format_is_argparse_error(tmp_path):
    target = tmp_path / "a.sh"
    target.write_text("ls\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(target), "--format", "xml"])
    assert exc.value.code == 2
