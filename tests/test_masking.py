import json

from shell_risk_lint.engine import Scanner
from shell_risk_lint.report import ScanReport, render_json
from shell_risk_lint.secrets import mask_secrets, mask_value


def test_mask_value_keeps_prefix_and_suffix():
    assert mask_value("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345") == "ghp_****45"


def test_mask_value_short_string_is_fully_hidden():
    assert mask_value("secret") == "****"
    assert mask_value("12345678") == "****"


def test_mask_secrets_assignment():
    masked = mask_secrets("export GITHUB_TOKEN=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345")
    assert masked == "export GITHUB_TOKEN=ghp_****45"


def test_mask_secrets_bearer():
    masked = mask_secrets("curl -H 'Authorization: Bearer abcdef123456' https://api.example.dev")
    assert masked == "curl -H 'Authorization: Bearer abcd****56' https://api.example.dev"


def test_mask_secrets_aws_key():
    assert mask_secrets("AKIAIOSFODNN7EXAMPLE") == "AKIA****LE"


def test_mask_secrets_url_credentials():
    masked = mask_secrets("https://user:s3cr3tpass@example.com/repo.git")
    assert masked == "https://user:s3cr****ss@example.com/repo.git"


def test_mask_secrets_key_value():
    assert mask_secrets("curl -d token=abcdef123456 https://api.example.dev") == (
        "curl -d token=abcd****56 https://api.example.dev"
    )


def test_mask_secrets_leaves_plain_text_alone():
    text = "git push origin feature/add-linter"
    assert mask_secrets(text) == text


def test_mask_secrets_leaves_variable_references_alone():
    text = 'echo "token is $GITHUB_TOKEN"'
    assert mask_secrets(text) == text


def test_mask_secrets_is_idempotent():
    samples = [
        "export GITHUB_TOKEN=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        "curl -H 'Authorization: Bearer abcdef123456' https://api.example.dev",
        "AKIAIOSFODNN7EXAMPLE",
        "https://user:s3cr3tpass@example.com/repo.git",
        "token=abcdef123456",
    ]
    for sample in samples:
        once = mask_secrets(sample)
        assert mask_secrets(once) == once


def test_finding_snippet_and_message_never_contain_the_raw_secret():
    secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    scanner = Scanner()
    scanner.scan_source(f"export GITHUB_TOKEN={secret}\n", "<test>")
    assert len(scanner.findings) == 1
    finding = scanner.findings[0]
    assert secret not in finding.snippet
    assert secret not in finding.message
    assert "ghp_****45" in finding.snippet
    assert "ghp_****45" in finding.message


def test_json_report_never_contains_the_raw_secret():
    secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    scanner = Scanner()
    scanner.scan_source(f"curl -H 'Authorization: Bearer {secret}' https://api.example.dev\n", "<test>")
    report = ScanReport(
        mode="cmd",
        targets=["<cmd>"],
        threshold="high",
        passed=False,
        summary=scanner.summary(),
        findings=list(scanner.findings),
        failing=list(scanner.findings),
    )
    payload = json.loads(render_json(report))
    dumped = json.dumps(payload)
    assert secret not in dumped
    assert "ghp_****45" in dumped
    assert payload["findings"][0]["rule"] == "SRL006"
