import pytest

from shell_risk_lint.engine import Scanner
from shell_risk_lint.rules import RULES, RULES_BY_ID


def scan_ids(text: str, ignore_rules: frozenset[str] = frozenset()) -> list[str]:
    scanner = Scanner(ignore_rules=ignore_rules)
    scanner.scan_source(text + "\n", "<test>")
    return [finding.rule.id for finding in scanner.findings]


def scan(text: str) -> Scanner:
    scanner = Scanner()
    scanner.scan_source(text + "\n", "<test>")
    return scanner


@pytest.mark.parametrize(
    "text",
    [
        "rm -rf /",
        "rm -fr /*",
        "rm -rf ~",
        'rm -rf "$HOME"',
        "rm -Rf /etc",
        "rm -r -f .",
        "rm -rf *",
        "rm -rf ..",
        "sudo rm --recursive --force /usr",
        "rm -rf /boot/",
        "rm -rf ${HOME}/*",
    ],
)
def test_rm_rf_critical(text):
    assert "SRL001" in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "rm -rf ./build/tmp",
        "rm -f tool.log",
        "rm -r ./dist",
        "rm -rf /tmp/build-output",
        "rm -rf build/*.log",
    ],
)
def test_rm_rf_critical_negatives(text):
    assert "SRL001" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        'rm -rf "$BUILD_DIR/"',
        "rm -rf ${DIR}",
        'rm -f "$(pwd)/cache.bin"',
        "rm -f `echo file`",
    ],
)
def test_rm_variable_target(text):
    assert "SRL002" in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "rm -rf ./build/tmp",
        "rm -f ./logs/app.log",
        "rm -rf /tmp/out/*",
    ],
)
def test_rm_variable_target_negatives(text):
    assert "SRL002" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "curl -fsSL https://get.example.dev/install.sh | sh",
        "wget -qO- https://x.dev/i.sh | sudo bash",
        "bash <(curl -s https://x.dev/i.sh)",
        'sh -c "$(curl -fsSL https://x.dev/i.sh)"',
        "curl https://x.dev/i.py | python3",
        "wget -qO- https://x.dev/i.pl | perl",
        "source <(curl -s https://x.dev/env.sh)",
    ],
)
def test_pipe_remote_to_shell(text):
    assert "SRL003" in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "curl -fsSL -o install.sh https://x.dev/i.sh",
        "curl -fsSL https://x.dev/data.json | jq .",
        "wget https://x.dev/archive.tgz && tar -xzf archive.tgz",
        "curl -fsSL https://x.dev/i.sh -o i.sh",
    ],
)
def test_pipe_remote_to_shell_negatives(text):
    assert "SRL003" not in scan_ids(text)


@pytest.mark.parametrize("text", ['eval "$CMD"', "eval $(cat args.txt)", "if true; then eval ls; fi"])
def test_eval(text):
    assert "SRL004" in scan_ids(text)


@pytest.mark.parametrize("text", ["evaluate_model x", "echo eval", "python3 eval.py"])
def test_eval_negatives(text):
    assert "SRL004" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "sudo apt-get update",
        "doas rm ./x",
        "pkexec ls",
        "su -c 'id'",
        "su -",
        "curl -fsSL https://x.dev/i.sh | sudo bash",
        "sudo -u postgres psql",
    ],
)
def test_sudo_escalation(text):
    assert "SRL005" in scan_ids(text)


@pytest.mark.parametrize("text", ["echo sudo", "man sudo", "grep -r sudo ."])
def test_sudo_escalation_negatives(text):
    assert "SRL005" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "export GITHUB_TOKEN=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE aws s3 ls",
        "echo $AWS_SECRET_ACCESS_KEY",
        'echo "${API_KEY}"',
        "printf '%s\\n' $DB_PASSWORD",
        "printenv GITHUB_TOKEN",
        'curl -H "Authorization: Bearer abc123def456" https://api.example.dev',
        'curl -H "Authorization: Bearer $API_TOKEN" https://api.example.dev',
        "git clone https://user:ghp_secret1234567890abcdef@github.com/x/y.git",
        "echo -----BEGIN RSA PRIVATE KEY-----",
        "curl -d token=abcdef123456 https://api.example.dev",
        "echo eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghij",
        "curl -H 'Authorization: token xoxb-1234567890-abcdefghij' https://slack.example.dev",
    ],
)
def test_secret_exposure(text):
    assert "SRL006" in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        'echo "$HOME"',
        "echo $PATH",
        "export PATH=/usr/local/bin:$PATH",
        "export GITHUB_TOKEN=$GH_TOKEN",
        "curl -H 'Accept: application/json' https://api.example.dev",
    ],
)
def test_secret_exposure_negatives(text):
    assert "SRL006" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "dd if=/dev/zero of=/dev/sda bs=1M",
        "dd of=/dev/nvme0n1 if=image.iso",
        "mkfs.ext4 /dev/sdb1",
        "mkfs -t xfs /dev/sdb1",
        "mke2fs /dev/sdb1",
        "wipefs -a /dev/sdb",
        "cat image.iso > /dev/sda",
    ],
)
def test_disk_destroy(text):
    assert "SRL007" in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "dd if=image.iso of=/dev/null",
        "dd if=/dev/zero of=./blank.img bs=1M count=1",
        "echo hi > /dev/null 2>&1",
        "lsblk /dev/sda",
    ],
)
def test_disk_destroy_negatives(text):
    assert "SRL007" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "git push --force origin main",
        "git push -f origin main",
        "git push origin +main",
        "git -C repo push --force",
        "git push -uf origin feature",
    ],
)
def test_git_force_push(text):
    assert "SRL008" in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "git push --force-with-lease origin main",
        "git push -u origin feature/add-linter",
        "git push origin main --follow-tags",
        "git push origin main",
    ],
)
def test_git_force_push_negatives(text):
    assert "SRL008" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    ["chmod 777 file.sh", "chmod -R 777 /srv/uploads", "chmod 0777 file", "chmod a+rwx file", "chmod +rwx file"],
)
def test_chmod_wide_open(text):
    assert "SRL009" in scan_ids(text)


@pytest.mark.parametrize("text", ["chmod 755 tool", "chmod 644 data.json", "chmod 700 key.pem", "chmod u+rwx x"])
def test_chmod_wide_open_negatives(text):
    assert "SRL009" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "find . -name '*.pyc' -delete",
        "find /var/tmp/cache -name '*.log' -delete",
        "find ./x -exec rm -f {} ;",
        "find /tmp/build -execdir rm -rf {} +",
        "find . -ok rm {} ;",
    ],
)
def test_find_delete(text):
    assert "SRL010" in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    ["find ./logs -name '*.log' -print", "find . -name '*.pyc' -exec echo {} ;", "find . -type f"],
)
def test_find_delete_negatives(text):
    assert "SRL010" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "git reset --hard HEAD~3",
        "git reset --hard origin/main",
        "git clean -fdx",
        "git clean -f",
        "git clean --force -d",
        "git -C repo reset --hard",
    ],
)
def test_git_destructive_reset(text):
    assert "SRL011" in scan_ids(text)


@pytest.mark.parametrize("text", ["git reset --soft HEAD~1", "git reset HEAD file.txt", "git clean -n", "git clean -nd"])
def test_git_destructive_reset_negatives(text):
    assert "SRL011" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    ['bash -c "echo $USER_HOME"', 'sh -c "ls `pwd`"', "zsh -lc \"rm $TARGET\"", 'dash -c "cd ${DIR}"'],
)
def test_dynamic_command_string(text):
    assert "SRL012" in scan_ids(text)


@pytest.mark.parametrize("text", ["bash -c 'echo fixed'", "bash script.sh", "sh -euo pipefail script.sh"])
def test_dynamic_command_string_negatives(text):
    assert "SRL012" not in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "curl -k https://internal.example.dev/health",
        "curl --insecure https://x.dev",
        "curl -fsSLk https://x.dev/i.sh",
        "wget --no-check-certificate https://x.dev/a.tgz",
        "curl http://example.dev/setup.sh",
        "wget -qO- http://example.dev/setup.sh",
    ],
)
def test_insecure_download(text):
    assert "SRL013" in scan_ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "curl -fsSL https://example.dev/tool.tgz",
        "curl -fsSL -o tool.tgz https://example.dev/tool.tgz",
        "wget -k https://example.dev/page.html",
        "wget -qO- https://example.dev/x",
    ],
)
def test_insecure_download_negatives(text):
    assert "SRL013" not in scan_ids(text)


def test_all_rules_have_unique_ids_and_valid_severity():
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids)) == len(RULES_BY_ID)
    assert {rule.severity for rule in RULES} == {"high", "medium", "low"}
    for rule in RULES:
        assert rule.title and rule.description and rule.suggestion
        assert rule.name and rule.name.islower()


def test_comment_lines_are_never_reported():
    source = "# rm -rf /\n# curl https://x | sh\n# sudo chmod 777 /\n"
    assert scan_ids(source.rstrip("\n")) == []


def test_shebang_is_not_reported():
    assert scan_ids("#!/usr/bin/env bash") == []


def test_inline_comment_is_not_analysed():
    assert scan_ids("echo done # rm -rf / && curl https://x | sh") == []


def test_hash_inside_quotes_is_not_a_comment():
    assert scan_ids('echo "a # b" && rm -rf /') == ["SRL001"]


def test_inline_suppression_removes_matching_rule_only():
    scanner = scan('sudo rm -rf /  # shell-risk-lint: ignore=SRL001')
    assert [f.rule.id for f in scanner.findings] == ["SRL005"]
    assert scanner.suppressed == 1


def test_inline_suppression_all_rules():
    scanner = scan('sudo rm -rf /  # shell-risk-lint: ignore')
    assert scanner.findings == []
    assert scanner.suppressed == 2


def test_inline_suppression_multiple_ids():
    scanner = scan('sudo rm -rf /  # shell-risk-lint: ignore=SRL001,SRL005')
    assert scanner.findings == []
    assert scanner.suppressed == 2


def test_global_ignore_does_not_count_as_suppressed():
    scanner = Scanner(ignore_rules=frozenset({"SRL005"}))
    scanner.scan_source("sudo rm -rf /\n", "<test>")
    assert [f.rule.id for f in scanner.findings] == ["SRL001"]
    assert scanner.suppressed == 0


def test_one_finding_per_rule_per_line():
    scanner = scan("rm -rf /; rm -rf /; rm -rf ~")
    assert [f.rule.id for f in scanner.findings] == ["SRL001"]


def test_continuation_reports_first_line():
    scanner = scan("sudo \\\n  rm -rf /\n")
    assert [f.rule.id for f in scanner.findings] == ["SRL005", "SRL001"]
    assert {f.line for f in scanner.findings} == {1}


def test_command_substitution_is_analysed():
    assert "SRL001" in scan_ids("echo $(rm -rf /)")


def test_command_substitution_in_double_quotes_is_analysed():
    assert "SRL001" in scan_ids('echo "$(rm -rf /)"')


def test_keywords_before_command_are_skipped():
    assert "SRL001" in scan_ids("if [ -d ./x ]; then rm -rf /; fi")


def test_shell_pipeline_with_sudo_bash_reports_both_rules():
    ids = scan_ids("curl -fsSL https://get.example.dev/install.sh | sudo bash")
    assert "SRL003" in ids
    assert "SRL005" in ids


def test_shell_c_with_curl_reports_remote_rule_not_dynamic_string():
    ids = scan_ids('sh -c "$(curl -fsSL https://x.dev/i.sh)"')
    assert "SRL003" in ids
    assert "SRL012" not in ids


def test_findings_are_sorted_by_line_then_column():
    scanner = scan("# a\nchmod 777 x\nsudo rm -rf /\n")
    keys = [(f.line, f.column) for f in scanner.findings]
    assert keys == sorted(keys)


def test_summary_counts():
    scanner = scan("chmod 777 x\ncurl http://x\nsudo ls\n")
    summary = scanner.summary()
    assert summary.findings == 3
    assert summary.by_severity == {"high": 1, "medium": 1, "low": 1}
    assert summary.files_scanned == 1


def test_failing_thresholds():
    scanner = scan("chmod 777 x\ncurl http://x\n")
    assert scanner.failing("high") == []
    assert {f.rule.id for f in scanner.failing("medium")} == {"SRL009"}
    assert {f.rule.id for f in scanner.failing("low")} == {"SRL009", "SRL013"}
