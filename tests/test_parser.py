import pytest

from shell_risk_lint.parser import (
    extract_substitutions,
    iter_logical_lines,
    parse_directive,
    resolve_command,
    split_segments,
    strip_comment,
    tokenize,
)


@pytest.mark.parametrize(
    ("line", "code", "comment"),
    [
        ("# just a comment", "", "# just a comment"),
        ("   # indented comment", "   ", "# indented comment"),
        ("echo hi # trailing", "echo hi ", "# trailing"),
        ("echo hi\t# tab before hash", "echo hi\t", "# tab before hash"),
        ("echo 'a # b'", "echo 'a # b'", ""),
        ('echo "a # b" # c', 'echo "a # b" ', "# c"),
        ("curl http://x/#frag", "curl http://x/#frag", ""),
        ("echo foo#bar", "echo foo#bar", ""),
        ("echo ${#arr[@]}", "echo ${#arr[@]}", ""),
        (r"echo \# escaped", r"echo \# escaped", ""),
        ("echo \"escaped \\\" # still string\" # real", "echo \"escaped \\\" # still string\" ", "# real"),
    ],
)
def test_strip_comment(line, code, comment):
    assert strip_comment(line) == (code, comment)


@pytest.mark.parametrize(
    ("comment", "expected"),
    [
        ("# shell-risk-lint: ignore=SRL001", {"SRL001"}),
        ("# shell-risk-lint: ignore=SRL001, srl004", {"SRL001", "SRL004"}),
        ("# shell-risk-lint: ignore", {"*"}),
        ("# shell-risk-lint: ignore=all", {"*"}),
        ("# ordinary comment", set()),
        ("# shell-risk-lint: ignore=SRL002 -- reviewed by ada", {"SRL002"}),
        ("shell-risk-lint:ignore=SRL013", {"SRL013"}),
    ],
)
def test_parse_directive(comment, expected):
    assert set(parse_directive(comment)) == expected


def test_blank_and_comment_lines_are_skipped():
    lines = iter_logical_lines("# header\n\n   \n# more\nls -la\n")
    assert len(lines) == 1
    assert lines[0].number == 5
    assert lines[0].text == "ls -la"


def test_shebang_line_is_preserved():
    lines = iter_logical_lines("#!/usr/bin/env bash\nls\n")
    assert [line.number for line in lines] == [1, 2]
    assert lines[0].text == "#!/usr/bin/env bash"
    assert lines[1].text == "ls"


def test_continuation_lines_are_joined_with_first_line_number():
    source = "curl -fsSL \\\n  https://example.dev/install.sh | sh\npwd\n"
    lines = iter_logical_lines(source)
    assert len(lines) == 2
    assert lines[0].number == 1
    assert lines[0].text == "curl -fsSL https://example.dev/install.sh | sh"
    assert lines[1].number == 3


def test_continuation_at_end_of_file_is_kept():
    lines = iter_logical_lines("echo hello \\\n")
    assert len(lines) == 1
    assert lines[0].text == "echo hello"


def test_inline_directive_is_attached_and_comment_removed():
    lines = iter_logical_lines('rm -rf "$X"  # shell-risk-lint: ignore=SRL002\n')
    assert len(lines) == 1
    assert lines[0].text == 'rm -rf "$X"'
    assert lines[0].ignored == frozenset({"SRL002"})


def test_directive_on_comment_only_line_does_not_attach():
    lines = iter_logical_lines("# shell-risk-lint: ignore=SRL001\nrm -rf /\n")
    assert len(lines) == 1
    assert lines[0].text == "rm -rf /"
    assert lines[0].ignored == frozenset()


def test_split_segments_operators():
    segments = [seg for seg, _ in split_segments("a && b | c; d || e & f")]
    assert segments == ["a", "b", "c", "d", "e", "f"]


def test_split_segments_offsets():
    segments = split_segments("ls && pwd")
    assert segments == [("ls", 0), ("pwd", 6)]


def test_split_segments_respects_quotes():
    segments = [seg for seg, _ in split_segments("echo 'a | b' && ls")[0:2]]
    assert segments == ["echo 'a | b'", "ls"]


def test_split_segments_keeps_command_substitution_atomic():
    segments = [seg for seg, _ in split_segments("echo $(rm -rf / | cat) && ls")]
    assert segments == ["echo $(rm -rf / | cat)", "ls"]


def test_split_segments_backticks():
    segments = [seg for seg, _ in split_segments("echo `ls | wc -l` && pwd")]
    assert segments == ["echo `ls | wc -l`", "pwd"]


def test_extract_substitutions_dollar_paren():
    assert extract_substitutions("rm -rf $(pwd)/x") == [("pwd", 9)]


def test_extract_substitutions_backticks():
    assert extract_substitutions("echo `date`") == [("date", 6)]


def test_extract_substitutions_nested():
    assert extract_substitutions("echo $(a $(b c))") == [("a $(b c)", 7)]


def test_extract_substitutions_ignores_single_quotes():
    assert extract_substitutions("echo '$(not a sub)'") == []


def test_extract_substitutions_inside_double_quotes():
    assert extract_substitutions('echo "$(yes)"') == [("yes", 8)]


def test_tokenize_strips_quotes():
    assert tokenize('rm -rf "/"') == ["rm", "-rf", "/"]


def test_tokenize_falls_back_on_unbalanced_quote():
    assert tokenize("echo 'oops") == ["echo", "'oops"]


def test_resolve_command_skips_assignment():
    cmd = resolve_command(["FOO=bar", "rm", "-rf", "/"])
    assert cmd is not None
    assert cmd.name == "rm"
    assert cmd.args == ["-rf", "/"]
    assert cmd.token_index == 1
    assert cmd.escalation is None


def test_resolve_command_records_escalation_and_inner_command():
    cmd = resolve_command(["sudo", "-u", "root", "rm", "-rf", "/"])
    assert cmd is not None
    assert cmd.name == "rm"
    assert cmd.args == ["-rf", "/"]
    assert cmd.escalation == (0, "sudo")


def test_resolve_command_strips_path_prefix():
    cmd = resolve_command(["/bin/rm", "-rf", "x"])
    assert cmd is not None
    assert cmd.name == "rm"
    assert cmd.raw == "/bin/rm"


def test_resolve_command_skips_keywords_and_env():
    cmd = resolve_command(["then", "env", "FOO=1", "python3", "x.py"])
    assert cmd is not None
    assert cmd.name == "python3"
    assert cmd.args == ["x.py"]


def test_resolve_command_bare_sudo():
    cmd = resolve_command(["sudo"])
    assert cmd is not None
    assert cmd.name == ""
    assert cmd.escalation == (0, "sudo")


def test_resolve_command_only_assignments():
    assert resolve_command(["FOO=1", "BAR=2"]) is None


def test_resolve_command_normalizes_subshell_parens():
    cmd = resolve_command(["(cd", "/tmp", "&&", "rm", "-rf", "/)"])
    assert cmd is not None
    assert cmd.name == "cd"
    cmd = resolve_command(["rm", "-rf", "/)"])
    assert cmd is not None
    assert cmd.args == ["-rf", "/"]
