"""Detection engine for shell-risk-lint."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .parser import Command, LogicalLine, iter_logical_lines, iter_segments, resolve_command, tokenize
from .rules import RULES_BY_ID, Rule, severity_rank
from .secrets import (
    AUTH_HEADER_RE,
    BEARER_RE,
    KEYVALUE_RE,
    SECRET_ASSIGNMENT_RE,
    SECRET_NAME_RE,
    SECRET_VAR_REF_RE,
    TOKEN_LITERAL_PATTERNS,
    URL_CRED_RE,
    mask_secrets,
    mask_value,
)

SNIPPET_LIMIT = 160

PIPE_TO_SHELL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:\S*/)?"
        r"(?:sh|bash|zsh|dash|ksh|ash|python3?|perl|ruby|node)\b"
    ),
    re.compile(
        r"\b(?:source|(?:\S*/)?(?:ba|z|da|k|a)?sh)\s+(?:-\S+\s+)*<\(\s*(?:curl|wget)\b"
    ),
    re.compile(
        r"\b(?:\S*/)?(?:ba|z|da|k|a)?sh\s+(?:-\S+\s+)*-c\s+['\"][^'\"]*\b(?:curl|wget)\b"
    ),
)

_DEVICE_REDIRECT_RE = re.compile(r">\s*(/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|loop|md|dm-)\w*)")

_CRITICAL_RM_PATHS = frozenset(
    {
        "/",
        "/etc",
        "/usr",
        "/var",
        "/boot",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/root",
        "/home",
        "/opt",
        "/srv",
        "/dev",
        "/proc",
        "/sys",
        ".",
        "..",
        "*",
    }
)
_HOME_RM_TARGETS = frozenset({"$HOME", "${HOME}", "$HOME/*", "${HOME}/*", "~", "~/*"})

_WIDE_SYMBOLIC_MODE_RE = re.compile(r"^(?:a|ugo|ugoa)?(?:\+|=)rwx$")

_GIT_OPTIONS_WITH_ARG = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix"}
)

SHELL_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})


@dataclass(frozen=True)
class Finding:
    """One reported problem."""

    file: str
    line: int
    column: int
    rule: Rule
    message: str
    snippet: str

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "rule": self.rule.id,
            "name": self.rule.name,
            "severity": self.rule.severity,
            "title": self.rule.title,
            "message": self.message,
            "snippet": self.snippet,
            "suggestion": self.rule.suggestion,
        }


@dataclass(frozen=True)
class Summary:
    """Aggregate counts for one run."""

    files_scanned: int
    findings: int
    by_severity: dict[str, int]
    suppressed: int

    def to_dict(self) -> dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "findings": self.findings,
            "by_severity": dict(self.by_severity),
            "suppressed": self.suppressed,
        }


def make_snippet(text: str) -> str:
    """Comment-free line text with suspected secrets masked and length bounded."""

    masked = mask_secrets(" ".join(text.split()))
    if len(masked) > SNIPPET_LIMIT:
        return masked[: SNIPPET_LIMIT - 3] + "..."
    return masked


def _column(seg_text: str, token: str, seg_offset: int, fallback: int = 0) -> int:
    if token:
        pos = seg_text.find(token)
        if pos >= 0:
            return seg_offset + pos + 1
    return seg_offset + fallback + 1


def _is_critical_rm_target(target: str) -> bool:
    if target in _HOME_RM_TARGETS:
        return True
    norm = target.rstrip("/") or "/"
    if norm in _HOME_RM_TARGETS or norm in _CRITICAL_RM_PATHS:
        return True
    if norm.endswith("/*"):
        root = norm[:-2].rstrip("/") or "/"
        return root in _CRITICAL_RM_PATHS
    return False


def _rm_events(args: list[str], column: int) -> list[tuple[str, int, str]]:
    recursive = False
    force = False
    targets: list[str] = []
    after_separator = False
    for arg in args:
        if after_separator:
            targets.append(arg)
            continue
        if arg == "--":
            after_separator = True
            continue
        if arg.startswith("--"):
            recursive |= arg == "--recursive"
            force |= arg == "--force"
            continue
        if arg.startswith("-") and len(arg) > 1:
            recursive |= "r" in arg[1:] or "R" in arg[1:]
            force |= "f" in arg[1:]
            continue
        targets.append(arg)

    events: list[tuple[str, int, str]] = []
    if recursive and force:
        critical = next((t for t in targets if _is_critical_rm_target(t)), None)
        if critical is not None:
            events.append(("SRL001", column, f"recursive forced rm on critical path `{critical}`"))
    variable = next((t for t in targets if "$" in t or "`" in t), None)
    if variable is not None:
        events.append(
            ("SRL002", column, f"rm target depends on a variable or substitution: {mask_secrets(variable)}")
        )
    return events


def _secret_events(text: str) -> list[tuple[str, int, str]]:
    events: list[tuple[str, int, str]] = []
    match = SECRET_ASSIGNMENT_RE.search(text)
    if match:
        events.append(
            (
                "SRL006",
                match.start() + 1,
                f"secret variable {match.group(1)} assigned a literal value: {mask_value(match.group(3))}",
            )
        )
    for label, pattern in TOKEN_LITERAL_PATTERNS:
        match = pattern.search(text)
        if not match:
            continue
        if label == "private key block":
            events.append(("SRL006", match.start() + 1, "private key material on the command line"))
        else:
            events.append(
                ("SRL006", match.start() + 1, f"{label} literal on the command line: {mask_value(match.group(0))}")
            )
    match = AUTH_HEADER_RE.search(text)
    if match:
        events.append(("SRL006", match.start() + 1, "Authorization header on the command line"))
    match = URL_CRED_RE.search(text)
    if match:
        events.append(
            ("SRL006", match.start() + 1, f"credentials embedded in URL: {match.group(1)}:{mask_value(match.group(2))}@")
        )
    match = BEARER_RE.search(text)
    if match:
        events.append(
            ("SRL006", match.start() + 1, f"{match.group(1)} credentials on the command line: {mask_value(match.group(2))}")
        )
    match = KEYVALUE_RE.search(text)
    if match:
        events.append(
            ("SRL006", match.start() + 1, f"secret value in {match.group(1)}{match.group(2)}{mask_value(match.group(4))}")
        )
    return events


def _download_events(cmd: Command, seg_text: str, seg_offset: int) -> list[tuple[str, int, str]]:
    insecure: str | None = None
    for arg in cmd.args:
        if arg in {"--insecure", "--no-check-certificate"}:
            insecure = arg
            break
        if cmd.name == "curl" and arg.startswith("-") and not arg.startswith("--") and "k" in arg[1:]:
            insecure = arg
            break
    if insecure is not None:
        return [("SRL013", _column(seg_text, insecure, seg_offset), f"TLS verification disabled with `{insecure}`")]
    plain = next((arg for arg in cmd.args if arg.lower().startswith("http://")), None)
    if plain is not None:
        return [("SRL013", _column(seg_text, plain, seg_offset), f"plaintext http:// URL: {plain[:80]}")]
    return []


def _chmod_events(cmd: Command, seg_text: str, seg_offset: int) -> list[tuple[str, int, str]]:
    recursive = any(
        arg == "--recursive" or (arg.startswith("-") and not arg.startswith("--") and "R" in arg[1:]) for arg in cmd.args
    )
    for arg in cmd.args:
        if arg.startswith("-") and arg != "-":
            continue
        if arg in {"777", "0777"} or _WIDE_SYMBOLIC_MODE_RE.match(arg):
            suffix = " (recursive)" if recursive else ""
            return [
                (
                    "SRL009",
                    _column(seg_text, arg, seg_offset),
                    f"world-writable permission mode `{arg}`{suffix}",
                )
            ]
    return []


def _find_events(cmd: Command, seg_text: str, seg_offset: int) -> list[tuple[str, int, str]]:
    args = cmd.args
    if "-delete" in args:
        token = "-delete"
    else:
        token = None
        for i, arg in enumerate(args):
            if arg in {"-exec", "-execdir", "-ok", "-okdir"} and i + 1 < len(args):
                if args[i + 1].rsplit("/", 1)[-1] == "rm":
                    token = arg
                    break
    if token is None:
        return []
    return [
        (
            "SRL010",
            _column(seg_text, token, seg_offset),
            "find deletes matching paths without confirmation",
        )
    ]


def _git_subcommand(args: list[str]) -> tuple[str | None, list[str]]:
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in _GIT_OPTIONS_WITH_ARG:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg, args[i + 1 :]
    return None, []


def _git_events(cmd: Command, seg_text: str, seg_offset: int) -> list[tuple[str, int, str]]:
    sub, rest = _git_subcommand(cmd.args)
    events: list[tuple[str, int, str]] = []
    if sub == "push":
        forced = next(
            (
                arg
                for arg in rest
                if arg == "--force"
                or (arg.startswith("-") and not arg.startswith("--") and "f" in arg[1:])
                or (arg.startswith("+") and len(arg) > 1)
            ),
            None,
        )
        if forced is not None:
            events.append(("SRL008", _column(seg_text, forced, seg_offset), f"force-push rewrites remote history (`{forced}`)"))
    elif sub == "reset" and "--hard" in rest:
        events.append(("SRL011", _column(seg_text, "--hard", seg_offset), "`git reset --hard` discards uncommitted changes"))
    elif sub == "clean":
        forced = next(
            (
                arg
                for arg in rest
                if arg == "--force" or (arg.startswith("-") and not arg.startswith("--") and "f" in arg[1:])
            ),
            None,
        )
        if forced is not None:
            events.append(("SRL011", _column(seg_text, forced, seg_offset), f"`git clean {forced}` deletes untracked files"))
    return events


def _shell_c_events(
    cmd: Command, seg_text: str, seg_offset: int, has_pipe_remote: bool
) -> list[tuple[str, int, str]]:
    args = cmd.args
    for i, arg in enumerate(args):
        short_c = arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:])
        if not short_c:
            continue
        if i + 1 >= len(args):
            return []
        script = args[i + 1]
        if "$" not in script and "`" not in script:
            return []
        if has_pipe_remote and ("curl" in script or "wget" in script):
            return []
        return [
            (
                "SRL012",
                _column(seg_text, script, seg_offset),
                f"shell -c string interpolates variables: {mask_secrets(script)[:60]}",
            )
        ]
    return []


def _command_events(
    cmd: Command, tokens: list[str], seg_text: str, seg_offset: int, has_pipe_remote: bool
) -> list[tuple[str, int, str]]:
    events: list[tuple[str, int, str]] = []

    if cmd.escalation is not None:
        index, name = cmd.escalation
        token = tokens[index] if index < len(tokens) else name
        events.append(("SRL005", _column(seg_text, token, seg_offset), f"privilege escalation via `{name}`"))

    if not cmd.name:
        return events

    column = _column(seg_text, cmd.raw, seg_offset)

    if cmd.name in {"su", "login"} and any(arg == "-c" or arg == "-" for arg in cmd.args):
        events.append(("SRL005", column, "privilege escalation via `su`"))

    if cmd.name == "rm":
        events.extend(_rm_events(cmd.args, column))
    elif cmd.name == "eval":
        events.append(("SRL004", column, "`eval` re-parses a dynamic string as shell code"))
    elif cmd.name in {"curl", "wget"}:
        events.extend(_download_events(cmd, seg_text, seg_offset))
    elif cmd.name == "dd":
        target = next((arg[3:] for arg in cmd.args if arg.startswith("of=")), None)
        if target and target.startswith("/dev/") and target != "/dev/null":
            events.append(("SRL007", column, f"dd writes directly to block device {target}"))
    elif cmd.name.startswith("mkfs") or cmd.name in {"mke2fs", "wipefs"}:
        events.append(("SRL007", column, f"`{cmd.name}` destroys a filesystem or its signatures"))
    elif cmd.name == "git":
        events.extend(_git_events(cmd, seg_text, seg_offset))
    elif cmd.name == "chmod":
        events.extend(_chmod_events(cmd, seg_text, seg_offset))
    elif cmd.name == "find":
        events.extend(_find_events(cmd, seg_text, seg_offset))
    elif cmd.name in {"echo", "printf"}:
        match = SECRET_VAR_REF_RE.search(" ".join(cmd.args))
        if match:
            events.append(
                ("SRL006", _column(seg_text, match.group(0), seg_offset), f"prints secret environment variable `{match.group(0)}`")
            )
    elif cmd.name == "printenv":
        hit = next((arg for arg in cmd.args if SECRET_NAME_RE.match(arg)), None)
        if hit is not None:
            events.append(("SRL006", _column(seg_text, hit, seg_offset), f"prints secret environment variable {hit}"))

    if cmd.name in SHELL_INTERPRETERS:
        events.extend(_shell_c_events(cmd, seg_text, seg_offset, has_pipe_remote))

    return events


def analyze_line(line: LogicalLine) -> list[tuple[str, int, str]]:
    """Return `(rule_id, column, message)` events for one logical line."""

    text = line.text
    if not text:
        return []
    events: list[tuple[str, int, str]] = []

    for pattern in PIPE_TO_SHELL_PATTERNS:
        match = pattern.search(text)
        if match:
            events.append(
                (
                    "SRL003",
                    match.start() + 1,
                    f"remote script executed by a shell/interpreter: `{make_snippet(match.group(0))}`",
                )
            )
            break

    events.extend(_secret_events(text))

    match = _DEVICE_REDIRECT_RE.search(text)
    if match:
        events.append(("SRL007", match.start() + 1, f"output redirected to block device {match.group(1)}"))

    has_pipe_remote = any(event[0] == "SRL003" for event in events)

    for seg_text, seg_offset in iter_segments(text):
        tokens = tokenize(seg_text)
        if not tokens:
            continue
        cmd = resolve_command(tokens)
        if cmd is None:
            continue
        events.extend(_command_events(cmd, tokens, seg_text, seg_offset, has_pipe_remote))

    return events


class Scanner:
    """Accumulates findings across one or more sources."""

    def __init__(self, ignore_rules: frozenset[str] = frozenset()) -> None:
        self.ignore_rules = ignore_rules
        self.findings: list[Finding] = []
        self.suppressed = 0
        self.files_scanned = 0

    def scan_source(self, source: str, label: str) -> list[Finding]:
        self.files_scanned += 1
        added: list[Finding] = []
        for line in iter_logical_lines(source):
            events = analyze_line(line)
            if not events:
                continue
            snippet = make_snippet(line.text)
            emitted: set[str] = set()
            for rule_id, column, message in events:
                rule = RULES_BY_ID.get(rule_id)
                if rule is None or rule_id in self.ignore_rules or rule_id in emitted:
                    continue
                emitted.add(rule_id)
                if "*" in line.ignored or rule_id in line.ignored:
                    self.suppressed += 1
                    continue
                added.append(
                    Finding(
                        file=label,
                        line=line.number,
                        column=column,
                        rule=rule,
                        message=message,
                        snippet=snippet,
                    )
                )
        added.sort(key=lambda finding: (finding.line, finding.column, finding.rule.id))
        self.findings.extend(added)
        return added

    def failing(self, threshold: str) -> list[Finding]:
        rank = severity_rank(threshold)
        return [finding for finding in self.findings if severity_rank(finding.rule.severity) >= rank]

    def summary(self) -> Summary:
        by_severity = {"high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            by_severity[finding.rule.severity] += 1
        return Summary(
            files_scanned=self.files_scanned,
            findings=len(self.findings),
            by_severity=by_severity,
            suppressed=self.suppressed,
        )
