"""Shell-aware line parsing: comment stripping, line continuations, segmentation and tokenizing."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass

# `# shell-risk-lint: ignore=SRL001,SRL004` or `# shell-risk-lint: ignore` (all rules on the line)
DIRECTIVE_RE = re.compile(
    r"shell-risk-lint:\s*ignore(?:\s*=\s*([A-Za-z0-9_]+(?:\s*,\s*[A-Za-z0-9_]+)*))?"
)

ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

PREFIX_KEYWORDS = frozenset(
    {
        "!",
        "{",
        "(",
        "command",
        "builtin",
        "exec",
        "nohup",
        "time",
        "then",
        "do",
        "else",
        "elif",
        "if",
        "while",
        "until",
    }
)

ESCALATION_COMMANDS = frozenset({"sudo", "doas", "pkexec"})
ESCALATION_OPTIONS_WITH_ARG = frozenset({"-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U"})


@dataclass(frozen=True)
class LogicalLine:
    """One logical shell line: continuations joined, trailing comment removed."""

    number: int
    text: str
    ignored: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Command:
    """A resolved command head inside one segment."""

    name: str
    raw: str
    args: list[str]
    token_index: int
    escalation: tuple[int, str] | None = None


def strip_comment(line: str) -> tuple[str, str]:
    """Split *line* into (code, comment).

    A `#` starts a comment only at the start of the line or right after whitespace, and only
    outside single and double quotes — so `echo "a # b"`, `curl http://x/#frag` and `${#arr[@]}`
    keep their `#`.
    """

    quote: str | None = None
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and quote != "'":
            escaped = True
            continue
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i], line[i:]
    return line, ""


def parse_directive(comment: str) -> frozenset[str]:
    """Extract the rule ids suppressed by an inline `shell-risk-lint: ignore=...` directive."""

    match = DIRECTIVE_RE.search(comment)
    if not match:
        return frozenset()
    spec = (match.group(1) or "").strip()
    if not spec or spec.lower() == "all":
        return frozenset({"*"})
    return frozenset(part.strip().upper() for part in spec.split(",") if part.strip())


def iter_logical_lines(source: str) -> list[LogicalLine]:
    """Turn raw shell source into logical lines.

    - blank lines and pure comment lines (`# ...`) are skipped;
    - a shebang line (`#!...`) is kept as code (it never triggers a rule);
    - a line ending with an unescaped backslash continues onto the next line;
    - trailing comments are removed with :func:`strip_comment`.
    """

    lines = source.splitlines()
    result: list[LogicalLine] = []
    buf: list[str] = []
    start: int | None = None
    ignored: set[str] = set()

    for idx, raw in enumerate(lines, start=1):
        if start is None:
            if raw.startswith("#!"):
                result.append(LogicalLine(number=idx, text=raw, ignored=frozenset()))
                continue
            stripped = raw.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            start = idx
            ignored = set()

        code, comment = strip_comment(raw)
        ignored |= parse_directive(comment)
        code_r = code.rstrip()
        trailing = len(code_r) - len(code_r.rstrip("\\"))
        if trailing % 2 == 1:
            buf.append(code_r[:-1].strip())
            continue
        buf.append(code_r.strip() if buf else code_r)
        text = " ".join(part for part in buf if part).strip()
        result.append(LogicalLine(number=start, text=text, ignored=frozenset(ignored)))
        buf = []
        start = None

    if start is not None:
        text = " ".join(part for part in buf if part).strip()
        result.append(LogicalLine(number=start, text=text, ignored=frozenset(ignored)))

    return result


def extract_substitutions(text: str) -> list[tuple[str, int]]:
    """Return `(inner, offset)` for every `$(...)` and backtick substitution in *text*."""

    found: list[tuple[str, int]] = []
    i = 0
    n = len(text)
    quote: str | None = None
    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if quote is None and ch == "'":
            quote = "'"
            i += 1
            continue
        if quote is None and ch == '"':
            quote = '"'
            i += 1
            continue
        if quote == '"' and ch == '"':
            quote = None
            i += 1
            continue
        if text.startswith("$(", i):
            depth = 1
            j = i + 2
            while j < n and depth:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth == 0:
                found.append((text[i + 2 : j - 1], i + 2))
                i = j
                continue
            i += 2
            continue
        if ch == "`":
            j = text.find("`", i + 1)
            if j != -1:
                found.append((text[i + 1 : j], i + 1))
                i = j + 1
                continue
        i += 1
    return found


def split_segments(text: str) -> list[tuple[str, int]]:
    """Split *text* on top-level `;`, `&&`, `||`, `|`, `&` and return `(segment, offset)`."""

    segments: list[tuple[str, int]] = []
    quote: str | None = None
    depth = 0
    start = 0
    i = 0
    n = len(text)

    def emit(end: int) -> None:
        chunk = text[start:end]
        lead = len(chunk) - len(chunk.lstrip())
        body = chunk.strip()
        if body:
            segments.append((body, start + lead))

    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if quote is None and ch == "'":
            quote = "'"
            i += 1
            continue
        if quote is None and ch == '"':
            quote = '"'
            i += 1
            continue
        if quote == '"' and ch == '"':
            quote = None
            i += 1
            continue
        if ch == "`":
            j = text.find("`", i + 1)
            i = n if j == -1 else j + 1
            continue
        if text.startswith("$(", i):
            depth += 1
            i += 2
            continue
        if ch == ")" and depth:
            depth -= 1
            i += 1
            continue
        if depth == 0 and quote is None and ch in ";|&":
            op_len = 2 if text[i : i + 2] in ("&&", "||", ";;") else 1
            emit(i)
            i += op_len
            start = i
            continue
        i += 1

    emit(n)
    return segments


def iter_segments(text: str, base_offset: int = 0, depth: int = 0) -> Iterator[tuple[str, int]]:
    """Yield every top-level segment plus the commands nested in `$(...)` / backticks."""

    for segment, offset in split_segments(text):
        yield segment, base_offset + offset
        if depth < 4:
            for inner, inner_offset in extract_substitutions(segment):
                yield from iter_segments(inner, base_offset + offset + inner_offset, depth + 1)


def tokenize(segment: str) -> list[str]:
    """Tokenize a shell segment, falling back to whitespace splitting on unbalanced quotes."""

    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def _normalize_token(tok: str) -> str:
    """Drop unbalanced leading `(` / trailing `)` left over from subshell grouping."""

    while tok.startswith("("):
        tok = tok[1:]
    while tok.endswith(")") and tok.count(")") > tok.count("("):
        tok = tok[:-1]
    return tok


def resolve_command(tokens: list[str]) -> Command | None:
    """Find the command head of *tokens*, skipping assignments, keywords, `env` and `sudo`."""

    escalation: tuple[int, str] | None = None
    i = 0
    n = len(tokens)
    while i < n:
        tok = _normalize_token(tokens[i])
        if ASSIGNMENT_RE.match(tok):
            i += 1
            continue
        if tok in PREFIX_KEYWORDS:
            i += 1
            continue
        if tok == "env":
            i += 1
            while i < n and (tokens[i].startswith("-") or ASSIGNMENT_RE.match(tokens[i])):
                i += 1
            continue
        if tok.rsplit("/", 1)[-1] in ESCALATION_COMMANDS:
            if escalation is None:
                escalation = (i, tok.rsplit("/", 1)[-1])
            i += 1
            while i < n and tokens[i].startswith("-"):
                opt = tokens[i]
                i += 1
                if opt in ESCALATION_OPTIONS_WITH_ARG and i < n:
                    i += 1
            continue
        return Command(
            name=tok.rsplit("/", 1)[-1],
            raw=tokens[i],
            args=[_normalize_token(a) for a in tokens[i + 1 :]],
            token_index=i,
            escalation=escalation,
        )
    if escalation is not None:
        return Command(name="", raw="", args=[], token_index=escalation[0], escalation=escalation)
    return None
