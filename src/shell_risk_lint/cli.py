"""Command line interface for shell-risk-lint."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .engine import Scanner
from .errors import LintError
from .report import ScanReport, render_report, render_rules
from .rules import RULES_BY_ID

PROG = "shell-risk-lint"

FORMATS = ("text", "json", "markdown")
FAIL_ON = ("high", "medium", "low")

SHELL_EXTENSIONS = frozenset({".sh", ".bash", ".zsh", ".ksh", ".dash"})
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
    }
)
SHEBANG_SHELL_RE = re.compile(r"^#!.*\b(?:sh|bash|zsh|dash|ksh)\b")


def _looks_like_shell_script(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            first = handle.readline(200)
    except OSError:
        return False
    return bool(SHEBANG_SHELL_RE.match(first.decode("utf-8", errors="ignore")))


def discover_files(paths: Sequence[str]) -> tuple[list[Path], list[str]]:
    """Expand file/directory arguments into an ordered list of shell files to scan."""

    files: list[Path] = []
    labels: list[str] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            raise LintError(f"path not found: {raw}")
        if path.is_file():
            files.append(path)
            labels.append(raw)
            continue
        if not path.is_dir():
            raise LintError(f"not a file or directory: {raw}")
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
            for filename in sorted(filenames):
                candidate = Path(dirpath) / filename
                if candidate.suffix.lower() in SHELL_EXTENSIONS or _looks_like_shell_script(candidate):
                    files.append(candidate)
                    labels.append(str(candidate))
    return files, labels


def _read_text(path: Path, label: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise LintError(f"{label}: not valid UTF-8 text") from exc
    except OSError as exc:
        raise LintError(f"cannot read {label}: {exc.strerror or exc}") from exc


def _parse_ignores(values: Sequence[str]) -> frozenset[str]:
    ids: set[str] = set()
    for value in values:
        for part in value.split(","):
            rule_id = part.strip().upper()
            if not rule_id:
                continue
            if rule_id == "ALL":
                ids.update(RULES_BY_ID)
                continue
            if rule_id not in RULES_BY_ID:
                raise LintError(f"unknown rule id in --ignore: {part.strip()} (run `{PROG} rules`)")
            ids.add(rule_id)
    return frozenset(ids)


def _emit(text: str, output: str | None) -> None:
    if output:
        path = Path(output)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise LintError(f"cannot write {output}: {exc.strerror or exc}") from exc
        print(f"{PROG}: wrote {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _build_report(mode: str, targets: list[str], scanner: Scanner, threshold: str) -> ScanReport:
    failing = scanner.failing(threshold)
    return ScanReport(
        mode=mode,
        targets=targets,
        threshold=threshold,
        passed=not failing,
        summary=scanner.summary(),
        findings=list(scanner.findings),
        failing=failing,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    ignores = _parse_ignores(args.ignore)
    files, labels = discover_files(args.paths)
    scanner = Scanner(ignore_rules=ignores)
    for path, label in zip(files, labels, strict=True):
        scanner.scan_source(_read_text(path, label), label)
    report = _build_report("scan", list(args.paths), scanner, args.fail_on)
    _emit(render_report(report, args.format), args.output)
    return 0 if report.passed else 1


def _cmd_cmd(args: argparse.Namespace) -> int:
    ignores = _parse_ignores(args.ignore)
    scanner = Scanner(ignore_rules=ignores)
    scanner.scan_source(args.command, "<cmd>")
    report = _build_report("cmd", ["<cmd>"], scanner, args.fail_on)
    _emit(render_report(report, args.format), args.output)
    return 0 if report.passed else 1


def _cmd_rules(args: argparse.Namespace) -> int:
    _emit(render_rules(args.format), args.output)
    return 0


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"{PROG} {__version__}")
    return 0


def _add_output_options(parser: argparse.ArgumentParser, *, with_ignore: bool) -> None:
    parser.add_argument("--format", choices=FORMATS, default="text", help="report format (default: text)")
    parser.add_argument("--output", metavar="FILE", help="write the report to FILE instead of stdout")
    if with_ignore:
        parser.add_argument(
            "--ignore",
            action="append",
            default=[],
            metavar="RULE",
            help="ignore a rule id (repeatable, comma-separated allowed)",
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Offline linter for risky patterns in shell scripts and AI-agent command strings.",
    )
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    scan = sub.add_parser("scan", help="scan shell files or directories")
    scan.add_argument("paths", nargs="+", metavar="FILE_OR_DIR", help="shell file(s) or directories to scan")
    _add_output_options(scan, with_ignore=True)
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        default="high",
        help="lowest severity that makes the run exit 1 (default: high)",
    )
    scan.set_defaults(func=_cmd_scan)

    cmd = sub.add_parser("cmd", help="check a single command string, e.g. one an AI agent wants to run")
    cmd.add_argument("command", metavar="COMMAND", help="command string to analyze")
    _add_output_options(cmd, with_ignore=True)
    cmd.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        default="high",
        help="lowest severity that makes the run exit 1 (default: high)",
    )
    cmd.set_defaults(func=_cmd_cmd)

    rules = sub.add_parser("rules", help="list every rule with severity, description and suggestion")
    _add_output_options(rules, with_ignore=False)
    rules.set_defaults(func=_cmd_rules)

    version = sub.add_parser("version", help="print the version")
    version.set_defaults(func=_cmd_version)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except LintError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return 2
