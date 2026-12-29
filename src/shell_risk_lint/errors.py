"""Error types for shell-risk-lint."""

from __future__ import annotations


class LintError(Exception):
    """Fatal, user-facing error. The CLI reports it and exits with code 2."""
