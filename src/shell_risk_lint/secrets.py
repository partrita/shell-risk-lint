"""Secret detection patterns and deterministic masking."""

from __future__ import annotations

import re

# Literal credential shapes: (label, compiled regex with the whole match as group 0).
TOKEN_LITERAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("API secret key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\b")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

# Environment variable / config key names that hold secrets.
SECRET_NAME_PATTERN = (
    r"(?:[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|AUTH_KEY)[A-Z0-9_]*)"
)
SECRET_NAME_RE = re.compile(rf"^{SECRET_NAME_PATTERN}$")

# `NAME=literal` assignment where NAME looks like a secret and the value is not a reference.
SECRET_ASSIGNMENT_RE = re.compile(
    rf"\b({SECRET_NAME_PATTERN})\s*=\s*(['\"]?)([A-Za-z0-9_\-./+=]{{8,}})\2"
)

# `$NAME` / `${NAME}` references to secret-looking variables.
SECRET_VAR_REF_RE = re.compile(rf"\$\{{?({SECRET_NAME_PATTERN})\}}?")

# `Authorization: Bearer <x>` / `Authorization: Basic <x>` header on a command line.
AUTH_HEADER_RE = re.compile(r"(?i)\bAuthorization:\s*['\"]?\S+")

# `Authorization: Bearer <x>` / `Bearer <x>` / `Basic <x>` credentials.
BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9_\-./+=]{6,})")

# `password=...`, `token: ...`, `api_key=...` style values.
KEYVALUE_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:token|secret|password|passwd|api[_-]?key|access[_-]?key)[A-Za-z0-9_]*)\s*([=:])\s*"
    r"(['\"]?)([A-Za-z0-9_\-./+=]{6,})\3"
)

# URL credentials: scheme://user:password@host
URL_CRED_RE = re.compile(r"\b([a-z][a-z0-9+.\-]*://[^/\s:@]+):([^/\s@]+)@")


def mask_value(value: str) -> str:
    """Mask a secret value deterministically: keep a 4-char prefix and 2-char suffix."""

    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-2:]}"


def mask_secrets(text: str) -> str:
    """Return *text* with suspected token/key values masked. Non-secret text is unchanged."""

    if not text:
        return text

    out = text
    for _label, pattern in TOKEN_LITERAL_PATTERNS:
        # The private key header carries no value — keep it readable for the user.
        if pattern.pattern.startswith("-----BEGIN"):
            continue
        out = pattern.sub(lambda m: mask_value(m.group(0)), out)

    out = SECRET_ASSIGNMENT_RE.sub(
        lambda m: f"{m.group(1)}={m.group(2)}{mask_value(m.group(3))}{m.group(2)}",
        out,
    )
    out = BEARER_RE.sub(lambda m: f"{m.group(1)} {mask_value(m.group(2))}", out)
    out = KEYVALUE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{mask_value(m.group(4))}{m.group(3)}",
        out,
    )
    out = URL_CRED_RE.sub(lambda m: f"{m.group(1)}:{mask_value(m.group(2))}@", out)
    return out
