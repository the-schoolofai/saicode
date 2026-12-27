"""Hide likely secrets in text that goes to the session log.

Works on names ("API_KEY=...", "--token ...") and on well-known key formats. A secret
that looks like any other word cannot be recognized.
"""

from __future__ import annotations

import re
from typing import Any

HIDDEN = "<hidden>"

# Repeats are bounded so that a very long command cannot slow the log down.
_NAME = (
    r"(?:api[_-]?key|access[_-]?key|private[_-]?key|token|secret|passw(?:or)?d|passphrase"
    r"|credential|[_-]pass|[_-]pwd)[\w.-]{0,40}"
)
_VALUE = r"""(?:"[^"]*"|'[^']*'|[^\s"'&;|]+)"""

_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----.*?(?:-----END [^-]*-----|\Z)", re.S),
        HIDDEN,
    ),
    (re.compile(r"(?i)(authorization[\"']?\s{0,9}[:=]\s{0,9})[^\"'\n]+"), rf"\g<1>{HIDDEN}"),
    (re.compile(r"(?i)\b(bearer\s{1,9})[\w.~+/=-]{8,}"), rf"\g<1>{HIDDEN}"),
    # API_KEY=x, "password": "x", --token=x
    (re.compile(rf"(?i)({_NAME}[\"']?\s{{0,9}}[=:]\s{{0,9}}){_VALUE}"), rf"\g<1>{HIDDEN}"),
    # --token x
    (
        re.compile(rf"(?i)((?:^|\s)-[\w.-]{{0,40}}?{_NAME}\s{{1,9}})(?!-){_VALUE}"),
        rf"\g<1>{HIDDEN}",
    ),
    # https://user:password@host, https://token@host
    (re.compile(r"(://[^\s/:@]{0,200}:)[^\s/@]+@"), rf"\g<1>{HIDDEN}@"),
    (re.compile(r"(://)[^\s/:@]{16,}@"), rf"\g<1>{HIDDEN}@"),
    # curl -u user:password
    (
        re.compile(r"(\s(?:-u\s{0,9}|--user[ =])[\"']?[^\s:\"']{1,200}:)[^\s\"']+"),
        rf"\g<1>{HIDDEN}",
    ),
    (
        re.compile(
            r"\b(?:sk-[\w-]{16,}|gh[pousr]_\w{16,}|github_pat_\w{16,}|glpat-[\w-]{16,}"
            r"|xox[abeprs]-[\w-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[\w-]{30,}"
            r"|(?:npm|hf|pypi|gsk)[_-]\w{20,}|(?:xai|nvapi)-[\w-]{20,}|eyJ[\w-]{10,}\.[\w-]+(?:\.[\w-]*)?)"
        ),
        HIDDEN,
    ),
]


def redact(value: Any) -> Any:
    """The same value with likely secrets replaced in every string inside it."""
    if isinstance(value, str):
        for pattern, replacement in _RULES:
            value = pattern.sub(replacement, value)
        return value
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value
