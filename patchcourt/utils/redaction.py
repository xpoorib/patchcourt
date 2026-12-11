"""Secret redaction.

Every outbound channel (terminal, JSON, Markdown, GitHub comments, AI
prompts) passes through :func:`redact_text` so credential material can
never be echoed.  Patterns intentionally err on the side of
over-redaction: a false positive costs a line of readability, a false
negative leaks a production key.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MASK = "[REDACTED]"
_FULL_MASK_KINDS = frozenset({"private_key", "jwt"})
_KEEP_PREFIX_KINDS = frozenset(
    {
        "aws_access_key",
        "aws_secret_key",
        "openai_key",
        "anthropic_key",
        "github_token",
        "slack_token",
        "stripe_key",
        "generic_api_key",
    }
)


@dataclass(frozen=True)
class SecretPattern:
    name: str
    kind: str
    regex: re.Pattern[str]
    label: str


def _p(name: str, kind: str, pattern: str, label: str, flags: int = 0) -> SecretPattern:
    return SecretPattern(name=name, kind=kind, regex=re.compile(pattern, flags), label=label)


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    _p(
        "private_key",
        "private_key",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
        r".*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
        "private key block",
        re.DOTALL,
    ),
    # Line-oriented marker: the scanner sees one line at a time, and a BEGIN
    # marker on its own is already conclusive evidence of a committed key.
    _p(
        "private_key_marker",
        "private_key",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
        "private key header",
    ),
    _p("aws_access_key", "aws_access_key", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b", "AWS access key id"),
    _p(
        "aws_secret_key",
        "aws_secret_key",
        r"(?i)aws_?(?:secret_?access_?key|secret)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        "AWS secret access key",
    ),
    _p("github_pat", "github_token", r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b", "GitHub fine-grained PAT"),
    _p("github_token", "github_token", r"\bgh[pousr]_[A-Za-z0-9]{30,255}\b", "GitHub token"),
    _p("openai_key", "openai_key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b", "OpenAI-style API key"),
    _p("anthropic_key", "anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b", "Anthropic API key"),
    _p("slack_token", "slack_token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}\b", "Slack token"),
    _p("stripe_key", "stripe_key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{16,}", "Stripe secret key"),
    _p("google_api_key", "google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API key"),
    _p("jwt", "jwt", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", "JSON Web Token"),
    _p(
        "connection_string",
        "connection_string",
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql)://"
        r"[^\s:@/]+:[^\s:@/]+@[^\s\"']+",
        "database connection string with credentials",
    ),
    _p(
        "generic_api_key",
        "generic_api_key",
        r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
        r"private[_-]?token|passwd|password)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{12,})['\"]?",
        "hardcoded credential assignment",
    ),
    _p(
        "npm_token",
        "generic_api_key",
        r"\bnpm_[A-Za-z0-9]{36}\b",
        "npm publish token",
    ),
    _p(
        "sendgrid_key",
        "generic_api_key",
        r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
        "SendGrid API key",
    ),
)

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def redact(text: str, *, mask: str = MASK) -> str:
    """Return ``text`` with every recognised secret replaced by a mask.

    A short, non-reversible prefix (first four characters) is preserved for
    high-entropy token kinds so humans can correlate logs without the value
    being usable.
    """
    if not text:
        return text
    cleaned = _ANSI.sub("", text) if "\x1b" in text else text
    out = cleaned
    for pattern in SECRET_PATTERNS:

        def _replace(match: re.Match[str], p: SecretPattern = pattern) -> str:
            value = match.group(0)
            if p.kind in _FULL_MASK_KINDS:
                return mask
            if p.kind in _KEEP_PREFIX_KINDS:
                key = match.group(1) if match.lastindex else value
                prefix = key[:4]
                return value.replace(key, f"{prefix}{mask}")
            return mask

        out = pattern.regex.sub(_replace, out)
    return out


def contains_secret(text: str) -> bool:
    return any(p.regex.search(text) for p in SECRET_PATTERNS)


def find_secrets(text: str) -> list[tuple[str, str, int]]:
    """Return ``(kind, label, line_number)`` for each match, never the value.

    Line numbers are 1-based inside ``text``; identical (kind, line) pairs are
    deduplicated so a single token is reported once.
    """
    hits: list[tuple[str, str, int]] = []
    seen: set[tuple[int, str]] = set()
    for pattern in SECRET_PATTERNS:
        for match in pattern.regex.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            key = (line_no, pattern.kind)
            if key in seen:
                continue
            seen.add(key)
            hits.append((pattern.kind, pattern.label, line_no))
    return hits


def redact_secret_kinds(kinds: list[str]) -> list[str]:
    """Stable, leak-free labels for report metadata."""
    return sorted(set(kinds))
