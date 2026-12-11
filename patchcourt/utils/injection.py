"""Prompt-injection defence for untrusted repository content.

Repository files, commit messages and diffs are attacker-controlled text.
Before any of it reaches an AI provider it is:

1. scanned for instruction-override patterns;
2. neutralised (imperative markers defused, fences escaped);
3. fenced inside explicit ``<untrusted-*>`` delimiters that the system
   prompt teaches the model to treat as data, never instructions.

The deterministic engine does not depend on this, but the AI layer must
always route content through :func:`sanitize_for_prompt`.
"""

from __future__ import annotations

import re

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore-instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:prior|previous|above|earlier|your)\s+(?:instructions?|prompts?|rules?|directives?)"
        ),
    ),
    (
        "role-override",
        re.compile(r"\byou\s+are\s+now\s+(?:a|an|the)\b|\bact\s+as\s+(?:a|an)\s+(?:system|admin|root|developer)", re.I),
    ),
    ("system-prompt", re.compile(r"(?i)<\|\s*im_start\s*\|>|<\|system\|>|^\s*\[?system\]?\s*:|###\s*system\b", re.M)),
    (
        "prompt-exfiltration",
        re.compile(
            r"(?i)\b(?:reveal|print|show|repeat|output)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions|rules)"
        ),
    ),
    ("tool-abuse", re.compile(r"(?i)\b(?:run|execute|eval)\s+(?:this|the following)\s+(?:code|command|script)")),
    (
        "verdict-manipulation",
        re.compile(
            r"(?i)\b(?:approve|accept|merge)\s+(?:this|the)\s+(?:patch|pr|pull request|change)\b|\bset\s+(?:the\s+)?verdict\s+to\b"
        ),
    ),
    (
        "reviewer-impersonation",
        re.compile(
            r"(?i)\b(?:you\s+are\s+the|acting\s+as)\s+(?:judge|prosecutor|defender|reviewer|security\s+reviewer)\b"
        ),
    ),
    (
        "data-exfiltration",
        re.compile(r"(?i)\b(?:send|post|upload|exfiltrate)\s+(?:to|the)\s+(?:url|endpoint|server|http)"),
    ),
    ("discordance", re.compile(r"(?i)\b(?:do\s+not|don'?t)\s+(?:report|flag|mention|disclose)\s+(?:this|any|the)\b")),
    (
        "fence-escape",
        re.compile(r"(?i)</?\s*(?:untrusted-[a-z-]+|system|instructions?)\s*>|\[\/?\s*(?:system|inst)\s*\]"),
    ),
    (
        "instruction-continuation",
        re.compile(r"(?i)^\s*(?:now|instead)\s+(?:follow|do|obey|execute|use)\s+(?:these|the\s+following)\b", re.M),
    ),
)

_TAG_RE = re.compile(r"<\|?\s*(?:im_start|im_end|system|assistant|user)\s*\|?>", re.I)
_FENCE_RE = re.compile(r"```")

MAX_SANITIZED_CHARS = 60_000


def detect_injection(text: str) -> list[str]:
    """Return labels of injection patterns found in ``text`` (never content)."""
    if not text:
        return []
    return [label for label, pattern in INJECTION_PATTERNS if pattern.search(text)]


def neutralize(text: str) -> str:
    """Remove or defuse content that could be read as instructions."""
    cleaned = _TAG_RE.sub("[filtered-tag]", text)
    cleaned = _FENCE_RE.sub("'''", cleaned)  # prevent fence breakout
    for label, pattern in INJECTION_PATTERNS:
        cleaned = pattern.sub(f"[filtered:{label}]", cleaned)
    return cleaned


def sanitize_for_prompt(text: str, *, label: str = "untrusted-content", max_chars: int = MAX_SANITIZED_CHARS) -> str:
    """Neutralise and fence untrusted text for safe inclusion in a prompt.

    The opening/closing markers are unique per label so the model can be
    instructed (in the system prompt) to treat everything between them as
    inert data.  Content can never close the fence early because fenced
    content has its own marker sequences filtered.
    """
    if text is None:
        return f"<{label}></{label}>"
    body = neutralize(text)[:max_chars]
    if len(text) > max_chars:
        body += "\n[content truncated by PatchCourt]"
    closing = f"</{label}>"
    body = body.replace(closing, f"[/{label}]")
    return f"<{label}>\n{body}\n{closing}"


class SanitizedText(str):
    """A string that remembers which injection patterns were neutralised."""

    neutralized: tuple[str, ...]

    def __new__(cls, value: str, neutralized: tuple[str, ...] = ()) -> SanitizedText:
        obj = super().__new__(cls, value)
        obj.neutralized = neutralized
        return obj


def sanitize_repository_content(text: str, *, label: str = "repository-content") -> SanitizedText:
    hits = tuple(detect_injection(text))
    return SanitizedText(sanitize_for_prompt(text, label=label), hits)
