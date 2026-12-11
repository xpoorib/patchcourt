"""Text and diff helpers shared by analyzers and agents."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])([A-Z])")
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def snippet(text: str, line_no: int, *, context: int = 2, max_width: int = 200) -> str:
    """Return a focused excerpt around ``line_no`` (1-based), width-capped."""
    lines = text.splitlines()
    if not lines:
        return ""
    idx = max(0, min(line_no - 1, len(lines) - 1))
    lo = max(0, idx - context)
    hi = min(len(lines), idx + context + 1)
    out = []
    for n in range(lo, hi):
        marker = ">" if n == idx else " "
        body = lines[n][:max_width]
        out.append(f"{marker} {n + 1:>5} | {body}")
    return "\n".join(out)


def identifiers(text: str) -> set[str]:
    return set(_IDENT_RE.findall(text))


def snake_case(name: str) -> str:
    return _CAMEL_RE.sub(r"_\1", name).lower()


def slug(text: str, *, max_len: int = 48) -> str:
    s = _SLUG_RE.sub("-", text.lower()).strip("-")
    return s[:max_len].strip("-") or "item"


def truncate(text: str, limit: int, suffix: str = "…") -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - len(suffix))] + suffix


def indent(text: str, prefix: str = "  ") -> str:
    return "\n".join(prefix + line for line in text.splitlines())


def pluralize(count: int, singular: str, plural: str | None = None) -> str:
    word = singular if count == 1 else (plural or singular + "s")
    return f"{count} {word}"


def matches_any(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(name, pat) for pat in patterns)


def shannon_entropy(value: str) -> float:
    """Bits per character — used to separate keys from prose."""
    if not value:
        return 0.0
    import math
    from collections import Counter

    counts = Counter(value)
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def looks_like_placeholder(value: str) -> bool:
    """True for obvious dummy credentials (``changeme``, ``xxx``, ``$VAR``)."""
    lowered = value.lower()
    if len(value) < 8:
        return True
    if lowered.startswith(("$", "{{", "<", "your_", "your-", "xxxx")):
        return True
    # Only unambiguous placeholder tokens, matched as whole words. Substring
    # matching ("example", "sample") misclassified real high-entropy keys such
    # as AWS's documentation key, which is a dangerous false negative.
    placeholders = (
        "changeme",
        "change_me",
        "change-me",
        "password",
        "secret",
        "dummy",
        "placeholder",
        "todo",
        "redacted",
        "insert_key_here",
        "your_key_here",
        "foobar",
    )
    words = set(re.split(r"[^a-z0-9]+", lowered))
    if words & set(placeholders):
        return True
    if len(set(lowered)) <= 3:  # "aaaaaaaa", "0000000000"
        return True
    return shannon_entropy(value) < 2.2


def comment_prefix_for(language: str | None) -> tuple[str, ...]:
    return (
        ("#",)
        if language in {"Python", "Ruby", "Shell", "YAML", "TOML", "Makefile", "R"}
        else ("//", "/*", "*", "<!--")
    )
