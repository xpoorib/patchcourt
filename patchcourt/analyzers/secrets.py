"""Hardcoded secret detection on added lines.

Values are **never** reproduced. Each finding records the secret *kind*,
a masked preview (first four characters only) and the exact line. The
blast radius depends on context: a match inside a test fixture is far
less severe than one in application configuration, and obvious
placeholders are suppressed.
"""

from __future__ import annotations

import re

from patchcourt.analyzers.base import Analyzer
from patchcourt.core.context import ReviewContext
from patchcourt.models.changeset import FileChange
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.utils.paths import is_config_path, is_test_path
from patchcourt.utils.redaction import MASK, SECRET_PATTERNS
from patchcourt.utils.text import looks_like_placeholder, shannon_entropy

#: Kinds that are almost always real credentials when they match.
_HIGH_CONFIDENCE = {
    "private_key": 0.95,
    "aws_access_key": 0.85,
    "github_token": 0.9,
    "openai_key": 0.9,
    "anthropic_key": 0.9,
    "slack_token": 0.85,
    "stripe_key": 0.9,
    "google_api_key": 0.85,
    "jwt": 0.6,
    "connection_string": 0.8,
    "private_key_marker": 0.9,
}

_ENTROPY_HINT = re.compile(r"['\"]([A-Za-z0-9+/=_\-]{24,})['\"]")
_ENV_REF = re.compile(r"(?:os\.environ|os\.getenv|process\.env|System\.getenv|ENV\[|getenv\()")


class SecretScanner(Analyzer):
    name = "secrets"
    description = "Detect hardcoded credentials without revealing their values."
    reviewer = ReviewerName.SECURITY

    def analyze(self, context: ReviewContext) -> None:
        for change, line_no, text in context.iter_added():
            if change.is_binary:
                continue
            self._scan_line(context, change, line_no, text)

    # ------------------------------------------------------------------
    def _scan_line(self, context: ReviewContext, change: FileChange, line_no: int, text: str) -> None:
        stripped = text.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "<!--")):
            return
        if _ENV_REF.search(text):
            return  # reads from environment, not hardcoded

        seen_kinds: set[str] = set()
        for pattern in SECRET_PATTERNS:
            for match in pattern.regex.finditer(text):
                if pattern.kind in seen_kinds:
                    continue
                seen_kinds.add(pattern.kind)
                value = match.group(1) if match.lastindex else match.group(0)
                if pattern.kind == "generic_api_key" and not self._entropy_ok(value):
                    continue
                if pattern.kind in {"generic_api_key", "aws_secret_key"} and looks_like_placeholder(value):
                    continue
                self._emit(context, change, line_no, text, pattern.kind, pattern.label, value)
                break  # one finding per line is enough

        if not seen_kinds:
            for hint in _ENTROPY_HINT.finditer(text):
                value = hint.group(1)
                if shannon_entropy(value) >= 4.3 and not looks_like_placeholder(value):
                    self._emit(
                        context,
                        change,
                        line_no,
                        text,
                        "high_entropy",
                        "high-entropy quoted string",
                        value,
                        confidence=0.35,
                    )
                    break

    @staticmethod
    def _entropy_ok(value: str) -> bool:
        return shannon_entropy(value) >= 3.0

    def _emit(
        self,
        context: ReviewContext,
        change: FileChange,
        line_no: int,
        text: str,
        kind: str,
        label: str,
        value: str,
        *,
        confidence: float | None = None,
    ) -> None:
        in_tests = is_test_path(change.path)
        in_config = is_config_path(change.path)
        base_conf = confidence if confidence is not None else _HIGH_CONFIDENCE.get(kind, 0.6)
        severity = self._severity(kind, in_tests=in_tests, in_config=in_config, value=value)
        masked = f"{value[:4]}{MASK}" if len(value) >= 8 else MASK
        status = FindingStatus.VERIFIED if base_conf >= 0.6 else FindingStatus.DISPUTED

        self.sink.add(
            prefix="sec-secret",
            title=f"Possible hardcoded secret: {label}",
            category=Category.SECRET_EXPOSURE,
            severity=severity,
            confidence=base_conf,
            description=(
                f"An added line matches the signature of a {label}. Committed credentials are "
                "harvestable from history by anyone with repository access and remain valid after "
                "deletion from the tip. The value is deliberately masked in this report."
            ),
            file_path=change.path,
            line_start=line_no,
            evidence=[
                Evidence(
                    kind=EvidenceKind.PATTERN_MATCH,
                    summary=f"{label} pattern matched (value masked: {masked})",
                    detail=f"matched at {change.path}:{line_no}\nvalue: {masked}",
                    file_path=change.path,
                    line_start=line_no,
                    source_ref=f"secrets:{kind}",
                )
            ],
            recommendation=(
                "Remove the value from the change, load it from the environment or a secret "
                "manager, and rotate the credential if it was ever pushed."
            ),
            tags=["secret", kind],
            status=status,
        )

    @staticmethod
    def _severity(kind: str, *, in_tests: bool, in_config: bool, value: str) -> Severity:
        if kind in {"private_key", "private_key_marker", "aws_secret_key", "connection_string"}:
            base = Severity.CRITICAL
        elif kind in {
            "aws_access_key",
            "github_token",
            "openai_key",
            "anthropic_key",
            "stripe_key",
            "slack_token",
            "google_api_key",
        }:
            base = Severity.HIGH
        elif kind == "jwt":
            base = Severity.MEDIUM
        else:
            base = Severity.MEDIUM if in_config else Severity.LOW
        if in_tests and base in (Severity.CRITICAL, Severity.HIGH):
            return Severity.MEDIUM  # fixtures are lower risk, but still worth fixing
        if in_tests and base is Severity.MEDIUM:
            return Severity.LOW
        # A structurally valid, high-entropy token keeps its severity even if
        # the text contains a word like "example": rotating a live key costs
        # minutes, missing one costs an incident.
        if looks_like_placeholder(value) and shannon_entropy(value) < 3.0:
            return Severity.INFO
        return base
