"""Structured findings — the atomic unit of a PatchCourt review.

Design rules baked into this model:

* Evidence is mandatory.  A finding without evidence cannot be constructed,
  so no agent can file a vibe-based accusation.
* Locations must be internally consistent (``line_end >= line_start``) and
  file paths must be relative POSIX paths inside the reviewed tree.
* AI-produced findings start life as ``UNVERIFIED`` and are marked
  ``source="model"``; only the evidence validator may promote them.
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Severity(str, Enum):
    """Standardised severity levels, ordered from most to least urgent."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

#: Ordered tuple used for comparisons and display.
SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


class ReviewerName(str, Enum):
    """Who filed the finding."""

    PROSECUTOR = "prosecutor"
    DEFENDER = "defender"
    SECURITY = "security"
    TEST_ENGINEER = "test_engineer"
    JUDGE = "judge"
    DETERMINISTIC = "deterministic"

    @property
    def display(self) -> str:
        return {
            ReviewerName.PROSECUTOR: "Prosecutor",
            ReviewerName.DEFENDER: "Defender",
            ReviewerName.SECURITY: "Security Reviewer",
            ReviewerName.TEST_ENGINEER: "Test Engineer",
            ReviewerName.JUDGE: "Judge",
            ReviewerName.DETERMINISTIC: "Deterministic analyzer",
        }[self]


class Category(str, Enum):
    """Stable taxonomy so reports and rules can be reasoned about."""

    BUG = "bug"
    LOGIC_ERROR = "logic_error"
    EDGE_CASE = "edge_case"
    BREAKING_CHANGE = "breaking_change"
    REGRESSION = "regression"
    SUSPICIOUS_CHANGE = "suspicious_change"
    SECURITY = "security"
    INJECTION = "injection"
    AUTH = "auth"
    SECRET_EXPOSURE = "secret_exposure"
    INSECURE_CONFIG = "insecure_config"
    TEST_GAP = "test_gap"
    WEAK_ASSERTION = "weak_assertion"
    DEPENDENCY = "dependency"
    STYLE = "style"
    DOCUMENTATION = "documentation"
    PERFORMANCE = "performance"
    OTHER = "other"

    @property
    def display(self) -> str:
        return self.value.replace("_", " ").title()


class FindingStatus(str, Enum):
    """Life-cycle of a finding through cross-examination."""

    UNVERIFIED = "unverified"  # claimed, no supporting evidence yet
    VERIFIED = "verified"  # corroborated by evidence
    REFUTED = "refuted"  # contradicted by evidence
    DUPLICATE = "duplicate"  # merged into another finding
    DISPUTED = "disputed"  # evidence is ambiguous, humans must decide


class EvidenceKind(str, Enum):
    """How confident we can be that evidence is genuinely relevant."""

    STATIC_ANALYZER = "static_analyzer"  # machine-checked, high trust
    DIFF_LINE = "diff_line"  # exact added/removed line
    TEST_GAP = "test_gap"  # absence of a test, derived from inventory
    PATTERN_MATCH = "pattern_match"  # regex/heuristic, medium trust
    MODEL_REASONING = "model_reasoning"  # LLM claim, low trust until verified
    REPOSITORY_FACT = "repository_fact"  # metadata such as commit, file list
    COUNTER_EVIDENCE = "counter_evidence"  # used by the Defender


_EVIDENCE_TRUST: dict[EvidenceKind, float] = {
    EvidenceKind.STATIC_ANALYZER: 1.0,
    EvidenceKind.DIFF_LINE: 0.9,
    EvidenceKind.REPOSITORY_FACT: 0.85,
    EvidenceKind.TEST_GAP: 0.8,
    EvidenceKind.PATTERN_MATCH: 0.6,
    EvidenceKind.COUNTER_EVIDENCE: 0.55,
    EvidenceKind.MODEL_REASONING: 0.25,
}

_MAX_EVIDENCE_CHARS = 4000
_MAX_LIST_CHARS = 2000
_PATH_RE = re.compile(r"^(?![A-Za-z]:)[^\\\x00]+$")


def _truncate(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 15].rstrip() + "\n…[truncated]"


class Evidence(BaseModel):
    """A concrete, attributable fact supporting or opposing a finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: EvidenceKind
    summary: str = Field(min_length=1, max_length=1000)
    #: Exact snippet, tool identifier or repository fact. Never a paraphrase.
    detail: str = Field(default="", max_length=_MAX_EVIDENCE_CHARS)
    #: Optional pointer into the diff/filesystem. Must exist inside the tree.
    file_path: str | None = None
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    #: e.g. "ruff: E722 @ app/x.py:12" or "pytest:synthetic"
    source_ref: str | None = Field(default=None, max_length=256)

    @field_validator("detail", mode="before")
    @classmethod
    def _cap_detail(cls, v: Any) -> Any:
        """Oversized evidence is truncated, never rejected — a long line of
        minified code must not invalidate an otherwise sound finding."""
        if isinstance(v, str) and len(v) > _MAX_EVIDENCE_CHARS:
            return _truncate(v, _MAX_EVIDENCE_CHARS)
        return v

    @field_validator("summary", mode="before")
    @classmethod
    def _cap_summary(cls, v: Any) -> Any:
        if isinstance(v, str) and len(v) > 1000:
            return _truncate(v, 1000)
        return v

    @field_validator("file_path")
    @classmethod
    def _clean_path(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip().replace("\\", "/").lstrip("./")
        if v.startswith("/") or not _PATH_RE.match(v):
            raise ValueError("evidence file_path must be a relative POSIX path")
        return v

    @model_validator(mode="after")
    def _consistent_lines(self) -> Evidence:
        if self.line_start and self.line_end and self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        if (self.line_start or self.line_end) and not self.file_path:
            raise ValueError("line numbers require a file_path")
        return self

    @property
    def trust(self) -> float:
        """0..1 estimate of how much this evidence deserves to be believed."""
        return _EVIDENCE_TRUST[self.kind]

    def location(self) -> str:
        if self.file_path and self.line_start:
            return f"{self.file_path}:{self.line_start}"
        return self.file_path or "repository"


class Finding(BaseModel):
    """One allegation (or defence) about the patch under review."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    title: str = Field(min_length=4, max_length=200)
    category: Category
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    description: str = Field(min_length=10, max_length=8000)
    file_path: str | None = None
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    evidence: list[Evidence] = Field(min_length=1)
    reviewer: ReviewerName
    counterarguments: list[str] = Field(default_factory=list)
    recommendation: str = Field(min_length=1, max_length=2000)
    verification_status: FindingStatus = FindingStatus.UNVERIFIED
    #: ``deterministic``, ``model`` or ``hybrid`` — surfaces AI provenance.
    source: str = Field(default="deterministic", pattern=r"^(deterministic|model|hybrid)$")
    #: Rule identifier from the analyzer that produced it, if any.
    rule_id: str | None = Field(default=None, max_length=64)
    tags: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("file_path")
    @classmethod
    def _clean_path(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip().replace("\\", "/")
        while v.startswith("./"):
            v = v[2:]
        if not v or v.startswith("/") or v.startswith("../") or "\\" in v:
            raise ValueError("file_path must be a relative path inside the repository")
        if v.startswith("..") or "/../" in v:
            raise ValueError("file_path must not escape the repository")
        return v

    @field_validator("counterarguments", mode="before")
    @classmethod
    def _cap_counterarguments(cls, v: Any) -> Any:
        if isinstance(v, list):
            return [_truncate(str(x), _MAX_LIST_CHARS) for x in v][:20]
        return v

    @model_validator(mode="after")
    def _validate(self) -> Finding:
        if self.line_start and self.line_end and self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        if (self.line_start or self.line_end) and not self.file_path:
            raise ValueError("line numbers require a file_path")
        # Model findings are claims: they may be filed, but never as VERIFIED.
        if self.source == "model" and self.verification_status is FindingStatus.VERIFIED:
            raise ValueError("model-generated findings cannot start out as VERIFIED")
        # Nothing may be VERIFIED on model reasoning alone, whatever its source.
        if self.verification_status is FindingStatus.VERIFIED and not any(
            e.kind is not EvidenceKind.MODEL_REASONING for e in self.evidence
        ):
            raise ValueError("VERIFIED findings need non-model evidence")
        return self

    # ------------------------------------------------------------------
    # Derived helpers
    # ------------------------------------------------------------------
    @property
    def location(self) -> str:
        if self.file_path and self.line_start:
            if self.line_end and self.line_end != self.line_start:
                return f"{self.file_path}:{self.line_start}-{self.line_end}"
            return f"{self.file_path}:{self.line_start}"
        return self.file_path or "(repository-wide)"

    @property
    def evidence_trust(self) -> float:
        """Weighted trust in the strongest supporting evidence."""
        weights = sorted((e.trust for e in self.evidence), reverse=True)
        if not weights:
            return 0.0
        # Best evidence dominates, extra evidence adds a small corroboration bonus.
        return min(1.0, weights[0] + 0.05 * (len(weights) - 1))

    @property
    def has_machine_evidence(self) -> bool:
        return any(ev.kind is not EvidenceKind.MODEL_REASONING for ev in self.evidence)

    @property
    def is_confirmed(self) -> bool:
        return self.verification_status is FindingStatus.VERIFIED and self.has_machine_evidence

    @property
    def effective_confidence(self) -> float:
        """Confidence after accounting for evidence trust and status."""
        multiplier = {
            FindingStatus.VERIFIED: 1.0,
            FindingStatus.DISPUTED: 0.5,
            FindingStatus.UNVERIFIED: 0.6,
            FindingStatus.REFUTED: 0.0,
            FindingStatus.DUPLICATE: 0.0,
        }[self.verification_status]
        ceiling = 1.0 if self.has_machine_evidence else 0.5
        return round(min(ceiling, self.confidence * multiplier * (0.5 + 0.5 * self.evidence_trust)), 3)

    @property
    def blocking(self) -> bool:
        """Whether this finding should block a merge under default rules."""
        return self.is_confirmed and self.severity is Severity.CRITICAL

    def fingerprint(self) -> str:
        """Stable identity used for duplicate detection and history diffs."""
        material = f"{self.category.value}|{self.file_path or ''}|{self.title.lower().strip()}"
        return hashlib.sha1(material.encode("utf-8"), usedforsecurity=False).hexdigest()[:16]

    def dedupe_key(self) -> tuple[str, str | None, int | None]:
        """Coarse location/category tuple used to cluster near-duplicates."""
        return (self.category.value, self.file_path, self.line_start)

    def with_status(self, status: FindingStatus, *, reason: str | None = None) -> Finding:
        """Return a copy with an updated verification status."""
        update: dict[str, Any] = {"verification_status": status}
        if reason:
            update["counterarguments"] = [*self.counterarguments, reason][:20]
        return self.model_copy(update=update)

    def to_markdown(self) -> str:
        icon = {
            Severity.CRITICAL: "🟥",
            Severity.HIGH: "🟧",
            Severity.MEDIUM: "🟨",
            Severity.LOW: "🟦",
            Severity.INFO: "⬜",
        }[self.severity]
        lines = [
            f"#### {icon} `{self.id}` {self.title}",
            "",
            f"- **Severity:** {self.severity.value} · **Confidence:** {self.effective_confidence:.0%}"
            f" · **Status:** {self.verification_status.value}"
            f" · **Filed by:** {self.reviewer.display}"
            f" · **Category:** {self.category.display}",
            f"- **Location:** `{self.location}`",
            "",
            self.description,
        ]
        if self.evidence:
            lines += ["", "**Evidence**"]
            for ev in self.evidence:
                ref = f" _(source: `{ev.source_ref}`)_" if ev.source_ref else ""
                lines.append(f"- `{ev.kind.value}` · {ev.summary}{ref}")
                if ev.detail:
                    snippet = ev.detail.strip().splitlines()
                    body = "\n".join(snippet[:12])
                    lines += ["", "  ```text", *[f"  {line}" for line in body.splitlines()], "  ```"]
        if self.counterarguments:
            lines += ["", "**Counterarguments considered**"]
            lines += [f"- {c}" for c in self.counterarguments]
        lines += ["", f"**Recommendation:** {self.recommendation}"]
        return "\n".join(lines)
