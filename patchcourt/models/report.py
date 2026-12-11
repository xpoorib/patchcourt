"""Review report, verdicts, cross-examination and statistics models."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from patchcourt.models.changeset import FileChangeStats
from patchcourt.models.finding import SEVERITY_ORDER, Finding, Severity


class Verdict(str, Enum):
    APPROVED = "APPROVED"
    APPROVED_WITH_WARNINGS = "APPROVED_WITH_WARNINGS"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"

    @property
    def emoji(self) -> str:
        return {
            "APPROVED": "✅",
            "APPROVED_WITH_WARNINGS": "🟢",
            "CHANGES_REQUESTED": "🟠",
            "REJECTED": "⛔",
            "INCONCLUSIVE": "❔",
        }[self.value]

    @property
    def is_blocking(self) -> bool:
        return self in (Verdict.REJECTED, Verdict.CHANGES_REQUESTED)


class ReviewStatus(str, Enum):
    COMPLETED = "completed"
    PARTIAL = "partial"  # ran but could not reach a firm conclusion
    FAILED = "failed"


class AgentSummary(BaseModel):
    """What one reviewer contributed to the case file."""

    model_config = ConfigDict(extra="forbid")

    agent: str
    role: str
    findings_filed: int = 0
    findings_upheld: int = 0
    findings_refuted: int = 0
    #: Findings this reviewer filed that triggered the verdict's blocking set.
    findings_blocking: int = 0
    concerns: list[str] = Field(default_factory=list)
    statement: str = ""
    mode: str = "deterministic"  # deterministic | ai | hybrid
    duration_ms: int = 0

    @property
    def display(self) -> str:
        return self.role


class CrossExamination(BaseModel):
    """The record of adversarial challenge for a single finding."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    challenger: str
    challenge: str
    defender_response: str = ""
    outcome: str = "unresolved"  # upheld | refuted | disputed | unresolved
    evidence_added: list[str] = Field(default_factory=list)


class ReviewStats(BaseModel):
    model_config = ConfigDict(extra="forbid")

    diffs: FileChangeStats = Field(default_factory=FileChangeStats)
    findings_total: int = 0
    findings_verified: int = 0
    findings_refuted: int = 0
    findings_unverified: int = 0
    findings_disputed: int = 0
    findings_duplicate: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_category: dict[str, int] = Field(default_factory=dict)
    by_reviewer: dict[str, int] = Field(default_factory=dict)
    duration_ms: int = 0
    ai_used: bool = False
    tokens_used: int = 0

    @classmethod
    def from_findings(cls, findings: list[Finding], **kwargs: Any) -> ReviewStats:
        sev = Counter(f.severity.value for f in findings)
        cat = Counter(f.category.value for f in findings)
        rev = Counter(f.reviewer.value for f in findings)
        status = Counter(f.verification_status.value for f in findings)
        return cls(
            findings_total=len(findings),
            findings_verified=status.get("verified", 0),
            findings_refuted=status.get("refuted", 0),
            findings_unverified=status.get("unverified", 0),
            findings_disputed=status.get("disputed", 0),
            findings_duplicate=status.get("duplicate", 0),
            by_severity={s.value: sev.get(s.value, 0) for s in SEVERITY_ORDER},
            by_category=dict(sorted(cat.items(), key=lambda kv: (-kv[1], kv[0]))),
            by_reviewer=dict(sorted(rev.items())),
            **kwargs,
        )


class VerdictDecision(BaseModel):
    """The Judge's decision, with the exact rule trace that produced it."""

    model_config = ConfigDict(extra="forbid")

    verdict: Verdict
    rationale: str
    rule_trace: list[str] = Field(default_factory=list)
    blocking_findings: list[str] = Field(default_factory=list)
    unresolved: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)

    @property
    def is_approved(self) -> bool:
        return self.verdict in (Verdict.APPROVED, Verdict.APPROVED_WITH_WARNINGS)


class ReviewReport(BaseModel):
    """Top-level artifact — serialisable to JSON and renderable to Markdown."""

    model_config = ConfigDict(extra="forbid")

    id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    schema_version: str = "1.0"
    tool_version: str = "0.1.0"

    repository: str = ""
    target_description: str = ""
    base_ref: str | None = None
    head_ref: str | None = None
    head_sha: str | None = None
    commits: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    languages: dict[str, int] = Field(default_factory=dict)

    verdict: VerdictDecision
    status: ReviewStatus = ReviewStatus.COMPLETED
    summary: str = ""

    findings: list[Finding] = Field(default_factory=list)
    refuted_findings: list[Finding] = Field(default_factory=list)
    duplicates_merged: int = 0
    cross_examination: list[CrossExamination] = Field(default_factory=list)
    agents: list[AgentSummary] = Field(default_factory=list)
    stats: ReviewStats = Field(default_factory=ReviewStats)

    ai_enabled: bool = False
    ai_provider: str | None = None
    ai_model: str | None = None

    warnings: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    # ------------------------------------------------------------------
    def active_findings(self) -> list[Finding]:
        """Findings still on the docket (duplicates removed, not refuted)."""
        return [f for f in self.findings if f.verification_status.value not in ("duplicate", "refuted")]

    def confirmed_findings(self) -> list[Finding]:
        return [f for f in self.active_findings() if f.is_confirmed]

    def by_severity(self, severity: Severity) -> list[Finding]:
        return [f for f in self.active_findings() if f.severity is severity]

    def worst_severity(self) -> Severity | None:
        active = self.active_findings()
        if not active:
            return None
        return min((f.severity for f in active), key=lambda s: s.rank)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.active_findings(),
            key=lambda f: (-f.severity.rank, f.file_path or "", f.line_start or 0, f.id),
        )

    def to_json_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def brief(self) -> str:
        """One-line terminal summary."""
        confirmed = len(self.confirmed_findings())
        return (
            f"{self.verdict.verdict.value} · {len(self.active_findings())} findings "
            f"({confirmed} confirmed) · {self.stats.diffs.files_changed} files"
        )
