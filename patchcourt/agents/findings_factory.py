"""Helpers agents use to construct well-formed, evidence-backed findings.

Agents do not call :class:`Finding` directly: routing through this factory
guarantees ids, evidence shape, and the model/deterministic provenance flag
are consistent, and gives one place to enforce "no evidence, no finding".
"""

from __future__ import annotations

from dataclasses import dataclass

from patchcourt.models.agents import AgentRole
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)

_ROLE_TO_REVIEWER = {
    AgentRole.PROSECUTOR: ReviewerName.PROSECUTOR,
    AgentRole.DEFENDER: ReviewerName.DEFENDER,
    AgentRole.SECURITY: ReviewerName.SECURITY,
    AgentRole.TEST_ENGINEER: ReviewerName.TEST_ENGINEER,
    AgentRole.JUDGE: ReviewerName.JUDGE,
}


@dataclass
class FindingFactory:
    role: AgentRole
    mode: str = "deterministic"  # deterministic | ai | hybrid
    counter: int = 0

    @property
    def prefix(self) -> str:
        return {
            AgentRole.PROSECUTOR: "pros",
            AgentRole.DEFENDER: "def",
            AgentRole.SECURITY: "sec",
            AgentRole.TEST_ENGINEER: "test",
            AgentRole.JUDGE: "judge",
        }[self.role]

    def next_id(self) -> str:
        self.counter += 1
        return f"{self.prefix}-{self.counter:03d}"

    def make(
        self,
        *,
        title: str,
        category: Category,
        severity: Severity,
        confidence: float,
        description: str,
        recommendation: str,
        evidence: list[Evidence],
        file_path: str | None = None,
        line_start: int | None = None,
        line_end: int | None = None,
        status: FindingStatus | None = None,
        rule_id: str | None = None,
        tags: list[str] | None = None,
        source: str | None = None,
    ) -> Finding:
        if not evidence:
            raise ValueError(f"{self.role.value}: refusing to create a finding without evidence")
        provenance = source or self.mode
        if status is None:
            status = FindingStatus.VERIFIED if provenance == "deterministic" else FindingStatus.UNVERIFIED
        return Finding(
            id=self.next_id(),
            title=title[:200],
            category=category,
            severity=severity,
            confidence=max(0.0, min(1.0, confidence)),
            description=description,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            evidence=evidence,
            reviewer=_ROLE_TO_REVIEWER[self.role],
            recommendation=recommendation,
            verification_status=status,
            source=provenance,
            rule_id=rule_id,
            tags=tags or [],
        )

    def line_evidence(
        self,
        file_path: str,
        line: int,
        text: str,
        summary: str,
        *,
        kind: EvidenceKind = EvidenceKind.DIFF_LINE,
        rule_id: str | None = None,
    ) -> Evidence:
        return Evidence(
            kind=kind,
            summary=summary,
            detail=text.strip()[:1500],
            file_path=file_path,
            line_start=line,
            source_ref=f"{self.role.value}:{rule_id or 'analysis'}",
        )
