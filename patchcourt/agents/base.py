"""Shared reviewer interface and execution harness."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from patchcourt.core.context import ReviewContext
from patchcourt.models.agents import AgentOpinion, AgentRole
from patchcourt.models.finding import Finding
from patchcourt.utils.logging import get_logger

log = get_logger("agents")


@dataclass
class AgentContext:
    """Everything one reviewer may observe during its turn.

    ``prior_opinions`` is populated during cross-examination rounds and is
    empty for the independent first pass — this is what makes the review
    genuinely adversarial rather than one long echo chamber.
    """

    review: ReviewContext
    deterministic_findings: list[Finding] = field(default_factory=list)
    prior_opinions: dict[AgentRole, AgentOpinion] = field(default_factory=dict)
    round_number: int = 0
    ai_enabled: bool = False

    def findings_from(self, role: AgentRole, *, exclude_ids: set[str] | None = None) -> list[Finding]:
        opinion = self.prior_opinions.get(role)
        if opinion is None:
            return []
        if not exclude_ids:
            return list(opinion.findings)
        return [f for f in opinion.findings if f.id not in exclude_ids]

    def deterministic_by_rule(self, prefix: str) -> list[Finding]:
        return [f for f in self.deterministic_findings if (f.rule_id or "").startswith(prefix)]


class Agent(ABC):
    """Base class for the Prosecutor, Defender, Security Reviewer, Test Engineer, Judge."""

    role: AgentRole
    #: One-paragraph mandate shown in docs and passed to AI providers.
    mandate: str = ""
    #: Whether the agent may file new findings (the Judge may not).
    files_findings: bool = True

    def __init__(self) -> None:
        self.last_errors: list[str] = []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def review(self, context: AgentContext) -> AgentOpinion:
        """Run the agent, capturing errors so one reviewer cannot sink the review."""
        started = time.perf_counter()
        self.last_errors = []
        try:
            opinion = self.investigate(context)
        except Exception as exc:
            log.exception("agent %s failed", self.role.value)
            self.last_errors.append(f"{type(exc).__name__}: {exc}")
            opinion = AgentOpinion(
                agent=self.role,
                statement=f"{self.role.display} could not complete its investigation.",
                mode="deterministic",
            )
        opinion.duration_ms = int((time.perf_counter() - started) * 1000)
        if self.last_errors:
            opinion.errors.extend(self.last_errors)
        opinion.findings = [self.stamp(f) for f in opinion.findings if self._accepts(f)]
        return opinion

    @abstractmethod
    def investigate(self, context: AgentContext) -> AgentOpinion:
        """Perform the review and return an opinion."""

    # ------------------------------------------------------------------
    # Hooks for subclasses
    # ------------------------------------------------------------------
    def _accepts(self, finding: Finding) -> bool:
        """Final gate: agents cannot smuggle in malformed findings."""
        return bool(finding.evidence) and finding.confidence > 0

    def stamp(self, finding: Finding) -> Finding:
        """Force reviewer identity onto a finding."""
        return finding.model_copy(update={"reviewer": self.reviewer_name})

    @property
    def reviewer_name(self):
        from patchcourt.models.finding import ReviewerName

        return ReviewerName(self.role.value)

    # ------------------------------------------------------------------
    # Helpers shared by the concrete reviewers
    # ------------------------------------------------------------------
    def _statement(self, parts: list[str]) -> str:
        return " ".join(p.strip() for p in parts if p and p.strip())

    def _summary_of(self, findings: list[Finding]) -> str:
        if not findings:
            return "no findings"
        by_rule: dict[str, int] = {}
        for finding in findings:
            key = finding.rule_id or finding.category.value
            by_rule[key] = by_rule.get(key, 0) + 1
        ordered = sorted(by_rule.items(), key=lambda kv: -kv[1])[:5]
        return ", ".join(f"{k}×{v}" for k, v in ordered)
