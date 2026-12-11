"""Agent role definitions and reviewer-level configuration."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class AgentRole(str, Enum):
    PROSECUTOR = "prosecutor"
    DEFENDER = "defender"
    SECURITY = "security"
    TEST_ENGINEER = "test_engineer"
    JUDGE = "judge"

    @property
    def display(self) -> str:
        return {
            "prosecutor": "Prosecutor",
            "defender": "Defender",
            "security": "Security Reviewer",
            "test_engineer": "Test Engineer",
            "judge": "Judge",
        }[self.value]

    @property
    def purpose(self) -> str:
        return {
            "prosecutor": "Challenges the patch: bugs, logic errors, edge cases, regressions.",
            "defender": "Argues for the patch: intent, valid decisions, false positives.",
            "security": "Hunts security weaknesses: input handling, authn/authz, secrets.",
            "test_engineer": "Evaluates coverage, weak assertions and missing scenarios.",
            "judge": "Weighs evidence, resolves disputes and issues the verdict.",
        }[self.value]


#: Roles in execution order.  Judge runs last and consumes everyone else's work.
AGENT_ROLES: tuple[AgentRole, ...] = (
    AgentRole.PROSECUTOR,
    AgentRole.DEFENDER,
    AgentRole.SECURITY,
    AgentRole.TEST_ENGINEER,
    AgentRole.JUDGE,
)


class ReviewConfig(BaseModel):
    """Runtime knobs for a single review invocation."""

    model_config = ConfigDict(extra="forbid")

    use_ai: bool = False
    ai_provider: str | None = None
    ai_model: str | None = None
    agents: list[AgentRole] = Field(default_factory=lambda: list(AGENT_ROLES))
    min_confidence: float = Field(default=0.3, ge=0.0, le=1.0)
    max_findings_per_file: int = Field(default=25, ge=1, le=500)
    enable_secret_scan: bool = True
    enable_dependency_scan: bool = True
    enable_static_checks: bool = True
    enable_external_scanners: bool = False
    cross_examination: bool = True
    timeout_seconds: int = Field(default=120, ge=5, le=1800)
    redact_secrets: bool = True

    def includes(self, role: AgentRole) -> bool:
        return role in self.agents


class AgentOpinion(BaseModel):
    """Structured output every reviewer returns to the orchestrator.

    Findings are *claims*; ``focus_areas`` and ``statement`` capture the
    agent's reasoning posture.  The orchestrator never trusts an opinion
    blindly — it validates each finding against the diff before the Judge
    sees it.
    """

    model_config = ConfigDict(extra="forbid")

    agent: AgentRole
    statement: str = Field(default="", max_length=8000)
    findings: list[Finding] = Field(default_factory=list)
    focus_areas: list[str] = Field(default_factory=list, max_length=30)
    concerns: list[str] = Field(default_factory=list, max_length=30)
    mode: str = "deterministic"  # deterministic | ai | hybrid
    duration_ms: int = 0
    errors: list[str] = Field(default_factory=list)

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def summary_line(self) -> str:
        return f"{self.agent.display}: {len(self.findings)} findings, {len(self.concerns)} concerns ({self.mode})"


from patchcourt.models.finding import Finding  # noqa: E402 - resolve forward reference

AgentOpinion.model_rebuild()
