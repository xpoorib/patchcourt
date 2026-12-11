"""Agent registry — construct the five reviewers from configuration."""

from __future__ import annotations

from patchcourt.agents.base import Agent
from patchcourt.agents.defender.agent import DefenderAgent
from patchcourt.agents.judge.agent import JudgeAgent
from patchcourt.agents.prosecutor.agent import ProsecutorAgent
from patchcourt.agents.security.agent import SecurityReviewerAgent
from patchcourt.agents.test_engineer.agent import TestEngineerAgent
from patchcourt.models.agents import AgentRole

AGENT_CLASSES: dict[AgentRole, type[Agent]] = {
    AgentRole.PROSECUTOR: ProsecutorAgent,
    AgentRole.DEFENDER: DefenderAgent,
    AgentRole.SECURITY: SecurityReviewerAgent,
    AgentRole.TEST_ENGINEER: TestEngineerAgent,
    AgentRole.JUDGE: JudgeAgent,
}


def build_agents(roles: list[AgentRole] | None = None) -> dict[AgentRole, Agent]:
    """Instantiate agents in canonical order; the Judge is always included."""
    wanted = list(roles) if roles else list(AGENT_CLASSES)
    if AgentRole.JUDGE not in wanted:
        wanted.append(AgentRole.JUDGE)
    return {role: AGENT_CLASSES[role]() for role in AGENT_CLASSES if role in wanted}
