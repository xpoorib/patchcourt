"""The five adversarial reviewers share one interface.

Each agent receives a :class:`ReviewContext` (and, after the first pass, the
other agents' opinions for cross-examination) and returns an
:class:`~patchcourt.models.agents.AgentOpinion`.  Agents never mutate the
repository, never execute code and never see each other's prompts.
"""

from patchcourt.agents.base import Agent, AgentContext
from patchcourt.agents.defender.agent import DefenderAgent
from patchcourt.agents.judge.agent import JudgeAgent
from patchcourt.agents.prosecutor.agent import ProsecutorAgent
from patchcourt.agents.registry import AGENT_CLASSES, build_agents
from patchcourt.agents.security.agent import SecurityReviewerAgent
from patchcourt.agents.test_engineer.agent import TestEngineerAgent

__all__ = [
    "AGENT_CLASSES",
    "Agent",
    "AgentContext",
    "DefenderAgent",
    "JudgeAgent",
    "ProsecutorAgent",
    "SecurityReviewerAgent",
    "TestEngineerAgent",
    "build_agents",
]
