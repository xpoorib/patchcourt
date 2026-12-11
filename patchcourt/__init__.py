"""PatchCourt — adversarial multi-agent code review.

Every change is challenged, defended, investigated and judged before it
receives a verdict.  The deterministic engine works with no AI provider.
"""

from __future__ import annotations

__all__ = ["AGENT_NAMES", "__version__"]

__version__ = "0.1.0"

#: Canonical reviewer identifiers used across findings, reports and storage.
AGENT_NAMES: tuple[str, ...] = (
    "prosecutor",
    "defender",
    "security",
    "test_engineer",
    "judge",
)
