"""Optional, provider-independent AI integration.

The deterministic engine is the product; AI is an amplifier. Nothing in this
package is required for a review to succeed, and every AI call fails soft.
"""

from patchcourt.ai.base import AIProviderClient, AIProviderError, AISettings, ChatMessage
from patchcourt.ai.factory import build_client

__all__ = [
    "AIClientResult",
    "AIProviderClient",
    "AIProviderError",
    "AISettings",
    "ChatMessage",
    "build_client",
]


def __getattr__(name: str):
    if name == "AIClientResult":
        from patchcourt.ai.base import AIClientResult

        return AIClientResult
    raise AttributeError(name)
