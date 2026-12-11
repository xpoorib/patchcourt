"""Provider-independent AI client contract.

Design commitments:

* **Never required.** No provider, no key, no problem: the deterministic
  engine produces the review.
* **Bounded.** Every call has a timeout, a retry budget and a context cap.
* **Sanitised.** Callers must pass repository content through
  :func:`patchcourt.utils.injection.sanitize_for_prompt`; this layer also
  refuses to send text that still contains a recognisable secret when
  ``block_on_secret_leak`` is on.
* **Structured.** Responses are JSON; the caller validates the schema and
  discards anything that does not conform.
* **Observable.** Token usage and failures are surfaced, never swallowed
  silently.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from patchcourt.utils.logging import get_logger
from patchcourt.utils.redaction import contains_secret, redact

log = get_logger("ai")


class AIProviderError(RuntimeError):
    """Any recoverable provider failure (network, timeout, bad response)."""


@dataclass
class ChatMessage:
    role: str  # "system" | "user" | "assistant"
    content: str

    def as_dict(self) -> dict[str, str]:
        return {"role": self.role, "content": self.content}


@dataclass
class AISettings:
    """Runtime-independent settings (mirrors models.config.AIConfig)."""

    provider: str = "ollama"
    model: str = "qwen2.5-coder:7b"
    base_url: str | None = None
    api_key: str | None = None
    timeout_seconds: float = 60.0
    max_retries: int = 2
    max_tokens: int = 2048
    temperature: float = 0.1
    max_context_chars: int = 24000
    block_on_secret_leak: bool = True

    def __repr__(self) -> str:  # never leak the key in logs
        return (
            f"AISettings(provider={self.provider!r}, model={self.model!r}, "
            f"base_url={self.base_url!r}, api_key={'set' if self.api_key else 'unset'})"
        )


@dataclass
class AIClientResult:
    text: str
    data: dict[str, Any] | None = None
    tokens_used: int = 0
    latency_ms: int = 0
    attempts: int = 1
    raw: dict[str, Any] | None = field(default=None, repr=False)


_JSON_BLOCK = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL)


def extract_json(text: str) -> dict[str, Any] | None:
    """Best-effort extraction of the first JSON object in a response.

    Models sometimes wrap JSON in markdown fences or add prose. We try, in
    order: the whole string, fenced blocks, then the outermost brace span.
    Anything that still fails is discarded — we never regex-guess field values.
    """
    if not text:
        return None
    candidates = [text.strip()]
    candidates += [block.strip() for block in _JSON_BLOCK.findall(text)]
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start : end + 1])
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


class AIProviderClient(ABC):
    """Base class every provider implements."""

    provider_name: str = "base"

    def __init__(self, settings: AISettings) -> None:
        self.settings = settings
        self.model = settings.model
        self.total_tokens = 0
        self.call_count = 0
        self.failures = 0

    # ------------------------------------------------------------------
    @abstractmethod
    def _complete(self, messages: list[ChatMessage]) -> AIClientResult:
        """Perform one provider request. Raises AIProviderError on failure."""

    def chat(self, messages: list[ChatMessage], *, expect_json: bool = True) -> AIClientResult:
        """Call the provider with retries, sanitisation and secret guards."""
        prepared = self._prepare(messages)
        last_error: Exception | None = None
        for attempt in range(1, self.settings.max_retries + 2):
            try:
                result = self._complete(prepared)
            except AIProviderError as exc:
                last_error = exc
                self.failures += 1
                log.warning("AI provider %s attempt %d failed: %s", self.provider_name, attempt, exc)
                continue
            except Exception as exc:
                last_error = exc
                self.failures += 1
                log.warning("AI provider %s raised %s", self.provider_name, type(exc).__name__)
                continue

            self.call_count += 1
            self.total_tokens += result.tokens_used
            result.attempts = attempt
            if expect_json:
                data = extract_json(result.text)
                if data is None:
                    last_error = AIProviderError("response contained no valid JSON object")
                    log.warning("AI %s returned unparseable JSON (attempt %d)", self.provider_name, attempt)
                    continue
                result.data = data
            return result
        raise AIProviderError(f"provider {self.provider_name} failed after retries: {last_error}")

    # ------------------------------------------------------------------
    def _prepare(self, messages: list[ChatMessage]) -> list[ChatMessage]:
        prepared: list[ChatMessage] = []
        budget = self.settings.max_context_chars
        for message in messages:
            content = message.content
            if self.settings.block_on_secret_leak and contains_secret(content):
                content = redact(content)
                log.info("redacted secret-like content before sending to AI provider")
            if len(content) > budget:
                content = content[:budget] + "\n[truncated to context limit]"
                budget = max(2000, budget // 4)
            else:
                budget = max(2000, budget - len(content))
            prepared.append(ChatMessage(role=message.role, content=content))
        return prepared

    def health_check(self) -> tuple[bool, str]:
        """Cheap availability probe used by ``patchcourt config`` / dashboards."""
        try:
            self._complete([ChatMessage(role="user", content="Reply with the single word: ok")])
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"
        return True, "available"

    def stats(self) -> dict[str, Any]:
        return {
            "provider": self.provider_name,
            "model": self.model,
            "calls": self.call_count,
            "failures": self.failures,
            "tokens": self.total_tokens,
        }
