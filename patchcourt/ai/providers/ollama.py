"""Ollama provider — local models, no account and no API key.

Uses the native ``/api/chat`` endpoint with ``stream: false`` and requests a
JSON-shaped answer via ``format: "json"`` so the model itself constrains its
output to a JSON object.
"""

from __future__ import annotations

import httpx

from patchcourt.ai.base import (
    AIClientResult,
    AIProviderClient,
    AIProviderError,
    AISettings,
    ChatMessage,
)

DEFAULT_BASE = "http://localhost:11434"


class OllamaClient(AIProviderClient):
    provider_name = "ollama"

    def __init__(self, settings: AISettings) -> None:
        super().__init__(settings)
        self.base_url = (settings.base_url or DEFAULT_BASE).rstrip("/")

    def _complete(self, messages: list[ChatMessage]) -> AIClientResult:
        payload = {
            "model": self.model,
            "messages": [m.as_dict() for m in messages],
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.settings.temperature,
                "num_predict": self.settings.max_tokens,
            },
        }
        try:
            response = httpx.post(f"{self.base_url}/api/chat", json=payload, timeout=self.settings.timeout_seconds)
        except httpx.TimeoutException as exc:
            raise AIProviderError(f"timeout after {self.settings.timeout_seconds}s") from exc
        except httpx.HTTPError as exc:
            raise AIProviderError(f"connection failed: {exc}") from exc
        if response.status_code == 404:
            raise AIProviderError(f"model '{self.model}' not found — run `ollama pull {self.model}`")
        if response.status_code >= 400:
            raise AIProviderError(f"HTTP {response.status_code}: {response.text[:200]}")
        try:
            body = response.json()
        except ValueError as exc:
            raise AIProviderError("provider returned non-JSON envelope") from exc
        content = ((body.get("message") or {}).get("content")) or ""
        if not content.strip():
            raise AIProviderError("empty completion")
        return AIClientResult(
            text=content,
            tokens_used=int(body.get("eval_count") or 0) + int(body.get("prompt_eval_count") or 0),
            raw=body,
        )

    def health_check(self) -> tuple[bool, str]:
        try:
            response = httpx.get(f"{self.base_url}/api/tags", timeout=5.0)
        except httpx.HTTPError as exc:
            return False, f"Ollama unreachable at {self.base_url}: {exc}"
        if response.status_code != 200:
            return False, f"Ollama returned HTTP {response.status_code}"
        try:
            names = [m.get("name", "") for m in response.json().get("models", [])]
        except ValueError:
            return True, "reachable"
        if self.model in names:
            return True, f"model {self.model} available"
        return False, f"reachable, but model '{self.model}' is not pulled (available: {', '.join(names[:5]) or 'none'})"
