"""OpenAI-compatible chat completions (OpenAI, Azure, OpenRouter, vLLM, LM Studio…).

The API key is optional: local servers such as LM Studio or vLLM accept
unauthenticated requests. The key is read from the environment by the factory
and is never written to disk or included in logs.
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

DEFAULT_BASE = "https://api.openai.com/v1"


class OpenAICompatibleClient(AIProviderClient):
    provider_name = "openai"

    def __init__(self, settings: AISettings, *, provider_name: str = "openai") -> None:
        super().__init__(settings)
        self.provider_name = provider_name
        self.base_url = (settings.base_url or DEFAULT_BASE).rstrip("/")

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.settings.api_key:
            headers["Authorization"] = f"Bearer {self.settings.api_key}"
        return headers

    def _complete(self, messages: list[ChatMessage]) -> AIClientResult:
        payload = {
            "model": self.model,
            "messages": [m.as_dict() for m in messages],
            "temperature": self.settings.temperature,
            "max_tokens": self.settings.max_tokens,
            "response_format": {"type": "json_object"},
        }
        try:
            response = httpx.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=self._headers(),
                timeout=self.settings.timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            raise AIProviderError(f"timeout after {self.settings.timeout_seconds}s") from exc
        except httpx.HTTPError as exc:
            raise AIProviderError(f"connection failed: {exc}") from exc

        if response.status_code in (401, 403):
            raise AIProviderError("authentication failed — check the API key environment variable")
        if response.status_code == 429:
            raise AIProviderError("rate limited by the provider")
        if response.status_code >= 400:
            # Some local servers reject response_format; retry without it once.
            if "response_format" in response.text and "response_format" in payload:
                payload.pop("response_format", None)
                return self._complete_without_format(messages, payload)
            raise AIProviderError(f"HTTP {response.status_code}: {response.text[:200]}")

        return self._parse(response.json())

    def _complete_without_format(self, messages: list[ChatMessage], payload: dict) -> AIClientResult:
        response = httpx.post(
            f"{self.base_url}/chat/completions",
            json=payload,
            headers=self._headers(),
            timeout=self.settings.timeout_seconds,
        )
        if response.status_code >= 400:
            raise AIProviderError(f"HTTP {response.status_code}: {response.text[:200]}")
        return self._parse(response.json())

    def _parse(self, body: dict) -> AIClientResult:
        try:
            choice = body["choices"][0]
            content = choice["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise AIProviderError("malformed completion envelope") from exc
        if not content.strip():
            raise AIProviderError("empty completion")
        usage = body.get("usage") or {}
        return AIClientResult(
            text=content,
            tokens_used=int(usage.get("total_tokens") or 0),
            raw=body,
        )

    def health_check(self) -> tuple[bool, str]:
        try:
            response = httpx.get(
                f"{self.base_url}/models",
                headers=self._headers(),
                timeout=5.0,
            )
        except httpx.HTTPError as exc:
            return False, f"endpoint unreachable: {exc}"
        if response.status_code in (200, 404):  # some servers do not expose /models
            return True, f"reachable at {self.base_url}"
        return False, f"HTTP {response.status_code} from {self.base_url}/models"
