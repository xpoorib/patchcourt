"""AI provider layer — tested entirely offline with fakes.

The contract: a broken, slow, hostile or unavailable provider degrades to
deterministic mode and can never influence a verdict on its own.
"""

from __future__ import annotations

import json

import httpx
import pytest

from patchcourt.ai.base import (
    AIClientResult,
    AIProviderClient,
    AIProviderError,
    AISettings,
    ChatMessage,
    extract_json,
)
from patchcourt.ai.factory import build_client, build_settings, resolve_api_key
from patchcourt.ai.providers.ollama import OllamaClient
from patchcourt.ai.providers.openai_compatible import OpenAICompatibleClient
from patchcourt.models.config import AIConfig


class FakeClient(AIProviderClient):
    """Deterministic stand-in for a real provider."""

    provider_name = "fake"

    def __init__(self, settings, responses, *, raises=None):
        super().__init__(settings)
        self.responses = list(responses)
        self.raises = raises
        self.seen_messages: list[list[ChatMessage]] = []

    def _complete(self, messages):
        self.seen_messages.append(list(messages))
        # ``raises`` is a queue of exceptions to raise on successive attempts;
        # once it is empty the client behaves normally.
        if isinstance(self.raises, list) and self.raises:
            raise self.raises.pop(0)
        if isinstance(self.raises, Exception):
            raise self.raises
        text = self.responses.pop(0) if self.responses else "{}"
        return AIClientResult(text=text, tokens_used=10)


def settings(**overrides) -> AISettings:
    base = {"provider": "fake", "model": "test", "max_retries": 2, "timeout_seconds": 5.0}
    base.update(overrides)
    return AISettings(**base)


class TestRetriesAndFailures:
    def test_retries_then_succeeds(self):
        client = FakeClient(
            settings(),
            ['{"ok": true}'],
            raises=[AIProviderError("timeout"), AIProviderError("timeout")],
        )
        result = client.chat([ChatMessage("user", "hi")])
        assert result.data == {"ok": True}
        assert result.attempts == 3

    def test_exhausted_retries_raise(self):
        client = FakeClient(settings(max_retries=1), [], raises=AIProviderError("down"))
        with pytest.raises(AIProviderError):
            client.chat([ChatMessage("user", "hi")])

    def test_unexpected_exception_is_contained(self):
        client = FakeClient(settings(max_retries=0), [], raises=ValueError("bug"))
        with pytest.raises(AIProviderError):
            client.chat([ChatMessage("user", "hi")])
        assert client.failures >= 1

    def test_malformed_json_is_retried_then_raises(self):
        client = FakeClient(settings(max_retries=0), ["not json at all"])
        with pytest.raises(AIProviderError):
            client.chat([ChatMessage("user", "hi")])


class TestStructuredOutput:
    @pytest.mark.parametrize(
        "text",
        [
            '{"verdict": "APPROVED"}',
            '```json\n{"verdict": "APPROVED"}\n```',
            'Sure, here is the JSON:\n{"verdict": "APPROVED"}\nHope that helps!',
        ],
    )
    def test_json_extraction_variants(self, text):
        assert extract_json(text) == {"verdict": "APPROVED"}

    def test_non_object_json_rejected(self):
        assert extract_json("[1, 2, 3]") is None

    def test_garbage_rejected(self):
        assert extract_json("<html>error</html>") is None


class TestSanitisation:
    def test_secrets_redacted_before_sending(self):
        client = FakeClient(settings(), ['{"ok": true}'])
        client.chat([ChatMessage("user", "key is AKIAIOSFODNN7EXAMPLE")])
        sent = client.seen_messages[0][0].content
        assert "AKIAIOSFODNN7EXAMPLE" not in sent
        assert "REDACTED" in sent

    def test_context_cap_enforced(self):
        client = FakeClient(settings(max_context_chars=1000), ['{"ok": true}'])
        client.chat([ChatMessage("user", "a" * 50000)])
        assert len(client.seen_messages[0][0].content) < 1500

    def test_settings_repr_hides_key(self):
        s = settings(api_key="sk-super-secret-value")
        assert "sk-super-secret-value" not in repr(s)
        assert "set" in repr(s)


class TestFactory:
    def test_ollama_needs_no_key(self, monkeypatch):
        monkeypatch.delenv("PATCHCOURT_AI_API_KEY", raising=False)
        client = build_client(AIConfig(provider="ollama", model="llama3"))
        assert isinstance(client, OllamaClient)
        assert client.settings.api_key is None

    def test_openai_reads_key_from_env(self, monkeypatch):
        monkeypatch.setenv("PATCHCOURT_AI_API_KEY", "sk-test")
        client = build_client(AIConfig(provider="openai", model="gpt-4o-mini"))
        assert isinstance(client, OpenAICompatibleClient)
        assert client.settings.api_key == "sk-test"

    def test_openai_without_key_still_builds(self, monkeypatch):
        """Local servers are unauthenticated; a missing key must not crash."""
        monkeypatch.delenv("PATCHCOURT_AI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        client = build_client(AIConfig(provider="openai", model="local-model"))
        assert client.settings.api_key is None

    def test_custom_requires_base_url(self):
        with pytest.raises(AIProviderError):
            build_client(AIConfig(provider="custom", base_url=None))

    def test_custom_provider(self):
        client = build_client(AIConfig(provider="custom", base_url="http://localhost:8080/v1", model="m"))
        assert client.provider_name == "custom"

    def test_disabled_provider_refuses(self):
        with pytest.raises(AIProviderError):
            build_client(AIConfig(provider="disabled"))

    def test_unknown_provider(self):
        with pytest.raises(AIProviderError):
            build_client(AIConfig(provider="nonsense"))

    def test_key_resolution_order(self, monkeypatch):
        monkeypatch.setenv("PATCHCOURT_AI_API_KEY", "primary")
        monkeypatch.setenv("OPENAI_API_KEY", "secondary")
        assert resolve_api_key(AIConfig(), "openai") == "primary"
        monkeypatch.delenv("PATCHCOURT_AI_API_KEY")
        assert resolve_api_key(AIConfig(), "openai") == "secondary"

    def test_settings_defaults(self):
        s = build_settings(AIConfig(provider="ollama", model="qwen"))
        assert s.base_url == "http://localhost:11434"
        assert s.temperature <= 0.2  # deterministic-leaning default


class TestHttpProviders:
    """Providers are exercised through a mocked transport; no sockets open."""

    def _with_transport(self, client, payload, status=200):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(status, json=payload)

        transport = httpx.MockTransport(handler)
        client._client = httpx.Client(transport=transport, base_url=client.base_url)
        return client

    def test_ollama_response_parsed(self, monkeypatch):
        captured = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["body"] = json.loads(request.content)
            return httpx.Response(200, json={"message": {"content": '{"findings": []}'}, "eval_count": 12})

        client = OllamaClient(settings(provider="ollama", model="qwen"))
        original_post = httpx.post

        def fake_post(url, **kwargs):
            captured["url"] = url
            captured["payload"] = kwargs["json"]
            return httpx.Response(200, json={"message": {"content": '{"x": 1}'}, "eval_count": 5})

        monkeypatch.setattr(httpx, "post", fake_post)
        result = client._complete([ChatMessage("user", "hi")])
        assert result.text == '{"x": 1}'
        assert captured["url"].endswith("/api/chat")
        assert captured["payload"]["format"] == "json"
        assert captured["payload"]["stream"] is False
        monkeypatch.setattr(httpx, "post", original_post)

    def test_ollama_timeout_raises_provider_error(self, monkeypatch):
        def fake_post(*args, **kwargs):
            raise httpx.TimeoutException("timed out")

        monkeypatch.setattr(httpx, "post", fake_post)
        with pytest.raises(AIProviderError, match="timeout"):
            OllamaClient(settings(provider="ollama"))._complete([ChatMessage("user", "hi")])

    def test_ollama_missing_model_message(self, monkeypatch):
        monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(404, text="model not found"))
        with pytest.raises(AIProviderError, match="ollama pull"):
            OllamaClient(settings(provider="ollama", model="ghost"))._complete([ChatMessage("user", "hi")])

    def test_openai_auth_error_is_clear(self, monkeypatch):
        monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(401, text="bad key"))
        client = OpenAICompatibleClient(settings(provider="openai", api_key="x"))
        with pytest.raises(AIProviderError, match="authentication failed"):
            client._complete([ChatMessage("user", "hi")])

    def test_openai_rate_limit(self, monkeypatch):
        monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(429, text="slow down"))
        client = OpenAICompatibleClient(settings(provider="openai"))
        with pytest.raises(AIProviderError, match="rate limited"):
            client._complete([ChatMessage("user", "hi")])

    def test_openai_success(self, monkeypatch):
        body = {
            "choices": [{"message": {"content": '{"findings": []}'}}],
            "usage": {"total_tokens": 42},
        }
        monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(200, json=body))
        client = OpenAICompatibleClient(settings(provider="openai"))
        result = client._complete([ChatMessage("user", "hi")])
        assert result.data is None
        assert result.tokens_used == 42

    def test_health_check_reports_unreachable(self, monkeypatch):
        def boom(*args, **kwargs):
            raise httpx.ConnectError("refused")

        monkeypatch.setattr(httpx, "get", boom)
        ok, message = OllamaClient(settings(provider="ollama")).health_check()
        assert not ok
        assert "unreachable" in message.lower() or "refused" in message.lower()


class TestClientStats:
    def test_usage_tracked(self):
        client = FakeClient(settings(), ['{"a": 1}', '{"b": 2}'])
        client.chat([ChatMessage("user", "one")])
        client.chat([ChatMessage("user", "two")])
        stats = client.stats()
        assert stats["calls"] == 2
        assert stats["tokens"] == 20
        assert stats["provider"] == "fake"
