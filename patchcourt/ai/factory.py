"""Provider factory: turns configuration into a ready client.

Key resolution order for API keys (never from config files):

1. the variable named by ``AIConfig.api_key_env`` (default ``PATCHCOURT_AI_API_KEY``);
2. provider-native variables (``OPENAI_API_KEY``, ``ANTHROPIC_API_KEY``).

If no key is present and the provider requires one, we raise a clear error so
the CLI can fall back to deterministic mode.
"""

from __future__ import annotations

import os

from patchcourt.ai.base import AIProviderClient, AIProviderError, AISettings
from patchcourt.ai.providers.ollama import OllamaClient
from patchcourt.ai.providers.openai_compatible import OpenAICompatibleClient
from patchcourt.models.config import AIConfig

#: Providers that work without a key.
KEYLESS_PROVIDERS = {"ollama", "custom", "disabled"}
#: Default base URLs per provider.
PROVIDER_DEFAULTS = {
    "ollama": "http://localhost:11434",
    "openai": "https://api.openai.com/v1",
}


def resolve_api_key(config: AIConfig, provider: str) -> str | None:
    for variable in (
        config.api_key_env,
        "OPENAI_API_KEY" if provider == "openai" else "",
        "ANTHROPIC_API_KEY" if provider == "anthropic" else "",
    ):
        if variable and (value := os.environ.get(variable)):
            return value
    return None


def build_settings(config: AIConfig, *, provider: str | None = None) -> AISettings:
    selected = (provider or config.provider or "ollama").lower()
    if selected in ("disabled", "none", "off"):
        raise AIProviderError("AI is disabled by configuration")
    return AISettings(
        provider=selected,
        model=config.model,
        base_url=config.base_url or PROVIDER_DEFAULTS.get(selected),
        api_key=resolve_api_key(config, selected),
        timeout_seconds=config.timeout_seconds,
        max_retries=config.max_retries,
        max_tokens=config.max_tokens,
        temperature=config.temperature,
        max_context_chars=config.max_context_chars,
        block_on_secret_leak=config.block_on_secret_leak,
    )


def build_client(config: AIConfig, *, provider: str | None = None) -> AIProviderClient:
    """Instantiate a client. Raises :class:`AIProviderError` on misconfiguration."""
    settings = build_settings(config, provider=provider)
    selected = settings.provider
    if selected == "ollama":
        return OllamaClient(settings)
    if selected == "openai":
        return OpenAICompatibleClient(settings, provider_name="openai")
    if selected == "custom":
        if not settings.base_url:
            raise AIProviderError("provider 'custom' requires ai.base_url (an OpenAI-compatible endpoint)")
        return OpenAICompatibleClient(settings, provider_name="custom")
    if selected in ("vllm", "lmstudio", "openrouter", "groq", "together"):
        if selected == "openrouter" and not settings.base_url:
            settings.base_url = "https://openrouter.ai/api/v1"
        if selected == "groq" and not settings.base_url:
            settings.base_url = "https://api.groq.com/openai/v1"
        if selected == "together" and not settings.base_url:
            settings.base_url = "https://api.together.xyz/v1"
        if selected in ("vllm", "lmstudio") and not settings.base_url:
            settings.base_url = "http://localhost:8000/v1" if selected == "vllm" else "http://localhost:1234/v1"
        return OpenAICompatibleClient(settings, provider_name=selected)
    raise AIProviderError(f"unknown AI provider: {selected}")
