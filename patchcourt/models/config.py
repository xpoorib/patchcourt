"""Repository configuration (``.patchcourt.toml``) and verdict rules.

Configuration precedence (highest wins):

1. CLI flags
2. Environment variables (``PATCHCOURT_*``)
3. ``.patchcourt.toml`` at the repository root
4. Built-in defaults

Secrets are only ever read from the environment — never from the config
file, and never written back to disk.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from patchcourt.models.finding import Severity


class VerdictRules(BaseModel):
    """Transparent, configurable rules mapping findings to verdicts.

    Defaults encode PatchCourt's opinion:

    * a *confirmed* CRITICAL blocks the merge outright (REJECTED);
    * confirmed HIGH issues request changes, unless the project opts to
      treat them as warnings;
    * findings that are still unverified never block — they can at most
      produce APPROVED_WITH_WARNINGS or INCONCLUSIVE;
    * if a large share of findings is unresolved, the honest outcome is
      INCONCLUSIVE rather than a guess.
    """

    model_config = ConfigDict(extra="forbid")

    reject_on_confirmed_critical: bool = True
    request_changes_on_confirmed_high: bool = True
    request_changes_on_confirmed_medium: bool = False
    block_on_unverified: bool = False
    warn_on_unverified_high: bool = True
    warn_on_confirmed_low: bool = True
    inconclusive_when_unresolved_ratio: float = Field(default=0.6, ge=0.0, le=1.0)
    inconclusive_min_findings: int = Field(default=3, ge=1)
    approved_min_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    #: Findings at or above this severity that are unverified cap the verdict.
    inconclusive_unverified_severity: Severity = Severity.HIGH
    ignore_categories: list[str] = Field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class AIConfig(BaseModel):
    """Provider-independent AI settings.  A key is never mandatory."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    provider: str = "ollama"  # ollama | openai | custom | disabled
    model: str = "qwen2.5-coder:7b"
    base_url: str | None = None
    api_key_env: str = "PATCHCOURT_AI_API_KEY"
    timeout_seconds: float = Field(default=60.0, ge=1.0, le=600.0)
    max_retries: int = Field(default=2, ge=0, le=10)
    max_tokens: int = Field(default=2048, ge=64, le=32000)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_context_chars: int = Field(default=24000, ge=2000, le=200000)
    #: Refuse to send any content that still looks like a secret.
    block_on_secret_leak: bool = True
    send_file_contents: bool = False


class LimitsConfig(BaseModel):
    """Resource guards for analysing untrusted repositories."""

    model_config = ConfigDict(extra="forbid")

    max_files: int = Field(default=300, ge=1, le=10000)
    max_diff_lines: int = Field(default=20000, ge=100, le=1000000)
    max_file_bytes: int = Field(default=512_000, ge=1024, le=50_000_000)
    git_timeout_seconds: int = Field(default=30, ge=1, le=600)
    analyzer_timeout_seconds: int = Field(default=60, ge=1, le=600)
    max_findings: int = Field(default=500, ge=1, le=10000)


class GitHubConfig(BaseModel):
    """GitHub integration settings; tokens come from the environment only."""

    model_config = ConfigDict(extra="forbid")

    token_env: str = "GITHUB_TOKEN"
    api_url: str = "https://api.github.com"
    publish_comment: bool = False
    publish_inline: bool = False
    require_confirmation: bool = True
    max_inline_comments: int = Field(default=20, ge=0, le=100)
    label: str = "patchcourt"


class RepositoryConfig(BaseModel):
    """Aggregate configuration for a repository."""

    model_config = ConfigDict(extra="forbid")

    verdict: VerdictRules = Field(default_factory=VerdictRules)
    ai: AIConfig = Field(default_factory=AIConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    github: GitHubConfig = Field(default_factory=GitHubConfig)
    #: Globs treated as ignored when analysing the changeset.
    ignore_paths: list[str] = Field(
        default_factory=lambda: [
            "*.lock",
            "package-lock.json",
            "poetry.lock",
            "yarn.lock",
            "*.min.js",
            "*.min.css",
            "*.svg",
            "*.png",
            "*.jpg",
            "*.jpeg",
            "*.gif",
            "*.ico",
            "*.pdf",
            "*.zip",
            "*.tar.gz",
            "vendor/**",
            "node_modules/**",
            ".venv/**",
            "dist/**",
            "build/**",
        ]
    )
    min_confidence: float = Field(default=0.3, ge=0.0, le=1.0)
    fail_on_severity: Severity = Severity.HIGH
    #: Deterministic engine toggles (all default to on; they need no AI).
    enable_static_checks: bool = True
    enable_secret_scan: bool = True
    enable_dependency_scan: bool = True
    enable_external_scanners: bool = False
    enable_prompt_injection_scan: bool = True
    sample_seed: int = 0

    @field_validator("ignore_paths", "verdict")
    @classmethod
    def _no_write(cls, v: Any) -> Any:
        return v


class ConfigFile(BaseModel):
    """The on-disk TOML document."""

    model_config = ConfigDict(extra="forbid")

    patchcourt: RepositoryConfig = Field(default_factory=RepositoryConfig)

    @classmethod
    def load(cls, path: Path) -> ConfigFile:
        import tomllib

        data = tomllib.loads(path.read_text(encoding="utf-8"))
        section = data.get("patchcourt")
        if section is None:  # allow top-level keys as well
            section = data
        return cls(patchcourt=RepositoryConfig.model_validate(section))

    def to_toml(self) -> str:
        """Serialise a commented starter configuration (never includes secrets)."""

        def dump_section(name: str, model: BaseModel, comment: str) -> list[str]:
            lines = [f"[patchcourt.{name}]", f"# {comment}"]
            for field_name, value in model.model_dump(mode="json").items():
                if isinstance(value, dict):
                    continue
                if value is None:
                    # TOML has no null; emit an empty string and note the default.
                    lines.append(f"# {field_name.ljust(34)} = (unset)")
                    continue
                if isinstance(value, bool):
                    rendered = "true" if value else "false"
                elif isinstance(value, list):
                    rendered = "[" + ", ".join(_toml_str(v) for v in value) + "]"
                elif isinstance(value, str):
                    rendered = _toml_str(value)
                else:
                    rendered = str(value)
                lines.append(f"{field_name.ljust(36)} = {rendered}")
            return lines

        lines = [
            "# PatchCourt repository configuration",
            "# Everything here is optional; defaults are shown.",
            "# Secrets are read from environment variables, never from this file.",
            f"# AI API key variable: {RepositoryConfig().ai.api_key_env}",
            "",
        ]
        lines += dump_section("verdict", self.patchcourt.verdict, "Verdict policy")
        lines += ["", *dump_section("ai", self.patchcourt.ai, "Optional AI providers")]
        lines += ["", *dump_section("limits", self.patchcourt.limits, "Resource guards")]
        lines += ["", *dump_section("github", self.patchcourt.github, "GitHub integration")]
        lines += [
            "",
            "[patchcourt]",
            f"min_confidence = {self.patchcourt.min_confidence}",
            f"fail_on_severity = {_toml_str(self.patchcourt.fail_on_severity.value)}",
            "ignore_paths = [" + ", ".join(_toml_str(p) for p in self.patchcourt.ignore_paths) + "]",
            "",
        ]
        return "\n".join(lines)


def _toml_str(value: Any) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def env_overrides(config: RepositoryConfig) -> RepositoryConfig:
    """Apply ``PATCHCOURT_*`` environment overrides (keys are never read)."""
    update: dict[str, Any] = {}
    ai_update: dict[str, Any] = {}
    if v := os.environ.get("PATCHCOURT_AI_PROVIDER"):
        ai_update["provider"] = v
        ai_update["enabled"] = v.lower() not in ("disabled", "none", "off")
    if v := os.environ.get("PATCHCOURT_AI_MODEL"):
        ai_update["model"] = v
    if v := os.environ.get("PATCHCOURT_AI_BASE_URL"):
        ai_update["base_url"] = v
    if v := os.environ.get("PATCHCOURT_AI_TIMEOUT"):
        try:
            ai_update["timeout_seconds"] = float(v)
        except ValueError:
            pass
    if v := os.environ.get("PATCHCOURT_AI_DISABLED") and v.lower() in ("1", "true", "yes"):
        ai_update["enabled"] = False
    if v := os.environ.get("PATCHCOURT_MIN_CONFIDENCE"):
        try:
            update["min_confidence"] = float(v)
        except ValueError:
            pass
    if ai_update:
        update["ai"] = config.ai.model_copy(update=ai_update)
    return config.model_copy(update=update) if update else config


def default_config() -> RepositoryConfig:
    return RepositoryConfig()


def load_config(
    repo_root: Path | None = None,
    *,
    apply_env: bool = True,
) -> RepositoryConfig:
    """Load ``.patchcourt.toml`` if present, then apply environment overrides."""
    config = default_config()
    if repo_root is not None:
        for name in (".patchcourt.toml", "patchcourt.toml"):
            candidate = repo_root / name
            if candidate.is_file():
                try:
                    config = ConfigFile.load(candidate).patchcourt
                except Exception as exc:
                    raise ConfigError(f"invalid config {candidate}: {exc}") from exc
                break
    return env_overrides(config) if apply_env else config


class ConfigError(ValueError):
    """Raised when a configuration file cannot be parsed."""
