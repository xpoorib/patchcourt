"""Analyzer registry: build, select and run the deterministic engine."""

from __future__ import annotations

from collections.abc import Iterable

from patchcourt.analyzers.base import Analyzer, AnalyzerResult
from patchcourt.analyzers.bugs import BugPatternAnalyzer
from patchcourt.analyzers.dependencies import DependencyChangeAnalyzer
from patchcourt.analyzers.duplicates import DuplicateFindingDetector
from patchcourt.analyzers.languages import LanguageDetector
from patchcourt.analyzers.secrets import SecretScanner
from patchcourt.analyzers.static import StaticCheckAnalyzer
from patchcourt.core.context import ReviewContext
from patchcourt.models.config import RepositoryConfig
from patchcourt.utils.logging import get_logger

log = get_logger("analyzers.registry")

#: Analyzers run by default, in a sensible order (cheap → expensive).
DEFAULT_ANALYZERS: tuple[type[Analyzer], ...] = (
    LanguageDetector,
    BugPatternAnalyzer,
    StaticCheckAnalyzer,
    SecretScanner,
    DependencyChangeAnalyzer,
)


def available_analyzers() -> dict[str, type[Analyzer]]:
    return {cls.name: cls for cls in DEFAULT_ANALYZERS}


def build_default_analyzers(
    config: RepositoryConfig | None = None,
    *,
    include: Iterable[str] | None = None,
    exclude: Iterable[str] | None = None,
) -> list[Analyzer]:
    """Instantiate analyzers honouring config toggles and explicit filters."""
    selected = set(include) if include else None
    excluded = set(exclude or ())
    analyzers: list[Analyzer] = []
    for cls in DEFAULT_ANALYZERS:
        if selected is not None and cls.name not in selected:
            continue
        if cls.name in excluded:
            continue
        if config is not None:
            if cls.name == "static" and not config.enable_static_checks:
                continue
            if cls.name == "secrets" and not config.enable_secret_scan:
                continue
            if cls.name == "dependencies" and not config.enable_dependency_scan:
                continue
        analyzers.append(cls())
    return analyzers


def run_analyzers(analyzers: Iterable[Analyzer], context: ReviewContext) -> list[AnalyzerResult]:
    """Run analyzers sequentially, isolating failures."""
    results: list[AnalyzerResult] = []
    for analyzer in analyzers:
        result = analyzer.run(context)
        if result.errors:
            log.warning("analyzer %s reported errors: %s", analyzer.name, result.errors)
        results.append(result)
    return results


def register_custom(analyzer_cls: type[Analyzer], name: str | None = None) -> None:
    """Public extension point for third-party analyzers."""
    global DEFAULT_ANALYZERS
    key = name or analyzer_cls.name
    existing = {c.name for c in DEFAULT_ANALYZERS}
    if key in existing:
        raise ValueError(f"analyzer already registered: {key}")
    DEFAULT_ANALYZERS = (*DEFAULT_ANALYZERS, analyzer_cls)


def duplicate_detector() -> DuplicateFindingDetector:
    return DuplicateFindingDetector()
