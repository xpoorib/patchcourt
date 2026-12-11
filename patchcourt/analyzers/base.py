"""Analyzer contracts and the finding sink that enforces integrity."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from patchcourt.core.context import ReviewContext
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.utils.logging import get_logger

log = get_logger("analyzers")


class FindingSink:
    """Collects findings from one analyzer and guarantees uniqueness.

    The sink is the only way an analyzer can create findings during a run,
    which lets us enforce:

    * stable, collision-free ids;
    * at least one piece of evidence per finding;
    * a per-file cap so one pathological file cannot flood the report.
    """

    def __init__(self, analyzer_name: str, reviewer: ReviewerName, *, max_per_file: int = 25) -> None:
        self.analyzer_name = analyzer_name
        self.reviewer = reviewer
        self.max_per_file = max_per_file
        self._findings: list[Finding] = []
        self._counters: dict[str, int] = {}
        self._per_file: dict[str, int] = {}
        self.suppressed = 0

    def __len__(self) -> int:
        return len(self._findings)

    def __iter__(self):
        return iter(self._findings)

    @property
    def findings(self) -> list[Finding]:
        return list(self._findings)

    def _next_id(self, prefix: str) -> str:
        # Rule-specific prefixes ("static-shell-true") would produce ids like
        # "static-static-shell-true-001"; collapse the duplicated stem.
        parts = prefix.split("-")
        if len(parts) > 1 and parts[0] == self.analyzer_name:
            prefix = "-".join(parts[1:])
        n = self._counters.get(prefix, 0) + 1
        self._counters[prefix] = n
        return f"{prefix}-{n:03d}"

    def add(
        self,
        *,
        prefix: str,
        title: str,
        category: Category,
        severity: Severity,
        confidence: float,
        description: str,
        file_path: str | None = None,
        line_start: int | None = None,
        line_end: int | None = None,
        evidence: list[Evidence],
        recommendation: str,
        rule_id: str | None = None,
        tags: list[str] | None = None,
        status: FindingStatus = FindingStatus.VERIFIED,
        source: str = "deterministic",
    ) -> Finding | None:
        if not evidence:
            raise ValueError(f"{self.analyzer_name}: finding without evidence rejected")
        if file_path:
            seen = self._per_file.get(file_path, 0)
            if seen >= self.max_per_file:
                self.suppressed += 1
                return None
            self._per_file[file_path] = seen + 1
        finding = Finding(
            id=self._next_id(prefix),
            title=title[:200],
            category=category,
            severity=severity,
            confidence=round(float(confidence), 3),
            description=description,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end if line_end and line_end != line_start else line_start,
            evidence=evidence,
            reviewer=self.reviewer,
            recommendation=recommendation[:2000],
            verification_status=status,
            source=source,
            rule_id=rule_id or prefix,
            tags=tags or [],
        )
        self._findings.append(finding)
        return finding

    def add_line_evidence(
        self,
        *,
        file_path: str,
        line_start: int,
        text: str,
        summary: str,
        kind: EvidenceKind = EvidenceKind.DIFF_LINE,
        source_ref: str | None = None,
    ) -> Evidence:
        return Evidence(
            kind=kind,
            summary=summary,
            detail=text.strip()[:1500],
            file_path=file_path,
            line_start=line_start,
            source_ref=source_ref or self.analyzer_name,
        )


@dataclass
class AnalyzerResult:
    """Outcome of running one analyzer."""

    name: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_ms: int = 0
    skipped_reason: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors


class Analyzer(ABC):
    """Base class for deterministic analyzers.

    Subclasses implement :meth:`analyze` and may assume:

    * the context is read-only;
    * ``self.sink`` is fresh for every run;
    * they must never execute repository code.
    """

    #: Stable identifier used in findings and configuration.
    name: str = "analyzer"
    #: Short human description for ``patchcourt config`` and docs.
    description: str = ""
    reviewer: ReviewerName = ReviewerName.DETERMINISTIC
    #: Languages the analyzer understands; empty means "all".
    languages: tuple[str, ...] = ()

    def __init__(self) -> None:
        self.sink = FindingSink(self.name, self.reviewer)

    def supports(self, context: ReviewContext) -> bool:
        if not self.languages:
            return True
        present = set(context.languages)
        return bool(present & set(self.languages))

    @abstractmethod
    def analyze(self, context: ReviewContext) -> None:
        """Inspect the context and emit findings into ``self.sink``."""

    def run(self, context: ReviewContext) -> AnalyzerResult:
        started = time.perf_counter()
        self.sink = FindingSink(self.name, self.reviewer, max_per_file=context.config.limits.max_findings // 20 or 25)
        result = AnalyzerResult(name=self.name)
        if not self.supports(context):
            result.skipped_reason = f"no supported languages in change ({', '.join(self.languages)})"
            return result
        try:
            self.analyze(context)
        except Exception as exc:
            log.warning("analyzer %s failed: %s", self.name, exc)
            result.errors.append(f"{type(exc).__name__}: {exc}")
        result.findings = self.sink.findings
        if self.sink.suppressed:
            result.metadata["suppressed"] = str(self.sink.suppressed)
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        log.debug("analyzer %s produced %d findings in %dms", self.name, len(result.findings), result.duration_ms)
        return result
