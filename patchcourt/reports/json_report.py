"""Stable, machine-readable JSON output.

The schema is versioned (``schema_version``) so consuming CI systems can
depend on field names.  Every string passes through redaction.
"""

from __future__ import annotations

import json
from typing import Any

from patchcourt.models.report import ReviewReport
from patchcourt.utils.redaction import redact


def _clean(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def report_to_dict(report: ReviewReport) -> dict[str, Any]:
    payload = {
        "schema_version": report.schema_version,
        "tool": {"name": "patchcourt", "version": report.tool_version},
        "id": report.id,
        "created_at": report.created_at.isoformat(),
        "repository": report.repository,
        "target": report.target_description,
        "base_ref": report.base_ref,
        "head_ref": report.head_ref,
        "head_sha": report.head_sha,
        "commits": report.commits,
        "files": report.files,
        "languages": report.languages,
        "verdict": {
            "value": report.verdict.verdict.value,
            "rationale": report.verdict.rationale,
            "confidence": report.verdict.confidence,
            "blocking_findings": report.verdict.blocking_findings,
            "unresolved": report.verdict.unresolved,
            "recommended_actions": report.verdict.recommended_actions,
            "rule_trace": report.verdict.rule_trace,
        },
        "status": report.status.value,
        "summary": report.summary,
        "ai": {
            "enabled": report.ai_enabled,
            "provider": report.ai_provider,
            "model": report.ai_model,
        },
        "stats": report.stats.model_dump(mode="json"),
        "agents": [agent.model_dump(mode="json") for agent in report.agents],
        "cross_examination": [c.model_dump(mode="json") for c in report.cross_examination],
        "findings": [_finding(f) for f in report.sorted_findings()],
        "refuted_findings": [_finding(f) for f in report.refuted_findings],
        "duplicates_merged": report.duplicates_merged,
        "warnings": report.warnings,
        "metadata": report.metadata,
    }
    return _clean(payload)


def _finding(finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "title": finding.title,
        "category": finding.category.value,
        "severity": finding.severity.value,
        "confidence": finding.confidence,
        "effective_confidence": finding.effective_confidence,
        "description": finding.description,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "location": finding.location,
        "evidence": [
            {
                "kind": ev.kind.value,
                "summary": ev.summary,
                "detail": ev.detail,
                "file_path": ev.file_path,
                "line_start": ev.line_start,
                "source_ref": ev.source_ref,
            }
            for ev in finding.evidence
        ],
        "reviewer": finding.reviewer.value,
        "counterarguments": finding.counterarguments,
        "recommendation": finding.recommendation,
        "verification_status": finding.verification_status.value,
        "source": finding.source,
        "rule_id": finding.rule_id,
        "tags": finding.tags,
    }


def render_json(report: ReviewReport, *, indent: int | None = 2) -> str:
    return json.dumps(report_to_dict(report), indent=indent, ensure_ascii=False)
