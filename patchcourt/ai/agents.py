"""Bridge between agents and AI providers.

Two responsibilities:

* build the isolated, sanitised prompt for a role;
* parse the model's JSON into :class:`Finding` objects — **all** marked
  ``source="model"`` and ``UNVERIFIED``. They are claims, not conclusions, and
  the evidence validator must corroborate them before the Judge can weigh them.

Anything that fails schema validation is dropped and counted, never coerced.
"""

from __future__ import annotations

import json
from typing import Any

from patchcourt.agents.prompts import system_prompt, user_prompt
from patchcourt.ai.base import AIProviderClient, AIProviderError, ChatMessage
from patchcourt.core.context import ReviewContext
from patchcourt.models.agents import AgentOpinion, AgentRole
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.utils.injection import sanitize_for_prompt, sanitize_repository_content
from patchcourt.utils.logging import get_logger
from patchcourt.utils.redaction import redact

log = get_logger("ai.agents")

_ROLE_TO_REVIEWER = {
    AgentRole.PROSECUTOR: ReviewerName.PROSECUTOR,
    AgentRole.DEFENDER: ReviewerName.DEFENDER,
    AgentRole.SECURITY: ReviewerName.SECURITY,
    AgentRole.TEST_ENGINEER: ReviewerName.TEST_ENGINEER,
}

_MAX_MODEL_FINDINGS = 12


def _coerce_enum(value: Any, enum_cls, default):
    try:
        return enum_cls(str(value).strip().upper()) if enum_cls is Severity else enum_cls(str(value).strip().lower())
    except ValueError:
        return default


def _parse_evidence(raw: Any, *, file_path: str | None) -> list[Evidence]:
    evidence: list[Evidence] = []
    if not isinstance(raw, list):
        return evidence
    for item in raw[:6]:
        if not isinstance(item, dict):
            continue
        kind_raw = str(item.get("kind", "model_reasoning")).lower()
        kind = _coerce_enum(kind_raw, EvidenceKind, EvidenceKind.MODEL_REASONING)
        summary = str(item.get("summary") or "").strip()
        if not summary:
            continue
        detail = str(item.get("detail") or "")[:3000]
        path = item.get("file_path") or file_path
        if path in ("null", "None", ""):
            path = file_path
        line = item.get("line_start")
        try:
            line_int = int(line) if line not in (None, "null", "") else None
        except (TypeError, ValueError):
            line_int = None
        try:
            evidence.append(
                Evidence(
                    kind=kind,
                    summary=redact(summary)[:900],
                    detail=redact(detail),
                    file_path=str(path) if path else None,
                    line_start=line_int if line_int and line_int > 0 else None,
                    source_ref="ai:model",
                )
            )
        except Exception:
            # One malformed evidence item must not abort the whole finding.
            continue
    return evidence


def parse_model_findings(
    data: dict[str, Any],
    *,
    role: AgentRole,
    diff_paths: set[str],
    context: ReviewContext,
) -> tuple[list[Finding], int]:
    """Convert provider JSON into unverified findings. Returns (findings, dropped)."""
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        return [], 0
    reviewer = _ROLE_TO_REVIEWER.get(role, ReviewerName.PROSECUTOR)
    findings: list[Finding] = []
    dropped = 0
    for index, item in enumerate(raw_findings[:_MAX_MODEL_FINDINGS], start=1):
        try:
            if not isinstance(item, dict):
                dropped += 1
                continue
            title = str(item.get("title") or "").strip()
            description = str(item.get("description") or "").strip()
            recommendation = str(item.get("recommendation") or "").strip()
            if len(title) < 6 or len(description) < 20 or not recommendation:
                dropped += 1
                continue
            file_path = item.get("file_path")
            if file_path in ("null", "None", ""):
                file_path = None
            if file_path is not None:
                file_path = str(file_path).replace("\\", "/").lstrip("./")
                if file_path not in diff_paths:
                    # Model invented or misremembered a path: drop it. This is
                    # exactly the hallucination class the validator exists for.
                    dropped += 1
                    continue
            line_start = item.get("line_start")
            try:
                line_start = int(line_start) if line_start not in (None, "null", "") else None
            except (TypeError, ValueError):
                line_start = None
            line_end = item.get("line_end")
            try:
                line_end = int(line_end) if line_end not in (None, "null", "") else None
            except (TypeError, ValueError):
                line_end = None
            evidence = _parse_evidence(item.get("evidence"), file_path=file_path)
            if not evidence:
                dropped += 1
                continue
            confidence = item.get("confidence", 0.5)
            try:
                confidence = float(confidence)
            except (TypeError, ValueError):
                confidence = 0.5
            if confidence > 1.0:
                confidence = confidence / 100.0 if confidence <= 100 else 1.0
            severity = _coerce_enum(item.get("severity", "MEDIUM"), Severity, Severity.MEDIUM)
            category = _coerce_enum(item.get("category", "bug"), Category, Category.BUG)
            findings.append(
                Finding(
                    id=f"ai-{role.value[:4]}-{index:03d}",
                    title=redact(title)[:200],
                    category=category,
                    severity=severity,
                    confidence=max(0.05, min(0.95, confidence)),
                    description=redact(description)[:8000],
                    file_path=file_path,
                    line_start=line_start if line_start and line_start > 0 else None,
                    line_end=line_end if line_end and line_end > 0 else None,
                    evidence=evidence,
                    reviewer=reviewer,
                    recommendation=redact(recommendation)[:2000],
                    verification_status=FindingStatus.UNVERIFIED,
                    source="model",
                    rule_id=f"ai-{role.value}",
                    tags=["ai"],
                )
            )
        except Exception:
            dropped += 1
    return findings, dropped


def request_opinion(
    client: AIProviderClient,
    role: AgentRole,
    context: ReviewContext,
    *,
    deterministic: list[dict],
    allegations: list[dict] | None = None,
) -> AgentOpinion | None:
    """Ask a model for a role-specific opinion. Returns ``None`` when unusable."""
    sanitized_diff = sanitize_for_prompt(
        context.diff_excerpt(max_chars=client.settings.max_context_chars // 2),
        label="untrusted-diff",
    )
    summary = sanitize_for_prompt(context.redacted_summary(), label="untrusted-context")
    prompt = user_prompt(
        role,
        context_summary=summary,
        diff_excerpt=sanitized_diff,
        deterministic_findings=deterministic,
        allegations=allegations,
    )
    messages = [
        ChatMessage(role="system", content=system_prompt(role)),
        ChatMessage(role="user", content=prompt),
    ]
    try:
        result = client.chat(messages, expect_json=True)
    except AIProviderError as exc:
        # The pipeline also guards this, but the function's contract promises
        # None on unusable output — honour it for every caller.
        log.warning("AI opinion for %s unavailable: %s", role.value, exc)
        return None
    if not result.data:
        return None
    diff_paths = set(context.changeset.changed_paths)
    findings, dropped = parse_model_findings(result.data, role=role, diff_paths=diff_paths, context=context)
    statement = redact(str(result.data.get("statement") or ""))[:2000]
    concerns = [redact(str(c))[:300] for c in (result.data.get("concerns") or []) if isinstance(c, str)][:10]
    if dropped:
        concerns.append(f"{dropped} model finding(s) discarded during schema/location validation")
    return AgentOpinion(
        agent=role,
        statement=statement or f"{role.display} (AI) returned no summary.",
        findings=findings,
        concerns=concerns,
        focus_areas=["ai reasoning"],
        mode="ai",
    )


def request_judgment(client: AIProviderClient, context: ReviewContext, findings: list[dict]) -> dict[str, Any] | None:
    """Ask a model to comment on the case file. Advisory only — never decisive."""
    prompt = user_prompt(
        AgentRole.JUDGE,
        context_summary=sanitize_for_prompt(context.redacted_summary(), label="untrusted-context"),
        diff_excerpt=sanitize_repository_content(
            context.diff_excerpt(max_chars=client.settings.max_context_chars // 3),
            label="untrusted-diff",
        ),
        deterministic_findings=findings,
    )
    messages = [
        ChatMessage(role="system", content=system_prompt(AgentRole.JUDGE)),
        ChatMessage(role="user", content=prompt),
    ]
    try:
        result = client.chat(messages, expect_json=True)
    except Exception as exc:
        log.warning("AI judge pass failed: %s", exc)
        return None
    return result.data


def describe_client(client: AIProviderClient | None) -> str:
    if client is None:
        return "deterministic only"
    return f"{client.provider_name}/{client.model}"


__all__ = ["describe_client", "json", "parse_model_findings", "request_judgment", "request_opinion"]
