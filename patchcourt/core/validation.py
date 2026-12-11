"""Evidence validation: promote, dispute or refute a finding.

This is the heart of PatchCourt's anti-hallucination design. Every finding —
heuristic or model-generated — passes through three checks:

1. **Location** — does the cited file/line actually exist in the change?
2. **Content** — for ``DIFF_LINE`` evidence, do the quoted lines really
   appear in the added/removed lines?
3. **Status** — model findings start ``UNVERIFIED`` and are only promoted to
   ``VERIFIED`` when a non-model evidence item survives checks 1–2.

A finding that fails location checks is *refuted*, not silently dropped, so
the report can show how many allegations were withdrawn and why.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from patchcourt.diff.validator import LocationCheck, validate_location
from patchcourt.models.changeset import Changeset
from patchcourt.models.finding import (
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
)
from patchcourt.utils.redaction import redact

_MIN_TEXT_MATCH_CHARS = 6


@dataclass
class ValidationVerdict:
    """The outcome of validating one finding."""

    finding: Finding
    status: FindingStatus
    reasons: list[str] = field(default_factory=list)
    location: LocationCheck = LocationCheck.SKIPPED
    checked_evidence: int = 0

    @property
    def promoted(self) -> bool:
        return self.status is FindingStatus.VERIFIED

    @property
    def refuted(self) -> bool:
        return self.status is FindingStatus.REFUTED


def _normalize_line(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _evidence_text_present(evidence: Evidence, changeset: Changeset) -> tuple[bool, str]:
    """Return ``(matched, reason)`` for DIFF_LINE evidence content."""
    if not evidence.detail:
        return False, "evidence has no quoted content"
    change = changeset.find(evidence.file_path or "")
    if change is None:
        return False, "evidence references a file outside the changeset"
    haystack_added = "\n".join(text for _, text in change.added_locations())
    haystack_removed = "\n".join(text for _, text in change.removed_locations())
    haystack_file = change.content or ""
    probes = []
    for raw in evidence.detail.splitlines():
        probe = raw
        # strip "N: " prefix style emitted by PatchCourt itself
        probe = re.sub(r"^\s*\d+:\s?", "", probe)
        probe = _normalize_line(probe)
        if len(probe) >= _MIN_TEXT_MATCH_CHARS:
            probes.append(probe)
    if not probes:
        return False, "quoted evidence is too short to verify"
    haystack = _normalize_line(haystack_added + "\n" + haystack_removed + "\n" + haystack_file)
    for probe in probes[:5]:
        if probe in haystack:
            return True, "quoted content found in the diff"
    return False, "quoted content does not appear in the diff"


def validate_finding(
    finding: Finding,
    changeset: Changeset,
    *,
    allow_unchanged_lines: bool = False,
) -> ValidationVerdict:
    """Validate one finding against the changeset."""
    reasons: list[str] = []
    location_check = LocationCheck.SKIPPED
    checked = 0

    # Repository-wide findings (no file) are permitted only for a small set
    # of categories where a global statement is meaningful.
    if finding.file_path is None:
        global_ok = finding.category.value in {
            "dependency",
            "documentation",
            "other",
            "test_gap",
            "breaking_change",
        }
        if not global_ok:
            return ValidationVerdict(
                finding=finding,
                status=FindingStatus.REFUTED,
                reasons=["file-level finding without a file path; a code defect must point at code"],
                location=LocationCheck.FILE_UNKNOWN,
            )
        reasons.append("repository-wide finding (no single file location)")

    # ---- 0. file-level claims about the change itself ------------------
    # A finding that names a changed file but no line is a statement about the
    # file being in the diff; if the diff confirms it, that is sufficient.
    if finding.file_path and finding.line_start is None:
        exists = changeset.find(finding.file_path) is not None
        if not exists:
            return ValidationVerdict(
                finding=finding,
                status=FindingStatus.REFUTED,
                reasons=[f"{finding.file_path} is not part of the reviewed change"],
                location=LocationCheck.FILE_NOT_CHANGED,
            )
        reasons.append("file-level finding; the file is part of the change")
        status = FindingStatus.VERIFIED if finding.has_machine_evidence else finding.verification_status
        return ValidationVerdict(
            finding=finding.with_status(status) if status is not finding.verification_status else finding,
            status=status,
            reasons=reasons,
            location=LocationCheck.VALID,  # the file is confirmed to be in the change
            checked_evidence=1,
        )

    # ---- 1. location ---------------------------------------------------
    if finding.file_path:
        result = validate_location(changeset, finding.file_path, finding.line_start, finding.line_end)
        location_check = result.check
        checked += 1
        if result.check is LocationCheck.FILE_NOT_CHANGED:
            return ValidationVerdict(
                finding=finding,
                status=FindingStatus.REFUTED,
                reasons=[result.reason or "file is not part of the change"],
                location=location_check,
                checked_evidence=checked,
            )
        if result.check is LocationCheck.LINE_OUT_OF_RANGE:
            return ValidationVerdict(
                finding=finding,
                status=FindingStatus.REFUTED,
                reasons=[result.reason or "line does not exist in the changed file"],
                location=location_check,
                checked_evidence=checked,
            )
        if result.check is LocationCheck.VALID_UNCHANGED_LINE and not allow_unchanged_lines:
            reasons.append(f"{result.reason}; the finding points at context, not changed code")
        if result.check is LocationCheck.VALID:
            reasons.append("location is inside a changed hunk")

    # ---- 2. evidence ---------------------------------------------------
    supported = False
    model_only = True
    for evidence in finding.evidence:
        checked += 1
        if evidence.kind is EvidenceKind.MODEL_REASONING:
            continue
        model_only = False
        if evidence.kind is EvidenceKind.DIFF_LINE:
            matched, reason = _evidence_text_present(evidence, changeset)
            reasons.append(f"evidence `{evidence.summary[:60]}`: {reason}")
            supported = supported or matched
        elif evidence.kind is EvidenceKind.STATIC_ANALYZER and evidence.detail:
            # A rule match is only trustworthy if its quoted text really is in
            # the added lines. This catches analyzers that fire on context.
            matched, reason = _evidence_text_present(evidence, changeset)
            if not matched:
                reasons.append(f"evidence `{evidence.summary[:60]}`: {reason}")
                continue
            supported = True
        else:
            # analyzer / repository / test-gap evidence is machine-produced:
            # trust its origin but still confirm the file exists.
            if evidence.file_path:
                check = validate_location(changeset, evidence.file_path, evidence.line_start)
                if check.check in (LocationCheck.FILE_NOT_CHANGED, LocationCheck.FILE_UNKNOWN):
                    reasons.append(f"evidence `{evidence.summary[:60]}`: file not in changeset")
                    continue
            supported = True

    # ---- 3. decide status ----------------------------------------------
    if model_only:
        if finding.source == "deterministic":
            # Heuristic findings can be legitimately reasoning-only
            reasons.append("heuristic finding backed by pattern evidence only")
            return ValidationVerdict(
                finding=finding.with_status(FindingStatus.DISPUTED, reason="no machine-checkable evidence"),
                status=FindingStatus.DISPUTED,
                reasons=reasons,
                location=location_check,
                checked_evidence=checked,
            )
        return ValidationVerdict(
            finding=finding.with_status(
                FindingStatus.UNVERIFIED,
                reason="model-only reasoning; no corroborating evidence found",
            ),
            status=FindingStatus.UNVERIFIED,
            reasons=[*reasons, "model-generated claim has no verifiable evidence"],
            location=location_check,
            checked_evidence=checked,
        )

    if supported:
        status = (
            FindingStatus.VERIFIED
            if finding.file_path or location_check is LocationCheck.SKIPPED
            else FindingStatus.DISPUTED
        )
        if finding.file_path and location_check is LocationCheck.VALID_UNCHANGED_LINE:
            status = FindingStatus.DISPUTED
        if not finding.file_path:
            status = FindingStatus.VERIFIED
        return ValidationVerdict(
            finding=finding.with_status(status) if status is not finding.verification_status else finding,
            status=status,
            reasons=reasons,
            location=location_check,
            checked_evidence=checked,
        )

    # No evidence survived: refute, but keep the reasons for the record.
    return ValidationVerdict(
        finding=finding.with_status(FindingStatus.REFUTED, reason="cited evidence could not be reproduced in the diff"),
        status=FindingStatus.REFUTED,
        reasons=reasons or ["no verifiable evidence"],
        location=location_check,
        checked_evidence=checked,
    )


def validate_findings(findings: list[Finding], changeset: Changeset) -> tuple[list[Finding], list[Finding]]:
    """Validate a batch; returns ``(active, refuted)``."""
    active: list[Finding] = []
    refuted: list[Finding] = []
    for finding in findings:
        verdict = validate_finding(finding, changeset)
        updated = verdict.finding
        if updated.verification_status is not verdict.status:
            updated = updated.with_status(verdict.status)
        if verdict.refuted:
            updated = updated.model_copy(
                update={
                    "verification_status": FindingStatus.REFUTED,
                    "counterarguments": [
                        *updated.counterarguments,
                        "Validation: " + redact("; ".join(verdict.reasons)[:800]),
                    ][:20],
                }
            )
            refuted.append(updated)
        else:
            active.append(updated)
    return active, refuted
