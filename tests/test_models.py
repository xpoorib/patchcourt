"""Finding, severity and report model invariants."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from patchcourt.models.finding import (
    SEVERITY_ORDER,
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.models.report import ReviewReport, ReviewStats, Verdict, VerdictDecision


def make_finding(**overrides) -> Finding:
    defaults = {
        "id": "t-001",
        "title": "A test finding",
        "category": Category.BUG,
        "severity": Severity.MEDIUM,
        "confidence": 0.8,
        "description": "Something is wrong with this code path.",
        "file_path": "app.py",
        "line_start": 10,
        "evidence": [
            Evidence(
                kind=EvidenceKind.DIFF_LINE,
                summary="line added",
                detail="x = 1",
                file_path="app.py",
                line_start=10,
            )
        ],
        "reviewer": ReviewerName.PROSECUTOR,
        "recommendation": "Fix it.",
        "verification_status": FindingStatus.VERIFIED,
    }
    defaults.update(overrides)
    return Finding(**defaults)


class TestSeverity:
    def test_ordering(self):
        assert SEVERITY_ORDER == (
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        )
        ranks = [s.rank for s in SEVERITY_ORDER]
        assert ranks == sorted(ranks, reverse=True)

    def test_values_are_stable(self):
        assert {s.value for s in Severity} == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


class TestFindingValidation:
    def test_evidence_is_required(self):
        with pytest.raises(ValidationError):
            make_finding(evidence=[])

    def test_line_end_before_start_rejected(self):
        with pytest.raises(ValidationError):
            make_finding(line_start=20, line_end=10)

    def test_lines_without_file_rejected(self):
        with pytest.raises(ValidationError):
            make_finding(file_path=None, line_start=5)

    def test_absolute_path_rejected(self):
        with pytest.raises(ValidationError):
            make_finding(file_path="/etc/passwd")

    def test_traversal_path_rejected(self):
        with pytest.raises(ValidationError):
            make_finding(file_path="../../secret.py")

    def test_model_finding_cannot_start_verified(self):
        with pytest.raises(ValidationError):
            make_finding(source="model", verification_status=FindingStatus.VERIFIED)

    def test_model_finding_may_be_filed_unverified(self):
        """Claims are allowed; only their *confirmation* requires evidence."""
        finding = make_finding(
            source="model",
            verification_status=FindingStatus.UNVERIFIED,
            evidence=[Evidence(kind=EvidenceKind.MODEL_REASONING, summary="the model thinks so")],
        )
        assert finding.verification_status is FindingStatus.UNVERIFIED
        assert not finding.is_confirmed

    def test_verified_requires_non_model_evidence(self):
        with pytest.raises(ValidationError):
            make_finding(
                source="model",
                verification_status=FindingStatus.VERIFIED,
                evidence=[Evidence(kind=EvidenceKind.MODEL_REASONING, summary="the model thinks so")],
            )

    def test_confidence_bounds(self):
        with pytest.raises(ValidationError):
            make_finding(confidence=1.5)
        with pytest.raises(ValidationError):
            make_finding(confidence=-0.1)

    def test_unknown_fields_rejected(self):
        """extra='forbid' blocks agents smuggling arbitrary state into findings."""
        with pytest.raises(ValidationError):
            make_finding(secret_field="value")

    def test_evidence_truncates_huge_detail(self):
        """A minified 50k-char line must not invalidate a finding."""
        evidence = Evidence(kind=EvidenceKind.DIFF_LINE, summary="s", detail="x" * 50000)
        assert len(evidence.detail) <= 4000
        assert evidence.detail.endswith("[truncated]")


class TestDerivedProperties:
    def test_location_formatting(self):
        assert make_finding(line_start=10, line_end=12).location == "app.py:10-12"
        assert make_finding(line_start=10, line_end=None).location == "app.py:10"
        assert make_finding(file_path=None, line_start=None, line_end=None).location == "(repository-wide)"

    def test_effective_confidence_reduced_for_unverified(self):
        verified = make_finding()
        unverified = make_finding(verification_status=FindingStatus.UNVERIFIED, source="hybrid")
        assert verified.effective_confidence > unverified.effective_confidence

    def test_effective_confidence_capped_without_machine_evidence(self):
        reasoning_only = make_finding(
            evidence=[Evidence(kind=EvidenceKind.MODEL_REASONING, summary="model says so")],
            source="deterministic",
            verification_status=FindingStatus.DISPUTED,
            file_path=None,
            line_start=None,
        )
        assert reasoning_only.effective_confidence <= 0.5

    def test_refuted_has_zero_effective_confidence(self):
        assert make_finding(verification_status=FindingStatus.REFUTED).effective_confidence == 0.0

    def test_confirmed_requires_machine_evidence(self):
        # The model cannot even construct such a finding: reasoning-only
        # evidence is rejected at the VERIFIED state.
        with pytest.raises(ValidationError):
            make_finding(
                evidence=[Evidence(kind=EvidenceKind.MODEL_REASONING, summary="model only")],
                verification_status=FindingStatus.VERIFIED,
                source="deterministic",
            )

    def test_fingerprint_is_stable_and_discriminating(self):
        a = make_finding()
        b = make_finding(id="t-002")
        c = make_finding(title="Different title")
        assert a.fingerprint() == b.fingerprint()
        assert a.fingerprint() != c.fingerprint()

    def test_blocking_requires_confirmed_critical(self):
        critical = make_finding(severity=Severity.CRITICAL)
        assert critical.blocking
        assert not make_finding(severity=Severity.HIGH).blocking
        assert not make_finding(severity=Severity.CRITICAL, verification_status=FindingStatus.DISPUTED).blocking

    def test_with_status_adds_counterargument(self):
        updated = make_finding().with_status(FindingStatus.REFUTED, reason="evidence absent")
        assert updated.verification_status is FindingStatus.REFUTED
        assert "evidence absent" in updated.counterarguments


class TestEvidence:
    def test_trust_ordering(self):
        static = Evidence(kind=EvidenceKind.STATIC_ANALYZER, summary="ruff")
        pattern = Evidence(kind=EvidenceKind.PATTERN_MATCH, summary="regex")
        model = Evidence(kind=EvidenceKind.MODEL_REASONING, summary="LLM")
        assert static.trust > pattern.trust > model.trust

    def test_line_requires_file(self):
        with pytest.raises(ValidationError):
            Evidence(kind=EvidenceKind.DIFF_LINE, summary="x", line_start=3)

    def test_windows_path_normalised(self):
        evidence = Evidence(kind=EvidenceKind.DIFF_LINE, summary="x", file_path="src\\main.py")
        assert evidence.file_path == "src/main.py"


class TestReport:
    def _report(self, findings):
        decision = VerdictDecision(verdict=Verdict.APPROVED, rationale="ok")
        return ReviewReport(
            id="abc123",
            verdict=decision,
            findings=findings,
            stats=ReviewStats.from_findings(findings),
        )

    def test_active_findings_excludes_duplicates_and_refuted(self):
        findings = [
            make_finding(id="a-1"),
            make_finding(id="a-2", verification_status=FindingStatus.DUPLICATE),
            make_finding(id="a-3", verification_status=FindingStatus.REFUTED),
        ]
        report = self._report(findings)
        assert [f.id for f in report.active_findings()] == ["a-1"]

    def test_sorted_findings_by_severity(self):
        findings = [
            make_finding(id="a-1", severity=Severity.LOW),
            make_finding(id="a-2", severity=Severity.CRITICAL),
            make_finding(id="a-3", severity=Severity.MEDIUM),
        ]
        report = self._report(findings)
        assert [f.severity for f in report.sorted_findings()] == [
            Severity.CRITICAL,
            Severity.MEDIUM,
            Severity.LOW,
        ]

    def test_stats_counts(self):
        findings = [
            make_finding(id="a-1", severity=Severity.HIGH),
            make_finding(id="a-2", severity=Severity.HIGH, verification_status=FindingStatus.REFUTED),
            make_finding(id="a-3", severity=Severity.LOW, verification_status=FindingStatus.UNVERIFIED),
        ]
        stats = ReviewStats.from_findings(findings)
        assert stats.findings_total == 3
        assert stats.findings_verified == 1
        assert stats.findings_refuted == 1
        assert stats.findings_unverified == 1
        assert stats.by_severity["HIGH"] == 2

    def test_worst_severity(self):
        report = self._report([make_finding(id="a-1", severity=Severity.LOW)])
        assert report.worst_severity() is Severity.LOW
        assert self._report([]).worst_severity() is None

    def test_json_serialisation_is_roundtrippable(self):
        report = self._report([make_finding()])
        payload = report.to_json_dict()
        assert payload["verdict"]["verdict"] == "APPROVED"
        restored = ReviewReport.model_validate(payload)
        assert restored.id == report.id
        assert restored.findings[0].id == "t-001"

    def test_verdict_blocking_flags(self):
        assert Verdict.REJECTED.is_blocking
        assert Verdict.CHANGES_REQUESTED.is_blocking
        assert not Verdict.APPROVED.is_blocking
        assert not Verdict.INCONCLUSIVE.is_blocking
