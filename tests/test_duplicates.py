"""Duplicate detection and merging."""

from __future__ import annotations

from patchcourt.analyzers.duplicates import DuplicateFindingDetector, similarity
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)


def finding(
    id="d-001",
    *,
    title="Hardcoded secret in config",
    category=Category.SECRET_EXPOSURE,
    severity=Severity.HIGH,
    file_path="config.py",
    line_start=10,
    reviewer=ReviewerName.SECURITY,
    confidence=0.8,
    evidence_kind=EvidenceKind.PATTERN_MATCH,
) -> Finding:
    return Finding(
        id=id,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        description="A credential appears to be committed in source.",
        file_path=file_path,
        line_start=line_start,
        evidence=[
            Evidence(
                kind=evidence_kind,
                summary=f"evidence for {id}",
                file_path=file_path,
                line_start=line_start,
            )
        ],
        reviewer=reviewer,
        recommendation="Move it to a secret manager.",
        verification_status=FindingStatus.VERIFIED,
    )


class TestSimilarity:
    def test_identical_titles(self):
        assert similarity("Hardcoded secret in config", "Hardcoded secret in config") == 1.0

    def test_unrelated_titles(self):
        assert similarity("Hardcoded secret", "Missing test coverage") < 0.2

    def test_partial_overlap(self):
        overlap = similarity("Hardcoded secret in config", "Hardcoded credential in configuration")
        assert 0.2 <= overlap < 1.0


class TestDetection:
    def test_same_fingerprint_is_duplicate(self):
        detector = DuplicateFindingDetector()
        a = finding(id="d-001")
        b = finding(id="d-002", reviewer=ReviewerName.PROSECUTOR)
        assert detector.is_duplicate(a, b)

    def test_different_file_not_duplicate(self):
        detector = DuplicateFindingDetector()
        assert not detector.is_duplicate(finding(id="a-1"), finding(id="a-2", file_path="other.py"))

    def test_far_apart_lines_not_duplicate(self):
        detector = DuplicateFindingDetector()
        assert not detector.is_duplicate(finding(id="a-1", line_start=5), finding(id="a-2", line_start=500))

    def test_nearby_lines_similar_titles_duplicate(self):
        detector = DuplicateFindingDetector()
        a = finding(id="a-1", line_start=10)
        b = finding(id="a-2", line_start=13, reviewer=ReviewerName.PROSECUTOR)
        assert detector.is_duplicate(a, b)

    def test_different_categories_not_duplicate(self):
        detector = DuplicateFindingDetector()
        a = finding(id="a-1")
        b = finding(id="a-2", category=Category.BUG)
        assert not detector.is_duplicate(a, b)


class TestMerging:
    def test_duplicates_collapse_and_are_recorded(self):
        detector = DuplicateFindingDetector()
        findings = [
            finding(id="a-1", reviewer=ReviewerName.SECURITY),
            finding(id="a-2", reviewer=ReviewerName.PROSECUTOR),
            finding(id="a-3", reviewer=ReviewerName.DETERMINISTIC),
        ]
        kept, duplicates, merged = detector.deduplicate(findings)
        assert len(kept) == 1
        assert merged == 2
        assert {f.id for f in duplicates} == {"a-2", "a-3"}
        assert all(f.verification_status is FindingStatus.DUPLICATE for f in duplicates)

    def test_merge_keeps_highest_severity(self):
        detector = DuplicateFindingDetector()
        findings = [
            finding(id="a-1", severity=Severity.MEDIUM),
            finding(id="a-2", severity=Severity.CRITICAL, reviewer=ReviewerName.PROSECUTOR),
        ]
        kept, _, _ = detector.deduplicate(findings)
        assert kept[0].severity is Severity.CRITICAL

    def test_merge_combines_evidence(self):
        detector = DuplicateFindingDetector()
        findings = [
            finding(id="a-1", evidence_kind=EvidenceKind.PATTERN_MATCH),
            finding(id="a-2", evidence_kind=EvidenceKind.STATIC_ANALYZER),
        ]
        kept, _, _ = detector.deduplicate(findings)
        kinds = {e.kind for e in kept[0].evidence}
        assert EvidenceKind.STATIC_ANALYZER in kinds
        assert EvidenceKind.PATTERN_MATCH in kinds

    def test_merge_records_corroboration(self):
        detector = DuplicateFindingDetector()
        kept, _, _ = detector.deduplicate([finding(id="a-1"), finding(id="a-2")])
        assert any("Merged 1 duplicate" in c for c in kept[0].counterarguments)
        assert "deduplicated" in kept[0].tags

    def test_unique_findings_pass_through(self):
        detector = DuplicateFindingDetector()
        findings = [
            finding(id="a-1"),
            finding(id="a-2", category=Category.TEST_GAP, title="No test for the new branch"),
        ]
        kept, duplicates, merged = detector.deduplicate(findings)
        assert len(kept) == 2
        assert duplicates == []
        assert merged == 0

    def test_order_is_preserved(self):
        detector = DuplicateFindingDetector()
        findings = [
            finding(id="a-1", title="First unique", category=Category.BUG),
            finding(id="a-2"),
            finding(id="a-3", title="Another unique", category=Category.TEST_GAP),
        ]
        kept, _, _ = detector.deduplicate(findings)
        assert kept[0].category is Category.BUG
        assert kept[-1].category is Category.TEST_GAP
