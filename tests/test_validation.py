"""Evidence validation — the anti-hallucination gate.

The contract under test: a claim survives only if its file is in the diff and
its quoted content can be found there. Model reasoning alone can never promote
a finding to VERIFIED.
"""

from __future__ import annotations

import pytest

from patchcourt.core.validation import validate_finding, validate_findings
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)
from tests.conftest import changeset_from

CS = changeset_from(
    {
        "app.py": (
            [(1, "def login(user):"), (2, "    return check(user)")],
            [(1, "def login(user):"), (2, "    return True")],
        )
    }
)


def finding(**overrides) -> Finding:
    base = {
        "id": "f-001",
        "title": "Something is wrong here",
        "category": Category.BUG,
        "severity": Severity.MEDIUM,
        "confidence": 0.7,
        "description": "This code path is wrong.",
        "file_path": "app.py",
        "line_start": 2,
        "evidence": [
            Evidence(
                kind=EvidenceKind.DIFF_LINE,
                summary="added line",
                detail="    return check(user)",
                file_path="app.py",
                line_start=2,
            )
        ],
        "reviewer": ReviewerName.PROSECUTOR,
        "recommendation": "Fix it.",
        "verification_status": FindingStatus.UNVERIFIED,
    }
    base.update(overrides)
    return Finding(**base)


class TestPromotion:
    def test_real_diff_line_promotes_to_verified(self):
        verdict = validate_finding(finding(), CS)
        assert verdict.status is FindingStatus.VERIFIED
        assert verdict.promoted

    def test_static_evidence_must_quote_real_text(self):
        forged = finding(
            evidence=[
                Evidence(
                    kind=EvidenceKind.STATIC_ANALYZER,
                    summary="ruff says so",
                    detail="this line never existed",
                    file_path="app.py",
                    line_start=2,
                )
            ]
        )
        assert validate_finding(forged, CS).status is FindingStatus.REFUTED

    def test_static_evidence_with_real_quote_promotes(self):
        good = finding(
            evidence=[
                Evidence(
                    kind=EvidenceKind.STATIC_ANALYZER,
                    summary="rule matched",
                    detail="return check(user)",
                    file_path="app.py",
                    line_start=2,
                )
            ]
        )
        assert validate_finding(good, CS).status is FindingStatus.VERIFIED


class TestRefutation:
    def test_file_outside_changeset_refuted(self):
        verdict = validate_finding(finding(file_path="other.py"), CS)
        assert verdict.status is FindingStatus.REFUTED
        assert "not part of" in verdict.reasons[0]

    def test_line_out_of_range_refuted(self):
        verdict = validate_finding(finding(line_start=999, line_end=None), CS)
        assert verdict.status is FindingStatus.REFUTED

    def test_invented_quote_refuted(self):
        invented = finding(
            evidence=[
                Evidence(
                    kind=EvidenceKind.DIFF_LINE,
                    summary="quoted code",
                    detail="    return totally_made_up()",
                    file_path="app.py",
                    line_start=2,
                )
            ]
        )
        verdict = validate_finding(invented, CS)
        assert verdict.status is FindingStatus.REFUTED
        assert "does not appear" in " ".join(verdict.reasons)

    def test_code_defect_without_file_refuted(self):
        verdict = validate_finding(finding(file_path=None, line_start=None, line_end=None), CS)
        assert verdict.status is FindingStatus.REFUTED
        assert "must point at code" in verdict.reasons[0]


class TestModelClaims:
    def test_model_reasoning_only_stays_unverified(self):
        claim = finding(
            source="model",
            evidence=[Evidence(kind=EvidenceKind.MODEL_REASONING, summary="the model believes this is unsafe")],
        )
        verdict = validate_finding(claim, CS)
        assert verdict.status is FindingStatus.UNVERIFIED
        assert not verdict.finding.is_confirmed

    def test_model_claim_with_real_line_becomes_verified(self):
        """A model can be right; verifiable evidence is what decides."""
        claim = finding(
            source="model",
            verification_status=FindingStatus.UNVERIFIED,
            evidence=[
                Evidence(
                    kind=EvidenceKind.DIFF_LINE,
                    summary="diff line",
                    detail="return check(user)",
                    file_path="app.py",
                    line_start=2,
                )
            ],
        )
        verdict = validate_finding(claim, CS)
        assert verdict.status is FindingStatus.VERIFIED

    def test_model_finding_never_starts_verified(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            finding(source="model", verification_status=FindingStatus.VERIFIED)


class TestFileLevelFindings:
    def test_file_level_finding_in_changeset_verified(self):
        file_level = finding(
            file_path="app.py",
            line_start=None,
            line_end=None,
            evidence=[
                Evidence(
                    kind=EvidenceKind.REPOSITORY_FACT,
                    summary="file is part of the change",
                    file_path="app.py",
                )
            ],
        )
        verdict = validate_finding(file_level, CS)
        assert verdict.status is FindingStatus.VERIFIED

    def test_file_level_finding_outside_changeset_refuted(self):
        file_level = finding(
            file_path="nope.py",
            line_start=None,
            line_end=None,
            evidence=[Evidence(kind=EvidenceKind.REPOSITORY_FACT, summary="x", file_path="nope.py")],
        )
        assert validate_finding(file_level, CS).status is FindingStatus.REFUTED

    @pytest.mark.parametrize("category", [Category.DEPENDENCY, Category.DOCUMENTATION, Category.TEST_GAP])
    def test_repository_wide_categories_allowed(self, category):
        repo_wide = finding(
            file_path=None,
            line_start=None,
            line_end=None,
            category=category,
            evidence=[Evidence(kind=EvidenceKind.REPOSITORY_FACT, summary="manifest changed")],
        )
        verdict = validate_finding(repo_wide, CS)
        assert verdict.status is not FindingStatus.REFUTED


class TestBatch:
    def test_validate_findings_splits_dockets(self):
        good = finding(id="good-001")
        bad = finding(id="bad-001", file_path="ghost.py")
        active, refuted = validate_findings([good, bad], CS)
        assert [f.id for f in active] == ["good-001"]
        assert [f.id for f in refuted] == ["bad-001"]
        # Refutations carry their reason for the report
        assert any("Validation:" in c for c in refuted[0].counterarguments)

    def test_refuted_findings_are_not_dropped_silently(self):
        _, refuted = validate_findings([finding(file_path="ghost.py")], CS)
        assert len(refuted) == 1
        assert refuted[0].verification_status is FindingStatus.REFUTED
