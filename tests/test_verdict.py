"""Verdict policy: every rule, every guard-rail, and the INCONCLUSIVE path."""

from __future__ import annotations

import pytest

from patchcourt.agents.judge.agent import JudgeAgent
from patchcourt.models.config import VerdictRules
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.models.report import Verdict


def finding(
    id="v-001",
    *,
    severity=Severity.MEDIUM,
    status=FindingStatus.VERIFIED,
    category=Category.BUG,
    evidence_kind=EvidenceKind.DIFF_LINE,
    confidence=0.8,
    source="deterministic",
):
    return Finding(
        id=id,
        title=f"Finding {id}",
        category=category,
        severity=severity,
        confidence=confidence,
        description="A defect is present in the changed code.",
        file_path="app.py",
        line_start=1,
        evidence=[
            Evidence(
                kind=evidence_kind,
                summary="evidence",
                detail="x = 1",
                file_path="app.py",
                line_start=1,
            )
        ],
        reviewer=ReviewerName.PROSECUTOR,
        recommendation="Fix.",
        verification_status=status,
        source=source,
    )


@pytest.fixture
def judge():
    return JudgeAgent()


class TestBlockingRules:
    def test_confirmed_critical_rejects(self, judge):
        decision = judge.decide([finding(severity=Severity.CRITICAL)])
        assert decision.verdict is Verdict.REJECTED
        assert decision.blocking_findings == ["v-001"]
        assert any("REJECT" in t for t in decision.rule_trace)

    def test_confirmed_high_requests_changes(self, judge):
        decision = judge.decide([finding(severity=Severity.HIGH)])
        assert decision.verdict is Verdict.CHANGES_REQUESTED

    def test_critical_can_be_configured_as_warning(self, judge):
        rules = VerdictRules(reject_on_confirmed_critical=False, request_changes_on_confirmed_high=True)
        decision = judge.decide([finding(severity=Severity.CRITICAL, status=FindingStatus.DISPUTED)], rules=rules)
        assert decision.verdict is not Verdict.REJECTED

    def test_high_requests_changes_can_be_relaxed(self, judge):
        rules = VerdictRules(request_changes_on_confirmed_high=False, warn_on_confirmed_low=True)
        decision = judge.decide([finding(severity=Severity.HIGH)], rules=rules)
        assert decision.verdict is Verdict.APPROVED_WITH_WARNINGS

    def test_ignored_categories_do_not_block(self, judge):
        rules = VerdictRules(ignore_categories=["style"])
        decision = judge.decide([finding(severity=Severity.CRITICAL, category=Category.STYLE)], rules=rules)
        assert decision.verdict is Verdict.APPROVED


class TestUnverifiedClaims:
    def test_unverified_never_blocks(self, judge):
        unverified = finding(severity=Severity.CRITICAL, status=FindingStatus.UNVERIFIED, source="model")
        decision = judge.decide([unverified])
        assert decision.verdict is not Verdict.REJECTED
        assert decision.verdict is not Verdict.CHANGES_REQUESTED

    def test_unverified_high_can_block_when_configured(self, judge):
        rules = VerdictRules(block_on_unverified=True, inconclusive_min_findings=1)
        decision = judge.decide(
            [finding(severity=Severity.HIGH, status=FindingStatus.UNVERIFIED, source="model")],
            rules=rules,
        )
        assert decision.verdict is Verdict.INCONCLUSIVE

    def test_unverified_high_produces_warnings(self, judge):
        decision = judge.decide([finding(severity=Severity.HIGH, status=FindingStatus.UNVERIFIED)])
        assert decision.verdict is Verdict.APPROVED_WITH_WARNINGS

    def test_model_claim_with_reasoning_only_cannot_be_confirmed(self):
        claim = finding(
            severity=Severity.CRITICAL,
            status=FindingStatus.UNVERIFIED,
            evidence_kind=EvidenceKind.MODEL_REASONING,
            source="model",
        )
        assert not claim.is_confirmed
        decision = JudgeAgent().decide([claim])
        assert decision.verdict is not Verdict.REJECTED


class TestInconclusive:
    def test_majority_unresolved_is_inconclusive(self, judge):
        findings = [
            finding(id="a-1", severity=Severity.LOW, status=FindingStatus.UNVERIFIED),
            finding(id="a-2", severity=Severity.LOW, status=FindingStatus.UNVERIFIED),
            finding(id="a-3", severity=Severity.LOW, status=FindingStatus.UNVERIFIED),
            finding(id="a-4", severity=Severity.LOW, status=FindingStatus.VERIFIED),
        ]
        decision = judge.decide(findings, rules=VerdictRules(inconclusive_min_findings=3))
        assert decision.verdict is Verdict.INCONCLUSIVE

    def test_few_unresolved_do_not_trigger_inconclusive(self, judge):
        findings = [
            finding(id="a-1", severity=Severity.INFO, status=FindingStatus.UNVERIFIED),
            finding(id="a-2", severity=Severity.INFO),
            finding(id="a-3", severity=Severity.INFO),
        ]
        decision = judge.decide(findings, rules=VerdictRules(inconclusive_min_findings=5))
        assert decision.verdict is not Verdict.INCONCLUSIVE

    def test_empty_docket_is_approved(self, judge):
        decision = judge.decide([])
        assert decision.verdict is Verdict.APPROVED

    def test_inconclusive_confidence_is_capped(self, judge):
        findings = [
            finding(id=f"a-{i}", severity=Severity.LOW, status=FindingStatus.UNVERIFIED, confidence=0.95)
            for i in range(5)
        ]
        decision = judge.decide(findings, rules=VerdictRules(inconclusive_min_findings=3))
        assert decision.verdict is Verdict.INCONCLUSIVE
        assert decision.confidence <= 0.4


class TestTransparency:
    def test_every_decision_has_a_rule_trace(self, judge):
        for findings in ([], [finding()], [finding(severity=Severity.CRITICAL)]):
            decision = judge.decide(findings)
            assert decision.rule_trace
            assert decision.rationale

    def test_refuted_and_duplicate_excluded(self, judge):
        decision = judge.decide(
            [
                finding(id="a-1", severity=Severity.CRITICAL, status=FindingStatus.REFUTED),
                finding(id="a-2", severity=Severity.CRITICAL, status=FindingStatus.DUPLICATE),
            ]
        )
        assert decision.verdict is Verdict.APPROVED

    def test_recommended_actions_present(self, judge):
        decision = judge.decide([finding(severity=Severity.CRITICAL)])
        assert decision.recommended_actions

    def test_low_severity_only_produces_warnings(self, judge):
        decision = judge.decide([finding(severity=Severity.LOW)])
        assert decision.verdict in (Verdict.APPROVED_WITH_WARNINGS, Verdict.APPROVED)

    def test_rules_are_documented_and_serialisable(self):
        rules = VerdictRules()
        data = rules.to_dict()
        assert data["reject_on_confirmed_critical"] is True
        assert 0 <= data["inconclusive_when_unresolved_ratio"] <= 1
