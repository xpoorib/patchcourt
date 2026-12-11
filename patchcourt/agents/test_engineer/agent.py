"""The Test Engineer — judges whether the change is adequately tested.

Scope discipline: it never runs the suite (untrusted code), never claims a
line-coverage number it cannot measure, and always frames its conclusions as
*evidentiary* coverage of the diff. Findings are concrete and actionable:
which test to add, with which inputs and which assertion.

Checks performed:

* behaviour-changing source without any test change → HIGH test-gap;
* new branches / exception paths without assertions exercising them;
* assertions that cannot fail;
* added skips/xfails, deleted tests;
* bug-fix commits without a regression test;
* test files that changed but contain no assertions.
"""

from __future__ import annotations

from patchcourt.agents.base import Agent, AgentContext
from patchcourt.agents.findings_factory import FindingFactory
from patchcourt.analyzers import tests_analyzer as ta
from patchcourt.models.agents import AgentOpinion, AgentRole
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    Severity,
)


def _first_subject(review) -> str:
    """First line of the newest commit message, clipped for readability."""
    messages = review.commit_messages()
    return messages[0].splitlines()[0][:100] if messages else ""


class TestEngineerAgent(Agent):
    role = AgentRole.TEST_ENGINEER
    mandate = (
        "Evaluates test coverage: inspects existing tests, identifies missing scenarios, weak "
        "assertions, untested edge cases and regression gaps, and recommends specific tests. "
        "Never executes untrusted repository code."
    )
    files_findings = True

    def investigate(self, context: AgentContext) -> AgentOpinion:
        review = context.review
        factory = FindingFactory(self.role, mode="deterministic")
        findings: list[Finding] = []
        concerns: list[str] = []

        assessment = ta.assess_coverage(review)
        findings += self._missing_tests(review, assessment, factory)
        findings += self._weak_assertions(review, factory)
        findings += self._skipped(review, factory)
        findings += self._deleted(review, factory)
        findings += self._regression_gap(review, factory)
        findings += self._branch_gaps(review, assessment, factory)

        if assessment.uncovered_sources:
            concerns.append(
                f"{len(assessment.uncovered_sources)} source file(s) changed without a "
                "matching test file in this change."
            )
        if not review.test_changes and review.source_files:
            concerns.append("No test files were modified at all in this change.")
        if review.docs_only:
            concerns.append("Documentation-only change; test expectations are not applicable.")

        statement = self._statement(
            [
                f"Inspected {len(review.test_changes)} changed test file(s) and the existing test inventory "
                f"({review.test_inventory.total_tests} known tests).",
                f"Added branches in source: {assessment.added_branches}; "
                f"without evident coverage: {assessment.branches_without_tests}.",
                f"Filed {len(findings)} coverage concern(s).",
                "No repository code was executed; conclusions are drawn from the diff only.",
            ]
        )
        return AgentOpinion(
            agent=self.role,
            statement=statement,
            findings=findings,
            concerns=concerns,
            focus_areas=["test coverage", "assertions", "regression tests"],
            mode="deterministic",
        )

    # ------------------------------------------------------------------
    def _missing_tests(self, review, assessment, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        if review.docs_only or not review.source_files:
            return findings
        if assessment.has_any_test_change:
            # still flag modules that changed with no test touched at all
            pass
        for change in assessment.uncovered_sources:
            # Only behaviour-bearing code needs test coverage. YAML workflows,
            # JSON manifests, TOML config and shell one-liners are not modules
            # with testable units, and demanding a test for them is pure noise.
            if not change.is_code:
                continue
            added = change.added_locations()
            if not added:
                continue
            line_no, text = added[0]
            findings.append(
                factory.make(
                    title=f"No test change accompanies `{change.path}`",
                    category=Category.TEST_GAP,
                    severity=Severity.MEDIUM,
                    confidence=0.65,
                    description=(
                        f"`{change.path}` changes behaviour (+{change.added_lines}/-{change.removed_lines}) "
                        "but no test file referencing this module changed in the same patch. A defect "
                        "introduced here would only surface in production."
                    ),
                    recommendation=(
                        f"Add or extend a test that exercises the modified behaviour of "
                        f"`{change.path}`, including at least one failure path."
                    ),
                    evidence=[
                        factory.line_evidence(change.path, line_no, text, "changed source without a test change"),
                        Evidence(
                            kind=EvidenceKind.TEST_GAP,
                            summary="no test file for this module changed in the patch",
                            detail=f"changed test files: {[c.path for c in review.test_changes] or 'none'}",
                            source_ref="test_engineer:inventory",
                        ),
                    ],
                    file_path=change.path,
                    line_start=line_no,
                    status=FindingStatus.VERIFIED,
                    rule_id="test-missing",
                )
            )
        return findings[:10]

    def _weak_assertions(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change in review.test_changes:
            for line_no, text in ta.weak_assertion_lines(change):
                findings.append(
                    factory.make(
                        title="Assertion cannot fail",
                        category=Category.WEAK_ASSERTION,
                        severity=Severity.LOW,
                        confidence=0.85,
                        description=(
                            "The added assertion is trivially true (or only checks non-None), so the "
                            "test passes regardless of behaviour. It inflates the test count without "
                            "protecting anything."
                        ),
                        recommendation="Assert the exact expected value, or the specific exception and message.",
                        evidence=[
                            factory.line_evidence(
                                change.path, line_no, text, "trivial assertion", kind=EvidenceKind.DIFF_LINE
                            )
                        ],
                        file_path=change.path,
                        line_start=line_no,
                        rule_id="test-weak-assert",
                    )
                )
            if change.added_locations() and not ta.has_assertions(change):
                line_no, text = change.added_locations()[0]
                findings.append(
                    factory.make(
                        title="Test file changed without assertions",
                        category=Category.WEAK_ASSERTION,
                        severity=Severity.MEDIUM,
                        confidence=0.6,
                        description=(
                            f"`{change.path}` is a test file, but the added lines contain no assertion "
                            "at all. Tests that only execute code verify that it does not raise — "
                            "nothing more."
                        ),
                        recommendation="Assert observable outcomes (return values, state, raised errors, calls).",
                        evidence=[
                            factory.line_evidence(change.path, line_no, text, "test addition without assertions")
                        ],
                        file_path=change.path,
                        line_start=line_no,
                        rule_id="test-no-assert",
                    )
                )
        return findings[:10]

    def _skipped(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change in review.test_changes:
            for line_no, text in ta.skipped_tests_added(change):
                findings.append(
                    factory.make(
                        title="Test skipped or marked expected-failure",
                        category=Category.TEST_GAP,
                        severity=Severity.MEDIUM,
                        confidence=0.8,
                        description=(
                            "The patch adds a skip/xfail marker. Skipped tests stop protecting the "
                            "code they cover, and xfail hides a real failure until it is fixed."
                        ),
                        recommendation=(
                            "Fix the underlying failure; if genuinely blocked, link an issue and a deadline."
                        ),
                        evidence=[factory.line_evidence(change.path, line_no, text, "skip/xfail marker added")],
                        file_path=change.path,
                        line_start=line_no,
                        rule_id="test-skipped",
                    )
                )
        return findings[:10]

    def _deleted(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change in review.test_changes:
            for line_no, text in ta.removed_test_functions(change):
                findings.append(
                    factory.make(
                        title="Test removed",
                        category=Category.REGRESSION,
                        severity=Severity.MEDIUM,
                        confidence=0.75,
                        description=(
                            "A test function was deleted. Coverage of the behaviour it protected is now unverified."
                        ),
                        recommendation="Delete only alongside the behaviour, with an explicit justification.",
                        evidence=[factory.line_evidence(change.path, line_no, text, "deleted test")],
                        file_path=change.path,
                        line_start=line_no,
                        rule_id="test-deleted",
                    )
                )
        return findings[:10]

    def _regression_gap(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        # A change that only touches tests already adds the regression coverage
        # it needs; the missing-test question does not apply.
        if review.test_changes and not review.source_files:
            return findings
        if not ta.is_bugfix_commit(review.commit_messages()):
            return findings
        if review.test_changes and any(c.added_locations() for c in review.test_changes):
            return findings
        if not review.source_files:
            return findings
        change = review.source_files[0]
        added = change.added_locations()
        if not added:
            return findings
        line_no, text = added[0]
        findings.append(
            factory.make(
                title="Bug-fix commit without a regression test",
                category=Category.TEST_GAP,
                severity=Severity.HIGH,
                confidence=0.6,
                description=(
                    f"The commit describes a fix ({_first_subject(review)}) "
                    "but adds no test that would fail without the fix. Regressions are guaranteed to "
                    "recur when no test encodes the reported failure."
                ),
                recommendation="Add a test that reproduces the reported bug and fails on the previous commit.",
                evidence=[
                    factory.line_evidence(change.path, line_no, text, "fix without accompanying test"),
                    Evidence(
                        kind=EvidenceKind.TEST_GAP,
                        summary="commit message indicates a fix",
                        detail=(review.commit_messages()[0].splitlines()[0] if review.commit_messages() else ""),
                        source_ref="test_engineer:commit",
                    ),
                ],
                file_path=change.path,
                line_start=line_no,
                status=FindingStatus.DISPUTED,
                rule_id="test-regression",
            )
        )
        return findings

    def _branch_gaps(self, review, assessment, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        if assessment.branches_without_tests <= 0 or not review.source_files:
            return findings
        change = next((c for c in review.source_files if c.added_locations()), None)
        if change is None:
            return findings
        line_no, text = next(
            (
                (n, t)
                for _, n, t in review.iter_added(source_only=True)
                if t.strip().startswith(("if ", "elif ", "except", "for "))
            ),
            change.added_locations()[0],
        )
        findings.append(
            factory.make(
                title="Added control-flow branches lack evident test coverage",
                category=Category.TEST_GAP,
                severity=Severity.LOW,
                confidence=0.45,
                description=(
                    f"The patch adds {assessment.added_branches} branch statement(s), and the changed "
                    "tests contain assertions for at most "
                    f"{assessment.added_branches - assessment.branches_without_tests}. "
                    "Branches added without a test tend to carry the defects."
                ),
                recommendation="Add tests that take each new branch, including the negative case.",
                evidence=[factory.line_evidence(change.path, line_no, text, "new branch statement")],
                file_path=change.path,
                line_start=line_no,
                status=FindingStatus.DISPUTED,
                rule_id="test-branches",
            )
        )
        return findings
