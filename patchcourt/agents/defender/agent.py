"""The Defender — evaluates the patch fairly and rebuts weak allegations.

The Defender is **not** an apologist. It performs four concrete jobs:

1. **Refute provably wrong claims.** If a finding cites a line that contains an
   existing guard, or claims a test is missing while the diff adds it, the
   Defender files documented counter-evidence that the Judge will weigh.
2. **Surface mitigating context.** Upstream validation, framework defaults and
   language-level safety that make a heuristic hit benign.
3. **Filter false positives by pattern.** Heuristics (regex, generic rules)
   produce predictable noise; the Defender knows the common benign shapes.
4. **File its own findings** when it discovers a genuine defect the others
   missed — a fair defender does not suppress the truth.

Every refutation carries evidence of the *mitigation*, not just an opinion.
"""

from __future__ import annotations

import re

from patchcourt.agents.base import Agent, AgentContext
from patchcourt.agents.findings_factory import FindingFactory
from patchcourt.models.agents import AgentOpinion, AgentRole
from patchcourt.models.changeset import FileChange
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    Severity,
)

#: Benign constructs that neutralise common heuristic hits.
_MITIGATIONS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "guarded-by-none-check",
        re.compile(r"\bif\s+\w+\s+is\s+(?:not\s+)?None\b|\bif\s+not\s+\w+\s*:|\b\w+\s+or\s+default"),
        "a surrounding None/empty guard already handles the missing-value case",
    ),
    (
        "validated-input",
        re.compile(r"(?:validate|sanitize|escape|schema|parse_obj|model_validate|clean)\w*\s*\("),
        "the value passes through an explicit validation call before use",
    ),
    (
        "safe-eval",
        re.compile(r"\bast\.literal_eval\b|\bjson\.loads\b|\byaml\.safe_load\b"),
        "parsing uses a safe parser rather than dynamic evaluation",
    ),
    (
        "parameterised-query",
        re.compile(r"execute\s*\(\s*[\"'][^\"']*(?:%s|\$\d|\?)[\"']\s*,\s*\("),
        "the query uses bind parameters, so concatenation concerns do not apply",
    ),
    (
        "explicit-exit",
        re.compile(r"\bsys\.exit\b|\braise\s+SystemExit\b"),
        "the path ends in an explicit exit",
    ),
    (
        "test-present",
        re.compile(r"\bassert\b|\bexpect\s*\("),
        "the diff itself adds assertions covering this behaviour",
    ),
    (
        "type-annotated-contract",
        re.compile(r"->\s*[A-Za-z_\[\], ]+|\bcast\("),
        "the function's contract is annotated and checked by tooling",
    ),
    (
        "context-manager",
        re.compile(r"\bwith\s+open\s*\(|\busing\s*\(|\btry\s*:.*finally"),
        "resources are managed by a context manager, so the leak concern is mitigated",
    ),
)

_TEST_ADDED_PREFIXES = ("test_",)


class DefenderAgent(Agent):
    role = AgentRole.DEFENDER
    mandate = (
        "Evaluates the patch fairly: understands intent, judges whether reported problems are "
        "genuine, identifies valid implementation decisions, challenges unsupported accusations "
        "and provides counter-evidence."
    )
    files_findings = True

    def investigate(self, context: AgentContext) -> AgentOpinion:
        review = context.review
        factory = FindingFactory(self.role, mode="deterministic")

        allegations = self._allegations(context)
        defences, upheld_notes, unproven = self._evaluate(context, factory, allegations)
        missed = self._own_findings(review, factory)

        concerns: list[str] = []
        if unproven:
            concerns.append(
                f"{len(unproven)} allegation(s) could not be confirmed or refuted from the diff; "
                "they remain open questions for the Judge."
            )

        mode = "hybrid" if context.ai_enabled else "deterministic"
        statement = self._statement(
            [
                f"Evaluated {len(allegations)} allegation(s) against the actual diff.",
                f"Refuted {len(defences)} with concrete counter-evidence,",
                f"judged {len(upheld_notes)} to be valid concerns,",
                f"left {len(unproven)} unproven.",
                f"Independently filed {len(missed)} finding(s).",
            ]
        )
        return AgentOpinion(
            agent=self.role,
            statement=statement,
            findings=[*defences, *missed],
            concerns=concerns,
            focus_areas=["false positives", "intended behaviour", "mitigations"],
            mode=mode,
        )

    # ------------------------------------------------------------------
    def _allegations(self, context: AgentContext) -> list[Finding]:
        """Everything filed so far, except the Defender's own output."""
        pool: list[Finding] = list(context.deterministic_findings)
        for role, opinion in context.prior_opinions.items():
            if role is AgentRole.DEFENDER:
                continue
            pool.extend(opinion.findings)
        deduped: dict[str, Finding] = {}
        for finding in pool:
            deduped.setdefault(finding.fingerprint() + finding.id, finding)
        return list(deduped.values())

    def _evaluate(
        self, context: AgentContext, factory: FindingFactory, allegations: list[Finding]
    ) -> tuple[list[Finding], list[str], list[str]]:
        review = context.review
        defences: list[Finding] = []
        upheld: list[str] = []
        unproven: list[str] = []

        for finding in allegations:
            if finding.reviewer is self.reviewer_name:
                continue
            verdict = self._judge_allegation(review, finding)
            if verdict == "refuted":
                defenses = self._counter_evidence(factory, review, finding)
                defences.extend(defenses)
            elif verdict == "upheld":
                upheld.append(finding.id)
            elif verdict == "unproven":
                unproven.append(finding.id)
        return defences, upheld, unproven

    def _judge_allegation(self, review, finding: Finding) -> str:
        """Return ``refuted`` | ``upheld`` | ``unproven`` for one allegation."""
        # Already machine-refuted by validation
        if finding.verification_status is FindingStatus.REFUTED:
            return "refuted"

        text_before = self._surrounding_text(review, finding)

        # 1. Deterministic findings with strong evidence are hard to refute.
        if (
            finding.source == "deterministic"
            and finding.severity in (Severity.CRITICAL, Severity.HIGH)
            and finding.evidence_trust >= 0.85
        ):
            return "upheld"

        # 2. A mitigation in the immediate context refutes heuristic claims.
        if (
            finding.verification_status in (FindingStatus.DISPUTED, FindingStatus.UNVERIFIED)
            or finding.confidence < 0.6
        ):
            for _, pattern, _ in _MITIGATIONS:
                if text_before and pattern.search(text_before):
                    return "refuted"

        # 3. Missing-test claim where the diff adds tests for the same module.
        if finding.category is Category.TEST_GAP:
            target = (finding.file_path or "").rsplit("/", 1)[-1].split(".")[0]
            for change in review.test_changes:
                if target and target in change.path and change.added_locations():
                    return "refuted"

        # 4. Pure style/documentation nits never change behaviour, regardless
        #    of reviewer; they are noted, not defended against.
        if finding.category in (Category.STYLE, Category.DOCUMENTATION):
            return "refuted"

        # 4b. Confirmed findings backed by real diff text survive heuristic
        #     rebuttals: a mitigation elsewhere does not erase a real defect.
        if finding.is_confirmed and finding.has_machine_evidence:
            return "upheld"

        # 5. High-confidence deterministic findings stay upheld; model claims
        #    without verification are unproven until corroborated.
        if finding.source != "deterministic" and finding.verification_status is not FindingStatus.VERIFIED:
            return "unproven"
        if finding.confidence >= 0.7:
            return "upheld"
        return "unproven"

    def _surrounding_text(self, review, finding: Finding) -> str:
        if not finding.file_path:
            return ""
        change: FileChange | None = review.changeset.find(finding.file_path)
        if change is None:
            return ""
        window = 6
        chunks: list[str] = []
        if change.content:
            lines = change.content.splitlines()
            if finding.line_start:
                lo = max(0, finding.line_start - 1 - window)
                hi = min(len(lines), finding.line_start - 1 + window + 1)
                chunks.append("\n".join(lines[lo:hi]))
            else:
                chunks.append(change.content[:4000])
        if not chunks:
            chunks.append(change.added_text()[:4000])
        return "\n".join(chunks)

    def _counter_evidence(self, factory: FindingFactory, review, finding: Finding) -> list[Finding]:
        text = self._surrounding_text(review, finding)
        matched_label = "no single explicit mitigation"
        matched_reason = "the concern does not survive scrutiny of the surrounding code"
        for label, pattern, reason in _MITIGATIONS:
            match = pattern.search(text) if text else None
            if match:
                matched_label = label
                matched_reason = reason
                line_no = finding.line_start
                if text:
                    offset = text[: match.start()].count("\n")
                    if finding.line_start:
                        line_no = max(1, finding.line_start - 6 + offset)
                evidence = [
                    Evidence(
                        kind=EvidenceKind.COUNTER_EVIDENCE,
                        summary=f"mitigation present: {matched_label}",
                        detail=match.group(0).strip()[:300],
                        source_ref=f"defender:{matched_label}",
                    )
                ]
                if finding.file_path:
                    evidence[0] = evidence[0].model_copy(update={"file_path": finding.file_path, "line_start": line_no})
                return [
                    factory.make(
                        title=f"Allegation refuted: {finding.title[:120]}",
                        category=finding.category,
                        severity=Severity.INFO,
                        confidence=0.62,
                        description=(
                            f"The allegation `{finding.id}` ({finding.title}) is not supported by the "
                            f"surrounding code: {matched_reason}. Counter-evidence: "
                            f"`{match.group(0).strip()[:160]}`."
                        ),
                        recommendation="No action required for this allegation; retain as context for the Judge.",
                        evidence=evidence,
                        file_path=finding.file_path,
                        line_start=line_no,
                        status=FindingStatus.VERIFIED,
                        rule_id=f"def-refute-{slug(matched_label)}",
                        tags=["defence", finding.id],
                    )
                ]
        # Generic refutation without a specific mitigation
        return [
            factory.make(
                title=f"Allegation disputed: {finding.title[:110]}",
                category=finding.category,
                severity=Severity.INFO,
                confidence=0.35,
                description=(
                    f"The Defender could not reproduce the alleged behaviour for `{finding.id}`. "
                    "The claim cites context that does not itself demonstrate the defect."
                ),
                recommendation="Ask the author to demonstrate the failure or add a regression test.",
                evidence=[
                    Evidence(
                        kind=EvidenceKind.COUNTER_EVIDENCE,
                        summary="absence of reproducible failure in the surrounding code",
                        detail=f"checked window around {finding.location}",
                        file_path=finding.file_path,
                        line_start=finding.line_start,
                        source_ref="defender:unreproduced",
                    )
                ],
                file_path=finding.file_path,
                line_start=finding.line_start,
                status=FindingStatus.DISPUTED,
                rule_id="def-unreproduced",
                tags=["defence", finding.id],
            )
        ]

    # ------------------------------------------------------------------
    def _own_findings(self, review, factory: FindingFactory) -> list[Finding]:
        """A defender still reports genuine defects it notices first."""
        findings: list[Finding] = []
        for change, line_no, text in review.iter_added(source_only=True):
            stripped = text.strip()
            if re.search(r"\bexcept\b[^:]*:\s*pass\b", stripped):
                findings.append(
                    factory.make(
                        title="Exception silenced on the spot",
                        category=Category.BUG,
                        severity=Severity.MEDIUM,
                        confidence=0.7,
                        description=(
                            "`except ...: pass` discards the exception entirely. This hides failures "
                            "and is one of the few patterns where every reviewer agrees the intent "
                            "is not what the code does."
                        ),
                        recommendation="Log or re-raise the exception with context.",
                        evidence=[factory.line_evidence(change.path, line_no, text, "swallowed exception")],
                        file_path=change.path,
                        line_start=line_no,
                        rule_id="def-swallow",
                    )
                )
        return findings[:10]


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
