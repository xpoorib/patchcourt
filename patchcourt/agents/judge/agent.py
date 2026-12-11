"""The Judge — collects findings, weighs evidence and decides.

The Judge never files findings. It consumes the validated docket and emits a
:class:`~patchcourt.models.report.VerdictDecision` via :meth:`JudgeAgent.decide`.

Its reasoning is transparent: every verdict carries a ``rule_trace`` listing
the exact rules applied and their inputs. The rules themselves live in
``models/config.py::VerdictRules`` and are configurable per repository.

Key safeguards:

* a *confirmed* CRITICAL finding blocks approval;
* confirmed HIGH findings request changes (unless policy says otherwise);
* **unverified** claims never block by default — they can only downgrade an
  approval to APPROVED_WITH_WARNINGS or force INCONCLUSIVE;
* if too much of the docket is unresolved, the verdict is INCONCLUSIVE
  rather than a fabricated pass.
"""

from __future__ import annotations

from collections import Counter

from patchcourt.agents.base import Agent, AgentContext
from patchcourt.models.agents import AgentOpinion, AgentRole
from patchcourt.models.config import VerdictRules
from patchcourt.models.finding import Finding, FindingStatus, Severity
from patchcourt.models.report import Verdict, VerdictDecision

_STATUS_WEIGHT = {
    FindingStatus.VERIFIED: "confirmed",
    FindingStatus.DISPUTED: "disputed",
    FindingStatus.UNVERIFIED: "unverified",
    FindingStatus.REFUTED: "refuted",
    FindingStatus.DUPLICATE: "duplicate",
}


class JudgeAgent(Agent):
    role = AgentRole.JUDGE
    mandate = (
        "Collects all findings, compares evidence, resolves disagreements, removes duplicates, "
        "evaluates severity and confidence, identifies unresolved issues and produces the final "
        "verdict without inventing evidence or suppressing legitimate findings."
    )
    files_findings = False

    def investigate(self, context: AgentContext) -> AgentOpinion:
        """The Judge's 'opinion' is a restatement of its decision inputs."""
        docket = self._docket(context)
        decision = self.decide(docket, rules=context.review.config.verdict)
        return AgentOpinion(
            agent=self.role,
            statement=decision.rationale,
            findings=[],
            concerns=decision.unresolved[:10],
            focus_areas=["evidence weighting", "verdict policy"],
            mode="deterministic",
        )

    # ------------------------------------------------------------------
    def _docket(self, context: AgentContext) -> list[Finding]:
        """All unique, non-refuted findings from every reviewer."""
        pool: list[Finding] = list(context.deterministic_findings)
        for role, opinion in context.prior_opinions.items():
            if role is AgentRole.JUDGE:
                continue
            pool.extend(opinion.findings)

        unique: dict[str, Finding] = {}
        for finding in pool:
            if finding.verification_status in (FindingStatus.REFUTED, FindingStatus.DUPLICATE):
                continue
            key = finding.fingerprint()
            existing = unique.get(key)
            if existing is None:
                unique[key] = finding
                continue
            # keep the better-evidenced version
            if (finding.evidence_trust, finding.confidence) > (
                existing.evidence_trust,
                existing.confidence,
            ):
                unique[key] = finding
        return sorted(unique.values(), key=lambda f: (-f.severity.rank, -f.effective_confidence, f.id))

    # ------------------------------------------------------------------
    def decide(self, findings: list[Finding], *, rules: VerdictRules | None = None) -> VerdictDecision:
        """Apply the verdict policy to a validated finding set."""
        rules = rules or VerdictRules()
        trace: list[str] = []
        blocking: list[str] = []
        unresolved: list[str] = []
        actions: list[str] = []

        active = [
            f
            for f in findings
            if f.verification_status not in (FindingStatus.REFUTED, FindingStatus.DUPLICATE)
            and f.category.value not in rules.ignore_categories
        ]
        confirmed = [f for f in active if f.is_confirmed]
        unverified = [f for f in active if f.verification_status in (FindingStatus.UNVERIFIED, FindingStatus.DISPUTED)]

        sev_counts = Counter(f.severity for f in confirmed)
        trace.append(
            f"docket: {len(active)} active finding(s) — "
            + ", ".join(f"{s.value}={sev_counts.get(s, 0)}" for s in Severity)
            + f"; unverified/disputed={len(unverified)}"
        )

        # ---- blocking rules -------------------------------------------
        if rules.reject_on_confirmed_critical:
            for finding in confirmed:
                if finding.severity is Severity.CRITICAL:
                    blocking.append(finding.id)
                    trace.append(f"REJECT rule: confirmed CRITICAL {finding.id} ({finding.title[:60]})")
            if blocking:
                actions.append("Fix or remove the critical defect, then request re-review.")
                return self._decision(
                    Verdict.REJECTED,
                    active,
                    trace,
                    blocking,
                    unresolved,
                    actions,
                    "Confirmed critical defects prevent merge.",
                )

        high_confirmed = [f for f in confirmed if f.severity is Severity.HIGH]
        if high_confirmed and rules.request_changes_on_confirmed_high:
            blocking = [f.id for f in high_confirmed]
            trace.append("CHANGES rule: confirmed HIGH findings " + ", ".join(blocking))
            actions.append("Address the high-severity findings and add tests that would catch them.")
            return self._decision(
                Verdict.CHANGES_REQUESTED,
                active,
                trace,
                blocking,
                unresolved,
                actions,
                "High-severity issues were confirmed against evidence and require changes.",
            )

        medium_confirmed = [f for f in confirmed if f.severity is Severity.MEDIUM]
        if medium_confirmed and rules.request_changes_on_confirmed_medium:
            blocking = [f.id for f in medium_confirmed]
            trace.append("CHANGES rule: confirmed MEDIUM findings " + ", ".join(blocking))
            return self._decision(
                Verdict.CHANGES_REQUESTED,
                active,
                trace,
                blocking,
                unresolved,
                ["Resolve the medium-severity findings."],
                "Policy requires changes for confirmed medium-severity findings.",
            )

        # ---- unresolved handling --------------------------------------
        unresolved = [f.id for f in unverified]
        ratio = (len(unverified) / len(active)) if active else 0.0
        severe_unverified = [f for f in unverified if f.severity.rank >= rules.inconclusive_unverified_severity.rank]
        trace.append(
            f"unresolved: {len(unverified)}/{len(active)} "
            f"({ratio:.0%}) — threshold {rules.inconclusive_when_unresolved_ratio:.0%}"
        )
        if (len(active) >= rules.inconclusive_min_findings and ratio >= rules.inconclusive_when_unresolved_ratio) or (
            severe_unverified and rules.block_on_unverified
        ):
            trace.append(
                "INCONCLUSIVE rule: too much of the docket remains unverified"
                + (f" (severe unverified: {', '.join(f.id for f in severe_unverified)})" if severe_unverified else "")
            )
            actions.extend(
                [
                    "Provide evidence for the unresolved findings (tests, reproduction steps or code pointers).",
                    "Re-run the review after adding that evidence.",
                ]
            )
            return self._decision(
                Verdict.INCONCLUSIVE,
                active,
                trace,
                blocking,
                unresolved,
                actions,
                "The available evidence is insufficient to approve or reject the change with confidence.",
            )

        # ---- approval-path rules --------------------------------------
        warn_ids: list[str] = []
        if severe_unverified and rules.warn_on_unverified_high:
            warn_ids = [f.id for f in severe_unverified]
            trace.append("WARN rule: unverified high-severity claims present: " + ", ".join(warn_ids))
        # Any confirmed finding that reached this point did not block (the
        # blocking rules above already returned), so it is a warning — even a
        # HIGH one when the policy has relaxed request-changes.
        nonblocking_confirmed = [f for f in confirmed if f.severity.rank >= Severity.LOW.rank]
        if nonblocking_confirmed and rules.warn_on_confirmed_low:
            warn_ids.extend(f.id for f in nonblocking_confirmed if f.id not in warn_ids)
            trace.append(
                "WARN rule: confirmed (but non-blocking) findings: " + ", ".join(f.id for f in nonblocking_confirmed)
            )
        if any(f.severity is Severity.INFO for f in active):
            trace.append("INFO findings present; they never affect the verdict")

        if warn_ids:
            actions.append("Consider addressing the warning-level findings before the next release.")
            return self._decision(
                Verdict.APPROVED_WITH_WARNINGS,
                active,
                trace,
                blocking,
                unresolved,
                actions,
                "No blocking defects were confirmed, but warnings remain on the record.",
            )

        mean_conf = sum(f.effective_confidence for f in active) / len(active) if active else 1.0
        trace.append(f"confidence: mean effective confidence {mean_conf:.2f} (min {rules.approved_min_confidence})")
        if active and mean_conf < rules.approved_min_confidence:
            trace.append("INCONCLUSIVE rule: findings exist but confidence is below the approval threshold")
            return self._decision(
                Verdict.INCONCLUSIVE,
                active,
                trace,
                blocking,
                unresolved,
                ["Gather stronger evidence for the reported findings."],
                "The evidence behind the remaining findings is too weak to justify a clean approval.",
            )

        trace.append("APPROVE rule: no blocking or warning-level findings survived validation")
        return self._decision(
            Verdict.APPROVED,
            active,
            trace,
            blocking,
            unresolved,
            ["Proceed with merge subject to the project's normal human review."],
            "No defects were confirmed, and no unresolved claims meet the warning threshold.",
        )

    # ------------------------------------------------------------------
    def _decision(
        self,
        verdict: Verdict,
        findings: list[Finding],
        trace: list[str],
        blocking: list[str],
        unresolved: list[str],
        actions: list[str],
        rationale: str,
    ) -> VerdictDecision:
        confidence = sum(f.effective_confidence for f in findings) / len(findings) if findings else 0.9
        if verdict is Verdict.INCONCLUSIVE:
            confidence = min(confidence, 0.4)
        elif verdict.is_blocking:
            confidence = max(confidence, 0.75)
        return VerdictDecision(
            verdict=verdict,
            rationale=rationale,
            rule_trace=trace,
            blocking_findings=blocking,
            unresolved=unresolved,
            recommended_actions=actions,
            confidence=round(min(1.0, max(0.0, confidence)), 3),
        )
