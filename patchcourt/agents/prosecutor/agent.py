"""The Prosecutor — independent, adversarial defect hunting.

Works in two modes:

* **deterministic** (always): rule-driven interrogation of the diff covering
  intent mismatch, risky one-liners, off-by-one patterns, changed defaults,
  silent-severity-1/2 patterns, signature changes and broad refactors.
* **AI** (optional): an isolated prompt asks a model to reason adversarially
  over the same diff; its claims arrive as ``UNVERIFIED`` and must survive
  evidence validation before they can affect the verdict.
"""

from __future__ import annotations

import re

from patchcourt.agents.base import Agent, AgentContext
from patchcourt.agents.findings_factory import FindingFactory
from patchcourt.models.agents import AgentOpinion, AgentRole
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    Severity,
)

_INT_PARSING = re.compile(r"\bint\s*\(\s*(?:request|input|args|params|body|data|\w+_str)\b")
_SIGNATURE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")
_DEFAULT = re.compile(r"([A-Za-z_]\w*)\s*=\s*([^,)]+)")
_UNSAFE_DYNAMIC = re.compile(r"\b(?:setattr|getattr|globals\(\)|locals\(\)|vars\()\s*\(")
_FLOAT_COMPARE = re.compile(r"\b([A-Za-z_]\w*(?:\.\w+)*)\s*(==|!=)\s*([0-9]*\.[0-9]+)\b")
_SELF_COMPARE = re.compile(r"\b([A-Za-z_]\w*)\s+(==|!=|>=|<=|>|<)\s+\1\b")


class ProsecutorAgent(Agent):
    role = AgentRole.PROSECUTOR
    mandate = (
        "Challenges the submitted patch: detect potential bugs, incorrect logic, missing "
        "edge cases, breaking changes, suspicious modifications and regressions."
    )
    files_findings = True

    def investigate(self, context: AgentContext) -> AgentOpinion:
        review = context.review
        factory = FindingFactory(self.role, mode="deterministic")
        concerns: list[str] = []

        findings: list[Finding] = []
        findings += self._intent_mismatch(review, factory)
        findings += self._deleted_tests(review, factory)
        findings += self._default_value_changes(review, factory)
        findings += self._signature_changes(review, factory)
        findings += self._dangerous_constructs(review, factory)
        findings += self._float_equality(review, factory)
        findings += self._self_comparison(review, factory)
        findings += self._large_refactor(review, factory, concerns)
        findings += self._cross_file_impact(review, factory, concerns)

        findings = self._merge_deterministic(findings, context)
        statement = self._statement(
            [
                f"Examined {len(review.included_files())} changed files "
                f"(+{review.total_added} lines) for defects, regressions and breaking changes.",
                f"Filed {len(findings)} allegation(s).",
                "Key signals: " + self._summary_of(findings) + "."
                if findings
                else "No strong adversarial signals found.",
            ]
        )
        return AgentOpinion(
            agent=self.role,
            statement=statement,
            findings=findings,
            concerns=concerns,
            focus_areas=[
                "logic correctness",
                "edge cases",
                "breaking changes",
                "regressions",
            ],
            mode="deterministic",
        )

    # ------------------------------------------------------------------
    # Deterministic investigations
    # ------------------------------------------------------------------
    def _intent_mismatch(self, review, factory: FindingFactory) -> list[Finding]:
        """Flag source edits that the commit message gives no reason to expect."""
        findings: list[Finding] = []
        messages = " ".join(review.commit_messages()).lower()
        if not messages:
            return findings
        docs_words = ("docs", "documentation", "readme", "typo")
        claims_docs_only = any(w in messages for w in docs_words) and not any(
            w in messages for w in ("feat", "fix", "refactor", "implement", "add ", "update code")
        )
        if not claims_docs_only:
            return findings
        for change in review.source_files:
            if change.is_deleted or not change.added_locations():
                continue
            line_no, text = change.added_locations()[0]
            findings.append(
                factory.make(
                    title="Source code changed in a documentation-only commit",
                    category=Category.SUSPICIOUS_CHANGE,
                    severity=Severity.MEDIUM,
                    confidence=0.45,
                    description=(
                        "The commit message describes documentation work, but executable source "
                        "code was modified. Mismatched intent is how unrelated or accidental "
                        "changes slip past reviewers."
                    ),
                    recommendation="Confirm the source edit is intentional and describe it in the commit.",
                    evidence=[
                        factory.line_evidence(change.path, line_no, text, "source line changed in a docs commit")
                    ],
                    file_path=change.path,
                    line_start=line_no,
                    status=FindingStatus.DISPUTED,
                    rule_id="pros-intent",
                )
            )
        return findings

    def _deleted_tests(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change, line_no, text in review.iter_removed():
            if not change.is_test:
                continue
            if re.match(r"^\s*(?:async\s+)?def\s+test_|^\s*(?:it|test)\s*\(", text):
                findings.append(
                    factory.make(
                        title="Test case deleted",
                        category=Category.REGRESSION,
                        severity=Severity.MEDIUM,
                        confidence=0.75,
                        description=(
                            "The patch removes a test. Deleted tests usually mean a behaviour "
                            "guarantee was dropped, or a failing test was deleted instead of fixed."
                        ),
                        recommendation="Restore the test, or explain and record why the guarantee no longer applies.",
                        evidence=[factory.line_evidence(change.path, line_no, text, "deleted test function")],
                        file_path=change.path,
                        line_start=line_no,
                        rule_id="pros-test-deleted",
                    )
                )
        return findings[:10]

    def _default_value_changes(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change in review.source_files:
            removed = {line for _, line in change.removed_locations()}
            for line_no, text in change.added_locations():
                match = _SIGNATURE.match(text)
                if not match:
                    continue
                name, args = match.group(1), match.group(2)
                defaults = dict(_DEFAULT.findall(args))
                for old in removed:
                    old_match = _SIGNATURE.search(old)
                    if not old_match or old_match.group(1) != name:
                        continue
                    old_defaults = dict(_DEFAULT.findall(old_match.group(2)))
                    for key, value in defaults.items():
                        old_value = old_defaults.get(key)
                        if old_value is not None and old_value.strip() != value.strip():
                            findings.append(
                                factory.make(
                                    title=f"Default value of `{name}({key}=...)` changed",
                                    category=Category.BREAKING_CHANGE,
                                    severity=Severity.LOW,
                                    confidence=0.55,
                                    description=(
                                        f"`{name}` changes the default `{key}` from `{old_value.strip()}` "
                                        f"to `{value.strip()}`. Call sites that rely on the default "
                                        "silently change behaviour, and no code changed at those sites."
                                    ),
                                    recommendation="Audit every caller of the function or keep the old default.",
                                    evidence=[
                                        factory.line_evidence(
                                            change.path,
                                            line_no,
                                            text,
                                            f"default changed: {key}={old_value.strip()} → {value.strip()}",
                                        )
                                    ],
                                    file_path=change.path,
                                    line_start=line_no,
                                    status=FindingStatus.DISPUTED,
                                    rule_id="pros-default",
                                )
                            )
        return findings[:8]

    def _signature_changes(self, review, factory: FindingFactory) -> list[Finding]:
        """Public function removed or its positional parameter list reshaped."""
        findings: list[Finding] = []
        for path in review.definitions_removed():
            for change in review.included_files():
                if change.path != path:
                    continue
                for line_no, text in change.added_locations():
                    match = _SIGNATURE.match(text)
                    if not match:
                        continue
                    new_params = [p.strip() for p in match.group(2).split(",") if p.strip()]
                    fn_name = match.group(1)
                    for old in change.removed_locations():
                        old_match = _SIGNATURE.search(old[1])
                        if not old_match or old_match.group(1) != fn_name:
                            continue
                        old_params = [p.strip() for p in old_match.group(2).split(",") if p.strip()]
                        if len(old_params) != len(new_params) and old_params[-1:] != ["*"]:
                            required_removed = [
                                p
                                for p in old_params
                                if p not in new_params and "=" not in p and p not in ("self", "cls")
                            ]
                            if required_removed:
                                findings.append(
                                    factory.make(
                                        title=f"Signature of `{fn_name}` changed incompatibly",
                                        category=Category.BREAKING_CHANGE,
                                        severity=Severity.MEDIUM,
                                        confidence=0.6,
                                        description=(
                                            f"`{fn_name}` drops or reorders required parameter(s) "
                                            f"({', '.join(required_removed)}). Existing callers passing "
                                            "them positionally will raise TypeError or pass values to the wrong slot."
                                        ),
                                        recommendation=(
                                            "Keep backward compatibility (keyword-only, defaults) "
                                            "or update all callers."
                                        ),
                                        evidence=[
                                            factory.line_evidence(change.path, line_no, text, "new signature"),
                                            Evidence(
                                                kind=EvidenceKind.DIFF_LINE,
                                                summary="previous signature",
                                                detail=old[1].strip(),
                                                file_path=change.path,
                                                line_start=old[0],
                                                source_ref="prosecutor:signature",
                                            ),
                                        ],
                                        file_path=change.path,
                                        line_start=line_no,
                                        rule_id="pros-signature",
                                    )
                                )
        return findings[:8]

    def _dangerous_constructs(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change, line_no, text in review.iter_added(source_only=True):
            if change.language != "Python":
                if _INT_PARSING.search(text):
                    findings.append(
                        factory.make(
                            title="Unvalidated input parsed as a number",
                            category=Category.EDGE_CASE,
                            severity=Severity.LOW,
                            confidence=0.4,
                            description=(
                                "A request-sourced value is parsed with `int(...)`. Non-numeric input "
                                "raises and non-integer floats truncate silently; neither is usually intended."
                            ),
                            recommendation="Validate the raw value and return a 4xx error on malformed input.",
                            evidence=[factory.line_evidence(change.path, line_no, text, "input parsed as int")],
                            file_path=change.path,
                            line_start=line_no,
                            status=FindingStatus.DISPUTED,
                            rule_id="pros-int-cast",
                        )
                    )
                continue
            if _INT_PARSING.search(text):
                findings.append(
                    factory.make(
                        title="Unvalidated input parsed as an integer",
                        category=Category.EDGE_CASE,
                        severity=Severity.LOW,
                        confidence=0.5,
                        description=(
                            "A request-sourced value is parsed with `int(...)`. Non-numeric input raises "
                            "ValueError (a 500 unless handled) and floats silently truncate."
                        ),
                        recommendation="Validate the raw value and return 4xx on malformed input.",
                        evidence=[factory.line_evidence(change.path, line_no, text, "input parsed as int")],
                        file_path=change.path,
                        line_start=line_no,
                        status=FindingStatus.DISPUTED,
                        rule_id="pros-int-cast",
                    )
                )
            if _UNSAFE_DYNAMIC.search(text):
                findings.append(
                    factory.make(
                        title="Dynamic attribute access obscures behaviour",
                        category=Category.SUSPICIOUS_CHANGE,
                        severity=Severity.LOW,
                        confidence=0.4,
                        description=(
                            "`setattr`/`getattr`/`globals()` with computed names defeats static analysis "
                            "and name resolution; it is also a common obfuscation tactic in malicious patches."
                        ),
                        recommendation="Use explicit attribute access where possible.",
                        evidence=[factory.line_evidence(change.path, line_no, text, "dynamic attribute access")],
                        file_path=change.path,
                        line_start=line_no,
                        status=FindingStatus.DISPUTED,
                        rule_id="pros-dynamic",
                    )
                )
        return findings[:12]

    def _float_equality(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change, line_no, text in review.iter_added(source_only=True):
            match = _FLOAT_COMPARE.search(text)
            if match and change.language == "Python":
                findings.append(
                    factory.make(
                        title="Floating-point equality comparison",
                        category=Category.EDGE_CASE,
                        severity=Severity.LOW,
                        confidence=0.6,
                        description=(
                            f"`{text.strip()[:80]}` compares a float to a literal with `==`. "
                            "Binary floating-point cannot represent most decimal fractions, so the "
                            "comparison frequently fails without an exact tolerance."
                        ),
                        recommendation="Compare with `math.isclose(a, b, abs_tol=...)`.",
                        evidence=[factory.line_evidence(change.path, line_no, text, "float == literal")],
                        file_path=change.path,
                        line_start=line_no,
                        rule_id="pros-float-eq",
                    )
                )
        return findings[:6]

    def _self_comparison(self, review, factory: FindingFactory) -> list[Finding]:
        """`x == x` is almost always a copy-paste slip, and it is cheap to spot."""
        findings: list[Finding] = []
        for change, line_no, text in review.iter_added(source_only=True):
            match = _SELF_COMPARE.search(text)
            if not match or match.group(1) in {"math", "float", "nan"}:
                continue
            findings.append(
                factory.make(
                    title="Expression compared with itself",
                    category=Category.LOGIC_ERROR,
                    severity=Severity.MEDIUM,
                    confidence=0.5,
                    description=(
                        f"`{text.strip()[:100]}` compares `{match.group(1)}` with itself. Unless "
                        "this is a deliberate NaN check, the condition is constant and the branch "
                        "is dead code."
                    ),
                    recommendation="Compare against the intended second value or delete the branch.",
                    evidence=[factory.line_evidence(change.path, line_no, text, "identical operands")],
                    file_path=change.path,
                    line_start=line_no,
                    status=FindingStatus.DISPUTED,
                    rule_id="pros-self-compare",
                )
            )
        return findings[:6]

    def _large_refactor(self, review, factory: FindingFactory, concerns: list[str]) -> list[Finding]:
        stats = review.changeset.stats
        if stats.files_changed >= 25 or stats.added + stats.removed >= 1500:
            concerns.append(
                f"Large change ({stats.files_changed} files, {stats.added + stats.removed} lines) — "
                "independent review of the whole change is impractical; split it."
            )
            first = next((f for f in review.included_files() if f.added_locations()), None)
            if first is not None:
                line_no, _ = first.added_locations()[0]
                return [
                    factory.make(
                        title="Change is too large for reliable review",
                        category=Category.OTHER,
                        severity=Severity.LOW,
                        confidence=0.9,
                        description=(
                            f"This change touches {stats.files_changed} files (+{stats.added}/-{stats.removed}). "
                            "Defect detection rates drop sharply for large reviews; packaging unrelated "
                            "changes together is itself a process risk."
                        ),
                        recommendation="Split into focused pull requests and review each on its own.",
                        evidence=[
                            Evidence(
                                kind=EvidenceKind.REPOSITORY_FACT,
                                summary="changeset statistics",
                                detail=(f"files={stats.files_changed} added={stats.added} removed={stats.removed}"),
                                file_path=first.path,
                                line_start=line_no,
                                source_ref="prosecutor:size",
                            )
                        ],
                        file_path=first.path,
                        line_start=line_no,
                        rule_id="pros-large-change",
                    )
                ]
        return []

    def _cross_file_impact(self, review, factory: FindingFactory, concerns: list[str]) -> list[Finding]:
        """Names imported elsewhere in the diff that this patch renames."""
        findings: list[Finding] = []
        removed = review.definitions_removed()
        if not removed:
            return findings
        imported_names: dict[str, set[str]] = {}
        for _, _, text in review.iter_added():
            match = re.match(r"^\s*from\s+([\w.]+)\s+import\s+(.+)$", text)
            if match:
                names = {n.strip().split(" ")[0] for n in match.group(2).split(",")}
                imported_names.setdefault(match.group(1).split(".")[-1], set()).update(names)
        for path, names in removed.items():
            module = path.rsplit("/", 1)[-1].removesuffix(".py")
            used = imported_names.get(module, set())
            broken = sorted(names & used)
            if broken:
                change = review.changeset.find(path)
                line = change.added_locations()[0][0] if change and change.added_locations() else None
                findings.append(
                    factory.make(
                        title=f"Imported name `{broken[0]}` disappears in the same change",
                        category=Category.BREAKING_CHANGE,
                        severity=Severity.HIGH,
                        confidence=0.65,
                        description=(
                            f"`{path}` no longer defines {', '.join(broken)}, yet the diff imports "
                            f"them from `{module}`. This fails at import time."
                        ),
                        recommendation="Update the importing module or keep the original definition.",
                        evidence=[
                            Evidence(
                                kind=EvidenceKind.REPOSITORY_FACT,
                                summary="imports in the diff require removed names",
                                detail=f"missing: {', '.join(broken)}",
                                file_path=path,
                                line_start=line,
                                source_ref="prosecutor:imports",
                            )
                        ],
                        file_path=path,
                        line_start=line,
                        rule_id="pros-import-broken",
                    )
                )
        return findings

    # ------------------------------------------------------------------
    def _merge_deterministic(self, findings: list[Finding], context: AgentContext) -> list[Finding]:
        """Fold engine findings relevant to the Prosecutor's mandate into its view."""
        out = list(findings)
        existing_rules = {f.rule_id for f in out}
        for finding in context.deterministic_findings:
            if finding.rule_id in existing_rules:
                continue
            if finding.category.value in {
                "bug",
                "logic_error",
                "edge_case",
                "breaking_change",
                "regression",
                "suspicious_change",
            }:
                out.append(finding.model_copy(update={"reviewer": self.reviewer_name}))
        cap = context.review.config.limits.max_findings
        return out[:cap]
