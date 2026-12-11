"""The review pipeline.

Stages (mirrors the product specification):

1. resolve target and collect the changeset (git or diff file);
2. build the review context (languages, tests, security-sensitive paths);
3. run the deterministic analyzers;
4. run the five reviewers independently (round 1);
5. cross-examine: deterministically derived challenges plus the Defender's
   rebuttals and the Judge's deliberation (round 2+);
6. validate every finding's location and evidence;
7. merge duplicates;
8. run the Judge;
9. assemble the structured report.

The pipeline never writes to the repository and never executes repository
code. All external AI calls are optional and fail soft.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from patchcourt import __version__
from patchcourt.agents.base import AgentContext
from patchcourt.agents.judge.agent import JudgeAgent
from patchcourt.agents.prompts import compact_finding
from patchcourt.agents.registry import build_agents
from patchcourt.analyzers.base import AnalyzerResult
from patchcourt.analyzers.duplicates import DuplicateFindingDetector
from patchcourt.analyzers.registry import build_default_analyzers, run_analyzers
from patchcourt.analyzers.tests_analyzer import test_inventory_from_files
from patchcourt.core.context import ReviewContext, build_context
from patchcourt.core.validation import validate_findings
from patchcourt.diff.parser import parse_unified_diff_file
from patchcourt.diff.validator import LocationCheck, validate_location
from patchcourt.git.repository import GitRepository, discover_repository
from patchcourt.models.agents import AgentOpinion, AgentRole, ReviewConfig
from patchcourt.models.changeset import Changeset
from patchcourt.models.config import RepositoryConfig, default_config
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.models.report import (
    AgentSummary,
    CrossExamination,
    ReviewReport,
    ReviewStats,
    ReviewStatus,
    VerdictDecision,
)
from patchcourt.models.target import ReviewTarget, TargetKind
from patchcourt.utils.logging import get_logger
from patchcourt.utils.redaction import redact

log = get_logger("pipeline")


#: A git object id: abbreviated or full, lowercase hex.
_SHA_RE = re.compile(r"[0-9a-f]{7,64}")


@dataclass
class ReviewRun:
    """Result bundle returned to the CLI/API."""

    report: ReviewReport
    context: ReviewContext
    changeset: Changeset
    ai_notes: list[str] = field(default_factory=list)


class ReviewPipeline:
    """Coordinates analyzers and agents into one verdict-bearing report."""

    def __init__(
        self,
        config: RepositoryConfig | None = None,
        review_config: ReviewConfig | None = None,
        *,
        ai_client=None,
    ) -> None:
        self.config = config or default_config()
        self.review_config = review_config or ReviewConfig()
        self.ai_client = ai_client
        self.ai_notes: list[str] = []

    # ------------------------------------------------------------------
    # Target resolution
    # ------------------------------------------------------------------
    def resolve_target(
        self,
        *,
        path: str = ".",
        commit: str | None = None,
        base: str | None = None,
        head: str | None = None,
        diff_file: str | None = None,
        staged: bool = False,
        pr_number: int | None = None,
        owner: str | None = None,
        repo: str | None = None,
    ) -> tuple[ReviewTarget, Changeset, Path | None]:
        """Turn CLI arguments into a target plus a parsed changeset."""
        if diff_file:
            target = ReviewTarget(kind=TargetKind.DIFF_FILE, diff_path=diff_file, repository=path)
            changeset = parse_unified_diff_file(diff_file, max_bytes=self.config.limits.max_file_bytes * 20)
            return target, changeset, None

        if pr_number is not None:
            target = ReviewTarget(
                kind=TargetKind.PULL_REQUEST,
                repository=path,
                pr_number=pr_number,
                owner=owner,
                repo=repo,
            )
            try:
                repo_path = discover_repository(path)
            except Exception:
                return target, Changeset(source="api"), None
            return target, Changeset(source="api"), repo_path

        repo_root = discover_repository(path)
        repository = GitRepository(repo_root, limits=self.config.limits)

        if commit:
            target = ReviewTarget(kind=TargetKind.COMMIT, repository=str(repo_root), commit=commit)
            changeset = repository.changeset_for_commit(commit)
            return target, changeset, repo_root

        if base:
            head_ref = head or "HEAD"
            target = ReviewTarget(kind=TargetKind.RANGE, repository=str(repo_root), base=base, head=head_ref)
            changeset = repository.changeset_between(base, head_ref)
            return target, changeset, repo_root

        if staged:
            target = ReviewTarget(kind=TargetKind.STAGED, repository=str(repo_root))
            changeset = repository.changeset_for_worktree(staged_only=True)
            return target, changeset, repo_root

        branch = repository.current_branch()
        mainline = repository.default_branch()
        if mainline and branch != mainline and repository.has_commits():
            target = ReviewTarget(kind=TargetKind.RANGE, repository=str(repo_root), base=mainline, head="HEAD")
            try:
                changeset = repository.changeset_between(mainline, "HEAD")
            except Exception:
                changeset = repository.changeset_for_worktree()
            return target, changeset, repo_root

        target = ReviewTarget(kind=TargetKind.WORKING_TREE, repository=str(repo_root))
        changeset = repository.changeset_for_worktree()
        return target, changeset, repo_root

    # ------------------------------------------------------------------
    # Full run
    # ------------------------------------------------------------------
    def run(self, target: ReviewTarget, changeset: Changeset, repository: Path | str | None = None) -> ReviewRun:
        started = time.perf_counter()
        self.ai_notes = []

        repository_path = Path(repository).resolve() if repository else None
        repository_name = self._repository_name(repository_path, target)

        inventory = self._inventory(repository_path)
        context = build_context(
            changeset,
            target,
            config=self.config,
            repository_path=repository_path,
            repository_name=repository_name,
            test_inventory=inventory,
        )
        self._apply_limits(context)

        # ---- 3. deterministic engine ---------------------------------
        analyzers = build_default_analyzers(self.config)
        analyzer_results = run_analyzers(analyzers, context)
        deterministic = self._collect_analyzer_findings(analyzer_results)
        context.metadata["analyzers"] = ",".join(r.name for r in analyzer_results)

        # ---- 4/5. agents with cross-examination ----------------------
        opinions, cross = self._run_agents(context, deterministic)

        # ---- 6. evidence validation ----------------------------------
        candidates = self._collect_agent_findings(opinions, deterministic)
        validated, refuted = validate_findings(candidates, changeset)

        # ---- 7. duplicates -------------------------------------------
        detector = DuplicateFindingDetector()
        kept, _duplicates, merged_count = detector.deduplicate(validated)
        kept = [f for f in kept if f.effective_confidence >= self.config.min_confidence or f.is_confirmed]

        # ---- 8. judge ------------------------------------------------
        judge = JudgeAgent()
        decision = judge.decide(kept, rules=self.config.verdict)
        decision = self._apply_ai_judge(decision, context, kept, opinions)

        # ---- 9. report -----------------------------------------------
        duration_ms = int((time.perf_counter() - started) * 1000)
        report = self._build_report(
            context=context,
            findings=kept,
            refuted=refuted,
            duplicates_merged=merged_count,
            cross=cross,
            opinions=opinions,
            decision=decision,
            analyzer_results=analyzer_results,
            duration_ms=duration_ms,
        )
        return ReviewRun(report=report, context=context, changeset=changeset, ai_notes=self.ai_notes)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _repository_name(repository_path: Path | None, target: ReviewTarget) -> str:
        if target.owner and target.repo:
            return f"{target.owner}/{target.repo}"
        if repository_path is not None:
            return repository_path.name
        return "unknown"

    def _inventory(self, repository_path: Path | None):
        if repository_path is None or not repository_path.exists():
            return test_inventory_from_files({})
        files: dict[str, str] = {}
        budget = 200
        try:
            repository = GitRepository(repository_path, limits=self.config.limits)
            listed = repository.list_worktree_files(limit=20000)
        except Exception:
            return test_inventory_from_files({})
        from patchcourt.utils.paths import is_test_path

        for path in listed:
            if not is_test_path(path):
                continue
            content = repository.read_worktree_file(path)
            if content is not None:
                files[path] = content
            budget -= 1
            if budget <= 0:
                break
        return test_inventory_from_files(files)

    def _apply_limits(self, context: ReviewContext) -> None:
        stats = context.changeset.stats
        limit = self.config.limits.max_diff_lines
        if stats.added + stats.removed > limit:
            context.warnings.append(
                f"diff has {stats.added + stats.removed} changed lines (limit {limit}); "
                "analysis covers the first files only"
            )

    @staticmethod
    def _collect_analyzer_findings(results: list[AnalyzerResult]) -> list[Finding]:
        findings: list[Finding] = []
        for result in results:
            findings.extend(result.findings)
        return findings

    def _run_agents(
        self, context: ReviewContext, deterministic: list[Finding]
    ) -> tuple[dict[AgentRole, AgentOpinion], list[CrossExamination]]:
        agents = build_agents(self.review_config.agents)
        opinions: dict[AgentRole, AgentOpinion] = {}
        cross: list[CrossExamination] = []
        ai_enabled = bool(self.review_config.use_ai and self.ai_client is not None)

        # Round 1 — independent investigation. Order matters only in that the
        # Defender, Security, Test Engineer see the machine-checked findings.
        first_pass_order = [r for r in agents if r is not AgentRole.JUDGE]
        for role in first_pass_order:
            if not self.review_config.includes(role):
                continue
            agent_ctx = AgentContext(
                review=context,
                deterministic_findings=deterministic,
                prior_opinions=dict(opinions),
                round_number=1,
                ai_enabled=ai_enabled,
            )
            opinion = agents[role].review(agent_ctx)
            if ai_enabled and role is not AgentRole.DEFENDER:
                opinion = self._augment_with_ai(role, context, deterministic, opinion, opinions)
            opinions[role] = opinion
            log.debug("agent %s produced %d findings", role.value, len(opinion.findings))

        # Round 2 — cross-examination. The Defender explicitly challenges the
        # Prosecutor and Security Reviewer; recorded for transparency.
        if self.review_config.cross_examination:
            cross = self._cross_examine(context, opinions)

        # Judge runs last with the complete case file.
        if AgentRole.JUDGE in agents and self.review_config.includes(AgentRole.JUDGE):
            judge_ctx = AgentContext(
                review=context,
                deterministic_findings=deterministic,
                prior_opinions=dict(opinions),
                round_number=2,
                ai_enabled=ai_enabled,
            )
            opinions[AgentRole.JUDGE] = agents[AgentRole.JUDGE].review(judge_ctx)
        return opinions, cross

    def _cross_examine(self, context: ReviewContext, opinions: dict[AgentRole, AgentOpinion]) -> list[CrossExamination]:
        defender = opinions.get(AgentRole.DEFENDER)
        results: list[CrossExamination] = []
        defender_refs = {
            tag for opinion in [defender] if opinion is not None for finding in opinion.findings for tag in finding.tags
        }
        for challenger in (AgentRole.PROSECUTOR, AgentRole.SECURITY):
            opinion = opinions.get(challenger)
            if opinion is None:
                continue
            for finding in opinion.findings:
                challenged = finding.id in defender_refs
                outcome = (
                    "refuted"
                    if challenged
                    else ("upheld" if finding.is_confirmed and finding.evidence_trust >= 0.8 else "unresolved")
                )
                results.append(
                    CrossExamination(
                        finding_id=finding.id,
                        challenger=challenger.value,
                        challenge=redact(finding.title)[:300],
                        defender_response=(
                            "Defender filed counter-evidence" if challenged else "No specific rebuttal filed"
                        ),
                        outcome=outcome,
                        evidence_added=[e.summary for e in finding.evidence][:3],
                    )
                )
        return results[:80]

    def _collect_agent_findings(
        self, opinions: dict[AgentRole, AgentOpinion], deterministic: list[Finding]
    ) -> list[Finding]:
        """Union of analyzer + agent findings, de-duplicated by id."""
        pool: list[Finding] = []
        seen: set[str] = set()
        for finding in deterministic:
            if finding.id not in seen:
                seen.add(finding.id)
                pool.append(finding)
        for role in (AgentRole.SECURITY, AgentRole.PROSECUTOR, AgentRole.TEST_ENGINEER, AgentRole.DEFENDER):
            opinion = opinions.get(role)
            if opinion is None:
                continue
            for finding in opinion.findings:
                key = f"{finding.id}:{finding.fingerprint()}"
                if key in seen:
                    continue
                seen.add(key)
                pool.append(finding)
        return pool

    # ------------------------------------------------------------------
    # AI augmentation (optional; never required for a review)
    # ------------------------------------------------------------------
    def _augment_with_ai(
        self,
        role: AgentRole,
        context: ReviewContext,
        deterministic: list[Finding],
        opinion: AgentOpinion,
        prior: dict[AgentRole, AgentOpinion],
    ) -> AgentOpinion:
        if self.ai_client is None:
            return opinion
        try:
            from patchcourt.ai.agents import request_opinion

            ai_opinion = request_opinion(
                self.ai_client,
                role,
                context,
                deterministic=[compact_finding(f) for f in deterministic[:20]],
                allegations=[compact_finding(f) for f in opinion.findings[:15]] if role is AgentRole.DEFENDER else None,
            )
        except Exception as exc:
            self.ai_notes.append(f"AI {role.value} pass failed: {type(exc).__name__}: {exc}")
            log.warning("AI %s pass failed: %s", role.value, exc)
            return opinion

        if ai_opinion is None:
            self.ai_notes.append(f"AI {role.value} pass returned no usable output")
            return opinion
        merged = opinion.model_copy(deep=True)
        merged.findings.extend(ai_opinion.findings)
        merged.statement = (merged.statement + " " + ai_opinion.statement).strip()
        merged.mode = "hybrid"
        if ai_opinion.findings:
            self.ai_notes.append(f"AI {role.value} pass added {len(ai_opinion.findings)} unverified claim(s)")
        return merged

    def _apply_ai_judge(
        self,
        decision: VerdictDecision,
        context: ReviewContext,
        findings: list[Finding],
        opinions: dict[AgentRole, AgentOpinion],
    ) -> VerdictDecision:
        if not (self.review_config.use_ai and self.ai_client is not None):
            return decision
        try:
            from patchcourt.ai.agents import request_judgment

            ai_judgment = request_judgment(self.ai_client, context, [compact_finding(f) for f in findings[:40]])
        except Exception as exc:
            self.ai_notes.append(f"AI judge pass failed: {type(exc).__name__}: {exc}")
            return decision
        if not ai_judgment:
            return decision
        # AI may annotate the rationale; it may never override the deterministic verdict.
        note = str(ai_judgment.get("statement", ""))[:1200]
        updated = decision.model_copy(
            update={
                "rationale": (
                    decision.rationale + ("\n\nAI assessment (advisory, non-binding): " + redact(note) if note else "")
                ),
                "rule_trace": [*decision.rule_trace, "AI judge assessment recorded as advisory only"],
            }
        )
        self.ai_notes.append("AI judge assessment recorded as advisory (verdict unchanged)")
        return updated

    # ------------------------------------------------------------------
    def _build_report(
        self,
        *,
        context: ReviewContext,
        findings: list[Finding],
        refuted: list[Finding],
        duplicates_merged: int,
        cross: list[CrossExamination],
        opinions: dict[AgentRole, AgentOpinion],
        decision: VerdictDecision,
        analyzer_results: list[AnalyzerResult],
        duration_ms: int,
    ) -> ReviewReport:
        stats = ReviewStats.from_findings(
            findings,
            diffs=context.changeset.stats,
            duration_ms=duration_ms,
            ai_used=bool(self.review_config.use_ai and self.ai_client is not None),
        )
        # A reviewer's report survives when the same defect is present in the
        # final docket under its own id or under a merged duplicate id.
        surviving_ids: set[str] = {f.id for f in findings}
        surviving_fingerprints: set[str] = {f.fingerprint for f in findings}
        for role, opinion in opinions.items():
            kept = [f for f in opinion.findings if f.id in surviving_ids or f.fingerprint in surviving_fingerprints]
            opinions[role] = opinion.model_copy(update={"findings": kept}) if kept else opinion
        agents = [
            AgentSummary(
                agent=role.value,
                role=role.display,
                findings_filed=len(opinion.findings),
                findings_upheld=sum(1 for f in opinion.findings if f.id in surviving_ids),
                findings_refuted=sum(1 for f in opinion.findings if f.verification_status is FindingStatus.REFUTED),
                findings_blocking=sum(1 for f in opinion.findings if f.id in decision.blocking_findings),
                concerns=opinion.concerns[:10],
                statement=redact(opinion.statement)[:1500],
                mode=opinion.mode,
                duration_ms=opinion.duration_ms,
            )
            for role, opinion in opinions.items()
        ]
        report_id = uuid.uuid4().hex[:12]
        ai_provider = None
        ai_model = None
        if self.ai_client is not None:
            ai_provider = getattr(self.ai_client, "provider_name", None)
            ai_model = getattr(self.ai_client, "model", None)
        return ReviewReport(
            id=report_id,
            created_at=datetime.now(UTC),
            tool_version=__version__,
            repository=context.repository_name,
            target_description=context.target.describe(),
            base_ref=context.changeset.base_ref,
            head_ref=context.changeset.head_ref,
            head_sha=context.changeset.head_ref if _is_sha(context.changeset.head_ref) else None,
            commits=[c.short_sha or c.sha[:10] for c in context.changeset.commits],
            files=context.changeset.changed_paths[:500],
            languages=context.languages,
            verdict=decision,
            status=ReviewStatus.COMPLETED,
            summary=self._summary(decision, findings, context),
            findings=findings,
            refuted_findings=refuted,
            duplicates_merged=duplicates_merged,
            cross_examination=cross,
            agents=agents,
            stats=stats,
            ai_enabled=bool(self.review_config.use_ai and self.ai_client is not None),
            ai_provider=ai_provider,
            ai_model=ai_model,
            warnings=[*context.warnings, *self.ai_notes],
            metadata={
                "analyzers": {
                    r.name: {"findings": len(r.findings), "duration_ms": r.duration_ms, "errors": r.errors}
                    for r in analyzer_results
                },
                "rule_trace": decision.rule_trace,
            },
        )

    @staticmethod
    def _summary(decision: VerdictDecision, findings: list[Finding], context: ReviewContext) -> str:
        confirmed = [f for f in findings if f.is_confirmed]
        critical = [f for f in confirmed if f.severity is Severity.CRITICAL]
        parts = [
            f"{decision.verdict.emoji} {decision.verdict.value}",
            f"{len(findings)} finding(s) on the docket, {len(confirmed)} confirmed",
        ]
        if critical:
            parts.append(f"{len(critical)} confirmed critical")
        parts.append(f"{context.changeset.stats.files_changed} file(s) changed")
        return " · ".join(parts)


def _is_sha(value: str | None) -> bool:
    if not value:
        return False
    return bool(_SHA_RE.fullmatch(value.lower()))


def build_pr_changeset(pr_files: list[dict], commits: list[dict] | None = None) -> Changeset:
    """Convert GitHub API PR file payloads into a Changeset (used by github/)."""
    from datetime import datetime as _dt

    from patchcourt.diff.parser import parse_unified_diff
    from patchcourt.models.changeset import ChangeKind, CommitInfo, FileChange
    from patchcourt.utils.paths import detect_language

    files = []
    for entry in pr_files:
        filename = str(entry.get("filename", ""))
        patch = entry.get("patch") or ""
        status = str(entry.get("status", "modified"))
        kind = {"added": ChangeKind.ADDED, "removed": ChangeKind.DELETED, "renamed": ChangeKind.RENAMED}.get(
            status, ChangeKind.MODIFIED
        )
        hunks = []
        if patch:
            synthetic = f"diff --git a/{filename} b/{filename}\n--- a/{filename}\n+++ b/{filename}\n"
            try:
                parsed = parse_unified_diff(synthetic + patch, source="api")
                if parsed.files:
                    hunks = parsed.files[0].hunks
            except Exception:
                hunks = []
        files.append(
            FileChange(
                path=filename,
                old_path=entry.get("previous_filename"),
                kind=kind,
                is_binary=not patch and status != "removed",
                hunks=hunks,
                added_lines=int(entry.get("additions") or 0),
                removed_lines=int(entry.get("deletions") or 0),
                language=detect_language(filename),
            )
        )
    commit_infos = []
    for commit in commits or []:
        sha = str(commit.get("sha", ""))[:40]
        if not sha:
            continue
        author = (commit.get("commit") or {}).get("author") or {}
        date = author.get("date")
        try:
            timestamp = int(_dt.fromisoformat(date.replace("Z", "+00:00")).timestamp()) if date else 0
        except ValueError:
            timestamp = 0
        commit_infos.append(
            CommitInfo.from_git_fields(
                sha=sha,
                author=author.get("name", ""),
                email=author.get("email", ""),
                timestamp=timestamp,
                message=(commit.get("commit") or {}).get("message", ""),
                parents=[p.get("sha", "") for p in commit.get("parents") or []],
            )
        )
    return Changeset(files=files, commits=commit_infos, source="api")


__all__ = [
    "Category",
    "Evidence",
    "EvidenceKind",
    "LocationCheck",
    "ReviewPipeline",
    "ReviewRun",
    "ReviewerName",
    "build_pr_changeset",
    "validate_location",
]
