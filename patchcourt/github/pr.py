"""Pull-request review orchestration and publishing.

The flow is deliberately human-gated:

1. fetch PR metadata, files and commits (read-only);
2. convert the patches into a :class:`Changeset` and run the normal pipeline;
3. render a GitHub comment;
4. **only if the operator asked to publish** (and confirmed, unless ``--yes``),
   post the comment — with inline comments only where the finding's file and
   line are inside the PR's changed hunks.

PatchCourt does not submit APPROVE/REQUEST_CHANGES reviews and never merges.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from patchcourt.core.pipeline import ReviewPipeline, build_pr_changeset
from patchcourt.diff.validator import LocationCheck, validate_location
from patchcourt.github.client import GitHubClient, GitHubError, parse_repo_slug
from patchcourt.models.agents import ReviewConfig
from patchcourt.models.config import RepositoryConfig, default_config
from patchcourt.models.finding import Severity
from patchcourt.models.report import ReviewReport
from patchcourt.models.target import ReviewTarget, TargetKind
from patchcourt.reports.markdown import render_github_comment
from patchcourt.utils.logging import get_logger
from patchcourt.utils.redaction import redact

log = get_logger("github.pr")

_SEV_ICON = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}


class PullRequestReviewer:
    """Review a GitHub PR with the full PatchCourt pipeline."""

    def __init__(
        self,
        client: GitHubClient,
        *,
        config: RepositoryConfig | None = None,
        review_config: ReviewConfig | None = None,
        ai_client=None,
    ) -> None:
        self.client = client
        self.config = config or default_config()
        self.review_config = review_config or ReviewConfig()
        self.ai_client = ai_client

    # ------------------------------------------------------------------
    def _resolve_repo(self, repo: str | None) -> tuple[str, str]:
        parsed = parse_repo_slug(repo)
        if parsed:
            return parsed
        # Fall back to the origin remote of the current checkout.
        try:
            from patchcourt.git.repository import GitRepository, discover_repository

            root = discover_repository(Path("."))
            remote = GitRepository(root)._git("config", "--get", "remote.origin.url")
            parsed = parse_repo_slug(remote.stdout.strip())
            if parsed:
                return parsed
        except Exception as exc:
            # Keep the cause: "could not determine repository" alone hides a
            # missing remote, a permissions problem or a broken git install.
            log.debug("origin remote lookup failed: %s", exc)
        raise GitHubError(
            "could not determine repository — pass --repo owner/name, or run inside "
            "a checkout whose `origin` remote points at a supported host"
        )

    def _repo_config(self, owner: str, repo: str, ref: str) -> RepositoryConfig:
        """Repository-level configuration from ``.patchcourt.toml`` in the PR head."""
        content = self.client.get_repository_file(owner, repo, ".patchcourt.toml", ref=ref)
        if not content:
            return self.config
        try:
            import tomllib

            data = tomllib.loads(content)
            section = data.get("patchcourt", data)
            return RepositoryConfig.model_validate(section)
        except Exception as exc:
            log.warning("ignoring invalid .patchcourt.toml in %s/%s: %s", owner, repo, exc)
            return self.config

    # ------------------------------------------------------------------
    def review(self, *, repo: str | None, number: int) -> tuple[ReviewReport, dict[str, Any]]:
        owner, name = self._resolve_repo(repo)
        pr = self.client.get_pull_request(owner, name, number)
        files = self.client.list_pull_request_files(owner, name, number, max_files=self.config.limits.max_files)
        commits = self.client.list_pull_request_commits(owner, name, number)
        if not files:
            raise GitHubError(f"pull request {owner}/{name}#{number} has no changed files")

        config = self._repo_config(owner, name, pr.head_sha)
        changeset = build_pr_changeset(files, commits)
        changeset.base_ref = pr.base_sha
        changeset.head_ref = pr.head_sha
        target = ReviewTarget(
            kind=TargetKind.PULL_REQUEST,
            repository=f"{owner}/{name}",
            pr_number=number,
            owner=owner,
            repo=name,
        )
        pipeline = ReviewPipeline(config=config, review_config=self.review_config, ai_client=self.ai_client)
        run = pipeline.run(target, changeset, repository=None)
        report = run.report
        report.metadata["pr"] = pr.as_meta()
        report.metadata["pr_draft"] = pr.draft
        return report, pr.as_meta()

    # ------------------------------------------------------------------
    def inline_comments(self, report: ReviewReport, changeset) -> list[dict[str, Any]]:
        """Build inline review comments only for exactly-located findings."""
        comments: list[dict[str, Any]] = []
        limit = self.config.github.max_inline_comments
        for finding in report.sorted_findings():
            if len(comments) >= limit:
                break
            if not finding.file_path or not finding.line_start:
                continue
            if finding.verification_status.value != "verified":
                continue
            check = validate_location(changeset, finding.file_path, finding.line_start)
            if check.check is not LocationCheck.VALID:
                continue
            body = (
                f"{_SEV_ICON[finding.severity]} **PatchCourt: {finding.severity.value}** — "
                f"{redact(finding.title)}\n\n"
                f"{redact(finding.description)[:1200]}\n\n"
                f"**Recommendation:** {redact(finding.recommendation)[:600]}\n\n"
                f"<sub>confidence {finding.effective_confidence:.0%} · filed by {finding.reviewer.display} "
                f"· finding `{finding.id}`</sub>"
            )
            comments.append(
                {
                    "path": finding.file_path,
                    "line": finding.line_start,
                    "side": "RIGHT",
                    "body": body[:6000],
                }
            )
        return comments

    def publish(self, report: ReviewReport, pr_meta: dict[str, Any], *, inline: bool = False) -> str:
        """Publish the review as a GitHub comment. Requires explicit invocation."""
        owner, _, name = str(pr_meta["repo"]).partition("/")
        number = int(pr_meta["number"])
        body = render_github_comment(report)
        if inline:
            changeset = build_pr_changeset(
                self.client.list_pull_request_files(owner, name, number, max_files=self.config.limits.max_files)
            )
            comments = self.inline_comments(report, changeset)
            if comments:
                return self.client.create_review(owner, name, number, body=body, comments=comments)
        return self.client.create_comment(owner, name, number, body)

    def close(self) -> None:
        self.client.close()


def pr_summary_line(report: ReviewReport) -> str:
    """Compact one-liner used in CI logs."""
    return f"PR review {report.id}: {report.verdict.verdict.value} — {redact(report.summary)}"
