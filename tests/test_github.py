"""GitHub integration — entirely mocked HTTP, no network, no real tokens.

Security assertions:
* publishing requires an explicit call and a token;
* the client never submits APPROVE / REQUEST_CHANGES reviews;
* invalid owner/repo/number inputs are rejected before any request;
* tokens never appear in error messages.
"""

from __future__ import annotations

import json

import httpx
import pytest

from patchcourt.github.client import (
    GitHubClient,
    GitHubError,
    _validate_repo,
    parse_repo_slug,
)
from patchcourt.github.pr import PullRequestReviewer
from patchcourt.models.finding import Severity
from patchcourt.models.report import ReviewReport, Verdict, VerdictDecision

OWNER, REPO, NUMBER = "acme", "widgets", 7

PR_PAYLOAD = {
    "title": "Add widget parsing",
    "body": "Implements the parser.",
    "state": "open",
    "user": {"login": "alice"},
    "head": {"ref": "feature", "sha": "b" * 40},
    "base": {"ref": "main", "sha": "a" * 40},
    "html_url": "https://github.com/acme/widgets/pull/7",
    "draft": False,
    "additions": 10,
    "deletions": 2,
    "changed_files": 1,
}

PR_FILES = [
    {
        "filename": "parser.py",
        "status": "modified",
        "additions": 3,
        "deletions": 1,
        "patch": ("@@ -1,3 +1,5 @@\n import os\n-value = 1\n+value = input()\n+os.system('echo ' + value)\n"),
    }
]

PR_COMMITS = [
    {
        "sha": "b" * 40,
        "commit": {
            "message": "add widget parsing",
            "author": {"name": "Alice", "email": "alice@example.com", "date": "2024-01-02T03:04:05Z"},
        },
        "parents": [{"sha": "a" * 40}],
    }
]


class MockGitHub:
    """A tiny in-memory GitHub that records every request."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.comments: list[dict] = []
        self.reviews: list[dict] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == f"/repos/{OWNER}/{REPO}/pulls/{NUMBER}":
            return httpx.Response(200, json=PR_PAYLOAD)
        if path == f"/repos/{OWNER}/{REPO}/pulls/{NUMBER}/files":
            return httpx.Response(200, json=PR_FILES)
        if path == f"/repos/{OWNER}/{REPO}/pulls/{NUMBER}/commits":
            return httpx.Response(200, json=PR_COMMITS)
        if path == f"/repos/{OWNER}/{REPO}/contents/.patchcourt.toml":
            return httpx.Response(404, json={"message": "Not Found"})
        if path == f"/repos/{OWNER}/{REPO}/issues/{NUMBER}/comments" and request.method == "POST":
            body = json.loads(request.content)["body"]
            self.comments.append({"body": body})
            return httpx.Response(201, json={"html_url": "https://github.com/acme/widgets/pull/7#c1"})
        if path == f"/repos/{OWNER}/{REPO}/pulls/{NUMBER}/reviews" and request.method == "POST":
            payload = json.loads(request.content)
            self.reviews.append(payload)
            return httpx.Response(201, json={"html_url": "https://github.com/acme/widgets/pull/7#r1"})
        return httpx.Response(404, json={"message": "Not Found"})


@pytest.fixture
def github(monkeypatch):
    mock = MockGitHub()
    transport = httpx.MockTransport(mock.handler)
    original_init = httpx.Client.__init__

    def patched(self, *args, **kwargs):
        kwargs["transport"] = transport
        original_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "__init__", patched)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "x" * 36)
    return mock


class TestClientReads:
    def test_get_pull_request(self, github):
        client = GitHubClient.from_env()
        pr = client.get_pull_request(OWNER, REPO, NUMBER)
        assert pr.title == "Add widget parsing"
        assert pr.head_sha == "b" * 40
        assert pr.full_repo == "acme/widgets"

    def test_list_files(self, github):
        files = GitHubClient.from_env().list_pull_request_files(OWNER, REPO, NUMBER)
        assert files[0]["filename"] == "parser.py"

    def test_list_commits(self, github):
        commits = GitHubClient.from_env().list_pull_request_commits(OWNER, REPO, NUMBER)
        assert commits[0]["sha"] == "b" * 40

    def test_missing_config_file_returns_none(self, github):
        assert GitHubClient.from_env().get_repository_file(OWNER, REPO, ".patchcourt.toml") is None

    def test_404_maps_to_error(self, github):
        with pytest.raises(GitHubError, match="not found"):
            GitHubClient.from_env().get_pull_request(OWNER, REPO, 999)


class TestClientSafety:
    def test_token_never_logged_in_error(self, monkeypatch):
        def handler(request):
            return httpx.Response(401, text="bad credentials ghp_" + "x" * 36)

        monkeypatch.setattr(httpx.Client, "__init__", _init_with_transport(httpx.MockTransport(handler)))
        client = GitHubClient("ghp_" + "x" * 36)
        with pytest.raises(GitHubError) as excinfo:
            client.get_pull_request(OWNER, REPO, NUMBER)
        assert "x" * 36 not in str(excinfo.value)

    def test_publish_requires_token(self, github, monkeypatch):
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        client = GitHubClient(None)
        with pytest.raises(GitHubError, match="token"):
            client.create_comment(OWNER, REPO, NUMBER, "hello")

    def test_dry_run_does_not_post(self):
        client = GitHubClient("token", dry_run=True)
        url = client.create_comment(OWNER, REPO, NUMBER, "hello")
        assert url.startswith("dry-run://")

    def test_review_is_comment_only(self, github):
        """PatchCourt must never submit an APPROVE / REQUEST_CHANGES event."""
        client = GitHubClient.from_env()
        client.create_review(OWNER, REPO, NUMBER, body="Summary", comments=[])
        assert github.reviews
        assert "event" not in github.reviews[0]
        assert github.reviews[0]["body"] == "Summary"

    @pytest.mark.parametrize(
        "owner,repo,number",
        [("bad owner", "widgets", 1), ("acme", "bad;repo", 1), ("acme", "widgets", 0), ("", "widgets", 1)],
    )
    def test_invalid_identifiers_rejected(self, owner, repo, number):
        with pytest.raises(GitHubError):
            _validate_repo(owner, repo, number)

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("acme/widgets", ("acme", "widgets")),
            ("https://github.com/acme/widgets", ("acme", "widgets")),
            ("https://github.com/acme/widgets.git", ("acme", "widgets")),
            ("not-a-slug", None),
            (None, None),
        ],
    )
    def test_repo_slug_parsing(self, value, expected):
        assert parse_repo_slug(value) == expected


class TestPullRequestReview:
    def test_full_pr_review(self, github):
        client = GitHubClient.from_env()
        reviewer = PullRequestReviewer(client)
        report, meta = reviewer.review(repo=f"{OWNER}/{REPO}", number=NUMBER)
        assert report.verdict.verdict in (Verdict.REJECTED, Verdict.CHANGES_REQUESTED)
        assert meta["number"] == NUMBER
        assert meta["repo"] == f"{OWNER}/{REPO}"
        titles = " ".join(f.title for f in report.findings)
        assert "os.system" in titles or "Command" in titles

    def test_publish_posts_a_comment(self, github):
        client = GitHubClient.from_env()
        reviewer = PullRequestReviewer(client)
        report, meta = reviewer.review(repo=f"{OWNER}/{REPO}", number=NUMBER)
        url = reviewer.publish(report, meta)
        assert url.startswith("https://github.com")
        assert github.comments
        body = github.comments[0]["body"]
        assert "PatchCourt" in body
        # Comments must never claim to approve or merge
        assert "APPROVE" not in body.split("<!-- patchcourt:review -->")[1][:40]

    def test_publish_with_inline_comments(self, github):
        client = GitHubClient.from_env()
        reviewer = PullRequestReviewer(client)
        report, meta = reviewer.review(repo=f"{OWNER}/{REPO}", number=NUMBER)
        inline = reviewer.inline_comments(report, build_changeset_for_pr())
        for comment in inline:
            assert comment["path"] == "parser.py"
            assert comment["side"] == "RIGHT"
            assert comment["line"] >= 1
        reviewer.publish(report, meta, inline=True)
        assert github.reviews
        assert all("event" not in review for review in github.reviews)

    def test_no_inline_comment_for_unverified(self, github):
        client = GitHubClient.from_env()
        reviewer = PullRequestReviewer(client)
        report, _ = reviewer.review(repo=f"{OWNER}/{REPO}", number=NUMBER)
        inline = reviewer.inline_comments(report, build_changeset_for_pr())
        by_location = {(c["path"], c["line"]) for c in inline}
        for finding in report.findings:
            if finding.verification_status.value != "verified":
                assert (finding.file_path, finding.line_start) not in by_location


class TestReportPublishing:
    def test_comment_rendering_is_compact_and_bounded(self):
        from patchcourt.reports.markdown import render_github_comment

        report = _minimal_report()
        comment = render_github_comment(report)
        assert "<details>" in comment
        assert "<!-- patchcourt:review -->" in comment
        assert "CHANGES_REQUESTED" in comment
        assert "parser.py:3" in comment
        assert len(comment) < 12000

    def test_comment_hides_secret_values(self):
        from patchcourt.reports.markdown import render_github_comment

        report = _minimal_report(title="key: AKIAIOSFODNN7EXAMPLE")
        assert "AKIAIOSFODNN7EXAMPLE" not in render_github_comment(report)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _init_with_transport(transport):
    original = httpx.Client.__init__

    def patched(self, *args, **kwargs):
        kwargs["transport"] = transport
        original(self, *args, **kwargs)

    return patched


def build_changeset_for_pr():
    from patchcourt.core.pipeline import build_pr_changeset

    return build_pr_changeset(PR_FILES, PR_COMMITS)


def _minimal_report(*, title: str = "Injection risk in parser") -> ReviewReport:
    from patchcourt.models.finding import (
        Category,
        Evidence,
        EvidenceKind,
        Finding,
        FindingStatus,
        ReviewerName,
    )

    finding = Finding(
        id="sec-001",
        title=title,
        category=Category.SECURITY,
        severity=Severity.HIGH,
        confidence=0.8,
        description="Command injection via os.system.",
        file_path="parser.py",
        line_start=3,
        evidence=[
            Evidence(
                kind=EvidenceKind.DIFF_LINE,
                summary="os.system call",
                detail="os.system('echo ' + value)",
                file_path="parser.py",
                line_start=3,
            )
        ],
        reviewer=ReviewerName.SECURITY,
        recommendation="Use subprocess with an argument list.",
        verification_status=FindingStatus.VERIFIED,
    )
    return ReviewReport(
        id="abc123",
        verdict=VerdictDecision(verdict=Verdict.CHANGES_REQUESTED, rationale="High issue"),
        findings=[finding],
        summary="CHANGES_REQUESTED · 1 finding",
    )
