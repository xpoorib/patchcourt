"""Minimal, safe GitHub REST client (no third-party SDK required).

Only the endpoints PatchCourt needs are implemented, and every mutating
request lives behind an explicit method so a read-only code path cannot
accidentally write. Tokens are never logged, and are scrubbed from error text.
"""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass
from typing import Any

import httpx

from patchcourt.utils.logging import get_logger
from patchcourt.utils.redaction import redact

log = get_logger("github")

_API_VERSION = "2022-11-28"
_OWNER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


class GitHubError(RuntimeError):
    """Any GitHub API failure, with the token scrubbed from the message."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(redact(message))
        self.status = status


@dataclass
class PullRequestInfo:
    owner: str
    repo: str
    number: int
    title: str
    body: str
    state: str
    author: str
    base_ref: str
    base_sha: str
    head_ref: str
    head_sha: str
    html_url: str
    draft: bool
    additions: int = 0
    deletions: int = 0
    changed_files: int = 0

    @property
    def full_repo(self) -> str:
        return f"{self.owner}/{self.repo}"

    def as_meta(self) -> dict[str, Any]:
        return {
            "repo": self.full_repo,
            "number": self.number,
            "title": self.title,
            "sha": self.head_sha,
            "base": self.base_ref,
            "head": self.head_ref,
            "url": self.html_url,
            "author": self.author,
        }


class GitHubClient:
    """Thin wrapper over the REST endpoints PatchCourt needs."""

    def __init__(
        self,
        token: str | None,
        *,
        api_url: str = "https://api.github.com",
        timeout: float = 30.0,
        dry_run: bool = False,
    ) -> None:
        self._token = token
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self.dry_run = dry_run
        self._client = httpx.Client(
            base_url=self.api_url,
            timeout=timeout,
            headers=self._headers(),
            follow_redirects=False,
        )

    # ------------------------------------------------------------------
    @classmethod
    def from_env(cls, *, token_env: str = "GITHUB_TOKEN", api_url: str | None = None) -> GitHubClient:
        """Build a client from the environment. Public-repo reads need no token."""
        token = os.environ.get(token_env) or os.environ.get("GH_TOKEN")
        resolved_url = api_url or os.environ.get("GITHUB_API_URL") or "https://api.github.com"
        return cls(token, api_url=resolved_url)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": _API_VERSION,
            "User-Agent": "patchcourt",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    @property
    def authenticated(self) -> bool:
        return bool(self._token)

    # ------------------------------------------------------------------
    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise GitHubError(f"network error calling GitHub: {exc}") from exc
        if response.status_code == 401:
            raise GitHubError("GitHub authentication failed — check GITHUB_TOKEN", status=401)
        if response.status_code == 403:
            remaining = response.headers.get("x-ratelimit-remaining")
            if remaining == "0":
                raise GitHubError("GitHub API rate limit exceeded", status=403)
            raise GitHubError("GitHub denied the request (insufficient permissions?)", status=403)
        if response.status_code == 404:
            raise GitHubError(f"not found: {path}", status=404)
        if response.status_code >= 400:
            raise GitHubError(
                f"GitHub API error {response.status_code}: {response.text[:300]}", status=response.status_code
            )
        return response

    # ---- read-only endpoints ----------------------------------------
    def get_pull_request(self, owner: str, repo: str, number: int) -> PullRequestInfo:
        _validate_repo(owner, repo, number)
        data = self._request("GET", f"/repos/{owner}/{repo}/pulls/{number}").json()
        return _pr_from_json(data, owner, repo, number)

    def list_pull_request_files(self, owner: str, repo: str, number: int, *, max_files: int = 300) -> list[dict]:
        _validate_repo(owner, repo, number)
        files: list[dict] = []
        page = 1
        while page <= 10 and len(files) < max_files:
            response = self._request(
                "GET",
                f"/repos/{owner}/{repo}/pulls/{number}/files",
                params={"per_page": 100, "page": page},
            )
            batch = response.json()
            if not isinstance(batch, list) or not batch:
                break
            files.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return files[:max_files]

    def list_pull_request_commits(self, owner: str, repo: str, number: int, *, max_commits: int = 100) -> list[dict]:
        _validate_repo(owner, repo, number)
        response = self._request(
            "GET",
            f"/repos/{owner}/{repo}/pulls/{number}/commits",
            params={"per_page": min(100, max_commits)},
        )
        data = response.json()
        return data if isinstance(data, list) else []

    def get_repository_file(self, owner: str, repo: str, path: str, *, ref: str | None = None) -> str | None:
        """Fetch a text file from a repository (used for ``.patchcourt.toml``)."""
        _validate_repo(owner, repo, None)
        if path.startswith("/") or ".." in path:
            raise GitHubError("invalid path")
        try:
            response = self._request(
                "GET", f"/repos/{owner}/{repo}/contents/{path}", params={"ref": ref} if ref else None
            )
        except GitHubError as exc:
            if exc.status == 404:
                return None
            raise
        data = response.json()
        if isinstance(data, dict) and data.get("encoding") == "base64":
            content = data.get("content", "")
            try:
                return base64.b64decode(content).decode("utf-8", errors="replace")
            except Exception:
                return None
        return None

    def whoami(self) -> str:
        data = self._request("GET", "/user").json()
        return str(data.get("login", ""))

    # ---- write endpoints (explicit, never called implicitly) ---------
    def create_comment(self, owner: str, repo: str, number: int, body: str) -> str:
        """Post a PR issue comment. Returns the comment URL."""
        _validate_repo(owner, repo, number)
        if self.dry_run:
            log.info("dry-run: would post a %d-character comment to %s/%s#%d", len(body), owner, repo, number)
            return f"dry-run://{owner}/{repo}#{number}"
        if not self.authenticated:
            raise GitHubError("publishing requires a token (GITHUB_TOKEN)")
        data = self._request("POST", f"/repos/{owner}/{repo}/issues/{number}/comments", json={"body": body}).json()
        return str(data.get("html_url", ""))

    def create_review(
        self,
        owner: str,
        repo: str,
        number: int,
        *,
        body: str,
        comments: list[dict] | None = None,
    ) -> str:
        """Create a *comment-only* review with optional inline comments.

        ``event`` is deliberately omitted: PatchCourt never submits APPROVE or
        REQUEST_CHANGES to GitHub, because a merge decision belongs to humans.
        """
        _validate_repo(owner, repo, number)
        if self.dry_run:
            log.info("dry-run: would create review with %d inline comments", len(comments or []))
            return f"dry-run://{owner}/{repo}#{number}"
        if not self.authenticated:
            raise GitHubError("publishing requires a token (GITHUB_TOKEN)")
        payload: dict[str, Any] = {"body": body}
        if comments:
            payload["comments"] = comments
        data = self._request("POST", f"/repos/{owner}/{repo}/pulls/{number}/reviews", json=payload).json()
        return str(data.get("html_url", ""))

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _validate_repo(owner: str, repo: str, number: int | None) -> None:
    if not _OWNER_RE.match(owner or "") or not _REPO_RE.match(repo or ""):
        raise GitHubError("invalid repository owner/name")
    if number is not None and number < 1:
        raise GitHubError("invalid pull request number")


def _pr_from_json(data: dict, owner: str, repo: str, number: int) -> PullRequestInfo:
    head = data.get("head") or {}
    base = data.get("base") or {}
    return PullRequestInfo(
        owner=owner,
        repo=repo,
        number=number,
        title=str(data.get("title", "")),
        body=str(data.get("body") or ""),
        state=str(data.get("state", "open")),
        author=str((data.get("user") or {}).get("login", "")),
        base_ref=str(base.get("ref", "")),
        base_sha=str(base.get("sha", "")),
        head_ref=str(head.get("ref", "")),
        head_sha=str(head.get("sha", "")),
        html_url=str(data.get("html_url", "")),
        draft=bool(data.get("draft", False)),
        additions=int(data.get("additions") or 0),
        deletions=int(data.get("deletions") or 0),
        changed_files=int(data.get("changed_files") or 0),
    )


def parse_repo_slug(value: str | None) -> tuple[str, str] | None:
    """Accept ``owner/repo`` or an https URL; return ``(owner, repo)``."""
    if not value:
        return None
    value = value.strip().removesuffix(".git")
    if value.startswith("http"):
        parts = [p for p in value.split("/") if p and not p.endswith(":")]
        if "github.com" in parts:
            idx = parts.index("github.com")
            if len(parts) >= idx + 3:
                return parts[idx + 1], parts[idx + 2]
        return None
    if "/" in value:
        owner, _, repo = value.partition("/")
        if _OWNER_RE.match(owner) and _REPO_RE.match(repo):
            return owner, repo
    return None
