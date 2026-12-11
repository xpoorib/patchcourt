"""A strictly read-only view over a git repository.

Security properties (tested in ``tests/test_git.py``):

* Only an allow-list of read-only git subcommands is executed.
* Revision arguments are validated against a conservative character set and
  may never begin with ``-`` (blocks option injection).
* No shell is used; no credentials are ever prompted for.
* Working-tree reads are confined to paths inside the repository root.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from patchcourt.diff.parser import parse_unified_diff
from patchcourt.git.errors import (
    GitCommandError,
    GitError,
    NotARepositoryError,
    UnknownRevisionError,
    UnsafeRevisionError,
)
from patchcourt.models.changeset import (
    ChangeKind,
    Changeset,
    CommitInfo,
    FileChange,
    Hunk,
    LineKind,
)
from patchcourt.models.config import LimitsConfig
from patchcourt.utils.paths import detect_language, normalize_path
from patchcourt.utils.subproc import CommandResult, run_command

#: The complete set of git subcommands PatchCourt may run.  Nothing here
#: mutates the repository, index, refs or configuration.
READ_ONLY_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "rev-parse",
        "log",
        "diff",
        "show",
        "cat-file",
        "ls-tree",
        "ls-files",
        "status",
        "describe",
        "for-each-ref",
        "merge-base",
        "shortlog",
        "rev-list",
        "config",  # only ever read via `config --get`
    }
)

_REVISION_RE = re.compile(r"^[A-Za-z0-9._/~^@{}+\-]{1,200}$")
_PATHSPEC_RE = re.compile(r"^[A-Za-z0-9._/@+\-,= ]{1,500}$")
_SHA_RE = re.compile(r"^[0-9a-f]{4,64}$")


@dataclass(frozen=True)
class RevisionSpec:
    """A validated revision or ``A...B`` range."""

    raw: str
    base: str | None = None
    head: str | None = None
    is_range: bool = False

    @classmethod
    def parse(cls, value: str) -> RevisionSpec:
        value = value.strip()
        if not value:
            raise UnsafeRevisionError("empty revision")
        for sep in ("...", ".."):
            if sep in value:
                left, _, right = value.partition(sep)
                left = left or "HEAD"
                right = right or "HEAD"
                _validate_revision(left)
                _validate_revision(right)
                return cls(raw=value, base=left, head=right, is_range=True)
        _validate_revision(value)
        return cls(raw=value)


def _validate_revision(value: str) -> None:
    if value.startswith("-"):
        raise UnsafeRevisionError(f"revision may not start with '-': {value!r}")
    if not _REVISION_RE.match(value):
        raise UnsafeRevisionError(f"revision contains unsupported characters: {value!r}")
    if " " in value or ";" in value or "`" in value or "$" in value:
        raise UnsafeRevisionError(f"revision contains shell metacharacters: {value!r}")


def discover_repository(start: str | Path = ".") -> Path:
    """Walk upward from ``start`` looking for a ``.git`` directory."""
    current = Path(start).resolve()
    if current.is_file():
        current = current.parent
    for candidate in (current, *current.parents):
        git_marker = candidate / ".git"
        if git_marker.is_dir() or git_marker.is_file():
            return candidate
    raise NotARepositoryError(f"not a git repository: {start}")


class GitRepository:
    """Read-only operations against a repository, with bounded execution."""

    def __init__(self, root: str | Path, *, limits: LimitsConfig | None = None) -> None:
        self.root = discover_repository(root)
        self.limits = limits or LimitsConfig()
        self._rev_cache: dict[str, str] = {}

    # ------------------------------------------------------------------
    # Low-level command execution
    # ------------------------------------------------------------------
    def _git(self, *args: str, timeout: float | None = None, max_output: int = 8_000_000) -> CommandResult:
        if not args:
            raise GitError("no git arguments")
        sub = args[0]
        if sub not in READ_ONLY_SUBCOMMANDS:
            raise GitError(f"refusing to run non-read-only git subcommand: {sub}")
        if sub == "config" and args[1:2] != ("--get",):
            raise GitError("git config is only permitted with --get")
        argv = ["git", *args]
        result = run_command(
            argv,
            cwd=str(self.root),
            timeout=timeout or self.limits.git_timeout_seconds,
            max_output_bytes=max_output,
        )
        if result.timed_out:
            raise GitError(f"git command timed out after {timeout or self.limits.git_timeout_seconds}s")
        return result

    def _git_checked(self, *args: str, **kwargs: object) -> str:
        result = self._git(*args, **kwargs)  # type: ignore[arg-type]
        if not result.ok:
            raise GitCommandError(list(result.argv), result.returncode, result.stderr)
        return result.stdout

    # ------------------------------------------------------------------
    # Metadata
    # ------------------------------------------------------------------
    @property
    def name(self) -> str:
        try:
            return self._git_checked("rev-parse", "--show-toplevel").strip()
        except GitError:
            return str(self.root)

    def is_shallow(self) -> bool:
        result = self._git("rev-parse", "--is-shallow-repository")
        return result.stdout.strip() == "true"

    def default_branch(self) -> str | None:
        """Best-effort detection of the repository's mainline branch."""
        result = self._git("rev-parse", "--abbrev-ref", "origin/HEAD")
        if result.ok:
            ref = result.stdout.strip()
            if "/" in ref:
                return ref.split("/", 1)[1]
        for candidate in ("main", "master", "trunk", "develop"):
            if self._git("rev-parse", "--verify", "--quiet", candidate).ok:
                return candidate
        return None

    def current_branch(self) -> str:
        result = self._git("rev-parse", "--abbrev-ref", "HEAD")
        return result.stdout.strip() if result.ok else "HEAD"

    def has_commits(self) -> bool:
        return self._git("rev-parse", "--verify", "--quiet", "HEAD").ok

    def resolve(self, revision: str) -> str:
        """Resolve a revision to a full commit SHA (raises if unknown)."""
        spec = RevisionSpec.parse(revision)
        target = spec.head if spec.is_range else spec.raw
        if target is None:
            raise GitError(f"could not interpret revision: {revision!r}")
        if target in self._rev_cache:
            return self._rev_cache[target]
        if _SHA_RE.match(target) and len(target) >= 40:
            self._rev_cache[target] = target
            return target
        result = self._git("rev-parse", "--verify", "--end-of-options", f"{target}^{{commit}}")
        if not result.ok:
            raise UnknownRevisionError(f"unknown revision: {revision}")
        sha = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
        if not _SHA_RE.match(sha):
            raise UnknownRevisionError(f"could not resolve revision: {revision}")
        self._rev_cache[target] = sha
        return sha

    def merge_base(self, a: str, b: str) -> str | None:
        result = self._git("merge-base", self.resolve(a), self.resolve(b))
        return result.stdout.strip() if result.ok and result.stdout.strip() else None

    # ------------------------------------------------------------------
    # Commit information
    # ------------------------------------------------------------------
    def commit_info(self, revision: str) -> CommitInfo:
        sha = self.resolve(revision)
        fmt = "%H%x1f%an%x1f%ae%x1f%at%x1f%P%x1f%B"
        out = self._git_checked("show", "-s", f"--format={fmt}", sha)
        fields = out.split("\x1f")
        if len(fields) < 6:
            raise GitError(f"unexpected commit format: {fields!r}")
        parents = fields[4].split() if fields[4].strip() else []
        return CommitInfo.from_git_fields(
            sha=fields[0].strip(),
            author=fields[1],
            email=fields[2],
            timestamp=int(fields[3].strip() or "0"),
            message=fields[5],
            parents=parents,
        )

    def commits_between(self, base: str, head: str, *, limit: int = 200) -> list[CommitInfo]:
        base_sha = self.resolve(base)
        head_sha = self.resolve(head)
        fmt = "%H%x1f%an%x1f%ae%x1f%at%x1f%P%x1f%B%x1e"
        out = self._git_checked("log", f"--max-count={limit}", f"--format={fmt}", f"{base_sha}..{head_sha}")
        commits: list[CommitInfo] = []
        for record in out.split("\x1e"):
            record = record.strip("\n")
            if not record:
                continue
            fields = record.split("\x1f")
            if len(fields) < 6:
                continue
            parents = fields[4].split() if fields[4].strip() else []
            commits.append(
                CommitInfo.from_git_fields(
                    sha=fields[0].strip(),
                    author=fields[1],
                    email=fields[2],
                    timestamp=int(fields[3].strip() or "0"),
                    message=fields[5],
                    parents=parents,
                )
            )
        return commits

    # ------------------------------------------------------------------
    # Diffs
    # ------------------------------------------------------------------
    def diff_text(
        self,
        base: str,
        head: str,
        *,
        context: int = 3,
        paths: list[str] | None = None,
        three_dot: bool = True,
    ) -> str:
        base_sha = self.resolve(base)
        head_sha = self.resolve(head)
        span = f"{base_sha}...{head_sha}" if three_dot else f"{base_sha}..{head_sha}"
        args = [
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            f"--unified={max(0, min(context, 50))}",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            span,
            "--",
        ]
        if paths:
            args.extend(self._validate_pathspecs(paths))
        else:
            args.append(".")
        return self._git_checked(*args, max_output=32_000_000)

    def _validate_pathspecs(self, paths: list[str]) -> list[str]:
        cleaned: list[str] = []
        for p in paths:
            normed = normalize_path(p)
            if not _PATHSPEC_RE.match(normed):
                raise UnsafeRevisionError(f"unsafe pathspec: {p!r}")
            cleaned.append(normed)
        return cleaned

    def changeset_between(self, base: str, head: str, *, context: int = 3, paths: list[str] | None = None) -> Changeset:
        text = self.diff_text(base, head, context=context, paths=paths)
        changeset = parse_unified_diff(text, source="git")
        base_sha, head_sha = self.resolve(base), self.resolve(head)
        try:
            changeset.commits = self.commits_between(base_sha, head_sha)
        except GitError:
            changeset.commits = []
        changeset.base_ref = base
        changeset.head_ref = head
        self._attach_contents(changeset, head_sha)
        return changeset

    def changeset_for_commit(self, revision: str = "HEAD") -> Changeset:
        sha = self.resolve(revision)
        info = self.commit_info(sha)
        if not info.parents and sha != self.first_commit_sha():
            # A parentless commit that is not the root means a shallow or
            # grafted history. "Diff against the empty tree" would present the
            # whole repository as newly added — refuse rather than mislead.
            raise GitError(
                f"commit {sha[:10]} reports no parent but is not the root commit "
                "(shallow clone or grafted history); review an explicit range instead"
            )
        if info.parents:
            base = info.parents[0]
            text = self._git_checked(
                "diff",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--unified=3",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                base,
                sha,
                "--",
                ".",
                max_output=32_000_000,
            )
            changeset = parse_unified_diff(text, source="git")
            changeset.base_ref = base
            changeset.head_ref = sha
        else:
            # root commit: diff against the empty tree
            text = self._git_checked(
                "show",
                "--format=",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--unified=3",
                sha,
                max_output=32_000_000,
            )
            changeset = parse_unified_diff(text, source="git")
            changeset.base_ref = None
            changeset.head_ref = sha
        changeset.commits = [info]
        self._attach_contents(changeset, sha)
        return changeset

    def changeset_for_worktree(self, *, staged_only: bool = False) -> Changeset:
        args = [
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--unified=3",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ]
        if staged_only:
            args.append("--cached")
        args.extend(["--", "."])
        text = self._git_checked(*args, max_output=32_000_000)
        changeset = parse_unified_diff(text, source="git")
        changeset.base_ref = "HEAD" if self.has_commits() else None
        changeset.head_ref = "worktree"
        if not staged_only:
            # `git diff` never shows untracked files. A brand-new module is
            # exactly the kind of change a reviewer must see, so additional
            # untracked *text* files are appended as synthetic additions.
            changeset.files.extend(self._untracked_changes(changeset.by_path()))
            changeset.raw_diff = text
        self._attach_worktree_contents(changeset)
        return changeset

    def _untracked_changes(self, already: dict[str, FileChange]) -> list[FileChange]:
        result = self._git("ls-files", "--others", "--exclude-standard")
        if not result.ok:
            return []
        added: list[FileChange] = []
        limit = self.limits.max_files
        for path in result.stdout.splitlines():
            path = path.strip()
            if not path or path in already or len(added) >= limit:
                continue
            content = self.read_worktree_file(path)
            if content is None:  # binary or oversized: skip, do not guess
                continue
            hunk = Hunk(
                old_start=0,
                old_count=0,
                new_start=1,
                new_count=len(content.splitlines()),
                lines=[(LineKind.ADDED, line) for line in content.splitlines()],
            )
            added.append(
                FileChange(
                    path=path,
                    kind=ChangeKind.ADDED,
                    hunks=[hunk],
                    added_lines=hunk.added_count,
                    removed_lines=0,
                    language=detect_language(path),
                    content=content,
                )
            )
        return added

    def _attach_contents(self, changeset: Changeset, sha: str) -> Changeset:
        """Populate ``FileChange.content`` from the commit tree (bounded)."""
        for change in changeset.files:
            if change.is_binary or change.is_deleted:
                continue
            if change.added_lines > self.limits.max_file_bytes // 40:
                continue
            blob = self.file_at_revision(sha, change.path)
            if blob is not None:
                change.content = blob
        return changeset

    def _attach_worktree_contents(self, changeset: Changeset) -> None:
        for change in changeset.files:
            if change.is_binary or change.is_deleted:
                continue
            text = self.read_worktree_file(change.path)
            if text is not None:
                change.content = text

    def file_at_revision(self, revision: str, path: str) -> str | None:
        """Read a file from a commit, bounded by ``max_file_bytes``."""
        try:
            normed = normalize_path(path)
        except ValueError:
            return None
        size_probe = self._git("cat-file", "-s", f"{self.resolve(revision)}:{normed}")
        if size_probe.ok:
            try:
                if int(size_probe.stdout.strip()) > self.limits.max_file_bytes:
                    return None
            except ValueError:
                return None
        result = self._git("show", f"{self.resolve(revision)}:{normed}", max_output=self.limits.max_file_bytes + 1024)
        if not result.ok:
            return None
        if result.truncated:
            return None
        return result.stdout

    def read_worktree_file(self, path: str) -> str | None:
        """Read a tracked or untracked file inside the repo, never escaping root."""
        try:
            normed = normalize_path(path)
        except ValueError:
            return None
        target = (self.root / normed).resolve()
        try:
            target.relative_to(self.root.resolve())
        except ValueError:
            return None
        if not target.is_file():
            return None
        try:
            if target.stat().st_size > self.limits.max_file_bytes:
                return None
            raw = target.read_bytes()
        except OSError:
            return None
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="replace")

    def list_worktree_files(self, *, limit: int = 5000) -> list[str]:
        result = self._git("ls-files", "--cached", "--others", "--exclude-standard")
        if not result.ok:
            return []
        files = [line for line in result.stdout.splitlines() if line.strip()]
        return files[:limit]

    def first_commit_sha(self) -> str | None:
        """Root commit of the current history, or ``None`` if there is none."""
        if not self.has_commits():
            return None
        result = self._git("rev-list", "--max-parents=0", "HEAD")
        if not result.ok:
            return None
        lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        return lines[-1] if lines else None

    def head_sha(self) -> str | None:
        if not self.has_commits():
            return None
        return self.resolve("HEAD")

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"GitRepository({self.root})"


def parse_diff_with_commits(
    repo: GitRepository, base: str, head: str, *, context: int = 3
) -> tuple[Changeset, list[CommitInfo]]:
    """Convenience helper: changeset plus commit list for a range."""
    changeset = repo.changeset_between(base, head, context=context)
    return changeset, changeset.commits
