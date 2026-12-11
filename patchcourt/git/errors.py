"""Git integration errors."""

from __future__ import annotations


class GitError(RuntimeError):
    """Base class for git-layer failures."""


class NotARepositoryError(GitError):
    """The path is not inside a git work tree."""


class UnknownRevisionError(GitError):
    """A revision could not be resolved (bad branch, sha, or range)."""


class UnsafeRevisionError(GitError):
    """A revision contains shell/option characters and was rejected."""


class GitCommandError(GitError):
    """A git command failed unexpectedly."""

    def __init__(self, argv: list[str], returncode: int, stderr: str) -> None:
        self.argv = argv
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"git {' '.join(argv[:4])}… failed ({returncode}): {stderr.strip()[:400]}")
