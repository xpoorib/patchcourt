"""Read-only Git integration built on the git CLI.

Every call goes through :class:`GitRepository`, which validates revisions,
never uses a shell and blocks state-changing subcommands by allow-list.
"""

from patchcourt.git.errors import GitError, NotARepositoryError, UnknownRevisionError
from patchcourt.git.repository import GitRepository, RevisionSpec, discover_repository

__all__ = [
    "GitError",
    "GitRepository",
    "NotARepositoryError",
    "RevisionSpec",
    "UnknownRevisionError",
    "discover_repository",
]
