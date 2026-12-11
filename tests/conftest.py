"""Shared fixtures: synthetic git repositories and diff builders.

Every fixture runs offline. Git repositories are created in ``tmp_path`` with
deterministic identities so tests do not depend on the developer's git config.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from patchcourt.diff.parser import parse_unified_diff
from patchcourt.models.changeset import Changeset

FIXED_ENV = {
    "GIT_AUTHOR_NAME": "PatchCourt Test",
    "GIT_AUTHOR_EMAIL": "test@patchcourt.invalid",
    "GIT_COMMITTER_NAME": "PatchCourt Test",
    "GIT_COMMITTER_EMAIL": "test@patchcourt.invalid",
    "GIT_AUTHOR_DATE": "2024-01-01T00:00:00+0000",
    "GIT_COMMITTER_DATE": "2024-01-01T00:00:00+0000",
}


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **FIXED_ENV, "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(repo.parent)}
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {result.stderr}")
    return result


@dataclass
class SyntheticRepo:
    path: Path

    def write(self, relative: str, content: str) -> Path:
        target = self.path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def commit(self, message: str = "commit", *, add_all: bool = True) -> str:
        """Stage everything and commit. Returns the new HEAD sha.

        ``git commit --allow-empty`` still refuses when *staged deletions*
        exist but no ``git add`` ran, so we always stage when asked and fail
        loudly if the commit did not advance HEAD.
        """
        if add_all:
            git(self.path, "add", "-A")
        before = self.head()
        git(self.path, "commit", "-q", "-m", message, "--allow-empty")
        after = self.head()
        if after is None or after == before:
            raise AssertionError(f"commit did not advance HEAD (message={message!r})")
        return after

    def head(self) -> str | None:
        """Current HEAD sha, or ``None`` on an unborn branch."""
        result = git(self.path, "rev-parse", "HEAD", check=False)
        return result.stdout.strip() or None

    def branch(self, name: str) -> None:
        git(self.path, "checkout", "-q", "-b", name)

    def checkout(self, name: str) -> None:
        git(self.path, "checkout", "-q", name)


@pytest.fixture
def repo(tmp_path: Path) -> SyntheticRepo:
    """An initialised repository on branch ``main`` with one commit."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "test@patchcourt.invalid")
    git(root, "config", "user.name", "PatchCourt Test")
    git(root, "config", "commit.gpgsign", "false")
    synthetic = SyntheticRepo(root)
    synthetic.write("README.md", "# demo\n")
    synthetic.commit("initial commit")
    return synthetic


@pytest.fixture
def empty_repo(tmp_path: Path) -> SyntheticRepo:
    root = tmp_path / "empty"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "test@patchcourt.invalid")
    git(root, "config", "user.name", "PatchCourt Test")
    return SyntheticRepo(root)


# ---------------------------------------------------------------------------
# Diff construction helpers
# ---------------------------------------------------------------------------
def unified_diff(
    path: str,
    added: list[tuple[int, str]],
    removed: list[tuple[int, str]] | None = None,
    *,
    context_before: list[str] | None = None,
) -> str:
    """Build a single-file diff with an accurate hunk header.

    Lines are placed deterministically so tests exercise real line numbers
    rather than hand-maintained magic numbers.
    """
    removed = removed or []
    all_lines: list[str] = []
    for _, text in removed:
        all_lines.append("-" + text)
    for _, text in added:
        all_lines.append("+" + text)
    for line in context_before or []:
        all_lines.insert(0, " " + line)
    old_start = removed[0][0] if removed else 1
    new_start = added[0][0] if added else 1
    old_count = len(removed) + len(context_before or [])
    new_count = len(added) + len(context_before or [])
    header = f"@@ -{old_start},{old_count} +{new_start},{new_count} @@"
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{header}\n" + "\n".join(all_lines) + "\n"


def changeset_from(
    files: dict[str, tuple[list[tuple[int, str]], list[tuple[int, str]]]],
) -> Changeset:
    text = "".join(unified_diff(path, added, removed) for path, (added, removed) in files.items())
    return parse_unified_diff(text, source="synthetic")


@pytest.fixture
def make_changeset():
    return changeset_from


@pytest.fixture
def make_diff():
    return unified_diff
