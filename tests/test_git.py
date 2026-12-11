"""Git integration against real (synthetic) repositories.

The suite requires the ``git`` binary; skip cleanly if it is absent rather
than reporting a false failure on odd CI images.
"""

from __future__ import annotations

import shutil

import pytest

from patchcourt.git.errors import (
    NotARepositoryError,
    UnknownRevisionError,
    UnsafeRevisionError,
)
from patchcourt.git.repository import GitRepository, RevisionSpec, discover_repository
from patchcourt.models.changeset import ChangeKind

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


class TestDiscovery:
    def test_find_repository_root(self, repo):
        assert discover_repository(repo.path) == repo.path.resolve()

    def test_subdirectory_resolves_upward(self, repo):
        sub = repo.path / "deep" / "nested"
        sub.mkdir(parents=True)
        assert discover_repository(sub) == repo.path.resolve()

    def test_non_repository_raises(self, tmp_path):
        plain = tmp_path / "plain"
        plain.mkdir()
        with pytest.raises(NotARepositoryError):
            discover_repository(plain)


class TestRevisionSafety:
    @pytest.mark.parametrize(
        "value",
        ["--upload-pack=evil", "-n", "HEAD; rm -rf /", "$(whoami)", "a b", "HEAD`id`"],
    )
    def test_unsafe_revisions_rejected(self, value):
        with pytest.raises(UnsafeRevisionError):
            RevisionSpec.parse(value)

    @pytest.mark.parametrize("value", ["HEAD", "main", "HEAD~2", "abc1234", "v1.0.0"])
    def test_normal_revisions_accepted(self, value):
        assert RevisionSpec.parse(value).raw == value

    def test_range_parsing(self):
        spec = RevisionSpec.parse("main..feature")
        assert spec.is_range and spec.base == "main" and spec.head == "feature"

    def test_three_dot_range(self):
        spec = RevisionSpec.parse("origin/main...HEAD")
        assert spec.is_range
        assert spec.base == "origin/main"
        assert spec.head == "HEAD"

    def test_option_injection_blocked_at_call_site(self, repo):
        repository = GitRepository(repo.path)
        with pytest.raises(UnsafeRevisionError):
            repository.resolve("--exec=evil")


class TestReadOnlyGuarantee:
    @pytest.mark.parametrize("subcommand", ["push", "commit", "reset", "checkout", "rm", "clean", "add"])
    def test_mutating_subcommands_refused(self, repo, subcommand):
        repository = GitRepository(repo.path)
        from patchcourt.git.errors import GitError

        with pytest.raises(GitError):
            repository._git(subcommand)

    def test_config_only_readable(self, repo):
        repository = GitRepository(repo.path)
        from patchcourt.git.errors import GitError

        with pytest.raises(GitError):
            repository._git("config", "user.name", "Evil")

    def test_working_tree_unchanged_after_review(self, repo):
        repository = GitRepository(repo.path)
        before = (repo.path / "README.md").read_text(encoding="utf-8")
        repo.write("README.md", "# changed\n")
        repository.changeset_for_worktree()
        assert (repo.path / "README.md").read_text(encoding="utf-8") == "# changed\n"
        repo.write("README.md", before)
        assert (repo.path / "README.md").read_text(encoding="utf-8") == before


class TestCommitInspection:
    def test_commit_info(self, repo):
        info = GitRepository(repo.path).commit_info("HEAD")
        assert info.message == "initial commit"
        assert info.author_name == "PatchCourt Test"
        assert len(info.sha) == 40
        assert not info.is_merge

    def test_changeset_for_commit(self, repo):
        repo.write("app.py", "def f():\n    return 1\n")
        sha = repo.commit("add app")
        changeset = GitRepository(repo.path).changeset_for_commit(sha)
        assert [f.path for f in changeset.files] == ["app.py"]
        assert changeset.files[0].kind is ChangeKind.ADDED
        assert changeset.files[0].content and "def f()" in changeset.files[0].content
        assert len(changeset.commits) == 1

    def test_root_commit_diff_against_empty(self, repo):
        changeset = GitRepository(repo.path).changeset_for_commit("HEAD")
        assert changeset.files
        assert changeset.base_ref is None

    def test_commits_between(self, repo):
        repo.write("a.py", "x = 1\n")
        repo.commit("first")
        repo.write("b.py", "y = 2\n")
        repo.commit("second")
        commits = GitRepository(repo.path).commits_between("HEAD~2", "HEAD")
        assert [c.message for c in commits] == ["second", "first"]

    def test_unknown_revision(self, repo):
        with pytest.raises(UnknownRevisionError):
            GitRepository(repo.path).commit_info("does-not-exist")


class TestDiffExtraction:
    def test_range_diff(self, repo):
        repository = GitRepository(repo.path)
        repo.branch("feature")
        repo.write("app.py", "def f():\n    return 2\n")
        repo.commit("change")
        repository = GitRepository(repo.path)
        changeset = repository.changeset_between("main", "feature")
        assert [f.path for f in changeset.files] == ["app.py"]
        # app.py is brand new on this branch: everything is an addition.
        added = changeset.files[0].added_locations()
        assert (2, "    return 2") in added
        assert changeset.files[0].kind is ChangeKind.ADDED
        assert changeset.files[0].removed_locations() == []

    def test_worktree_diff(self, repo):
        repo.write("README.md", "# demo\nmore\n")
        changeset = GitRepository(repo.path).changeset_for_worktree()
        assert not changeset.is_empty
        assert changeset.files[0].content is not None

    def test_staged_diff_only(self, repo):
        repo.write("staged.py", "a = 1\n")
        from tests.conftest import git

        git(repo.path, "add", "staged.py")
        repo.write("unstaged.py", "b = 2\n")
        changeset = GitRepository(repo.path).changeset_for_worktree(staged_only=True)
        assert "staged.py" in [f.path for f in changeset.files]
        assert "unstaged.py" not in [f.path for f in changeset.files]

    def test_binary_file_goes_to_tree(self, repo):
        (repo.path / "blob.bin").write_bytes(b"\x00\x01\x02\x03")
        repo.commit("binary")
        changeset = GitRepository(repo.path).changeset_for_commit("HEAD")
        binary = [f for f in changeset.files if f.path == "blob.bin"]
        assert binary and binary[0].is_binary
        assert binary[0].content is None

    def test_pathspec_validation(self, repo):
        repository = GitRepository(repo.path)
        with pytest.raises(ValueError):
            repository.diff_text("HEAD", "HEAD", paths=["../etc/passwd"])

    def test_deleted_file(self, repo):
        repo.write("temp.py", "x = 1\n")
        repo.commit("add temp")
        (repo.path / "temp.py").unlink()
        repo.commit("delete temp")
        changeset = GitRepository(repo.path).changeset_for_commit()
        deleted = [f for f in changeset.files if f.path == "temp.py"]
        assert deleted and deleted[0].kind is ChangeKind.DELETED
        assert deleted[0].content is None

    def test_commit_with_uncommitted_deletion_reviews_the_commit_only(self, repo):
        """Uncommitted work must not leak into a commit review."""
        repo.write("temp.py", "x = 1\n")
        repo.commit("add temp")
        (repo.path / "temp.py").unlink()  # deletion NOT committed
        changeset = GitRepository(repo.path).changeset_for_commit()
        assert [(f.path, f.kind) for f in changeset.files] == [("temp.py", ChangeKind.ADDED)]

    def test_rename_in_commit(self, repo):
        from tests.conftest import git

        repo.write("old_name.py", "x = 1\ny = 2\n")
        repo.commit("add")
        git(repo.path, "mv", "old_name.py", "new_name.py")
        repo.commit("rename")
        changeset = GitRepository(repo.path).changeset_for_commit()
        assert any(f.old_path == "old_name.py" for f in changeset.files)

    def test_file_read_bounded_by_limit(self, repo):
        from patchcourt.models.config import LimitsConfig

        repo.write("huge.py", "x = 1\n" * 10000)
        sha = repo.commit("huge")
        repository = GitRepository(repo.path, limits=LimitsConfig(max_file_bytes=1024))
        assert repository.file_at_revision(sha, "huge.py") is None


class TestWorktreeSafety:
    def test_worktree_read_cannot_escape_root(self, repo, tmp_path):
        outside = tmp_path / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        assert GitRepository(repo.path).read_worktree_file("../outside.txt") is None

    def test_worktree_read_ignores_binaries(self, repo):
        (repo.path / "img.bin").write_bytes(b"\x00\x01data")
        assert GitRepository(repo.path).read_worktree_file("img.bin") is None

    def test_current_branch(self, repo):
        assert GitRepository(repo.path).current_branch() == "main"

    def test_default_branch(self, repo):
        assert GitRepository(repo.path).default_branch() == "main"

    def test_empty_repository_has_no_head(self, empty_repo):
        repository = GitRepository(empty_repo.path)
        assert not repository.has_commits()
        assert repository.head_sha() is None
        assert repository.changeset_for_worktree().is_empty

    def test_listing_worktree_files(self, repo):
        repo.write("src/a.py", "x = 1\n")
        files = GitRepository(repo.path).list_worktree_files()
        assert "src/a.py" in files
