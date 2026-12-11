"""The shared review context handed to every reviewer.

Building the context is the only place that touches the repository; agents
receive an immutable, already-collected view.  This keeps agents
deterministic, side-effect free and easy to test without git.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from patchcourt.models.changeset import Changeset, FileChange
from patchcourt.models.config import RepositoryConfig, default_config
from patchcourt.models.target import ReviewTarget, TargetKind
from patchcourt.utils.paths import (
    is_ci_path,
    is_config_path,
    is_dependency_file,
    is_ignored,
    is_security_sensitive_path,
    is_test_path,
)
from patchcourt.utils.redaction import find_secrets, redact

_DEF_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def|function|func|fn|public\s+\w+|private\s+\w+|protected\s+\w+)"
    r"\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_CLASS_RE = re.compile(
    r"^\s*(?:public\s+|private\s+|abstract\s+|final\s+)?(?:class|struct|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_TEST_FUNC_RE = re.compile(r"^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)")


@dataclass
class TestInventory:
    """What tests exist in the repository, independent of the diff."""

    files: list[str] = field(default_factory=list)
    test_functions: dict[str, list[str]] = field(default_factory=dict)  # path -> names
    frameworks: list[str] = field(default_factory=list)
    #: Path → source, for import-based coverage inference.
    contents: dict[str, str] = field(default_factory=dict)

    @property
    def total_tests(self) -> int:
        return sum(len(v) for v in self.test_functions.values())

    def tests_for_module(self, module_path: str) -> list[str]:
        """Best-effort mapping from a source module to test files."""
        stem = Path(module_path).stem
        if stem.startswith("_"):
            stem = stem.lstrip("_")
        hits = []
        for path in self.files:
            name = Path(path).name
            if stem and stem in name:
                hits.append(path)
        return hits


@dataclass
class ReviewContext:
    """Everything reviewers are allowed to know about the change."""

    target: ReviewTarget
    changeset: Changeset
    config: RepositoryConfig = field(default_factory=default_config)
    repository_path: str | None = None
    repository_name: str = ""
    test_inventory: TestInventory = field(default_factory=TestInventory)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, str] = field(default_factory=dict)

    # -- filtering -------------------------------------------------------
    def included_files(self) -> list[FileChange]:
        """Changed files after applying ignore rules and limits."""
        out: list[FileChange] = []
        limit = self.config.limits.max_files
        for change in self.changeset.files:
            if is_ignored(change.path, self.config.ignore_paths):
                continue
            out.append(change)
            if len(out) >= limit:
                self.warnings.append(f"file limit reached ({limit}); remaining files skipped")
                break
        return out

    @property
    def source_files(self) -> list[FileChange]:
        return [f for f in self.included_files() if not f.is_test and not f.is_docs and not f.is_binary]

    @property
    def test_changes(self) -> list[FileChange]:
        return [f for f in self.included_files() if is_test_path(f.path)]

    @property
    def dependency_changes(self) -> list[FileChange]:
        return [f for f in self.included_files() if is_dependency_file(f.path)]

    @property
    def config_changes(self) -> list[FileChange]:
        return [f for f in self.included_files() if is_config_path(f.path) or is_ci_path(f.path)]

    @property
    def security_sensitive_files(self) -> list[FileChange]:
        return [f for f in self.included_files() if is_security_sensitive_path(f.path)]

    @property
    def docs_only(self) -> bool:
        included = self.included_files()
        return bool(included) and all(f.is_docs for f in included)

    @property
    def total_added(self) -> int:
        return sum(f.added_lines for f in self.included_files())

    @property
    def languages(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.included_files():
            if f.language:
                counts[f.language] = counts.get(f.language, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: -kv[1]))

    # -- line access -----------------------------------------------------
    def added_lines(self, path: str) -> list[tuple[int, str]]:
        change = self.changeset.find(path)
        return change.added_locations() if change else []

    def removed_lines(self, path: str) -> list[tuple[int, str]]:
        change = self.changeset.find(path)
        return change.removed_locations() if change else []

    def iter_added(self, *, source_only: bool = False) -> list[tuple[FileChange, int, str]]:
        """Flatten every added line as ``(file, new_line_no, text)``."""
        out: list[tuple[FileChange, int, str]] = []
        for change in self.included_files():
            if change.is_binary:
                continue
            if source_only and (change.is_test or change.is_docs):
                continue
            for line_no, text in change.added_locations():
                out.append((change, line_no, text))
        return out

    def iter_removed(self, *, source_only: bool = False) -> list[tuple[FileChange, int, str]]:
        out: list[tuple[FileChange, int, str]] = []
        for change in self.included_files():
            if change.is_binary:
                continue
            if source_only and (change.is_test or change.is_docs):
                continue
            for line_no, text in change.removed_locations():
                out.append((change, line_no, text))
        return out

    def file_content(self, path: str) -> str | None:
        change = self.changeset.find(path)
        if change is None:
            return None
        if change.content is not None:
            return change.content
        if not change.hunks:
            return None
        return "\n".join(h.new_side_text() for h in change.hunks)

    # -- derived facts ---------------------------------------------------
    def definitions_added(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for change, _, text in self.iter_added(source_only=True):
            for match in _DEF_RE.finditer(_strip_comment(text)):
                out.setdefault(change.path, set()).add(match.group(1))
            for match in _CLASS_RE.finditer(_strip_comment(text)):
                out.setdefault(change.path, set()).add(match.group(1))
        return out

    def definitions_removed(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for change, _, text in self.iter_removed(source_only=True):
            for match in _DEF_RE.finditer(_strip_comment(text)):
                out.setdefault(change.path, set()).add(match.group(1))
            for match in _CLASS_RE.finditer(_strip_comment(text)):
                out.setdefault(change.path, set()).add(match.group(1))
        return out

    def tests_added(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for change, _, text in self.iter_added():
            if not is_test_path(change.path):
                continue
            match = _TEST_FUNC_RE.match(text)
            if match:
                out.setdefault(change.path, []).append(match.group(1))
        return out

    def tests_removed(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for change, _, text in self.iter_removed():
            if not is_test_path(change.path):
                continue
            match = _TEST_FUNC_RE.match(text)
            if match:
                out.setdefault(change.path, []).append(match.group(1))
        return out

    def secrets_in_added_lines(self) -> list[tuple[FileChange, int, str, str]]:
        """``(file, line, kind, label)`` for every secret-looking added line.

        Values are found only to be masked; the raw secret never leaves
        :mod:`patchcourt.utils.redaction`.
        """
        hits: list[tuple[FileChange, int, str, str]] = []
        for change, line_no, text in self.iter_added():
            if change.is_binary:
                continue
            for kind, label, _ in find_secrets(text):
                hits.append((change, line_no, kind, label))
        return hits

    def commit_messages(self) -> list[str]:
        return [c.message for c in self.changeset.commits if c.message]

    def describe(self) -> str:
        stats = self.changeset.stats
        langs = ", ".join(f"{k} ({v})" for k, v in self.languages.items()) or "unknown"
        return (
            f"{self.target.describe()}: {stats.files_changed} files, "
            f"+{stats.added}/-{stats.removed} lines · languages: {langs}"
        )

    def redacted_summary(self, *, max_files: int = 60) -> str:
        """Compact, secret-free text description for prompts and logs."""
        lines = [
            f"TARGET: {self.target.describe()}",
            f"REPOSITORY: {self.repository_name or '(unknown)'}",
            f"LANGUAGES: {', '.join(self.languages) or 'unknown'}",
            f"STATS: {self.changeset.stats.files_changed} files, "
            f"+{self.changeset.stats.added}/-{self.changeset.stats.removed}",
            "COMMITS:",
        ]
        for commit in self.changeset.commits[:20]:
            lines.append(f"  - {commit.short_sha} {redact(commit.message.splitlines()[0] if commit.message else '')}")
        lines.append("FILES:")
        for change in self.included_files()[:max_files]:
            flags = []
            if change.is_test:
                flags.append("test")
            if is_dependency_file(change.path):
                flags.append("dependency")
            if is_security_sensitive_path(change.path):
                flags.append("security-sensitive")
            tag = f" [{','.join(flags)}]" if flags else ""
            lines.append(
                f"  - {change.kind.display} {change.path}{tag} (+{change.added_lines}/-{change.removed_lines})"
            )
        return "\n".join(lines)

    def diff_excerpt(self, *, max_chars: int = 12000, max_files: int = 25) -> str:
        """Redacted, size-capped diff text for AI prompts."""
        from patchcourt.utils.redaction import redact

        chunks: list[str] = []
        used = 0
        for change in self.included_files()[:max_files]:
            if change.is_binary:
                continue
            header = f"--- {change.old_path or change.path}\n+++ {change.path}\n"
            body_lines: list[str] = []
            for hunk in change.hunks[:12]:
                body_lines.append(f"@@ -{hunk.old_start},{hunk.old_count} +{hunk.new_start},{hunk.new_count} @@")
                for kind, text in hunk.lines:
                    body_lines.append(f"{kind.value}{text}")
            body = redact("\n".join(body_lines))
            piece = header + body
            if used + len(piece) > max_chars:
                chunks.append(f"[diff truncated: {change.path}]")
                break
            chunks.append(piece)
            used += len(piece)
        return "\n".join(chunks)


def _strip_comment(line: str) -> str:
    for marker in ("#", "//"):
        idx = line.find(marker)
        if idx > 0:
            return line[:idx]
    return line


def build_context(
    changeset: Changeset,
    target: ReviewTarget,
    *,
    config: RepositoryConfig | None = None,
    repository_path: str | Path | None = None,
    repository_name: str = "",
    test_inventory: TestInventory | None = None,
) -> ReviewContext:
    """Assemble a :class:`ReviewContext` from a parsed changeset."""
    context = ReviewContext(
        target=target,
        changeset=changeset,
        config=config or default_config(),
        repository_path=str(repository_path) if repository_path else None,
        repository_name=repository_name,
        test_inventory=test_inventory or TestInventory(),
    )
    if changeset.is_empty:
        context.warnings.append("changeset contains no files — nothing to review")
    if changeset.stats.added + changeset.stats.removed > context.config.limits.max_diff_lines:
        context.warnings.append(
            f"diff exceeds {context.config.limits.max_diff_lines} lines; analysis focuses on the largest sections"
        )
    if target.kind is TargetKind.PULL_REQUEST:
        context.metadata["pr_number"] = str(target.pr_number)
    return context
