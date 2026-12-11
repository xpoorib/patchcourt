"""Models describing the change under review: commits, files, hunks, lines."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ChangeKind(str, Enum):
    ADDED = "A"
    MODIFIED = "M"
    DELETED = "D"
    RENAMED = "R"
    COPIED = "C"
    TYPE_CHANGED = "T"
    UNKNOWN = "?"

    @property
    def display(self) -> str:
        return {
            "A": "added",
            "M": "modified",
            "D": "deleted",
            "R": "renamed",
            "C": "copied",
            "T": "type changed",
            "?": "unknown",
        }[self.value]


class LineKind(str, Enum):
    CONTEXT = " "
    ADDED = "+"
    REMOVED = "-"
    NO_NEWLINE = "\\"


class Hunk(BaseModel):
    """A single diff hunk with both old and new line numbering."""

    model_config = ConfigDict(extra="forbid")

    old_start: int = Field(ge=0)
    old_count: int = Field(ge=0)
    new_start: int = Field(ge=0)
    new_count: int = Field(ge=0)
    header: str = ""
    lines: list[tuple[LineKind, str]]

    def _walk(self) -> list[tuple[LineKind, int, int, str]]:
        """Yield ``(kind, old_line, new_line, text)`` with accurate numbering.

        Context lines increment both counters; added lines only the new side;
        removed lines only the old side. This is what makes reported line
        numbers match the real file.
        """
        old = self.old_start
        new = self.new_start
        out: list[tuple[LineKind, int, int, str]] = []
        for kind, text in self.lines:
            if kind is LineKind.ADDED:
                out.append((kind, old, new, text))
                new += 1
            elif kind is LineKind.REMOVED:
                out.append((kind, old, new, text))
                old += 1
            elif kind is LineKind.CONTEXT:
                out.append((kind, old, new, text))
                old += 1
                new += 1
            else:  # NO_NEWLINE marker carries no position
                out.append((kind, old, new, text))
        return out

    @property
    def added_lines(self) -> list[tuple[int, str]]:
        """(new line number, content) for every added line in this hunk."""
        return [(new, text) for kind, _, new, text in self._walk() if kind is LineKind.ADDED]

    @property
    def removed_lines(self) -> list[tuple[int, str]]:
        return [(old, text) for kind, old, _, text in self._walk() if kind is LineKind.REMOVED]

    @property
    def context_lines(self) -> list[tuple[int, str]]:
        return [(new, text) for kind, _, new, text in self._walk() if kind is LineKind.CONTEXT]

    def new_side_text(self) -> str:
        """Reconstruct the post-change text of this hunk."""
        return "\n".join(text for kind, text in self.lines if kind is not LineKind.REMOVED)

    def old_side_text(self) -> str:
        return "\n".join(text for kind, text in self.lines if kind is not LineKind.ADDED)

    @property
    def added_count(self) -> int:
        return sum(1 for k, _ in self.lines if k is LineKind.ADDED)

    @property
    def removed_count(self) -> int:
        return sum(1 for k, _ in self.lines if k is LineKind.REMOVED)


#: Languages with structure a reviewer can reason about line by line.
_CODE_LANGUAGES = frozenset(
    {
        "Python",
        "JavaScript",
        "TypeScript",
        "Java",
        "Go",
        "Rust",
        "Ruby",
        "PHP",
        "C",
        "C++",
        "C#",
        "Kotlin",
        "Scala",
        "Swift",
        "Shell",
    }
)


class FileChange(BaseModel):
    """One changed file, with parsed hunks and convenience accessors."""

    model_config = ConfigDict(extra="forbid")

    path: str
    old_path: str | None = None
    kind: ChangeKind = ChangeKind.MODIFIED
    is_binary: bool = False
    hunks: list[Hunk] = Field(default_factory=list)
    added_lines: int = 0
    removed_lines: int = 0
    language: str | None = None
    #: Full post-change file content when available (from git working tree).
    content: str | None = None

    @field_validator("path", "old_path")
    @classmethod
    def _relative(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.replace("\\", "/")
        while v.startswith("./"):
            v = v[2:]
        if v.startswith("/") or "/../" in v or v.startswith("../"):
            raise ValueError("diff paths must be relative to the repository root")
        return v

    @property
    def display_path(self) -> str:
        if self.kind is ChangeKind.RENAMED and self.old_path:
            return f"{self.old_path} → {self.path}"
        return self.path

    @property
    def directory(self) -> str:
        return self.path.rsplit("/", 1)[0] if "/" in self.path else ""

    @property
    def extension(self) -> str:
        name = self.path.rsplit("/", 1)[-1]
        return f".{name.rsplit('.', 1)[-1].lower()}" if "." in name else ""

    @property
    def is_test(self) -> bool:
        from patchcourt.utils.paths import is_test_path

        return is_test_path(self.path)

    @property
    def defines_detection_patterns(self) -> bool:
        """True when the file *is* a scanner: its regexes are the patterns.

        PatchCourt's own rule tables contain the exact text they search for.
        Flagging them is technically true and practically useless — the match is
        a pattern definition, not a usage.
        """
        normalized = self.path.replace("\\", "/")
        return normalized.startswith("patchcourt/analyzers/") or normalized.startswith("patchcourt/utils/redaction")

    @property
    def is_prose(self) -> bool:
        """True for human-readable docs, where code-shaped text is an example.

        A fenced Python block in a README is documentation, not a defect. Rules
        that scan line-by-line for code constructs must skip these files, or
        every security guide in the repository reports itself.
        """
        return self.is_docs or self.language in {"Markdown", "reStructuredText", "AsciiDoc", "Text"}

    @property
    def is_code(self) -> bool:
        """True when the file is source code a test could meaningfully cover.

        Documentation, configuration, data formats and CI definitions are
        excluded: they can carry defects, but "add a unit test" is not the
        remedy for a workflow YAML change.
        """
        if self.is_docs or self.is_test:
            return False
        from patchcourt.utils.paths import is_config_path, is_data_path

        if is_config_path(self.path) or is_data_path(self.path):
            return False
        return self.language in _CODE_LANGUAGES

    @property
    def is_docs(self) -> bool:
        from patchcourt.utils.paths import is_docs_path

        return is_docs_path(self.path)

    @property
    def is_security_sensitive(self) -> bool:
        from patchcourt.utils.paths import is_security_sensitive_path

        return is_security_sensitive_path(self.path)

    @property
    def is_deleted(self) -> bool:
        return self.kind is ChangeKind.DELETED

    def added_locations(self) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        for hunk in self.hunks:
            out.extend(hunk.added_lines)
        return out

    def removed_locations(self) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        for hunk in self.hunks:
            out.extend(hunk.removed_lines)
        return out

    def added_text(self) -> str:
        return "\n".join(text for h in self.hunks for _, text in h.added_lines)

    def new_line_count(self) -> int:
        if self.content is not None:
            return self.content.count("\n") + (0 if self.content.endswith("\n") else 1)
        return max((h.new_start + h.new_count - 1 for h in self.hunks), default=0)

    def line_at(self, line_no: int) -> str | None:
        if self.content is not None:
            lines = self.content.splitlines()
            if 1 <= line_no <= len(lines):
                return lines[line_no - 1]
        for hunk in self.hunks:
            for n, text in hunk.added_lines + hunk.context_lines:
                if n == line_no:
                    return text
        return None


class FileChangeStats(BaseModel):
    model_config = ConfigDict(extra="forbid")

    added: int = 0
    removed: int = 0
    files_changed: int = 0
    files_added: int = 0
    files_deleted: int = 0

    @property
    def total_changed_lines(self) -> int:
        return self.added + self.removed


class CommitInfo(BaseModel):
    """Metadata about a commit; never mutates the repository."""

    model_config = ConfigDict(extra="forbid")

    sha: str = Field(pattern=r"^[0-9a-fA-F]{7,64}$")
    short_sha: str = ""
    message: str = ""
    author_name: str = ""
    author_email: str = ""
    author_date: datetime | None = None
    committer_date: datetime | None = None
    parents: list[str] = Field(default_factory=list)
    is_merge: bool = False

    @field_validator("sha")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()

    @classmethod
    def from_git_fields(
        cls,
        sha: str,
        author: str,
        email: str,
        timestamp: int,
        message: str,
        parents: list[str] | None = None,
    ) -> CommitInfo:
        parents = parents or []
        return cls(
            sha=sha,
            short_sha=sha[:10],
            message=message.strip(),
            author_name=author.strip(),
            author_email=email.strip(),
            author_date=datetime.fromtimestamp(timestamp, tz=UTC),
            committer_date=datetime.fromtimestamp(timestamp, tz=UTC),
            parents=parents,
            is_merge=len(parents) > 1,
        )


class Changeset(BaseModel):
    """Everything that changed between two points in history (or a raw diff)."""

    model_config = ConfigDict(extra="forbid")

    files: list[FileChange] = Field(default_factory=list)
    commits: list[CommitInfo] = Field(default_factory=list)
    base_ref: str | None = None
    head_ref: str | None = None
    raw_diff: str = ""
    source: str = "git"  # git | file | api | synthetic

    @property
    def stats(self) -> FileChangeStats:
        return FileChangeStats(
            added=sum(f.added_lines for f in self.files),
            removed=sum(f.removed_lines for f in self.files),
            files_changed=len(self.files),
            files_added=sum(1 for f in self.files if f.kind is ChangeKind.ADDED),
            files_deleted=sum(1 for f in self.files if f.kind is ChangeKind.DELETED),
        )

    def by_path(self) -> dict[str, FileChange]:
        return {f.path: f for f in self.files}

    def find(self, path: str) -> FileChange | None:
        for f in self.files:
            if f.path == path:
                return f
        return None

    @property
    def changed_paths(self) -> list[str]:
        return [f.path for f in self.files]

    @property
    def test_files(self) -> list[FileChange]:
        return [f for f in self.files if f.is_test]

    @property
    def source_files(self) -> list[FileChange]:
        return [f for f in self.files if not f.is_test and not f.is_docs]

    @property
    def languages(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.files:
            if f.language:
                counts[f.language] = counts.get(f.language, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True))

    @property
    def is_empty(self) -> bool:
        return not self.files
