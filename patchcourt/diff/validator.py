"""Validate that a claimed location really exists in the reviewed change.

This is PatchCourt's anti-hallucination gate: an agent (AI or heuristic)
must point at a file that the changeset touched, and at a line that is
either part of the diff or inside the post-change file.  Anything else is
rejected before it can influence the verdict.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from patchcourt.models.changeset import Changeset, FileChange


class LocationCheck(str, Enum):
    VALID = "valid"  # file + line exist and the line is part of the change
    VALID_UNCHANGED_LINE = "valid_unchanged_line"  # file touched, line outside hunks
    FILE_NOT_CHANGED = "file_not_changed"  # file is not part of the changeset
    LINE_OUT_OF_RANGE = "line_out_of_range"  # file touched but line does not exist
    FILE_UNKNOWN = "file_unknown"  # no file path supplied at all
    FILE_DELETED = "file_deleted"  # file was deleted in the change
    SKIPPED = "skipped"  # nothing to validate

    @property
    def acceptable(self) -> bool:
        return self in (LocationCheck.VALID, LocationCheck.VALID_UNCHANGED_LINE, LocationCheck.SKIPPED)


@dataclass(frozen=True)
class LocationValidation:
    check: LocationCheck
    file_change: FileChange | None = None
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.check.acceptable

    @property
    def on_changed_line(self) -> bool:
        return self.check is LocationCheck.VALID


def _changed_line_numbers(change: FileChange) -> set[int]:
    lines: set[int] = set()
    for hunk in change.hunks:
        lines.update(n for n, _ in hunk.added_lines)
        lines.update(n for n, _ in hunk.context_lines)
    return lines


def validate_location(
    changeset: Changeset,
    file_path: str | None,
    line_start: int | None = None,
    line_end: int | None = None,
    *,
    allow_context_lines: bool = True,
) -> LocationValidation:
    """Check a claimed ``file:line`` against the changeset.

    ``VALID`` means the start line is an added or context line of a hunk.
    A line that exists in the post-change file but outside any hunk yields
    ``VALID_UNCHANGED_LINE`` (still useful evidence, lower trust).
    """
    if not file_path:
        return LocationValidation(LocationCheck.FILE_UNKNOWN, None, "no file path supplied")

    change = changeset.find(file_path)
    if change is None:
        # allow old_path lookups for renames/deletes
        for candidate in changeset.files:
            if candidate.old_path == file_path:
                change = candidate
                break
    if change is None:
        return LocationValidation(
            LocationCheck.FILE_NOT_CHANGED, None, f"{file_path} is not part of the reviewed change"
        )

    if change.is_deleted:
        if line_start is None:
            return LocationValidation(LocationCheck.FILE_DELETED, change, "file was deleted")
        return LocationValidation(
            LocationCheck.FILE_DELETED, change, "file was deleted; only old-side lines are meaningful"
        )

    if line_start is None:
        return LocationValidation(LocationCheck.SKIPPED, change, "file-level finding")

    line_start = max(1, int(line_start))
    line_end = int(line_end) if line_end else line_start
    if line_end < line_start:
        line_start, line_end = line_end, line_start

    maximum = change.new_line_count()
    if maximum and line_start > maximum:
        return LocationValidation(
            LocationCheck.LINE_OUT_OF_RANGE,
            change,
            f"line {line_start} exceeds file length ({maximum})",
        )

    changed = _changed_line_numbers(change)
    if line_start in changed or (allow_context_lines and line_end in changed):
        return LocationValidation(LocationCheck.VALID, change, "line is part of the change")
    if changed and max(changed) < line_start:
        return LocationValidation(
            LocationCheck.LINE_OUT_OF_RANGE,
            change,
            f"line {line_start} is past the last changed line ({max(changed)})",
        )
    return LocationValidation(
        LocationCheck.VALID_UNCHANGED_LINE,
        change,
        "line exists but is not inside a changed hunk",
    )
