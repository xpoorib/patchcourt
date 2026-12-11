"""Diff parsing: structure, line numbers, edge cases and hostile input."""

from __future__ import annotations

import pytest

from patchcourt.diff.parser import DiffParseError, detect_hunks, parse_unified_diff
from patchcourt.diff.validator import LocationCheck, validate_location
from patchcourt.models.changeset import ChangeKind
from tests.conftest import changeset_from, unified_diff


class TestBasicParsing:
    def test_single_addition(self):
        text = unified_diff("app.py", [(1, "print('hi')")])
        cs = parse_unified_diff(text)
        assert len(cs.files) == 1
        change = cs.files[0]
        assert change.path == "app.py"
        assert change.kind is ChangeKind.MODIFIED
        assert change.added_lines == 1
        assert change.removed_lines == 0
        assert change.added_locations() == [(1, "print('hi')")]
        assert change.language == "Python"

    def test_added_file(self):
        text = (
            "diff --git a/new.py b/new.py\n"
            "new file mode 100644\n"
            "index 0000000..e69de29\n"
            "--- /dev/null\n"
            "+++ b/new.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+a = 1\n"
            "+b = 2\n"
        )
        change = parse_unified_diff(text).files[0]
        assert change.kind is ChangeKind.ADDED
        assert change.added_lines == 2
        assert change.old_path is None

    def test_deleted_file(self):
        text = (
            "diff --git a/gone.py b/gone.py\n"
            "deleted file mode 100644\n"
            "--- a/gone.py\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-a = 1\n"
            "-b = 2\n"
        )
        change = parse_unified_diff(text).files[0]
        assert change.kind is ChangeKind.DELETED
        assert change.removed_lines == 2
        assert change.is_deleted

    def test_rename_detected(self):
        text = (
            "diff --git a/old.py b/new.py\n"
            "similarity index 95%\n"
            "rename from old.py\n"
            "rename to new.py\n"
            "--- a/old.py\n"
            "+++ b/new.py\n"
            "@@ -1,2 +1,2 @@\n"
            " import os\n"
            "-x = 1\n"
            "+x = 2\n"
        )
        change = parse_unified_diff(text).files[0]
        assert change.kind is ChangeKind.RENAMED
        assert change.old_path == "old.py"
        assert change.path == "new.py"
        assert change.display_path == "old.py → new.py"

    def test_binary_file(self):
        text = (
            "diff --git a/img.png b/img.png\n"
            "index 1234567..89abcde 100644\n"
            "Binary files a/img.png and b/img.png differ\n"
        )
        change = parse_unified_diff(text).files[0]
        assert change.is_binary
        assert change.hunks == []

    def test_multiple_files(self):
        text = unified_diff("a.py", [(1, "x = 1")]) + unified_diff("b.js", [(3, "const y = 2;")])
        cs = parse_unified_diff(text)
        assert [f.path for f in cs.files] == ["a.py", "b.js"]
        assert cs.files[1].language == "JavaScript"

    def test_path_with_spaces(self):
        text = unified_diff("dir with space/file.txt", [(1, "hello")])
        assert parse_unified_diff(text).files[0].path == "dir with space/file.txt"


class TestLineNumbers:
    def test_new_line_numbers_are_sequential(self):
        text = (
            "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
            "@@ -10,3 +10,5 @@ def f():\n"
            " ctx1\n"
            "-old\n"
            "+new1\n"
            "+new2\n"
            " ctx2\n"
            "+new3\n"
        )
        change = parse_unified_diff(text).files[0]
        # ctx1 is new-line 10; new1/new2 follow on 11/12; ctx2 is 13; new3 is 14.
        assert change.added_locations() == [(11, "new1"), (12, "new2"), (14, "new3")]
        assert change.removed_locations() == [(11, "old")]

    def test_context_lines_tracked(self):
        text = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,3 +1,4 @@\n keep1\n+added\n keep2\n keep3\n"
        change = parse_unified_diff(text).files[0]
        assert [n for n, _ in change.hunks[0].context_lines] == [1, 3, 4]

    def test_counts_recomputed_not_trusted(self):
        """A lying hunk header must not inflate statistics."""
        text = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,99 +1,99 @@\n+only line\n"
        change = parse_unified_diff(text).files[0]
        assert change.added_lines == 1


class TestHostileInput:
    def test_empty_input(self):
        cs = parse_unified_diff("")
        assert cs.is_empty

    def test_non_diff_text_raises(self):
        with pytest.raises(DiffParseError):
            parse_unified_diff("this is just prose\nwith no diff\n")

    def test_null_bytes_stripped(self):
        text = unified_diff("x.py", [(1, "value = 1")]).replace("value", "val\x00ue")
        cs = parse_unified_diff(text)
        assert len(cs.files) == 1
        assert "\x00" not in cs.files[0].added_text()

    def test_traversal_path_rejected(self):
        text = (
            "diff --git a/../../etc/passwd b/../../etc/passwd\n"
            "--- a/../../etc/passwd\n"
            "+++ b/../../etc/passwd\n"
            "@@ -1 +1 @@\n"
            "-root:x:0:0\n"
            "+evil:x:0:0\n"
        )
        cs = parse_unified_diff(text)
        # unsafe paths are dropped rather than represented
        assert cs.files == []

    def test_malformed_hunk_skipped(self):
        text = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ this is not a header @@\n+line\n"
        cs = parse_unified_diff(text)
        assert len(cs.files) == 1
        assert cs.files[0].hunks == []

    def test_extremely_long_line_survives(self):
        long_line = "x" * 50000
        cs = parse_unified_diff(unified_diff("big.py", [(1, long_line)]))
        assert cs.files[0].added_lines == 1

    def test_unicode_paths_and_content(self):
        text = unified_diff("café/naïve.py", [(1, "s = 'héllo 世界'")])
        cs = parse_unified_diff(text)
        assert cs.files[0].path == "café/naïve.py"

    def test_crlf_line_endings(self):
        text = unified_diff("x.py", [(1, "a = 1")]).replace("\n", "\r\n")
        cs = parse_unified_diff(text)
        assert cs.files[0].added_locations() == [(1, "a = 1")]


class TestHelpers:
    def test_detect_hunks(self):
        text = unified_diff("a.py", [(1, "x")]) + unified_diff("b.py", [(1, "y")])
        assert detect_hunks(text) == 2

    def test_stats(self):
        cs = changeset_from(
            {
                "a.py": ([(1, "a")], [(1, "b")]),
                "b.py": ([(1, "c")], []),
            }
        )
        stats = cs.stats
        assert stats.files_changed == 2
        assert stats.added == 2
        assert stats.removed == 1
        assert stats.total_changed_lines == 3

    def test_language_counts(self):
        cs = changeset_from({"a.py": ([(1, "x")], []), "b.py": ([(1, "y")], []), "c.js": ([(1, "z")], [])})
        assert cs.languages == {"Python": 2, "JavaScript": 1}


class TestLocationValidation:
    def test_valid_added_line(self):
        cs = changeset_from({"app.py": ([(5, "x = 1")], [])})
        result = validate_location(cs, "app.py", 5)
        assert result.check is LocationCheck.VALID
        assert result.ok

    def test_file_not_in_changeset(self):
        cs = changeset_from({"app.py": ([(1, "x")], [])})
        result = validate_location(cs, "other.py", 1)
        assert result.check is LocationCheck.FILE_NOT_CHANGED
        assert not result.ok

    def test_line_out_of_range(self):
        cs = changeset_from({"app.py": ([(1, "x = 1")], [])})
        result = validate_location(cs, "app.py", 900)
        assert result.check is LocationCheck.LINE_OUT_OF_RANGE
        assert not result.ok

    def test_unchanged_context_line(self):
        text = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,2 @@\n keep\n+add\n"
        cs = parse_unified_diff(text)
        result = validate_location(cs, "x.py", 1)
        assert result.check in (LocationCheck.VALID, LocationCheck.VALID_UNCHANGED_LINE)
