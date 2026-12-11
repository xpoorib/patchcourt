"""Test-coverage analysis from static inventory — never executes tests.

The Test Engineer uses this module to answer, purely from the diff:

* Did behaviour-changing source code ship without any test change?
* Were tests deleted or skipped (``pytest.mark.skip``, ``xtest``, ``@Disabled``)?
* Do changed test files contain assertions at all?
* Are new branches / exception paths covered by any test?
* Are there regression tests for bug-fix commits?

“Coverage” here means *evidentiary coverage in the diff*, not line coverage
from a coverage run.  Reports say so explicitly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from patchcourt.core.context import ReviewContext, TestInventory
from patchcourt.models.changeset import FileChange
from patchcourt.utils.paths import filename, is_test_path

_ASSERT_PATTERNS = (
    re.compile(r"\bassert\b"),
    re.compile(r"\bself\.assert[A-Z]\w+\("),
    re.compile(r"\bexpect\s*\("),
    re.compile(r"\bassert(?:Equals|True|False|That|Null|NotNull|Throws)\b"),
    re.compile(r"\.should\b"),
    re.compile(r"\bassert_eq!|\bassert!|\bassert_ne!"),
)
_SKIP_PATTERNS = (
    re.compile(r"@pytest\.mark\.(?:skip|xfail)"),
    re.compile(r"@unittest\.skip"),
    re.compile(r"\bxit\s*\(|\bxdescribe\s*\("),
    re.compile(r"\.skip\s*\(|@Disabled|@Ignore\b"),
    re.compile(r"t\.Skip\s*\("),
    re.compile(r"#\[ignore\]"),
)
_CLAIM_NO_ASSERT = re.compile(r"^\s*(?:def test_|it\(|test\()", re.M)
_BRANCH = re.compile(r"^\s*(?:if|elif|while|except|catch|for)\b")
_RAISE = re.compile(r"^\s*raise\b|\bthrow\s+new\b")
#: Regression-test expectations are only justified when the commit describes a
#: defect *and* its failure mode, not merely that some work happened.
_FIX = re.compile(
    r"\b(?:fix(?:es|ed)?\s+(?:the\s+)?(?:bug|crash|error|exception|regression|issue|failure|test)|"
    r"hotfix|regression\s+fix|fixes\s+#\d+|\bbug\s*fix)\b",
    re.I,
)
_EDGE_HINT = re.compile(
    r"(?:None|null|undefined|empty|zero|negative|overflow|boundary|timeout|retry|concurren|race|unicode|utf-8|invalid|malformed)",
    re.I,
)


@dataclass
class CoverageAssessment:
    touched_sources: list[FileChange]
    touched_tests: list[FileChange]
    uncovered_sources: list[FileChange]
    has_any_test_change: bool
    added_branches: int
    branches_without_tests: int
    reason: str = ""


def _module_imported_by_tests(module_path: str, context: ReviewContext) -> bool:
    """True when a test file in the repository imports the module under review.

    A changed test that imports the module *exercises* it: assertions in that
    file cover the module, so "no test change accompanies this file" would be a
    false positive.
    """
    stem = filename(module_path).rsplit(".", 1)[0]
    if stem in ("__init__", "index", "main", "mod"):
        stem = module_path.rsplit("/", 1)[-2] if "/" in module_path else stem
    if not stem:
        return False
    # Match the module as the *tail* of a dotted import too:
    # `from patchcourt.analyzers.bugs import X` must count for `bugs.py`.
    pattern = re.compile(
        rf"^\s*(?:from\s+(?:[\w.]+\.)?{re.escape(stem)}\b|import\s+(?:[\w.]+\.)?{re.escape(stem)}\b)",
        re.M,
    )
    for test_path in context.test_inventory.files:
        if filename(test_path).rsplit(".", 1)[0].removeprefix("test_").removesuffix("_test") == stem:
            continue  # the test file itself is not evidence of coverage for its own module
        content = context.test_inventory.contents.get(test_path, "")
        if content and pattern.search(content):
            return True
    content_map = context.metadata
    if "test_contents" in content_map:  # pragma: no cover - forward compatibility
        for content in content_map["test_contents"].split("\x00"):
            if pattern.search(content):
                return True
    return False


def assess_coverage(context: ReviewContext) -> CoverageAssessment:
    """Heuristic assessment of whether the change ships with tests."""
    sources = [f for f in context.source_files if f.language and not f.is_deleted]
    tests = list(context.test_changes)

    changed_test_text = "\n".join(t.added_text() for t in tests)

    def owned(change: FileChange) -> bool:
        stem = filename(change.path).rsplit(".", 1)[0]
        stem = stem.removeprefix("test_").removesuffix("_test")
        # `patchcourt/analyzers/bugs.py` is covered by `tests/test_analyzers.py`
        # in the overwhelmingly common mirror-layout convention: match the
        # containing directory as well as the module name.
        parent = change.path.rsplit("/", 1)[0].rsplit("/", 1)[-1] if "/" in change.path else ""
        for test_file in [t.path for t in tests]:
            if stem and stem in test_file:
                return True
            test_stem = filename(test_file).rsplit(".", 1)[0]
            if stem and stem in test_stem:
                return True
            if parent and parent in test_file and stem[:4] and stem[:4] in test_stem:
                return True
        # A changed test that imports the module is exercising it.
        if stem and re.search(rf"\b(?:from|import)\s+{re.escape(stem)}\b", changed_test_text):
            return True
        # An unchanged test that imports the module still exercises it.
        return bool(_module_imported_by_tests(change.path, context))

    uncovered = [s for s in sources if not owned(s)] if sources else []
    branches = 0
    for _, _, text in context.iter_added(source_only=True):
        if _BRANCH.match(text):
            branches += 1
    added_test_text = "\n".join(c.added_text() for c in tests)
    covered_branches = min(branches, added_test_text.count("assert") + added_test_text.count("expect"))
    return CoverageAssessment(
        touched_sources=sources,
        touched_tests=tests,
        uncovered_sources=uncovered,
        has_any_test_change=bool(tests),
        added_branches=branches,
        branches_without_tests=max(0, branches - covered_branches),
    )


def weak_assertion_lines(change: FileChange) -> list[tuple[int, str]]:
    """Added test lines that assert nothing meaningful."""
    weak: list[tuple[int, str]] = []
    for line_no, text in change.added_locations():
        stripped = text.strip()
        if not stripped:
            continue
        if re.fullmatch(
            r"(?:assert\s+(?:True|1)|assertTrue\s*\(\s*True\s*\)|assert\s+response\s*$)", stripped
        ) or re.search(r"assertIsNotNone|assert\s+is\s+not\s+None|assert_?true\s*\(\s*true\s*\)", stripped, re.I):
            weak.append((line_no, text))
    return weak


def has_assertions(change: FileChange) -> bool:
    text = change.added_text()
    return any(p.search(text) for p in _ASSERT_PATTERNS)


def skipped_tests_added(change: FileChange) -> list[tuple[int, str]]:
    out = []
    for line_no, text in change.added_locations():
        if any(p.search(text) for p in _SKIP_PATTERNS):
            out.append((line_no, text))
    return out


def removed_test_functions(change: FileChange) -> list[tuple[int, str]]:
    out = []
    for line_no, text in change.removed_locations():
        if re.match(r"^\s*(?:async\s+)?def\s+test_", text) or re.match(r"^\s*(?:it|test)\s*\(", text):
            out.append((line_no, text))
    return out


def is_bugfix_commit(messages: list[str]) -> bool:
    return any(_FIX.search(message.splitlines()[0] if message else "") for message in messages)


def mentions_edge_cases(text: str) -> bool:
    return bool(_EDGE_HINT.search(text))


def test_inventory_from_files(files: dict[str, str]) -> TestInventory:
    """Build an inventory from ``{path: content}`` (used by the pipeline)."""
    inventory = TestInventory()
    for path, content in files.items():
        if not is_test_path(path):
            continue
        inventory.files.append(path)
        inventory.contents[path] = content
        names = re.findall(r"^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)", content, re.M)
        names += re.findall(r"^\s*(?:it|test)\s*\(\s*['\"]([^'\"]+)['\"]", content, re.M)
        inventory.test_functions[path] = names
    if any(p.endswith(".py") for p in inventory.files):
        inventory.frameworks.append("pytest")
    if any(p.endswith((".test.js", ".test.ts", ".spec.ts", ".spec.js")) for p in inventory.files):
        inventory.frameworks.append("jest/vitest")
    return inventory
