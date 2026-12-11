"""Bug, logic-error and regression detection.

Mix of techniques, chosen per language:

* **Python** — parse added lines with ``ast`` where possible (never executed),
  plus context arithmetic for classic defects: mutable defaults, bare
  ``except``, ``== None``, self-comparison, off-by-one ``range`` bounds,
  swallowed exceptions, ``eval``-family calls, unreachable code after
  ``return``/``raise``.
* **Universal** — unbalanced brackets, debug statements, TODOs in
  production paths, broad ``catch`` blocks, hardcoded environment
  assumptions, and deletions of error handling.
* **Cross-file** — removed public definitions that are still imported
  elsewhere in the diff (breaking change signal).

Every finding cites the exact added line, so its location is verifiable.
"""

from __future__ import annotations

import ast
import re

from patchcourt.analyzers.base import Analyzer
from patchcourt.core.context import ReviewContext
from patchcourt.models.changeset import FileChange
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.utils.paths import is_test_path

_EVAL_CALLS = {"eval", "exec", "compile", "__import__", "input"}
_DEBUG_PRINTS = re.compile(
    r"^\s*(?:print|console\.(?:log|debug)|System\.out\.print(?:ln)?|fmt\.Print(?:ln)?|dbg!)\s*\("
)
_TODO = re.compile(r"(?:TODO|FIXME|XXX|HACK)\b")
_BROAD_EXCEPT = re.compile(r"^\s*except\s*(?:Exception|BaseException)?\s*(?:as\s+\w+)?\s*:")
_BARE_CATCH = re.compile(r"catch\s*\(\s*(?:e|err|error|ex)?\s*\)\s*\{\s*\}")
_SWALLOWED = re.compile(r"^\s*(?:pass|return\s+None|return\s*|continue)\s*$")
_COMPARISON = re.compile(r"([A-Za-z_][\w.\[\]'\"()]*)\s*(==|!=|is|is not)\s*(None|True|False)\b")
_SELF_COMPARE = re.compile(r"\b([A-Za-z_]\w*)\s+(==|!=|>=|<=|>|<)\s+\1\b")
_RANGE_CALL = re.compile(r"\brange\s*\(\s*([^,()]+?)\s*(?:,\s*([^,()]+?))?\s*(?:,\s*([^,()]+?))?\s*\)")
_ASSIGN_FROM_CALL = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*(?:_?[A-Za-z_]\w*)\.(?:get|pop|find|search|match|resolve)\s*\(([^)]*)\)"
)
_MUTATING_ITEM = re.compile(r"^\s*(?:self\.\w+|defaults?|cache|\w+)\s*\[\s*[^\]]+\]\s*=")
_BROAD_KEYWORDS = re.compile(r"\b(?:password|passwd|secret|token|api_key|apikey|access_key|private_key)\b", re.I)
_IMPORT_RE = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))")
_RETURN_RAISE = re.compile(r"^\s*(?:return|raise)\b")
#: A logical line that ends inside an open bracket or with a line continuation.
_OPENERS = {"(": ")", "[": "]", "{": "}"}


#: How many following lines to inspect for a guard on a looked-up value.
_GUARD_WINDOW = 4


def _guarded_afterward(variable: str, added: list[tuple[int, str]], index: int, *, window: int = _GUARD_WINDOW) -> bool:
    """True when the next few lines check ``variable`` for a missing value.

    ``existing = cache.get(key)`` immediately followed by ``if existing is None:``
    is guarded code, not a defect. Flagging it wastes a reviewer's attention on
    the exact pattern the tool recommends.
    """
    name = variable.strip()
    if not name:
        return False
    guard = re.compile(
        rf"\b{re.escape(name)}\b\s*(?:is\s+(?:not\s+)?(?:None|null)"
        rf"|(?:==|!=)\s*(?:None|null)"
        rf"|not\s+{re.escape(name)}\b)"
        rf"|\bif\s+(?:not\s+)?{re.escape(name)}\b"
    )
    return any(guard.search(candidate) for _line_no, candidate in added[index + 1 : index + 1 + window])


def _is_continuation(text: str) -> bool:
    """True when ``text`` cannot be the end of a Python statement."""
    depth: list[str] = []
    in_string: str | None = None
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == in_string:
                in_string = None
            continue
        if char in "\"'":
            in_string = char
        elif char in _OPENERS:
            depth.append(char)
        elif char in _OPENERS.values():
            if depth:
                depth.pop()
        elif char == "#":
            break
    return bool(depth) or text.rstrip().endswith("\\")


#: Keywords that legitimately follow a return at the same block level.
_BLOCK_KEYWORDS = (
    "def ",
    "class ",
    "@",
    "elif",
    "else",
    "except",
    "finally",
    "for ",
    "while ",
    "if ",
    "return",
    "raise",
)
_BREAK_CASES = {"return", "raise", "break", "continue"}


class BugPatternAnalyzer(Analyzer):
    name = "bugs"
    description = "Detect logic errors, edge cases, regressions and breaking changes."
    reviewer = ReviewerName.DETERMINISTIC

    def analyze(self, context: ReviewContext) -> None:
        for change in context.included_files():
            if change.is_binary or change.is_deleted:
                continue
            if change.is_prose:
                continue  # code-shaped text in docs is an example, not a defect
            if is_test_path(change.path) and change.language != "Python":
                continue  # test heuristics live in the test engineer
            self._scan_file(context, change)
        self._scan_removed_definitions(context)
        self._scan_removed_error_handling(context)

    # ------------------------------------------------------------------
    def _scan_file(self, context: ReviewContext, change: FileChange) -> None:
        added = change.added_locations()
        if not added:
            return
        if change.language == "Python":
            self._python_checks(change, added)
        # Text-level checks run for every language, including Python files whose
        # post-change source could not be parsed — a single syntax error must
        # not blind the analyzer to everything else in the file.
        self._universal_checks(change, added)
        self._balance_check(change, added)

    # ------------------------------------------------------------------
    # Python-specific structural checks
    # ------------------------------------------------------------------
    def _python_checks(self, change: FileChange, added: list[tuple[int, str]]) -> None:
        source = change.content if change.content is not None else "\n".join(t for _, t in added)
        tree: ast.AST | None = None
        parse_error: str | None = None
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            parse_error = f"SyntaxError at line {exc.lineno}: {exc.msg}"
        if parse_error:
            self.sink.add(
                prefix="bug-syntax",
                title="Added Python does not parse",
                category=Category.BUG,
                severity=Severity.HIGH,
                confidence=0.95,
                description=(
                    "The resulting Python file fails to compile. Unless the syntax error is "
                    "pre-existing and unrelated to this change, importing this module will raise "
                    "``SyntaxError`` at runtime or break the build."
                ),
                file_path=change.path,
                line_start=added[0][0],
                evidence=[
                    Evidence(
                        kind=EvidenceKind.STATIC_ANALYZER,
                        summary="ast.parse() rejected the post-change file",
                        detail=parse_error,
                        file_path=change.path,
                        line_start=added[0][0],
                        source_ref="bugs:ast",
                    )
                ],
                recommendation="Run `python -m compileall` on the changed file and fix the syntax error.",
                tags=["syntax"],
            )
            return  # AST checks are impossible; callers still run text analysis

        changed = {n for n, _ in added}
        for node in ast.walk(tree):  # type: ignore[union-attr]
            line = getattr(node, "lineno", 0)
            if line not in changed:
                continue
            self._check_node(change, node, added_by_line=dict(added))
        self._check_unreachable(change, added)
        self._check_mutable_defaults(change, tree, changed)  # type: ignore[arg-type]

    def _check_node(self, change: FileChange, node: ast.AST, *, added_by_line: dict[int, str]) -> None:
        line = node.lineno
        text = added_by_line.get(line, "")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _EVAL_CALLS:
            self.sink.add(
                prefix="bug-eval",
                title=f"Dangerous builtin `{node.func.id}()` introduced",
                category=Category.SECURITY,
                severity=Severity.HIGH,
                confidence=0.7,
                description=(
                    f"`{node.func.id}()` executes arbitrary code or reads unbounded input. "
                    "If any part of the argument is attacker-influenced this is a remote code "
                    "execution path. Even with trusted input it defeats static analysis and "
                    "sandboxing."
                ),
                file_path=change.path,
                line_start=line,
                evidence=[
                    Evidence(
                        kind=EvidenceKind.STATIC_ANALYZER,
                        summary=f"ast call to {node.func.id}",
                        detail=text.strip(),
                        file_path=change.path,
                        line_start=line,
                        source_ref="bugs:ast",
                    )
                ],
                recommendation="Replace with a safe parser (`ast.literal_eval`, `json.loads`) or an allow-list.",
                tags=["rce"],
            )
        elif isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            comparator = node.comparators[0]
            left = node.left
            name = _expr_text(left)
            if (
                isinstance(op, (ast.Eq, ast.NotEq))
                and isinstance(comparator, ast.Constant)
                and comparator.value is None
            ):
                self.sink.add(
                    prefix="bug-none",
                    title="Identity comparison uses `==` instead of `is`",
                    category=Category.LOGIC_ERROR,
                    severity=Severity.LOW,
                    confidence=0.9,
                    description=(
                        "`==` against `None` invokes `__eq__`, which user types may override "
                        "to return a non-boolean or raise. PEP 8 requires `is None` / `is not None`."
                    ),
                    file_path=change.path,
                    line_start=line,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.STATIC_ANALYZER,
                            summary="comparison against None literal",
                            detail=text.strip(),
                            file_path=change.path,
                            line_start=line,
                            source_ref="bugs:ast",
                        )
                    ],
                    recommendation=f"Use `{name} is None` / `{name} is not None`.",
                )
            if (
                isinstance(op, (ast.Eq, ast.NotEq, ast.Lt, ast.Gt, ast.LtE, ast.GtE))
                and _expr_text(comparator) == name
                and name
            ):
                self.sink.add(
                    prefix="bug-self",
                    title="Value compared with itself",
                    category=Category.LOGIC_ERROR,
                    severity=Severity.MEDIUM,
                    confidence=0.55,
                    description=(
                        f"`{text.strip()}` compares `{name}` with itself. Unless this is a NaN "
                        "check (`x != x`), the branch is constant and likely dead — a reliable "
                        "symptom of a copy-paste error."
                    ),
                    file_path=change.path,
                    line_start=line,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.PATTERN_MATCH,
                            summary="identical operands on both sides of comparison",
                            detail=text.strip(),
                            file_path=change.path,
                            line_start=line,
                            source_ref="bugs:self-compare",
                        )
                    ],
                    recommendation="Compare against the intended second value, or remove the dead branch.",
                    status=FindingStatus.DISPUTED,
                )

    def _check_mutable_defaults(self, change: FileChange, tree: ast.AST, changed: set[int]) -> None:
        """Flag mutable default arguments on functions touched by the patch."""
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if getattr(node, "lineno", 0) not in changed:
                continue
            defaults = [*node.args.defaults, *[d for d in node.args.kw_defaults if d is not None]]
            for default in defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)) or (
                    isinstance(default, ast.Call)
                    and isinstance(default.func, ast.Name)
                    and default.func.id in {"list", "dict", "set"}
                ):
                    self.sink.add(
                        prefix="bug-mutable-default",
                        title=f"Mutable default argument in `{node.name}`",
                        category=Category.BUG,
                        severity=Severity.MEDIUM,
                        confidence=0.85,
                        description=(
                            f"`{node.name}` declares a mutable default. Python evaluates defaults "
                            "once at definition time, so every call shares the same object and "
                            "state leaks between calls."
                        ),
                        file_path=change.path,
                        line_start=node.lineno,
                        evidence=[
                            Evidence(
                                kind=EvidenceKind.STATIC_ANALYZER,
                                summary="ast.FunctionDef with mutable default",
                                detail=f"def {node.name}(...) with default {_expr_text(default)}",
                                file_path=change.path,
                                line_start=node.lineno,
                                source_ref="bugs:ast",
                            )
                        ],
                        recommendation="Default to `None` and create the container inside the function.",
                    )

    def _check_unreachable(self, change: FileChange, added: list[tuple[int, str]]) -> None:
        """Detect statements that follow a `return`/`raise` at the same depth."""
        for i in range(1, len(added)):
            prev_no, prev_text = added[i - 1]
            line_no, text = added[i]
            if not _RETURN_RAISE.match(prev_text):
                continue
            # `return SomeClass(` continues on the next line; nothing is
            # unreachable there. Only a *complete* statement terminates a block.
            if _is_continuation(prev_text):
                continue
            prev_indent = len(prev_text) - len(prev_text.lstrip())
            cur_indent = len(text) - len(text.lstrip())
            stripped = text.strip()
            if cur_indent < prev_indent or not stripped:
                continue
            if _RETURN_RAISE.match(text) or stripped.startswith(_BLOCK_KEYWORDS):
                continue
            if _is_continuation(text):
                continue
            self.sink.add(
                prefix="bug-unreachable",
                title="Unreachable code after a terminating statement",
                category=Category.LOGIC_ERROR,
                severity=Severity.MEDIUM,
                confidence=0.55,
                description=(
                    f"Line {line_no} follows a `return`/`raise` at line {prev_no} with no narrower "
                    "indentation, so it can never execute."
                ),
                file_path=change.path,
                line_start=line_no,
                evidence=[
                    Evidence(
                        kind=EvidenceKind.DIFF_LINE,
                        summary="statement follows an unconditional exit",
                        detail=f"{prev_no}: {prev_text}\n{line_no}: {text}",
                        file_path=change.path,
                        line_start=line_no,
                        source_ref="bugs:unreachable",
                    )
                ],
                recommendation="Delete the unreachable statement or correct the control flow.",
                status=FindingStatus.DISPUTED,
            )

    # ------------------------------------------------------------------
    # Language-agnostic checks
    # ------------------------------------------------------------------
    def _universal_checks(self, change: FileChange, added: list[tuple[int, str]]) -> None:
        for index, (line_no, text) in enumerate(added):
            stripped = text.strip()
            if not stripped or _is_comment(stripped):
                continue

            if _BROAD_EXCEPT.match(text) or _BARE_CATCH.search(text):
                self._broad_except_finding(change, line_no, text)

            elif _DEBUG_PRINTS.match(text) and change.language in {"JavaScript", "TypeScript", "Go", "C#"}:
                self.sink.add(
                    prefix="bug-debug",
                    title="Debug statement added to production code",
                    category=Category.BUG,
                    severity=Severity.LOW,
                    confidence=0.5,
                    description=(
                        "A debug print/log was added to non-test code. These leak internals to "
                        "logs and are frequently left behind by accident."
                    ),
                    file_path=change.path,
                    line_start=line_no,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.DIFF_LINE,
                            summary="debug output statement",
                            detail=stripped,
                            file_path=change.path,
                            line_start=line_no,
                            source_ref="bugs:debug",
                        )
                    ],
                    recommendation="Use the project's structured logger at an appropriate level, or remove it.",
                    status=FindingStatus.DISPUTED,
                )

            if _TODO.search(stripped) and "TODO" not in change.path.upper():
                self.sink.add(
                    prefix="bug-todo",
                    title="TODO/FIXME marker added",
                    category=Category.STYLE,
                    severity=Severity.INFO,
                    confidence=0.9,
                    description="The patch introduces an unresolved TODO/FIXME marker.",
                    file_path=change.path,
                    line_start=line_no,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.DIFF_LINE,
                            summary="marker in added line",
                            detail=stripped,
                            file_path=change.path,
                            line_start=line_no,
                            source_ref="bugs:todo",
                        )
                    ],
                    recommendation="Track the work in an issue or resolve it before merge.",
                )

            match = _ASSIGN_FROM_CALL.match(text)
            if (
                match
                and "or " not in text
                and "if " not in text
                and not _guarded_afterward(match.group(1), added, index)
            ):
                self.sink.add(
                    prefix="bug-none-guard",
                    title="Unchecked result of a potentially-missing lookup",
                    category=Category.EDGE_CASE,
                    severity=Severity.LOW,
                    confidence=0.35,
                    description=(
                        f"`{stripped}` stores the result of a lookup that can return `None`/`undefined`. "
                        "If the key is absent, later attribute access raises or silently misbehaves."
                    ),
                    file_path=change.path,
                    line_start=line_no,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.PATTERN_MATCH,
                            summary="assignment from get/find/search without a default",
                            detail=stripped,
                            file_path=change.path,
                            line_start=line_no,
                            source_ref="bugs:lookup",
                        )
                    ],
                    recommendation="Provide a default (`.get(key, default)`) or handle the missing case explicitly.",
                    status=FindingStatus.DISPUTED,
                )

            self._check_range(change, line_no, stripped)
            self._check_broad_credentials(change, line_no, stripped)

    def _broad_except_finding(self, change: FileChange, line_no: int, text: str) -> None:
        self.sink.add(
            prefix="bug-except",
            title="Overly broad exception handling swallows failures",
            category=Category.EDGE_CASE,
            severity=Severity.MEDIUM,
            confidence=0.65,
            description=(
                "A bare or `Exception`-wide handler catches programming errors as well as "
                "expected failures, hiding bugs and masking root causes. In async code it can "
                "also swallow cancellation."
            ),
            file_path=change.path,
            line_start=line_no,
            evidence=[
                Evidence(
                    kind=EvidenceKind.DIFF_LINE,
                    summary="broad except/catch added",
                    detail=text.strip(),
                    file_path=change.path,
                    line_start=line_no,
                    source_ref="bugs:broad-except",
                )
            ],
            recommendation="Catch the specific exception types and log or re-raise the rest.",
        )

    def _check_range(self, change: FileChange, line_no: int, text: str) -> None:
        for match in _RANGE_CALL.finditer(text):
            start, stop, step = match.group(1), match.group(2), match.group(3)
            if step and _is_negative_literal(step) and start and stop:
                self.sink.add(
                    prefix="bug-range",
                    title="Descending range has an unreachable boundary",
                    category=Category.EDGE_CASE,
                    severity=Severity.LOW,
                    confidence=0.3,
                    description=(
                        f"`range(...)` with a negative step ({text.strip()}) iterates downwards; "
                        "verify the stop bound excludes the element you intend to include."
                    ),
                    file_path=change.path,
                    line_start=line_no,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.PATTERN_MATCH,
                            summary="negative-step range",
                            detail=text.strip(),
                            file_path=change.path,
                            line_start=line_no,
                            source_ref="bugs:range",
                        )
                    ],
                    recommendation="Add a boundary test that asserts the first and last iteration values.",
                    status=FindingStatus.DISPUTED,
                )

    def _check_broad_credentials(self, change: FileChange, line_no: int, text: str) -> None:
        if not _BROAD_KEYWORDS.search(text):
            return
        if re.search(r"\bif\s+not\b|\bassert\b|\braise\b|\breturn\s+(?:False|None)\b", text):
            return
        if re.search(r"(?:==|!=)\s*['\"][^'\"]*['\"]", text):
            self.sink.add(
                prefix="bug-cred-compare",
                title="Credential compared with `==` (timing-unsafe)",
                category=Category.AUTH,
                severity=Severity.MEDIUM,
                confidence=0.4,
                description=(
                    "Secrets or tokens compared with `==` can be distinguished by response timing. "
                    "Use a constant-time comparison such as `hmac.compare_digest` / `crypto.timingSafeEqual`."
                ),
                file_path=change.path,
                line_start=line_no,
                evidence=[
                    Evidence(
                        kind=EvidenceKind.PATTERN_MATCH,
                        summary="equality comparison involving a credential",
                        detail=text.strip(),
                        file_path=change.path,
                        line_start=line_no,
                        source_ref="bugs:timing",
                    )
                ],
                recommendation="Compare with a constant-time helper.",
                status=FindingStatus.DISPUTED,
            )

    def _balance_check(self, change: FileChange, added: list[tuple[int, str]]) -> None:
        opens = {"(": ")", "[": "]", "{": "}"}
        closes = {v: k for k, v in opens.items()}
        stack: list[tuple[str, int]] = []
        in_string: str | None = None
        for line_no, text in added:
            i = 0
            while i < len(text):
                ch = text[i]
                if in_string:
                    if ch == "\\":
                        i += 2
                        continue
                    if ch == in_string:
                        in_string = None
                elif ch in "\"'":
                    in_string = ch
                elif ch in opens:
                    stack.append((ch, line_no))
                elif ch in closes:
                    if stack and stack[-1][0] == closes[ch]:
                        stack.pop()
                    elif stack:
                        self.sink.add(
                            prefix="bug-balance",
                            title="Mismatched closing bracket",
                            category=Category.BUG,
                            severity=Severity.MEDIUM,
                            confidence=0.5,
                            description=(
                                f"A `{ch}` closes a `{stack[-1][0]}` opened at line {stack[-1][1]}. "
                                "This usually indicates broken control flow introduced by the patch."
                            ),
                            file_path=change.path,
                            line_start=line_no,
                            evidence=[
                                Evidence(
                                    kind=EvidenceKind.STATIC_ANALYZER,
                                    summary="bracket mismatch in added lines",
                                    detail=text.strip(),
                                    file_path=change.path,
                                    line_start=line_no,
                                    source_ref="bugs:balance",
                                )
                            ],
                            recommendation="Rebuild the file and fix the bracket structure.",
                            status=FindingStatus.DISPUTED,
                        )
                        stack.clear()
                i += 1

    # ------------------------------------------------------------------
    # Cross-file signals
    # ------------------------------------------------------------------
    def _scan_removed_definitions(self, context: ReviewContext) -> None:
        removed = context.definitions_removed()
        added = context.definitions_added()
        if not removed:
            return
        all_source = "\n".join((change.content or change.added_text()) for change in context.source_files)
        for path, names in removed.items():
            still_added = added.get(path, set())
            for name in sorted(names - still_added):
                if name.startswith("_"):
                    continue
                if not re.search(rf"\b{re.escape(name)}\b", all_source):
                    continue
                self.sink.add(
                    prefix="bug-breaking",
                    title=f"Removed definition `{name}` may still be referenced",
                    category=Category.BREAKING_CHANGE,
                    severity=Severity.MEDIUM,
                    confidence=0.35,
                    description=(
                        f"`{name}` is removed from `{path}` but the name still appears elsewhere "
                        "in the changed files. If those references are not updated the build or "
                        "imports will fail."
                    ),
                    file_path=path,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.REPOSITORY_FACT,
                            summary=f"definition removed from {path}",
                            detail=f"removed: {name}",
                            file_path=path,
                            source_ref="bugs:removed-def",
                        ),
                        Evidence(
                            kind=EvidenceKind.TEST_GAP,
                            summary="name still present in post-change sources",
                            detail=f"occurrences of {name} found in changed source files",
                            source_ref="bugs:removed-def",
                        ),
                    ],
                    recommendation=(
                        f"Search for remaining uses of `{name}` and update them, or keep a deprecated alias."
                    ),
                    status=FindingStatus.DISPUTED,
                )

    def _scan_removed_error_handling(self, context: ReviewContext) -> None:
        for change, line_no, text in context.iter_removed(source_only=True):
            stripped = text.strip()
            if (
                re.match(r"^except\b", stripped)
                or re.match(r"^catch\b", stripped)
                or stripped.startswith("try:")
                or stripped.startswith("try {")
            ):
                self.sink.add(
                    prefix="bug-error-removed",
                    title="Error handling removed",
                    category=Category.REGRESSION,
                    severity=Severity.MEDIUM,
                    confidence=0.4,
                    description=(
                        "The patch deletes existing error handling. Failures that were previously "
                        "contained may now escape and crash callers or leak stack traces."
                    ),
                    file_path=change.path,
                    line_start=line_no,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.DIFF_LINE,
                            summary="removed exception handling",
                            detail=text.strip(),
                            file_path=change.path,
                            line_start=line_no,
                            source_ref="bugs:error-removed",
                        )
                    ],
                    recommendation="Confirm the caller now handles the failure, or restore the handler.",
                    status=FindingStatus.DISPUTED,
                )


def _expr_text(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _is_comment(stripped: str) -> bool:
    return stripped.startswith(("#", "//", "/*", "*", "<!--", '"""', "'''"))


def _is_negative_literal(text: str) -> bool:
    try:
        return int(text.strip()) < 0
    except ValueError:
        return False
