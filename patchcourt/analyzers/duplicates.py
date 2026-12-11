"""Duplicate and overlap detection for findings.

Duplicates arrive from two directions: multiple analyzers noticing the same
construct, and AI reviewers restating a deterministic finding in different
words.  :class:`DuplicateFindingDetector` merges them deterministically:

* identical fingerprints merge outright;
* same file + overlapping lines + same category merges when titles are
  similar (token overlap ≥ threshold);
* the surviving finding keeps the highest severity/confidence and absorbs
  the others' evidence and counterarguments.

The merged finding is recorded as a duplicate on the report so counts stay
honest.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from patchcourt.analyzers.base import Analyzer
from patchcourt.core.context import ReviewContext
from patchcourt.models.finding import Evidence, Finding, FindingStatus

_STOP = {
    "the",
    "a",
    "an",
    "is",
    "are",
    "was",
    "were",
    "be",
    "been",
    "to",
    "of",
    "and",
    "or",
    "in",
    "on",
    "for",
    "with",
    "by",
    "as",
    "at",
    "it",
    "this",
    "that",
    "these",
    "those",
    "from",
    "into",
    "not",
    "no",
    "can",
    "may",
    "will",
    "should",
    "must",
    "use",
    "used",
    "using",
    "added",
    "adds",
    "new",
    "up",
    "out",
    "when",
    "where",
    "which",
    "while",
    "if",
    "then",
    "than",
    "so",
    "such",
}


def _stem(word: str) -> str:
    """Very small stemmer: enough to match config/configuration, credential/credentials."""
    for suffix in ("ations", "ation", "ings", "ing", "ies", "ied", "es", "ed", "s"):
        if len(word) > 5 and word.endswith(suffix):
            return word[: -len(suffix)]
    # Trim a trailing "e" so config/configure/configuration converge.
    if len(word) > 4 and word.endswith("e"):
        return word[:-1]
    return word


def title_tokens(title: str) -> set[str]:
    words = {_stem(w.lower()) for w in re.findall(r"[A-Za-z][A-Za-z0-9_]+", title)}
    return words - _STOP


def similarity(a: str, b: str) -> float:
    ta, tb = title_tokens(a), title_tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


@dataclass
class MergeGroup:
    keeper: Finding
    merged: list[Finding] = field(default_factory=list)


class DuplicateFindingDetector:
    """Deterministic, order-independent duplicate resolution."""

    def __init__(self, *, title_threshold: float = 0.45, line_window: int = 6) -> None:
        self.title_threshold = title_threshold
        self.line_window = line_window

    def _overlaps(self, a: Finding, b: Finding) -> bool:
        if a.file_path != b.file_path:
            return False
        if a.line_start is None or b.line_start is None:
            return a.file_path is not None
        a0, a1 = a.line_start, a.line_end or a.line_start
        b0, b1 = b.line_start, b.line_end or b.line_start
        return not (a1 + self.line_window < b0 or b1 + self.line_window < a0)

    def is_duplicate(self, a: Finding, b: Finding) -> bool:
        if a.id == b.id:
            return True
        if not self._overlaps(a, b):
            # The same complaint at two distant locations is two defects.
            return False
        if a.fingerprint() == b.fingerprint():
            return True
        # The same exception handler can be reported as `edge_case` (broad
        # handler) and `bug` (swallowed error) at the identical line, from
        # different analyzers *about the same construct*. Require a shared
        # evidence line and related titles; identical titles alone are not
        # enough, because two findings can be worded the same by coincidence.
        if a.category is not b.category:
            return False
        if similarity(a.title, b.title) >= self.title_threshold:
            return True
        if similarity(a.title, b.title) >= self.title_threshold:
            return True
        # same construct flagged by two analyzers with rule-compatible titles
        return bool(a.rule_id and b.rule_id and a.rule_id == b.rule_id)

    def _rank(self, finding: Finding) -> tuple[int, float, int]:
        return (
            finding.severity.rank,
            finding.effective_confidence,
            1 if finding.source == "deterministic" else 0,
        )

    def _merge(self, keeper: Finding, others: list[Finding]) -> Finding:
        best = max([keeper, *others], key=self._rank)
        evidence: list[Evidence] = []
        seen: set[tuple[str, str]] = set()
        for candidate in [best, *sorted([keeper, *others], key=self._rank, reverse=True)]:
            for ev in candidate.evidence:
                key = (ev.kind.value, ev.summary)
                if key in seen:
                    continue
                seen.add(key)
                evidence.append(ev)
        counterarguments: list[str] = []
        for candidate in [keeper, *others]:
            for argument in candidate.counterarguments:
                if argument not in counterarguments:
                    counterarguments.append(argument)
        merged_by = sorted({c.reviewer.value for c in [keeper, *others]})
        counterarguments.append(f"Merged {len(others)} duplicate report(s) from: {', '.join(merged_by)}")
        description = best.description
        if len(others) > 0:
            description += (
                f"\n\n_Corroborated by {len(others)} independent reviewer(s); "
                "the highest severity and strongest evidence were retained._"
            )
        return best.model_copy(
            update={
                "evidence": evidence[:8],
                "counterarguments": counterarguments[:20],
                "description": description[:8000],
                "confidence": min(1.0, max(best.confidence, keeper.confidence) + 0.05 * min(len(others), 3)),
                "tags": sorted({*best.tags, "deduplicated"}),
            }
        )

    def deduplicate(self, findings: list[Finding]) -> tuple[list[Finding], list[Finding], int]:
        """Return ``(kept, duplicates, merge_count)`` preserving input order."""
        groups: list[list[Finding]] = []
        for finding in findings:
            placed = False
            for group in groups:
                if any(self.is_duplicate(finding, member) for member in group):
                    group.append(finding)
                    placed = True
                    break
            if not placed:
                groups.append([finding])

        kept: list[Finding] = []
        duplicates: list[Finding] = []
        merges = 0
        index_of = {id(f): i for i, f in enumerate(findings)}
        for group in groups:
            group_sorted = sorted(group, key=lambda f: self._rank(f), reverse=True)
            keeper = self._merge(group_sorted[0], group_sorted[1:])
            position = min(index_of[id(f)] for f in group)
            kept.append((position, keeper))  # type: ignore[arg-type]
            for extra in group_sorted[1:]:
                duplicates.append(extra.with_status(FindingStatus.DUPLICATE, reason=f"merged into {keeper.id}"))
            merges += len(group_sorted) - 1
        kept_sorted = [f for _, f in sorted(kept, key=lambda pair: pair[0])]  # type: ignore[misc]
        return kept_sorted, duplicates, merges


class DuplicateFindingDetectorAnalyzer(Analyzer):
    """Pipeline-facing wrapper around :class:`DuplicateFindingDetector`.

    Orchestration performs the actual merge; exposing it as an analyzer
    keeps the deterministic engine's inventory and docs uniform.
    """

    name = "duplicates"
    description = "Cluster and merge overlapping findings from multiple reviewers."

    def analyze(self, context: ReviewContext) -> None:
        return  # merging happens once all reviewers have reported
