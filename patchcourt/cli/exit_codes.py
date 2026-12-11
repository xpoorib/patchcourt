"""Documented exit codes for CI integration.

| Code | Meaning |
|------|---------|
| 0    | Review completed; no finding at or above ``--fail-on`` threshold |
| 1    | Review completed; verdict blocks merge (REJECTED/CHANGES_REQUESTED) |
| 2    | Usage error: bad arguments, not a repository, malformed diff |
| 3    | Review completed with INCONCLUSIVE verdict |
| 4    | Review completed; findings at or above the ``--fail-on`` severity |
| 10   | Internal error (bug or unexpected environment failure) |
"""

from __future__ import annotations

from patchcourt.models.report import ReviewReport, Verdict


class ExitCode:
    OK = 0
    BLOCKED = 1
    USAGE = 2
    INCONCLUSIVE = 3
    SEVERITY_THRESHOLD = 4
    INTERNAL = 10


def exit_code_for(report: ReviewReport, *, fail_on: str | None = None) -> int:
    """Compute the process exit code from a completed review.

    ``fail_on`` is a severity name; when supplied, any *confirmed* finding at
    or above it yields :data:`ExitCode.SEVERITY_THRESHOLD`, taking precedence
    over verdict-based codes so teams can be stricter than the verdict policy.
    """
    if fail_on:
        from patchcourt.models.finding import Severity

        try:
            threshold = Severity(fail_on.upper())
        except ValueError:
            threshold = None
        if threshold is not None:
            confirmed = list(report.confirmed_findings())
            hits = [f for f in confirmed if f.severity.rank >= threshold.rank]
            if hits:
                return ExitCode.SEVERITY_THRESHOLD
    verdict = report.verdict.verdict
    if verdict is Verdict.REJECTED:
        return ExitCode.BLOCKED
    if verdict is Verdict.CHANGES_REQUESTED:
        return ExitCode.BLOCKED
    if verdict is Verdict.INCONCLUSIVE:
        return ExitCode.INCONCLUSIVE
    return ExitCode.OK
