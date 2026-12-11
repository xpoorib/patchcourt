"""Precision tests: the detectors must stay quiet on code that is *correct*.

Every case here is a pattern the analyzers previously flagged on PatchCourt's
own source. A review tool that reports 100 findings on a clean codebase trains
its users to ignore it, so these regressions are as important as the positive
detections in ``test_analyzers.py``.
"""

from __future__ import annotations

import pytest

from patchcourt.agents import AgentContext, SecurityReviewerAgent
from patchcourt.agents.security.agent import _AUTH_GUARD, _FAIL_OPEN, _PERMISSIVE_BODY
from patchcourt.analyzers.bugs import BugPatternAnalyzer, _guarded_afterward, _is_continuation
from patchcourt.analyzers.static import StaticCheckAnalyzer
from patchcourt.core.context import build_context
from patchcourt.models.config import RepositoryConfig
from patchcourt.models.target import ReviewTarget, TargetKind
from tests.conftest import changeset_from


def context_for(files):
    cs = changeset_from(files)
    return build_context(cs, ReviewTarget(kind=TargetKind.DIFF_FILE, diff_path="t.diff"), config=RepositoryConfig())


def rules_from(analyzer, files):
    return {f.rule_id for f in analyzer.run(context_for(files)).findings}


def fail_open_fires(text: str) -> bool:
    match = _FAIL_OPEN.search(text)
    if not match:
        return False
    body = match.group("body") or ""
    if not _PERMISSIVE_BODY.search(body):
        return False
    return bool(_AUTH_GUARD.search(text[max(0, match.start() - 400) : match.end()]))


class TestUnreachableCodePrecision:
    @pytest.mark.parametrize(
        "previous_line",
        [
            "        return ReviewReport(",
            "        return _build(",
            "        return self._pipeline.run(",
        ],
    )
    def test_multiline_return_is_not_unreachable(self, previous_line):
        assert _is_continuation(previous_line), previous_line

    @pytest.mark.parametrize(
        "previous_line",
        ["        return 1", "        raise ValueError('x')", "        return report"],
    )
    def test_complete_statement_is_not_a_continuation(self, previous_line):
        assert not _is_continuation(previous_line)

    def test_constructor_call_does_not_create_finding(self):
        files = {
            "app.py": (
                [
                    (1, "def build():"),
                    (2, "    return Result("),
                    (3, "        id=1,"),
                    (4, "        name=str(name),"),
                    (5, "    )"),
                ],
                [],
            )
        }
        assert "bug-unreachable" not in rules_from(BugPatternAnalyzer(), files)

    def test_genuine_dead_code_still_detected(self):
        files = {"app.py": ([(1, "def f():"), (2, "    return 1"), (3, "    print('dead')")], [])}
        assert "bug-unreachable" in rules_from(BugPatternAnalyzer(), files)


class TestLookupGuardPrecision:
    def test_guarded_lookup_is_not_flagged(self):
        files = {
            "app.py": (
                [
                    (1, "def f(cache, key):"),
                    (2, "    existing = cache.get(key)"),
                    (3, "    if existing is None:"),
                    (4, "        return None"),
                    (5, "    return existing"),
                ],
                [],
            )
        }
        assert "bug-none-guard" not in rules_from(BugPatternAnalyzer(), files)

    def test_unguarded_lookup_is_flagged(self):
        files = {
            "app.py": (
                [
                    (1, "def f(cache, key):"),
                    (2, "    value = cache.get(key)"),
                    (3, "    value.append(1)"),
                    (4, "    return value"),
                ],
                [],
            )
        }
        assert "bug-none-guard" in rules_from(BugPatternAnalyzer(), files)

    def test_truthiness_guard_counts(self):
        added = [(1, "x = d.get(k)"), (2, "if x:"), (3, "    pass")]
        assert _guarded_afterward("x", added, 0)

    def test_guard_outside_window_does_not_count(self):
        added = [(1, "x = d.get(k)")] + [(i, f"noop{i}()") for i in range(2, 12)] + [(12, "if x is None:")]
        assert not _guarded_afterward("x", added, 0)


class TestFailOpenPrecision:
    def test_real_fail_open_fires(self):
        assert fail_open_fires(
            "def check(t):\n    try:\n        ok = verify_token(t)\n    except Exception:\n        return True"
        )

    def test_silent_swallow_on_auth_fires(self):
        assert fail_open_fires("def f(u):\n    try:\n        assert_permission(u)\n    except Exception:\n        pass")

    @pytest.mark.parametrize(
        "source",
        [
            # Reachability probe: returning True means "reachable", not "allowed".
            'def h():\n    try:\n        names = [1]\n    except ValueError:\n        return True, "reachable"',
            # Dropping an invalid model finding.
            "except Exception:\n    dropped += 1",
            # Path fallback when git cannot report a toplevel.
            "try:\n    r = self.cmd()\nexcept GitError:\n    return str(self.root)",
            # Skipping an unparseable item.
            "try:\n    parsed = json.loads(x)\nexcept ValueError:\n    continue",
        ],
    )
    def test_non_security_handlers_stay_quiet(self, source):
        assert not fail_open_fires(source)

    def test_fail_open_on_security_files_only(self):
        files = {
            "parser.py": (
                [
                    (1, "def load(raw):"),
                    (2, "    try:"),
                    (3, "        return json.loads(raw)"),
                    (4, "    except ValueError:"),
                    (5, "        return None"),
                ],
                [],
            )
        }
        opinion = SecurityReviewerAgent().review(AgentContext(review=context_for(files)))
        findings = opinion.findings
        assert not [f for f in findings if f.rule_id == "sec-fail-open"]


class TestProseIsNotCode:
    """Documentation contains code samples; it is not executable code."""

    @pytest.mark.parametrize(
        "path",
        ["README.md", "docs/guide.md", "CONTRIBUTING.md", "docs/security.rst"],
    )
    def test_markdown_never_produces_code_findings(self, path):
        files = {
            path: (
                [
                    (1, "# Security notes"),
                    (2, ""),
                    (3, "Never do this:"),
                    (4, ""),
                    (5, "```python"),
                    (6, "eval(user_input)"),
                    (7, "requests.get(url, verify=False)"),
                    (8, "try:"),
                    (9, "    return 1"),
                    (10, "    dead_code()"),
                    (11, "except Exception:"),
                    (12, "    pass"),
                    (13, "```"),
                ],
                [],
            )
        }
        context = context_for(files)
        seen = set()
        for analyzer in (BugPatternAnalyzer(), StaticCheckAnalyzer()):
            seen |= {f.rule_id for f in analyzer.run(context).findings}
        assert not seen, f"prose in {path} produced code findings: {seen}"

    def test_real_python_still_scanned(self):
        files = {"app.py": ([(1, "eval(user_input)")], [])}
        assert "static-eval" in rules_from(StaticCheckAnalyzer(), files)


class TestSelfReviewHygiene:
    """Scanning this repository must not report the detectors' own patterns."""

    def test_detector_source_does_not_trigger_itself(self, repo):
        """`static.py` documents `verify=False` in a regex; that is a string."""
        files = {
            "patchcourt/analyzers/static.py": (
                [(1, 'r"verify\\s*=\\s*False|InsecureSkipVerify\\s*:\\s*true"')],
                [],
            )
        }
        assert "static-tls-verify-off" not in rules_from(StaticCheckAnalyzer(), files)

    def test_dynamic_import_is_reported_as_eval(self):
        files = {"app.py": ([(1, 'mod = __import__("os")')], [])}
        assert "bug-eval" in rules_from(BugPatternAnalyzer(), files)


class TestCommentsAreNotCode:
    """A rule must not fire on the comment that documents it."""

    @pytest.mark.parametrize(
        "comment",
        [
            "            # that asserts `verify=False` is detected must contain `verify=False`.",
            "    // allow_all = true would disable the guard",
            "  * skip_auth = true is the legacy escape hatch",
            "        -- disable_auth = true in the old config",
        ],
    )
    def test_config_risk_ignores_comments(self, comment):
        files = {"app.py": ([(1, "def handler():"), (2, comment), (3, "    return 1")], [])}
        opinion = SecurityReviewerAgent().review(AgentContext(review=context_for(files)))
        assert not [f for f in opinion.findings if f.rule_id == "sec-permissive"]

    def test_config_risk_still_fires_on_real_assignment(self):
        files = {"app.py": ([(1, "config = {"), (2, "allow_all = True"), (3, "}")], [])}
        opinion = SecurityReviewerAgent().review(AgentContext(review=context_for(files)))
        assert [f for f in opinion.findings if f.rule_id == "sec-permissive"]
