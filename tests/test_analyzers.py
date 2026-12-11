"""Deterministic analyzers: precision matters more than recall.

Each test states the *behaviour* the analyzer must detect and, just as
importantly, cases it must stay quiet about. False positives erode trust
faster than false negatives.
"""

from __future__ import annotations

from patchcourt.analyzers.bugs import BugPatternAnalyzer
from patchcourt.analyzers.dependencies import DependencyChangeAnalyzer
from patchcourt.analyzers.languages import LanguageDetector
from patchcourt.analyzers.registry import build_default_analyzers, run_analyzers
from patchcourt.analyzers.secrets import SecretScanner
from patchcourt.analyzers.static import StaticCheckAnalyzer
from patchcourt.core.context import build_context
from patchcourt.models.config import RepositoryConfig
from patchcourt.models.finding import Category, Severity
from patchcourt.models.target import ReviewTarget, TargetKind
from tests.conftest import changeset_from


def run(analyzer, changeset, *, config=None):
    context = build_context(
        changeset,
        ReviewTarget(kind=TargetKind.DIFF_FILE, diff_path="test.diff"),
        config=config or RepositoryConfig(),
    )
    return analyzer.run(context).findings


def rules(findings):
    return {f.rule_id for f in findings}


def titles(findings):
    return [f.title for f in findings]


class TestLanguageDetector:
    def test_docs_only_change(self):
        cs = changeset_from({"README.md": ([(1, "# Hi")], [])})
        findings = run(LanguageDetector(), cs)
        assert any(f.category is Category.DOCUMENTATION for f in findings)
        assert all(f.severity is Severity.INFO for f in findings)

    def test_security_sensitive_path_flagged(self):
        cs = changeset_from({"app/auth/login.py": ([(1, "x = 1")], [])})
        findings = run(LanguageDetector(), cs)
        assert any("security-sensitive" in f.title.lower() for f in findings)

    def test_ci_configuration_flagged(self):
        cs = changeset_from({".github/workflows/ci.yml": ([(1, "on: push")], [])})
        findings = run(LanguageDetector(), cs)
        assert any(f.category is Category.INSECURE_CONFIG for f in findings)

    def test_language_counts(self):
        cs = changeset_from({"a.py": ([(1, "x")], []), "b.go": ([(1, "package main")], [])})
        context = build_context(cs, ReviewTarget(kind=TargetKind.DIFF_FILE, diff_path="d"))
        assert context.languages == {"Python": 1, "Go": 1}


class TestBugAnalyzer:
    def test_detects_eval(self):
        cs = changeset_from({"app.py": ([(1, "result = eval(user_input)")], [])})
        findings = run(BugPatternAnalyzer(), cs)
        assert "bug-eval" in rules(findings)
        finding = next(f for f in findings if f.rule_id == "bug-eval")
        assert finding.severity is Severity.HIGH
        assert finding.file_path == "app.py"
        assert finding.line_start == 1

    def test_detects_syntax_error(self):
        cs = changeset_from({"broken.py": ([(1, "def f(:"), (2, "    pass")], [])})
        findings = run(BugPatternAnalyzer(), cs)
        assert any(f.rule_id == "bug-syntax" for f in findings)

    def test_detects_bare_except(self):
        cs = changeset_from({"app.py": ([(3, "except Exception:")], [(3, "except ValueError:")])})
        findings = run(BugPatternAnalyzer(), cs)
        assert any(f.rule_id == "bug-except" for f in findings)

    def test_detects_none_equality(self):
        cs = changeset_from(
            {"app.py": ([(1, "def f(value):"), (2, "    if value == None:"), (3, "        return 1")], [])}
        )
        findings = run(BugPatternAnalyzer(), cs)
        assert any(f.rule_id == "bug-none" for f in findings)

    def test_unparseable_fragment_does_not_blind_text_checks(self):
        """A syntax error must not suppress other detections in the same file."""
        cs = changeset_from({"app.py": ([(1, "def f(:"), (2, "    x = eval(user_input)")], [])})
        rules = {f.rule_id for f in run(BugPatternAnalyzer(), cs)}
        assert "bug-syntax" in rules
        assert "bug-eval" not in rules  # AST check is impossible on broken source
        assert "static-eval" not in rules

    def test_detects_self_comparison(self):
        cs = changeset_from({"app.py": ([(1, "def f(x):"), (2, "    if x == x:"), (3, "        return 1")], [])})
        findings = run(BugPatternAnalyzer(), cs)
        assert any(f.rule_id == "bug-self" for f in findings)

    def test_detects_mutable_default(self):
        cs = changeset_from({"app.py": ([(1, "def f(items=[]):"), (2, "    return items")], [])})
        findings = run(BugPatternAnalyzer(), cs)
        assert any(f.rule_id == "bug-mutable-default" for f in findings)

    def test_detects_unreachable_code(self):
        cs = changeset_from({"app.py": ([(1, "def f():"), (2, "    return 1"), (3, "    print('dead')")], [])})
        findings = run(BugPatternAnalyzer(), cs)
        assert any(f.rule_id == "bug-unreachable" for f in findings)

    def test_clean_python_produces_no_bugs(self):
        cs = changeset_from(
            {
                "app.py": (
                    [
                        (1, "def add(a: int, b: int) -> int:"),
                        (2, "    try:"),
                        (3, "        return a + b"),
                        (4, "    except TypeError as exc:"),
                        (5, "        raise ValueError('bad input') from exc"),
                    ],
                    [],
                )
            }
        )
        findings = run(BugPatternAnalyzer(), cs)
        bug_findings = [f for f in findings if f.category is Category.BUG]
        assert bug_findings == []

    def test_removed_error_handling_detected(self):
        cs = changeset_from({"app.py": ([(5, "x = 1")], [(5, "    except ValueError:")])})
        findings = run(BugPatternAnalyzer(), cs)
        assert any(f.rule_id == "bug-error-removed" for f in findings)

    def test_findings_always_cite_evidence(self):
        cs = changeset_from({"app.py": ([(1, "eval(x)")], [])})
        for finding in run(BugPatternAnalyzer(), cs):
            assert finding.evidence
            assert any(ev.file_path or ev.kind.value == "repository_fact" for ev in finding.evidence)


class TestSecretScanner:
    def test_detects_aws_key(self):
        cs = changeset_from({"config.py": ([(1, "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'")], [])})
        findings = run(SecretScanner(), cs)
        assert findings
        finding = findings[0]
        assert finding.category is Category.SECRET_EXPOSURE
        assert finding.severity in (Severity.HIGH, Severity.CRITICAL)
        # The raw value must never appear in the finding
        blob = finding.model_dump_json()
        assert "AKIAIOSFODNN7EXAMPLE" not in blob

    def test_private_key_is_critical(self):
        key_lines = [
            (1, "-----BEGIN RSA PRIVATE KEY-----"),
            (2, "MIIEowIBAAKCAQEA1234567890"),
            (3, "-----END RSA PRIVATE KEY-----"),
        ]
        cs = changeset_from({"keys.py": (key_lines, [])})
        findings = run(SecretScanner(), cs)
        assert any(f.severity is Severity.CRITICAL for f in findings)

    def test_env_lookup_not_flagged(self):
        cs = changeset_from({"app.py": ([(1, "KEY = os.environ.get('API_KEY')")], [])})
        assert run(SecretScanner(), cs) == []

    def test_placeholder_not_high_severity(self):
        cs = changeset_from({"config.py": ([(1, "PASSWORD = 'changeme'")], [])})
        findings = run(SecretScanner(), cs)
        assert all(f.severity in (Severity.INFO, Severity.LOW, Severity.MEDIUM) for f in findings)

    def test_test_fixture_downgraded(self):
        cs = changeset_from({"tests/test_config.py": ([(1, "KEY = 'AKIAIOSFODNN7EXAMPLE'")], [])})
        findings = run(SecretScanner(), cs)
        assert findings
        assert all(f.severity is not Severity.CRITICAL for f in findings)

    def test_comment_line_ignored(self):
        cs = changeset_from({"app.py": ([(1, "# use AKIAIOSFODNN7EXAMPLE for testing")], [])})
        assert run(SecretScanner(), cs) == []


class TestStaticChecks:
    def test_shell_true(self):
        cs = changeset_from({"app.py": ([(1, "subprocess.run(cmd, shell=True)")], [])})
        findings = run(StaticCheckAnalyzer(), cs)
        assert any(f.rule_id == "static-shell-true" for f in findings)

    def test_sql_injection(self):
        cs = changeset_from({"db.py": ([(1, 'cursor.execute(f"SELECT * FROM t WHERE id={uid}")')], [])})
        findings = run(StaticCheckAnalyzer(), cs)
        assert any(f.rule_id == "static-sql-fstring" for f in findings)
        assert any(f.severity is Severity.CRITICAL for f in findings)

    def test_parameterised_query_not_flagged(self):
        cs = changeset_from({"db.py": ([(1, 'cursor.execute("SELECT * FROM t WHERE id=%s", (uid,))')], [])})
        findings = run(StaticCheckAnalyzer(), cs)
        assert not any(f.rule_id == "static-sql-fstring" for f in findings)

    def test_tls_verification_disabled(self):
        cs = changeset_from({"client.py": ([(1, "response = requests.get(url, verify=False)")], [])})
        findings = run(StaticCheckAnalyzer(), cs)
        assert any(f.rule_id == "static-tls-verify-off" for f in findings)

    def test_unsafe_yaml(self):
        cs = changeset_from({"loader.py": ([(1, "data = yaml.load(stream)")], [])})
        findings = run(StaticCheckAnalyzer(), cs)
        assert any(f.rule_id == "static-yaml-load" for f in findings)

    def test_safe_yaml_not_flagged(self):
        cs = changeset_from({"loader.py": ([(1, "data = yaml.safe_load(stream)")], [])})
        findings = run(StaticCheckAnalyzer(), cs)
        assert not any(f.rule_id == "static-yaml-load" for f in findings)

    def test_removed_authorization(self):
        cs = changeset_from(
            {
                "app/views.py": (
                    [(10, "def view(request):")],
                    [(9, "@login_required")],
                )
            }
        )
        findings = run(StaticCheckAnalyzer(), cs)
        assert any(f.rule_id == "static-auth-removed" for f in findings)

    def test_rule_findings_carry_exact_locations(self):
        cs = changeset_from({"app.py": ([(7, "subprocess.run(cmd, shell=True)")], [])})
        finding = next(f for f in run(StaticCheckAnalyzer(), cs) if f.rule_id == "static-shell-true")
        assert finding.file_path == "app.py"
        assert finding.line_start == 7


class TestDependencyAnalyzer:
    def test_new_dependency_detected(self):
        cs = changeset_from({"requirements.txt": ([(1, "requests==2.31.0")], [])})
        findings = run(DependencyChangeAnalyzer(), cs)
        assert any("requests" in f.title for f in findings)

    def test_unpinned_dependency_low_severity(self):
        cs = changeset_from({"requirements.txt": ([(1, "requests")], [])})
        findings = run(DependencyChangeAnalyzer(), cs)
        assert any(f.severity is Severity.LOW for f in findings if "requests" in f.title)

    def test_downgrade_detected(self):
        cs = changeset_from({"requirements.txt": ([(1, "requests==1.0.0")], [(1, "requests==2.31.0")])})
        findings = run(DependencyChangeAnalyzer(), cs)
        assert any(f.rule_id == "dep-downgrade" for f in findings)

    def test_git_url_install_flagged(self):
        cs = changeset_from(
            {
                "requirements.txt": (
                    [(1, "safe-pkg==1.0"), (2, "githubpkg @ git+https://github.com/a/b.git")],
                    [(1, "safe-pkg==1.0")],
                )
            }
        )
        findings = run(DependencyChangeAnalyzer(), cs)
        critical = [f for f in findings if f.severity is Severity.CRITICAL]
        assert critical, [f.title for f in findings]
        assert "githubpkg" in critical[0].title

    def test_typosquat_detected(self):
        cs = changeset_from({"requirements.txt": ([(1, "reqeusts==2.0.0")], [])})
        findings = run(DependencyChangeAnalyzer(), cs)
        assert any("typosquat" in f.description.lower() for f in findings)

    def test_package_json_dependency(self):
        cs = changeset_from(
            {
                "package.json": (
                    [(3, '  "dependencies": {'), (4, '    "lodash4": "^4.17.21"'), (5, "  }")],
                    [(3, '  "dependencies": {'), (4, '    "left-pad": "^1.0.0"'), (5, "  }")],
                )
            }
        )
        findings = run(DependencyChangeAnalyzer(), cs)
        titles = [f.title for f in findings]
        assert any("lodash4" in t for t in titles)
        assert not any("left-pad" in t for t in titles)  # removed, not added

    def test_package_json_version_bump_is_not_a_new_dependency(self):
        cs = changeset_from(
            {
                "package.json": (
                    [(3, '  "dependencies": {'), (4, '    "lodash": "^4.17.21"'), (5, "  }")],
                    [(3, '  "dependencies": {'), (4, '    "lodash": "^4.0.0"'), (5, "  }")],
                )
            }
        )
        findings = run(DependencyChangeAnalyzer(), cs)
        assert not any("New dependency" in f.title for f in findings)


class TestRegistry:
    def test_default_analyzers_built(self):
        analyzers = build_default_analyzers()
        assert {a.name for a in analyzers} == {"languages", "bugs", "static", "secrets", "dependencies"}

    def test_config_can_disable_analyzers(self):
        config = RepositoryConfig(enable_secret_scan=False, enable_dependency_scan=False)
        names = {a.name for a in build_default_analyzers(config)}
        assert "secrets" not in names
        assert "dependencies" not in names

    def test_analyzer_failure_is_isolated(self):
        from patchcourt.analyzers.base import Analyzer

        class Exploding(Analyzer):
            name = "exploding"

            def analyze(self, context):
                raise RuntimeError("boom")

        class Good(Analyzer):
            name = "good"

            def analyze(self, context):
                pass

        context = build_context(
            changeset_from({"a.py": ([(1, "x = 1")], [])}),
            ReviewTarget(kind=TargetKind.DIFF_FILE, diff_path="d"),
        )
        results = run_analyzers([Exploding(), Good()], context)
        assert results[0].errors and "boom" in results[0].errors[0]
        assert results[1].ok

    def test_sink_enforces_evidence(self):
        from patchcourt.analyzers.base import FindingSink
        from patchcourt.models.finding import ReviewerName

        sink = FindingSink("test", ReviewerName.DETERMINISTIC)
        import pytest

        with pytest.raises(ValueError):
            sink.add(
                prefix="x",
                title="No evidence",
                category=Category.BUG,
                severity=Severity.LOW,
                confidence=0.5,
                description="This must be rejected.",
                evidence=[],
                recommendation="n/a",
            )

    def test_sink_caps_per_file(self):
        from patchcourt.analyzers.base import FindingSink
        from patchcourt.models.finding import Evidence, EvidenceKind, ReviewerName

        sink = FindingSink("test", ReviewerName.DETERMINISTIC, max_per_file=2)
        evidence = [Evidence(kind=EvidenceKind.PATTERN_MATCH, summary="x")]
        for _ in range(5):
            sink.add(
                prefix="x",
                title="Finding",
                category=Category.BUG,
                severity=Severity.LOW,
                confidence=0.5,
                description="A finding description.",
                file_path="a.py",
                evidence=evidence,
                recommendation="n/a",
            )
        assert len(sink) == 2
        assert sink.suppressed == 3
