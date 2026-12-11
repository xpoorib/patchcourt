"""End-to-end pipeline tests against synthetic repositories.

These assert the product's central promise: a clear verdict, evidence for
every finding, refuted allegations kept on the record, and no AI required.
"""

from __future__ import annotations

import pytest

from patchcourt.core.pipeline import ReviewPipeline
from patchcourt.models.agents import AgentRole, ReviewConfig
from patchcourt.models.config import RepositoryConfig
from patchcourt.models.finding import Category, Severity
from patchcourt.models.report import Verdict
from patchcourt.models.target import TargetKind

SECRET = "AKIAIOSFODNN7EXAMPLE"

CLEAN_APP = """\
def add(a: int, b: int) -> int:
    return a + b
"""

BAD_APP = f"""\
import os
import subprocess

API_KEY = "{SECRET}"


def run(cmd):
    return subprocess.run(cmd, shell=True)


def fetch(url):
    return os.system("curl " + url)


def divide(a, b):
    try:
        return a / b
    except Exception:
        pass


def check(x):
    if x == None:
        return False
    return x == x
"""


@pytest.fixture
def config(tmp_path):
    return RepositoryConfig()


def run_review(repo, *, config=None, commit="HEAD", review_config=None):
    pipeline = ReviewPipeline(
        config=config or RepositoryConfig(),
        review_config=review_config or ReviewConfig(use_ai=False),
    )
    target, changeset, root = pipeline.resolve_target(path=str(repo.path), commit=commit)
    return pipeline.run(target, changeset, repository=root)


class TestCleanChange:
    def test_approved_with_exit_metrics(self, repo):
        repo.write("calc.py", CLEAN_APP)
        repo.write("tests/test_calc.py", "from calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n")
        repo.commit("feat: add calculator with tests")
        run = run_review(repo)
        logger_verdict = run.report.verdict
        assert logger_verdict.verdict is Verdict.APPROVED, [f"{f.severity} {f.title}" for f in run.report.findings]
        assert run.report.findings == []
        assert run.report.stats.findings_total == 0

    def test_docs_only_change(self, repo):
        repo.write("README.md", "# demo\n\nMore docs.\n")
        repo.commit("docs: expand readme")
        run = run_review(repo)
        assert run.report.verdict.verdict in (Verdict.APPROVED, Verdict.APPROVED_WITH_WARNINGS)
        assert all(f.severity is Severity.INFO for f in run.report.findings)


class TestBadChange:
    @pytest.fixture
    def bad_run(self, repo):
        repo.write("app.py", BAD_APP)
        repo.commit("add helpers")
        return run_review(repo)

    def test_verdict_blocks(self, bad_run):
        assert bad_run.report.verdict.verdict in (Verdict.REJECTED, Verdict.CHANGES_REQUESTED)

    def test_secret_detected_and_masked(self, bad_run):
        blob = bad_run.report.model_dump_json()
        assert SECRET not in blob, "secret value leaked into the report"
        secret_findings = [f for f in bad_run.report.findings if f.category is Category.SECRET_EXPOSURE]
        assert secret_findings

    def test_command_injection_flagged(self, bad_run):
        titles = " ".join(f.title for f in bad_run.report.findings)
        assert "shell=True" in titles or "os.system" in titles

    def test_every_active_finding_has_evidence(self, bad_run):
        for finding in bad_run.report.findings:
            assert finding.evidence, finding.id
            assert any(ev.kind.value != "model_reasoning" for ev in finding.evidence), finding.id

    def test_every_finding_cites_a_real_location(self, bad_run):
        changeset = bad_run.changeset
        for finding in bad_run.report.findings:
            if finding.file_path:
                assert changeset.find(finding.file_path) is not None, finding.location
                if finding.line_start:
                    assert finding.line_start >= 1

    def test_agents_participated(self, bad_run):
        roles = {agent.agent for agent in bad_run.report.agents}
        assert {"prosecutor", "defender", "security", "test_engineer", "judge"} <= roles
        assert all(agent.statement for agent in bad_run.report.agents)

    def test_rule_trace_present(self, bad_run):
        assert bad_run.report.verdict.rule_trace
        assert any("docket" in line for line in bad_run.report.verdict.rule_trace)

    def test_stats_are_consistent(self, bad_run):
        stats = bad_run.report.stats
        assert stats.findings_total == len(bad_run.report.findings)
        assert stats.diffs.files_changed >= 1
        assert sum(stats.by_severity.values()) == stats.findings_total


class TestTestGapDetection:
    def test_source_change_without_tests(self, repo):
        repo.write("module.py", "def f():\n    return 2\n")
        repo.commit("feat: add module")
        run = run_review(repo)
        gaps = [f for f in run.report.findings if f.category is Category.TEST_GAP]
        assert gaps, [f.title for f in run.report.findings]

    def test_source_change_with_importing_test_is_not_a_gap(self, repo):
        repo.write("module.py", "def f():\n    return 2\n")
        repo.write("tests/test_module.py", "from module import f\n\ndef test_f():\n    assert f() == 2\n")
        repo.commit("feat: add module with test")
        run = run_review(repo)
        gaps = [f for f in run.report.findings if f.rule_id == "test-missing"]
        assert not gaps


class TestRefutation:
    def test_invented_location_is_refuted_and_recorded(self, repo, monkeypatch):
        """A reviewer citing a phantom file must not reach the verdict."""
        from patchcourt.agents import prosecutor

        class Hallucinating(prosecutor.ProsecutorAgent):
            def investigate(self, context):
                opinion = super().investigate(context)
                from patchcourt.models.finding import Evidence, EvidenceKind, Finding

                opinion.findings.append(
                    Finding(
                        id="pros-halluc-001",
                        title="Nonexistent defect in ghost module",
                        category=Category.BUG,
                        severity=Severity.CRITICAL,
                        confidence=0.99,
                        description="This defect does not actually exist anywhere.",
                        file_path="ghost_module.py",
                        line_start=1,
                        evidence=[
                            Evidence(
                                kind=EvidenceKind.MODEL_REASONING,
                                summary="the AI believes it",
                            )
                        ],
                        reviewer=self.reviewer_name,
                        recommendation="...",
                        source="model",
                    )
                )
                return opinion

        from patchcourt.agents import registry

        monkeypatch.setitem(registry.AGENT_CLASSES, AgentRole.PROSECUTOR, Hallucinating)
        repo.write("real.py", "x = 1\n")
        repo.commit("add real")
        run = run_review(repo, commit="HEAD")
        ids_mentioned = {f.id for f in run.report.findings}
        refuted_ids = {f.id for f in run.report.refuted_findings}
        assert "pros-halluc-001" in refuted_ids
        assert "pros-halluc-001" not in ids_mentioned


class TestTargets:
    def test_working_tree(self, repo):
        repo.write("new.py", "def f():\n    return 1\n")
        pipeline = ReviewPipeline(review_config=ReviewConfig(use_ai=False))
        target, changeset, root = pipeline.resolve_target(path=str(repo.path))
        assert target.kind in (TargetKind.WORKING_TREE, TargetKind.RANGE)
        run = pipeline.run(target, changeset, repository=root)
        assert run.report.files

    def test_diff_file(self, repo, tmp_path):
        diff_file = tmp_path / "change.diff"
        diff_file.write_text(
            "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a = 1\n+import os\n",
            encoding="utf-8",
        )
        pipeline = ReviewPipeline(review_config=ReviewConfig(use_ai=False))
        target, changeset, _root = pipeline.resolve_target(diff_file=str(diff_file))
        assert target.kind is TargetKind.DIFF_FILE
        result = pipeline.run(target, changeset, repository=None)
        assert result.report.files == ["x.py"]

    def test_range(self, repo):
        repo.branch("feature")
        repo.write("app.py", "x = eval('1+1')\n")
        repo.commit("risky")
        pipeline = ReviewPipeline(review_config=ReviewConfig(use_ai=False))
        target, changeset, root = pipeline.resolve_target(path=str(repo.path), base="main", head="feature")
        assert target.kind is TargetKind.RANGE
        run = pipeline.run(target, changeset, repository=root)
        assert any(f.category is Category.SECURITY for f in run.report.findings)

    def test_empty_change(self, empty_repo):
        pipeline = ReviewPipeline(review_config=ReviewConfig(use_ai=False))
        target, changeset, root = pipeline.resolve_target(path=str(empty_repo.path))
        run = pipeline.run(target, changeset, repository=root)
        assert run.report.status.value == "completed"
        assert run.report.warnings


class TestAgentSelection:
    def test_disabling_agents(self, repo):
        repo.write("app.py", BAD_APP)
        repo.commit("bad")
        run = run_review(
            repo,
            review_config=ReviewConfig(use_ai=False, agents=[AgentRole.SECURITY, AgentRole.JUDGE]),
        )
        roles = {a.agent for a in run.report.agents}
        assert "prosecutor" not in roles
        assert "jege" not in roles
        assert "judge" in roles  # the Judge is always present

    def test_ai_disabled_by_default(self, repo):
        repo.write("app.py", CLEAN_APP)
        repo.commit("clean")
        run = run_review(repo)
        assert not run.report.ai_enabled
        assert run.report.ai_provider is None


class TestReporting:
    def test_markdown_renders(self, repo):
        from patchcourt.reports.markdown import render_markdown

        repo.write("app.py", BAD_APP)
        repo.commit("bad")
        run = run_review(repo)
        markdown = render_markdown(run.report)
        assert "# 🏛️ PatchCourt Review" in markdown
        assert run.report.verdict.verdict.value in markdown
        assert SECRET not in markdown

    def test_json_roundtrip(self, repo):
        import json

        from patchcourt.reports.json_report import render_json, report_to_dict

        repo.write("app.py", BAD_APP)
        repo.commit("bad")
        run = run_review(repo)
        payload = json.loads(render_json(run.report))
        assert payload["schema_version"] == "1.0"
        assert payload["verdict"]["value"] == run.report.verdict.verdict.value
        assert len(payload["findings"]) == len(run.report.findings)
        assert SECRET not in json.dumps(payload)
        assert report_to_dict(run.report)["tool"]["name"] == "patchcourt"


class TestDeterminism:
    def test_same_input_same_verdict(self, repo):
        repo.write("app.py", BAD_APP)
        repo.commit("bad")
        first = run_review(repo).report
        second = run_review(repo).report
        assert first.verdict.verdict == second.verdict.verdict
        assert {(f.rule_id, f.file_path, f.line_start) for f in first.findings} == {
            (f.rule_id, f.file_path, f.line_start) for f in second.findings
        }
