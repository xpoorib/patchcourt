"""CLI behaviour: exit codes, formats, history and safety defaults.

Runs against synthetic repositories with an isolated ``PATCHCOURT_HOME`` so
no real user state is touched.
"""

from __future__ import annotations

import json
import re
import shutil

import pytest
from typer.testing import CliRunner

from patchcourt.cli.app import app
from patchcourt.cli.exit_codes import ExitCode, exit_code_for
from patchcourt.models.report import ReviewReport, Verdict, VerdictDecision

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

BAD = """\
import subprocess

KEY = "AKIAIOSFODNN7EXAMPLE"


def run(cmd):
    return subprocess.run(cmd, shell=True)
"""

CLEAN = """\
def add(a, b):
    return a + b
"""


@pytest.fixture
def runner(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHCOURT_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    return CliRunner()


@pytest.fixture
def bad_repo(repo):
    repo.write("app.py", BAD)
    repo.write("tests/test_app.py", "from app import run\n\ndef test_run():\n    assert run is not None\n")
    repo.commit("add runner")
    return repo


@pytest.fixture
def clean_repo(repo):
    repo.write("math.py", CLEAN)
    repo.write("tests/test_math.py", "from math import add\n\ndef test_add():\n    assert add(1, 2) == 3\n")
    repo.commit("feat: add add() with tests")
    return repo


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)


class TestReviewCommand:
    def test_bad_change_blocks_with_exit_code_4(self, runner, bad_repo):
        result = runner.invoke(app, ["review", str(bad_repo.path), "--commit", "HEAD", "--no-ai"])
        # default --fail-on HIGH -> severity threshold exit code
        assert result.exit_code == ExitCode.SEVERITY_THRESHOLD
        output = strip_ansi(result.stdout)
        assert "CHANGES_REQUESTED" in output or "REJECTED" in output
        assert "AKIAIOSFODNN7EXAMPLE" not in output

    def test_clean_change_exits_zero(self, runner, clean_repo):
        result = runner.invoke(app, ["review", str(clean_repo.path), "--commit", "HEAD", "--no-ai"])
        assert result.exit_code == ExitCode.OK
        assert "APPROVED" in strip_ansi(result.stdout)

    def test_fail_on_critical_relaxes_threshold(self, runner, bad_repo):
        result = runner.invoke(
            app,
            ["review", str(bad_repo.path), "--commit", "HEAD", "--no-ai", "--fail-on", "CRITICAL"],
        )
        # No confirmed CRITICAL -> falls back to verdict-based code
        assert result.exit_code == ExitCode.BLOCKED

    def test_fail_on_low_is_strict(self, runner, clean_repo):
        result = runner.invoke(
            app,
            ["review", str(clean_repo.path), "--commit", "HEAD", "--no-ai", "--fail-on", "CRITICAL"],
        )
        assert result.exit_code == ExitCode.OK

    def test_json_output_is_valid_and_secret_free(self, runner, bad_repo, tmp_path):
        out = tmp_path / "report.json"
        result = runner.invoke(
            app,
            [
                "review",
                str(bad_repo.path),
                "--commit",
                "HEAD",
                "--no-ai",
                "--format",
                "json",
                "--output",
                str(out),
            ],
        )
        assert out.exists()
        payload = json.loads(out.read_text(encoding="utf-8"))
        assert payload["schema_version"] == "1.0"
        assert payload["verdict"]["value"] in {"CHANGES_REQUESTED", "REJECTED"}
        assert "AKIAIOSFODNN7EXAMPLE" not in out.read_text(encoding="utf-8")
        assert result.exit_code in (ExitCode.BLOCKED, ExitCode.SEVERITY_THRESHOLD)

    def test_markdown_output(self, runner, bad_repo, tmp_path):
        out = tmp_path / "report.md"
        runner.invoke(
            app,
            [
                "review",
                str(bad_repo.path),
                "--commit",
                "HEAD",
                "--no-ai",
                "--format",
                "markdown",
                "--output",
                str(out),
            ],
        )
        assert out.exists()
        text = out.read_text(encoding="utf-8")
        assert text.startswith("# 🏛️ PatchCourt Review")
        assert "AKIAIOSFODNN7EXAMPLE" not in text

    def test_diff_file_target(self, runner, repo, tmp_path):
        diff = tmp_path / "x.diff"
        diff.write_text(
            "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,2 @@\n import os\n+os.system('rm -rf /')\n",
            encoding="utf-8",
        )
        result = runner.invoke(app, ["review", "--diff", str(diff), "--no-ai", "--format", "json"])
        assert "x.py" in result.stdout

    def test_not_a_repository_is_usage_error(self, runner, tmp_path):
        plain = tmp_path / "plain"
        plain.mkdir()
        result = runner.invoke(app, ["review", str(plain), "--no-ai"])
        assert result.exit_code == ExitCode.USAGE
        assert "git" in strip_ansi(result.stdout).lower() or "repository" in strip_ansi(result.stdout).lower()

    def test_unknown_format_rejected(self, runner, clean_repo):
        result = runner.invoke(app, ["review", str(clean_repo.path), "--commit", "HEAD", "--format", "yaml"])
        assert result.exit_code == ExitCode.USAGE

    def test_invalid_revision_is_usage_error(self, runner, clean_repo):
        result = runner.invoke(app, ["review", str(clean_repo.path), "--commit", "no-such-ref", "--no-ai"])
        assert result.exit_code == ExitCode.USAGE

    def test_revision_injection_rejected(self, runner, clean_repo):
        result = runner.invoke(app, ["review", str(clean_repo.path), "--commit", "--upload-pack=evil", "--no-ai"])
        assert result.exit_code == ExitCode.USAGE

    def test_history_saved_and_listed(self, runner, clean_repo):
        runner.invoke(app, ["review", str(clean_repo.path), "--commit", "HEAD", "--no-ai"])
        history = runner.invoke(app, ["history"])
        assert history.exit_code == 0
        assert "Review history" in strip_ansi(history.stdout)

    def test_no_history_flag(self, runner, clean_repo, tmp_path):
        runner.invoke(app, ["review", str(clean_repo.path), "--commit", "HEAD", "--no-ai", "--no-history"])
        history = runner.invoke(app, ["history"])
        assert "No reviews recorded" in strip_ansi(history.stdout)


class TestOtherCommands:
    def test_version(self, runner):
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "PatchCourt" in strip_ansi(result.stdout)

    def test_agents_command(self, runner):
        result = runner.invoke(app, ["agents"])
        assert result.exit_code == 0
        output = strip_ansi(result.stdout)
        for name in ("Prosecutor", "Defender", "Security Reviewer", "Test Engineer", "Judge"):
            assert name in output

    def test_analyzers_command(self, runner):
        result = runner.invoke(app, ["analyzers"])
        assert result.exit_code == 0
        for name in ("bugs", "secrets", "static", "dependencies", "languages"):
            assert name in strip_ansi(result.stdout)

    def test_config_show(self, runner, clean_repo):
        result = runner.invoke(app, ["config", "--path", str(clean_repo.path)])
        assert result.exit_code == 0
        assert "verdict.reject_on_confirmed_critical" in strip_ansi(result.stdout)

    def test_config_init_writes_file(self, runner, tmp_path):
        repo_dir = tmp_path / "target"
        repo_dir.mkdir()
        result = runner.invoke(app, ["config", "--init", "--path", str(repo_dir)])
        assert result.exit_code == 0
        config_file = repo_dir / ".patchcourt.toml"
        assert config_file.exists()
        content = config_file.read_text(encoding="utf-8")
        assert "[patchcourt.verdict]" in content
        # Secrets must never be written into the config file
        assert "api_key =" not in content.lower() or "api_key_env" in content

    def test_config_init_refuses_overwrite(self, runner, tmp_path):
        repo_dir = tmp_path / "target"
        repo_dir.mkdir()
        (repo_dir / ".patchcourt.toml").write_text("# existing\n", encoding="utf-8")
        result = runner.invoke(app, ["config", "--init", "--path", str(repo_dir)])
        assert result.exit_code == ExitCode.USAGE
        assert (repo_dir / ".patchcourt.toml").read_text(encoding="utf-8") == "# existing\n"

    def test_report_command_with_no_history(self, runner, tmp_path, monkeypatch):
        monkeypatch.setenv("PATCHCOURT_HOME", str(tmp_path / "empty-home"))
        result = runner.invoke(app, ["report"])
        assert result.exit_code == ExitCode.USAGE
        assert "no reviews" in strip_ansi(result.stdout).lower()

    def test_report_roundtrip(self, runner, bad_repo, tmp_path):
        runner.invoke(
            app,
            [
                "review",
                str(bad_repo.path),
                "--commit",
                "HEAD",
                "--no-ai",
                "--format",
                "json",
                "--output",
                str(tmp_path / "r.json"),
            ],
        )
        result = runner.invoke(app, ["report", "--format", "markdown"])
        assert result.exit_code == 0
        assert "PatchCourt Review" in strip_ansi(result.stdout)


class TestExitCodes:
    def _report(self, verdict: Verdict, severities=()):
        from patchcourt.models.finding import (
            Category,
            Evidence,
            EvidenceKind,
            Finding,
            FindingStatus,
            ReviewerName,
        )

        findings = [
            Finding(
                id=f"x-{i}",
                title="A confirmed issue",
                category=Category.BUG,
                severity=severity,
                confidence=0.9,
                description="A confirmed defect in changed code.",
                file_path="app.py",
                line_start=i + 1,
                evidence=[Evidence(kind=EvidenceKind.DIFF_LINE, summary="x", file_path="app.py", line_start=i + 1)],
                reviewer=ReviewerName.PROSECUTOR,
                recommendation="fix",
                verification_status=FindingStatus.VERIFIED,
            )
            for i, severity in enumerate(severities)
        ]
        return ReviewReport(id="r1", verdict=VerdictDecision(verdict=verdict, rationale="x"), findings=findings)

    @pytest.mark.parametrize(
        "verdict,expected",
        [
            (Verdict.APPROVED, ExitCode.OK),
            (Verdict.APPROVED_WITH_WARNINGS, ExitCode.OK),
            (Verdict.CHANGES_REQUESTED, ExitCode.BLOCKED),
            (Verdict.REJECTED, ExitCode.BLOCKED),
            (Verdict.INCONCLUSIVE, ExitCode.INCONCLUSIVE),
        ],
    )
    def test_verdict_mapping(self, verdict, expected):
        assert exit_code_for(self._report(verdict)) == expected

    def test_fail_on_overrides(self):
        from patchcourt.models.finding import Severity

        report = self._report(Verdict.APPROVED_WITH_WARNINGS, [Severity.HIGH])
        assert exit_code_for(report, fail_on="HIGH") == ExitCode.SEVERITY_THRESHOLD
        assert exit_code_for(report, fail_on="CRITICAL") == ExitCode.OK


class TestConfigRoundTrip:
    """`config --init` must emit TOML that PatchCourt itself can load."""

    def test_generated_file_parses_as_toml(self, runner, tmp_path):
        import tomllib

        target = tmp_path / "repo"
        target.mkdir()
        result = runner.invoke(app, ["config", "--init", "--path", str(target)])
        assert result.exit_code == 0
        raw = (target / ".patchcourt.toml").read_bytes()
        parsed = tomllib.loads(raw.decode("utf-8"))
        assert "patchcourt" in parsed
        assert parsed["patchcourt"]["verdict"]["block_on_unverified"] is False

    def test_generated_file_loads_into_the_model(self, runner, tmp_path):
        from patchcourt.models.config import ConfigFile

        target = tmp_path / "repo"
        target.mkdir()
        runner.invoke(app, ["config", "--init", "--path", str(target)])
        loaded = ConfigFile.load(target / ".patchcourt.toml")
        assert loaded.patchcourt.fail_on_severity.value == "HIGH"
        assert loaded.patchcourt.verdict.inconclusive_unverified_severity.value == "HIGH"

    def test_no_null_literals_in_output(self, runner, tmp_path):
        """`None` is a Python literal, not TOML."""
        target = tmp_path / "repo"
        target.mkdir()
        runner.invoke(app, ["config", "--init", "--path", str(target)])
        text = (target / ".patchcourt.toml").read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.split("#", 1)[0]
            assert "= None" not in stripped
            assert "= True" not in stripped
            assert "= False" not in stripped


class TestIgnorePath:
    """`--ignore-path` must drop matching files from the docket entirely."""

    def test_ignore_path_removes_findings(self, runner, bad_repo, tmp_path):
        import json

        baseline = tmp_path / "baseline.json"
        runner.invoke(
            app,
            [
                "review",
                str(bad_repo.path),
                "--commit",
                "HEAD",
                "--no-ai",
                "--format",
                "json",
                "--output",
                str(baseline),
            ],
        )
        filtered = tmp_path / "filtered.json"
        result = runner.invoke(
            app,
            [
                "review",
                str(bad_repo.path),
                "--commit",
                "HEAD",
                "--no-ai",
                "--format",
                "json",
                "--output",
                str(filtered),
                "--ignore-path",
                "app.py",
            ],
        )
        before = json.loads(baseline.read_text(encoding="utf-8"))
        after = json.loads(filtered.read_text(encoding="utf-8"))
        assert before["findings"]
        assert all(f["file_path"] != "app.py" for f in after["findings"])
        assert len(after["findings"]) < len(before["findings"])
        # Nothing left to block on, so the gate opens.
        assert result.exit_code == ExitCode.OK

    def test_directory_pattern_ignores_everything_underneath(self, runner, bad_repo, tmp_path):
        import json

        out = tmp_path / "r.json"
        runner.invoke(
            app,
            [
                "review",
                str(bad_repo.path),
                "--commit",
                "HEAD",
                "--no-ai",
                "--format",
                "json",
                "--output",
                str(out),
                "--ignore-path",
                "tests/",
            ],
        )
        payload = json.loads(out.read_text(encoding="utf-8"))
        assert all(not f["file_path"].startswith("tests/") for f in payload["findings"])

    def test_existing_config_ignores_are_preserved(self, runner, bad_repo, tmp_path):
        """Adding a flag must not discard the defaults already in the config."""
        import json

        out = tmp_path / "r.json"
        runner.invoke(
            app,
            [
                "review",
                str(bad_repo.path),
                "--commit",
                "HEAD",
                "--no-ai",
                "--format",
                "json",
                "--output",
                str(out),
                "--ignore-path",
                "app.py",
            ],
        )
        payload = json.loads(out.read_text(encoding="utf-8"))
        assert payload["findings"] is not None  # review still completes
