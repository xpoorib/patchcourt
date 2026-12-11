"""FastAPI dashboard backend — history, stats, config and review endpoints."""

from __future__ import annotations

import shutil
import sys

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from patchcourt.api.app import create_app
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.models.report import ReviewReport, Verdict, VerdictDecision
from patchcourt.storage.history import HistoryStore


@pytest.fixture
def history_path(tmp_path):
    return tmp_path / "history.db"


@pytest.fixture
def client(history_path):
    return TestClient(create_app(history_path=str(history_path)))


def seed(path, *, verdict=Verdict.REJECTED, severity=Severity.CRITICAL, repo="acme/widgets") -> ReviewReport:
    finding = Finding(
        id="sec-001",
        title="Command injection in report runner",
        category=Category.INJECTION,
        severity=severity,
        confidence=0.9,
        description="User input reaches os.system without validation.",
        file_path="app.py",
        line_start=12,
        evidence=[
            Evidence(
                kind=EvidenceKind.DIFF_LINE,
                summary="os.system call",
                detail="os.system('echo ' + user)",
                file_path="app.py",
                line_start=12,
            )
        ],
        reviewer=ReviewerName.SECURITY,
        recommendation="Use subprocess with a list of arguments.",
        verification_status=FindingStatus.VERIFIED,
    )
    report = ReviewReport(
        id=f"review{abs(hash(repo)) % 10000:04d}",
        repository=repo,
        target_description="commit HEAD",
        verdict=VerdictDecision(verdict=verdict, rationale="Confirmed injection"),
        findings=[finding],
        summary=f"{verdict.value} · 1 finding",
    )
    with HistoryStore(path) as store:
        store.save(report)
    return report


class TestHealth:
    def test_health(self, client):
        response = client.get("/api/health")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert body["ai_enabled"] is False
        assert "version" in body


class TestReviews:
    def test_empty_history(self, client):
        assert client.get("/api/reviews").json() == []

    def test_list_after_save(self, client, history_path):
        report = seed(history_path)
        reviews = client.get("/api/reviews").json()
        assert len(reviews) == 1
        assert reviews[0]["id"] == report.id
        assert reviews[0]["verdict"] == "REJECTED"

    def test_get_detail_includes_findings(self, client, history_path):
        report = seed(history_path)
        detail = client.get(f"/api/reviews/{report.id}").json()
        assert detail["payload"]["findings"][0]["category"] == "injection"
        assert detail["payload"]["verdict"]["value"] == "REJECTED"

    def test_missing_review_404(self, client):
        assert client.get("/api/reviews/doesnotexist").status_code == 404

    def test_delete(self, client, history_path):
        report = seed(history_path)
        assert client.delete(f"/api/reviews/{report.id}").json() == {"deleted": True}
        assert client.get(f"/api/reviews/{report.id}").status_code == 404

    def test_repository_filter(self, client, history_path):
        seed(history_path, repo="acme/one")
        seed(history_path, repo="acme/two")
        one = client.get("/api/reviews", params={"repository": "acme/one"}).json()
        assert {r["repository"] for r in one} == {"acme/one"}

    def test_limit_validation(self, client):
        assert client.get("/api/reviews", params={"limit": 0}).status_code == 422


class TestStats:
    def test_stats_shape(self, client, history_path):
        seed(history_path)
        stats = client.get("/api/stats").json()
        assert stats["reviews"] == 1
        assert stats["findings"] == 1
        assert stats["confirmed"] == 1
        assert stats["by_verdict"]["REJECTED"] == 1
        assert stats["by_severity"]["CRITICAL"] == 1
        assert len(stats["trend"]) == 1


class TestMetadata:
    def test_agents(self, client):
        agents = client.get("/api/agents").json()
        assert {a["role"] for a in agents} == {
            "prosecutor",
            "defender",
            "security",
            "test_engineer",
            "judge",
        }
        judge = next(a for a in agents if a["role"] == "judge")
        assert judge["files_findings"] is False

    def test_config_endpoint(self, client, tmp_path):
        response = client.get("/api/config", params={"path": str(tmp_path)})
        assert response.status_code == 200
        assert "verdict" in response.json()["config"]

    def test_analyzers(self, client):
        body = client.get("/api/analyzers").json()
        names = {a["name"] for a in body["analyzers"]}
        assert {"bugs", "secrets", "static", "dependencies"} <= names
        assert set(body["external"]) == {"ruff", "bandit", "semgrep"}


class TestRunReview:
    @pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
    def test_run_review_persists(self, client, history_path, repo):
        repo.write("math.py", "def add(a, b):\n    return a + b\n")
        repo.write("tests/test_math.py", "from math import add\n\ndef test_add():\n    assert add(1, 2) == 3\n")
        repo.commit("clean")
        response = client.post("/api/reviews", json={"path": str(repo.path), "commit": "HEAD"})
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["verdict"] in {"APPROVED", "APPROVED_WITH_WARNINGS"}
        assert client.get(f"/api/reviews/{body['id']}").status_code == 200

    def test_nonexistent_path(self, client):
        response = client.post("/api/reviews", json={"path": "/nonexistent/path"})
        assert response.status_code == 400

    def test_ai_flag_cannot_enable_ai_when_server_disabled(self, client, repo):
        repo.write("x.py", "x = 1\n")
        repo.commit("add")
        response = client.post("/api/reviews", json={"path": str(repo.path), "commit": "HEAD", "use_ai": True})
        assert response.status_code == 201
        assert response.json()["ai_enabled"] is False


class TestDashboard:
    def test_index_html_served(self, client):
        response = client.get("/")
        assert response.status_code == 200
        assert "PatchCourt" in response.text
        assert "/api/reviews" in response.text or "api('/reviews" in response.text

    def test_openapi_available(self, client):
        assert client.get("/api/openapi.json").status_code == 200


class TestHistoryStore:
    def test_stats_aggregation(self, history_path):
        seed(history_path, repo="a/b", verdict=Verdict.APPROVED)
        seed(history_path, repo="a/c", verdict=Verdict.REJECTED)
        with HistoryStore(history_path) as store:
            stats = store.stats()
        assert stats["reviews"] == 2
        assert set(stats["by_verdict"]) == {"APPROVED", "REJECTED"}

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Windows has no POSIX mode bits; ACLs are not observable via st_mode",
    )
    def test_database_permissions_are_restrictive(self, history_path):
        seed(history_path)
        mode = history_path.stat().st_mode & 0o777
        assert mode & 0o077 == 0, f"history db is too permissive: {oct(mode)}"

    def test_sql_injection_through_repository_filter(self, history_path):
        seed(history_path, repo="a/b")
        with HistoryStore(history_path) as store:
            assert store.list_reviews(repository="a/b' OR '1'='1") == []
            assert len(store.list_reviews(repository="a/b")) == 1


class TestStatsWithRepositoryFilter:
    """The filtered stats path must behave identically to the unfiltered one."""

    def test_filtered_stats_scope_to_one_repository(self, history_path):
        seed(history_path, repo="acme/one", verdict=Verdict.REJECTED)
        seed(history_path, repo="acme/two", verdict=Verdict.APPROVED)
        with HistoryStore(history_path) as store:
            everything = store.stats()
            one = store.stats(repository="acme/one")
            none = store.stats(repository="acme/missing")

        assert everything["reviews"] == 2
        assert one["reviews"] == 1
        assert set(one["by_verdict"]) == {"REJECTED"}
        assert none["reviews"] == 0
        assert none["by_verdict"] == {}

    def test_injection_string_returns_empty_not_error(self, history_path):
        seed(history_path, repo="acme/one")
        payload = "' OR 1=1; DROP TABLE reviews; --"
        with HistoryStore(history_path) as store:
            assert store.stats(repository=payload)["reviews"] == 0
            # Table must still be intact.
            assert store.stats()["reviews"] == 1
