"""SQLite-backed review history.

Stores the *served* state of each review: verdict, counts, and the full JSON
payload.  The database lives outside the repository (``~/.local/share/patchcourt``
or ``$PATCHCOURT_HOME``) and is created with restrictive permissions, since
reports can contain sensitive contextual information (never secrets — those
are redacted before serialisation).

All SQL uses bound parameters.
"""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from patchcourt.models.report import ReviewReport
from patchcourt.reports.json_report import report_to_dict

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reviews (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    repository TEXT NOT NULL,
    target TEXT NOT NULL,
    verdict TEXT NOT NULL,
    status TEXT NOT NULL,
    findings_total INTEGER NOT NULL DEFAULT 0,
    findings_confirmed INTEGER NOT NULL DEFAULT 0,
    files_changed INTEGER NOT NULL DEFAULT 0,
    ai_enabled INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reviews_created ON reviews(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reviews_repository ON reviews(repository, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reviews_verdict ON reviews(verdict);
"""


def default_db_path() -> Path:
    """Resolve the history database path from the environment."""
    home = os.environ.get("PATCHCOURT_HOME")
    base = Path(home) if home else Path.home() / ".local" / "share" / "patchcourt"
    return base / "history.db"


@dataclass
class ReviewRecord:
    id: str
    created_at: str
    repository: str
    target: str
    verdict: str
    status: str
    findings_total: int
    findings_confirmed: int
    files_changed: int
    ai_enabled: bool
    duration_ms: int

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> ReviewRecord:
        return cls(
            id=row["id"],
            created_at=row["created_at"],
            repository=row["repository"],
            target=row["target"],
            verdict=row["verdict"],
            status=row["status"],
            findings_total=row["findings_total"],
            findings_confirmed=row["findings_confirmed"],
            files_changed=row["files_changed"],
            ai_enabled=bool(row["ai_enabled"]),
            duration_ms=row["duration_ms"],
        )


class HistoryStore:
    """Small, dependency-free persistence layer."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------------
    def save(self, report: ReviewReport) -> None:
        payload = json.dumps(report_to_dict(report), ensure_ascii=False)
        self._conn.execute(
            """
            INSERT OR REPLACE INTO reviews
            (id, created_at, repository, target, verdict, status, findings_total,
             findings_confirmed, files_changed, ai_enabled, duration_ms, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.id,
                report.created_at.isoformat(),
                report.repository,
                report.target_description,
                report.verdict.verdict.value,
                report.status.value,
                report.stats.findings_total,
                report.stats.findings_verified,
                report.stats.diffs.files_changed,
                1 if report.ai_enabled else 0,
                report.stats.duration_ms,
                payload,
            ),
        )
        self._conn.commit()

    def list_reviews(self, *, limit: int = 20, repository: str | None = None) -> list[ReviewRecord]:
        if repository:
            rows = self._conn.execute(
                "SELECT * FROM reviews WHERE repository = ? ORDER BY created_at DESC LIMIT ?",
                (repository, limit),
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM reviews ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [ReviewRecord.from_row(row) for row in rows]

    def get(self, review_id: str) -> dict | None:
        row = self._conn.execute("SELECT payload FROM reviews WHERE id = ?", (review_id,)).fetchone()
        return json.loads(row["payload"]) if row else None

    def delete(self, review_id: str) -> bool:
        cursor = self._conn.execute("DELETE FROM reviews WHERE id = ?", (review_id,))
        self._conn.commit()
        return cursor.rowcount > 0

    def stats(self, *, repository: str | None = None) -> dict[str, object]:
        # Two fully-literal statements rather than an interpolated WHERE clause:
        # the repository filter is always a bound parameter, never SQL text.
        if repository:
            totals = self._conn.execute(
                "SELECT COUNT(*) AS reviews, "
                "SUM(findings_total) AS findings, "
                "SUM(findings_confirmed) AS confirmed, "
                "AVG(duration_ms) AS avg_duration "
                "FROM reviews WHERE repository = ?",
                (repository,),
            ).fetchone()
            by_verdict = self._conn.execute(
                "SELECT verdict, COUNT(*) AS n FROM reviews WHERE repository = ? GROUP BY verdict",
                (repository,),
            ).fetchall()
        else:
            totals = self._conn.execute(
                "SELECT COUNT(*) AS reviews, "
                "SUM(findings_total) AS findings, "
                "SUM(findings_confirmed) AS confirmed, "
                "AVG(duration_ms) AS avg_duration "
                "FROM reviews"
            ).fetchone()
            by_verdict = self._conn.execute("SELECT verdict, COUNT(*) AS n FROM reviews GROUP BY verdict").fetchall()
        return {
            "reviews": totals["reviews"] or 0,
            "findings": totals["findings"] or 0,
            "confirmed": totals["confirmed"] or 0,
            "avg_duration_ms": round(totals["avg_duration"] or 0, 1),
            "by_verdict": {row["verdict"]: row["n"] for row in by_verdict},
        }

    def recent_verdicts(self, *, days: int = 30) -> list[tuple[str, str]]:
        rows = self._conn.execute(
            "SELECT created_at, verdict FROM reviews ORDER BY created_at DESC LIMIT 200"
        ).fetchall()
        cutoff = datetime.now(UTC).timestamp() - days * 86400
        out: list[tuple[str, str]] = []
        for row in rows:
            try:
                ts = datetime.fromisoformat(row["created_at"]).timestamp()
            except ValueError:
                continue
            if ts >= cutoff:
                out.append((row["created_at"], row["verdict"]))
        return out

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> HistoryStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
