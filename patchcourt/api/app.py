"""FastAPI application factory for the PatchCourt dashboard."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from patchcourt import __version__
from patchcourt.api.schemas import (
    AgentInfo,
    ConfigResponse,
    HealthResponse,
    ReviewDetail,
    ReviewRequest,
    ReviewSummary,
    StatsResponse,
)
from patchcourt.models.config import ConfigError, load_config
from patchcourt.models.finding import SEVERITY_ORDER
from patchcourt.storage.history import HistoryStore, default_db_path
from patchcourt.utils.logging import get_logger
from patchcourt.utils.redaction import redact

log = get_logger("api")

STATIC_DIR = Path(__file__).parent / "static"


def create_app(*, history_path: str | None = None, ai_enabled: bool = False) -> FastAPI:
    """Build the app. ``history_path`` is injectable for tests."""
    app = FastAPI(
        title="PatchCourt API",
        version=__version__,
        description=(
            "Read-only view over PatchCourt review history. The dashboard is optional: "
            "the CLI works independently of this API."
        ),
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:8000", "http://127.0.0.1:8000"],
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    def store() -> HistoryStore:
        return HistoryStore(history_path)

    router = APIRouter(prefix="/api")

    @router.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            version=__version__,
            ai_enabled=ai_enabled,
            history_db=str(history_path or default_db_path()),
        )

    @router.get("/reviews", response_model=list[ReviewSummary])
    def list_reviews(
        limit: int = Query(default=25, ge=1, le=200),
        repository: str | None = Query(default=None, max_length=200),
    ) -> list[ReviewSummary]:
        with store() as history:
            records = history.list_reviews(limit=limit, repository=repository)
        return [ReviewSummary(**record.__dict__) for record in records]

    @router.get("/reviews/{review_id}", response_model=ReviewDetail)
    def get_review(review_id: str) -> ReviewDetail:
        with store() as history:
            payload = history.get(review_id)
            if payload is None:
                raise HTTPException(status_code=404, detail="review not found")
            matches = [r for r in history.list_reviews(limit=500) if r.id == review_id]
        if not matches:
            raise HTTPException(status_code=404, detail="review not found")
        record = matches[0]
        return ReviewDetail(payload=payload, **record.__dict__)

    @router.delete("/reviews/{review_id}")
    def delete_review(review_id: str) -> dict[str, bool]:
        with store() as history:
            deleted = history.delete(review_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="review not found")
        return {"deleted": True}

    @router.get("/stats", response_model=StatsResponse)
    def stats(repository: str | None = Query(default=None, max_length=200)) -> StatsResponse:
        with store() as history:
            aggregate = history.stats(repository=repository)
            recent = history.list_reviews(limit=200, repository=repository)
            severities: Counter[str] = Counter()
            # Count from the payload: stored counters can predate a schema
            # change, and the payload is the source of truth.
            findings_total = 0
            confirmed_total = 0
            for record in recent:
                payload = history.get(record.id) or {}
                findings = payload.get("findings") or []
                severities.update(str(f.get("severity", "INFO")) for f in findings)
                findings_total += len(findings)
                confirmed_total += sum(1 for f in findings if f.get("verification_status") == "verified")
            trend = [
                {
                    "id": record.id,
                    "created_at": record.created_at,
                    "verdict": record.verdict,
                    "findings": record.findings_total,
                }
                for record in reversed(recent[:40])
            ]
        return StatsResponse(
            reviews=int(aggregate["reviews"]),
            findings=findings_total or int(aggregate["findings"]),
            confirmed=confirmed_total or int(aggregate["confirmed"]),
            avg_duration_ms=float(aggregate["avg_duration_ms"]),
            by_verdict=aggregate["by_verdict"],  # type: ignore[arg-type]
            by_severity={s.value: severities.get(s.value, 0) for s in SEVERITY_ORDER},
            trend=trend,
        )

    @router.post("/reviews", response_model=ReviewDetail, status_code=201)
    def run_review(request: ReviewRequest) -> ReviewDetail:
        """Run a new review against a local path and persist it."""
        from patchcourt.core.pipeline import ReviewPipeline
        from patchcourt.models.agents import ReviewConfig

        path = Path(request.path).expanduser()
        if not path.exists():
            raise HTTPException(status_code=400, detail="path does not exist")
        try:
            config = load_config(path if path.is_dir() else path.parent)
        except ConfigError as exc:
            raise HTTPException(status_code=400, detail=f"invalid configuration: {exc}") from exc
        review_config = ReviewConfig(
            use_ai=request.use_ai and ai_enabled,
            min_confidence=config.min_confidence,
        )
        pipeline = ReviewPipeline(config=config, review_config=review_config)
        try:
            target, changeset, repo_root = pipeline.resolve_target(
                path=str(path),
                commit=request.commit,
                base=request.base,
                head=request.head,
                diff_file=request.diff_file,
                staged=request.staged,
            )
            run = pipeline.run(target, changeset, repository=repo_root)
        except Exception as exc:
            log.warning("API review failed: %s", exc)
            raise HTTPException(status_code=400, detail=redact(str(exc))[:500]) from exc
        with store() as history:
            history.save(run.report)
            payload = history.get(run.report.id) or {}
        return ReviewDetail(
            id=run.report.id,
            created_at=run.report.created_at.isoformat(),
            repository=run.report.repository,
            target=run.report.target_description,
            verdict=run.report.verdict.verdict.value,
            status=run.report.status.value,
            findings_total=run.report.stats.findings_total,
            findings_confirmed=run.report.stats.findings_verified,
            files_changed=run.report.stats.diffs.files_changed,
            ai_enabled=run.report.ai_enabled,
            duration_ms=run.report.stats.duration_ms,
            payload=payload,
        )

    @router.get("/agents", response_model=list[AgentInfo])
    def agents() -> list[AgentInfo]:
        from patchcourt.agents.registry import build_agents

        return [
            AgentInfo(
                role=role.value,
                display=role.display,
                purpose=role.purpose,
                files_findings=agent.files_findings,
            )
            for role, agent in build_agents().items()
        ]

    @router.get("/config", response_model=ConfigResponse)
    def config(path: str = Query(default=".", max_length=4096)) -> ConfigResponse:
        try:
            repository_config = load_config(Path(path).expanduser())
        except ConfigError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return ConfigResponse(
            repository=str(path),
            config=repository_config.model_dump(mode="json"),
        )

    @router.get("/analyzers")
    def analyzers() -> dict[str, Any]:
        from patchcourt.analyzers.registry import DEFAULT_ANALYZERS
        from patchcourt.utils.subproc import tool_available

        return {
            "analyzers": [{"name": c.name, "description": c.description} for c in DEFAULT_ANALYZERS],
            "external": {t: tool_available(t) for t in ("ruff", "bandit", "semgrep")},
        }

    app.include_router(router)

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/", response_class=HTMLResponse)
        def index() -> HTMLResponse:
            index_file = STATIC_DIR / "index.html"
            if not index_file.is_file():
                return HTMLResponse("<h1>PatchCourt</h1><p>Dashboard assets missing.</p>")
            return HTMLResponse(index_file.read_text(encoding="utf-8"))

    else:  # pragma: no cover - only when assets were stripped from a wheel

        @app.get("/", response_class=HTMLResponse)
        def index_plain() -> HTMLResponse:
            return HTMLResponse(
                "<h1>PatchCourt</h1><p>Dashboard assets are not installed. The CLI remains fully functional.</p>"
            )

    @app.exception_handler(Exception)
    async def unhandled(_request, exc: Exception) -> JSONResponse:
        log.exception("unhandled API error")
        return JSONResponse(status_code=500, content={"detail": redact(str(exc))[:300]})

    return app


def get_default_app() -> FastAPI:
    """Entry point for ``uvicorn patchcourt.api.app:app``."""
    return create_app()


app = create_app()

__all__ = ["app", "create_app", "get_default_app"]
