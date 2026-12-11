"""Pydantic schemas for the dashboard API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ReviewRequest(BaseModel):
    """Run a review of a local repository path."""

    path: str = Field(default=".", max_length=4096)
    commit: str | None = Field(default=None, max_length=200)
    base: str | None = Field(default=None, max_length=200)
    head: str | None = Field(default=None, max_length=200)
    diff_file: str | None = Field(default=None, max_length=4096)
    staged: bool = False
    use_ai: bool = False


class ReviewSummary(BaseModel):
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


class ReviewDetail(ReviewSummary):
    payload: dict[str, Any]


class StatsResponse(BaseModel):
    reviews: int
    findings: int
    confirmed: int
    avg_duration_ms: float
    by_verdict: dict[str, int]
    by_severity: dict[str, int]
    trend: list[dict[str, Any]]


class AgentInfo(BaseModel):
    role: str
    display: str
    purpose: str
    files_findings: bool


class ConfigResponse(BaseModel):
    repository: str
    config: dict[str, Any]


class HealthResponse(BaseModel):
    status: str
    version: str
    ai_enabled: bool
    history_db: str
