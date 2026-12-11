"""The review target: what exactly are we putting on trial?"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class TargetKind(str, Enum):
    COMMIT = "commit"
    RANGE = "range"
    STAGED = "staged"
    WORKING_TREE = "working_tree"
    DIFF_FILE = "diff_file"
    PULL_REQUEST = "pull_request"


class ReviewTarget(BaseModel):
    """Normalised description of the change under review."""

    model_config = ConfigDict(extra="forbid")

    kind: TargetKind
    repository: str = "."
    commit: str | None = None
    base: str | None = None
    head: str | None = None
    diff_path: str | None = None
    pr_number: int | None = Field(default=None, ge=1)
    owner: str | None = None
    repo: str | None = None

    def describe(self) -> str:
        if self.kind is TargetKind.COMMIT:
            return f"commit {self.commit}"
        if self.kind is TargetKind.RANGE:
            return f"{self.base}...{self.head or 'HEAD'}"
        if self.kind is TargetKind.PULL_REQUEST:
            return f"PR #{self.pr_number} in {self.owner}/{self.repo}"
        if self.kind is TargetKind.DIFF_FILE:
            return f"diff file {self.diff_path}"
        if self.kind is TargetKind.STAGED:
            return "staged changes"
        return "working tree changes"
