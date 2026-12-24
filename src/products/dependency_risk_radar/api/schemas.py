"""Request and response shapes."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from foundation.api.text import Text
from products.dependency_risk_radar.domain.scans import MAX_FILES, NOT_CHECKED, PlanStatus, Status

Ecosystem = Literal["npm", "pypi"]
Level = Literal["urgent", "soon", "watch", "clear"]
MAX_CONTENT = 5_000_000


class FromObject(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class FileIn(BaseModel):
    name: Text = Field(min_length=1, max_length=300, description="With its folder, if you send several projects")
    content: Text = Field(max_length=MAX_CONTENT)


class ScanIn(BaseModel):
    project: Text = Field(min_length=1, max_length=80, description="Scans of one project are compared")
    files: list[FileIn] = Field(min_length=1, max_length=MAX_FILES)


class FindingOut(BaseModel):
    id: str
    rule: str
    title: str
    evidence: str
    fix: str
    weight: int


class PackageOut(BaseModel):
    name: str
    ecosystem: Ecosystem
    versions: list[str]
    direct: bool
    dev: bool
    via: list[str] = Field(description="Path from a direct dependency to this package")
    files: list[str]
    licence: str
    score: int
    level: Level
    findings: list[FindingOut]


class ReportOut(BaseModel):
    packages: list[PackageOut] = Field(description="Only packages with findings, the most risky first")
    left_out: int = Field(description="Packages with lower scores that were too many to keep")
    notes: list[str]


class ChangesOut(BaseModel):
    since: datetime
    new: list[str]
    resolved: list[str]


class StepOut(BaseModel):
    title: str
    why: str
    action: str
    finding_ids: list[str]


class PlanOut(BaseModel):
    not_checked: str = NOT_CHECKED
    summary: str
    steps: list[StepOut] = Field(description="By the AI. Each step cites findings of this scan")
    rejected: list[str] = Field(description="What was removed from the AI's answer, and why")
    urgent_not_covered: list[str]
    not_sent: int = Field(description="Findings that were too many to send to the AI")


class ScanInfoOut(FromObject):
    id: UUID
    project: str
    status: Status
    not_checked: str = Field(default=NOT_CHECKED, description="What no scan can tell you")
    error: str | None = Field(description="Why the files could not be scanned")
    package_count: int | None
    levels: dict[Level, int] | None = Field(description="Packages by level. Compare with this in your own pipeline")
    created_by: str
    created_at: datetime


class ScanOut(ScanInfoOut):
    file_names: list[str]
    report: ReportOut | None
    changes: ChangesOut | None = Field(description="Compared with the last scan of this project")
    plan_status: PlanStatus
    plan: PlanOut | None
    plan_error: str | None = Field(description="Why the last attempt gave no AI plan")


class AcceptedIn(BaseModel):
    ecosystem: Ecosystem
    name: Text = Field(min_length=1, max_length=300)


class AcceptedOut(FromObject):
    id: UUID
    ecosystem: Ecosystem
    name: str
    created_by: str
    created_at: datetime
