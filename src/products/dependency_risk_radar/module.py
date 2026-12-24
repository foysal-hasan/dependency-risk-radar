"""Connects the parts of the dependency risk radar and hands them to the service."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import UUID

from foundation.infrastructure.jobs import Job
from foundation.services import ProductModule, Services

from .api.routes import build_router
from .application.planning import PLAN_JOB, PRODUCT, Planning
from .application.scans import SCAN_JOB, Scans
from .domain.rules import RuleBook
from .infrastructure.scanner import ChildProcessScanner
from .infrastructure.store import PostgresScanUnits

DATA = Path(__file__).parent / "data"
EXAMPLE = {
    "web-shop/package.json": "package.json", "web-shop/package-lock.json": "package-lock.json",
    "data-api/requirements.txt": "requirements.txt",
}


def _json(name: str) -> Any:
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def load_rules() -> RuleBook:
    return RuleBook(_json("policy.json"), _json("popular.json"))


def load_example() -> list[tuple[str, str]]:
    return [(name, (DATA / "example" / file).read_text(encoding="utf-8")) for name, file in EXAMPLE.items()]


def create(services: Services) -> ProductModule:
    units = PostgresScanUnits(services.database)
    scans, planning = Scans(units, ChildProcessScanner(load_rules())), Planning(units, services.model)

    async def scan(job: Job) -> None:
        await scans.run(*_target(job))

    async def scan_failed(job: Job) -> None:
        await scans.give_up(*_target(job))

    async def plan(job: Job) -> None:
        await planning.write(*_target(job), job.payload["run"])

    async def plan_failed(job: Job) -> None:
        await planning.give_up(*_target(job), job.payload["run"])

    return ProductModule(
        slug=PRODUCT,
        name="Dependency risk radar",
        summary="Find look-alike names, unsafe downloads and risky licences in your lockfiles, and what to fix first.",
        router=build_router(scans, planning, load_example()),
        jobs={SCAN_JOB: scan, PLAN_JOB: plan},
        failed_jobs={SCAN_JOB: scan_failed, PLAN_JOB: plan_failed},
    )


def _target(job: Job) -> tuple[UUID, UUID]:
    if job.org_id is None:
        raise ValueError(f"{job.kind} needs an organization")
    return job.org_id, UUID(job.payload["scan_id"])
