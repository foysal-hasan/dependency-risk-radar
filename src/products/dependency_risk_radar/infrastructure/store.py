"""Scans in Postgres. Row-level security limits every query to one organization, and every query names it."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from psycopg.types.json import Jsonb

from foundation.infrastructure.database import Database, Row
from foundation.infrastructure.jobs import PostgresJobs
from foundation.infrastructure.organization_store import OrganizationStore
from products.dependency_risk_radar.domain.scans import AcceptedName, PlanStatus, Scan, ScanInfo, Status, Waiting

INFO = "id, project, status, error, package_count, levels, created_by, created_at"
DETAILS = "file_names, report, changes, plan_status, plan_run, plan, plan_error"
ACCEPTED = "id, ecosystem, name, created_by, created_at"


class PostgresScans(OrganizationStore):
    async def lock_storage(self) -> None:
        await self._one("SELECT pg_advisory_xact_lock(hashtextextended('dependency_risk_radar:' || %(org)s::text, 0))")

    async def count(self) -> int:
        row = await self._one("SELECT count(*) AS n FROM dependency_risk_radar_scans WHERE org_id = %(org)s")
        return row["n"] if row else 0

    async def add(self, scan: Waiting, actor: str) -> UUID:
        row = await self._one(
            """INSERT INTO dependency_risk_radar_scans (org_id, project, files, file_names, credentials, created_by)
               VALUES (%(org)s, %(project)s, %(files)s, %(names)s, %(credentials)s, %(actor)s) RETURNING id""",
            project=scan.project, files=Jsonb(dict(scan.files)), names=list(scan.files), credentials=scan.credentials,
            actor=actor,
        )
        assert row is not None  # noqa: S101
        return row["id"]

    async def get(self, scan_id: UUID) -> Scan | None:
        row = await self._one(
            f"SELECT {INFO}, {DETAILS} FROM dependency_risk_radar_scans WHERE org_id = %(org)s AND id = %(id)s",  # noqa: S608
            id=scan_id,
        )
        if row is None:
            return None
        values: Row = row | {"status": Status(row["status"]), "plan_status": PlanStatus(row["plan_status"])}
        return Scan(**values)

    async def page(self, project: str | None, before: UUID | None, limit: int) -> list[ScanInfo]:
        filters = (" AND project = %(project)s" if project else "") + (" AND id < %(before)s" if before else "")
        rows = await self._all(
            f"""SELECT {INFO} FROM dependency_risk_radar_scans WHERE org_id = %(org)s{filters}
                ORDER BY id DESC LIMIT %(limit)s""",  # noqa: S608
            project=project, before=before, limit=limit,
        )
        return [_info(r) for r in rows]

    async def delete(self, scan_id: UUID) -> bool:
        return await self._changed(
            "DELETE FROM dependency_risk_radar_scans WHERE org_id = %(org)s AND id = %(id)s", id=scan_id
        )

    async def waiting(self, scan_id: UUID) -> Waiting | None:
        row = await self._one(
            """SELECT project, files, credentials FROM dependency_risk_radar_scans
               WHERE org_id = %(org)s AND id = %(id)s AND status = 'checking'""",
            id=scan_id,
        )
        return Waiting(**row) if row else None

    async def previous(self, scan_id: UUID, project: str) -> tuple[datetime, Mapping[str, Any]] | None:
        row = await self._one(
            """SELECT created_at, report FROM dependency_risk_radar_scans
               WHERE org_id = %(org)s AND project = %(project)s AND id < %(id)s AND status = 'ready'
               ORDER BY id DESC LIMIT 1""",
            id=scan_id, project=project,
        )
        return (row["created_at"], row["report"]) if row else None

    async def save_report(self, scan_id: UUID, report: Mapping[str, Any], changes: Mapping[str, Any] | None) -> bool:
        return await self._changed(
            """UPDATE dependency_risk_radar_scans SET status = 'ready', files = NULL, report = %(report)s,
               changes = %(changes)s, package_count = %(packages)s, levels = %(levels)s
               WHERE org_id = %(org)s AND id = %(id)s AND status = 'checking'""",
            id=scan_id, report=Jsonb(dict(report)), changes=Jsonb(dict(changes)) if changes else None,
            packages=report["package_count"], levels=Jsonb(report["levels"]),
        )

    async def save_failure(self, scan_id: UUID, error: str) -> bool:
        return await self._changed(
            """UPDATE dependency_risk_radar_scans SET status = 'failed', files = NULL, error = %(error)s
               WHERE org_id = %(org)s AND id = %(id)s AND status = 'checking'""",
            id=scan_id, error=error,
        )

    async def start_plan(self, scan_id: UUID) -> int | None:
        row = await self._one(
            """UPDATE dependency_risk_radar_scans
               SET plan_status = 'working', plan_run = plan_run + 1, plan_error = NULL
               WHERE org_id = %(org)s AND id = %(id)s AND status = 'ready' AND plan_status <> 'working'
               RETURNING plan_run""",
            id=scan_id,
        )
        return row["plan_run"] if row else None

    async def save_plan(self, scan_id: UUID, run: int, plan: Mapping[str, Any]) -> bool:
        return await self._changed(
            """UPDATE dependency_risk_radar_scans SET plan_status = 'ready', plan = %(plan)s
               WHERE org_id = %(org)s AND id = %(id)s AND plan_run = %(run)s AND plan_status = 'working'""",
            id=scan_id, run=run, plan=Jsonb(dict(plan)),
        )

    async def save_plan_failure(self, scan_id: UUID, run: int, error: str) -> bool:
        return await self._changed(
            """UPDATE dependency_risk_radar_scans SET plan_status = 'failed', plan_error = %(error)s
               WHERE org_id = %(org)s AND id = %(id)s AND plan_run = %(run)s AND plan_status = 'working'""",
            id=scan_id, run=run, error=error,
        )

    async def accepted(self) -> list[AcceptedName]:
        rows = await self._all(
            f"SELECT {ACCEPTED} FROM dependency_risk_radar_accepted WHERE org_id = %(org)s ORDER BY ecosystem, name"  # noqa: S608
        )
        return [AcceptedName(**r) for r in rows]

    async def accept(self, ecosystem: str, name: str, actor: str) -> AcceptedName:
        row = await self._one(
            f"""INSERT INTO dependency_risk_radar_accepted (org_id, ecosystem, name, created_by)
                VALUES (%(org)s, %(ecosystem)s, %(name)s, %(actor)s)
                ON CONFLICT (org_id, ecosystem, name) DO UPDATE SET name = EXCLUDED.name RETURNING {ACCEPTED}""",  # noqa: S608
            ecosystem=ecosystem, name=name, actor=actor,
        )
        assert row is not None  # noqa: S101
        return AcceptedName(**row)

    async def delete_accepted(self, accepted_id: UUID) -> bool:
        return await self._changed(
            "DELETE FROM dependency_risk_radar_accepted WHERE org_id = %(org)s AND id = %(id)s", id=accepted_id
        )


def _info(row: Row) -> ScanInfo:
    values: Row = row | {"status": Status(row["status"])}
    return ScanInfo(**values)


@dataclass(frozen=True)
class ScanSession:
    store: PostgresScans
    jobs: PostgresJobs


class PostgresScanUnits:
    def __init__(self, database: Database):
        self._database = database

    @asynccontextmanager
    async def __call__(self, org_id: UUID) -> AsyncIterator[ScanSession]:
        async with self._database.transaction(org_id) as connection:
            yield ScanSession(PostgresScans(connection, org_id), PostgresJobs(connection))
