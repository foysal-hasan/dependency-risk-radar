"""Adding scans, running them in the background, and names that a person has checked."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from uuid import UUID

from foundation.domain.errors import InvalidInput, LimitReached, NotFound
from foundation.domain.plans import PLANS
from products.dependency_risk_radar.domain.packages import normal_name
from products.dependency_risk_radar.domain.report import compare, is_cut
from products.dependency_risk_radar.domain.scans import (
    COMPARED_IN_PART,
    CREDENTIALS_FOUND,
    AcceptedName,
    Scan,
    ScanInfo,
    Waiting,
    prepare_files,
)

from .ports import FileScanner, ScanUnits

SCAN_JOB = "dependency_risk_radar.scan"
MAX_ACCEPTED = 500
NOT_FOUND = "There is no such scan."


class Scans:
    def __init__(self, units: ScanUnits, scanner: FileScanner):
        self._units, self._scanner = units, scanner

    async def add(self, org_id: UUID, project: str, files: Sequence[tuple[str, str]], actor: str) -> Scan:
        clean, credentials = await asyncio.to_thread(prepare_files, files)
        async with self._units(org_id) as unit:
            await unit.store.lock_storage()
            limit = PLANS[await unit.store.plan()].storage_items
            if await unit.store.count() >= limit:
                raise LimitReached(f"Your plan keeps {limit} scans. Delete one or upgrade.")
            scan_id = await unit.store.add(Waiting(project.strip() or "project", clean, credentials), actor)
            await unit.jobs.add(SCAN_JOB, {"scan_id": str(scan_id)}, org_id)
        return await self.get(org_id, scan_id)

    async def run(self, org_id: UUID, scan_id: UUID) -> None:
        async with self._units(org_id) as unit:
            scan, accepted = await unit.store.waiting(scan_id), await unit.store.accepted()
        if scan is None:
            return
        try:
            report = await self._scanner.scan(scan.files, [(a.ecosystem, a.name) for a in accepted])
        except InvalidInput as e:
            await self._fail(org_id, scan_id, e.message)
            return
        if scan.credentials:
            report["notes"].insert(0, CREDENTIALS_FOUND.format(n=scan.credentials))
        async with self._units(org_id) as unit:
            previous = await unit.store.previous(scan_id, scan.project)
            changes = {"since": previous[0].isoformat(), **compare(previous[1], report)} if previous else None
            if previous and (is_cut(previous[1]) or is_cut(report)):
                report["notes"].append(COMPARED_IN_PART)
            await unit.store.save_report(scan_id, report, changes)

    async def give_up(self, org_id: UUID, scan_id: UUID) -> None:
        await self._fail(org_id, scan_id, "The app failed while scanning these files.")

    async def get(self, org_id: UUID, scan_id: UUID) -> Scan:
        async with self._units(org_id) as unit:
            scan = await unit.store.get(scan_id)
        if scan is None:
            raise NotFound(NOT_FOUND)
        return scan

    async def page(self, org_id: UUID, project: str | None, before: UUID | None, limit: int) -> list[ScanInfo]:
        async with self._units(org_id) as unit:
            return await unit.store.page(project, before, limit)

    async def delete(self, org_id: UUID, scan_id: UUID) -> None:
        async with self._units(org_id) as unit:
            if not await unit.store.delete(scan_id):
                raise NotFound(NOT_FOUND)

    async def accepted(self, org_id: UUID) -> list[AcceptedName]:
        async with self._units(org_id) as unit:
            return await unit.store.accepted()

    async def accept(self, org_id: UUID, ecosystem: str, name: str, actor: str) -> AcceptedName:
        async with self._units(org_id) as unit:
            await unit.store.lock_storage()
            if len(await unit.store.accepted()) >= MAX_ACCEPTED:
                raise LimitReached(f"You can accept {MAX_ACCEPTED} names. Remove one first.")
            return await unit.store.accept(ecosystem, normal_name(name.strip(), ecosystem), actor)

    async def delete_accepted(self, org_id: UUID, accepted_id: UUID) -> None:
        async with self._units(org_id) as unit:
            if not await unit.store.delete_accepted(accepted_id):
                raise NotFound("There is no such accepted name.")

    async def _fail(self, org_id: UUID, scan_id: UUID, error: str) -> None:
        async with self._units(org_id) as unit:
            await unit.store.save_failure(scan_id, error)
