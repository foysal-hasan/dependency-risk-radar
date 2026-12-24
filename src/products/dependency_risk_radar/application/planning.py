"""The background job that asks the AI for a fix plan and checks what comes back."""

from __future__ import annotations

from uuid import UUID

from foundation.application.ports import LanguageModel
from foundation.domain.errors import Conflict, InvalidInput, LimitReached, NotFound, Unavailable
from products.dependency_risk_radar.domain.planning import INSTRUCTIONS, Plan, build_prompt, plan_rows, verify
from products.dependency_risk_radar.domain.scans import PlanStatus, Scan

from .ports import ScanUnits
from .scans import NOT_FOUND

PRODUCT = "dependency-risk-radar"
PLAN_JOB = "dependency_risk_radar.plan"


class Planning:
    def __init__(self, units: ScanUnits, model: LanguageModel):
        self._units, self._model = units, model

    async def start(self, org_id: UUID, scan_id: UUID) -> Scan:
        async with self._units(org_id) as unit:
            scan = await unit.store.get(scan_id)
            if scan is None:
                raise NotFound(NOT_FOUND)
            if scan.report is None:
                raise Conflict("This scan has no finished report to plan from.")
            if not scan.report["packages"]:
                raise InvalidInput("There are no findings to plan for.")
            run = await unit.store.start_plan(scan_id)
            if run is None:
                raise Conflict("A plan for this scan is being written already.")
            await unit.jobs.add(PLAN_JOB, {"scan_id": str(scan_id), "run": run}, org_id)
            started = await unit.store.get(scan_id)
        if started is None:
            raise NotFound(NOT_FOUND)
        return started

    async def write(self, org_id: UUID, scan_id: UUID, run: int) -> None:
        async with self._units(org_id) as unit:
            scan, plan_name = await unit.store.get(scan_id), await unit.store.plan()
        if scan is None or scan.report is None or (scan.plan_status, scan.plan_run) != (PlanStatus.WORKING, run):
            return
        rows = plan_rows(scan.report)
        try:
            plan = await self._model.structured(
                org_id=org_id, plan=plan_name, product=PRODUCT, system=INSTRUCTIONS, prompt=build_prompt(rows),
                schema=Plan,
            )
        except (LimitReached, Unavailable) as e:
            await self._fail(org_id, scan_id, run, e.message)
            return
        async with self._units(org_id) as unit:
            await unit.store.save_plan(scan_id, run, verify(plan, rows))

    async def give_up(self, org_id: UUID, scan_id: UUID, run: int) -> None:
        await self._fail(org_id, scan_id, run, "The app failed while writing this plan.")

    async def _fail(self, org_id: UUID, scan_id: UUID, run: int, error: str) -> None:
        async with self._units(org_id) as unit:
            await unit.store.save_plan_failure(scan_id, run, error)
