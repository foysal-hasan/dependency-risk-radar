"""What the scans need: storage, where each unit of work belongs to one organization, and a safe place to read files."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from contextlib import AbstractAsyncContextManager
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from foundation.application.ports import JobQueue
from products.dependency_risk_radar.domain.scans import AcceptedName, Scan, ScanInfo, Waiting


class ScanStore(Protocol):
    async def plan(self) -> str: ...
    async def lock_storage(self) -> None: ...
    async def count(self) -> int: ...
    async def add(self, scan: Waiting, actor: str) -> UUID: ...
    async def get(self, scan_id: UUID) -> Scan | None: ...
    async def page(self, project: str | None, before: UUID | None, limit: int) -> list[ScanInfo]: ...
    async def delete(self, scan_id: UUID) -> bool: ...

    async def waiting(self, scan_id: UUID) -> Waiting | None:
        """None if the scan is gone or finished."""

    async def previous(self, scan_id: UUID, project: str) -> tuple[datetime, Mapping[str, Any]] | None:
        """The time and the report of the last finished scan of this project before this one."""

    async def save_report(self, scan_id: UUID, report: Mapping[str, Any], changes: Mapping[str, Any] | None) -> bool:
        """Only while the scan is running. The files are deleted."""

    async def save_failure(self, scan_id: UUID, error: str) -> bool:
        """Only while the scan is running. The files are deleted."""

    async def start_plan(self, scan_id: UUID) -> int | None:
        """The new run number, or None if a plan is being written already."""

    async def save_plan(self, scan_id: UUID, run: int, plan: Mapping[str, Any]) -> bool:
        """Only if this run is still the current one."""

    async def save_plan_failure(self, scan_id: UUID, run: int, error: str) -> bool:
        """Only if this run is still the current one. An earlier plan stays."""

    async def accepted(self) -> list[AcceptedName]: ...
    async def accept(self, ecosystem: str, name: str, actor: str) -> AcceptedName:
        """Whoever accepted it first stays on record."""

    async def delete_accepted(self, accepted_id: UUID) -> bool: ...


class ScanUnit(Protocol):
    @property
    def store(self) -> ScanStore: ...
    @property
    def jobs(self) -> JobQueue: ...


class ScanUnits(Protocol):
    def __call__(self, org_id: UUID) -> AbstractAsyncContextManager[ScanUnit]: ...


class FileScanner(Protocol):
    async def scan(self, files: Mapping[str, str], accepted: Collection[tuple[str, str]]) -> dict[str, Any]:
        """Raises InvalidInput if a file cannot be read, or is too large to scan."""
