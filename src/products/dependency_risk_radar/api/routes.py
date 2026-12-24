"""HTTP routes. They translate between JSON and the use cases, and nothing else."""

from __future__ import annotations

import codecs
from collections.abc import Sequence
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, File, Form, Query, UploadFile

from foundation.api.dependencies import PrincipalDep
from foundation.api.text import Text
from foundation.domain.errors import InvalidInput
from foundation.domain.files import decode_text
from products.dependency_risk_radar.application.planning import Planning
from products.dependency_risk_radar.application.scans import Scans

from .schemas import AcceptedIn, AcceptedOut, ScanIn, ScanInfoOut, ScanOut

Limit = Annotated[int, Query(ge=1, le=100)]
Before = Annotated[UUID | None, Query(description="Return scans older than this id")]
Project = Annotated[Text | None, Query(max_length=80)]


def build_router(scans: Scans, planning: Planning, example: Sequence[tuple[str, str]]) -> APIRouter:
    router = APIRouter(tags=["Dependency risk radar"])

    @router.post("/scans", status_code=202)
    async def add_scan(body: ScanIn, who: PrincipalDep) -> ScanOut:
        """Scan dependency files, sent as JSON. This runs in the background: read the scan until its status is no longer
        `checking`. Nothing is installed or downloaded, and known vulnerabilities are not looked up."""
        files = [(f.name, f.content) for f in body.files]
        return ScanOut.model_validate(await scans.add(who.org_id, body.project, files, who.actor))

    @router.post("/scans/files", status_code=202)
    async def add_files(
        project: Annotated[Text, Form(min_length=1, max_length=80)], files: Annotated[list[UploadFile], File()],
        who: PrincipalDep,
    ) -> ScanOut:
        """Scan uploaded dependency files, up to 5 MB together. It works like `POST /scans`."""
        texts = [(_file_name(f), _file_text(await f.read(), f.filename)) for f in files]
        return ScanOut.model_validate(await scans.add(who.org_id, project, texts, who.actor))

    @router.post("/scans/example", status_code=202)
    async def add_example(who: PrincipalDep) -> ScanOut:
        """Scan the files of two invented projects with deliberate problems, to try the product with."""
        return ScanOut.model_validate(await scans.add(who.org_id, "Example", example, who.actor))

    @router.get("/scans")
    async def list_scans(
        who: PrincipalDep, project: Project = None, before: Before = None, limit: Limit = 50
    ) -> list[ScanInfoOut]:
        """Scans, the newest first, without the reports. For older ones, send the last id as `before`."""
        return [ScanInfoOut.model_validate(s) for s in await scans.page(who.org_id, project, before, limit)]

    @router.get("/scans/{scan_id}")
    async def get_scan(scan_id: UUID, who: PrincipalDep) -> ScanOut:
        """One scan with its report, once `status` is `ready`, and the AI plan if one was asked for."""
        return ScanOut.model_validate(await scans.get(who.org_id, scan_id))

    @router.delete("/scans/{scan_id}", status_code=204)
    async def delete_scan(scan_id: UUID, who: PrincipalDep) -> None:
        """Removes the scan, its report and its plan for good."""
        await scans.delete(who.org_id, scan_id)

    @router.post("/scans/{scan_id}/plan", status_code=202)
    async def write_plan(scan_id: UUID, who: PrincipalDep) -> ScanOut:
        """Sends package names, versions, download addresses and findings to the AI. Read the scan until `plan_status`
        is no longer `working`."""
        return ScanOut.model_validate(await planning.start(who.org_id, scan_id))

    @router.get("/accepted-names")
    async def list_accepted(who: PrincipalDep) -> list[AcceptedOut]:
        """Names that resemble a popular package and that a person has checked. At most 500."""
        return [AcceptedOut.model_validate(a) for a in await scans.accepted(who.org_id)]

    @router.post("/accepted-names", status_code=201)
    async def accept(body: AcceptedIn, who: PrincipalDep) -> AcceptedOut:
        """New scans no longer report that this name resembles another."""
        return AcceptedOut.model_validate(await scans.accept(who.org_id, body.ecosystem, body.name, who.actor))

    @router.delete("/accepted-names/{accepted_id}", status_code=204)
    async def delete_accepted(accepted_id: UUID, who: PrincipalDep) -> None:
        """New scans report this name again."""
        await scans.delete_accepted(who.org_id, accepted_id)

    return router


def _file_name(file: UploadFile) -> str:
    name = (file.filename or "").replace("\x00", "")
    if not 1 <= len(name) <= 300:
        raise InvalidInput("Every file needs a name of up to 300 characters.")
    return name


def _file_text(data: bytes, name: str | None) -> str:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):  # “pip freeze > requirements.txt” in PowerShell
        data = data.decode("utf-16", "replace").encode("utf-8", "replace")
    text = decode_text(data, name or "The file")
    if "\x00" in text:
        raise InvalidInput(f"{name} is not a text file.")
    return text
