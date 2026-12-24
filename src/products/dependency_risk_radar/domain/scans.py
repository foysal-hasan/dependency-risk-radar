"""What is kept about scans."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from foundation.domain.errors import InvalidInput
from foundation.domain.redaction import SHAPES, redact

from .formats import is_licence_list, reader
from .packages import without_sign_ins

NOT_CHECKED = (
    "Known vulnerabilities (CVEs) are not checked. Use this beside a scanner such as OSV-Scanner: a package without "
    "findings here can still have one."
)
MAX_FILES = 20
CREDENTIALS_FOUND = (
    "Your files contained {n} likely credential(s). They were not kept. Replace them, and keep them out of these files."
)


COMPARED_IN_PART = (
    "At least one of the compared scans had more packages with findings than are kept. New and resolved findings can "
    "therefore be wrong for packages with low scores."
)


class Status(StrEnum):
    CHECKING = "checking"
    READY = "ready"
    FAILED = "failed"


class PlanStatus(StrEnum):
    NONE = "none"
    WORKING = "working"
    READY = "ready"
    FAILED = "failed"


@dataclass(frozen=True)
class ScanInfo:
    id: UUID
    project: str
    status: Status
    error: str | None
    package_count: int | None
    levels: Mapping[str, int] | None
    created_by: str
    created_at: datetime


@dataclass(frozen=True)
class Scan(ScanInfo):
    file_names: Sequence[str]
    report: Mapping[str, Any] | None
    changes: Mapping[str, Any] | None
    plan_status: PlanStatus
    plan_run: int
    plan: Mapping[str, Any] | None
    plan_error: str | None


@dataclass(frozen=True)
class Waiting:
    """A scan whose files were not read yet."""

    project: str
    files: Mapping[str, str]
    credentials: int


@dataclass(frozen=True)
class AcceptedName:
    id: UUID
    ecosystem: str
    name: str
    created_by: str
    created_at: datetime


def prepare_files(files: Sequence[tuple[str, str]]) -> tuple[dict[str, str], int]:
    """The files without credentials, and how many of those there were."""
    names = [name for name, _ in files]
    if not files or len(files) > MAX_FILES:
        raise InvalidInput(f"Add 1 to {MAX_FILES} files.")
    if len(set(names)) < len(names):
        raise InvalidInput("Two files have the same name. Scan them as separate projects, or send their folders too.")
    if all(is_licence_list(name) for name in names):
        raise InvalidInput("Add a manifest or a lockfile as well.")
    clean, found = {}, 0
    for name, text in files:
        if not is_licence_list(name):
            reader(name)  # Raises if this kind of file is not supported.
        text, sign_ins = without_sign_ins(text)
        clean[name], secrets = redact(text, SHAPES)
        found += sign_ins + secrets
    return clean, found

