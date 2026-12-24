"""Reads package.json and package-lock.json, versions 1 to 3."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from foundation.domain.errors import InvalidInput

from .packages import NPM, Package, table, tidy

GROUPS = ("dependencies", "devDependencies", "optionalDependencies")
MODULES = "node_modules/"
WITH_LICENCES = 0.9  # Below this share, npm did not record them, and a missing one says nothing.


def package_json(text: str, file: str) -> list[Package]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise InvalidInput(f"{file} does not hold a JSON object, as a package.json does.")
    return [
        Package(tidy(name), NPM, file, spec=tidy(spec), direct=True, dev=group == "devDependencies")
        for group in GROUPS for name, spec in table(data.get(group)).items()
    ]


def package_lock(text: str, file: str) -> list[Package]:
    data = table(json.loads(text))
    if "packages" in data:
        if not isinstance(data["packages"], dict):
            raise InvalidInput(f"{file} does not look like an npm lockfile.")
        return _by_path(data["packages"], file)
    if "dependencies" in data:
        return _nested(table(data["dependencies"]), file)
    if "lockfileVersion" not in data:
        raise InvalidInput(f"{file} does not look like an npm lockfile.")
    return []


def _by_path(entries: Mapping[str, Any], file: str) -> list[Package]:
    projects = [table(entry) for path, entry in entries.items() if MODULES not in path]
    direct = {name for project in projects for group in GROUPS for name in table(project.get(group))}
    found = []
    for path, value in entries.items():
        entry = table(value)
        if MODULES not in path or entry.get("link"):
            continue
        installed_as = path.rsplit(MODULES, 1)[1]
        found.append(Package(
            tidy(entry.get("name") or installed_as), NPM, file,
            version=tidy(entry.get("version")),
            direct=path.count(MODULES) == 1 and installed_as in direct,
            dev=bool(entry.get("dev") or entry.get("devOptional")),
            source=tidy(entry.get("resolved")),
            integrity=None if entry.get("inBundle") else bool(entry.get("integrity")),
            licence=tidy(_licence(entry.get("license") or entry.get("licenses"))),
            install_script=bool(entry.get("hasInstallScript")),
            deprecated=tidy(entry.get("deprecated") or ""),
            locked=True,
            requires=[*table(entry.get("dependencies")), *table(entry.get("optionalDependencies"))],
        ))
    if sum(bool(p.licence) for p in found) < WITH_LICENCES * len(found):
        for package in found:
            package.licence = package.licence or None
    return found


def _nested(dependencies: Mapping[str, Any], file: str) -> list[Package]:
    """Version 1 says neither which packages are direct nor what their licences are."""
    found, waiting = [], [dependencies]
    while waiting:
        for name, value in waiting.pop(0).items():
            entry = table(value)
            version = tidy(entry.get("version"))
            is_address = ":" in version  # A git repository or a file stands in the place of the version.
            found.append(Package(
                tidy(name), NPM, file,
                version="" if is_address else version,
                source=version if is_address else tidy(entry.get("resolved")),
                dev=bool(entry.get("dev")),
                integrity=None if entry.get("bundled") else bool(entry.get("integrity")),
                locked=True,
                requires=list(table(entry.get("requires"))),
            ))
            if inner := table(entry.get("dependencies")):
                waiting.append(inner)
    return found


def _licence(value: object) -> str:
    """Old packages have an object or a list of them in this place."""
    values = value if isinstance(value, list) else [value]
    names = [v.get("type", "") if isinstance(v, dict) else v or "" for v in values]
    return " OR ".join(str(name) for name in names if name)
