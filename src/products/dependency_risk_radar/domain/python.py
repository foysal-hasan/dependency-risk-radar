"""Reads requirements files, pyproject.toml, uv.lock, poetry.lock and the CSV of pip-licenses."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from foundation.domain.errors import InvalidInput
from foundation.domain.files import read_table

from .packages import PYPI, Package, normal_name, table, tidy

LONGEST_LINE = 2_000  # Only the hashes of a requirement are ever longer.
_REQUIREMENT = re.compile(r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(?:@\s*(\S+)|(\(?[<>=!~][^;#]*\)?))?")
_ADDRESS = re.compile(r"(?:-e\s+|--editable[ =])?((?:git\+|https?://)\S+)")
_PIN = re.compile(r"={2,3}\s*([^,*\s]+)")
_FOR_DEVELOPMENT = re.compile(r"(?<![a-z])(?:dev|devel|development|tests?|testing)(?![a-z])")
_POETRY_PIN = re.compile(r"(?:==)?(\d[\w.]*)")


def requirements(text: str, file: str) -> list[Package]:
    dev = bool(_FOR_DEVELOPMENT.search(file.lower()))
    found = [p for line in _logical_lines(text) if (p := _requirement_line(line, file, dev))]
    if any(p.integrity for p in found):  # With hashes on some lines, a line without one stands out.
        for package in found:
            package.integrity = bool(package.integrity)
    return found


def _logical_lines(text: str) -> Iterable[str]:
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        if stripped := re.sub(r"(?:^|\s)#.*$", "", line).strip():
            yield stripped


def _requirement_line(line: str, file: str, dev: bool) -> Package | None:
    short = line[:LONGEST_LINE]
    if address := _ADDRESS.match(short):
        name, version = _named_by_address(address[1])
        return Package(tidy(name), PYPI, file, version=tidy(version), direct=True, dev=dev, source=tidy(address[1]))
    if line.startswith("-"):
        return None
    package = _requirement(re.split(r"\s--", short, maxsplit=1)[0], file, dev)
    if package and "--hash=" in line:
        package.integrity = True
    return package


def _named_by_address(address: str) -> tuple[str, str]:
    if egg := re.search(r"[#&]egg=([\w.-]+)", address):
        return egg[1], ""
    last = re.split(r"[@#?]", address.rstrip("/").rsplit("/", 1)[-1])[0]
    if last.endswith(".whl") and last.count("-") >= 2:
        name, version, *_ = last.split("-")
        return name, version
    return last.removesuffix(".git"), ""


def _requirement(line: str, file: str, dev: bool = False) -> Package | None:
    text = line.strip()[:LONGEST_LINE]
    match = _REQUIREMENT.match(text)
    if match is None or text[match.end() : match.end() + 1] in ("/", "\\", ":"):  # The last one is a local path.
        return None
    spec = (match[3] or "").strip(" ()")
    pin = _PIN.fullmatch(spec)
    return Package(
        tidy(match[1]), PYPI, file, version=tidy(pin[1]) if pin else "", spec=tidy(spec), direct=True, dev=dev,
        source=tidy(match[2] or ""),
    )


def pyproject(text: str, file: str) -> list[Package]:
    data = tomllib.loads(text)
    project, groups = table(data.get("project")), table(data.get("dependency-groups"))
    lines = [(line, False) for line in _texts(project.get("dependencies"))]
    lines += [(x, False) for extra in table(project.get("optional-dependencies")).values() for x in _texts(extra)]
    lines += [(line, True) for group in groups.values() for line in _texts(group)]
    found = [p for line, dev in lines if (p := _requirement(line, file, dev))]
    return found + _poetry(table(table(data.get("tool")).get("poetry")), file)


def _poetry(poetry: Mapping[str, Any], file: str) -> list[Package]:
    groups = [(poetry.get("dependencies"), False), (poetry.get("dev-dependencies"), True)]
    groups += [(table(g).get("dependencies"), name != "main") for name, g in table(poetry.get("group")).items()]
    return [
        _poetry_package(name, wanted, file, dev)
        for group, dev in groups for name, wanted in table(group).items() if name.lower() != "python"
    ]


def _poetry_package(name: str, wanted: object, file: str, dev: bool) -> Package:
    options = table(wanted)
    spec = str(options.get("version", "") if options else wanted)
    exact = _POETRY_PIN.fullmatch(spec)
    source = str(options.get("url", ""))
    if options.get("git"):
        source = f"git+{options['git']}" + (f"@{options['rev']}" if options.get("rev") else "")
    elif options.get("path"):
        source = f"file:{options['path']}"
    return Package(
        tidy(name), PYPI, file, version=tidy(exact[1]) if exact else "", spec=tidy(spec), direct=True, dev=dev,
        source=tidy(source),
    )


def toml_lock(text: str, file: str) -> list[Package]:
    """uv.lock and poetry.lock have the same `[[package]]` layout."""
    data = tomllib.loads(text)
    rows = data.get("package", [])
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise InvalidInput(f"{file} does not look like a uv or Poetry lockfile.")
    projects = [row for row in rows if {"editable", "virtual", "directory"} & set(table(row.get("source")))]
    own = {id(project) for project in projects}
    runtime = {name for p in projects for name in _needed(p, "dependencies") + _needed(p, "optional-dependencies")}
    dev = {name for p in projects for name in _needed(p, "dev-dependencies")}
    old_hashes = table(table(data.get("metadata")).get("files"))  # Poetry before 1.3 kept them all in one place.
    found = [_locked(row, file, runtime, dev, old_hashes) for row in rows if id(row) not in own]
    if dev:
        _mark_dev_only(found, runtime)
    return found


def _locked(
    row: Mapping[str, Any], file: str, runtime: set[str], dev: set[str], old_hashes: Mapping[str, Any]
) -> Package:
    name, source = tidy(row.get("name")), table(row.get("source"))
    key, groups = normal_name(name, PYPI), row.get("groups") or []
    address = str(source.get("url") or source.get("registry") or "")
    if source.get("git"):
        address = f"git+{source['git']}"
    elif source.get("type") == "git":
        address = f"git+{source.get('url', '')}#{source.get('resolved_reference', '')}"
    files = [row.get("sdist"), *_list(row.get("wheels")), *_list(row.get("files") or old_hashes.get(name))]
    downloads = [f for f in files if isinstance(f, dict)]
    is_local = "path" in source or source.get("type") in ("directory", "file")
    return Package(
        name, PYPI, file, version=tidy(row.get("version")), direct=key in runtime | dev,
        dev=(key in dev - runtime) or row.get("category") == "dev" or (bool(groups) and "main" not in groups),
        source="" if is_local else tidy(address),
        integrity=None if is_local or address.startswith("git+") else (
            bool(downloads) and all(f.get("hash") for f in downloads)
        ),
        locked=True, requires=_names(row.get("dependencies")),
    )


def _mark_dev_only(packages: Sequence[Package], runtime: set[str]) -> None:
    """uv does not mark them: they are what the runtime dependencies cannot reach."""
    needs: dict[str, list[str]] = {}
    for package in packages:  # One package can have an entry for each platform.
        needs.setdefault(package.key[1], []).extend(normal_name(n, PYPI) for n in package.requires)
    reached, waiting = set(), list(runtime)
    while waiting:
        name = waiting.pop()
        if name not in reached:
            reached.add(name)
            waiting += needs.get(name, [])
    for package in packages:
        package.dev = package.key[1] not in reached


def installed_licences(text: str, file: str) -> dict[str, str]:
    """The output of `pip-licenses --format=csv`. Several licences of one package all apply."""
    columns, rows = read_table(text.encode("utf-8", "replace"), file)
    if not {"name", "license"} <= columns:
        raise InvalidInput(f"{file} needs the columns Name and License, as pip-licenses writes them.")
    return {
        normal_name(row["name"], PYPI): tidy(" AND ".join(part.strip() for part in row["license"].split(";")))
        for row in rows if row["name"] and row["license"] and row["license"].upper() != "UNKNOWN"
    }


def _needed(project: Mapping[str, Any], group: str) -> list[str]:
    value = project.get(group)
    lists = list(value.values()) if isinstance(value, dict) else [value]
    return [normal_name(name, PYPI) for names in lists for name in _names(names)]


def _names(dependencies: object) -> list[str]:
    """uv has a list of tables here, and Poetry one table."""
    if isinstance(dependencies, list):
        return [str(d["name"]) for d in dependencies if isinstance(d, dict) and "name" in d]
    return list(table(dependencies))


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _texts(value: object) -> list[str]:
    return [v for v in _list(value) if isinstance(v, str)]
