"""Combines the findings about every package into one ranked report."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from foundation.domain.errors import InvalidInput

from .checks import TITLES, Finding, check
from .formats import LOCKFILES, base_name, is_licence_list, read_packages
from .packages import NPM, PYPI, Package, folder, normal_name, tidy
from .python import installed_licences
from .rules import RuleBook

MANIFESTS = {"package.json": NPM, "pyproject.toml": PYPI}
LEVELS = ("urgent", "soon", "watch", "clear")
MAX_ENTRIES = 30_000
MAX_KEPT = 1_000  # packages with findings
LONGEST_PATH = 12
LONGEST_LIST = 20
NO_PYTHON_LICENCES = (
    "Python files do not record licences. Add the output of “pip-licenses --format=csv” as a .csv file to check them."
)
NO_NPM_LICENCES = (
    "The npm lockfile records no licence for {n:,} of {total:,} entries, because the npm that added them did not write "
    "it. These licences were not checked."
)
NO_LOCKFILE = (
    "No lockfile that can be read is beside {files}. yarn.lock, pnpm-lock.yaml, Pipfile.lock and pdm.lock are not "
    "read. If the project has one, ignore the findings about loose versions."
)
NO_PACKAGES = "No packages were found in {files}. Check that these are the right files."
NO_DIRECT = (
    "This lockfile does not say which packages are direct. Add package.json or pyproject.toml for better priorities."
)


@dataclass
class Group:
    """Everything the files say about one package."""

    name: str
    ecosystem: str
    direct: bool = False
    dev: bool = True
    via: Sequence[str] = ()
    licence: str = ""
    versions: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    installed: set[str] = field(default_factory=set)
    findings: dict[str, Finding] = field(default_factory=dict)

    def add(self, package: Package, findings: Iterable[Finding]) -> None:
        self.direct |= package.direct
        self.dev &= package.dev
        self.via = self.via or package.via
        self.licence = self.licence or package.licence or ""
        for values, value in ((self.versions, package.version), (self.files, package.file)):
            if value and value not in values and len(values) < LONGEST_LIST:
                values.append(value)
        if package.locked and package.version:
            self.installed.add(package.version)
        for finding in findings:
            self.findings.setdefault(finding.rule, finding)


def scan(request: Mapping[str, Any]) -> dict[str, Any]:
    """The whole scan as one call with plain values, so that it can run in a child process."""
    rules = RuleBook(**request["rules"])
    return build_report(request["files"], rules, {(ecosystem, name) for ecosystem, name in request["accepted"]})


def build_report(
    files: Mapping[str, str], rules: RuleBook, accepted: Collection[tuple[str, str]] = ()
) -> dict[str, Any]:
    """`accepted` are names, each with its ecosystem, that a person has checked."""
    packages = _read(files)
    locks = {(folder(file), LOCKFILES[base_name(file)]) for file in files if base_name(file) in LOCKFILES}
    groups: dict[tuple[str, str], Group] = {}
    for package in packages:
        findings = [
            f for f in check(package, (folder(package.file), package.ecosystem) in locks, rules)
            if f.rule != "typosquat" or package.key not in accepted
        ]
        groups.setdefault(package.key, Group(package.name, package.ecosystem)).add(package, findings)
    rows = sorted((_row(key, group, rules) for key, group in groups.items()), key=lambda r: (-r["score"], r["name"]))
    risky = [row for row in rows if row["findings"]]
    return {
        "files": list(files),
        "package_count": len(rows),
        "levels": {level: sum(r["level"] == level for r in rows) for level in LEVELS},
        "packages": risky[:MAX_KEPT],
        "left_out": max(0, len(risky) - MAX_KEPT),
        "notes": _notes(files, packages),
    }


def _read(files: Mapping[str, str]) -> list[Package]:
    packages: list[Package] = []
    licences: dict[str, str] = {}
    for file, text in files.items():
        if is_licence_list(file):
            licences |= installed_licences(text, file)
            continue
        packages += read_packages(file, text)
        if len(packages) > MAX_ENTRIES:
            raise InvalidInput(f"These files name more than {MAX_ENTRIES:,} packages. Scan fewer files at a time.")
    declared = {(folder(p.file), *p.key) for p in packages if p.direct and not p.locked}
    for package in packages:
        if package.locked and (folder(package.file), *package.key) in declared:
            package.direct = True
        if package.ecosystem == PYPI:
            package.licence = licences.get(package.key[1])
    for ecosystem in (NPM, PYPI):
        _find_paths([p for p in packages if p.ecosystem == ecosystem])
    return packages


def _find_paths(packages: Sequence[Package]) -> None:
    """How each indirect package is pulled in: by name, the shortest way first."""
    needs: dict[str, set[str]] = defaultdict(set)
    came_from: dict[str, str | None] = {}
    names: dict[str, str] = {}
    waiting: deque[str] = deque()
    for package in packages:
        key = package.key[1]
        names.setdefault(key, package.name)
        needs[key] |= {normal_name(name, package.ecosystem) for name in package.requires}
        if package.direct and key not in came_from:
            came_from[key] = None
            waiting.append(key)
    while waiting:
        key = waiting.popleft()
        for needed in sorted(needs[key] & needs.keys()):
            if needed not in came_from:
                came_from[needed] = key
                waiting.append(needed)
    for package in packages:
        if not package.direct:
            path: list[str] = []
            step = came_from.get(package.key[1])
            while step is not None and len(path) < LONGEST_PATH:
                path.append(names[step])
                step = came_from[step]
            package.via = [*(["…"] if step else []), *reversed(path)]


def _row(key: tuple[str, str], group: Group, rules: RuleBook) -> dict[str, Any]:
    findings = dict(group.findings)
    if len(group.installed) > 1:
        versions = sorted(group.installed)
        more = f" and {len(versions) - LONGEST_LIST} more" if len(versions) > LONGEST_LIST else ""
        findings["duplicate-versions"] = Finding(
            "duplicate-versions", tidy(", ".join(versions[:LONGEST_LIST])) + more,
            "Try deduplicating; old copies are easy to forget when patching.",
        )
    ranked = sorted(findings.values(), key=lambda f: -rules.weights[f.rule])
    safe = 1.0
    for finding in ranked:
        safe *= 1 - rules.weights[finding.rule] / 100
    # A look-alike runs its code on developer machines, so indirect or development use is no comfort.
    factor = 1.0 if "typosquat" in findings else rules.factor(group.direct, group.dev)
    score = round(100 * (1 - safe) * factor)
    return {
        "name": group.name, "ecosystem": group.ecosystem, "versions": group.versions, "direct": group.direct,
        "dev": group.dev, "via": list(group.via), "files": group.files, "licence": group.licence,
        "score": score, "level": _level(score),
        "findings": [
            {
                "id": f"{key[0]}:{key[1]}:{f.rule}", "rule": f.rule, "title": TITLES[f.rule], "evidence": f.evidence,
                "fix": f.fix, "weight": rules.weights[f.rule],
            }
            for f in ranked
        ],
    }


def _level(score: int) -> str:
    return "urgent" if score >= 70 else "soon" if score >= 35 else "watch" if score else "clear"


def _lock_beside(file: str, files: Collection[str]) -> bool:
    ecosystem = MANIFESTS[base_name(file)]
    return any(folder(f) == folder(file) and LOCKFILES.get(base_name(f)) == ecosystem for f in files)


def _notes(files: Collection[str], packages: Sequence[Package]) -> list[str]:
    notes = []
    with_packages = {p.file for p in packages}
    if empty := [file for file in files if file not in with_packages and not is_licence_list(file)]:
        notes.append(NO_PACKAGES.format(files=", ".join(empty)))
    if (python := [p for p in packages if p.ecosystem == PYPI]) and all(p.licence is None for p in python):
        notes.append(NO_PYTHON_LICENCES)
    npm = [p for p in packages if p.ecosystem == NPM and p.locked]
    if missing := sum(p.licence is None for p in npm):
        notes.append(NO_NPM_LICENCES.format(n=missing, total=len(npm)))
    if loose := [file for file in files if base_name(file) in MANIFESTS and not _lock_beside(file, files)]:
        notes.append(NO_LOCKFILE.format(files=", ".join(loose)))
    if any(p.locked for p in packages) and not any(p.direct for p in packages):
        notes.append(NO_DIRECT)
    return notes


def is_cut(report: Mapping[str, Any]) -> bool:
    """A comparison with it misses the packages that were left out."""
    return bool(report["left_out"])


def compare(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, list[str]]:
    before, after = _finding_ids(old), _finding_ids(new)
    return {"new": sorted(after - before), "resolved": sorted(before - after)}


def _finding_ids(report: Mapping[str, Any]) -> set[str]:
    return {f["id"] for p in report["packages"] for f in p["findings"]}
