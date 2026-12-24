"""What can be risky about one package. Nothing here knows about reported vulnerabilities."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from .packages import NPM, Package
from .rules import RuleBook

TITLES = {
    "typosquat": "Name looks like another package",
    "insecure-source": "Downloaded without encryption",
    "unusual-source": "Not from the usual registry",
    "mutable-git": "Git source can change",
    "git-source": "Installed from git",
    "no-integrity": "No integrity hash",
    "unpinned": "No version limit",
    "loose-range": "Version can drift",
    "install-script": "Runs code on install",
    "deprecated": "Marked deprecated",
    "licence-strong": "Strong copyleft licence",
    "licence-network": "Network copyleft licence",
    "licence-weak": "Weak copyleft licence",
    "licence-restricted": "Restricted licence",
    "licence-unknown": "Licence not recorded",
    "licence-unrecognised": "Licence not recognised",
    "duplicate-versions": "Several versions installed",
}
LICENCE_ADVICE = {
    "weak": "Usually workable. Check the terms if you modify or statically bundle it.",
    "unrecognised": "Read the licence text before you ship it.",
}
ASK_A_LAWYER = "Check with a lawyer before distributing closed-source software with it, or replace it."
_ADDRESS = re.compile(r"git|https?:|bitbucket:|file:|link:|workspace:")
_GITHUB_SHORT = re.compile(r"[\w.-]+/[\w.-]+(?:#.*)?")
_COMMIT = re.compile(r"[@#=][0-9a-f]{40}\b")
_EXACT = re.compile(r"=?\s*v?\d+\.\d+\.\d+[\w.+-]*")
_ANY_VERSION = ("*", "x", "latest")


@dataclass(frozen=True)
class Finding:
    rule: str
    evidence: str
    fix: str


def check(package: Package, has_lock: bool, rules: RuleBook) -> Iterator[Finding]:
    yield from _name(package, rules)
    source = package.source or _source_in_spec(package)
    yield from _source(package, source, rules)
    if not package.locked and not source:
        yield from _range(package, has_lock)
    if package.install_script:
        yield Finding(
            "install-script", "runs a script during npm install",
            "Read the script. If it is not needed, install with --ignore-scripts.",
        )
    if package.deprecated:
        yield Finding("deprecated", package.deprecated[:200], "Plan a move to the replacement named by the maintainer.")
    yield from _licence(package, rules)


def _name(package: Package, rules: RuleBook) -> Iterator[Finding]:
    if near := rules.lookalike(package.name, package.ecosystem):
        target, reason = near
        yield Finding(
            "typosquat", f'"{package.name}" resembles "{target}" ({reason})',
            f'Confirm you meant "{package.name}". If you wanted "{target}", remove this one, install the right one '
            "and treat the machine that installed it as exposed.",
        )


def _source_in_spec(package: Package) -> str:
    if _ADDRESS.match(package.spec):
        return package.spec
    return f"github:{package.spec}" if package.ecosystem == NPM and _GITHUB_SHORT.fullmatch(package.spec) else ""


def _source(package: Package, source: str, rules: RuleBook) -> Iterator[Finding]:
    host = _host(source)
    if source.startswith(("http://", "git+http://", "git://", "git+git://")):
        yield Finding("insecure-source", source, "Use an https:// address, then regenerate the lockfile.")
    is_git = source.startswith(("git", "bitbucket:")) or source.split("#")[0].endswith(".git")
    if is_git and _COMMIT.search(source):
        yield Finding(
            "git-source", source, "Prefer a published release so updates and licences are easier to track."
        )
    elif is_git:
        yield Finding(
            "mutable-git", source, "Point to a full 40-character commit ID instead of a branch or tag."
        )
    elif host and host not in rules.registries[package.ecosystem]:
        yield Finding(
            "unusual-source", f"downloaded from {host}",
            "Confirm this host is your own registry or mirror. If not, reinstall from the default registry.",
        )
    if package.integrity is False and not is_git and not source.startswith("file:"):
        yield Finding(
            "no-integrity", f"{package.file} has no hash for {package.name} {package.version}".strip(),
            "Regenerate the lockfile with a current package manager so that downloads are verified.",
        )


def _host(source: str) -> str:
    try:
        return urlsplit(source.removeprefix("git+")).hostname or ""
    except ValueError:
        return "an address that cannot be read"


def _range(package: Package, has_lock: bool) -> Iterator[Finding]:
    spec = package.spec.strip()
    any_version = spec in _ANY_VERSION
    open_ended = not spec or any_version or (spec.startswith(">") and "<" not in spec)
    exact = package.version or _EXACT.fullmatch(spec)
    if has_lock:
        if any_version:
            yield Finding(
                "loose-range", f'requested as "{spec}"',
                "Give a version range: the next lockfile update could jump to any release.",
            )
    elif not exact and open_ended:
        yield Finding(
            "unpinned", f'requested as "{spec or "any version"}"', "Set an upper limit and commit a lockfile."
        )
    elif not exact:
        yield Finding(
            "loose-range", f'requested as "{spec}"', "Commit a lockfile so every install gets the same version."
        )


def _licence(package: Package, rules: RuleBook) -> Iterator[Finding]:
    if package.licence is None:
        return
    level = rules.licence_level(package.licence)
    if level == "unknown":
        yield Finding(
            "licence-unknown", "the lockfile records no licence",
            "Check the package's repository for a licence before you ship it.",
        )
    elif level != "permissive":
        yield Finding(
            f"licence-{level}", f"licence: {package.licence}", LICENCE_ADVICE.get(level, ASK_A_LAWYER)
        )
