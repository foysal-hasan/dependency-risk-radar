"""A package as a manifest or a lockfile describes it."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

NPM, PYPI = "npm", "pypi"
LONGEST = 300
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SIGN_IN = re.compile(r"(?<=://)[^\s/@\"']{1,500}@")


@dataclass
class Package:
    name: str
    ecosystem: str
    file: str
    version: str = ""  # The exact version, when a lockfile or a pin gives one.
    spec: str = ""  # The requested range, in a manifest.
    direct: bool = False
    dev: bool = False
    source: str = ""  # Download address or git repository.
    integrity: bool | None = None  # None: this file does not record it for this package.
    licence: str | None = None  # None: this kind of file does not record licences.
    install_script: bool = False
    deprecated: str = ""
    locked: bool = False
    requires: Sequence[str] = ()
    via: Sequence[str] = ()  # The shortest path from a direct dependency.

    @property
    def key(self) -> tuple[str, str]:
        return self.ecosystem, normal_name(self.name, self.ecosystem)


def normal_name(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == PYPI else name


def tidy(value: object, longest: int = LONGEST) -> str:
    """Text from a file that can be shown and stored."""
    text = str(value if value is not None else "")[:longest]
    return _CONTROL.sub(" ", text).encode("utf-8", "replace").decode("utf-8")


def table(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def without_sign_ins(text: str) -> tuple[str, int]:
    """Private registries often have a name and a password in their address. Returns how many there were."""
    found = sum(match[0] != "git@" for match in _SIGN_IN.finditer(text))  # Every git address has this one.
    return _SIGN_IN.sub("", text), found


def folder(file: str) -> str:
    return file.replace("\\", "/").rpartition("/")[0]
