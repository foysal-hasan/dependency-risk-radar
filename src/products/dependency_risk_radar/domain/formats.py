"""Chooses the reader for a file by its name."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable

from foundation.domain.errors import InvalidInput

from .npm import package_json, package_lock
from .packages import NPM, PYPI, Package
from .python import pyproject, requirements, toml_lock

READERS: dict[str, Callable[[str, str], list[Package]]] = {
    "package-lock.json": package_lock, "npm-shrinkwrap.json": package_lock, "package.json": package_json,
    "uv.lock": toml_lock, "poetry.lock": toml_lock, "pyproject.toml": pyproject,
}
LOCKFILES = {"package-lock.json": NPM, "npm-shrinkwrap.json": NPM, "uv.lock": PYPI, "poetry.lock": PYPI}
SUPPORTED = "requirements*.txt, pyproject.toml, uv.lock, poetry.lock, package.json and package-lock.json"


def base_name(file: str) -> str:
    return file.replace("\\", "/").rsplit("/", 1)[-1].lower()


def is_licence_list(file: str) -> bool:
    return base_name(file).endswith(".csv")


def reader(file: str) -> Callable[[str, str], list[Package]]:
    name = base_name(file)
    if found := READERS.get(name):
        return found
    if name.endswith((".txt", ".in")) and ("requirement" in name or "constraint" in name):
        return requirements
    raise InvalidInput(f"{file} is not a supported file. Use {SUPPORTED}.")


def read_packages(file: str, text: str) -> list[Package]:
    try:
        return reader(file)(text, file)
    except (json.JSONDecodeError, tomllib.TOMLDecodeError) as e:
        raise InvalidInput(f"{file} could not be read: {e}") from e
    except RecursionError as e:
        raise InvalidInput(f"{file} is nested too deeply.") from e
    except (ValueError, TypeError, AttributeError, KeyError) as e:
        raise InvalidInput(f"{file} could not be read: its contents do not have the usual form.") from e
