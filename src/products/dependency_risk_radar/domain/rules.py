"""The lists and weights the checks use, and what they say about names and licences."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from .packages import NPM, PYPI, normal_name

LEVELS = ("permissive", "weak", "unrecognised", "restricted", "strong", "network")
VARIANTS = ("python-{}", "python3-{}", "{}-python", "{}-py", "{}-js", "{}js", "node-{}")
_LETTERS = str.maketrans("0135", "oles")


class RuleBook:
    def __init__(self, policy: Mapping[str, Any], popular: Mapping[str, Sequence[str]]):
        self.data = {"policy": policy, "popular": popular}
        self.weights: Mapping[str, int] = policy["weights"]
        self.registries: Mapping[str, Sequence[str]] = policy["registries"]
        self._indirect, self._dev = policy["transitive_factor"], policy["dev_factor"]
        self._licences = {name.lower(): level for level, names in policy["licences"].items() for name in names}
        # The long names of pip-licenses have brackets of their own.
        self._long_names = [
            (re.compile(re.escape(name), re.IGNORECASE), f" @{level} ")
            for name, level in self._licences.items() if "(" in name
        ]
        self._known = {e: frozenset([*popular[e], *popular["known_good"]]) for e in (NPM, PYPI)}
        self._popular = {e: [PopularName(name) for name in popular[e] if len(name) >= 4] for e in (NPM, PYPI)}

    def factor(self, direct: bool, dev: bool) -> float:
        return (1 if direct else self._indirect) * (self._dev if dev else 1)

    def lookalike(self, name: str, ecosystem: str) -> tuple[str, str] | None:
        """The popular package that this name resembles, and how."""
        wanted = normal_name(name, ecosystem).lower()
        if wanted in self._known[ecosystem] or wanted.startswith("@"):
            return None
        flat, look = _flat(wanted), _look(wanted)
        for target in self._popular[ecosystem]:
            if reason := target.resembled_by(wanted, flat, look):
                return target.name, reason
        return None

    def licence_level(self, expression: str) -> str:
        """SPDX expressions: OR takes the easiest option, AND the strictest."""
        text = re.sub(r"\s+WITH\s+[\w.-]+", "", expression.strip()).replace("@", " ")
        if not text.strip():
            return "unknown"
        if whole := self._licences.get(text.lower()):
            return whole
        for name, level in self._long_names:
            text = name.sub(level, text)
        while inner := re.search(r"\(([^()]*)\)", text):
            text = f"{text[: inner.start()]} @{self._flat_level(inner[1])} {text[inner.end() :]}"
        return self._flat_level(text)

    def _flat_level(self, text: str) -> str:
        options = [
            max((self._term_level(t.strip()) for t in re.split(r"\s+AND\s+", part)), key=LEVELS.index)
            for part in re.split(r"\s+OR\s+", text.strip())
        ]
        return min(options, key=LEVELS.index)

    def _term_level(self, term: str) -> str:
        """`@` marks the level of a part in brackets that was read before."""
        return term[1:] if term.startswith("@") else self._licences.get(term.lower().removesuffix("+"), "unrecognised")


class PopularName:
    def __init__(self, name: str):
        self.name = name
        self._flat, self._look = _flat(name), _look(name)
        self._variants = frozenset(v.format(name) for v in VARIANTS) if len(name) >= 5 else frozenset[str]()

    def resembled_by(self, name: str, flat: str, look: str) -> str | None:
        if flat == self._flat:
            return "same letters, different separators"
        if look == self._look:
            return "visually similar characters"
        if len(self.name) >= 5 and is_one_edit(name, self.name):
            return "one character edit away"
        return "popular name with a language prefix or suffix" if name in self._variants else None


def _flat(name: str) -> str:
    return re.sub(r"[-_.]", "", name)


def _look(name: str) -> str:
    return _flat(name).translate(_LETTERS).replace("rn", "m").replace("vv", "w")


def is_one_edit(a: str, b: str) -> bool:
    """One character added, removed or changed, or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    start = next((i for i, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), min(len(a), len(b)))
    x, y = a[start:], b[start:]
    if len(x) == len(y):
        return x[1:] == y[1:] or (x[:2] == y[1::-1] and x[2:] == y[2:])
    return x[1:] == y if len(x) > len(y) else x == y[1:]
