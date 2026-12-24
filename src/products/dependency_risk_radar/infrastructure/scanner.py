"""Reads files in a child process, because hostile ones can take very long."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any

from foundation.infrastructure.limited import LimitedProcess
from products.dependency_risk_radar.domain.rules import RuleBook


class ChildProcessScanner:
    def __init__(self, rules: RuleBook):
        self._process, self._rules = LimitedProcess(seconds=30), rules

    async def scan(self, files: Mapping[str, str], accepted: Collection[tuple[str, str]]) -> dict[str, Any]:
        request = {"files": dict(files), "accepted": list(accepted), "rules": self._rules.data}
        return await self._process.run("products.dependency_risk_radar.domain.report:scan", request)
