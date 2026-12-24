import asyncio
import json
from typing import Any
from uuid import uuid4

import httpx
import pytest

from foundation.domain.errors import Unavailable
from foundation.domain.plans import PLANS
from foundation.infrastructure.jobs import MAX_ATTEMPTS
from products.dependency_risk_radar.application.planning import PLAN_JOB
from products.dependency_risk_radar.module import load_example
from tests.conftest import World
from tests.members import join
from tests.people import program_for

pytestmark = [pytest.mark.anyio, pytest.mark.integration]
BASE = "/api/v1/dependency-risk-radar"
LOCK = dict(load_example())["web-shop/package-lock.json"]
EMPTY = '{"lockfileVersion": 3, "packages": {}}'
PLAN = {"summary": "Start with the wrong name.", "steps": [
    {"title": "Remove it", "why": "It may be the wrong one.", "action": "Remove lodahs.",
     "finding_ids": ["npm:lodahs:typosquat", "npm:ghost:typosquat"]},
    {"title": "Patch", "why": "It has CVE-2024-1.", "action": "a", "finding_ids": ["npm:lodahs:typosquat"]},
]}


def body(project: str = "shop", content: str = LOCK, name: str = "package-lock.json") -> dict[str, Any]:
    return {"project": project, "files": [{"name": name, "content": content}]}


async def scan(world: World, client: httpx.AsyncClient, **change: str) -> dict[str, Any]:
    response = await client.post(f"{BASE}/scans", json=body(**change))
    assert response.status_code == 202 and response.json()["status"] == "checking", response.text
    await world.work()
    return (await client.get(f"{BASE}/scans/{response.json()['id']}")).json()


async def stored(world: World, sql: str) -> list[dict[str, Any]]:
    async with world.services.database.transaction() as db:
        org = (await (await db.execute("SELECT id FROM organizations")).fetchone())["id"]
    async with world.services.database.transaction(org) as db:
        return await (await db.execute(sql)).fetchall()


async def test_scan_compare_and_delete(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    first = await scan(world, client)
    assert first["status"] == "ready" and first["levels"] == {"urgent": 3, "soon": 0, "watch": 1, "clear": 1}
    assert first["report"]["packages"][0]["name"] == "lodahs" and first["changes"] is None
    second = await scan(world, client, content=EMPTY)
    assert second["changes"]["since"] == first["created_at"] and "npm:lodahs:typosquat" in second["changes"]["resolved"]
    assert (await scan(world, client, project="other"))["changes"] is None
    page = (await client.get(f"{BASE}/scans?project=shop&limit=1")).json()
    rest = (await client.get(f"{BASE}/scans?project=shop&before={page[0]['id']}")).json()
    assert [s["id"] for s in page + rest] == [second["id"], first["id"]]
    for answer in (first, second, *page):
        assert "Known vulnerabilities (CVEs) are not checked" in answer["not_checked"]
    url = f"{BASE}/scans/{first['id']}"
    assert (await client.delete(url)).status_code == 204 and (await client.get(url)).status_code == 404


async def test_the_files_and_their_credentials_are_not_kept(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    text = "x @ git+https://sam:hunter2@git.example.com/a/x.git@main\n"
    response = await client.post(f"{BASE}/scans", json=body(content=text, name="requirements.txt"))
    [row] = await stored(world, "SELECT files::text AS files FROM dependency_risk_radar_scans")
    assert "git.example.com" in row["files"] and "hunter2" not in row["files"]
    await world.work()
    done = (await client.get(f"{BASE}/scans/{response.json()['id']}")).json()
    assert "1 likely credential(s)" in done["report"]["notes"][0] and "hunter2" not in str(done)
    assert await stored(world, "SELECT files FROM dependency_risk_radar_scans") == [{"files": None}]


async def test_uploads_keep_their_folders_and_the_example_works(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    manifest = json.dumps({"dependencies": {"express": "^4.0.0"}})
    files = [("files", ("a/package.json", manifest.encode())), ("files", ("b/package-lock.json", LOCK.encode()))]
    added = await client.post(f"{BASE}/scans/files", data={"project": "two"}, files=files)
    assert added.status_code == 202 and added.json()["file_names"] == ["a/package.json", "b/package-lock.json"]
    example = await client.post(f"{BASE}/scans/example")
    await world.work()
    found = (await client.get(f"{BASE}/scans/{added.json()['id']}")).json()["report"]["packages"]
    assert "loose-range" in {f["rule"] for p in found if p["name"] == "express" for f in p["findings"]}
    assert (await client.get(f"{BASE}/scans/{example.json()['id']}")).json()["levels"]["urgent"] == 4
    bad = [("files", ("package.json", b"\xff\xab"))]
    assert (await client.post(f"{BASE}/scans/files", data={"project": "x"}, files=bad)).status_code == 422


async def test_a_requirements_file_from_powershell_can_be_read(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    files = [("files", ("requirements.txt", "reqeusts==2.0.0\r\n".encode("utf-16")))]
    added = await client.post(f"{BASE}/scans/files", data={"project": "x"}, files=files)
    await world.work()
    found = (await client.get(f"{BASE}/scans/{added.json()['id']}")).json()
    assert [p["name"] for p in found["report"]["packages"]] == ["reqeusts"]


async def test_a_comparison_says_when_packages_were_left_out(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    entries = {f"node_modules/p{i}": {"version": "1", "integrity": "x", "deprecated": "old"} for i in range(1_001)}
    await scan(world, client, content=json.dumps({"packages": entries}))
    second = await scan(world, client)
    assert "more packages with findings than are kept" in second["report"]["notes"][-1]


async def test_bad_files(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    for wrong in (body(name="yarn.lock"), body(name="x.csv"), {"project": "x", "files": []}, body(content="\x00")):
        assert (await client.post(f"{BASE}/scans", json=wrong)).status_code == 422
    twice = {"project": "x", "files": body()["files"] * 2}
    assert "same name" in (await client.post(f"{BASE}/scans", json=twice)).json()["message"]
    for content in ("{", "[" * 100_000, '{"packages": 3}'):
        failed = await scan(world, client, content=content)
        assert failed["status"] == "failed" and "package-lock.json" in failed["error"] and failed["report"] is None
        assert (await client.post(f"{BASE}/scans/{failed['id']}/plan")).status_code == 409


async def test_an_accepted_name_is_left_out_of_new_scans(world: World) -> None:
    sam = await world.sign_up("sam@example.com")
    kim = await join(world, sam, "kim@example.com")
    name = {"ecosystem": "npm", "name": "lodahs"}
    answers = await asyncio.gather(*(c.post(f"{BASE}/accepted-names", json=name) for c in (sam, kim)))
    assert {a.status_code for a in answers} == {201} and answers[0].json() == answers[1].json()
    rules = {f["rule"] for f in (await scan(world, kim))["report"]["packages"][-1]["findings"]}
    assert rules == {"install-script"}
    [accepted] = (await sam.get(f"{BASE}/accepted-names")).json()
    assert (await kim.delete(f"{BASE}/accepted-names/{accepted['id']}")).status_code == 204
    assert (await scan(world, sam))["report"]["packages"][0]["name"] == "lodahs"


async def test_a_plan_is_checked(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    made = await scan(world, client)
    url = f"{BASE}/scans/{made['id']}"
    world.model.answers = [PLAN]
    answers = await asyncio.gather(*(client.post(f"{url}/plan") for _ in range(4)))
    assert sorted(a.status_code for a in answers) == [202, 409, 409, 409]
    await world.work()
    plan = (await client.get(url)).json()["plan"]
    assert [s["title"] for s in plan["steps"]] == ["Remove it"] and len(plan["rejected"]) == 2
    assert "npm:pdf-stamp-demo:licence-network" in plan["urgent_not_covered"] and "CVEs" in plan["not_checked"]
    empty = await scan(world, client, content=EMPTY)
    assert (await client.post(f"{BASE}/scans/{empty['id']}/plan")).status_code == 422


async def test_without_ai_the_report_and_an_earlier_plan_stay(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    url = f"{BASE}/scans/{(await scan(world, client))['id']}"
    for answer in (PLAN, Unavailable("The AI service is busy."), None):
        world.model.answers = [answer] if answer else []
        assert (await client.post(f"{url}/plan")).status_code == 202
        await world.work()
    after = (await client.get(url)).json()
    assert after["plan_status"] == "failed" and "not switched on" in after["plan_error"]
    assert after["plan"]["steps"] and after["report"]["packages"]


async def test_a_stale_plan_job_changes_nothing(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    url = f"{BASE}/scans/{(await scan(world, client))['id']}"
    world.model.answers = [PLAN]
    await client.post(f"{url}/plan")
    async with world.services.database.transaction() as db:
        await db.execute(
            """INSERT INTO jobs (kind, payload, org_id)
               SELECT kind, jsonb_set(payload, '{run}', '0'), org_id FROM jobs WHERE kind = %s""", (PLAN_JOB,)
        )
    await world.work()
    assert (await client.get(url)).json()["plan_status"] == "ready" and len(world.model.prompts) == 1


async def test_a_job_that_keeps_failing_is_reported(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    url = f"{BASE}/scans/{(await scan(world, client))['id']}"
    world.model.answers = [RuntimeError("bug")] * MAX_ATTEMPTS
    await client.post(f"{url}/plan")
    for _ in range(MAX_ATTEMPTS):
        assert await world.worker.run_one()
        async with world.services.database.transaction() as db:
            await db.execute("UPDATE jobs SET run_at = now() WHERE failed_at IS NULL")
    assert "app failed" in (await client.get(url)).json()["plan_error"]


async def test_the_plan_limits_scans(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    client = await world.sign_up("sam@example.com")
    monkeypatch.setitem(PLANS, "free", PLANS["free"].__class__(**{**vars(PLANS["free"]), "storage_items": 2}))
    answers = await asyncio.gather(*(client.post(f"{BASE}/scans", json=body()) for _ in range(5)))
    assert sorted(a.status_code for a in answers) == [202, 202, 402, 402, 402]


async def test_a_pipeline_can_use_an_api_key(world: World) -> None:
    program = await program_for(world, await world.sign_up("sam@example.com"))
    assert (await scan(world, program))["created_by"] == "api key"


async def test_customers_cannot_reach_each_other(world: World) -> None:
    ann, bob = await world.sign_up("ann@example.com"), await world.sign_up("bob@example.com")
    url = f"{BASE}/scans/{(await scan(world, ann))['id']}"
    accepted = (await ann.post(f"{BASE}/accepted-names", json={"ecosystem": "npm", "name": "x"})).json()["id"]
    attempts = [
        bob.get(url), bob.delete(url), bob.post(f"{url}/plan"), bob.delete(f"{BASE}/accepted-names/{accepted}"),
        bob.get(f"{BASE}/scans/{uuid4()}"),
    ]
    assert [r.status_code for r in await asyncio.gather(*attempts)] == [404] * len(attempts)
    assert (await bob.get(f"{BASE}/scans")).json() == (await bob.get(f"{BASE}/accepted-names")).json() == []
    assert (await scan(world, bob))["changes"] is None


async def test_the_database_itself_separates_customers(world: World) -> None:
    client = await world.sign_up("sam@example.com")
    await scan(world, client)
    await client.post(f"{BASE}/accepted-names", json={"ecosystem": "npm", "name": "x"})
    for table in ("dependency_risk_radar_scans", "dependency_risk_radar_accepted"):
        count = f"SELECT count(*) AS n FROM {table}"
        assert await stored(world, count) == [{"n": 1}]
        async with world.services.database.transaction() as db:
            assert (await (await db.execute(count)).fetchone())["n"] == 0
