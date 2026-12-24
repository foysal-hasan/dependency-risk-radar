# Dependency risk radar

Find look-alike names, unsafe downloads and risky licences in your lockfiles, and what to fix first.

![A scan of an invented web shop: 24 packages, six of them urgent, a look-alike name first](docs/images/main.png)

## What it does

For small teams without security staff. You add the dependency files of a project and get a ranked list: what to fix
first, why, and how. Nothing is installed or downloaded.

- Reads `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `requirements*.txt`, `constraints*.txt`,
  `pyproject.toml`, `uv.lock` and `poetry.lock`, one by one or picked from a project folder.
- Reports names that look like a well-known package, downloads without encryption or from an unusual host, git sources
  that can change, missing hashes, loose versions, scripts that run on install, deprecated packages, several installed
  versions of one package, and licences that can be a problem in closed-source software.
- Shows for each package whether you asked for it yourself, or which package pulled it in.
- Compares each scan with the last one of the same project: new and resolved findings.
- Lets you confirm a look-alike name that is right. New scans then leave it out.
- Can ask an AI for a fix plan in up to eight steps.
- Works in a build pipeline with an API key. Stop the build when `levels.urgent` is above 0.

**Known vulnerabilities (CVEs) are not checked.** Use this beside a scanner such as OSV-Scanner. Every scan says so, on
the page and in the API.

## How it works

```
files ─► remove credentials ─► saved with a job ─► child process with a time and memory limit
                                                       │ read packages, find the path to each one
                                                       │ apply the rules, score, sort
                                                       ▼
                                 report, comparison with the last scan ─► files deleted
```

Each rule has a weight from 8 to 90, for example 90 for a look-alike name and 25 for a loose version. Several findings on
one package add up, but never above 100. The score is lowered for packages that others pull in (times 0.75) and for
development only (times 0.6), except for look-alike names, because those run on your own computer. A score of 70 or more is
urgent, 35 or more is soon, and anything above 0 is watch.

The weights, licence groups and package names are in `src/products/dependency_risk_radar/data/`. They are the authors'
judgement, not a standard.

## Where AI is used, and how it is checked

The scan and the ranking use no AI. Only the fix plan does, and only when somebody asks for it.

The AI receives up to 80 findings, the most risky first. Code then checks its answer. A step is removed if it cites no
finding of this scan, if it speaks of vulnerabilities, exploits or malware, or if it names a version that is in no
finding. The page lists what was removed, and urgent findings that the plan does not cover. The check cannot tell whether
the advice in a step is good.

Without AI, everything else works, and the page says why there is no plan.

## How good it is

False alarms on names, measured on 24 December 2026 with the 15,000 most downloaded packages of PyPI:

```sh
curl -sL https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json -o top.json
uv run python -c "
import json
from products.dependency_risk_radar.module import load_rules
rules = load_rules()
names = [row['project'] for row in json.load(open('top.json'))['rows']]
print(len(names), [n for n in names if rules.lookalike(n, 'pypi')])"
```

8 of 15,000 names are reported. It was 27 before the established ones among them were added to the list of good names, so
this number is not independent: expect a few more false alarms with less common packages.

The bundled example of two invented projects gives 4 urgent, 3 soon, 1 watch and 2 without findings:
`uv run pytest tests/unit/test_dependency_risk_radar.py -k published`.

These numbers do not show how many harmful packages the rules would find. That was not measured. The AI plan was tested
with prepared answers only, not with a live model.

## Try it with the API

Create a key on the account page.

```sh
curl http://127.0.0.1:8000/api/v1/dependency-risk-radar/scans/files \
  -H "Authorization: Bearer $KEY" \
  -F project=web-shop -F files=@package.json -F files=@package-lock.json
```

```json
{"id": "01a2a690-6c50-7673-b268-3ed320f942cd", "project": "web-shop", "status": "checking", "report": null, …}
```

Read the scan until its status is no longer `checking`:

```sh
curl http://127.0.0.1:8000/api/v1/dependency-risk-radar/scans/01a2a690-6c50-7673-b268-3ed320f942cd \
  -H "Authorization: Bearer $KEY"
```

```json
{"status": "ready", "package_count": 19, "levels": {"urgent": 5, "soon": 0, "watch": 3, "clear": 11},
 "report": {"packages": [{"name": "axois", "versions": ["1.7.0"], "direct": true, "score": 93, "level": "urgent",
   "findings": [{"id": "npm:axois:typosquat", "title": "Name looks like another package",
     "evidence": "\"axois\" resembles \"axios\" (one character edit away)", …}, …]}, …]}, …}
```

## Limits

- Up to 20 files and 5 MB in one scan, and 30,000 entries. The 1,000 packages with the highest scores are kept.
- `yarn.lock`, `pnpm-lock.yaml`, `Pipfile.lock` and `pdm.lock` are not read. A `requirements` folder with files such as
  `base.txt` is not recognised: rename them to `requirements-base.txt`.
- Look-alikes are found only for about 80 well-known packages of PyPI and 80 of npm, by one changed letter, similar
  shapes, other separators or a language prefix. Names with a scope (`@team/name`) are not checked.
- Python files hold no licences. Add the output of `pip-licenses --format=csv`. npm lockfiles have them only when a
  recent npm wrote the entry. The report says how many are missing.
- Licence groups assume that you distribute closed-source software. They are no legal advice.
- Extra package indexes in a requirements file (`--extra-index-url`), `[tool.uv.sources]` in `pyproject.toml` and local
  paths are not judged.
- When several projects are scanned together, the path to a package can go through another project. Scan them one by one
  for exact paths.
- Text that is not a package line is skipped. A file in which no package was found is named in the report.
- The number of saved scans depends on the plan: 500 in the free one.

## Data and privacy

- The files are kept only until the scan has run, then deleted. Credentials in addresses and well-known key formats are
  removed before that, and the report tells you how many. A secret in another form can remain in an address that the
  report quotes.
- The report stays until somebody deletes the scan. It holds package names, versions, file names and download addresses,
  also those of your own servers. Everybody in your organization can see and delete it.
- Checked names stay until they are removed, with the email address of the person who checked them.
- Anthropic receives data only when somebody asks for a fix plan: package names, versions, dependency paths, download
  addresses, file names and findings. The files are not sent.
- Deleting a scan removes its report and its plan at once. Copies stay in the backups until those expire.


## Run it on your computer

Needs [uv](https://docs.astral.sh/uv/) and Docker or Podman.

```sh
uv sync
deploy/dev.sh up                                                        # database, Redis, migrations
uv run uvicorn --factory entrypoints.api:create --port 8000 --reload    # http://127.0.0.1:8000
uv run platform-worker                                                  # in a second terminal
```

Sign up on the page. Without a mail server, the link to confirm your address is printed in the worker's log.
Everything except the AI features works without a key. To switch them on, set `ANTHROPIC_API_KEY` for the worker.

## Put it online

```sh
deploy/setup.sh                 # asks for domain, email and AI settings; creates passwords
deploy/deploy.sh --monitoring   # builds, backs up, migrates and starts everything with HTTPS
```

One server with 2 CPUs and 4 GB memory is enough to start. [docs/OPERATIONS.md](docs/OPERATIONS.md) covers the first
deployment, updates and undoing them, backups and restore, and what to do when something is wrong.

## What it comes with

| Part | What it does |
|---|---|
| Accounts | Sign-up, email confirmation, password reset, teams with roles, API keys, history |
| Separate customers | Every query names the customer, and Postgres row-level security enforces it again |
| AI spending limits | Per customer and for the whole service, reserved before each call |
| Background jobs | A queue in Postgres, saved together with the change that needs it |
| Monitoring | Grafana dashboard, Prometheus, and warnings by email: errors, speed, jobs, AI cost, database, disk, backups |
| Backups | Every day, checked when they are made, with a tested restore script |
| Build | GitHub checks lint, types and all tests against real Postgres and Redis, then publishes the image |

## Code

```
src/
  products/dependency_risk_radar/
    domain/             rules and calculations, without any framework
    application/        use cases, and the interfaces they need
    infrastructure/     Postgres and other outside systems
    api/  web/          HTTP routes, pages
  foundation/           accounts, limits, jobs, AI access, in the same layers
  entrypoints/          API server, worker, operator's commands
migrations/  deploy/  tests/  docs/
```

- [API](docs/API.md): every route. A running service describes each field at `/docs`.
- [Architecture](docs/ARCHITECTURE.md): how the parts work together, and why.

```sh
uv run ruff check . && uv run mypy && uv run pytest -q -n 4    # needs deploy/dev.sh up
```

## Not included

- Payments. Plans exist and are enforced; an operator sets them with `platform-admin set-plan`.
- Terms of service and a privacy policy. You need both before you take customers. Customers' texts are sent to
  Anthropic for the AI features, so name it as a processor of their data.
- Two-factor sign-in, single sign-on, and running on more than one server without changes to `compose.yaml`.

This repository is generated from a larger one that shares the foundation between products.
