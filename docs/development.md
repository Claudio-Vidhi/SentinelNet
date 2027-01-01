# Development

The binding rules — language, dual artifact, async-DB, multi-group scope,
security gates — are in [CONTRIBUTING.md](../CONTRIBUTING.md). This document
does not repeat them; it covers layout, tests and build.

---

## 1. Setup

```sh
uv venv
uv pip install -r requirements.txt
uv run app_server.py
```

`pyproject.toml` declares `requires-python = ">=3.11.5"` — treat it as
authoritative. The floor is real: the Docker image builds on
`python:3.11-slim`, and the header of `requirements.txt` records the suite
running green on 3.11.15 with exactly those pins.

Development happens on 3.14 (`uv.lock`), so syntax newer than 3.11 accepts
will pass locally and break the Docker artifact. Keep to 3.11-compatible
syntax, or raise the floor deliberately in `pyproject.toml`, `requirements.txt`
and the `Dockerfile` together.

---

## 2. Layout

Flat by design. No `src/`, no package nesting beyond one level.

| Folder | Rule of thumb |
|---|---|
| `core/` | Infrastructure everyone depends on: DB writer, path/config resolution, SSH engine |
| `observability/` | The ingest → normalised events pipeline and retention; `ingesters/` holds the decoders |
| `collectors/` | Data collected over SSH/NETCONF/RESTCONF (ARP, MAC, scan) |
| `routers/` | One FastAPI router per area. HTTP concerns only: validation, RBAC, shaping |
| `services/` | Business logic reused by routers, MCP and agents |
| `security/` | Everything that authenticates, authorizes, encrypts or redacts |
| `ai/` | LLM assistant, config analyzer, MCP server |
| `drivers/` | One per vendor, subclassing `BaseDriver` |
| `static/js/` | One file per tab, no business logic |
| `tests/` | One `test_<module>.py` per module |

Where does new code go? If a router needs more than validation + a call + a
response shape, the excess belongs in `services/` or `observability/`. The
reason [app_server.py](../app_server.py) holds only startup, middleware and
router mounting is that this line was held.

**Naming convention:** English for identifiers; bilingual `it` + `en` UI strings
via `tr()` in `static/js/i18n.js`; Italian for backend logs and user-facing
errors; English for new and rewritten code comments and docstrings (legacy
Italian comments stay untouched). See [CONTRIBUTING.md](../CONTRIBUTING.md) §1.
New documentation in `docs/` is written in English.

---

## 3. Tests

`unittest`. Each test sets a temporary `SENTINELNET_DATA_DIR` **before**
importing project modules — that ordering is load-bearing, since
`data_config.DATA_DIR` is resolved at import time.

```sh
uv run pytest tests -n 8                           # everything
uv run pytest tests/test_db.py                     # one file
```

pytest is the runner; the tests themselves stay `unittest.TestCase`, which
pytest executes unchanged. Use it rather than `unittest discover`, which
collects only `TestCase` methods and therefore silently skips the module-level
`def test_*()` functions some files use — twelve of them in
`test_switch_provisioner.py` and the since-retired FortiGate provisioner went unrun for
exactly that reason. `-n 8` splits the suite across eight processes; each worker
is its own process, so the per-worker `SENTINELNET_DATA_DIR` stays isolated.
On 12 logical CPUs `-n 8` takes less than half the time of `-n 4`; use fewer on a
smaller machine. Not `-n auto`: taking every core starves the latency assertion
in `test_load_5kpps_loop_latency`. So does a second suite running at the same time.

`tests/conftest.py` keeps two slow things out of the run: `icacls` (Windows) is a
no-op, and TCP connections to the RFC 5737 example addresses are refused at once.
A test about real file permissions puts `real_restrict_permissions` back.

Run from the repository root. `uv run python tests/test_db.py` fails with
`ModuleNotFoundError: core`, because that puts `tests/` on `sys.path` instead
of the root.

Every new module ships its own `test_<module>.py`. Tests never touch real state.
Config drift is split into six focused files rather than one, matching its
module split: `test_config_drift_normalize.py`, `test_config_drift_history.py`,
`test_config_drift_mirror.py`, `test_config_drift_baseline.py`,
`test_config_drift_api.py` and `test_config_drift_tab.py` (the last one is the
`LAZY_TAB_SCRIPTS`-both-halves check, see §4). Tenant isolation for the new
routes is covered by a row in `test_rbac_scope.py`, alongside every other
scoped device route, rather than duplicated in the drift suite.

Four tests are structural rather than functional, and a failure means something
different from a normal one:

| Test | What it protects |
|---|---|
| `test_router_parity.py` | The OpenAPI schema must match the golden snapshot in `tests_data/`. A failure means an endpoint changed shape. Regenerate the snapshot (`uv run python scripts/snapshot_openapi.py`) **only** for deliberate additions, never to make the test pass |
| `test_router_smoke.py` | Every router is importable and mountable |
| `test_observability_ui.py` | Tab markup and wiring — catches JS/HTML drift the Python tests can't see |
| `test_i18n_parity.py` | Every i18n key exists in both `it` and `en` language dictionaries in `static/js/i18n.js` |

The permanent security gates (`test_provisioning_secrets.py`,
`test_redaction.py`, `test_tls_config.py`, plus the grep checks) are listed in
[CONTRIBUTING.md](../CONTRIBUTING.md) §6. They are not optional.

---

## 4. Type checking

```sh
pyrefly check                              # Python
uv run python scripts/check_frontend.py    # static/js
```

`pyrefly` is configured in `pyproject.toml`, which excludes `.venv/`, `build/`,
`dist/` and `tests/`.

The frontend check runs TypeScript in `checkJs` mode over `static/js` — types
only, no bundler, no build artifact, no change to how the files are served. One
`npm install` in the project root is needed first; `node_modules/` is
gitignored.

It exists because 23k lines of JS previously had no static analysis at all, and
the resulting bugs were all the same shape: a name that must match something in
another file, checked by nobody. `window.globalDevices` read a property that
never existed (`globalDevices` is a `let` in `core.js`, so it lives in the
global lexical scope, not on `window`), and the `|| []` fallback turned that
into an empty device list instead of a crash.

`scripts/check_frontend.py` filters roughly 900 structural DOM complaints that
unannotated JS cannot avoid — `getElementById()` returns `HTMLElement`, so every
`.value` is flagged; `e.target` is `EventTarget`, so every `.closest()` is.
Everything else fails the check. Never widen that filter to cover
`Window & typeof globalThis`: that is precisely the case worth seeing.

`types/globals.d.ts` records the cross-module contract — every `window.X = ...`
a module exposes for another to call. Add an entry only together with the
assignment it describes; an undeclared `window` property is meant to be an
error.

---

## 5. Build

```powershell
pwsh scripts/build.ps1            # pyinstaller + smoke test
pwsh scripts/build_installer.ps1  # + installer Windows (Inno Setup)
docker compose build
```

Both artifacts must stay buildable on every change
([CONTRIBUTING.md](../CONTRIBUTING.md) §2). Details on the smoke test and on
`SentinelNet.spec` `datas`: [operations.md](operations.md) §6.

There is no CI. It was removed deliberately — the build is local and stays
local.

### 5.1 Tracing (OpenTelemetry)

Off by default: the code only uses `opentelemetry-api`, whose tracer is a
no-op until an endpoint is configured. To see where time goes, start a
collector and run the app with the SDK and an OTLP endpoint:

```sh
docker run -d --name jaeger -p 16686:16686 -p 4318:4318 jaegertracing/all-in-one
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 OTEL_SERVICE_NAME=sentinelnet \
  uv run --with "fastapi[opentelemetry]" app_server.py
```

Jaeger UI: <http://localhost:16686>. What arrives:

| Span | From | Attributes |
|---|---|---|
| `GET /api/...` | fastapi, every request | route, status code |
| `triage.device` | `core_engine.run_backup_and_triage` | device IP, vendor |
| `ssh.connect` | `core.net_ssh.ConnectHandler` | device IP, port, device type, bastion probe |
| `ssh.command` | every netmiko `send_command*`/`send_config_set` | first 3 words of the command, or the line count of a config set |
| `snmp.round` / `snmp.poll` | `snmp_poller.poll_once` | device count / device IP, `snmp.silent` |
| `snmp.read_error_counters` | on-demand interface error read | device IP |

Traces carry device IPs and command names: send them to a local collector,
not to a cloud service, when the inventory is a customer's.

---

## 6. Pre-commit checklist

1. `pyrefly check` clean on the modified files.
2. `uv run python scripts/check_frontend.py` clean, if the change touched
   `static/js` or `templates/`.
3. Full test suite green.
4. `uv run python scripts/check_no_private_data.py` clean. `Dev` and `master`
   carry the same tree, so anything committed is published: this is what
   stands between a customer's addresses and GitHub.
5. A new message of the server, written in Italian, has its English in
   `core/server_texts.py`: `uv run python scripts/check_i18n_coverage.py --strict`
   names the missing ones.
6. New data files added to `SentinelNet.spec`, verified in source / exe / Docker.
7. Documentation touched by the change updated (see the maintenance rule in
   [README.md](README.md)); a decision that changes an invariant gets an
   [ADR](adr/).
8. `graphify update .` to keep the knowledge graph current.

---

## 7. Releasing

```sh
uv run python scripts/dev/release.py minor --dry-run   # what it would do
uv run python scripts/dev/release.py minor             # do it, locally
```

It checks you are on `Dev` with a clean tree, refuses if `[Unreleased]` in the
CHANGELOG is empty, runs the gate, bumps `core/version.py` + `pyproject.toml` +
`uv.lock`, promotes the changelog section, commits, tags `vX.Y.Z` and moves
`master` onto `Dev`.

**It never pushes.** It prints the push commands — including the
`gh release create` that turns the tag into a GitHub Release, which a pushed
tag does not do on its own — and stops. A release that has not left the
machine is undone with one command; a published one can only be corrected by
another release. It also prints that undo.

---

## 8. Knowledge graph

`graphify-out/` holds an AST-derived graph of the codebase. For "where is X"
and "what touches Y" questions it's faster than grepping:

```sh
graphify query "<question>"
graphify path "<A>" "<B>"
graphify explain "<concept>"
graphify update .        # after changing code
```

It answers *how* the code is wired. It does not answer *why* — that's what
`docs/` is for.
