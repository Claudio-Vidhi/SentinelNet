# SentinelNet

> Self-hosted network management, observability, backup automation and
> vulnerability intelligence for sysadmins and small IT teams.

**SentinelNet** is a self-hosted platform for centralized management of network
infrastructure. It automates configuration backup, detects the firmware versions
running on active devices and compares them in real time against the
NIST NVD vulnerability database — and it collects passive network telemetry
(syslog, SNMP, FortiGate REST) into one event model that feeds port state,
log search and client diagnosis. Everything is reachable from a single
browser console.

![The operational posture dashboard](docs/images/dashboard.png)

The console on a fresh install: posture verdicts across the fleet, the one-line
diagram and the reachability problems. Every screenshot on this page is a clean
install with no devices yet — this is what you get on first run, not a
populated demo.

| | |
|---|---|
| ![First run](docs/images/first-run.png) | ![Network inventory](docs/images/inventory.png) |
| First run asks for one local administrator account. No cloud sign-up, no licence key. | The inventory, where devices are added, triaged, pinged, scanned and exported. |

---

## Key features

- **One browser console** — full-page shell with collapsible navigation groups,
  Ctrl+K search and a tenant selector that scopes every view. Each tab has its
  own address (`/devices`, `/settings`, ...) that survives a reload and the
  Back button. The landing page is the operational posture: reachability,
  backup, CVE and drift verdicts with their counts and evidence.
- **Automatic backup** — saves device running-configs to local text files,
  organized by group and vendor.
- **Multi-vendor architecture** — pluggable drivers driven by a vendor registry:
  Cisco IOS/IOS-XE/NX-OS/CBS/WLC/IE, HPE ProCurve, Aruba OS, Juniper Junos,
  Fortinet FortiOS, Palo Alto PAN-OS, Linux, Windows, plus industrial OT
  switches (Siemens SCALANCE, Hirschmann HiOS, Moxa EDS/EDR, Westermo, Phoenix
  Contact). The vendor → driver → netmiko `device_type` mapping is centralized
  and easy to extend.
- **Config drift** — every changed running-config is archived as a new
  version, and each device is checked against a per-tenant baseline written
  for its configuration profile (IOS, AireOS WLC, FortiOS, PAN-OS, Linux,
  Windows), so switch rules never judge a firewall.
- **Firmware and vulnerability triage** — detects the installed firmware version
  and checks it against NIST NVD, with CVSS severity classification
  (CRITICAL / HIGH / MEDIUM / LOW). Run it on a whole group or only on the
  devices ticked in the inventory; at most three SSH logins run at once, so
  AAA servers do not start refusing valid credentials. Triage can also run on
  a schedule (every 15 minutes to every 7 days) per tenant or per device
  list, with a history of each run.
- **Interface error counters** — the SNMP poller collects the Ethernet error
  set (errors, discards, CRC, alignment, symbol, late/excessive collisions,
  carrier, giants, MAC errors) and reports the *growth* over a 1h/24h/7d
  window, never the lifetime total. Shown in Interfaces, in the endpoint
  detail, in port occupancy and in a fleet-wide *Port errors* view with each
  port's configuration one click away. *Read errors now* takes two readings
  ten seconds apart over SNMP, or over SSH when SNMP does not answer (Cisco
  IOS/IOS-XE/NX-OS, Junos, ProCurve/ArubaOS-Switch, AOS-CX, FortiOS, PAN-OS).
- **Email notifications** — each user picks event types (device down/up,
  new CVE, SIEM alert), minimum severity, tenants, immediate or
  digest delivery and quiet hours; admins add rules for distribution lists.
  Repeats of the same event are held back for 30 minutes.
- **Network observability** — a passive syslog listener plus active
  FortiGate REST and SNMP polling, normalised into one event model: the
  Interfaces tab (port state, flapping, declared expected state), syslog
  search and per-policy traffic.
- **Client diagnosis (L2 + L3)** — one report for a single client: access
  switch and port, port VLAN, link state and error-counter delta, whether its
  VLAN is allowed on the switch trunks, the logical traffic path, the firewall
  policy that would match a given destination, and blocks in the last hour
  grouped by policy. Across sites it also checks the far end's policy, live
  IPsec tunnel state and whether a route to the destination exists at all.
  Sections that cannot be answered say why rather than being omitted.
- **IP investigation** — for up to ten addresses, what the firewall backups
  allow them to do and which controls inspect it, then what the FortiGate logs
  and sessions show they did. Includes the commands to verify it on the device
  and a `.docx` report for the customer.
- **Subnet scanning** — automatic host discovery (ping + SSH probe) with
  optional triage and inventory registration.
- **Interactive topology map** — generates the 2D network map from CDP/LLDP
  tables found in backups, rendered with Vis.js. Two views (schema and
  hierarchy); the hierarchy one derives each device's tier from the topology
  and lets an operator name the core switch when the deduction does not match
  the rack, re-layering the map from that node. Its free-move mode places
  devices anywhere and keeps those positions per page. A large network is split
  in pages: locations with the VPN, MPLS and WAN links between them, then the
  buildings, departments, offices and racks of each.
- **Interactive SSH terminal** — WebSocket/Xterm.js console for live SSH
  sessions from the browser, authenticated with a single-use OTP token.
- **Groups and sites** — organize devices into logical groups (sites, customers)
  with drag-and-drop reassignment and per-group filtering across every view.
- **CSV import** — bulk inventory upload with per-row validation and a detailed
  error report.
- **Per-tenant telemetry** — ICMP ping, SNMP polling, REST polling and
  scheduled triage can each be switched off for a single tenant or site.
- **Tables you can arrange** — drag or Alt+arrow to reorder columns, drag the
  header edge to resize, and choose which columns to show; the layout is
  remembered in the browser.
- **Roles, tenants and tabs** — four roles (`super_admin`, `admin`,
  `operator`, `viewer`); every account below `super_admin`, admins included,
  can be limited to some tenants and some tabs, and both limits are enforced
  by the server, not just hidden in the page.
- **Built-in security** — JWT authentication (fail-closed on the secret), Fernet
  encryption of credentials at rest, rotating audit log, rate limiting with
  brute-force lockout, and a dangerous-CLI-command blacklist enforced on both the
  one-shot API and the interactive terminal.
- **Operational Technology (OT / ICS)** — per-tenant *OT Safe Mode*
  (passive-only, suppresses active scans), Purdue levels (`L0`–`L4` + `L3.5` DMZ)
  and IEC 62443 Zone/Conduit checks, industrial OUI lookup and passive OT
  protocol tagging, industrial ring monitoring (MRP/DLR/PRP/HSR/RSTP), CISA
  KEV/ICS intel with signed offline air-gap bundles, SHA-256 OT project vault,
  and compensating-control CVE classification.
- **Path trace, Firewall Hygiene & What-If simulator** — offline end-to-end L3
  + NAT + PBR + SD-WAN + ACL/policy path trace, 7d/30d policy hit-counter
  deltas and dead/overpermissive-rule hygiene, plus What-If change simulation
  with apply and rollback snippets across FortiOS, PAN-OS, Junos and
  IOS/NX-OS.
- **Network Blueprint & auditor status report** — expected vs. observed network
  checks per organization ([docs/network-blueprint.md](docs/network-blueprint.md)),
  plus a Network Status Report (`.docx` + JSON snapshot) mapping technical
  evidence to NIS2, ISO/IEC 27001, CIS v8 and IEC 62443, saved monthly per
  tenant and compared month over month.
- **Demo mode** — isolated synthetic workspace ([docs/demo.md](docs/demo.md))
  to explore every IT and OT feature without real devices or touching real data.

---

## Documentation

Full index: [docs/README.md](docs/README.md).

| Topic | Document |
|---|---|
| Engineering principles | [docs/principles.md](docs/principles.md) |
| Architecture, data pipeline, event model | [docs/architecture.md](docs/architecture.md) |
| Data sources (syslog, SNMP, REST) | [docs/collectors.md](docs/collectors.md) |
| Operations runbook (logs, diagnostics, retention, backup) | [docs/operations.md](docs/operations.md) |
| Secure exposure (TLS, reverse proxy), roles and permissions | [docs/hardening.md](docs/hardening.md) |
| Multi-site deployment | [docs/probes.md](docs/probes.md) |
| Organizations & locations | [docs/organizations-locations.md](docs/organizations-locations.md) |
| Network Blueprint (expected vs. observed) | [docs/network-blueprint.md](docs/network-blueprint.md) |
| Demo mode (synthetic workspace) | [docs/demo.md](docs/demo.md) |
| Layout, tests, build | [docs/development.md](docs/development.md) |
| Architecture decisions and their rationale | [docs/adr/](docs/adr/) |

Development rules (language convention, dual artifact, async-DB rule,
multi-group scope): [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Project layout

| Path | Responsibility |
|---|---|
| `app_server.py` | FastAPI entrypoint: lifespan, router mounting, static files |
| `core/` | SQLite writer, path/config resolution, SSH engine |
| `observability/` | Ingest → normalised events pipeline, retention |
| `collectors/` | ARP, MAC tables, MAC history, subnet scanner |
| `routers/` | One FastAPI router per functional area |
| `services/` | FortiGate, WLC, inventory, provisioners, probes, probe agent, notifications, scheduled triage |
| `security/` | JWT/RBAC/audit, credential encryption, keystore, redaction |
| `ai/` | LLM assistant, config analyzer, MCP server |
| `drivers/` | One driver per vendor, `BaseDriver` as the contract |
| `templates/`, `static/` | Single-page web UI |

Detailed map with responsibilities: [docs/architecture.md](docs/architecture.md) §9.

---

## Requirements and installation

Python **3.11.5+** (`requires-python` in `pyproject.toml` is authoritative). The
Docker image ships 3.11; development happens on 3.14.

**Operating systems.** The central server runs on Linux, Windows or Docker.
The **probe agent is Linux-only, and a Windows agent is not planned** — its
remote management (log tail, restart) is built on systemd and has no
equivalent elsewhere. A site with no Linux host connects through a bastion probe (Mode C) or in
**Direct (central server)** (Mode A) instead; see
[docs/probes.md](docs/probes.md).

Key dependencies:
`netmiko` for SSH
sessions, `fastapi`/`uvicorn` for the web server, `cryptography` for credential
encryption, `pysnmp` for the SNMP poller.

### With `uv` (recommended)

```bash
uv venv
uv pip install -r requirements.txt
```

### With standard `pip`

```bash
pip install -r requirements.txt
```

---

## Running the application

### Locally

```bash
uv run app_server.py     # with uv
python app_server.py     # with standard Python
```

SentinelNet opens the default browser at **`http://localhost:8000/`**.

On first start a setup wizard asks you to create the local administrator
account. Credentials are stored in `users.json` as bcrypt hashes and are never
transmitted in clear text.

Starting a second time while SentinelNet is already running does not fail on
the busy port: it opens the interface of the running instance and exits.

### As a Linux service (systemd)

For running as a background service on Linux (Fedora, RHEL, Ubuntu/Debian), see
the systemd unit and SELinux setup guide in [docs/operations.md](docs/operations.md) §9.

### Password recovery by email

Optional, and off until an SMTP server is configured under **Settings → Mail
server**. Each account can carry a recovery address, set by an administrator
from the Users tab or by the user from **My profile**; an account without one
simply cannot use this path — the link is never sent to a fallback address
such as the SMTP sender. A user changing their own address must type their
current password, and the new address counts only once the confirmation link
mailed to it (valid one hour) is opened: a stolen session cannot point
recovery at someone else's mailbox. An administrator can also mail a reset
link to a user from the Users tab without ever knowing the password.

The link is built from the configured public base URL (`SENTINELNET_BASE_URL`,
or *Public base URL* in the advanced settings), never from the request's `Host`
header. When the server binds to `0.0.0.0` and no base URL is configured, no
mail is sent: there is no reachable host name to put in the link.

Tokens are single-use, valid 15 minutes, and held in memory only — restarting
the server invalidates any pending link. The reply to a recovery request is
identical whether or not the account exists.

### User invitations by email

With SMTP configured, an administrator can invite a colleague from the Users
tab instead of choosing an initial password for them and passing it along. The
invitee opens a link valid for 24 hours and picks their own password.

The account is created only when the invitation is accepted — an invitation
that is never accepted expires and leaves nothing behind. Username and role
come from the invitation, not from the request that redeems it: the address
invited becomes the username, and a redeemer cannot claim a role they were not
offered.

An accepted invitation does not open the console on its own: the account
waits for an administrator to approve it in the Users tab (rejecting it means
deleting it), so an invitation mailed to the wrong address grants nothing.

An administrator creating an account directly can also leave the password
empty and give an email: the user receives a link, valid 24 hours, to choose
their own password, and nobody else ever knows one. An account created with
both a password and an email gets a welcome message with the username, role
and sign-in address — never the password.

### Roles and permissions

| Role | Can |
|---|---|
| `super_admin` | Everything, including creating and managing admin accounts. The first account, and every admin that existed before 0.40.0, is a super_admin; at least one must stay active |
| `admin` | Manage operators and viewers — only inside its own tenants when it is limited to some. Global settings (SMTP, SSO, certificates, updates, tenants, probes, cloud backup, MCP) need an admin with no tenant limit |
| `operator` | Network operations: backup, triage, CLI commands, scans |
| `viewer` | Read only |

Each account below `super_admin` can be limited to some tenants and some
tabs; a `super_admin` is never limited. Every `/api/*` route belongs to a tab and refuses users who do not hold
it. SSO groups map at most to `admin`; `super_admin` is only assigned locally.

### Account and session lifecycle

- **My profile** (the user badge at the foot of the sidebar) shows the account's role, tenant scope and last
  sign-in, and lets the user change their password, set a recovery address
  and **sign out everywhere** — which ends every session of that account at
  once, browsers, scripts and MCP clients alike.
- The Users table shows each account's last sign-in and whether it is waiting
  for approval.
- **Session lifetime** is set under **Settings → Sessions**: idle timeout
  (5-1440 minutes) and maximum duration (1-720 hours), applied without a
  restart. The session renews while the operator works, never on background
  polling alone. Details: [docs/hardening.md](docs/hardening.md) §3.

### Single Sign-On (OpenID Connect)

Optional, configured under **Settings -> Single Sign-On**. Local accounts keep
working: SSO is added alongside them, so a provider outage never locks everyone
out. The issuer must be HTTPS — discovery and the signing keys come from it.

The flow is authorization code with PKCE. Every id_token is verified against
the provider's published keys before any claim is used: signature, issuer,
audience, expiry and the per-login nonce, accepting asymmetric algorithms only.

Two switches default to off, deliberately:

- *Create the account on first sign-in* — with it on, anyone the provider can
  authenticate gets an account, which on a corporate directory is the whole
  address book. Off, an unknown identity is refused and told to contact an
  administrator.
- *Realign the role on every sign-in* — with it on, IdP groups are the source
  of truth and a role set locally is rewritten at the next login.

### Emergency administrator recovery (break-glass)

When every administrator account is locked out or disabled, reset one from the
machine that hosts the installation:

```bash
uv run app_server.py --reset-admin              # first administrator found
uv run app_server.py --reset-admin --user NAME  # a specific account
```

The password is typed interactively and never appears in the shell history.
The account is re-enabled and a password change is forced at the next login, so
whoever ran the recovery keeps no usable credentials. Every reset is written to
`audit.log`. The command needs local read/write access to `users.json` — the
same privilege that would allow editing that file by hand.

### With Docker

Configurations, credentials and backups are stored in a local `data` directory
for persistence.

```bash
docker compose up -d
```

Or run the pre-built official image without cloning the source:

```bash
docker run -d \
  -p 8000:8000 \
  -v ./data:/app/data \
  -e SENTINELNET_DATA_DIR=/app/data \
  --name sentinelnet \
  claudiovidhi/sentinelnet:latest
```

> [!NOTE]
> `claudiovidhi/sentinelnet` is the author's official public image. If you build
> and publish your own customized image, replace `claudiovidhi` with your Docker
> username.

The application is available at **`http://localhost:8000/`**.

---

## Environment variables

All variables are optional. When unset, SentinelNet generates and persists secure
keys in local files (`secret.key`, `jwt_secret.key`).

| Variable | Description | Default |
|---|---|---|
| `SENTINELNET_MASTER_KEY` | Passphrase from which the Fernet key for device-credential encryption is derived (via SHA-256). | `secret.key` file |
| `SENTINELNET_JWT_SECRET` | Secret used to sign session JWTs. | `jwt_secret.key` file |
| `SENTINELNET_ADMIN_USER` | Username used by the `default` credential profile and as a fallback for devices without one. | `Admin` |
| `SENTINELNET_ADMIN_PASS` | Password used by the `default` credential profile and as a fallback. | `admin` |
| `SENTINELNET_ADMIN_SECRET` | Enable secret used by the `default` credential profile and as a fallback. | `admin` |
| `SENTINELNET_DATA_DIR` | Data directory path (inventory, logs, keys). | `./data` |
| `SENTINELNET_HOST` | Server bind address. | `127.0.0.1` |
| `SENTINELNET_PORT` | Listening port. | `8000` |
| `SENTINELNET_NO_BROWSER` | If `true`, does not open the browser at startup (set automatically when the host is `0.0.0.0`). | `false` |
| `SENTINELNET_CORS_ORIGINS` | Comma-separated list of allowed CORS origins. | `http://localhost:8000,http://127.0.0.1:8000` |
| `SENTINELNET_SSL_CERTFILE` | TLS certificate (PEM) for native HTTPS; also requires `SENTINELNET_SSL_KEYFILE`. Relative paths resolve inside `SENTINELNET_DATA_DIR`. | HTTP |
| `SENTINELNET_SSL_KEYFILE` | TLS private key (PEM) for native HTTPS. | HTTP |

Observability listener variables (`SENTINELNET_OBS_*`) are documented in
[docs/operations.md](docs/operations.md) §3.

> **Panel exposure:** never expose the management panel over HTTP on untrusted
> networks. Full guidance on native TLS and reverse proxies:
> [docs/hardening.md](docs/hardening.md).

---

## Remote sites (multi-site)

SentinelNet manages multiple sites over VPN from a single central server, in
**Direct (central server)** (Mode A, SSH over VPN) or **probe agent** mode (a remote
agent that connects outbound and receives commands from a queue). The agent
requires a Linux host; central does not. Full deployment guide:
[docs/probes.md](docs/probes.md).

---

## MCP server — using SentinelNet from an external LLM client

SentinelNet exposes its data
as an **MCP server** (Model Context Protocol) over stdio. Any compatible client
(Claude Desktop, LM Studio, Cline, …) can query the inventory, network map, MAC
tracker and config analyzer, run CLI commands and generate day-0 configuration —
with authorization (roles, tenants, command blacklist) always enforced
server-side.

The bridge runs on the client's machine and talks HTTP to a **running**
SentinelNet server, so start SentinelNet first and point `SENTINELNET_URL` at
the port it listens on. It works with any client that launches MCP servers
over stdio: Claude Desktop, Claude Code, Cursor, VS Code, Cline, LM Studio,
Continue, Windsurf and others.

Claude Desktop reads `claude_desktop_config.json` (*Settings → Developer →
Edit Config*; on Windows `%APPDATA%\Claude\`, or
`%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude\` for the Store
build); other clients take the same `command`/`args`/`env` triple in their
own MCP settings. The dashboard's **MCP Server** tab prints the right block
for the install it runs from. Otherwise pick one:

**Windows installer (`SentinelNet.exe`)** — the exe embeds the bridge behind
`--mcp`, no Python needed:

```json
{
  "mcpServers": {
    "sentinelnet": {
      "command": "C:\\Program Files\\SentinelNet\\SentinelNet.exe",
      "args": ["--mcp"],
      "env": { "SENTINELNET_URL": "http://127.0.0.1:8000" }
    }
  }
}
```

**From the repository** — use the project's virtualenv interpreter, by full
path:

```json
{
  "mcpServers": {
    "sentinelnet": {
      "command": "C:\\path\\to\\SentinelNet\\.venv\\Scripts\\python.exe",
      "args": ["C:\\path\\to\\SentinelNet\\ai\\mcp_server.py"],
      "env": { "SENTINELNET_URL": "http://127.0.0.1:8000" }
    }
  }
}
```

On Linux/macOS the interpreter is `/path/to/SentinelNet/.venv/bin/python`.
Do not write a bare `"python"`: the client does not inherit your shell or
virtualenv, and on Windows `python` often resolves to the Microsoft Store
alias, which prints *"Python was not found"* and exits — the client then logs
only *"Server transport closed unexpectedly"*. In JSON every Windows backslash
is doubled. Fully quit the client (tray icon too) after editing the file.

### Signing in — no password in the config

The config above holds no credentials. The first time the client starts the
bridge, the browser opens SentinelNet's consent page (`/mcp/authorize`): it
names the client and the computer asking ("Claude Desktop wants to access
SentinelNet"), shows who is signing in, and lists what the client will be
able to do. Sign in there (password or SSO), then **Authorize** or
**Cancel**; cancelling stops the bridge at once. An operator or admin can
tick **Read-only** (on by default): the client then acts as a viewer whatever
the user's role, so the model cannot run commands. An admin who keeps **Read-only** can also
tick **Allow proposing Blueprint drafts**: the client may then call
`blueprint_propose`, which only appends operations to an organization's
Blueprint draft for an admin to review. The page counts down the
five minutes the bridge waits and says so when the request has expired.

The bridge keeps the resulting revocable grant in the OS keychain (Windows
Credential Manager, macOS Keychain, Linux Secret Service); later starts use it
silently. Grants are listed, with their client, computer and read-only flag,
and revoked in the **MCP Server** tab; *Sign out everywhere* ends them too.

Not every client or host supports every step, so each has a fallback:

| Situation | What happens / what to do |
|---|---|
| Client supports `tools/list_changed` (Claude Desktop, VS Code, Cursor, …) | The tools appear by themselves as soon as you approve. |
| Client ignores it | Until approval it shows one tool, `sentinelnet_login`, which reopens the page and tells the model what to say. After approving, reload the MCP tools or restart the client. |
| Sign in ahead of time, from a terminal | `SentinelNet.exe --mcp --login` or `python ai/mcp_server.py --login` (with `SENTINELNET_URL` set). Then start the client. |
| No keychain (headless Linux, containers) | `--login` prints the grant; put it in the config as `SENTINELNET_TOKEN`. Still revocable from the MCP Server tab. |
| No browser on that machine | Run `--login` on any machine that reaches the server, then use `SENTINELNET_TOKEN` as above. |
| Keep the old way | `SENTINELNET_USERNAME` + `SENTINELNET_PASSWORD` still work and take precedence. Prefer a dedicated *viewer* account. |

The sign-in uses `127.0.0.1:38461` for the browser to hand the grant back to
the bridge; nothing else listens there, and only for the minutes of the
sign-in.

**Testing the bridge by hand.** Before blaming the client, feed the bridge two
messages from a terminal, with the same `SENTINELNET_URL` you put in the
config (if it has never been authorized, the browser opens first):

```powershell
$env:SENTINELNET_URL = "http://127.0.0.1:8000"
$init = '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}'
$list = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# installed exe
$init, $list | & "C:\Program Files\SentinelNet\SentinelNet.exe" --mcp
# repository
$init, $list | .\.venv\Scripts\python.exe ai\mcp_server.py
```

- Reply to `id: 0` (`"protocolVersion": ...`) → the bridge starts; if the
  client still fails, the problem is the `command`/`args` in its config.
- Reply to `id: 1` listing only `sentinelnet_login` → not authorized yet:
  approve in the browser, or run `--login`.
- Reply to `id: 1` with the full `tools` array → sign-in and URL are right.
  An empty array means the bridge could not reach the server or its grant
  was revoked: it fails closed and exposes nothing.

The client-side log on Windows is
`%APPDATA%\Claude\logs\mcp-server-sentinelnet.log`.

Available tools, by area:

| Area | Tools |
|---|---|
| **Diagnosis** | `diagnose_client` — the L2+L3 report for one client; prefer it over the per-device tools when the question is about a client rather than about one box |
| Inventory & topology | `list_devices`, `get_network_map`, `get_port_channels`, `list_probes` |
| Identity & location | `locate_mac`, `search_mac`, `mac_to_ip`, `client_map`, `endpoint_inventory`, `arp_scan` |
| FortiGate | `fortigate_status`, `_interfaces`, `_arp`, `_dhcp_leases`, `_device_inventory`, `_policies`, `_policy_stats`, `_firewall_addresses`, `_firewall_policy_objects`, `_firewall_services`, `_policy_lookup`, `_sessions`, `_routes`, `_traffic_logs`, `_wifi_clients`, `_managed_aps`, `_full_config`, `_diagnose_client` |
| Cisco WLC | `wlc_status`, `_ap_summary`, `_client_summary`, `_client_detail`, `_wlan_summary`, `_rogue_aps`, `wlc_diagnose_client` |
| Config & ops | `analyze_config`, `get_triage_status`, `send_cli_command` |
| Provisioning | `generate_switch_config` |
| Policy & hygiene | `policy_trace`, `policy_findings`, `simulate_policy_change`, `firewall_hygiene` |
| Blueprint | `blueprint_get`, `blueprint_propose` |
| Vulnerabilities | `cve_priority`, `cve_for_device`, `search_vulnerabilities` |
| Config drift | `drift_summary`, `drift_versions`, `drift_diff` — operator account required |
| Ports & routing | `interface_errors`, `interface_errors_port`, `get_routes`, `trace_route` |
| Classification | `get_device_classification` |
| Observability | `linux_health` — **disabled by default**, enable it in the MCP Server tab |

Write tools require an *operator* account; use a *viewer* account for read-only
access. The list above is the catalogue — what a given client actually sees is
whatever the MCP Server tab leaves enabled.

The dashboard's **MCP Server** tab (admin) provides setup guidance, a
ready-to-copy JSON snippet, and control over which tools are exposed to clients —
disabled tools disappear from the list and every call to them is rejected.

---

## Credential security

`inventory.db` (inside the `data/` directory, excluded whole via `.gitignore`)
holds organizations, locations and active/decommissioned device inventory with
Fernet-encrypted credentials (CSV is import/export only). Before publishing the
repository, run `uv run python scripts/check_no_private_data.py` and verify
these state files under `data/` are excluded:

- `inventory.db` — organizations, locations and inventory with encrypted credentials
- `backup-config/` — device running-configs and OT project vault
- `detected_versions.json` — triage state cache
- `probes.json` — configured probes and agent tokens
- `secret.key` / `jwt_secret.key` — local cryptographic keys
- `users.json` — local user accounts, roles and permissions

---

## License

Copyright (C) 2026 Claudio Vidhi. Licensed under the
[GNU Affero General Public License v3.0 only](LICENSE), with the additional
terms in [NOTICE](NOTICE). Licenses of bundled third-party components:
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

What this means in practice: you can run, study, modify and redistribute
SentinelNet freely, including inside a company. If you distribute a modified
version — or let anyone use one **over a network** (AGPL section 13) — you must
release its complete corresponding source under the same license.

Versions up to and including 0.38.0 were released under the Apache License 2.0
and remain available under it. That grant cannot be revoked; it does not extend
to later versions.

**Commercial license**: if AGPL section 13 is incompatible with your product,
a commercial license is available. Contact claudiovidhi7@gmail.com.

"SentinelNet" is an unregistered trademark. The license covers the code, not
the name: a fork needs written permission to use it.
