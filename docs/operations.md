# Operations runbook

What you need when something breaks and the code doesn't tell you. Installation
and environment variables are in [../README.md](../README.md); safe exposure is
in [hardening.md](hardening.md).

---

## 1. Where things live

All state lives in **one** directory, resolved by
[core/data_config.py](../core/data_config.py):

```
SENTINELNET_DATA_DIR       if set
%ProgramData%\SentinelNet  installed exe, if that folder exists
./data                     otherwise (relative to the process CWD)
```

It is not the executable's directory: an exe launched from another folder looks
for `data/` next to *that*. First thing to check when "the data disappeared".

| File | Contents |
|---|---|
| `inventory.db` (+ `-wal`, `-shm`) | Organizations, locations, active and decommissioned hosts with Fernet-encrypted credentials (legacy CSV/`groups.json` migrated once to `*.pre-sqlite`) |
| `observability.db` (+ `-wal`, `-shm`) | Syslog, poller snapshots, events (plus the legacy incident tables of an older install) |
| `mac_history.db` | MAC position history, ARP |
| `redundancy.db` | HA group state |
| `device_meta.db` | Manual device classification (category, name, vendor, model, HA group per tenant and node) and the per-vendor model catalogue. Replaces `device_categories.json` / `device_models.json`, imported once and left as `*.migrated` |
| `users.json` | Local accounts, bcrypt |
| `probes.json` | Probes and agent tokens |
| `app_settings.json` | GUI configuration (observability, suppressions, per-tenant telemetry / OT Safe Mode, sessions, SMTP, SSO, AI profiles) |
| `fortigate_tokens.json` | FortiGate API tokens, encrypted |
| `secret.key` / `jwt_secret.key` | Local cryptographic keys |
| `ssh_known_hosts` | Pinned device and bastion SSH host keys |
| `demo-mode` | Marker redirecting runtime to `<DATA_DIR>/demo` |
| `detected_versions.json` | Firmware triage cache |
| `audit.log` | Security log, rotating |
| `error_log.txt` | SSH engine exceptions |
| `backup-config/<group>/<vendor>/` | Device running-configs and SHA-256 OT project vault (`_ot_vault/`) |

`secret.key`, `jwt_secret.key`, `users.json`, `probes.json`, `inventory.db`,
`ssh_known_hosts` and `mac_history.db` get restrictive ACLs at creation (best
effort: `icacls` on Windows, `chmod 600` elsewhere).

**One-time migration:** state files found in the CWD are moved into `DATA_DIR`
on first start. If a file exists in both places, `DATA_DIR` is authoritative.

---

## 2. Logs and diagnostics

| Where | What's in it |
|---|---|
| Process stdout/stderr | Startup, listeners, tasks, poller errors |
| `audit.log` | Logins, CLI commands, blacklist bypasses, config changes, quarantined exporters |
| `error_log.txt` | `core_engine` exceptions (SSH, backup, triage) |
| `GET /api/observability/health` (**admin**) | Active listeners, in-process metrics, DB size |

`/health` is the first place to look for observability: it tells you whether
listeners are up, how many packets were dropped and why. Counters worth reading:

| Metric | Meaning |
|---|---|
| `dropped_queue_full` | Ingest faster than the writer: queue saturated |
| `dropped_unknown_exporter` | Syslog sender not in inventory (§4) |
| `parse_errors{proto=…}` | Malformed datagrams, per protocol |
| `listener_bind_failed` | Port busy or privileged |
| `writes_dropped_error` | Payloads rejected by the writer after rollback |

---

## 3. Observability: enabling and changing it

Everything is off by default, everywhere. The master switch turns on the syslog
listener and the FortiGate REST poller. The SNMP, host-health and L2 pollers
stay off until given an interval, because they query devices with a credential
and must not start on their own.

Precedence: **environment variables > `app_settings.json` > defaults**.

```
SENTINELNET_OBS_ENABLE=1          # master switch
SENTINELNET_OBS_BIND=127.0.0.1    # 0.0.0.0 requires explicit opt-in
SENTINELNET_OBS_SYSLOG_PORT=5514   SENTINELNET_OBS_SYSLOG_ENABLE=1
SENTINELNET_OBS_API_POLL_S=300     # 0 = off
SENTINELNET_OBS_SNMP_POLL_S=0      # 0 = off (default)
SENTINELNET_OBS_LINUX_POLL_S=0     # Linux and Windows host health, 0 = off (default)
SENTINELNET_OBS_L2_POLL_S=0        # scheduled ARP/MAC collection, 0 = off (default)
```

NetFlow, IPFIX and sFlow are not collected since 0.65.0. Leftover
`SENTINELNET_OBS_{IPFIX,NETFLOW,SFLOW}_*` variables and `ipfix_*` / `sflow_*` /
`netflow_*` keys in `app_settings.json` are ignored.

From the GUI: `GET/POST /api/observability/config` (admin), settings tab.
**Applied hot, no process restart**: `apply_obs_config()` is idempotent,
computes the diff against active listeners and does stop-before-start for the
same name — mandatory on Windows, which won't allow double-binding a port.

A failed bind **does not stop the app**: metric, state in `listener_status`,
error log, listener skipped.

### Retention

Hourly job, DELETEs batched at 5000 rows to avoid holding long locks.

| Table | Default | Variable |
|---|---|---|
| `events` | 30 days | `SENTINELNET_OBS_RETENTION_FLOWS_DAYS` (historical name) |
| `api_observations` (raw REST/SNMP snapshots) | 30 days | `SENTINELNET_OBS_RETENTION_FLOWS_DAYS` |
| `iface_counter_reads` (on-demand error reads) | 30 days | Same |
| `policy_hit_snapshots` (firewall policy counters) | 45 days | Fixed |
| `syslog_events` | 7 days | `SENTINELNET_OBS_RETENTION_SYSLOG_DAYS` |
| `evidence`, `incident_conclusions`, `incidents` (legacy, only where an older database still has them) | 90 days | `SENTINELNET_OBS_RETENTION_EVENTS_DAYS` |

The notification send history (`notify_log`) is pruned separately by the
notification loop, after 30 days.

The incidents engine was removed in 0.65.0: new databases do not create its
tables, and in an older one every row ages out on its last activity, open
incidents included, since nothing can resolve them any more.
`siem_suppressions` is outside retention: suppressions outlive the event they
point at (harmless orphan rows).

---

## 4. Symptoms and causes

### "The Traffic tab / syslog search is empty"

In order:

1. Does `/health` say observability is off, or zero listeners? The UI banner
   already states this — absence of data must not be silent.
2. Is `dropped_unknown_exporter` climbing? The sending device is **not in
   inventory** under that IP. Check `quarantined_exporters` and the audit log.
   This is the most common case: syslog gets configured on the device before the
   device is registered.

   **Before adding it to inventory, look at the IP itself.** If the quarantined
   address is the *server's own* address, or a router's, it is not the sender
   — a NAT rewrote the source address in transit. The give-away: the device is
   already in inventory under its real IP, and a second, different IP keeps
   getting quarantined. Typical setup that produces it — a hypervisor NAT
   network:

   | | |
   |---|---|
   | Host (SentinelNet) | `192.0.2.10` on the LAN, `198.51.100.1` on the NAT network |
   | Sending VM | `198.51.100.20`, in inventory |
   | Listeners bound to | `192.0.2.10` only |

   The VM has to send to `192.0.2.10`, so its packets cross the NAT device,
   which rewrites the source to the host's own address — and that is what gets
   quarantined. Fix by removing the NAT from the path: bind the listeners to
   `0.0.0.0` and point the device's syslog at `198.51.100.1`, the interface it
   reaches directly. The source IP then stays `198.51.100.20`.

   **Never register the NAT-rewritten address as a device.** It would attribute
   the logs of everything behind that NAT to a device that does not exist, and
   expose them to the wrong tenant — precisely the damage the drop prevents
   ([ADR-0005](adr/0005-strict-tenant-attribution.md)).
3. Is `parse_errors` climbing? Unsupported protocol version or vendor.
4. `listener_bind_failed`? Port busy (another instance, or the exe running while
   you run tests) or privileged.
5. No metric moving at all? The device isn't sending, or the UDP traffic isn't
   arriving. Verify from the device, not from here.

### "A port shows as expected instead of down"

Active suppression on the entity? `app_settings.json` → `suppressions`, and
remember a device-level suppression covers **every** one of its interfaces.

### "The exe can't find its data / starts from scratch"

`SENTINELNET_DATA_DIR` unset and the CWD differs from the previous launch. See
§1.

### "The app is slow or the WebSocket terminal stalls"

Almost always synchronous `sqlite3` on an async path. Check:

```sh
grep -rn "get_observability_connection" routers/ observability/ingesters/ app_server.py
```

Only migrations and tests should show up. See
[CONTRIBUTING.md](../CONTRIBUTING.md) §3.

### "Observability refuses to start"

`SchemaTooNewError`: the database declares a schema version newer than the code
— typically an exe downgrade over a `DATA_DIR` already used by a newer build.
Fatal on purpose: better not to start than to write to an unknown schema. Fix:
put the newer build back, or start from a fresh `observability.db`.

### "Triage reports `auth failed` on devices whose credentials are right"

Too many simultaneous SSH logins trip AAA rate limits (TACACS/RADIUS) or the
device's own login throttle, which then refuse valid credentials. Every triage
path — group run, row button, bulk selection, agent — shares at most
`TRIAGE_MAX_CONCURRENT` (3, `core/core_engine.py`) logins; the rest queue. An
`auth_failed` in a group run is retried once, alone, after the batch. A device
still failing after that retry has a real credential or AAA problem.

### "Email notifications don't arrive"

1. **Settings → Mail server** configured? Without SMTP nothing is sent.
2. **Notifications → History**: `failed` carries the SMTP error; after three
   failed attempts an item is dropped. `suppressed` means the same event was
   already sent to that recipient in the last 30 minutes.
3. The user's preferences: event type, minimum severity, tenant filter, quiet
   hours (critical events pass through quiet hours only if that box is
   ticked), digest mode (sent every N minutes, not immediately).
4. `device.down` needs two consecutive failed ping cycles, and ping can be
   switched off per tenant under **Settings → Per-Tenant / Site Telemetry**.

### "A scheduled triage never runs on some devices"

Scheduled triage skips devices whose tenant has triage switched off in the
per-tenant telemetry settings or is in OT Safe Mode. The schedule's history shows totals, successes and errors per run.

### "A CLI command stays `queued` forever"

Agent-mode probe with the agent stopped, or an IP missing from the agent's
**local** inventory. See [probes.md](probes.md) §5.

### "A device refuses every connection after a reinstall (`DeviceHostKeyError`)"

Device SSH sessions pin the host key on first use into `ssh_known_hosts`
(§1) and refuse any different key afterwards — the same protection the
bastion hops and the WS terminal already had. After a device is reimaged,
restored from backup or replaced, its key legitimately changes and every
backup/triage/collection run toward it fails with `chiave SSH diversa` until a
human decides. No credential is sent in the meantime.

Fix, once the change is expected: run the triage from the device's inventory
row, compare the fingerprint, confirm. A replaced device also has a new serial
number, which is confirmed the same way. Both confirmations are audited.

Do **not** script the confirmation: the refusal is also what a
man-in-the-middle looks like, and the decision must stay human.

### "Another organization's device is answering"

Two organizations have a device on the same IP and the active VPN leads to the
other one. Switch VPN and run it again. For such an IP each organization's key
is kept in its own `ssh_known_hosts.org-<hash>` file and is confirmed once, from
the inventory row, with the right VPN up. If a key was confirmed for the wrong
organization, run the triage on **that** row with its own VPN up and confirm
the right key.

Before starting, **Tenant actions → Which customer am I connected to?** names
the customer from the keys already recorded, without logging in.

SNMP polling and FortiGate API calls outside the triage do not check who
answers. Sites behind a bastion or an agent probe do not depend on the VPN of
the central server: prefer them for customers with overlapping addresses.

---

## 5. FortiGate tokens

Stored encrypted in `fortigate_tokens.json`, per IP:
`{"<ip>": {"token_enc": …, "port": 443, "verify_tls": false}}`.

Managed from the admin panel in the provisioner tab: save, remove, test. An
empty token means removal.

Without a token a FortiGate still works over the **SSH fallback**: slower and
with fewer fields, but nothing breaks. If FortiGate views show stale or
incomplete data, check the token state first.

---

## 6. Rebuilding the executable

```powershell
pwsh scripts/build.ps1          # pyinstaller + smoke test
pwsh scripts/build.ps1 -SkipSmoke
```

The smoke test launches `dist\SentinelNet.exe` on port 18443, loopback, UDP
listeners off (so it won't collide with a real instance), and checks it responds
within 60 s. Any HTTP response — 401 included — counts as alive.

**Every new data file must be added to `datas` in `SentinelNet.spec`** and
verified in all three modes: source, exe, Docker. Bundled paths resolve via
`sys._MEIPASS`. A `.sql` or `.json` that works from source and vanishes in the
exe is always this.

### The Windows installer

```powershell
pwsh scripts/build_installer.ps1            # exe + installer
pwsh scripts/build_installer.ps1 -SkipExe   # reuses dist\SentinelNet.exe
```

Produces `dist\SentinelNet-Setup-<version>.exe` (Inno Setup 6: `winget install
--id JRSoftware.InnoSetup`). The version comes from `core/version.py`, never
passed by hand.

**Why it exists.** `DATA_DIR` falls back to `<cwd>/data`, so an exe launched from
a folder keeps `secret.key`, the databases and the configuration backups next to
it. Updating by replacing that folder wipes everything, and without `secret.key`
every saved device password stays encrypted and permanently unreadable.

The installer separates program and data:

| | Location | On upgrade | On uninstall |
|---|---|---|---|
| Program | `C:\Program Files\SentinelNet` | replaced | removed |
| Data | `C:\ProgramData\SentinelNet` | **intact** | **preserved** |

The installed exe finds `C:\ProgramData\SentinelNet` by itself when
`SENTINELNET_DATA_DIR` is unset; the Windows service sets the variable in its own
WinSW XML. Releases up to 0.42.7 wrote it machine-wide (HKLM), which also sent
every source checkout on the same PC to the installed data; the installer now
deletes that value on upgrade.

On first launch the installer asks whether there is a `data` folder from a
previous copy to import (read-only copy from the source). The prompt does not
appear on an upgrade, where data is already present.

`AppId` in `installer/SentinelNet.iss` is fixed: it is what makes Windows treat
a later install as an UPGRADE rather than a second installation. Never change
it.

#### Windows service (optional)

The installer offers "Run SentinelNet as a Windows service", **unchecked by
default**: registering a service modifies the machine and a desktop install does
not need it. Checking it starts the app at boot **and** enables the "Restart
application" button in the panel, because `supervisor()` finally finds something
to bring the process back up. Without a service that button answers 409, by
design: a restart without a supervisor would just be a shutdown.

The wrapper is WinSW (MIT), downloaded with verified hash by
`scripts/build_installer.ps1` and not committed to the repo. It is needed
because a PyInstaller executable is not a Windows service: it does not answer
the SCM, which would kill it with "the service did not respond in time".

`installer/SentinelNet-service.xml` is a template: `{app}` and `{commonappdata}`
are substituted at install time. `workingdirectory` is the DATA folder, never
`{app}`, and the service starts with `SENTINELNET_NO_BROWSER=true` — it runs in
session 0, where opening a browser would leave an invisible process nobody can
close.

The service runs as `LocalSystem`. If the app is later launched manually from its
icon, it detects the busy port and simply opens the UI of the already-running
instance (`_port_in_use` in `app_server.main`).

There is no CI: the build is local, deliberately.

---

## 7. Backup and restore

What to save: the entire `DATA_DIR`. Without `secret.key` the encrypted
credentials in `inventory.db` and the FortiGate tokens are **unrecoverable**;
without `jwt_secret.key` all sessions drop (an annoyance, not a loss).

The SQLite files are in WAL mode: copy them with the process stopped, or via
`sqlite3 … ".backup"`. Copying just the `.db` and leaving behind the `-wal` of a
live process produces a stale backup without telling you.

Restore: stop the process, put the directory back, restart. Migrations are
forward-only and idempotent.

### Pinning the mirror host key

Until `Host key (SHA256)` is filled in, the first connection accepts whatever
key the server presents - a redirected DNS record is then enough to hand the
backup credential to someone else. Pin it once, at setup:

1. Fill in host, user, authentication and remote folder (absolute path, it must
   start with `/`), then Save.
2. Press **Prova connessione / Test connection**. The toast reports the
   fingerprint the server presented, and the field is filled in with it.
3. Check that fingerprint against the server itself
   (`ssh-keyscan -t ed25519 backup.example.net | ssh-keygen -lf -`), then Save.

From then on a server presenting a different key is refused during the
handshake, before any credential is sent. Rotating the server key means
clearing the field, testing again and re-pinning.

### Restoring from the offsite mirror

The mirror is write-only: the app never reads it back. Recovering is a manual,
documented procedure - verify it once, by hand, before you need it.

1. Copy the archive locally:
   `scp -r user@backup.example.net:/srv/backups/sentinelnet ./archive`
2. Inspect `archive/_manifest.json`: `updated_at` is when the copy was last
   refreshed, `encrypted` says whether the files are ciphertext.
3. Rebuild the tree with the script shipped alongside it:

   ```sh
   python archive/restore.py --source archive --target ./restored
   # encrypted archive:
   python archive/restore.py --source archive --target ./restored --key-file fernet.key
   ```

4. Copy what you need back under `backup-config/<tenant>/<vendor>/`. Current
   configs keep their name; previous versions live in `.history/` with their UTC
   timestamp in the filename and are indexed by `<ip>-index.json`.

The Fernet key for an encrypted archive is the one in this install's key store.
Without it the copy cannot be read - which is why enabling encryption comes with
backing that key up separately, offline.

### Unreachable devices (manual config)

A device SentinelNet cannot reach - neither over SSH from the central server
nor through a probe agent - is added by uploading its config: *CSV Import -> Upload
config*. For the chosen vendor the wizard shows the command that turns paging
off and the list of commands to run (the same ones the triage runs by itself).
With session logging enabled in the SSH client, run the commands and upload the
log file.

The server splits the log at every recognized command and stores it in the
triage layout: config first, then the neighbor and inventory sections. A file
with no recognizable commands (for example the `.conf` backup downloaded from a
FortiGate GUI) is stored as is.

The device gets the `manual` transport: no ping, triage, SNMP or CLI session is
ever started towards it, and its status is "manual", never offline. To update
it, upload a new config from its row in *Devices*; every upload is a version in
Config drift.

### Decommissioning and bulk delete

Tick devices in the inventory and use the selection bar:

- **Decommission** moves them to the *Decommissioned* tab. They leave
  polling, triage, ping, backups, alerts, probe-agent sync and the AI tools,
  and keep their credentials. They are stored in the `decommissioned_hosts`
  table of `inventory.db`.
- **Reactivate** (in the *Decommissioned* tab) puts them back unchanged.
- **Delete** removes them permanently, active or decommissioned.

A decommissioned IP cannot be added again to the same tenant (by hand, CSV
import, promotion or move) until it is reactivated or deleted. Every action
is in the audit log and in Device History.

---

## 8. Limits to know before scaling

- **Single-process SQLite writer.** Never `--workers > 1` with observability
  enabled. Observability does not scale horizontally
  ([ADR-0004](adr/0004-single-process-sqlite-writer.md)).
- **UDP ingest is unauthenticated.** Expose it only on trusted management
  networks.
- **Tenant attribution by source IP.** Senders behind NAT need a site relay,
  not UDP opened over the VPN.
- **Flow SIEM deep scan**: up to 20,000 rows parsed in Python per request,
  repeated every 5 s by the live tail. If it becomes a problem, the path is
  materializing the derived fields as columns at ingestion, not optimizing the
  loop ([live-flows-and-siem.md](live-flows-and-siem.md) §9).

---

## 9. Running as a Linux systemd service

### Environment file (`/etc/sentinelnet.env`)

Store process environment in `/etc/sentinelnet.env` (`chmod 644`):

```ini
SENTINELNET_HOST=0.0.0.0
SENTINELNET_PORT=8000
SENTINELNET_NO_BROWSER=true
SENTINELNET_DATA_DIR=/opt/sentinelnet/data

# Optional: Observability listeners
# SENTINELNET_OBS_ENABLE=1
# SENTINELNET_OBS_BIND=0.0.0.0
# SENTINELNET_OBS_SYSLOG_ENABLE=1
# SENTINELNET_OBS_SYSLOG_PORT=5514
```

### Systemd service unit (`/etc/systemd/system/sentinelnet.service`)

```ini
[Unit]
Description=SentinelNet Network Management Service
After=network.target

[Service]
Type=simple
User=sentinel
Group=sentinel
WorkingDirectory=/opt/sentinelnet/app
EnvironmentFile=/etc/sentinelnet.env
ExecStart=/opt/sentinelnet/app/.venv/bin/python app_server.py
Restart=always
RestartSec=5

# Hardening
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=/opt/sentinelnet/data

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sentinelnet
sudo systemctl status sentinelnet
```

### Fedora / RHEL / SELinux notes

1. **EnvironmentFile location**: Systemd (`init_t`) is blocked by default SELinux
   policy from reading files in `/home/`. Always place `EnvironmentFile` under
   `/etc/` (e.g. `/etc/sentinelnet.env`).
2. **Virtualenv binaries under `/home` (`status=203/EXEC`)**: If deploying in a
   user directory (e.g. `/home/admin/...`) instead of `/opt/`, systemd will fail
   to execute the Python interpreter with exit status `203/EXEC` due to SELinux
   `user_home_t` restrictions. Re-label the virtualenv binaries:
   ```bash
   sudo chcon -R -t bin_t /path/to/.venv/bin
   chmod -R 755 /path/to/.venv/bin
   ```
3. **Firewall (`firewalld`)**:
   ```bash
   sudo firewall-cmd --permanent --add-port=8000/tcp
   # Observability ports (if enabled):
   # sudo firewall-cmd --permanent --add-port=5514/udp
   sudo firewall-cmd --reload
   ```

