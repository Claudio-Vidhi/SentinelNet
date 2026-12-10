# IP investigation — Phase B: observed activity from the FortiGate API

Status: implemented on Dev (unreleased, ships with 0.71.0). Phase A
(`ip-investigation-phase-a.md`) answers what each IP is *allowed* to do from
the backups; Phase B answers what each IP *did*, from the tenant's FortiGates
reached through the REST API. FortiGate only.

## Question it answers

"Did 192.0.2.10 do something suspicious in the last 24 hours?" — answered with
observed facts (connections, bytes, denies, UTM detections), never with a
verdict. No finding says "compromised"; every one carries the log rows it rests
on. No evidence is reported as **no evidence**, never as "nothing suspicious".

## API

`POST /api/ip-investigation/activity` — body
`{"ips": [...], "tenant": "", "window": "1h" | "24h" | "7d"}` (default `24h`).

- `ActivityRequest` subclasses Phase A's `InvestigationRequest`: same IPv4,
  1–10, dedup validator. `window` is a `Literal`, anything else is 422.
- Same tenant scope as Phase A (`assert_group_allowed` + `devices_in_scope`),
  plus `assert_device_allowed(user, ip, tenant)` on every FortiGate queried.
- Separate endpoint so Phase A stays fast and offline. The UI runs it on
  demand ("Check activity (API)" + window select).
- Nothing is persisted. Rows are aggregated in memory and only summaries and a
  handful of sample rows go back. No log row is written to disk or logged.

## Devices

The tenant's FortiGates (vendor `fortinet`/`fortigate`). Per device, status:

| status | when |
|---|---|
| `ok` | API token configured, queried |
| `not_connected` | no API token in the token store — listed, not skipped |
| `agent_probe` | the device sits behind a probe in agent mode |

**Agent sites (decision).** ADR-0008's relay is asynchronous (the agent polls
every ~60 s) and its allowlist covers `log/*/traffic/forward` only. Relaying
16 log queries per IP would need eight new allowlist entries and a
queue/collect round trip the synchronous endpoint cannot wait for. Phase B
does not widen the allowlist or build a new transport: those FortiGates are
reported as `agent_probe` with a limit. Revisit together with ADR-0008 if remote
sites need it.

Direct REST goes through `fortigate_service.api_get` → `api_request`, the same
path every other FortiGate feature uses. No SSH fallback for logs.

## Sources, per FortiGate

1. **Live sessions** — `fortigate_service.get_sessions(device, src_ip=ip)` and
   `dst_ip=ip` (existing function, 100-row cap each; it keeps its own SSH
   fallback, which is sessions, not logs).
2. **Logs** — `GET log/{source}/{type}` through the existing `_log_search`
   (asynchronous search, polled until `ready`), filtered `srcip==IP` and, in a
   second query, `dstip==IP`; traffic types also get `subtype==<subtype>`
   (the path subtype alone does not restrict, see
   `docs/reference/fortios/logging.md`). Types: `traffic/forward`,
   `traffic/local`, `ips`, `virus`, `webfilter`, `dns`, `app-ctrl`, `anomaly`.
   - Source: `disk` → `fortianalyzer` → `memory`, probed once with
     `traffic/forward rows=1`. First source that answers **with rows** wins;
     if every answering source is empty the first answering one is used. The
     chosen source is reported per firewall.
   - Window: client-side cut on `eventtime` (seconds, or ms/µs/ns on newer
     builds, normalised) or `date`+`time`. Range filters are HTTP 500 on
     7.4, so no server-side time filter; rows come newest first.
   - Cap: `ROW_CAP` = 1000 rows per type per direction per IP. Hitting the
     cap before the window start is a `logs_truncated` limit with the oldest
     time covered.
   - A type that errors (feature not licensed, 404 on that build) is a
     `log_type_unavailable` limit, once per firewall and type.
   - Time budget per firewall (`FIREWALL_BUDGET_S`); queries past it are
     skipped and reported.
3. **Local events** — rows of SentinelNet's own `events` table (ingested
   syslog/observability) where `src_ip` or `dst_ip` is the IP, in the window,
   filtered by the tenant scope. Shown as a separate table; not fed into the
   findings, because the same flow can also be in the FortiGate log and would
   be counted twice.

## Summaries per IP and firewall

Top destinations (from rows where the IP is the source: dst ip, port, proto,
sent/received bytes, count, internet vs internal by `ipaddress.is_global`),
top countries (`dstcountry`, `Reserved` dropped), denied counts out/in,
security events (time, type, level, action, attack/virus/url/qname/category),
current sessions count.

## Findings

Thresholds are module constants in `services/ip_activity.py`. Each finding
carries `evidence`: log type + up to 5 sample rows (time, dst, port, action).

| Id | When | Severity |
|---|---|---|
| `activity_scan` | > `SCAN_HOSTS` (50) distinct destination hosts, or > `SCAN_PORTS` (20) distinct ports to one host | medium |
| `activity_denied` | > `DENIED_MIN` (100) denied connections started by the IP | low |
| `activity_risky_outbound` | accepted traffic to a global IP on 445/3389/23/25 | high |
| `activity_security_event` | any IPS/AV/anomaly row, DNS filter block/redirect or botnet match, web filter block | from log level |
| `activity_large_upload` | > `LARGE_UPLOAD_BYTES` (500 MB) sent to one global destination | medium |
| `activity_anonymizer` | app category `Proxy` or an app name matching Tor/proxy/anonymiser | medium |

## Limits (always explicit)

`no_evidence` (no source returned a row for the IP — not "nothing suspicious"),
`logs_truncated`, `memory_logs` (memory logs are short-lived), `no_log_source`,
`log_type_unavailable`, `time_budget`, `sessions_unavailable`, `agent_probe`,
`not_connected`, and Phase A's same-segment wording (`ipiFSameSegment`). When
the Phase A result for the same IP is on screen and says `not_logged`, the UI
adds that activity through those policies is missing by configuration.

## Tests

`tests/test_ip_investigation_activity.py`: REST layer mocked
(`fortigate_service.api_get`, `get_sessions`) with RFC 5737 / private rows;
each finding fires and stays silent at its boundary; source fallback; no token
→ `not_connected`; no rows → `no_evidence`; validation 422; 401; 403 other
tenant.

## Out of scope

Agent-site relay, FortiAnalyzer direct API, other vendors, persistence or
scheduling, external reputation lookups, IPv6.
