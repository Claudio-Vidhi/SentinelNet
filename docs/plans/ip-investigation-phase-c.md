# IP investigation — Phase C: customer report and PAN-OS parity

Status: implemented on Dev (unreleased, ships with 0.71.0). Phase A
(`ip-investigation-phase-a.md`) and Phase B (`ip-investigation-phase-b.md`)
produce the results; Phase C turns them into a document for the customer and
brings Phase A's profile/logging findings to PAN-OS.

## 1. Customer report (.docx)

Question it answers, for the customer's IT manager (not a SentinelNet user):
"did these IPs do something suspicious, to the internet or to other servers?"
Read on screen, sent by the MSP engineer.

### Data flow (decision)

`POST /api/ip-investigation/report` — body
`{"lang": "it"|"en", "tenant": "", "computed_at": <epoch>, "exposure": <Phase A
response>, "activity": <Phase B response> | null}`.

- The client posts the results it already shows; the server **only renders**.
  Phase B can take minutes, re-running it for an export is waste, and the
  document then says exactly what the engineer saw.
- Validated at the boundary by `ReportRequest` (pydantic): only the fields the
  renderer reads, everything else ignored. Caps: ≤ 10 IPs, ≤ 20 firewalls per
  IP, ≤ 1000 probes per firewall, ≤ 300 findings / limits per IP, strings
  capped; anything over is 422. IPs must be IPv4.
- Same `require_tab("tab-ip-investigation")` gate; `assert_group_allowed`
  when a tenant is given. Results are client data, so the document says it
  was generated from results computed at `computed_at` and lists the sources
  they came from (backup date per firewall, log source per FortiGate, window).
- Response: the .docx bytes, `Content-Disposition` filename
  `ip-investigation-<yyyymmdd-hhmm>.docx` — never an IP or a tenant name.
- Strings live in Python, both languages, the way
  `services/status_report/docx_render.py` does (`_TXT` pairs); the UI passes
  its current language.

### Content

1. First page: title, the question, scope (IPs, tenant, window, results
   computed at, generated at), method in four sentences (exposure from the
   configuration vs activity observed in the logs), sources table.
2. Per IP: **summary sentence first**, built deterministically —
   "Observed activity: 2 findings (1 high). Exposure: 3 findings (1 high)." —
   never "compromised" or "clean". No Phase B run: "not checked". Phase B ran
   with no rows: "no evidence available". Then identity, observed-activity
   findings with sample log rows, exposure findings with policy ids, limits
   (always: same-segment invisibility, no evidence, not-evaluated vendors,
   truncated logs…).
3. Appendix: probe matrix per IP and firewall; top destinations per IP and
   FortiGate.

Style: the status report's table helper (`docx_render._table`) and cell
shading (`netsec_audit.docx_export._set_cell_background`), Arial and the
product palette as the compliance report. Fonts are not embedded in the file:
neither existing renderer does it, and Arial is present on every reader.

### UI

"Export report" button next to the run buttons, disabled until Phase A
results exist; posts the stored Phase A (and Phase B, if run) responses and
downloads the blob like the NetSec Audit .docx export. Results cleared on
tenant change disable it again.

## 2. PAN-OS parity for Phase A

From the backup, both formats `services/policy_test/panos.py` reads (XML
`<config>` and `set` CLI), per security rule: `log-start` (default no),
`log-end` (default yes), `log-setting` (log forwarding profile),
`profile-setting` (a `group`, resolved through `profile-group` entries, or
individual `profiles`: virus, spyware, vulnerability, url-filtering,
wildfire-analysis, file-blocking). Device level: off-box destinations =
any syslog server profile (`log-settings syslog`) or a Panorama server
(`deviceconfig system panorama-server` or
`panorama local-panorama panorama-server`).

Stored on `PanOSPolicyEnvironment.policy_ips` (rule name → dict with
`profiles`, `log_start`, `log_end`, `log_setting`, `profile_group`) and
`remote_log` (bool), same shape idea as FortiOS's `policy_ips`; existing
callers untouched.

| Finding | PAN-OS rule |
|---|---|
| `no_inspection` | allowing rule has no security profile (directly or via its group) |
| `not_logged` | allowing rule has `log-end no` and no `log-start yes` |
| `no_log_destination` | no syslog profile and no Panorama server; or an allowing rule has no log forwarding profile, so its logs stay on the box (policy ids listed) |
| `published` severity | high when the allowing rule has no vulnerability profile |

Junos and IOS keep "not evaluated".

## Out of scope / later

- **PAN-OS observed activity (Phase B for PAN-OS).** The repo has no PAN-OS
  XML-API client for logs nor API-key storage; it needs both (key store like
  the FortiGate token store, async log query `type=log&log-type=traffic`).
- Cortex Data Lake / Strata Logging Service as a PAN-OS log destination is
  not recognised (counts as no destination).
- Report persistence or scheduling, PDF output.
