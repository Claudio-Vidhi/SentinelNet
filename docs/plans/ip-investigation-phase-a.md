# IP investigation — Phase A: exposure from the backup

Status: implemented, released in 0.71.0. This is the original design: phases B
to E extended it (`ip-investigation-phase-b.md` to `-e.md`), and where they
differ from this page, they win. In particular PAN-OS now gets the profile and
logging findings (Phase C), and the published and inbound probes are wider
(Phase D).

## Question it answers

A customer asks: "did 192.0.2.10 and 192.0.2.11 do something suspicious, to
the internet or to other servers?"

Phase A answers the half a backup can answer: **what each IP is allowed to do,
which security controls inspect it, and whether any traffic of it is logged.**
It never claims what the IP *did*. Every finding is worded as exposure
("can reach", "is published", "is not logged"), never as behaviour.

## Reuse — almost nothing new is parsed

| Need | Already exists |
|---|---|
| Freshest backup per device, tenant check | `routers/policy_test.py::_load_device_backup_detail` (`assert_device_allowed` + `config_analyzer._find_freshest_backup`) |
| Rules with resolved addresses (groups, VIP `mappedip`), services, interfaces, routes | `services/policy_test/*` → `parse_fortios_config`, `parse_panos_config`, `parse_junos_config`, `parse_ios_config` |
| First-match evaluation of a flow along the routed path | `services/policy_test/engine.py::evaluate(env, Flow)` |
| Interface that owns an IP | `engine._find_interface`, `env.interfaces` |
| Per-policy UTM status / IPS sensor | `FortiOSPolicyEnvironment.policy_ips` |
| "Logs leave the unit" check | `services/netsec_audit/rules.py` (FortiAnalyzer / syslog / FortiCloud rule) |
| MAC / hostname for an IP | Client Map `arp_entries` |

New parsing, FortiOS only: extend the `policy_ips` dict with `logtraffic`
(default `utm`), `av-profile`, `webfilter-profile`, `dnsfilter-profile`,
`application-list`, `ssl-ssh-profile`. Same dict, extra keys — no rename, so
existing callers are untouched.

## Pipeline

Input: up to 10 IPv4 addresses (the `Cube` model is 32-bit; IPv6 is refused
with a clear message) and the active global tenant.

For each tenant firewall with a parseable backup:

1. **Placement.** Is the IP on a connected subnet of this firewall (it is the
   gateway), reachable through a route (transit), or unrelated (skip the
   firewall)? The firewall list in the result is ordered gateway first.
2. **Identity.** Interface + zone owning the IP; address objects whose cubes
   contain it, most specific first (a `/32` named `srv-db01` says more than
   `LAN_all`); VIPs whose `mappedip` is the IP; Client Map MAC/hostname if
   present, otherwise "not resolved" — never an error (VMs behind a hypervisor
   or a core-switch gateway often have no MAC here).
3. **Matching rules.** Every enabled rule where the IP is in source or
   destination, tagged `explicit` (a non-any object contains it) or `via any`.
   This is the inventory; it does not by itself decide reachability.
4. **Probe flows.** Reachability is decided by `evaluate()`, so rule order,
   shadowing and routing are honoured. Fixed probe set:
   - outbound to the internet: `IP → 203.0.113.1` (TEST-NET, falls on the
     default route) on TCP 22, 23, 25, 53, 80, 443, 445, 3389 and UDP 53;
   - lateral: `IP → first host of each other interface subnet` on TCP 22,
     23, 445, 3389, 5985;
   - inbound: for each VIP mapping to the IP, `203.0.113.1 → extip` on the
     VIP's mapped ports.
   Each probe records verdict, deciding policy id, NAT, and that policy's
   security profiles and `logtraffic`.
5. **Findings.** Deterministic rules over the probe results (below).

Cost: ≤ 10 IPs × firewalls × ~30 probes. The engine is in-process and cheap;
no caching in Phase A.

## Findings

Each finding carries: severity, firewall, the policy id(s) it rests on, and
one sentence of evidence. Nothing without a policy id or config line behind it.

| Id | When | Severity |
|---|---|---|
| `outbound_any` | internet probe on every tested port allowed by a rule with service ALL | high |
| `outbound_risky` | 445, 3389, 23 or 25 to the internet allowed | high |
| `dns_any` | DNS to the internet allowed (not only to internal resolvers) | medium |
| `published` | IP is a VIP target; lists ports; high if the policy has no IPS sensor | medium/high |
| `lateral_admin` | admin ports to another zone allowed | medium |
| `broad_rule` | an allowed probe is decided by a rule with any address, any service and `any` on at least one interface side | medium |
| `no_inspection` | an allowing policy has no IPS/AV/webfilter/DNS filter | medium |
| `not_logged` | an allowing policy has `logtraffic disable` (or `utm` with no UTM) | high — Phase B will be blind here |
| `no_log_destination` | firewall sends logs nowhere off-box | medium |
| `same_segment_invisible` | always, once per IP | info |

`same_segment_invisible` states the limit explained to the customer: traffic
to hosts in the same VLAN or on the same hypervisor never crosses the
firewall, so "other servers" is answered only for servers in other zones.

Non-FortiOS vendors get steps 1–4 and the reachability findings; the
profile/logging findings show "not evaluated for this vendor" rather than
silently passing.

## API

`POST /api/ip-investigation` — body `{"ips": ["192.0.2.10", ...]}`.

- Validation at the boundary: 1–10 entries, `ipaddress.IPv4Address`, dedup.
- Tenant: devices come from the global tenant selection; each one still goes
  through `assert_device_allowed`. A firewall without a backup is listed as
  "no backup" in the response, not skipped silently.
- Response, per IP: `identity`, `firewalls[]` (placement, backup timestamp,
  matching rules, probe results), `findings[]`, `limits[]`.

Service in `services/ip_investigation.py`; router in
`routers/ip_investigation.py`. The router reuses
`_load_device_backup_detail` (move it to a shared spot only if importing it
from the policy_test router proves awkward).

## UI

New secondary panel `tab-ip-investigation` in the Routes group, next to
`tab-policy-test` (`navRoutes` `data-tabs`). Lazy script
`static/js/ip-investigation.js` registered in `LAZY_TAB_SCRIPTS`.

- One textarea (IPs, one per line or comma separated) with a label, a Run
  button bound by id.
- Per IP: identity card, findings list (severity, firewall, policy id linking
  to the Policy test trace of that flow), collapsible probe matrix
  (rows = destination class, columns = ports, cell = allow/deny + policy id).
- Banner with backup age per firewall and the Phase A wording: "exposure from
  configuration, not observed activity".
- All strings through `tr()`, both languages; no inline handlers.

## Tests

- Fixture FortiOS config (RFC 5737 / private addresses only) with: a server
  behind a VIP, an any→any rule, a policy with `logtraffic disable`, a deny
  that shadows an allow. Assert each finding fires exactly where expected and
  that the shadowed allow does **not** produce a finding.
- PAN-OS fixture: reachability findings present, profile findings marked
  "not evaluated".
- Validation: 11 IPs → 422, IPv6 → 422, garbage → 422.
- `TestClient` smoke: unauthenticated 401, other-tenant device 403.
- Existing suites cover the frontend rules (`test_lazy_tab_scripts`,
  i18n, a11y).

## Out of scope (Phase A)

Logs, live sessions, policy hit counters, external reputation lookups,
.docx export, IPv6, hypervisor-uplink detection by virtual-NIC OUI.

Version bump: MINOR (new tab).
