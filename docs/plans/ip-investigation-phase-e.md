# IP investigation — Phase E: verification on the device

Status: E1 implemented on Dev (unreleased). E2 is a stub. Builds on Phases A–D.

## Why

Phases A–D state what the backup allows and what the FortiGate API returned,
and list their limits: no ARP data, logs truncated or in memory, probes the
backup cannot settle, policies that do not log, firewalls without a token or
behind an agent, PAN-OS whose activity is never read. An engineer closes those
limits on the device. E1 hands them the commands, already filled in.

## E1 — per-IP command checklist

### Design

`services/ip_checklist.py::build_checklist(phase_a_ip, phase_b_ip | None)` —
pure, deterministic. Called by:

- `POST /api/ip-investigation`: each result gets `checklist` (phase B absent);
- `POST /api/ip-investigation/activity`: the request may carry `exposure`
  (the phase A response of the same IPs, validated by the report models); each
  activity result then gets `checklist` recomputed with what phase B found. The
  UI sends it when the IPs match and replaces the checklist section in place;
- the report renderer, from the exposure and activity it already receives.

No endpoint trusts a checklist sent by the client: it is always recomputed
from the results. The fields it reads are in the report models with caps:
`RptExpFirewall.config_type/interface_ip/vdom/vsys/internal_nets`
(≤ `MAX_INTERNAL_NETS` = 20) and `RptProbe.src/dst/ingress/from_zone/to_zone`.

Texts: Python, both languages per item (`{"it", "en"}`), next to the report
strings. The report renders server-side and the panel shows what it receives,
so each sentence has one source; the UI's own i18n keys cover only the chrome
(heading, badges, copy, subgroup names).

Phase A adds per placed firewall: `interface_ip` (the firewall's address on the
interface facing the IP: ping source), `vdom` (FortiOS: the `#vdom=<name>` line
`manual_config.to_backup` writes on a multi-VDOM console upload — the same
context the per-section commands use), `vsys` (PAN-OS: the vsys of the rules
deciding the IP's probes), `internal_nets` (other connected subnets, named by
the object that is exactly that subnet, else by interface, with zone), and per
probe `ingress`, `from_zone`, `to_zone`.

Output, per IP: one group per firewall that is gateway or transit for it
(FortiOS, PAN-OS), then a switch group:

```
{firewall, hostname, vendor, vdom, vsys,
 items: [item], hunt: {internet: [item], internal: [item]}}
item = {id, vendor, kind: read_only|active, title{it,en}, why{it,en},
        note{it,en}|null, commands[], stop[], refs[]}
```

`refs` names the limit/finding that triggered the item (gap checks) or the
phase B finding it corresponds to (hunt). Active items carry a note with time
and scope and the command that stops them. On a multi-VDOM FortiGate every CLI
block is wrapped in `config vdom` / `edit <vdom>` / `end`; the REST lookup gets
`&vdom=<vdom>`. No other `config`/`set`/`edit` line ever appears (tested).

### Gap-driven checks (trigger → item)

| Trigger | Item | FortiOS | PAN-OS |
|---|---|---|---|
| gateway, and no ARP table shows the IP (not_present_now, ARP unread, not queried, phase B not run) | `arp` | `get system arp`, `diagnose ip arp list` | `show arp all` |
| same | `ping` (active, stop Ctrl+C) | `execute ping-options source <intf-ip>`, `execute ping <ip>` | `ping source <intf-ip> host <ip>` |
| gateway, MAC unknown (Client Map and phase B ARP) | `identity` | `diagnose user device list` (≤ 7.0), `diagnose user-device-store device memory list` (7.2+), `execute dhcp lease-list` | `show user ip-user-mapping ip <ip>` |
| gateway or transit | `sessions` | session filter src / dst + list | `show session all filter source/destination` |
| probe UNKNOWN, or allowing policy of a high finding (≤ 5) | `lookup-n` | REST `monitor/firewall/policy-lookup` (GUI Policy Lookup) | `test security-policy-match from <zone> to <zone> …` |
| a fired finding cites policies (≤ 10) | `hits` | `diagnose firewall iprope show 100004 <id>` | `show rule-hit-count vsys <vsys> rule-base security rules all` |
| phase B not run / not queried / agent / no token / no_evidence / truncated / memory / no source / type unavailable / time budget | `logs` | `execute log filter …` srcip then dstip | `show log traffic|threat src/dst in <ip>` |
| `not_logged` fired | `trace` (active, stop `diagnose debug disable` + `reset`) | `diagnose debug flow …` | omitted: no packet-diag recipe we are sure of |
| `inbound_vpn` fired | `vpn` | `get vpn ssl monitor`, `diagnose firewall auth list`, VPN event logs | — (inbound_vpn never fires on PAN-OS) |
| always | `switch` | `show ip arp <ip>`, `show mac address-table address <mac>` when the MAC is known (Cisco-style, on the switch) | |

Hostname alone is not a trigger: the analysis never resolves one, so it would
fire for every IP.

### Suspicious activity hunt (always, per firewall)

What phase B does through the API, on the device: for firewalls without a
token, behind an agent, or whose logs stay on the box. Two subgroups:

- towards the internet: traffic from the IP (activity_scan,
  activity_large_upload), denied (activity_denied), risky ports 23/25/445/3389
  (activity_risky_outbound), DNS 53 to non-company resolvers (dns_any), security
  categories IPS/virus/webfilter/DNS/anomaly (activity_security_event), app
  control (activity_anonymizer), GUI views (FortiView, FortiAnalyzer
  indicators-of-compromise view; PAN-OS ACC) as note-only items;
- towards the internal networks, which each item names: admin and OT ports
  22/23/445/3389/5985/5900/102/502 (lateral_admin), sessions to each internal
  subnet (≤ 8), denied, IPS/anomaly; PAN-OS per internal zone.

### Where it shows

Panel: per IP card, "Comandi di verifica" (open), items grouped by firewall,
read-only / active tag (active: half-filled isolator + text, caution border),
commands in monospace with a copy button, stop block; the hunt in a collapsed
`<details>` per firewall. Report: appendix, per IP, "Verifiche da eseguire sul
dispositivo" then "Ricerca di attività sospette".

### Out of scope

- Real multi-VDOM backups (nested `config vdom`): the policy engine does not
  parse them; only the `#vdom=` flat upload yields a VDOM.
- Junos / IOS firewalls: no checklist group (the switch group still appears).
- PAN-OS active trace (packet-diag) and GlobalProtect users.

## E2 — paste the output back, parsed into evidence

Stub. The engineer pastes each item's output; it is parsed per command
(ARP, sessions, policy lookup, hit counters, log display) into evidence rows
that join the phase B results and the report.
