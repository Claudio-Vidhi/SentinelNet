# IP investigation — Phase D: directions, protections, presence

Status: implemented on Dev (unreleased). Builds on Phase A (exposure from the
backup), Phase B (activity from the FortiGate API) and Phase C (customer
report).

## Why

Compared with a manual investigation written by an engineer for a customer:
two OT devices on an industrial VLAN, VIPs publishing HTTP/VNC/S7 to the
internet through one any-source policy, internal networks and SSL-VPN users
allowed to reach the devices, logging set to UTM-only without profiles,
devices not answering ARP. The engineer reasoned per direction and listed both
risks and protections. Phases A–C missed seven things; Phase D adds them, with
the same rules: deterministic, every statement backed by a policy id, a config
line or a log row, worded as exposure or observed fact.

## 1. Inbound from internal networks and VPN

Phase A probed outbound from the IP and inbound only through VIPs. New probe
classes, decided by the same `evaluate()`:

- `internal_in`: from the first usable host of every other connected subnet
  (same selection as the lateral probes), ingress = that subnet's interface;
- `vpn_in`: from the first address of each SSL-VPN tunnel pool, ingress
  `ssl.root`. Pools come from `config vpn ssl settings` `tunnel-ip-pools` and
  every tunnel-mode portal's `ip-pools`; with SSL-VPN configured and no pool
  named, the factory `SSLVPN_TUNNEL_ADDR1` if the backup defines it. A pool
  name the backup cannot resolve is the limit `vpn_pool_unresolved`.

Ports: TCP 22, 23, 80, 102, 443, 445, 502, 3389, 5900 and 61000, a high port
only a service-ALL rule allows. Sources capped at 24 per firewall (VPN pools
first); the rest is the limit `inbound_truncated`.

A VPN policy normally requires a user group, which the engine cannot evaluate
offline (`groups` is a narrowing condition, verdict UNKNOWN). For `vpn_in`
only, an `accept` policy whose sole unresolved condition is `groups`/`users`/
`fsso-groups` counts as allowed, and the group names travel with the probe:
the source is a VPN pool address, so the user is authenticated by definition.

| Finding | When | Severity |
|---|---|---|
| `inbound_internal_any` | every probe from one internal source is allowed by service-ALL rules | high |
| `inbound_vpn` | a VPN pool reaches the IP | medium |
| `not_logged` / `no_inspection` | unchanged rule, now over these probes too | as before |

PAN-OS: GlobalProtect pools are not read; the limit `vpn_not_evaluated` says
so. Internal inbound probes run for every vendor the engine supports.

## 2. Published services

Per VIP port mapping to the IP: external IP:port → internal port, protocol,
the deciding policy, whether its source is restricted (any address object
other than `all`/`any` counts, geography included), schedule (FortiOS
`policy_ips["schedule"]`; PAN-OS schedules are not parsed, shown as "not
read"), IPS, application control. A whole-IP VIP now also probes 21, 102, 502,
5800, 5900, 20000, 44818 and UDP 161, and lists only the ports not denied.

Cleartext: 21 FTP, 23 Telnet, 80 HTTP, 161 SNMP, 5800/5900 VNC. OT: 102 S7,
502 Modbus, 20000 DNP3, 44818 EtherNet/IP. Classified on the internal port.

| Finding | When | Severity |
|---|---|---|
| `published_cleartext` | an allowed published port is cleartext | high |
| `published_ot` | an allowed published port is OT | high |
| `published_unrestricted` | source any and schedule `always` (PAN-OS: source any) | high |
| `published` | as before; high also when any of the three above fires | medium/high |

A geography source makes the policy unresolvable offline, so its probes are
UNKNOWN and fire none of these; the table still shows the row as restricted.

## 3. Protections

Probes denied by an explicit deny rule or by the implicit deny are grouped per
direction and policy and shown as "protections in place", with the flows they
stop. For an outbound-to-internet deny, the allow rules placed above it on
overlapping interfaces whose source does not contain the IP are named: derived
from rule order in the backup, not from traffic.

## 4. Live presence

Phase B reads the FortiGate's own ARP table (`fortigate_service.get_arp_table`,
REST first, SSH fallback) once per FortiGate with a token. Nothing is sent to
the hosts. Per IP and firewall: MAC, interface, age when the API gives it. An
all-zero MAC (incomplete entry) is not a presence.

- `not_present_now`: at least one FortiGate's table was read and none has the
  IP. Worded with its limit: a FortiGate has ARP entries only for its connected
  subnets, so only where it is the gateway may the device be off.
- `silence_offline`: `not_present_now` and `no_evidence` together — the lack
  of log rows may be explained by the device being offline, not by absence of
  activity. Nothing more is concluded.
- `arp_unavailable`: the table could not be read; presence is not stated.

## 5. Direction sections

Phase A returns, per firewall, `directions` with four keys — `out_internet`
(internet probes), `out_internal` (lateral), `in_internet` (VIP), `in_internal`
(`internal_in` + `vpn_in`) — each with `allowed`, `blocked`, `undetermined`
groups: deciding policy, its name, source/destination/service object names,
logging text, not-logged flag, the probed peers and ports, and the allow-above
note. Phase B's `analyze` adds `directions` with rows, denied and top peers,
keyed by the direction of the row and `is_global` of the other end.

The report keeps summary, identity (with presence now), observed activity,
exposure findings and explanations, then adds "Published services" and
"Exposure by direction": per direction what is allowed (policy ids, names),
what is blocked, the logging status of the allowing policies and the activity
observed in that direction. The panel mirrors the four groups inside each
firewall card, next to the published-services table.

## 6. Names

`address_book(env)`: every routed subnet (named by interface; the default
route as "internet") and every address object cube as `{name, prefix, kind}`,
capped at 5000 entries, returned once per firewall in the Phase A response.
`book_name()` picks the most specific object (ties: up to three names), else
the interface, else "". The report (`parse_book`/`book_name`) and the panel
(`bookName`, same rule) use it for probe peers, evidence rows and top
destinations; policies show their own object names.

## 7. Information we need

Closing section of the report, one bullet per trigger, listing the IPs:
`not_present_now` → confirm whether the device is in operation;
`logs_truncated` or `memory_logs` → give the time interval of interest; any
fired `published*` finding → confirm the publications are still needed;
always → share the details of the alert that originated the request.

## Tests

`tests/test_ip_investigation_phase_d.py`: synthetic FortiOS fixture of the
scenario above (private and RFC 5737 addresses, generic names) and PAN-OS
variants — inbound from an internal subnet on ALL, VPN inbound with its
group, VIPs on 80/5900/102 through an any-source always policy without
IPS/app control, outbound deny with the allow above it, UTM-only logging,
geography restriction, capping, ARP absent/present/unreadable, direction
sections and closing questions in both languages, most-specific name.

## Out of scope

- PAN-OS GlobalProtect pools and schedules, IPsec dial-up (mode-cfg) pools.
- Multi-VDOM SSL-VPN interfaces other than `ssl.root`.
- ICMP or any active check of the device.
