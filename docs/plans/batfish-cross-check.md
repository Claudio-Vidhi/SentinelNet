# Batfish cross-check of the policy engine

Status: run on 2026-12-22, then widened to PAN-OS, Junos and pyATS the same
day; exit interfaces of static routes added on 2026-12-30. The scripts stay as development tools; the product never starts a
container and gains no dependency. To continue, read "Where to resume".

## Why

`services/policy_test/` answers "does this flow pass?" from a configuration.
Its tests were written by the same people who wrote the parser, so a shared
misunderstanding of a vendor's semantics passes them. Batfish (Apache 2.0) is
an independent implementation of the same question. Where the two disagree,
one of them is wrong, and that is worth knowing.

## Question to answer

On the same configuration and the same flow, do the two verdicts match? If
not, which one is right, and why?

## Scope

In: one IOS and one FortiOS sample, single device, IPv4, static routes.

Out: pyATS, PAN-OS, Junos, multi-device paths, OSPF/BGP route computation, any
UI or endpoint, running Batfish in the test suite.

## Data

Only the synthetic configurations already in the tests:
`TestPolicyEngineIOS.CONFIG` (`tests/test_policy_engine.py`) and
`SAMPLE_CONFIG` (`tests/test_policy_fortios.py`). No customer backup, not even
locally, and no Batfish diagnostics upload.

## Steps

1. **Prerequisite.** Docker on the development PC (not on its PATH today).
   Start `batfish/allinone` with its ports bound to `127.0.0.1` only. Record
   the image digest and the `pybatfish` version in the results.
2. **Can Batfish read the samples?** Load both and look at `fileParseStatus`,
   `parseWarning` and `initIssues`. The supported-devices page says "Fortinet"
   without naming features, so this is the first real unknown. If the FortiOS
   sample is not recognised or its policies are not modelled, record that and
   continue with IOS only.
3. **Script** `scripts/dev/batfish_cross_check.py`, run with
   `uv run --with pybatfish`, so `pyproject.toml` and `uv.lock` do not change.
   For each sample:
   - take the flows from `generate_ruleset_examples()`, plus the flows the
     existing tests already assert;
   - set the ingress interface explicitly on both sides;
   - get our verdict from `evaluate(env, flow)` and Batfish's from
     `traceroute`, starting at that interface;
   - print one row per flow: flow, our verdict, Batfish disposition, result.
4. **Triage** every mismatch by hand against the vendor documentation: our
   bug, Batfish bug or gap, or a difference in the question asked.

## Comparing verdicts

| Batfish disposition | Expected from us |
|---|---|
| `ACCEPTED`, `DELIVERED_TO_SUBNET`, `EXITS_NETWORK` | `PERMIT` |
| `DENIED_IN`, `DENIED_OUT` | `DENY` |
| `NO_ROUTE`, `NULL_ROUTED`, `NEIGHBOR_UNREACHABLE`, `INSUFFICIENT_INFO`, `LOOP` | not compared, listed for reading |

Our `UNKNOWN` is a deliberate "cannot tell", so it is never a mismatch. It is
counted on its own: a flow Batfish settles and we do not is a coverage gap.

Known trap: FortiOS policy 30 of the sample references an undefined address on
purpose. We answer `UNKNOWN`; Batfish may drop the policy instead.

## Done when

- Every compared flow is either a match or a mismatch with a written cause.
- Each confirmed bug of ours has a failing test in `tests/test_policy_*.py`.
  Fixes are separate commits on `Dev`.
- A "Results" section is added here: versions, counts, causes.

## Results of the first run

Run on 2026-12-22 with `pybatfish` 2026.9.17.3748 and `batfish/allinone`
`sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c`.

| Sample | Flows | Match | Mismatch | Coverage gap | Not compared |
|---|---|---|---|---|---|
| IOS | 11 | 11 | 0 | 0 | 0 |
| FortiOS | 7 | 4 | 0 | 3 | 0 |

- **No verdict disagrees.** Control: with `GUEST_IN` rule 20 changed to
  `permit` on the Batfish side only, the script reports the two expected
  mismatches.
- **The three gaps have one cause**, the known trap. We stop at policy 30 and
  answer `UNKNOWN`; Batfish ignores the policy ("srcaddr must be set") and
  reaches the implicit deny. Without policy 30 we answer `DENY` too. Our
  `UNKNOWN` is kept: the policy exists on the device and its coverage is
  unknown.
- **FortiOS is readable, but not from an abridged sample.** Batfish needs the
  `#config-version=` header, a hostname, `set type physical` on the
  interfaces, and the predefined objects (`all`, `ALL`, `HTTP`, `HTTPS`)
  defined in the file. The script adds them and gives both engines the same
  text; our verdicts are the same with and without them.
- **NAT was not compared.** Batfish does not recognise `set nat enable` in a
  policy and skips the line.
- **One bug of ours, found by reading the flows and not by a mismatch.** In
  `services/policy_test/examples.py`, `_pick_outside_ip()` looks only at the
  first address of a rule. For a rule with several, the "near miss" can match
  the rule itself: `192.0.2.11` for a group holding `.10` and `.11`. Fixed,
  with a test in `tests/test_policy_examples.py`.

This is 18 flows on two small samples. It says nothing about NAT/VIP, VDOMs,
ICMP types, `established` or non-contiguous wildcards.

## Results of the wide run

The two small samples only matched because they were small. Seven synthetic
samples with generated flows gave 193 mismatches; after the fixes:

| Sample | Match | Mismatch | Coverage gap | Not compared |
|---|---|---|---|---|
| `ios` | 315 | 0 | 0 | 0 |
| `ios-wide` | 575 | 0 | 30 | 30 |
| `ios-vrf` | 63 | 0 | 0 | 31 |
| `fortios` | 8 | 0 | 118 | 0 |
| `fortios-wide` | 195 | 1 | 0 | 0 |
| `panos-wide` | 221 | 0 | 0 | 0 |
| `junos-wide` | 161 | 0 | 0 | 0 |

- The one mismatch is Batfish's: it does not support `set blackhole enable`
  and follows the default route. `fortios-wide` therefore exits with 1.
- The `fortios` gaps are policy 30 again, a deliberate `UNKNOWN`.
- Main cause of the wrong verdicts: protocols and ports of a rule were kept as
  two separate lists, so `HTTPS` + `DNS` also permitted UDP 443. Each service
  now keeps its own ports (`ServiceTerm` in `services/policy_test/model.py`).
- Also fixed: discard routes, VRF lookup, recursive routes, traffic to the
  device's own address, undefined ACLs, unknown port names, service object
  groups, nested groups and application sets, PAN-OS intrazone default, Junos
  global and default policies. Tests: `tests/test_policy_oracle_regressions.py`.
- Found while reading the code, not by Batfish: the backup fallback in
  `services/route_table.py` hid every PAN-OS, Junos and NX-OS static route
  behind a swallowed `AttributeError`.

## Exit interfaces of static routes

Run on 2026-12-30, same versions. The script now also asks, for each static
route, which interface the device sends the packet out of, and compares it
with the one the routing tables show for a backup. Routing samples:
`tests/route_exit_samples.py`, used by the test suite too.

| Sample | Exit match | Exit mismatch | Not compared |
|---|---|---|---|
| `ios-routes` | 6 | 0 | 0 |
| `nxos-routes` | 6 | 0 | 0 |
| `junos-routes` | 8 | 0 | 0 |
| `panos-routes` | 6 | 0 | 0 |
| the seven flow samples | 10 | 0 | 1 |

- Flow verdicts are unchanged from the wide run.
- **One error of ours found:** PAN-OS follows a next hop through another static
  route; we stopped at the connected networks. The vendor's knowledge base
  agrees with Batfish. Junos does it only with `resolve`.
- Control: with one Junos exit falsified, the script reports it and exits 1.
- A next hop reachable only through the default route is left empty on purpose.
- Not read: statics inside Junos `routing-instances`, PAN-OS next hops given as
  address objects, and all but one address of a PAN-OS interface.

## Running Batfish on Windows without Docker

`allinone-bundle.jar` and `questions/` taken from the image run on a JDK 21
with `org.batfish.allinone.Main`. Two things to know:

- It listens on every interface unless `-coordinatorargs` has
  `-workbindhost 127.0.0.1`.
- Snapshot keys are built with `\` and looked up with `/`, so no configuration
  is found. `FileBasedStorage` (`listSnapshotInputObjectKeys` and
  `getSnapshotInputObjectsMetadata`) needs the separator replaced.

## pyATS / Genie

`scripts/dev/pyats_cross_check.py` compares our `show` parsers with Genie
26.11 on the sample outputs published with genieparser (Apache 2.0). pyATS
does not run on Windows, so the Genie half runs in a container without
network; the samples stay outside the repo.

Fixed: IOS and NX-OS routes, NX-OS ARP and MAC flags, VLAN names, interface
status without a media type, wrapped port-channel members, NX-OS CDP and LLDP
neighbors (none was read before). Tests: `tests/test_show_parsers.py`.

Differences left, on purpose unless noted:

- MAC rows on CPU, router, supervisor or Drop are not hosts: skipped.
- LLDP neighbors that do not advertise a name are skipped.
- IPv6 routes are not read.
- One IOS CDP sample still differs: an empty port id is "Unknown" for us and
  an empty string for Genie.

## Effect on the topology map

The map is built from the CDP and LLDP sections of the backups, so it inherits
the parser fixes. Following the data up to the map found more defects, now
fixed (tests: `tests/test_show_parsers.py`):

- The triage ran no neighbor command on `cisco_nxos` devices, so there was
  nothing to parse. It now collects CDP, LLDP, port-channel summary and
  interface status, under the tags the IOS parsers already read.
- NX-OS announces `hostname(serial)` via CDP: the name matched no inventoried
  device and drew a duplicate node.
- A configured LLDP port description replaced the port name on the cable.
- CDP neighbors printed without a dashed line between them: only the first
  was read.
- One neighbor seen by CDP and LLDP could count twice on a shared port.
- An uplink with a different port-channel id at each end was marked on the
  wrong port-channel of one of the two switches.
- MAC rows with several ports, or wrapped, lost some; CBS rows on a LAG got
  the interface `dynamic`.

## Industrial endpoints on the map

Building the map from real backups of industrial access switches, on a local
copy, showed what the published samples do not contain. Fixed, with synthetic
tests in `tests/test_show_parsers.py` (`IndustrialEndpoints`):

- PLCs, drives and panels leave the LLDP System Name empty and put their name
  in the chassis id: they were skipped. This replaces "LLDP neighbors that do
  not advertise a name are skipped" above, which now holds only for a bare MAC
  with no description.
- A name was cut at its first dot even when it was a MAC: different devices
  with the same first digits became one node.
- Several LLDP devices behind one port were merged into one node.
- The same factory name on two switches was one node; the chassis id and the
  description now tell them apart.
- `FW: V1.2.3` in a description made the device a firewall; the serial number
  could be shown as its model.
- An industrial switch calls a port `port-002` in LLDP, and that replaced the
  name CDP gives.

## Where to resume

Known limits, not started:

1. PAN-OS rules with an application, or `application-default`, answer `PERMIT`
   by port only. They should say the application was not checked.
2. FortiOS traffic to the firewall's own address is judged by the policies,
   not by local-in.
3. Never compared: NAT/VIP and VDOMs.

Batfish and pyATS stay out of the product: they would require Docker on every
customer installation.
