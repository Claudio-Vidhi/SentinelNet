# Network Blueprint

The Blueprint is the **expected** network of an organization, kept next to the
**observed** one. The expected side is the organization's locations (see
[organizations-locations.md](organizations-locations.md)) plus the links between
them and each location's gateway. The observed side is what SentinelNet already
collects: inventory devices, ARP entries, routes and IPsec tunnels. Deterministic
checks compare the two and, where they can, propose the missing piece.

Open it from the «Blueprint di rete» tab (admins only) and pick the organization.
The examples below use an organization with `10.10.0.0/16`, a `milano` hub and a
`roma` branch.

## Network dossier

The tab has two pages: «Blueprint atteso» (the rest of this document) and
«Dossier di rete», a read-only summary of the network as configured today. It is
built from the latest config backups and from the last «Aggiorna dai gateway»; it
never contacts a device. Service: `services/network_dossier.py`.

- **Coverage.** Cisco (IOS, NX-OS), FortiGate and Palo Alto backups are read. The
  devices left out are listed with the reason: no backup, vendor not supported,
  or a backup that cannot be read, such as a truncated one. For Palo Alto the
  `set` format, the braces of `show config running` and the XML export are read.
- **Origin.** Every row says whether the data was read from the device
  («Snapshot») or is only written in its configuration («Solo config», «Non
  verificato live»).
- **Groups.** Switching, Routing e VPN, Firewall, Servizi e resilienza,
  Confronto. The commands of the expected network are hidden on this page.
- **Uplinks.** The direction of a trunk comes from the CDP/LLDP neighbors in the
  backup: towards the firewalls and the switches that route it is an uplink. A
  switch is reported as a single point of failure when only one link goes up. If
  the neighbor is not known the trunk counts as a possible uplink, and the row
  says that the direction is not known.
- **Published servers.** One rule open to any source is enough to show a server
  as open to anyone, even next to rules limited to some sources.

- **Problems.** They are grouped by kind at the top, the errors first, each with
  why it matters, what to do and the devices concerned; a device leads to its
  row. They can be filtered by severity and by device. A zone pair is «Molto aperto» when a rule lets any source through with
  every service, even if the destination is limited.

«Esporta in Word» downloads the whole dossier, problems and tables, in the
language of the page (`services/dossier_docx.py`).

«Confronto» saves snapshots (the latest 20 per organization, under
`data/dossier_snapshots/`) and compares two of them, or one with the current
state. An item that was read from the device in one and only from its
configuration in the other is listed as not compared.

## Drafts

Nothing in the Blueprint writes straight to the model. Every edit (a new
location, a subnet, a gateway, a link, a preset, an accepted proposal) becomes an
operation in the organization's **draft**. The draft bar shows «Bozza · N
modifiche · da rev M»:

- «Rivedi» lists the operations; each can be edited or removed.
- «Applica» writes them all in one transaction, with an optional note. It is
  all-or-nothing: if one operation is invalid (for example deleting a location
  that still has devices, the message gives the count) nothing is applied.
- «Scarta» throws the draft away.

If someone changed the model after the draft was started, Apply answers «Il
modello è cambiato» and shows what changed in between. «Allinea alla versione
attuale» moves the draft onto the current revision and you apply again.

## Revisions

Every write to an organization's locations or links, from any path (the
Organizations tab, a draft, a restore, the upgrade migration), appends a
revision with a full snapshot. «Storico» lists them (number, when, who, source,
note); pick two to see the diff: locations and links added, removed or changed.

The history of an organization survives the deletion of the organization.

«Ripristina questa revisione» never rewrites history. It builds a **draft** that
brings the model back to that revision; review it, apply it, and the result is a
new revision whose content equals the old one. A location deleted since then
comes back with its old id, or with a suffix if the id is taken (the restore
says so).

## Presets

«Preset…» creates a draft from a fixed skeleton. N is 1 to 50 (ignored by
Sede singola).

| Preset | Result |
|---|---|
| Sede singola | one `hq` «Sede principale», only if the organization has no locations |
| Hub-and-spoke | the existing `hq` as hub (else a new «Sede centrale», `hq`) plus N branches «Filiale k», each linked to the hub by VPN |
| Hub-and-spoke con DC | as above, plus the existing datacenter (else a new «Datacenter»), linked to the hub as `wan`; each branch is linked by VPN to both |
| Full mesh | N new locations «Sede N» (the first is the `hq` if none exists, otherwise all are branches), with every pair of locations, old and new, linked by VPN |

Existing locations are kept: a preset only adds. Branch numbering continues
after the branches already there. Subnets are left empty for you to fill in (or
to accept from the checks).

## Checks

«Verifica» runs the checks on the model with the open draft applied in memory,
so a proposal already in the draft disappears. A routing or VPN check on an existing link without the data it needs
answers **sconosciuto**, never «ok». The discovery checks (`arp_uncovered`,
`subnet_unused`, `route_without_link`, `tunnel_without_link`) only propose, so
without their data they simply produce no finding. A finding with a proposal has a checkbox and
«modifica»; «Aggiungi alla bozza» adds the selected proposals. Rejected proposals
are not remembered: they come back while their cause persists.

| Code | Compares | Sconosciuto when |
|---|---|---|
| `subnet_overlap` | subnets of two locations overlap (error) | never |
| `location_no_subnets` | location without subnets (warning) | never |
| `location_isolated` | branch/warehouse with no chain of links to an HQ or datacenter (warning) | never |
| `location_no_gateway` | location without a gateway (warning) | never |
| `gateway_not_in_location` | gateway IP is not a device of that location (error) | never |
| `device_outside_subnets` | device IP outside its location's subnets (warning) | never |
| `arp_uncovered` | /24 seen in ARP by a gateway that no location covers (warning) | no finding without ARP data |
| `subnet_unused` | declared subnet with no device and no ARP entry (info) | no finding unless the location's gateway reports ARP |
| `link_no_route` | gateway of A has no route to a subnet of B, or vice versa (error; warning via a default route, or when only backup static routes are known) | a location has no gateway, or no routes are known for it |
| `route_without_link` | route from A's gateway towards B's subnets with no link A-B (info) | no finding without routes |
| `vpn_link_down` | `vpn` link with no up tunnel between the two gateways (error) | neither side has FortiGate tunnel data (one known side decides) |
| `tunnel_without_link` | up tunnel between two gateways with no link (info) | no finding without tunnel data |

Caveats:

- **Routes** come from the latest **backup** of each gateway until you press
  «Aggiorna dai gateway», and a backup holds static routes only. Dynamic routes
  (BGP, OSPF) appear only after a live refresh, so without one `link_no_route`
  is only a warning: the route may exist in the running table.
- **Tunnels** are read from FortiGate gateways only. A `vpn` link whose gateway
  is another vendor stays **sconosciuto**.

### OT Purdue & Zone/Conduit checks

`blueprint_checks.run()` also calls `services/purdue_model.check_purdue_blueprint()`
against Purdue-tagged devices and network segments (`L0`–`L4` + `L3.5` DMZ) to
flag IT/OT boundary risks:

| Code | What it flags |
|---|---|
| `it_ot_dmz_bypass` | Traffic or segment conduit from `L0`–`L2` reaching `L4` or external networks bypassing `L3.5` DMZ |
| `it_ot_layer_skip` | Adjacent Purdue layers skipped across segment links |
| `ot_external_communication` | OT asset communicating with non-private external addresses |
| `purdue_subnet_overlap` | Segment subnet overlap across Purdue layers |
| `ot_dual_homed` / `ot_dual_homed_possible` | Host with interfaces spanning both IT and OT segments |
| `ot_multi_mac_port` | Multiple MACs observed on a static OT access port |
| `ot_wan_exposure` | OT asset exposed to WAN / untrusted zones |

## State on the map

The map of the locations reads two states, both from the ping monitor (Settings;
the pings start from the SentinelNet server):

- **Location**: the ping of its gateway, when the gateway is a device of the
  organization's inventory. Nothing to configure.
- **Line**: the ping of the link's «IP da controllare», an optional field: the
  address at the other end of the line. For a VPN without it, or without an
  answer to it, the state is that of the tunnels last read on the gateways.

The address proves the line only if it is reachable **exclusively through it**:
where a backup VPN leads to the same address, the ping answers with the line
down. Use the far end of the point-to-point subnet, not a LAN address. An
address can be on one link of an organization only.

A state is «non misurato», never «giù», when: the monitor is off, or off for the
tenant; there is no address or no gateway; an end of the line, or the gateway,
is behind a bastion or an agent probe; two tenants use the same address. A
checked address is not a device: it is not counted and raises no notification.

## Aggiorna dai gateway

Live collection, per gateway: the full route table and, for FortiGates, the
IPsec tunnels. It runs from the central server on an explicit click, never in the
background. An unreachable gateway becomes a row with its error and the others
are still collected. Gateways of locations whose probe is an **agent** are not
reachable from the central server and are reported as errors. Locations without a
gateway are skipped (and raise `location_no_gateway`). The snapshot age is shown
in the top bar; one snapshot per organization, replaced by each refresh.

## Assistant

Three ways to fill the draft without typing every operation. All three only
**append to the draft**, with source `assistant` (shown as «assistente» in
«Rivedi»): applying stays the admin's «Applica».

- **«Descrivi la rete»** (button «Assistente»): write the network in a sentence —
  «sede centrale a Milano con 10.10.0.0/16, filiali a Roma e Torino in VPN» — and
  «Genera bozza». The active AI profile (Settings → Profili AI) turns it into operations; an
  answer that does not validate is sent back once with the error, then refused.
  Needs an active AI profile; with Ollama nothing leaves the server.
- **«Ricava dalle configurazioni»**: reads the latest backup of every device of
  the organization, no AI needed. It proposes each private interface network
  (not /31–/32, not loopbacks, not shut down) that no location covers yet, to the
  device's location; the gateway of a location without one when exactly one of
  its devices has a static default route (outside VRFs); a `vpn` link when a
  FortiGate phase 1 points (`remote-gw`) at a device of another location. Devices
  without a location or a backup are listed in the notes. «Usa l'AI per nomi e
  ruoli» adds a second, optional pass that may only rename locations or change
  their role; if it fails, the derived operations stay.
- **MCP** (`blueprint_get`, `blueprint_propose`): an external client can read the
  model with its checks and propose operations. It needs an admin account, or a
  read-only sign-in where the admin ticked «Consenti di proporre bozze del
  Blueprint» on the consent page; the right ends when the user stops being an
  admin.

**«Istruzioni assistente»** holds the organization's conventions (location
names, addressing plan, roles), up to 4000 characters, sent with every
«Descrivi» and AI pass. They are not part of the revisions.

The description, the model and the instructions reach the AI provider only when
you press a button, through the active profile configured under Settings → Profili AI.

## Primi passi

A panel at the top, shown until complete, derived from the model and the checks
(nothing is stored). In order: locations defined, every location has subnets,
every non-HQ location is linked, every location has a gateway, gateway snapshot
collected, no error finding. Each item points to its action.

Quick start: Preset → Hub-and-spoke with N=2 → «Rivedi» → «Applica». Then fill
the subnets (`10.10.0.0/24` for `milano`, `10.10.1.0/24` for `roma`) and pick the
gateways, and run «Verifica».
