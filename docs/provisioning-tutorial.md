# Day-0 provisioning walkthrough

How to take a Cisco switch out of its box and give it a first
configuration through SentinelNet, with the hardware in front of you. The
page is **Nuova configurazione** (Operazioni) in the sidebar. It used to
generate FortiGate configs too; that generator was retired in October 2026.

This describes what the code actually does, field by field. The reference for
*what each generated command means* is the vendor's own hardening guide; the
reference for *what SentinelNet will send and when* is
[services/switch_provisioner.py](../services/switch_provisioner.py) and
[routers/provisioner.py](../routers/provisioner.py).

Related: [probes.md](probes.md) for what a bastion can and cannot
carry, [operations.md](operations.md) for where `audit.log` lives.

---

## 1. Before you start

| Requirement | Why |
|---|---|
| An **admin** account with no tenant limit, to push | `POST /api/provisioner/push-ssh` and `/push-serial` are `require_unscoped_admin`. Generating, downloading and listing serial ports are `require_operator`. A `viewer` never sees the tab at all — the nav entry is `requires-write`. |
| A decided IP plan | The server checks only that the credentials are there (§4.7). Addresses, VLANs and interface names are checked by the device. |
| Physical access **or** a reachable temporary address, for a push | Serial delivery needs the cable plugged into the machine running the SentinelNet server, not into your laptop (§6). SSH delivery needs the device already answering on some address. |
| The probe record, if the switch sits behind a bastion | Create the bastion probe first ([probes.md §6](probes.md)) — a day-0 device cannot be resolved to a probe by IP. |

Two things this feature does **not** do, and you should plan around them:

- **No rollback on the console path.** Over SSH the switch is told to reboot
  into its saved config in 10 minutes unless the push and the save both
  complete (§5.1). Over serial there is no such net: if the push half-lands,
  you go and look.
- **No inventory write.** A successful push does not add the device to
  `inventory.db`. That is a separate step (§8).

---

## 2. Where things are

| Page | id | What it is |
|---|---|---|
| **Nuova configurazione** (Operazioni) | `#tab-provisioner` | The day-0 wizard. Generates a full config from scratch and delivers it. |
| **Aggiungi apparati** (Inventario button) | `#addDevicesWizard` | Registers devices that already answer: addresses, CSV, scan, neighbors. Its "full form" link and the inventory's *Modifica* open the device form (`#deviceFormSheet`). |
| **Credenziali** (Amministra) | `#tab-provisioning` | Tenant credential identities. The id is the permission name, kept from when this page also held the device form. |

Everything in §3–§7 is `#tab-provisioner`. §8 registers the device.

---

## 3. Tenant, probe and vendor

**The day-0 wizard has no tenant field.** It generates text from the parameters
you type; it does not read tenant defaults and does not tag the result. Tenant
assignment happens later, when you register the device (§8). Two selectors on
the page do mention a tenant or a probe, and neither is what you might assume:

- `#genCfgTenant` belongs to the **AI config generator** panel at the top
  ("Genera configurazione nuovo switch"). That panel calls
  `POST /api/ai/generate-config` and writes a proposal into `#genCfgOutput`
  with a Copy button. It does **not** fill the wizard form below and its output
  is never pushed. It is a separate path from the deterministic wizard and is
  out of scope here.
- `#provSshProbe` ("Sonda del target") is on the SSH delivery panel and only
  affects whether the Cisco push is tunnelled through a bastion. See §5.2.

**Vendor** is not a choice: the wizard generates Cisco IOS/IOS-XE only.

---

## 4. Filling the Cisco switch form

Most fields are self-evident. These are not.

### 4.1 Role

`#provRole` is `access` or `distribution`, and it changes the generated config
in ways the form only half shows:

| | `access` | `distribution` |
|---|---|---|
| `#provSvisGroup`, `#provDefRouteGroup` | hidden | shown |
| `ip routing` | not emitted | emitted |
| SVIs from `#provSvis` | **ignored** | emitted |
| `ip route 0.0.0.0 0.0.0.0 <gw>` | not emitted | emitted from `#provDefRouteGw` |
| Gateway `#provMgmtGw` → `ip default-gateway` | emitted | **silently ignored** |

That last row is the trap: on a distribution switch the "Gateway" box does
nothing. Use `#provDefRouteGw` instead.

### 4.2 Management VLAN, IP, mask, gateway

`#provMgmtVlan` (the HTML ships a default of `1`) produces
`interface Vlan<n>` + `ip address` + `no shutdown`. Leave it empty and the
device gets **no management interface at all** — a perfectly valid outcome for
a switch you will manage out-of-band, and a silent one otherwise.

The management VLAN and `#provAccessVlan` are added to the VLAN database
automatically, as `MGMT` and `DATA`, when `#provVlans` does not list them. The
trunk is not adjusted: if the management VLAN has to cross the uplink, list it
in `#provTrunkVlans`.

### 4.3 VLAN list syntax

`#provVlans` takes `id:name` pairs separated by commas:

```
10:DATA, 20:VOICE, 99:MGMT
```

Parsing (`provParseVlans` in
[static/js/provisioning.js](../static/js/provisioning.js)):

- The name is optional — `10, 20` yields `VLAN10`, `VLAN20`.
- An entry whose id is not a number is **dropped without a warning**. A typo
  like `1O:DATA` simply produces one VLAN fewer than you expected.
- The name is inserted verbatim after `name`. Nothing rejects a space, so
  avoid spaces in VLAN names here.

`#provSvis` (distribution only) uses a three-part form,
`vlan:ip:mask`, comma separated:

```
10:192.0.2.1:255.255.255.0, 20:198.51.100.1:255.255.255.0
```

Entries missing the IP or the mask are dropped silently, same as above.

### 4.4 Access and trunk port ranges

`#provAccessPorts` and `#provTrunkPorts` are comma-separated lists of
**interface range expressions**, each passed through verbatim to
`interface range <text>`. Nothing parses or validates the interface names — the
device does.

```
GigabitEthernet1/0/1-24                     one range block
Gi1/0/1-12, Gi1/0/20-24                     two range blocks
```

Every access range gets `switchport mode access`, `switchport nonegotiate`,
`spanning-tree portfast`, `spanning-tree bpduguard enable`, `no shutdown`, plus
whatever the port-security / storm-control / DHCP-snooping checkboxes add.
`#provAccessVlan` is a single VLAN applied to *all* access ranges — the form
cannot give different ranges different VLANs.

> **`no shutdown` is unconditional.** Every port in every range you name comes
> up when the config lands. On a switch already cabled into a live network,
> that is the moment loops and rogue DHCP appear. This is exactly what the
> BPDU Guard and DHCP Snooping checkboxes are for.

### 4.5 Trunk VLANs and snooping VLANs

Two separate fields, both passed through as typed:

- `#provTrunkVlans` → `switchport trunk allowed vlan <value>` on the trunk
  ranges and on the Port-channel;
- `#provDhcpSnoopingVlans` → `ip dhcp snooping vlan <value>`, when DHCP
  Snooping is ticked.

Tick DHCP Snooping and leave its VLANs empty, and snooping is enabled globally
but on no VLAN: it protects nothing.

### 4.6 Uplink Port-Channel

`#provUplinkPc` empty means no EtherChannel. Give it a number `N` and:

- every interface in every trunk range gets `channel-group N mode active`
  (LACP active), and
- a logical `interface Port-channelN` is created afterwards, repeating the same
  trunk mode, allowed VLAN list, `switchport nonegotiate` and — if snooping is
  on — `ip dhcp snooping trust`.

The upstream side has to be configured to match. Nothing here checks that.

### 4.7 Local admin and SNMPv3

`#provAdminUser` and `#provAdminPass` are mandatory: without a local user the
config would lock everyone out of console and SSH. The server refuses the
request (422) when either is empty.

The whole SNMP block is emitted **only if `#provSnmpUser` is non-empty**. When
it is, the generated user is `v3 priv`, `auth sha`, `priv aes 128`, in a group
named `SNMP-GROUP`.

With a user, both `#provSnmpAuth` and `#provSnmpPriv` are required, or the
request is refused (422). No default password is ever substituted.

### 4.8 AAA

`#provAaaProtocol` is `none` / `radius` / `tacacs`; picking either non-`none`
value reveals `#provAaaServerGroup`, `#provAaaKeyGroup` and the hint.

- The form has room for **one** server, sent only if the IP box is non-empty.
  (The API schema accepts up to three — see §10.)
- Protocol set but IP blank → the payload carries no server, and
  `build_config` silently falls back to the local-only branch:
  `aaa authentication login default local`. You get a config that looks fine
  and has no AAA in it.
- With a server, the local user stays as fallback:
  `aaa authentication login default group SENTINEL-AAA local`. That is the
  behaviour the hint describes, and it is what keeps you out of a lockout when
  the RADIUS box is unreachable.

### 4.9 Checkboxes, and what is hardcoded

The checkbox row maps 1:1 onto flags in `build_config`. `SSH-only` unticked
means `transport input ssh telnet` instead of `transport input ssh`, and skips
the `crypto key generate rsa` / `ip ssh version 2` block. `Errdisable
auto-recovery` derives its causes from which of BPDU Guard, Port-security and
Storm-control are on — with all three off, no recovery lines are emitted at all.

Four values have **no UI control** and are fixed by
[static/js/provisioning.js](../static/js/provisioning.js): VTP mode
`transparent`, STP mode `rapid-pvst`, `enable_routing` true (only consulted for
`distribution`), and `save_after` true (§5.1).

---

## 5. Generate and review first

Set `#provDeliveryMode` to **Solo visualizzazione** and click **Genera Config**.
The text lands in `#provOutput`. **Scarica .txt** downloads the same text as
`<hostname>-day0.txt`.

Read it before you apply it. In particular check the port ranges, the
trunk-allowed list and the management interface, since none of them were
validated on the way in.

> **The generated text is not deployable as-is.** Every secret is replaced by a
> `{{VAULT:<path>}}` placeholder — `{{VAULT:enable_secret}}`,
> `{{VAULT:snmpv3.auth_pass}}`, `{{VAULT:admin_password}}`, and so on, and a
> warning line at the top says so. This is deliberate and pinned by
> [tests/test_provisioning_secrets.py](../tests/test_provisioning_secrets.py):
> a config you can paste into a ticket must not carry cleartext credentials.
> The push path (§5.1, §6) uses the real values; only the *text* is
> masked.

A fully materialised file is still possible, but only by calling the endpoint
directly with `?materialized=true` — the UI never sets it — and doing so writes
an `ATTENZIONE: config day-0 ... MATERIALIZZATA` line into `audit.log` naming
you and the target hostname. Treat the resulting file as a credential.

### 5.1 Push via SSH (Cisco switch)

Switch `#provDeliveryMode` to **Push via SSH** to reveal `#provSshFields`:

| Field | Notes |
|---|---|
| `#provSshHost`, `#provSshPort` | The address the device answers on **now**, not the one you are about to give it. |
| `#provSshUser`, `#provSshPass` | Credentials the device has now. |
| `#provSshSecret` | **Left empty, the login password is used as the enable secret.** |
| `#provSshProbe` | See §5.2. Default "Automatica (da inventario)". |

Then **Applica via SSH**. What happens on the server:

- A target IP already in the inventory is refused (409): the wizard rewrites
  addresses, VLANs and ports, and must not land on a managed switch.
- Comment lines (`!`) are stripped, and so is `crypto key generate rsa`: a
  device that answers over SSH already has a key, and the command would stop at
  a question nobody answers.
- netmiko `cisco_ios` → `enable()` → `reload in 10` → `send_config_set(...)` →
  `save_config()` → `reload cancel`. If the push cuts its own path, the switch
  reboots after 10 minutes into the last saved config. A device that refuses
  `reload in` is pushed without this net.
- The save is unconditional (`save_after` is hardcoded true in the JS). If it
  fails, `[Salvataggio configurazione non riuscito: ...]` is appended to the
  output, the status is `partial`, and **the reload stays armed**: the
  switch will reboot and lose the push. Save on the device and run
  `reload cancel` if you want to keep it.

> **`success` and `partial`.** The output is scanned for the usual IOS
> refusals (`% Invalid input`, `% Incomplete command`, `% Ambiguous command`,
> `% Bad`, `% Unrecognized`, `Command rejected`). If any is found the status is
> `partial` and the refused lines are listed under the output. A failed save is
> `partial` too. Other error
> texts are not recognised, so still read the output. Secrets in it are
> redacted.

### 5.2 Target probe: when you need it

`core.net_ssh.ConnectHandler` decides whether to tunnel through a bastion in
this order ([core/net_ssh.py](../core/net_ssh.py), pinned by
`ProvisioningNamesTheProbeExplicitly` in
[tests/test_bastion_probe.py](../tests/test_bastion_probe.py)):

1. Look the target IP up in the inventory. If it belongs to a probe in `jump`
   mode, tunnel through that probe's bastion.
2. Only if the inventory lookup finds **nothing**, use the probe you named in
   `#provSshProbe`.
3. Tunnel only if that named probe is in `jump` mode. Naming a `central` or
   `agent` probe changes nothing.

A day-0 device has no inventory row by definition, so step 1 finds nothing and
the connection is dialled **directly from central** — which, for a device
inside a customer network reachable only through a bastion, is a connect
timeout. **Name the probe.** The dropdown is filled from `/api/probes` the first
time you switch the delivery mode to SSH.

Note that this is the *jump* mechanism only. An **agent**-mode probe does not
relay provisioning pushes: the push is dialled directly from central regardless
of what you select. For an agent probe the device must be reachable from central
by IP.

---

## 6. Push via console / serial (Cisco switch)

This is the real day-0 path: a switch straight out of the box has no IP.

Switch `#provDeliveryMode` to **Push via Console/Seriale** to reveal
`#provSerialFields`: `#provComPort` and `#provBaudrate` (default 9600).

> **The serial port is enumerated on the SentinelNet server, not on your
> browser's machine.** `#btnProvRefreshPorts` calls
> `GET /api/provisioner/serial-ports`, which runs `pyserial`'s port scan in the
> server process. If SentinelNet runs on a different host from the one with the
> USB-serial adapter plugged in, this mode cannot work at all — no amount of
> typing a COM name will help. Run the server on the laptop that holds the
> cable, or use SSH delivery.

The refresh button pops an alert listing every port found *and overwrites
whatever you typed in `#provComPort` with the first one*. Check the field after
clicking it.

What gets sent, with fixed delays and **no prompt matching whatsoever**: blank
line → `enable` → `configure terminal` → every config line → `end` →
`write memory`. There is no login step. The code assumes the console is sitting
at an unauthenticated or already-privileged prompt, which is true for a
factory-fresh switch and false for one you have already provisioned once.

Delays are fixed (0.3–1.0 s per line) and the "output" is whatever happened to
be in the receive buffer when each delay expired. It is a rough echo, not a
transcript, and it can miss the device's replies entirely. It is scanned for
IOS refusals like the SSH output (§5.1), but a reply that was missed is not
counted: `success` here proves little.

---

## 7. Verify

1. **Read `#provOutput` in full.** On `[partial]` the refused commands are
   listed at the bottom, or the output says that the save failed; on `[success]`
   still read the body for errors the scan does not know.
2. **Reconnect independently** — console, or SSH to the new management address —
   and confirm the running-config. Nothing in SentinelNet re-reads the device
   afterwards.
3. **Cisco: confirm it was saved.** A save failure is reported inside a
   `partial` response, with a reboot pending (§5.1). `show startup-config` and
   `show reload` are the only real answers.
4. **Check `audit.log`** (see [operations.md §1](operations.md)). One line is
   written per materialised generation and per push, naming the user, the
   target and, for a push, the resulting status.

---

## 8. Register the device

Neither generating nor pushing touches the inventory. In **Inventario**, click
**Aggiungi apparati** and either paste the new management address (the
wizard checks it before adding), or follow its "full form" link to the device
form (`#deviceFormSheet`), which has every field below:

1. **Tenant** `#devGroupSelect` (`#btnInlineNewTenant` creates one inline).
2. **Probe** `#devProbeSelect` — for a device behind a bastion, the same
   bastion probe you named in `#provSshProbe`. From now on the probe is resolved from
   the inventory and you never name it again.
3. **IP** `#devIp` — the management address the day-0 config just set.
4. **Vendor engine** `#devVendor`.
5. **Transports** `#devTransports` — SSH:22 by default.
6. **Credentials** `#devProfile`: the standard network profile, a tenant
   identity, or dedicated credentials. Whatever you chose, it must match what
   the day-0 config actually configured on the device.

---

## 9. Troubleshooting

### 9.1 The push cuts the path it is riding on (Cisco)

The single most common way to brick a remote day-0 push. The generated config
touches, among other things, `interface Vlan<mgmt>` and its IP, `line vty`,
`transport input`, `aaa new-model` and `login block-for`. Push over SSH *to the
address the config is about to change*, or reshape vty/AAA under your own
session, and netmiko's connection dies mid-`send_config_set`.

What the code does then: the exception is caught and you get
`{"status": "error", "message": "<netmiko error>"}`. That is all.

- If `reload in` was accepted, the switch reboots within 10 minutes into its
  last saved config, undoing the push. Wait for that before driving to the
  site. On a device that refused the command nothing is rolled back.
- The response carries **no partial output** — you cannot tell from it how far
  the push got.
- `save_config()` never runs, so the device's *startup*-config is still the old
  one. SentinelNet does not check that the switch came back.

**Avoid it rather than recover from it:** deliver day-0 over console/serial, or
SSH in on an address the config does not touch and move management afterwards.
If you are pushing through a bastion, the same reasoning applies one hop out —
a change to a route or policy the bastion's path depends on kills the tunnel
too.

### 9.2 Device behind a bastion: connect timeout

Symptom: `status: error` with a connection timeout or "no route", on a device
you know the bastion can reach.

Cause: `#provSshProbe` left on "Automatica (da inventario)". A day-0 device is
not in the inventory, so there is nothing to resolve and the push is dialled
directly from central (§5.2).

Fix: pick the bastion probe explicitly. Check that the probe really is in `jump`
mode — a `central` or `agent` probe in that dropdown is accepted and ignored.

Two bastion-specific errors surface through the same `message` field, and both
mean the *bastion* refused you, not the device:

- **`Il bastione ... ha rifiutato l'utente ...: credenziali del bastione, non
  del dispositivo.`** Fix the probe's bastion identity. Rotating the device
  credential will not help. Note that a probe's cached SSH transport is
  invalidated when you edit the bastion address, port or identity, so the next
  attempt re-authenticates.
- **`Il bastione ... presenta una chiave host diversa da quella registrata.`**
  The pinned host key changed. Either the bastion was rebuilt or someone is on
  the path. Remove the stale line from `ssh_known_hosts` in the data directory
  *only if you know why it changed*.

### 9.3 Wrong or missing enable secret (Cisco)

Two fields are labelled "Enable secret" and they are not the same thing:

| Field | Meaning |
|---|---|
| `#provEnableSecret` (Apparato & parametri) | The enable secret the device **will have** after the push. Goes into the generated `enable secret` line. |
| `#provSshSecret` (SSH delivery panel) | The enable secret used to **log in right now**. |

Leave `#provSshSecret` empty and the code falls back to the SSH login password
(`secret or password`). If neither is right, `conn.enable()` raises before any
configuration is sent: `status: error`, nothing applied, the device untouched.
That is the benign failure.

On a second push to the same switch, the credential you need in
`#provSshSecret` is the one the *first* push installed.

### 9.4 The COM port is not available

`#btnProvRefreshPorts` returning "Nessuna porta seriale rilevata sul server"
covers several distinct causes, and the code cannot tell them apart:
`list_serial_ports` swallows every exception and returns an empty list. So an
empty result means **any** of:

- the adapter is plugged into a different machine than the server (§6),
- `pyserial` is not importable in the server's environment,
- the USB-serial driver is missing,
- there genuinely is no port.

If you type the port name manually and the open fails, you get a proper
`status: error` with the operating system's message — access denied (something
else holds the port: a terminal emulator, a previous session), or no such file.
Close the other terminal program first; the port is exclusive.

### 9.5 A Cisco push that fails partway

What you can and cannot learn from the response:

| Situation | What you get |
|---|---|
| SSH session dies mid-push | `status: error` + the exception text. **No partial output.** How far it got is unknowable from here — reconnect and read the running-config. |
| SSH survives, device rejects some lines | `status: partial` + the refused lines. A refusal worded differently from the known ones (§5.1) still gives `success`. |
| Save fails after a good push | `status: partial` + `[Salvataggio configurazione non riuscito: ...]` appended. The reload stays armed: the switch reboots into the old config. |
| Serial, port opened | `success`, or `partial` if a refusal was caught in the echo. There is no prompt matching, so a refusal can be missed. |
| Serial, port could not be opened | `status: error` + the OS message. |

There is no retry, no resume and no "apply only what is missing". Re-running
the push re-sends every line from the top. Whether that is harmless depends on
the device and the specific commands (§10), so verify the current state before
you re-run rather than assuming.

A half-applied device leaves no record anywhere except `audit.log` — nothing is
written to the inventory by a push.

### 9.6 The request is refused

Generate, download and push all write the server's reason in `#provOutput`:

- **422**: a mandatory credential is missing (§4.7); the message names it.
- **403**: the role is not enough. Pushes need an admin with no tenant limit.
- **409**: the target IP is already in the inventory (§5.1).

A 401 is handled globally and logs you out.

### 9.7 Interactive prompts (Cisco)

Neither delivery path answers a question from the device. Serial sends bytes on
a fixed timer with no prompt matching; SSH uses netmiko's defaults with no
custom expect strings, and answers only the questions of `reload in`. Any
generated command that asks something — over serial, `crypto key generate rsa`
where keys already exist — is unhandled: the next config line goes into the prompt as the answer.

What the device does in response was **not verified** here — see §10.

---

## 10. Known limits and unverified behaviour

Verified from the code, and worth knowing:

- **The wizard performs no client-side validation.** No required-field check
  (the server does the one on credentials, §4.7),
  no IP or interface-name syntax check, no cross-field consistency check.
  `hostname` falls back to `Switch` if left blank. The first
  thing that ever validates your input is the device itself.
- **Fields in the API schema with no form control.**
  `aaa_servers` beyond the first (the schema allows three), `vtp_mode`,
  `stp_mode`, `snmpv3.group`, `aaa_servers[].auth_port` / `acct_port`. These
  are reachable only by calling `POST /api/provisioner/…` directly with your
  own JSON body; the UI can neither set nor display them.

Not verified, and deliberately not documented as fact:

- **What real hardware does with an interactive prompt** (§9.7). The absence of
  prompt handling in SentinelNet is verified; the device's reaction to it was
  not tested and is not described here.
- **Whether re-running a Cisco push is idempotent.** Re-sending the full line
  set is what the code does; whether that is safe for a given command on a
  given platform — `channel-group`, an existing
  `username` entry — was not tested.
- **The AI config generator panel** (`#btnGenCfg`, `/api/ai/generate-config`,
  [static/js/ai.js](../static/js/ai.js)). Verified only that it writes text
  into `#genCfgOutput` with a Copy button and does not feed the wizard form or
  any push path. Its output quality and prompt behaviour are outside the scope
  of this document.
