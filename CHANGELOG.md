# Changelog

Notable changes per release. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[SemVer](https://semver.org/), with `core/version.py` as the single source of
truth.

This file starts at 0.24.0. Earlier releases were not written up as they
happened — `git log --grep="chore(release)"` is the record for those.

## [Unreleased]

## [0.80.0] - 2027-01-01

### Fixed

- Notifications: the tenants can be chosen. The list was always empty, so the scope
  could only be all of them.
- New configuration: the tenant of the AI proposal is filled in when the page opens.
  It stayed empty until Credentials had been visited.
- A long choice in a dropdown goes to a second line instead of ending with an ellipsis.
- The inventory fits its frame down to a window of about 1150px: the commands no longer
  cover the *Tools* column. On narrow tables the button that picks the columns stays in
  sight.
- The SSH terminal starts on the keyboard, and its first lines no longer show `\r\n`.
- Every list of tick boxes has the frame of a field. The export, scan and bulk command
  dialogs have a *Cancel* button, and the commands of a checklist question have a name
  for screen readers.
- On a phone the category filters of Discovered devices stand side by side.
- Security: what people type in a firewall audit (customer, interviewee, findings,
  recommendations, questions) appears in its report as plain text, never as HTML. In
  English, guidance with an apostrophe or a symbol is still translated.
- The firewall audit report in English has the titles of the questions, the warning on
  the prerequisites and the name of the template in English too.
- On screens under 1600px the commands of an inventory row no longer end outside the
  table: they stay fixed on the right.
- A dialog taller than the window scrolls, with its title and its X in sight. *My
  profile* could not be closed with the mouse on a low screen or at 200% zoom.
- On a phone the cards of Config analysis show all their commands, short pages have
  no blank band under the logo, and tick boxes sit next to their label.
- In demo mode the banner no longer covers the X of the side panels or pushes the user
  menu off the screen.
- In English, the built-in device categories and the example values are no longer in
  Italian. Blueprint dates follow the language.
- Every dialog closes with a real button, reachable from the keyboard. Columns of
  commands have no sort arrow.
- On Firewall Hygiene long CLI previews scroll inside their card, and the commands of
  a Blueprint location stay in sight. FortiGate shows no empty plates before the first
  query, and a menu group with nothing to open is hidden.
- The lamp on Traffic is green only when a syslog listener is known to run. It was
  green for a viewer with no listener, and for an administrator after Pause and Resume.
- Without a connected FortiGate, who is not an administrator is told to ask one, not to
  use a button they do not have.
- On the map the Export menu is no longer covered by the open sections of the side panel.
- Editing a device whose vendor is not in the list keeps the vendor instead of showing
  an empty field.
- The state of a high availability group follows the language. Vendor Watch shows no
  empty table before the first search.
- Screen readers: the commands of a Config analysis card are outside the row that opens
  it, each menu group is a list of its own, and code boxes scroll from the keyboard.
- With the interface in English the server answers in English too: errors, notes of the
  configuration converter, routing and diagnosis warnings, the terminal, the questions
  of the audit checklist and its report. Scripts that call the API still get Italian.
- A compliance report opened outside the application no longer shows a Word button that
  cannot work.
- In the dark theme, critical CVE pills, links in the Blueprint checks and the numbers
  of the MCP guide are readable.
- With the interface in English, the audit checklist, the probe agent panel,
  the Ctrl+K palette, the keyboard shortcuts, the notification rules, the WLC
  tab and parts of the switch provisioner no longer show Italian labels.
- Keyboard focus is visible on every field, filter and menu, in both themes.
- Screen readers get a name for every form control built at runtime, including
  the field that confirms a port isolation.
- Situation no longer says that no device needs attention while a CVE, backup
  or drift card is red: the list and its counter are about reachability and say
  so, and with nothing measured they show no number instead of zero.
- With no devices, the backup card on Situation shows N/A and says there are no
  devices, instead of a green OK.
- Text and buttons on one line sit at the same height: the notice that SMTP is
  disabled, the other notices, and the labels and fields of filter bars.
- On a phone the Settings page no longer scrolls sideways: the telemetry table
  scrolls inside its own frame and a long folder path wraps.
- N/A on the CVE and drift cards is grey, like on the other two, no longer the
  yellow of a warning.
- Table columns sort from the keyboard (Enter or Space on the header) and tell
  a screen reader the direction.
- On a touch screen the everyday buttons are 44px tall and the pencil that
  renames a device is visible.
- On a phone the Endpoint filters fold behind a *Filters* button, which shows how
  many are set, so the table starts on the first screen.
- White text on a destructive button being pressed is readable in the light theme.
- On Discovered devices the lamps follow the number: grey at zero, amber or red
  only when there is something to check or a conflict to solve.
- Traffic says when the state of the syslog listener cannot be read, instead of
  hiding the notice.
- Scheduled triage cards have their border and background back, and the cards of
  discovered neighbours on Vulnerabilities no longer look clickable as a whole.

### Changed

- Text fields, dropdowns, dates, text areas and multiple choices look the same on every
  page: 36px, one corner, one ground, one font. There were 62 variants. Filters, small
  buttons and menus follow their own single shape too, and the commands of
  Organizations, Users, Probes and Vendors are buttons, no longer text links.
- Notices, confirmations and one-line inputs appear in the app's own dialog, in its theme
  and language, no longer in the browser's box. A confirmation starts on Cancel.
- Notification rule, new audit, new question, high availability group, keyboard shortcuts
  and the report previews look like every other dialog.
- Vulnerabilities, Traffic, Config analysis and Config Drift have the same page title
  as the others, without a box around it.
- Sections that open show a chevron on the right of the row instead of the
  browser's triangle; short details say *Show* / *Hide*, and on Situation the
  evidence link also says how many lines it opens.
- Filters with up to four short options (time window, action, delivery status,
  table density) show them side by side instead of in a drop-down list.
- Sorted table columns are marked with an arrow, no longer with a triangle.
- Buttons, tabs and filters have one shape per function on every page: what stands
  on one line has one height, every tab has the same blue underline, and dialogs
  end with Cancel and then the main action, on the right.
- Page commands are to the right of the title on Inventory, Discovered devices and
  Blueprint too, and on Audit the tabs are below the title like everywhere else.
- `DESIGN.md` describes the blue interface the app ships, not the laminate panel
  it replaced in August.

## [0.79.2] - 2026-12-31

### Changed

- On Windows, saving users, probes and other protected files is faster: the
  account's SID is looked up once per run instead of twice per save.

### Fixed

- Day-0 push over SSH: when the configuration cannot be saved on the switch the
  result is `partial`, no longer `success`, and says that the switch will reboot
  and lose the configuration unless it is saved by hand.
- Bulk commands in configuration mode: a device whose configuration could not be
  saved is shown as *Incomplete* and counted with the errors, and the audit log
  says so. It was reported as OK.
- Bulk commands on Juniper and Palo Alto: with *Save configuration* ticked the
  changes are now committed; they used to stay in the candidate configuration,
  reported as OK. The commit includes any other change already pending there,
  and is not run if the device refused a command. Without the tick, and without
  a `commit` among the commands, the device is shown as *Incomplete*.

## [0.79.1] - 2026-12-30

### Fixed

- Static routes read from a backup show their exit interface on Juniper, Palo
  Alto and NX-OS too, per VRF or virtual router. Juniper routes with several
  next hops show all of them, a disabled interface no longer counts as
  connected, and NX-OS routes inside a VRF are listed. A route whose exit the
  configuration does not give stays empty.

## [0.79.0] - 2026-12-30

### Changed

- Routing tables read from a backup also show the networks connected to its
  interfaces (SVIs, routed ports), and each static route shows its exit
  interface.

### Removed

- The alternative interface designs (Design 1, 2 and 3) and their picker in
  Settings. The light and dark themes stay.

## [0.78.1] - 2026-12-26

### Fixed

- Config analysis, firewall hygiene and the network dossier were slow on large
  inventories: they searched the backup folder again for every device, and the
  analysis cache stopped working past 128 devices.
- Opening the config analysis of a large inventory made the server unresponsive
  to everyone else for a moment.
- The network status report took several seconds with a month of logs stored.
- CVE summary and config drift no longer create a backup folder for every device
  they look at.
- Devices with an uploaded config and devices never scanned are "not measurable"
  on every page. The Situation page counted them as unreachable, the one-line
  diagram as active and the map as online.
- Config analysis: the Validation view printed raw JSON for FortiGate, and the
  route map stayed empty.
- On phones and narrow windows the menu is closed until opened. It used to push
  every page a full screen down.
- Routing tables read from backups no longer say that the devices did not answer.
- Interfaces: a port shut down by the administrator is "down by design", not an
  unexpected outage.
- Endpoint ports: no green check when there are no counters to judge.
- Hardening audit: five grades, A to E, instead of three. 4% and 55% were both C.
- Text contrast raised to WCAG AA in the light and dark themes.
- What-If on Cisco named ACLs saved without sequence numbers: disabling or
  tightening a rule always acted on the first one. The rules are now numbered as
  IOS does (10, 20, 30) and every page shows the number instead of "ext".
- FortiGate: certificate verification is on by default when a token is added.
  "End sessions" stays disabled until a firewall is chosen, and the empty views
  say how to connect the first one.
- Endpoint: times are local, as on the other pages. They were UTC, unlabelled.
- Discovered devices: a device without a category showed the first one of the
  list, usually "Access point". It now says "Not classified".
- Traffic: with observability off the page no longer shows a green "live" badge,
  and points to Settings instead of an environment variable.
- Config drift opens on the device with most deviations, and interfaces list
  what is down first.
- Probes: the row commands no longer run off the right edge.
- Form fields without a style of their own are no longer grey boxes; the open
  sub-tab is announced to screen readers; Italian texts use real accents.

## [0.78.0] - 2026-12-26

### Added

- Network dossier: the problems can be filtered by severity and by device.
- Network dossier: export to Word, in the language of the page.

### Fixed

- Palo Alto backups taken over SSH were stored but not read: they nest braces,
  and only the `set` and XML formats were understood. Policy analysis and test,
  hardening audit, static routes, unused objects, path trace, Purdue checks and
  the network dossier now read them. Until now those firewalls showed no rules
  and no routes.
- Palo Alto: shared addresses and services used in a rule are now recognized in
  the `set` format.
- Hardening audit, Palo Alto and Juniper: the Any-Any check passed a rule open to
  any source, destination and service when it named its zones, as nearly every
  rule does. It now fails, as it already did for FortiGate.
- The name of a Palo Alto firewall read from its backup ended with a semicolon.
  It is corrected at the next backup.

## [0.77.0] - 2026-12-26

### Added

- **Network dossier**, a second page of the Blueprint tab: what an
  organization's network looks like today, read from the config backups without
  contacting any device. It covers VLANs, trunks, port-channels, spanning tree,
  routes, the zone matrix of the firewalls, published servers, VPNs, network
  services, redundancy and the access ports. The problems found are at the top,
  grouped, each with why it matters and what to do. Cisco, FortiGate and Palo Alto backups are read; for the others the
  page says so.
- Dossier snapshots: save one before a change and compare it with the state
  after. The comparison names each item added, removed or changed, and the
  fields that differ.

## [0.76.6] - 2026-12-24

### Fixed

- The 2D map did not take the whole width while the locations panel was closed:
  a strip before a tenant was chosen, with the legend over the zoom bar, and an
  empty band on the right with a tenant open.
- After choosing a tenant, the map kept asking to choose one, or kept showing
  the previous tenant's drawing, until the new one arrived. It now says it is
  loading, and says so if the map cannot be loaded.

## [0.76.5] - 2026-12-24

### Removed

- The three buttons inside the firewall audit report (Scarica PDF, Stampa,
  Scarica HTML): the browser blocked them and they did nothing. The preview
  window keeps its own, which work.
- html2pdf.js, used only by the first of them.

### Fixed

- The preview of the firewall audit report no longer offers the Word export: it
  failed, or exported the last compliance report instead.

## [0.76.4] - 2026-12-24

### Fixed

- The topology map changed zoom by itself. Opening a side panel or resizing the
  window scaled the drawing, in every view; a filter or a refresh in Schema
  fitted the whole site again, and so did opening or closing a group. Zoom and
  position now stay where they are. Same for the Blueprint and Routing maps.
- Events queued just before a stop could stay unwritten, if the stop came before
  the database writer had started.
- A backup of a single device now says how it ended: done with the configuration
  unchanged, done with a new version archived, or refused. Before, a success
  showed nothing. A triage of several devices ends with the counts.
- Config Drift no longer archives a new version of a Cisco AireOS WLC each time
  the controller hears a different rogue client.

### Security

- Dependencies updated, among them the ones with recent advisories: FastAPI
  0.168.4 with Starlette 1.11.2, websockets 17.4, pysnmp 7.1.38 and pydantic
  2.14.4. Also cryptography 51, bcrypt 5.1, uvicorn 0.58 and paramiko 5.1,
  which offers a post-quantum key exchange to devices that support it.
- html2pdf.js 0.14.0, with jsPDF 4 in place of 2.3.1.

### Changed

- The minimum Python version is 3.11.5.

## [0.76.3] - 2026-12-22

### Fixed

- Six elements stayed on screen when they had to be hidden: the "no AI profile"
  label in Categories, the "cached" label of the path trace, the firewall
  notice, ICMP type field and findings bar of Policy Test, and the reason line
  of IP Investigation.

## [0.76.2] - 2026-12-22

### Security

- An agent probe could take over a device of the central site or of another
  probe by sending its IP and tenant and, where the central manages the probe's
  devices, receive its credentials. It now updates only its own devices and
  those in a location assigned to it; the others are skipped and audited. A
  central device no longer moves to a probe by itself: assign it to the probe,
  or to one of its locations.

### Fixed

- Every inventory sync of an agent probe removed the identity assigned to its
  devices. Assign it again to the devices that lost it.
- With the same IP in two tenants, the inventory, MAC, ARP and syslog data sent
  by a probe go to the device of that probe.

## [0.76.1] - 2026-12-22

### Fixed

- Network Blueprint: the draft bar no longer stays on screen when there is no
  draft.

## [0.76.0] - 2026-12-22

### Added

- Map: every location shows whether it is reachable, unreachable or not
  measured, from the ping monitor on its gateway.
- Network Blueprint: a link has an optional "IP to check", the address at the
  other end of the line. The ping monitor checks it and the map shows the
  state of MPLS, WAN and LAN lines too. Without it, with the monitor off,
  behind a bastion or with an address two tenants use, the line stays "not
  measured". Existing databases get the new column at the first start.
- Network Blueprint: an existing link can be changed (operation
  `update_link`, also for the assistant and MCP) without removing it.

## [0.75.0] - 2026-12-22

### Added

- The device export has `Location` and `Area` columns: an exported CSV imports
  back onto the same places.
- Map: the overviews (locations, areas) can be exported too. PNG and PDF look
  like the screen; in draw.io and Visio blocks and links stay editable objects.

### Changed

- Map, Hierarchy: a device with more than six devices below it and nothing
  under them lays them out in rows of six, each row with its own line, instead
  of one very long row. The rows are one level; positions moved by hand stay.

## [0.74.0] - 2026-12-22

### Added

- The 2D map is split in pages. An organization opens on its locations, with
  headquarters on top and the VPN, MPLS, WAN and LAN links declared in the
  Network Blueprint; a location opens on its areas (buildings, floors,
  departments, offices, racks, nested as needed); an area opens on its devices.
  Cables that leave a page end on a connector that leads to the other page.
- Map: navigator on the left with search by area, device or IP, path of the
  page on top, address of the page in the URL, "Unreachable only" filter, and
  "All devices" for the whole drawing as before.
- Map, Edit panel: create, rename, nest and delete areas, move devices, and
  copy the areas of one location to others, with a preview; devices are sorted
  by the words in their hostname. The CSV import accepts an `Area` column.

### Changed

- Map toolbar: the menus became two side panels, Filters (what is shown) and
  Edit (structure, core, segments, layout). The legend starts closed.
- On the pages of the map, long Schema rows wrap by default, and a page too
  wide to be read opens on its top row at a readable zoom.

### Fixed

- Map: switching tenant could reuse the positions of the previous one instead
  of the saved ones.

## [0.73.6] - 2026-12-22

### Fixed

- With about a thousand devices the page froze: the device table was rebuilt
  from scratch at every row, and the Schema and Hierarchy maps were redrawn
  once per device while being laid out. Both are now written once.
- Several users opening the map together each computed it again and slowed one
  another down. One request computes it and the others wait for the result.

## [0.73.5] - 2026-12-22

### Fixed

- The device list took about a second with 1000 devices, and half a minute with
  many users at once: it opened the database once per device to read its probe.
  It now looks each probe up once, without the database.

## [0.73.4] - 2026-12-22

### Added

- Inventory, tenant actions: "Which customer am I connected to?" reads the SSH
  host key of known devices, without logging in, names the customer whose
  network is reached and offers to run the triage of that one only.

### Changed

- The vendor registry moved from Organizations to Settings, as "Vendors and
  drivers". A new vendor now picks the supported vendor it behaves like, and
  editing the registry takes an administrator who sees every organization.

### Fixed

- Two organizations with a device on the same IP: deleting, renaming or moving
  one could change or delete the other's, even for a user limited to one
  organization. Assigning credentials in bulk had the same defect. A limited
  user can also add an IP that another organization already has.
- The same two devices also shared status, version, model and serial number, and
  an action from an inventory row could reach the wrong one: bulk commands and
  the CLI terminal could open the other organization's device, with its
  credentials, a device behind a bastion was contacted directly, and the backup
  download could return the other's file. Ping, triage, terminal, bulk commands, backups, project vault and configuration
  analysis now act on the device of that row. Results saved before this version
  cannot be told apart, so those devices show as not scanned until the next ping
  or triage.
- The same IP can lead to a different customer depending on the VPN that is up,
  and with credentials valid on both a triage saved one customer's configuration
  as the other's. Each organization's device now has its own SSH host key,
  checked before any login: another organization's device is refused, a new or
  changed key needs a confirmation from the inventory row. A serial number that
  differs from the recorded one stops the backup until confirmed. A replaced
  device no longer needs its line removed from `ssh_known_hosts` by hand: the
  triage from its row asks to confirm the new key. For such an IP
  a ping counts only if the key matches, and the ping monitor reports "not
  measurable".
- Creating an organization with the name of an existing one reset that
  organization's display name and description. It is now refused.
- Vendor registry: it accepted drivers that do not exist, its own example
  included, and "Delete" on a predefined vendor did nothing.
- Site agent: one device without usable credentials stopped the MAC collection
  of the whole site, and a device without a driver was read as a Cisco.
- ARP collection uses the right command for a vendor written as an alias, such
  as `nexus`.
- Switch provisioning showed "[undefined]" when the server refused the request;
  it now shows the reason. Other actions that failed in silence report it too:
  device delete, triage start, schedule on/off, organization SNMP, MAC
  overrides, interface suppression, active AI profile, active FortiGate, sign
  out everywhere.
- Map: Nexus neighbors are shown and each end of a cable names its own port.
  Industrial endpoints without a system name are shown, and different devices
  with the same factory name or behind the same port stay separate.
- Flow and rule analysis: each service of a rule keeps its own ports (HTTPS +
  DNS also permitted UDP 443). Discard routes, VRF lookup, recursive routes,
  traffic to the device itself, undefined ACLs, nested groups and the PAN-OS and
  Junos default rules are evaluated correctly.
- `show` outputs with layouts that were skipped are now read, such as MAC tables
  with several or wrapped ports.

## [0.73.3] - 2026-12-11

### Changed

- Renamed the "Validazione policy" / "Policy validation" tab (`#tab-policy-test`)
  and its UI/error references to **Analisi flussi & regole** /
  **Flow & rule analysis** to accurately cover switches, routers and firewalls.

## [0.73.2] - 2026-12-11

### Changed

- **IP investigation analysis accuracy (FortiOS & exposure engine):** parsed SD-WAN
  zones and `system zone` mappings into `iface_to_zone`, fixed `router static`
  parsing for `sdwan-zone`/`dstaddr` routes and skipped `blackhole` entries,
  avoided false-positive dynamic routing warnings on empty `router ospf`/`bgp`
  redistribute shells, excluded WAN interfaces while including routed non-default
  static subnets (e.g. IPsec tunnels), added targeted `/32` and custom-port
  probes without false `lateral_admin` findings on DNS, discovered all
  multi-group/scheduled SSL-VPN policies, and scoped matching rules to the
  host's ingress/egress interfaces/zones or VIPs.
- **IP investigation device checklist & `.docx` report:** used detected
  `memory`/`disk` log device on diskless FortiGates, fixed inbound VIP
  `policy-lookup` to query external IP and port, compacted multi-port/category
  CLI blocks, enforced fixed column widths with `w:tblHeader`/`w:cantSplit`,
  grouped identical blocked peer ports, collapsed implicit-deny appendix
  matrix rows, added per-IP executive summary & consolidated priority actions,
  clearly delimited per-direction sections, removed unused hypervisor phrasing,
  set OOXML proofing language, and cleared default `.docx` author/comment metadata.

## [0.73.1] - 2026-12-11

### Changed

- Firewall Hygiene & Delta Tracker moved from Traffic into Audit & Compliance
  (`#tab-netsec-audit`).
- Live FortiGate troubleshooting (policy lookup, active sessions, NPU sniffer
  CLI, traffic logs, client diagnosis) moved into a dedicated Firewall Live
  sub-tab under Network & FW Troubleshooting (`#navRoutes` / `#tab-fw-live`).
- FortiGate tab slimmed to read-only device state and opened to operators;
  destructive actions (session kill) and token/admin settings remain restricted.

## [0.73.0] - 2026-12-10

### Added

- **IP investigation: verification commands (phase E1).** Each IP card lists
  the commands to run on each selected firewall for what the backup and the
  API could not show (presence, identity, live sessions, rule confirmation,
  hit counts, logs, short debug flow trace, VPN users, switch-side checks),
  generated only from the gaps the analysis hit, with IP, interface, VDOM,
  vsys and zones filled in. A second, always-present group hunts suspicious
  activity towards the internet and towards the internal networks. Every
  command is read-only or labelled active with its stop command; none
  changes the configuration. Both groups are in the report appendix.
- **IP investigation: pasted output as evidence (phase E2).** The output of
  a checklist command can be pasted back: ARP tables, session lists, policy
  lookup / `test security-policy-match`, PAN-OS rule hit counts and log
  displays are parsed into evidence (presence, destinations, rule confirmed
  or contradicting the backup, the same activity findings as the API check).
  The report re-parses the pasted text and adds a "Checks run on the device"
  section. Nothing pasted is stored or logged.

### Fixed

- FortiOS `diagnose sys session list` parsing dropped sessions with source
  NAT, whose original flow is printed on `hook=post`.
- ARP output parsing kept incomplete all-zero MACs written with colons.

## [0.72.0] - 2026-12-10

### Added

- **IP investigation, phase D: exposure by direction.** Inbound probes towards
  the IP from every other connected subnet and from the SSL-VPN tunnel pools
  (FortiOS `vpn ssl settings` / portal `ip-pools`), on the admin/risky ports
  plus a high port only service ALL allows; capped at 24 sources, reported
  when truncated. New findings `inbound_internal_any`, `inbound_vpn`,
  `published_cleartext`, `published_ot` and `published_unrestricted` (source
  any and schedule always), with explanations in both languages; `published`
  is high on any of them. Per published port: external → internal port,
  allowing policy, source restriction, schedule, IPS, application control.
  Deny rules deciding a probe are listed as protections, with the allow rules
  for other hosts placed above an outbound block. The report and the panel
  group the exposure in four directions (IP → internet, IP → internal,
  internet → IP, internal/VPN → IP) with logging status and the activity
  observed in each. Addresses carry their most specific object name from the
  backup. Phase B reads the FortiGate ARP table: no entry gives
  `not_present_now`, and with no log rows the report says the silence may be
  explained by the device being offline. The report closes with the
  information needed from the customer. PAN-OS: VPN access not evaluated.
- **IP investigation: firewall picker.** The panel lists the tenant's
  firewalls with hostname, IP, vendor, whether a backup exists and whether an
  API token is configured, all ticked by default with a select-all toggle;
  it reloads when the tenant changes. Exposure, activity and the report use
  only the ticked firewalls; a firewall outside the tenant is refused (403),
  an empty selection disables the run buttons with the reason shown. New
  `GET /api/ip-investigation/firewalls?tenant=`.
- **IP investigation: richer report.** Per firewall and IP, the table of
  matching rules (interfaces, source, destination, service, action, explicit
  or via any, security profiles, logging); the raw configuration block of
  every policy cited by a finding (FortiOS `edit … next`, VDOM-aware; PAN-OS
  set lines or XML entry; capped at 4 KB, credential-like values redacted);
  for every finding a "what it means / why it matters / recommended action"
  in both languages, PAN-OS wording where the mechanism differs; which
  firewalls were selected and which were left out. Appendix in landscape,
  CLI blocks in monospace.
- **IP investigation: full log evidence.** Each activity finding keeps up to
  200 log rows (was 5), newest first, with source and protocol and the total
  read; the panel shows 5 with a "show all" expander, the report prints them
  all in the appendix.

### Changed

- IP investigation panel: controls grouped (addresses, firewalls, activity,
  export) with consistent spacing.
- FortiGate Advisor: the detail panel is a focusable, labelled region; the
  risk note drops the side stripe for a full caution border and icon; type
  and radius values moved onto the design-system steps.

## [0.71.0] - 2026-12-10

### Added

- **IP investigation (phase A).** New panel next to Policy validation: up to
  ten IPv4 addresses are checked against the backups of the tenant's
  firewalls. Per IP: placement (gateway or transit), interface, address
  objects, VIPs, Client Map MAC, every rule naming the IP, and a fixed set of
  probe flows (internet, other subnets, inbound through VIPs) decided by the
  policy engine, so rule order and shadowing count. Findings: outbound to any
  port, risky ports, direct DNS, published, lateral admin ports, any→any
  rule, no inspection, not logged, no off-box log destination. Profile and
  logging findings are FortiOS only; other vendors show them as "not
  evaluated". Exposure from configuration, not observed activity.
- **IP investigation (phase B): observed activity.** A "Check activity (API)"
  button with a 1h / 24h / 7d window reads, from the tenant's FortiGates with
  an API token, the live sessions and the traffic, IPS, antivirus, web filter,
  DNS, application control and anomaly logs of each IP (log source tried in
  order disk, FortiAnalyzer, memory; the one used is shown), plus the events
  SentinelNet itself collected. Per IP: top destinations with bytes and
  internet/internal, countries, denied counts, security events, and findings
  backed by sample log rows: scan, many denies, risky ports to the internet,
  security events, large upload, anonymiser apps. FortiGates without a token
  are listed as not connected; agent-mode sites are not queried. Limits are
  explicit: no evidence is not "nothing suspicious", truncated logs, short
  memory logs, same-segment traffic. Nothing is stored.
- **IP investigation (phase C): customer report and PAN-OS parity.** An
  "Export report" button turns the results on screen (exposure and, if run,
  observed activity) into a .docx for the customer, in the UI language: the
  question, scope and method first, then per address a one-line summary
  ("Observed activity: 1 finding (1 high). Exposure: 3 findings."; no logs is
  "no evidence available", never "clean"), identity, activity findings with
  sample log rows, exposure findings with policy ids and the analysis limits;
  probe matrix and top destinations in an appendix. The server renders what
  the browser sends, it does not re-run the analysis, and the document states
  when the results were computed and from which backups and log sources.
  PAN-OS backups (XML and `set` format) now get the inspection and logging
  findings too: security profiles or profile group per rule, `log-start` /
  `log-end`, log forwarding profile, and syslog or Panorama as off-box
  destination. Junos and IOS still show them as "not evaluated".

## [0.70.8] - 2026-11-24

### Added

- **Manual config import, FortiGate multi-VDOM.** Below the per-section
  commands, a multi-VDOM block takes a VDOM name (default `root`) and prints
  the same commands split into `config global` and `config vdom` / `edit
  <name>`, with its own "Copia tutto". On upload the global and VDOM outputs
  are rejoined into one flat backup, global first, with a `#vdom=<name>`
  comment on top. One upload per VDOM.

## [0.70.7] - 2026-11-24

### Added

- **Manual config import, FortiGate: one command per section.** For the GUI
  CLI console, whose scrollback cannot hold `show full-configuration`, the
  guide lists `show <section>` commands (system, log, firewall, user, VPN,
  security profiles, routing) with their own "Copia tutto". A text file made
  of those outputs is rejoined into one backup on upload. `user local` and
  local certificates are left out.
- Manual import warns when a FortiOS file has neither `system global` nor
  interfaces (a truncated capture) instead of showing zero interfaces.

### Changed

- Config validation and the device PDF list rules that cannot be assessed
  offline (user/group matches, FQDN, dynamic or geography objects) on one line
  marked with an asterisk, explained once by a legend: SentinelNet does no DNS
  resolution.

### Fixed

- Device PDF: short columns (id, action, NAT, log, distance, status) are no
  longer split letter by letter.
- FortiOS values in single quotes (`set name ''`) are read as values, not as
  literal quotes.

## [0.70.6] - 2026-11-24

### Fixed

- Dialogs opened on their own (audit report preview, device PDF summary and
  the other full-screen previews) no longer slide under the topbar, the page
  cards and sticky table headers: opening a dialog kept clearing the z-index
  its template sets.
- Device PDF summary: section headings use an accent rule instead of a side
  bar.

## [0.70.5] - 2026-11-24

### Added

- **Routing tables: route summary and anomalies.** The "Riepilogo apparati"
  view opens with a per-device table (total, per type, default routes, top
  next-hops, ECMP, live/backup source with date) and an anomaly list: no
  default route, duplicate routes, next-hop outside the connected networks,
  static routes in the backup but missing from the live table. A click on an
  anomaly filters the matrix.
- **Routing tables: "Solo backup (senza SSH)".** `GET /api/routes?backup_only=1`
  reads the static routes of the last config backup without opening any
  session; the read is audited as a backup read.
- **Config Analyzer: PDF summary per device.** A "Riepilogo PDF" button on
  FortiGate and switch/router cards previews and downloads an A4 summary:
  interfaces, zone→zone policy matrix, policies, static routes, VIPs, IPsec
  tunnels and findings (FortiGate); VLANs/SVIs, routes, ACLs and interfaces
  (switch). Printed through its own route, `POST /api/config-analyzer/summary/pdf`,
  with a CSP-locked, script-off document.
- **Search box on device dropdowns.** Device selects with 10 or more entries
  get a filter field; it hides non-matching entries and never changes the
  selection by itself.
- **Security audit: "Advisor FortiGate" sub-tab.** The advisor of the last
  FortiGate scan has its own sub-tab next to Scan and Checklist.

### Fixed

- FortiGate hostname read from a config file is taken only from
  `config system global` (also under `config global`): a `set hostname` in
  webfilter rules or automation scripts no longer wins.
- Manual config import proposes the FortiGate address the GUI is reachable on
  first: interfaces with HTTPS/HTTP admin access and a public IP, then private
  ones, then the rest (secondary IPs included).
- FortiOS static routes to an address object, internet service or SD-WAN zone
  are no longer reported as default routes, also in `show full-configuration`
  backups; blackhole and disabled routes are marked.

### Security

- The audit report PDF print (`POST /api/netsec-audit/report/pdf`) no longer
  runs client-supplied scripts: client HTML with `<script` or `http-equiv` is
  refused, the page is printed under a CSP that blocks every external and
  local resource, and the pagination script is injected by the server with a
  per-request nonce. Before, a crafted report could pull internal HTTP
  services (by IP) or local files into the returned PDF.

## [0.70.4] - 2026-11-24

### Added

- **Map: "Salva disposizione".** One button, shown in every view, saves the
  map view, positions and choices on the server for the current user
  (`GET`/`PUT /api/map/layout`); opening the map in another browser, after a
  cleared cache or on another port restores them.
- Purdue view: dragged devices stay where they were put, across redraws and
  reloads; a device new since then goes at the right end of its level's band
  instead of over a moved one.
- Hierarchy view: a horizontal drag keeps its left-to-right order across
  reloads, opened or closed groups and new devices. "Azzera livelli" also
  resets the order.

## [0.70.3] - 2026-11-23

### Added

- **FortiGate advisor: feature-set (flow/proxy) awareness.** A flow policy
  with an antivirus, web filter, email filter, DLP or file filter profile in
  `feature-set proxy` gets `ADV-FEATURESET`: FortiOS accepts it with only a
  warning and the profile's proxy features silently stop working. The fix
  switches the profile to flow when no proxy policy uses it, otherwise
  assigns the policy a flow profile. Profiles reused by other
  recommendations follow the policy's inspection mode.
- `ADV-PROXY` no longer proposes flow for a policy that needs proxy (ICAP,
  WAF, video filter, inline CASB, SSH filter, or an antivirus profile with
  content disarm); on 2GB units with 7.4.4+ it lists what the forced
  conversion disables, and fixes proxy feature-set profiles along with the
  policy. Email filter, DLP (7.2+ `dlp-profile`) and file filter profiles are
  now read by the advisor (live and backup); a family the unit lacks is
  skipped silently.

## [0.70.2] - 2026-11-23

### Changed

- **FortiGate advisor UI**: master-detail view (FortiGate tab and Security
  Audit backup advisor). Recommendations are grouped by policy or profile,
  filterable by severity; the detail shows the policy in use (interfaces,
  addresses, service, NAT, inspection, security profiles, traffic) with the
  fields that triggered the rule highlighted, the problems found and the
  conditions ruled out, the risk, and the proposed change as a field diff
  (current → proposed) above the CLI. Recommendations now carry `policy`,
  `profile`, `checks`, `risk`, `changes` and `highlight`; existing fields are
  unchanged.

## [0.70.1] - 2026-11-23

### Added

- **FortiGate advisor on configuration backups**: the Security Audit tab runs
  the same advisor as the FortiGate tab on a FortiOS backup and shows its
  recommendations (per-policy CLI, reuse of existing IPS/SSL/AV/application/
  web/DNS filter profiles, hardware-aware) in a separate section below the
  benchmark. One engine (`advise()`) serves both the REST and the backup
  input. A normal backup is flagged (defaults assumed, prefer
  `show full-configuration`); checks that need traffic counters (policy order
  by volume) are listed as live-only.
- **Multi-VDOM**: the backup advisor, the live REST advisor and the benchmark
  rules work per VDOM. Recommendations carry their VDOM and CLI wrapped in
  `config vdom` / `edit <vd>`; benchmark rules are evaluated per VDOM
  (global + VDOM scope) and folded into one verdict (FAIL > WARN > PASS >
  UNKNOWN) with VDOM-prefixed evidence. Live: `vdom-mode` is detected with one
  extra call; a VDOM the token cannot read is reported in `errors` without
  stopping the others.

### Fixed

- Audit export: VDOM-prefixed evidence renders as "VDOM <vd> · Policy ID #N";
  the DOCX evidence line label ("Line N") and footer follow the report
  language.

## [0.70.0] - 2026-11-22

### Added

- **FortiGate advisor — antivirus and application control**: Internet-bound
  accept policies (dstintf with role wan, or `virtual-wan-link`) without an AV
  profile or application list get a finding whose CLI points at the best
  existing profile (AV blocking on HTTP with the fewest non-blocking
  protocols; application list with explicit block entries, most used first),
  or the built-in `default`. UTM-less rules scoped to specific hosts and
  service are treated as deliberate bypasses and not flagged. AV profiles in
  use that do not block on HTTP and application lists in use that only
  monitor are reported too. FortiOS 6.x AV profiles (`options` flags) are not
  judged.
- **FortiGate advisor — web filter and DNS filter**: same treatment for
  `webfilter-profile` (when the service can carry HTTP/HTTPS) and
  `dnsfilter-profile` (when it can carry DNS): reuse of the most used profile
  with explicit FortiGuard block categories, and a finding for profiles in use
  whose `ftgd-wf` / `ftgd-dns` filters only monitor or warn. Category IDs in
  the remediation CLI stay placeholders.

### Changed

- **FortiGate advisor reuses existing profiles**: on VIP, SSL and IPS
  findings the advisor now reads the unit's IPS sensors and SSL/SSH profiles
  and points the remediation CLI at a suitable one already there (badge
  "Riusa"/"Reuses", with how many policies already use it) instead of a
  template name. IPS: scoped to the right location, no packet logging,
  high/critical first. SSL server side: deep inspection, `replace` with a
  non-factory certificate, TLS >= 1.2; client side: certificate-inspection
  unless a deep-inspection profile is already in use. No suitable profile:
  the template stays.

### Fixed

- **Reorder suggestions never jump a deny**: Firewall Hygiene `reorder_top`,
  the `spu_bypass` placement and the advisor's `ADV-ORDER` used to propose
  moving a high-volume accept before the *first* accept of the table, crossing
  any deny in between and opening what it blocked. The target is now the first
  accept after the nearest deny above the rule (per ACL on IOS/NX-OS); a rule
  with a deny right above it gets no reorder suggestion.
- **FortiGate hardware profile on the REST path**: `monitor/system/status`
  returns `model_name: "FortiGate"` next to `model: "FGT60F"`; reading
  `model_name` first resolved every live unit to the generic profile, so the
  advisor lost its 2GB/proxy and VM-specific findings.
- **Advisor `ADV-BYPASS` on VIP policies**: an inbound policy to a VIP is a
  published service, where source `all` is expected; it no longer gets the
  "scope the bypass to /32" finding (`ADV-VIP-L7` already covers it).
- **NetSec Audit `SPU-BYP`**: the check required an explicit
  `auto-asic-offload enable`, which a plain `show` backup omits (it is the
  default), so any/any/ALL UTM-less policies passed. Absent now counts as
  offloaded.

## [0.69.0] - 2026-11-22

### Added

- **FortiGate L7/SPU — profili hardware e benchmark NetSec Audit**: aggiunto il
  catalogo profili hardware/ASIC (`services/fortigate_hw_profiles.py`), la
  lettura dell'header `#config-version=` nei backup FortiOS e il nuovo
  benchmark `fortios-l7-spu` con 8 controlli su ispezione flow/proxy,
  `auto-asic-offload`, deep SSL, sensori IPS, profili SSL/SSH e DoS policy, con
  guidance contestuale per modello e versione FortiOS.
- **FortiGate Live — Advisor L7/SPU, stato offload NPU e sniffer CLI**: nuovo
  endpoint `GET /api/fortigate/{ip}/firewall/advisor` e pill `Consigli L7/SPU`
  in dashboard; tile hardware/ASIC nello stato del firewall; colonne L7/SPU
  sulle policy; 6 famiglie di profili di sicurezza (`dnsfilter`, `ssl_ssh`);
  stato offload NPU con badge e tooltip sulle sessioni live (REST e CLI) e
  generatore CLI sola-copia per sniffer NPU (`diagnose npu sniffer`).
- **Config Analyzer & Firewall Hygiene FortiOS**: aggiunti campi L7/SPU sulle
  policy e sezioni `ips_sensors`, `ssl_ssh_profiles`, `dos_policies` in
  `fw_analyzers/fortios.py`; nuovi candidati di ottimizzazione
  (`reorder_top` e `spu_bypass`) con snippet dry-run/rollback e KPI dedicato
  nella vista Firewall Hygiene.

## [0.68.0] - 2026-11-21

### Security

- **Agent sonda: l'autorità sugli apparati è dell'agente (ADR-0009).** Nuova
  policy locale `device_policy.json` nella data dir dell'agente, modificabile
  solo sull'host: `allowed_subnets` (nessuna credenziale viene risolta per un
  indirizzo fuori) e `change` (dove un job CLI con bypass della blacklist può
  girare). Il config RPC `_agent_config` accetta solo le cinque chiavi della
  dashboard, con il loro tipo. Ogni job ricevuto finisce in
  `agent_jobs.jsonl` sull'agente. L'heartbeat riporta stato e conteggi della
  policy; Impostazioni → Flotta li mostra.
- **Cambio di comportamento all'aggiornamento**: al primo avvio l'agente
  scrive una policy di bootstrap (un `/32` per indirizzo già in inventario,
  nessun `change`). I job CLI con bypass vengono rifiutati finché in sede non
  si concede `change`; un apparato aggiunto dopo, localmente o dal centrale,
  non viene contattato finché la sua subnet non è nella policy.
  Vedi docs/probes.md §5.2.
- **Il centrale rifiuta subito (409)** un comando con bypass verso un agente
  che non riporta una policy (agente precedente, che onorerebbe ancora il
  bypass) o che non concede `change` su nessun apparato.

### Added

- **Report stato rete — fase B (storico e confronto)**: gli snapshot JSON si
  salvano nel database di osservabilità (schema v17,
  `status_report_snapshots`). Uno al mese per tenant con apparati viene preso
  in automatico (mese solare UTC, dal ciclo dello scheduler), altri a mano.
  Il confronto tra due snapshot dà per ogni evidenza lo stato da/a
  (migliorato, peggiorato, cambiato, invariato) e le metriche cambiate con il
  delta; rifiuta con 409 snapshot di `schema_version` o tenant diversi. Uno
  snapshot salvato si riscarica come `.docx` identico all'originale. Rotte:
  `GET/POST /api/reports/network-status/snapshots`,
  `GET /api/reports/network-status/snapshots/{id}`,
  `GET /api/reports/network-status/diff?a=&b=`. UI: Audit di sicurezza →
  *Storico e confronto*.

- **Service health check**: nuovo campo inventario per apparato *Porte
  servizio da monitorare* (`Service Ports`, es. `22, 443, 3389`, max 16), anche
  in export/import CSV. A ogni ciclo il monitor ping aggiunge un TCP connect per
  porta dichiarata. Un host che scarta l'ICMP ma risponde su una porta
  dichiarata conta come up (Windows scarta il ping di default). Una porta
  chiusa per 2 cicli consecutivi con l'host up notifica `device.down` con
  `ip:porta` (`device.up` al ritorno); un host giù notifica solo sé stesso.
  Visibile nella lista *da attenzionare* della Home, come chip nelle
  Impostazioni e nel tooltip dei nodi in mappa. `GET /api/ping-monitor/status`
  aggiunge `services: [{port, up}]` per apparato. Sonde bastion e agent escluse,
  come per l'ICMP.

## [0.67.0] - 2026-11-19

### Added

- **Tabelle di routing (layout B + drawer richiudibile A)**: navigazione a
  sotto-tab (*Matrice*, *Analisi di percorso*, *Riepilogo apparati*, *Flussi
  Sankey*), barra filtri unificata con densità tabella
  (`Compatta`/`Normale`/`Ampia`), filtro *Solo buchi*, pillole filtri attivi
  rimovibili, esportazione CSV della matrice, ispettore laterale richiudibile
  (*Dettaglio & LPM*, *Percorso*, *Flussi*) e verifica asimmetria *Percorso di
  ritorno* con *Swap* sorgente/destinazione.
- **Cache RIB breve per Path Trace**: `GET /api/routes` popola una cache
  thread-safe con TTL 180s per `(tenant, IP)` riusata da
  `GET /api/routes/trace?use_cache=1` (con toggle *Forza rilettura live* nella
  UI), evitando sessioni SSH/REST duplicate durante l'analisi di percorso.
- **Endpoint `GET /api/policy-test/{ip}/metadata`**: restituisce metadati del
  backup (`config_type`, timestamp, routing dinamico, interfacce, zone, ACL,
  regole e rotte statiche) per popolare i picker/datalist di *Packet Tracer* e
  *What-If*.
- **Ponti operativi cross-tab**: collegamenti diretti *Blueprint -> Analisi di
  percorso* (da ispettore sede e finding `link_no_route`), *Analisi di
  percorso / Ispettore rotta -> Validazione policy* (instradando
  automaticamente i firewall su *What-If*) ed *Esempi / Anomalie -> What-If*.

### Changed

- **Blueprint di rete**: cartiglio stato `.oneline-foot`, progress bar su
  *Primi passi*, toolbar diagramma (*Adatta vista*, *Legenda*, *Esporta PNG*),
  reticolo tecnico 24px, ispettore nodo al clic singolo, filtri
  categoria/severità e selezione multipla proposte con contatore,
  modifica/rimozione inline su sedi e collegamenti in bozza, datalist gateway
  dall'inventario e *Istruzioni assistente* integrate nel modale Assistente.
- **Validazione policy**: header `.page-head`, barra dispositivo con badge
  backup/routing e avviso firewall esclusi (*Passa a What-If* / *FortiGate
  Management*), navigazione secondaria segmentata, griglie responsive, filtri su
  *Esempi* e *Anomalie*, verifica batch *Verifica tutte le prove*, CLI
  dry-run/rollback copiabile e opzioni `position`, `src_intf`, `dst_intf`,
  `distance` + filtro *Mostra solo flussi cambiati* in *What-If*.

### Fixed

- **Blueprint — violazioni Purdue OT / IEC 62443 visibili**: mappati
  `purdue_dmz_bypass`, `purdue_layer_skip` e `purdue_subnet_overlap` in
  `blueprint.js` (`bpGroup_purdue`) e reso visibile il report errori per
  gateway dopo *Aggiorna dai gateway*.
- **Validazione policy — igiene `unused_object` e pipeline dinamica**: passati
  `config_text` e `vendor` a `analyze_policy_findings()` in
  `GET /api/policy-test/{ip}/findings`, ricostruita la pipeline *Packet
  Tracer* dinamicamente da `trace.steps` (evitando di mascherare `DENY` egress
  dietro un `PERMIT` ingress), aggiunta sincronizzazione `globalTenantChanged`,
  rimossi tutti gli `alert()` e portate tutte le stringhe nel dizionario
  bilingue `i18n.js`.
- **Analisi di percorso**: disabilitati `proto`/`dport` con suggerimento quando
  `src_ip` è vuoto, esposti `data.errors`, `exit_local` e rami ECMP
  `branches`, e aggiunti stati busy su lettura tabelle/trace/probe.

## [0.66.1] - 2026-11-19

### Fixed

- **Filtro tenant nel tab Traffico**: tutte e tre le viste (*Igiene & Delta*,
  *Per policy* e *Ricerca / Flow SIEM*) filtrano ora coerentemente sul tenant
  selezionato nella barra laterale. Aggiunto il parametro `tenant` sulle rotte
  `/api/firewall-traffic/{devices,policies,hygiene,snapshot}` (applicato dopo lo
  scope utente), isolati i flussi osservati per tenant in `analyze_hygiene`,
  sincronizzato il tenant al lazy-load del tab e aggiunte guardie contro
  risposte asincrone fuori ordine al cambio tenant.

## [0.66.0] - 2026-11-19

### Added

- **Modalità Demo in-app**: workspace sintetico isolato (`data/demo`,
  guardia anti-uscita `core/demo_guard.py`, seed con tre organizzazioni IT/OT
  `acme-hq`, `plant-demo`, `plant-legacy`), avviabile da Impostazioni
  (`super_admin`) o dalla schermata di primo avvio e via
  `scripts/dev/run_demo.py`; guida in `docs/demo.md`.
- **Espansione OT (ICS / SCADA) e conformità IEC 62443**:
  - `OT Safe Mode` per tenant (solo passivo, blocca scansioni attive), livelli
    Purdue (`L0`–`L4` + `L3.5` DMZ) su apparati e segmenti, controlli
    Zone/Conduit nel Blueprint (`services/purdue_model.py`) e rilevamento
    rogue MAC su VLAN OT, host dual-homed IT/OT, porte di accesso OT
    multi-MAC ed esposizione WAN di asset OT.
  - Discovery passiva OT: lookup OUI industriale (`collectors/industrial_oui.py`),
    classificazione passiva protocolli OT (Modbus TCP, S7comm, EtherNet/IP,
    OPC-UA, PROFINET, BACnet, IEC 104, DNP3) in
    `observability/ingesters/ot_protocols.py` e probe read-only opt-in via
    agent.
  - Driver switch industriali (`siemens_scalance`, `hirschmann`, `moxa`,
    `westermo`, `phoenix_contact`, `cisco_ie`) e monitoraggio anelli
    MRP/DLR/PRP/HSR/RSTP (`observability/ingesters/ring_monitor.py`).
  - Vulnerability intelligence OT (`services/ot_vuln_intel.py`,
    `services/ot_compensating.py`): catalogo CISA KEV + ICS Advisories,
    modalità air-gap con bundle firmati Ed25519 + SHA-256, criticità di
    processo e finestre di manutenzione, e classificazione dei CVE critici/KEV
    per controlli compensativi (firewall/ACL, IPS).
  - OT Project Vault versionato con verifica SHA-256 e controlli automatici
    IEC 62443 / NIS2 nel Network Status Report (`services/ot_compliance.py`).
- **Path trace end-to-end (L3 + NAT + PBR + SD-WAN + ACL/Policy)**: traccia
  offline hop-by-hop basata su backup e tabelle di routing
  (`services/path_trace.py`).
- **Firewall Hygiene, parità multi-vendor e simulatore What-If**: vista
  *Traffico → Hygiene & Delta* con snapshot periodici (retention 45 giorni,
  per tenant), individuazione policy morte/inutilizzate e regole
  overpermissive; parità NetSec Audit e Policy Test per PAN-OS, Junos, NX-OS e
  profili OT; simulatore *What-If* offline con snippet apply/rollback
  (`services/whatif_simulator.py`) e nuovi tool MCP `firewall_hygiene` e
  `simulate_policy_change`.

### Changed

- **Redesign tab Dispositivi scoperti**: nuovi KPI, tabella di triage e
  drawer laterale di dettaglio.
- **Documentazione**: rimossi piani storici e bozze superate (`docs/superpowers/`,
  `docs/fortigate-management-plan.md`, `docs/linux-server-management-plan.md`,
  `docs/ot-expansion-ideas.md`, `docs/Improvements`, `docs/reference/fortios/ztp.md`,
  `docs/fedora-central-install.md`) e riallineata la documentazione viva.

### Fixed

- **Backup Cisco**: ripristinati `show vlan` e diagnostica Cisco nel backup
  di triage.
- **Performance path trace**: evitato il ricalcolo ripetuto di chiamate REST e
  parsing backup a ogni traccia.
- **Controlli compensativi OT ed esposizione WAN**: corretta risoluzione
  ingress next-hop, esclusione della SVI di management degli switch L2 come
  gateway compensativo e richiesta di permit PAN-OS per esposizione WAN.

## [0.65.1] - 2026-11-14

### Fixed

- **Installazione nuova senza file residui**: al primo avvio su una cartella
  dati vuota (es. un volume Docker nuovo) la migrazione delle sedi non scrive
  più un `locations.json` vuoto, che la migrazione a SQLite lasciava poi in
  `data/` come `locations.json.pre-sqlite`.

## [0.65.0] - 2026-11-13

### Added

- **Report stato rete per auditor**: nella tab NetSec Audit il pulsante
  «Report stato rete (.docx)» genera, per il tenant scelto in alto a
  sinistra, un documento di evidenze tecniche (inventario, CVE, backup e
  scostamenti di configurazione, hardening, zone IT/OT, syslog, accessi a
  SentinelNet e integrità del registro di audit) collegate a NIS2 art.
  21(2), Regolamento di esecuzione (UE) 2024/2690, ISO/IEC 27001:2022
  Allegato A, CIS Controls v8 e IEC 62443. Evidenze, non un giudizio di
  conformità: lo dice la copertina, e la sezione «Fuori dal perimetro
  tecnico» elenca sempre ciò che SentinelNet non osserva (compresa l'assenza
  di MFA sul proprio login). Rotta `GET /api/reports/network-status`
  (`format=docx|json`, un solo tenant del proprio profilo, `all` rifiutato,
  ogni generazione nel registro di audit); il JSON è lo snapshot
  (`schema_version` 1) da cui il documento è generato. Soglie e mapping dei
  controlli in `services/status_report/mapping.json`.

### Removed

- **Chat AI in dashboard**: tolte la tab «AI Assistant», le conversazioni
  salvate, il config push proposto dall'AI e il pulsante «Analizza con AI»
  della tab Traffico (rotte `/api/ai/chat` e `/api/ai/conversations`). Per
  interrogare la rete in linguaggio naturale resta il server MCP; per
  applicare comandi da un client LLM c'è `send_cli_command` con un account
  operator. La tabella `ai_conversations` resta nel database, non più letta
  né scritta.
- **Traffico, viste solo NetFlow**: tolte le viste «Panoramica» (KPI, top
  talker, protocolli e porte, scheda tenant, grafico di ripartizione per
  protocollo con il suo modale di ispezione) e «Per IP», che leggevano solo i
  flussi NetFlow/IPFIX/sFlow, e con loro le rotte
  `/api/observability/flowgraph`, `/protocol-distribution`, `/hosts` e
  `/host-series`. Il tab si apre ora su «Ricerca»; resta «Per policy» (per
  «Flussi» vedi la voce successiva).
- **BREAKING — Raccolta NetFlow / IPFIX / sFlow**: tolti i tre listener UDP
  (porte 2055, 4739, 6343) con i loro decoder, le chiavi di configurazione
  `ipfix_*` / `sflow_*` / `netflow_*` e le variabili
  `SENTINELNET_OBS_{IPFIX,NETFLOW,SFLOW}_*` (se ancora presenti vengono
  ignorate, l'avvio non fallisce), la baseline del traffico, le regole solo
  di flusso (`TRAFFIC_SPIKE_001`, `BASELINE_SPIKE_001`,
  `BASELINE_NORMAL_RETRACT_001`, `NEW_TALKER_001`, `TOP_TALKER_001`), la
  traccia «flow» della timeline degli incidenti, le rotte
  `/api/observability/top` e `/api/observability/syslog` (i syslog restano
  consultabili in «Ricerca», via `/api/flow-siem/events`), il tool MCP `get_top_talkers` e la vista
  «Flussi» del tab Traffico, che ora tiene «Ricerca» e «Per policy».
  La tabella `flow_aggregates` resta nei database
  esistenti, non più scritta, e la retention la svuota; i database nuovi non
  la creano. L'installer Windows rimuove le regole firewall per le tre porte.
  Syslog, SNMP, FortiGate REST e host Linux/Windows restano invariati.
- **BREAKING — Incidenti e motore di correlazione**: tolti la tab «Incidenti»
  e tutto il motore che la alimentava: regole di correlazione e soglie
  (`correlation_rules`), evidenze, raggruppamento in incidenti, ritrattazioni,
  timeline, stati new/ack/resolved, narrativa AI («Spiega con AI»). Via le
  rotte `/api/incidents*`, `/api/observability/anomalies` e il suo alias
  `/status`, i tool MCP `list_incidents`, `get_incident` e `get_anomalies`,
  il riquadro «Anomalie recenti» e il «Registro eventi» della Situazione, e la
  notifica email «Incidente aperto» (`incident.opened`). Restano le altre
  notifiche: allerte SIEM, dispositivo giù/su (ping monitor) e nuove CVE.
  La tab Interfacce resta com'è: le sue due rotte passano a
  `GET /api/observability/interfaces` e
  `POST /api/observability/interfaces/expected` (permesso `tab-interfaces`),
  con le stesse soppressioni salvate; la soglia di flapping è fissa a 4
  transizioni in 24 ore. La normalizzazione nel modello eventi continua a
  girare ogni 5 minuti. I database nuovi non creano `incidents`, `evidence` e
  `incident_conclusions`; quelli esistenti li tengono, non più scritti, e la
  retention (`SENTINELNET_OBS_RETENTION_EVENTS_DAYS`, 90 giorni) li svuota
  in base all'ultima attività, anche per gli incidenti mai chiusi. Le soglie
  `correlation_rules`, i nomi dei tool MCP rimossi e `incident.opened` nelle
  preferenze di notifica, se salvati, vengono ignorati: l'avvio non fallisce.

### Changed

- **Profili AI**: provider, modello e chiave si configurano ora in
  Impostazioni → Profili AI. Continuano ad alimentare la classificazione dei
  dispositivi, le proposte Blueprint, il layout della mappa e il generatore
  di configurazione. Un account limitato
  alla sola tab AI va riassegnato dalla tab Utenti.
- **Porta syslog predefinita per piattaforma**: 514 su Windows (la porta che
  l'installer apre nel firewall), 5514 su Linux/Docker (non privilegiata; il
  compose mappa `514:5514`). Una porta salvata o
  `SENTINELNET_OBS_SYSLOG_PORT` continuano a prevalere. Impostazioni →
  Observability mostra il default ricevuto dal server. Aggiornamento: un
  Windows con syslog acceso solo da variabili d'ambiente, senza porta
  esplicita, passa da 5514 a 514; salvare da Impostazioni scrive sempre la
  porta, quindi chi l'ha configurato lì resta dov'era.
- **Config observability, chiavi di flusso legacy**: `POST
  /api/observability/config` scarta le chiavi `ipfix_*` / `sflow_*` /
  `netflow_*` (inviate da una tab con il JS vecchio in cache) invece di
  rispondere 400, le elenca nel nuovo campo `ignored` e nel log di audit, e le
  toglie anche dalla sezione già salvata al primo salvataggio. Le altre
  chiavi sconosciute restano un 400.

## [0.64.2] - 2026-11-06

### Fixed

- **Schema, uplink in access**: le porte di un access point non vengono più
  segnalate come uplink non trunk (switch rosso, porta nera) quando l'AP
  finisce a un livello sopra il suo switch.
- **Schema, colore cavi**: in modalità Access point «Colonna» i cavi degli AP
  prendono il colore di mezzo e velocità, come gli altri; prima erano grigi
  ma la legenda li contava.
- **Schema, spostamenti manuali**: riaprendo la mappa o cambiando un
  controllo, se qualche riquadro si sovrappone vengono separati solo quelli,
  invece di riordinare tutta la sede.

## [0.64.1] - 2026-11-05

### Added

- **Audit di sicurezza: Fortinet FortiOS 7.6 Best Practices**: nuovo
  benchmark (34 controlli) dalla guida Fortinet "Best Practices FortiOS
  7.6.0", perché CIS non ha ancora un benchmark 7.6. Oltre ai controlli già
  presenti verifica dh-params 8192, private-data-encryption, admin-host,
  hash PBKDF2 delle password admin, SSL-VPN tunnel mode (non supportato da
  7.6.3), DoS policy, gestione su interfacce WAN, MFA degli admin,
  certificati di fabbrica, LDAPS/RADSEC, autenticazione NTP e OSPF, log
  remoti (anche FortiAnalyzer/FortiCloud), policy su «any», nomi delle
  policy, deny con match-vip. Ogni regola cita la pagina della guida.

### Changed

- **Inventario apparati**: tolta la riga switch/porta sotto l'indirizzo IP.

## [0.64.0] - 2026-11-05

### Added

- **Core centrali a scelta, anche firewall**: il menu Core propone anche i
  firewall e segna "(consigliato)" la coppia che la mappa trova da sola. Una
  coppia scelta a mano dà sempre la scala, anche senza apparati cablati a
  entrambi (due firewall che alimentano un core switch ciascuno).
- **Legenda della vista Schema**: elenca solo quello che lo schema disegna
  (riempimenti per tipo, offline attenuato, zone, cavi). Un interruttore in
  testa passa i cavi da tipo di collegamento a mezzo e velocità, con il
  numero di cavi per voce.

### Fixed

- **Scala orizzontale**: una zona senza core propri, appesa ai core del sito,
  è la riga a sinistra dei core invece di una colonna verticale. Senza riga
  del sito le zone si alternano a sinistra e a destra dei core centrali.
- **Scala orizzontale**: un apparato sopra il core A (sotto il core B) entra
  dritto dal lato alto (basso) del core, non più dal fianco tra le corsie.
- La legenda fluttuante della vista Schema mostrava i simboli della vista
  Gerarchia (LED di stato, colori per tipo pieni).

## [0.63.0] - 2026-11-04

### Added

- **Uplink non in trunk**: uno switch il cui collegamento verso monte è una
  porta configurata in access (una sola VLAN) è disegnato rosso, e quella
  porta ha il nome su sfondo nero, come nella legenda di progetto. Il dato
  viene dalla configurazione già nei backup. Quando è una scelta del cliente,
  tasto destro sul cavo → "Uplink in access voluto" e non viene più segnalato.
- **Colore cavi → Mezzo e velocità** (menu Vista): i cavi prendono i colori
  della legenda di progetto, per mezzo (rame, F.O. multimodale, F.O.
  monomodale, DAC Twinax) e velocità (da 100M a 100G); un DAC è 1 px più
  spesso. Il dato viene dal nuovo comando `show interfaces status` nei backup
  Cisco: i cavi di un apparato non ancora riletto restano col colore di sempre.
  La legenda mostra solo le voci presenti sulla mappa; i colori finiscono
  anche nell'export Visio.
- **Dorsale**: col tasto destro su un cavo lo si segna come dorsale (fra rack
  diversi): diventa una banda larga nel colore del suo mezzo.
- **Da rinnovare**: col tasto destro su un apparato dello schema (o su una
  selezione) lo si segna da rinnovare: diventa giallo, come nella legenda di
  progetto, anche nell'export Visio. Il segno manuale prevale sul rosso
  dell'uplink non in trunk.
- **Legenda nell'export Visio**: sotto la mappa di ogni pagina, a sinistra,
  un riquadro LEGENDA con le voci presenti sulla mappa: tipi di cavo (o mezzo
  e velocità), categorie personalizzate usate, dorsali, uplink non in trunk,
  apparati da rinnovare. Se la mappa è stretta finisce sotto il cartiglio.
- Legenda: il cavo arancione tratteggiato (bypass firewall da verificare) ha
  la sua voce, sotto la mappa e nell'export Visio; nell'export anche il
  Peer-keepalive e le categorie tratteggiate sono disegnati tratteggiati, e il
  riquadro si allarga quanto la voce più lunga.

### Fixed

- Cartiglio: cliente, titolo e revisione sono ricordati per tenant, invece di
  restare gli stessi su ogni mappa. Stile, autore, azienda, colore e logo
  restano comuni a tutti i tenant.
- Scala: i dispositivi sopra i core (firewall, router) sono in ordine per il
  core a cui sono cablati (solo il sinistro, entrambi, solo il destro), poi
  per nome: un firewall collegato al solo core destro, disegnato a sinistra,
  incrociava i cavi dell'altro.
- Schema: all'apertura i riquadri potevano comparire ammucchiati uno
  sull'altro. La scala salvava le sue posizioni, e quando alla volta dopo la
  scala non era attiva (coppia di core non trovata) venivano riusate con
  riquadri di altre dimensioni. La scala non salva più posizioni, e un layout
  salvato che si sovrappone viene ridisposto.
- Colori dei cavi e uplink non in trunk: sulle mappe reali quasi nessuna
  porta veniva riconosciuta (nome completo nei backup, abbreviato sui cavi).
- Export Visio: mancavano i nomi delle porte dei cavi che girano attorno ai
  riquadri (segnalazioni di bypass, chiusure d'anello, cavi verso le zone) e,
  nella scala orizzontale, quasi tutti gli altri.

## [0.62.1] - 2026-11-04

### Fixed

- Nelle scale, uno switch con più figli ha un cavo per figlio, ciascuno sulla
  sua linea con la propria porta, invece di un'unica linea con le porte unite
  in un'etichetta sola.
- Un cavo che non fa parte della scala (per esempio quello che chiude un
  anello) non arriva più sul lato di uno switch nello stesso punto del cavo
  che viene dal core o dal padre.
- Un cavo verso uno switch stretto fra altri nella fila (per esempio una
  segnalazione di bypass nella scala orizzontale) non passa più sopra gli
  switch: se non c'è spazio per il nome della porta, gira attorno lo stesso.

## [0.62.0] - 2026-11-04

### Added

- **Scala orizzontale**, due disposizioni nuove nel menu Vista → Disposizione,
  in aggiunta a quelle che c'erano: la scala doppio core ruotata, con il core
  A sopra il core B e gli apparati in fila fra i due. I cavi di A entrano
  dall'alto, quelli di B dal basso; le catene proseguono in linea.
  *Scala orizzontale* mette il sito a sinistra dei core e le zone a destra,
  con i loro firewall alla stessa altezza dei core del sito; *Scala
  orizzontale, zone sotto* mette il sito a destra e ogni zona in una fascia
  sotto.

### Fixed

- Dentro una zona con core ogni switch sta sotto quello collegato al core più
  vicino: un anello fra due firewall si divide a metà invece di pendere tutto
  dal primo switch. Una catena senza diramazioni è una pila dritta, con il
  cavo da un riquadro al successivo, invece di una scala che oltre il quarto
  livello metteva il tronco sopra gli switch.
- Sui core del sito i cavi verso le zone escono sopra o sotto il collegamento
  fra i due core, non più sovrapposti a lui a metà lato.

## [0.61.0] - 2026-11-04

### Added

- **Core di zona**: ogni segmento ha 0, 1 o 2 core. Di norma sono i firewall
  collegati alla zona (membri, o fuori da ogni zona con un cavo dentro);
  con 3 o più firewall non ne sceglie nessuno e l'editor chiede di
  indicarli. Nell'editor Segmenti, **Core sinistro** e **Core destro**
  permettono di sceglierli a mano tra tutti gli apparati della mappa tranne
  i core del sito.
- Nella **Scala doppio core** una zona con i suoi core è una scala a sé: con
  due core gli switch stanno in colonna fra i due, con una corsia verso
  ciascuno; con uno solo la colonna sta alla sua destra. Un firewall core di
  due zone sta sul confine fra le due, che vengono affiancate.

### Changed

- Con i core di zona, un cavo che entra nella zona senza passare da un suo
  core (per esempio dal core del sito direttamente a uno switch OT) è
  segnalato come possibile bypass.
- I nomi delle porte dei cavi verso e dentro le zone non finiscono più sotto
  gli altri cavi: ogni cavo piega solo dopo il nome più lungo del riquadro.

## [0.60.0] - 2026-11-03

### Added

- **Segmenti di rete sulle mappe**: reti separate nello stesso sito (per
  esempio la rete OT dietro i suoi firewall), salvate per tenant. Un segmento
  è fatto di subnet più apparati aggiunti o tolti a mano; i core restano
  sempre nella rete principale. Il pulsante **Segmenti** della barra mappa li
  elenca e li modifica, con anteprima tratteggiata sulla mappa, scelta degli
  apparati con un clic e una proposta rilevata togliendo i firewall dal grafo.
- Nella **Scala doppio core** ogni segmento ha la sua colonna a destra dei
  core, con i gateway in alto allo stesso livello dei core; i cavi verso la
  colonna girano attorno ai riquadri invece di attraversarli. In **Schema a
  righe** e **Gerarchia** i membri hanno un alone del colore del segmento.
- **Collegamenti fuori dai gateway**: un cavo tra segmenti che non arriva su
  un gateway è un possibile bypass del firewall, disegnato arancione
  tratteggiato e contato sul pulsante Segmenti. Per ognuno si sceglie
  *Da verificare*, *Consentito* o *Rendi gateway*.

## [0.59.6] - 2026-11-03

### Security

- Dipendenze aggiornate per gli avvisi di inizio novembre: `certifi`
  2026.10.23 toglie la root eMudhra le cui intermedie hanno chiavi
  compromesse (GHSA-6q48-6c7w-9gw2), `pyasn1` 0.6.5 chiude quattro CPU DoS
  nel decoder usato da pysnmp (CVE-2026-119194..119197), `opentelemetry-api`
  1.45.2 il ReDoS su `tracestate` (CVE-2026-114603), `setuptools` 84.2.1
  (solo build) GHSA-xmj3-9gf7-h52w.

## [0.59.5] - 2026-11-02

### Changed

- **Vulnerability Matcher raggruppato per firmware**: una riga per vendor,
  modello e versione invece di una per apparato; la freccia apre l'elenco degli
  apparati su quel firmware e, dopo l'analisi, le CVE più gravi. In cima quattro
  riquadri (apparati analizzati, firmware distinti, apparati con CVE critiche,
  apparati esposti a CVE sfruttate KEV) e, al posto della tendina Severità,
  pulsanti filtro con il conteggio: Tutti, Critical, High e superiori,
  Sfruttate (KEV).
- **Una query NVD per firmware**: le risposte NVD restano in cache 24 ore, così
  apparati con la stessa versione non interrogano NVD una volta ciascuno.
  "Riscansiona" e l'aggiornamento manuale dello snapshot chiedono sempre un
  dato nuovo.
- **"Analizza tutti" aggiorna anche l'archivio CVE**: la colonna "CVE
  archiviate" non resta su "mai correlato" dopo l'analisi.

### Fixed

- **Tendina tenant vuota nella scheda Vulnerabilità**: ricaricando la pagina
  sulla scheda con un tenant scelto in alto, la tendina restava vuota con la
  sola voce "Tutti". Lo stesso controllo evita il problema in tutte le tendine
  che seguono il tenant globale.

## [0.59.4] - 2026-10-28

### Fixed

- **Access point nella scala**: ogni AP ha di nuovo il proprio cavo, come
  nella disposizione a righe. Gli AP stanno affiancati sotto lo switch (al più
  due righe, la seconda sfalsata così i suoi cavi scendono tra gli AP della
  prima) e la porta è scritta dentro lo switch sopra il cavo. Con troppi AP per
  la larghezza vanno in colonna, ognuno con la propria corsia, e la porta sta
  sotto il cavo prima dell'AP. Nella 0.59.3 la dorsale poteva finire sul bordo
  degli AP, con i nomi di porta sopra gli AP.
- **Switch sotto switch nella scala**: ogni porta dentro il proprio riquadro,
  quella del padre dove scende il cavo e quella del figlio sotto il ramo che
  entra; un Po mostra anche il suo nome, con le porte consecutive scritte come
  intervallo (`Gi1/0/23–24`). Se lo switch ha anche AP affiancati, la fila di
  AP parte dopo quelle porte, così i nomi non si sovrappongono.

## [0.59.3] - 2026-10-28

### Added

- **Port-channel nella scala doppio core**: come nella disposizione a righe,
  ogni Po mostra il proprio nome a entrambi i capi (po10 sul core, po1 sullo
  switch), con la parentesi che raccoglie le porte membro. I nomi vicini nel
  core salgono di un gradino invece di sovrapporsi.

### Fixed

- **Access point nella scala**: ogni AP ha il proprio ramo dalla dorsale dello
  switch, con la porta scritta sotto; due colonne di AP ai lati della dorsale.
- **Cavi paralleli nella scala**: più distanziati, ogni nome di porta sotto il
  proprio cavo invece che sopra quello vicino.
- **Switch collegato a un core e a un altro switch della colonna**: ora sta
  sotto quello switch, non più in fondo con il cavo che attraversa la colonna.
- **Etichetta del ramo verso un dispositivo figlio** spostata sopra il suo
  riquadro: dentro copriva il nome.
- **Switch alti e vuoti nella scala** con la modalità AP «colonna» salvata.

## [0.59.2] - 2026-10-28

### Added

- **Porta core anche vicino allo switch** (*Mappa → Schema → Leggibilità*,
  disposizione a scala): il nome della porta del core è ripetuto sul cavo,
  appena fuori dallo switch di accesso, accanto alla porta dello switch.

### Fixed

- **Nomi di porta leggibili nella scala doppio core**: le porte del core
  stanno dentro il core, in verticale lungo la propria corsia, con corsie più
  distanziate; una porta da sola sul lato alto/basso di un riquadro è scritta
  in orizzontale accanto al cavo invece che sopra il nome del dispositivo.
- **La scala scelta resta tale** quando si aggiungono i dispositivi scoperti:
  prima la mappa tornava alle righe.
- **Access point in colonna**: ogni AP ha il proprio cavo e la propria porta
  sul bordo dello switch, non più un ramo da una dorsale comune.

## [0.59.1] - 2026-10-27

### Changed

- **Export classificazione più semplice** (*Classificazione → Esporta CSV*):
  scenari a un clic (Switch → AP collegati, AP → switch, Seriali e stack,
  Elenco semplice, Completo, Completo con i vicini solo degli AP) e una frase
  al posto delle quattro caselle di filtro: «Esporta [categoria] con i vicini
  [categoria] solo per [categoria] del tenant [tenant]». Le colonne del vicino
  seguono la frase; l'elenco delle colonne resta chiuso finché non serve. Il
  tenant parte da quello scelto in alto a sinistra.

### Added

- **Colonne d'inventario nell'export classificazione**: probe, profilo, porta
  SSH, trasporti e ridondanza (tipo, ruolo, salute, gruppo), così un solo CSV
  porta dispositivo, vicino e dettagli. Vuote per gli apparati visti solo via
  CDP/LLDP.

### Fixed

- **Anteprima dell'export classificazione**: mostra subito il caso scelto,
  conta righe e dispositivi, e una risposta lenta non sovrascrive più una
  selezione più recente.

## [0.59.0] - 2026-10-27

### Added

- **Mappa, Scala doppio core** (Schema, *Vista → Disposizione*): quando quasi
  tutti gli apparati di una sede (almeno il 60%) sono collegati a entrambi i
  core di una coppia, la barra lo segnala e propone la Scala. Core ai lati,
  apparati in colonna tra i due: i cavi verso il core di sinistra entrano a
  sinistra, quelli verso il core di destra a destra, ognuno con la sua corsia e
  senza incroci. Gli switch a valle stanno sotto il loro accesso, rientrati di
  un passo; AP e terminali in righe sotto chi li alimenta. Uno switch a valle
  collegato anche a un core resta sotto il padre e il suo cavo scavalca la linea
  del padre col ponticello. Nessun apparato sparisce: chi non fa parte della
  scala resta disposto in righe accanto.
- **Cartiglio nelle esportazioni** (PNG, PDF, Visio, draw.io): prima di esportare si sceglie lo stile
  da un'anteprima (Classico, Moderno, Essenziale o nessuno) e si compilano
  cliente, progetto, autore, azienda, revisione e logo aziendale. Il riquadro
  va in basso a destra, su una fascia aggiunta sotto la mappa, così non copre
  mai un apparato. In Visio e draw.io è fatto di forme e testi modificabili (in
  draw.io un unico gruppo, logo compreso; in Visio al posto del logo c'è il nome
  dell'azienda). Dati e logo restano nel browser.

### Fixed

- **Export Visio, cavi incollati ai dispositivi**: ogni cavo ora è agganciato
  ai due riquadri come un connettore disegnato a mano in Visio. Selezionandolo
  compaiono i pallini verdi ai capi e spostando un dispositivo il cavo lo
  segue. Vale anche per la vista Gerarchia (prima linee sciolte) e per i cavi
  della Scala doppio core. Tolto il riquadro di sfondo della sede, che stava
  sopra a tutto e prendeva il clic al posto dei cavi.
- **Export Visio, una pagina per sede**: con più sedi sulla mappa ogni sede ha
  la sua pagina, col nome della sede sulla linguetta e il suo cartiglio (al
  posto del riquadro di sfondo, che nel Visio non c'è più). Un
  cavo verso un'altra sede resta sulla pagina da cui parte.
- **Mappa Schema, riquadri che cambiavano misura al clic**: vis.js metteva in
  grassetto il nome dell'apparato selezionato e il riquadro si allargava.
- **Mappa Schema, Access point in colonna**: sceglierlo non riordina più tutta
  la mappa, sposta solo gli AP accanto al loro switch dove si trova ora. In
  colonna, trascinare uno switch porta con sé i suoi AP alla stessa distanza.

### Changed

- **Mappa, Port-Channel**: tolta l'ellisse che attraversava i cavi; il nome del
  Port-Channel resta sulla parentesi accanto alle porte.

## [0.58.0] - 2026-10-26

### Added

- **Mappa, barra dei comandi rifatta**: una riga sola. Sede, Schema/Gerarchia,
  filtri *Categorie*, *Core* e *Dispositivi*; le opzioni della vista stanno nel
  menu *Vista*, divise in sezioni che cambiano con la vista; *Esporta* riunisce
  PNG, PDF, Visio e draw.io; *Reset topologia* sta dietro ⋯, separato dal
  resto. Un menu aperto chiude gli altri; clic fuori o Esc lo chiudono. Su
  telefono il menu si apre sotto la barra, a tutta larghezza.
- **Mappa, Riordina con AI** (Schema e Gerarchia): obiettivi da spuntare (meno
  incroci, core al centro, firewall in alto, AP sotto il proprio switch, stesso
  tipo vicino, selezionati vicini), scelta delle sedi da riordinare e una
  direzione facoltativa in parole. Usa il profilo AI attivo. Al provider arriva
  solo un grafo anonimo: token rimescolati a ogni richiesta, tipo di apparato,
  livello e collegamenti; mai nomi, IP, porte, modelli o sedi. Una direzione che
  nomina un apparato, una sede, un indirizzo o un numero lungo viene rifiutata
  prima dell'invio. *Annulla* rimette la disposizione precedente.
- **Mappa, ricerca nel menu Dispositivi** per nome o IP.
- **Gerarchia, livello dal pannello dell'apparato**: su/giù, scelta del livello
  e ritorno all'automatico; i livelli hanno nomi predefiniti (Firewall, Core,
  Distribuzione, Accesso, Wireless, Controller, Endpoint).
- **Gerarchia, focus sulla selezione**: i cavi degli apparati selezionati sono
  evidenziati in arancio tratteggiato, quelli tra due selezionati in rosso.
- **draw.io interattivo**: *Mostra/Nascondi tutti i cavi* e clic su un apparato
  o un cavo per evidenziarlo.

### Fixed

- **Export PNG e PDF della mappa**: la risoluzione cresce con la mappa invece
  di stringere tutto in 3200×2000 px; le mappe grandi restano leggibili. La
  pagina PDF rientra nel limite di 14400 punti.
- **Gerarchia, cambio di livello trascinando**: l'apparato resta dove è stato
  lasciato invece di tornare al centro sotto il suo collegamento.

## [0.57.0] - 2026-10-24

### Added

- **Mappa Schema, access point**: nuovo menu *Access point* con tre modi.
  *Uno per riquadro* (come prima); *Gruppo compresso*: da 3 AP in su sotto
  lo stesso switch un solo riquadro «N × Access Point», clic per aprirlo,
  doppio clic su un membro per richiuderlo, come nella Gerarchia; *Colonna*:
  gli AP in colonna accanto allo switch (che cresce alla stessa altezza),
  appesi a una dorsale con il nome della porta.
- **Mappa Schema, riquadri AP compatti**: un AP (o telefono, telecamera…)
  collegato a un solo switch ha un riquadro piccolo con nome e indirizzo, e gli
  AP vicini stanno accostati. Prima ogni AP era grande quanto uno switch.

### Fixed

- **Mappa Schema, uplink raggruppati**: i cavi condivisi dalla coppia di core
  partono da una barra che unisce i due core invece che dal vuoto tra loro;
  l'etichetta «×2» sta sul cavo, leggibile.

## [0.56.0] - 2026-10-24

### Added

- **Mappa Schema, leggibilità**: due preset, *Consigliata* e *Panoramica*, e
  quattro comandi della sola vista Schema. *Focus su clic*: clic su un
  apparato e i suoi cavi e vicini restano pieni, il resto si spegne.
  *Etichette porta*: tutte, solo sul focus o nessuna (l'export Visio le ha
  sempre tutte). *Righe a capo*: una fila di più di 8 apparati va su due
  righe sfalsate, larga circa la metà. *Raggruppa uplink*: una coppia di core
  affiancati manda un cavo solo per access, con «×2».
- **Mappa, export draw.io interattivo**: nel viewer di draw.io (o in
  anteprima) un clic su un apparato lascia visibili solo i suoi cavi; un clic
  sul riquadro della sede li riporta tutti.
- **Mappa, menu Core**: nella barra della mappa, per entrambe le viste, fino
  a due core per sede (una coppia). Le righe partono da entrambi; anche il
  pulsante del pannello apparato funziona in Schema.

### Fixed

- **Aggiungi apparati**: il nome letto dalla verifica dell'apparato viene
  salvato in inventario invece di andare perso.

## [0.55.0] - 2026-10-23

### Added

- **Mappa, esporta draw.io**: la mappa corrente (Schema o Gerarchia) diventa
  un file `.drawio` nativo: una card per apparato dentro la sua sede,
  connettori agganciati alle card, nome del Port-Channel al centro e porte a
  ciascun estremo.
- **Mappa, barra zoom**: in basso al centro, con riduci, aumenta, adatta alla
  vista e il livello di zoom corrente.

### Changed

- **Mappa gerarchica**: cavi con angoli arrotondati; un Port-Channel è una
  sola linea rame con la sua dimensione nell'etichetta (×N); etichette di
  porta più leggere; la card mostra il modello sotto il nome quando è noto.
- **Mappa gerarchica**: sotto un apparato con sia cavi singoli sia
  Port-Channel (per esempio uno stack) escono due tronchi affiancati, grigio
  e rame. Prima il rame copriva il grigio e i cavi singoli sembravano non
  partire da nessuna parte.
- **Mappa Schema**: un cavo cambia percorso solo quando le card si spostano
  di parecchio, quindi non salta più tra lato e sopra a ogni piccolo
  trascinamento; una card che deve ospitare etichette laterali si allarga.
- **Export Visio**: i Port-Channel sono sempre in rame.

### Removed

- **Mappa, "Evidenzia Port-Channel"**: superato, i Port-Channel sono già
  sempre disegnati in rame.

## [0.54.0] - 2026-10-22

### Added

- **Modulo apparato, Verifica connessione**: prova login e lettura
  dell'hostname con i dati del modulo, prima di salvare. Parte dal server
  centrale: per un apparato dietro una sonda lo dice invece di provarci.
- **Aggiungi apparati**: un pannello a passi (Sorgente → Indirizzi →
  Verifica → Fatto), dall'inventario e dalla palette comandi, con i passi
  cliccabili quando quelli prima sono completi. Indirizzi, file CSV,
  scansione rete e vicini scoperti si fanno tutti nel pannello: scegli una
  volta tenant, sede, credenziali e vendor (anche "rileva"); per indirizzi,
  scansione e vicini ogni riga viene verificata con il suo esito (vendor
  correggibile, riprova, escludi), per il CSV vedi l'anteprima con nuovi,
  aggiornati ed errori; alla fine aggiunti, aggiornati e scartati, con il
  CSV degli scartati. "Senza accesso" e "Nuova configurazione" restano procedure a parte
  e il pannello le apre. Per una sede dietro una sonda la verifica non
  parte e il vendor si sceglie in tabella.
- **Vendor rilevato automaticamente**: nel provisioning e nella scansione
  subnet il vendor può essere "Rileva automaticamente (SSH)". La verifica
  usa il rilevamento SSH di netmiko, passando dalla stessa connessione delle
  altre sessioni (host key, algoritmi legacy, bastion), e il vendor trovato
  sostituisce la scelta; nella scansione ogni host prende il suo. Un tipo
  senza driver in SentinelNet viene segnalato e il vendor resta da
  scegliere. "Rileva" non viene mai salvato come vendor.

- **FortiGate, sessione persistente**: nuova opzione per ogni FortiGate,
  nella sua configurazione accanto a porta e verifica TLS. Attiva, le
  chiamate REST riusano la stessa connessione HTTPS invece di aprirne una
  nuova ogni volta (meno handshake TLS, viste più rapide). Il token viaggia
  comunque con ogni richiesta; cambiare token, porta o TLS chiude la
  sessione. Spenta di default: i FortiGate già configurati non cambiano.
- **Nuova organizzazione da più punti**: una sola finestra crea il tenant
  dal pulsante in intestazione della pagina Organizzazioni, dal "+" accanto
  al tenant nel pannello Aggiungi apparati e dal "+" del modulo apparato;
  il tenant creato viene selezionato dove lo si è chiesto.
- **Aggiungi apparati, nuova sede**: un "+" accanto alla sede (solo admin)
  la crea senza uscire dal pannello, e dopo un tenant nuovo la finestra
  della sede si apre da sola: tenant, sede e apparati in un solo percorso.

### Changed

- **Modulo apparato, messaggi nel modulo**: errori ed esito della verifica
  compaiono sotto il modulo invece che in finestre a comparsa, e il tenant
  iniziale è quello del selettore globale. "Rimuovi la community" compare
  solo quando si modifica un apparato.

- **Sidebar riordinata per argomento**: sei gruppi (*Monitora, Rete,
  Sicurezza e conformità, Apparati, Operazioni, Amministra*) al posto di
  *Indaga, Inventario, Strumenti Apparati, Valuta, Modifica*, con nomi più
  brevi (Inventario, Endpoint, Vulnerabilità, Analisi config, Audit di
  sicurezza…). Notifiche passa sotto Amministra, Blueprint sotto Rete.
  I tab sono gli stessi: preferiti, link e permessi già concessi restano
  validi.
- **Routing e policy**: *Tabelle di Routing* e *Validazione Policy &
  Routing* sono una sola voce con due sotto-schede. Un utente con il
  permesso su una sola delle due continua a vedere la voce, aperta su
  quella concessa.
- **Titoli delle pagine allineati alla sidebar**, in italiano e in
  inglese: ogni pagina si chiama come la sua voce (Vulnerabilità al posto
  di "Vulnerability Matcher (NIST NVD)", Interfacce al posto di
  "Monitoraggio Interfacce & Stato Atteso", FortiGate, Analisi config…).
  Stessi nomi nella palette comandi, nel tutorial e nei testi che
  rimandano a un'altra pagina.
- **Aggiunta apparati da un solo punto**: le voci *Provisioning* e
  *Importa CSV* escono dalla sidebar, perché "Aggiungi apparati" fa già
  entrambe le cose.
  - Il modulo completo di un apparato è un pannello laterale: si apre da
    *Modifica* nell'inventario e dal link "modulo completo" del pannello
    Aggiungi apparati, che gli passa tenant, sede e primo indirizzo. Dopo il
    salvataggio si chiude e un avviso conferma.
  - Le identità hanno una loro pagina, **Credenziali**, sotto Amministra, e
    seguono il tenant scelto in alto a sinistra.
  - **Nuova configurazione** (la configurazione day-0 di uno switch Cisco,
    prima "Apparato da zero") è una voce di Operazioni.
  - Il passo CSV del pannello ha il modello da scaricare, le regole delle
    colonne, gli id delle sonde, gli avvisi per riga e "Sposta in…" quando
    la sede di una riga non torna. Il pulsante di importazione di una sede,
    in Organizzazioni, apre il pannello già su quella sede.
  - Permessi invariati: chi aveva *Provisioning* vede Credenziali e
    aggiunge o modifica apparati come prima, Nuova configurazione segue il
    permesso che aveva "Apparato da zero", e *Importa CSV* resta un permesso a sé,
    assegnabile dalla pagina Utenti.

### Removed

- **Configurazione day-0 FortiGate**: la pagina Nuova configurazione genera
  solo la config degli switch Cisco. Spariscono il modulo FortiGate,
  l'endpoint `POST /api/provisioner/fgt/generate` e il tool MCP
  `generate_fortigate_config`: un client MCP che lo chiamava riceve "tool
  sconosciuto". La gestione dei FortiGate già in inventario (pagina
  FortiGate, token, oggetti, policy) non cambia.

### Fixed

- **Finestre aperte da un'altra finestra**: comparivano dietro il pannello
  laterale da cui erano aperte (nuovo tenant dal pannello Aggiungi
  apparati). Ora ogni finestra aperta sopra un'altra le sta davanti.
- **Nuova sede**: l'opzione "Applica la sonda a tutti i device della sede"
  compariva anche creando una sede, dove non ha senso; ora solo in modifica.
- **Nuova configurazione, Scarica .txt**: il pulsante chiamava un endpoint
  rimosso ad agosto e non scaricava niente. Ora genera la config e la
  scarica dal browser.

## [0.53.4] - 2026-10-22

### Added

- **Mappa gerarchica, etichette dei collegamenti**: nuovi comandi nella barra.
  *Etichette* grandi o piccole (un clic su un'etichetta inverte solo quel
  collegamento); *Forma piccola*: nome abbreviato (senza il prefisso comune
  ai dispositivi), solo porta, oppure una sola etichetta per collegamento;
  *Posizione*: sopra la card come prima, di lato al cavo a ogni capo, oppure
  automatica (il primo posto libero da card, cavi e altre etichette).
  Un'etichetta si trascina dove si vuole e resta legata al cavo da un
  tratteggio; *Rimetti etichette* annulla clic e spostamenti.
- **Port-Channel in rame continuo**: uno switch con figli di entrambi i tipi
  disegnava una barra grigia con discese rame, e il cavo cambiava colore a
  metà. Ora i Port-Channel hanno una loro corsia rame dall'inizio alla fine
  (disattivabile).

## [0.53.3] - 2026-10-21

### Fixed

- **Config Analyzer, VLAN**: una porta con `switchport mode access` e righe
  trunk rimaste nella config veniva contata come trunk e spariva dalle porte
  access della sua VLAN; una porta access senza `access vlan` ora compare
  sotto la VLAN 1.
- **Mappa**: una voce CDP/LLDP senza la riga della porta aggiungeva al
  collegamento un membro "Unknown".
- **Pannello del dispositivo sulla mappa**: era alto quanto la finestra e le
  ultime sezioni (Port-Channel, VLAN) restavano tagliate fuori.

### Changed

- **Mappa per sede**: ogni etichetta Port-Channel dice a quale switch
  appartiene e quanti membri ha (`Po1 · core-01 · ×4`); l'elenco completo
  delle porte resta nel tooltip del collegamento.

## [0.53.2] - 2026-10-20

### Added

- **Login uno alla volta (AAA)**: casella accanto alla retention della Client
  Map. Attiva, gli scan ARP e MAC (manuali, programmati e della diagnosi
  client) aprono un login alla volta invece di 8 in parallelo: piu' lenti, ma
  il server TACACS/RADIUS non vede raffiche di login da bloccare. Il
  secondo tentativo sui login rifiutati resta attivo in entrambe le modalita'.

## [0.53.1] - 2026-10-20

### Fixed

- Raccolta ARP e MAC scan: un login rifiutato (tipico di un server
  TACACS/RADIUS sotto una raffica di login paralleli) viene ritentato una
  volta, alla fine dello scan e uno alla volta. L'esito dice se il secondo
  tentativo e' riuscito o se vanno verificate le credenziali. La MAC scan
  mostra l'errore di autenticazione invece di "MAC-table non ottenibile".

## [0.53.0] - 2026-10-20

### Added

- **Client wireless dai WLC nella MAC scan**: su AireOS e 9800 la scansione
  legge i client associati (`show client summary` /
  `show wireless client summary`) e li registra con l'AP come porta
  (`AP:<nome>`). Il legame MAC<->IP finisce nella tabella ARP: sul 9800 da
  `show wireless device-tracking database ip` in un solo comando, su AireOS da
  `show client detail` per client entro 30 secondi. Vale anche per i WLC
  dietro una sonda agente.

### Fixed

- La MAC scan non tenta piu' NETCONF/RESTCONF/`show mac address-table` sui
  WLC: su AireOS fallivano sempre e ogni tentativo era un login fallito.
- ARP di AireOS (`show arp switch`): la colonna Type ("Host") non viene piu'
  mostrata come interfaccia.

## [0.52.1] - 2026-10-18

### Security

- Due tenant con lo stesso IP non si vedono piu' la configurazione a vicenda:
  chat AI, Config Analyzer, Policy Test, policy FortiGate e diagnosi client
  leggono il backup del tenant del dispositivo, e la cache dell'analisi e'
  separata per tenant. Prima vinceva il backup piu' recente, di chiunque fosse.
- Il cookie `sn_sso_next` del login SSO ha `Secure` quando la richiesta arriva
  su HTTPS, come il cookie di sessione.

## [0.52.0] - 2026-10-15

### Changed

- **Localizzazione endpoint ridisegnata**: una ricerca unica (MAC, IP, vendor,
  switch, porta) in testa al tab, un pannello di dettaglio a destra al posto
  della modale "Localizza" e della riga espansa, e quattro viste: Endpoint,
  Porte (occupazione ed errori insieme), Diagnosi, Raccolta.
- **Scansioni per sede**: i selettori dei dispositivi per MAC scan e ARP sono
  raggruppati per sede, con selezione di una sede intera o di una sola;
  "Raccogli ora" lancia MAC + ARP sulle sedi scelte. Una selezione vuota non
  vale piu' come "tutti i dispositivi".

### Added

- **Preferiti nella sidebar**: la stella accanto al titolo di ogni tab la
  aggiunge al gruppo "Preferiti" in cima alla navigazione. Salvati per utente
  sul server (`/api/profile/favorites`), quindi uguali su ogni browser; una
  tab che l'utente non puo' piu' aprire non viene mostrata ma resta salvata.
- Ricerca degli endpoint per indirizzo IP, attraverso i binding ARP: anche
  parziale ("10.1.103" trova tutti gli IP che iniziano cosi'), e i risultati
  si aggiornano mentre si scrive.
- **Tabelle di routing**: scrivendo un indirizzo, un riquadro dice per ogni
  apparato quale rotta lo prende (o che viene scartato), con un clic per le
  rotte candidate e il criterio che ha deciso.
- Il pannello di dettaglio dell'endpoint mostra il gateway da cui e' stato
  letto ogni IP e l'IP di gestione dello switch.
- Esito del MAC scan diviso per sede, con l'errore di ogni apparato.
- `scripts/dev/check_drawer_browser.py`: verifica in Chrome headless di Esc e
  del cambio di modalita' del pannello a 900px.

### Fixed

- Ricerca per IP: restituiva lo stesso MAC anche nelle sedi dove quell'IP non
  e' mai stato visto, e ignorava la finestra temporale sui binding ARP.
- Tabelle di routing: a parita' di prefisso e distanza ora decide la metrica
  (prima risultava ECMP), come nell'analisi del percorso.
- Un cambio di tenant durante una ricerca endpoint poteva mostrare le righe
  del tenant precedente.
- Diagnosi: con un tenant selezionato in alto, l'elenco dei gateway L3 e il
  referto mostravano anche gli apparati degli altri tenant.
- Lo stesso per le altre selezioni di apparati: FortiGate (token e gestione
  target), palette comandi, allegati e generatore config dell'AI Assistant,
  nuova pianificazione e filtro tenant della cronologia apparati ora partono
  dal tenant selezionato in alto e lo seguono quando cambia.
- Il pannello resta coerente se la finestra attraversa i 900px mentre e'
  aperto.
- Esc sulla configurazione di porta aperta dal pannello chiudeva il pannello
  sotto e lasciava aperto il popup: il popup passa ora dal gestore modali.
- Windows: il pin della chiave SSH di un apparato poteva andare perso quando
  un antivirus teneva aperto `ssh_known_hosts` durante il salvataggio.

### Removed

- La ricerca separata sugli avvistamenti MAC raggruppati per switch: l'elenco
  Endpoint e il pannello di dettaglio (sezione Percorso) coprono la stessa
  domanda.

## [0.51.5] - 2026-10-14

### Fixed

- **Tabella MAC e ARP su Cisco CBS / SG**: il layout con porta prima del tipo
  e MAC a due punti non veniva riconosciuto, quindi la scansione riportava
  successo con zero righe. Ignorata anche la riga `self` e la colonna di stato
  (`dynamic`/`static`) scambiata per interfaccia nell'ARP.

## [0.51.4] - 2026-10-14

### Fixed

- **Switch Cisco CBS / Catalyst 1200-1300 senza `ip ssh password-auth`**:
  login richiesto dentro la shell invece che via SSH, ora gestito.
- **Traceroute verso dispositivi lenti**: timeout di lettura di netmiko (10s)
  troppo corto, causava "Pattern not detected" sugli hop lenti.

## [0.51.3] - 2026-10-13

### Added

- **Vicini con lo stesso hostname distinti sulla mappa**: due switch con lo
  stesso nome in sedi diverse restano due dispositivi. Il vicino CDP/LLDP viene
  associato per IP annunciato, poi per i MAC visti sulla porta locale, poi per
  sede e tenant. Badge "stesso nome" nell'inventario.
- **Assistente di classificazione**: propone anche quali dispositivi scoperti
  aggiungere all'inventario gestito, con motivazione.
- **Diagnosi client FortiGate** a righe per sorgente e alias dell'interfaccia
  nella vista rotte.

### Security

- Revisione di sicurezza del 2026-10-12: identita' e scansioni limitate ai
  tenant dell'utente, tetto alla dimensione delle scansioni, comandi su una
  sola riga, denylist dei comandi con le abbreviazioni IOS, override MAC solo
  in lettura, pin known_hosts atomico, fallback SSH legacy con scadenza,
  newline neutralizzati nel log di audit, validazione di `bind`, limiti alle
  bozze del Blueprint.

### Changed

- Dipendenza di sviluppo `graphifyy` >= 0.9.85.

## [0.51.2] - 2026-10-08

### Added

- **Config manuale per i dispositivi non raggiungibili**: dalla tab Importa
  (*Carica config*) o dalla riga di un dispositivo manuale, una procedura
  guidata mostra per ogni vendor i comandi da lanciare — gli stessi del
  triage — con la paginazione da disattivare; si carica il log della
  sessione (anche più file o una cartella), si assegnano tenant, sede e
  categoria, e il dispositivo entra in inventario come *Manuale*. La config
  viene salvata nello stesso formato del triage, quindi Analisi config,
  Config drift, NetSec Audit, Policy test, rotte statiche, mappa e CVE
  funzionano come per gli altri. Nessun ping, triage, SNMP o sessione verso
  un dispositivo manuale. Accetta anche i log di SecureCRT con il timestamp
  su ogni riga.

## [0.51.1] - 2026-10-08

### Added

- **Tutorial guidati e onboarding**: percorsi guidati passo per passo sulle
  tab principali, avviabili dall'Help Hub e dalla Command Palette, più una
  guida iniziale per i nuovi utenti.

## [0.51.0] - 2026-10-07

### Added

- **Server MCP, accesso dal browser senza password nel config**: al primo
  avvio il bridge apre la pagina di consenso `/mcp/authorize`, che mostra
  quale client e quale computer chiedono l'accesso, con quale account e con
  quali permessi; si accede (anche via SSO, che riporta alla pagina) e si
  clicca *Autorizza* o *Annulla*. Un operator o admin può concedere l'accesso
  in *sola lettura* (proposta di default): il client agisce come viewer. Il
  client riceve un accesso revocabile salvato nel portachiavi del sistema. La tab MCP Server elenca gli accessi e li revoca;
  *Esci da tutte le sessioni* li chiude. Fallback per ogni client: strumento
  `sentinelnet_login` per chi non ricarica l'elenco da solo, `--login` da
  terminale, `SENTINELNET_TOKEN` dove non c'è portachiavi o browser, e
  utente/password come prima.
- **Tab MCP Server, onboarding guidato e gestione client**: selettore client
  a schede (Claude Desktop, Cursor, Cline, PowerShell / CLI) con rilevamento
  e percorsi di configurazione dinamici, avviso pre-volo prima dell'apertura
  del browser e wizard modale di connessione passo-passo.
- **Filtri e preset per strumenti MCP**: barra strumenti con conteggio in tempo
  reale, ricerca rapida e preset di sicurezza con un click (*Sicuro*, *Tutti*, *Default*).
- **Tabella accessi attivi e autorizzazioni**: elenco tabellare strutturato dei
  token MCP con client, utente, ruolo concesso, data e revoca rapida.
- **Pagina di consenso `/mcp/authorize`**: stepper guidato di sicurezza e
  spiegazione contestuale sul perché la finestra si è aperta e sui criteri di
  sicurezza.
- **Snippet di configurazione MCP dinamico**: usa il comando reale di
  questa installazione (`SentinelNet.exe --mcp`, oppure il Python del venv con
  `ai/mcp_server.py`) invece di un `python` generico.

### Fixed

- **`ai/mcp_server.py` lanciato come script** (la configurazione documentata)
  si fermava su `No module named 'security'`.
- **`SentinelNet.exe --mcp`** si fermava sul controllo di scrittura della
  cartella dati quando il servizio Windows ne è proprietario: il bridge non la
  usa e ora parte prima del controllo.

## [0.50.0] - 2026-10-07

### Added

- **Server MCP, 13 strumenti in sola lettura** sulle rotte già esistenti:
  `list_incidents`, `get_incident`, `cve_priority`, `cve_for_device`,
  `search_vulnerabilities`, `drift_summary`, `drift_versions`, `drift_diff`
  (questi tre richiedono un account operator), `interface_errors`,
  `interface_errors_port`, `get_routes`, `trace_route`,
  `get_device_classification`. Ruoli, tenant e redazione restano lato server.
- **Dispositivi Scoperti & Classificazione → Suggerisci con AI / Pulisci
  modelli**: una sola richiesta AI propone categoria, sottocategoria,
  vendor, modello e, se il nome non segue la convenzione del tenant, un nome
  nuovo; un'altra trova i doppioni nel catalogo modelli. Sono proposte: si
  applicano alla scheda e si salvano come una modifica a mano. Nessun
  indirizzo IP viene inviato.
- **Suggerisci con AI → coppie HA**: la proposta indica anche il Gruppo HA
  quando due apparati hanno stesso modello e versione e nomi che differiscono
  solo per A/B, 1/2, 01/02 o primary/secondary. "Applica alla scheda"
  compila anche quel campo.
- **Audit di sicurezza, benchmark per piattaforma**: CIS FortiGate, CIS
  Cisco IOS e CIS Ubuntu sono benchmark distinti, accanto ai framework NIST
  e PCI. "CIS — automatico" sceglie quello della piattaforma riconosciuta;
  se il benchmark scelto non ha regole per quella configurazione, l'audit
  passa a quello giusto invece di mostrare una matrice vuota.

### Changed

- **Pannello AI**: intestazione come le altre schede, contesto allegato
  nella barra di composizione, profili con scelta del provider a tessere e
  campi divisi per sezione.
- Assistente AI: timeout di lettura portato a 180 s (connessione 10 s), così
  i modelli che ragionano prima di rispondere non vengono interrotti; errori
  di rete leggibili invece del testo grezzo; modello Gemini predefinito
  `gemini-3.5-flash-lite`.
- **Classificazione manuale e catalogo modelli in SQLite**
  (`data/device_meta.db`): un salvataggio scrive una riga invece di
  riscrivere tutto il file. Al primo avvio `device_categories.json` e
  `device_models.json` vengono importati e rinominati `*.migrated` (non
  cancellati). Le letture sono in cache finché il database non cambia.

### Fixed

- **Dispositivi Scoperti & Classificazione**: nome, versione, vendor e
  modello salvati a mano non arrivavano né alla mappa né alla scheda, per
  cui ogni salvataggio sembrava perso. Un dispositivo classificato restava
  in "Da classificare" e l'AI lo riproponeva.
- Scegliere un nome tra quelli annunciati da CDP e LLDP ora chiude il
  conflitto: prima il dispositivo restava in "Conflitti di nome".
- Le cache della mappa e della lista client non perdono più un salvataggio
  fatto subito dopo un altro: su Windows i due salvataggi potevano avere la
  stessa data di modifica.
- La chiave API di Gemini viaggia in un header e non più nella query
  string: un errore di connessione la riportava nell'interfaccia e nei log.

## [0.49.0] - 2026-10-06

### Added

- **Tabelle di routing → Flussi delle rotte**: un diagramma Sankey
  apparato → tipo di rotta → next-hop, con gli stessi filtri della matrice.
  Sui FortiGate letti via REST il next-hop prende un nome: membro del
  cluster HA, tunnel IPsec (con stato su/giù), membro SD-WAN con lo stato
  dei suoi health check. Le policy route (PBR) compaiono con un colore loro,
  perché vengono applicate prima della tabella di routing. Doppio click (o
  Invio) su un nodo o un flusso apre le rotte che lo compongono.
- **Creazione utente guidata**: un wizard sceglie ruolo, tenant e tab, e il
  riepilogo mostra cosa vedrà davvero l'account, ricavato dagli stessi
  controlli della barra laterale.
- **Mappa, Gerarchia → Spostamento libero**: le card si trascinano dove si
  vuole, senza cambiare livello, e le posizioni restano salvate per Sede.
  "Riordina mappa" torna al layout automatico.

### Changed

- **Mappa topologia**: la vista Panoramica è stata rimossa e restano Schema
  e Gerarchia. Lo spostamento libero della Gerarchia ne prende il posto, e
  chi aveva la Panoramica salvata ora apre la Gerarchia.

### Fixed

- Gerarchia: aprire un gruppo di AP metteva le card nuove sopra quelle già
  presenti, perché venivano rimesse le vecchie posizioni delle altre card.
  Ora le vecchie posizioni si rimettono solo se le card sono le stesse.
- Gerarchia: le due etichette Port-Channel identiche (stesso Po e stessi
  membri sui due lati) ora vengono disegnate una volta sola.
- Port-Channel: un lato senza configurazione nota non prende più il nome
  del Po dell'altro lato (Po8 del core scritto anche sull'accesso): resta "?".
- Ruolo viewer: le pagine CVE ora si aprono anche per un viewer, invece di
  rispondere 403 dentro un tab che il viewer vede. La palette dei comandi
  non propone più tab che l'utente non può aprire, e a un viewer non si
  possono più assegnare tab che richiedono la scrittura.

## [0.48.0] - 2026-10-05

### Fixed

- SSH verso switch Cisco IOS 12.x: questi apparati offrono come scambio
  di chiavi solo `diffie-hellman-group1-sha1`, che il fallback SHA-1 della
  0.46.0 non copriva, quindi terminale, triage e backup fallivano ancora
  con "no acceptable kex algorithm". Ora group1 è proposto per ultimo,
  sempre e solo nel secondo tentativo.

- Terminale SSH: quando la negoziazione fallisce ("no acceptable ...") il
  messaggio ora elenca cosa propone l'apparato (kex, chiave host, cipher,
  MAC) e segna le categorie che SentinelNet non supporta. Prima serviva
  `ssh -vv` da un'altra macchina per scoprirlo.

## [0.47.0] - 2026-10-05

### Changed

- **Tabelle di routing** rifatte come matrice: un prefisso per riga, un
  apparato per colonna. Per ogni apparato senza quella rotta la cella dice
  cosa fa invece — una rotta più corta che la copre, nessuna rotta
  ("buco"), oppure "non giudicabile" se l'apparato non ha risposto o se ne
  conoscono solo le statiche del backup. La ricerca accetta un indirizzo
  (evidenzia la rotta che vince su ciascun apparato), un prefisso
  (sovrapposizione) o testo libero; chip per tipo e "Solo differenze".
  Le tabelle si leggono una volta con "Leggi tabelle": filtrare e cercare
  non riapre più una sessione SSH a ogni tasto.
- **Dispositivi & Categorie** in tre colonne: categorie a sinistra, elenco
  in sola lettura al centro, ispettore a destra che modifica e salva un
  apparato alla volta. La vista si apre sulla coda degli apparati scoperti
  via CDP/LLDP con categoria solo dedotta; uscire da un apparato con
  modifiche non salvate chiede conferma.
- Localizzazione Endpoint: pannelli di ricerca MAC/ARP ridisegnati.

### Fixed

- Accessibilità: circa 60 campi generati da JavaScript (impostazioni
  observability e avanzate, parametri delle regole incidenti, indirizzo di
  ascolto, email nella tabella utenti, selettore lingua) non avevano un
  nome accessibile per i lettori di schermo.

## [0.46.0] - 2026-10-05

### Added

- Inventario → **Cronologia**: sotto-tab con la linea del tempo di ogni
  apparato aggiunto, modificato o dismesso per tenant, raggruppata per
  giorno. Per ogni evento: chi l'ha fatto, i campi cambiati (prima →
  dopo; le credenziali solo come "cambiata", mai il valore), i dettagli
  dell'apparato in quel momento e l'ultima configurazione archiviata, con
  le credenziali mascherate, anche dopo la dismissione. Un import CSV o
  un sync dell'agente è una sola riga espandibile; una dismissione dice
  quanto è rimasto in inventario. Filtri per tenant, periodo, tipo e
  ricerca, con il saldo del periodo.
- La cronologia parte con il passato già ricostruito dal registro di
  audit (aggiunte, salvataggi, eliminazioni, spostamenti di tenant e di
  sede, promozioni), segnato come tale e limitato a ciò che il registro
  ha davvero scritto.

### Fixed

- Provisioning → Identità del tenant: nel pannello laterale le colonne
  erano tagliate e le azioni finivano fuori vista. Ora lo username sta
  sotto il nome, il tenant va a capo e il pannello è più largo.

- SSH verso switch Cisco IOS meno recenti: dalla 0.44.0 (paramiko 5) ogni
  triage, backup e sessione terminale su apparati che offrono solo scambi
  di chiavi SHA-1 e chiave host `ssh-rsa` falliva alla negoziazione
  ("no acceptable kex algorithm"). Ora il primo tentativo usa solo
  algoritmi moderni; se l'apparato li rifiuta tutti si ritenta una volta
  con `diffie-hellman-group14-sha1` / `group-exchange-sha1` e `ssh-rsa`.
  Un apparato moderno non vede mai SHA-1 tra le proposte.

## [0.45.3] - 2026-10-04

### Fixed

- Test suite: la stringa con il percorso Windows nella prova di injection
  del riavvio era una sequenza di escape non valida, che le prossime
  versioni di Python tratteranno come errore. Ora e' una raw string.

## [0.45.2] - 2026-10-03

### Fixed

- Config drift: l'output dei comandi show salvato nel backup dopo la
  configurazione (vicini CDP/LLDP con holdtime e timer, licenze, uptime,
  spazio disco) veniva letto come una modifica a ogni raccolta. Il
  confronto ora si ferma alla configurazione; il file archiviato resta
  completo. Al primo backup dopo l'aggiornamento ogni apparato archivia
  una versione in piu', poi lo storico resta stabile.

## [0.45.1] - 2026-10-03

### Fixed

- Errori interfacce, lettura su richiesta: su un apparato che non risponde
  via SNMP l'attesa prima del passaggio a SSH era di circa un minuto (ogni
  colonna dei contatori aspettava il proprio timeout). Ora ci si ferma alla
  prima lettura vuota, in pochi secondi.

## [0.45.0] - 2026-10-03

### Added

- Tracing OpenTelemetry su connessioni SSH, comandi CLI, triage per
  dispositivo e polling SNMP: con un collector OTLP (per esempio Jaeger) si
  vede quale apparato e' lento a connettersi, quale comando pesa e quali
  apparati SNMP restano muti. Spento finche' non si configura
  `OTEL_EXPORTER_OTLP_ENDPOINT`; dei comandi si registrano solo le prime tre
  parole, delle configurazioni inviate solo il numero di righe. Istruzioni in
  `docs/development.md` §5.1.

### Fixed

- Backup cloud: con il mirror non configurato, la lettura del remoto
  rispondeva 502 dopo circa 16 secondi (e il test di connessione restava
  appeso allo stesso modo). Ora risponde subito "non configurato".

## [0.44.0] - 2026-10-03

### Changed

- Dipendenze aggiornate: fastapi 0.142 (da 0.136), paramiko 5, uvicorn 0.54,
  netmiko 4.8, pyjwt 2.15, pysnmp 7.1.30, starlette 1.7. Meno memoria nella
  gestione delle dipendenze delle route; OpenTelemetry disponibile ma spento
  finche' non si configura un endpoint OTLP. Schema OpenAPI invariato.
- `requirements.txt` (immagine Docker) torna allineato a `uv.lock`:
  cryptography e websockets erano rimasti indietro.

## [0.43.0] - 2026-09-24

### Added

- Siti: la creazione, la modifica e l'enrollment passano da un pannello
  laterale a passi che sostituisce le tre finestre separate. Il bastion si
  prova prima di salvare: il test mostra il fingerprint senza fissarlo, il
  salvataggio fissa quello confermato e segna il sito come verificato. Cambiare
  il bastion toglie il segno.

### Changed

- Cartella dati: l'installer non scrive piu' `SENTINELNET_DATA_DIR`
  nell'ambiente di macchina e l'aggiornamento la rimuove. L'exe installato
  trova `C:\ProgramData\SentinelNet` da solo e il servizio la dichiara nel suo
  XML. Prima la variabile valeva per ogni processo, e un clone del repository
  sullo stesso PC apriva i dati dell'installazione (o si fermava sui loro
  permessi) invece di `./data`.
- Il pannello dice una volta "server non raggiungibile" invece di lasciare i
  riquadri vuoti; le notifiche si impilano in un'unica area. La home non si
  aggiorna mentre la scheda del browser e' nascosta.
- Punteggi EPSS in cache per un giorno, con 10 minuti di pausa dopo un errore.

### Fixed

- Notifiche: le email degli incidenti non arrivavano agli operatori limitati a
  un gruppo, i filtri per gruppo lasciavano passare eventi di gruppo ignoto e
  un IP presente in due tenant veniva attribuito al primo. Un IP ambiguo ora
  non nomina alcun gruppo.
- Sicurezza: la CSP permetteva WebSocket verso qualunque host; ora solo verso
  il server stesso.
- Il ciclo delle notifiche e la cancellazione dello storico audit bloccavano
  il server durante l'accesso al database; ora girano in un thread.
- Wizard siti: tornare indietro dopo l'emissione del token riportava al
  riepilogo, dove Salva avrebbe creato il sito una seconda volta.

## [0.42.7] - 2026-09-22

### Added

- Errori porte: legenda che spiega le categorie (fisico, duplex, hardware,
  errori, scarti), i contatori che le compongono, la causa tipica e cosa
  controllare, e come leggere il numero e i contatori in crescita.

### Fixed

- Errori porte: un contatore di dettaglio veniva sommato al totale che lo
  contiene gia' (13 errori in ingresso che erano anche 13 errori di simbolo
  risultavano 26). Ora conta il totale; il dettaglio da' solo la categoria.

## [0.42.6] - 2026-09-22

### Fixed

- Scansione MAC e raccolta ARP: un solo apparato senza credenziali (profilo
  `default` senza identita') faceva fallire l'intera scansione, e il pannello
  mostrava "Errore:" senza testo. Ora e' un errore di quell'apparato e gli
  altri vengono raccolti.
- Credenziali mancanti o non decifrabili rispondono 409 con il motivo invece
  di un 500 vuoto, su ogni rotta che contatta un apparato.

## [0.42.5] - 2026-09-22

### Fixed

- Identita' con password non piu' decifrabile (chiave `secret.key`
  sostituita): la password arrivava vuota agli apparati, con autenticazioni
  fallite su tutto il tenant e, ripetute dal retry del triage, blocco dei
  login lato apparato anche per chi aveva le credenziali giuste. Ora il
  triage si ferma prima di collegarsi e dice di reinserire le credenziali
  dell'identita'; scansione subnet e assegnazione in blocco rispondono 409.
- Triage singolo: un apparato senza credenziali risolvibili rispondeva 500;
  ora torna l'errore leggibile, e non viene ritentato.

## [0.42.4] - 2026-09-22

### Added

- Impostazioni, Riavvia e Aggiorna: il pannello segue il riavvio e dice in
  che fase e': servizio ancora attivo, fermo, di nuovo su (con la versione),
  aggiornamento non applicato, oppure non ripartito entro 5 minuti.

### Fixed

- Servizio Windows: Riavvia e Aggiorna lo lasciavano fermo. WinSW, fermando
  il servizio, uccide tutto l'albero dei processi, e il `Restart-Service` o
  l'installer lanciati dall'app ne facevano parte. Ora partono tramite WMI,
  fuori dall'albero. Gli aggiornamenti da 0.42.3 o precedenti vanno
  installati a mano.
- Aggiorna: la risposta tornava 500 dopo aver gia' avviato l'installer.

## [0.42.3] - 2026-09-22

### Added

- Scansione subnet: pulsante "Seleziona verificati" che, dopo una verifica
  delle credenziali, seleziona in un clic solo gli host su cui l'identita'
  ha funzionato, invece di togliere a mano la spunta a quelli falliti.

## [0.42.2] - 2026-09-22

### Fixed

- Servizio Windows: andava in crash a ogni avvio se `secret.key` era stata
  creata da un altro account (installer elevato, app desktop). Le chiavi ora
  sono cifrate con DPAPI a livello macchina, e quelle esistenti vengono
  convertite al primo avvio che riesce a leggerle; chi le legge lo decidono
  le ACL del file. Una chiave illeggibile ora spiega cosa fare invece di un
  traceback.
- Avvio dall'icona con il servizio installato: al posto del traceback su
  `audit.log` un messaggio dice che la cartella dati e' del servizio e che il
  pannello si apre dal browser.
- Installer: "Avvia SentinelNet" a fine installazione gira come l'utente che
  ha lanciato il setup, non come l'account amministratore che l'ha elevato.

## [0.42.1] - 2026-09-22

### Fixed

- Provisioning: aprendo la modifica di un apparato dopo averne modificato un
  altro, il form mostrava ancora tenant, profilo e identita' del precedente;
  il ricaricamento della tab arrivava dopo la compilazione e la sovrascriveva.
- Tracker MAC e le altre viste Endpoint: un apparato appena aggiunto non
  compariva fra quelli selezionabili senza ricaricare la pagina.

## [0.42.0] - 2026-09-21

### Added

- Inventario endpoint, vista porte: storico MAC per porta in stile config
  drift. Ogni MAC registrato sulla porta e' marcato nuovo, presente o
  sparito rispetto all'ultima scansione dello switch, con le date di prima
  e ultima vista; la riga si comprime in un riepilogo (`+N nuovi`,
  `−N spariti`) e si espande sotto la porta. Lo storico arriva fin dove
  arriva la retention MAC.

### Fixed

- Inventario endpoint, vista porte: una porta risultava occupata per
  qualunque MAC visto entro la retention, anche se sparito da giorni; ora
  conta solo cio' che l'ultima scansione ha trovato. Le porte con decine di
  MAC non riempiono piu' la tabella.
- Selettore del tenant nella barra laterale: in tema scuro la freccia del
  menu si ripeteva come motivo dietro il nome del tenant.

## [0.41.0] - 2026-09-18

### Added

- Config Converter: conversione da switch Cisco IOS (Catalyst 2960/9200) a
  Cisco Catalyst 1200. Copre hostname, VLAN, porte access/trunk (numerazione
  piatta `GigabitEthernetN`), port-channel e LACP, SVI, default gateway,
  SNMP, utenti locali e SSH. Cio' che il C1200 non supporta (porte uplink,
  membri di stack, ACL, line vty, BPDU guard) resta nell'elenco dei non
  mappati con il motivo.
- Config Converter: caricamento di un file `show run` / config (.txt) da
  convertire; una config IOS preseleziona la coppia IOS -> Catalyst 1200.
- Config Converter IOS -> Catalyst 1200: le VLAN che su uno switch VTP
  client non compaiono nel running-config vengono ricavate dalle porte e
  dall'output `show vlan` (sezione del backup o incollato nel file) e create
  localmente, con i nomi, visto che il C1200 non supporta VTP.
- Config Converter: sample di configurazione Cisco IOS e Catalyst 1200
  (stessa rete, dati di esempio) da leggere nell'app o scaricare.

## [0.40.1] - 2026-09-17

### Security

- L'assegnazione di categoria/attributi a un dispositivo verifica ora il
  perimetro del chiamante: un operator limitato a un tenant non puo' piu'
  modificare dispositivi di altri tenant.
- Lo stato di un invio comandi massivo e' visibile solo a chi lo ha avviato
  (e al super_admin); prima qualunque utente autenticato con il `job_id`
  leggeva l'output CLI.
- L'elenco degli override MAC e' filtrato sul perimetro dell'utente.
- starlette aggiornato a 1.6.0 (PYSEC-2026-248, PYSEC-2026-249).

## [0.40.0] - 2026-09-17

### Security

- Le API della checklist di audit richiedono ora l'autenticazione (lettura) e
  il ruolo operator (scrittura): prima nove endpoint erano raggiungibili
  senza login.

### Added

- **Triage automatico programmato a intervalli orari (v13).** Pianificazione di
  scansioni di triage periodiche automatiche con intervalli configurabili (15 min - 7 giorni),
  selezione del tenant o apparati specifici nel proprio perimetro autorizzato
  (`user_group_scope`), motore asincrono di background con protezione concorrenza (`triage_lock`),
  storico dettagliato degli esiti e interfaccia completa in Inventario Dispositivi.
- **Errori delle interfacce.** Il poller SNMP raccoglie il set completo dei
  contatori Ethernet (errori, scarti, CRC, allineamento, simboli, collisioni
  singole/multiple/tardive/eccessive, carrier, frame troppo lunghi, errori MAC
  interni). Si conta la CRESCITA nella finestra, non il valore assoluto, e un
  azzeramento dei contatori non diventa un numero negativo. Visibili nella tab
  Interfacce (cartello "Con errori", colonna Errori, finestra 1h/24h/7d), nel
  dettaglio endpoint (errori della porta di accesso) e in Occupazione porte; la
  colonna Errori parte nascosta e si attiva dal selettore colonne. In
  Localizzazione Endpoint la sotto-tab "Errori porte" elenca le porte di tutti
  gli apparati del tenant con errori o scarti in crescita. "Leggi errori ora" fa due letture a 10 secondi di
  distanza via SNMP o, se non risponde, via SSH: Cisco IOS/IOS-XE/NX-OS,
  Juniper Junos, HPE ProCurve/ArubaOS-Switch, Aruba AOS-CX, FortiOS, PAN-OS
  (schema osservabilita' v14).
- **Telemetria per tenant.** In Impostazioni un admin senza limiti di tenant
  attiva o disattiva, per ciascun tenant / sede, ping ICMP, polling SNMP,
  polling API REST e triage CLI programmato. Gli apparati senza gruppo seguono "Generale".
- **Inventario endpoint: dettaglio espandibile e anteprima porte.** Clic su un
  endpoint espande inline la riga di dettaglio con informazioni complete (MAC,
  switch, porta, VLAN, primo/ultimo avvistamento). Diagnosi cliente scorporata
  su pulsante dedicato. Nel subtab Occupazione porte aggiunta colonna per
  l'anteprima configurazione porta (prime 3 righe) con pulsante Espandi/Comprimi.
- **Notifiche email ed engine eventi (fase 1 di 3).** Tab dedicato Notifiche
  (`tab-notifications`) con preferenze personali (filtro severità, tipo evento,
  tenant, modalità immediata o digest, orari silenziosi), regole globali admin
  per liste di distribuzione, storico invii isolato per utente, schema database
  v12 (`notify_*`), hook su ping monitor (`device.down` / `device.up` a 2 cicli
  confermati), `cve_intel` (`cve.new`), incidenti e allerte SIEM.
- **Colonne delle tabelle spostabili.** Trascinamento o Alt+freccia per
  riordinare le colonne di qualunque tabella; l'ordine scelto viene ricordato
  nel browser. Doppio clic su un'intestazione ripristina l'ordine originale.
  Ogni tabella ha un selettore "Colonne da mostrare" per nascondere o
  mostrare le colonne; la scelta resta nel browser. Anche la larghezza si regola: trascinando il bordo destro dell'intestazione
  o con Alt+Maiusc+freccia; doppio clic sul bordo la ripristina.
- **Email di benvenuto alla creazione dell'account.** Quando l'utente viene
  creato con password ed email riceve una mail con username, ruolo e
  indirizzo di accesso, mai la password.
- **Ruolo super_admin.** Sopra `admin` c'e' ora `super_admin`: solo un
  super_admin crea, modifica, disabilita o elimina account di livello admin.
  Un admin gestisce soltanto operator e viewer e non puo' assegnare ne'
  `admin` ne' `super_admin`. Stesso modello del profilo `super_admin` di
  FortiGate.
- **Permessi per tab applicati dal server.** Le "Tab visibili" non sono piu'
  solo un'etichetta lato frontend: ogni route `/api/*` risponde solo a chi
  detiene la tab proprietaria. Il tenant (sede/gruppo) resta assegnabile
  anche agli admin, non piu' solo a operator/viewer: entrambi i limiti li
  decide il super_admin.

### Changed

- **Terminale SSH riducibile.** Un pulsante riduce la finestra a un riquadro in
  basso a destra: la sessione resta aperta mentre si usa il resto
  dell'applicazione, e un clic fuori dalla finestra la riduce invece di
  chiuderla. Aprire un secondo terminale chiude il primo: prima restavano
  aperte entrambe le sessioni e le loro uscite finivano mescolate nella stessa
  finestra.
- **Errori interfacce: niente errori inventati.** Alcuni agent SNMP restituiscono
  valori privi di senso nei contatori Ethernet di dettaglio (per esempio
  miliardi di CRC su una porta di management con ifInErrors a 0): un contatore
  di dettaglio piu' grande del suo totale viene scartato, le collisioni semplici
  non contano piu' come errori (restano le tardive e le eccessive), e un
  contatore che scende non aggiunge piu' il proprio valore come errori nuovi.
- **Snapshot dei poller soggetti a retention.** Gli snapshot SNMP/REST grezzi
  (`api_observations`) non venivano mai eliminati: ora seguono la stessa
  finestra degli eventi. I contatori per porta non finiscono piu' anche
  sull'evento dell'apparato.
- **Diagnosi client: errori della porta di accesso.** I contatori venivano
  cercati dove non vengono salvati, quindi nessuna porta risultava mai con
  errori.
- **Origine MAC basata solo sull'ultima scansione di ogni switch.** Una porta
  su cui il client non c'e' piu' non conta come seconda porta d'accesso, e la
  sezione "Visto in transito" e' stata rimossa: mostrava uplink datati da
  scansioni vecchie. Se nessuna scansione recente vede il MAC viene detto, con
  la data dell'ultimo avvistamento.
- **Occupazione porte: configurazione su una riga.** La colonna mostra le
  prime istruzioni della porta; la configurazione completa si apre sotto la
  riga, a tutta larghezza.
- **Chi ha "Tab visibili" impostate non raggiunge piu' le API delle tab
  nascoste.** Prima il campo era solo un suggerimento per l'interfaccia; ora
  e' applicato anche lato server.
- Tenant e tab gia' salvati su un account admin ora hanno effetto: prima
  venivano ignorati per gli admin.
- **Impostazioni globali riservate a un admin senza limiti di tenant.** SMTP,
  SSO, URL applicazione, certificati, aggiornamenti, tenant, sedi, backup
  cloud e MCP richiedono ora un admin senza restrizione di tenant (o un
  super_admin): un admin limitato a una sede non le raggiunge piu'.
- **Aggiornamento automatico dei ruoli.** Al primo avvio della nuova versione
  ogni admin esistente diventa `super_admin` (solo se non esiste gia' un
  super_admin attivo, registrato nell'audit log): nessuno perde poteri.
  Riportare ad `admin` chi non deve gestire altri amministratori. Con SSO e
  sincronizzazione dei ruoli attiva, gli admin promossi non seguono piu' i
  gruppi dell'IdP: riportarli ad admin se devono restare gestiti dall'IdP.
- **Quorum.** Deve restare almeno un **super_admin** attivo (prima: un admin).
- **SSO.** I gruppi dell'IdP assegnano al massimo `admin`; `super_admin` si
  assegna solo localmente e la sincronizzazione dei ruoli non lo tocca.

## [0.39.0] - 2026-09-16

### Changed

- **Licenza: da Apache-2.0 a AGPL-3.0-only.** Vale da questa versione in poi.
  Le versioni fino alla 0.38.0 restano disponibili sotto Apache-2.0: quella
  concessione non e' revocabile e non si estende alle successive.

  Cosa cambia per chi usa SentinelNet: eseguirlo, studiarlo, modificarlo e
  redistribuirlo resta libero, anche dentro un'azienda. Chi pero' distribuisce
  una versione modificata, o la mette a disposizione di qualcuno **attraverso
  una rete**, deve pubblicarne il sorgente completo con la stessa licenza
  (AGPL sezione 13). Per chi non puo' rispettare quella condizione e'
  disponibile una licenza commerciale: il contatto e' in `NOTICE`.

  Le dipendenze sono state verificate una per una: MIT, BSD e Apache-2.0
  confluiscono nell'AGPL-3.0 a senso unico, la LGPL-2.1-or-later di Paramiko
  si converte in GPL-3.0. Nessun componente incompatibile.

### Added

- **`NOTICE`**, con i termini aggiuntivi previsti dalla sezione 7: il nome
  "SentinelNet" e il logo non sono concessi (7(e)), le note di copyright nei
  file vanno conservate (7(b), 7(c)).
- **Header di copyright e SPDX in testa a ogni sorgente tracciato** (423 file).
  Senza una nota nel file, chi lo redistribuisce non ha niente da conservare.
  `tests/test_license_headers.py` fallisce se un file nuovo arriva senza.
- **Link al sorgente nella console**, sotto il numero di versione nella
  sidebar. E' l'offerta richiesta dalla sezione 13: vincola chi modifica
  SentinelNet e lo espone in rete, e il link e' cio' che gli permette di
  rispettarla senza rifare la UI.
- **`LICENSES/Apache-2.0.txt`**: diversi componenti inclusi sono Apache-2.0 e la
  loro 4(a) vuole che una copia della licenza viaggi con il binario, che la
  LICENSE di root non e' piu'.

### Fixed

- L'exe non imbarcava ne' `LICENSE` ne' `NOTICE`: e' una redistribuzione, devono
  esserci. Aggiunti ai `datas` di `SentinelNet.spec` insieme a `LICENSES/`.
- `.dockerignore` escludeva `THIRD_PARTY_LICENSES.md` con il resto dei `*.md`:
  le licenze dei componenti inclusi non raggiungevano l'immagine che li
  incorpora.

## [0.38.0] - 2026-09-15

### Added

- **Nuova interfaccia della console.** Shell a tutta pagina con sidebar
  compatta e gruppi di navigazione richiudibili, topbar con il percorso
  gruppo > pagina, ricerca Ctrl+K e selettore tenant in cima alla sidebar.
  Ogni tab ha il proprio indirizzo (`/devices`, `/settings`, ...) che
  sopravvive al ricaricamento e al tasto Indietro.
- **Situazione operativa:** quattro verdetti con il numero (raggiungibilita',
  backup, CVE, drift) e le evidenze, coda attenzione accanto al registro eventi.
- **Inventario:** schede per stato con i conteggi, "Azioni tenant" in un solo
  menu, selezione multipla per triage, ping e invio comandi sui soli apparati
  spuntati (`/api/run-triage` e `/api/ping-check` accettano `ips`).
- **Config Drift master-detail**, con baseline per profilo di configurazione
  (ios, wlc-aireos, fortios, ...): le regole di uno switch non giudicano piu'
  WLC e firewall.
- **Tutte le altre tab ridisegnate** con la stessa intestazione di pagina:
  utenti, sedi e vendor si creano da una finestra aperta dall'intestazione;
  Impostazioni ha un indice delle sezioni; l'importazione CSV e' in due
  passi numerati accanto al riepilogo delle colonne; FortiGate e WLC hanno
  il selettore del target nell'intestazione.
- **Ciclo di vita degli account:** gli inviti accettati attendono
  l'approvazione di un amministratore; "Il mio profilo" con cambio password,
  indirizzo di recupero verificato ed "esci ovunque"; reset avviato
  dall'amministratore.
- **Durata delle sessioni decisa dall'amministratore** (Impostazioni >
  Sessioni): inattivita' 5-1440 minuti e durata massima 1-720 ore, applicate
  senza riavvio (`/api/settings/session`).
- **Nuovo logo** per favicon, sidebar, login, eseguibile e setup.

### Fixed

- **Uscita dalla sessione senza preavviso.** Il token durava 60 minuti fissi
  dall'accesso e non veniva mai rinnovato: a un'ora dal login la console
  tornava alla schermata di accesso anche nel mezzo del lavoro. La sessione
  ora si rinnova mentre l'operatore usa la pagina (mai per il solo polling in
  background) e la schermata di accesso dice che la sessione e' scaduta.
- **Triage: "auth failed" oltre 4-5 apparati.** Al massimo 3 accessi SSH
  contemporanei su tutti i percorsi di triage; un auth_failed di gruppo viene
  ritentato una volta dopo il lotto.
- **Situazione:** i verdetti CVE e Drift leggevano campi inesistenti (sempre
  0 e OK); la card Backup leggeva un campo mai scritto; la panoramica ignorava
  il tenant scelto; un verdetto non caricato non si attribuisce piu' al ruolo.
- **Impostazioni:** l'indice non evidenziava le ultime sezioni (Riavvio,
  Versioni).
- **Alta Affidabilita':** testi della scheda cablati in italiano, ora nel
  dizionario in entrambe le lingue.
- Opzioni dei `<select>` illeggibili nel tema scuro.

## [0.37.0] - 2026-09-13

### Fixed

- **Il triage Windows via SSH falliva sempre.** ConPTY, il livello console
  dietro sshd, circonda prompt e output di sequenze escape che netmiko
  `generic` non toglie (prompt vuoto), e cmd.exe esegue una riga solo su CR,
  mentre netmiko manda LF (ogni comando restava in attesa fino al timeout).
  `drivers/windows.prepare_session` pulisce la sessione e usa `\r\n`; il test
  riproduce la sessione catturata su un host reale. La shell predefinita di
  OpenSSH deve restare cmd.exe (`docs/windows-collection.md` §6).
  ConPTY scrive anche gli a-capo come spostamenti del cursore: cancellati,
  incollavano l'uscita di HOSTNAME al prompt e la sezione restava vuota. Ora
  diventano a-capo e spazi.
- **Config Analyzer: gli host Windows non comparivano nella vista Server**,
  che accettava solo `linux`.
- **NetSec Audit: la tendina degli apparati ignorava il tenant scelto in
  alto** e non si ricostruiva al cambio di tenant.

### Added

- **CVE per gli host Windows.** NVD cataloga Windows per edizione e release
  (`windows_server_2022`, `windows_10_22h2`, `windows_11_23h2`), mai come un
  prodotto unico: `registry.windows_product()` ricava il prodotto da caption e
  build del triage, e la query parte con confidenza `exact` quando la build e'
  nota. Un'edizione non in tabella (Server 2012, una build Insider) non viene
  indovinata: ricade sulla ricerca per parola chiave, marcata come tale.
- **Carico live degli host Windows.** Lo stesso intervallo `linux_poll_s`
  interroga ora anche gli host `windows` via SSH (un solo comando PowerShell,
  solo interi sul filo perche' il separatore decimale e' localizzato): CPU,
  memoria e disco di sistema arrivano in `api_observations` come
  `windows_health`, e `DEVICE_LOAD_001` scatta anche per loro.
- **Syslog dai server Linux e Windows, documentato.** `docs/collectors.md`
  §5.1: configurazione rsyslog (RFC 5424, UDP) e NXLog, con il compromesso
  dichiarato — Windows non parla syslog e serve un agente. Un test fissa le
  due forme di riga dal parsing all'attribuzione.
- **"E' solo mio?" ha una risposta** (`BLAST_RADIUS_001`). Quando piu' client
  distinti vengono bloccati verso la stessa destinazione e porta, il motore lo
  dice come un incidente sulla DESTINAZIONE, non come tanti incidenti uno per
  client. Sono due guasti diversi: un client e' un client, tre client verso lo
  stesso servizio sono il servizio o la policy davanti, e chi indaga partendo
  dal primo che ha chiamato l'helpdesk perde tempo nel posto sbagliato.
  Contano solo i blocchi corroborati da un flusso, con la stessa logica di
  `BLOCKED_TRAFFIC_001`: le due regole non possono dissentire su cosa sia
  "bloccato". Stesso client che riprova dieci volte = un client.
- **Conferma prima di concludere, per ogni regola.** Ogni regola dichiara ora
  `min_observations` nel pannello soglie: quanti eventi distinti deve vedere
  prima di produrre un'evidenza. Il default e' 1, cioe' il comportamento di
  prima, identico. Si contano EVENTI e non cicli: il correlatore rilegge
  l'intera finestra a ogni giro, e contare i cicli farebbe confermare un
  datagramma isolato a forza di rileggerlo. Le ritrattazioni sono escluse:
  ritardarle lascerebbe in piedi piu' a lungo una conclusione gia' sbagliata.
- **Un apparato che smette di rispondere adesso lo dice**
  (`DEVICE_UNREACHABLE_001`). Prima il silenzio non era un fatto: il poller
  SNMP tornava una lista vuota e il giro passava oltre, nessun evento e
  nessuna regola potevano vederlo. Ora un giro muto lascia una riga, proiettata
  come `device.unreachable`. La regola conclude solo per un apparato che
  **prima rispondeva** e ha saltato **tre giri consecutivi**: un apparato mai
  raggiunto perche' una ACL non contempla il collector e' il caso piu' comune
  su UDP e non e' "caduto", e un datagramma perso non deve svegliare nessuno.
- **I server Windows diventano apparati gestiti, via SSH e non via WinRM.**
  Windows ha un server OpenSSH dal 10 / Server 2019, quindi il trasporto
  netmiko gia' usato per ogni altro apparato lo raggiunge: niente `pywinrm` e
  niente stack di autenticazione suo (NTLM/Kerberos/CredSSP), e soprattutto
  **nessun secondo percorso di esecuzione remota da mettere in sicurezza** —
  blacklist CLI, bypass admin audito, risoluzione delle identita' e trasporto
  jump valgono tutti immutati. Backup, triage, Config Analyzer e ricerca
  funzionano come su un host Linux.
  L'artefatto e' a delimitatori perche' l'uscita testuale di Windows e'
  LOCALIZZATA: ogni comando costruisce la propria riga dalle proprieta' degli
  oggetti, quindi il parser non legge intestazioni che cambiano con la lingua
  del sistema. Quindici sezioni, fra cui gli amministratori locali (il
  corrispettivo di sudoers), lo stato di RDP e SMB (SMBv1 attivo e firma non
  richiesta sono i due reperti classici) e i profili del firewall.
  Il costo si sposta sul cliente: la feature OpenSSH va installata e il
  servizio avviato. Vedi [windows-collection.md](docs/windows-collection.md).
- **Le sedi si modificano dopo la creazione, e il token esce con le
  istruzioni.** Nome, subnet, modalita' e indirizzo del bastione erano
  scrivibili solo nel form di creazione: cambiare l'indirizzo di un bastione
  voleva dire una chiamata API a mano. Il cambio di modalita' dice prima cosa
  comporta e chiede conferma, perche' due casi su tre toccano il token — e
  passando a "site agent" il token viene emesso dal salvataggio stesso, che
  prima non lo faceva e lasciava la sede inservibile. Il token non e' piu' una
  stringa nuda in una finestrella: esce con l'`agent.json` completo e i comandi
  che lo installano, nell'unico momento in cui esiste in chiaro.
- **Il listener syslog dell'agente si spegne dal pannello**, e il pannello dice
  anche in quale cartella l'agente scrive. La porta era configurabile da remoto
  e il listener no: per spegnerlo serviva una sessione SSH nella sede. Lo stato
  mostrato e' quello REALE del collector, non quello richiesto, quindi una
  porta occupata si legge come "spento" invece di restare una bugia.
- **Ogni apparato dell'inventario dice su quale porta sta** (switch e
  interfaccia, sotto il suo indirizzo IP). La giunzione esisteva tutta — IP ->
  MAC dall'ARP del gateway, MAC -> porta dalla MAC table — e la faceva solo la
  Client Map, che elenca i client e non la flotta gestita: un server gestito
  non sapeva dire dov'era attaccato.
- **`IFACE_ERRORS_001`: una porta che accumula errori adesso lo dice.**
  `ifInErrors`/`ifOutErrors` erano raccolti dal poller SNMP e li leggeva solo
  la diagnosi di un client, su richiesta. Un guasto fisico che degrada senza
  far cadere il link non produce transizioni, quindi nessuna regola lo vedeva.
  Si valuta la differenza fra primo e ultimo campione della finestra: sono
  contatori cumulativi, e il riavvio che li azzera resta sotto soglia da se'.
- **Presa in carico completa sugli incidenti**: chi, quando, e il perche' in
  una nota. Lo stato diceva che qualcuno l'aveva fatto e non chi — il nome
  finiva solo nel registro di audit, cioe' in un'altra schermata.
- **Il registro di audit si accorge se lo riscrivono.** Ogni riga porta un
  HMAC della precedente: modificarne una senza ricalcolare le successive si
  vede. Rileva la modifica, non il troncamento della coda, e il codice lo dice.
- **Documentazione**: [privilegio minimo per gli strumenti MCP](docs/hardening.md)
  (i 46 strumenti in tre livelli, con il motivo di ciascuno) e
  [quali dati personali vengono memorizzati](docs/data-protection.md), dove,
  per quanto, e cosa deve decidere chi installa.

### Fixed

- **Il filtro per tenant della scheda Alta Affidabilita' funzionava per un
  tenant solo.** La scheda aveva una select propria, popolata con i soli
  tenant che POSSEDEVANO un gruppo HA: scegliere in alto un tenant senza
  gruppi scriveva su una option inesistente — un no-op silenzioso — e il
  pannello ripiegava su "tutti i tenant", **mostrando i cluster di un altro
  cliente sotto un'intestazione che diceva il primo**. Ora lo scope viene dal
  selettore in alto e da nessun altro posto, come per Endpoint Location: un
  tenant senza gruppi vede uno stato vuoto che lo dice, e i KPI dicono zero
  invece di descrivere tutta la flotta.
- **Il logout revoca il token, non solo il cookie.** Un Bearer copiato prima
  del logout restava valido fino a un'ora dopo, e la docstring della rotta lo
  diceva. Gli account disabilitati o eliminati erano invece gia' coperti.
- **Il bypass della blacklist CLI si fermava al centrale.** Un admin ha un
  bypass audito dei comandi in blacklist; il job di relay portava il comando ma
  non la decisione, quindi l'agente la rideduceva da zero e negava. Lo stesso
  admin, lo stesso comando, due esiti diversi a seconda di dove stava
  l'apparato — e il rifiuto arrivava come risultato di un job, non come errore
  che qualcuno stesse guardando.
- **Sei tab non erano concedibili a nessuno**: WLC, Interfacce, Alta
  Affidabilita', Policy Test, Rotte e Config Drift non comparivano fra le
  spunte dei permessi. La lista era mantenuta a mano e ogni tab nuova la faceva
  sbagliare di nuovo: ora si deriva dalla barra di navigazione.

## [0.36.0] - 2026-09-11

### Added

- **Correlazione CVE: la lista delle vulnerabilita' ha finalmente un ordine, e
  accanto all'ordine il motivo.** La scheda Threat Intel sapeva chiedere a NVD
  quali CVE riguardassero un CPE, non quale guardare per primo. Con venti
  apparati e qualche centinaio di CVE la lista era vera e inutile.
  Ora ogni CVE porta un punteggio ispezionabile — un click lo apre nei suoi
  fattori — costruito su tre segnali deterministici: la **confidenza del
  match** (CPE esatto, CPE senza versione, parole chiave: prima valevano
  uguale), lo **stato del servizio colpito** letto dalla configurazione gia'
  archiviata in `.history` (nessuna sonda nuova, nessun traffico verso la
  produzione) e l'**eta' della lettura di versione** su cui il verdetto poggia.
  Lo snapshot per apparato e' persistito accanto al backup
  (`<ip>-cve_snapshot.json`, scrittura atomica), quindi due esecuzioni danno lo
  stesso risultato e la correlazione funziona anche offline; il poller API
  esistente lo rinfresca oltre le 24 ore (`cve_max_age_h`).
  Due nuove sotto-schede: **Priorita'** ("cosa sistemo lunedi' mattina", una
  riga per CVE per apparato) e **Resoconto** ("come sta messo questo tenant",
  una riga per tenant, esportabile).
  Il vincolo che governa tutto: **il motore non dice mai "non impattato"**. I
  segnali riordinano e non filtrano — nessun CVE sparisce dalla lista — e ogni
  risposta porta con se' `not_evaluated`, l'elenco di cio' che NON e' stato
  guardato (percorso di rete, ACL degli switch, VRF, accesso fisico, e lo stato
  dei servizi quando il vendor non ha un estrattore). Un aggregato e' il posto
  piu' facile in cui leggere un verdetto negativo: "0 CVE critiche" e "nessun
  apparato con una versione leggibile" sono lo stesso numero, quindi ogni
  conteggio viaggia con il suo denominatore di copertura e una riga esplicita
  quando la copertura e' parziale.
  Design: `docs/superpowers/specs/2026-09-09-cve-correlation-design.md`.
  Restano fuori, con un design proprio: raggiungibilita' (F6/F7) e LLM
  (F10/F11).
  Il resoconto si consegna: filtro per tenant (il selettore in cima alla
  pagina lo pilota), export CSV e **export PDF**, quest'ultimo attraverso la
  stampa headless gia' usata dai report di audit — una seconda via di stampa
  sarebbe una seconda impaginazione da tenere allineata. Il PDF porta con se'
  la riga di copertura, il perimetro non valutato e la spiegazione di dove
  vengono i numeri: un documento che gira senza chi l'ha prodotto deve
  portarsi dietro il suo metodo.
  La stessa spiegazione e' un pannello apribile sotto la tabella, colonna per
  colonna — cosa conta ciascuna, da quale file arriva, e perche' un conteggio
  di severita' senza il suo denominatore non si legge.
  **La riga del tenant si apre.** Un click mostra da dove viene il totale,
  apparato per apparato, con la confidenza del match accanto: e' quasi sempre
  un apparato solo a dominare la riga, e senza il dettaglio quella e'
  precisamente la cosa che l'aggregato nasconde. Il taglio e' per apparato e
  non per vendor di proposito — raggruppare per vendor rimescolerebbe
  l'apparato anomalo con i suoi simili, cioe' rifarebbe il danno che
  l'espansione serve a disfare.
  **Il rapporto dice anche QUALI, ed e' impaginato per apparato.** L'espansione
  della scheda scende fino al singolo apparato e ne elenca le CVE; il PDF apre
  una sezione per apparato — nome, IP, versione, confidenza del match, eta'
  della lettura — e sotto stampa le sue CVE con CVSS, severita', servizio,
  punteggio e descrizione. Un documento che dice "34 critiche" senza dire quali
  obbliga chi lo riceve a ricominciare da capo; una tabella piatta lo obbligava
  a ricomporre da solo quali CVE fossero di quale apparato. Le righe vengono da
  `/api/cve/priority`, lo stesso ordinamento della scheda Priorita': il PDF e
  la schermata non possono mettere in cima due CVE diverse. Anche la riga
  "Non valutato" e' per apparato: lo stato dei servizi si sa per uno e non per
  l'altro, e un perimetro solo aggregato costringerebbe a scrivere sotto
  ognuno la voce piu' pessimista di tutti.
    **La prima pagina del PDF dice qualcosa.** Era una tabella di sette righe
  seguita da mezza pagina bianca. Ora apre con sei riquadri in cui ogni
  conteggio sta accanto al suo denominatore (`8 / 8` con versione, non `8`),
  una barra che mostra la forma della severita' prima dei numeri, le eventuali
  righe di copertura parziale e di taglio, la data del dato piu' vecchio e
  l'indice degli apparati che seguono &mdash; che in un rapporto impaginato per
  apparato dice da quale cominciare e rende evidente quando uno solo domina il
  totale. Palette da documento stampato: blu d'inchiostro per titoli e filetti,
  severita' in rosso mattone / ambra / grigio, niente sfondi su cui la
  leggibilita' dipenda. `print-color-adjust: exact` perche' Chrome headless
  scarta gli sfondi in stampa, ma la gerarchia regge anche senza.
  Un resoconto privo del dettaglio per apparato ora lo **dichiara** invece di
  stampare una pagina bianca che si legge come "nessun apparato da segnalare".
  **L'eta' della lettura ripiega sulla data del backup anche in LETTURA**, non
  solo quando lo snapshot viene riscritto: gli snapshot gia' su disco non hanno
  il campo, e aspettare che ognuno venga riscaricato voleva dire una colonna
  che diceva "eta' ignota" per un giorno intero.
  **Le descrizioni non si tagliano piu'.** Nel PDF sono intere: un rapporto si
  legge una volta e non ha un clic, quindi una descrizione mozzata li' dentro
  e' persa. Nella scheda il taglio e' diventato solo visivo (due righe via CSS)
  e un clic sulla cella la apre: il testo completo sta comunque nel DOM, quindi
  si copia e si trova con la ricerca del browser anche da chiusa — tagliarlo in
  JavaScript impediva entrambe le cose. La cella si apre anche da tastiera.
  **E il tetto non si tace piu'.** Uno snapshot tiene 200 CVE; un apparato
  interrogato senza versione ne ha molti di piu', e finora il suo contributo
  entrava nel totale come se fosse completo. Ora lo snapshot registra quanti
  NVD ne conosce davvero, i conteggi tagliati si mostrano marcati `>=` e una
  riga lo dice a parole — in tabella, nel CSV e nel PDF.
  **Il PDF si consulta come un documento, e costa meno pagine.** La
  descrizione di ogni CVE non sta piu' in una colonna larga mezza pagina
  accanto a cinque valori corti: va sotto i dettagli, a tutta larghezza, e
  ogni CVE resta intera sulla stessa pagina. Su un resoconto di prova le
  pagine sono passate da 18 a 14, di piu' con le descrizioni lunghe di NVD.
  L'indice degli apparati ora porta alla sezione di ciascuno con un clic, e il
  PDF ha i segnalibri (tenant, indice, apparati, metodo) nel pannello laterale
  del lettore: la stampa passa `--generate-pdf-document-outline` a Chrome/Edge,
  che li costruisce dai titoli — ne beneficia anche il report di audit. Niente
  numeri di pagina nell'indice: Chrome non supporta `target-counter()`, e link
  piu' segnalibri rispondono alla stessa domanda senza una doppia stampa.

### Fixed

- **Il filtro per sede della scheda Threat Intel non aveva effetto fino a un
  refresh della pagina.** Scelta "tutte le sedi", poi una sede specifica, e la
  lista continuava a mostrare tutti gli apparati. Due cause con lo stesso
  sintomo. La prima: a scansione in corso il guardiano `_threatScanBusy`
  SCARTAVA la richiesta nuova — cioe' proprio quella che rifletteva la scelta
  appena fatta — e a schermo restava il risultato del filtro precedente; ora la
  richiesta viene ricordata e rieseguita quando il giro in corso finisce. La
  seconda: il selettore TENANT globale seminava il valore nella tendina della
  scheda senza mai ricaricarla, quindi la tendina diceva una sede e la lista
  sotto ne mostrava un'altra; ora il pannello davvero a schermo si ricarica.
  La visibilita' si misura con `offsetParent` e non con `style.display`, che
  non sa nulla di una scheda non attiva.

- **Il triage falliva sui WLC AireOS raggiungibili benissimo dal terminale
  dell'applicazione.** netmiko riportava `Pattern not detected: '(<hostname>)
  >' in output`, che manda a cercare un problema di prompt; il prompt era
  giusto. netmiko stampa quella frase ogni volta che scade `read_timeout`
  mentre aspetta la fine di un comando, e il triage passava `read_timeout=30`
  a tutti i comandi accessori e **niente** al comando di backup — l'uscita di
  gran lunga piu' grande della sessione, ferma al default di dieci secondi.
  Su un AireOS, che scrive lentamente, `show run-config commands` non ci sta.
  Ora il backup ha un tempo suo (`BACKUP_READ_TIMEOUT`, 120s) per ogni vendor,
  non solo per i WLC: la stessa incoerenza avrebbe colpito qualunque apparato
  con una configurazione grande. Anche `show sysinfo` del driver AireOS ha ora
  un tempo proprio.

## [0.35.6] - 2026-09-09

### Security

- **La chiave di cifratura era leggibile da qualsiasi utente locale, sulle
  installazioni con servizio Windows.** `secret.key`, `jwt_secret.key`,
  `users.json` e `sites.json` restavano con l'ACL ereditata da
  `C:\ProgramData`, che concede lettura a `BUILTIN\Users`: chiunque avesse un
  account sulla macchina poteva leggere la chiave Fernet e decifrare **ogni**
  password di apparato, identita' e token API salvati.
  La causa: l'irrigidimento concedeva i permessi a `%USERNAME%`. Sotto il
  servizio il processo gira come LocalSystem, dove quella variabile contiene
  l'account MACCHINA (`HOST$`); `icacls` non riesce a mapparlo a un SID ed esce
  con 1332, facendo fallire l'INTERO comando — `/inheritance:r` compreso. Il
  log del servizio lo ripeteva a ogni scrittura, ma niente lo leggeva. Da
  sorgente non si vedeva: li' `%USERNAME%` si risolve e le ACL si
  restringevano davvero.
  Ora si concede per SID noti (`S-1-5-18`, `S-1-5-32-544`) piu' il SID
  dell'account corrente letto con `whoami /user`, che risponde anche per un
  account macchina — e i SID noti valgono anche su Windows localizzato.
  **Le installazioni gia' esistenti vengono sanate all'avvio**: `secret.key` si
  scrive una volta sola e non sarebbe mai ripassata dal codice corretto.
  Il programma di installazione, in modalita' servizio, rompe anche
  l'ereditarieta' sulla cartella dati, cosi' un file nuovo non nasce leggibile
  nemmeno per l'istante fra creazione e irrigidimento.

### Added

- **Timeline grafica delle versioni di configurazione**, nella scheda Config
  Drift. L'asse orizzontale e' il tempo reale, non l'ordine progressivo: due
  backup a un minuto di distanza stanno vicini, uno dopo tre settimane sta
  lontano. L'altezza di ogni marcatore dice quanto e' cambiata la
  configurazione. Due click scelgono l'intervallo e il diff compare sotto,
  senza passare dalle tendine. I marcatori sono raggiungibili da tastiera e
  annunciano data, dimensione e differenza.
- **Il programma di installazione apre il firewall per le porte di ingest**
  (UDP 514, 2055, 4739, 6343). Senza quelle regole l'apparato manda i log, il
  socket risulta in ascolto e Windows scarta i datagrammi in silenzio: dentro
  l'applicazione e' indistinguibile da un apparato che non sta mandando
  niente, ed e' la prima cosa che sembra rotta dopo un'installazione. Se
  `netsh` fallisce ora lo dice, invece di lasciarlo indovinare. Le regole
  vengono rimosse alla disinstallazione.
- **La disinstallazione chiede cosa fare dei dati.** Prima li conservava
  sempre, dicendolo a cose fatte. Ora propone di eliminarli, con doppia
  conferma e risposta predefinita **No** su entrambe: quella cartella contiene
  i backup di configurazione e la chiave senza la quale le credenziali salvate
  restano illeggibili anche da una copia. In disinstallazione silenziosa la
  domanda non compare e vale il default, quindi i dati restano.

### Fixed

- **Avviare dal sorgente, su una macchina dove e' passato il programma di
  installazione, usava i dati di produzione.** L'installer registra
  `SENTINELNET_DATA_DIR` in HKLM, quindi la variabile vale per ogni processo:
  `uv run python app_server.py` non usava piu' `./data` ma apriva inventario,
  database e chiavi dell'installazione vera. La variabile non si puo'
  ignorare — in Docker e sotto il servizio e' il modo legittimo di dichiarare
  la cartella — quindi ora un avvio da sorgente che finisce fuori dal
  repository lo dice, e suggerisce il comando per separarla.
- **Lo smoke test della build usava la cartella dati di produzione.** Stessa
  trappola, dentro `scripts/build.ps1`: impostava porta, host e listener ma
  non `SENTINELNET_DATA_DIR`, quindi la build apriva inventario, database e
  chiavi dell'installazione vera. Oltre a non doverli toccare, li' il test non
  e' riproducibile: `secret.key` e' protetta con DPAPI **senza**
  `CRYPTPROTECT_LOCAL_MACHINE`, quindi il blob e' per-utente, e appena a
  scriverla e' il servizio (LocalSystem) l'exe avviato dall'utente interattivo
  non la decifra piu' — la build falliva con "CryptUnprotectData ha restituito
  un errore" per un motivo che con la build non c'entrava nulla. Le build
  precedenti passavano solo finche' la chiave risultava protetta sotto
  l'utente che lanciava il test. Ora lo smoke test riceve una cartella
  usa-e-getta sotto `%TEMP%`, rimossa alla fine.
  Nello stesso script, PyInstaller veniva invocato come `pyinstaller` nudo:
  si trovava solo se chi lanciava la build aveva gia' il venv attivo, quindi
  la build riusciva o falliva a seconda della shell di partenza. Ora passa da
  `uv run`, come tutto il resto del repository.

## [0.35.5] - 2026-09-08

### Fixed

- **Gestire i dispositivi era lento perche' ogni azione riavviava
  l'applicazione.** Dieci azioni della scheda Dispositivi — salva, elimina,
  rinomina, cambio sede, CRUD tenant, import CSV, aggiungi da scansione, fine
  triage — chiamavano `appInit()`, cioe' l'avvio completo. Per cambiare il
  tenant di UN apparato partivano `/api/auth/status`, `/api/auth/me`,
  `/api/version`, `/api/vendors`, `/api/settings/snmp-defaults` e
  `/api/local-devices` **due volte** (una in `appInit`, una in `loadHome` che
  rifaceva la stessa richiesta appena conclusa), piu' il ridisegno di cinque
  tendine, della tabella dispositivi, della tabella tenant e della Home —
  anche quando la Home non era la scheda davanti agli occhi. Sei o sette round
  trip per un'operazione che ne richiede uno.
  Ora esiste `refreshInventory()`, la sola meta' che dipende
  dall'inventario, e le azioni chiamano quella: **un round trip**. `appInit()`
  resta l'avvio (login, boot, wizard). La Home si aggiorna solo se e' la
  scheda visibile. Effetto collaterale corretto per strada:
  `startTriageStatusPolling()` stava in fondo ad `appInit()` e ripartiva a
  ogni azione, accumulando poller sovrapposti.
- **L'identita' appena creata non compariva nel form della sede finche' non si
  ricaricava la pagina.** Il caso normale e' proprio quello: si apre la
  configurazione del bastione, ci si accorge di non avere ancora l'identita'
  per i dispositivi, si va a crearla e si torna indietro. La lista era in
  cache in `settings.js` e la tendina si popolava una volta sola per pagina;
  nessuna delle due scadeva mai. Ora creare, modificare o eliminare
  un'identita' le aggiorna subito, mantenendo la scelta gia' fatta.

### Changed

- **L'exe parte in meno della meta' del tempo: 8.2s → 3.8s** (misurato sulla
  stessa macchina; da sorgente sono 3.5s, quindi il costo
  dell'impacchettamento e' praticamente sparito). Era un bundle `onefile`, che
  a OGNI avvio decomprime ~34 MB in `%TEMP%\_MEIxxxx` prima ancora che Python
  parta, con `upx=True` che aggiungeva la decompressione di ogni DLL. Ora e'
  `onedir` senza UPX: i file stanno gia' su disco. L'installer passa da 33.9
  MB a 28.3 MB e installa una cartella invece di un singolo file — l'exe resta
  in `{app}`, quindi collegamenti, servizio Windows e disinstallazione non
  cambiano. In piu' un exe compresso con UPX e' una firma euristica che gli
  antivirus segnalano di routine.

## [0.35.4] - 2026-09-08

### Fixed

- **L'identita' scelta nella finestra di scansione veniva buttata via, e il
  dispositivo finiva per essere chiamato con `admin`/`admin`.** Sono due
  difetti in fila. Il primo: "Aggiungi selezionati" scriveva l'identita' solo
  se la riga era stata prima verificata, quindi chi sceglieva un'identita' e
  premeva Aggiungi senza verificare si ritrovava il dispositivo con profilo
  `default` — la scelta scartata, senza un avviso. E' la stessa lezione gia'
  imparata per il vendor, un campo piu' in la': la scelta dell'utente non e'
  un'ipotesi da scartare. Il secondo, piu' grave: il profilo `default` senza
  un'identita' di sede ricadeva su un account globale che valeva
  `admin`/`admin`, cioe' una credenziale pubblica spedita all'apparato del
  cliente. Il triage ci riprovava in ciclo fino al blocco dell'account, e il
  blocco si presentava poi come un "Error reading SSH protocol banner", che
  manda a cercare un guasto di rete inesistente.
  Ora l'identita' scelta viene sempre scritta, e quando nessuna credenziale e'
  risolvibile la connessione fallisce dicendolo, invece di inventarne una. Il
  terminale interattivo mostra il motivo al posto di chiudersi senza spiegazioni.
- **Su una macchina con il servizio installato non si poteva piu' avviare
  l'exe su un'altra porta, nemmeno per provarlo.** La guardia introdotta in
  0.35.3 scattava su qualsiasi avvio interattivo: con il servizio registrato e
  la porta richiesta libera stampava "il servizio e' installato ma non
  risponde" e usciva con 1. Valeva anche per lo smoke test di
  `scripts/build.ps1`, che parte apposta su una porta dedicata per non toccare
  l'istanza reale — quindi la build falliva sulla macchina di chi ha il
  prodotto installato. Ora `SENTINELNET_PORT` esclude la guardia: chi nomina
  la porta non sta contendendo quella del servizio, e il collegamento sul
  desktop (che non la passa mai) resta protetto come prima.

### Changed

- **`SENTINELNET_ADMIN_USER` / `_PASS` / `_SECRET` non valgono piu'
  `admin` per default: sono vuoti.** Restano la via d'uscita per
  l'installazione che ha davvero un unico account su tutti gli apparati, ma
  ora vanno dichiarati. Un dispositivo con profilo `default`, senza identita'
  propria ne' identita' di default sulla sede, rifiuta la connessione: gli va
  assegnata un'identita' dalla scheda del dispositivo.

## [0.35.3] - 2026-09-08

### Fixed

- **Il collegamento sul desktop rubava la porta al servizio Windows, che da
  quel momento non ripartiva piu'.** Erano lo stesso difetto visto da due
  parti: il collegamento avviava un SECONDO server che si prendeva
  `<indirizzo>:8000`; il servizio poi si avviava, non riusciva a legarsi,
  usciva, e Windows lo mostrava **Arrestato** pur restando **Automatico**.
  Ora, con un servizio SentinelNet registrato, un avvio interattivo non apre
  mai un secondo server: se il servizio risponde apre soltanto l'interfaccia,
  se non risponde lo dice e si ferma, invece di prendersi la porta che gli
  impedirebbe di ripartire. Su Linux, in Docker e su un'installazione desktop
  senza servizio non cambia nulla.
- **Il servizio partiva prima che la rete fosse pronta.** Con un indirizzo di
  ascolto specifico (non `0.0.0.0`) legarsi fallisce finche' la scheda non ha
  quell'indirizzo: all'avvio il servizio partiva, falliva e si fermava. Ora e'
  ad avvio **ritardato**, quindi parte a boot concluso.

## [0.35.2] - 2026-09-08

### Fixed

- **Il servizio Windows si fermava da solo quando la porta era occupata.**
  Con la porta gia' presa — un'istanza avviata dal collegamento, oppure la
  vecchia che stava ancora chiudendo durante un aggiornamento — `main()`
  apriva l'interfaccia di quella in esecuzione e usciva con codice 0. Sotto il
  servizio quello e' un'uscita PULITA: WinSW la legge come "ha finito", mette
  il servizio in stato Arrestato, non riprova e non spiega niente. Ora, quando
  gira come servizio, la porta occupata e' un errore (uscita != 0): interviene
  `onfailure` e il servizio riprova dopo dieci secondi, quando la porta si e'
  liberata. Fuori dal servizio la scorciatoia resta invariata: un secondo
  doppio clic apre l'interfaccia invece di morire sulla porta occupata.

## [0.35.1] - 2026-09-08

### Fixed

- **"global" nel riepilogo per VRF era una parola inglese scritta nel
  backend.** Indica le rotte che non stanno in nessuna VRF — la tabella di
  routing principale dell'apparato — ma non lo diceva a nessuno, e restava in
  inglese anche col pannello in italiano perche' non passava da `tr()`.
  `check_i18n_coverage` non poteva vederla: nasceva dal server. Ora il backend
  emette una chiave VUOTA (un dato), e l'etichetta la mette la UI tradotta:
  "Tabella globale" / "Global table".

## [0.35.0] - 2026-09-08

### Fixed

- **Tabelle di Routing mostrava meno rotte di Analisi Configurazione, sullo
  stesso apparato.** Due difetti che si sommavano:
  1. le statiche in VRF venivano **scartate** (`if r.get("vrf"): continue`)
     perche' non c'era una colonna in cui dire di quale VRF fossero.
     L'analizzatore le leggeva bene, questa vista le buttava. Su un apparato
     con le VRF erano la maggior parte delle statiche;
  2. il backup veniva letto **solo** se l'apparato non rispondeva niente.
     `show ip route` senza `vrf ...` stampa la sola tabella globale: due righe
     vive bastavano a non guardare piu' il backup, dove stavano tutte le
     altre.
  Ora le rotte in VRF hanno la loro colonna, e le due sorgenti si sommano
  invece di escludersi: le righe vive restano quelle buone, dal backup si
  aggiunge solo cio' che l'apparato non ha detto (dedup su VRF + rete +
  next-hop).

### Changed

- **Il grafico delle rotte e' stato rifatto.** "Rotte per apparato e tipo"
  impilava le rotte per apparato: con un apparato solo era una barra unica che
  non diceva niente, e con venti diventavano colonne troppo strette. Al suo
  posto "Composizione delle rotte": due elenchi di barre orizzontali, per tipo
  e per VRF, ordinati per conteggio. Si leggono a qualsiasi larghezza, non
  hanno bisogno di legenda e rispondono alle due domande vere. Novanta righe
  di canvas disegnato a mano in meno.

## [0.34.1] - 2026-09-08

### Fixed

- **Il servizio Windows non si registrava: "exit code -1".** Non erano i
  privilegi, come suggeriva il messaggio. `installer/SentinelNet-service.xml`
  non era XML valido: i commenti usavano ` -- ` come trattino lungo, e in XML
  due trattini dentro un commento sono vietati. WinSW moriva caricando la
  configurazione, prima ancora di parlare col gestore servizi. Nessun test
  guardava quel file perche' non e' codice; ora
  `tests/test_shared_paths_are_pinned.py` lo valida sia come modello sia
  nella forma sostituita dall'installer, e verifica che porti
  `SENTINELNET_WINDOWS_SERVICE`, `SENTINELNET_NO_BROWSER` e la working
  directory sui dati.
- Il messaggio d'errore non indovina piu' la causa: diceva "esegui da prompt
  elevato" mandando a cercare dalla parte sbagliata, e ora mostra il comando
  che stampa l'errore vero.

## [0.34.0] - 2026-09-08

### Added

- **"Aggiorna e riavvia" funziona anche sull'installazione da installer.**
  Sapeva fare solo `git pull` e su un exe rispondeva che non c'era un
  repository. Ora chiede a GitHub qual e' l'ultima release, scarica
  l'installer, **ne verifica lo SHA-256 dichiarato dall'API prima di
  eseguirlo** e lo lancia in silenzio: il resto lo faceva gia' l'installer —
  ferma il servizio, sostituisce il programma, non tocca i dati, riparte.
  Il repository e' una costante, mai un parametro di richiesta; solo HTTPS e
  solo GitHub; un file la cui impronta non corrisponde viene cancellato e non
  viene eseguito.
  Nuova rotta `GET /api/settings/update/check`: dice se c'e' una versione piu'
  recente **senza** scaricare o installare niente.
- Il pannello dice ora in anticipo cosa questi due pulsanti possono fare.
  `GET /api/fleet/versions` porta `supervisor`, `can_restart` e `can_update`,
  e la UI disabilita cio' che non funzionerebbe spiegando il perche', invece
  di lasciar premere e rispondere 409 dopo il clic. Con l'installer mostra
  anche quale versione e' disponibile.

### Fixed

- **Un aggiornamento silenzioso poteva sovrascrivere l'eseguibile mentre il
  servizio ripartiva.** L'installer faceva solo `taskkill`, e WinSW rimetteva
  in piedi il processo (`onfailure restart`) proprio durante la sostituzione.
  Ora ferma prima il servizio e lo riavvia alla fine; su un aggiornamento non
  prova piu' a registrarlo una seconda volta, e lo riavvia anche quando il
  task non e' selezionato — in modalita' silenziosa i task tornano ai valori
  predefiniti, e un aggiornamento avrebbe lasciato il servizio giu'.

## [0.33.1] - 2026-09-08

### Fixed

- **Una registrazione del servizio Windows fallita passava in silenzio.** Le
  righe `[Run]` di Inno ignorano il codice di uscita: se `WinSW install` non
  riusciva — mancavano i privilegi, il .NET Framework, qualunque cosa — Setup
  finiva dicendo che era andato tutto bene, e il servizio semplicemente non
  c'era. Ora la registrazione la fa `InstallService()` in `[Code]`, che il
  codice lo guarda e in caso di errore lo dice a schermo, con il comando da
  rilanciare da prompt elevato e il percorso del log.
- Due test in `test_password_reset.py` leggevano `app_base_url` dalle
  impostazioni invece di neutralizzarlo: `resolve_base_url` lo consulta prima
  dell'indirizzo di ascolto, e un altro modulo poteva lasciarlo nella propria
  `SENTINELNET_DATA_DIR` temporanea. Fallivano un giro ogni tanto, mai in
  isolamento.

## [0.33.0] - 2026-09-08

### Removed

- **`GET /api/models`, `POST /api/models`, `POST /api/models/delete`**, e con
  loro `ModelSchema`. Deprecate nella 0.31.0 con rimozione annunciata, nessun
  chiamante in-tree: il catalogo modelli si aggiorna passando `vendor` e
  `model` a `POST /api/device-categories/assign`, che chiama `add_model()` da
  se', ed e' la via che usa la UI. `inventory_manager.add_model` e
  `delete_model` restano, hanno altri chiamanti. Un client esterno che le
  chiamasse ancora riceve 404.

### Fixed

- **Cambiato l'indirizzo di ascolto, il browser si apriva comunque su
  localhost.** Legata a un indirizzo solo, l'applicazione ascolta su QUELLO:
  127.0.0.1 non risponde affatto, e la pagina che si apriva non poteva
  connettersi. L'URL segue ora l'indirizzo scelto, con la stessa sostituzione
  che gia' faceva `_port_in_use` (0.0.0.0 non e' un indirizzo a cui
  connettersi, quindi diventa 127.0.0.1). Nello stesso punto: `open_browser`
  usava la costante `PORT` invece della porta effettiva, quindi cambiata la
  porta dalle impostazioni apriva quella vecchia.

## [0.32.0] - 2026-09-08

### Added

- **Servizio Windows opzionale nell'installer.** Casella "Esegui SentinelNet
  come servizio Windows", non spuntata: l'app parte all'avvio e — soprattutto
  — il pulsante "Riavvia l'applicazione" del pannello smette di rispondere
  409, perche' `supervisor()` trova finalmente qualcosa che rimetterebbe in
  piedi il processo. Il wrapper e' WinSW (MIT), scaricato con SHA-256
  verificato da `scripts/build_installer.ps1` e non versionato: un exe
  PyInstaller non e' un servizio, non risponde all'SCM e Windows lo
  ucciderebbe. Il servizio gira con la working directory sulla cartella DATI e
  con `SENTINELNET_NO_BROWSER=true`, perche' in sessione 0 aprire un browser
  lascia un processo invisibile che nessuno puo' chiudere. La disinstallazione
  ferma e deregistra il servizio prima di togliere i file.

### Changed

- **Generare il certificato self-signed lo attiva anche.** I file venivano
  scritti e lasciati scollegati: il pannello restava in HTTP finche' qualcuno
  non impostava a mano `SENTINELNET_SSL_CERTFILE` e `SENTINELNET_SSL_KEYFILE`,
  e niente lo diceva a schermo. Ora `POST /api/settings/tls/self-signed`
  registra i due percorsi (relativi, quindi risolti dentro
  `SENTINELNET_DATA_DIR` uguale da sorgente, exe e Docker) nelle impostazioni
  app: basta riavviare. Le variabili d'ambiente, se presenti, restano piu'
  forti e le impostazioni non vengono toccate — un deployment Docker o systemd
  non si vede cambiare il certificato sotto i piedi. La risposta porta
  `applied` per dire quale dei due casi e' successo.

## [0.31.1] - 2026-09-08

### Fixed

- **L'app installata non partiva: `PermissionError: [WinError 5]` su
  `templates`.** `app_server.main()` faceva `os.makedirs("templates")` con un
  percorso relativo, quindi risolto sulla CWD: avviata dal collegamento, la
  CWD e' `C:\Program Files\SentinelNet`, dove un utente normale non scrive.
  La cartella non serviva a nulla — le risorse impacchettate si risolvono via
  `sys._MEIPASS` (`get_resource_path`) — ed e' stata tolta. I collegamenti
  hanno ora `WorkingDir` sulla cartella dati, cosi' un eventuale percorso
  relativo atterra dove si puo' scrivere invece di far morire l'avvio.
  `tests/test_shared_paths_are_pinned.py` rifiuta ogni creazione di cartella
  da un letterale relativo.
- **Nessuna icona sul desktop.** L'installer creava solo le voci nel menu
  Start. Ora c'e' la casella "Crea un'icona sul desktop", spuntata per
  impostazione predefinita come da convenzione Windows.

## [0.31.0] - 2026-09-07

### Added

- **Installer Windows: aggiornare non mette piu' a rischio i dati.**
  `pwsh scripts/build_installer.ps1` produce
  `dist\SentinelNet-Setup-<versione>.exe`. Finora l'unico artefatto era l'exe
  nudo, e `DATA_DIR` ripiega su `<cwd>/data`: chi lo lanciava da una cartella
  ci teneva accanto `secret.key`, i database e i backup di configurazione, e
  aggiornare sostituendo la cartella cancellava tutto. Senza `secret.key` ogni
  password di apparato salvata resta cifrata e illeggibile per sempre.
  Adesso il programma sta in `C:\Program Files\SentinelNet` e i dati in
  `C:\ProgramData\SentinelNet`: l'aggiornamento sostituisce il primo e non
  tocca il secondo, la disinstallazione conserva i dati e lo dice. Al primo
  avvio l'installer offre di importare la cartella `data` di una copia
  precedente, leggendola senza spostarla. Verificato installando, popolando i
  dati, aggiornando e disinstallando: exe sostituito, dati intatti in
  entrambi i passaggi.

### Fixed

- **`expandIface()` era dichiarata due volte in `core.js` e vinceva quella
  vecchia.** In uno script classico l'ultima dichiarazione sovrascrive le
  precedenti, quindi la versione ampliata — quella allineata a
  `expand_iface()` di `mac_collector.py` — non e' mai entrata in funzione:
  `TenGigE1/0/1`, `gi1/0/1` e `10Ge1/1` restavano non espansi nel browser
  mentre i test lato Python passavano. `scripts/check_frontend.py` ora rifiuta
  una funzione dichiarata due volte nello scope globale condiviso.
- **Tre store JSON perdevano la scrittura su Windows.** `ap_store`,
  `cloud_backup/state` e `secure_key_store` facevano `os.replace` senza il
  ripiego su `PermissionError` che i moduli fratelli documentano: con un
  handle aperto sul file di destinazione (antivirus, lettore concorrente) la
  scrittura andava persa. Le sei implementazioni di temp-then-rename sono ora
  una sola, `core.data_config.atomic_write`.
- **`pyserial` non era dichiarato** in `pyproject.toml` pur essendo importato
  da `services/switch_provisioner.py`: dopo un `uv sync` il push seriale
  moriva all'import, mentre l'immagine Docker funzionava.
  `tests/test_dependency_manifests.py` verifica che i due manifest dichiarino
  gli stessi pacchetti.
- **`pyinstaller` non era dichiarato** fra le dipendenze di sviluppo, benche'
  `scripts/build.ps1`, `CONTRIBUTING.md` e il template di PR invochino tutti
  `uv run pyinstaller`: dopo un `uv sync` quel comando non esisteva.

### Changed

- La redazione dei segreti di SMTP e SSO sta nei rispettivi moduli
  (`redacted()`), non piu' in due elenchi di campi scritti a mano dentro
  `routers/settings.py`: un campo nuovo e' escluso per default invece di
  dipendere dal ricordarsi di aggiornare il router.
- `normalize_mac()` di `redundancy/models.py` si chiama ora `mac_hexdigits()`:
  ritorna i 12 esadecimali senza separatori, mentre le omonime in
  `mac_history`, `wlc_service` ed `endpoints` ritornano la forma con i due
  punti. Stesso nome e due formati era un confronto che falliva in silenzio.
- I tre poller di osservabilita' condividono un solo `run_poll_loop()`.
- `fw_analyzers/fortios.py` e `panos.py` condividono l'envelope della tabella
  (`_envelope.py`) invece di averne due copie identiche al carattere.
- `.clinerules` rimanda ad `AGENTS.md` invece di ripeterlo: la copia era
  andata alla deriva e indicava ancora `python -m unittest discover`.

### Deprecated

- **`GET /api/models`, `POST /api/models`, `POST /api/models/delete` sono
  deprecate; rimozione prevista nella 0.32.0.** Nessun chiamante in-tree le
  usa piu': il catalogo modelli si aggiorna passando `vendor` e `model` a
  `POST /api/device-categories/assign`, che chiama `add_model()` da se', ed e'
  la via che usa la UI. Le rotte restano in piedi e col contratto identico per
  i client esterni che le chiamassero ancora.

## [0.30.1] - 2026-09-05

### Changed

- **I due elenchi di apparati non sono piu' una `<select multiple>`.** Quella
  nativa non prende il tema (righe chiare dentro una console scura), tiene una
  barra di scorrimento dentro la barra dei filtri, non dice quanti apparati
  sono scelti e chiede Ctrl/Cmd per fare la cosa piu' comune della vista — con
  l'istruzione stampata sotto, fuori allineamento da tutto il resto. Al suo
  posto un selettore a caselle dentro un `<details>`, cioe' lo stesso dropdown
  del resto della console: il riepilogo dice "3 di 12 selezionati", l'elenco si
  filtra scrivendo, e "Tutti"/"Nessuno" agiscono su cio' che il filtro sta
  mostrando. Vale per le Tabelle di Routing e per Traffico → Per policy, e le
  funzioni stanno una volta sola in `core.js`.

- **La catena dei salti passa da SVG a HTML.** Il disegno veniva scalato per
  stare in larghezza, quindi con un hostname lungo il nome finiva sopra il
  proprio indirizzo e su un pannello stretto il testo scendeva sotto i dieci
  pixel. Ora ogni riquadro si dimensiona sul suo contenuto — ruolo, nome e IP
  su tre righe — la catena scorre se serve, e sotto i 900px si dispone in
  colonna, che e' come la si guarda da un tablet in piedi davanti al rack. Il
  riquadro d'esito resta l'unico colorato: e' l'unico posto dove il colore
  significa stato.
- **Il motivo della scelta ha una riga sua** invece di stare schiacciato a
  destra dell'intestazione; il richiamo al backup e' un contrassegno accanto al
  nome, e le colonne numeriche della tabella candidate non galleggiano piu' in
  mezzo alla riga. Via anche le frecce di ordinamento: li' l'ordine *e'*
  l'informazione — prefisso, distanza, metrica — e riordinare la tabella la
  renderebbe illeggibile.

### Fixed

- **Il ripiego sul backup poteva leggere il backup di un altro cliente.**
  `analyze_device()` cercava il file per solo suffisso IP in tutto
  `backup-config/`, e due clienti possono avere lo stesso indirizzo — e' la
  premessa su cui e' scritto `assert_device_allowed`, ed e' il motivo per cui i
  backup stanno in cartelle separate per tenant. Un apparato irraggiungibile del
  cliente A restituiva quindi le statiche del cliente B, se la sua copia era
  piu' recente. Ora la ricerca accetta il tenant e cammina solo nel suo albero,
  come fa gia' `remove_stale_backups`; lo passano il ripiego delle rotte e
  `/api/config-analyzer/{ip}`, che il gruppo lo hanno gia' in mano.
- **Sedici salti non sono un anello.** Esaurire il limite senza mai rivedere un
  apparato veniva riportato come "anello", mandando a cercare un giro che non
  c'era: ora e' un esito suo, "limite salti".
- **Indirizzi IPv6 rifiutati davvero.** `/api/routes/trace` diceva di volere
  IPv4 ma accettava un v6, che poi attraversava una pipeline IPv4 e usciva come
  un incomprensibile "nessuna rotta".
- **Stesso IP in due tenant: la traccia si ferma.** Le tabelle si indicizzano
  per indirizzo, quindi una selezione ambigua non avrebbe dato un percorso
  sbagliato a meta' ma uno che mescola due reti senza dirlo. Ora e' un 409 che
  nomina i tenant.
- **Interfacce FortiOS lette anche come `ipv4_address`**, il nome che alcune
  build usano — `fortigate_service` lo faceva gia'. Senza, l'apparato tornava
  zero indirizzi in silenzio e ogni suo next-hop diventava "fuori inventario".
- **Distanza e metrica accettate anche come stringhe numeriche**: scartare
  `"110"` come se fosse assente faceva sembrare identiche due rotte diverse, e
  nasceva una biforcazione ECMP inventata.
- **L'ultimo tratto della striscia si accende.** L'animazione cercava il
  riquadro successivo per indice, e il riquadro d'esito non ne aveva uno: su un
  percorso di un salto solo — l'unico tratto esistente — la linea e la sua
  etichetta non comparivano mai.
- **Contrasto in tema chiaro.** Il pannello usava i colori delle lampade come
  inchiostro (`--success` come testo su fondo bianco sta sotto 4.5:1) e la
  sigla del tipo di rotta prendeva `var(--bg)`, cioe' testo quasi bianco su
  ambra. Ora usa gli inchiostri dedicati (`--lamp-*-ink`).

## [0.30.0] - 2026-09-05

### Added

- **Analisi di percorso: dove finisce un indirizzo, e perché quella rotta.**
  Le tabelle raccolte rispondono anche alla domanda successiva —
  `GET /api/routes/trace?device=<selezione>&src=<apparato>&dst=<indirizzo>`
  ricostruisce i salti fra gli apparati **scelti** e, per ognuno, le rotte
  candidate, quella che vince e il criterio che ha deciso (prefisso, distanza
  amministrativa, metrica). Gli esiti restano distinti perché sono domande
  diverse: consegna, fuori inventario, nessuna rotta, anello, biforcazione
  ECMP, e "non interrogato" quando il percorso esce dalla selezione.

  Per concatenare due salti serviva un dato che le rotte da sole non danno:
  **l'indirizzo delle interfacce**, senza cui non si sa quale apparato possieda
  un certo next-hop. Viene preso dove già esiste — `monitor/system/interface`
  per i FortiGate, le rotte *local* (`L 10.0.0.1/32`) del `show ip route` per
  gli switch — quindi nessun collector nuovo. Un next-hop viene attribuito solo
  a chi ha quell'indirizzo esatto: per vicinanza di sottorete sarebbe topologia
  inventata.

- **Il pannello nel tab Rotte.** Sopra il grafico: si sceglie l'apparato di
  partenza fra quelli selezionati, si scrive un indirizzo e la striscia disegna
  i salti, uno alla volta, mentre sotto compaiono le decisioni — le rotte
  candidate di ogni apparato, quella che vince e il criterio che ha deciso, con
  i criteri successivi barrati perche' non vengono nemmeno guardati. Un salto
  letto dal backup resta marcato dentro la catena. L'animazione e' la
  spiegazione, non un effetto: `prefers-reduced-motion` mostra tutto subito, e
  "Riproduci" la ripete quando serve.

  Il pulsante della prova sul campo compare solo per operatori e admin: a un
  viewer un'azione che manda pacchetti non viene nemmeno offerta.

- **Prova sul campo, opzionale.** `POST /api/routes/trace/probe` lancia un
  traceroute vero **dall'apparato** e confronta i salti visti con quelli
  attesi. È l'unica parte della vista che manda pacchetti: endpoint separato,
  riservato agli operatori, mai innescato dall'apertura di un pannello, con la
  destinazione validata come indirizzo prima di finire in un comando su un
  apparato di rete. Un next-hop atteso che non compare non è di per sé un
  guasto — un apparato può non rispondere a ICMP — ed è presentato come punto
  da guardare, non come verdetto.


- **Routing tables fall back to the backup when a device does not answer.** An
  unreachable device used to leave a line in the errors box and nothing else,
  which is usually the moment its routes are wanted. The freshest configuration
  backup already on disk is read instead — through the same analyzer the Config
  Analysis tab uses, not a second parser beside it.

  What comes out is the **configured static routes**, and the view says so
  rather than passing them off as a routing table: nothing learned (OSPF, BGP,
  RIP), nothing connected, and no way to tell whether a static was actually
  active — its next-hop may have been unreachable for a month. Each such device
  is badged "dal backup" in the table and named in the errors box with the
  backup's date, next to the reason the device was not reached, which is not
  dropped. Routes belonging to a VRF are left out: there is no column in which
  to say which VRF they are from, so beside the others they would read as
  global-table routes.

### Changed

- **Routing tables and "By policy" ask before they query.** Both views used to
  fan out over every device in scope the moment they were opened, and then
  built their device dropdown out of whatever answered. Two consequences: a
  tab opened by accident meant one REST/SSH session per managed device, and a
  device that had never been queried could not be picked — which is why the
  switches were missing from the routing filter even after they learned to
  answer `show ip route`.

  The selectable devices now come from the inventory (`GET /api/routes/devices`,
  `GET /api/firewall-traffic/devices` — inventory reads, no session opened),
  the picker is a multi-select, and the query runs only on Aggiorna / Interroga.
  With nothing selected the API queries nothing and the table says what to do
  instead of showing an empty result that reads like "no routes".

### Added

- **A "By policy" view completes the Traffico tab.** Byte, sessioni e hit per
  policy firewall, aggregate across the firewalls in scope, sorted heaviest
  first — the order in which a traffic table is actually read. Filters by
  firewall, action and a free search over policy name, address objects,
  resolved networks and service; totals beside the filters are computed after
  them, so the summary matches the rows below it.

  These numbers do **not** come from `flow_aggregates` like the rest of the
  tab: they are counters the FortiGate keeps for itself, cumulative since the
  last reset. The tab's time window does not filter them, and the pane says so
  in a banner — 850 MB read under an "Ultime 6 ore" selector otherwise reads as
  850 MB in six hours, wrong by an order of magnitude. "Never hit" is shown as
  its own badge rather than a zero, because a policy with no counter is not a
  dead rule; and a firewall that returns its configuration without its
  counters is reported as a partial answer instead of a table of zeros.


- **Switches reach the Routing Tables tab: `show ip route` is parsed.** The tab
  shipped with FortiGates only, because they are the one vendor that publishes
  a routing table over REST. A switch publishes its RIB too, just as text, and
  the letters in the first column are the classification the device already
  makes of its own table — reading them is translating, not guessing.

  Connected (C) and local (L) stay apart, so a switch does not appear to have
  every SVI twice. A qualifier does not change the family: `O IA` is OSPF like
  `O`. A route with two next-hops becomes two rows, because keeping one hides
  half the path from the person looking for where traffic goes. An age
  (`1d02h`) is not mistaken for an interface. Cisco only: the parser is written
  on the IOS layout, and Aruba answers the same command differently — adding it
  means writing its parser, not widening a list.

  A device in an agent site is not dialled at all — the central has no route to
  it and trying only adds a timeout per refresh — and a switch that answers
  with no routes says so, so the absence does not read as a broken parser.

### Fixed

- **Client diagnosis: the `sessions` section failed on both paths at once.**
  REST asked `monitor/firewall/session`, which answers 404 on FortiOS 7.6.7 —
  the body says `path=firewall name=session action=""`, i.e. the path exists
  but no GET action matches it. The session list lives at
  `monitor/firewall/session/select`, which takes exactly the
  srcaddr/dstaddr/dstport/count this code already sent; the old path stays as a
  second attempt for the versions that served it.

  The SSH fallback then failed too, for an unrelated reason: `ssh_command`
  handed netmiko three `diagnose sys session ...` commands joined by newlines.
  `send_command` waits for the prompt that follows *the* command it is given,
  so it waited for one containing all three lines, never saw it, and reported
  "Pattern not detected" with the whole block quoted back as the pattern. It
  sends one line at a time now, which fixes the same latent break in
  `delete_sessions` and in the config pull.

- **"By IP" said "no traffic" without saying why.** The banner that explains it
  (observability off, no listener, no exporter) lives in the Panoramica pane,
  so it is invisible from that pill. The empty state now carries the diagnosis
  itself, including the distinction people actually trip on: the FortiGate
  traffic logs arrive over REST and do not feed this view, which is fed by
  NetFlow/IPFIX/sFlow reaching the collector.


- **BGP routes were drawn in the fallback grey.** The route-type palette asked
  for `--accent`, which this theme does not define (the tokens are
  `--primary` / `--success` / `--warning` / `--danger` / `--info`): the bar fell
  back to grey and the badge got an invalid `var()`. BGP is `--info` now.


- **A Routing Tables tab: every device's RIB in one view.** The FortiGate tab
  has shown one firewall's routes since it shipped; the question engineers
  actually ask is the other one — "who has a route to this network, and do the
  two devices agree" — and answering it meant opening that tab once per device
  and comparing by eye. Rows are grouped by device and route type, filterable
  by device, type and a free search over network, next-hop and interface, with
  a stacked bar chart above.

  Nothing new is collected: `/api/routes` calls the same
  `fortigate_service.get_routes` across the devices in the caller's scope. Two
  consequences are stated in the UI rather than papered over. Devices that
  only answer over SSH return CLI text, and they are listed as such instead of
  being parsed — a routing-table parser is a collector, and this is not one.
  And the bars count **routes**, not packets: no device exposes per-route
  counters, so a traffic bar there would be an invented number, and the note
  under the chart says so. A device that does not answer appears as a warning
  beside the others, because a missing table otherwise reads as "it has no
  routes".


- **Policy Lookup answers the question it was asked.** "Which policy would
  match this flow" came back as a flat key/value table, with the verdict and
  the policy number two rows among many. It now opens with a banner —
  ALLOWED, DENIED, POLICY MATCHED or NO MATCH — the flow it refers to
  (source, destination, port, protocol, ingress interface, and whether that
  interface was derived from the route), and the firewall's full answer
  underneath in a `<details>`, unchanged. FortiOS returns `policy_id` and
  `success` but not the action: that is read from the policy list the Policy
  pill already downloads, and when it has not been opened the view says where
  to find the action instead of guessing a colour.


- **`tests/test_python_floor.py` parses every tracked module at the declared
  floor.** Development runs on 3.14 and the Docker image builds on 3.11, and
  nothing enforced the gap: syntax the floor rejects passed every local check
  and only failed at `docker build`, or on an agent's first start. The floor
  is read from `pyproject.toml`, so raising it moves the guard with it.

- **`tests/routes.py` walks the route tree instead of iterating `app.routes`
  flat.** The eight suites that assert which routes exist, and with which
  dependencies, would have gone *silently green* on fastapi 0.141+, which
  mounts included routers one level down instead of copying them up. They now
  hold on both sides of the `fastapi<0.141` pin, so lifting it is one line.

- `httpx2` declared next to `httpx` in the dev group: starlette 1.x asks for
  it and warns on every test run when it finds only `httpx`.

### Changed

- **Restart, self-update and certificate generation left the settings
  router.** `routers/settings.py` ran `git pull`, `pip install`, the
  systemd/Windows restart and an 80-line X.509 build between an auth
  dependency and a response dict. That work now lives in
  `services/self_update.py` and `services/cert_manager.py`, and the router is
  490 lines instead of 692. Same routes, same status codes, same audit lines.

- **The inventory is parsed once per version of the file, not once per
  call.** `get_all_devices()` has 64 callers, several inside loops and one on
  every device-scoped route, and each of them re-read and re-parsed
  `network_hosts.csv`. Rows are now kept against the file's `(mtime, size)` —
  so a write from anywhere, the site agent or a spreadsheet, invalidates them
  without anyone remembering to — and handed out as fresh dicts, because
  callers modify what they get. A file written in the last 1.1 s is always
  re-read: ext3 and FAT stamp mtime to the whole second, and two same-size
  writes inside one tick would otherwise pin the cache forever. Measured
  1.4x faster at 200 devices, 4.6x at 1000.

### Fixed

- **A row in the Triage Flow Log did nothing when clicked.** The row carried
  `cursor:pointer` and the detail drawer never opened: the selected id came
  from `row.dataset.id`, which the DOM always returns as a string, and was
  compared with `===` against `e.id`, an INTEGER from `syslog_events`. The
  comparison is on strings now.


- **The 5k pps loop-latency test failed roughly one full run in three.** It
  asserted an absolute p99 under 50 ms, but that number measures the machine's
  scheduling floor, and under `pytest -n 4` the other three workers push it
  past the threshold with the ingest stopped — a red that said nothing about
  the code. It now measures a zero-traffic baseline on the same loop and
  asserts the delta, which is the property it was always about.

- **`test_access_position` left `mac_history.DB_PATH` pointing outside the
  suite directory.** It reassigned the module global in `setUp` and never put
  it back, so `test_shared_paths_are_pinned` failed whenever xdist handed it
  that worker second — about one full run in three, never in isolation. It now
  restores it in `tearDown`, the way `test_arp_collector` already did.

- **`test_gli_ip_arrivano_dall_arp_dello_stesso_tenant` used two clocks for
  one scan.** Two ARP rows inserted either side of a second boundary get
  different `last_seen`, and "most recent per source wins" then discards a
  legitimate binding. Both rows now share one timestamp, like the two
  neighbouring tests that had already been fixed this way.

- **The lazy-tab frontend contract test took 80 seconds.** It compiled a
  lookbehind regex per candidate name and rescanned all 30k lines of JS with
  it, 14,368 times over. One pass per file instead: 0.5 s, same assertions.
  Full suite under `-n 4`: 152 s before, 55-107 s after over four
  consecutive runs, all green.

- **The release script printed commands that PowerShell could not run.** It
  used a bash line-continuation backslash, which PowerShell passes through as
  an extra argument: `gh` read it as an asset file to upload, and publishing
  0.28.0 failed halfway (twice) before `gh` rolled the releases back. The
  commands are now one per line, and a test reads the printed block back and
  fails if a line ever ends in a backslash again.

## [0.28.0] - 2026-09-02

### Added

- **The central can update itself.** The agent has been able to since 0.27.1;
  the central still needed the manual SSH sequence — `git pull`,
  `pip install`, `systemctl restart` — which is the shell the Settings tab
  exists to avoid. An *Aggiorna e riavvia* button now runs those three in
  order, and stops at the first one that fails. A failed dependency install
  cancels the restart, so the previous version keeps serving; a pull that
  changed nothing neither installs nor restarts. It refuses on an installation
  with no git repository (an exe), and when nothing supervises the process —
  downloading code that cannot be applied only produces a tree ahead of the
  process running it. Every argv is fixed: there is no parameter for the
  remote, the branch or the repository.

## [0.27.1] - 2026-09-02

### Fixed

- **An agent update left the old code running.** `git pull` writes the new
  files but the process keeps the old modules in memory, so the fleet panel
  went on reporting the previous version until someone ran
  `systemctl restart sentinelnet-agent` by hand on the site host — the very
  shell the button exists to avoid. A self-update that actually changed
  something now installs `requirements.txt` and then restarts the agent itself,
  deferred so the job result reaches the central first. The order matters: an
  update that adds a dependency, restarted without installing it, would
  crash-loop under systemd and leave the site with no agent at all — so a
  failed install cancels the restart and leaves the working old code running.
  A pull that changed nothing, or failed, neither installs nor restarts.

- **The dashboard served stale JavaScript for five minutes after an update.**
  App assets carried `Cache-Control: public, max-age=300`, so the browser used
  its cached copy without even asking, and the only cure was the user knowing
  to press Ctrl+F5. They are now sent with `no-cache`: the browser revalidates
  every load and gets an empty 304 while the file is unchanged. The dashboard
  page itself gets the same treatment, since revalidating the scripts while
  serving a cached page that lists them fixes nothing. Vendor code and fonts
  keep their one-year immutable cache.

## [0.27.0] - 2026-09-02

### Added

- **You could not tell what any part of the fleet was running without SSH.**
  The agent's heartbeat reported a hardcoded `2.6.0` — a string matching
  nothing in the tree — which the central then discarded, so "did my update
  reach that site?" had no answer from the dashboard. The agent now sends its
  real version plus the commit, branch and whether the checkout is dirty, and
  a **Versioni della flotta** panel in Settings lists the central and every
  agent site side by side, marking any agent whose version differs or whose
  checkout is modified.

- **Reading an agent's log meant opening a shell on the site.** A *Leggi log
  agente* button in the agent panel enqueues an RPC that returns the last 200
  journal lines, capped because that string is rendered verbatim in the job
  history where a whole journal is unusable.

- **Settings that need a restart could be changed but not applied.** A restart
  button in Settings starts a separate oneshot systemd unit
  (`sentinelnet-restart.service`, shipped in `docs/deploy/`) which restarts the
  service — the application never exits on its own, so a failed restart leaves
  the old process serving the panel. The endpoint runs one fixed argv with
  nothing from the request body in it, and refuses with 409 when no supervisor
  would bring the process back. On Windows it drives the service instead, when
  the installer declares `SENTINELNET_WINDOWS_SERVICE=1`.

- **A self-signed certificate for this host**, generated from Settings with the
  address in the `subjectAltName` — without which modern clients reject the
  certificate whatever its CN. Built with `cryptography` rather than the
  `openssl` binary, so it behaves the same on Linux, Windows and macOS, and the
  private key is written with restricted permissions on all three. It refuses
  to overwrite an existing certificate, because doing so would drop every agent
  that verifies it, with no undo.

### Changed

- **`Dev` and `master` now carry the same tree.** The publication strip that
  hid `tests/`, `AGENTS.md` and the design documents from the public branch is
  gone, along with `scripts/dev/port_to_master.py`: publishing is
  `git push origin Dev:master`. The strip also meant the test gate could not
  run on the public branch. Since every tracked file is now published, the
  privacy boundary is `git add`, and it has a guard:
  `scripts/check_no_private_data.py` scans the tracked tree for public IP
  addresses, tracked state files and pasted secrets, and runs inside the suite.

- **The site agent is documented as Linux-only**, and a Windows agent is
  explicitly not planned: its remote management is built on systemd and
  `journalctl`. The NSSM instructions that produced an unmanageable Windows
  agent have been removed. Central itself runs on Linux, Windows or Docker.

## [0.26.0] - 2026-09-01

### Added

- **The central can own an agent site's inventory.** A per-site switch,
  *Inventario dal centrale*, makes the central the source of truth for that
  site's device list and hands it to the agent on the heartbeat it already
  makes — so a device added on the central shows up at the site instead of
  having to be typed into a CSV there. Off by default, because switching it on
  means the device credentials live on the central as well as at the site.
  Secrets are withheld unless the agent's connection is TLS: over plain HTTP
  the device identity still travels and the passwords do not. The push adds and
  updates but never deletes, so the agent keeps devices the central has never
  seen.

- **MAC/ARP collection has its own interval.** It is the only phase of the
  agent cycle that opens an SSH session to every device, and it used to run
  once per poll: at a 10 second polling interval that was six sessions a
  minute per switch, for tables that do not change in ten seconds. The new
  `l2_interval` defaults to 300s and is settable from the agent panel; 0 keeps
  the old every-cycle behaviour.

### Added

- **An agent site's devices used to go quiet between deploy and the next
  manual check-in**: the agent mirrored inventory and MAC/ARP tables, but
  nothing told central whether a device was actually up, whether its config
  had drifted, or let an operator ask for a fresh diagnosis without waiting
  for the next scheduled pass. The agent now pushes ping-based status every
  cycle, and backs up each device's config and version on its own
  `backup_interval` (3600 seconds by default, configurable per site from the
  dashboard's agent panel, `0` to disable). An operator can also enqueue a
  `triage` job for an agent-site device the same way they already send a CLI
  command, and get an answer on the agent's next poll — all without central
  ever dialling into the site.

### Security

- **The web terminal's one-time token travelled in the WebSocket URL**, so
  every session wrote it verbatim into the uvicorn access log, journald, any
  reverse-proxy log and the browser history. The token is single-use and
  expires in 30 seconds, so what was logged was already spent — but a secret
  in a URL stops being harmless the moment the lifetime or the single-use
  property changes. The client now sends it as the first WebSocket frame,
  which is logged nowhere, and the endpoint drops a connection that does not
  produce one within 10 seconds.

### Fixed

- **Central dialled the devices of an agent site, which is the one thing the
  mode exists to avoid.** The agent mirrors its inventory into central so the
  dashboard can show it, and every central-side prober then treated those rows
  as its own devices: ICMP from the ping check and the ping monitor, a TCP/22
  reachability test, and SSH sessions for triage and bulk commands. The only
  site gate, `has_direct_path()`, exempted `jump` sites alone. On a routed lab
  this shows up as denied ICMP and denied SSH from central in the customer's
  firewall log; on a NAT'd site it is a device reported permanently "offline"
  because the probe cannot arrive at all. An agent site is now excluded from
  every direct probe and reports the same "not measurable" tri-state a jump
  site does, with a second predicate, `is_agent_site()`, for the operations
  that belong to the agent rather than merely to the network path. A site id
  central does not know keeps its direct path, which is what lets the agent
  run the same code over its own inventory.

- **An agent's polling interval reverted to 60s at every restart.** `--interval`
  carried an argparse default of 60 while being applied with `if args.interval`
  — a test of "did the operator pass this flag?" that was true on every start.
  So an interval changed from the dashboard was persisted into `agent.json`
  correctly and then overwritten by a flag nobody had typed. The default now
  comes from the same `setdefault` as every other one.

- **A device was classified from its hostname while its model sat unused three
  lines away.** The map computed the model out of the device's own backup for
  the table column only, so an inventoried switch with no CDP neighbour to
  describe it was typed from whatever token its name happened to contain — a
  2960X access switch could land in the map as an access point. The model is
  now the first signal the classifier reads, matched against Cisco's product
  families: 91xx is an access point, 92xx-96xx a switch, 9800 a controller,
  Catalyst 8000 a router, Firepower 9300 a firewall and Nexus 9800 a switch,
  none of which the shared "Catalyst"/"c9" prefixes could tell apart.

## [0.25.0] - 2026-08-31

### Fixed

- **FortiGate Policy Lookup always failed, on every device, with "Not
  available on this device".** The query was built with the CLI's parameter
  names instead of the API's: the source address went out as `srcip` where
  FortiOS expects `sourceip`, the protocol as a name where it expects the IP
  protocol number, and the mandatory ingress interface was omitted entirely.
  FortiOS answered 4xx and the generic error renderer turned that into a
  sentence about the device's capabilities — so the failure read as "your
  firewall does not support this" no matter how privileged the API user was.
  The query builder is now shared with the agent-relay path, which carried the
  identical defect where nobody could see it, and a lookup without an explicit
  interface derives one from the route to the source instead of failing.

- **No incident was raised for a port that dropped to `lowerLayerDown` or
  `notPresent`.** The rule matched only `down`/`0`/`false`, so a failed lower
  layer or a pulled transceiver produced no symptom, no evidence and no
  incident — the estate stayed quiet about a port that was genuinely gone. The
  link vocabulary now lives in one place, shared by the rule that raises the
  incident and the view that counts the ports, so the two cannot drift.

- **Interfaces & Expected State: ports that were not up were shown, and
  counted, as operational.** Only `down`/`0`/`false` were treated as down and
  everything else fell through to UP, so a port whose transceiver had been
  pulled (`notPresent`) or whose lower layer had failed (`lowerLayerDown`) read
  as operational on the one view whose job is saying what broke. There is now
  an explicit third state — neither up nor broken — with its own card, filter
  and badge, and only `up` counts as up.
- The same tab silently capped its list at 500 interfaces while presenting
  "Total Ports" as the truth. The response says when it is capped and the tab
  shows it. Twenty 48-port switches were already past it.
- The interface state machine existed twice, in Python and in JavaScript, with
  two different vocabularies. It is computed once, server side, and travels
  with each row.
- Declaring expected state for many ports rewrote the whole settings blob once
  per port, so a concurrent operator's save was lost to whoever finished last.
  One read, one write, whatever the batch size.
- The tab told a new user their *filter* was wrong when nothing had been
  collected at all, and the active filter card had no styling, so clicking one
  confirmed nothing.

### Added

- **Firewall policies now show their source and destination as addresses, not
  just as object names.** `LAN_Uffici` or `port2 address` said nothing about
  which network a rule actually catches, and answering that meant opening the
  address book in another tab and expanding groups by hand. Subnets, ranges,
  groups and the implicit `<interface> address` objects — which are not in the
  address book at all, being derived from the interface's live IP — are
  resolved once and shown in two new columns. FQDN and geography objects
  deliberately show nothing: they have no address until resolved, and printing
  a placeholder there would be inventing one.

### Changed

- **Policy & Route Validation no longer lists firewalls.** Its offline trace
  reads a stored backup, so it cannot resolve an interface-derived address
  object or a dynamically learned route and lands on UNKNOWN — while the same
  question is answered authoritatively by the box itself in FortiGate
  Management. Two answers to one question, one of them structurally worse, is
  how an operator ends up trusting the wrong one. The dropdown says how many
  devices it left out and where to trace them, because a device silently
  missing from a list reads as a broken inventory.

### Security

- `users.json` (every password hash) and `sites.json` (every agent site-token
  hash) had no permission tightening at all — not on the temp copy, not on the
  final file — so on a shared data directory they were readable by whoever the
  directory allowed. Both are now restricted, temp copy first.

- A user restricted to some sites could download another customer's device
  backup. `GET /api/download-backup/{name}` checked the caller's scope against
  the FIRST IP in the requested name but resolved the file from the LAST one,
  so `192.0.2.10-198.51.100.7.txt` passed the check on a device the caller owns
  and returned the backup of one they do not. Every IP in the name is now
  checked. The path-traversal guard was already correct and now has a test.
- The audit report PDF is rendered from client-supplied HTML by a real browser
  running on the server, which would fetch any subresource that HTML named —
  an authenticated request forgery reading internal services from the
  appliance's network position, with the answer painted into the returned PDF.
  The browser is now started with name resolution refused outright (literal IP
  addresses included).
- The Content-Security-Policy gains `base-uri 'none'` and `form-action 'self'`.
  Without `base-uri`, an injected `<base href>` repoints every relative script
  URL and walks around `script-src 'self'`.
- The encryption key file is no longer briefly readable by anyone the data
  directory allows: permissions are tightened on the temporary file before it
  is renamed into place, not only afterwards.
- New guard test: every API route that takes a device IP must reach
  `assert_device_allowed`, directly or through a helper. The deliberate
  exceptions are listed one by one with the reason, so adding an unguarded
  route now fails the suite.


### Fixed

- The NetSec Audit and Policy & Routing Validation tabs no longer carry a
  `preview` badge: both evaluate stored configuration offline, both are among
  the best-covered surfaces in the tree, and neither was waiting on anything. A
  preview tag that outlives its reason teaches people to ignore the ones that
  still mean something. Incidents, Sites and Client Diagnosis keep theirs —
  those are waiting on evidence from the field.
- The Client Diagnosis heading rendered its preview badge twice.

### Removed

- **The MCP Client preview tab is gone.** SentinelNet acting as a client
  *towards* external MCP servers never left preview, and it was hidden behind a
  settings toggle rather than shown with a badge — so it got no real use, and
  real use is what would have validated it. Router, frontend module, external
  client, tab, sub-tab, settings toggle and its i18n keys are deleted outright,
  not left as a flag. The MCP **server** — SentinelNet exposed to Claude
  Desktop and other LLM clients — is untouched.

### Changed

- **Interfaces & Expected State reads as a monitoring console.** Filters for
  tenant and device, the seven state cards became one continuous bank of real
  buttons that reach the keyboard and say which one is engaged, and the second
  row of chips that duplicated them is gone. The table is dense and aligned:
  addresses and counts in the data face, a header that stays put while the list
  scrolls, and the per-row date and note editors appear on the row being
  declared instead of on all of them. The view says how old its data is, and how
  many ports the current filters are showing.

- The Interfaces tab's six port-state cards, the verdict cards on Home and two
  modals now draw from the design system instead of inline styles: type-ramp
  sizes, lamp-wash tints, and the 1px state accent the system specifies rather
  than a 4px slab. The clickable KPI in MAC Tracker has a cue that reads as one.
- `DESIGN.md` documents the 8px plate radius the app actually ships and no
  longer claims modal titles use the 21px Plate Title step; both had drifted
  from the code.
- `docs/hardening.md` states the accepted risk behind FortiGate REST TLS
  verification defaulting to off, and what to do about it.

- The web interface now follows the browser's language on a first visit
  instead of always starting in Italian. An explicit choice from the language
  selector is still remembered and still wins.
- Startup messages no longer come out garbled on a Windows console using a
  legacy code page: `stdout`/`stderr` are reconfigured to UTF-8.
- The "latest snapshot per kind" query behind the observability API context
  now filters by tenant in the inner query too. When two customers each had a
  device on the same IP, a restricted user saw an empty panel instead of their
  own snapshot.

### Fixed

- `README.md` and `docs/development.md` claimed Python 3.14+; the supported
  floor is 3.11, which is what the Docker image and the pinned
  `requirements.txt` actually build against.
- `SECURITY.md` listed supported versions as 0.1.x/0.2.x, several minors
  behind the actual release line.

### Added

- Issue and pull-request templates under `.github/`, routing vulnerability
  reports to a private advisory rather than a public issue.
- `CHANGELOG.md`, this file.

## [0.24.0]

### Added

- Dedicated **Interfaces & Expected State** monitoring tab, with batch
  endpoints behind it.
- Client-side internationalization across the dashboard: every user-facing
  string resolves through the `it`/`en` dictionaries in `static/js/i18n.js`,
  including the correlation-rule catalogue, which `GET /api/incidents/rules`
  now serves in the requested language via an optional `lang` parameter.

### Fixed

- Key files written with Windows DPAPI could not be loaded on non-Windows
  hosts: the Linux/Docker fallback path is now handled instead of raising.
- Correlation rules hardened, and a hardcoded label that bypassed i18n
  corrected.
- Docker image build no longer stalls on an interactive apt prompt
  (`apt-get install -y`).

### Changed

- `data/` and `*.posix` are ignored wholesale, so no runtime state — device
  credentials, databases, backups, keys — can be committed by accident.

## [0.23.0]

### Changed

- Cloud backup enforces the pinned SSH host key after connecting, not only
  before.
- Dead code removed: orphaned functions with no callers, the two unused
  provisioner download endpoints, the per-vendor config-analyzer renderers,
  and the unreachable half of the ARP cluster.
