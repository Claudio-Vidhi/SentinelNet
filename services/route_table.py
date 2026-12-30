# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""One routing table out of the devices that already publish theirs.

The FortiGate tab has shown a per-device route list since it shipped: pick a
firewall, read its RIB. The question an engineer actually asks is the other
one — "who has a route to this network, and does it agree with the neighbour"
— and answering it meant opening the tab once per device and comparing by eye.

Nothing new is collected here. This calls the same
``fortigate_service.get_routes`` (REST ``monitor/router/ipv4``, SSH fallback)
across the devices in the caller's scope and normalises the answers into one
shape. Devices that only answer over SSH return CLI text rather than rows;
they are reported as such instead of being parsed, because a routing-table
parser is a collector and this is not one.
"""
import logging
import os
import re

from services import fortigate_service, inventory_manager

logger = logging.getLogger("sentinelnet.route_table")

# Tipi di rotta normalizzati. FortiOS scrive 'connect'/'static'/'ospf'/'bgp',
# a volte maiuscolo: la UI raggruppa su questi, non sulle stringhe grezze.
_TYPE_ALIASES = {
    "connect": "connected", "connected": "connected", "direct": "connected",
    # IOS distingue la rete connessa (C) dal /32 dell'interfaccia (L). Restano
    # due tipi: una tabella in cui ogni SVI compare due volte come "connected"
    # si legge come un errore di raccolta.
    "local": "local",
    "static": "static",
    "ospf": "ospf", "ospf-inter-area": "ospf", "ospf-external": "ospf",
    "bgp": "bgp", "rip": "rip", "isis": "isis", "eigrp": "eigrp",
}


def normalize_type(raw) -> str:
    """Il tipo di rotta in una delle famiglie che la vista raggruppa.

    Sconosciuto resta sconosciuto ('other'): inventare 'static' per una rotta
    che il firewall ha chiamato in un altro modo e' esattamente il genere di
    dettaglio che poi si legge come un fatto."""
    key = str(raw or "").strip().lower()
    return _TYPE_ALIASES.get(key, "other" if key else "unknown")


# --- Cisco IOS: `show ip route` -----------------------------------------------
#
# I FortiGate rispondono in REST; gli switch no, e la loro RIB esiste solo come
# testo. Le lettere in prima colonna sono la classificazione che l'apparato fa
# gia' della propria tabella: mapparle e' tradurre, non indovinare.
_IOS_CODE_TYPES = {
    "C": "connected", "L": "local", "S": "static", "R": "rip",
    "B": "bgp", "O": "ospf", "D": "eigrp", "i": "isis", "M": "other",
    # OMP (SD-WAN), NAT, ODR, NHRP, LISP, per-user static, application.
    "m": "other", "n": "other", "N": "other", "o": "other", "H": "other",
    "l": "other", "U": "other", "a": "other",
}

# Riga di rotta: codice, rete, e il resto. Il codice puo' portare un
# qualificatore (O IA, O E2, D EX, i L1) che NON cambia la famiglia.
_IOS_ROUTE = re.compile(
    r"^(?P<code>[A-Za-z])(?P<star>\*)?(?:\s*(?:IA|EX|E1|E2|N1|N2|L1|L2|su|ia|Nd|No|Ni))?"
    r"\s*[+%&p*]?\s+(?P<net>\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)(?:\s+(?P<rest>.*))?$")

# Riga di continuazione: nessun codice, nessuna rete. Sono due i casi, e non
# uno: il next-hop aggiuntivo di una rotta ECMP, e il next-hop UNICO di una
# rotta che IOS ha mandato a capo perche' il prefisso occupava la colonna.
_IOS_EXTRA_HOP = re.compile(
    r"^\s+\[(?P<dist>\d+)/(?P<metric>\d+)\]\s+via\s+"
    r"(?P<gw>\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:]+)(?P<tail>.*)$")

_IOS_VIA = re.compile(
    r"\[(?P<dist>\d+)/(?P<metric>\d+)\]\s+via\s+"
    r"(?P<gw>\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:]+)(?P<tail>.*)$")

_IOS_CONNECTED = re.compile(r"is\s+directly\s+connected,\s*(?P<intf>\S+)")
# A route with no gateway: 'is a summary, 1d02h, Null0' or '[6/0], 3w2d, Null0'.
_IOS_NO_GATEWAY = re.compile(
    r"^(?:is a summary|\[(?P<dist>\d+)/(?P<metric>\d+)\]),.*,\s*(?P<intf>[A-Za-z]\S*)$")
# '10.0.0.0/24 is subnetted': the routes below are printed without a mask.
_IOS_SUBNETTED = re.compile(r"^\s*[\d.]+(?P<mask>/\d+) is subnetted", re.I)


def _ios_interface(tail: str) -> str:
    """L'interfaccia in coda a una riga `via`, quando c'e'.

    IOS scrive `via 10.0.0.2, 00:05:23, Vlan10` ma anche `via 10.0.0.2` e
    basta: l'ultimo campo e' un'interfaccia solo se non e' un tempo."""
    parts = [x.strip() for x in (tail or "").split(",") if x.strip()]
    if not parts:
        return ""
    last = parts[-1]
    # 00:05:23, 1d02h, 3w4d, never: eta', non interfacce.
    if re.fullmatch(r"[\d:]+|\d+[dwyhm]\d*[dwyhm]?|never", last):
        return ""
    return last


def parse_ios_routes(output: str) -> list:
    """`show ip route` di IOS in righe {network, gateway, interface, type,
    distance, metric}.

    Si ignorano le intestazioni (`Codes:`, `Gateway of last resort`) e le righe
    `is variably subnetted`, che annunciano un gruppo e non sono rotte: contarle
    gonfierebbe ogni conteggio di una riga per blocco.
    """
    rows: list = []
    group_mask = ""
    # La rete di una riga mandata a capo, in attesa del suo next-hop.
    pending: "dict | None" = None
    for raw in (output or "").splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        low = line.strip().lower()
        if "subnetted" in low:
            grp = _IOS_SUBNETTED.match(line)
            group_mask = grp.group("mask") if grp else ""
        if (low.startswith(("codes:", "gateway of last resort"))
                or "subnetted" in low or low.startswith("%")):
            continue

        extra = _IOS_EXTRA_HOP.match(line)
        if extra and (pending or rows):
            # Se una rete e' rimasta in sospeso la riga e' la sua, non un
            # secondo next-hop della precedente: attribuirla all'ultima rotta
            # scritta duplicherebbe QUELLA rete e farebbe sparire questa.
            base = pending or rows[-1]
            rows.append({**base, "gateway": extra.group("gw"),
                         "interface": _ios_interface(extra.group("tail")),
                         "distance": int(extra.group("dist")),
                         "metric": int(extra.group("metric"))})
            continue

        if (pending or rows) and line[:1].isspace() and low.startswith("is directly connected"):
            conn = _IOS_CONNECTED.search(line)
            if conn:
                rows.append({**(pending or rows[-1]), "gateway": "", "interface": conn.group("intf")})
                continue

        m = _IOS_ROUTE.match(line.strip())
        if not m:
            continue
        route_type = _IOS_CODE_TYPES.get(m.group("code"))
        if route_type is None:
            continue
        rest = m.group("rest") or ""
        pending = None
        net = m.group("net")
        if "/" not in net:
            net += group_mask

        if not rest.strip():
            # IOS manda a capo quando il prefisso riempie la colonna: la rete
            # e' qui, il next-hop sulla riga dopo. Scartarla fa sparire dalla
            # vista proprio le rotte apprese, che sono le piu' lunghe.
            pending = {"network": net, "gateway": "",
                       "interface": "", "type": route_type,
                       "distance": 0, "metric": 0}
            continue

        conn = _IOS_CONNECTED.search(rest)
        if conn:
            rows.append({"network": net, "gateway": "",
                         "interface": conn.group("intf"), "type": route_type,
                         "distance": 0, "metric": 0})
            continue

        via = _IOS_VIA.search(rest)
        if via:
            rows.append({"network": net, "gateway": via.group("gw"),
                         "interface": _ios_interface(via.group("tail")),
                         "type": route_type,
                         "distance": int(via.group("dist")),
                         "metric": int(via.group("metric"))})
            continue

        local = _IOS_NO_GATEWAY.match(rest)
        if local:
            rows.append({"network": net, "gateway": "",
                         "interface": local.group("intf"), "type": route_type,
                         "distance": int(local.group("dist") or 0),
                         "metric": int(local.group("metric") or 0)})
    return rows


_NXOS_VRF_RE = re.compile(r"^IP\s+Route\s+Table\s+for\s+VRF\s+\"?([^\"]+)\"?", re.IGNORECASE)
_NXOS_NET_RE = re.compile(r"^(?P<net>\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}),\s+ubest/mbest:", re.IGNORECASE)
_NXOS_VIA_RE = re.compile(
    r"^\s*\*?via\s+(?P<gw>\d{1,3}(?:\.\d{1,3}){3}|direct)(?:%[^,]*)?,\s*(?:(?P<intf>[A-Za-z0-9/._-]+),\s*)?"
    r"\[(?P<dist>\d+)/(?P<metric>\d+)\],\s*\S+,\s*(?P<proto>\S+)",
    re.IGNORECASE,
)


def parse_nxos_routes(output: str) -> list:
    """Parse Cisco NX-OS `show ip route [vrf all]` into normalized route rows."""
    rows: list = []
    cur_vrf = ""
    cur_net = ""
    for raw in (output or "").splitlines():
        s = raw.strip()
        if not s:
            continue
        mvrf = _NXOS_VRF_RE.match(s)
        if mvrf:
            v = mvrf.group(1).strip()
            cur_vrf = "" if v.lower() == "default" else v
            cur_net = ""
            continue
        mnet = _NXOS_NET_RE.match(s)
        if mnet:
            cur_net = mnet.group("net")
            continue
        mvia = _NXOS_VIA_RE.match(raw)
        if mvia and cur_net:
            gw_raw = mvia.group("gw")
            gw = "" if gw_raw.lower() == "direct" else gw_raw
            intf = (mvia.group("intf") or "").strip(",")
            proto_raw = mvia.group("proto").rstrip(",").lower()
            if proto_raw.startswith("ospf"):
                rtype = "ospf"
            elif proto_raw.startswith("bgp"):
                rtype = "bgp"
            elif proto_raw in ("direct", "local", "static", "eigrp", "rip", "isis"):
                rtype = normalize_type(proto_raw)
            else:
                rtype = "other"
            rows.append({
                "network": cur_net,
                "gateway": gw,
                "interface": intf,
                "type": rtype,
                "raw_type": proto_raw,
                "vrf": cur_vrf,
                "distance": int(mvia.group("dist")),
                "metric": int(mvia.group("metric")),
            })
    return rows


_JUNOS_TBL_RE = re.compile(r"^(?:(\S+)\.)?inet\.0:\s+\d+\s+destinations", re.IGNORECASE)
_JUNOS_DEST_RE = re.compile(
    r"^(?P<net>\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s+"
    r"\*?\[(?P<proto>[A-Za-z0-9_-]+)/(?P<pref>\d+)\]"
)
_JUNOS_NH_RE = re.compile(
    r"^(?:>\s*)?(?:to\s+(?P<gw>\d{1,3}(?:\.\d{1,3}){3})\s+)?via\s+(?P<intf>\S+)"
)


def parse_junos_routes(output: str) -> list:
    """Parse Juniper Junos `show route` into normalized route rows."""
    rows: list = []
    cur_vrf = ""
    pending: "dict | None" = None
    for raw in (output or "").splitlines():
        s = raw.strip()
        if not s:
            continue
        mtbl = _JUNOS_TBL_RE.match(s)
        if mtbl:
            cur_vrf = (mtbl.group(1) or "").strip()
            pending = None
            continue
        md = _JUNOS_DEST_RE.match(s)
        if md:
            proto_raw = md.group("proto")
            pending = {
                "network": md.group("net"),
                "type": normalize_type(proto_raw),
                "raw_type": proto_raw,
                "vrf": cur_vrf,
                "distance": int(md.group("pref")),
                "metric": 0,
            }
            mnh = _JUNOS_NH_RE.search(s)
            if mnh:
                rows.append({**pending, "gateway": mnh.group("gw") or "", "interface": mnh.group("intf")})
                pending = None
            continue
        if pending:
            mnh = _JUNOS_NH_RE.search(s)
            if mnh:
                rows.append({**pending, "gateway": mnh.group("gw") or "", "interface": mnh.group("intf")})
                pending = None
            elif s.startswith(">") and "Local" in pending.get("raw_type", ""):
                m_via = re.search(r"via\s+(\S+)", s)
                if m_via:
                    rows.append({**pending, "gateway": "", "interface": m_via.group(1)})
                    pending = None
    return rows


_PANOS_CLI_ROUTE_RE = re.compile(
    r"^(?P<net>\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s+"
    r"(?P<gw>\d{1,3}(?:\.\d{1,3}){3}|discard|none|0\.0\.0\.0)\s+"
    r"(?P<metric>\d+)\s+(?P<flags>\S+)\s+\S+\s+(?P<intf>\S+)",
    re.IGNORECASE,
)


def parse_panos_routes(output: str) -> list:
    """Parse PAN-OS routes from XML (<response>...) or CLI `show routing route`."""
    text = (output or "").strip()
    if text.startswith("<"):
        from drivers.paloalto_panos import parse_panos_xml_routes
        try:
            return parse_panos_xml_routes(text)
        except Exception:
            return []
    rows: list = []
    cur_vrf = ""
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        mvr = re.search(r"virtual router:\s*(\S+)", s, re.IGNORECASE)
        if mvr:
            vr = mvr.group(1)
            cur_vrf = "" if vr.lower() == "default" else vr
            continue
        m = _PANOS_CLI_ROUTE_RE.match(s)
        if not m:
            continue
        gw = m.group("gw")
        if gw.lower() in ("discard", "none", "0.0.0.0"):
            gw = ""
        flags = m.group("flags").upper()
        if "C" in flags:
            rtype = "connected"
        elif "H" in flags:
            rtype = "local"
        elif "S" in flags:
            rtype = "static"
        elif "O" in flags:
            rtype = "ospf"
        elif "B" in flags:
            rtype = "bgp"
        else:
            rtype = "other"
        rows.append({
            "network": m.group("net"),
            "gateway": gw,
            "interface": m.group("intf"),
            "type": rtype,
            "raw_type": flags,
            "vrf": cur_vrf,
            "distance": int(m.group("metric")),
            "metric": int(m.group("metric")),
        })
    return rows


_OT_ROUTE_LINE_RE = re.compile(
    r"^(?:(?P<code>[CSOBDR*]+)\s+)?"
    r"(?P<dst>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?:(?P<mask>\d{1,3}(?:\.\d{1,3}){3})|/(?P<plen>\d{1,2}))\s+"
    r"(?P<gw>\d{1,3}(?:\.\d{1,3}){3}|direct|connected|local)\s*"
    r"(?:(?P<metric>\d+)\s+)?(?P<intf>[A-Za-z0-9/._-]+)?",
    re.IGNORECASE,
)


def parse_ot_switch_routes(output: str) -> list:
    """Parse L2/L3 OT switch routing tables (SCALANCE, Hirschmann, Moxa, Westermo, Phoenix Contact)."""
    # First try IOS format in case device outputs IOS-like `show ip route`
    ios_rows = parse_ios_routes(output)
    if ios_rows:
        return ios_rows
    import ipaddress as _ip
    rows: list = []
    for raw in (output or "").splitlines():
        s = raw.strip()
        if not s or s.lower().startswith(("destination", "---", "default gateway")):
            m_dg = re.match(r"(?:ip\s+)?default[- ]gateway\s*:?\s*(\d{1,3}(?:\.\d{1,3}){3})", s, re.IGNORECASE)
            if m_dg:
                rows.append({
                    "network": "0.0.0.0/0",
                    "gateway": m_dg.group(1),
                    "interface": "",
                    "type": "static",
                    "distance": 1,
                    "metric": 0,
                })
            continue
        m = _OT_ROUTE_LINE_RE.match(s)
        if not m:
            continue
        dst = m.group("dst")
        if m.group("plen"):
            net_s = f"{dst}/{m.group('plen')}"
        else:
            try:
                net_s = str(_ip.IPv4Network(f"{dst}/{m.group('mask')}", strict=False))
            except ValueError:
                continue
        gw_raw = m.group("gw")
        gw = "" if gw_raw.lower() in ("direct", "connected", "local") else gw_raw
        code = (m.group("code") or "").upper().replace("*", "")
        if not gw or "C" in code or gw_raw.lower() in ("direct", "connected"):
            rtype = "connected"
        elif "O" in code:
            rtype = "ospf"
        elif "B" in code:
            rtype = "bgp"
        else:
            rtype = "static"
        rows.append({
            "network": net_s,
            "gateway": gw,
            "interface": (m.group("intf") or ""),
            "type": rtype,
            "distance": 0 if rtype == "connected" else 1,
            "metric": int(m.group("metric")) if m.group("metric") else 0,
        })
    return rows


def _row(device, entry: dict) -> dict:
    return {
        "device": device.get("Hostname") or device.get("IP"),
        "device_ip": device.get("IP"),
        "probe": device.get("Probe") or "central",
        "group": device.get("Group") or "",
        "vendor": (device.get("Vendor") or "").lower(),
        "network": entry.get("ip_mask") or entry.get("network") or "",
        # La VRF ha una colonna sua: senza, le rotte di una VRF si leggevano
        # come rotte della tabella globale, ed e' per questo che venivano
        # scartate del tutto. Vuoto = tabella globale.
        "vrf": entry.get("vrf") or "",
        "source_kind": route_source(device),
        "gateway": entry.get("gateway") or "",
        "interface": entry.get("interface") or "",
        "type": normalize_type(entry.get("type")),
        "raw_type": entry.get("type") or "",
        "distance": entry.get("distance"),
        "metric": entry.get("metric"),
        # Una riga letta dal backup non e' una riga letta dall'apparato: e'
        # quello che era CONFIGURATO l'ultima volta che il backup e' stato
        # preso. La vista la marca, perche' altrimenti una configurazione
        # vecchia di un mese si legge come la tabella di adesso.
        "from_backup": bool(entry.get("from_backup")),
        # Only a backup row can say these: a live table lists what is active.
        "disabled": bool(entry.get("disabled")),
        "blackhole": bool(entry.get("blackhole")),
    }


# Vendor da cui questa vista sa leggere una tabella di routing, e come.
# Cisco soltanto per il ramo CLI: il parser e' scritto sul formato di IOS, e
# Aruba o ProCurve rispondono a `show ip route` con un'altra impaginazione.
# Aggiungerli significa scrivere il loro parser, non allargare questa riga.
ROUTE_SOURCES = {
    "fortinet": "rest",
    "cisco": "ios-cli",
    "cisco_ie": "ios-cli",
    "cisco_nxos": "nxos-cli",
    "paloalto": "panos-xml",
    "juniper": "junos-cli",
    "siemens_scalance": "ot-cli",
    "hirschmann": "ot-cli",
    "moxa": "ot-cli",
    "westermo": "ot-cli",
    "phoenix_contact": "ot-cli",
}


def route_source(device) -> str:
    """'rest', 'ios-cli', 'nxos-cli', 'junos-cli', 'panos-xml', 'ot-cli' o ''."""
    norm = inventory_manager.normalize_vendor(device.get("Vendor") or "")
    return ROUTE_SOURCES.get(norm, "")


def routable_devices(devices) -> list:
    """Gli apparati che sanno rispondere con una tabella di routing."""
    return [d for d in devices if route_source(d) and d.get("IP")]


def _is_agent_probe(probe_id: str) -> bool:
    """La sede e' gestita da un agente: il centrale non apre SSH verso i suoi
    apparati, li raggiunge solo attraverso la coda dei job."""
    from services import probe_manager
    probe = probe_manager.get_probe(probe_id or "central")
    return bool(probe and probe.get("mode") == "agent")


# --- Ripiego sul backup ------------------------------------------------------
#
# A device that does not answer leaves the view without its routes, usually when
# they matter most. The configuration backup the product already keeps holds
# part of them: the configured STATIC routes and the networks CONNECTED to the
# interfaces that are not shut down.
#
# Part, not the table. A backup has no learned routes (OSPF, BGP, RIP), and
# nothing says whether an interface was up or a static active. That is why every
# row carries from_backup and the answer states the date: "routes configured on
# 3 September" is useful, "the routing table" would be a lie.

def _hop(value: str) -> tuple:
    """(gateway, interfaccia) da una next-hop che puo' essere l'uno o l'altra.

    IOS accetta sia `ip route 10.0.0.0 255.0.0.0 192.0.2.254` sia la stessa
    riga con un'interfaccia al posto dell'indirizzo."""
    text = (value or "").strip()
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", text):
        return text, ""
    return "", text


def _backup_env_routes(device) -> list:
    """Routes the policy parser reads in the last backup: connected networks,
    and statics with their exit interface. [] when there is no usable backup."""
    from ai import config_analyzer
    from services import path_trace
    try:
        path, _ten = config_analyzer._find_freshest_backup(device.get("IP"),
                                                           device.get("Group") or "")
        if not path:
            return []
        _kind, env = path_trace._parse_hop_backup(path, os.path.getmtime(path),
                                                  device.get("Vendor") or "")
        return env.route_table.routes if env else []
    except Exception as e:
        # The statics of the analysis are still a good answer.
        logger.debug("backup routes not parsed for %s: %s", device.get("IP"), e)
        return []


def routes_from_backup(device, connected: bool = False) -> "dict | None":
    """Le rotte statiche dell'ultimo backup, o None se non ce ne sono.

    ``connected=True`` adds the networks of the interfaces not shut down.

    Nessuna sessione verso l'apparato: si rilegge un file che il prodotto ha
    gia'. L'analisi (IOS o FortiOS a seconda del contenuto) e' la stessa che
    usa la tab Analisi Configurazione, non un secondo parser che le puo'
    divergere accanto."""
    from ai import config_analyzer
    # Il tenant fa parte della chiave: due clienti possono avere lo stesso IP, e
    # i backup stanno in cartelle separate proprio per questo.
    analysis = config_analyzer.analyze_device_cached(device.get("IP"),
                                                     device.get("Group") or "")
    if not analysis:
        return None
    static_list = (analysis.get("routing") or {}).get("static") or []
    entries = []
    for r in static_list:
        gateway, interface = _hop(r.get("next_hop") or "")
        distance = r.get("distance") or r.get("ad")
        entries.append({
            "network": r.get("prefix") or "",
            "gateway": gateway,
            "interface": interface or (r.get("device") or ""),
            "type": "static",
            "vrf": r.get("vrf") or "",
            "distance": int(distance) if str(distance or "").isdigit() else None,
            "from_backup": True,
            "disabled": r.get("status") == "disable",
            "blackhole": bool(r.get("blackhole")),
        })
    env_routes = []
    if connected or not entries or any(e["gateway"] and not e["interface"] for e in entries):
        env_routes = _backup_env_routes(device)
    if not entries:
        # Multi-vendor static-route extraction fallback (PAN-OS, Junos, NX-OS, OT switch)
        entries = [{"network": rt.prefix, "gateway": rt.next_hop or "",
                    "interface": rt.interface, "type": "static", "vrf": rt.vrf,
                    "distance": rt.distance, "from_backup": True}
                   for rt in env_routes if rt.source == "static"]
    egress = {(rt.vrf, rt.prefix, rt.next_hop): rt.interface
              for rt in env_routes if rt.source == "static"}
    for e in entries:
        if e["gateway"] and not e["interface"]:
            e["interface"] = egress.get((e["vrf"], e["network"], e["gateway"]), "")
    if connected:
        # dict.fromkeys: two addresses of one subnet on an interface are one row.
        nets = dict.fromkeys((rt.vrf, rt.prefix, rt.interface)
                             for rt in env_routes if rt.source == "connected")
        entries += [{"network": network, "gateway": "", "interface": interface,
                     "type": "connected", "vrf": vrf, "distance": 0, "from_backup": True}
                    for vrf, network, interface in nets]
    if not entries:
        return None
    return {"device_ip": device.get("IP"), "source": "backup",
            "backup_ts": analysis.get("backup_ts"),
            "rows": [_row(device, e) for e in entries]}


def collect_for(device, backup_only: bool = False) -> dict:
    """Rotte di UN apparato: ``{"rows": [...]}`` oppure ``{"error": ...}``.

    Non solleva: un apparato irraggiungibile e' una riga di errore accanto
    agli altri, non una tabella vuota per tutti. Se pero' un backup c'e', le
    sue rotte arrivano lo stesso, marcate, con l'errore che resta accanto:
    dire perche' l'apparato non ha risposto conta quanto mostrare le righe."""
    if backup_only:
        # No session at all: only the last backup.
        found = routes_from_backup(device, connected=True)
        if found:
            return found
        from ai import config_analyzer
        path, _ten = config_analyzer._find_freshest_backup(device.get("IP"),
                                                           device.get("Group") or "")
        return {"device_ip": device.get("IP"),
                "error": "nessuna rotta nel backup" if path else "nessun backup"}
    answer = _collect_live(device)
    # With live rows only statics are added: an SVI that is down live must not
    # come back as connected because the backup configures it.
    fallback = routes_from_backup(device, connected=not answer.get("rows"))
    if not fallback:
        return answer
    if not answer.get("rows"):
        fallback["error"] = answer.get("error") or ""
        return fallback

    # Le due sorgenti si SOMMANO, non si escludono. `show ip route` senza
    # `vrf ...` stampa la sola tabella globale: su un apparato con le VRF
    # rispondeva due righe e quelle due bastavano a non guardare piu' il
    # backup, dove stavano tutte le altre. Le righe vive restano quelle buone;
    # dal backup si aggiunge solo cio' che l'apparato non ha detto.
    seen = {(r.get("vrf") or "", r.get("network") or "", r.get("gateway") or "")
            for r in answer["rows"]}
    for row in fallback["rows"]:
        key = (row.get("vrf") or "", row.get("network") or "",
               row.get("gateway") or "")
        if key not in seen:
            seen.add(key)
            answer["rows"].append(row)
    return answer


def _collect_live(device) -> dict:
    """L'apparato, interrogato davvero."""
    ip = device.get("IP")
    if inventory_manager.is_manual(device):
        # Nothing to ask: collect_for shows the routes of the uploaded
        # config, with this line as the reason there is no live table.
        return {"device_ip": ip,
                "error": "dispositivo manuale: rotte dalla config caricata"}
    if _is_agent_probe(device.get("Probe") or "central"):
        # Provarci finirebbe in timeout: il centrale non ha una rotta verso
        # gli apparati di una sede agent, e fingere di interrogarli
        # allungherebbe ogni refresh di un minuto per niente.
        return {"device_ip": ip,
                "error": "sede in modalita' agent: il centrale non raggiunge "
                         "questo apparato"}
    src = route_source(device)
    if src == "ios-cli":
        return _collect_ios(device)
    if src in ("nxos-cli", "junos-cli", "panos-xml", "ot-cli"):
        return _collect_cli_routes(device, src)
    try:
        answer = fortigate_service.get_routes(device)
    except fortigate_service.FortiGateError as e:
        return {"device_ip": ip, "error": str(e)}
    data = answer.get("data")
    if not isinstance(data, list):
        # Fallback SSH: `get router info routing-table all` torna testo. Si
        # dichiara, non si finge di averlo capito.
        return {"device_ip": ip, "source": answer.get("source"),
                "error": "solo testo CLI: la tabella per questo apparato e' "
                         "leggibile nella tab FortiGate"}
    return {"device_ip": ip, "source": answer.get("source"),
            "rows": [_row(device, e) for e in data if isinstance(e, dict)]}


_CLI_ROUTE_CMDS = {
    "nxos-cli": ("show ip route vrf all", parse_nxos_routes),
    "junos-cli": ("show route", parse_junos_routes),
    "panos-xml": ("show routing route", parse_panos_routes),
    "ot-cli": ("show ip route", parse_ot_switch_routes),
}


def _collect_cli_routes(device, src: str) -> dict:
    """Collect routing table over CLI for NX-OS, Junos, PAN-OS, and OT L2/L3 switches."""
    from core import core_engine
    from core.device_credentials import CredentialDecryptError, CredentialResolveError
    ip = device.get("IP")
    cmd, parser = _CLI_ROUTE_CMDS[src]
    try:
        answer = core_engine.send_custom_command(device, cmd, bypass_blacklist=True)
    except (CredentialDecryptError, CredentialResolveError) as e:
        return {"device_ip": ip, "error": str(e)}
    if answer.get("status") != "success":
        return {"device_ip": ip, "error": answer.get("message") or "SSH fallito"}
    output = answer.get("output")
    parsed = parser(output if isinstance(output, str) else "")
    if not parsed:
        return {"device_ip": ip, "source": "ssh",
                "error": "nessuna rotta nella risposta: switch senza routing, "
                         "oppure output in un formato non riconosciuto"}
    return {"device_ip": ip, "source": "ssh",
            "rows": [_row(device, e) for e in parsed]}


def _collect_ios(device) -> dict:
    """`show ip route` su uno switch, letto dal parser IOS.

    Il comando e' FISSO e non arriva da nessuna richiesta: questa vista non e'
    una shell. bypass_blacklist=True perche' e' un comando di sola lettura
    scelto qui, non digitato da un utente."""
    from core import core_engine
    from core.device_credentials import CredentialDecryptError, CredentialResolveError
    ip = device.get("IP")
    try:
        answer = core_engine.send_custom_command(device, "show ip route",
                                                 bypass_blacklist=True)
    except (CredentialDecryptError, CredentialResolveError) as e:
        return {"device_ip": ip, "error": str(e)}
    if answer.get("status") != "success":
        return {"device_ip": ip, "error": answer.get("message") or "SSH fallito"}
    output = answer.get("output")
    parsed = parse_ios_routes(output if isinstance(output, str) else "")
    if not parsed:
        # Sessione riuscita e zero rotte: quasi sempre uno switch L2, che una
        # tabella di routing non ce l'ha. Dirlo evita che l'assenza si legga
        # come un parser rotto.
        return {"device_ip": ip, "source": "ssh",
                "error": "nessuna rotta nella risposta: switch senza routing, "
                         "oppure output in un formato non riconosciuto"}
    return {"device_ip": ip, "source": "ssh",
            "rows": [_row(device, e) for e in parsed]}


def fortigate_context(device, answer: dict, addresses: "list | None" = None,
                      ha: bool = True) -> dict:
    """What lets the route graph name a next hop: interface addresses, HA
    cluster members, IPsec tunnels with their remote gateway.

    Asked only of a FortiGate that just answered over REST: one that timed out
    or is only known from its backup would time out again, three times, for
    data that would not be there anyway. Each part fails on its own and comes
    back empty: a missing tunnel list must not hide the addresses.

    ``addresses`` already read by the caller are reused instead of asking the
    interface list again; ``ha=False`` skips the HA call for callers (the
    path trace) that never read it."""
    from services import path_trace
    rows = answer.get("rows") or []
    is_fortigate = (device.get("Vendor") or "").lower() == "fortinet"
    live_rest = is_fortigate and answer.get("source") == "api"
    # For a switch addresses_for() only reads its own local rows: no session.
    if addresses is None:
        addresses = path_trace.addresses_for(device, rows) if live_rest or not is_fortigate else []
    out = {"addresses": addresses,
           "ha": [], "tunnels": [], "sdwan": [], "policy_routes": []}
    if not live_rest:
        return out
    try:
        peers = (fortigate_service.get_ha_status(device).get("results") or []) if ha else []
        out["ha"] = [{"hostname": p.get("hostname") or "", "serial": p.get("serial_no") or ""}
                     for p in peers if isinstance(p, dict)]
    except fortigate_service.FortiGateError as e:
        logger.debug("HA non letta da %s: %s", device.get("IP"), e)
    try:
        data = fortigate_service.get_vpn_tunnels(device).get("data")
        for t in data if isinstance(data, list) else []:
            if not isinstance(t, dict) or not t.get("name"):
                continue
            # Up when at least one phase-2 selector is: a phase 1 with every
            # selector down carries no traffic.
            proxies = [p for p in t.get("proxyid") or [] if isinstance(p, dict)]
            out["tunnels"].append({"name": t["name"], "remote_gw": t.get("rgwy") or "",
                                   "up": any(p.get("status") == "up" for p in proxies)})
    except fortigate_service.FortiGateError as e:
        logger.debug("tunnel non letti da %s: %s", device.get("IP"), e)
    try:
        out["sdwan"] = sdwan_members(fortigate_service.get_sdwan_health(device).get("data"))
    except fortigate_service.FortiGateError as e:
        # No SD-WAN configured answers 404: not an error, just no members.
        logger.debug("SD-WAN non letta da %s: %s", device.get("IP"), e)
    try:
        out["policy_routes"] = policy_routes(fortigate_service.get_policy_routes(device).get("data"))
    except fortigate_service.FortiGateError as e:
        logger.debug("policy route non lette da %s: %s", device.get("IP"), e)
    return out


def _cidr(subnet) -> str:
    """'10.0.0.0 255.255.255.0' (FortiOS) as '10.0.0.0/24'; anything else as is."""
    import ipaddress
    text = str(subnet or "").strip()
    try:
        return str(ipaddress.ip_network(text.replace(" ", "/"), strict=False))
    except ValueError:
        return text


def policy_routes(data) -> list:
    """`cmdb/router/policy` reduced to what decides a path:
    ``[{seq, enabled, permit, input, src, dst, gateway, output, comment}]``.

    `src`/`dst` hold subnets (as CIDR) and address-object names alike: FortiOS
    7 accepts both, and an object name is still the answer to "which traffic".
    An empty list means any. ``permit`` False is FortiOS 'deny': matching
    traffic skips policy routing and falls back to the routing table."""
    out = []
    for p in data if isinstance(data, list) else []:
        if not isinstance(p, dict):
            continue
        names = lambda key: [x.get("name") for x in p.get(key) or []
                             if isinstance(x, dict) and x.get("name")]
        subnets = lambda key: [_cidr(x.get("subnet")) for x in p.get(key) or []
                               if isinstance(x, dict) and x.get("subnet")]
        out.append({
            "seq": p.get("seq-num"),
            "enabled": (p.get("status") or "enable") == "enable",
            "permit": (p.get("action") or "permit") == "permit",
            "input": names("input-device"),
            "src": subnets("src") + names("srcaddr"),
            "dst": subnets("dst") + names("dstaddr"),
            "gateway": p.get("gateway") or "",
            "output": p.get("output-device") or "",
            "comment": p.get("comments") or "",
        })
    return out


def sdwan_members(data) -> list:
    """`monitor/virtual-wan/health-check` as one entry per member interface:
    ``[{interface, state, checks:[{name, status, latency, jitter, loss}]}]``.

    FortiOS answers ``{check: {interface: {status, latency, ...}}}``. The state
    is read from the per-check status only: 'down' when every check says the
    member is dead, 'degraded' when some do. SLA targets are not judged here,
    their meaning depends on how each SLA was configured."""
    members: dict = {}
    for check, per_iface in (data.items() if isinstance(data, dict) else []):
        for iface, st in (per_iface.items() if isinstance(per_iface, dict) else []):
            if not isinstance(st, dict):
                continue
            members.setdefault(iface, []).append({
                "name": check, "status": st.get("status") or "",
                "latency": st.get("latency"), "jitter": st.get("jitter"),
                "loss": st.get("packet_loss")})
    out = []
    for iface, checks in members.items():
        dead = [c for c in checks if c["status"] != "up"]
        state = "down" if len(dead) == len(checks) else "degraded" if dead else "up"
        out.append({"interface": iface, "state": state, "checks": checks})
    return out


def breakdown(rows) -> dict:
    """Totali per tipo e per VRF: quello che il pannello disegna.

    Il conteggio e non un volume di traffico: nessun apparato espone i
    pacchetti per rotta, e una barra che dicesse pkt/s sarebbe inventata."""
    by_type: dict = {}
    by_vrf: dict = {}
    for r in rows:
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
        # Chiave VUOTA per la tabella globale, non la parola "global": questo
        # e' un dato, e l'etichetta la mette la UI passando per tr(). Scritta
        # qui restava in inglese anche col pannello in italiano, e il
        # controllo i18n non la vedeva perche' nasce dal server.
        by_vrf[r.get("vrf") or ""] = by_vrf.get(r.get("vrf") or "", 0) + 1
    return {"by_type": by_type, "by_vrf": by_vrf, "total": len(rows)}


def group_counts(rows) -> dict:
    """{device: {tipo: quante rotte}} — quello che il grafico disegna.

    Il conteggio e non un volume di traffico: nessun apparato espone i pacchetti
    per rotta, e una barra che dicesse pkt/s sarebbe un numero inventato."""
    out: dict = {}
    for r in rows:
        out.setdefault(r["device"], {})
        key = r["type"]
        out[r["device"]][key] = out[r["device"]].get(key, 0) + 1
    return out
