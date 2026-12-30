# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Juniper Junos OS (`show configuration | display set`) policy & route parser.

Parses SRX security zones, address-books, custom applications, security policies,
static routes, interfaces, and EX/QFX firewall filters.
Pure module with zero I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import shlex
from typing import Any, Dict, List, Optional, Set, Tuple

from services.policy_test.model import (
    Cube, FieldSet, PortSet, Route, RouteTable, Rule, proto_from_name, ServiceTerm,
    service_fields,
)


@dataclass
class JunosPolicyEnvironment:
    """Extracted Junos policy, filter, zone, object and routing environment."""
    policies: List[Rule] = field(default_factory=list)
    route_table: RouteTable = field(default_factory=RouteTable)
    interfaces: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    zones: Dict[str, List[str]] = field(default_factory=dict)
    iface_to_zone: Dict[str, str] = field(default_factory=dict)
    addresses: Dict[str, List[Cube]] = field(default_factory=dict)
    applications: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    unresolved: List[str] = field(default_factory=list)
    hostname: str = ""
    default_permit: bool = False  # 'set security policies default-policy permit-all'


_JUNOS_BUILTIN_APPS: Dict[str, Tuple[Optional[int], Optional[PortSet]]] = {
    "any": (None, None),
    "junos-http": (6, PortSet.from_list([(80, 80)])),
    "junos-https": (6, PortSet.from_list([(443, 443)])),
    "junos-ssh": (6, PortSet.from_list([(22, 22)])),
    "junos-telnet": (6, PortSet.from_list([(23, 23)])),
    "junos-dns-udp": (17, PortSet.from_list([(53, 53)])),
    "junos-dns-tcp": (6, PortSet.from_list([(53, 53)])),
    "junos-icmp-all": (1, None),
    "junos-ping": (1, None),
    "junos-ntp": (17, PortSet.from_list([(123, 123)])),
    "junos-syslog": (17, PortSet.from_list([(514, 514)])),
    "junos-modbus": (6, PortSet.from_list([(502, 502)])),
}


def _net_cube(cidr: str) -> Optional[Cube]:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        if isinstance(net, ipaddress.IPv4Network):
            return Cube.from_cidr(str(net.network_address), net.prefixlen)
    except ValueError:
        return None
    return None


def _parse_junos_ports(spec: str) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for p in str(spec or "").replace(",", " ").split():
        if "-" in p:
            a, b = p.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.append((min(int(a), int(b)), max(int(a), int(b))))
        elif p.isdigit():
            v = int(p)
            out.append((v, v))
    return out


def _app_term(spec: Dict[str, Any]) -> ServiceTerm:
    proto = proto_from_name(spec.get("proto") or "")
    dst = _parse_junos_ports(spec.get("port") or "")
    src = _parse_junos_ports(spec.get("source_port") or "")
    icmp = str(spec.get("icmp_type") or "")
    return ServiceTerm(
        protos=None if proto is None else frozenset({proto}),
        dst_ports=PortSet.from_list(dst) if dst else None,
        src_ports=PortSet.from_list(src) if src else None,
        icmp_types=frozenset({int(icmp)}) if icmp.isdigit() else None)


def parse_junos_config(content: str) -> JunosPolicyEnvironment:
    """Parse Junos `set ...` configuration text into JunosPolicyEnvironment."""
    env = JunosPolicyEnvironment()
    routes: List[Route] = []
    srx_policies: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    srx_order: List[Tuple[str, str, str]] = []
    static_entries: Dict[str, Dict[str, Any]] = {}
    static_defaults: Dict[str, Any] = {}
    disabled: Set[str] = set()
    instance_of: Dict[str, str] = {}
    addr_raw: Dict[str, str] = {}
    addr_sets: Dict[str, List[str]] = {}
    app_sets: Dict[str, List[str]] = {}

    for raw in (content or "").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or not s.lower().startswith("set "):
            continue
        try:
            toks = [t for t in shlex.split(s) if t not in ("[", "]")]
        except ValueError:
            toks = [t for t in s.split() if t not in ("[", "]")]
        if len(toks) < 3:
            continue

        # set system host-name SRX-01
        if toks[1] == "system" and toks[2] == "host-name" and len(toks) >= 4:
            env.hostname = toks[3]
            continue

        # set interfaces <if> [unit <u>] disable
        if toks[1] == "interfaces" and (toks[3:] == ["disable"]
                                        or toks[3:4] == ["unit"] and toks[5:] == ["disable"]):
            disabled.add(".".join([toks[2]] + toks[4:5]))
            continue

        # set routing-instances <name> interface <if>
        # shortcut: the statics of an instance are not read, only its interfaces; add them on request.
        if toks[1] == "routing-instances" and len(toks) >= 5 and toks[3] == "interface":
            instance_of[toks[4]] = toks[2]
            continue

        # set interfaces <if> unit <u> family inet address <ip/cidr>
        if toks[1] == "interfaces" and "address" in toks:
            idx = toks.index("address")
            if idx + 1 < len(toks):
                ifname = toks[2]
                unit = toks[4] if len(toks) > 4 and toks[3] == "unit" else "0"
                full_if = f"{ifname}.{unit}" if "." not in ifname else ifname
                ip_cidr = toks[idx + 1]
                try:
                    iface_ip = str(ipaddress.ip_interface(ip_cidr).ip)
                    net = ipaddress.ip_network(ip_cidr, strict=False)
                    env.interfaces[full_if] = {"ip": iface_ip, "network": str(net), "ip_cidr": ip_cidr}
                    if isinstance(net, ipaddress.IPv4Network):
                        routes.append(Route(
                            prefix=str(net),
                            prefix_cube=Cube.from_cidr(str(net.network_address), net.prefixlen),
                            interface=full_if,
                            source="connected",
                            distance=0,
                        ))
                except ValueError:
                    pass
            continue

        # set routing-options static route <prefix> next-hop <ip|interface>
        # set routing-options static route <prefix> qualified-next-hop <ip|interface> [preference <n>]
        # set routing-options static defaults preference <n> | resolve
        if toks[1:3] == ["routing-options", "static"] and len(toks) >= 5:
            if toks[3] == "defaults":
                sr, attrs = static_defaults, toks[4:]
            elif toks[3] == "route" and len(toks) >= 6:
                sr, attrs = static_entries.setdefault(toks[4], {"hops": {}}), toks[5:]
            else:
                continue
            if attrs[0] == "next-hop" and len(attrs) >= 2:
                for hop in attrs[1:] if "[" in s else attrs[1:2]:
                    sr["hops"].setdefault(hop, None)
            elif attrs[0] == "qualified-next-hop" and len(attrs) >= 2:
                sr["hops"].setdefault(attrs[1], None)
                if attrs[2:3] == ["preference"] and attrs[-1].isdigit():
                    sr["hops"][attrs[1]] = int(attrs[-1])
            elif attrs[0] in ("discard", "reject"):
                sr["discard"] = True
            elif attrs[0] in ("resolve", "no-resolve"):
                sr["resolve"] = attrs[0] == "resolve"
            elif attrs[0] == "preference" and len(attrs) >= 2 and attrs[1].isdigit():
                sr["ad"] = int(attrs[1])
            continue

        # set applications application <name> protocol tcp|udp destination-port <port>
        if toks[1] == "applications" and len(toks) >= 6 and toks[2] == "application":
            # An application is one service, or several named 'term's.
            entry = env.applications.setdefault(toks[3], {})
            if toks[4] == "term" and len(toks) >= 7:
                entry = entry.setdefault("terms", {}).setdefault(toks[5], {})
            for key, attr in (("protocol", "proto"), ("destination-port", "port"),
                              ("source-port", "source_port"), ("icmp-type", "icmp_type")):
                if key in toks[4:-1]:
                    entry[attr] = toks[toks.index(key, 4) + 1].lower()
            continue

        # set applications application-set <name> application|application-set <member>
        if toks[1] == "applications" and len(toks) >= 6 and toks[2] == "application-set":
            app_sets.setdefault(toks[3], []).append(toks[5])
            continue

        # set security zones security-zone <zone> interfaces <if>
        if toks[1] == "security" and toks[2] == "zones" and len(toks) >= 6 and toks[3] == "security-zone":
            zname = toks[4]
            if toks[5] == "interfaces" and len(toks) >= 7:
                ifn = toks[6]
                env.zones.setdefault(zname, []).append(ifn)
                env.iface_to_zone[ifn.lower()] = zname
                env.interfaces.setdefault(ifn, {})["zone"] = zname
            elif toks[5] == "address-book" and len(toks) >= 10 and toks[6] == "address-set":
                addr_sets.setdefault(toks[7], []).append(toks[9])
            elif toks[5] == "address-book" and len(toks) >= 9 and toks[6] == "address":
                aname = toks[7]
                addr_raw[aname] = toks[8]
            continue

        # set security address-book global address-set <name> address|address-set <member>
        if toks[1:3] == ["security", "address-book"] and len(toks) >= 8 and toks[4] == "address-set":
            addr_sets.setdefault(toks[5], []).append(toks[7])
            continue

        # set security address-book global address <name> <cidr>
        if toks[1] == "security" and toks[2] == "address-book" and "address" in toks:
            ai = toks.index("address")
            if ai + 2 < len(toks):
                addr_raw[toks[ai + 1]] = toks[ai + 2]
            continue

        if toks[1:4] == ["security", "policies", "default-policy"]:
            env.default_permit = toks[-1] == "permit-all"
            continue

        # Global policies carry no zone pair and are read after the zone ones.
        if toks[1:5] == ["security", "policies", "global", "policy"]:
            toks[3:4] = ["from-zone", "any", "to-zone", "any"]

        # set security policies from-zone <z1> to-zone <z2> policy <pname> match|then ...
        if (toks[1] == "security" and toks[2] == "policies" and len(toks) >= 9
                and toks[3] == "from-zone" and toks[5] == "to-zone" and toks[7] == "policy"):
            fz, tz, pname = toks[4], toks[6], toks[8]
            key = (fz, tz, pname)
            if key not in srx_policies:
                srx_order.append(key)
                srx_policies[key] = {
                    "id": f"{fz}->{tz}:{pname}",
                    "name": pname,
                    "from_zone": fz,
                    "to_zone": tz,
                    "src": [],
                    "dst": [],
                    "apps": [],
                    "action": "permit",
                    "raw": [],
                }
            pol = srx_policies[key]
            pol["raw"].append(s)
            if "match" in toks:
                mi = toks.index("match")
                if mi + 2 < len(toks):
                    mf = toks[mi + 1]
                    mv = toks[mi + 2:]
                    if mf == "source-address":
                        pol["src"].extend(mv)
                    elif mf == "destination-address":
                        pol["dst"].extend(mv)
                    elif mf == "application":
                        pol["apps"].extend(mv)
            elif "then" in toks:
                ti = toks.index("then")
                if ti + 1 < len(toks):
                    act = toks[ti + 1].lower()
                    pol["action"] = "permit" if act == "permit" else "deny"
            continue

    for aname, cidr in addr_raw.items():
        c = _net_cube(cidr)
        if c is not None:
            env.addresses[aname] = [c]

    for ifname, info in env.interfaces.items():
        if ifname in instance_of:
            info["vrf"] = instance_of[ifname]
        if ifname in disabled or ifname.rsplit(".", 1)[0] in disabled:
            info["shutdown"] = True
    routes = [r for r in routes if not env.interfaces[r.interface].get("shutdown")]
    for r in routes:
        r.vrf = instance_of.get(r.interface, "")

    connected = list(routes)
    indirect: List[Route] = []
    for prefix, sr in static_entries.items():
        c = _net_cube(prefix)
        if c is None:
            continue
        sr = {**static_defaults, **sr}
        discard = sr.get("discard")
        for hop, preference in ({None: None} if discard else sr["hops"] or {None: None}).items():
            is_ip = bool(hop) and hop[0].isdigit()  # interface names start with a letter
            r = Route(
                prefix=prefix,
                prefix_cube=c,
                next_hop=hop if is_ip else None,
                interface="discard" if discard else "" if is_ip else hop or "",
                source="discard" if discard else "static",
                distance=sr.get("ad", 5) if preference is None else preference,
            )
            r.interface = RouteTable(connected).static_egress(r, recursive=False)
            if sr.get("resolve") and r.next_hop and not r.interface:
                indirect.append(r)
            routes.append(r)
    # Only a route with 'resolve' may go through another one, if that one is installed.
    installed = RouteTable([r for r in routes if r.interface or r in indirect])
    for r in indirect:
        r.interface = installed.static_egress(r)
    env.route_table = RouteTable(routes=routes)

    # Members first, sets last: a set may name another set.
    def _members(name: str, sets: Dict[str, List[str]], seen: Set[str]) -> List[str]:
        if name in seen:
            return []
        if name not in sets:
            return [name]
        return [x for m in sets[name] for x in _members(m, sets, seen | {name})]

    for key in sorted(srx_order, key=lambda k: k[0] == "any" and k[1] == "any"):
        pol = srx_policies[key]
        r_unres: List[str] = []

        def _res_addr(names: List[str]) -> List[Cube]:
            if not names or any(n.lower() == "any" for n in names):
                return [Cube.any()]
            out: List[Cube] = []
            for n in [m for name in names for m in _members(name, addr_sets, set())]:
                c = _net_cube(n)
                if c is not None:
                    out.append(c)
                elif n in env.addresses:
                    out.extend(env.addresses[n])
                elif n not in r_unres:
                    r_unres.append(n)
            return out or [Cube.any()]

        s_cubes = _res_addr(pol["src"])
        d_cubes = _res_addr(pol["dst"])
        terms: List[ServiceTerm] = []
        for app_name in [m for name in pol["apps"] or ["any"] for m in _members(name, app_sets, set())]:
            low = app_name.lower()
            if app_name in env.applications:
                spec = env.applications[app_name]
                terms.extend(_app_term(t) for t in (spec.get("terms") or {"": spec}).values())
            elif low == "junos-icmp-ping":
                terms.append(ServiceTerm(protos=frozenset({1}), icmp_types=frozenset({8})))
            elif low in _JUNOS_BUILTIN_APPS:
                pr, ps = _JUNOS_BUILTIN_APPS[low]
                terms.append(ServiceTerm(
                    protos=None if pr is None else frozenset({pr}), dst_ports=ps))
            elif app_name not in r_unres:
                r_unres.append(app_name)

        in_set = None if pol["from_zone"].lower() == "any" else {pol["from_zone"]}
        out_set = None if pol["to_zone"].lower() == "any" else {pol["to_zone"]}
        fs = FieldSet(
            src_ips=[Cube.any()] if r_unres else s_cubes,
            dst_ips=[Cube.any()] if r_unres else d_cubes,
            **service_fields([] if r_unres else terms),
            ingress_intfs=in_set,
            egress_intfs=out_set,
            opaque=bool(r_unres),
        )
        env.policies.append(Rule(
            id=pol["id"],
            name=pol["name"],
            action="unknown" if r_unres else pol["action"],
            fields=fs,
            disabled=False,
            raw_text="\n".join(pol["raw"]),
            unresolved=r_unres,
        ))
        for u in r_unres:
            if u not in env.unresolved:
                env.unresolved.append(u)

    return env
