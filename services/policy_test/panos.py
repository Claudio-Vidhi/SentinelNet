# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Palo Alto PAN-OS policy, NAT, zone, address, service and route parser.

Supports the PAN-OS CLI ``set ...`` format, the braces of ``show config running``
and XML ``<config>`` exports.
Pure module with zero I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import shlex
from typing import Any, Dict, List, Optional, Set, Tuple

from drivers.paloalto_panos import PANOS_PROFILE_TYPES, parse_panos_xml_config
from fw_analyzers.panos import as_set
from services.policy_test.model import (
    Cube, FieldSet, PortSet, Route, RouteTable, Rule,
    ServiceTerm, int_to_ip, ip_to_int, proto_from_name, service_fields,
)


@dataclass
class PanOSPolicyEnvironment:
    """Extracted PAN-OS security policy, zone, NAT, object and routing environment."""
    policies: List[Rule] = field(default_factory=list)
    route_table: RouteTable = field(default_factory=RouteTable)
    interfaces: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    zones: Dict[str, List[str]] = field(default_factory=dict)
    iface_to_zone: Dict[str, str] = field(default_factory=dict)
    addresses: Dict[str, List[Cube]] = field(default_factory=dict)
    address_groups: Dict[str, List[str]] = field(default_factory=dict)
    services: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    service_groups: Dict[str, List[str]] = field(default_factory=dict)
    nat_rules: List[Dict[str, Any]] = field(default_factory=list)
    vips: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    unresolved: List[str] = field(default_factory=list)
    hostname: str = ""
    # Rule name -> {"profiles": {type: [names]} (group resolved), "profile_group",
    # "log_start", "log_end", "log_setting"}. Same role as FortiOS policy_ips.
    policy_ips: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    # Rule name -> names as written, same keys as FortiOS policy_names (+ application).
    policy_names: Dict[str, Dict[str, List[str]]] = field(default_factory=dict)
    # A syslog server profile or a Panorama server is configured.
    remote_log: bool = False
    # Zones whose internal traffic the predefined intrazone-default rule allows.
    intrazone_permit: Set[str] = field(default_factory=set)


_PANOS_BUILTIN_SERVICES: Dict[str, Tuple[Optional[int], Optional[PortSet]]] = {
    "any": (None, None),
    "application-default": (None, None),
    "service-http": (6, PortSet.from_list([(80, 80)])),
    "service-https": (6, PortSet.from_list([(443, 443)])),
    "http": (6, PortSet.from_list([(80, 80)])),
    "https": (6, PortSet.from_list([(443, 443)])),
    "ssh": (6, PortSet.from_list([(22, 22)])),
    "dns": (17, PortSet.from_list([(53, 53)])),
    "modbus": (6, PortSet.from_list([(502, 502)])),
    "s7comm": (6, PortSet.from_list([(102, 102)])),
    "opc-ua": (6, PortSet.from_list([(4840, 4840)])),
}


def _addr_cubes(spec: str) -> List[Cube]:
    s = (spec or "").strip()
    if not s:
        return []
    if "-" in s and s.count(".") >= 6:
        lo_s, hi_s = s.split("-", 1)
        try:
            lo = ip_to_int(lo_s.strip())
            hi = ip_to_int(hi_s.strip())
            if lo <= hi:
                return [
                    Cube.from_cidr(str(net.network_address), net.prefixlen)
                    for net in ipaddress.summarize_address_range(
                        ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi)
                    )
                ]
        except Exception:
            return []
    try:
        net = ipaddress.ip_network(s, strict=False)
        if isinstance(net, ipaddress.IPv4Network):
            return [Cube.from_cidr(str(net.network_address), net.prefixlen)]
    except ValueError:
        return []
    return []


def _parse_ports(spec: str) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for part in str(spec or "").replace(",", " ").split():
        p = part.strip()
        if not p:
            continue
        if "-" in p:
            a, b = p.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.append((min(int(a), int(b)), max(int(a), int(b))))
        elif p.isdigit():
            v = int(p)
            out.append((v, v))
    return out


def _resolve_addr_list(
    names: List[str],
    addresses: Dict[str, List[Cube]],
    groups: Dict[str, List[str]],
    unresolved: List[str],
    seen: Optional[Set[str]] = None,
) -> List[Cube]:
    seen = seen or set()
    if not names or any(n.lower() == "any" for n in names):
        return [Cube.any()]
    cubes: List[Cube] = []
    for n in names:
        if n in seen:
            continue
        direct = _addr_cubes(n)
        if direct:
            cubes.extend(direct)
            continue
        if n in addresses:
            cubes.extend(addresses[n])
            continue
        if n in groups:
            seen_next = seen | {n}
            cubes.extend(_resolve_addr_list(groups[n], addresses, groups, unresolved, seen_next))
            continue
        if n not in unresolved:
            unresolved.append(n)
    return cubes or [Cube.any()]


def _service_terms(
    name: str,
    services: Dict[str, Dict[str, Any]],
    groups: Dict[str, List[str]],
    unresolved: List[str],
    seen: Set[str],
) -> List[ServiceTerm]:
    """Services behind a name: an object, a group (groups may nest) or a predefined one."""
    if name in seen:
        return []
    seen.add(name)
    if name in services:
        svc = services[name]
        proto = proto_from_name(svc["proto"])
        dst = _parse_ports(svc.get("port") or "")
        src = _parse_ports(svc.get("source_port") or "")
        return [ServiceTerm(
            protos=None if proto is None else frozenset({proto}),
            dst_ports=PortSet.from_list(dst) if dst else None,
            src_ports=PortSet.from_list(src) if src else None)]
    if name in groups:
        return [t for m in groups[name]
                for t in _service_terms(m, services, groups, unresolved, seen)]
    if name.lower() in _PANOS_BUILTIN_SERVICES:
        proto, ports = _PANOS_BUILTIN_SERVICES[name.lower()]
        return [ServiceTerm(protos=None if proto is None else frozenset({proto}), dst_ports=ports)]
    if name not in unresolved:
        unresolved.append(name)
    return []


def _parse_set_cli(content: str) -> Dict[str, Any]:
    """Parse PAN-OS `set ...` lines into normalized intermediate structures."""
    hostname = ""
    addresses: Dict[str, str] = {}
    address_groups: Dict[str, List[str]] = {}
    services: Dict[str, Dict[str, str]] = {}
    service_groups: Dict[str, List[str]] = {}
    zones: Dict[str, List[str]] = {}
    interfaces: Dict[str, Dict[str, Any]] = {}
    rules_by_name: Dict[str, Dict[str, Any]] = {}
    rule_order: List[str] = []
    nat_by_name: Dict[str, Dict[str, Any]] = {}
    static_routes: Dict[Tuple[str, str], Dict[str, Any]] = {}
    profile_groups: Dict[str, Dict[str, List[str]]] = {}
    remote_log = False
    intrazone_default = "allow"

    for raw in (content or "").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or not s.lower().startswith("set "):
            continue
        try:
            raw_toks = shlex.split(s)
        except ValueError:
            raw_toks = s.split()
        toks = [t for t in raw_toks if t not in ("[", "]")]
        # Shared objects are used by name exactly like those of a vsys.
        if len(toks) > 2 and toks[1] == "shared" and toks[2] in (
                "address", "address-group", "service", "service-group"):
            del toks[1]
        if len(toks) < 3:
            continue

        # set deviceconfig system hostname FW-PA-01
        if len(toks) >= 5 and toks[1] == "deviceconfig" and toks[2] == "system" and toks[3] == "hostname":
            hostname = toks[4]
            continue

        # set address <name> ip-netmask|ip-range|fqdn <val>
        if toks[1] == "address" and len(toks) >= 5 and toks[3] in ("ip-netmask", "ip-range", "fqdn"):
            addresses[toks[2]] = toks[4]
            continue

        # set address-group <name> static [ m1 m2 ]
        if toks[1] == "address-group" and len(toks) >= 5 and toks[3] == "static":
            address_groups.setdefault(toks[2], []).extend(toks[4:])
            continue

        # set service <name> protocol tcp|udp port|source-port <spec>
        if (toks[1] == "service" and len(toks) >= 7 and toks[3] == "protocol"
                and toks[5] in ("port", "source-port")):
            svc = services.setdefault(toks[2], {"proto": toks[4].lower(), "port": ""})
            svc[toks[5].replace("-", "_")] = toks[6]
            continue

        # set rulebase default-security-rules rules intrazone-default action deny
        if (toks[1:3] == ["rulebase", "default-security-rules"]
                and toks[-3:-1] == ["intrazone-default", "action"]):
            intrazone_default = toks[-1].lower()
            continue

        # set service-group <name> members [ s1 s2 ]
        if toks[1] == "service-group" and len(toks) >= 5 and toks[3] == "members":
            service_groups.setdefault(toks[2], []).extend(toks[4:])
            continue

        # set zone <z> network layer3|layer2 [ if1 if2 ]
        if toks[1] == "zone" and len(toks) >= 6 and toks[3] == "network":
            zname = toks[2]
            ifaces = toks[5:]
            zones.setdefault(zname, []).extend(ifaces)
            for ifn in ifaces:
                interfaces.setdefault(ifn, {})["zone"] = zname
            continue

        # set network interface ethernet <if> layer3 [units <unit>] ip <ip/cidr>
        if toks[1] == "network" and toks[2] == "interface":
            if toks[-2:] == ["link-state", "down"] and len(toks) >= 7:
                interfaces.setdefault(toks[4], {})["shutdown"] = True
            elif "ip" in toks:
                ip_idx = toks.index("ip")
                if ip_idx + 1 < len(toks):
                    ip_cidr = toks[ip_idx + 1]
                    if "units" in toks:
                        u_idx = toks.index("units")
                        ifname = toks[u_idx + 1] if u_idx + 1 < len(toks) else toks[4]
                    elif len(toks) >= 5:
                        ifname = toks[4]
                    else:
                        ifname = ""
                    if ifname:
                        interfaces.setdefault(ifname, {})["ip_cidr"] = ip_cidr
            continue

        # set network virtual-router <vr> interface [ if1 if2 ]
        if toks[1:3] == ["network", "virtual-router"] and toks[4:5] == ["interface"]:
            for ifn in toks[5:]:
                interfaces.setdefault(ifn, {})["vrf"] = "" if toks[3] == "default" else toks[3]
            continue

        # set network virtual-router <vr> routing-table ip static-route <name> destination|nexthop|interface|metric ...
        if toks[1] == "network" and toks[2] == "virtual-router" and "static-route" in toks:
            vr = toks[3]
            vrf = "" if vr in ("default", "") else vr
            sr_idx = toks.index("static-route")
            if sr_idx + 2 < len(toks):
                sr_name = toks[sr_idx + 1]
                key = (vrf, sr_name)
                sr = static_routes.setdefault(key, {"name": sr_name, "vrf": vrf, "metric": 10})
                i = sr_idx + 2
                while i < len(toks):
                    attr = toks[i]
                    if attr == "destination" and i + 1 < len(toks):
                        sr["prefix"] = toks[i + 1]
                        i += 2
                    elif attr == "nexthop" and i + 2 < len(toks) and toks[i + 1] == "ip-address":
                        sr["next_hop"] = toks[i + 2]
                        i += 3
                    elif attr == "nexthop" and i + 1 < len(toks) and toks[i + 1] == "discard":
                        sr["discard"] = True
                        i += 2
                    elif attr == "interface" and i + 1 < len(toks):
                        sr["interface"] = toks[i + 1]
                        i += 2
                    elif attr == "metric" and i + 1 < len(toks) and toks[i + 1].isdigit():
                        sr["metric"] = int(toks[i + 1])
                        i += 2
                    else:
                        i += 1
            continue

        # set rulebase security rules <name> <field> <val...>
        if toks[1] == "rulebase" and toks[2] == "security" and len(toks) >= 6 and toks[3] == "rules":
            rname = toks[4]
            if rname not in rules_by_name:
                rule_order.append(rname)
                rules_by_name[rname] = {
                    "name": rname, "disabled": False, "action": "permit",
                    "from": [], "to": [], "source": [], "destination": [],
                    "service": [], "application": [], "raw_lines": [],
                    "log_start": "no", "log_end": "yes", "log_setting": "",
                    "profile_group": "", "profiles": {},
                }
            r = rules_by_name[rname]
            r["raw_lines"].append(s)
            fld = toks[5]
            vals = toks[6:]
            if fld == "action" and vals:
                r["action"] = "permit" if vals[0].lower() == "allow" else "deny"
            elif fld == "disabled" and vals:
                r["disabled"] = vals[0].lower() == "yes"
            elif fld in ("from", "to", "source", "destination", "service", "application"):
                r[fld].extend(vals)
            elif fld in ("log-start", "log-end") and vals:
                r[fld.replace("-", "_")] = vals[0].lower()
            elif fld == "log-setting" and vals:
                r["log_setting"] = vals[0]
            elif fld == "profile-setting" and len(vals) >= 2 and vals[0] == "group":
                r["profile_group"] = vals[1]
            elif (fld == "profile-setting" and len(vals) >= 3 and vals[0] == "profiles"
                  and vals[1] in PANOS_PROFILE_TYPES):
                r["profiles"].setdefault(vals[1], []).extend(vals[2:])
            continue

        # set [shared] profile-group <name> <type> <member...>
        pg = toks[2:] if toks[1] == "shared" else toks[1:]
        if len(pg) >= 4 and pg[0] == "profile-group" and pg[2] in PANOS_PROFILE_TYPES:
            profile_groups.setdefault(pg[1], {}).setdefault(pg[2], []).extend(pg[3:])
            continue

        # Off-box log destinations: [shared] log-settings syslog <p> server <s> ...,
        # deviceconfig system panorama-server <ip> | panorama local-panorama panorama-server <ip>.
        if (pg[:2] == ["log-settings", "syslog"] and "server" in pg) or (
                toks[1:3] == ["deviceconfig", "system"] and "panorama-server" in toks):
            remote_log = True
            continue

        # set rulebase nat rules <name> ...
        if toks[1] == "rulebase" and toks[2] == "nat" and len(toks) >= 6 and toks[3] == "rules":
            nname = toks[4]
            nr = nat_by_name.setdefault(nname, {
                "name": nname, "disabled": False, "from": [], "to": [],
                "source": [], "destination": [], "dnat": "", "snat": "",
            })
            fld = toks[5]
            vals = toks[6:]
            if fld == "disabled" and vals:
                nr["disabled"] = vals[0].lower() == "yes"
            elif fld in ("from", "to", "source", "destination"):
                nr[fld].extend(vals)
            elif fld == "destination-translation" and "translated-address" in vals:
                idx = vals.index("translated-address")
                if idx + 1 < len(vals):
                    nr["dnat"] = vals[idx + 1]
            elif fld == "source-translation":
                if "translated-address" in vals:
                    idx = vals.index("translated-address")
                    if idx + 1 < len(vals):
                        nr["snat"] = vals[idx + 1]
                elif "interface" in vals:
                    idx = vals.index("interface")
                    if idx + 1 < len(vals):
                        nr["snat"] = vals[idx + 1]
            continue

    return {
        "hostname": hostname,
        "addresses": addresses,
        "address_groups": address_groups,
        "services": services,
        "service_groups": service_groups,
        "zones": zones,
        "interfaces": interfaces,
        "security_rules": [rules_by_name[n] for n in rule_order],
        "nat_rules": list(nat_by_name.values()),
        "static_routes": list(static_routes.values()),
        "profile_groups": profile_groups,
        "remote_log": remote_log,
        "intrazone_default": intrazone_default,
    }


def parse_panos_config(content: str) -> PanOSPolicyEnvironment:
    """Parse PAN-OS config (XML `<config>` or CLI `set ...`) into PanOSPolicyEnvironment."""
    text = (content or "").strip()
    if text.startswith("<"):
        raw = parse_panos_xml_config(text)
    else:
        raw = _parse_set_cli(as_set(text))

    env = PanOSPolicyEnvironment(
        hostname=raw.get("hostname") or "",
        zones=raw.get("zones") or {},
        interfaces=raw.get("interfaces") or {},
        address_groups=raw.get("address_groups") or {},
        services=raw.get("services") or {},
        service_groups=raw.get("service_groups") or {},
        nat_rules=raw.get("nat_rules") or [],
        remote_log=bool(raw.get("remote_log")),
    )
    for zname, ifaces in env.zones.items():
        for ifn in ifaces:
            env.iface_to_zone[ifn.lower()] = zname

    if (raw.get("intrazone_default") or "allow") == "allow":
        env.intrazone_permit = set(env.zones)

    # Resolve address objects
    for name, val in (raw.get("addresses") or {}).items():
        cubes = _addr_cubes(val)
        if cubes:
            env.addresses[name] = cubes

    # Route table (connected + static)
    routes: List[Route] = []
    for ifname, info in env.interfaces.items():
        ip_cidr = info.get("ip_cidr") or ""
        if not ip_cidr:
            continue
        try:
            net = ipaddress.ip_network(ip_cidr, strict=False)
            info["ip"] = str(ipaddress.ip_interface(ip_cidr).ip)
            info["network"] = str(net)
            # A subinterface is down with its port.
            if (env.interfaces.get(ifname.split(".")[0]) or {}).get("shutdown"):
                info["shutdown"] = True
            if isinstance(net, ipaddress.IPv4Network) and not info.get("shutdown"):
                routes.append(Route(
                    prefix=str(net),
                    prefix_cube=Cube.from_cidr(str(net.network_address), net.prefixlen),
                    interface=ifname,
                    source="connected",
                    distance=0,
                    vrf=info.get("vrf") or "",
                ))
        except ValueError:
            pass
    for sr in raw.get("static_routes") or []:
        pfx = sr.get("prefix")
        if pfx:
            try:
                net = ipaddress.ip_network(pfx, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    routes.append(Route(
                        prefix=str(net),
                        prefix_cube=Cube.from_cidr(str(net.network_address), net.prefixlen),
                        next_hop=sr.get("next_hop") or None,
                        interface="discard" if sr.get("discard") else sr.get("interface") or "",
                        source="discard" if sr.get("discard") else "static",
                        distance=int(sr.get("metric") or 10),
                        vrf=sr.get("vrf") or "",
                    ))
            except ValueError:
                pass
    env.route_table = RouteTable(routes=routes)
    for r in routes:
        r.interface = env.route_table.static_egress(r)

    # NAT rules -> VIP dictionary (for DNAT in path_trace)
    for nr in env.nat_rules:
        if nr.get("disabled") or not nr.get("dnat"):
            continue
        dsts = nr.get("destination") or []
        ext_spec = dsts[0] if dsts and dsts[0] != "any" else ""
        if ext_spec in env.addresses and env.addresses[ext_spec]:
            c = env.addresses[ext_spec][0]
            if c.is_exact():
                ext_spec = int_to_ip(c.value)
        elif "/" in ext_spec and ext_spec.endswith("/32"):
            ext_spec = ext_spec.split("/", 1)[0]
        mapped = nr["dnat"]
        if mapped in env.addresses and env.addresses[mapped]:
            c = env.addresses[mapped][0]
            if c.is_exact():
                mapped = int_to_ip(c.value)
        elif "/" in mapped and mapped.endswith("/32"):
            mapped = mapped.split("/", 1)[0]
        if ext_spec and mapped:
            env.vips[nr["name"]] = {"name": nr["name"], "extip": ext_spec, "mappedip": mapped, "extintf": "any"}

    # Build security rules
    for sr in raw.get("security_rules") or []:
        r_unres: List[str] = []
        src_cubes = _resolve_addr_list(sr.get("source") or [], env.addresses, env.address_groups, r_unres)
        dst_cubes = _resolve_addr_list(sr.get("destination") or [], env.addresses, env.address_groups, r_unres)

        svc_names = sr.get("service") or ["application-default"]
        terms: List[ServiceTerm] = []
        for sn in svc_names:
            terms.extend(_service_terms(sn, env.services, env.service_groups, r_unres, set()))

        in_zones = set(sr.get("from") or [])
        out_zones = set(sr.get("to") or [])
        in_set = None if (not in_zones or any(z.lower() == "any" for z in in_zones)) else in_zones
        out_set = None if (not out_zones or any(z.lower() == "any" for z in out_zones)) else out_zones

        nquals: List[str] = []
        apps = [a for a in (sr.get("application") or []) if a.lower() != "any"]
        if apps:
            nquals.append(f"app:{','.join(apps)}")

        fs = FieldSet(
            src_ips=[Cube.any()] if r_unres else src_cubes,
            dst_ips=[Cube.any()] if r_unres else dst_cubes,
            **service_fields([] if r_unres else terms),
            ingress_intfs=in_set,
            egress_intfs=out_set,
            opaque=bool(r_unres),
            narrowing_quals=tuple(nquals),
        )
        raw_text = "\n".join(sr.get("raw_lines") or [f"security rule {sr['name']} action {sr['action']}"])
        group = sr.get("profile_group") or ""
        profiles = dict((raw.get("profile_groups") or {}).get(group) or {})
        profiles.update(sr.get("profiles") or {})
        env.policy_ips[sr["name"]] = {
            "profiles": profiles, "profile_group": group,
            # Group defined elsewhere (Panorama shared): contents unknown, not empty.
            "group_unresolved": bool(group) and group not in (raw.get("profile_groups") or {}),
            "log_start": sr.get("log_start") or "no",
            "log_end": sr.get("log_end") or "yes",
            "log_setting": sr.get("log_setting") or "",
        }
        env.policy_names[sr["name"]] = {
            "srcintf": list(sr.get("from") or []), "dstintf": list(sr.get("to") or []),
            "srcaddr": list(sr.get("source") or []), "dstaddr": list(sr.get("destination") or []),
            "service": list(svc_names), "application": list(sr.get("application") or [])}
        env.policies.append(Rule(
            id=sr["name"],
            name=sr["name"],
            action="unknown" if r_unres else sr["action"],
            fields=fs,
            disabled=bool(sr.get("disabled")),
            raw_text=raw_text,
            unresolved=r_unres,
        ))
        for u in r_unres:
            if u not in env.unresolved:
                env.unresolved.append(u)

    return env
