# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""FortiOS (FortiGate) policy, address, service, interface and route resolution.

Extracts firewall policies, custom and factory address objects, address groups,
custom and factory services, service groups, connected interface subnets, and
static routes from FortiOS configurations. Pure with zero I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from fw_analyzers.fortios import _forti_get, _forti_set1, _forti_tokens, _forti_tree
from services.policy_test.builtins import lookup_builtin_address, lookup_builtin_service
from services.policy_test.model import (
    Cube, FieldSet, Flow, PortSet, Route, RouteTable, Rule, RuleSet,
    int_to_ip, ip_to_int, mask_to_prefix_len, proto_from_name,
)


# Policy flags that INVERT the address or service match. Ignoring one does
# not widen the rule, it points it at the complement of the set we built.
_NEGATE_KEYS = ("srcaddr-negate", "dstaddr-negate", "service-negate",
                "internet-service-negate", "internet-service-src-negate")

# Policy conditions that further restrict the match and are not evaluated
# offline. Same reasoning as the IOS trailing qualifiers: unmodelled means
# wider here than on the box, so the policy must not claim to cover another.
_NARROWING_KEYS = ("groups", "users", "fsso-groups", "application",
                   "app-category", "app-group", "url-category")


_IPS_NARROWING_KEYS = ("rule", "severity", "protocol", "os", "application", "location")


def _is_ip(tok: str) -> bool:
    parts = tok.split('.')
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


@dataclass
class FortiOSPolicyEnvironment:
    """Full extracted policy and routing environment from FortiOS config."""
    policies: List[Rule] = field(default_factory=list)
    route_table: RouteTable = field(default_factory=RouteTable)
    interfaces: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    addresses: Dict[str, List[Cube]] = field(default_factory=dict)
    services: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    vips: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    ippools: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    iface_to_zone: Dict[str, str] = field(default_factory=dict)
    policy_routes: List[Dict[str, Any]] = field(default_factory=list)
    policy_nat_pools: Dict[str, List[str]] = field(default_factory=dict)
    policy_dst_names: Dict[str, List[str]] = field(default_factory=dict)
    # Policy id -> object names as written: srcintf, dstintf, srcaddr, dstaddr, service.
    policy_names: Dict[str, Dict[str, List[str]]] = field(default_factory=dict)
    # 'config ips sensor': sensor name -> entries {id, cve: [CVE ids], action, status}.
    ips_sensors: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    # Policy id -> {"utm_status": bool, "ips_sensor": name or "", "logtraffic",
    # and the av/webfilter/dnsfilter/application/ssl-ssh profile names, "schedule"}.
    policy_ips: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    unresolved: List[str] = field(default_factory=list)
    # SSL-VPN tunnel-mode address pools (address object names) and whether
    # 'config vpn ssl settings' or an ssl.* policy interface exists at all.
    ssl_vpn_pools: List[str] = field(default_factory=list)
    ssl_vpn_present: bool = False


def parse_port_ranges(spec: str) -> List[Tuple[int, int]]:
    """Parse a FortiOS portrange spec into destination-port intervals.

    The syntax is ``dst[-dst][:src[-src]]``: ``80:8080`` means destination 80
    from source 8080, NOT the range 80-8080. Treating ':' as a range separator
    turned a single-port service into thousands of ports, and a spec whose
    source half carried a range ('443:1024-65535') parsed to nothing at all —
    which the caller then read as "no port constraint" and widened to ANY.

    Only the destination half is returned: the callers bind the result to
    ``dst_ports`` and ignore source ports entirely.
    """
    intervals: List[Tuple[int, int]] = []
    if not spec:
        return intervals

    for chunk in spec.split():
        dst_half = chunk.split(':', 1)[0]
        for sub in dst_half.split(','):
            sub = sub.strip()
            if not sub:
                continue
            if '-' in sub:
                parts = sub.split('-', 1)
                try:
                    p1, p2 = int(parts[0]), int(parts[1])
                    intervals.append((min(p1, p2), max(p1, p2)))
                except Exception:
                    pass
            elif sub.isdigit():
                p = int(sub)
                intervals.append((p, p))
    return intervals


def _collect_policy_address(name: str, pid: Any, env: FortiOSPolicyEnvironment,
                            out: List[Cube], unresolved: List[str]) -> None:
    """Append the cubes of address object ``name`` to ``out``.

    Three outcomes, and the middle one is the reason this is not inline. An
    object that is DEFINED but resolves to zero cubes — an FQDN, a dynamic or
    geography object, an address group whose members are all of those — is not
    an object covering nothing. It is an object whose coverage cannot be known
    from a backup. Contributing nothing silently left the cube list empty, and
    the caller's ``or [Cube.any()]`` fallback then widened the policy to every
    address on the internet: a policy restricted to one vendor portal answered
    PERMIT for an arbitrary destination, with no warning attached.
    """
    builtin = lookup_builtin_address(name)
    if builtin is not None:
        out.extend(builtin)
        return
    if name in env.addresses:
        cubes = env.addresses[name]
        if cubes:
            out.extend(cubes)
        else:
            unresolved.append(
                f"address '{name}' referenced by policy {pid} cannot be resolved "
                "offline (FQDN, dynamic or geography object)")
        return
    vip = env.vips.get(name)
    if vip and _is_ip(vip.get("mappedip", "")):
        out.append(Cube.from_ip(vip["mappedip"]))
        return
    unresolved.append(f"address '{name}' referenced by policy {pid} is not defined")


def parse_fortios_config(config_text: str) -> FortiOSPolicyEnvironment:
    """Parse FortiOS config text into FortiOSPolicyEnvironment."""
    root = _forti_tree(config_text or "")
    env = FortiOSPolicyEnvironment()

    # 1. Parse custom firewall addresses
    addr_node = _forti_get(root, "firewall address")
    raw_addresses: Dict[str, List[Cube]] = {}
    if addr_node:
        for name, entry in addr_node.get("children", {}).items():
            sets = entry.get("sets", {})
            atype = sets.get("type", ["ipmask"])[0].lower()
            if atype == "ipmask":
                subnet = sets.get("subnet", [])
                if len(subnet) >= 2 and _is_ip(subnet[0]) and _is_ip(subnet[1]):
                    try:
                        cube = Cube.from_netmask(subnet[0], subnet[1])
                        raw_addresses[name] = [cube]
                    except Exception:
                        pass
                elif len(subnet) == 1 and "/" in subnet[0]:
                    ip_part, pfx_part = subnet[0].split("/", 1)
                    if _is_ip(ip_part) and pfx_part.isdigit():
                        raw_addresses[name] = [Cube.from_cidr(ip_part, int(pfx_part))]
            elif atype == "iprange":
                # Start and end IP
                start_ip = _forti_set1(entry, "start-ip")
                end_ip = _forti_set1(entry, "end-ip")
                if _is_ip(start_ip) and _is_ip(end_ip):
                    # We can represent exact or best-effort cubes for range
                    try:
                        s_int, e_int = ip_to_int(start_ip), ip_to_int(end_ip)
                        # If single IP:
                        if s_int == e_int:
                            raw_addresses[name] = [Cube.from_ip(start_ip)]
                        else:
                            # Generate covering cubes
                            cubes = []
                            for net in ipaddress.summarize_address_range(
                                ipaddress.IPv4Address(s_int), ipaddress.IPv4Address(e_int)
                            ):
                                cubes.append(Cube.from_cidr(str(net.network_address), net.prefixlen))
                            raw_addresses[name] = cubes
                    except Exception:
                        pass
            elif atype == "fqdn":
                # FQDN cannot be resolved offline -> mark as unresolved / empty
                raw_addresses[name] = []

    # 2. Parse firewall address groups (recursive resolution)
    addrgrp_node = _forti_get(root, "firewall addrgrp")
    addr_groups_raw: Dict[str, List[str]] = {}
    if addrgrp_node:
        for name, entry in addrgrp_node.get("children", {}).items():
            members = entry.get("sets", {}).get("member", [])
            addr_groups_raw[name] = list(members)

    resolved_addresses: Dict[str, List[Cube]] = dict(raw_addresses)
    for gname, members in addr_groups_raw.items():
        all_cubes: List[Cube] = []
        seen = {gname}
        queue = list(members)
        while queue:
            m = queue.pop(0)
            if m in seen:
                continue
            seen.add(m)
            # Check builtin first, then raw_addresses, then addr_groups
            b_cubes = lookup_builtin_address(m)
            if b_cubes is not None:
                all_cubes.extend(b_cubes)
            elif m in raw_addresses:
                all_cubes.extend(raw_addresses[m])
            elif m in addr_groups_raw:
                queue.extend(addr_groups_raw[m])
        resolved_addresses[gname] = all_cubes

    env.addresses = resolved_addresses

    # 3. Parse custom services
    svc_node = _forti_get(root, "firewall service custom")
    raw_services: Dict[str, Dict[str, Any]] = {}
    if svc_node:
        for name, entry in svc_node.get("children", {}).items():
            sets = entry.get("sets", {})
            protocol = _forti_set1(entry, "protocol", "TCP/UDP/SCTP").upper()
            tcp_range = _forti_set1(entry, "tcp-portrange")
            udp_range = _forti_set1(entry, "udp-portrange")
            proto_num = _forti_set1(entry, "protocol-number")

            if protocol == "IP" and proto_num:
                try:
                    p_num = int(proto_num)
                    raw_services[name] = {"protos": {p_num}, "dst_ports": None,
                                          "icmp_types": None}
                except Exception:
                    pass
            elif protocol == "ICMP":
                # 'set icmptype 8' is the FortiOS spelling of the Cisco 'echo'
                # keyword, and it matters for the same reason: a service that
                # names one message does not cover another. Left unread, two
                # ICMP services collapse into one and the shadow detector
                # reports a redundancy that does not exist.
                icmptype = _forti_set1(entry, "icmptype")
                svc_icmp: Optional[Set[int]] = None
                if icmptype.isdigit():
                    svc_icmp = {int(icmptype)}
                raw_services[name] = {"protos": {1}, "dst_ports": None,
                                      "icmp_types": svc_icmp}
            else:
                protos: Set[int] = set()
                ports: List[Tuple[int, int]] = []
                if tcp_range:
                    protos.add(6)
                    ports.extend(parse_port_ranges(tcp_range))
                if udp_range:
                    protos.add(17)
                    ports.extend(parse_port_ranges(udp_range))
                if not protos:
                    protos = {6, 17}
                raw_services[name] = {
                    "protos": protos if protos else None,
                    "dst_ports": ports if ports else None,
                    "icmp_types": None,
                }

    # 4. Parse service groups
    svcgrp_node = _forti_get(root, "firewall service group")
    svc_groups_raw: Dict[str, List[str]] = {}
    if svcgrp_node:
        for name, entry in svcgrp_node.get("children", {}).items():
            members = entry.get("sets", {}).get("member", [])
            svc_groups_raw[name] = list(members)

    resolved_services: Dict[str, Dict[str, Any]] = dict(raw_services)
    for gname, members in svc_groups_raw.items():
        all_protos: Set[int] = set()
        all_ports: List[Tuple[int, int]] = []
        all_icmp: Set[int] = set()
        any_proto = False
        any_ports = False
        any_icmp = False

        seen = {gname}
        queue = list(members)
        while queue:
            m = queue.pop(0)
            if m in seen:
                continue
            seen.add(m)
            b_svc = lookup_builtin_service(m)
            svc_def = b_svc if b_svc is not None else raw_services.get(m)
            if svc_def is not None:
                if svc_def["protos"] is None:
                    any_proto = True
                else:
                    all_protos.update(svc_def["protos"])
                if svc_def["dst_ports"] is None:
                    any_ports = True
                else:
                    all_ports.extend(svc_def["dst_ports"])
                if svc_def.get("icmp_types") is None:
                    any_icmp = True
                else:
                    all_icmp.update(svc_def["icmp_types"])
            elif m in svc_groups_raw:
                queue.extend(svc_groups_raw[m])

        resolved_services[gname] = {
            "protos": None if any_proto else (all_protos if all_protos else None),
            "dst_ports": None if any_ports else (all_ports if all_ports else None),
            "icmp_types": None if any_icmp else (all_icmp if all_icmp else None),
        }

    env.services = resolved_services

    # 5. Parse system interfaces
    intf_node = _forti_get(root, "system interface")
    connected_routes: List[Route] = []
    if intf_node:
        for name, entry in intf_node.get("children", {}).items():
            sets = entry.get("sets", {})
            ip_tokens = sets.get("ip", [])
            status = _forti_set1(entry, "status", "up").lower()
            alias = _forti_set1(entry, "alias", "")
            vrf = _forti_set1(entry, "vrf", "")
            role = _forti_set1(entry, "role", "").lower()
            itype = _forti_set1(entry, "type", "").lower()
            if len(ip_tokens) >= 2 and _is_ip(ip_tokens[0]) and _is_ip(ip_tokens[1]):
                ip_str, mask_str = ip_tokens[0], ip_tokens[1]
                iface_info = {
                    "name": name,
                    "ip": ip_str,
                    "mask": mask_str,
                    "status": status,
                    "alias": alias,
                    "vrf": vrf,
                    "role": role,
                    "type": itype,
                }
                env.interfaces[name] = iface_info

                if status == "up" and ip_str != "0.0.0.0":
                    try:
                        p_cube = Cube.from_netmask(ip_str, mask_str)
                        pfx_len = mask_to_prefix_len(p_cube.mask) or 24
                        pfx_str = f"{int_to_ip(p_cube.value)}/{pfx_len}"
                        connected_routes.append(Route(
                            prefix=pfx_str,
                            prefix_cube=p_cube,
                            next_hop=None,
                            interface=name,
                            source="connected",
                            distance=0,
                            vrf=vrf,
                        ))
                    except Exception:
                        pass

    # 5a. Map interfaces to zones and SD-WAN zones
    zone_node = _forti_get(root, "system zone")
    if zone_node:
        for zname, zentry in zone_node.get("children", {}).items():
            for member in zentry.get("sets", {}).get("interface", []):
                if member:
                    env.iface_to_zone[member.lower()] = zname
    sdwan_node = _forti_get(root, "system sdwan")
    if sdwan_node:
        members_node = sdwan_node.get("children", {}).get("members") or {}
        for _mid, mentry in members_node.get("children", {}).items():
            intf_name = _forti_set1(mentry, "interface")
            if intf_name:
                env.iface_to_zone[intf_name.lower()] = _forti_set1(mentry, "zone") or "virtual-wan-link"
    vwl_node = _forti_get(root, "system virtual-wan-link")
    if vwl_node:
        members_node = vwl_node.get("children", {}).get("members") or {}
        for _mid, mentry in members_node.get("children", {}).items():
            intf_name = _forti_set1(mentry, "interface")
            if intf_name:
                env.iface_to_zone.setdefault(intf_name.lower(), "virtual-wan-link")

    # 5b. Parse Virtual IPs (DNAT) and IP Pools (SNAT) before policies
    vip_node = _forti_get(root, "firewall vip")
    if vip_node:
        for vname, entry in vip_node.get("children", {}).items():
            extip = _forti_set1(entry, "extip")
            mappedip = _forti_set1(entry, "mappedip")
            if extip and mappedip:
                env.vips[vname] = {
                    "name": vname,
                    "extip": extip,
                    "mappedip": mappedip,
                    "extintf": _forti_set1(entry, "extintf", "any"),
                    "portforward": _forti_set1(entry, "portforward", "disable").lower() == "enable",
                    "extport": _forti_set1(entry, "extport", ""),
                    "mappedport": _forti_set1(entry, "mappedport", ""),
                    "protocol": _forti_set1(entry, "protocol", "tcp").lower(),
                }

    pool_node = _forti_get(root, "firewall ippool")
    if pool_node:
        for pname, entry in pool_node.get("children", {}).items():
            startip = _forti_set1(entry, "startip")
            endip = _forti_set1(entry, "endip") or startip
            if startip:
                env.ippools[pname] = {
                    "name": pname,
                    "type": _forti_set1(entry, "type", "overload"),
                    "startip": startip,
                    "endip": endip,
                }

    # 6. Parse static routes
    static_node = _forti_get(root, "router static")
    static_routes: List[Route] = []
    if static_node:
        for rid, entry in static_node.get("children", {}).items():
            sets = entry.get("sets", {})
            status = _forti_set1(entry, "status", "enable").lower()
            if status == "disable" or _forti_set1(entry, "blackhole", "disable").lower() == "enable":
                continue

            gw = _forti_set1(entry, "gateway")
            device = _forti_set1(entry, "device") or _forti_set1(entry, "sdwan-zone")
            if not device and _forti_set1(entry, "sdwan", "disable").lower() == "enable":
                device = "virtual-wan-link"
            distance = int(_forti_set1(entry, "distance", "10") or 10)
            vrf = _forti_set1(entry, "vrf", "")

            dst_cubes: List[Cube] = []
            if "dst" in sets:
                dst = sets["dst"]
                if len(dst) >= 2 and _is_ip(dst[0]) and _is_ip(dst[1]):
                    try:
                        dst_cubes = [Cube.from_netmask(dst[0], dst[1])]
                    except Exception:
                        dst_cubes = []
            else:
                dstaddr_name = _forti_set1(entry, "dstaddr")
                if dstaddr_name:
                    b_cubes = lookup_builtin_address(dstaddr_name)
                    if b_cubes is not None:
                        dst_cubes = list(b_cubes)
                    else:
                        dst_cubes = list(env.addresses.get(dstaddr_name) or [])
                else:
                    dst_cubes = [Cube.any()]

            egress_intf = device
            if gw and not egress_intf:
                try:
                    gw_int = ip_to_int(gw)
                    matched = next((cr for cr in connected_routes if cr.prefix_cube.contains_ip(gw_int)), None)
                    if matched:
                        egress_intf = matched.interface
                except Exception:
                    pass

            for p_cube in dst_cubes:
                pfx_len = mask_to_prefix_len(p_cube.mask) or 0
                pfx_str = f"{int_to_ip(p_cube.value)}/{pfx_len}"
                static_routes.append(Route(
                    prefix=pfx_str,
                    prefix_cube=p_cube,
                    next_hop=gw or None,
                    interface=egress_intf,
                    source="static",
                    distance=distance,
                    vrf=vrf,
                ))

    # 6b. Parse policy routes (PBR)
    pbr_node = _forti_get(root, "router policy")
    if pbr_node:
        for pid, entry in pbr_node.get("children", {}).items():
            sets = entry.get("sets", {})
            src_toks = sets.get("src") or sets.get("srcaddr") or []
            dst_toks = sets.get("dst") or sets.get("dstaddr") or []

            def _pbr_items(toks):
                items = []
                i = 0
                while i < len(toks):
                    if (i + 1 < len(toks) and _is_ip(toks[i])
                            and _is_ip(toks[i + 1])):
                        c = Cube.from_netmask(toks[i], toks[i + 1])
                        pl = mask_to_prefix_len(c.mask) or 0
                        items.append(f"{int_to_ip(c.value)}/{pl}")
                        i += 2
                    else:
                        items.append(toks[i])
                        i += 1
                return items

            seq_val = int(pid) if str(pid).isdigit() else len(env.policy_routes) + 1
            env.policy_routes.append({
                "seq": seq_val,
                "enabled": _forti_set1(entry, "status", "enable").lower() == "enable",
                "permit": _forti_set1(entry, "action", "permit").lower() == "permit",
                "input": list(sets.get("input-device") or []),
                "src": _pbr_items(src_toks),
                "dst": _pbr_items(dst_toks),
                "gateway": _forti_set1(entry, "gateway", ""),
                "output": _forti_set1(entry, "output-device", ""),
                "comment": _forti_set1(entry, "comments", ""),
            })

    # Dynamic routing check: ignore default empty redistribute shells.
    dyn_protocols: List[str] = []
    ospf = _forti_get(root, "router ospf")
    if ospf:
        rid = _forti_set1(ospf, "router-id", "")
        ochild = ospf.get("children", {})
        if (rid and rid != "0.0.0.0") or any(
            ochild.get(k, {}).get("children") for k in ("area", "network", "ospf-interface", "neighbor")
        ):
            dyn_protocols.append("ospf")
    bgp = _forti_get(root, "router bgp")
    if bgp:
        asn = _forti_set1(bgp, "as", "")
        rid = _forti_set1(bgp, "router-id", "")
        bchild = bgp.get("children", {})
        if (asn and asn != "0") or (rid and rid != "0.0.0.0") or any(
            bchild.get(k, {}).get("children")
            for k in ("neighbor", "neighbor-group", "neighbor-range", "network")
        ):
            dyn_protocols.append("bgp")
    env.route_table = RouteTable(
        routes=connected_routes + static_routes,
        dynamic_routing_present=bool(dyn_protocols),
        protocols=dyn_protocols,
    )

    # 6c. IPS sensors. Only the CVE list and the action are kept: an entry
    # selecting signatures by rule id, severity or OS cannot be tied to a CVE
    # offline, so its cve list stays empty.
    ips_node = _forti_get(root, "ips sensor")
    if ips_node:
        for sname, sentry in ips_node.get("children", {}).items():
            entries_node = sentry.get("children", {}).get("entries") or {}
            env.ips_sensors[sname] = [{
                "id": str(eid),
                "cve": [c.upper() for c in e.get("sets", {}).get("cve", [])],
                "action": _forti_set1(e, "action", "default").lower(),
                "status": _forti_set1(e, "status", "enable").lower(),
                # Extra filters narrow the entry to a subset of the CVE's
                # signatures, so it no longer proves the CVE is covered.
                "filtered": any(k in e.get("sets", {}) for k in _IPS_NARROWING_KEYS),
            } for eid, e in entries_node.get("children", {}).items()]

    # 7. Parse firewall policies in sequence order
    pol_node = _forti_get(root, "firewall policy")
    if pol_node:
        for pid, entry in pol_node.get("children", {}).items():
            sets = entry.get("sets", {})
            name = _forti_set1(entry, "name", "")
            action_raw = _forti_set1(entry, "action", "deny").lower()
            # 'accept' permits, an absent action denies. 'ipsec' is the legacy
            # policy-based VPN action: it forwards the traffic into a tunnel,
            # so reading it as a deny inverts the verdict on every flow the
            # policy carries.
            action = "permit" if action_raw == "accept" else "deny"
            status = _forti_set1(entry, "status", "enable").lower()
            disabled = (status == "disable")
            nat_raw = _forti_set1(entry, "nat", "disable").lower()
            nat_enabled = (nat_raw == "enable")

            srcintf_list = sets.get("srcintf", ["any"])
            dstintf_list = sets.get("dstintf", ["any"])
            srcaddr_list = sets.get("srcaddr", ["all"])
            dstaddr_list = sets.get("dstaddr", ["all"])
            service_list = sets.get("service", ["ALL"])
            if nat_enabled and _forti_set1(entry, "ippool", "disable").lower() == "enable":
                poolnames = list(sets.get("poolname") or [])
                if poolnames:
                    env.policy_nat_pools[str(pid)] = poolnames
            env.policy_dst_names[str(pid)] = list(dstaddr_list)
            env.policy_names[str(pid)] = {
                "srcintf": list(srcintf_list), "dstintf": list(dstintf_list),
                "srcaddr": list(srcaddr_list), "dstaddr": list(dstaddr_list),
                "service": list(service_list),
                "groups": list(sets.get("groups") or []), "users": list(sets.get("users") or [])}
            env.policy_ips[str(pid)] = {
                "utm_status": _forti_set1(entry, "utm-status", "disable").lower() == "enable",
                "ips_sensor": _forti_set1(entry, "ips-sensor", ""),
                # FortiOS default is 'utm': only sessions hitting a profile are logged.
                "logtraffic": _forti_set1(entry, "logtraffic", "utm").lower(),
                "av_profile": _forti_set1(entry, "av-profile", ""),
                "webfilter_profile": _forti_set1(entry, "webfilter-profile", ""),
                "dnsfilter_profile": _forti_set1(entry, "dnsfilter-profile", ""),
                "application_list": _forti_set1(entry, "application-list", ""),
                "ssl_ssh_profile": _forti_set1(entry, "ssl-ssh-profile", ""),
                "schedule": _forti_set1(entry, "schedule", "always"),
            }

            policy_unresolved: List[str] = []
            if action_raw == "ipsec":
                policy_unresolved.append(
                    f"policy {pid} uses the legacy 'ipsec' action: the traffic is "
                    "forwarded into a VPN tunnel, which is neither a plain accept nor a deny")

            # Ingress interfaces
            ingress_intfs = None if "any" in srcintf_list else set(srcintf_list)
            # Egress interfaces
            egress_intfs = None if "any" in dstintf_list else set(dstintf_list)

            # Source addresses
            src_cubes: List[Cube] = []
            for a in srcaddr_list:
                _collect_policy_address(a, pid, env, src_cubes, policy_unresolved)

            # Destination addresses
            dst_cubes: List[Cube] = []
            for a in dstaddr_list:
                _collect_policy_address(a, pid, env, dst_cubes, policy_unresolved)

            # Services
            pol_protos: Optional[Set[int]] = None
            pol_ports: Optional[List[Tuple[int, int]]] = None
            has_service = False
            service_protos: Set[int] = set()
            service_ports: List[Tuple[int, int]] = []
            service_icmp: Set[int] = set()
            any_proto = False
            any_port = False
            any_icmp_type = False

            for s in service_list:
                b_svc = lookup_builtin_service(s)
                s_def = b_svc if b_svc is not None else env.services.get(s)
                if s_def is not None:
                    has_service = True
                    if s_def["protos"] is None:
                        any_proto = True
                    else:
                        service_protos.update(s_def["protos"])
                    if s_def["dst_ports"] is None:
                        any_port = True
                    else:
                        service_ports.extend(s_def["dst_ports"])
                    if s_def.get("icmp_types") is None:
                        any_icmp_type = True
                    else:
                        service_icmp.update(s_def["icmp_types"])
                else:
                    policy_unresolved.append(f"service '{s}' referenced by policy {pid} is not defined")

            pol_icmp: Optional[Set[int]] = None
            if has_service:
                pol_protos = None if any_proto else (service_protos if service_protos else None)
                pol_ports = None if any_port else (service_ports if service_ports else None)
                pol_icmp = None if any_icmp_type else (service_icmp if service_icmp else None)

            # Check internet-service, both directions
            if (_forti_set1(entry, "internet-service") == "enable"
                    or sets.get("internet-service-name")
                    or _forti_set1(entry, "internet-service-src") == "enable"
                    or sets.get("internet-service-src-name")):
                policy_unresolved.append(f"policy {pid} references ISDB internet-service which cannot be resolved offline")

            # A negate flag inverts the match: the real policy covers the
            # COMPLEMENT of the address or service set assembled above. That
            # is not a narrower rule, it is a different one, so the policy is
            # undecidable here rather than merely imprecise.
            for neg_key in _NEGATE_KEYS:
                if _forti_set1(entry, neg_key) == "enable":
                    policy_unresolved.append(
                        f"policy {pid} sets {neg_key}: the match is inverted and cannot be modelled")

            # Conditions that restrict the policy and are not evaluated here.
            policy_narrowing: List[str] = []
            schedule = _forti_set1(entry, "schedule", "always")
            if schedule and schedule != "always":
                policy_narrowing.append(f"schedule {schedule}")
            for narrow_key in _NARROWING_KEYS:
                if sets.get(narrow_key):
                    policy_narrowing.append(narrow_key)
            if policy_narrowing:
                policy_unresolved.append(
                    f"policy {pid} condition not evaluated: " + ", ".join(policy_narrowing))

            field_set = FieldSet(
                src_ips=src_cubes if src_cubes else [Cube.any()],
                dst_ips=dst_cubes if dst_cubes else [Cube.any()],
                src_ports=None,
                dst_ports=PortSet.from_list(pol_ports) if pol_ports is not None else None,
                protos=pol_protos,
                icmp_types=pol_icmp,
                ingress_intfs=ingress_intfs,
                egress_intfs=egress_intfs,
                opaque=len(policy_unresolved) > 0,
                narrowing_quals=tuple(policy_narrowing),
            )

            raw_txt = f"edit {pid}\n" + "\n".join(f"  set {k} {' '.join(v)}" for k, v in sets.items())
            rule = Rule(
                id=str(pid),
                name=name,
                action="unknown" if policy_unresolved else action,
                fields=field_set,
                disabled=disabled,
                raw_text=raw_txt,
                nat_enabled=nat_enabled,
                unresolved=policy_unresolved,
            )
            env.policies.append(rule)
            if policy_unresolved:
                env.unresolved.extend(policy_unresolved)

    _parse_ssl_vpn(root, env)
    return env


def _parse_ssl_vpn(root: Dict[str, Any], env: FortiOSPolicyEnvironment) -> None:
    """SSL-VPN tunnel pools: 'vpn ssl settings' tunnel-ip-pools plus each
    tunnel-mode portal's ip-pools. With VPN configured and no pool named, the
    factory default SSLVPN_TUNNEL_ADDR1 applies when the backup defines it."""
    settings = _forti_get(root, "vpn ssl settings")
    pools: List[str] = list((settings or {}).get("sets", {}).get("tunnel-ip-pools") or [])
    for entry in ((_forti_get(root, "vpn ssl web portal") or {}).get("children") or {}).values():
        if _forti_set1(entry, "tunnel-mode", "disable").lower() == "enable":
            pools += entry.get("sets", {}).get("ip-pools") or []
    env.ssl_vpn_present = bool(settings) or any(
        i.lower().startswith("ssl.") for n in env.policy_names.values() for i in n["srcintf"])
    if env.ssl_vpn_present and not pools and "SSLVPN_TUNNEL_ADDR1" in env.addresses:
        pools = ["SSLVPN_TUNNEL_ADDR1"]
    env.ssl_vpn_pools = list(dict.fromkeys(pools))
