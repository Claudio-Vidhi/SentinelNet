# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Tenant Network Dossier: deterministic, backup-first summary of a tenant's
as-built L2, L3 and security posture for the Blueprint Dossier sub-tab.

Pure synthesis over existing backups and stored Blueprint observations:
never opens SSH/REST connections and never writes to the database.
"""

from __future__ import annotations

import ipaddress
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from ai import config_analyzer
from services import blueprint_store, inventory_manager, route_table, vlan_routing
from services.ip_investigation import CLEARTEXT_PORTS, OT_PORTS, RISKY_PORTS, scrub
from services.policy_test.fortios import parse_fortios_config
from services.policy_test.model import Cube, Rule, int_to_ip, mask_to_prefix_len
from services.policy_test.panos import parse_panos_config

# Uniform provenance tags attached to sections and items.
LIVE_CHECKED = "LIVE_CHECKED"
SNAPSHOT = "SNAPSHOT"
CONFIGURED_ONLY = "CONFIGURED_ONLY"
NOT_CHECKED_LIVE = "NOT_CHECKED_LIVE"
UNKNOWN = "UNKNOWN"
UNSUPPORTED_VENDOR = "UNSUPPORTED_VENDOR"

_SUPPORTED_CONFIG_TYPES = {"ios", "fortios", "panos"}
_PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 89: "OSPF"}
_VDOM_MARK_RE = re.compile(r"^#vdom=([A-Za-z0-9_-]{1,31})\s*$", re.MULTILINE)
_CACHE_LOCK = threading.Lock()
_DOSSIER_CACHE: Dict[str, Tuple[Tuple[Any, ...], Dict[str, Any]]] = {}


def _extract_section(content: str, header: str) -> str:
    """Extract body of a ``--- SHOW ... ---`` block appended to a backup."""
    m = re.search(
        rf"--- {re.escape(header)} ---\s*\n(.*?)(?=\n--- [A-Z]|\n===|\Z)",
        content or "",
        re.DOTALL | re.IGNORECASE,
    )
    return m.group(1) if m else ""


def parse_etherchannel_summary(content: str) -> List[Dict[str, Any]]:
    """Parse ``--- SHOW ETHERCHANNEL SUMMARY ---`` from a Cisco backup."""
    sec = _extract_section(content, "SHOW ETHERCHANNEL SUMMARY")
    if not sec:
        return []
    bundles: List[Dict[str, Any]] = []
    for m in re.finditer(
        r"^\s*(\d+)\s+(Po\d+)\(([A-Za-z]+)\)\s+(\S+)\s+(.*)$",
        sec,
        re.MULTILINE,
    ):
        group, po_name, po_flags, proto_raw, ports_raw = (
            m.group(1), m.group(2), m.group(3), m.group(4).strip(), m.group(5),
        )
        proto_low = proto_raw.lower()
        if "lacp" in proto_low:
            protocol = "LACP"
        elif "pagp" in proto_low:
            protocol = "PAgP"
        elif proto_raw in ("-", "none", "static"):
            protocol = "static"
        else:
            protocol = proto_raw or "unknown"

        po_up = ("U" in po_flags) and ("D" not in po_flags)
        members: List[Dict[str, str]] = []
        for port, fl in re.findall(r"(\S+?)\(([^)]+)\)", ports_raw):
            if "P" in fl:
                m_status = "bundled"
            elif "s" in fl or "S" in fl:
                m_status = "suspended"
            elif "I" in fl:
                m_status = "standalone"
            elif "D" in fl:
                m_status = "down"
            else:
                m_status = "other"
            members.append({"port": port, "flags": fl, "status": m_status})

        bundles.append({
            "group": group,
            "port_channel": po_name,
            "bundle_flags": po_flags,
            "status": "up" if po_up else "down",
            "protocol": protocol,
            "members": members,
        })
    return bundles


def _expand_vlans(spec: str) -> List[str]:
    out: List[str] = []
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            if lo.isdigit() and hi.isdigit():
                a, b = int(lo), int(hi)
                if 1 <= a <= b <= 4094 and (b - a) <= 4096:
                    out.extend(str(v) for v in range(a, b + 1))
        elif part.isdigit():
            out.append(str(int(part)))
    return out


def parse_stp_config(content: str) -> Dict[str, Any]:
    """Parse Cisco IOS STP configuration from running-config lines."""
    lines = config_analyzer.running_config(content or "")
    mode = ""
    portfast_default = False
    bpduguard_default = False
    vlan_priorities: Dict[str, int] = {}
    root_primary_vlans: List[str] = []
    root_secondary_vlans: List[str] = []
    guard_ports: List[Dict[str, Any]] = []

    current_iface = ""
    iface_flags: Dict[str, bool] = {}

    def _flush_iface() -> None:
        if current_iface and any(iface_flags.values()):
            guard_ports.append({
                "iface": current_iface,
                "portfast": bool(iface_flags.get("portfast")),
                "bpduguard": bool(iface_flags.get("bpduguard")),
                "rootguard": bool(iface_flags.get("rootguard")),
            })

    for raw in lines:
        s = raw.strip()
        low = s.lower()
        if not raw[:1].isspace() and s:
            _flush_iface()
            current_iface = ""
            iface_flags = {}

        if low.startswith("interface "):
            current_iface = s.split(None, 1)[1].strip()
            iface_flags = {"portfast": False, "bpduguard": False, "rootguard": False}
            continue

        if current_iface and raw[:1].isspace():
            if low.startswith("spanning-tree portfast"):
                if "disable" not in low:
                    iface_flags["portfast"] = True
            elif low.startswith("spanning-tree bpduguard enable"):
                iface_flags["bpduguard"] = True
            elif low.startswith("spanning-tree guard root"):
                iface_flags["rootguard"] = True
            continue

        if low.startswith("spanning-tree mode "):
            mode = s.split(None, 2)[2].strip().lower()
        elif low.startswith("spanning-tree portfast default") or low.startswith("spanning-tree portfast edge default"):
            portfast_default = True
        elif low.startswith("spanning-tree portfast bpduguard default") or low.startswith("spanning-tree portfast edge bpduguard default"):
            bpduguard_default = True
        elif low.startswith("spanning-tree vlan "):
            m_prio = re.match(r"spanning-tree\s+vlan\s+([\d,\-]+)\s+priority\s+(\d+)", low)
            if m_prio:
                prio = int(m_prio.group(2))
                for vid in _expand_vlans(m_prio.group(1)):
                    vlan_priorities[vid] = prio
                continue
            m_root = re.match(r"spanning-tree\s+vlan\s+([\d,\-]+)\s+root\s+(primary|secondary)", low)
            if m_root:
                target = root_primary_vlans if m_root.group(2) == "primary" else root_secondary_vlans
                for vid in _expand_vlans(m_root.group(1)):
                    if vid not in target:
                        target.append(vid)

    _flush_iface()
    return {
        "mode": mode,
        "vlan_priorities": vlan_priorities,
        "root_primary_vlans": root_primary_vlans,
        "root_secondary_vlans": root_secondary_vlans,
        "portfast_default": portfast_default,
        "bpduguard_default": bpduguard_default,
        "guard_ports": guard_ports,
    }


def parse_stp_summary(content: str) -> Dict[str, Any]:
    """Parse ``--- SHOW SPANNING-TREE SUMMARY ---`` from a Cisco backup."""
    sec = _extract_section(content, "SHOW SPANNING-TREE SUMMARY")
    if not sec:
        return {}
    mode = ""
    m_mode = re.search(r"Switch is in\s+(.+?)\s+mode", sec, re.IGNORECASE)
    if m_mode:
        mode = m_mode.group(1).strip().lower()

    root_for: List[str] = []
    m_root = re.search(
        r"Root bridge for:\s*(.*?)(?=\n\S|\n\s*\n|\Z)",
        sec,
        re.DOTALL | re.IGNORECASE,
    )
    if m_root:
        raw_root = " ".join(m_root.group(1).split())
        if raw_root and raw_root.lower() != "none":
            root_for = [x.strip() for x in raw_root.split(",") if x.strip()]

    ext_sys = bool(re.search(r"Extended system ID\s+is\s+enabled", sec, re.IGNORECASE))
    pf_def = bool(re.search(r"PortFast Default\s+is\s+enabled", sec, re.IGNORECASE))
    bg_def = bool(re.search(r"PortFast BPDU Guard Default\s+is\s+enabled", sec, re.IGNORECASE))

    totals = {"blocking": 0, "listening": 0, "learning": 0, "forwarding": 0, "active": 0}
    m_tot = re.search(
        r"^\s*(?:\d+\s+vlans?|\S+\s+active)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",
        sec,
        re.MULTILINE | re.IGNORECASE,
    )
    if not m_tot:
        # Standard IOS "Total   0   0   0   12   12" row
        m_tot = re.search(
            r"^\s*Total\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",
            sec,
            re.MULTILINE | re.IGNORECASE,
        )
    if m_tot:
        totals = {
            "blocking": int(m_tot.group(1)),
            "listening": int(m_tot.group(2)),
            "learning": int(m_tot.group(3)),
            "forwarding": int(m_tot.group(4)),
            "active": int(m_tot.group(5)),
        }

    return {
        "mode": mode,
        "root_bridge_for": root_for,
        "extended_system_id": ext_sys,
        "portfast_default": pf_def,
        "bpduguard_default": bg_def,
        "totals": totals,
    }


def _split_fortios_vdom_texts(content: str) -> List[Tuple[str, str]]:
    """Split multi-VDOM FortiOS text into ``[(vdom_name, text)]``.

    Single-VDOM configs return ``[(vdom_from_marker_or_root, content)]``.
    """
    lines = (content or "").splitlines()
    if not any(ln.strip().lower() == "config vdom" for ln in lines):
        m = _VDOM_MARK_RE.search(content or "")
        return [(m.group(1) if m else "root", content or "")]

    global_lines: List[str] = []
    vdom_blocks: Dict[str, List[str]] = {}
    in_global = False
    in_vdom = False
    cur_vdom = ""
    depth = 0

    for raw in lines:
        s = raw.strip()
        low = s.lower()
        if not in_global and not in_vdom:
            if low == "config global":
                in_global = True
                depth = 1
                continue
            if low == "config vdom":
                in_vdom = True
                cur_vdom = ""
                continue
            continue

        if in_global:
            if low.startswith("config ") or low.startswith("edit "):
                depth += 1
            elif low in ("next", "end"):
                depth -= 1
                if depth <= 0:
                    in_global = False
                    continue
            global_lines.append(raw)
            continue

        if in_vdom:
            if not cur_vdom:
                if low.startswith("edit "):
                    cur_vdom = s[5:].strip().strip('"') or "root"
                    vdom_blocks.setdefault(cur_vdom, [])
                    depth = 1
                elif low == "end":
                    in_vdom = False
                continue
            if low.startswith("config ") or low.startswith("edit "):
                depth += 1
            elif low in ("next", "end"):
                depth -= 1
                if depth <= 0:
                    cur_vdom = ""
                    continue
            vdom_blocks[cur_vdom].append(raw)

    if not vdom_blocks:
        return [("root", content or "")]
    prefix = "\n".join(global_lines)
    return [(vd, (prefix + "\n" + "\n".join(body)).strip()) for vd, body in vdom_blocks.items()]


def _bp_subnets(bp_snapshot: dict) -> List[ipaddress.IPv4Network]:
    nets: List[ipaddress.IPv4Network] = []
    for loc in (bp_snapshot.get("locations") or {}).values():
        for raw in loc.get("subnets") or []:
            try:
                net = ipaddress.ip_network(str(raw).strip(), strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    nets.append(net)
            except ValueError:
                continue
    return nets


def _ip_in_blueprint(ip_cidr: str, bp_nets: List[ipaddress.IPv4Network]) -> bool:
    if not ip_cidr or not bp_nets:
        return False
    try:
        net = ipaddress.ip_interface(ip_cidr).network
    except ValueError:
        return False
    if not isinstance(net, ipaddress.IPv4Network):
        return False
    return any(net == b or net.subnet_of(b) or b.subnet_of(net) for b in bp_nets)


def _format_cubes(cubes: List[Cube]) -> str:
    if not cubes:
        return "none"
    if len(cubes) == 1 and cubes[0].is_any():
        return "any"
    parts: List[str] = []
    for c in cubes[:4]:
        if c.is_exact():
            parts.append(int_to_ip(c.value))
        else:
            plen = mask_to_prefix_len(c.mask)
            if plen is not None:
                parts.append(f"{int_to_ip(c.value)}/{plen}")
            else:
                parts.append(f"{int_to_ip(c.value)}/{int_to_ip(c.mask)}")
    if len(cubes) > 4:
        parts.append(f"+{len(cubes) - 4}")
    return ", ".join(parts)


def _rule_risk_tags(rule: Rule) -> List[str]:
    tags: Set[str] = set()
    f = rule.fields
    if f.opaque:
        tags.add("OPAQUE")
    if rule.action == "permit" and not rule.disabled:
        src_any = len(f.src_ips) == 1 and f.src_ips[0].is_any()
        dst_any = len(f.dst_ips) == 1 and f.dst_ips[0].is_any()
        svc_any = f.dst_ports is None and f.protos is None
        if src_any and dst_any and svc_any:
            tags.add("ANY_ANY")
        if f.dst_ports is None:
            if f.protos is None or 6 in f.protos:
                tags.add("ALL_PORTS")
        else:
            for p in RISKY_PORTS:
                if f.dst_ports.contains_port(p):
                    tags.add(f"RISKY:{p}")
            for p, label in CLEARTEXT_PORTS.items():
                if f.dst_ports.contains_port(p):
                    tags.add(f"CLEARTEXT:{label}")
            for p, label in OT_PORTS.items():
                if f.dst_ports.contains_port(p):
                    tags.add(f"OT:{label}")
    if rule.unresolved:
        tags.add("UNRESOLVED")
    return sorted(tags)


def _format_services(rule: Rule) -> str:
    f = rule.fields
    if f.protos is None and f.dst_ports is None:
        return "ALL"
    p_str = "/".join(_PROTO_NAMES.get(p, str(p)) for p in sorted(f.protos)) if f.protos else "IP"
    if f.dst_ports is None:
        return p_str
    ivs = [f"{a}" if a == b else f"{a}-{b}" for a, b in f.dst_ports.intervals[:4]]
    if len(f.dst_ports.intervals) > 4:
        ivs.append(f"+{len(f.dst_ports.intervals) - 4}")
    return f"{p_str}:{','.join(ivs)}"


def _endpoint_names(raw_set: Optional[Set[str]], iface_to_zone: Dict[str, str]) -> List[str]:
    if not raw_set:
        return ["any"]
    out: List[str] = []
    seen: Set[str] = set()
    for intf in sorted(raw_set):
        z = iface_to_zone.get(intf.lower()) or intf
        if z not in seen:
            seen.add(z)
            out.append(z)
    return out


def _build_zone_matrix_for_env(
    dev_ip: str,
    dev_name: str,
    vendor: str,
    vdom: str,
    env: Any,
) -> Dict[str, Any]:
    iface_to_zone = {k.lower(): v for k, v in (getattr(env, "iface_to_zone", None) or {}).items()}
    cells_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    endpoints: Set[str] = set()

    for rule in getattr(env, "policies", None) or []:
        f = rule.fields
        srcs = _endpoint_names(f.ingress_intfs, iface_to_zone)
        dsts = _endpoint_names(f.egress_intfs, iface_to_zone)
        r_tags = _rule_risk_tags(rule)
        rule_entry = {
            "id": str(rule.id),
            "name": rule.name or str(rule.id),
            "action": rule.action,
            "disabled": bool(rule.disabled),
            "src": _format_cubes(f.src_ips),
            "dst": _format_cubes(f.dst_ips),
            "service": _format_services(rule),
            "nat": bool(rule.nat_enabled),
            "risk_tags": r_tags,
            "raw_excerpt": scrub(rule.raw_text or "")[:800],
        }
        for s in srcs:
            endpoints.add(s)
            for d in dsts:
                endpoints.add(d)
                cell = cells_map.setdefault((s, d), {
                    "src": s,
                    "dst": d,
                    "permit_count": 0,
                    "deny_count": 0,
                    "disabled_count": 0,
                    "opaque_count": 0,
                    "risk_tags": set(),
                    "rules": [],
                })
                if rule.disabled:
                    cell["disabled_count"] += 1
                elif f.opaque:
                    cell["opaque_count"] += 1
                elif rule.action == "permit":
                    cell["permit_count"] += 1
                else:
                    cell["deny_count"] += 1
                cell["risk_tags"].update(r_tags)
                cell["rules"].append(rule_entry)

    cells: List[Dict[str, Any]] = []
    risky_cells = 0
    for (_s, _d), cell in sorted(cells_map.items()):
        tags = sorted(cell["risk_tags"])
        if cell["opaque_count"] > 0 and cell["permit_count"] == 0:
            posture = "OPAQUE"
        elif cell["permit_count"] == 0:
            posture = "DENY"
        elif "ANY_ANY" in tags:
            posture = "ANY_ANY"
        else:
            posture = "SCOPED"
        if posture == "ANY_ANY" or any(t.startswith(("RISKY:", "CLEARTEXT:", "OT:")) for t in tags):
            risky_cells += 1
        cells.append({
            "src": cell["src"],
            "dst": cell["dst"],
            "posture": posture,
            "permit_count": cell["permit_count"],
            "deny_count": cell["deny_count"],
            "disabled_count": cell["disabled_count"],
            "opaque_count": cell["opaque_count"],
            "risk_tags": tags,
            "rules": cell["rules"],
        })

    return {
        "device_ip": dev_ip,
        "device_name": dev_name,
        "vendor": vendor,
        "vdom": vdom,
        "zones": sorted(endpoints, key=lambda x: (x == "any", x.lower())),
        "cells": cells,
        "risky_cells": risky_cells,
        "provenance": CONFIGURED_ONLY,
    }


def _vip_cubes(spec: str) -> List[Cube]:
    s = (spec or "").strip()
    if not s or s.lower() in ("any", "all"):
        return []
    if "-" in s:
        a, b = s.split("-", 1)
        try:
            nets = ipaddress.summarize_address_range(
                ipaddress.IPv4Address(a.strip()),
                ipaddress.IPv4Address(b.strip()),
            )
            return [Cube.from_cidr(str(n.network_address), n.prefixlen) for n in nets]
        except ValueError:
            return []
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                return [Cube.from_cidr(str(net.network_address), net.prefixlen)]
            return []
        return [Cube.from_ip(s)]
    except ValueError:
        return []


def _cubes_overlap(a: List[Cube], b: List[Cube]) -> bool:
    return any(x.intersects(y) for x in a for y in b)


def _extract_exposed_servers(
    dev_ip: str,
    dev_name: str,
    vdom: str,
    env: Any,
) -> List[Dict[str, Any]]:
    vips = getattr(env, "vips", None) or {}
    policies = getattr(env, "policies", None) or []
    policy_dst_names = getattr(env, "policy_dst_names", None) or {}
    out: List[Dict[str, Any]] = []

    iface_to_zone = {k.lower(): v for k, v in (getattr(env, "iface_to_zone", None) or {}).items()}

    for vname, vip in sorted(vips.items()):
        extip = str(vip.get("extip") or "")
        mappedip = str(vip.get("mappedip") or "")
        extintf = str(vip.get("extintf") or "any")
        extport = str(vip.get("extport") or "")
        mappedport = str(vip.get("mappedport") or "")
        mapped_cubes = _vip_cubes(mappedip)
        ext_zone = iface_to_zone.get(extintf.lower())

        matched_rules: List[Rule] = []
        shadowed = False
        seen_first_match = False

        for rule in policies:
            if rule.disabled or rule.fields.opaque:
                continue
            if extintf.lower() != "any" and rule.fields.ingress_intfs is not None:
                in_low = {i.lower() for i in rule.fields.ingress_intfs}
                if extintf.lower() not in in_low and (not ext_zone or ext_zone.lower() not in in_low):
                    continue
            dst_names = set(policy_dst_names.get(str(rule.id)) or [])
            hits_name = vname in dst_names
            dst_is_any = len(rule.fields.dst_ips) == 1 and rule.fields.dst_ips[0].is_any()
            hits_ip = (not dst_is_any) and bool(mapped_cubes) and _cubes_overlap(rule.fields.dst_ips, mapped_cubes)
            if not (hits_name or hits_ip):
                continue
            if rule.action == "permit":
                if not seen_first_match:
                    matched_rules.append(rule)
                elif not matched_rules:
                    shadowed = True
            elif rule.action == "deny":
                # An earlier broad deny covering mapped_cubes shadows later permits
                if not matched_rules and hits_ip:
                    seen_first_match = True
                    shadowed = True

        tags: Set[str] = set()
        restricted = False
        services: List[str] = []
        rule_refs: List[Dict[str, str]] = []
        for r in matched_rules:
            tags.update(_rule_risk_tags(r))
            services.append(_format_services(r))
            rule_refs.append({"id": str(r.id), "name": r.name or str(r.id)})
            src_any = len(r.fields.src_ips) == 1 and r.fields.src_ips[0].is_any()
            if not src_any:
                restricted = True

        if matched_rules:
            status = "PUBLISHED_RESTRICTED" if restricted else "PUBLISHED_ACTIVE"
        elif shadowed:
            status = "SHADOWED_OR_UNKNOWN"
        else:
            status = "ORPHAN_VIP"

        out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "vdom": vdom,
            "vip_name": vname,
            "extip": extip,
            "mappedip": mappedip,
            "extintf": extintf,
            "extport": extport,
            "mappedport": mappedport,
            "status": status,
            "services": sorted(set(services)),
            "rules": rule_refs,
            "risk_tags": sorted(tags),
            "provenance": CONFIGURED_ONLY,
        })
    return out


def _build_cache_key(org: str, devices: List[dict], bp_rev: int, obs_at: Optional[str]) -> Tuple[Any, ...]:
    max_mtime = 0
    for d in devices:
        ip = d.get("IP") or ""
        if not ip:
            continue
        path, _ = config_analyzer._find_freshest_backup(ip, org)
        if path:
            try:
                mt = int(os.path.getmtime(path))
                if mt > max_mtime:
                    max_mtime = mt
            except OSError:
                pass
    return (org, len(devices), max_mtime, bp_rev, obs_at or "")


def _ios_device_l2(
    dev_ip: str,
    dev_name: str,
    raw_content: str,
    analysis: dict,
    vlans_agg: Dict[str, Dict[str, Any]],
    trunks_out: List[Dict[str, Any]],
    portchannels_out: List[Dict[str, Any]],
    stp_out: List[Dict[str, Any]],
    has_ops_snapshot: bool,
) -> None:
    ifaces = analysis.get("interfaces") or []
    po_members: Dict[str, List[Dict[str, str]]] = {}
    switch_trunk_vlans: Set[str] = set()
    switch_has_trunk = False
    switch_all_trunk = False
    access_vlans_seen: Set[str] = set()

    for iface in ifaces:
        iname = iface.get("name") or ""
        mode = iface.get("mode") or ""
        acc_v = str(iface.get("access_vlan") or "").strip()
        cg = str(iface.get("channel_group") or "").strip()
        cg_mode = str(iface.get("channel_group_mode") or "").strip()
        if acc_v:
            access_vlans_seen.add(acc_v)
        if cg:
            po_members.setdefault(cg, []).append({
                "port": iname,
                "configured_mode": cg_mode or "unknown",
            })
        if mode == "trunk":
            switch_has_trunk = True
            allowed_raw = str(iface.get("trunk_allowed") or "").strip()
            if not allowed_raw or allowed_raw.lower() == "all":
                switch_all_trunk = True
            else:
                switch_trunk_vlans.update(_expand_vlans(allowed_raw))
            trunks_out.append({
                "device_ip": dev_ip,
                "device_name": dev_name,
                "interface": iname,
                "allowed_vlans": allowed_raw or "all",
                "native_vlan": str(iface.get("trunk_native") or "1"),
                "shutdown": bool(iface.get("shutdown")),
                "channel_group": cg,
                "description": iface.get("description") or "",
                "anomalies": [],
                "provenance": CONFIGURED_ONLY,
            })

    missing_on_trunks = sorted(
        (access_vlans_seen - switch_trunk_vlans) if (switch_has_trunk and not switch_all_trunk) else set(),
        key=lambda x: int(x) if x.isdigit() else 0,
    )
    if missing_on_trunks:
        for tr_row in trunks_out:
            if tr_row["device_ip"] == dev_ip:
                tr_row["anomalies"].append("access_vlan_missing_on_trunks")
                tr_row["missing_access_vlans"] = missing_on_trunks

    # VLAN aggregation
    for v in analysis.get("vlans") or []:
        vid = str(v.get("id") or "").strip()
        if not vid:
            continue
        agg = vlans_agg.setdefault(vid, {
            "vlan_id": vid,
            "names_by_device": {},
            "gateways": [],
            "access_port_count": 0,
            "trunk_devices": set(),
            "devices": set(),
        })
        agg["devices"].add(dev_name)
        vname = (v.get("name") or "").strip()
        if vname:
            agg["names_by_device"][dev_name] = vname
        svi = v.get("svi")
        if svi and svi.get("ip") and not svi.get("shutdown"):
            agg["gateways"].append({
                "device_ip": dev_ip,
                "device_name": dev_name,
                "ip": svi["ip"],
                "kind": "svi",
            })
        agg["access_port_count"] += len(v.get("access_ifaces") or [])
        if v.get("trunk_ifaces"):
            agg["trunk_devices"].add(dev_name)

    # Port-channels: combine config + SHOW ETHERCHANNEL SUMMARY
    ec_snap = {b["group"]: b for b in parse_etherchannel_summary(raw_content)}
    all_groups = sorted(set(po_members) | set(ec_snap), key=lambda x: int(x) if x.isdigit() else 0)
    for grp in all_groups:
        snap = ec_snap.get(grp)
        cfg_list = po_members.get(grp, [])
        cfg_modes = sorted({m["configured_mode"] for m in cfg_list if m["configured_mode"] != "unknown"})
        anomalies: List[str] = []
        if snap:
            if snap["status"] != "up":
                anomalies.append("portchannel_down")
            if any(m["status"] != "bundled" for m in snap["members"]):
                anomalies.append("member_not_bundled")
            members = snap["members"]
            status = snap["status"]
            protocol = snap["protocol"]
            prov = SNAPSHOT
        else:
            members = [{"port": m["port"], "flags": "", "status": "configured"} for m in cfg_list]
            status = "not_checked_live"
            protocol = cfg_modes[0] if len(cfg_modes) == 1 else (", ".join(cfg_modes) or "unknown")
            prov = NOT_CHECKED_LIVE

        portchannels_out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "group": grp,
            "port_channel": snap["port_channel"] if snap else f"Port-channel{grp}",
            "protocol": protocol,
            "configured_mode": ", ".join(cfg_modes) or "unknown",
            "status": status,
            "members": members,
            "anomalies": anomalies,
            "provenance": prov,
        })

    # STP: combine config + SHOW SPANNING-TREE SUMMARY
    stp_cfg = parse_stp_config(raw_content)
    stp_snap = parse_stp_summary(raw_content)
    if stp_cfg["mode"] or stp_cfg["vlan_priorities"] or stp_cfg["root_primary_vlans"] or stp_cfg["guard_ports"] or stp_snap:
        stp_anoms: List[str] = []
        eff_mode = (stp_snap.get("mode") if stp_snap else "") or stp_cfg["mode"]
        if eff_mode in ("pvst", "ieee"):
            stp_anoms.append("legacy_stp_mode")
        if not stp_cfg["bpduguard_default"] and not (stp_snap and stp_snap.get("bpduguard_default")):
            stp_anoms.append("no_bpduguard_default")
        stp_out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "mode": eff_mode or "unknown",
            "root_bridge_for": stp_snap.get("root_bridge_for", []) if stp_snap else [],
            "vlan_priorities": stp_cfg["vlan_priorities"],
            "root_primary_vlans": stp_cfg["root_primary_vlans"],
            "root_secondary_vlans": stp_cfg["root_secondary_vlans"],
            "portfast_default": stp_cfg["portfast_default"] or bool(stp_snap and stp_snap.get("portfast_default")),
            "bpduguard_default": stp_cfg["bpduguard_default"] or bool(stp_snap and stp_snap.get("bpduguard_default")),
            "guard_ports": stp_cfg["guard_ports"],
            "totals": stp_snap.get("totals") if stp_snap else None,
            "anomalies": stp_anoms,
            "provenance": SNAPSHOT if stp_snap else NOT_CHECKED_LIVE,
        })


def _fortios_vlans_agg(dev_ip: str, dev_name: str, analysis: dict, vlans_agg: Dict[str, Dict[str, Any]]) -> None:
    fw = analysis.get("firewall") or {}
    vifs = fw.get("vlan_interfaces") or analysis.get("vlans") or []
    for v in vifs:
        vid = str(v.get("vlan") or v.get("id") or "").strip()
        if not vid:
            continue
        agg = vlans_agg.setdefault(vid, {
            "vlan_id": vid,
            "names_by_device": {},
            "gateways": [],
            "access_port_count": 0,
            "trunk_devices": set(),
            "devices": set(),
        })
        agg["devices"].add(dev_name)
        vname = (v.get("name") or "").strip()
        if vname:
            agg["names_by_device"][dev_name] = vname
        ip_cidr = v.get("ip") or ""
        if ip_cidr and (v.get("status") or "up").lower() == "up":
            agg["gateways"].append({
                "device_ip": dev_ip,
                "device_name": dev_name,
                "ip": ip_cidr,
                "kind": "fortios_vlan",
            })


def build_dossier(org: str) -> Dict[str, Any]:
    """Build deterministic Tenant Network Dossier for ``org`` from backups and
    stored Blueprint observations. Pure read-only: zero live connections."""
    key = vlan_routing.tenant_key(org)
    devices = [
        d for d in inventory_manager.get_all_devices()
        if d.get("IP") and vlan_routing.tenant_key(d.get("Group")) == key
    ]

    with inventory_manager._db() as conn:
        bp_snap = blueprint_store.snapshot(conn, org)
        bp_rev = blueprint_store.latest_rev(conn, org)
        obs = blueprint_store.get_observation(conn, org)

    obs_at = obs["at"] if obs else None
    obs_data = obs["data"] if obs else {}
    cache_key = _build_cache_key(key, devices, bp_rev, obs_at)
    with _CACHE_LOCK:
        cached = _DOSSIER_CACHE.get(key)
        if cached and cached[0] == cache_key:
            return cached[1]

    bp_nets = _bp_subnets(bp_snap)
    cov_devices: List[Dict[str, Any]] = []
    parsed_cnt = partial_cnt = no_backup_cnt = unsup_cnt = 0

    vlans_agg: Dict[str, Dict[str, Any]] = {}
    trunks_out: List[Dict[str, Any]] = []
    portchannels_out: List[Dict[str, Any]] = []
    stp_out: List[Dict[str, Any]] = []
    routes_out: List[Dict[str, Any]] = []
    zones_matrix_out: List[Dict[str, Any]] = []
    exposed_out: List[Dict[str, Any]] = []

    for dev in sorted(devices, key=lambda d: (d.get("Hostname") or d.get("Name") or d.get("IP") or "").lower()):
        dev_ip = dev["IP"]
        dev_name = (dev.get("Hostname") or dev.get("Name") or dev_ip).strip()
        vendor = (dev.get("Vendor") or "").strip()

        bpath, _ = config_analyzer._find_freshest_backup(dev_ip, key)
        if not bpath:
            no_backup_cnt += 1
            cov_devices.append({
                "ip": dev_ip, "name": dev_name, "vendor": vendor,
                "status": "no_backup", "backup_mtime": None, "has_ops_snapshot": False,
            })
            continue

        try:
            with open(bpath, encoding="utf-8", errors="ignore") as fh:
                raw_content = fh.read()
            bmtime = int(os.path.getmtime(bpath))
        except OSError:
            no_backup_cnt += 1
            cov_devices.append({
                "ip": dev_ip, "name": dev_name, "vendor": vendor,
                "status": "no_backup", "backup_mtime": None, "has_ops_snapshot": False,
            })
            continue

        cfg_type = config_analyzer.detect_config_type(raw_content, dev)
        if cfg_type not in _SUPPORTED_CONFIG_TYPES:
            unsup_cnt += 1
            cov_devices.append({
                "ip": dev_ip, "name": dev_name, "vendor": vendor or cfg_type,
                "status": UNSUPPORTED_VENDOR, "backup_mtime": bmtime, "has_ops_snapshot": False,
            })
            continue

        has_ops = bool(
            _extract_section(raw_content, "SHOW ETHERCHANNEL SUMMARY")
            or _extract_section(raw_content, "SHOW SPANNING-TREE SUMMARY")
            or dev_ip in obs_data
        )
        analysis = config_analyzer.analyze_device_cached(dev_ip, key) or {}
        fortios_dyn_protos: List[str] = []

        if cfg_type == "ios":
            _ios_device_l2(
                dev_ip, dev_name, raw_content, analysis,
                vlans_agg, trunks_out, portchannels_out, stp_out, has_ops,
            )
            cov_status = "parsed" if has_ops else "partial"
            if cov_status == "partial":
                partial_cnt += 1
            else:
                parsed_cnt += 1
        elif cfg_type == "fortios":
            _fortios_vlans_agg(dev_ip, dev_name, analysis, vlans_agg)
            for vdom_name, vtext in _split_fortios_vdom_texts(raw_content):
                fenv = parse_fortios_config(vtext)
                fortios_dyn_protos.extend(fenv.route_table.protocols or [])
                zones_matrix_out.append(
                    _build_zone_matrix_for_env(dev_ip, dev_name, "fortios", vdom_name, fenv)
                )
                exposed_out.extend(_extract_exposed_servers(dev_ip, dev_name, vdom_name, fenv))
            parsed_cnt += 1
            cov_status = "parsed"
        else:
            # PAN-OS (set CLI or XML)
            penv = parse_panos_config(raw_content)
            zones_matrix_out.append(
                _build_zone_matrix_for_env(dev_ip, dev_name, "panos", "vsys1", penv)
            )
            exposed_out.extend(_extract_exposed_servers(dev_ip, dev_name, "vsys1", penv))
            parsed_cnt += 1
            cov_status = "parsed"

        cov_devices.append({
            "ip": dev_ip, "name": dev_name, "vendor": vendor or cfg_type,
            "status": cov_status, "backup_mtime": bmtime, "has_ops_snapshot": has_ops,
        })

        # Routes: backup static + blueprint_observe snapshot overlay
        rt_backup = route_table.routes_from_backup(dev) or {}
        live_obs = obs_data.get(dev_ip, {}).get("routes") if dev_ip in obs_data else None
        if live_obs and live_obs.get("rows") and not live_obs.get("error"):
            r_rows = live_obs["rows"]
            r_prov = SNAPSHOT
        else:
            r_rows = rt_backup.get("rows") or []
            r_prov = CONFIGURED_ONLY

        dyn_protos = [
            p.get("proto") if isinstance(p, dict) else str(p)
            for p in (analysis.get("routing") or {}).get("protocols") or []
        ]
        if cfg_type == "fortios" and not dyn_protos:
            dyn_protos = fortios_dyn_protos

        if r_rows or dyn_protos:
            routes_out.append({
                "device_ip": dev_ip,
                "device_name": dev_name,
                "vendor": vendor or cfg_type,
                "dynamic_routing_present": bool(dyn_protos),
                "protocols": sorted(set(p for p in dyn_protos if p)),
                "observed_at": obs_at if r_prov == SNAPSHOT else None,
                "provenance": r_prov,
                "routes": [
                    {
                        "network": r.get("network") or "",
                        "gateway": r.get("gateway") or "",
                        "interface": r.get("interface") or "",
                        "type": r.get("type") or ("snapshot" if r_prov == SNAPSHOT else "static"),
                        "vrf": r.get("vrf") or "",
                        "distance": r.get("distance"),
                        "blackhole": bool(r.get("blackhole")),
                    }
                    for r in r_rows
                ],
            })

    # Finalize VLAN rollup with deterministic anomaly & Blueprint cross-link flags
    vlans_out: List[Dict[str, Any]] = []
    for vid in sorted(vlans_agg, key=lambda x: int(x) if x.isdigit() else 0):
        item = vlans_agg[vid]
        distinct_names = {n.lower() for n in item["names_by_device"].values() if n}
        name_mismatch = len(distinct_names) > 1
        gws = item["gateways"]
        in_bp = any(_ip_in_blueprint(g["ip"], bp_nets) for g in gws) if gws else False
        anoms: List[str] = []
        if name_mismatch:
            anoms.append("vlan_name_mismatch")
        if not gws:
            anoms.append("vlan_no_gateway")
        elif not in_bp:
            anoms.append("vlan_not_in_blueprint")
        vlans_out.append({
            "vlan_id": vid,
            "names_by_device": item["names_by_device"],
            "name_mismatch": name_mismatch,
            "gateways": gws,
            "access_port_count": item["access_port_count"],
            "trunk_devices": sorted(item["trunk_devices"]),
            "devices": sorted(item["devices"]),
            "in_blueprint": in_bp,
            "anomalies": anoms,
            "provenance": CONFIGURED_ONLY,
        })

    result = {
        "org": org,
        "generated_at": int(time.time()),
        "observed_at": obs_at,
        "coverage": {
            "total_devices": len(devices),
            "parsed": parsed_cnt,
            "partial": partial_cnt,
            "no_backup": no_backup_cnt,
            "unsupported_vendor": unsup_cnt,
            "devices": cov_devices,
        },
        "summary_counts": {
            "vlans": len(vlans_out),
            "trunks": len(trunks_out),
            "portchannels": len(portchannels_out),
            "stp_switches": len(stp_out),
            "route_devices": len(routes_out),
            "route_entries": sum(len(r["routes"]) for r in routes_out),
            "firewalls": len(zones_matrix_out),
            "exposed_servers": len(exposed_out),
        },
        "vlans": vlans_out,
        "trunks": trunks_out,
        "portchannels": portchannels_out,
        "stp": stp_out,
        "routes": routes_out,
        "zones_matrix": zones_matrix_out,
        "exposed_servers": exposed_out,
    }

    with _CACHE_LOCK:
        _DOSSIER_CACHE[key] = (cache_key, result)
    return result
