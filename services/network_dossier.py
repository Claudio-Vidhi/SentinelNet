# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Tenant Network Dossier: deterministic, backup-first summary of a tenant's
as-built L2, L3 and security posture for the Blueprint Dossier sub-tab.

Pure synthesis over existing backups and stored Blueprint observations:
never opens SSH/REST connections and never writes to the database.
"""

from __future__ import annotations

from collections import Counter, deque
import copy
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import xml.etree.ElementTree as ET

from ai import config_analyzer
from core import backup_store, core_engine, data_config
from drivers.paloalto_panos import _safe_xml_root
from fw_analyzers.fortios import _forti_get, _forti_set1, _forti_tree
from fw_analyzers.panos import as_set, _first, _panos_collect, _panos_lines
from redundancy import service as redundancy_service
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
    # Members wrap onto indented lines: bring them back onto the group's row.
    sec = re.sub(r"\r?\n[ \t]+(?=[A-Za-z][\w/.]*\d\([\w-]+\))", " ", sec)
    bundles: List[Dict[str, Any]] = []
    # NX-OS has a "Type" column (Eth) before the protocol.
    for m in re.finditer(
        r"^\s*(\d+)\s+(Po\d+)\(([A-Za-z]+)\)\s+(?:Eth\s+)?(\S+)\s+(.*)$",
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
        elif proto_low in ("-", "none", "static"):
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


def _application_limited(env: Any, rule: Rule) -> bool:
    """A PAN-OS rule on named applications: service "any" does not open it all."""
    apps = ((getattr(env, "policy_names", None) or {}).get(str(rule.name)) or {}).get("application") or []
    return bool(apps) and "any" not in {a.lower() for a in apps}


def _rule_risk_tags(rule: Rule, app_limited: bool = False) -> List[str]:
    tags: Set[str] = set()
    f = rule.fields
    if f.opaque:
        tags.add("OPAQUE")
    if rule.action == "permit" and not rule.disabled:
        src_any = len(f.src_ips) == 1 and f.src_ips[0].is_any()
        dst_any = len(f.dst_ips) == 1 and f.dst_ips[0].is_any()
        svc_any = f.dst_ports is None and f.protos is None and not app_limited
        if src_any and dst_any and svc_any:
            tags.add("ANY_ANY")
        elif src_any and svc_any:
            tags.add("ANY_SOURCE_ALL")
        if f.dst_ports is None:
            if app_limited:
                pass
            elif f.protos is None or 6 in f.protos:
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
        r_tags = _rule_risk_tags(rule, _application_limited(env, rule))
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
        elif "ANY_SOURCE_ALL" in tags:
            posture = "OPEN"
        else:
            posture = "SCOPED"
        if posture in ("ANY_ANY", "OPEN") or any(t.startswith(("RISKY:", "CLEARTEXT:", "OT:")) for t in tags):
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
        # One rule open to any source is enough to make the server public.
        open_to_any = False
        services: List[str] = []
        rule_refs: List[Dict[str, str]] = []
        for r in matched_rules:
            tags.update(_rule_risk_tags(r, _application_limited(env, r)))
            services.append(_format_services(r))
            rule_refs.append({"id": str(r.id), "name": r.name or str(r.id)})
            src_any = len(r.fields.src_ips) == 1 and r.fields.src_ips[0].is_any()
            if src_any:
                open_to_any = True

        if matched_rules:
            status = "PUBLISHED_ACTIVE" if open_to_any else "PUBLISHED_RESTRICTED"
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
    sig = []
    for d in devices:
        ip = d.get("IP") or ""
        if not ip:
            continue
        path, _ = config_analyzer._find_freshest_backup(ip, org)
        mtime = 0
        if path:
            try:
                mtime = os.stat(path).st_mtime_ns
            except OSError:
                pass
        sig.append((ip, d.get("Hostname") or d.get("Name") or "", d.get("Vendor") or "", mtime))
    return (org, tuple(sorted(sig)), bp_rev, obs_at or "")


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


_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_SEV_RANK = {"error": 0, "warning": 1, "info": 2}
_SNAP_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
MAX_SNAPSHOTS_PER_ORG = 20


def _dedup_keep_order(items: List[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for x in items:
        s = (x or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _parse_infra_ios(content: str) -> Dict[str, Any]:
    ntp: List[str] = []
    dns: List[str] = []
    syslog: List[str] = []
    aaa: List[str] = []
    snmp: List[str] = []
    dhcp_helpers: List[Dict[str, Any]] = []
    cur_iface = ""
    cur_helpers: List[str] = []
    in_aaa_srv = False

    def _flush_iface() -> None:
        if cur_iface and cur_helpers:
            dhcp_helpers.append({"iface": cur_iface, "servers": _dedup_keep_order(cur_helpers)})

    for raw in config_analyzer.running_config(content or ""):
        s = raw.strip()
        low = s.lower()
        if not raw[:1].isspace() and s:
            _flush_iface()
            cur_iface = ""
            cur_helpers = []
            in_aaa_srv = low.startswith(("radius server ", "tacacs server "))

        if low.startswith("interface "):
            cur_iface = s.split(None, 1)[1].strip()
            continue
        if cur_iface and raw[:1].isspace():
            if low.startswith("ip helper-address "):
                cur_helpers.append(s.split()[2] if len(s.split()) > 2 else "")
            continue
        if in_aaa_srv and raw[:1].isspace():
            if low.startswith("address ipv4 "):
                aaa.append(s.split()[2] if len(s.split()) > 2 else "")
            continue

        if low.startswith("ntp server "):
            toks = s.split()
            srv = toks[3] if len(toks) > 3 and toks[2].lower() == "vrf" else (toks[2] if len(toks) > 2 else "")
            if srv:
                ntp.append(srv)
        elif low.startswith("ip name-server "):
            toks = s.split()[2:]
            dns.extend(toks[2:] if toks[0].lower() == "vrf" else toks)
        elif low.startswith(("logging host ", "logging server ")):
            toks = s.split()
            srv = toks[3] if len(toks) > 3 and toks[2].lower() == "vrf" else (toks[2] if len(toks) > 2 else "")
            if srv:
                syslog.append(srv)
        elif low.startswith("logging "):
            toks = s.split()
            if len(toks) >= 2 and _IPV4_RE.fullmatch(toks[1]):
                syslog.append(toks[1])
        elif low.startswith(("radius-server host ", "tacacs-server host ")):
            toks = s.split()
            if len(toks) >= 3:
                aaa.append(toks[2])
        elif low.startswith("snmp-server host "):
            toks = s.split()
            if len(toks) >= 3:
                snmp.append(toks[2])

    _flush_iface()
    return {
        "ntp": _dedup_keep_order(ntp),
        "dns": _dedup_keep_order(dns),
        "syslog": _dedup_keep_order(syslog),
        "dhcp_helpers": dhcp_helpers,
        "aaa": _dedup_keep_order(aaa),
        "snmp": _dedup_keep_order(snmp),
    }


def _parse_infra_fortios(content: str) -> Dict[str, Any]:
    ntp: List[str] = []
    dns: List[str] = []
    syslog: List[str] = []
    aaa: List[str] = []
    snmp: List[str] = []
    dhcp_helpers: List[Dict[str, Any]] = []

    scopes = [content]
    vdom_texts = _split_fortios_vdom_texts(content)
    if len(vdom_texts) > 1 or any(ln.strip().lower() == "config vdom" for ln in (content or "").splitlines()):
        scopes = [txt for _vd, txt in vdom_texts]

    for txt in scopes:
        root = _forti_tree(txt)
        ntp_node = _forti_get(root, "system ntp")
        if ntp_node:
            ns = ntp_node.get("children", {}).get("ntpserver") or {}
            for entry in ns.get("children", {}).values():
                srv = _forti_set1(entry, "server")
                if srv:
                    ntp.append(srv)
            # Default source, written in the config only when it is not FortiGuard.
            if (_forti_set1(ntp_node, "ntpsync", "disable").lower() == "enable"
                    and _forti_set1(ntp_node, "type", "fortiguard").lower() == "fortiguard"):
                ntp.append("FortiGuard")
        dns_node = _forti_get(root, "system dns")
        if dns_node:
            for k in ("primary", "secondary"):
                val = _forti_set1(dns_node, k)
                if val and val != "0.0.0.0":
                    dns.append(val)
        for sec in ("log syslogd setting", "log syslogd2 setting", "log syslogd3 setting", "log fortianalyzer setting"):
            lnode = _forti_get(root, sec)
            if lnode and _forti_set1(lnode, "status", "disable").lower() == "enable":
                srv = _forti_set1(lnode, "server")
                if srv:
                    syslog.append(srv)
        intf_node = _forti_get(root, "system interface")
        if intf_node:
            for iname, entry in intf_node.get("children", {}).items():
                if _forti_set1(entry, "dhcp-relay-service", "disable").lower() == "enable":
                    relays = entry.get("sets", {}).get("dhcp-relay-ip") or []
                    if relays:
                        dhcp_helpers.append({"iface": iname, "servers": _dedup_keep_order(relays)})
        for sec in ("user radius", "user tacacs+", "user ldap"):
            anode = _forti_get(root, sec)
            if anode:
                for entry in anode.get("children", {}).values():
                    srv = _forti_set1(entry, "server")
                    if srv:
                        aaa.append(srv)
        snmp_node = _forti_get(root, "system snmp community")
        if snmp_node:
            for entry in snmp_node.get("children", {}).values():
                hosts = entry.get("children", {}).get("hosts") or {}
                for h in hosts.get("children", {}).values():
                    ip = _forti_set1(h, "ip")
                    if ip:
                        snmp.append(ip.split("/", 1)[0])

    return {
        "ntp": _dedup_keep_order(ntp),
        "dns": _dedup_keep_order(dns),
        "syslog": _dedup_keep_order(syslog),
        "dhcp_helpers": dhcp_helpers,
        "aaa": _dedup_keep_order(aaa),
        "snmp": _dedup_keep_order(snmp),
    }


def _panos_xml(content: str) -> Optional[ET.Element]:
    """Root of an XML export, None for the ``set`` format."""
    text = (content or "").strip()
    return _safe_xml_root(text) if text.startswith("<") else None


def _panos_readable(content: str) -> bool:
    """False for what the PAN-OS parsers cannot read, such as a truncated backup.
    Read as an empty firewall, it would be reported as one with no rules and no
    NTP."""
    try:
        return _panos_xml(content) is not None or bool(_panos_lines(content))
    except (ET.ParseError, ValueError):
        return False


def _panos_vsys_texts(content: str) -> List[Tuple[str, str]]:
    """``[(vsys, config)]``: each vsys with the shared part, none of the others."""
    root = _panos_xml(content)
    if root is not None:
        names = [e.get("name") or "" for v in root.iter("vsys") for e in v.findall("entry")]
        if len(names) < 2:
            return [(names[0] if names else "vsys1", content)]
        out = []
        for name in names:
            tree = copy.deepcopy(root)
            for v in tree.iter("vsys"):
                for e in v.findall("entry"):
                    if e.get("name") != name:
                        v.remove(e)
            out.append((name, ET.tostring(tree, encoding="unicode")))
        return out
    shared: List[str] = []
    by_vsys: Dict[str, List[str]] = {}
    for _toks, raw in _panos_lines(content):
        m = re.match(r"set\s+vsys\s+(\S+)\s+(.+)", raw, re.IGNORECASE)
        if m:
            by_vsys.setdefault(m.group(1), []).append(f"set {m.group(2)}")
        else:
            shared.append(raw)
    if not by_vsys:
        return [("vsys1", content)]
    return [(name, "\n".join(shared + body)) for name, body in by_vsys.items()]


def _extract_panos_vpn(dev_ip: str, dev_name: str, content: str) -> List[Dict[str, Any]]:
    """IPsec tunnels with the peer of their IKE gateway and the remote proxy-ids."""
    tunnels: List[Tuple[str, str, List[str]]] = []
    root = _panos_xml(content)
    if root is not None:
        peers = {
            g.get("name") or "": (g.findtext("peer-address/ip") or g.findtext("peer-address/fqdn") or "").strip()
            for g in root.findall(".//network/ike/gateway/entry")
        }
        for t in root.findall(".//network/tunnel/ipsec/entry"):
            gw = t.find("auto-key/ike-gateway/entry")
            tunnels.append((
                t.get("name") or "",
                peers.get(gw.get("name") or "", "") if gw is not None else "",
                [(r.text or "").strip() for r in t.findall("auto-key/proxy-id/entry/remote") if r.text],
            ))
    else:
        lines = _panos_lines(content)
        peers = {
            name: _first(e, "peer-address", "ip") or _first(e, "peer-address", "fqdn")
            for name, e in _panos_collect(lines, ("network", "ike", "gateway")).items()
        }
        for name, e in _panos_collect(lines, ("network", "tunnel", "ipsec")).items():
            remotes = [p[p.index("remote") + 1] for p in e["parts"]
                       if p[:2] == ["auto-key", "proxy-id"] and "remote" in p[:-1]]
            tunnels.append((name, peers.get(_first(e, "auto-key", "ike-gateway"), ""), remotes))
    return [{
        "device_ip": dev_ip,
        "device_name": dev_name,
        "kind": "ipsec",
        "name": name,
        "remote_gw": peer,
        "selectors": remotes,
        "pools": [],
        "status": "not_checked_live",
        "observed_at": None,
        "provenance": NOT_CHECKED_LIVE,
    } for name, peer, remotes in tunnels]


def _parse_infra_panos(content: str) -> Dict[str, Any]:
    root = _panos_xml(content)
    if root is not None:
        def texts(*paths: str, xml: ET.Element = root) -> List[str]:
            return _dedup_keep_order([e.text or "" for p in paths for e in xml.findall(p)])

        return {
            "ntp": texts(".//deviceconfig/system/ntp-servers//ntp-server-address"),
            "dns": texts(".//deviceconfig/system/dns-setting/servers/primary",
                         ".//deviceconfig/system/dns-setting/servers/secondary"),
            "syslog": texts(".//log-settings/syslog/entry/server/entry/server"),
            "dhcp_helpers": [],
            "aaa": texts(*(f".//server-profile/{kind}/entry/server/entry/{tag}"
                           for kind in ("radius", "tacplus", "ldap") for tag in ("ip-address", "address"))),
            "snmp": texts(".//log-settings/snmptrap/entry/version//server/entry/manager"),
        }
    ntp = re.findall(r"ntp-server-address\s+(\S+)", content or "")
    dns = re.findall(r"dns-setting\s+servers\s+(?:primary|secondary)\s+(\S+)", content or "")
    syslog = re.findall(r"log-settings\s+syslog\s+\S+\s+server\s+\S+\s+server\s+(\S+)", content or "")
    aaa = re.findall(r"server-profile\s+(?:radius|tacplus|ldap)\s+\S+\s+server\s+\S+\s+(?:ip-address|address)\s+(\S+)", content or "")
    snmp = re.findall(r"log-settings\s+snmptrap\s+\S+\s+version\s+\S+\s+server\s+\S+\s+manager\s+(\S+)", content or "")
    return {
        "ntp": _dedup_keep_order(ntp),
        "dns": _dedup_keep_order(dns),
        "syslog": _dedup_keep_order(syslog),
        "dhcp_helpers": [],
        "aaa": _dedup_keep_order(aaa),
        "snmp": _dedup_keep_order(snmp),
    }


def parse_infra_services(content: str, cfg_type: str) -> Dict[str, Any]:
    """Extract NTP, DNS, Syslog, DHCP helper, AAA, and SNMP servers from backup text."""
    if cfg_type == "fortios":
        return _parse_infra_fortios(content)
    if cfg_type == "panos":
        return _parse_infra_panos(content)
    return _parse_infra_ios(content)


def _extract_ios_vpn(dev_ip: str, dev_name: str, analysis: dict) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for item in analysis.get("vpn") or []:
        if not isinstance(item, dict):
            continue
        raw = item.get("raw") or ""
        m_dst = re.search(r"^\s*tunnel\s+destination\s+(\S+)", raw, re.MULTILINE | re.IGNORECASE)
        out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "kind": "ios_tunnel",
            "name": item.get("name") or "Tunnel",
            "remote_gw": m_dst.group(1) if m_dst else "",
            "selectors": [],
            "pools": [],
            "status": "not_checked_live",
            "observed_at": None,
            "provenance": NOT_CHECKED_LIVE,
        })
    return out


def _extract_fortios_vpn(
    dev_ip: str,
    dev_name: str,
    analysis: dict,
    obs_entry: Optional[dict],
    obs_at: Optional[str],
    ssl_present: bool,
    ssl_pools: List[str],
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    vpn_info = analysis.get("vpn") if isinstance(analysis.get("vpn"), dict) else {}
    peers = vpn_info.get("peers") or []
    live_tunnels = {
        t.get("name"): t
        for t in ((obs_entry or {}).get("tunnels") or {}).get("tunnels") or []
        if isinstance(t, dict) and t.get("name")
    }
    seen: Set[str] = set()
    for p in peers:
        name = p.get("name") or ""
        if not name or name in seen:
            continue
        seen.add(name)
        live = live_tunnels.get(name)
        if live:
            status = "up" if live.get("up") else "down"
            prov = SNAPSHOT
            selectors = list(live.get("dst") or [])
            t_obs = obs_at
        else:
            status = "not_checked_live"
            prov = NOT_CHECKED_LIVE
            selectors = []
            t_obs = None
        out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "kind": "ipsec",
            "name": name,
            "remote_gw": p.get("remote_gw") or (live.get("remote_gw") if live else "") or "",
            "selectors": selectors,
            "pools": [],
            "status": status,
            "observed_at": t_obs,
            "provenance": prov,
        })

    if ssl_present or ssl_pools:
        out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "kind": "ssl_vpn",
            "name": "ssl.root",
            "remote_gw": "",
            "selectors": [],
            "pools": ssl_pools,
            "status": "configured",
            "observed_at": None,
            "provenance": CONFIGURED_ONLY,
        })
    return out


def _apply_infra_consistency(infra_list: List[Dict[str, Any]]) -> None:
    if not infra_list:
        return
    for row in infra_list:
        if row["active_svi_count"] >= 2 and 0 < len(row["dhcp_helpers"]) < row["active_svi_count"]:
            row["anomalies"].append("svi_missing_dhcp_helper")

    if len(infra_list) < 2:
        return
    for key_name, miss_code, diff_code in (
        ("ntp", "missing_ntp", "inconsistent_ntp"),
        ("syslog", "missing_syslog", "inconsistent_syslog"),
        ("dns", "", "inconsistent_dns"),
    ):
        non_empty = [tuple(sorted(r[key_name])) for r in infra_list if r[key_name]]
        if not non_empty:
            continue
        majority = Counter(non_empty).most_common(1)[0][0]
        for row in infra_list:
            cur = tuple(sorted(row[key_name]))
            if not cur:
                if miss_code:
                    row["anomalies"].append(miss_code)
            elif cur != majority:
                row["anomalies"].append(diff_code)


_FHRP_NAMES = {"standby": "HSRP", "vrrp": "VRRP"}


def parse_fhrp_config(dev_ip: str, dev_name: str, content: str) -> List[Dict[str, Any]]:
    """Parse HSRP and VRRP per interface: IOS one-liners and NX-OS ``hsrp N`` blocks."""
    entries: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    cur_iface = ""
    nx_group = ""

    def _entry(proto: str, grp: str) -> Dict[str, Any]:
        return entries.setdefault((cur_iface, proto, grp), {
            "device_ip": dev_ip,
            "device_name": dev_name,
            "interface": cur_iface,
            "protocol": proto,
            "group": grp,
            "vip": "",
            "priority": 100,
            "preempt": False,
            "provenance": CONFIGURED_ONLY,
        })

    for raw in config_analyzer.running_config(content or ""):
        s = raw.strip()
        low = s.lower()
        if not raw[:1].isspace() and s:
            cur_iface = s.split(None, 1)[1].strip() if low.startswith("interface ") else ""
            nx_group = ""
            continue
        if not cur_iface or not raw[:1].isspace():
            continue

        m_nx = re.fullmatch(r"hsrp\s+(\d+)(?:\s+ipv4)?", low)
        if m_nx:
            nx_group = m_nx.group(1)
            _entry("HSRP", nx_group)
            continue
        if nx_group and low.startswith(("ip ", "priority ", "preempt")):
            low = f"standby {nx_group} {low}"
        # IOS leaves out group 0: "standby ip 192.0.2.1".
        low = re.sub(r"^standby\s+(?=ip\s|priority\s|preempt\b)", "standby 0 ", low)

        m_vip = re.match(r"^(standby|vrrp)\s+(\d+)\s+ip\s+(\d\S+)(\s+secondary)?", low)
        if m_vip:
            entry = _entry(_FHRP_NAMES[m_vip.group(1)], m_vip.group(2))
            if not m_vip.group(4):
                entry["vip"] = m_vip.group(3)
            continue
        m_prio = re.match(r"^(standby|vrrp)\s+(\d+)\s+priority\s+(\d+)", low)
        if m_prio:
            _entry(_FHRP_NAMES[m_prio.group(1)], m_prio.group(2))["priority"] = int(m_prio.group(3))
            continue
        m_pre = re.match(r"^(standby|vrrp)\s+(\d+)\s+preempt\b", low)
        if m_pre:
            _entry(_FHRP_NAMES[m_pre.group(1)], m_pre.group(2))["preempt"] = True

    return sorted(entries.values(), key=lambda x: (x["device_name"], x["interface"], x["protocol"], int(x["group"]) if x["group"].isdigit() else 0))


def _ios_redundancy_and_edge(
    dev_ip: str,
    dev_name: str,
    raw_content: str,
    analysis: dict,
    portchannels_dev: List[Dict[str, Any]],
    fhrp_out: List[Dict[str, Any]],
    spof_out: List[Dict[str, Any]],
    edge_acls_out: List[Dict[str, Any]],
    edge_switches_out: List[Dict[str, Any]],
) -> None:
    fhrp_out.extend(parse_fhrp_config(dev_ip, dev_name, raw_content))
    stp_cfg = parse_stp_config(raw_content)
    stp_ports = {g["iface"]: g for g in stp_cfg.get("guard_ports") or []}

    active_trunk_pos: Set[str] = set()
    active_single_trunks: List[str] = []
    po_member_counts = {str(p["group"]): len(p.get("members") or []) for p in portchannels_dev}

    trunk_ports: Dict[str, List[str]] = {g: [] for g in po_member_counts}

    active_access: List[str] = []
    vlan1_ports: List[str] = []
    no_pf_ports: List[str] = []
    no_bg_ports: List[str] = []

    for iface in analysis.get("interfaces") or []:
        iname = iface.get("name") or ""
        mode = iface.get("mode") or ""
        shut = bool(iface.get("shutdown"))
        cg = str(iface.get("channel_group") or "").strip()

        if cg and not shut:
            trunk_ports.setdefault(cg, []).append(iname)

        if iface.get("acl_in") or iface.get("acl_out"):
            edge_acls_out.append({
                "device_ip": dev_ip,
                "device_name": dev_name,
                "interface": iname,
                "mode": mode or "unknown",
                "ip": iface.get("ip") or "",
                "acl_in": iface.get("acl_in") or "",
                "acl_out": iface.get("acl_out") or "",
                "shutdown": shut,
                "provenance": CONFIGURED_ONLY,
            })

        if mode == "trunk" and not shut:
            if iname.lower().startswith("port-channel"):
                m_po = re.search(r"(\d+)$", iname)
                if m_po:
                    active_trunk_pos.add(m_po.group(1))
            elif cg:
                active_trunk_pos.add(cg)
            else:
                active_single_trunks.append(iname)

        if mode == "access" and not shut:
            active_access.append(iname)
            acc_v = str(iface.get("access_vlan") or "").strip()
            if not acc_v or acc_v == "1":
                vlan1_ports.append(iname)
            g = stp_ports.get(iname) or {}
            if not (stp_cfg.get("portfast_default") or g.get("portfast")):
                no_pf_ports.append(iname)
            if not (stp_cfg.get("bpduguard_default") or g.get("bpduguard")):
                no_bg_ports.append(iname)

    links = [{"name": f"Po{g}", "count": max(po_member_counts.get(g, 0), 1), "ports": trunk_ports.get(g, [])}
             for g in sorted(active_trunk_pos)]
    links += [{"name": n, "count": 1, "ports": [n]} for n in active_single_trunks]
    if links:
        spof_out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "links": links,
            "anomalies": [],
            "provenance": CONFIGURED_ONLY,
        })

    if active_access:
        sw_anoms: List[str] = []
        if vlan1_ports:
            sw_anoms.append("access_ports_on_vlan1")
        if no_bg_ports:
            sw_anoms.append("access_ports_no_bpduguard")
        edge_switches_out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "active_access_ports": len(active_access),
            "default_vlan1_ports": vlan1_ports,
            "missing_portfast_ports": no_pf_ports,
            "missing_bpduguard_ports": no_bg_ports,
            "anomalies": sw_anoms,
            "provenance": CONFIGURED_ONLY,
        })


def _is_network_neighbor(neighbor: Dict[str, Any]) -> bool:
    """False for what hangs off a switch: access points, phones, servers. An
    access point announces itself as "Router Trans-Bridge"."""
    caps = (neighbor.get("capabilities") or "").lower()
    return not caps or "switch" in caps or ("router" in caps and "trans" not in caps)


def _apply_uplink_direction(
    rows: List[Dict[str, Any]],
    neighbors: Dict[str, List[Dict[str, Any]]],
    names: Dict[str, str],
    roots: Set[str],
) -> None:
    """Split the trunks of each switch by where they lead, then flag the ones
    with a single way up.

    ``roots`` are the firewalls and the switches that route: a trunk towards a
    device nearer to them is an uplink, a farther one a downlink, an equal one a
    peer. A trunk whose neighbor is not known stays ``unknown`` and counts as a
    possible uplink: no switch is called at risk on a guess."""
    by_name = {core_engine.base_hostname(n).lower(): ip for ip, n in names.items()}

    def resolve(n: Dict[str, Any]) -> str:
        ip = n.get("neighbor_ip") or ""
        return ip if ip in names else by_name.get(core_engine.base_hostname(n.get("neighbor_id") or "").lower(), "")

    graph: Dict[str, Set[str]] = {}
    for ip, found in neighbors.items():
        for n in found:
            other = resolve(n)
            if other and other != ip:
                graph.setdefault(ip, set()).add(other)
                graph.setdefault(other, set()).add(ip)
    dist = {ip: 0 for ip in roots if ip in graph}
    queue = deque(dist)
    while queue:
        cur = queue.popleft()
        for other in graph[cur]:
            if other not in dist:
                dist[other] = dist[cur] + 1
                queue.append(other)

    for row in rows:
        ip = row["device_ip"]
        by_port: Dict[str, List[Dict[str, Any]]] = {}
        for n in neighbors.get(ip) or []:
            by_port.setdefault(core_engine._normalize_iface(n.get("local_port") or ""), []).append(n)
        sides: Dict[str, List[str]] = {"uplinks": [], "downlinks": [], "peers": [], "unknown": []}
        ways_up = 0
        for link in row.pop("links"):
            found = [n for p in link["ports"] for n in by_port.get(core_engine._normalize_iface(p), [])]
            known = [dist[o] for o in map(resolve, found) if o in dist and o != ip]
            if ip in dist and known:
                nearest = min(known)
                side = "uplinks" if nearest < dist[ip] else "peers" if nearest == dist[ip] else "downlinks"
            elif found and not any(_is_network_neighbor(n) for n in found):
                side = "downlinks"
            else:
                side = "unknown"
            sides[side].append(link["name"])
            if side in ("uplinks", "unknown"):
                ways_up += link["count"]
        row.update(sides)
        if ways_up == 1 and not sides["peers"]:
            row["anomalies"].append("single_uplink_spof")


def _build_findings(
    vlans_out: List[Dict[str, Any]],
    trunks_out: List[Dict[str, Any]],
    portchannels_out: List[Dict[str, Any]],
    stp_out: List[Dict[str, Any]],
    zones_matrix_out: List[Dict[str, Any]],
    exposed_out: List[Dict[str, Any]],
    vpn_out: List[Dict[str, Any]],
    infra_out: List[Dict[str, Any]],
    red_groups: List[Dict[str, Any]],
    spof_out: List[Dict[str, Any]],
    edge_switches_out: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    def _add(severity: str, code: str, section: str, target: str, dev_name: str, dev_ip: str, detail: str, prov: str) -> None:
        findings.append({
            "severity": severity,
            "code": code,
            "section": section,
            "target": target,
            "device_name": dev_name,
            "device_ip": dev_ip,
            "detail": detail,
            "provenance": prov,
        })

    for v in vlans_out:
        vid = v["vlan_id"]
        if "vlan_name_mismatch" in v["anomalies"]:
            _add("warning", "vlan_name_mismatch", "vlans", vid, ", ".join(v["devices"]), "", f"VLAN {vid}", v["provenance"])
        if "vlan_not_in_blueprint" in v["anomalies"]:
            _add("info", "vlan_not_in_blueprint", "vlans", vid, ", ".join(v["devices"]), "", f"VLAN {vid}", v["provenance"])

    for t in trunks_out:
        if "access_vlan_missing_on_trunks" in t["anomalies"]:
            _add("warning", "access_vlan_missing_on_trunks", "trunks", t["interface"], t["device_name"], t["device_ip"], f"{t['device_name']} {t['interface']}", t["provenance"])

    for po in portchannels_out:
        for code in po["anomalies"]:
            sev = "error" if code == "portchannel_down" else "warning"
            _add(sev, code, "portchannels", po["port_channel"], po["device_name"], po["device_ip"], f"{po['device_name']} {po['port_channel']}", po["provenance"])

    for s in stp_out:
        for code in s["anomalies"]:
            _add("warning", code, "stp", s["device_name"], s["device_name"], s["device_ip"], s['device_name'] if s['mode'] == 'unknown' else f"{s['device_name']} ({s['mode']})", s["provenance"])

    for zm in zones_matrix_out:
        for c in zm["cells"]:
            if c["posture"] == "ANY_ANY":
                _add("error", "zone_any_any", "zones", f"{c['src']} {c['dst']}", zm["device_name"], zm["device_ip"], f"{zm['device_name']} ({zm['vdom']}): {c['src']} -> {c['dst']}", zm["provenance"])
            elif c["posture"] == "OPEN":
                _add("error", "zone_open", "zones", f"{c['src']} {c['dst']}", zm["device_name"], zm["device_ip"], f"{zm['device_name']} ({zm['vdom']}): {c['src']} -> {c['dst']}", zm["provenance"])
            elif any(tag.startswith(("OT:", "RISKY:", "CLEARTEXT:")) for tag in c["risk_tags"]):
                _add("warning", "zone_risky_ports", "zones", f"{c['src']} {c['dst']}", zm["device_name"], zm["device_ip"], f"{zm['device_name']} ({zm['vdom']}): {c['src']} -> {c['dst']}", zm["provenance"])

    for e in exposed_out:
        if e["status"] == "PUBLISHED_ACTIVE" and any(t.startswith(("OT:", "RISKY:", "CLEARTEXT:", "ANY_ANY")) for t in e["risk_tags"]):
            _add("error", "exposed_risky_vip", "exposed", e["vip_name"], e["device_name"], e["device_ip"], f"{e['vip_name']} ({e['extip']} -> {e['mappedip']})", e["provenance"])
        elif e["status"] == "ORPHAN_VIP":
            _add("info", "orphan_vip", "exposed", e["vip_name"], e["device_name"], e["device_ip"], f"{e['vip_name']} ({e['extip']})", e["provenance"])

    for vpn in vpn_out:
        if vpn["status"] == "down":
            _add("error", "vpn_tunnel_down", "vpn", vpn["name"], vpn["device_name"], vpn["device_ip"], f"{vpn['device_name']}: {vpn['name']}", vpn["provenance"])

    for row in infra_out:
        for code in row["anomalies"]:
            _add("warning", code, "services", row["device_name"], row["device_name"], row["device_ip"], row["device_name"], row["provenance"])

    for g in red_groups:
        if (g.get("health") or "").lower() in ("degraded", "critical", "down"):
            _add("error", "ha_degraded", "redundancy", g.get("name") or "", g.get("name") or "", g.get("logical_device_ip") or "", f"{g.get('name')} ({g.get('health')})", SNAPSHOT)

    for sp in spof_out:
        if "single_uplink_spof" in sp["anomalies"]:
            _add("warning", "single_uplink_spof", "redundancy", sp["device_name"], sp["device_name"], sp["device_ip"], f"{sp['device_name']} (1 uplink)", sp["provenance"])

    for es in edge_switches_out:
        for code in es["anomalies"]:
            _add("warning", code, "edge", es["device_name"], es["device_name"], es["device_ip"], es["device_name"], es["provenance"])

    findings.sort(key=lambda x: (_SEV_RANK.get(x["severity"], 9), x["section"], x["detail"]))
    return findings


@backup_store.single_backup_walk()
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
    try:
        red_groups = redundancy_service.list_groups(group_scope=[key]) or []
    except Exception:
        red_groups = []
    red_sig = tuple((g.get("id"), g.get("health"), len(g.get("members") or [])) for g in red_groups)
    cache_key = _build_cache_key(key, devices, bp_rev, obs_at) + (red_sig,)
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
    vpn_out: List[Dict[str, Any]] = []
    infra_out: List[Dict[str, Any]] = []
    fhrp_out: List[Dict[str, Any]] = []
    spof_out: List[Dict[str, Any]] = []
    edge_acls_out: List[Dict[str, Any]] = []
    edge_switches_out: List[Dict[str, Any]] = []
    neighbors: Dict[str, List[Dict[str, Any]]] = {}
    names: Dict[str, str] = {}
    roots: Set[str] = set()

    for dev in sorted(devices, key=lambda d: (d.get("Hostname") or d.get("Name") or d.get("IP") or "").lower()):
        dev_ip = dev["IP"]
        dev_name = (dev.get("Hostname") or dev.get("Name") or dev_ip).strip()
        vendor = (dev.get("Vendor") or "").strip()
        names[dev_ip] = dev_name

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

        if cfg_type == "panos" and not _panos_readable(raw_content):
            unsup_cnt += 1
            cov_devices.append({
                "ip": dev_ip, "name": dev_name, "vendor": vendor or cfg_type,
                "status": "unreadable", "backup_mtime": bmtime, "has_ops_snapshot": False,
            })
            continue
        if cfg_type == "panos":
            raw_content = as_set(raw_content)

        has_ops = bool(
            _extract_section(raw_content, "SHOW ETHERCHANNEL SUMMARY")
            or _extract_section(raw_content, "SHOW SPANNING-TREE SUMMARY")
            or dev_ip in obs_data
        )
        analysis = config_analyzer.analyze_device_cached(dev_ip, key) or {}
        fortios_dyn_protos: List[str] = []

        if cfg_type == "ios":
            po_before = len(portchannels_out)
            _ios_device_l2(
                dev_ip, dev_name, raw_content, analysis,
                vlans_agg, trunks_out, portchannels_out, stp_out, has_ops,
            )
            _ios_redundancy_and_edge(
                dev_ip, dev_name, raw_content, analysis,
                portchannels_out[po_before:],
                fhrp_out, spof_out, edge_acls_out, edge_switches_out,
            )
            vpn_out.extend(_extract_ios_vpn(dev_ip, dev_name, analysis))
            neighbors[dev_ip] = core_engine.parse_cdp_lldp_neighbors(raw_content)
            cov_status = "parsed" if has_ops else "partial"
            if cov_status == "partial":
                partial_cnt += 1
            else:
                parsed_cnt += 1
        elif cfg_type == "fortios":
            _fortios_vlans_agg(dev_ip, dev_name, analysis, vlans_agg)
            ssl_pools_seen: List[str] = []
            ssl_present = False
            for vdom_name, vtext in _split_fortios_vdom_texts(raw_content):
                fenv = parse_fortios_config(vtext)
                fortios_dyn_protos.extend(fenv.route_table.protocols or [])
                zones_matrix_out.append(
                    _build_zone_matrix_for_env(dev_ip, dev_name, "fortios", vdom_name, fenv)
                )
                exposed_out.extend(_extract_exposed_servers(dev_ip, dev_name, vdom_name, fenv))
                if fenv.ssl_vpn_present or fenv.ssl_vpn_pools:
                    ssl_present = True
                    for p in fenv.ssl_vpn_pools:
                        if p not in ssl_pools_seen:
                            ssl_pools_seen.append(p)
            vpn_out.extend(_extract_fortios_vpn(
                dev_ip, dev_name, analysis, obs_data.get(dev_ip), obs_at, ssl_present, ssl_pools_seen,
            ))
            parsed_cnt += 1
            cov_status = "parsed"
        else:
            # PAN-OS (set CLI or XML)
            for vsys, vtext in _panos_vsys_texts(raw_content):
                penv = parse_panos_config(vtext)
                zones_matrix_out.append(
                    _build_zone_matrix_for_env(dev_ip, dev_name, "panos", vsys, penv)
                )
                exposed_out.extend(_extract_exposed_servers(dev_ip, dev_name, vsys, penv))
            vpn_out.extend(_extract_panos_vpn(dev_ip, dev_name, raw_content))
            parsed_cnt += 1
            cov_status = "parsed"

        cov_devices.append({
            "ip": dev_ip, "name": dev_name, "vendor": vendor or cfg_type,
            "status": cov_status, "backup_mtime": bmtime, "has_ops_snapshot": has_ops,
        })

        infra = parse_infra_services(raw_content, cfg_type)
        active_svi_count = sum(
            1 for v in (analysis.get("vlans") or [])
            if isinstance(v, dict) and v.get("svi") and v["svi"].get("ip") and not v["svi"].get("shutdown")
        )
        if cfg_type != "ios" or active_svi_count >= 2:
            roots.add(dev_ip)
        infra_out.append({
            "device_ip": dev_ip,
            "device_name": dev_name,
            "vendor": vendor or cfg_type,
            "ntp": infra["ntp"],
            "dns": infra["dns"],
            "syslog": infra["syslog"],
            "dhcp_helpers": infra["dhcp_helpers"],
            "aaa": infra["aaa"],
            "snmp": infra["snmp"],
            "active_svi_count": active_svi_count,
            "anomalies": [],
            "provenance": CONFIGURED_ONLY,
        })

        # Routes: backup static + blueprint_observe snapshot overlay
        rt_backup = route_table.routes_from_backup(dev) or {}
        live_obs = (obs_data.get(dev_ip) or {}).get("routes") if dev_ip in obs_data else None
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

    _apply_infra_consistency(infra_out)
    _apply_uplink_direction(spof_out, neighbors, names, roots)
    findings_out = _build_findings(
        vlans_out, trunks_out, portchannels_out, stp_out,
        zones_matrix_out, exposed_out, vpn_out, infra_out,
        red_groups, spof_out, edge_switches_out,
    )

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
            "vpn": len(vpn_out),
            "infra_services": len(infra_out),
            "redundancy": len(red_groups) + len(fhrp_out) + len(spof_out),
            "edge_security": len(edge_acls_out) + len(edge_switches_out),
            "findings": len(findings_out),
        },
        "findings": findings_out,
        "vlans": vlans_out,
        "trunks": trunks_out,
        "portchannels": portchannels_out,
        "stp": stp_out,
        "routes": routes_out,
        "zones_matrix": zones_matrix_out,
        "exposed_servers": exposed_out,
        "vpn": vpn_out,
        "infra_services": infra_out,
        "redundancy": {
            "groups": red_groups,
            "fhrp": fhrp_out,
            "spof_switches": spof_out,
        },
        "edge_security": {
            "acls": edge_acls_out,
            "switches": edge_switches_out,
        },
    }

    with _CACHE_LOCK:
        _DOSSIER_CACHE[key] = (cache_key, result)
    return result


# ---- Snapshots & Diff (Before vs After maintenance) ------------------------

def _snap_dir(org: str) -> str:
    safe_org = backup_store.sanitize_filename(vlan_routing.tenant_key(org)) or "default"
    return os.path.join(data_config.get_path("dossier_snapshots"), safe_org)


def _snap_path(org: str, snap_id: str) -> str:
    if not _SNAP_ID_RE.fullmatch(snap_id or ""):
        raise LookupError(f"Invalid snapshot id: {snap_id}")
    return os.path.join(_snap_dir(org), f"{snap_id}.json")


def save_snapshot(org: str, label: str = "", by: str = "") -> Dict[str, Any]:
    """Persist a point-in-time Dossier snapshot on disk under DATA_DIR."""
    dossier = build_dossier(org)
    now = datetime.now(timezone.utc)
    snap_id = now.strftime("%Y%m%dT%H%M%SZ") + f"_{int(time.time() * 1000) % 100000:05d}"
    sdir = _snap_dir(org)
    os.makedirs(sdir, exist_ok=True)
    record = {
        "id": snap_id,
        "org": org,
        "created_at": now.isoformat(timespec="seconds"),
        "label": (label or "").strip()[:120],
        "by": by or "",
        "dossier": dossier,
    }
    data_config.atomic_write(os.path.join(sdir, f"{snap_id}.json"), record)

    # Prune oldest beyond MAX_SNAPSHOTS_PER_ORG
    files = sorted(f for f in os.listdir(sdir) if f.endswith(".json"))
    for old in files[:-MAX_SNAPSHOTS_PER_ORG]:
        try:
            os.remove(os.path.join(sdir, old))
        except OSError:
            pass

    return {
        "id": snap_id,
        "created_at": record["created_at"],
        "label": record["label"],
        "by": record["by"],
        "summary_counts": dossier["summary_counts"],
    }


def list_snapshots(org: str) -> List[Dict[str, Any]]:
    """Return metadata for saved snapshots of ``org``, newest first."""
    sdir = _snap_dir(org)
    if not os.path.isdir(sdir):
        return []
    out: List[Dict[str, Any]] = []
    for fname in sorted((f for f in os.listdir(sdir) if f.endswith(".json")), reverse=True):
        try:
            with open(os.path.join(sdir, fname), encoding="utf-8") as fh:
                rec = json.load(fh)
            out.append({
                "id": rec.get("id") or fname[:-5],
                "created_at": rec.get("created_at") or "",
                "label": rec.get("label") or "",
                "by": rec.get("by") or "",
                "summary_counts": (rec.get("dossier") or {}).get("summary_counts") or {},
            })
        except Exception:
            continue
    return out


def _load_snapshot_dossier(org: str, snap_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    if snap_id == "current":
        d = build_dossier(org)
        return {"id": "current", "created_at": "", "label": "current"}, d
    path = _snap_path(org, snap_id)
    if not os.path.isfile(path):
        raise LookupError(f"Snapshot '{snap_id}' not found.")
    with open(path, encoding="utf-8") as fh:
        rec = json.load(fh)
    return {"id": rec["id"], "created_at": rec.get("created_at", ""), "label": rec.get("label", "")}, rec["dossier"]


def _diff_value(before: Any, after: Any) -> Tuple[str, str]:
    """The two sides as text; of two lists only the elements that differ."""
    if isinstance(before, dict) or isinstance(after, dict):
        before = [f"{k}: {v}" for k, v in (before or {}).items()]
        after = [f"{k}: {v}" for k, v in (after or {}).items()]
    if isinstance(before, list) or isinstance(after, list):
        b, a = [str(x) for x in before or []], [str(x) for x in after or []]
        return ", ".join(x for x in b if x not in a), ", ".join(x for x in a if x not in b)
    return ("" if before is None else str(before)), ("" if after is None else str(after))


def _diff_items(base: list, target: list, key_fn, label_fn, fields_fn) -> Dict[str, list]:
    """Items added, removed and changed, the last with the fields that differ.

    What was read from the device and what is only configured are different
    facts: an item whose source changed is listed apart, not as a change."""
    bmap = {key_fn(x): x for x in base}
    tmap = {key_fn(x): x for x in target}
    changed, not_comparable = [], []
    for k in sorted(bmap.keys() & tmap.keys()):
        b, t = bmap[k], tmap[k]
        if b.get("provenance") != t.get("provenance"):
            not_comparable.append(label_fn(t))
            continue
        bf, tf = fields_fn(b), fields_fn(t)
        fields = []
        for name in tf:
            before, after = _diff_value(bf[name], tf[name])
            if before != after:
                fields.append({"field": name, "before": before, "after": after})
        if fields:
            changed.append({"label": label_fn(t), "fields": fields})
    return {
        "added": [label_fn(tmap[k]) for k in sorted(tmap.keys() - bmap.keys())],
        "removed": [label_fn(bmap[k]) for k in sorted(bmap.keys() - tmap.keys())],
        "changed": changed,
        "not_comparable": not_comparable,
    }


def _pick(*names: str):
    return lambda item: {n: item.get(n) for n in names}


def _on_device(*names: str):
    """Label "<device> <names...>" of an item."""
    return lambda item: " ".join(str(x) for x in [item["device_name"], *(item.get(n) for n in names)] if x)


def _rule_text(r: Dict[str, Any]) -> str:
    off = " (disabled)" if r.get("disabled") else ""
    return f"#{r['id']} {r['action']} {r['src']} -> {r['dst']} {r['service']}{off}"


def diff_dossier(org: str, base_id: str, target_id: str = "current") -> Dict[str, Any]:
    """Compare two Dossier snapshots (or one snapshot against live current backups)."""
    base_meta, base = _load_snapshot_dossier(org, base_id)
    tgt_meta, tgt = _load_snapshot_dossier(org, target_id)

    def section(get, key_names, label_fn, fields_fn) -> Dict[str, list]:
        return _diff_items(get(base), get(tgt), lambda x: tuple(str(x.get(n) or "") for n in key_names),
                           label_fn, fields_fn)

    def rows(name: str, sub: str = ""):
        return lambda d: ((d.get(name) or {}).get(sub) if sub else d.get(name)) or []

    # Routes: the source is per device, so the devices are matched first.
    sources = [{d["device_ip"]: d.get("provenance") for d in x.get("routes") or []} for x in (base, tgt)]
    mixed = {ip for ip in sources[0].keys() & sources[1].keys() if sources[0][ip] != sources[1][ip]}

    def routes(d):
        return [{**r, "device_ip": dev["device_ip"], "device_name": dev["device_name"]}
                for dev in d.get("routes") or [] if dev["device_ip"] not in mixed
                for r in dev.get("routes") or []]

    def cells(d):
        return [{**c, "device_ip": z["device_ip"], "device_name": z["device_name"], "vdom": z["vdom"]}
                for z in d.get("zones_matrix") or [] for c in z.get("cells") or []]

    dev = ("device_ip",)
    sections = {
        "vlans": section(
            rows("vlans"), ("vlan_id",), lambda v: f"VLAN {v['vlan_id']}",
            lambda v: {"names": v.get("names_by_device"),
                       "gateways": [f"{g['device_name']} {g['ip']}" for g in v.get("gateways") or []],
                       "access_port_count": v.get("access_port_count"),
                       "devices": v.get("devices")}),
        "trunks": section(
            rows("trunks"), dev + ("interface",), _on_device("interface"),
            _pick("allowed_vlans", "native_vlan", "shutdown", "channel_group")),
        "portchannels": section(
            rows("portchannels"), dev + ("group",), _on_device("port_channel"),
            lambda p: {"status": p.get("status"), "protocol": p.get("protocol"),
                       "members": [f"{m['port']} {m['status']}" for m in p.get("members") or []]}),
        "stp": section(
            rows("stp"), dev, _on_device(),
            _pick("mode", "root_bridge_for", "vlan_priorities", "root_primary_vlans",
                  "portfast_default", "bpduguard_default")),
        "routes": section(
            routes, dev + ("vrf", "network", "gateway"), _on_device("network", "gateway", "vrf"),
            _pick("interface", "type", "distance")),
        "zones": section(
            cells, dev + ("vdom", "src", "dst"),
            lambda c: f"{c['device_name']} ({c['vdom']}) {c['src']} -> {c['dst']}",
            lambda c: {"posture": c.get("posture"), "rules": [_rule_text(r) for r in c.get("rules") or []]}),
        "exposed": section(
            rows("exposed_servers"), dev + ("vdom", "vip_name"), _on_device("vip_name"),
            _pick("status", "extip", "mappedip", "extport", "mappedport", "services")),
        "vpn": section(
            rows("vpn"), dev + ("kind", "name"), _on_device("name"),
            _pick("status", "remote_gw", "selectors", "pools")),
        "services": section(
            rows("infra_services"), dev, _on_device(),
            lambda x: {**_pick("ntp", "dns", "syslog", "aaa", "snmp")(x),
                       "dhcp_helpers": [f"{h['iface']} {'/'.join(h['servers'])}" for h in x.get("dhcp_helpers") or []]}),
        "ha": section(
            rows("redundancy", "groups"), ("name",), lambda g: g.get("name") or "",
            lambda g: {"status": g.get("health"), "member_count": len(g.get("members") or [])}),
        "fhrp": section(
            rows("redundancy", "fhrp"), dev + ("interface", "protocol", "group"),
            _on_device("interface", "protocol", "group"), _pick("vip", "priority", "preempt")),
        "uplinks": section(
            rows("redundancy", "spof_switches"), dev, _on_device(),
            _pick("uplinks", "downlinks", "peers", "unknown")),
        "edge": section(
            rows("edge_security", "switches"), dev, _on_device(),
            _pick("default_vlan1_ports", "missing_portfast_ports", "missing_bpduguard_ports")),
        "acls": section(
            rows("edge_security", "acls"), dev + ("interface",), _on_device("interface"),
            _pick("acl_in", "acl_out")),
    }
    sections["routes"]["not_comparable"] = sorted(
        d["device_name"] for d in tgt.get("routes") or [] if d["device_ip"] in mixed)

    b_find = {(f["code"], f["section"], f["target"], f["device_ip"]): f for f in base.get("findings") or []}
    t_find = {(f["code"], f["section"], f["target"], f["device_ip"]): f for f in tgt.get("findings") or []}
    return {
        "org": org,
        "base": base_meta,
        "target": tgt_meta,
        "sections": sections,
        "findings": {
            "new": [t_find[k] for k in sorted(t_find.keys() - b_find.keys())],
            "resolved": [b_find[k] for k in sorted(b_find.keys() - t_find.keys())],
        },
    }
