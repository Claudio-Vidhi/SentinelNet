# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation, phase A: what an IP is allowed to do, read from backups.

Answers exposure, never behaviour: which firewall places the IP, which rules
mention it, what a fixed set of probe flows is allowed to reach (decided by
the policy_test engine, so order, shadowing and routing count), and which
controls inspect or log that traffic. Pure: the router loads the backups.

Phase D adds inbound probes from internal networks and SSL-VPN pools, the
published-services detail, protections (deny rules deciding a probe), the
four direction groups and an address book naming any address.
"""

from __future__ import annotations

import ipaddress
import re
import textwrap
from typing import Any, Dict, List, Optional, Tuple

from fw_analyzers.fortios import _forti_get, _forti_set1, _forti_tree
from services.ip_checklist import build_checklist
from services.netsec_audit.model import FAIL
from services.netsec_audit.parser import parse_with_lines
from services.netsec_audit.rules import check_remote_logging
from services.policy_test.engine import _derive_ingress_intf, _rule_stops_walk, evaluate
from services.policy_test.fortios import parse_port_ranges
from services.policy_test.model import Flow, Route, Rule, int_to_ip, ip_to_int, mask_to_prefix_len

# RFC 5737 TEST-NET-3: never a real host, always falls on the default route.
INTERNET_PROBE = "203.0.113.1"
OUTBOUND_PORTS: List[Tuple[str, int]] = (
    [("tcp", p) for p in (22, 23, 25, 53, 80, 443, 445, 3389)] + [("udp", 53)])
LATERAL_PORTS: List[Tuple[str, int]] = [("tcp", p) for p in (22, 23, 445, 3389, 5985)]
RISKY_PORTS = {23, 25, 445, 3389}
# Inbound towards the IP from other internal networks and VPN pools: the
# admin/risky set plus a high port only a service-ALL rule allows.
ALL_SAMPLE_PORT = 61000
INBOUND_PORTS: List[Tuple[str, int]] = [("tcp", p) for p in (
    22, 23, 80, 102, 443, 445, 502, 3389, 5900, ALL_SAMPLE_PORT)]
MAX_INBOUND_SOURCES = 24    # internal subnets + VPN pools probed per firewall
# Published services worth naming: cleartext protocols and OT protocols.
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 80: "HTTP", 161: "SNMP", 5800: "VNC", 5900: "VNC"}
OT_PORTS = {102: "S7", 502: "Modbus", 20000: "DNP3", 44818: "EtherNet/IP"}
# A whole-IP VIP publishes every port: probe those too, not only OUTBOUND_PORTS.
WHOLE_IP_EXTRA: List[Tuple[str, int]] = (
    [("tcp", p) for p in (21, 102, 502, 5800, 5900, 20000, 44818)] + [("udp", 161)])
BOOK_CAP = 5000             # address book entries per firewall (names for any address)
DIRECTIONS = (("out_internet", ("internet",)), ("out_internal", ("lateral",)),
              ("in_internet", ("inbound",)), ("in_internal", ("internal_in", "vpn_in")))
_ANY_NAMES = {"all", "any", "0.0.0.0/0"}
_IDENTITY_QUALS = {"groups", "users", "fsso-groups"}
FIREWALL_VENDORS = {"fortinet", "fortigate", "paloalto", "panos", "juniper", "junos"}
# Findings that need profile/logging data (FortiOS, PAN-OS); other vendors get
# them as "not evaluated" instead of a silent pass.
PROFILE_FINDINGS = ("no_inspection", "not_logged", "no_log_destination")
PROFILE_VENDORS = ("fortios", "panos")
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
EXCERPT_CAP = 4096          # characters per policy excerpt
MAX_EXCERPTS = 50           # cited policies excerpted per firewall and IP
MAX_TARGETED_PROBES = 16    # extra per-rule targets probed per direction
TRUNCATED_MARK = "# ... truncated"
# Policy blocks carry no credentials, but a backup does elsewhere: redact any
# value that looks like one before it leaves this module.
_SECRET_RE = re.compile(r"(?i)\b(password|passwd|secret|psksecret|pre-shared-key|private-key"
                        r"|api-key|phash|passphrase)\b(\s+|>|\s*=\s*)[^<\n]+")
_ENC_RE = re.compile(r"\bENC\s+\S+")
# Written on top of a backup uploaded from a multi-VDOM console (manual_config.to_backup).
_VDOM_MARK = re.compile(r"^#vdom=([A-Za-z0-9_-]{1,31})\s*$", re.MULTILINE)
MAX_INTERNAL_NETS = 20      # internal networks named for the suspicious-activity hunt


def firewall_devices(devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Inventory entries this feature investigates: the firewalls."""
    return [d for d in devices
            if (d.get("Vendor") or "").lower() in FIREWALL_VENDORS and d.get("IP")]


def scrub(text: str) -> str:
    """Redact credential-looking values from a config excerpt."""
    return _ENC_RE.sub("ENC <redacted>", _SECRET_RE.sub(r"\1\2<redacted>", text))


def _cap(text: str) -> Tuple[str, bool]:
    if len(text) <= EXCERPT_CAP:
        return text, False
    cut = text[:EXCERPT_CAP]
    return cut[:cut.rfind("\n") + 1 or EXCERPT_CAP] + TRUNCATED_MARK, True


def fortios_policy_blocks(content: str) -> Dict[str, List[Tuple[str, str]]]:
    """Policy id -> [(vdom, raw `edit <id> ... next` block)] from a FortiOS backup.

    Line-based so the block is the backup's own text. VDOM is the `edit` under
    `config vdom` that encloses the policy table ("" on a single-VDOM box).
    """
    blocks: Dict[str, List[Tuple[str, str]]] = {}
    stack: List[Tuple[str, str]] = []  # ("config"|"edit", name) of every open level
    cur: Optional[Tuple[str, str, List[str]]] = None
    depth = 0
    for raw in (content or "").splitlines():
        s = raw.strip()
        low = s.lower()
        if cur is not None:
            cur[2].append(raw.rstrip())
            if low.startswith(("config ", "edit ")):
                depth += 1
            elif low in ("next", "end"):
                if depth == 0:
                    blocks.setdefault(cur[0], []).append(
                        (cur[1], textwrap.dedent("\n".join(cur[2]))))
                    cur = None
                    stack.pop()
                else:
                    depth -= 1
            continue
        if low.startswith("config "):
            stack.append(("config", low[7:].strip()))
        elif low.startswith("edit "):
            name = s[5:].strip().strip('"')
            if stack and stack[-1] == ("config", "firewall policy"):
                vdom = next((stack[i + 1][1] for i in range(len(stack) - 1)
                             if stack[i] == ("config", "vdom") and stack[i + 1][0] == "edit"), "")
                cur, depth = (name, vdom, [raw.rstrip()]), 0
            stack.append(("edit", name))
        elif low in ("next", "end") and stack:
            stack.pop()
    return blocks


def panos_policy_blocks(content: str, env: Any) -> Dict[str, List[Tuple[str, str]]]:
    """Rule name -> [(vsys, raw text)]: the XML <entry> or the parser's set lines."""
    if content.lstrip().startswith("<"):
        from xml.etree import ElementTree as ET

        from drivers.paloalto_panos import _safe_xml_root
        try:
            root = _safe_xml_root(content)
        except (ET.ParseError, ValueError):
            return {}
        blocks: Dict[str, List[Tuple[str, str]]] = {}
        scopes = [((v.attrib.get("name") or ""), v) for v in root.findall(".//vsys/entry")] or [("", root)]
        for vsys, node in scopes:
            for rule in node.findall(".//rulebase/security/rules/entry"):
                blocks.setdefault(rule.attrib.get("name") or "", []).append(
                    (vsys, ET.tostring(rule, encoding="unicode").strip()))
        return blocks
    return {r.id: [("", r.raw_text)] for r in getattr(env, "policies", None) or []}


def _fw_base(device: Dict[str, Any], status: str) -> Dict[str, Any]:
    return {"device_ip": device.get("IP") or "",
            "hostname": device.get("Hostname") or device.get("IP") or "",
            "tenant": device.get("Group") or "", "status": status,
            "config_type": "", "backup_ts": None, "env": None, "remote_log": None,
            "policy_blocks": {}, "address_book": [], "book": [], "vdom": "",
            "log_device": ""}


def address_book(env: Any) -> List[Dict[str, str]]:
    """Routed subnets (by interface) and named address objects as prefix -> name.

    Returned with the results so the UI and the report can name any address,
    the observed-activity ones included, without the backup."""
    out: List[Dict[str, str]] = []
    for r in env.route_table.routes:
        c = r.prefix_cube
        if c.is_any():
            out.append({"name": "internet", "prefix": "0.0.0.0/0", "kind": "interface"})
        elif mask_to_prefix_len(c.mask) is not None:
            out.append({"name": _route_interface(r, env) or r.prefix, "prefix": _cidr(c.value, c.mask),
                        "kind": "interface"})
    for name, cubes in sorted((getattr(env, "addresses", None) or {}).items()):
        for c in cubes:
            if not c.is_any() and mask_to_prefix_len(c.mask) is not None:
                out.append({"name": name, "prefix": _cidr(c.value, c.mask), "kind": "object"})
    # shortcut: objects past BOOK_CAP stay unnamed; raise the cap if a real estate hits it.
    return out[:BOOK_CAP]


def parse_book(book: List[Dict[str, Any]]) -> List[Tuple[int, int, int, str, str]]:
    out = []
    for e in book:
        try:
            net = ipaddress.IPv4Network(e.get("prefix") or "", strict=False)
        except ValueError:
            continue
        out.append((int(net.network_address), int(net.netmask), net.prefixlen,
                    str(e.get("name") or ""), str(e.get("kind") or "object")))
    return out


def book_name(parsed: List[Tuple[int, int, int, str, str]], ip: str) -> str:
    """Most specific object name(s) containing the address; else the interface
    (or "internet" for the default route) it is routed to; "" when unknown."""
    try:
        ip_int = ip_to_int(ip)
    except ValueError:
        return ""
    best: Dict[str, Tuple[int, List[str]]] = {}
    for value, mask, plen, name, kind in parsed:
        if ip_int & mask != value:
            continue
        cur = best.get(kind, (-1, []))
        if plen > cur[0]:
            best[kind] = (plen, [name])
        elif plen == cur[0] and name not in cur[1]:
            cur[1].append(name)
    for kind in ("object", "interface"):
        if kind in best:
            return ", ".join(sorted(best[kind][1])[:3])
    return ""


def unavailable_firewall(device: Dict[str, Any], status: str) -> Dict[str, Any]:
    """A firewall that cannot be investigated (no_backup | unsupported)."""
    return _fw_base(device, status)


def _fortios_log_device(content: str) -> str:
    """Return 'memory' when a FortiGate backup shows no log disk available."""
    low = (content or "").lower()
    if "log hard disk: not available" in low:
        return "memory"
    disk_node = _forti_get(_forti_tree(content or ""), "log disk setting")
    if disk_node and _forti_set1(disk_node, "status", "enable").lower() == "disable":
        return "memory"
    return "disk"


def firewall_context(device: Dict[str, Any], content: str, config_type: str,
                     env: Any, backup_ts: Optional[float]) -> Dict[str, Any]:
    """Parsed firewall, ready for investigate(). Parse once, reuse per IP."""
    fw = _fw_base(device, "ok")
    fw.update(config_type=config_type, backup_ts=backup_ts, env=env)
    if config_type == "fortios":
        fw["remote_log"] = check_remote_logging(parse_with_lines(content)).status != FAIL
        fw["policy_blocks"] = fortios_policy_blocks(content)
        m = _VDOM_MARK.search(content or "")
        fw["vdom"] = m.group(1) if m else ""
        fw["log_device"] = _fortios_log_device(content)
    elif config_type == "panos":
        fw["remote_log"] = env.remote_log
        fw["policy_blocks"] = panos_policy_blocks(content, env)
    else:
        fw["policy_blocks"] = {r.id: [("", r.raw_text)] for r in getattr(env, "policies", None) or []}
    fw["address_book"] = address_book(env)
    fw["book"] = parse_book(fw["address_book"])
    return fw


def _excerpts(fw: Dict[str, Any], policy_ids: List[str]) -> Dict[str, Any]:
    out = []
    for pid in policy_ids[:MAX_EXCERPTS]:
        for vdom, text in fw["policy_blocks"].get(pid, []):
            body, truncated = _cap(scrub(text))
            out.append({"policy_id": pid, "vdom": vdom, "text": body, "truncated": truncated})
    return {"policy_excerpts": out, "excerpts_omitted": max(0, len(policy_ids) - MAX_EXCERPTS)}


def _route_interface(route: Route, env: Any) -> str:
    if route.interface:
        return route.interface
    if route.next_hop:
        return _derive_ingress_intf(route.next_hop, env.route_table) or ""
    return ""


def _placement(env: Any, ip: str) -> Tuple[str, Optional[Route]]:
    ip_int = ip_to_int(ip)
    for r in env.route_table.connected_subnets():
        if r.prefix_cube.contains_ip(ip_int):
            return "gateway", r
    r = env.route_table.lookup(ip)
    # Reached only through the default route: this firewall does not own the IP.
    if r is not None and not r.prefix_cube.is_any():
        return "transit", r
    return "unrelated", None


def _zone(env: Any, intf: str) -> str:
    return (getattr(env, "iface_to_zone", None) or {}).get((intf or "").lower(), "")


def _cidr(value: int, mask: int) -> str:
    return f"{int_to_ip(value)}/{mask_to_prefix_len(mask) or 0}"


def _address_objects(env: Any, ip_int: int) -> List[Dict[str, Any]]:
    """Named objects containing the IP, most specific first."""
    found: List[Tuple[int, str, str]] = []
    for name, cubes in (getattr(env, "addresses", None) or {}).items():
        hits = [c for c in cubes if c.contains_ip(ip_int) and not c.is_any()]
        if not hits:
            continue
        best = max(hits, key=lambda c: mask_to_prefix_len(c.mask) or 0)
        found.append((mask_to_prefix_len(best.mask) or 0, name, _cidr(best.value, best.mask)))
    found.sort(key=lambda t: (-t[0], t[1]))
    return [{"name": n, "prefix": p} for _l, n, p in found[:20]]


def _side(cubes, ip_int: int) -> Optional[str]:
    hits = [c for c in cubes if c.contains_ip(ip_int)]
    if not hits:
        return None
    return "explicit" if any(not c.is_any() for c in hits) else "via_any"


def _profiles_text(prof: Optional[Dict[str, Any]]) -> str:
    """Security profiles on a policy, as config tokens ("" = none)."""
    prof = prof or {}
    if "profiles" in prof:  # PAN-OS
        parts = [f"group {prof['profile_group']}"] if prof.get("profile_group") else []
        parts += [f"{k} {', '.join(v)}" for k, v in sorted(prof["profiles"].items()) if v]
        return "; ".join(parts)
    if not prof.get("utm_status"):
        return ""
    return "; ".join(f"{k.replace('_', '-')} {prof[k]}" for k in (
        "ips_sensor", "av_profile", "webfilter_profile", "dnsfilter_profile",
        "application_list") if prof.get(k))


def _logging_text(prof: Optional[Dict[str, Any]]) -> str:
    prof = prof or {}
    if "profiles" in prof:  # PAN-OS
        return (f"log-start {prof.get('log_start') or 'no'}, log-end {prof.get('log_end') or 'yes'}"
                + (f", log-setting {prof['log_setting']}" if prof.get("log_setting") else ""))
    return f"logtraffic {prof['logtraffic']}" if prof.get("logtraffic") else ""


def _intf_matches(rule_intfs: Optional[set], intf: str, zone: str) -> bool:
    if rule_intfs is None:
        return True
    low = {x.lower() for x in rule_intfs}
    return (bool(intf) and intf.lower() in low) or (bool(zone) and zone.lower() in low)


def _matching_rules(env: Any, ip_int: int, own_intf: str = "", own_zone: str = "",
                    vip_ints: Optional[List[int]] = None) -> List[Dict[str, Any]]:
    names = getattr(env, "policy_names", None) or {}
    profiles = getattr(env, "policy_ips", None) or {}
    out = []
    for r in getattr(env, "policies", None) or []:
        if r.disabled:
            continue
        src = _side(r.fields.src_ips, ip_int)
        dst = _side(r.fields.dst_ips, ip_int)
        if own_intf or own_zone:
            if src and not _intf_matches(r.fields.ingress_intfs, own_intf, own_zone):
                src = None
            if dst and not _intf_matches(r.fields.egress_intfs, own_intf, own_zone) and dst != "explicit":
                dst = None
            if vip_ints and _intf_matches(r.fields.egress_intfs, own_intf, own_zone):
                if any(_side(r.fields.dst_ips, vip_int) == "explicit" for vip_int in vip_ints):
                    dst = "explicit"
        if not src and not dst:
            continue
        n = names.get(r.id) or {}
        f = r.fields

        def join(key: str, fallback: Optional[set] = None) -> str:
            if n.get(key):
                return ", ".join(n[key])
            return ", ".join(sorted(fallback)) if fallback else "any" if key.endswith("intf") else ""

        service = join("service")
        apps = [a for a in n.get("application") or [] if a.lower() != "any"]
        if apps:
            service += f" (app {', '.join(apps)})"
        action = r.action
        if (action == "unknown" and r.fields.narrowing_quals and len(r.unresolved) == 1
                and "set action accept" in (r.raw_text or "")):
            action = "permit"
        out.append({"id": r.id, "name": r.name, "action": action,
                    "src": src, "dst": dst, "unresolved": bool(r.unresolved),
                    "srcintf": join("srcintf", f.ingress_intfs),
                    "dstintf": join("dstintf", f.egress_intfs),
                    "src_names": join("srcaddr"), "dst_names": join("dstaddr"),
                    "service": service, "profiles": _profiles_text(profiles.get(r.id)),
                    "logging": _logging_text(profiles.get(r.id))})
    return out


def _deciding_rule(trace) -> Optional[str]:
    steps = [s for s in trace.steps
             if s.kind in ("policy", "acl_in", "acl_out") and s.rule_id]
    for s in steps:
        if s.action in ("deny", "unknown"):
            return s.rule_id
    return steps[-1].rule_id if steps else None


def _identity_accept(env: Any, rule: Optional[Rule]) -> str:
    """Group/user names when an accept rule is undecidable offline only because
    it also requires an authenticated user (optionally scoped by schedule), else "".
    """
    if (rule is None or "set action accept" not in (rule.raw_text or "")
            or len(rule.unresolved) != 1 or not rule.fields.narrowing_quals):
        return ""
    quals = rule.fields.narrowing_quals
    if not all(q in _IDENTITY_QUALS or q.startswith("schedule ") for q in quals):
        return ""
    if not any(q in _IDENTITY_QUALS for q in quals):
        return ""
    n = (getattr(env, "policy_names", None) or {}).get(rule.id) or {}
    who = ", ".join((n.get("groups") or []) + (n.get("users") or [])) or "authenticated users"
    sched = next((q[9:] for q in quals if q.startswith("schedule ")), "")
    return f"{who} ({sched})" if sched else who


def _vip_ports(vip: Dict[str, Any]) -> List[Tuple[str, int, int]]:
    """(proto, internal port, external port) per published port."""
    ext = [lo for lo, _hi in parse_port_ranges(vip.get("extport") or "")]
    mapped = [lo for lo, _hi in parse_port_ranges(vip.get("mappedport") or "")] or ext
    if vip.get("portforward") and mapped:
        proto = vip.get("protocol") or "tcp"
        return [(proto, m, ext[i] if i < len(ext) else m) for i, m in enumerate(mapped)][:5]
    # Whole-IP VIP: every port is published, probe the common ones.
    return [(proto, p, p) for proto, p in OUTBOUND_PORTS + WHOLE_IP_EXTRA]


def _is_ipv4(s: str) -> bool:
    try:
        ip_to_int(s)
        return True
    except ValueError:
        return False


def _is_wan(env: Any, intf: str, wan: str) -> bool:
    if not intf:
        return False
    ifaces = getattr(env, "interfaces", None) or {}
    if (ifaces.get(intf) or {}).get("role") == "wan":
        return True
    return bool(wan and (intf == wan or _zone(env, intf) == wan))


def _sample_ip(cube: Any, env: Any) -> str:
    plen = mask_to_prefix_len(cube.mask)
    if plen is not None and plen >= 31:
        return int_to_ip(cube.value)
    ifaces = getattr(env, "interfaces", None) or {}
    fw_ips = {str(v.get("ip") or "") for v in ifaces.values() if v.get("ip")}
    host = cube.value + 1
    if int_to_ip(host) in fw_ips:
        host += 1
    return int_to_ip(host)


def _rule_sample_ports(rule: Rule) -> List[Tuple[str, int]]:
    if _service_all(rule):
        return []
    protos = sorted(rule.fields.protos) if rule.fields.protos else [6]
    pname_map = {6: "tcp", 17: "udp", 1: "icmp"}
    out: List[Tuple[str, int]] = []
    if rule.fields.dst_ports is not None and rule.fields.dst_ports.intervals:
        port = rule.fields.dst_ports.intervals[0][0] or 1
        for pnum in protos:
            pname = pname_map.get(pnum)
            if pname in ("tcp", "udp"):
                out.append((pname, port))
        if not out:
            out.append(("tcp", port))
    else:
        for pnum in protos:
            pname = pname_map.get(pnum)
            if pname in ("tcp", "udp"):
                out.append((pname, 443))
            elif pname == "icmp":
                out.append(("icmp", 0))
    return out


def _other_subnets(env: Any, ip_int: int, own_intf: str, wan: str) -> List[Tuple[str, str, str]]:
    """(prefix, first usable host, interface) of connected and static non-WAN subnets."""
    out: List[Tuple[str, str, str]] = []
    seen_pfx: set = set()
    ifaces = getattr(env, "interfaces", None) or {}
    for r in env.route_table.connected_subnets():
        plen = mask_to_prefix_len(r.prefix_cube.mask)
        if (r.interface == own_intf or _is_wan(env, r.interface, wan)
                or plen is None or plen > 30 or r.prefix_cube.contains_ip(ip_int)):
            continue
        host = r.prefix_cube.value + 1
        if int_to_ip(host) == str((ifaces.get(r.interface) or {}).get("ip") or ""):
            host += 1  # first host is the firewall itself: traffic to it is not forwarded
        out.append((r.prefix, int_to_ip(host), r.interface))
        seen_pfx.add(r.prefix)
    for r in getattr(env.route_table, "routes", None) or []:
        if r.source != "static" or r.prefix_cube.is_any():
            continue
        plen = mask_to_prefix_len(r.prefix_cube.mask)
        if (not r.interface or r.interface == own_intf or _is_wan(env, r.interface, wan)
                or plen is None or plen < 8 or plen > 32
                or r.prefix_cube.contains_ip(ip_int) or r.prefix in seen_pfx):
            continue
        host = r.prefix_cube.value if plen >= 31 else r.prefix_cube.value + 1
        if int_to_ip(host) == str((ifaces.get(r.interface) or {}).get("ip") or ""):
            host += 1
        out.append((r.prefix, int_to_ip(host), r.interface))
        seen_pfx.add(r.prefix)
    return out


def _vpn_sources(env: Any) -> Tuple[List[Tuple[str, str, str]], List[str]]:
    """((pool, first address, tunnel interface) per SSL-VPN pool, unresolved pool names)."""
    out, unresolved = [], []
    for pool in getattr(env, "ssl_vpn_pools", None) or []:
        cubes = [c for c in (env.addresses.get(pool) or []) if not c.is_any()]
        if not cubes:
            unresolved.append(pool)
            continue
        c = cubes[0]
        plen = mask_to_prefix_len(c.mask) or 32
        # A subnet pool starts at its network address; a range starts at its first host.
        out.append((pool, int_to_ip(c.value + (1 if len(cubes) == 1 and plen < 31 else 0)), "ssl.root"))
    return out, unresolved


def _probes(env: Any, ip: str, own_intf: str,
            vips: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    rt = env.route_table
    default = rt.lookup(INTERNET_PROBE)
    wan = _route_interface(default, env) if default else ""
    rules = _rule_index(env)
    policy_ips = getattr(env, "policy_ips", None) or {}

    def probe(klass: str, target: str, src: str, dst: str, proto: str, port: int,
              ingress: Optional[str] = None, egress: Optional[str] = None, **extra: Any) -> None:
        flow = Flow(src_ip=src, dst_ip=dst, proto=proto, dport=port,
                    ingress_intf=ingress or None, egress_intf=egress or None)
        trace = evaluate(env, flow)
        out_route = rt.lookup(dst) if not egress else None
        out_intf = egress or (_route_interface(out_route, env) if out_route else "")
        pid = _deciding_rule(trace)
        verdict, identity = trace.verdict, ""
        if klass == "vpn_in" and verdict == "UNKNOWN" and pid:
            identity = _identity_accept(env, rules.get(pid))
            if identity:
                verdict = "PERMIT"
        out.append(dict({"class": klass, "target": target, "src": src, "dst": dst,
                         "proto": proto, "port": port, "verdict": verdict,
                         "policy_id": pid, "nat": trace.nat_applied,
                         "implicit": trace.implicit_deny, "identity": identity,
                         # Device-side check of this flow (phase E1): ingress and zones.
                         "ingress": ingress or "", "from_zone": _zone(env, ingress or ""),
                         "to_zone": _zone(env, out_intf),
                         "profiles": policy_ips.get(pid) if pid else None}, **extra))
        # Authenticated VPN policies only apply to their named groups; walk later rules
        # so additional SSL-VPN user-group policies on the same pool are discovered too.
        if klass == "vpn_in" and identity and pid:
            z_in = _zone(env, ingress or "") or ingress or None
            z_out = _zone(env, out_intf) or out_intf or None
            z_flow = Flow(src_ip=src, dst_ip=dst, proto=proto, dport=port,
                          ingress_intf=z_in, egress_intf=z_out)
            pol_list = getattr(env, "policies", None) or []
            seen_pids = {pid}
            after = False
            for r2 in pol_list:
                if r2.id == pid:
                    after = True
                    continue
                if not after or r2.disabled:
                    continue
                if not _rule_stops_walk(r2, z_flow):
                    continue
                id2 = _identity_accept(env, r2)
                if not id2:
                    break
                if r2.id in seen_pids:
                    continue
                seen_pids.add(r2.id)
                out.append(dict({"class": klass, "target": target, "src": src, "dst": dst,
                                 "proto": proto, "port": port, "verdict": "PERMIT",
                                 "policy_id": r2.id, "nat": trace.nat_applied,
                                 "implicit": False, "identity": id2,
                                 "ingress": ingress or "", "from_zone": _zone(env, ingress or ""),
                                 "to_zone": _zone(env, out_intf),
                                 "profiles": policy_ips.get(r2.id)}, **extra))

    for proto, port in OUTBOUND_PORTS:
        probe("internet", INTERNET_PROBE, ip, INTERNET_PROBE, proto, port, ingress=own_intf)

    ip_int = ip_to_int(ip)
    own_zone = _zone(env, own_intf)
    others = _other_subnets(env, ip_int, own_intf, wan)
    for prefix, host, _intf in others:
        for proto, port in LATERAL_PORTS:
            probe("lateral", prefix, ip, host, proto, port, ingress=own_intf)

    # Targeted outbound internal probes: catch /32 destinations and non-sample ports (e.g. DNS).
    seen_out = {(p["dst"], p["proto"], p["port"]) for p in out if p["class"] == "lateral"}
    out_targets = 0
    for r in getattr(env, "policies", None) or []:
        if out_targets >= MAX_TARGETED_PROBES:
            break
        if r.disabled or r.action != "permit" or not _intf_matches(r.fields.ingress_intfs, own_intf, own_zone):
            continue
        if r.fields.egress_intfs and all(_is_wan(env, ei, wan) for ei in r.fields.egress_intfs):
            continue
        if not any(c.contains_ip(ip_int) for c in r.fields.src_ips):
            continue
        ports = _rule_sample_ports(r)[:2] or [("tcp", 443)]
        for dc in r.fields.dst_ips:
            if out_targets >= MAX_TARGETED_PROBES:
                break
            if dc.is_any() or dc.contains_ip(ip_int):
                continue
            sample_dst = _sample_ip(dc, env)
            droute = rt.lookup(sample_dst)
            dintf = _route_interface(droute, env) if droute else ""
            if not dintf or dintf == own_intf or _is_wan(env, dintf, wan):
                continue
            added = False
            for proto, port in ports:
                if (sample_dst, proto, port) not in seen_out:
                    seen_out.add((sample_dst, proto, port))
                    plen = mask_to_prefix_len(dc.mask) or 32
                    probe("lateral", f"{int_to_ip(dc.value)}/{plen}", ip, sample_dst,
                          proto, port, ingress=own_intf)
                    added = True
            if added:
                out_targets += 1

    is_panos = hasattr(env, "nat_rules")
    for v in vips:
        extintf = v.get("extintf") or "any"
        ingress = wan if extintf == "any" else extintf
        # PAN-OS rules match the pre-NAT address and the post-NAT zone;
        # FortiOS resolves the VIP in dstaddr to its mapped IP.
        dst = v["extip"] if is_panos and _is_ipv4(v.get("extip", "")) else ip
        for proto, port, ext in _vip_ports(v):
            probe("inbound", v.get("name") or "", INTERNET_PROBE, dst, proto, port,
                  ingress=ingress, egress=own_intf if is_panos else None,
                  extip=v.get("extip") or "", ext_port=ext, whole_ip=not v.get("portforward"))

    # Inbound from other internal networks and VPN pools. VPN pools first, so
    # the cap never drops them.
    vpn, vpn_unresolved = _vpn_sources(env)
    sources = [("vpn_in",) + s for s in vpn] + [("internal_in",) + s for s in others]
    for klass, target, src, ingress in sources[:MAX_INBOUND_SOURCES]:
        for proto, port in INBOUND_PORTS:
            probe(klass, target, src, ip, proto, port, ingress=ingress)

    # Targeted inbound internal probes: catch /32 sources or custom ports shadowed by broader rules.
    seen_in = {(p["src"], p["proto"], p["port"]) for p in out if p["class"] == "internal_in"}
    in_targets = 0
    for r in getattr(env, "policies", None) or []:
        if in_targets >= MAX_TARGETED_PROBES:
            break
        if r.disabled or r.action != "permit" or not _intf_matches(r.fields.egress_intfs, own_intf, own_zone):
            continue
        if r.fields.ingress_intfs and all(
            _is_wan(env, ii, wan) or ii.lower().startswith("ssl.") for ii in r.fields.ingress_intfs
        ):
            continue
        if not any(c.contains_ip(ip_int) for c in r.fields.dst_ips):
            continue
        ports = INBOUND_PORTS if _service_all(r) else (_rule_sample_ports(r)[:2] or [("tcp", 443)])
        for sc in r.fields.src_ips:
            if in_targets >= MAX_TARGETED_PROBES:
                break
            if sc.is_any() or sc.contains_ip(ip_int):
                continue
            sample_src = _sample_ip(sc, env)
            if r.fields.ingress_intfs and len(r.fields.ingress_intfs) == 1:
                src_intf = next(iter(r.fields.ingress_intfs))
                if (src_intf, "") == (own_intf, "") or _is_wan(env, src_intf, wan) or src_intf.lower().startswith("ssl."):
                    sroute = rt.lookup(sample_src)
                    src_intf = _route_interface(sroute, env) if sroute else ""
            else:
                sroute = rt.lookup(sample_src)
                src_intf = _route_interface(sroute, env) if sroute else ""
            if not src_intf or src_intf == own_intf or _is_wan(env, src_intf, wan) or src_intf.lower().startswith("ssl."):
                continue
            added = False
            for proto, port in ports:
                if (sample_src, proto, port) not in seen_in:
                    seen_in.add((sample_src, proto, port))
                    plen = mask_to_prefix_len(sc.mask) or 32
                    probe("internal_in", f"{int_to_ip(sc.value)}/{plen}", sample_src, ip,
                          proto, port, ingress=src_intf)
                    added = True
            if added:
                in_targets += 1

    return out, {"inbound_truncated": max(0, len(sources) - MAX_INBOUND_SOURCES),
                 "vpn_unresolved": vpn_unresolved,
                 "vpn_present": bool(getattr(env, "ssl_vpn_present", False)), "others": others}


def _rule_index(env: Any) -> Dict[str, Rule]:
    return {r.id: r for r in getattr(env, "policies", None) or []}


def _service_all(rule: Optional[Rule]) -> bool:
    return rule is not None and rule.fields.protos is None and rule.fields.dst_ports is None


def _any_any(rule: Optional[Rule]) -> bool:
    # Any address and any service, plus "any" on at least one interface side: an
    # ordinary LAN->WAN all/all/ALL policy is pinned to its interfaces and is
    # already reported by outbound_any, so it must not fire here too.
    if rule is None:
        return False
    f = rule.fields
    return (all(c.is_any() for c in f.src_ips) and all(c.is_any() for c in f.dst_ips)
            and f.dst_ports is None and f.protos is None
            and (f.ingress_intfs is None or f.egress_intfs is None))


def _has_utm(prof: Optional[Dict[str, Any]]) -> bool:
    if prof and "profiles" in prof:  # PAN-OS
        return bool(prof["profiles"]) or prof.get("group_unresolved", False)
    if not prof or not prof.get("utm_status"):
        return False
    return any(prof.get(k) for k in ("ips_sensor", "av_profile", "webfilter_profile",
                                     "dnsfilter_profile", "application_list"))


def _has_ips(prof: Optional[Dict[str, Any]]) -> bool:
    prof = prof or {}
    if "profiles" in prof:  # PAN-OS: the vulnerability profile is the IPS
        return bool(prof["profiles"].get("vulnerability")) or prof.get("group_unresolved", False)
    return bool(prof.get("utm_status") and prof.get("ips_sensor"))


def _not_logged(prof: Optional[Dict[str, Any]]) -> bool:
    prof = prof or {}
    if "profiles" in prof:  # PAN-OS: log at session end is the default
        return prof.get("log_end") == "no" and prof.get("log_start") != "yes"
    lt = prof.get("logtraffic", "utm")
    return lt == "disable" or (lt == "utm" and not _has_utm(prof))


def _src_any(env: Any, rule: Optional[Rule]) -> bool:
    """Source is any address. A geography, FQDN or any other named object
    counts as a restriction, resolved offline or not."""
    if rule is None:
        return False
    names = ((getattr(env, "policy_names", None) or {}).get(rule.id) or {}).get("srcaddr")
    if names:
        return all(n.lower() in _ANY_NAMES for n in names)
    return all(c.is_any() for c in rule.fields.src_ips)


def _policy_info(fw: Dict[str, Any], rule: Optional[Rule]) -> Dict[str, Any]:
    """What a deciding policy is, as the report and the UI cite it."""
    env = fw["env"]
    if rule is None:
        return {}
    n = (getattr(env, "policy_names", None) or {}).get(rule.id) or {}
    prof = (getattr(env, "policy_ips", None) or {}).get(rule.id)
    evaluated = fw["config_type"] in PROFILE_VENDORS
    if fw["config_type"] == "panos":
        appctrl: Optional[bool] = any(a.lower() != "any" for a in n.get("application") or [])
    else:
        appctrl = bool(prof and prof.get("utm_status") and prof.get("application_list")) if evaluated else None
    return {"id": rule.id, "name": rule.name,
            "srcaddr": ", ".join(n.get("srcaddr") or []) or "any",
            "dstaddr": ", ".join(n.get("dstaddr") or []) or "any",
            "service": ", ".join(n.get("service") or []) or "any",
            "service_all": _service_all(rule), "src_any": _src_any(env, rule),
            # PAN-OS schedules are not parsed: "" = not read, never "always".
            "schedule": (prof or {}).get("schedule", "") if fw["config_type"] == "fortios" else "",
            "ips": _has_ips(prof) if evaluated else None, "appctrl": appctrl,
            "logging": _logging_text(prof), "profiles": _profiles_text(prof),
            "not_logged": _not_logged(prof) if evaluated else None}


def _allows_above(env: Any, deny_id: str, ip_int: int) -> List[str]:
    """Allow rules placed before a deny, on overlapping interfaces, whose source
    does not contain the IP: other hosts pass where this one is stopped."""
    rules = [r for r in getattr(env, "policies", None) or [] if not r.disabled]
    idx = next((i for i, r in enumerate(rules) if r.id == deny_id), None)
    if idx is None:
        return []
    d = rules[idx].fields

    def overlap(a, b) -> bool:
        return a is None or b is None or bool(a & b)

    return [r.id for r in rules[:idx]
            if r.action == "permit" and overlap(r.fields.ingress_intfs, d.ingress_intfs)
            and overlap(r.fields.egress_intfs, d.egress_intfs)
            and not any(c.contains_ip(ip_int) for c in r.fields.src_ips)][:10]


def _peer(fw: Dict[str, Any], p: Dict[str, Any]) -> str:
    """The other end of a probe, named from the backup."""
    k = p["class"]
    if k == "internet":
        return "internet"
    if k == "inbound":
        return f"{p['target']} ({p.get('extip') or '-'}:{p.get('ext_port') or '*'})"
    if k == "vpn_in":
        return f"{p['target']} (SSL-VPN)" + (f" [{p['identity']}]" if p.get("identity") else "")
    name = book_name(fw["book"], p["dst"] if k == "lateral" else p["src"])
    return f"{name} ({p['target']})" if name else p["target"]


def _directions(fw: Dict[str, Any], probes: List[Dict[str, Any]],
                pols: Dict[str, Dict[str, Any]], ip_int: int) -> Dict[str, Any]:
    """Per direction: allowed / blocked / undetermined, grouped by deciding policy."""
    out: Dict[str, Any] = {}
    for key, classes in DIRECTIONS:
        groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
        peers: Dict[Tuple[str, str], Dict[str, List[str]]] = {}
        for p in probes:
            if p["class"] not in classes:
                continue
            pid = p["policy_id"] or ""
            g = groups.get((p["verdict"], pid))
            if g is None:
                info = pols.get(pid) or {}
                g = groups[(p["verdict"], pid)] = {
                    "verdict": p["verdict"], "policy_id": pid or None,
                    "implicit": bool(p.get("implicit")), "policy_name": info.get("name") or "",
                    "src_names": info.get("srcaddr") or "", "dst_names": info.get("dstaddr") or "",
                    "service": info.get("service") or "", "logging": info.get("logging") or "",
                    "not_logged": info.get("not_logged") if p["verdict"] == "PERMIT" else None,
                    "above": "", "peers": []}
                if key == "out_internet" and p["verdict"] == "DENY" and pid:
                    g["above"] = ", ".join(_allows_above(fw["env"], pid, ip_int))
            ports = peers.setdefault((p["verdict"], pid), {}).setdefault(_peer(fw, p), [])
            if f"{p['proto']}/{p['port']}" not in ports:
                ports.append(f"{p['proto']}/{p['port']}")
        lists: Dict[str, List[Dict[str, Any]]] = {"allowed": [], "blocked": [], "undetermined": []}
        for k, g in groups.items():
            g["peers"] = [{"target": t, "ports": ", ".join(ps)} for t, ps in list(peers[k].items())[:20]]
            lists["allowed" if g["verdict"] == "PERMIT" else "blocked"
                  if g["verdict"] == "DENY" else "undetermined"].append(g)
        out[key] = lists
    return out


def _port_kind(port: int) -> Tuple[str, str]:
    if port in OT_PORTS:
        return "ot", OT_PORTS[port]
    if port in CLEARTEXT_PORTS:
        return "cleartext", CLEARTEXT_PORTS[port]
    return "", ""


def _published(probes: List[Dict[str, Any]], pols: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One row per published port: external -> internal, the policy and its controls.
    A whole-IP VIP lists only the probed ports that are not denied."""
    out = []
    for p in probes:
        if p["class"] != "inbound" or (p.get("whole_ip") and p["verdict"] == "DENY"):
            continue
        info = pols.get(p["policy_id"] or "") or {}
        kind, label = _port_kind(p["port"])
        out.append({"vip": p["target"], "extip": p.get("extip") or "",
                    "ext_port": p.get("ext_port"), "port": p["port"], "proto": p["proto"],
                    "kind": kind, "label": label, "verdict": p["verdict"],
                    "policy_id": p["policy_id"], "src_names": info.get("srcaddr") or "",
                    "src_restricted": not info.get("src_any", False) if info else None,
                    "schedule": info.get("schedule") or "", "ips": info.get("ips"),
                    "appctrl": info.get("appctrl")})
    return out


def _flow(p: Dict[str, Any]) -> Dict[str, Any]:
    return {"src_ip": p["src"], "dst_ip": p["dst"], "proto": p["proto"], "dport": p["port"]}


def _fw_findings(fw: Dict[str, Any], probes: List[Dict[str, Any]],
                 pols: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    env = fw["env"]
    rules = _rule_index(env)
    out: List[Dict[str, Any]] = []

    def add(fid: str, sev: str, hits: List[Dict[str, Any]], **params: Any) -> None:
        ids = sorted({p["policy_id"] for p in hits if p["policy_id"]})
        out.append({"id": fid, "severity": sev, "status": "fired",
                    "firewall": fw["device_ip"], "hostname": fw["hostname"],
                    "policy_ids": ids, "params": params,
                    "flow": _flow(hits[0]) if hits else None})

    def ports(hits: List[Dict[str, Any]]) -> str:
        return ", ".join(sorted({f"{p['proto']}/{p['port']}" for p in hits}))

    permits = [p for p in probes if p["verdict"] == "PERMIT"]
    internet = [p for p in probes if p["class"] == "internet"]
    inet_ok = [p for p in internet if p["verdict"] == "PERMIT"]

    if internet and len(inet_ok) == len(internet) and all(
            _service_all(rules.get(p["policy_id"] or "")) for p in inet_ok):
        add("outbound_any", "high", inet_ok, ports=ports(inet_ok))
    risky = [p for p in inet_ok if p["proto"] == "tcp" and p["port"] in RISKY_PORTS]
    if risky:
        add("outbound_risky", "high", risky, ports=ports(risky))
    dns = [p for p in inet_ok if p["port"] == 53]
    if dns:
        add("dns_any", "medium", dns, ports=ports(dns))

    inbound = [p for p in permits if p["class"] == "inbound"]
    if inbound:
        no_ips = fw["config_type"] in PROFILE_VENDORS and any(
            not _has_ips(p["profiles"]) for p in inbound)
        clear = [p for p in inbound if _port_kind(p["port"])[0] == "cleartext"]
        ot = [p for p in inbound if _port_kind(p["port"])[0] == "ot"]
        # Any source and no schedule window (PAN-OS schedules are not read).
        open_ = [p for p in inbound if (pols.get(p["policy_id"] or "") or {}).get("src_any")
                 and (pols.get(p["policy_id"] or "") or {}).get("schedule") in ("", "always")]

        def vips(hits: List[Dict[str, Any]]) -> str:
            return ", ".join(sorted({p["target"] for p in hits}))

        def labelled(hits: List[Dict[str, Any]]) -> str:
            return ", ".join(sorted({f"{p['proto']}/{p['port']} ({_port_kind(p['port'])[1]})"
                                     for p in hits}))

        add("published", "high" if no_ips or clear or ot or open_ else "medium", inbound,
            ports=ports(inbound), vips=vips(inbound))
        if clear:
            add("published_cleartext", "high", clear, ports=labelled(clear), vips=vips(clear))
        if ot:
            add("published_ot", "high", ot, ports=labelled(ot), vips=vips(ot))
        if open_:
            add("published_unrestricted", "high", open_, ports=ports(open_), vips=vips(open_))

    by_src: Dict[str, List[Dict[str, Any]]] = {}
    for p in probes:
        if p["class"] == "internal_in":
            by_src.setdefault(p["target"], []).append(p)
    wide = [ps for ps in by_src.values() if all(
        p["verdict"] == "PERMIT" and _service_all(rules.get(p["policy_id"] or "")) for p in ps)]
    if wide:
        add("inbound_internal_any", "high", [p for ps in wide for p in ps],
            sources=", ".join(_peer(fw, ps[0]) for ps in wide))
    vpn = [p for p in permits if p["class"] == "vpn_in"]
    if vpn:
        add("inbound_vpn", "medium", vpn, ports=ports(vpn),
            pools=", ".join(sorted({p["target"] for p in vpn})),
            users=", ".join(sorted({p["identity"] for p in vpn if p.get("identity")})) or "-")

    lateral = [p for p in permits if p["class"] == "lateral" and (p["proto"], p["port"]) in LATERAL_PORTS]
    if lateral:
        add("lateral_admin", "medium", lateral,
            targets=", ".join(sorted({f"{p['target']} {p['proto']}/{p['port']}" for p in lateral})))

    broad = [p for p in permits if _any_any(rules.get(p["policy_id"] or ""))]
    if broad:
        add("broad_rule", "medium", broad)

    if fw["config_type"] not in PROFILE_VENDORS:
        for fid in PROFILE_FINDINGS:
            out.append({"id": fid, "severity": "info", "status": "not_evaluated",
                        "firewall": fw["device_ip"], "hostname": fw["hostname"],
                        "policy_ids": [], "params": {"vendor": fw["config_type"]},
                        "flow": None})
        return out

    uninspected = [p for p in permits if not _has_utm(p["profiles"])]
    if uninspected:
        add("no_inspection", "medium", uninspected)
    unlogged = [p for p in permits if _not_logged(p["profiles"])]
    if unlogged:
        add("not_logged", "high", unlogged)
    if fw["config_type"] == "panos" and fw["remote_log"]:
        # Destination exists, but a rule without a log forwarding profile keeps its
        # logs on the box.
        local = [p for p in permits if p["profiles"] and not p["profiles"].get("log_setting")
                 and not _not_logged(p["profiles"])]
        if local:
            add("no_log_destination", "medium", local, section="log-setting")
    elif fw["remote_log"] is False:
        out.append({"id": "no_log_destination", "severity": "medium", "status": "fired",
                    "firewall": fw["device_ip"], "hostname": fw["hostname"],
                    "policy_ids": [], "params": {"section": "log fortianalyzer/syslogd/fortiguard setting"
                                                 if fw["config_type"] == "fortios"
                                                 else "log-settings syslog / panorama-server"},
                    "flow": None})
    return out


def _internal_nets(fw: Dict[str, Any], others: List[Tuple[str, str, str]]) -> List[Dict[str, str]]:
    """The firewall's other connected subnets, named by the object that is exactly
    that subnet, else by interface; with their zone."""
    exact = {e["prefix"]: e["name"] for e in fw["address_book"] if e["kind"] == "object"}
    return [{"name": exact.get(prefix) or intf or prefix, "prefix": prefix, "zone": _zone(fw["env"], intf)}
            for prefix, _host, intf in others[:MAX_INTERNAL_NETS]]


def _vsys(fw: Dict[str, Any], probes: List[Dict[str, Any]]) -> str:
    """PAN-OS vsys of the rules deciding the IP's probes ("" when not named)."""
    for p in probes:
        entries = fw["policy_blocks"].get(p["policy_id"] or "") or []
        if len(entries) == 1 and entries[0][0]:
            return entries[0][0]
    return ""


def investigate_ip(ip: str, firewalls: List[Dict[str, Any]],
                   arp_rows: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Exposure of one IPv4 address across the given firewalls."""
    ip_int = ip_to_int(ip)
    arp = sorted((r for r in arp_rows or [] if r.get("ip") == ip),
                 key=lambda r: r.get("last_seen") or "", reverse=True)
    identity = {"resolved": bool(arp),
                "mac": arp[0].get("mac") if arp else None,
                "arp_source": (arp[0].get("source_name") or arp[0].get("source_ip")) if arp else None,
                "last_seen": arp[0].get("last_seen") if arp else None}

    fw_out: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    limits: List[Dict[str, Any]] = []
    for fw in firewalls:
        base = {k: fw[k] for k in ("device_ip", "hostname", "tenant", "config_type", "backup_ts")}
        if fw["status"] != "ok":
            fw_out.append(dict(base, placement=fw["status"]))
            continue
        env = fw["env"]
        placement, route = _placement(env, ip)
        if route is None:
            continue
        intf = _route_interface(route, env)
        vips = [v for v in (getattr(env, "vips", None) or {}).values()
                if v.get("mappedip") == ip]
        probes, meta = _probes(env, ip, intf, vips)
        rules = _rule_index(env)
        pols = {pid: _policy_info(fw, rules.get(pid))
                for pid in {p["policy_id"] for p in probes if p["policy_id"]}}
        fw_findings = _fw_findings(fw, probes, pols)
        cited = sorted({pid for f in fw_findings for pid in f["policy_ids"]})
        vip_ints = [ip_to_int(v["extip"]) for v in vips if _is_ipv4(v.get("extip") or "")]
        fw_out.append(dict(
            base, placement=placement, interface=intf, zone=_zone(env, intf),
            interface_ip=str(((getattr(env, "interfaces", None) or {}).get(intf) or {}).get("ip") or ""),
            interface_alias=str(((getattr(env, "interfaces", None) or {}).get(intf) or {}).get("alias") or ""),
            log_device=fw.get("log_device") or "",
            vdom=fw["vdom"], vsys=_vsys(fw, probes) if fw["config_type"] == "panos" else "",
            internal_nets=_internal_nets(fw, meta["others"]),
            address_objects=_address_objects(env, ip_int),
            vips=[{"name": v.get("name"), "extip": v.get("extip"),
                   "ports": ", ".join(f"{p}/{n}" for p, n, _e in _vip_ports(v))
                   if v.get("portforward") else "*"} for v in vips],
            matching_rules=_matching_rules(env, ip_int, intf, _zone(env, intf), vip_ints), probes=probes,
            directions=_directions(fw, probes, pols, ip_int),
            published=_published(probes, pols),
            **_excerpts(fw, cited)))
        findings.extend(fw_findings)
        if meta["inbound_truncated"]:
            limits.append({"id": "inbound_truncated", "firewall": fw["device_ip"],
                           "count": meta["inbound_truncated"], "cap": MAX_INBOUND_SOURCES})
        for pool in meta["vpn_unresolved"]:
            limits.append({"id": "vpn_pool_unresolved", "firewall": fw["device_ip"], "type": pool})
        if fw["config_type"] != "fortios":
            limits.append({"id": "vpn_not_evaluated", "firewall": fw["device_ip"],
                           "type": fw["config_type"]})
        if env.route_table.dynamic_routing_present:
            limits.append({"id": "dynamic_routing", "firewall": fw["device_ip"]})
        unknown = sum(1 for p in probes if p["verdict"] == "UNKNOWN")
        if unknown:
            limits.append({"id": "unknown_probes", "firewall": fw["device_ip"], "count": unknown})

    if not any(f.get("placement") in ("gateway", "transit") for f in fw_out):
        limits.append({"id": "not_placed", "firewall": ""})
    findings.append({"id": "same_segment_invisible", "severity": "info", "status": "fired",
                     "firewall": "", "hostname": "", "policy_ids": [], "params": {},
                     "flow": None})
    rank = {"gateway": 0, "transit": 1}
    fw_out.sort(key=lambda f: rank.get(f["placement"], 2))
    findings.sort(key=lambda f: (f["status"] != "fired", _SEVERITY_ORDER.get(f["severity"], 9)))
    result = {"ip": ip, "identity": identity, "firewalls": fw_out,
              "findings": findings, "limits": limits}
    result["checklist"] = build_checklist(result)
    return result


def investigate(ips: List[str], firewalls: List[Dict[str, Any]],
                arp_rows: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    return {"results": [investigate_ip(ip, firewalls, arp_rows) for ip in ips],
            "firewalls": [{k: fw[k] for k in ("device_ip", "hostname", "tenant",
                                               "config_type", "backup_ts", "status",
                                               "address_book")}
                          for fw in firewalls]}
