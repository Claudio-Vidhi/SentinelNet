# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation, phase A: what an IP is allowed to do, read from backups.

Answers exposure, never behaviour: which firewall places the IP, which rules
mention it, what a fixed set of probe flows is allowed to reach (decided by
the policy_test engine, so order, shadowing and routing count), and which
controls inspect or log that traffic. Pure: the router loads the backups.
"""

from __future__ import annotations

import re
import textwrap
from typing import Any, Dict, List, Optional, Tuple

from services.netsec_audit.model import FAIL
from services.netsec_audit.parser import parse_with_lines
from services.netsec_audit.rules import check_remote_logging
from services.policy_test.engine import _derive_ingress_intf, evaluate
from services.policy_test.fortios import parse_port_ranges
from services.policy_test.model import Flow, Route, Rule, int_to_ip, ip_to_int, mask_to_prefix_len

# RFC 5737 TEST-NET-3: never a real host, always falls on the default route.
INTERNET_PROBE = "203.0.113.1"
OUTBOUND_PORTS: List[Tuple[str, int]] = (
    [("tcp", p) for p in (22, 23, 25, 53, 80, 443, 445, 3389)] + [("udp", 53)])
LATERAL_PORTS: List[Tuple[str, int]] = [("tcp", p) for p in (22, 23, 445, 3389, 5985)]
RISKY_PORTS = {23, 25, 445, 3389}
FIREWALL_VENDORS = {"fortinet", "fortigate", "paloalto", "panos", "juniper", "junos"}
# Findings that need profile/logging data (FortiOS, PAN-OS); other vendors get
# them as "not evaluated" instead of a silent pass.
PROFILE_FINDINGS = ("no_inspection", "not_logged", "no_log_destination")
PROFILE_VENDORS = ("fortios", "panos")
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
EXCERPT_CAP = 4096          # characters per policy excerpt
MAX_EXCERPTS = 50           # cited policies excerpted per firewall and IP
TRUNCATED_MARK = "# ... truncated"
# Policy blocks carry no credentials, but a backup does elsewhere: redact any
# value that looks like one before it leaves this module.
_SECRET_RE = re.compile(r"(?i)\b(password|passwd|secret|psksecret|pre-shared-key|private-key"
                        r"|api-key|phash|passphrase)\b(\s+|>|\s*=\s*)[^<\n]+")
_ENC_RE = re.compile(r"\bENC\s+\S+")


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
            "policy_blocks": {}}


def unavailable_firewall(device: Dict[str, Any], status: str) -> Dict[str, Any]:
    """A firewall that cannot be investigated (no_backup | unsupported)."""
    return _fw_base(device, status)


def firewall_context(device: Dict[str, Any], content: str, config_type: str,
                     env: Any, backup_ts: Optional[float]) -> Dict[str, Any]:
    """Parsed firewall, ready for investigate(). Parse once, reuse per IP."""
    fw = _fw_base(device, "ok")
    fw.update(config_type=config_type, backup_ts=backup_ts, env=env)
    if config_type == "fortios":
        fw["remote_log"] = check_remote_logging(parse_with_lines(content)).status != FAIL
        fw["policy_blocks"] = fortios_policy_blocks(content)
    elif config_type == "panos":
        fw["remote_log"] = env.remote_log
        fw["policy_blocks"] = panos_policy_blocks(content, env)
    else:
        fw["policy_blocks"] = {r.id: [("", r.raw_text)] for r in getattr(env, "policies", None) or []}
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


def _matching_rules(env: Any, ip_int: int) -> List[Dict[str, Any]]:
    names = getattr(env, "policy_names", None) or {}
    profiles = getattr(env, "policy_ips", None) or {}
    out = []
    for r in getattr(env, "policies", None) or []:
        if r.disabled:
            continue
        src = _side(r.fields.src_ips, ip_int)
        dst = _side(r.fields.dst_ips, ip_int)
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
        out.append({"id": r.id, "name": r.name, "action": r.action,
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


def _probe(env: Any, klass: str, target: str, src: str, dst: str, proto: str,
           port: int, ingress: Optional[str] = None,
           egress: Optional[str] = None) -> Dict[str, Any]:
    trace = evaluate(env, Flow(src_ip=src, dst_ip=dst, proto=proto, dport=port,
                               ingress_intf=ingress or None, egress_intf=egress or None))
    pid = _deciding_rule(trace)
    return {"class": klass, "target": target, "src": src, "dst": dst,
            "proto": proto, "port": port, "verdict": trace.verdict,
            "policy_id": pid, "nat": trace.nat_applied,
            "profiles": (getattr(env, "policy_ips", None) or {}).get(pid) if pid else None}


def _vip_ports(vip: Dict[str, Any]) -> List[Tuple[str, int]]:
    spec = vip.get("mappedport") or vip.get("extport") or ""
    if vip.get("portforward") and spec:
        proto = vip.get("protocol") or "tcp"
        return [(proto, lo) for lo, _hi in parse_port_ranges(spec)][:5]
    # Whole-IP VIP: every port is published, probe the common ones.
    return OUTBOUND_PORTS


def _is_ipv4(s: str) -> bool:
    try:
        ip_to_int(s)
        return True
    except ValueError:
        return False


def _probes(env: Any, ip: str, own_intf: str, vips: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    rt = env.route_table
    default = rt.lookup(INTERNET_PROBE)
    wan = _route_interface(default, env) if default else ""

    for proto, port in OUTBOUND_PORTS:
        out.append(_probe(env, "internet", INTERNET_PROBE, ip, INTERNET_PROBE,
                          proto, port, ingress=own_intf))

    ip_int = ip_to_int(ip)
    ifaces = getattr(env, "interfaces", None) or {}
    for r in rt.connected_subnets():
        plen = mask_to_prefix_len(r.prefix_cube.mask)
        if (r.interface in (own_intf, wan) or plen is None or plen > 30
                or r.prefix_cube.contains_ip(ip_int)):
            continue
        host = r.prefix_cube.value + 1
        if int_to_ip(host) == str((ifaces.get(r.interface) or {}).get("ip") or ""):
            host += 1  # first host is the firewall itself: traffic to it is not forwarded
        dst = int_to_ip(host)
        for proto, port in LATERAL_PORTS:
            out.append(_probe(env, "lateral", r.prefix, ip, dst, proto, port,
                              ingress=own_intf))

    is_panos = hasattr(env, "nat_rules")
    for v in vips:
        extintf = v.get("extintf") or "any"
        ingress = wan if extintf == "any" else extintf
        # PAN-OS rules match the pre-NAT address and the post-NAT zone;
        # FortiOS resolves the VIP in dstaddr to its mapped IP.
        dst = v["extip"] if is_panos and _is_ipv4(v.get("extip", "")) else ip
        for proto, port in _vip_ports(v):
            out.append(_probe(env, "inbound", v.get("name") or "", INTERNET_PROBE, dst,
                              proto, port, ingress=ingress,
                              egress=own_intf if is_panos else None))
    return out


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


def _flow(p: Dict[str, Any]) -> Dict[str, Any]:
    return {"src_ip": p["src"], "dst_ip": p["dst"], "proto": p["proto"], "dport": p["port"]}


def _fw_findings(fw: Dict[str, Any], probes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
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
        add("published", "high" if no_ips else "medium", inbound, ports=ports(inbound),
            vips=", ".join(sorted({p["target"] for p in inbound})))

    lateral = [p for p in permits if p["class"] == "lateral"]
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
        probes = _probes(env, ip, intf, vips)
        fw_findings = _fw_findings(fw, probes)
        cited = sorted({pid for f in fw_findings for pid in f["policy_ids"]})
        fw_out.append(dict(
            base, placement=placement, interface=intf, zone=_zone(env, intf),
            address_objects=_address_objects(env, ip_int),
            vips=[{"name": v.get("name"), "extip": v.get("extip"),
                   "ports": ", ".join(f"{p}/{n}" for p, n in _vip_ports(v))
                   if v.get("portforward") else "*"} for v in vips],
            matching_rules=_matching_rules(env, ip_int), probes=probes,
            **_excerpts(fw, cited)))
        findings.extend(fw_findings)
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
    return {"ip": ip, "identity": identity, "firewalls": fw_out,
            "findings": findings, "limits": limits}


def investigate(ips: List[str], firewalls: List[Dict[str, Any]],
                arp_rows: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    return {"results": [investigate_ip(ip, firewalls, arp_rows) for ip in ips],
            "firewalls": [{k: fw[k] for k in ("device_ip", "hostname", "tenant",
                                               "config_type", "backup_ts", "status")}
                          for fw in firewalls]}
