# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation, phase B: what an IP actually did, from FortiGate logs.

Reads live sessions and logs through the REST API (fortigate_service, same
transport as every other FortiGate feature) plus SentinelNet's own ingested
events. Findings are observed facts with sample rows behind them, never a
verdict. Nothing is persisted and no log row is logged: logs are customer data.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import re
import time
from collections import Counter, defaultdict
from typing import Any, Callable, Dict, List, Optional, Tuple

from services import fortigate_service as fgs

WINDOWS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
LOG_SOURCES = ("disk", "fortianalyzer", "memory")
# (label, REST path under log/{source}/, subtype filter or None)
LOG_TYPES: List[Tuple[str, str, Optional[str]]] = [
    ("traffic/forward", "traffic/forward", "forward"),
    ("traffic/local", "traffic/local", "local"),
    ("ips", "ips", None),
    ("virus", "virus", None),
    ("webfilter", "webfilter", None),
    ("dns", "dns", None),
    ("app-ctrl", "app-ctrl", None),
    ("anomaly", "anomaly", None),
]
TRAFFIC_TYPES = {"traffic/forward", "traffic/local"}
ROW_CAP = 1000                      # rows per type, per direction, per IP
FIREWALL_BUDGET_S = 120.0           # wall time per firewall before skipping queries
SCAN_HOSTS = 50                     # distinct destination hosts in the window
SCAN_PORTS = 20                     # distinct ports to a single host
DENIED_MIN = 100                    # denied connections started by the IP
LARGE_UPLOAD_BYTES = 500_000_000    # sent to a single global destination
RISKY_PORTS = {23, 25, 445, 3389}
EVIDENCE_ROWS = 200                 # log rows kept per finding, newest first
TOP_N = 20
LOCAL_EVENTS_CAP = 200
DENY_ACTIONS = {"deny", "denied", "block", "blocked", "drop", "dropped"}
ANONYMIZER_RE = re.compile(r"\btor\b|anonym|psiphon|ultrasurf|hotspot.?shield|\bhola\b|proxy", re.I)
_PROTO = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
_HIGH_LEVELS = {"emergency", "alert", "critical", "high"}
_MEDIUM_LEVELS = {"error", "warning", "medium"}
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def fortigates(devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [d for d in devices
            if (d.get("Vendor") or "").lower() in ("fortinet", "fortigate") and d.get("IP")]


def _ts(row: Dict[str, Any]) -> Optional[float]:
    """Row time in epoch seconds. eventtime is s, ms, us or ns depending on build."""
    try:
        t = float(row.get("eventtime") or "")
        while t > 1e11:
            t /= 1000
        return t
    except (TypeError, ValueError):
        pass
    try:
        return datetime.datetime.strptime(
            f"{row.get('date')} {row.get('time')}", "%Y-%m-%d %H:%M:%S").timestamp()
    except ValueError:
        return None


def _int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _is_global(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _norm(raw: Dict[str, Any], log_type: str, direction: str) -> Dict[str, Any]:
    proto = str(raw.get("proto") or "")
    return {"type": log_type, "dir": direction, "ts": _ts(raw),
            "src": str(raw.get("srcip") or ""), "dst": str(raw.get("dstip") or ""),
            "port": _int(raw.get("dstport")), "proto": _PROTO.get(proto, proto.lower()),
            "action": str(raw.get("action") or raw.get("utmaction") or "").lower(),
            "sent": _int(raw.get("sentbyte")), "rcvd": _int(raw.get("rcvdbyte")),
            "country": str(raw.get("dstcountry") or ""),
            "level": str(raw.get("crlevel") or raw.get("severity") or raw.get("level") or "").lower(),
            "app": str(raw.get("app") or ""), "appcat": str(raw.get("appcat") or ""),
            "detail": str(raw.get("attack") or raw.get("virus") or raw.get("url")
                          or raw.get("qname") or raw.get("hostname") or raw.get("catdesc")
                          or raw.get("msg") or ""),
            "category": str(raw.get("catdesc") or ""),
            "botnet": bool(raw.get("botnetdomain") or raw.get("botnetip"))}


def _evidence(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Rows behind a finding, grouped by log type: EVIDENCE_ROWS in all, "total" per type."""
    by_type: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_type[r["type"]].append(r)
    out, budget = [], EVIDENCE_ROWS
    for t, rs in by_type.items():
        keep = sorted(rs, key=lambda r: -(r["ts"] or 0))[:budget]
        budget -= len(keep)
        out.append({"log_type": t, "total": len(rs), "samples": [
            {"ts": r["ts"], "src": r["src"], "dst": r["dst"], "proto": r["proto"],
             "port": r["port"], "action": r["action"]} for r in keep]})
    return out


def _severity(levels: List[str]) -> str:
    if any(lv in _HIGH_LEVELS for lv in levels):
        return "high"
    if any(lv in _MEDIUM_LEVELS for lv in levels):
        return "medium"
    return "low"


def _is_security_event(r: Dict[str, Any]) -> bool:
    if r["type"] in ("ips", "virus", "anomaly"):
        return True
    if r["type"] == "dns":
        return r["botnet"] or r["action"] in ("block", "blocked", "redirect")
    if r["type"] == "webfilter":
        return r["action"] in ("block", "blocked")
    return False


def analyze(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Summaries and findings for one IP on one firewall. Pure."""
    traffic = [r for r in rows if r["type"] in TRAFFIC_TYPES]
    out_tr = [r for r in traffic if r["dir"] == "out"]
    denied_out = [r for r in out_tr if r["action"] in DENY_ACTIONS]
    denied_in = [r for r in traffic if r["dir"] == "in" and r["action"] in DENY_ACTIONS]
    accepted_out = [r for r in out_tr if r["action"] not in DENY_ACTIONS]

    dests: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
    sent_by_host: Dict[str, int] = defaultdict(int)
    ports_by_host: Dict[str, set] = defaultdict(set)
    for r in out_tr:
        d = dests.setdefault((r["dst"], r["port"], r["proto"]), {
            "ip": r["dst"], "port": r["port"], "proto": r["proto"], "count": 0,
            "sent": 0, "rcvd": 0, "internet": _is_global(r["dst"])})
        d["count"] += 1
        d["sent"] += r["sent"]
        d["rcvd"] += r["rcvd"]
        sent_by_host[r["dst"]] += r["sent"]
        if r["port"]:
            ports_by_host[r["dst"]].add(r["port"])
    top = sorted(dests.values(), key=lambda d: (-(d["sent"] + d["rcvd"]), -d["count"]))[:TOP_N]
    countries = Counter(r["country"] for r in out_tr
                        if r["country"] and r["country"].lower() != "reserved")
    security = [r for r in rows if _is_security_event(r)]
    # Traffic by direction and scope of the other end, for the report's direction sections.
    by_dir: Dict[str, Dict[str, Any]] = {}
    for r in traffic:
        peer = r["dst"] if r["dir"] == "out" else r["src"]
        d = by_dir.setdefault(f"{r['dir']}_{'internet' if _is_global(peer) else 'internal'}",
                              {"rows": 0, "denied": 0, "peers": Counter()})
        d["rows"] += 1
        d["denied"] += r["action"] in DENY_ACTIONS
        d["peers"][(peer, r["port"])] += 1

    findings: List[Dict[str, Any]] = []

    def add(fid: str, sev: str, ev_rows: List[Dict[str, Any]], **params: Any) -> None:
        findings.append({"id": fid, "severity": sev, "params": params,
                         "evidence": _evidence(ev_rows)})

    hosts = {r["dst"] for r in out_tr if r["dst"]}
    busiest = max(ports_by_host.items(), key=lambda kv: len(kv[1]), default=("", set()))
    if len(hosts) > SCAN_HOSTS or len(busiest[1]) > SCAN_PORTS:
        add("activity_scan", "medium", out_tr, hosts=len(hosts),
            ports=len(busiest[1]), host=busiest[0])
    if len(denied_out) > DENIED_MIN:
        add("activity_denied", "low", denied_out, count=len(denied_out))
    risky = [r for r in accepted_out if r["port"] in RISKY_PORTS and _is_global(r["dst"])]
    if risky:
        add("activity_risky_outbound", "high", risky,
            ports=", ".join(str(p) for p in sorted({r["port"] for r in risky})))
    if security:
        add("activity_security_event", _severity([r["level"] for r in security]), security,
            count=len(security), types=", ".join(sorted({r["type"] for r in security})))
    big = {h: b for h, b in sent_by_host.items() if b > LARGE_UPLOAD_BYTES and _is_global(h)}
    if big:
        add("activity_large_upload", "medium", [r for r in out_tr if r["dst"] in big],
            hosts=", ".join(sorted(big)), mb=max(big.values()) // 1_000_000)
    anon = [r for r in rows if r["dir"] == "out" and (
        r["appcat"].lower() == "proxy" or (r["app"] and ANONYMIZER_RE.search(r["app"])))]
    if anon:
        add("activity_anonymizer", "medium", anon,
            apps=", ".join(sorted({r["app"] or r["appcat"] for r in anon})))

    findings.sort(key=lambda f: _SEVERITY_ORDER.get(f["severity"], 9))
    return {
        "rows": len(rows),
        "top_destinations": top,
        "top_countries": [{"country": c, "count": n} for c, n in countries.most_common(10)],
        "denied": {"out": len(denied_out), "in": len(denied_in)},
        "security_events": [{"ts": r["ts"], "type": r["type"], "level": r["level"],
                             "action": r["action"], "src": r["src"], "dst": r["dst"],
                             "detail": r["detail"], "category": r["category"]}
                            for r in sorted(security, key=lambda r: -(r["ts"] or 0))[:50]],
        "findings": findings,
        "directions": {k: {"rows": d["rows"], "denied": d["denied"],
                           "peers": [{"ip": ip, "port": port, "count": n}
                                     for (ip, port), n in d["peers"].most_common(5)]}
                       for k, d in by_dir.items()},
    }


def _pick_source(ip: str) -> Tuple[Optional[str], Dict[str, str]]:
    """First log source that answers with rows; else the first that answers at all."""
    first_ok: Optional[str] = None
    errors: Dict[str, str] = {}
    for src in LOG_SOURCES:
        try:
            data = fgs._log_search(ip, f"log/{src}/traffic/forward", {"rows": 1})
        except fgs.FortiGateError as e:
            errors[src] = str(e)
            continue
        got = data.get("results") if isinstance(data, dict) else data
        if got:
            return src, errors
        first_ok = first_ok or src
    return first_ok, errors


def _arp(device: Dict[str, Any]) -> Optional[Dict[str, Dict[str, Any]]]:
    """Current ARP table by IP, or None when it cannot be read. Nothing is sent
    to the hosts: the firewall's own table is read."""
    try:
        res = fgs.get_arp_table(device)
    except fgs.FortiGateError:
        return None
    data = res.get("data")
    if res.get("source") == "api":
        rows = [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []
    else:
        from collectors.arp_collector import parse_arp_output
        rows = parse_arp_output(data if isinstance(data, str) else "")
    # An incomplete entry (all-zero MAC) is an unanswered request, not a presence.
    return {str(e["ip"]): {"mac": str(e.get("mac") or ""), "interface": str(e.get("interface") or ""),
                           "age": e.get("age") if isinstance(e.get("age"), int) else None}
            for e in rows if e.get("ip") and str(e.get("mac") or "").strip("0:.-")}


def _sessions(device: Dict[str, Any], ip: str) -> Optional[Dict[str, Any]]:
    out = {}
    for key, src, dst in (("as_source", ip, None), ("as_destination", None, ip)):
        try:
            data = fgs.get_sessions(device, src_ip=src, dst_ip=dst).get("data")
        except fgs.FortiGateError:
            return None
        if isinstance(data, dict):
            data = data.get("details")
        out[key] = len(data) if isinstance(data, list) else None
    out["capped"] = any((v or 0) >= 100 for v in out.values())
    return out


def collect_firewall(device: Dict[str, Any], ips: List[str], since: float,
                     clock: Callable[[], float] = time.monotonic) -> Dict[str, Any]:
    """Query one FortiGate for every IP. Returns per-IP rows plus firewall limits."""
    fw_ip = device["IP"]
    source, errors = _pick_source(fw_ip)
    arp = _arp(device)
    per_ip: Dict[str, Dict[str, Any]] = {ip: {"rows": [], "truncated": [], "sessions": None,
                                              "arp": (arp or {}).get(ip)} for ip in ips}
    limits: List[Dict[str, Any]] = []
    if arp is None:
        limits.append({"id": "arp_unavailable", "firewall": fw_ip})
    if source is None:
        limits.append({"id": "no_log_source", "firewall": fw_ip})
    elif source == "memory":
        limits.append({"id": "memory_logs", "firewall": fw_ip})
    unavailable: set = set()
    skipped = 0
    stop_at = clock() + FIREWALL_BUDGET_S
    for ip in ips:
        per_ip[ip]["sessions"] = _sessions(device, ip)
        if source is None:
            continue
        for label, path, subtype in LOG_TYPES:
            for direction, field in (("out", "srcip"), ("in", "dstip")):
                if label in unavailable:
                    continue
                if clock() > stop_at:
                    skipped += 1
                    continue
                flt = [f"{field}=={ip}"] + ([f"subtype=={subtype}"] if subtype else [])
                try:
                    data = fgs._log_search(fw_ip, f"log/{source}/{path}",
                                           {"rows": ROW_CAP, "filter": flt})
                except fgs.FortiGateError:
                    unavailable.add(label)
                    continue
                got = data.get("results", []) if isinstance(data, dict) else data
                if not isinstance(got, list):
                    continue
                if subtype:
                    got, _ = fgs._enforce_log_subtype(got, subtype)
                rows = [_norm(r, label, direction) for r in got if isinstance(r, dict)]
                kept = [r for r in rows if r["ts"] is None or r["ts"] >= since]
                if len(got) >= ROW_CAP and len(kept) == len(rows):
                    oldest = min((r["ts"] for r in rows if r["ts"]), default=None)
                    per_ip[ip]["truncated"].append({"type": label, "dir": direction,
                                                    "oldest": oldest})
                per_ip[ip]["rows"].extend(kept)
    limits += [{"id": "log_type_unavailable", "firewall": fw_ip, "type": t}
               for t in sorted(unavailable)]
    if skipped:
        limits.append({"id": "time_budget", "firewall": fw_ip, "count": skipped})
    return {"source": source, "source_errors": errors, "per_ip": per_ip, "limits": limits,
            "arp_read": arp is not None}


def local_events(ip: str, since: float, tenants: Optional[List[str]]) -> Dict[str, Any]:
    """SentinelNet's own ingested events naming the IP. tenants None = unscoped."""
    import sqlite3

    from core import db

    if tenants is not None and not tenants:
        return {"count": 0, "rows": [], "truncated": False}
    sql = ("SELECT ts, tenant, device_ip, event_type, severity, src_ip, dst_ip, dst_port, "
           "protocol, attrs_json FROM events WHERE ts >= ? AND (src_ip = ? OR dst_ip = ?)")
    args: List[Any] = [int(since), ip, ip]
    if tenants is not None:
        sql += f" AND tenant IN ({','.join('?' * len(tenants))})"
        args += tenants
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(LOCAL_EVENTS_CAP + 1)
    conn = db.get_observability_connection()
    try:
        try:
            raw = conn.execute(sql, args).fetchall()
        except sqlite3.OperationalError:
            return {"count": 0, "rows": [], "truncated": False}
    finally:
        conn.close()
    rows = []
    for r in raw[:LOCAL_EVENTS_CAP]:
        d = dict(r)
        try:
            attrs = json.loads(d.pop("attrs_json") or "{}")
        except ValueError:
            attrs = {}
        d["action"] = (attrs or {}).get("action") if isinstance(attrs, dict) else None
        rows.append(d)
    return {"count": len(rows), "rows": rows[:50], "truncated": len(raw) > LOCAL_EVENTS_CAP}


def investigate_activity(ips: List[str], devices: List[Dict[str, Any]], window: str,
                         tokens: Dict[str, Any], agent_probe: Callable[[str], bool],
                         tenants: Optional[List[str]], now: Optional[float] = None) -> Dict[str, Any]:
    """Observed activity of each IP on the given FortiGates and in local events."""
    now = time.time() if now is None else now
    since = now - WINDOWS[window]
    firewalls = []
    collected: Dict[str, Dict[str, Any]] = {}
    for d in fortigates(devices):
        base = {"device_ip": d["IP"], "hostname": d.get("Hostname") or d["IP"],
                "tenant": d.get("Group") or "", "status": "ok", "log_source": None}
        if agent_probe(d.get("Probe") or "central"):
            base["status"] = "agent_probe"
        elif d["IP"] not in tokens:
            base["status"] = "not_connected"
        else:
            c = collect_firewall(d, ips, since)
            collected[d["IP"]] = c
            base["log_source"] = c["source"]
        firewalls.append(base)

    results = []
    for ip in ips:
        fw_out, findings, limits = [], [], []
        evidence_rows = 0
        arp_read = present = 0
        for fw in firewalls:
            c = collected.get(fw["device_ip"])
            if c is None:
                limits.append({"id": fw["status"], "firewall": fw["device_ip"]})
                continue
            mine = c["per_ip"][ip]
            arp_read += bool(c.get("arp_read"))
            present += bool(mine.get("arp"))
            summary = analyze(mine["rows"])
            evidence_rows += summary["rows"]
            if mine["sessions"] is None:
                limits.append({"id": "sessions_unavailable", "firewall": fw["device_ip"]})
            elif any(mine["sessions"].get(k) for k in ("as_source", "as_destination")):
                evidence_rows += 1
            for t in mine["truncated"]:
                limits.append({"id": "logs_truncated", "firewall": fw["device_ip"],
                               "type": t["type"], "cap": ROW_CAP, "oldest": t["oldest"]})
            limits += c["limits"]
            for f in summary.pop("findings"):
                findings.append(dict(f, firewall=fw["device_ip"], hostname=fw["hostname"]))
            fw_out.append(dict(fw, sessions=mine["sessions"], arp=mine.get("arp"),
                               arp_read=bool(c.get("arp_read")), **summary))
        local = local_events(ip, since, tenants)
        absent = bool(arp_read) and not present
        if not evidence_rows and not local["count"]:
            if absent:
                limits.insert(0, {"id": "silence_offline", "firewall": ""})
            limits.insert(0, {"id": "no_evidence", "firewall": ""})
        if absent:
            limits.insert(0, {"id": "not_present_now", "firewall": "", "count": arp_read})
        limits.append({"id": "same_segment_invisible", "firewall": ""})
        findings.sort(key=lambda f: _SEVERITY_ORDER.get(f["severity"], 9))
        results.append({"ip": ip, "firewalls": fw_out, "findings": findings,
                        "limits": limits, "local_events": local})
    return {"window": window, "since": since, "until": now,
            "firewalls": firewalls, "results": results}
