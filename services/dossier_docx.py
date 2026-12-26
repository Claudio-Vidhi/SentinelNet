# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Network dossier as .docx, rendered only from what ``build_dossier`` returns.

The words are the page's own, read from the dictionary of the UI: a second copy
here would drift from it."""

from functools import lru_cache
import io
import json
import os
import re
import sys
import time
from typing import Any, Dict, List

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.shared import RGBColor

from services.status_report.docx_render import _table

# Cells are slow to write: a long table is cut, and says so.
ROW_CAP = 200
_BASE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_WORD = re.compile(r'^\s+(bpDossier\w+|descBpDossier|lblBpOrg): ("(?:[^"\\]|\\.)*"),\s*$', re.MULTILINE)

# Same names as anomalyLabel() and CODE_KEYS in blueprint-dossier.js.
_PROBLEM = {
    "vlan_name_mismatch": "AnomVlanName", "vlan_no_gateway": "AnomVlanNoGw", "vlan_not_in_blueprint": "AnomNotInBp",
    "access_vlan_missing_on_trunks": "AnomTrunkMissing", "portchannel_down": "AnomPoDown",
    "member_not_bundled": "AnomPoMember", "legacy_stp_mode": "AnomStpLegacy", "no_bpduguard_default": "AnomNoBpduGuard",
    "zone_any_any": "AnomZoneAny", "zone_open": "AnomZoneOpen", "zone_risky_ports": "AnomZoneRisky",
    "exposed_risky_vip": "AnomExposedRisky", "orphan_vip": "AnomOrphanVip", "vpn_tunnel_down": "AnomVpnDown",
    "missing_ntp": "AnomMissingNtp", "missing_syslog": "AnomMissingSyslog", "inconsistent_ntp": "AnomDiffNtp",
    "inconsistent_dns": "AnomDiffDns", "inconsistent_syslog": "AnomDiffSyslog",
    "svi_missing_dhcp_helper": "AnomDhcpHelper", "ha_degraded": "AnomHaDegraded", "single_uplink_spof": "AnomSpof",
    "access_ports_on_vlan1": "AnomVlan1", "access_ports_no_bpduguard": "AnomAccessNoBpdu",
}
_CODE = {
    "no_backup": "CovNoBackup", "UNSUPPORTED_VENDOR": "ProvUnsupported", "unreadable": "CodeUnreadable",
    "PUBLISHED_ACTIVE": "CodePublic", "PUBLISHED_RESTRICTED": "CodeRestricted", "SHADOWED_OR_UNKNOWN": "CodeShadowed",
    "ORPHAN_VIP": "CodeOrphan", "ANY_ANY": "CodeAnyAny", "OPEN": "CodeOpen", "ANY_SOURCE_ALL": "CodeAnySource",
    "SCOPED": "CodeScoped", "DENY": "CodeDeny", "OPAQUE": "CodeOpaque", "up": "CodeUp", "down": "CodeDown",
    "not_checked_live": "ProvNotChecked", "configured": "ProvConfigured", "unknown": "ProvUnknown",
    "healthy": "CodeHealthy", "degraded": "CodeDegraded", "critical": "CodeCritical",
    "ALL_PORTS": "CodeAllPorts", "UNRESOLVED": "CodeUnresolved", "RISKY": "CodeRisky", "CLEARTEXT": "CodeCleartext",
}
_SEVERITY = {"error": "SevErr", "warning": "SevWarn", "info": "SevInfo"}


@lru_cache(maxsize=1)
def _dictionary() -> Dict[str, Dict[str, str]]:
    """Dossier words of the UI. In i18n.js Italian comes first, then English."""
    with open(os.path.join(_BASE, "static", "js", "i18n.js"), encoding="utf-8") as fh:
        found = _WORD.findall(fh.read())
    words: Dict[str, Dict[str, str]] = {"it": {}, "en": {}}
    for key, value in found:
        words["en" if key in words["it"] else "it"][key] = json.loads(value)
    return words


def render(dossier: Dict[str, Any], lang: str = "it") -> bytes:
    words = _dictionary()["en" if lang == "en" else "it"]

    def w(key: str, **values: Any) -> str:
        text = words[f"bpDossier{key}"]
        for name, value in values.items():
            text = text.replace("{" + name + "}", str(value))
        return text

    def code(value: Any) -> str:
        head, sep, rest = str(value or "").partition(":")
        return (w(_CODE[head]) + (f": {rest}" if sep else "")) if head in _CODE else str(value or "")

    def joined(items: Any) -> str:
        return ", ".join(str(i) for i in items or [])

    def problems(codes: List[str]) -> str:
        return ", ".join(w(_PROBLEM[c]) for c in codes)

    doc = Document()
    page = doc.sections[0]
    page.orientation = WD_ORIENT.LANDSCAPE
    page.page_width, page.page_height = page.page_height, page.page_width

    def section(title: str, header: List[str], rows: List[list]) -> None:
        if not rows:
            return
        doc.add_heading(title, level=2)
        _table(doc, header, rows[:ROW_CAP])
        if len(rows) > ROW_CAP:
            doc.add_paragraph(w("DocCapped", n=ROW_CAP, tot=len(rows)))

    def when(epoch: float) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(epoch))

    cov = dossier["coverage"]
    title = doc.add_heading(f"SentinelNet  |  {w('DocTitle')}", level=0)
    title.runs[0].font.color.rgb = RGBColor(15, 23, 42)
    doc.add_paragraph(f"{words['lblBpOrg']}: {dossier['org']}").runs[0].bold = True
    doc.add_paragraph(words["descBpDossier"])
    doc.add_paragraph(f"{w('Generated', when=when(dossier['generated_at']))}. "
                      f"{w('CovRead', n=cov['parsed'] + cov['partial'], tot=cov['total_devices'])}. "
                      + (w("ObsAt", when=dossier["observed_at"]) if dossier.get("observed_at") else w("NoLiveObs")) + ".")
    unread = [d for d in cov["devices"] if d["status"] not in ("parsed", "partial")]
    device, status, iface, flags = w("ColDevice"), w("ColStatus"), w("ColIface"), w("ColFlags")
    section(w("CovShowGaps", n=len(unread)), [device, "IP", "Vendor", status],
            [[d["name"], d["ip"], d["vendor"], code(d["status"])] for d in unread])

    doc.add_heading(w("FindingsTitle"), level=1)
    groups: Dict[str, List[dict]] = {}
    for f in dossier["findings"]:
        groups.setdefault(f["code"], []).append(f)
    if not groups:
        doc.add_paragraph(w("NoFindings"))
    for name, items in groups.items():
        doc.add_heading(f"{w(_PROBLEM[name])} ({w(_SEVERITY[items[0]['severity']])}: {len(items)})", level=2)
        doc.add_paragraph(w(f"Why_{name}"))
        todo = doc.add_paragraph()
        todo.add_run(w("WhatToDo") + " ").bold = True
        todo.add_run(w(f"Fix_{name}"))
        for f in items[:ROW_CAP]:
            doc.add_paragraph(f["detail"], style="List Bullet")
        if len(items) > ROW_CAP:
            doc.add_paragraph(w("DocCapped", n=ROW_CAP, tot=len(items)))

    doc.add_heading(w("Group_switching"), level=1)
    section(w("SecVlans"), ["VLAN", w("ColNames"), w("ColGateways"), w("ColPorts"), w("ColDevices"), flags],
            [[v["vlan_id"], joined(sorted(set(v["names_by_device"].values()))),
              joined(f"{g['device_name']} {g['ip']}" for g in v["gateways"]), v["access_port_count"],
              joined(v["devices"]), problems(v["anomalies"])] for v in dossier["vlans"]])
    section(w("SecTrunks"), [device, iface, w("ColAllowedVlans"), w("ColNativeVlan"), flags],
            [[t["device_name"], t["interface"], t["allowed_vlans"], t["native_vlan"], problems(t["anomalies"])]
             for t in dossier["trunks"]])
    section(w("SecPortChannels"), [device, "Port-Channel", w("ColProtocol"), status, w("ColMembers"), flags],
            [[p["device_name"], p["port_channel"], p["protocol"], code(p["status"]),
              joined(m["port"] for m in p["members"]), problems(p["anomalies"])] for p in dossier["portchannels"]])
    section(w("SecStp"), [device, w("ColMode"), w("ColRootFor"), flags],
            [[s["device_name"], code(s["mode"]), joined(s["root_bridge_for"]), problems(s["anomalies"])]
             for s in dossier["stp"]])
    section(w("EdgeHygiene"), [device, w("ColPorts"), "VLAN 1", "No PortFast", "No BPDU Guard"],
            [[s["device_name"], s["active_access_ports"], joined(s["default_vlan1_ports"]),
              joined(s["missing_portfast_ports"]), joined(s["missing_bpduguard_ports"])]
             for s in dossier["edge_security"]["switches"]])
    section(w("EdgeAcls"), [device, iface, "IP", "ACL IN", "ACL OUT"],
            [[a["device_name"], a["interface"], a["ip"], a["acl_in"], a["acl_out"]]
             for a in dossier["edge_security"]["acls"]])

    doc.add_heading(w("Group_routing"), level=1)
    section(w("SecRoutes"), [device, w("ColPrefix"), "Gateway", iface, w("ColType"), "VRF"],
            [[d["device_name"], r["network"], r["gateway"] or ("blackhole" if r["blackhole"] else ""),
              r["interface"], r["type"], r["vrf"]] for d in dossier["routes"] for r in d["routes"]])
    section(w("SecVpn"), [device, "Tunnel", w("ColPeer"), w("ColSelectors"), status],
            [[v["device_name"], v["name"], v["remote_gw"], joined(v["selectors"] or v["pools"]), code(v["status"])]
             for v in dossier["vpn"]])

    doc.add_heading(w("Group_firewall"), level=1)
    section(w("SecZones"), [device, w("SrcDst"), status, w("ColRules"), flags],
            [[f"{z['device_name']} ({z['vdom']})", f"{c['src']} -> {c['dst']}", code(c["posture"]),
              w("CellCounts", p=c["permit_count"], d=c["deny_count"]), joined(code(t) for t in c["risk_tags"])]
             for z in dossier["zones_matrix"] for c in z["cells"]])
    section(w("SecExposed"), [device, "VIP", w("ColExtIp"), w("ColMappedIp"), status, w("ColServices"), flags],
            [[f"{e['device_name']} ({e['vdom']})", e["vip_name"], e["extip"], e["mappedip"], code(e["status"]),
              joined(e["services"]), joined(code(t) for t in e["risk_tags"])] for e in dossier["exposed_servers"]])

    doc.add_heading(w("Group_resilience"), level=1)
    red = dossier["redundancy"]
    section(w("RedGroups"), [w("ColNames"), w("ColType"), status, w("ColMembers")],
            [[g.get("name"), g.get("group_type"), code((g.get("health") or "unknown").lower()),
              len(g.get("members") or [])] for g in red["groups"]])
    section("HSRP / VRRP", [device, iface, w("ColProtocol"), "VIP", w("FieldPriority")],
            [[f["device_name"], f["interface"], f"{f['protocol']} #{f['group']}", f["vip"], f["priority"]]
             for f in red["fhrp"]])
    section(w("RedUplinks"), [device, w("RedUp"), w("RedDown"), w("RedPeer"), w("RedUnknown"), flags],
            [[s["device_name"], joined(s["uplinks"]), joined(s["downlinks"]), joined(s["peers"]),
              joined(s["unknown"]), problems(s["anomalies"])] for s in red["spof_switches"]])
    section(w("SecServices"), [device, "NTP", "DNS", "Syslog", "AAA", "SNMP", flags],
            [[s["device_name"], joined(s["ntp"]), joined(s["dns"]), joined(s["syslog"]), joined(s["aaa"]),
              joined(s["snmp"]), problems(s["anomalies"])] for s in dossier["infra_services"]])

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
