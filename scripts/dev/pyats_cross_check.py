#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare our 'show' parsers with the Genie parsers of pyATS.

Development only: pyATS does not run on Windows and never becomes a dependency
of the product, so Genie runs in a throwaway container without network. The
input is the sample outputs published with genieparser, checked out OUTSIDE
this repository. Never feed it a customer's output.

    git clone --depth 1 https://github.com/CiscoTestAutomation/genieparser <dir>
    docker build -t sentinelnet-pyats-dev - <<< $'FROM python:3.12-slim\\nRUN pip install "pyats[library]"'
    docker run --rm --network none -v <dir>:/samples:ro \\
        -v <repo>/scripts/dev/pyats_cross_check.py:/x.py:ro \\
        sentinelnet-pyats-dev python /x.py --genie /samples > genie.json
    uv run python scripts/dev/pyats_cross_check.py genie.json <dir> [command ...]
"""

import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

BASE = "src/genie/libs/parser"
# Sample folder -> command as Genie knows it.
COMMANDS = {
    "ShowIpRoute": "show ip route",
    "ShowIpArp": "show ip arp",
    "ShowMacAddressTable": "show mac address-table",
    "ShowCdpNeighborsDetail": "show cdp neighbors detail",
    "ShowLldpNeighborsDetail": "show lldp neighbors detail",
    "ShowEtherchannelSummary": "show etherchannel summary",
    "ShowPortChannelSummary": "show port-channel summary",
    "ShowInterfacesStatus": "show interfaces status",
    "ShowInterfaceStatus": "show interface status",
    "ShowVlan": "show vlan",
    "ShowSwitch": "show switch",
}


def samples(root: str):
    for path in sorted(Path(root, BASE).glob("*/tests/*/**/*_output.txt")):
        rel = path.relative_to(Path(root, BASE))
        if rel.parts[2] in COMMANDS:
            yield rel.as_posix(), rel.parts[0], rel.parts[2], path


def run_genie(root: str) -> None:
    """Container side: every sample through its Genie parser, as JSON."""
    import logging
    logging.disable(logging.CRITICAL)
    from genie.conf.base import Device  # pyrefly: ignore
    out, devices = {}, {}
    for rel, os_name, folder, path in samples(root):
        dev = devices.setdefault(os_name, Device(name="r1", os=os_name))
        dev.custom.setdefault("abstraction", {"order": ["os"]})
        try:
            out[rel] = dev.parse(COMMANDS[folder], output=path.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            out[rel] = {"_error": type(exc).__name__}
    json.dump(out, sys.stdout, default=str)


# --- Genie structure -> comparable rows --------------------------------------

def _mac(value) -> str:
    return re.sub(r"[^0-9a-f]", "", str(value).lower())


def genie_rows(folder: str, data: dict, iface) -> set:
    rows: set[tuple] = set()
    if folder == "ShowIpRoute":
        for vrf, v in data.get("vrf", {}).items():
            for af in v.get("address_family", {}).values():
                for net, r in af.get("routes", {}).items():
                    hop = r.get("next_hop", {})
                    for h in hop.get("next_hop_list", {}).values():
                        rows.add((net, h.get("next_hop", ""), iface(h.get("outgoing_interface", ""))))
                    for i in hop.get("outgoing_interface", {}):
                        rows.add((net, "", iface(i)))
    elif folder == "ShowIpArp":
        for i, v in data.get("interfaces", {}).items():
            for ip, n in v.get("ipv4", {}).get("neighbors", {}).items():
                if len(_mac(n.get("link_layer_address"))) == 12:  # not INCOMPLETE
                    rows.add((ip, _mac(n["link_layer_address"]), iface(i)))
    elif folder == "ShowMacAddressTable":
        for vlan, v in data.get("mac_table", {}).get("vlans", {}).items():
            for mac, m in v.get("mac_addresses", {}).items():
                for i in m.get("interfaces", {}):
                    rows.add((vlan if vlan.isdigit() else "", _mac(mac), iface(i)))
    elif folder == "ShowCdpNeighborsDetail":
        for n in data.get("index", {}).values():
            ips = list(n.get("management_addresses", {})) + list(n.get("entry_addresses", {})) + list(
                n.get("interface_addresses", {}))
            ip = next((a for a in ips if re.fullmatch(r"[\d.]+", a)), "")
            name = re.sub(r"\([0-9A-Z]{11}\)$", "", n["device_id"])  # we drop the NX-OS serial
            rows.add((name, iface(n.get("local_interface", "")), iface(n.get("port_id", "")), ip))
    elif folder == "ShowLldpNeighborsDetail":
        for i, v in data.get("interfaces", {}).items():
            for p in v.get("port_id", {}).values():
                for name, n in p.get("neighbors", {}).items():
                    ip = n.get("management_address") or n.get("management_address_v4") or ""
                    rows.add((name, iface(i), ip if re.fullmatch(r"[\d.]+", str(ip)) else ""))
    elif folder in ("ShowEtherchannelSummary", "ShowPortChannelSummary"):
        for po, v in data.get("interfaces", {}).items():
            for m, mv in v.get("members", {}).items():
                rows.add((iface(po), iface(m), str(mv.get("flags", ""))))
    elif folder in ("ShowInterfacesStatus", "ShowInterfaceStatus"):
        for i, v in data.get("interfaces", {}).items():
            rows.add((iface(i), str(v.get("port_speed", "")), str(v.get("type", ""))))
    elif folder == "ShowVlan":
        for vid, v in data.get("vlans", {}).items():
            if v.get("name"):
                rows.add((vid, v["name"]))
    elif folder == "ShowSwitch":
        for n, v in data.get("switch", {}).get("stack", {}).items():
            rows.add((str(n), "master" if v.get("role") in ("active", "master") else "member"))
    return rows


# --- Our parsers -> the same rows --------------------------------------------

def our_rows(os_name: str, folder: str, text: str, iface) -> set:
    from ai.config_analyzer import parse_show_vlan
    from collectors.arp_collector import parse_arp_output
    from collectors.mac_collector import parse_cli_mac_table
    from core import core_engine as ce
    from core.port_media import parse_interfaces_status
    from services.route_table import parse_ios_routes, parse_nxos_routes

    def backup(tag: str) -> str:
        return f"--- {tag} ---\n{text}\n=== END ===\n"

    if folder == "ShowIpRoute":
        parse = parse_nxos_routes if os_name == "nxos" else parse_ios_routes
        return {(r["network"], r["gateway"], iface(r["interface"])) for r in parse(text)}
    if folder == "ShowIpArp":
        return {(r["ip"], _mac(r["mac"]), iface(r["interface"])) for r in parse_arp_output(text)}
    if folder == "ShowMacAddressTable":
        return {(r["vlan"], _mac(r["mac"]), iface(i)) for r in parse_cli_mac_table(text)
                for i in r["interface"].split(",")}
    if folder == "ShowCdpNeighborsDetail":
        return {(n["neighbor_id"], iface(n["local_port"]), iface(n["remote_port"]), n["neighbor_ip"] or "")
                for n in ce.parse_cdp_lldp_neighbors(backup("SHOW CDP NEIGHBORS DETAIL"))}
    if folder == "ShowLldpNeighborsDetail":
        return {(n["neighbor_id"], iface(n["local_port"]), n["neighbor_ip"] or "")
                for n in ce.parse_cdp_lldp_neighbors(backup("SHOW LLDP NEIGHBORS DETAIL"))}
    if folder in ("ShowEtherchannelSummary", "ShowPortChannelSummary"):
        return {(iface(f"Port-channel{po}"), iface(m), fl)
                for po, v in ce.parse_etherchannel_status(backup("SHOW ETHERCHANNEL SUMMARY")).items()
                for m, fl in v["members"].items()}
    if folder in ("ShowInterfacesStatus", "ShowInterfaceStatus"):
        return {(p, v["speed"], v["type"])
                for p, v in parse_interfaces_status(backup("SHOW INTERFACES STATUS")).items()}
    if folder == "ShowVlan":
        return set(parse_show_vlan(backup("SHOW VLAN")).items())
    return {(str(m["member_index"]), m["role"])
            for m in ce._parse_stack_cisco(backup("SHOW SWITCH"))}


def main(genie_json: str, root: str, only: list) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from core.core_engine import _normalize_iface as iface
    genie = json.loads(Path(genie_json).read_text(encoding="utf-8"))
    totals: dict = {}
    for rel, os_name, folder, path in samples(root):
        if only and folder not in only:
            continue
        count = totals.setdefault(f"{os_name} {COMMANDS[folder]}", Counter())
        if "_error" in genie[rel]:
            count["genie could not parse"] += 1
            continue
        theirs = genie_rows(folder, genie[rel], iface)
        ours = our_rows(os_name, folder, path.read_text(encoding="utf-8", errors="replace"), iface)
        count["samples"] += 1
        count["same rows"] += len(ours & theirs)
        count["missing"] += len(theirs - ours)
        count["extra"] += len(ours - theirs)
        if ours != theirs:
            count["samples differing"] += 1
            print(f"\n{rel}")
            for label, rows in (("missing", theirs - ours), ("extra", ours - theirs)):
                for row in sorted(rows, key=str)[:3]:
                    print(f"  {label}: {row}")
    print()
    for name, count in totals.items():
        print(f"{name:34} {dict(count)}")
    return 1 if any(c["samples differing"] for c in totals.values()) else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--genie"]:
        run_genie(sys.argv[2])
    else:
        sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3:]))
