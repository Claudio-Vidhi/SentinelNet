# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Layouts of Cisco `show` output that our parsers dropped or misread.

Found by scripts/dev/pyats_cross_check.py against Genie; the text here is
synthetic. No pyATS needed.
"""

import unittest

from ai.config_analyzer import parse_show_vlan
from collectors.arp_collector import parse_arp_output
from collectors.mac_collector import parse_cli_mac_table
from core import core_engine as ce
from core.port_media import parse_interfaces_status
from services.route_table import parse_ios_routes, parse_nxos_routes


def backup(tag, text):
    return f"--- {tag} ---\n{text}\n=== END ===\n"


class Routes(unittest.TestCase):

    def test_ios(self):
        rows = {(r["network"], r["gateway"], r["interface"]) for r in parse_ios_routes(
            "      10.0.0.0/24 is subnetted, 2 subnets\n"
            "O IA     10.1.1.0 [110/2] via 192.0.2.2, 00:00:10, GigabitEthernet0/1\n"
            "i ia     10.1.2.0 [115/20] via 192.0.2.3, 00:00:10, GigabitEthernet0/1\n"
            "D        10.9.0.0/16 is a summary, 00:00:10, Null0\n")}
        self.assertEqual(rows, {
            ("10.1.1.0/24", "192.0.2.2", "GigabitEthernet0/1"),
            ("10.1.2.0/24", "192.0.2.3", "GigabitEthernet0/1"),
            ("10.9.0.0/16", "", "Null0")})

    def test_nxos_next_hop_in_another_vrf(self):
        rows = parse_nxos_routes(
            "10.1.1.0/24, ubest/mbest: 1/0\n"
            "    *via 192.0.2.2%default, [200/0], 1d02h, bgp-65001, internal, tag 65001\n")
        self.assertEqual([(r["network"], r["gateway"]) for r in rows],
                         [("10.1.1.0/24", "192.0.2.2")])


class Tables(unittest.TestCase):

    def test_arp_nxos_flags(self):
        rows = parse_arp_output(
            "Address         Age       MAC Address     Interface       Flags\n"
            "192.0.2.10      00:01:53  0011.2233.4455  Vlan10          +\n")
        self.assertEqual([(r["ip"], r["interface"]) for r in rows], [("192.0.2.10", "Vlan10")])

    def test_mac_flags_and_missing_vlan(self):
        rows = parse_cli_mac_table(
            "*   10     0011.2233.4455   dynamic  0         F      F    Eth1/1\n"
            "+   20     0011.2233.4466   dynamic  0         F      F    Po5\n"
            "G    -     0011.2233.4477   static   -         F      F    sup-eth1(R)\n")
        self.assertEqual([(r["vlan"], r["interface"]) for r in rows],
                         [("10", "Ethernet1/1"), ("20", "Port-channel5")])

    def test_vlan_names(self):
        self.assertEqual(parse_show_vlan(backup("SHOW VLAN", (
            "VLAN Name                             Status    Ports\n"
            "---- -------------------------------- --------- ------------\n"
            "10   Guest users                      active    Gi1/0/1\n"
            "20   A_NAME_WIDER_THAN_ITS_OWN_COLUMN_HERE\n"
            "                                      active    Gi1/0/2\n"))),
            {"10": "Guest users", "20": "A_NAME_WIDER_THAN_ITS_OWN_COLUMN_HERE"})

    def test_status_without_media_type(self):
        ports = parse_interfaces_status(backup("SHOW INTERFACES STATUS", (
            "Port      Name               Status       Vlan       Duplex  Speed Type\n"
            "Gi1/0/1                      connected    10         a-full a-1000 10/100/1000BaseTX\n"
            "Po1                          connected    trunk      a-full a-1000 \n")))
        self.assertEqual({p: v["type"] for p, v in ports.items()},
                         {"gi1/0/1": "10/100/1000BaseTX", "po1": ""})

    def test_etherchannel_wrapped_members(self):
        groups = ce.parse_etherchannel_status(backup("SHOW ETHERCHANNEL SUMMARY", (
            "Group  Port-channel  Protocol    Ports\n"
            "------+-------------+-----------+--------------------\n"
            "1      Po1(SU)         LACP      Gi1/0/1(P)  Gi1/0/2(P)\n"
            "                                 Gi1/0/3(D)\n")))
        self.assertEqual([len(g["members"]) for g in groups.values()], [3])


class Neighbors(unittest.TestCase):

    CDP = ("----------------------------------------\n"
           "Device ID:switch-0{n}\n"
           "Interface address(es):\n    IPv4 Address: 198.51.100.{n}\n"
           "Platform: Example, Capabilities: Switch\n"
           "Interface: Ethernet1/1, Port ID (outgoing port): Ethernet1/{n}\n"
           "Mgmt address(es):\n    IPv4 Address: 192.0.2.{n}\n")

    def test_cdp_nxos_two_devices_on_one_port_by_management_address(self):
        found = ce.parse_cdp_lldp_neighbors(backup(
            "SHOW CDP NEIGHBORS DETAIL", self.CDP.format(n=2) + self.CDP.format(n=3)))
        self.assertEqual({(n["neighbor_id"], n["neighbor_ip"]) for n in found},
                         {("switch-02", "192.0.2.2"), ("switch-03", "192.0.2.3")})

    def test_lldp_nxos_has_no_separator(self):
        block = ("Chassis id: 0011.2233.440{n}\nPort id: Ethernet1/{n}\n"
                 "Local Port id: Eth1/{n}\nPort Description: null\n"
                 "System Name: switch-0{n}\nManagement Address: 192.0.2.{n}\n\n")
        found = ce.parse_cdp_lldp_neighbors(backup(
            "SHOW LLDP NEIGHBORS DETAIL", block.format(n=2) + block.format(n=3)))
        self.assertEqual({(n["neighbor_id"], n["local_port"], n["remote_port"]) for n in found},
                         {("switch-02", "Eth1/2", "Ethernet1/2"),
                          ("switch-03", "Eth1/3", "Ethernet1/3")})


if __name__ == "__main__":
    unittest.main()
