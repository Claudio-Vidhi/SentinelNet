# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Layouts of Cisco `show` output that our parsers dropped or misread.

Found by scripts/dev/pyats_cross_check.py against Genie; the text here is
synthetic. No pyATS needed.
"""

import os
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("SENTINELNET_DATA_DIR", tempfile.mkdtemp(prefix="sentinelnet_show_"))

from ai.config_analyzer import parse_show_vlan
from collectors import mac_history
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

    def test_mac_row_with_several_ports(self):
        rows = parse_cli_mac_table(
            "* 10   0011.2233.4455    STATIC      Gi1/0/8 Gi1/0/9\n"
            "                                     Vl101\n"
            "*  102  0011.2233.4466    static  Yes          -   Gi1/2,Gi1/4\n"
            "                                                   Gi1/9,Gi1/10\n"
            "                                                   Router,Switch\n"
            "Total Mac Addresses for this criterion: 2\n")
        self.assertEqual([(r["vlan"], r["interface"]) for r in rows], [
            ("10", "GigabitEthernet1/0/8"), ("10", "GigabitEthernet1/0/9"), ("10", "Vl101"),
            ("102", "GigabitEthernet1/2"), ("102", "GigabitEthernet1/4"),
            ("102", "GigabitEthernet1/9"), ("102", "GigabitEthernet1/10")])

    def test_mac_row_cbs_on_a_lag(self):
        rows = parse_cli_mac_table("    1    00:11:22:33:44:55    Po1    dynamic\n")
        self.assertEqual([(r["port_channel"], r["type"]) for r in rows], [("Port-channel1", "dynamic")])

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

    def test_cdp_nxos_serial_is_not_part_of_the_name(self):
        found = ce.parse_cdp_lldp_neighbors(
            backup("SHOW CDP NEIGHBORS DETAIL", self.CDP.format(n=2).replace(
                "switch-02", "switch-02.example.com(ABC12345678)"))
            + backup("SHOW LLDP NEIGHBORS DETAIL", (
                "Chassis id: 0011.2233.4402\nPort id: Ethernet1/2\nLocal Port id: Eth1/1\n"
                "Port Description: to core\nSystem Name: switch-02\n")))
        self.assertEqual([(n["neighbor_id"], n["remote_port"], n.get("name_options")) for n in found],
                         [("switch-02.example.com", "Ethernet1/2", None)])

    def test_cdp_without_separators(self):
        found = ce.parse_cdp_lldp_neighbors(backup("SHOW CDP NEIGHBORS DETAIL", "\n".join(
            f"Device ID: switch-0{n}\nEntry address(es):\nIP address: 192.0.2.{n}\n"
            f"Interface: GigabitEthernet0/{n}, Port ID (outgoing port): GigabitEthernet0/1\n"
            for n in (2, 3))))
        self.assertEqual([(n["neighbor_id"], n["neighbor_ip"]) for n in found],
                         [("switch-02", "192.0.2.2"), ("switch-03", "192.0.2.3")])

    def test_lldp_port_id_beats_a_configured_description(self):
        def remote(port_id, description):
            return ce.parse_cdp_lldp_neighbors(backup("SHOW LLDP NEIGHBORS DETAIL", (
                f"Local Intf: Gi1/0/1\nPort id: {port_id}\nPort Description: {description}\n"
                "System Name: switch-02\n")))[0]["remote_port"]
        self.assertEqual(remote("Gi1/0/24", "uplink"), "Gi1/0/24")
        self.assertEqual(remote("0011.2233.4455", "SW PORT"), "SW PORT")
        self.assertEqual(remote("a123.4567.8901", "eth0"), "eth0")
        self.assertEqual(remote("513", "ge-0/0/1"), "ge-0/0/1")

    def test_two_devices_on_one_port_seen_by_cdp_and_lldp(self):
        text = self.CDP.format(n=2) + self.CDP.format(n=3)
        lldp = "".join(
            f"Chassis id: 0011.2233.440{n}\nPort id: Ethernet1/{n}\nLocal Port id: Eth1/1\n"
            f"System Name: {name}\nManagement Address: 192.0.2.{n}\n\n"
            for n, name in ((2, "switch-02"), (3, "renamed-03")))
        found = ce.parse_cdp_lldp_neighbors(
            backup("SHOW CDP NEIGHBORS DETAIL", text) + backup("SHOW LLDP NEIGHBORS DETAIL", lldp))
        self.assertEqual(sorted(n["neighbor_id"] for n in found), ["switch-02", "switch-03"])


class Map(unittest.TestCase):
    """Two backups through generate_network_map, not one parser at a time."""

    def _map(self, backups):
        with tempfile.TemporaryDirectory() as folder:
            for name, ip, text in backups:
                with open(os.path.join(folder, f"{name}-{ip}.txt"), "w", encoding="utf-8") as f:
                    f.write(text)
            devices = [{"IP": ip, "Vendor": "cisco_nxos", "Group": "t", "Hostname": name}
                       for name, ip, _ in backups]
            with patch.object(ce, "BACKUP_FOLDER", folder), \
                    patch.object(ce, "get_all_devices", return_value=devices):
                return ce._generate_network_map()

    def _pair(self):
        def one(name, port, po, other, other_port):
            return (f"hostname {name}\ninterface {port}\n  channel-group {po} mode active\n\n"
                    + backup("SHOW CDP NEIGHBORS DETAIL", (
                        f"Device ID:{other}(ABC12345678)\nInterface address(es):\n"
                        "    IPv4 Address: 198.51.100.9\nPlatform: N9K-EXAMPLE, Capabilities: Router Switch\n"
                        f"Interface: {port}, Port ID (outgoing port): {other_port}\n")))
        return self._map([
            ("switch-01", "192.0.2.1", one("switch-01", "Ethernet1/1", 1, "switch-02", "Ethernet1/2")),
            ("switch-02", "192.0.2.2", one("switch-02", "Ethernet1/2", 4, "switch-01", "Ethernet1/1"))])

    def test_nexus_pair_is_one_link_between_inventoried_nodes(self):
        data = self._pair()
        self.assertEqual({n["id"] for n in data["nodes"]}, {"192.0.2.1", "192.0.2.2"})
        self.assertEqual(len(data["links"]), 1)

    def test_each_end_of_a_bundle_marks_its_own_port_channel(self):
        data = self._pair()
        for n in data["nodes"]:
            n["device_type"] = "switch"
        with patch.object(ce, "generate_network_map", return_value=data):
            ups, _ = mac_history.topology_uplinks()
        self.assertEqual({ip: set(p) for ip, p in ups.items()},
                         {"192.0.2.1": {"et1/1", "po1"}, "192.0.2.2": {"et1/2", "po4"}})


def lldp_block(port, chassis, name="", descr="", ip="", port_id="port-001"):
    """One IOS neighbor, with the ' - not advertised' form of a missing field."""
    return ("-" * 48 + f"\nLocal Intf: {port}\nChassis id: {chassis}\nPort id: {port_id}\n"
            "Port Description - not advertised\n"
            + (f"System Name: {name}\n\n" if name else "System Name - not advertised\n")
            + (f"System Description: \n{descr}\n\n" if descr else "System Description - not advertised\n\n")
            + "Time remaining: 18 seconds\n"
            + (f"Management Addresses:\n    IP: {ip}\n" if ip else "Management Addresses - not advertised\n"))


def plc(serial):
    return f"Siemens, SIMATIC TEST, CPU 0000-1 PN, 6ES7 000-0AA00-0AB0, HW: Version 1, FW: Version V1.2.3, {serial}"


class IndustrialEndpoints(unittest.TestCase):
    """PLCs and drives name themselves in the LLDP chassis id."""

    def _lldp(self, *blocks):
        return backup("SHOW LLDP NEIGHBORS DETAIL", "".join(blocks))

    def _names(self, *blocks):
        return sorted(n["neighbor_id"] for n in ce.parse_cdp_lldp_neighbors(self._lldp(*blocks)))

    def _map(self, *texts):
        return Map._map(Map(), [(f"switch-0{i}", f"192.0.2.{i}", f"hostname switch-0{i}\n" + t)
                                for i, t in enumerate(texts, 1)])

    def test_name_from_the_chassis_id(self):
        self.assertEqual(self._names(
            lldp_block("Gi1/1", "plc-a.interface-x1", descr=plc("S1")),
            lldp_block("Gi1/2", "plc-b", name="(none)", descr=plc("S2")),
            lldp_block("Gi1/3", "reader-c", name="Example RFID Reader"),
            lldp_block("Gi1/4", "aabb.cc00.0004", descr=plc("S4")),
            lldp_block("Gi1/5", "aabb.cc00.0005")),  # a bare MAC: skipped
            ["aabb.cc00.0004", "plc-a.interface-x1", "plc-b", "reader-c"])

    def test_devices_behind_one_port_stay_apart(self):
        self.assertEqual(self._names(
            lldp_block("Gi1/1", "plc-a", descr=plc("S1")),
            lldp_block("Gi1/1", "panel-b", name="panel-b"),
            lldp_block("Gi1/1", "aabb.cc00.0001", descr=plc("S3")),
            lldp_block("Gi1/1", "aabb.cc00.0002", descr=plc("S4"))),
            ["aabb.cc00.0001", "aabb.cc00.0002", "panel-b", "plc-a"])

    def test_summary_does_not_repeat_a_port_of_the_detail(self):
        summary = backup("SHOW LLDP NEIGHBORS", (
            "Device ID           Local Intf     Hold-time  Capability      Port ID\n"
            "aabb.cc00.0001      Gi1/1          20         B,S             port-001\n"
            "switch-09           Gi1/2          120        B               Gi1/9\n"))
        found = ce.parse_cdp_lldp_neighbors(
            summary + self._lldp(lldp_block("Gi1/1", "aabb.cc00.0001", descr=plc("S1"))))
        self.assertEqual(sorted(n["neighbor_id"] for n in found), ["aabb.cc00.0001", "switch-09"])

    def test_cdp_port_name_beats_the_lldp_port_number(self):
        cdp = backup("SHOW CDP NEIGHBORS DETAIL", (
            "Device ID: switch-02\nInterface: GigabitEthernet1/1,  "
            "Port ID (outgoing port): GigabitEthernet1/2\n"))
        found = ce.parse_cdp_lldp_neighbors(cdp + self._lldp(
            lldp_block("Gi1/1", "aabb.cc00.0001", name="switch-02", port_id="port-002")))
        self.assertEqual([n["remote_port"] for n in found], ["GigabitEthernet1/2"])

    def test_same_factory_name_on_two_switches_is_two_nodes(self):
        data = self._map(self._lldp(lldp_block("Gi1/1", "factory-io", descr=plc("S1"))),
                         self._lldp(lldp_block("Gi1/1", "factory-io", descr=plc("S2"))),
                         self._lldp(lldp_block("Gi1/1", "aabb.cc00.0001", descr=plc("S3"))),
                         self._lldp(lldp_block("Gi1/1", "aabb.cc00.0002", descr=plc("S4"))))
        found = [n for n in data["nodes"] if n["status"] == "discovered"]
        self.assertEqual(sorted(n["label"] for n in found),
                         ["aabb.cc00.0001", "aabb.cc00.0002", "factory-io", "factory-io"])
        self.assertEqual({(n["model"], n["version"], n["device_type"]) for n in found},
                         {("CPU 0000-1 PN", "1.2.3", "client")})

    def test_firmware_label_is_not_a_firewall(self):
        self.assertEqual(ce.classify_device_type("Example NIC fw_version:1", "fw_version:1"), "client")
        self.assertEqual(ce.classify_device_type("fw-edge1"), "firewall")
        self.assertEqual(ce.classify_device_type("fw_01"), "firewall")

    def test_endpoint_port_is_not_an_uplink(self):
        from collectors import mac_collector
        text = self._lldp(lldp_block("Gi1/1", "plc-a", descr=plc("S1")),
                          lldp_block("Gi1/2", "aabb.cc00.0002", name="switch-02"))
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "switch-01-192.0.2.1.txt"), "w", encoding="utf-8") as f:
                f.write(text)
            with patch.object(ce, "BACKUP_FOLDER", folder):
                self.assertEqual(mac_collector.uplink_ports_from_backup("192.0.2.1"), {"Gi1/2": "switch-02"})


if __name__ == "__main__":
    unittest.main()
