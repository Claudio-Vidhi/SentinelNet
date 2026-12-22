# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Policy engine verdicts that Batfish proved wrong.

Found by scripts/dev/batfish_cross_check.py on synthetic configurations; the
expected values are the ones Batfish answered. No Batfish needed here.
"""

import os
import tempfile
import unittest
from unittest import mock

from ai import config_analyzer
from services import route_table
from services.policy_test import engine, fortios, ios, junos, panos
from services.policy_test.model import Flow

IOS = """hostname switch-01
object-group service APPS
 tcp eq 8443
 udp eq 5000
ip access-list extended LAN_IN
 10 permit udp any any eq isakmp
 20 permit object-group APPS any any
 30 permit ip any 10.0.0.0 0.255.255.255
 40 permit ip any host 198.51.100.1
ip access-list extended WAN_OUT
 10 deny ip any host 198.51.100.1
 20 permit ip any any
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.0
 ip access-group LAN_IN in
interface GigabitEthernet0/2
 ip address 198.51.100.1 255.255.255.0
 ip access-group WAN_OUT out
interface GigabitEthernet0/3
 ip address 10.30.0.1 255.255.255.0
 ip access-group NOT_DEFINED out
ip route 10.50.0.0 255.255.0.0 Null0
ip route 10.70.0.0 255.255.0.0 10.80.0.1
ip route 10.80.0.0 255.255.0.0 10.30.0.2
"""

IOS_VRF = """hostname switch-01
interface GigabitEthernet0/1
 ip vrf forwarding RED
 ip address 192.0.2.1 255.255.255.0
interface GigabitEthernet0/2
 ip vrf forwarding RED
 ip address 198.51.100.1 255.255.255.0
interface GigabitEthernet0/3
 ip address 203.0.113.1 255.255.255.0
 ip access-group 199 out
access-list 199 deny ip any any
ip route 10.0.0.0 255.0.0.0 203.0.113.2
ip route vrf RED 10.0.0.0 255.0.0.0 198.51.100.2
"""

FORTIOS = """#config-version=FGT
config system interface
edit "port1"
set ip 192.0.2.1 255.255.255.0
next
edit "port2"
set ip 198.51.100.1 255.255.255.0
next
end
config router static
edit 1
set gateway 198.51.100.254
set device "port2"
next
edit 2
set dst 10.50.0.0 255.255.0.0
set blackhole enable
next
end
config firewall policy
edit 1
set srcintf "port1"
set dstintf "port2"
set srcaddr "all"
set dstaddr "all"
set action accept
set service "HTTPS" "DNS" "PING"
next
end
"""

PANOS = """set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24
set network interface ethernet ethernet1/3 layer3 ip 10.30.0.1/24
set network virtual-router default routing-table ip static-route hole destination 10.50.0.0/16
set network virtual-router default routing-table ip static-route hole nexthop discard
set zone LAN network layer3 [ ethernet1/1 ethernet1/3 ]
set zone WAN network layer3 ethernet1/2
set service WEB protocol tcp port 443
set service DNS protocol udp port 53
set service-group MIXED members [ WEB DNS ]
set service-group NESTED members MIXED
set rulebase security rules r1 from LAN
set rulebase security rules r1 to WAN
set rulebase security rules r1 source any
set rulebase security rules r1 destination any
set rulebase security rules r1 application any
set rulebase security rules r1 service NESTED
set rulebase security rules r1 action allow
"""

JUNOS = """set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24
set routing-options static route 10.50.0.0/16 discard
set security zones security-zone LAN interfaces ge-0/0/0.0
set security zones security-zone WAN interfaces ge-0/0/1.0
set applications application WEB protocol tcp
set applications application WEB destination-port 443
set applications application DNS protocol udp
set applications application DNS destination-port 53
set applications application-set MIXED application WEB
set applications application-set MIXED application DNS
set security policies from-zone LAN to-zone WAN policy p1 match source-address any
set security policies from-zone LAN to-zone WAN policy p1 match destination-address any
set security policies from-zone LAN to-zone WAN policy p1 match application MIXED
set security policies from-zone LAN to-zone WAN policy p1 then permit
"""


class OracleVerdicts(unittest.TestCase):

    def check(self, env, ingress, cases):
        for dst, proto, dport, expected in cases:
            with self.subTest(dst=dst, proto=proto, dport=dport):
                icmp = proto == "icmp"
                flow = Flow("192.0.2.50", dst, proto, None if icmp else 52100,
                            None if icmp else dport,
                            icmp_type=dport if icmp else None, ingress_intf=ingress)
                trace = engine.evaluate(env, flow)
                self.assertEqual(trace.verdict, expected, trace.steps)

    def test_ios(self):
        self.check(ios.parse_ios_config(IOS), "GigabitEthernet0/1", [
            ("198.51.100.20", "udp", 500, "PERMIT"),    # port name isakmp
            ("198.51.100.20", "tcp", 8443, "PERMIT"),   # service object-group
            ("198.51.100.20", "tcp", 5000, "DENY"),     # udp's port, not tcp's
            ("10.50.0.1", "tcp", 443, "DENY"),          # Null0
            ("10.70.0.1", "tcp", 443, "PERMIT"),        # recursive route, undefined ACL
            ("198.51.100.1", "tcp", 22, "PERMIT"),      # own IP: no egress ACL
        ])

    def test_ios_vrf_uses_its_own_routes(self):
        self.check(ios.parse_ios_config(IOS_VRF), "GigabitEthernet0/1",
                   [("10.1.1.1", "tcp", 443, "PERMIT")])

    def test_fortios_ports_stay_with_their_protocol(self):
        self.check(fortios.parse_fortios_config(FORTIOS), "port1", [
            ("198.51.100.20", "tcp", 443, "PERMIT"),
            ("198.51.100.20", "udp", 53, "PERMIT"),
            ("198.51.100.20", "icmp", 8, "PERMIT"),
            ("198.51.100.20", "udp", 443, "DENY"),
            ("10.50.0.1", "tcp", 443, "DENY"),          # blackhole
        ])

    def test_panos(self):
        self.check(panos.parse_panos_config(PANOS), "ethernet1/1", [
            ("198.51.100.20", "tcp", 443, "PERMIT"),    # nested service group
            ("198.51.100.20", "udp", 443, "DENY"),
            ("10.30.0.5", "tcp", 22, "PERMIT"),         # intrazone-default
            ("10.50.0.1", "tcp", 443, "DENY"),          # nexthop discard
        ])

    def test_junos(self):
        self.check(junos.parse_junos_config(JUNOS), "ge-0/0/0.0", [
            ("198.51.100.20", "tcp", 443, "PERMIT"),    # application-set
            ("198.51.100.20", "udp", 443, "DENY"),
            ("10.50.0.1", "tcp", 443, "DENY"),          # discard
        ])
        self.check(junos.parse_junos_config(
            JUNOS + "set security policies default-policy permit-all\n"),
            "ge-0/0/0.0", [("198.51.100.20", "udp", 443, "PERMIT")])


class StaticRoutesFromBackup(unittest.TestCase):
    """An AttributeError swallowed by the fallback hid every PAN-OS route."""

    def test_panos_static_route_is_listed(self):
        text = PANOS + (
            "set network virtual-router default routing-table ip static-route dflt destination 0.0.0.0/0\n"
            "set network virtual-router default routing-table ip static-route dflt nexthop ip-address 198.51.100.254\n")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "backup.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            with mock.patch.object(config_analyzer, "analyze_device", return_value={"routing": {}}), \
                    mock.patch.object(config_analyzer, "_find_freshest_backup", return_value=(path, "")), \
                    mock.patch.object(config_analyzer, "detect_config_type", return_value="panos"):
                answer = route_table.routes_from_backup({"IP": "192.0.2.1", "Group": ""})
        assert answer is not None
        self.assertIn("0.0.0.0/0", [r["network"] for r in answer["rows"]])


if __name__ == "__main__":
    unittest.main()
