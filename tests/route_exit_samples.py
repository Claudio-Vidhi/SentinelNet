# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic configurations for the exit interface of a static route.

Shared by tests/test_route_table.py, which checks the rows, and by
scripts/dev/batfish_cross_check.py, which asks Batfish the same question.
``*_STATICS`` holds the expected (vrf, network, gateway, interface).
"""

IOS_ROUTES = """hostname switch-01
!
ip vrf RED
!
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.0
!
interface GigabitEthernet0/2
 ip address 198.51.100.1 255.255.255.0
!
interface GigabitEthernet0/3
 ip vrf forwarding RED
 ip address 203.0.113.1 255.255.255.0
!
interface GigabitEthernet0/4
 ip address 10.40.0.1 255.255.255.0
 shutdown
!
ip route 10.10.0.0 255.255.0.0 198.51.100.2
ip route 10.20.0.0 255.255.0.0 10.10.0.1
ip route 10.30.0.0 255.255.0.0 GigabitEthernet0/2
ip route 10.50.0.0 255.255.0.0 203.0.113.9
ip route 10.60.0.0 255.255.0.0 10.40.0.2
ip route vrf RED 10.10.0.0 255.255.0.0 203.0.113.2
!
"""
IOS_STATICS = {
    ("", "10.10.0.0/16", "198.51.100.2", "GigabitEthernet0/2"),
    ("", "10.20.0.0/16", "10.10.0.1", "GigabitEthernet0/2"),
    ("", "10.30.0.0/16", "", "GigabitEthernet0/2"),
    ("", "10.50.0.0/16", "203.0.113.9", ""),  # only VRF RED reaches it
    ("", "10.60.0.0/16", "10.40.0.2", ""),    # interface shut down
    ("RED", "10.10.0.0/16", "203.0.113.2", "GigabitEthernet0/3"),
}

NXOS_ROUTES = """!RANCID-CONTENT-TYPE: cisco-nx
hostname switch-01
feature interface-vlan

ip route 10.10.0.0/16 198.51.100.2
ip route 10.20.0.0/16 10.10.0.1 tag 100 20
ip route 10.30.0.0/16 Ethernet1/2
ip route 10.50.0.0/16 203.0.113.9
ip route 10.60.0.0/16 10.40.0.2
vrf context RED
  ip route 10.10.0.0/16 203.0.113.2

interface Ethernet1/1
  no switchport
  ip address 192.0.2.1/24
  no shutdown

interface Ethernet1/2
  no switchport
  ip address 198.51.100.1/24
  no shutdown

interface Ethernet1/3
  no switchport
  vrf member RED
  ip address 203.0.113.1/24
  no shutdown

interface Ethernet1/4
  no switchport
  ip address 10.40.0.1/24
  shutdown
"""
NXOS_STATICS = {
    ("", "10.10.0.0/16", "198.51.100.2", "Ethernet1/2"),
    ("", "10.20.0.0/16", "10.10.0.1", "Ethernet1/2"),
    ("", "10.30.0.0/16", "", "Ethernet1/2"),
    ("", "10.50.0.0/16", "203.0.113.9", ""),
    ("", "10.60.0.0/16", "10.40.0.2", ""),
    ("RED", "10.10.0.0/16", "203.0.113.2", "Ethernet1/3"),
}

JUNOS_ROUTES = """set system host-name fw-01
set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24
set interfaces ge-0/0/2 unit 0 family inet address 198.51.100.1/24
set interfaces ge-0/0/3 unit 0 family inet address 203.0.113.1/24
set interfaces ge-0/0/4 unit 0 disable
set interfaces ge-0/0/4 unit 0 family inet address 10.40.0.1/24
set interfaces ge-0/0/5 unit 0 family inet address 10.99.0.1/24
set interfaces st0 unit 0 family inet address 10.98.0.1/30
set routing-instances RED instance-type virtual-router
set routing-instances RED interface ge-0/0/5.0
set routing-options static route 10.10.0.0/16 next-hop 198.51.100.2
set routing-options static route 10.20.0.0/16 next-hop 10.10.0.1
set routing-options static route 10.21.0.0/16 next-hop 10.10.0.1
set routing-options static route 10.21.0.0/16 resolve
set routing-options static route 10.30.0.0/16 next-hop st0.0
set routing-options static route 10.31.0.0/16 next-hop 198.51.100.2
set routing-options static route 10.31.0.0/16 next-hop 203.0.113.2
set routing-options static route 10.32.0.0/16 qualified-next-hop 198.51.100.2 preference 200
set routing-options static route 10.32.0.0/16 qualified-next-hop 203.0.113.2
set routing-options static route 10.32.0.0/16 preference 7
set routing-options static route 10.50.0.0/16 next-hop 10.99.0.9
set routing-options static route 10.60.0.0/16 next-hop 10.40.0.2
"""
JUNOS_STATICS = {
    ("", "10.10.0.0/16", "198.51.100.2", "ge-0/0/2.0"),
    ("", "10.20.0.0/16", "10.10.0.1", ""),    # no 'resolve': not recursive
    ("", "10.21.0.0/16", "10.10.0.1", "ge-0/0/2.0"),
    ("", "10.30.0.0/16", "", "st0.0"),
    ("", "10.31.0.0/16", "198.51.100.2", "ge-0/0/2.0"),
    ("", "10.31.0.0/16", "203.0.113.2", "ge-0/0/3.0"),
    ("", "10.32.0.0/16", "198.51.100.2", "ge-0/0/2.0"),
    ("", "10.32.0.0/16", "203.0.113.2", "ge-0/0/3.0"),
    ("", "10.50.0.0/16", "10.99.0.9", ""),    # only instance RED reaches it
    ("", "10.60.0.0/16", "10.40.0.2", ""),    # interface disabled
}

PANOS_ROUTES = """set deviceconfig system hostname fw-01
set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24
set network interface ethernet ethernet1/3 layer3 ip 203.0.113.1/24
set network interface ethernet ethernet1/4 link-state down
set network interface ethernet ethernet1/4 layer3 ip 10.40.0.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ethernet1/4 ]
set network virtual-router RED interface ethernet1/3
set network virtual-router default routing-table ip static-route near destination 10.10.0.0/16
set network virtual-router default routing-table ip static-route near nexthop ip-address 198.51.100.2
set network virtual-router default routing-table ip static-route far destination 10.20.0.0/16
set network virtual-router default routing-table ip static-route far nexthop ip-address 10.10.0.1
set network virtual-router default routing-table ip static-route named destination 10.30.0.0/16
set network virtual-router default routing-table ip static-route named nexthop ip-address 198.51.100.3
set network virtual-router default routing-table ip static-route named interface ethernet1/2
set network virtual-router default routing-table ip static-route other destination 10.50.0.0/16
set network virtual-router default routing-table ip static-route other nexthop ip-address 203.0.113.9
set network virtual-router default routing-table ip static-route down destination 10.60.0.0/16
set network virtual-router default routing-table ip static-route down nexthop ip-address 10.40.0.2
set network virtual-router RED routing-table ip static-route near destination 10.10.0.0/16
set network virtual-router RED routing-table ip static-route near nexthop ip-address 203.0.113.2
set zone LAN network layer3 [ ethernet1/1 ethernet1/2 ethernet1/3 ethernet1/4 ]
"""
PANOS_STATICS = {
    ("", "10.10.0.0/16", "198.51.100.2", "ethernet1/2"),
    ("", "10.20.0.0/16", "10.10.0.1", "ethernet1/2"),
    ("", "10.30.0.0/16", "198.51.100.3", "ethernet1/2"),
    ("", "10.50.0.0/16", "203.0.113.9", ""),
    ("", "10.60.0.0/16", "10.40.0.2", ""),
    ("RED", "10.10.0.0/16", "203.0.113.2", "ethernet1/3"),
}


def _panos_xml() -> str:
    eth = "".join(
        f'<entry name="ethernet1/{n}">{extra}<layer3><ip><entry name="{ip}"/></ip></layer3></entry>'
        for n, ip, extra in ((1, "192.0.2.1/24", ""), (2, "198.51.100.1/24", ""),
                             (3, "203.0.113.1/24", ""),
                             (4, "10.40.0.1/24", "<link-state>down</link-state>")))

    def router(name, members, statics):
        return (f'<entry name="{name}"><interface>'
                + "".join(f"<member>ethernet1/{n}</member>" for n in members)
                + "</interface><routing-table><ip><static-route>"
                + "".join(f'<entry name="r{i}"><destination>{net}</destination><nexthop><ip-address>{hop}'
                          f"</ip-address></nexthop>{extra}</entry>" for i, (net, hop, extra) in enumerate(statics))
                + "</static-route></ip></routing-table></entry>")
    return (
        '<config><devices><entry name="localhost.localdomain"><deviceconfig/><network><interface><ethernet>'
        + eth + "</ethernet></interface><virtual-router>"
        + router("default", (1, 2, 4), (
            ("10.10.0.0/16", "198.51.100.2", ""), ("10.20.0.0/16", "10.10.0.1", ""),
            ("10.30.0.0/16", "198.51.100.3", "<interface>ethernet1/2</interface>"),
            ("10.50.0.0/16", "203.0.113.9", ""), ("10.60.0.0/16", "10.40.0.2", "")))
        + router("RED", (3,), (("10.10.0.0/16", "203.0.113.2", ""),))
        + "</virtual-router></network></entry></devices></config>")


PANOS_ROUTES_XML = _panos_xml()
