#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare the verdicts of services.policy_test with those of Batfish.

Development only, see docs/plans/batfish-cross-check.md: Batfish never becomes
a dependency of the product. Uses nothing but synthetic configurations: never
point it at a real backup.

    docker run -d --rm --name sentinelnet-batfish \\
        -p 127.0.0.1:9996:9996 -p 127.0.0.1:9997:9997 batfish/allinone
    uv run --with pybatfish python scripts/dev/batfish_cross_check.py [sample ...]
    docker stop sentinelnet-batfish

Prints every flow that is not a plain match, and every static route whose exit
interface differs. Exit code 1 on a mismatch.
"""

import importlib.metadata
import logging
import os
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from itertools import product
import ipaddress
from typing import Any, Callable, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))

from pybatfish.client.session import Session              # noqa: E402  # pyrefly: ignore
from pybatfish.datamodel.flow import HeaderConstraints, MatchTcpFlags, RoutingStepDetail  # noqa: E402  # pyrefly: ignore

from services.policy_test.engine import evaluate          # noqa: E402
from services.policy_test.examples import generate_ruleset_examples  # noqa: E402
from services.policy_test.fortios import parse_fortios_config  # noqa: E402
from services.policy_test.ios import parse_ios_config     # noqa: E402
from services.policy_test.junos import parse_junos_config  # noqa: E402
from services.policy_test.model import Flow               # noqa: E402
from services.policy_test.panos import parse_panos_config  # noqa: E402
from tests import route_exit_samples as routes            # noqa: E402
from tests.test_policy_engine import TestPolicyEngineIOS  # noqa: E402
from tests.test_policy_fortios import TestPolicyFortiOS   # noqa: E402

EXPECTED = {
    "ACCEPTED": "PERMIT", "DELIVERED_TO_SUBNET": "PERMIT", "EXITS_NETWORK": "PERMIT",
    "DENIED_IN": "DENY", "DENIED_OUT": "DENY",
    # A discard route is a decision of the device, not a missing answer.
    "NULL_ROUTED": "DENY",
}

IOS_WIDE = """
hostname switch-01
!
object-group network SERVERS
 host 198.51.100.10
 198.51.100.32 255.255.255.240
 host 198.51.100.105
!
object-group network ALL_SERVERS
 group-object SERVERS
 host 203.0.113.7
!
object-group service APPS
 tcp eq 8443
 udp eq 5000
 tcp range 9000 9010
!
ip access-list extended LAN_IN
 10 permit tcp any host 198.51.100.20 eq 80 443
 20 permit udp any any eq isakmp
 30 permit udp any any eq non500-isakmp
 40 permit tcp any host 198.51.100.21 eq cmd
 50 deny icmp any any echo-reply
 60 permit icmp any any
 70 permit tcp any host 198.51.100.22 established
 80 permit object-group APPS any object-group ALL_SERVERS
 90 permit tcp any 172.16.0.99 0.0.255.0 eq 22
 100 permit udp any range 1000 2000 any gt 60000
 110 permit tcp any host 198.51.100.23 neq 25
 120 permit tcp any lt 1024 host 198.51.100.24 eq 179
 130 permit gre any any
 140 permit ip any 10.0.0.0 0.255.255.255
 150 permit ip any host 198.51.100.1
!
ip access-list extended WAN_OUT
 10 deny ip any host 198.51.100.1
 20 permit ip any any
!
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.0
 ip address 10.20.0.1 255.255.255.0 secondary
 ip access-group LAN_IN in
!
interface GigabitEthernet0/2
 ip address 198.51.100.1 255.255.255.0
 ip access-group WAN_OUT out
!
interface GigabitEthernet0/3
 ip address 10.30.0.1 255.255.255.0
!
interface GigabitEthernet0/4
 ip address 10.40.0.1 255.255.255.0
 shutdown
!
ip route 0.0.0.0 0.0.0.0 198.51.100.254
ip route 10.50.0.0 255.255.0.0 Null0
ip route 10.60.0.0 255.255.0.0 10.40.0.2
ip route 10.70.0.0 255.255.0.0 10.80.0.1
ip route 10.80.0.0 255.255.0.0 10.30.0.2
!
"""

IOS_VRF = """
hostname switch-01
!
ip vrf RED
!
interface GigabitEthernet0/1
 ip vrf forwarding RED
 ip address 192.0.2.1 255.255.255.0
!
interface GigabitEthernet0/2
 ip vrf forwarding RED
 ip address 198.51.100.1 255.255.255.0
!
interface GigabitEthernet0/3
 ip address 203.0.113.1 255.255.255.0
 ip access-group 199 out
!
access-list 199 deny ip any any
!
ip route 10.0.0.0 255.0.0.0 203.0.113.2
ip route vrf RED 10.0.0.0 255.0.0.0 198.51.100.2
!
"""

# What every full FortiOS backup contains and an abridged sample omits.
# Without it Batfish does not recognise the file, or drops the interfaces and
# every policy that names a predefined object.
FORTIOS_PREAMBLE = """#config-version=FGVM64-7.2.0-FW-build1157-220331:opmode=0:vdom=0:user=admin
config system global
    set hostname "fw-01"
end
config firewall address
    edit "all"
    next
end
config firewall service custom
    edit "ALL"
        set protocol IP
    next
    edit "HTTP"
        set tcp-portrange 80
    next
    edit "HTTPS"
        set tcp-portrange 443
    next
    edit "DNS"
        set tcp-portrange 53
        set udp-portrange 53
    next
    edit "PING"
        set protocol ICMP
        set icmptype 8
        unset icmpcode
    next
end
"""

FORTIOS_SMALL = FORTIOS_PREAMBLE + TestPolicyFortiOS.SAMPLE_CONFIG.replace(
    "        set status up\n", "        set status up\n        set type physical\n")

FORTIOS_WIDE = FORTIOS_PREAMBLE + """
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
        set type physical
    next
    edit "port2"
        set ip 198.51.100.1 255.255.255.0
        set type physical
    next
    edit "port3"
        set ip 10.30.0.1 255.255.255.0
        set type physical
    next
end
config system zone
    edit "DMZ"
        set interface "port3"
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
config firewall address
    edit "RANGE"
        set type iprange
        set start-ip 198.51.100.10
        set end-ip 198.51.100.20
    next
    edit "HOST_30"
        set subnet 198.51.100.30 255.255.255.255
    next
end
config firewall addrgrp
    edit "GROUP"
        set member "RANGE" "HOST_30"
    next
end
config firewall service custom
    edit "SPLIT"
        set tcp-portrange 8000-8010
        set udp-portrange 9000
    next
    edit "SRCPORT"
        set tcp-portrange 7000:1000-2000
    next
    edit "ANYPROTO"
        set protocol IP
    next
end
config firewall service group
    edit "MIXED"
        set member "HTTPS" "DNS"
    next
end
config firewall policy
    edit 1
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "GROUP"
        set action accept
        set service "HTTPS" "DNS" "PING"
    next
    edit 2
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "GROUP"
        set action accept
        set service "SPLIT"
    next
    edit 3
        set srcintf "port1"
        set dstintf "DMZ"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "MIXED"
    next
    edit 4
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "GROUP"
        set action accept
        set service "SRCPORT"
    next
    edit 5
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "HOST_30"
        set action accept
        set service "ANYPROTO"
    next
    edit 6
        set srcintf "port1"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTP"
    next
end
"""

PANOS_WIDE = """
set deviceconfig system hostname fw-01
set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set network virtual-router default routing-table ip static-route dflt destination 0.0.0.0/0
set network virtual-router default routing-table ip static-route dflt nexthop ip-address 198.51.100.254
set network virtual-router default routing-table ip static-route dflt interface ethernet1/2
set network virtual-router default routing-table ip static-route hole destination 10.50.0.0/16
set network virtual-router default routing-table ip static-route hole nexthop discard
set network interface ethernet ethernet1/3 layer3 ip 10.30.0.1/24
set network virtual-router default interface ethernet1/3
set zone LAN network layer3 [ ethernet1/1 ethernet1/3 ]
set zone WAN network layer3 ethernet1/2
set address HOST10 ip-netmask 198.51.100.10/32
set address RANGE ip-range 198.51.100.12-198.51.100.20
set address-group GROUP static [ HOST10 RANGE ]
set service WEB protocol tcp port 443,8000-8010
set service DNS protocol udp port 53
set service SRC protocol tcp source-port 1000-2000
set service SRC protocol tcp port 7000
set service-group MIXED members [ WEB DNS ]
set service-group NESTED members MIXED
set rulebase security rules r1 from LAN
set rulebase security rules r1 to WAN
set rulebase security rules r1 source any
set rulebase security rules r1 destination GROUP
set rulebase security rules r1 application any
set rulebase security rules r1 service [ WEB DNS ]
set rulebase security rules r1 action allow
set rulebase security rules r2 from LAN
set rulebase security rules r2 to WAN
set rulebase security rules r2 source any
set rulebase security rules r2 destination 198.51.100.30
set rulebase security rules r2 application any
set rulebase security rules r2 service NESTED
set rulebase security rules r2 action allow
set rulebase security rules r3 from LAN
set rulebase security rules r3 to WAN
set rulebase security rules r3 source any
set rulebase security rules r3 destination any
set rulebase security rules r3 application any
set rulebase security rules r3 service SRC
set rulebase security rules r3 action allow
"""

JUNOS_WIDE = """
set system host-name fw-01
set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24
set interfaces ge-0/0/2 unit 0 family inet address 198.51.100.1/24
set routing-options static route 0.0.0.0/0 next-hop 198.51.100.254
set routing-options static route 10.50.0.0/16 discard
set security zones security-zone LAN interfaces ge-0/0/1.0
set security zones security-zone WAN interfaces ge-0/0/2.0
set security address-book global address HOST10 198.51.100.10/32
set security address-book global address HOST20 198.51.100.20/32
set security address-book global address-set GROUP address HOST10
set security address-book global address-set GROUP address HOST20
set applications application WEB protocol tcp
set applications application WEB destination-port 8000-8010
set applications application SRC protocol tcp
set applications application SRC source-port 1000-2000
set applications application SRC destination-port 7000
set applications application-set MIXED application WEB
set applications application-set MIXED application junos-dns-udp
set applications application TERMS term t1 protocol tcp
set applications application TERMS term t1 destination-port 22
set applications application TERMS term t2 protocol udp
set applications application TERMS term t2 destination-port 5000
set security policies from-zone LAN to-zone WAN policy p1 match source-address any
set security policies from-zone LAN to-zone WAN policy p1 match destination-address HOST10
set security policies from-zone LAN to-zone WAN policy p1 match application junos-https
set security policies from-zone LAN to-zone WAN policy p1 match application junos-dns-udp
set security policies from-zone LAN to-zone WAN policy p1 match application junos-ping
set security policies from-zone LAN to-zone WAN policy p1 then permit
set security policies from-zone LAN to-zone WAN policy p2 match source-address any
set security policies from-zone LAN to-zone WAN policy p2 match destination-address GROUP
set security policies from-zone LAN to-zone WAN policy p2 match application MIXED
set security policies from-zone LAN to-zone WAN policy p2 then permit
set security policies from-zone LAN to-zone WAN policy p4 match source-address any
set security policies from-zone LAN to-zone WAN policy p4 match destination-address HOST20
set security policies from-zone LAN to-zone WAN policy p4 match application TERMS
set security policies from-zone LAN to-zone WAN policy p4 then permit
set security policies from-zone LAN to-zone WAN policy p3 match source-address any
set security policies from-zone LAN to-zone WAN policy p3 match destination-address any
set security policies from-zone LAN to-zone WAN policy p3 match application SRC
set security policies from-zone LAN to-zone WAN policy p3 then permit
"""

TCP = [("tcp", s, d) for s, d in (
    (52100, 22), (52100, 25), (52100, 53), (52100, 80), (52100, 179), (1000, 179),
    (52100, 443), (52100, 514), (52100, 5000), (52100, 7000), (1500, 7000),
    (52100, 8005), (52100, 8443), (52100, 9000), (52100, 9005), (52100, 60001))]
UDP = [("udp", s, d) for s, d in (
    (52100, 53), (52100, 80), (52100, 443), (52100, 500), (52100, 4500), (52100, 5000),
    (52100, 8005), (52100, 9000), (1500, 60001), (52100, 60001))]
OTHER: list = [("icmp", None, 8), ("icmp", None, 0), ("icmp", None, 13), ("gre", None, None)]
SERVICES = TCP + UDP + OTHER


@dataclass
class Sample:
    parse: Callable[[str], Any]
    config: str
    node: str
    ingress: str
    dsts: Tuple[str, ...]
    srcs: Tuple[str, ...] = ("192.0.2.50",)


SAMPLES = {
    "ios": Sample(parse_ios_config, TestPolicyEngineIOS.CONFIG, "switch-01", "GigabitEthernet0/1",
                  ("192.0.2.10", "192.0.2.11", "192.0.2.12", "198.51.100.20", "203.0.113.10"),
                  ("192.0.2.50", "10.0.0.1")),
    "ios-wide": Sample(parse_ios_config, IOS_WIDE, "switch-01", "GigabitEthernet0/1", (
        "198.51.100.1", "198.51.100.10", "198.51.100.20", "198.51.100.21", "198.51.100.22",
        "198.51.100.23", "198.51.100.24", "198.51.100.40", "198.51.100.105", "172.16.7.99",
        "203.0.113.7", "203.0.113.8", "10.20.0.1", "10.20.0.9", "10.30.0.9", "10.40.0.9", "10.50.0.9",
        "10.60.0.9", "10.70.0.9", "10.80.0.9")),
    "ios-vrf": Sample(parse_ios_config, IOS_VRF, "switch-01", "GigabitEthernet0/1",
                      ("10.1.1.1", "198.51.100.9", "203.0.113.9")),
    "fortios": Sample(parse_fortios_config, FORTIOS_SMALL, "fw-01", "port1",
                      ("198.51.100.20", "203.0.113.5"), ("192.0.2.50", "10.0.0.1")),
    "fortios-wide": Sample(parse_fortios_config, FORTIOS_WIDE, "fw-01", "port1", (
        "198.51.100.10", "198.51.100.21", "198.51.100.30", "10.30.0.9", "10.50.0.9", "203.0.113.5")),
    "panos-wide": Sample(parse_panos_config, PANOS_WIDE, "fw-01", "ethernet1/1", (
        "198.51.100.10", "198.51.100.11", "198.51.100.15", "198.51.100.30", "10.30.0.9", "10.50.0.9", "203.0.113.5")),
    "junos-wide": Sample(parse_junos_config, JUNOS_WIDE, "fw-01", "ge-0/0/1.0", (
        "198.51.100.10", "198.51.100.20", "198.51.100.30", "10.50.0.9", "203.0.113.5")),
    # Routing only: no flows, just the exit interface of every static route.
    "ios-routes": Sample(parse_ios_config, routes.IOS_ROUTES, "switch-01", "GigabitEthernet0/1", ()),
    "nxos-routes": Sample(parse_ios_config, routes.NXOS_ROUTES, "switch-01", "Ethernet1/1", ()),
    "junos-routes": Sample(parse_junos_config, routes.JUNOS_ROUTES, "fw-01", "ge-0/0/1.0", ()),
    "panos-routes": Sample(parse_panos_config, routes.PANOS_ROUTES, "fw-01", "ethernet1/1", ()),
}


def batfish_disposition(bf: Session, snapshot: str, node: str, flow: Flow) -> str:
    headers: dict = {"srcIps": flow.src_ip, "dstIps": flow.dst_ip, "ipProtocols": [flow.proto]}
    if flow.proto == "icmp":
        headers["icmpTypes"] = str(flow.icmp_type)
        headers["icmpCodes"] = "0"
    elif flow.dport is not None:
        headers["dstPorts"] = str(flow.dport)
        headers["srcPorts"] = str(flow.sport or 52100)
    if flow.established:
        headers["tcpFlags"] = MatchTcpFlags.match_ack()
    frame = bf.q.traceroute(
        startLocation=f"@enter({node}[{flow.ingress_intf}])",
        headers=HeaderConstraints(**headers),
    ).answer(snapshot=snapshot).frame()
    return "/".join(sorted({t.disposition for t in frame.iloc[0].Traces}))


def batfish_exit(bf: Session, snapshot: str, node: str, ingress: str, src: str,
                 dst: str, prefix: str) -> Optional[set]:
    """Interfaces the first hop forwards ``dst`` out of because of ``prefix``.

    Empty when Batfish did not install that route; None when the packet was
    dropped before the routing step. The routing step comes before the
    policies, so a denied flow still answers."""
    frame = bf.q.traceroute(
        startLocation=f"@enter({node}[{ingress}])",
        headers=HeaderConstraints(srcIps=src, dstIps=dst, ipProtocols=["tcp"], dstPorts="443", srcPorts="52100"),
    ).answer(snapshot=snapshot).frame()
    found = [s for t in frame.iloc[0].Traces for s in t.hops[0].steps if isinstance(s.detail, RoutingStepDetail)]
    if not found:
        return None
    return {getattr(s.detail.forwardingDetail, "outputInterface", None) or s.detail.outputInterface
            for s in found if any(str(r.network) == prefix for r in s.detail.routes)} - {None}


def check_exits(bf: Session, name: str, sample: Sample, env: Any) -> Counter:
    """Exit interface of every static route: ours against the routing step of Batfish."""
    table = env.route_table
    own = {str(i.get("ip") or "") for i in env.interfaces.values()}
    ingress_vrf = str((env.interfaces.get(sample.ingress) or {}).get("vrf") or "")
    jobs = []
    totals: Counter = Counter()
    for vrf, prefix in dict.fromkeys((r.vrf, r.prefix) for r in table.routes
                                     if r.source == "static" and (r.interface or r.next_hop)):
        ingress = sample.ingress if vrf == ingress_vrf else next(
            (r.interface for r in table.connected_subnets() if r.vrf == vrf), None)
        net = ipaddress.ip_network(prefix)
        # An address this route decides: no longer prefix, no better distance.
        for offset in (net.num_addresses // 2 + 1, 1, net.num_addresses - 2, 0):
            dst = str(net[offset % net.num_addresses])
            best = table.lookup(dst, vrf)
            if best and best.source == "static" and best.prefix == prefix and dst not in own:
                break
        else:
            best = None
        if best is None or ingress is None:
            totals["exit not compared"] += 1
            print(f"exit not compared {vrf or 'global'} {prefix}: no probe address or no ingress")
            continue
        # Equal-cost next hops all forward.
        ours = {r.interface for r in table.routes if r.source == "static" and r.vrf == vrf
                and r.prefix == prefix and r.distance == best.distance} - {""}
        jobs.append((vrf, prefix, ingress, dst, ours))
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda j: batfish_exit(
            bf, name, sample.node, j[2], sample.srcs[0], j[3], j[1]), jobs))
    for (vrf, prefix, _ingress, dst, ours), theirs in zip(jobs, answers):
        result = ("exit not compared" if theirs is None
                  else "exit match" if theirs == ours else "EXIT MISMATCH")
        totals[result] += 1
        if result != "exit match":
            print(f"{result} {vrf or 'global'} {prefix} (probe {dst})  ours={sorted(ours)} "
                  f"batfish={theirs if theirs is None else sorted(theirs)}")
    return totals


def flows_of(sample: Sample, env: Any) -> list:
    flows = []
    rulesets = [a.rules for a in env.acls.values()] if hasattr(env, "acls") else [env.policies]
    for rules in rulesets:
        for ex in generate_ruleset_examples(rules):
            flows += [f for f in (ex.matching_flow, ex.near_miss_flow) if f]
    for src, dst, (proto, sport, dport) in product(sample.srcs, sample.dsts, SERVICES):
        if proto == "icmp":
            flows.append(Flow(src, dst, proto, icmp_type=dport))
        else:
            flows.append(Flow(src, dst, proto, sport, dport))
    # An ICMP flow with no message type has no counterpart in Batfish.
    flows = [f if f.proto != "icmp" or f.icmp_type is not None else replace(f, icmp_type=8)
             for f in flows]
    flows += [Flow(s, d, "tcp", 52100, 443, established=True) for s, d in product(sample.srcs, sample.dsts)]
    # Same question on both sides: ingress given, egress left to routing.
    unique = {}
    for f in flows:
        f = replace(f, ingress_intf=sample.ingress, egress_intf=None)
        unique[repr(f)] = f
    return list(unique.values())


def check_sample(bf: Session, name: str, sample: Sample) -> Counter:
    bf.init_snapshot_from_text(sample.config, snapshot_name=name, overwrite=True)
    print(f"\n## {name}")
    for row in bf.q.fileParseStatus().answer(snapshot=name).frame().itertuples():
        print(f"parse status: {row.Status} ({row.File_Format})")
    for row in bf.q.parseWarning().answer(snapshot=name).frame().itertuples():
        print(f"parse warning, line {row.Line}: {str(row.Text)[:60]!r} {row.Comment}")

    env = sample.parse(sample.config)
    flows = flows_of(sample, env)
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda f: batfish_disposition(bf, name, sample.node, f), flows))

    totals = check_exits(bf, name, sample, env)
    for flow, theirs in zip(flows, answers):
        trace = evaluate(env, flow)
        expected = EXPECTED.get(theirs)
        if expected is None:
            result = "not compared"
        elif trace.verdict == "UNKNOWN":
            result = "coverage gap"
        else:
            result = "match" if trace.verdict == expected else "MISMATCH"
        totals[result] += 1
        if result != "match":
            detail = flow.icmp_type if flow.proto == "icmp" else f"{flow.sport}>{flow.dport}"
            last = trace.steps[-1]
            print(f"{result:12} {flow.src_ip} -> {flow.dst_ip} {flow.proto} {detail}"
                  f"{' established' if flow.established else ''}  ours={trace.verdict} "
                  f"({last.kind} {last.matched or last.prefix or ''})  batfish={theirs}")
    print(dict(totals))
    return totals


def main() -> int:
    logging.getLogger("pybatfish").setLevel(logging.ERROR)
    bf = Session(host="127.0.0.1")
    print("pybatfish", importlib.metadata.version("pybatfish"))
    totals: Counter = Counter()
    for name in sys.argv[1:] or SAMPLES:
        totals += check_sample(bf, name, SAMPLES[name])
    print("\ntotal", dict(totals))
    return 1 if totals["MISMATCH"] or totals["EXIT MISMATCH"] else 0


if __name__ == "__main__":
    sys.exit(main())
