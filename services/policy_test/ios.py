# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Cisco IOS / IOS-XE ACE parser, route table builder and policy environment.

Parses ACLs, object-groups, interface bindings, connected and static routes,
and dynamic routing presence from Cisco IOS running configs. Pure with zero I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from services.policy_test.model import (
    Cube, FieldSet, PortSet, Route, RouteTable, Rule, RuleSet, ServiceTerm,
    int_to_ip, ip_to_int, mask_to_prefix_len, proto_from_name, service_fields,
)

# Standard IOS port name to number mapping
_PORT_NAMES: Dict[str, int] = {
    "echo": 7,
    "discard": 9,
    "daytime": 13,
    "chargen": 19,
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "time": 37,
    "tacacs": 49,
    "domain": 53,
    "dns": 53,
    "bootps": 67,
    "dhcps": 67,
    "bootpc": 68,
    "dhcpc": 68,
    "tftp": 69,
    "gopher": 70,
    "finger": 79,
    "www": 80,
    "http": 80,
    "kerberos": 88,
    "pop2": 109,
    "pop3": 110,
    "sunrpc": 111,
    "ident": 113,
    "nntp": 119,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ssn": 139,
    "imap": 143,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "ldap": 389,
    "https": 443,
    "ssl": 443,
    "ldaps": 636,
    "syslog": 514,
    "rip": 520,
    "l2tp": 1701,
    "pptp": 1723,
    "radius": 1812,
    "radius-acct": 1813,
    "ms-sql-s": 1433,
    "oracle": 1521,
    "mysql": 3306,
    "rdp": 3389,
    "sip": 5060,
    "nameserver": 42,
    "whois": 43,
    "hostname": 101,
    "msrpc": 135,
    "netbios-ss": 139,
    "xdmcp": 177,
    "irc": 194,
    "dnsix": 195,
    "mobile-ip": 434,
    "pim-auto-rp": 496,
    "isakmp": 500,
    "exec": 512,
    "biff": 512,
    "login": 513,
    "who": 513,
    "cmd": 514,
    "lpd": 515,
    "talk": 517,
    "uucp": 540,
    "klogin": 543,
    "kshell": 544,
    "drip": 3949,
    "non500-isakmp": 4500,
}


# ICMP message names that pin a message TYPE and nothing finer.
_ICMP_TYPE_NAMES: Dict[str, int] = {
    "echo-reply": 0,
    "unreachable": 3,
    "source-quench": 4,
    "redirect": 5,
    "alternate-address": 6,
    "echo": 8,
    "router-advertisement": 9,
    "router-solicitation": 10,
    "time-exceeded": 11,
    "parameter-problem": 12,
    "timestamp-request": 13,
    "timestamp-reply": 14,
    "information-request": 15,
    "information-reply": 16,
    "mask-request": 17,
    "mask-reply": 18,
    "traceroute": 30,
    "conversion-error": 31,
    "mobile-redirect": 32,
}

# ICMP message names that pin a type AND a code. The type is modelled; the
# code is not, so these are also recorded as narrowing — otherwise
# 'host-unreachable' and 'port-unreachable' both collapse to type 3 and one
# looks shadowed by the other, which is the same defect as echo/echo-reply.
_ICMP_CODE_NAMES: Dict[str, int] = {
    "net-unreachable": 3,
    "host-unreachable": 3,
    "protocol-unreachable": 3,
    "port-unreachable": 3,
    "packet-too-big": 3,
    "source-route-failed": 3,
    "network-unknown": 3,
    "host-unknown": 3,
    "host-isolated": 3,
    "dod-net-prohibited": 3,
    "dod-host-prohibited": 3,
    "net-tos-unreachable": 3,
    "host-tos-unreachable": 3,
    "administratively-prohibited": 3,
    "host-precedence-unreachable": 3,
    "precedence-unreachable": 3,
    "net-redirect": 5,
    "host-redirect": 5,
    "net-tos-redirect": 5,
    "host-tos-redirect": 5,
    "ttl-exceeded": 11,
    "reassembly-timeout": 11,
    "general-parameter-problem": 12,
    "option-missing": 12,
    "no-room-for-option": 12,
}

# TCP header bits usable as a trailing match condition.
_TCP_FLAG_NAMES = {"ack", "fin", "psh", "rst", "syn", "urg",
                   "match-all", "match-any"}

# Trailing keywords that take a value and narrow the rule.
_QUALIFIERS_WITH_VALUE = {"precedence", "tos", "dscp", "time-range", "option"}

# Trailing keywords with no matching effect at all: safe to drop.
_QUALIFIERS_IGNORED = {"log", "log-input"}


def _consume_trailing_qualifiers(
    toks: List[str], idx: int, proto_tok: str,
) -> Tuple[bool, Optional[Set[int]], List[str]]:
    """Classify everything after the address and port specs.

    Returns (established, icmp_types, narrowing).

    The old loop scanned this tail for the single word ``established`` and
    threw the rest away. Every discarded keyword narrows the ACE on the
    device, so discarding one silently WIDENS the rule here — and a widened
    rule swallows its neighbours, which is how 'permit icmp <net> any echo'
    came to be reported as shadowed by 'permit icmp <net> any echo-reply',
    two rules that can never catch the same packet. A qualifier is now either
    modelled, known to be inert, or recorded so the rule stops claiming
    certainty it does not have.
    """
    established = False
    icmp_types: Optional[Set[int]] = None
    narrowing: List[str] = []
    is_icmp = proto_tok in ("icmp", "1")

    while idx < len(toks):
        tok = toks[idx]
        low = tok.lower()
        idx += 1

        if low == "established":
            established = True
        elif low in _QUALIFIERS_IGNORED:
            pass
        elif low in _QUALIFIERS_WITH_VALUE:
            narrowing.append(low)
            idx += 1  # the value belongs to the keyword
        elif low == "fragments":
            narrowing.append(low)
        elif low in _TCP_FLAG_NAMES:
            narrowing.append(low)
        elif is_icmp and low in _ICMP_TYPE_NAMES:
            icmp_types = {_ICMP_TYPE_NAMES[low]}
        elif is_icmp and low in _ICMP_CODE_NAMES:
            icmp_types = {_ICMP_CODE_NAMES[low]}
            narrowing.append(low)
        elif is_icmp and low.isdigit():
            icmp_types = {int(low)}
            # A second bare number is the ICMP code, which is not modelled.
            if idx < len(toks) and toks[idx].isdigit():
                narrowing.append("icmp code " + toks[idx])
                idx += 1
        else:
            narrowing.append(low)

    return established, icmp_types, narrowing


def _parse_port_val(tok: str) -> Optional[int]:
    """Parse port token to int (handles '80', 'www', 'https', etc.)."""
    s = tok.strip().lower()
    if s.isdigit():
        val = int(s)
        return val if 0 <= val <= 65535 else None
    return _PORT_NAMES.get(s)


def _is_ip(tok: str) -> bool:
    """Check if token is a dotted-quad IPv4 address."""
    parts = tok.split('.')
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


@dataclass
class IOSObjectGroup:
    """Parsed Cisco IOS object group."""
    name: str
    kind: str  # network | service | port
    cubes: List[Cube] = field(default_factory=list)
    ports: List[Tuple[int, int]] = field(default_factory=list)
    group_refs: List[str] = field(default_factory=list)
    services: List[ServiceTerm] = field(default_factory=list)
    # Members the parser could not read. The group is then wider than what is
    # collected here, so a rule using it must not claim certainty.
    unparsed: List[str] = field(default_factory=list)


def _service_member(toks: List[str]) -> Optional[ServiceTerm]:
    """'tcp source gt 1023 eq 443', 'udp range 1 9', 'icmp echo', 'gre', 'ip'."""
    head = toks[0].lower()
    protos: Optional[frozenset] = None
    if head == "tcp-udp":
        protos = frozenset({6, 17})
    elif head != "ip":
        num = proto_from_name(head)
        if num is None:
            return None
        protos = frozenset({num})
    rest = toks[1:]
    if head == "icmp" and rest:
        icmp = _ICMP_TYPE_NAMES.get(rest[0].lower(), int(rest[0]) if rest[0].isdigit() else None)
        if icmp is None or len(rest) > 1:
            return None
        return ServiceTerm(protos=protos, icmp_types=frozenset({icmp}))
    ports: Dict[str, Optional[PortSet]] = {"src": None, "dst": None}
    idx = 0
    while idx < len(rest):
        side = "src" if rest[idx].lower() == "source" else "dst"
        if side == "src":
            idx += 1
        # Bare 'tcp 443' means 'tcp eq 443'.
        if idx < len(rest) and _parse_port_val(rest[idx]) is not None:
            rest.insert(idx, "eq")
        problems: List[str] = []
        spec, nxt = _consume_port_spec(rest, idx, {}, problems)
        if spec is None or problems:
            return None
        ports[side] = spec
        idx = nxt
    return ServiceTerm(protos=protos, src_ports=ports["src"], dst_ports=ports["dst"])


def parse_object_groups(lines: List[str]) -> Dict[str, IOSObjectGroup]:
    """Parse object-group network/service/port definitions."""
    groups: Dict[str, IOSObjectGroup] = {}
    current: Optional[IOSObjectGroup] = None

    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        if s.startswith('!'):
            current = None
            continue

        indent = len(raw) - len(raw.lstrip())
        low = s.lower()
        if indent == 0 and not low.startswith('object-group '):
            current = None
            continue

        if low.startswith('object-group '):
            toks = s.split()
            if len(toks) >= 3:
                kind = toks[1].lower()
                name = toks[2]
                current = IOSObjectGroup(name=name, kind=kind)
                groups[name] = current
            else:
                current = None
            continue

        if current is None:
            continue

        # Indented items within an object-group
        toks = s.split()
        if not toks:
            continue

        if current.kind == "network":
            # host X | X Y (netmask or wildcard) | group-object X
            if toks[0].lower() == "host" and len(toks) >= 2 and _is_ip(toks[1]):
                current.cubes.append(Cube.from_ip(toks[1]))
            elif toks[0].lower() == "group-object" and len(toks) >= 2:
                current.group_refs.append(toks[1])
            elif len(toks) >= 2 and _is_ip(toks[0]) and _is_ip(toks[1]):
                ip_s, mask_s = toks[0], toks[1]
                m_int = ip_to_int(mask_s)
                if m_int & 0x80000000 and mask_to_prefix_len(m_int) is not None:
                    current.cubes.append(Cube.from_netmask(ip_s, mask_s))
                else:
                    current.cubes.append(Cube.from_wildcard(ip_s, mask_s))
            elif toks[0].lower() == "range" and len(toks) == 3 and _is_ip(toks[1]) and _is_ip(toks[2]):
                lo, hi = sorted(ipaddress.IPv4Address(t) for t in toks[1:])
                current.cubes.extend(
                    Cube.from_cidr(str(n.network_address), n.prefixlen)
                    for n in ipaddress.summarize_address_range(lo, hi))
            elif toks[0].lower() == "any":
                current.cubes.append(Cube.any())
            elif len(toks) == 1 and _is_ip(toks[0]):
                current.cubes.append(Cube.from_ip(toks[0]))
            elif toks[0].lower() != "description":
                current.unparsed.append(s)

        elif current.kind in ("service", "port"):
            if toks[0].lower() == "group-object" and len(toks) >= 2:
                current.group_refs.append(toks[1])
            elif toks[0].lower() != "description":
                if current.kind == "service":
                    term = _service_member(toks)
                    if term is not None:
                        current.services.append(term)
                    else:
                        current.unparsed.append(s)
                for idx, t in enumerate(toks):
                    t_low = t.lower()
                    if t_low == "eq" and idx + 1 < len(toks):
                        pval = _parse_port_val(toks[idx + 1])
                        if pval is not None:
                            current.ports.append((pval, pval))
                    elif t_low == "range" and idx + 2 < len(toks):
                        p1 = _parse_port_val(toks[idx + 1])
                        p2 = _parse_port_val(toks[idx + 2])
                        if p1 is not None and p2 is not None:
                            current.ports.append((min(p1, p2), max(p1, p2)))
                    elif t_low == "gt" and idx + 1 < len(toks):
                        pval = _parse_port_val(toks[idx + 1])
                        if pval is not None and pval < 65535:
                            current.ports.append((pval + 1, 65535))
                    elif t_low == "lt" and idx + 1 < len(toks):
                        pval = _parse_port_val(toks[idx + 1])
                        if pval is not None and pval > 1:
                            current.ports.append((1, pval - 1))

    # Resolve nested group-object references (flat)
    resolved_groups: Dict[str, IOSObjectGroup] = {}
    for name, grp in groups.items():
        all_cubes = list(grp.cubes)
        all_ports = list(grp.ports)
        all_services = list(grp.services)
        unparsed = list(grp.unparsed)
        seen_refs = {name}
        queue = list(grp.group_refs)
        while queue:
            ref = queue.pop(0)
            if ref in seen_refs:
                continue
            if ref not in groups:
                unparsed.append(f"group-object {ref}")
                continue
            seen_refs.add(ref)
            sub = groups[ref]
            all_cubes.extend(sub.cubes)
            all_ports.extend(sub.ports)
            all_services.extend(sub.services)
            unparsed.extend(sub.unparsed)
            queue.extend(sub.group_refs)
        resolved_groups[name] = IOSObjectGroup(
            name=name,
            kind=grp.kind,
            cubes=all_cubes,
            ports=all_ports,
            group_refs=grp.group_refs,
            services=all_services,
            unparsed=unparsed,
        )

    return resolved_groups


def _consume_ip_spec(
    toks: List[str],
    idx: int,
    obj_groups: Dict[str, IOSObjectGroup],
    unresolved: List[str],
) -> Tuple[Optional[List[Cube]], int]:
    """Parse IP spec starting at index. Returns (cubes, next_index). Returns (None, idx) if invalid."""
    if idx >= len(toks):
        return None, idx

    tok = toks[idx].lower()
    if tok == "any" or tok == "any4":
        return [Cube.any()], idx + 1

    if tok == "host":
        if idx + 1 < len(toks) and _is_ip(toks[idx + 1]):
            return [Cube.from_ip(toks[idx + 1])], idx + 2
        return None, idx

    if tok == "object-group":
        if idx + 1 < len(toks):
            gname = toks[idx + 1]
            if gname in obj_groups:
                grp = obj_groups[gname]
                if grp.unparsed:
                    unresolved.append(
                        f"object-group '{gname}' has members not understood: "
                        + ", ".join(grp.unparsed))
                    return [Cube.any()], idx + 2
                if grp.cubes:
                    return list(grp.cubes), idx + 2
            unresolved.append(f"object-group '{gname}' not found or empty")
            return [Cube.any()], idx + 2
        return None, idx

    if _is_ip(toks[idx]):
        ip_s = toks[idx]
        if idx + 1 < len(toks) and _is_ip(toks[idx + 1]):
            wild_s = toks[idx + 1]
            return [Cube.from_wildcard(ip_s, wild_s)], idx + 2
        return [Cube.from_ip(ip_s)], idx + 1

    return None, idx


def _consume_port_spec(
    toks: List[str],
    idx: int,
    obj_groups: Dict[str, IOSObjectGroup],
    unresolved: List[str],
) -> Tuple[Optional[PortSet], int]:
    """Parse port operator if present starting at index. Returns (PortSet, next_index)."""
    if idx >= len(toks):
        return None, idx

    tok = toks[idx].lower()

    def _port(pos: int) -> Optional[int]:
        """Port at ``pos``; an unknown name is recorded, never dropped.

        Dropping it left the rule with no port constraint at all: 'permit udp
        any any eq isakmp' permitted every UDP port.
        """
        val = _parse_port_val(toks[pos])
        if val is None:
            unresolved.append(f"port '{toks[pos]}' not recognised")
        return val

    if tok in ("eq", "neq") and idx + 1 < len(toks):
        # IOS takes several ports after eq and neq: 'eq 80 443 8080'.
        first = _port(idx + 1)
        nxt = idx + 2
        if first is None:
            return None, nxt
        ports = [first]
        while nxt < len(toks) and (more := _parse_port_val(toks[nxt])) is not None:
            ports.append(more)
            nxt += 1
        if tok == "eq":
            return PortSet.from_list([(p, p) for p in ports]), nxt
        gaps, lo = [], 0
        for p in sorted(set(ports)):
            if p > lo:
                gaps.append((lo, p - 1))
            lo = p + 1
        if lo <= 65535:
            gaps.append((lo, 65535))
        return PortSet.from_list(gaps), nxt

    if tok in ("gt", "lt") and idx + 1 < len(toks):
        p = _port(idx + 1)
        return (PortSet.from_op(tok, p) if p is not None else None), idx + 2

    if tok == "range" and idx + 2 < len(toks):
        p1, p2 = _port(idx + 1), _port(idx + 2)
        if p1 is not None and p2 is not None:
            return PortSet.from_op("range", p1, p2), idx + 3
        return None, idx + 3

    if tok == "object-group" and idx + 1 < len(toks):
        gname = toks[idx + 1]
        if gname in obj_groups:
            grp = obj_groups[gname]
            if grp.kind in ("service", "port") or grp.ports:
                return PortSet.from_list(grp.ports), idx + 2
        return None, idx

    return None, idx


def _static_route_distance(tail: List[str]) -> int:
    """Administrative distance from the tail of an 'ip route' line.

    Grammar: ``ip route <net> <mask> <next-hop> [<distance>] [name X]
    [tag Y] [track Z] [permanent]``. The distance is a BARE number; every
    other number in the tail belongs to a keyword.

    Taking the first digit token found made ``ip route ... tag 250`` a route
    with distance 250, which reorders the table and changes which route wins
    a longest-prefix tie. So keyword/value pairs are consumed as pairs, and
    only a number that stands on its own counts.
    """
    keywords_with_value = {"name", "tag", "track", "metric"}
    idx = 0
    while idx < len(tail):
        tok = tail[idx].lower()
        if tok in keywords_with_value:
            idx += 2  # skip the keyword and the value that belongs to it
            continue
        if tail[idx].isdigit():
            return int(tail[idx])
        idx += 1
    return 1


def _opaque_rule(rule_id: Optional[str], action: str, raw_line: str,
                 reason: str) -> Rule:
    """An ACE the parser could not read, carrying WHY it could not.

    The reason is not decoration. An opaque rule with an empty ``unresolved``
    list produced no finding and no note anywhere in the trace, so the engine
    answered with full confidence over an ACL it had failed to parse — the
    common ``permit object-group SVC object-group SRC any`` form was silently
    dropped and the verdict came from whatever ACE happened to follow it.
    """
    return Rule(
        id=rule_id or "opaque",
        action=action,
        fields=FieldSet(opaque=True),
        raw_text=raw_line,
        unresolved=[f"ACE not parsed: {reason}"],
    )


def parse_ace_line(
    raw_line: str,
    seq: str = "",
    kind: str = "extended",
    obj_groups: Optional[Dict[str, IOSObjectGroup]] = None,
) -> Optional[Rule]:
    """Parse a single Cisco IOS ACE line into a Rule object.

    Handles standard, extended, named, and numbered ACL lines.
    Returns None for remarks or empty lines.
    Returns Rule with opaque=True for unparseable lines, always carrying a
    reason in ``unresolved`` — see ``_opaque_rule``.
    """
    s = raw_line.strip()
    if not s or s.startswith('!'):
        return None

    groups = obj_groups or {}
    unresolved: List[str] = []

    # Strip leading access-list <num> or line sequence number
    m_num = re.match(r'^access-list\s+(\d+)\s+(.*)$', s, re.IGNORECASE)
    if m_num:
        num = m_num.group(1)
        rest = m_num.group(2).strip()
        n = int(num)
        kind = "standard" if (1 <= n <= 99 or 1300 <= n <= 1999) else "extended"
        rule_id = seq or num
        s = rest
    else:
        m_seq = re.match(r'^(\d+)\s+(.*)$', s)
        if m_seq:
            rule_id = m_seq.group(1)
            s = m_seq.group(2).strip()
        else:
            rule_id = seq or ""

    if s.lower().startswith('remark ') or s.lower() == 'remark':
        return None

    toks = s.split()
    if not toks:
        return None

    action_tok = toks[0].lower()
    if action_tok not in ("permit", "deny"):
        return Rule(
            id=rule_id or "opaque",
            action="unknown",
            fields=FieldSet(opaque=True),
            raw_text=raw_line,
            unresolved=["Unrecognized ACE action: " + action_tok],
        )

    action = action_tok
    curr_idx = 1

    try:
        if kind == "standard" or (kind.startswith("standard") or kind == "named-std"):
            src_cubes, curr_idx = _consume_ip_spec(toks, curr_idx, groups, unresolved)
            if src_cubes is None:
                return _opaque_rule(rule_id, action, raw_line,
                                    "source address specification not understood")
            return Rule(
                id=rule_id or "std",
                action=action,
                fields=FieldSet(
                    src_ips=src_cubes,
                    dst_ips=[Cube.any()],
                    src_ports=None,
                    dst_ports=None,
                    protos=None,
                ),
                raw_text=raw_line,
                unresolved=unresolved,
            )

        # Extended ACL: permit|deny <proto> <src_spec> [<src_port>] <dst_spec> [<dst_port>] [established] ...
        if curr_idx >= len(toks):
            return _opaque_rule(rule_id, action, raw_line,
                                "ACE ends before a protocol is given")

        proto_tok = toks[curr_idx].lower()
        curr_idx += 1
        svc_terms: List[ServiceTerm] = []
        if proto_tok == "object-group" and curr_idx < len(toks):
            # 'permit object-group SVC <src> <dst>': the group carries both
            # the protocol and the ports.
            gname = toks[curr_idx]
            svc_group = groups.get(gname)
            if svc_group is None or svc_group.unparsed or not svc_group.services:
                return _opaque_rule(
                    rule_id, action, raw_line,
                    f"service object-group '{gname}' not found, empty or not understood")
            svc_terms = svc_group.services
            curr_idx += 1
            proto_tok = "ip"
        proto_num = proto_from_name(proto_tok)
        if proto_num is None and proto_tok not in ("ip", "ipv4", "ip4", "any", "all"):
            return _opaque_rule(rule_id, action, raw_line,
                                f"protocol token '{proto_tok}' not understood")
        protos = {proto_num} if proto_num is not None else None

        # Source IP spec
        src_cubes, curr_idx = _consume_ip_spec(toks, curr_idx, groups, unresolved)
        if src_cubes is None:
            return _opaque_rule(rule_id, action, raw_line,
                                "source address specification not understood")

        known_issues = len(unresolved)
        # Source port spec (optional)
        src_ports, curr_idx = _consume_port_spec(toks, curr_idx, groups, unresolved)

        port_issues = unresolved[known_issues:]

        # Destination IP spec
        dst_cubes, curr_idx = _consume_ip_spec(toks, curr_idx, groups, unresolved)
        if dst_cubes is None:
            return _opaque_rule(rule_id, action, raw_line,
                                "destination address specification not understood")

        # Destination port spec (optional)
        known_issues = len(unresolved)
        dst_ports, curr_idx = _consume_port_spec(toks, curr_idx, groups, unresolved)
        port_issues += unresolved[known_issues:]

        # Trailing qualifiers: established, ICMP message type, log, and the
        # ones this model cannot evaluate.
        established, icmp_types, narrowing = _consume_trailing_qualifiers(
            toks, curr_idx, proto_tok)
        if narrowing:
            unresolved.append(
                "ACE qualifier not evaluated: " + ", ".join(narrowing))

        # An unread port narrows the ACE like any other unread qualifier.
        service: Dict[str, Any] = service_fields(svc_terms) if svc_terms else {
            "src_ports": src_ports, "dst_ports": dst_ports,
            "protos": protos, "icmp_types": icmp_types,
        }
        return Rule(
            id=rule_id or "ext",
            action=action,
            fields=FieldSet(
                src_ips=src_cubes,
                dst_ips=dst_cubes,
                established=established,
                narrowing_quals=tuple(narrowing + port_issues),
                **service,
            ),
            raw_text=raw_line,
            unresolved=unresolved,
        )

    except Exception as exc:
        return Rule(
            id=rule_id or "opaque",
            action=action,
            fields=FieldSet(opaque=True),
            raw_text=raw_line,
            unresolved=[f"Error parsing ACE: {exc}"],
        )


@dataclass
class IOSPolicyEnvironment:
    """Full extracted policy and routing environment from an IOS running-config."""
    acls: Dict[str, RuleSet] = field(default_factory=dict)
    interfaces: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    route_table: RouteTable = field(default_factory=RouteTable)
    object_groups: Dict[str, IOSObjectGroup] = field(default_factory=dict)
    static_nats: List[Dict[str, Any]] = field(default_factory=list)
    unresolved: List[str] = field(default_factory=list)


def parse_ios_config(config_text: str) -> IOSPolicyEnvironment:
    """Parse Cisco IOS running-config into IOSPolicyEnvironment."""
    lines = [ln.rstrip() for ln in (config_text or "").splitlines()]
    env = IOSPolicyEnvironment()

    # 1. Parse object-groups first
    env.object_groups = parse_object_groups(lines)

    # 2. Block extraction
    current_block_type: Optional[str] = None
    current_block_header = ""
    current_block_lines: List[str] = []

    blocks: List[Tuple[str, str, List[str]]] = []

    for line in lines:
        s = line.strip()
        if not s or s.startswith('!'):
            continue

        indent = len(line) - len(line.lstrip())
        if indent == 0:
            if current_block_type is not None:
                blocks.append((current_block_type, current_block_header, current_block_lines))
                current_block_lines = []
                current_block_type = None

            low = s.lower()
            if low.startswith('interface '):
                current_block_type = "interface"
                current_block_header = s
            elif low.startswith('ip access-list standard '):
                current_block_type = "named_std_acl"
                current_block_header = s
            elif low.startswith('ip access-list extended '):
                current_block_type = "named_ext_acl"
                current_block_header = s
            elif low.startswith('ip access-list ') and len(s.split()) >= 3:
                # NX-OS omits 'extended': `ip access-list NAME`
                current_block_type = "named_ext_acl"
                current_block_header = s
            elif low.startswith('vrf context '):
                current_block_type = "vrf_context"
                current_block_header = s
            elif low.startswith('access-list '):
                blocks.append(("numbered_acl", s, []))
            elif low.startswith('ip route '):
                blocks.append(("static_route", s, []))
            elif low.startswith('ip default-gateway '):
                blocks.append(("default_gw", s, []))
            elif low.startswith('ip nat inside source static '):
                blocks.append(("static_nat", s, []))
            elif low.startswith('router '):
                current_block_type = "router"
                current_block_header = s
        else:
            if current_block_type is not None:
                current_block_lines.append(s)

    if current_block_type is not None:
        blocks.append((current_block_type, current_block_header, current_block_lines))

    # 3. Process blocks
    connected_routes: List[Route] = []
    static_routes: List[Route] = []
    dynamic_protocols: List[str] = []

    def _add_static_route(rest_toks: List[str], vrf: str = "") -> None:
        if len(rest_toks) >= 2 and '/' in rest_toks[0]:
            # NX-OS CIDR format: ip route 10.0.0.0/8 192.0.2.1 [tag X] [pref]
            try:
                net_obj = ipaddress.IPv4Network(rest_toks[0], strict=False)
                p_cube = Cube.from_netmask(str(net_obj.network_address), str(net_obj.netmask))
                nexthop = rest_toks[1]
                egress_iface = ""
                next_hop_ip: Optional[str] = None
                if _is_ip(nexthop):
                    next_hop_ip = nexthop
                else:
                    egress_iface = nexthop
                ad = _static_route_distance(rest_toks[2:])
                static_routes.append(Route(
                    prefix=str(net_obj),
                    prefix_cube=p_cube,
                    next_hop=next_hop_ip,
                    interface=egress_iface,
                    source="static",
                    distance=ad,
                    vrf=vrf,
                ))
            except Exception:
                pass
        elif len(rest_toks) >= 3:
            net, mask, nexthop = rest_toks[0], rest_toks[1], rest_toks[2]
            try:
                p_cube = Cube.from_netmask(net, mask)
                pfx_len = mask_to_prefix_len(p_cube.mask) or 0
                pfx_str = f"{int_to_ip(p_cube.value)}/{pfx_len}"
                egress_iface = ""
                next_hop_ip = None
                if _is_ip(nexthop):
                    next_hop_ip = nexthop
                else:
                    egress_iface = nexthop
                ad = _static_route_distance(rest_toks[3:])
                static_routes.append(Route(
                    prefix=pfx_str,
                    prefix_cube=p_cube,
                    next_hop=next_hop_ip,
                    interface=egress_iface,
                    source="static",
                    distance=ad,
                    vrf=vrf,
                ))
            except Exception:
                pass

    for btype, header, body in blocks:
        if btype == "numbered_acl":
            m = re.match(r'access-list\s+(\d+)\s+(.*)$', header, re.IGNORECASE)
            if m:
                num = m.group(1)
                n = int(num)
                kind = "standard" if (1 <= n <= 99 or 1300 <= n <= 1999) else "extended"
                acl = env.acls.setdefault(num, RuleSet(name=num, kind=f"numbered-{kind}"))
                rule = parse_ace_line(header, seq=str(len(acl.rules) + 1), kind=kind, obj_groups=env.object_groups)
                if rule:
                    acl.rules.append(rule)

        elif btype in ("named_std_acl", "named_ext_acl"):
            kind = "named-std" if btype == "named_std_acl" else "named-ext"
            acl_name = header.split()[-1]
            acl = env.acls.setdefault(acl_name, RuleSet(name=acl_name, kind=kind))
            # Older IOS releases do not write the sequence numbers of a named
            # ACL: number them as IOS does, 10 apart. Without it every ACE
            # shared one id, and choosing a rule meant the first of the list.
            last = next((int(r.id) for r in reversed(acl.rules) if r.id.isdigit()), 0)
            for b_line in body:
                rule = parse_ace_line(b_line, seq=str(last + 10), kind=kind, obj_groups=env.object_groups)
                if rule:
                    acl.rules.append(rule)
                    last = int(rule.id)

        elif btype == "vrf_context":
            vrf_name = header.split()[-1]
            for b_line in body:
                if b_line.lower().startswith("ip route "):
                    _add_static_route(b_line.split()[2:], vrf=vrf_name)

        elif btype == "default_gw":
            toks = header.split()
            if len(toks) >= 3 and _is_ip(toks[2]):
                _add_static_route(["0.0.0.0", "0.0.0.0", toks[2]], vrf="")

        elif btype == "interface":
            intf_name = header[10:].strip()
            iface_info: Dict[str, Any] = {
                "name": intf_name,
                "ip": "",
                "mask": "",
                "prefix": "",
                "secondary_ips": [],
                "acl_in": None,
                "acl_out": None,
                "vrf": "",
                "nat_role": "",
                "shutdown": False,
            }
            for b_line in body:
                low = b_line.lower()
                if low == "shutdown":
                    iface_info["shutdown"] = True
                elif low.startswith("ip vrf forwarding ") or low.startswith("vrf forwarding ") or low.startswith("vrf member "):
                    toks = b_line.split()
                    if toks:
                        iface_info["vrf"] = toks[-1]
                elif low == "ip nat inside":
                    iface_info["nat_role"] = "inside"
                elif low == "ip nat outside":
                    iface_info["nat_role"] = "outside"
                elif low.startswith("ip address "):
                    toks = b_line.split()
                    if len(toks) >= 3 and '/' in toks[2] and toks[1].lower() == "address":
                        try:
                            ifc = ipaddress.IPv4Interface(toks[2])
                            ip_val = str(ifc.ip)
                            mask_val = str(ifc.netmask)
                            cidr = str(ifc.network)
                            if "secondary" in low:
                                iface_info["secondary_ips"].append({"ip": ip_val, "mask": mask_val, "prefix": cidr})
                            else:
                                iface_info["ip"] = ip_val
                                iface_info["mask"] = mask_val
                                iface_info["prefix"] = cidr
                        except ValueError:
                            pass
                    elif len(toks) >= 4 and toks[1].lower() == "address":
                        ip_val, mask_val = toks[2], toks[3]
                        pfx_len = mask_to_prefix_len(ip_to_int(mask_val)) if _is_ip(mask_val) else None
                        cidr = f"{ip_val}/{pfx_len}" if pfx_len is not None else ip_val
                        if "secondary" in low:
                            iface_info["secondary_ips"].append({"ip": ip_val, "mask": mask_val, "prefix": cidr})
                        else:
                            iface_info["ip"] = ip_val
                            iface_info["mask"] = mask_val
                            iface_info["prefix"] = cidr
                elif low.startswith("ip access-group "):
                    toks = b_line.split()
                    if len(toks) >= 4:
                        grp_name = toks[2]
                        direction = toks[3].lower()
                        if direction == "in":
                            iface_info["acl_in"] = grp_name
                        elif direction == "out":
                            iface_info["acl_out"] = grp_name

            env.interfaces[intf_name] = iface_info

            # Connected routes if interface is up: primary and secondary addresses
            for addr in [iface_info] + iface_info["secondary_ips"]:
                if iface_info["shutdown"] or not (addr["ip"] and addr["mask"]):
                    continue
                try:
                    p_cube = Cube.from_netmask(addr["ip"], addr["mask"])
                    pfx_len = mask_to_prefix_len(p_cube.mask) or 24
                    pfx_str = f"{int_to_ip(p_cube.value)}/{pfx_len}"
                    connected_routes.append(Route(
                        prefix=pfx_str,
                        prefix_cube=p_cube,
                        next_hop=None,
                        interface=intf_name,
                        source="connected",
                        distance=0,
                        vrf=iface_info["vrf"],
                    ))
                except Exception:
                    pass

        elif btype == "static_route":
            toks = header.split()
            rest = toks[2:]
            vrf = ""
            if rest[:1] == ['vrf'] and len(rest) >= 2:
                vrf = rest[1]
                rest = rest[2:]
            _add_static_route(rest, vrf=vrf)

        elif btype == "static_nat":
            # ip nat inside source static [tcp|udp] <local> [<lport>] <global> [<gport>] [vrf <name>]
            toks = header.split()
            rest = toks[5:]
            nat_vrf = ""
            for i in range(len(rest) - 1):
                if rest[i].lower() == "vrf":
                    nat_vrf = rest[i + 1]
                    break
            if len(rest) >= 5 and rest[0].lower() in ("tcp", "udp"):
                proto_n = rest[0].lower()
                local_ip, local_p, global_ip, global_p = rest[1], rest[2], rest[3], rest[4]
                if (_is_ip(local_ip) and _is_ip(global_ip)
                        and local_p.isdigit() and global_p.isdigit()):
                    env.static_nats.append({
                        "proto": proto_n,
                        "local_ip": local_ip,
                        "local_port": int(local_p),
                        "global_ip": global_ip,
                        "global_port": int(global_p),
                        "vrf": nat_vrf,
                        "raw_text": header,
                    })
            elif len(rest) >= 2 and _is_ip(rest[0]) and _is_ip(rest[1]):
                env.static_nats.append({
                    "proto": "",
                    "local_ip": rest[0],
                    "local_port": None,
                    "global_ip": rest[1],
                    "global_port": None,
                    "vrf": nat_vrf,
                    "raw_text": header,
                })

        elif btype == "router":
            toks = header.split()
            proto_name = toks[1] if len(toks) > 1 else "dynamic"
            dynamic_protocols.append(proto_name)

    # 4. Resolve static route egress interfaces. A next hop may be reached
    # through another static route, so walk until a connected subnet.
    for sr in static_routes:
        if re.fullmatch(r"null\s*0", sr.interface, re.IGNORECASE):
            sr.source = "discard"

    def _egress_for(hop: str, vrf: str) -> str:
        for _ in range(8):  # ponytail: recursion depth cap, also stops loops
            hop_int = ip_to_int(hop)
            conn = next((cr for cr in connected_routes
                         if cr.vrf == vrf and cr.prefix_cube.contains_ip(hop_int)), None)
            if conn:
                return conn.interface
            via = RouteTable([r for r in static_routes
                              if r.vrf == vrf and not r.prefix_cube.is_any()]).lookup(hop)
            if via is None or via.source == "discard":
                return ""
            if via.interface:
                return via.interface
            hop = via.next_hop or ""
        return ""

    egress_of = [sr.interface or _egress_for(sr.next_hop, sr.vrf) if sr.next_hop
                 else sr.interface for sr in static_routes]
    resolved_static: List[Route] = []
    for sr, egress in zip(static_routes, egress_of):
        sr.interface = egress
        # A route out of a shut interface is not installed.
        if not env.interfaces.get(egress, {}).get("shutdown"):
            resolved_static.append(sr)

    # 5. Build route table
    all_routes = connected_routes + resolved_static
    env.route_table = RouteTable(
        routes=all_routes,
        dynamic_routing_present=len(dynamic_protocols) > 0,
        protocols=dynamic_protocols,
    )

    return env
