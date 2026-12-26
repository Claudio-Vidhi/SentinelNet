# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for Tenant Network Dossier (service + parsers + Blueprint API route)."""

import io
import os
import re
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

import app_server
from ai import config_analyzer
from core import core_engine, data_config
from routers.deps import CSRF_HEADER
from security import security_manager, user_manager
from services import blueprint_store, dossier_docx, inventory_manager, network_dossier, probe_manager
from tests.conftest import seed_inventory

PW = "PasswordSicura1!"

CISCO_CORE_BACKUP = """hostname sw-core-01
!
spanning-tree mode rapid-pvst
spanning-tree portfast default
spanning-tree portfast bpduguard default
spanning-tree vlan 10,20 priority 4096
spanning-tree vlan 30 root primary
!
vlan 10
 name CORP_DATA
vlan 20
 name VOICE
!
interface GigabitEthernet1/0/1
 description uplink-to-acc
 switchport trunk encapsulation dot1q
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,20
 switchport mode trunk
 channel-group 1 mode active
!
interface Port-channel1
 switchport trunk allowed vlan 10,20
 switchport mode trunk
!
interface Vlan10
 ip address 10.10.10.1 255.255.255.0
 ip helper-address 10.10.10.5
 ip access-group ACL_VLAN10_IN in
 standby 10 ip 10.10.10.254
 standby 10 priority 120
 standby 10 preempt
!
interface Vlan20
 ip address 10.10.20.1 255.255.255.0
 vrrp 20 ip 10.10.20.254
!
interface Tunnel0
 tunnel destination 203.0.113.2
!
ntp server 10.10.10.2
logging host 10.10.10.3
ip name-server 10.10.10.4
ip route 0.0.0.0 0.0.0.0 10.10.10.254
!
--- SHOW ETHERCHANNEL SUMMARY ---
Group  Port-channel  Protocol    Ports
------+-------------+-----------+-----------------------------------------------
1      Po1(SU)         LACP      Gi1/0/1(P) Gi1/0/2(I)
--- SHOW SPANNING-TREE SUMMARY ---
Switch is in rapid-pvst mode
Root bridge for: VLAN0010, VLAN0020
Extended system ID           is enabled
PortFast Default             is enabled
PortFast BPDU Guard Default  is enabled
Name                   Blocking Listening Learning Forwarding STP Active
---------------------- -------- --------- -------- ---------- ----------
Total                         0         0        0          6          6
"""

CISCO_ACC_BACKUP = """hostname sw-acc-01
!
vlan 10
 name CORP_LAN
vlan 30
 name IOT_LOCAL
!
interface GigabitEthernet0/1
 switchport access vlan 30
 switchport mode access
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface GigabitEthernet0/2
 switchport mode access
!
interface GigabitEthernet0/24
 switchport trunk allowed vlan 10
 switchport mode trunk
 channel-group 2 mode on
!
"""

FORTIOS_BACKUP = """#config-version=FG-test
config system interface
    edit "wan1"
        set ip 198.51.100.2 255.255.255.252
        set status up
    next
    edit "vlan10"
        set ip 10.10.10.254 255.255.255.0
        set vlanid 10
        set interface "lan"
        set status up
    next
end
config system zone
    edit "WAN"
        set interface "wan1"
    next
    edit "LAN"
        set interface "vlan10"
    next
end
config firewall address
    edit "srv_web_in"
        set subnet 10.10.10.50 255.255.255.255
    next
    edit "srv_orphan_in"
        set subnet 10.10.10.60 255.255.255.255
    next
end
config firewall service custom
    edit "MODBUS"
        set tcp-portrange 502
    next
end
config firewall vip
    edit "vip_web"
        set extip 198.51.100.10
        set mappedip 10.10.10.50
        set extintf "wan1"
        set extport 443
        set mappedport 443
    next
    edit "vip_orphan"
        set extip 198.51.100.11
        set mappedip 10.10.10.60
        set extintf "wan1"
    next
end
config firewall policy
    edit 1
        set name "Allow-Web-VIP"
        set srcintf "wan1"
        set dstintf "vlan10"
        set srcaddr "all"
        set dstaddr "vip_web"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set comments "secret=SuperSecret123"
    next
    edit 2
        set name "Allow-OT-Wide"
        set srcintf "vlan10"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "MODBUS"
    next
end
config router static
    edit 1
        set gateway 198.51.100.1
        set device "wan1"
    next
end
config router ospf
    set router-id 192.0.2.1
end
config system ntp
    config ntpserver
        edit 1
            set server "10.10.10.2"
        next
    end
end
config log syslogd setting
    set status enable
    set server "10.10.10.3"
end
config vpn ipsec phase1-interface
    edit "to-branch"
        set remote-gw 203.0.113.9
    next
end
config vpn ssl settings
    set tunnel-ip-pools "srv_web_in"
end
"""

PANOS_BACKUP = """set mgt-config users admin
set zone trust network layer3 ethernet1/2
set zone untrust network layer3 ethernet1/1
set address web-dmz ip-netmask 10.20.0.10/32
set rulebase security rules allow-all from trust
set rulebase security rules allow-all to untrust
set rulebase security rules allow-all source any
set rulebase security rules allow-all destination any
set rulebase security rules allow-all service any
set rulebase security rules allow-all application any
set rulebase security rules allow-all action allow
set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 10.10.10.2
set deviceconfig system dns-setting servers primary 10.10.10.4
"""


class TestParsers(unittest.TestCase):
    def test_channel_group_mode_extracted(self):
        res = config_analyzer.analyze_config(CISCO_CORE_BACKUP)
        gi = next(i for i in res["interfaces"] if i["name"] == "GigabitEthernet1/0/1")
        self.assertEqual(gi["channel_group"], "1")
        self.assertEqual(gi["channel_group_mode"], "active")

    def test_parse_etherchannel_summary(self):
        bundles = network_dossier.parse_etherchannel_summary(CISCO_CORE_BACKUP)
        self.assertEqual(len(bundles), 1)
        b = bundles[0]
        self.assertEqual(b["group"], "1")
        self.assertEqual(b["protocol"], "LACP")
        self.assertEqual(b["status"], "up")
        self.assertEqual(b["members"][0]["status"], "bundled")
        self.assertEqual(b["members"][1]["status"], "standalone")

    def test_parse_stp_config_and_summary(self):
        cfg = network_dossier.parse_stp_config(CISCO_CORE_BACKUP)
        self.assertEqual(cfg["mode"], "rapid-pvst")
        self.assertEqual(cfg["vlan_priorities"]["10"], 4096)
        self.assertIn("30", cfg["root_primary_vlans"])
        self.assertTrue(cfg["portfast_default"])
        self.assertTrue(cfg["bpduguard_default"])

        snap = network_dossier.parse_stp_summary(CISCO_CORE_BACKUP)
        self.assertEqual(snap["mode"], "rapid-pvst")
        self.assertEqual(snap["root_bridge_for"], ["VLAN0010", "VLAN0020"])
        self.assertEqual(snap["totals"]["forwarding"], 6)

    def test_parse_infra_services(self):
        ios_infra = network_dossier.parse_infra_services(CISCO_CORE_BACKUP, "ios")
        self.assertEqual(ios_infra["ntp"], ["10.10.10.2"])
        self.assertEqual(ios_infra["syslog"], ["10.10.10.3"])
        self.assertEqual(ios_infra["dns"], ["10.10.10.4"])
        self.assertEqual(ios_infra["dhcp_helpers"], [{"iface": "Vlan10", "servers": ["10.10.10.5"]}])

        fgt_infra = network_dossier.parse_infra_services(FORTIOS_BACKUP, "fortios")
        self.assertEqual(fgt_infra["ntp"], ["10.10.10.2"])
        self.assertEqual(fgt_infra["syslog"], ["10.10.10.3"])

        pan_infra = network_dossier.parse_infra_services(PANOS_BACKUP, "panos")
        self.assertEqual(pan_infra["ntp"], ["10.10.10.2"])
        self.assertEqual(pan_infra["dns"], ["10.10.10.4"])

    def test_parse_fhrp_config(self):
        fhrp = network_dossier.parse_fhrp_config("192.0.2.10", "sw-core-01", CISCO_CORE_BACKUP)
        self.assertEqual(len(fhrp), 2)
        hsrp = next(x for x in fhrp if x["protocol"] == "HSRP")
        self.assertEqual(hsrp["vip"], "10.10.10.254")
        self.assertEqual(hsrp["priority"], 120)
        self.assertTrue(hsrp["preempt"])
        vrrp = next(x for x in fhrp if x["protocol"] == "VRRP")
        self.assertEqual(vrrp["vip"], "10.10.20.254")

    def test_etherchannel_wrapped_members_and_nxos_type_column(self):
        ios = """--- SHOW ETHERCHANNEL SUMMARY ---
1      Po1(SU)         LACP      Gi1/0/1(P)      Gi1/0/2(P)
                                 Gi1/0/3(D)
"""
        members = network_dossier.parse_etherchannel_summary(ios)[0]["members"]
        self.assertEqual([m["status"] for m in members], ["bundled", "bundled", "down"])
        nx = """--- SHOW ETHERCHANNEL SUMMARY ---
1     Po1(SU)     Eth      LACP      Eth1/1(P)    Eth1/2(P)
2     Po2(SU)     Eth      NONE      Eth1/3(P)
"""
        bundles = network_dossier.parse_etherchannel_summary(nx)
        self.assertEqual([b["protocol"] for b in bundles], ["LACP", "static"])

    def test_infra_vrf_nxos_and_fortiguard(self):
        ios = network_dossier.parse_infra_services(
            "ip name-server vrf MGMT 192.0.2.1\nlogging server 192.0.2.9\n", "ios")
        self.assertEqual(ios["dns"], ["192.0.2.1"])
        self.assertEqual(ios["syslog"], ["192.0.2.9"])
        fgt = network_dossier.parse_infra_services(
            "config system ntp\n    set ntpsync enable\nend\n", "fortios")
        self.assertEqual(fgt["ntp"], ["FortiGuard"])

    def test_fhrp_secondary_group_zero_and_nxos(self):
        got = network_dossier.parse_fhrp_config("192.0.2.10", "sw", """interface Vlan10
 standby 1 ip 192.0.2.1
 standby 1 ip 192.0.2.2 secondary
 standby ip 192.0.2.5
interface Vlan20
  hsrp 20
    preempt
    priority 110
    ip 192.0.2.20
""")
        self.assertEqual({(e["group"], e["vip"], e["priority"]) for e in got},
                         {("1", "192.0.2.1", 100), ("0", "192.0.2.5", 100), ("20", "192.0.2.20", 110)})

    def test_vip_open_to_any_is_public_even_with_a_restricted_rule(self):
        def policy(num, src):
            return (f'edit {num}\nset srcintf "wan1"\nset dstintf "dmz"\nset srcaddr "{src}"\n'
                    'set dstaddr "web"\nset action accept\nset schedule "always"\nset service "ALL"\nnext\n')

        def status(*rules):
            env = network_dossier.parse_fortios_config(
                'config firewall address\nedit "partner"\nset subnet 198.51.100.0 255.255.255.0\nnext\nend\n'
                'config firewall vip\nedit "web"\nset extip 203.0.113.10\nset mappedip "192.0.2.10"\n'
                'set extintf "wan1"\nnext\nend\nconfig firewall policy\n' + "".join(rules) + "end\n")
            return network_dossier._extract_exposed_servers("192.0.2.12", "fw", "root", env)[0]["status"]

        self.assertEqual(status(policy(1, "partner"), policy(2, "all")), "PUBLISHED_ACTIVE")
        self.assertEqual(status(policy(1, "partner")), "PUBLISHED_RESTRICTED")

    def test_any_source_with_every_service_is_not_called_limited(self):
        def posture(text, parse=network_dossier.parse_fortios_config):
            cell = network_dossier._build_zone_matrix_for_env("192.0.2.12", "fw", "x", "root", parse(text))["cells"][0]
            return cell["posture"]

        def fgt(src, service):
            return ('config firewall address\nedit "ot"\nset subnet 192.0.2.0 255.255.255.0\nnext\nend\n'
                    'config firewall policy\nedit 1\nset srcintf "a"\nset dstintf "b"\n'
                    f'set srcaddr "{src}"\nset dstaddr "ot"\nset action accept\nset schedule "always"\n'
                    f'set service "{service}"\nnext\nend\n')

        def pan(app):
            rule = "set rulebase security rules r"
            return (f"{rule} from a\n{rule} to b\n{rule} source any\n{rule} destination 192.0.2.0/24\n"
                    f"{rule} service any\n{rule} application {app}\n{rule} action allow\n")

        self.assertEqual(posture(fgt("all", "ALL")), "OPEN")
        self.assertEqual(posture(fgt("all", "HTTPS")), "SCOPED")
        self.assertEqual(posture(fgt("ot", "ALL")), "SCOPED")
        self.assertEqual(posture(pan("any"), network_dossier.parse_panos_config), "OPEN")
        self.assertEqual(posture(pan("ssl"), network_dossier.parse_panos_config), "SCOPED")

    def test_word_export_knows_every_code_and_key(self):
        words = dossier_docx._dictionary()
        self.assertEqual(words["it"].keys(), words["en"].keys())
        for name in [*dossier_docx._PROBLEM.values(), *dossier_docx._CODE.values()]:
            self.assertIn(f"bpDossier{name}", words["it"])
        with open(dossier_docx.__file__, encoding="utf-8") as fh:
            for key in re.findall(r'\bw\("(\w+)"', fh.read()):
                self.assertIn(f"bpDossier{key}", words["it"])
        for key in words["it"]:
            if key.startswith("bpDossierWhy_"):
                self.assertIn(key[len("bpDossierWhy_"):], dossier_docx._PROBLEM)

    def test_every_finding_has_its_advice(self):
        with open(network_dossier.__file__, encoding="utf-8") as fh:
            source = fh.read()
        with open(os.path.join(os.path.dirname(app_server.__file__), "static", "js", "i18n.js"), encoding="utf-8") as fh:
            words = fh.read()
        codes = set(re.findall(r'_add\([^,]+, "(\w+)"', source))
        codes |= set(re.findall(r'(?:anomalies"\]|anomalies|anoms|anoms_out)\.append\("(\w+)"\)', source))
        codes |= {"missing_ntp", "missing_syslog", "inconsistent_ntp", "inconsistent_syslog", "inconsistent_dns"}
        codes -= {"vlan_no_gateway"}  # shown on the row, not a finding
        self.assertGreater(len(codes), 20)
        for code in codes:
            for key in (f"bpDossierWhy_{code}:", f"bpDossierFix_{code}:"):
                self.assertEqual(words.count(key), 2, key)

    def test_spof_counts_links_of_the_bundle(self):
        def anomalies(members):
            out = []
            network_dossier._ios_redundancy_and_edge(
                "192.0.2.10", "sw", "", {"interfaces": [{"name": "Port-channel1", "mode": "trunk"}]},
                [{"group": "1", "members": members}], [], out, [], [])
            network_dossier._apply_uplink_direction(out, {}, {"192.0.2.10": "sw"}, set())
            return out[0]["anomalies"]

        self.assertEqual(anomalies([{}, {}]), [])
        self.assertEqual(anomalies([{}]), ["single_uplink_spof"])

    def test_uplink_direction_from_neighbors(self):
        names = {"192.0.2.1": "core", "192.0.2.2": "dist", "192.0.2.3": "acc"}

        def row(ip, *ports):
            return {"device_ip": ip, "device_name": names[ip], "anomalies": [],
                    "links": [{"name": p, "count": 1, "ports": [p]} for p in ports]}

        def nb(port, name, caps="Switch IGMP"):
            return {"local_port": port, "neighbor_id": name, "neighbor_ip": None, "capabilities": caps}

        rows = [row("192.0.2.1", "GigabitEthernet0/1"),
                row("192.0.2.2", "GigabitEthernet0/1", "GigabitEthernet0/2", "GigabitEthernet0/3"),
                row("192.0.2.3", "GigabitEthernet0/1", "GigabitEthernet0/2")]
        network_dossier._apply_uplink_direction(rows, {
            "192.0.2.1": [nb("Gi0/1", "dist.example.com")],
            "192.0.2.2": [nb("Gi0/1", "core"), nb("Gi0/2", "acc"), nb("Gi0/3", "ap-01", "Router Trans-Bridge")],
        }, names, {"192.0.2.1"})
        core, dist, acc = rows
        self.assertEqual((core["downlinks"], core["anomalies"]), (["GigabitEthernet0/1"], []))
        # Three trunks, one way up: the two below it do not make it redundant.
        self.assertEqual(dist["uplinks"], ["GigabitEthernet0/1"])
        self.assertEqual(dist["downlinks"], ["GigabitEthernet0/2", "GigabitEthernet0/3"])
        self.assertEqual(dist["anomalies"], ["single_uplink_spof"])
        # Neighbors not known: nothing is claimed.
        self.assertEqual((len(acc["unknown"]), acc["anomalies"]), (2, []))

    def test_panos_vsys_vpn_and_services_same_in_xml_and_set(self):
        xml = """<config><shared><log-settings><syslog><entry name="s"><server><entry name="a">
<server>192.0.2.9</server></entry></server></entry></syslog></log-settings></shared>
<devices><entry name="localhost.localdomain">
<deviceconfig><system><ntp-servers><primary-ntp-server><ntp-server-address>192.0.2.8</ntp-server-address>
</primary-ntp-server></ntp-servers></system></deviceconfig>
<network><ike><gateway><entry name="gw"><peer-address><ip>198.51.100.1</ip></peer-address></entry></gateway></ike>
<tunnel><ipsec><entry name="to-branch"><auto-key><ike-gateway><entry name="gw"/></ike-gateway>
<proxy-id><entry name="p"><remote>10.20.0.0/24</remote></entry></proxy-id></auto-key></entry></ipsec></tunnel></network>
<vsys><entry name="vsys1"><zone><entry name="it"/></zone><rulebase><security><rules><entry name="r1">
<from><member>it</member></from><to><member>it</member></to><action>allow</action></entry></rules></security></rulebase></entry>
<entry name="vsys2"><zone><entry name="ot"/></zone><rulebase><security><rules><entry name="r2">
<from><member>ot</member></from><to><member>ot</member></to><action>deny</action></entry></rules></security></rulebase></entry>
</vsys></entry></devices></config>"""
        cli = """set shared log-settings syslog s server a server 192.0.2.9
set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 192.0.2.8
set network ike gateway gw peer-address ip 198.51.100.1
set network tunnel ipsec to-branch auto-key ike-gateway gw
set network tunnel ipsec to-branch auto-key proxy-id p remote 10.20.0.0/24
set vsys vsys1 rulebase security rules r1 from it
set vsys vsys1 rulebase security rules r1 to it
set vsys vsys1 rulebase security rules r1 action allow
set vsys vsys2 rulebase security rules r2 from ot
set vsys vsys2 rulebase security rules r2 to ot
set vsys vsys2 rulebase security rules r2 action deny
"""
        for text in (xml, cli):
            rules = {v: [p.name for p in network_dossier.parse_panos_config(t).policies]
                     for v, t in network_dossier._panos_vsys_texts(text)}
            self.assertEqual({v: [n for n in r if n in ("r1", "r2")] for v, r in rules.items()},
                             {"vsys1": ["r1"], "vsys2": ["r2"]})
            vpn = network_dossier._extract_panos_vpn("192.0.2.1", "fw", text)[0]
            self.assertEqual((vpn["name"], vpn["remote_gw"], vpn["selectors"]),
                             ("to-branch", "198.51.100.1", ["10.20.0.0/24"]))
            infra = network_dossier.parse_infra_services(text, "panos")
            self.assertEqual((infra["ntp"], infra["syslog"]), (["192.0.2.8"], ["192.0.2.9"]))
            self.assertTrue(network_dossier._panos_readable(text))
        self.assertTrue(network_dossier._panos_readable("config {\n  devices {\n    fw {\n      zone {\n        a;\n      }\n    }\n  }\n}"))
        self.assertFalse(network_dossier._panos_readable("config {\n  devices {\n    fw {"))
        self.assertFalse(network_dossier._panos_readable("<config><devices>"))

    def test_diff_names_the_fields_and_sets_apart_a_changed_source(self):
        def po(status, prov, *members):
            return {"portchannels": [{
                "device_ip": "192.0.2.10", "device_name": "sw", "group": "1", "port_channel": "Po1", "protocol": "LACP",
                "status": status, "provenance": prov, "members": [{"port": m, "status": "bundled"} for m in members]}]}

        def diff(a, b):
            with patch.object(network_dossier, "_load_snapshot_dossier", side_effect=[({}, a), ({}, b)]):
                return network_dossier.diff_dossier("acme", "x")["sections"]["portchannels"]

        got = diff(po("up", "SNAPSHOT", "Gi1", "Gi2"), po("down", "SNAPSHOT", "Gi1"))
        self.assertEqual(got["changed"], [{"label": "sw Po1", "fields": [
            {"field": "status", "before": "up", "after": "down"},
            {"field": "members", "before": "Gi2 bundled", "after": ""}]}])
        got = diff(po("up", "SNAPSHOT", "Gi1"), po("not_checked_live", "NOT_CHECKED_LIVE", "Gi1"))
        self.assertEqual((got["changed"], got["not_comparable"]), ([], ["sw Po1"]))

    def test_diff_skips_routes_read_from_different_sources(self):
        def dossier(prov, net):
            return {"routes": [{"device_ip": "192.0.2.10", "device_name": "sw", "provenance": prov,
                                "routes": [{"network": net, "gateway": ""}]}]}

        def diff(a, b):
            with patch.object(network_dossier, "_load_snapshot_dossier", side_effect=[({}, a), ({}, b)]):
                return network_dossier.diff_dossier("acme", "x")

        mixed = diff(dossier("CONFIGURED_ONLY", "192.0.2.0/25"), dossier("SNAPSHOT", "192.0.2.128/25"))
        self.assertEqual(mixed["sections"]["routes"]["added"], [])
        self.assertEqual(mixed["sections"]["routes"]["not_comparable"], ["sw"])
        same = diff(dossier("SNAPSHOT", "192.0.2.0/25"), dossier("SNAPSHOT", "192.0.2.128/25"))
        self.assertEqual(len(same["sections"]["routes"]["added"]), 1)


class TestBuildDossierAndApi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dossier_")
        self.backup_dir = os.path.join(self.tmp, "backups")
        os.makedirs(self.backup_dir, exist_ok=True)
        network_dossier._DOSSIER_CACHE.clear()
        config_analyzer._analyze_device_at.cache_clear()

        patches = (
            patch.object(inventory_manager, "HOSTS_CSV", os.path.join(self.tmp, "network_hosts.csv")),
            patch.object(probe_manager, "PROBES_JSON", os.path.join(self.tmp, "probes.json")),
            patch.object(user_manager, "USERS_JSON", os.path.join(self.tmp, "users.json")),
            patch.object(core_engine, "BACKUP_FOLDER", self.backup_dir),
            patch.object(data_config, "DATA_DIR", self.tmp),
            patch.dict(os.environ, {"SENTINELNET_DATA_DIR": self.tmp}),
        )
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

        security_manager._failed_attempts.clear()
        devices = [
            {"IP": "192.0.2.10", "Hostname": "sw-core-01", "Group": "acme", "Vendor": "cisco"},
            {"IP": "192.0.2.11", "Hostname": "sw-acc-01", "Group": "acme", "Vendor": "cisco"},
            {"IP": "192.0.2.12", "Hostname": "fw-hq-01", "Group": "acme", "Vendor": "fortinet"},
            {"IP": "192.0.2.13", "Hostname": "fw-pa-01", "Group": "acme", "Vendor": "paloalto"},
            {"IP": "192.0.2.14", "Hostname": "sw-ot-01", "Group": "acme", "Vendor": "moxa"},
            {"IP": "192.0.2.15", "Hostname": "sw-miss-01", "Group": "acme", "Vendor": "cisco"},
            {"IP": "192.0.2.99", "Hostname": "sw-beta-01", "Group": "beta", "Vendor": "cisco"},
        ]
        locs = {
            "hq": {"org": "acme", "name": "HQ", "role": "hq", "subnets": ["10.10.10.0/24"], "probe": "central"},
        }
        seed_inventory(hosts=devices, orgs=["acme", "beta"], locations=locs)
        with inventory_manager._db() as conn, conn:
            blueprint_store.record_revisions(conn, "", "migration")

        acme_dir = os.path.join(self.backup_dir, "acme")
        os.makedirs(acme_dir, exist_ok=True)
        for fname, txt in (
            ("sw-core-01-192.0.2.10.txt", CISCO_CORE_BACKUP),
            ("sw-acc-01-192.0.2.11.txt", CISCO_ACC_BACKUP),
            ("fw-hq-01-192.0.2.12.txt", FORTIOS_BACKUP),
            ("fw-pa-01-192.0.2.13.txt", PANOS_BACKUP),
            ("sw-ot-01-192.0.2.14.txt", "moxa config"),
        ):
            with open(os.path.join(acme_dir, fname), "w", encoding="utf-8") as fh:
                fh.write(txt)

        user_manager.create_user("adm", PW, role="admin")
        user_manager.create_user("admbeta", PW, role="admin", groups=["beta"])
        user_manager.create_user("view", PW, role="viewer")

    def test_build_dossier_all_sections_and_provenance(self):
        d = network_dossier.build_dossier("acme")
        cov = d["coverage"]
        self.assertEqual(cov["total_devices"], 6)
        self.assertEqual(cov["no_backup"], 1)
        self.assertEqual(cov["unsupported_vendor"], 1)
        self.assertEqual(cov["partial"], 1)
        self.assertEqual(cov["parsed"], 3)

        # VLAN 10 has name mismatch (CORP_DATA vs CORP_LAN) and is in Blueprint (10.10.10.0/24)
        v10 = next(v for v in d["vlans"] if v["vlan_id"] == "10")
        self.assertTrue(v10["name_mismatch"])
        self.assertTrue(v10["in_blueprint"])
        self.assertIn("vlan_name_mismatch", v10["anomalies"])

        # VLAN 20 has gateway 10.10.20.1/24 not in Blueprint
        v20 = next(v for v in d["vlans"] if v["vlan_id"] == "20")
        self.assertFalse(v20["in_blueprint"])
        self.assertIn("vlan_not_in_blueprint", v20["anomalies"])

        # Trunk on sw-acc-01 allows only VLAN 10 while access port uses VLAN 30
        acc_trunk = next(t for t in d["trunks"] if t["device_name"] == "sw-acc-01")
        self.assertIn("access_vlan_missing_on_trunks", acc_trunk["anomalies"])

        # Port-channels: sw-core-01 has SNAPSHOT + member_not_bundled; sw-acc-01 has NOT_CHECKED_LIVE
        po_core = next(p for p in d["portchannels"] if p["device_name"] == "sw-core-01")
        self.assertEqual(po_core["provenance"], network_dossier.SNAPSHOT)
        self.assertIn("member_not_bundled", po_core["anomalies"])
        po_acc = next(p for p in d["portchannels"] if p["device_name"] == "sw-acc-01")
        self.assertEqual(po_acc["provenance"], network_dossier.NOT_CHECKED_LIVE)

        # STP: sw-core-01 has SNAPSHOT; sw-acc-01 has guard ports -> NOT_CHECKED_LIVE
        stp_core = next(s for s in d["stp"] if s["device_name"] == "sw-core-01")
        self.assertEqual(stp_core["provenance"], network_dossier.SNAPSHOT)
        stp_acc = next(s for s in d["stp"] if s["device_name"] == "sw-acc-01")
        self.assertEqual(stp_acc["provenance"], network_dossier.NOT_CHECKED_LIVE)

        # Routes: FortiGate flags OSPF dynamic_routing_present
        fgt_rt = next(r for r in d["routes"] if r["device_name"] == "fw-hq-01")
        self.assertTrue(fgt_rt["dynamic_routing_present"])
        self.assertIn("ospf", fgt_rt["protocols"])

        # Zone matrix: separate matrices for fw-hq-01 (fortios) and fw-pa-01 (panos)
        self.assertEqual(len(d["zones_matrix"]), 2)
        fgt_zm = next(z for z in d["zones_matrix"] if z["device_name"] == "fw-hq-01")
        ot_cell = next(c for c in fgt_zm["cells"] if c["src"] == "LAN" and c["dst"] == "WAN")
        self.assertIn("OT:Modbus", ot_cell["risk_tags"])
        pan_zm = next(z for z in d["zones_matrix"] if z["device_name"] == "fw-pa-01")
        any_cell = next(c for c in pan_zm["cells"] if c["src"] == "trust" and c["dst"] == "untrust")
        self.assertEqual(any_cell["posture"], "ANY_ANY")

        # Exposed servers: vip_web is PUBLISHED_ACTIVE, vip_orphan is ORPHAN_VIP
        exp_web = next(e for e in d["exposed_servers"] if e["vip_name"] == "vip_web")
        self.assertEqual(exp_web["status"], "PUBLISHED_ACTIVE")
        exp_orp = next(e for e in d["exposed_servers"] if e["vip_name"] == "vip_orphan")
        self.assertEqual(exp_orp["status"], "ORPHAN_VIP")

        # Secret scrubbing in zone matrix raw_excerpt
        wan_lan = next(c for c in fgt_zm["cells"] if c["src"] == "WAN" and c["dst"] == "LAN")
        self.assertNotIn("SuperSecret123", wan_lan["rules"][0]["raw_excerpt"])

        # VPN & WAN: FortiOS IPsec + SSL-VPN + IOS Tunnel0
        vpn_names = {(v["device_name"], v["kind"], v["name"]) for v in d["vpn"]}
        self.assertIn(("fw-hq-01", "ipsec", "to-branch"), vpn_names)
        self.assertIn(("fw-hq-01", "ssl_vpn", "ssl.root"), vpn_names)
        self.assertIn(("sw-core-01", "ios_tunnel", "Tunnel0"), vpn_names)

        # Infra services consistency: sw-core-01 misses DHCP relay on Vlan20; sw-acc-01 misses NTP & Syslog
        inf_core = next(s for s in d["infra_services"] if s["device_name"] == "sw-core-01")
        self.assertIn("svi_missing_dhcp_helper", inf_core["anomalies"])
        inf_acc = next(s for s in d["infra_services"] if s["device_name"] == "sw-acc-01")
        self.assertIn("missing_ntp", inf_acc["anomalies"])
        self.assertIn("missing_syslog", inf_acc["anomalies"])

        # Findings rollup sorted by severity
        codes = [f["code"] for f in d["findings"]]
        self.assertIn("zone_any_any", codes)
        self.assertIn("svi_missing_dhcp_helper", codes)
        self.assertIn("missing_ntp", codes)
        self.assertIn("single_uplink_spof", codes)
        self.assertIn("access_ports_on_vlan1", codes)
        self.assertIn("access_ports_no_bpduguard", codes)
        self.assertEqual(d["findings"][0]["severity"], "error")

        # Redundancy & SPOF (#5)
        self.assertEqual(len(d["redundancy"]["fhrp"]), 2)
        spof_acc = next(s for s in d["redundancy"]["spof_switches"] if s["device_name"] == "sw-acc-01")
        self.assertIn("single_uplink_spof", spof_acc["anomalies"])

        # Edge security & SVI ACLs (#7)
        self.assertEqual(len(d["edge_security"]["acls"]), 1)
        self.assertEqual(d["edge_security"]["acls"][0]["acl_in"], "ACL_VLAN10_IN")
        edge_acc = next(s for s in d["edge_security"]["switches"] if s["device_name"] == "sw-acc-01")
        self.assertEqual(edge_acc["default_vlan1_ports"], ["GigabitEthernet0/2"])
        self.assertEqual(edge_acc["missing_bpduguard_ports"], ["GigabitEthernet0/2"])

        # Word export, both languages: every device and problem of the page is in it
        from docx import Document
        for lang, title in (("it", "Problemi trovati"), ("en", "Problems found")):
            doc = Document(io.BytesIO(dossier_docx.render(d, lang)))
            text = "\n".join([p.text for p in doc.paragraphs]
                             + [c.text for t in doc.tables for r in t.rows for c in r.cells])
            self.assertIn(title, text)
            for want in ("fw-hq-01", "fw-pa-01", "sw-miss-01", "vip_web", "10.10.10.254"):
                self.assertIn(want, text)
            self.assertNotIn("bpDossier", text)
            self.assertNotIn("SuperSecret123", text)

        # Snapshots & Diff (#8)
        s1 = network_dossier.save_snapshot("acme", label="pre-change", by="adm")
        self.assertEqual(len(network_dossier.list_snapshots("acme")), 1)
        # Mutate sw-acc-01 backup to add VLAN 40 and verify diff vs current
        acc_path = os.path.join(self.backup_dir, "acme", "sw-acc-01-192.0.2.11.txt")
        with open(acc_path, "a", encoding="utf-8") as fh:
            fh.write("\nvlan 40\n name NEW_VLAN\n!\n")
        os.utime(acc_path, (os.path.getatime(acc_path), os.path.getmtime(acc_path) + 5))
        network_dossier._DOSSIER_CACHE.clear()
        config_analyzer._analyze_device_at.cache_clear()
        diff = network_dossier.diff_dossier("acme", s1["id"], "current")
        self.assertIn("VLAN 40", diff["sections"]["vlans"]["added"])

    def test_api_route_auth_and_tenant_scope(self):
        c_adm = TestClient(app_server.app, raise_server_exceptions=False)
        self.assertEqual(c_adm.get("/api/blueprint/acme/dossier").status_code, 401)
        c_adm.post("/api/auth/login", json={"username": "adm", "password": PW})
        c_adm.headers.update({CSRF_HEADER: "1"})

        r = c_adm.get("/api/blueprint/acme/dossier")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["org"], "acme")
        self.assertEqual(c_adm.get("/api/blueprint/nobody/dossier").status_code, 404)
        exported = c_adm.get("/api/blueprint/acme/dossier/export?lang=en")
        self.assertEqual(exported.status_code, 200)
        self.assertTrue(exported.content.startswith(b"PK"))

        # Snapshot + Diff API
        rs = c_adm.post("/api/blueprint/acme/dossier/snapshots", json={"label": "baseline"})
        self.assertEqual(rs.status_code, 200, rs.text)
        snap_id = rs.json()["id"]
        rl = c_adm.get("/api/blueprint/acme/dossier/snapshots")
        self.assertEqual(rl.status_code, 200)
        self.assertTrue(any(s["id"] == snap_id for s in rl.json()["snapshots"]))
        rd = c_adm.get(f"/api/blueprint/acme/dossier/diff?base={snap_id}&compare_to=current")
        self.assertEqual(rd.status_code, 200, rd.text)
        self.assertEqual(c_adm.get("/api/blueprint/acme/dossier/diff?base=missing_id").status_code, 404)

        c_view = TestClient(app_server.app, raise_server_exceptions=False)
        c_view.post("/api/auth/login", json={"username": "view", "password": PW})
        c_view.headers.update({CSRF_HEADER: "1"})
        self.assertEqual(c_view.post("/api/blueprint/acme/dossier/snapshots", json={"label": "x"}).status_code, 403)

        c_beta = TestClient(app_server.app, raise_server_exceptions=False)
        c_beta.post("/api/auth/login", json={"username": "admbeta", "password": PW})
        c_beta.headers.update({CSRF_HEADER: "1"})
        self.assertEqual(c_beta.get("/api/blueprint/acme/dossier").status_code, 403)
        self.assertEqual(c_beta.get("/api/blueprint/acme/dossier/export").status_code, 403)
