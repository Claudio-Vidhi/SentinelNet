# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation phase A: exposure findings from a firewall backup."""

import unittest
from unittest.mock import patch

from services import ip_investigation as ipi
from services.policy_test.fortios import parse_fortios_config
from services.policy_test.panos import parse_panos_config

# WAN 198.51.100.0/30, servers 10.0.10.0/24, DMZ 10.0.20.0/24, users 10.0.30.0/24.
FGT = """config system interface
    edit "port1"
        set ip 198.51.100.2 255.255.255.252
    next
    edit "port2"
        set ip 10.0.10.1 255.255.255.0
    next
    edit "port3"
        set ip 10.0.20.1 255.255.255.0
    next
    edit "port4"
        set ip 10.0.30.1 255.255.255.0
    next
end
config firewall address
    edit "srv-web"
        set subnet 10.0.10.10 255.255.255.255
    next
    edit "lan-servers"
        set subnet 10.0.10.0 255.255.255.0
    next
    edit "host-user"
        set subnet 10.0.30.30 255.255.255.255
    next
end
config firewall vip
    edit "vip-web"
        set extip 198.51.100.2
        set mappedip "10.0.10.10"
        set extintf "port1"
        set portforward enable
        set extport 443
        set mappedport 443
    next
end
config firewall policy
    edit 10
        set name "web-in"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "vip-web"
        set action accept
        set service "HTTPS"
        set logtraffic all
    next
    edit 20
        set name "dmz-any"
        set srcintf "port3"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set logtraffic disable
    next
    edit 30
        set name "users-block"
        set srcintf "port4"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set service "ALL"
    next
    edit 31
        set name "user-out-shadowed"
        set srcintf "port4"
        set dstintf "port1"
        set srcaddr "host-user"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set logtraffic disable
    next
    edit 40
        set name "srv-to-dmz-rdp"
        set srcintf "port2"
        set dstintf "port3"
        set srcaddr "lan-servers"
        set dstaddr "all"
        set action accept
        set service "RDP"
        set utm-status enable
        set ips-sensor "default"
        set av-profile "default"
        set logtraffic all
    next
    edit 50
        set name "srv-out"
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "lan-servers"
        set dstaddr "all"
        set action accept
        set service "HTTPS" "DNS"
        set utm-status enable
        set ips-sensor "default"
        set webfilter-profile "default"
        set dnsfilter-profile "default"
        set logtraffic all
    next
end
config router static
    edit 1
        set gateway 198.51.100.1
        set device "port1"
    next
end
"""

PANOS = """set network interface ethernet ethernet1/1 layer3 ip 198.51.100.6/30
set network interface ethernet ethernet1/2 layer3 ip 10.1.10.1/24
set network interface ethernet ethernet1/3 layer3 ip 10.1.20.1/24
set zone untrust network layer3 ethernet1/1
set zone trust network layer3 ethernet1/2
set zone dmz network layer3 ethernet1/3
set network virtual-router default routing-table ip static-route default destination 0.0.0.0/0 nexthop ip-address 198.51.100.5
set network virtual-router default routing-table ip static-route default interface ethernet1/1
set rulebase security rules allow-all from dmz
set rulebase security rules allow-all to untrust
set rulebase security rules allow-all source any
set rulebase security rules allow-all destination any
set rulebase security rules allow-all service any
set rulebase security rules allow-all application any
set rulebase security rules allow-all action allow
"""

FGT_DEV = {"IP": "192.0.2.1", "Hostname": "fw-01", "Vendor": "fortinet", "Group": "tenant-a"}
PA_DEV = {"IP": "192.0.2.2", "Hostname": "fw-02", "Vendor": "paloalto", "Group": "tenant-a"}


def _fgt():
    return ipi.firewall_context(FGT_DEV, FGT, "fortios", parse_fortios_config(FGT), None)


def _fired(result):
    return {(f["id"], tuple(f["policy_ids"])) for f in result["findings"] if f["status"] == "fired"}


def _ids(result):
    return {f["id"] for f in result["findings"] if f["status"] == "fired"}


class TestFortiOSFindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fw = _fgt()

    def test_policy_ips_extra_keys(self):
        env = self.fw["env"]
        self.assertEqual(env.policy_ips["20"]["logtraffic"], "disable")
        self.assertEqual(env.policy_ips["30"]["logtraffic"], "utm")
        self.assertEqual(env.policy_ips["50"]["dnsfilter_profile"], "default")

    def test_any_any_dmz_host(self):
        r = ipi.investigate_ip("10.0.20.20", [self.fw])
        fired = _fired(r)
        for fid in ("outbound_any", "outbound_risky", "dns_any",
                    "no_inspection", "not_logged"):
            self.assertIn((fid, ("20",)), fired, fid)
        # Policy 20 is all/all/ALL but pinned to port3->port1: not broad_rule.
        self.assertNotIn("broad_rule", _ids(r))
        self.assertNotIn("published", _ids(r))
        self.assertNotIn("lateral_admin", _ids(r))
        self.assertEqual(r["firewalls"][0]["placement"], "gateway")
        self.assertEqual(r["firewalls"][0]["interface"], "port3")

    def test_vip_published_server(self):
        r = ipi.investigate_ip("10.0.10.10", [self.fw])
        fired = _fired(r)
        pub = next(f for f in r["findings"] if f["id"] == "published")
        self.assertEqual(pub["severity"], "high")  # policy 10 has no IPS sensor
        self.assertEqual(pub["policy_ids"], ["10"])
        self.assertIn(("lateral_admin", ("40",)), fired)
        self.assertIn(("dns_any", ("50",)), fired)
        self.assertNotIn("outbound_any", _ids(r))
        self.assertNotIn("outbound_risky", _ids(r))
        self.assertNotIn("broad_rule", _ids(r))
        # Policy 10 logs everything but inspects nothing; 40 and 50 have UTM.
        self.assertIn(("no_inspection", ("10",)), fired)
        self.assertNotIn("not_logged", _ids(r))
        fw = r["firewalls"][0]
        self.assertEqual([o["name"] for o in fw["address_objects"]], ["srv-web", "lan-servers"])
        self.assertEqual(fw["vips"][0]["name"], "vip-web")

    def test_shadowed_allow_yields_no_finding(self):
        r = ipi.investigate_ip("10.0.30.30", [self.fw])
        self.assertFalse(any("31" in f["policy_ids"] for f in r["findings"]))
        self.assertEqual(_ids(r), {"no_log_destination", "same_segment_invisible"})
        rules = {m["id"]: m for m in r["firewalls"][0]["matching_rules"]}
        self.assertEqual(rules["31"]["src"], "explicit")
        self.assertEqual(rules["30"]["src"], "via_any")

    def test_log_destination_and_limit(self):
        r = ipi.investigate_ip("10.0.20.20", [self.fw])
        self.assertIn("no_log_destination", _ids(r))
        self.assertIn("same_segment_invisible", _ids(r))
        logged = FGT + "config log syslogd setting\n    set status enable\nend\n"
        fw = ipi.firewall_context(FGT_DEV, logged, "fortios", parse_fortios_config(logged), None)
        self.assertNotIn("no_log_destination", _ids(ipi.investigate_ip("10.0.20.20", [fw])))

    def test_unrelated_ip_and_missing_backup(self):
        nb = ipi.unavailable_firewall(PA_DEV, "no_backup")
        r = ipi.investigate_ip("203.0.113.50", [self.fw, nb])
        self.assertEqual([f["placement"] for f in r["firewalls"]], ["no_backup"])
        self.assertEqual(r["limits"][-1]["id"], "not_placed")

    def test_identity_from_arp(self):
        rows = [{"ip": "10.0.10.100", "mac": "aa:bb:cc:dd:ee:01", "last_seen": "2"},
                {"ip": "10.0.10.10", "mac": "aa:bb:cc:dd:ee:ff", "source_name": "core-01",
                 "last_seen": "1"}]
        r = ipi.investigate_ip("10.0.10.10", [self.fw], rows)
        self.assertEqual(r["identity"]["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertFalse(ipi.investigate_ip("10.0.10.11", [self.fw], rows)["identity"]["resolved"])


PANOS_XML = """<config><devices><entry name="localhost.localdomain">
<deviceconfig><system><hostname>fw-02</hostname>
  <panorama><local-panorama><panorama-server>192.0.2.60</panorama-server></local-panorama></panorama>
</system></deviceconfig>
<network>
  <interface><ethernet>
    <entry name="ethernet1/1"><layer3><ip><entry name="198.51.100.6/30"/></ip></layer3></entry>
    <entry name="ethernet1/2"><layer3><ip><entry name="10.1.10.1/24"/></ip></layer3></entry>
    <entry name="ethernet1/3"><layer3><ip><entry name="10.1.20.1/24"/></ip></layer3></entry>
  </ethernet></interface>
  <virtual-router><entry name="default"><routing-table><ip><static-route>
    <entry name="default"><destination>0.0.0.0/0</destination>
      <nexthop><ip-address>198.51.100.5</ip-address></nexthop><interface>ethernet1/1</interface></entry>
  </static-route></ip></routing-table></entry></virtual-router>
</network>
<vsys><entry name="vsys1">
  <zone>
    <entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
    <entry name="trust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
    <entry name="dmz"><network><layer3><member>ethernet1/3</member></layer3></network></entry>
  </zone>
  <profile-group><entry name="pg-strict"><vulnerability><member>strict</member></vulnerability>
    <virus><member>default</member></virus></entry></profile-group>
  <rulebase>
    <security><rules>
      <entry name="web-in"><from><member>untrust</member></from><to><member>trust</member></to>
        <source><member>any</member></source><destination><member>198.51.100.6</member></destination>
        <service><member>service-https</member></service><application><member>any</member></application>
        <action>allow</action>
        <profile-setting><profiles><vulnerability><member>strict</member></vulnerability></profiles></profile-setting>
        <log-setting>fwd-all</log-setting></entry>
      <entry name="dmz-out"><from><member>dmz</member></from><to><member>untrust</member></to>
        <source><member>any</member></source><destination><member>any</member></destination>
        <service><member>any</member></service><application><member>any</member></application>
        <action>allow</action><log-end>no</log-end></entry>
      <entry name="trust-out"><from><member>trust</member></from><to><member>untrust</member></to>
        <source><member>any</member></source><destination><member>any</member></destination>
        <service><member>service-https</member></service><application><member>any</member></application>
        <action>allow</action><profile-setting><group><member>pg-strict</member></group></profile-setting>
        <log-setting>fwd-all</log-setting></entry>
    </rules></security>
    <nat><rules>
      <entry name="web-nat"><from><member>untrust</member></from><to><member>untrust</member></to>
        <source><member>any</member></source><destination><member>198.51.100.6</member></destination>
        <destination-translation><translated-address>10.1.10.10</translated-address></destination-translation>
      </entry>
    </rules></nat>
  </rulebase>
</entry></vsys>
</entry></devices></config>
"""


def _pa(content):
    return ipi.firewall_context(PA_DEV, content, "panos", parse_panos_config(content), None)


class TestPanOS(unittest.TestCase):
    def test_set_defaults_fire_profile_findings(self):
        r = ipi.investigate_ip("10.1.20.20", [_pa(PANOS)])
        fired = _fired(r)
        self.assertIn(("outbound_any", ("allow-all",)), fired)
        self.assertIn(("no_inspection", ("allow-all",)), fired)
        self.assertIn(("no_log_destination", ()), fired)  # no syslog, no Panorama
        self.assertNotIn("not_logged", _ids(r))  # log-end defaults to yes

    def test_set_profiles_and_forwarding_silence_findings(self):
        cfg = PANOS + "\n".join([
            "set rulebase security rules allow-all profile-setting group pg-strict",
            "set profile-group pg-strict vulnerability strict",
            "set rulebase security rules allow-all log-setting fwd-all",
            "set shared log-settings syslog syslog-prof server s1 server 192.0.2.50",
        ]) + "\n"
        env = parse_panos_config(cfg)
        self.assertEqual(env.policy_ips["allow-all"]["profiles"], {"vulnerability": ["strict"]})
        self.assertTrue(env.remote_log)
        ids = _ids(ipi.investigate_ip("10.1.20.20", [_pa(cfg)]))
        for fid in ipi.PROFILE_FINDINGS:
            self.assertNotIn(fid, ids)

    def test_set_log_end_no_and_rule_without_forwarding(self):
        syslog = "set shared log-settings syslog syslog-prof server s1 server 192.0.2.50\n"
        r = ipi.investigate_ip("10.1.20.20", [_pa(PANOS + syslog)])
        # Destination exists, but the rule has no log forwarding profile.
        self.assertIn(("no_log_destination", ("allow-all",)), _fired(r))
        cfg = PANOS + syslog + "set rulebase security rules allow-all log-end no\n"
        r = ipi.investigate_ip("10.1.20.20", [_pa(cfg)])
        self.assertIn(("not_logged", ("allow-all",)), _fired(r))
        self.assertNotIn("no_log_destination", _ids(r))  # nothing logged, nothing to forward

    def test_set_individual_profiles_and_unknown_group(self):
        cfg = PANOS + "set rulebase security rules allow-all profile-setting profiles spyware strict\n"
        self.assertNotIn("no_inspection", _ids(ipi.investigate_ip("10.1.20.20", [_pa(cfg)])))
        # A group defined on Panorama is not in the backup: unknown, not "no profile".
        cfg = PANOS + "set rulebase security rules allow-all profile-setting group shared-grp\n"
        self.assertNotIn("no_inspection", _ids(ipi.investigate_ip("10.1.20.20", [_pa(cfg)])))

    def test_xml_dmz_host_fires(self):
        fw = _pa(PANOS_XML)
        self.assertTrue(fw["env"].remote_log)  # Panorama server
        r = ipi.investigate_ip("10.1.20.20", [fw])
        fired = _fired(r)
        self.assertIn(("no_inspection", ("dmz-out",)), fired)
        self.assertIn(("not_logged", ("dmz-out",)), fired)
        self.assertNotIn("no_log_destination", _ids(r))

    def test_xml_published_server_inspected_and_forwarded(self):
        fw = _pa(PANOS_XML)
        prof = fw["env"].policy_ips["trust-out"]
        self.assertEqual(prof["profiles"]["virus"], ["default"])  # resolved from the group
        r = ipi.investigate_ip("10.1.10.10", [fw])
        pub = next(f for f in r["findings"] if f["id"] == "published")
        # Inspected, but open to any source: high since phase D (published_unrestricted).
        self.assertEqual((pub["severity"], pub["policy_ids"]), ("high", ["web-in"]))
        self.assertIn("published_unrestricted", _ids(r))
        for fid in ipi.PROFILE_FINDINGS:
            self.assertNotIn(fid, _ids(r))
        cfg = PANOS_XML.replace("<source><member>any</member></source><destination><member>198.51.100.6",
                                "<source><member>203.0.113.0/24</member></source><destination><member>198.51.100.6", 1)
        pub = next(f for f in ipi.investigate_ip("10.1.10.10", [_pa(cfg)])["findings"]
                   if f["id"] == "published")
        self.assertEqual(pub["severity"], "medium")

    def test_xml_published_without_vulnerability_is_high(self):
        cfg = PANOS_XML.replace(
            "<profile-setting><profiles><vulnerability><member>strict</member></vulnerability></profiles></profile-setting>",
            "<profile-setting><profiles><virus><member>default</member></virus></profiles></profile-setting>")
        pub = next(f for f in ipi.investigate_ip("10.1.10.10", [_pa(cfg)])["findings"]
                   if f["id"] == "published")
        self.assertEqual(pub["severity"], "high")

    def test_other_vendors_not_evaluated(self):
        fw = dict(_pa(PANOS), config_type="junos")
        status = {f["id"]: f["status"] for f in ipi.investigate_ip("10.1.20.20", [fw])["findings"]}
        for fid in ipi.PROFILE_FINDINGS:
            self.assertEqual(status[fid], "not_evaluated")


class TestApi(unittest.TestCase):
    INVENTORY = [FGT_DEV, dict(FGT_DEV, IP="192.0.2.9", Group="tenant-b")]

    def _post(self, body, groups=("tenant-a",), auth=True):
        from fastapi.testclient import TestClient
        import app_server
        from routers.deps import get_current_user

        if auth:
            app_server.app.dependency_overrides[get_current_user] = (
                lambda: {"sub": "tester", "role": "operator"})
        try:
            with patch("services.inventory_manager.get_all_devices", return_value=self.INVENTORY), \
                 patch("routers.deps.user_manager.get_user_groups", return_value=list(groups)), \
                 patch("routers.deps.user_manager.effective_tabs", return_value=None), \
                 patch("ai.config_analyzer._find_freshest_backup", return_value=(None, None)), \
                 patch("collectors.mac_history.search_arp", return_value=[]):
                return TestClient(app_server.app).post("/api/ip-investigation", json=body)
        finally:
            app_server.app.dependency_overrides.pop(get_current_user, None)

    def test_validation(self):
        for ips in ([f"10.0.0.{i}" for i in range(11)], ["2001:db8::1"], ["nope"], []):
            with self.subTest(ips=ips):
                self.assertEqual(self._post({"ips": ips}).status_code, 422)

    def test_unauthenticated(self):
        self.assertEqual(self._post({"ips": ["10.0.0.1"]}, auth=False).status_code, 401)

    def test_other_tenant_forbidden(self):
        r = self._post({"ips": ["10.0.0.1"], "tenant": "tenant-b"})
        self.assertEqual(r.status_code, 403)

    def test_own_tenant_lists_firewall_without_backup(self):
        r = self._post({"ips": ["10.0.0.1", "10.0.0.1"], "tenant": "tenant-a"})
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(len(body["results"]), 1)  # deduplicated
        self.assertEqual([(f["device_ip"], f["status"]) for f in body["firewalls"]],
                         [("192.0.2.1", "no_backup")])


if __name__ == "__main__":
    unittest.main()


class BroadRuleTest(unittest.TestCase):
    def test_any_any_needs_any_service_and_an_any_interface(self):
        from services.policy_test.model import FieldSet, PortSet, Rule
        self.assertTrue(ipi._any_any(Rule(id="1", fields=FieldSet())))
        self.assertTrue(ipi._any_any(Rule(id="2", fields=FieldSet(egress_intfs={"port1"}))))
        self.assertFalse(ipi._any_any(Rule(id="3", fields=FieldSet(
            ingress_intfs={"port3"}, egress_intfs={"port1"}))))
        self.assertFalse(ipi._any_any(Rule(id="4", fields=FieldSet(
            dst_ports=PortSet.from_list([(443, 443)])))))


class ExcerptTest(unittest.TestCase):
    def test_fortios_block_is_the_backup_text_and_only_cited_policies(self):
        r = ipi.investigate_ip("10.0.20.20", [_fgt()])
        ex = r["firewalls"][0]["policy_excerpts"]
        self.assertEqual([e["policy_id"] for e in ex], ["20"])
        self.assertTrue(ex[0]["text"].startswith("edit 20\n"))
        self.assertTrue(ex[0]["text"].endswith("next"))
        self.assertIn('set name "dmz-any"', ex[0]["text"])
        self.assertNotIn("edit 30", ex[0]["text"])
        self.assertNotIn("config router", ex[0]["text"])

    def test_fortios_vdom_and_nested_config(self):
        cfg = ("config vdom\nedit root\nconfig firewall policy\n    edit 7\n        set name \"a\"\n"
               "        config sub\n            edit 1\n            next\n        end\n"
               "        set action accept\n    next\nend\nnext\nedit dmz\n"
               "config firewall policy\n    edit 7\n        set name \"b\"\n    next\nend\nnext\nend\n")
        blocks = ipi.fortios_policy_blocks(cfg)
        self.assertEqual([v for v, _t in blocks["7"]], ["root", "dmz"])
        self.assertIn("set action accept", blocks["7"][0][1])  # nested end/next did not close it
        self.assertIn('set name "b"', blocks["7"][1][1])
        self.assertEqual(ipi.fortios_policy_blocks(FGT)["20"][0][0], "")

    def test_truncation_and_secret_scrubbing(self):
        long_block = "edit 9\n" + "".join(f"    set comments \"line {i}\"\n" for i in range(400)) + "next"
        fw = dict(_fgt(), policy_blocks={"9": [("", long_block)], "8": [("", (
            "edit 8\n    set password ENC AbCdEf==\n    set psksecret plain-text\n"
            "    set comments \"key ENC Zz9\"\nnext"))]})
        ex = {e["policy_id"]: e for e in ipi._excerpts(fw, ["8", "9"])["policy_excerpts"]}
        self.assertTrue(ex["9"]["truncated"])
        self.assertLessEqual(len(ex["9"]["text"]), ipi.EXCERPT_CAP + len(ipi.TRUNCATED_MARK))
        self.assertTrue(ex["9"]["text"].endswith(ipi.TRUNCATED_MARK))
        self.assertFalse(ex["8"]["truncated"])
        for secret in ("AbCdEf", "plain-text", "Zz9"):
            self.assertNotIn(secret, ex["8"]["text"])
        self.assertIn("set password <redacted>", ex["8"]["text"])
        self.assertEqual(ipi.scrub("<password>s3cret</password>"), "<password><redacted></password>")

    def test_panos_set_and_xml(self):
        r = ipi.investigate_ip("10.1.20.20", [_pa(PANOS)])
        ex = r["firewalls"][0]["policy_excerpts"]
        self.assertEqual(ex[0]["policy_id"], "allow-all")
        self.assertIn("set rulebase security rules allow-all action allow", ex[0]["text"])
        r = ipi.investigate_ip("10.1.10.10", [_pa(PANOS_XML)])
        ex = r["firewalls"][0]["policy_excerpts"]
        self.assertEqual((ex[0]["policy_id"], ex[0]["vdom"]), ("web-in", "vsys1"))
        self.assertTrue(ex[0]["text"].startswith('<entry name="web-in">'))
        self.assertNotIn("dmz-out", ex[0]["text"])

    def test_matching_rules_carry_the_rule_columns(self):
        rules = {m["id"]: m for m in ipi.investigate_ip("10.0.10.10", [_fgt()])["firewalls"][0]["matching_rules"]}
        self.assertEqual((rules["40"]["srcintf"], rules["40"]["dstintf"]), ("port2", "port3"))
        self.assertEqual(rules["40"]["src_names"], "lan-servers")
        self.assertEqual(rules["40"]["service"], "RDP")
        self.assertEqual(rules["40"]["profiles"], "ips-sensor default; av-profile default")
        self.assertEqual(rules["40"]["logging"], "logtraffic all")
        self.assertEqual(rules["10"]["profiles"], "")
        pa = {m["id"]: m for m in ipi.investigate_ip("10.1.10.10", [_pa(PANOS_XML)])["firewalls"][0]["matching_rules"]}
        self.assertEqual(pa["trust-out"]["profiles"], "group pg-strict; virus default; vulnerability strict")
        self.assertEqual(pa["web-in"]["logging"], "log-start no, log-end yes, log-setting fwd-all")
        # Rules on unrelated interfaces (port3 -> port1) must not pollute 10.0.10.10's table.
        fgt_ids = {m["id"] for m in ipi.investigate_ip("10.0.10.10", [_fgt()])["firewalls"][0]["matching_rules"]}
        self.assertNotIn("20", fgt_ids)

    def test_wan_excluded_ipsec_targeted_and_multi_vpn_groups(self):
        cfg = """# Log hard disk: Not available
config system interface
    edit "port1"
        set ip 198.51.100.2 255.255.255.248
        set role wan
        set alias "WAN1"
    next
    edit "port2"
        set ip 10.10.0.1 255.255.255.0
        set alias "LAN-APP"
    next
    edit "port3"
        set ip 10.20.0.1 255.255.255.0
    next
end
config system sdwan
    config members
        edit 1
            set interface "port1"
        next
    end
end
config firewall address
    edit "app-host"
        set subnet 10.10.0.10 255.255.255.255
    next
    edit "srv-mgr"
        set subnet 10.20.0.50 255.255.255.255
    next
    edit "dr-remote"
        set subnet 10.50.0.0 255.255.255.0
    next
    edit "SSLVPN_TUNNEL_ADDR1"
        set type iprange
        set start-ip 10.212.134.10
        set end-ip 10.212.134.20
    next
end
config vpn ssl settings
    set tunnel-ip-pools "SSLVPN_TUNNEL_ADDR1"
end
config router static
    edit 1
        set sdwan-zone "virtual-wan-link"
    next
    edit 2
        set dstaddr "dr-remote"
        set device "vpn-dr"
    next
end
config firewall policy
    edit 10
        set name "lan-block-inet"
        set srcintf "port2"
        set dstintf "virtual-wan-link"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set logtraffic all
    next
    edit 20
        set name "mgr-to-lan"
        set srcintf "port3"
        set dstintf "port2"
        set srcaddr "srv-mgr"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set logtraffic disable
    next
    edit 21
        set name "port3-to-lan-http"
        set srcintf "port3"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
        set logtraffic all
    next
    edit 30
        set name "dr-out"
        set srcintf "port2"
        set dstintf "vpn-dr"
        set srcaddr "all"
        set dstaddr "dr-remote"
        set action accept
        set service "ALL"
        set logtraffic all
    next
    edit 40
        set name "vpn-grp-a"
        set srcintf "ssl.root"
        set dstintf "port2"
        set srcaddr "SSLVPN_TUNNEL_ADDR1"
        set dstaddr "app-host"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set groups "grp-a"
        set logtraffic all
    next
    edit 41
        set name "vpn-grp-b"
        set srcintf "ssl.root"
        set dstintf "port2"
        set srcaddr "SSLVPN_TUNNEL_ADDR1"
        set dstaddr "app-host"
        set action accept
        set schedule "work-hours"
        set service "HTTPS"
        set groups "grp-b"
        set logtraffic all
    next
end
"""
        fw_ctx = ipi.firewall_context(FGT_DEV, cfg, "fortios", parse_fortios_config(cfg), None)
        res = ipi.investigate_ip("10.10.0.10", [fw_ctx])
        fw = res["firewalls"][0]
        self.assertEqual(fw["log_device"], "memory")
        self.assertEqual(fw["interface_alias"], "LAN-APP")
        net_prefixes = {n["prefix"] for n in fw["internal_nets"]}
        self.assertNotIn("198.51.100.0/29", net_prefixes)
        self.assertIn("10.50.0.0/24", net_prefixes)
        in_pids = {g["policy_id"] for g in fw["directions"]["in_internal"]["allowed"]}
        self.assertEqual(in_pids, {"20", "21", "40", "41"})
        out_int_pids = {g["policy_id"] for g in fw["directions"]["out_internal"]["allowed"]}
        self.assertIn("30", out_int_pids)
        self.assertIn("not_logged", _ids(res))
        self.assertIn("20", next(f for f in res["findings"] if f["id"] == "not_logged")["policy_ids"])
        self.assertNotIn("dynamic_routing", {l["id"] for l in res["limits"]})


class DeviceSelectionApiTest(unittest.TestCase):
    PA_A = dict(PA_DEV)
    SWITCH = {"IP": "192.0.2.20", "Hostname": "switch-01", "Vendor": "cisco", "Group": "tenant-a"}
    OTHER = dict(FGT_DEV, IP="192.0.2.9", Group="tenant-b")
    INVENTORY = [FGT_DEV, PA_A, SWITCH, OTHER]

    def _call(self, method, url, body=None):
        from fastapi.testclient import TestClient
        import app_server
        from routers.deps import get_current_user

        app_server.app.dependency_overrides[get_current_user] = (
            lambda: {"sub": "tester", "role": "operator"})
        try:
            with patch("services.inventory_manager.get_all_devices", return_value=self.INVENTORY), \
                 patch("routers.deps.user_manager.get_user_groups", return_value=["tenant-a"]), \
                 patch("routers.deps.user_manager.effective_tabs", return_value=None), \
                 patch("ai.config_analyzer._find_freshest_backup",
                       side_effect=lambda ip, g=None: ("x.conf", g) if ip == "192.0.2.1" else (None, None)), \
                 patch("routers.ip_investigation._load_device_backup_detail",
                       side_effect=__import__("fastapi").HTTPException(status_code=404)), \
                 patch("services.fortigate_service.token_status", return_value={"192.0.2.1": {}}), \
                 patch("routers.ip_investigation._is_agent_probe", return_value=False), \
                 patch("services.ip_activity.local_events",
                       return_value={"count": 0, "rows": [], "truncated": False}), \
                 patch("services.ip_activity.collect_firewall",
                       return_value={"source": None, "source_errors": {},
                                     "per_ip": {"10.0.0.1": {"rows": [], "truncated": [], "sessions": None}},
                                     "limits": []}), \
                 patch("collectors.mac_history.search_arp", return_value=[]):
                return getattr(TestClient(app_server.app), method)(url, **({"json": body} if body else {}))
        finally:
            app_server.app.dependency_overrides.pop(get_current_user, None)

    def test_firewalls_endpoint_lists_only_the_tenant_firewalls(self):
        r = self._call("get", "/api/ip-investigation/firewalls?tenant=tenant-a")
        self.assertEqual(r.status_code, 200, r.text)
        fws = {f["device_ip"]: f for f in r.json()["firewalls"]}
        self.assertEqual(set(fws), {"192.0.2.1", "192.0.2.2"})  # no switch, no other tenant
        self.assertEqual((fws["192.0.2.1"]["has_backup"], fws["192.0.2.1"]["api"]), (True, "token"))
        self.assertEqual((fws["192.0.2.2"]["has_backup"], fws["192.0.2.2"]["api"]), (False, "n/a"))
        self.assertEqual(self._call("get", "/api/ip-investigation/firewalls?tenant=tenant-b").status_code, 403)
        # "all" for a scoped user is the user's own scope.
        all_ = self._call("get", "/api/ip-investigation/firewalls?tenant=all").json()["firewalls"]
        self.assertEqual({f["device_ip"] for f in all_}, {"192.0.2.1", "192.0.2.2"})

    def test_subset_is_honoured_and_the_rest_reported_excluded(self):
        body = {"ips": ["10.0.0.1"], "tenant": "tenant-a", "devices": ["192.0.2.2"]}
        r = self._call("post", "/api/ip-investigation", body)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual([f["device_ip"] for f in r.json()["firewalls"]], ["192.0.2.2"])
        self.assertEqual(r.json()["excluded"], [{"device_ip": "192.0.2.1", "hostname": "fw-01"}])
        # Activity: the only FortiGate was left out, so none is queried.
        r = self._call("post", "/api/ip-investigation/activity", body)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["firewalls"], [])
        self.assertEqual([e["device_ip"] for e in r.json()["excluded"]], ["192.0.2.1"])
        r = self._call("post", "/api/ip-investigation/activity", dict(body, devices=["192.0.2.1"]))
        self.assertEqual([f["device_ip"] for f in r.json()["firewalls"]], ["192.0.2.1"])
        self.assertEqual(r.json()["excluded"], [])  # the PAN-OS is not a FortiGate

    def test_device_outside_the_tenant_is_refused(self):
        for url in ("/api/ip-investigation", "/api/ip-investigation/activity"):
            for dev in ("192.0.2.9", "192.0.2.20"):  # other tenant's firewall, own switch
                with self.subTest(url=url, dev=dev):
                    r = self._call("post", url, {"ips": ["10.0.0.1"], "tenant": "tenant-a",
                                                 "devices": ["192.0.2.1", dev]})
                    self.assertEqual(r.status_code, 403, r.text)

    def test_empty_or_bad_selection_is_invalid(self):
        for devices in ([], ["nope"], [f"192.0.2.{i}" for i in range(51)]):
            with self.subTest(devices=devices):
                r = self._call("post", "/api/ip-investigation", {"ips": ["10.0.0.1"], "devices": devices})
                self.assertEqual(r.status_code, 422)
