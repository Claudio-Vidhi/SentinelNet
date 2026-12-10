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
        self.assertEqual((pub["severity"], pub["policy_ids"]), ("medium", ["web-in"]))
        for fid in ipi.PROFILE_FINDINGS:
            self.assertNotIn(fid, _ids(r))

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
