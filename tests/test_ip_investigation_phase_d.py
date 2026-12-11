# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation phase D: inbound from internal networks and VPN, published
services detail, protections, live presence, direction sections, names and
the closing questions of the report."""

import io
import json
import unittest
from unittest.mock import patch

from docx import Document

from services import fortigate_service as fgs
from services import ip_activity as ipa
from services import ip_investigation as ipi
from services import ip_investigation_report as ipr
from services.policy_test.fortios import parse_fortios_config
from services.policy_test.panos import parse_panos_config
from tests.test_ip_investigation import PA_DEV, PANOS, PANOS_XML

# An industrial VLAN behind a FortiGate. WAN 198.51.100.0/30, office 10.10.1.0/24,
# OT 10.20.0.0/24 (ot-console .10, ot-plc .11, eng-ws .50), servers 10.30.0.0/24.
FGT_OT = """config system interface
    edit "port1"
        set ip 198.51.100.2 255.255.255.252
    next
    edit "port2"
        set ip 10.10.1.1 255.255.255.0
    next
    edit "port3"
        set ip 10.20.0.1 255.255.255.0
    next
    edit "port4"
        set ip 10.30.0.1 255.255.255.0
    next
end
config firewall address
    edit "ot-console"
        set subnet 10.20.0.10 255.255.255.255
    next
    edit "ot-plc"
        set subnet 10.20.0.11 255.255.255.255
    next
    edit "eng-ws"
        set subnet 10.20.0.50 255.255.255.255
    next
    edit "lan-ot"
        set subnet 10.20.0.0 255.255.255.0
    next
    edit "lan-office"
        set subnet 10.10.1.0 255.255.255.0
    next
    edit "srv-dns"
        set subnet 10.30.0.53 255.255.255.255
    next
    edit "geo-it"
        set type geography
        set country "IT"
    next
    edit "SSLVPN_TUNNEL_ADDR1"
        set type iprange
        set start-ip 10.212.134.200
        set end-ip 10.212.134.210
    next
end
config firewall service custom
    edit "VNC"
        set tcp-portrange 5900
    next
end
config firewall vip
    edit "vip-ot-http"
        set extip 198.51.100.2
        set mappedip "10.20.0.10"
        set extintf "port1"
        set portforward enable
        set extport 8080
        set mappedport 80
    next
    edit "vip-ot-vnc"
        set extip 198.51.100.2
        set mappedip "10.20.0.10"
        set extintf "port1"
        set portforward enable
        set extport 5900
        set mappedport 5900
    next
    edit "vip-ot-s7"
        set extip 198.51.100.2
        set mappedip "10.20.0.11"
        set extintf "port1"
        set portforward enable
        set extport 102
        set mappedport 102
    next
end
config vpn ssl settings
    set tunnel-ip-pools "SSLVPN_TUNNEL_ADDR1"
    set source-interface "port1"
end
config firewall policy
    edit 1
        set name "ot-publish"
        set srcintf "port1"
        set dstintf "port3"
        set srcaddr "all"
        set dstaddr "vip-ot-http" "vip-ot-vnc" "vip-ot-s7"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 2
        set name "office-to-ot"
        set srcintf "port2"
        set dstintf "port3"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
    edit 3
        set name "vpn-to-ot"
        set srcintf "ssl.root"
        set dstintf "port3"
        set srcaddr "SSLVPN_TUNNEL_ADDR1"
        set dstaddr "lan-ot"
        set action accept
        set service "HTTP" "VNC"
        set groups "vpn-users"
    next
    edit 4
        set name "ot-dns"
        set srcintf "port3"
        set dstintf "port4"
        set srcaddr "lan-ot"
        set dstaddr "srv-dns"
        set action accept
        set service "DNS"
    next
    edit 5
        set name "eng-out"
        set srcintf "port3"
        set dstintf "port1"
        set srcaddr "eng-ws"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
        set logtraffic all
    next
    edit 6
        set name "ot-block-out"
        set srcintf "port3"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set service "ALL"
    next
end
config router static
    edit 1
        set gateway 198.51.100.1
        set device "port1"
    next
end
"""

OT_DEV = {"IP": "192.0.2.1", "Hostname": "fw-ot-01", "Vendor": "fortinet", "Group": "tenant-a"}
CONSOLE, PLC = "10.20.0.10", "10.20.0.11"
NOW = 1_765_000_000.0


def _fw(cfg=FGT_OT):
    return ipi.firewall_context(OT_DEV, cfg, "fortios", parse_fortios_config(cfg), NOW - 86400)


def _fired(result):
    return {f["id"]: f for f in result["findings"] if f["status"] == "fired"}


class TestExposure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.console = ipi.investigate_ip(CONSOLE, [_fw()])
        cls.plc = ipi.investigate_ip(PLC, [_fw()])

    def test_vpn_pool_parsed(self):
        env = parse_fortios_config(FGT_OT)
        self.assertEqual(env.ssl_vpn_pools, ["SSLVPN_TUNNEL_ADDR1"])
        self.assertEqual(env.policy_ips["1"]["schedule"], "always")
        self.assertEqual(env.policy_names["3"]["groups"], ["vpn-users"])

    def test_inbound_from_internal_network_on_all(self):
        f = _fired(self.console)["inbound_internal_any"]
        self.assertEqual((f["severity"], f["policy_ids"]), ("high", ["2"]))
        self.assertEqual(f["params"]["sources"], "lan-office (10.10.1.0/24)")
        # The servers subnet reaches nothing: implicit deny, listed as a protection.
        blocked = self.console["firewalls"][0]["directions"]["in_internal"]["blocked"]
        self.assertTrue(any(g["implicit"] and any("10.30.0.0/24" in p["target"] for p in g["peers"])
                            for g in blocked))

    def test_inbound_vpn(self):
        f = _fired(self.console)["inbound_vpn"]
        self.assertEqual(f["policy_ids"], ["3"])
        self.assertEqual((f["params"]["users"], f["params"]["ports"]), ("vpn-users", "tcp/5900, tcp/80"))
        self.assertEqual(f["params"]["pools"], "SSLVPN_TUNNEL_ADDR1")

    def test_published_flags(self):
        fired = _fired(self.console)
        self.assertEqual(fired["published"]["severity"], "high")
        self.assertEqual(fired["published_cleartext"]["params"]["ports"], "tcp/5900 (VNC), tcp/80 (HTTP)")
        self.assertEqual(fired["published_unrestricted"]["policy_ids"], ["1"])
        self.assertNotIn("published_ot", fired)
        plc = _fired(self.plc)
        self.assertEqual(plc["published_ot"]["params"]["ports"], "tcp/102 (S7)")
        self.assertIn("published_unrestricted", plc)
        rows = {r["vip"]: r for r in self.console["firewalls"][0]["published"]}
        http = rows["vip-ot-http"]
        self.assertEqual((http["ext_port"], http["port"], http["label"], http["kind"]),
                         (8080, 80, "HTTP", "cleartext"))
        self.assertEqual((http["policy_id"], http["src_restricted"], http["schedule"],
                          http["ips"], http["appctrl"]), ("1", False, "always", False, False))

    def test_utm_only_logging_without_profiles_is_not_logged(self):
        fired = _fired(self.console)
        self.assertEqual(fired["not_logged"]["policy_ids"], ["1", "2", "3", "4"])
        self.assertNotIn("lateral_admin", fired)
        out_int = self.console["firewalls"][0]["directions"]["out_internal"]["allowed"]
        self.assertEqual([g["policy_id"] for g in out_int], ["4"])
        allowed = self.console["firewalls"][0]["directions"]["in_internal"]["allowed"]
        self.assertTrue(all(g["not_logged"] for g in allowed))

    def test_outbound_deny_is_a_protection_with_the_allow_above(self):
        d = self.console["firewalls"][0]["directions"]["out_internet"]
        self.assertEqual(d["allowed"], [])
        [g] = d["blocked"]
        self.assertEqual((g["policy_id"], g["policy_name"], g["above"]), ("6", "ot-block-out", "5"))
        self.assertNotIn("outbound_any", _fired(self.console))

    def test_geography_source_counts_as_restriction(self):
        cfg = FGT_OT.replace('set srcaddr "all"\n        set dstaddr "vip-ot-http"',
                             'set srcaddr "geo-it"\n        set dstaddr "vip-ot-http"')
        r = ipi.investigate_ip(CONSOLE, [_fw(cfg)])
        self.assertNotIn("published_unrestricted", _fired(r))
        self.assertTrue(all(x["src_restricted"] for x in r["firewalls"][0]["published"]))

    def test_names_most_specific_object(self):
        book = _fw()["book"]
        self.assertEqual(ipi.book_name(book, CONSOLE), "ot-console")
        self.assertEqual(ipi.book_name(book, "10.20.0.99"), "lan-ot")
        self.assertEqual(ipi.book_name(book, "10.30.0.7"), "port4")  # no object: interface
        self.assertEqual(ipi.book_name(book, "203.0.113.9"), "internet")

    def test_inbound_sources_are_capped_and_reported(self):
        with patch.object(ipi, "MAX_INBOUND_SOURCES", 2):
            r = ipi.investigate_ip(CONSOLE, [_fw()])
        lim = [x for x in r["limits"] if x["id"] == "inbound_truncated"]
        self.assertEqual((lim[0]["count"], lim[0]["cap"]), (1, 2))
        self.assertEqual(len({p["target"] for p in r["firewalls"][0]["probes"]
                              if p["class"] in ("internal_in", "vpn_in")}), 2)


class TestPanOS(unittest.TestCase):
    def test_inbound_internal_directions_and_vpn_not_evaluated(self):
        cfg = PANOS + "".join(f"set rulebase security rules dmz-to-trust {k}\n" for k in (
            "from dmz", "to trust", "source any", "destination any", "service any",
            "application any", "action allow"))
        fw = ipi.firewall_context(PA_DEV, cfg, "panos", parse_panos_config(cfg), None)
        r = ipi.investigate_ip("10.1.10.10", [fw])
        self.assertEqual(_fired(r)["inbound_internal_any"]["policy_ids"], ["dmz-to-trust"])
        self.assertIn("vpn_not_evaluated", {x["id"] for x in r["limits"]})
        self.assertEqual(set(r["firewalls"][0]["directions"]), {k for k, _c in ipi.DIRECTIONS})

    def test_published_detail_from_xml(self):
        fw = ipi.firewall_context(PA_DEV, PANOS_XML, "panos", parse_panos_config(PANOS_XML), None)
        r = ipi.investigate_ip("10.1.10.10", [fw])
        row = next(x for x in r["firewalls"][0]["published"] if x["port"] == 443)
        self.assertEqual((row["policy_id"], row["ips"], row["appctrl"], row["schedule"],
                          row["src_restricted"]), ("web-in", True, False, "", False))
        self.assertIn("published_unrestricted", _fired(r))


def _arp_run(arp_data, rows=()):
    def api_get(ip, path, params=None, timeout=30):
        if params and params.get("rows") == 1:
            return {"results": []}
        return {"results": list(rows) if "srcip" in str(params.get("filter")) else []}
    with patch.object(fgs, "api_get", api_get), \
         patch.object(fgs, "get_sessions", return_value={"source": "api", "data": []}), \
         patch.object(fgs, "get_arp_table", return_value={"source": "api", "data": arp_data}), \
         patch.object(ipa, "local_events", return_value={"count": 0, "rows": [], "truncated": False}):
        return ipa.investigate_activity([CONSOLE], [OT_DEV], "24h", {OT_DEV["IP"]: {}},
                                        lambda probe: False, ["tenant-a"], now=NOW)


class TestPresence(unittest.TestCase):
    def test_absent_and_silent(self):
        res = _arp_run([{"ip": "10.20.0.50", "mac": "aa:bb:cc:dd:ee:01", "interface": "port3"},
                        {"ip": CONSOLE, "mac": "00:00:00:00:00:00", "interface": "port3"}])
        ids = [x["id"] for x in res["results"][0]["limits"]]
        self.assertEqual(ids[:3], ["not_present_now", "no_evidence", "silence_offline"])
        self.assertIsNone(res["results"][0]["firewalls"][0]["arp"])

    def test_present(self):
        res = _arp_run([{"ip": CONSOLE, "mac": "aa:bb:cc:dd:ee:ff", "interface": "port3", "age": 12}])
        r = res["results"][0]
        self.assertEqual(r["firewalls"][0]["arp"],
                         {"mac": "aa:bb:cc:dd:ee:ff", "interface": "port3", "age": 12})
        self.assertNotIn("not_present_now", {x["id"] for x in r["limits"]})

    def test_arp_unreadable_says_nothing_about_presence(self):
        def api_get(ip, path, params=None, timeout=30):
            return {"results": []}
        with patch.object(fgs, "api_get", api_get), \
             patch.object(fgs, "get_sessions", return_value={"source": "api", "data": []}), \
             patch.object(fgs, "get_arp_table", side_effect=fgs.FortiGateError("x")), \
             patch.object(ipa, "local_events", return_value={"count": 0, "rows": [], "truncated": False}):
            res = ipa.investigate_activity([CONSOLE], [OT_DEV], "24h", {OT_DEV["IP"]: {}},
                                           lambda probe: False, None, now=NOW)
        ids = {x["id"] for x in res["results"][0]["limits"]}
        self.assertIn("arp_unavailable", ids)
        self.assertFalse(ids & {"not_present_now", "silence_offline"})


def _report_payload(lang, arp_data=None, rows=(), memory=False):
    """Phase A over the OT firewall, phase B (mocked) over the same FortiGate."""
    from routers.ip_investigation import ReportRequest
    exp = json.loads(json.dumps(ipi.investigate([CONSOLE], [_fw()])))
    act = None
    if arp_data is not None:
        act = _arp_run(arp_data, rows)
        if memory:
            act["results"][0]["limits"].append({"id": "memory_logs", "firewall": OT_DEV["IP"]})
        act = json.loads(json.dumps(act))
    body = {"lang": lang, "tenant": "tenant-a", "computed_at": NOW, "exposure": exp, "activity": act}
    return ReportRequest.model_validate(body).model_dump(mode="json", by_alias=True)


def _text(blob):
    doc = Document(io.BytesIO(blob))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            parts.extend(c.text for c in row.cells)
    return "\n".join(parts)


def _bullets_after(blob, heading):
    doc = Document(io.BytesIO(blob))
    paras = doc.paragraphs
    start = next(i for i, p in enumerate(paras) if p.text == heading)
    out = []
    for p in paras[start + 2:]:
        if p.style.name != "List Bullet":
            break
        out.append(p.text)
    return out


class TestReport(unittest.TestCase):
    def test_direction_sections_both_languages(self):
        for lang, heads, phrases in (
                ("en", (f"{CONSOLE} → internet", f"{CONSOLE} → internal networks",
                        f"Internet → {CONSOLE}", f"Internal networks and VPN → {CONSOLE}"),
                 ("Blocked: protections in place", "ot-block-out",
                  "Policy 6: above it, policies 5 allow other hosts out.",
                  "Policies allowing these flows without logging them: 1.",
                  "Published services", "lan-office (10.10.1.0/24)", "implicit deny (policy 0)")),
                ("it", (f"{CONSOLE} → internet", f"{CONSOLE} → reti interne",
                        f"Internet → {CONSOLE}", f"Reti interne e VPN → {CONSOLE}"),
                 ("Bloccato: protezioni presenti", "Servizi pubblicati",
                  "Policy 6: prima di lei, le policy 5 consentono l'uscita ad altri host."))):
            with self.subTest(lang=lang):
                text = _text(ipr.render(_report_payload(lang)))
                for phrase in heads + phrases:
                    self.assertIn(phrase, text)
                self.assertNotRegex(text.lower(), r"compromess|compromised|pulit|\bclean\b")

    def test_absent_device_silence_and_needs(self):
        for lang, silence, need_h, present in (
                ("en", "may be explained by the device being off or disconnected",
                 "Information we need from you", "confirm whether it is in operation"),
                ("it", "può essere spiegata dall'apparato spento o scollegato",
                 "Informazioni che ci servono", "Confermate se è in esercizio")):
            with self.subTest(lang=lang):
                blob = ipr.render(_report_payload(lang, arp_data=[], memory=True))
                self.assertIn(silence, _text(blob))
                needs = _bullets_after(blob, need_h)
                self.assertEqual(len(needs), 4, needs)  # present, window, published, alert
                self.assertIn(present, needs[0])
                self.assertTrue(needs[0].startswith(CONSOLE))

    def test_needs_only_under_their_trigger(self):
        # Device present, logs from disk, no activity: only the publication and the alert.
        blob = ipr.render(_report_payload("en", arp_data=[{"ip": CONSOLE, "mac": "aa:bb:cc:dd:ee:ff",
                                                            "interface": "port3"}]))
        needs = _bullets_after(blob, "Information we need from you")
        self.assertEqual(len(needs), 2, needs)
        self.assertIn("publications are still needed", needs[0])
        self.assertIn("alert", needs[1])
        self.assertIn("yes: aa:bb:cc:dd:ee:ff on port3", _text(blob))
        self.assertNotIn("may be explained by the device", _text(blob))
        # No activity run, nothing published (servers subnet host): the alert only.
        exp = json.loads(json.dumps(ipi.investigate(["10.30.0.7"], [_fw()])))
        body = {"lang": "en", "tenant": "", "computed_at": NOW, "exposure": exp, "activity": None}
        from routers.ip_investigation import ReportRequest
        blob = ipr.render(ReportRequest.model_validate(body).model_dump(mode="json", by_alias=True))
        self.assertEqual(len(_bullets_after(blob, "Information we need from you")), 1)

    def test_observed_activity_by_direction_with_names(self):
        rows = [{"srcip": CONSOLE, "dstip": "10.30.0.53", "dstport": 53, "proto": "17",
                 "action": "accept", "eventtime": int((NOW - 60) * 1e9), "subtype": "forward"}]
        text = _text(ipr.render(_report_payload("en", arp_data=[], rows=rows)))
        self.assertIn("Activity observed in this direction: traffic rows 1 (denied 0); "
                      "main peers: 10.30.0.53 (srv-dns):53 (1).", text)
