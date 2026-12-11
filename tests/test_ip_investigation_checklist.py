# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation phase E1: the device checklist and the suspicious-activity hunt.

Synthetic fixtures only (private and RFC 5737 addresses, generic names)."""

import json
import re
import unittest

from pydantic import ValidationError

from services import ip_checklist as ipc
from services import ip_investigation as ipi
from services import ip_investigation_report as ipr
from services.policy_test.panos import parse_panos_config
from tests.test_ip_investigation import PA_DEV, PANOS_XML
from tests.test_ip_investigation_phase_d import (CONSOLE, FGT_OT, NOW, _arp_run, _fw,
                                                 _report_payload, _text)

# Lines that change configuration or state of the box. `config vdom`, `edit
# <vdom>` and `end` are allowed only as the multi-VDOM context wrapper.
FORBIDDEN = re.compile(r"^(config|set|edit|unset|delete|purge|clear|rename|move|append|end|next|abort"
                       r"|execute (factoryreset|reboot|shutdown|formatlogdisk|restore|backup|update|"
                       r"erase-disk|disk)|request|commit|configure)\b", re.I)


def _groups(result):
    return {g["firewall"]: g for g in result["checklist"]}


def _items(group):
    return {i["id"]: i for i in group["items"]}


def _all_items(result):
    for g in result["checklist"]:
        yield from g["items"]
        for key in ("internet", "internal"):
            yield from g["hunt"][key]


def _assert_read_only(case, result):
    for g in result["checklist"]:
        for it in [*g["items"], *g["hunt"]["internet"], *g["hunt"]["internal"]]:
            for block in (it["commands"], it["stop"]):
                lines = list(block)
                if g["vdom"] and lines[:2] == ["config vdom", f"edit {g['vdom']}"]:
                    case.assertEqual(lines[-1], "end", it["id"])
                    lines = lines[2:-1]
                for line in lines:
                    case.assertNotRegex(line, FORBIDDEN, f"{it['id']}: {line}")


class TestTriggers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = ipi.investigate_ip(CONSOLE, [_fw()])

    def test_phase_a_only(self):
        items = _items(_groups(self.a)["192.0.2.1"])
        for iid in ("arp", "ping", "identity", "sessions", "hits", "logs", "trace", "vpn"):
            self.assertIn(iid, items)
        self.assertEqual(items["logs"]["refs"], ["activity_not_run"])
        self.assertEqual(items["arp"]["refs"], ["activity_not_run"])
        self.assertEqual(items["vpn"]["refs"], ["inbound_vpn"])
        self.assertIn("3", items["vpn"]["why"]["en"])
        self.assertEqual(items["hits"]["commands"][0], "diagnose firewall iprope show 100004 1")

    def test_active_items_are_marked_with_their_stop(self):
        items = _items(_groups(self.a)["192.0.2.1"])
        actives = {i for i, it in items.items() if it["kind"] == "active"}
        self.assertEqual(actives, {"ping", "trace"})
        self.assertEqual(items["trace"]["stop"], ["diagnose debug disable", "diagnose debug reset"])
        self.assertIn("CPU", items["trace"]["note"]["en"])
        for it in items.values():
            if it["kind"] == "read_only":
                self.assertEqual(it["stop"], [])

    def test_placeholders(self):
        items = _items(_groups(self.a)["192.0.2.1"])
        self.assertEqual(items["ping"]["commands"],
                         ["execute ping-options source 10.20.0.1", f"execute ping {CONSOLE}"])
        self.assertIn(f"diagnose sys session filter src {CONSOLE}", items["sessions"]["commands"])
        look = [it for i, it in items.items() if i.startswith("lookup-")]
        self.assertTrue(look)
        self.assertTrue(all(it["commands"][0].startswith("GET /api/v2/monitor/firewall/policy-lookup?srcintf=")
                            for it in look))
        self.assertIn("srcintf=port2&sourceip=10.10.1.2", " ".join(it["commands"][0] for it in look))
        self.assertLessEqual(len(look), ipc.MAX_LOOKUPS)

    def test_present_in_arp_drops_presence_and_identity(self):
        act = _arp_run([{"ip": CONSOLE, "mac": "aa:bb:cc:dd:ee:ff", "interface": "port3"}])["results"][0]
        r = dict(self.a, checklist=ipc.build_checklist(self.a, act))
        items = _items(_groups(r)["192.0.2.1"])
        for iid in ("arp", "ping", "identity"):
            self.assertNotIn(iid, items)
        # Logs read from disk, rows found, nothing truncated: no log item either.
        act_rows = _arp_run([{"ip": CONSOLE, "mac": "aa:bb:cc:dd:ee:ff", "interface": "port3"}],
                            rows=[{"srcip": CONSOLE, "dstip": "10.30.0.53", "dstport": 53, "proto": "17",
                                   "action": "accept", "eventtime": int((NOW - 60) * 1e9),
                                   "subtype": "forward"}])["results"][0]
        self.assertNotIn("logs", _items(_groups({**self.a, "checklist": ipc.build_checklist(
            self.a, act_rows)})["192.0.2.1"]))
        sw = _items(_groups(r)[""])["switch"]
        self.assertEqual(sw["commands"], [f"show ip arp {CONSOLE}", "show mac address-table address aabb.ccdd.eeff"])

    def test_absent_now(self):
        act = _arp_run([])["results"][0]
        items = _items(_groups({**self.a, "checklist": ipc.build_checklist(self.a, act)})["192.0.2.1"])
        self.assertEqual(items["arp"]["refs"], ["not_present_now"])
        self.assertIn("no_evidence", items["logs"]["refs"])

    def test_no_not_logged_no_trace_and_no_vpn(self):
        cfg = FGT_OT.replace('set service "ALL"\n    next\n    edit 3',
                             'set service "ALL"\n        set logtraffic all\n    next\n    edit 3')
        r = ipi.investigate_ip("10.30.0.7", [_fw(cfg)])
        fired = {f["id"] for f in r["findings"] if f["status"] == "fired"}
        items = _items(_groups(r)["192.0.2.1"])
        self.assertEqual("trace" in items, "not_logged" in fired)
        self.assertEqual("vpn" in items, "inbound_vpn" in fired)
        self.assertNotIn("vpn", items)

    def test_multi_vdom_prefix(self):
        r = ipi.investigate_ip(CONSOLE, [_fw("#vdom=ot-vdom\n" + FGT_OT)])
        g = _groups(r)["192.0.2.1"]
        self.assertEqual(g["vdom"], "ot-vdom")
        for it in [*g["items"], *g["hunt"]["internet"], *g["hunt"]["internal"]]:
            if not it["commands"]:
                continue
            if it["id"].startswith("lookup-"):
                self.assertTrue(it["commands"][0].endswith("&vdom=ot-vdom"))
            else:
                self.assertEqual(it["commands"][:2], ["config vdom", "edit ot-vdom"], it["id"])
                self.assertEqual(it["commands"][-1], "end")
        _assert_read_only(self, r)

    def test_panos_zones_and_vsys(self):
        fw = ipi.firewall_context(PA_DEV, PANOS_XML, "panos", parse_panos_config(PANOS_XML), None)
        r = ipi.investigate_ip("10.1.10.10", [fw])
        g = _groups(r)["192.0.2.2"]
        self.assertEqual((g["vendor"], g["vsys"]), ("panos", "vsys1"))
        items = _items(g)
        self.assertEqual(items["sessions"]["commands"], ["show session all filter source 10.1.10.10",
                                                         "show session all filter destination 10.1.10.10"])
        self.assertEqual(items["hits"]["commands"], ["show rule-hit-count vsys vsys1 rule-base security rules all"])
        look = [it["commands"][0] for i, it in items.items() if i.startswith("lookup-")]
        self.assertIn("test security-policy-match from untrust to trust source 203.0.113.1 "
                      "destination 198.51.100.6 protocol 6 destination-port 443", look)
        self.assertEqual(items["ping"]["commands"], ["ping source 10.1.10.1 host 10.1.10.10"])
        self.assertNotIn("trace", items)  # no PAN-OS packet-diag item
        zones = next(it for it in g["hunt"]["internal"] if it["id"] == "h-int-zones")
        self.assertIn("show log traffic src in 10.1.10.10 to equal dmz", zones["commands"])
        _assert_read_only(self, r)


class TestHunt(unittest.TestCase):
    def test_present_for_every_ip_and_firewall_and_names_internal_networks(self):
        pa = ipi.firewall_context(PA_DEV, PANOS_XML, "panos", parse_panos_config(PANOS_XML), None)
        res = ipi.investigate([CONSOLE, "10.30.0.7", "10.1.10.10"], [_fw(), pa])
        for r in res["results"]:
            fws = [g for g in r["checklist"] if g["vendor"] != "switch"]
            self.assertEqual({g["firewall"] for g in fws},
                             {f["device_ip"] for f in r["firewalls"] if f["placement"] in ("gateway", "transit")})
            for g in fws:
                self.assertTrue(g["hunt"]["internet"] and g["hunt"]["internal"], (r["ip"], g["firewall"]))
            _assert_read_only(self, r)
        g = _groups(res["results"][0])["192.0.2.1"]
        lateral = next(it for it in g["hunt"]["internal"] if it["id"] == "h-lateral")
        self.assertIn("lan-office (10.10.1.0/24)", lateral["why"]["en"])
        self.assertIn("port4 (10.30.0.0/24)", lateral["why"]["it"])
        refs = {ref for it in g["hunt"]["internet"] for ref in it["refs"]}
        self.assertTrue({"activity_scan", "activity_denied", "activity_risky_outbound",
                         "activity_security_event", "activity_large_upload", "activity_anonymizer"} <= refs)
        sess = next(it for it in g["hunt"]["internal"] if it["id"] == "h-int-sessions")
        self.assertIn("diagnose sys session filter dst 10.10.1.0 10.10.1.255", sess["commands"])

    def test_texts_in_both_languages(self):
        r = ipi.investigate_ip(CONSOLE, [_fw()])
        for it in _all_items(r):
            for field in ("title", "why"):
                self.assertTrue(it[field]["it"] and it[field]["en"], it["id"])
            self.assertNotEqual(it["title"]["it"], "")

    def test_diskless_uses_memory_and_vip_lookup_uses_external_ip_and_port(self):
        cfg = "# Log hard disk: Not available\n" + FGT_OT
        r = ipi.investigate_ip(CONSOLE, [_fw(cfg)])
        g = _groups(r)["192.0.2.1"]
        items = _items(g)
        self.assertIn("execute log filter device memory", items["logs"]["commands"])
        self.assertNotIn("execute log filter device disk", items["logs"]["commands"])
        self.assertIn("execute log filter device memory", g["hunt"]["internet"][0]["commands"])
        look_vip = items["lookup-1"]["commands"][0]
        self.assertIn("srcintf=port1&sourceip=203.0.113.1&dest=198.51.100.2&protocol=6&destport=8080", look_vip)


class TestReportAndApi(unittest.TestCase):
    def test_report_sections_both_languages(self):
        for lang, chk, hunt, internal in (
                ("en", "Checks to run on the device", "Suspicious activity hunt", "Towards the internal networks"),
                ("it", "Verifiche da eseguire sul dispositivo", "Ricerca di attività sospette",
                 "Verso le reti interne")):
            with self.subTest(lang=lang):
                text = _text(ipr.render(_report_payload(lang, arp_data=[])))
                for phrase in (f"{chk} - {CONSOLE}", f"{hunt} - {CONSOLE}", internal,
                               "execute ping-options source 10.20.0.1", "diagnose debug disable"):
                    self.assertIn(phrase, text)

    def test_report_caps(self):
        from routers.ip_investigation import ReportRequest
        body = _report_payload("en")
        fw = body["exposure"]["results"][0]["firewalls"][0]
        too_many = dict(fw, internal_nets=[{"name": "n", "prefix": "10.0.0.0/24"}] * (ipi.MAX_INTERNAL_NETS + 1))
        long_src = dict(fw, probes=[dict(fw["probes"][0], src="1" * 65)])
        for bad in (too_many, long_src):
            payload = json.loads(json.dumps(body))
            payload["exposure"]["results"][0]["firewalls"][0] = bad
            with self.assertRaises(ValidationError):
                ReportRequest.model_validate(payload)

    def test_activity_endpoint_recomputes_with_exposure(self):
        from tests.test_ip_investigation_activity import TestApi
        exp = json.loads(json.dumps(ipi.investigate([CONSOLE], [_fw()])))
        api = TestApi()
        res = api._post({"ips": [CONSOLE], "tenant": "tenant-a", "exposure": exp})
        self.assertEqual(res.status_code, 200, res.text)
        [r] = res.json()["results"]
        items = _items(_groups(r)["192.0.2.1"])
        self.assertEqual(items["logs"]["refs"], ["not_connected"])
        res = api._post({"ips": [CONSOLE], "tenant": "tenant-a"})
        self.assertNotIn("checklist", res.json()["results"][0])


if __name__ == "__main__":
    unittest.main()
