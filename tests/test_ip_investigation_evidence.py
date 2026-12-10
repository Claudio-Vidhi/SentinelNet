# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation phase E2: checklist output pasted back and parsed into evidence.

Synthetic samples only, written in the documented formats (private and RFC 5737
addresses, aa:bb:cc MACs, generic names)."""

import json
import re
import unittest
from unittest.mock import patch

from services import ip_activity as ipa
from services import ip_checklist as ipc
from services import ip_evidence as iev
from services import ip_investigation as ipi
from services import ip_investigation_report as ipr
from services.ip_checklist import LATERAL
from services.policy_test.panos import parse_panos_config
from tests.test_ip_investigation import PA_DEV, PANOS_XML
from tests.test_ip_investigation_activity import _doc_is_global
from tests.test_ip_investigation_phase_d import CONSOLE, NOW, _fw, _report_payload, _text

IP = "10.10.1.50"
FGT = {"IP": "192.0.2.1", "Hostname": "fw-01", "Vendor": "Fortinet", "Group": "tenant-a"}
FGT_B = dict(FGT, IP="192.0.2.9", Group="tenant-b")
PA = {"IP": "192.0.2.2", "Hostname": "pa-01", "Vendor": "paloalto", "Group": "tenant-a"}

FGT_ARP = (
    "FW-01 # get system arp\n"
    "Address           Age(min)   Hardware Addr      Interface\n"
    "10.10.1.1         3          aa:bb:cc:00:01:01  port2\n"
    "--More-- \r         \r"
    f"{IP}        0          aa:bb:cc:00:01:50  port2\n"
    "\nFW-01 # diagnose ip arp list\n"
    f"index=12 ifname=port2 {IP} aa:bb:cc:00:01:50 state=00000002 use=147 confirm=2147 update=180 ref=3\n"
    "index=12 ifname=port2 10.10.1.77 00:00:00:00:00:00 state=00000020 use=4 confirm=4 update=4 ref=1\n")

PA_ARP = (
    "admin@pa-01> show arp all\n\n"
    "maximum of entries supported :      2500\n"
    "total ARP entries in table :        2\n"
    "status: s - static, c - complete, e - expiring, i - incomplete\n\n"
    "interface         ip address      hw address        port              status   ttl\n"
    "--------------------------------------------------------------------------------\n"
    "ethernet1/2       10.10.1.60      aa:bb:cc:00:01:60  ethernet1/2       c        1500\n"
    "lines 1-8 \n"
    "ethernet1/2       10.10.1.61      (incomplete)       ethernet1/2       i        2\n")


def _fgt_session(src, dst, dport, sport=51000, snat=True):
    org = (f"hook=post dir=org act=snat {src}:{sport}->{dst}:{dport}(198.51.100.2:{sport})\n"
           f"hook=pre dir=reply act=dnat {dst}:{dport}->198.51.100.2:{sport}({src}:{sport})\n") if snat else (
           f"hook=pre dir=org act=noop {src}:{sport}->{dst}:{dport}(0.0.0.0:0)\n"
           f"hook=post dir=reply act=noop {dst}:{dport}->{src}:{sport}(0.0.0.0:0)\n")
    return ("session info: proto=6 proto_state=01 duration=45 expire=3555 timeout=3600 flags=00000000\n"
            "class_id=0 ha_id=0 policy_dir=0 tunnel=/ vlan_cos=0/255\n"
            "statistic(bytes/packets/allow_err): org=1234/12/1 reply=5678/10/1 tuples=2\n"
            "orgin->sink: org pre->post, reply pre->post dev=5->7/7->5 gwy=192.0.2.254/10.10.1.50\n"
            + org + "misc=0 policy_id=4 pol_uuid_idx=15 auth_info=0 chk_client_info=0 vd=0\n"
            "serial=0001e240 tos=ff/ff app_list=0 app=0 url_cat=0\n")


def _fgt_sessions(flows):
    body = "\n".join(_fgt_session(*f) for f in flows)
    return f"FW-01 # diagnose sys session list\n\n{body}total session {len(flows)}\n\nFW-01 #"


PA_SESS = (
    f"admin@pa-01> show session all filter source {IP}\n\n"
    "--------------------------------------------------------------------------------\n"
    "ID          Application    State   Type Flag  Src[Sport]/Zone/Proto (translated IP[Port])\n"
    "Vsys                                          Dst[Dport]/Zone (translated IP[Port])\n"
    "--------------------------------------------------------------------------------\n"
    f"4021         ssl            ACTIVE  FLOW  NS   {IP}[51000]/trust/6  (198.51.100.2[21000])\n"
    "vsys1                                          203.0.113.10[443]/untrust  (203.0.113.10[443])\n"
    f"4022         ms-rdp         ACTIVE  FLOW       {IP}[51001]/trust/6  ({IP}[51001])\n"
    "vsys1                                          10.30.0.7[3389]/ot  (10.30.0.7[3389])\n")

PA_LOOKUP = (
    f"admin@pa-01> test security-policy-match from trust to untrust source {IP} destination "
    "203.0.113.10 protocol 6 destination-port 443\n\n"
    '"trust-out; index: 2" {\n        from trust;\n        source any;\n        to untrust;\n'
    "        destination any;\n        application/service 0:any/any/any/any;\n        action allow;\n"
    "        terminal yes;\n}\n")

PA_HITS = (
    "admin@pa-01> show rule-hit-count vsys vsys1 rule-base security rules all\n\n"
    "Rule Name                                Hit Count            Last Hit Timestamp        "
    "Last Reset Timestamp      First Hit Timestamp\n" + "-" * 120 + "\n"
    "trust-out                                1532                 Mon Dec  1 10:15:02 2026  "
    "-                         Tue Sep  2 08:00:11 2026\n"
    "allow ot admin                           0                    -                         "
    "-                         -\n")


def _kv(raw):
    return " ".join(f'{k}="{v}"' if isinstance(v, str) and not v.replace(".", "").isdigit() else f"{k}={v}"
                    for k, v in raw.items())


def _fgt_log_text(raws):
    lines = [f"{n}: date=2026-12-01 time=10:00:{n % 60:02d} {_kv(r)}" for n, r in enumerate(raws, 1)]
    return f"FW-01 # execute log display\n{len(raws)} logs found.\n{len(raws)} logs returned.\n\n" + "\n".join(lines)


def _traffic(dst, port, action="accept", ago=60, sent=100):
    return {"eventtime": int(NOW - ago), "type": "traffic", "subtype": "forward", "srcip": IP,
            "dstip": dst, "dstport": port, "proto": 6, "action": action, "sentbyte": sent, "rcvdbyte": 50}


PA_LOGS = (
    f"admin@pa-01> show log traffic src in {IP}\n\n"
    "Time                App             From            Src Port  Source\n"
    "Rule            Action          To              Dst Port  Destination\n"
    "                Src User        Dst User        End Reason\n" + "=" * 80 + "\n"
    f"2026/12/01 10:00:01 ms-rdp          trust           51000     {IP}\n"
    "trust-out       allow           untrust         3389      203.0.113.10\n"
    "                                                          tcp-fin\n"
    f"2026/12/01 10:00:05 ssl             trust           51002     {IP}\n"
    "trust-out       deny            untrust         443       203.0.113.12\n"
    "                                                          policy-deny\n")


class _Global(unittest.TestCase):
    def setUp(self):
        p = patch.object(ipa, "_is_global", _doc_is_global)
        p.start()
        self.addCleanup(p.stop)


def _ids(res):
    return {x["id"] for x in res["insights"]}


class TestArp(unittest.TestCase):
    def test_fortios_both_commands_with_paging(self):
        r = iev.parse("arp", "fortios", FGT_ARP, IP)
        self.assertEqual(r["count"], 2)  # incomplete entry and duplicate dropped
        self.assertEqual(r["arp"], {"present": True, "mac": "aa:bb:cc:00:01:50", "interface": "port2"})
        self.assertIn("diagnose ip arp list", r["format"])
        self.assertIn("get system arp", r["format"])
        self.assertEqual(_ids(r), {"arp_present"})
        self.assertEqual(r["table"]["en"]["rows"], [[IP, "aa:bb:cc:00:01:50", "port2"]])

    def test_absent_confirms(self):
        r = iev.parse("arp", "fortios", FGT_ARP, "10.10.1.99")
        self.assertFalse(r["arp"]["present"])
        self.assertEqual(_ids(r), {"arp_absent"})
        self.assertEqual(r["table"]["en"]["rows"], [])
        # An empty table is still a table: the IP is absent, not unparsed.
        empty = iev.parse("arp", "fortios", "Address  Age(min)  Hardware Addr  Interface\n", IP)
        self.assertEqual(_ids(empty), {"arp_absent"})

    def test_panos_interface_is_first_column(self):
        r = iev.parse("arp", "panos", PA_ARP, "10.10.1.60")
        self.assertEqual(r["table"]["it"]["rows"], [["10.10.1.60", "aa:bb:cc:00:01:60", "ethernet1/2"]])
        self.assertEqual(r["format"], "PAN-OS show arp all")
        self.assertFalse(iev.parse("arp", "panos", PA_ARP, "10.10.1.61")["arp"]["present"])


class TestSessions(_Global):
    def test_fortios_snat_and_noop_flows(self):
        text = _fgt_sessions([(IP, "203.0.113.10", 443), (IP, "10.30.0.7", 3389, 51002, False),
                              ("10.30.0.8", IP, 22, 40000, False)])
        r = iev.parse("sessions", "fortios", text, IP, book=[{"name": "ot-net", "prefix": "10.30.0.0/24"}])
        self.assertEqual(r["count"], 3)
        self.assertTrue({"sess_counted", "sess_count", "sess_scope", "lateral"} <= _ids(r))
        lateral = next(x for x in r["insights"] if x["id"] == "lateral")
        self.assertIn("10.30.0.7 (ot-net):3389", lateral["text"]["en"])
        rows = r["table"]["en"]["rows"]
        self.assertIn(["203.0.113.10", "tcp/443", "1", "internet"], rows)
        self.assertIn(["10.30.0.7 (ot-net)", "tcp/3389", "1", "internal"], rows)
        self.assertIn(["10.30.0.7 (ot-net)", "tcp/3389", "1", "interna"], r["table"]["it"]["rows"])

    def test_scan_boundary_uses_phase_b_threshold(self):
        at = _fgt_sessions([(IP, f"10.40.{i // 250}.{i % 250 + 1}", 443) for i in range(ipa.SCAN_HOSTS)])
        self.assertNotIn("activity_scan", {f["id"] for f in iev.parse("sessions", "fortios", at, IP)["findings"]})
        over = _fgt_sessions([(IP, f"10.40.{i // 250}.{i % 250 + 1}", 443) for i in range(ipa.SCAN_HOSTS + 1)])
        r = iev.parse("sessions", "fortios", over, IP, firewall="192.0.2.1", hostname="fw-01")
        f = next(f for f in r["findings"] if f["id"] == "activity_scan")
        self.assertEqual((f["source"], f["firewall"], f["params"]["hosts"]), ("pasted", "192.0.2.1", ipa.SCAN_HOSTS + 1))

    def test_risky_only_to_the_internet_and_lateral_only_internal(self):
        port = sorted(ipa.RISKY_PORTS)[0]
        r = iev.parse("sessions", "fortios", _fgt_sessions([(IP, "203.0.113.20", port)]), IP)
        self.assertEqual({f["id"] for f in r["findings"]}, {"activity_risky_outbound"})
        self.assertNotIn("lateral", _ids(r))
        r = iev.parse("sessions", "fortios", _fgt_sessions([(IP, "10.30.0.9", LATERAL[-1])]), IP)
        self.assertEqual(r["findings"], [])
        self.assertIn("lateral", _ids(r))

    def test_panos(self):
        r = iev.parse("sessions", "panos", PA_SESS, IP)
        self.assertEqual(r["count"], 2)
        self.assertIn(["203.0.113.10", "tcp/443", "1", "internet"], r["table"]["en"]["rows"])
        self.assertIn("lateral", _ids(r))

    def test_other_ip_and_empty(self):
        r = iev.parse("sessions", "fortios", _fgt_sessions([("10.10.1.7", "203.0.113.10", 443)]), IP)
        self.assertIn("sess_other", _ids(r))
        r = iev.parse("sessions", "fortios", "FW-01 # diagnose sys session list\ntotal session 0\n", IP)
        self.assertIn("sess_none", _ids(r))


class TestLookup(unittest.TestCase):
    ANSWER = '{"http_method":"GET","results":{"success":true,"policy_id":%s},"vdom":"root","status":"success"}'

    def _fgt(self, pid, probe):
        return iev.parse("lookup", "fortios", "FW-01 # \n" + self.ANSWER % pid, IP, probe=probe)

    def test_fortios_confirm_contradict_settle(self):
        self.assertEqual(self._fgt(7, {"verdict": "PERMIT", "policy_id": "7"})["lookup"]["status"], "confirmed")
        r = self._fgt(9, {"verdict": "PERMIT", "policy_id": "7"})
        self.assertEqual(r["lookup"]["status"], "contradicted")
        self.assertIn("backup obsoleto?", r["insights"][0]["text"]["it"])
        self.assertIn("policy 9", r["insights"][0]["text"]["en"])
        self.assertEqual(self._fgt(0, {"verdict": "DENY", "policy_id": None})["lookup"]["status"], "confirmed")
        self.assertEqual(self._fgt(0, {"verdict": "PERMIT", "policy_id": "7"})["lookup"]["status"], "contradicted")
        self.assertEqual(self._fgt(7, {"verdict": "UNKNOWN", "policy_id": "7"})["lookup"]["status"], "settled")
        self.assertEqual(self._fgt(7, None)["lookup"]["status"], "no_probe")
        r = iev.parse("lookup", "fortios", '{"results":{"success":false}}', IP, probe={"verdict": "PERMIT"})
        self.assertEqual((r["lookup"]["status"], r["insights"][0]["id"]), ("no_match", "look_nomatch"))
        self.assertIn("Confermato dal firewall", self._fgt(7, {"verdict": "PERMIT", "policy_id": "7"})
                      ["insights"][0]["text"]["it"])

    def test_panos(self):
        r = iev.parse("lookup", "panos", PA_LOOKUP, IP, probe={"verdict": "PERMIT", "policy_id": "trust-out"})
        self.assertEqual(r["lookup"], {"policy": "trust-out", "action": "allow", "implicit": False,
                                       "status": "confirmed"})
        r = iev.parse("lookup", "panos", PA_LOOKUP, IP, probe={"verdict": "DENY", "policy_id": None})
        self.assertEqual(r["lookup"]["status"], "contradicted")


class TestHits(unittest.TestCase):
    def test_panos_used_never_missing(self):
        r = iev.parse("hits", "panos", PA_HITS, IP, policies=["trust-out", "allow ot admin", "gone"])
        self.assertEqual([x["id"] for x in r["insights"]], ["hits_used", "hits_never", "hits_missing", "hits_summary"])
        self.assertIn("1532", r["insights"][0]["text"]["en"])
        self.assertEqual(r["table"]["en"]["rows"][0], ["trust-out", "1532", "Mon Dec  1 10:15:02 2026"])

    def test_fortios_iprope_is_not_parsed(self):
        with self.assertRaisesRegex(iev.EvidenceError, "not documented"):
            iev.parse("hits", "fortios", "anything", IP)


class TestLogs(_Global):
    def test_fortios_same_findings_as_phase_b(self):
        raws = ([_traffic("203.0.113.10", 3389)]
                + [_traffic(f"10.40.0.{i + 1}", 443, ago=100 + i) for i in range(ipa.SCAN_HOSTS + 1)]
                + [_traffic("10.30.0.7", 502, ago=5)])
        r = iev.parse("logs", "fortios", _fgt_log_text(raws), IP)
        expected = ipa.analyze([ipa._norm(raw, "traffic/forward", "out") for raw in raws])["findings"]
        got = [{k: v for k, v in f.items() if k not in ("source", "firewall", "hostname")} for f in r["findings"]]
        self.assertEqual(got, expected)
        self.assertEqual({f["id"] for f in got}, {"activity_scan", "activity_risky_outbound"})
        self.assertTrue(all(f["source"] == "pasted" for f in r["findings"]))
        self.assertIn("lateral", _ids(r))
        self.assertEqual(len(r["table"]["en"]["rows"]), iev.ROWS_SHOWN)
        self.assertEqual(r["more"], len(raws) - iev.ROWS_SHOWN)

    def test_fortios_utm_wrapped_record_and_other_ip(self):
        text = (f'1: date=2026-12-01 time=10:00:02 eventtime={int(NOW)} logid="0419016384" type="utm"\n'
                f'subtype="ips" level="alert" severity="high" srcip={IP} dstip=203.0.113.11 dstport=445\n'
                'proto=6 action="dropped" attack="SMB.Exploit"\n'
                f'2: date=2026-12-01 time=10:00:03 type="traffic" subtype="forward" srcip=10.10.1.9 '
                'dstip=203.0.113.11 dstport=443 proto=6 action="accept"\n'
                '3: date=2026-12-01 time=10:00:04 type="event" subtype="vpn" action="ssl-login-fail"\n')
        r = iev.parse("logs", "fortios", text, IP)
        f = next(f for f in r["findings"] if f["id"] == "activity_security_event")
        self.assertEqual(f["severity"], "high")
        self.assertIn("3 log rows read, 1 involve", r["insights"][0]["text"]["en"])
        self.assertIn("logs_none", _ids(iev.parse("logs", "fortios", "2 logs found.\n0 logs returned.\n0 logs found.", IP)))

    def test_panos_traffic(self):
        r = iev.parse("logs", "panos", PA_LOGS, IP)
        self.assertEqual(r["count"], 2)
        self.assertEqual({f["id"] for f in r["findings"]}, {"activity_risky_outbound"})
        self.assertEqual(r["table"]["en"]["rows"][1][2:], [IP, "203.0.113.10", "3389", "allow"])


class TestUnrecognised(unittest.TestCase):
    def test_never_a_guess(self):
        for kind, vendor in (("arp", "fortios"), ("arp", "panos"), ("sessions", "fortios"), ("sessions", "panos"),
                             ("lookup", "fortios"), ("lookup", "panos"), ("hits", "panos"),
                             ("logs", "fortios"), ("logs", "panos")):
            with self.subTest(kind=kind, vendor=vendor):
                with self.assertRaises(iev.EvidenceError):
                    iev.parse(kind, vendor, "FW-01 # show system status\nVersion: v7.4\nfoo=bar\n", IP)
        with self.assertRaises(iev.EvidenceError):
            iev.parse("arp", "fortios", "   \n", IP)


class TestChecklistItems(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fgt = ipi.investigate_ip(CONSOLE, [_fw()])
        pa = ipi.firewall_context(PA_DEV, PANOS_XML, "panos", parse_panos_config(PANOS_XML), None)
        cls.pa = ipi.investigate_ip("10.1.10.10", [pa])

    def _items(self, r):
        for g in r["checklist"]:
            for it in [*g["items"], *g["hunt"]["internet"], *g["hunt"]["internal"]]:
                yield g, it

    def test_parse_kinds(self):
        fgt = {it["id"]: it for _g, it in self._items(self.fgt)}
        self.assertEqual((fgt["arp"]["parse"], fgt["sessions"]["parse"], fgt["logs"]["parse"]),
                         ("arp", "sessions", "logs"))
        self.assertIsNone(fgt["hits"]["parse"])  # FortiOS iprope: not parsed
        self.assertIsNone(fgt["ping"]["parse"])
        look = fgt["lookup-1"]
        self.assertEqual(look["parse"], "lookup")
        self.assertEqual(set(look["probe"]), {"src", "dst", "proto", "port", "verdict", "policy_id"})
        pa = {it["id"]: it for _g, it in self._items(self.pa)}
        self.assertEqual((pa["hits"]["parse"], pa["h-traffic"]["parse"]), ("hits", "sessions"))
        self.assertTrue(pa["hits"]["policies"])
        for kind in {it["parse"] for _g, it in [*self._items(self.fgt), *self._items(self.pa)]} - {None}:
            self.assertIn(kind, iev.KINDS)

    def test_prose_names_findings_by_title_never_by_id(self):
        ids = set(k.split("@")[0] for k in ipr._EXPLAIN) | set(ipr._LIMIT)
        pattern = re.compile(r"\b(" + "|".join(sorted(ids, key=len, reverse=True)) + r")\b")
        titles = 0
        for r in (self.fgt, self.pa):
            for _g, it in self._items(r):
                for field in ("title", "why", "note"):
                    for lang, text in (it[field] or {}).items():
                        self.assertNotRegex(text, pattern, f"{it['id']}.{field}.{lang}")
                        titles += "“" in text
        self.assertTrue(titles)
        fgt = {it["id"]: it for _g, it in self._items(self.fgt)}
        self.assertIn("“Pubblicato su internet”", fgt["lookup-1"]["why"]["it"])
        self.assertIn("Policy & Objects → Firewall Policy → Policy Lookup", fgt["lookup-1"]["note"]["en"])


def _report_with(evidence, lang="en"):
    from routers.ip_investigation import ReportRequest
    body = _report_payload(lang, arp_data=[])
    body["evidence"] = evidence
    return ReportRequest.model_validate(body).model_dump(mode="json", by_alias=True)


def _console_evidence():
    look = next(it for g in ipi.investigate_ip(CONSOLE, [_fw()])["checklist"] for it in g["items"]
                if it["id"] == "lookup-1")
    return [
        {"ip": CONSOLE, "firewall": "192.0.2.1", "item": "arp", "kind": "arp", "pasted_at": NOW,
         "text": FGT_ARP.replace(IP, CONSOLE)},
        {"ip": CONSOLE, "firewall": "192.0.2.1", "item": "lookup-1", "kind": "lookup", "pasted_at": NOW,
         "text": TestLookup.ANSWER % look["probe"]["policy_id"]},
        {"ip": CONSOLE, "firewall": "192.0.2.1", "item": "logs", "kind": "logs", "pasted_at": NOW,
         "text": _fgt_log_text([dict(_traffic("203.0.113.10", 3389), srcip=CONSOLE)])},
    ]


class TestReport(_Global):
    def test_section_both_languages_and_merged_findings(self):
        for lang, head, confirmed, src in (
                ("en", "Checks run on the device", "Confirmed by the firewall", "(pasted output)"),
                ("it", "Verifiche eseguite sul dispositivo", "Confermato dal firewall", "(output incollato)")):
            with self.subTest(lang=lang):
                text = _text(ipr.render(_report_with(_console_evidence(), lang)))
                for phrase in (head, confirmed, "aa:bb:cc:00:01:50", "FortiOS execute log display", src):
                    self.assertIn(phrase, text)
                self.assertNotRegex(text.lower(), r"compromess|compromised|pulit|\bclean\b")

    def test_insights_are_derived_again_not_trusted(self):
        # The same answer against the server's own probe: a different policy id contradicts it.
        ev = _console_evidence()[1]
        ev["text"] = TestLookup.ANSWER % 99
        text = _text(ipr.render(_report_with([ev])))
        self.assertIn("Different from the backup analysis", text)

    def test_paste_outside_the_results_is_refused(self):
        bad = dict(_console_evidence()[0], firewall="192.0.2.77")
        with self.assertRaises(iev.EvidenceError):
            ipr.render(_report_with([bad]))
        bad = dict(_console_evidence()[0], text="not an arp table")
        with self.assertRaises(iev.EvidenceError):
            ipr.render(_report_with([bad]))

    def test_caps(self):
        from pydantic import ValidationError
        from routers.ip_investigation import MAX_PASTED, ReportRequest
        body = _report_payload("en", arp_data=[])
        for evidence in ([dict(_console_evidence()[0], text="x" * (iev.TEXT_CAP + 1))],
                         [_console_evidence()[0]] * (MAX_PASTED + 1),
                         [dict(_console_evidence()[0], kind="nope")]):
            with self.assertRaises(ValidationError):
                ReportRequest.model_validate(dict(body, evidence=json.loads(json.dumps(evidence))))


class TestApi(unittest.TestCase):
    INVENTORY = [FGT, FGT_B, PA]

    def _post(self, body, path="/api/ip-investigation/evidence", groups=("tenant-a",), auth=True):
        from fastapi.testclient import TestClient
        import app_server
        from routers.deps import get_current_user

        if auth:
            app_server.app.dependency_overrides[get_current_user] = (
                lambda: {"sub": "tester", "role": "operator"})
        try:
            with patch("services.inventory_manager.get_all_devices", return_value=self.INVENTORY), \
                 patch("routers.deps.user_manager.get_user_groups", return_value=list(groups)), \
                 patch("routers.deps.user_manager.effective_tabs", return_value=None):
                return TestClient(app_server.app).post(path, json=body)
        finally:
            app_server.app.dependency_overrides.pop(get_current_user, None)

    def _body(self, **kw):
        return dict({"tenant": "tenant-a", "ip": IP, "firewall": "192.0.2.1", "kind": "arp", "text": FGT_ARP}, **kw)

    def test_parses(self):
        r = self._post(self._body())
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["arp"]["mac"], "aa:bb:cc:00:01:50")
        r = self._post(self._body(firewall="192.0.2.2", kind="lookup", text=PA_LOOKUP,
                                  probe={"verdict": "PERMIT", "policy_id": "trust-out"}))
        self.assertEqual(r.json()["lookup"]["status"], "confirmed")

    def test_unauthenticated(self):
        self.assertEqual(self._post(self._body(), auth=False).status_code, 401)

    def test_other_tenant_firewall_forbidden(self):
        self.assertEqual(self._post(self._body(firewall="192.0.2.9")).status_code, 403)
        self.assertEqual(self._post(self._body(firewall="192.0.2.9", tenant="")).status_code, 403)
        self.assertEqual(self._post(self._body(tenant="tenant-b")).status_code, 403)

    def test_invalid(self):
        for name, body in (("kind", self._body(kind="nope")),
                           ("oversize", self._body(text="x" * (iev.TEXT_CAP + 1))),
                           ("unparseable", self._body(text="hello")),
                           ("hits_fortios", self._body(kind="hits")),
                           ("ipv6", self._body(ip="2001:db8::1"))):
            with self.subTest(name=name):
                r = self._post(body)
                self.assertEqual(r.status_code, 422, r.text)
        self.assertIn("not recognised as ARP", self._post(self._body(text="hello")).json()["detail"])

    def test_report_endpoint_refuses_foreign_paste(self):
        body = _report_payload("en", arp_data=[])
        body["evidence"] = [dict(_console_evidence()[0], firewall="192.0.2.77")]
        self.assertEqual(self._post(body, path="/api/ip-investigation/report").status_code, 422)
        body["evidence"] = _console_evidence()[:1]
        self.assertEqual(self._post(body, path="/api/ip-investigation/report").status_code, 200)


if __name__ == "__main__":
    unittest.main()
