# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation phase B: observed activity from FortiGate logs (REST mocked)."""

import ipaddress
import unittest
from unittest.mock import patch

from services import fortigate_service as fgs
from services import ip_activity as ipa

IP = "10.0.10.10"
NOW = 1_800_000_000.0
FGT = {"IP": "192.0.2.1", "Hostname": "fw-01", "Vendor": "Fortinet", "Group": "tenant-a"}
FGT_B = dict(FGT, IP="192.0.2.9", Group="tenant-b")


def _row(dst="10.0.20.5", port=443, action="accept", sent=100, ago=60, **kw):
    return dict({"srcip": IP, "dstip": dst, "dstport": port, "proto": "6", "action": action,
                 "sentbyte": sent, "rcvdbyte": 50, "eventtime": int((NOW - ago) * 1e9),
                 "subtype": "forward"}, **kw)


def _rows(raw, log_type="traffic/forward", direction="out"):
    return [ipa._norm(r, log_type, direction) for r in raw]


def _doc_is_global(ip):
    # RFC 5737 ranges stand in for internet hosts; ipaddress calls them non-global.
    return ip.startswith(("198.51.100.", "203.0.113.")) or ipaddress.ip_address(ip).is_global


def _ids(result):
    return {f["id"] for f in result["findings"]}


class TestFindings(unittest.TestCase):
    def setUp(self):
        p = patch.object(ipa, "_is_global", _doc_is_global)
        p.start()
        self.addCleanup(p.stop)

    def test_scan_hosts_boundary(self):
        at = _rows([_row(dst=f"10.0.20.{i}") for i in range(ipa.SCAN_HOSTS)])
        self.assertNotIn("activity_scan", _ids(ipa.analyze(at)))
        over = _rows([_row(dst=f"10.0.20.{i}") for i in range(ipa.SCAN_HOSTS + 1)])
        self.assertIn("activity_scan", _ids(ipa.analyze(over)))

    def test_scan_ports_boundary(self):
        at = _rows([_row(port=1000 + i) for i in range(ipa.SCAN_PORTS)])
        self.assertNotIn("activity_scan", _ids(ipa.analyze(at)))
        over = _rows([_row(port=1000 + i) for i in range(ipa.SCAN_PORTS + 1)])
        f = [x for x in ipa.analyze(over)["findings"] if x["id"] == "activity_scan"][0]
        self.assertEqual(f["params"]["host"], "10.0.20.5")
        self.assertEqual(f["evidence"][0]["log_type"], "traffic/forward")
        self.assertLessEqual(len(f["evidence"][0]["samples"]), ipa.EVIDENCE_ROWS)

    def test_denied_boundary(self):
        at = _rows([_row(action="deny")] * ipa.DENIED_MIN)
        self.assertNotIn("activity_denied", _ids(ipa.analyze(at)))
        over = _rows([_row(action="deny")] * (ipa.DENIED_MIN + 1))
        res = ipa.analyze(over)
        self.assertIn("activity_denied", _ids(res))
        self.assertEqual(res["denied"], {"out": ipa.DENIED_MIN + 1, "in": 0})

    def test_risky_outbound_only_accepted_and_global(self):
        self.assertIn("activity_risky_outbound",
                      _ids(ipa.analyze(_rows([_row(dst="203.0.113.5", port=3389)]))))
        for raw in (_row(dst="203.0.113.5", port=3389, action="deny"),
                    _row(dst="10.0.20.5", port=445),
                    _row(dst="203.0.113.5", port=443)):
            with self.subTest(raw=raw):
                self.assertNotIn("activity_risky_outbound", _ids(ipa.analyze(_rows([raw]))))

    def test_large_upload_boundary(self):
        at = _rows([_row(dst="198.51.100.7", sent=ipa.LARGE_UPLOAD_BYTES)])
        self.assertNotIn("activity_large_upload", _ids(ipa.analyze(at)))
        over = _rows([_row(dst="198.51.100.7", sent=ipa.LARGE_UPLOAD_BYTES // 2 + 1)] * 2)
        self.assertIn("activity_large_upload", _ids(ipa.analyze(over)))
        internal = _rows([_row(dst="10.0.20.5", sent=ipa.LARGE_UPLOAD_BYTES + 1)])
        self.assertNotIn("activity_large_upload", _ids(ipa.analyze(internal)))

    def test_security_event_severity_from_level(self):
        ips = _rows([_row(dst="203.0.113.5", attack="Test.Exploit", crlevel="critical",
                          action="dropped")], "ips")
        f = [x for x in ipa.analyze(ips)["findings"] if x["id"] == "activity_security_event"][0]
        self.assertEqual(f["severity"], "high")
        wf_block = _rows([_row(action="blocked", url="/x", level="warning")], "webfilter")
        f = [x for x in ipa.analyze(wf_block)["findings"] if x["id"] == "activity_security_event"][0]
        self.assertEqual(f["severity"], "medium")
        wf_pass = _rows([_row(action="passthrough")], "webfilter")
        self.assertNotIn("activity_security_event", _ids(ipa.analyze(wf_pass)))
        dns_pass = _rows([_row(action="pass", qname="example.com")], "dns")
        self.assertNotIn("activity_security_event", _ids(ipa.analyze(dns_pass)))
        dns_bot = _rows([_row(action="pass", botnetdomain="example.net")], "dns")
        self.assertIn("activity_security_event", _ids(ipa.analyze(dns_bot)))

    def test_anonymizer(self):
        tor = _rows([_row(app="Tor", appcat="Proxy")], "app-ctrl")
        self.assertIn("activity_anonymizer", _ids(ipa.analyze(tor)))
        web = _rows([_row(app="HTTPS.BROWSER", appcat="Web.Client")], "app-ctrl")
        self.assertNotIn("activity_anonymizer", _ids(ipa.analyze(web)))

    def test_top_destinations_and_countries(self):
        res = ipa.analyze(_rows([_row(dst="203.0.113.5", dstcountry="Reserved"),
                                 _row(dst="198.51.100.7", sent=10_000, dstcountry="Italy")]))
        self.assertEqual(res["top_destinations"][0]["ip"], "198.51.100.7")
        self.assertTrue(res["top_destinations"][0]["internet"])
        self.assertEqual(res["top_countries"], [{"country": "Italy", "count": 1}])

    def test_evidence_keeps_up_to_the_cap_newest_first(self):
        n = ipa.EVIDENCE_ROWS + 50
        rows = _rows([_row(dst=f"10.0.{i // 200}.{i % 200}", ago=i) for i in range(n)])
        f = [x for x in ipa.analyze(rows)["findings"] if x["id"] == "activity_scan"][0]
        ev = f["evidence"][0]
        self.assertEqual((ev["total"], len(ev["samples"])), (n, ipa.EVIDENCE_ROWS))
        self.assertEqual(ev["samples"][0]["dst"], "10.0.0.0")  # ago=0, the newest
        self.assertEqual(set(ev["samples"][0]), {"ts", "src", "dst", "proto", "port", "action"})

    def test_eventtime_units(self):
        for et in (1_800_000_000, 1_800_000_000_000, 1_800_000_000_000_000_000):
            self.assertAlmostEqual(ipa._ts({"eventtime": et}), 1_800_000_000, places=3)


class FakeFgt:
    """api_get stand-in: answers per log source, records every path asked."""

    def __init__(self, sources, rows=None):
        self.sources = sources  # source -> "error" | "empty" | "rows"
        self.rows = rows or {}  # (path, filter tuple) -> rows
        self.paths = []

    def __call__(self, ip, path, params=None, timeout=30):
        self.paths.append(path)
        src = path.split("/")[1]
        state = self.sources.get(src, "error")
        if state == "error":
            raise fgs.FortiGateError("404")
        if params and params.get("rows") == 1:
            return {"results": [_row()] if state == "rows" else []}
        key = ("/".join(path.split("/")[2:]), tuple(params.get("filter") or ()))
        return {"results": self.rows.get(key, [])}


def _run(fake, devices=(FGT,), tokens=None, sessions=None):
    # ARP is phase D's concern (test_ip_investigation_phase_d); unreadable here.
    with patch.object(fgs, "api_get", fake), \
         patch.object(fgs, "get_arp_table", side_effect=fgs.FortiGateError("n/a")), \
         patch.object(fgs, "get_sessions",
                      return_value=sessions if sessions is not None else {"source": "api", "data": []}), \
         patch.object(ipa, "local_events", return_value={"count": 0, "rows": [], "truncated": False}):
        return ipa.investigate_activity([IP], list(devices), "24h",
                                        tokens if tokens is not None else {FGT["IP"]: {}},
                                        lambda probe: False, ["tenant-a"], now=NOW)


class TestCollection(unittest.TestCase):
    def test_source_fallback_picks_first_with_rows(self):
        fake = FakeFgt({"disk": "error", "fortianalyzer": "rows", "memory": "rows"})
        res = _run(fake)
        self.assertEqual(res["firewalls"][0]["log_source"], "fortianalyzer")
        self.assertFalse(any(p.startswith("log/memory") for p in fake.paths))

    def test_source_empty_everywhere_uses_first_answering(self):
        res = _run(FakeFgt({"disk": "error", "fortianalyzer": "empty", "memory": "empty"}))
        self.assertEqual(res["firewalls"][0]["log_source"], "fortianalyzer")
        self.assertEqual(res["results"][0]["limits"][0]["id"], "no_evidence")

    def test_memory_source_is_a_limit(self):
        res = _run(FakeFgt({"memory": "rows"}))
        self.assertIn("memory_logs", {l["id"] for l in res["results"][0]["limits"]})

    def test_no_token_is_not_connected(self):
        res = _run(FakeFgt({"disk": "rows"}), tokens={})
        self.assertEqual(res["firewalls"][0]["status"], "not_connected")
        ids = [l["id"] for l in res["results"][0]["limits"]]
        self.assertIn("not_connected", ids)
        self.assertIn("no_evidence", ids)

    def test_agent_probe_not_queried(self):
        fake = FakeFgt({"disk": "rows"})
        with patch.object(fgs, "api_get", fake), \
             patch.object(ipa, "local_events", return_value={"count": 0, "rows": [], "truncated": False}):
            res = ipa.investigate_activity([IP], [FGT], "24h", {FGT["IP"]: {}},
                                           lambda probe: True, None, now=NOW)
        self.assertEqual(res["firewalls"][0]["status"], "agent_probe")
        self.assertEqual(fake.paths, [])

    def test_rows_window_and_truncation(self):
        flt = (f"srcip=={IP}", "subtype==forward")
        inside = [_row(dst=f"10.0.20.{i % 200}", ago=60) for i in range(ipa.ROW_CAP)]
        fake = FakeFgt({"disk": "rows"}, {("traffic/forward", flt): inside})
        r = _run(fake)["results"][0]
        self.assertEqual(r["firewalls"][0]["rows"], ipa.ROW_CAP)
        self.assertIn("logs_truncated", {l["id"] for l in r["limits"]})
        self.assertIn("activity_scan", _ids(r))
        # Same cap reached, but the oldest row is outside the window: covered, not truncated.
        old = inside[:-1] + [_row(ago=2 * 86400)]
        r = _run(FakeFgt({"disk": "rows"}, {("traffic/forward", flt): old}))["results"][0]
        self.assertEqual(r["firewalls"][0]["rows"], ipa.ROW_CAP - 1)
        self.assertNotIn("logs_truncated", {l["id"] for l in r["limits"]})

    def test_sessions_count_is_evidence(self):
        res = _run(FakeFgt({"disk": "empty"}),
                   sessions={"source": "api", "data": [{"saddr": IP}]})
        r = res["results"][0]
        self.assertEqual(r["firewalls"][0]["sessions"]["as_source"], 1)
        self.assertNotIn("no_evidence", {l["id"] for l in r["limits"]})

    def test_unavailable_type_reported_once(self):
        class Partial(FakeFgt):
            def __call__(self, ip, path, params=None, timeout=30):
                if path.endswith("/dns"):
                    raise fgs.FortiGateError("404")
                return super().__call__(ip, path, params, timeout)
        r = _run(Partial({"disk": "rows"}))["results"][0]
        un = [l for l in r["limits"] if l["id"] == "log_type_unavailable"]
        self.assertEqual([l["type"] for l in un], ["dns"])


class TestApi(unittest.TestCase):
    INVENTORY = [FGT, FGT_B]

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
                 patch.object(fgs, "token_status", return_value={}), \
                 patch("routers.ip_investigation._is_agent_probe", return_value=False), \
                 patch.object(ipa, "local_events",
                              return_value={"count": 0, "rows": [], "truncated": False}):
                return TestClient(app_server.app).post("/api/ip-investigation/activity", json=body)
        finally:
            app_server.app.dependency_overrides.pop(get_current_user, None)

    def test_validation(self):
        for body in ({"ips": [f"10.0.0.{i}" for i in range(11)]}, {"ips": ["2001:db8::1"]},
                     {"ips": ["nope"]}, {"ips": []}, {"ips": ["10.0.0.1"], "window": "30d"}):
            with self.subTest(body=body):
                self.assertEqual(self._post(body).status_code, 422)

    def test_unauthenticated(self):
        self.assertEqual(self._post({"ips": ["10.0.0.1"]}, auth=False).status_code, 401)

    def test_other_tenant_forbidden(self):
        self.assertEqual(self._post({"ips": ["10.0.0.1"], "tenant": "tenant-b"}).status_code, 403)

    def test_own_tenant_lists_unconnected_fortigate(self):
        r = self._post({"ips": ["10.0.0.1"], "tenant": "tenant-a", "window": "1h"})
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["window"], "1h")
        self.assertEqual([(f["device_ip"], f["status"]) for f in body["firewalls"]],
                         [("192.0.2.1", "not_connected")])


if __name__ == "__main__":
    unittest.main()
