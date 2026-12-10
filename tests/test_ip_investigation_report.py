# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation phase C: customer .docx rendered from phase A + B results."""

import io
import json
import unittest
from unittest.mock import patch

from docx import Document

from services import ip_investigation as ipi
from services import ip_investigation_report as ipr
from services.policy_test.fortios import parse_fortios_config
from tests.test_ip_investigation import FGT, FGT_DEV

NOW = 1_765_000_000.0


def _exposure(ips):
    fw = ipi.firewall_context(FGT_DEV, FGT, "fortios", parse_fortios_config(FGT), NOW - 86400)
    # JSON round trip: the renderer gets what the browser posts back.
    return json.loads(json.dumps(ipi.investigate(ips, [fw])))


def _activity(ip, rows=True):
    fw = {"device_ip": "192.0.2.1", "hostname": "fw-01", "tenant": "tenant-a",
          "status": "ok", "log_source": "disk"}
    if rows:
        result = {"ip": ip, "findings": [{
            "id": "activity_risky_outbound", "severity": "high", "params": {"ports": "445"},
            "firewall": "192.0.2.1", "hostname": "fw-01",
            "evidence": [{"log_type": "traffic/forward", "samples": [
                {"ts": NOW - 60, "dst": "203.0.113.80", "port": 445, "action": "accept"}]}]}],
            "firewalls": [dict(fw, rows=12, top_destinations=[
                {"ip": "203.0.113.80", "port": 445, "proto": "tcp", "count": 3,
                 "sent": 2_000_000, "rcvd": 1_000, "internet": True}])],
            "limits": [{"id": "same_segment_invisible", "firewall": ""}]}
    else:
        result = {"ip": ip, "findings": [], "firewalls": [dict(fw, rows=0, top_destinations=[])],
                  "limits": [{"id": "no_evidence", "firewall": ""},
                             {"id": "same_segment_invisible", "firewall": ""}]}
    return {"window": "24h", "since": NOW - 86400, "until": NOW, "firewalls": [fw],
            "results": [result]}


def _payload(lang="en", rows=True, activity=True):
    ip = "10.0.20.20"
    return {"lang": lang, "tenant": "tenant-a", "computed_at": NOW,
            "exposure": _exposure([ip]), "activity": _activity(ip, rows) if activity else None}


def _text(blob: bytes) -> str:
    doc = Document(io.BytesIO(blob))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            parts.extend(c.text for c in row.cells)
    return "\n".join(parts)


def _dump(payload):
    from routers.ip_investigation import ReportRequest
    return ReportRequest.model_validate(payload).model_dump(mode="json", by_alias=True)


def _render(payload):
    return _text(ipr.render(_dump(payload)))


class TestRender(unittest.TestCase):
    def test_english(self):
        text = _render(_payload("en"))
        self.assertIn("Observed activity: 1 finding (1 high). Exposure: 6 findings (3 high).", text)
        self.assertIn("never crosses the firewall", text)  # same-segment limit
        self.assertIn("Can reach the internet on risky ports", text)
        self.assertIn("203.0.113.80", text)  # evidence row and top destination
        self.assertIn("missing by configuration", text)  # not_logged fired
        # Policy 20 is the one every exposure finding rests on.
        doc = Document(io.BytesIO(ipr.render(_dump(_payload("en")))))
        policy_cells = {row.cells[-1].text for t in doc.tables for row in t.rows[1:]
                        if t.rows[0].cells[-1].text == "Policies"}
        self.assertIn("20", policy_cells)

    def test_italian(self):
        text = _render(_payload("it"))
        self.assertIn("Attività osservata: 1 rilievo (1 di gravità alta). "
                      "Esposizione: 6 rilievi (3 di gravità alta).", text)
        self.assertIn("non attraversa il firewall", text)
        self.assertIn("Policy", text)

    def test_no_logs_is_no_evidence_never_clean(self):
        for lang, phrase in (("en", "Observed activity: no evidence available."),
                             ("it", "Attività osservata: nessuna evidenza disponibile.")):
            text = _render(_payload(lang, rows=False))
            self.assertIn(phrase, text)
            for word in ("clean", "pulit", "compromess", "compromised"):
                self.assertNotIn(word, text.lower())

    def test_without_activity(self):
        text = _render(_payload("en", activity=False))
        self.assertIn("Observed activity: not checked.", text)
        self.assertIn("Activity was not checked", text)


class TestApi(unittest.TestCase):
    def _post(self, body, groups=("tenant-a",), auth=True):
        from fastapi.testclient import TestClient
        import app_server
        from routers.deps import get_current_user

        if auth:
            app_server.app.dependency_overrides[get_current_user] = (
                lambda: {"sub": "tester", "role": "operator"})
        try:
            with patch("routers.deps.user_manager.get_user_groups", return_value=list(groups)), \
                 patch("routers.deps.user_manager.effective_tabs", return_value=None):
                return TestClient(app_server.app).post("/api/ip-investigation/report", json=body)
        finally:
            app_server.app.dependency_overrides.pop(get_current_user, None)

    def test_docx_and_filename(self):
        r = self._post(_payload("en"))
        self.assertEqual(r.status_code, 200, r.text[:300])
        cd = r.headers["content-disposition"]
        self.assertRegex(cd, r'filename="ip-investigation-\d{8}-\d{4}\.docx"')
        self.assertNotRegex(cd, r"\d+\.\d+\.\d+\.\d+")
        self.assertNotIn("tenant-a", cd)
        self.assertIn("10.0.20.20", _text(r.content))

    def test_invalid_payloads(self):
        base = _payload("en")
        too_many = json.loads(json.dumps(base))
        too_many["exposure"]["results"] = [dict(base["exposure"]["results"][0], ip=f"10.0.0.{i}")
                                           for i in range(11)]
        bad_ip = json.loads(json.dumps(base))
        bad_ip["exposure"]["results"][0]["ip"] = "2001:db8::1"
        big = json.loads(json.dumps(base))
        big["exposure"]["results"][0]["firewalls"][0]["probes"] *= 200
        long_str = json.loads(json.dumps(base))
        long_str["exposure"]["results"][0]["findings"][0]["params"]["ports"] = "x" * 5000
        for name, body in (("too_many", too_many), ("bad_ip", bad_ip), ("big", big),
                           ("long_str", long_str), ("lang", dict(base, lang="fr")),
                           ("no_exposure", {"computed_at": NOW})):
            with self.subTest(name=name):
                self.assertEqual(self._post(body).status_code, 422)

    def test_unauthenticated(self):
        self.assertEqual(self._post(_payload(), auth=False).status_code, 401)

    def test_other_tenant_forbidden(self):
        self.assertEqual(self._post(dict(_payload(), tenant="tenant-b")).status_code, 403)


if __name__ == "__main__":
    unittest.main()
