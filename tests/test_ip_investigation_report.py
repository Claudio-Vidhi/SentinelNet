# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation phase C: customer .docx rendered from phase A + B results."""

import inspect
import io
import json
import re
import unittest
from unittest.mock import patch

from docx import Document

from services import ip_activity as ipa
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

    def test_layout_tables_headers_cant_split_and_stateful_glance_note(self):
        from docx.oxml.ns import qn
        from tests.test_ip_investigation_phase_d import _report_payload
        blob = ipr.render(_report_payload("it"))
        doc = Document(io.BytesIO(blob))
        self.assertEqual(doc.core_properties.author, "")
        self.assertEqual(doc.core_properties.comments, "")
        self.assertEqual(doc.core_properties.last_modified_by, "")
        rpr_def = doc.styles.element.find(f"./{qn('w:docDefaults')}/{qn('w:rPrDefault')}/{qn('w:rPr')}/{qn('w:lang')}")
        self.assertEqual(rpr_def.get(qn("w:val")), "it-IT")
        self.assertIsNotNone(doc.styles["SN Code"].element.find(f"./{qn('w:rPr')}/{qn('w:noProof')}"))
        en_doc = Document(io.BytesIO(ipr.render(_report_payload("en"))))
        self.assertEqual(
            en_doc.styles.element.find(f"./{qn('w:docDefaults')}/{qn('w:rPrDefault')}/{qn('w:rPr')}/{qn('w:lang')}").get(qn("w:val")),
            "en-US",
        )
        banners = [p for p in doc.paragraphs if "→ internet" in p.text and p.style.name == "Heading 3"]
        self.assertTrue(banners)
        self.assertIsNotNone(banners[0]._p.pPr.find(qn("w:shd")))
        self.assertIsNotNone(banners[0]._p.pPr.find(qn("w:pBdr")))
        self.assertTrue(doc.tables)
        for table in doc.tables:
            tbl_pr = table._tbl.tblPr
            self.assertIsNotNone(tbl_pr.find(qn("w:tblW")))
            self.assertEqual(tbl_pr.find(qn("w:tblLayout")).get(qn("w:type")), "fixed")
            self.assertIsNotNone(table.rows[0]._tr.trPr.find(qn("w:tblHeader")))
            for row in table.rows:
                self.assertIsNotNone(row._tr.trPr.find(qn("w:cantSplit")))
        text = _text(blob)
        self.assertIn("In sintesi", text)
        self.assertIn("Azioni prioritarie", text)
        self.assertIn("firewall stateful", text)
        for word in ("clean", "pulit", "compromess", "compromised"):
            self.assertNotIn(word, text.lower())

    def test_collapsed_implicit_deny_matrix_and_grouped_blocked_ports(self):
        payload = _payload("en")
        fw = payload["exposure"]["results"][0]["firewalls"][0]
        fw["directions"]["out_internal"]["blocked"] = [{
            "verdict": "DENY", "policy_id": None, "implicit": True, "policy_name": "",
            "src_names": "", "dst_names": "", "service": "", "logging": "", "not_logged": None,
            "above": "", "peers": [{"target": f"net-{k}", "ports": "tcp/22, tcp/445"} for k in range(4)],
        }]
        fw["probes"].extend([
            {"class": "lateral", "target": f"10.{50 + k}.0.0/24", "proto": proto, "port": p,
             "verdict": "DENY", "policy_id": None, "src": "10.0.20.20", "dst": f"10.{50 + k}.0.1"}
            for k in range(4) for proto, p in ipi.LATERAL_PORTS
        ])
        text = _text(ipr.render(_dump(payload)))
        self.assertIn("net-0, net-1, net-2, net-3 [tcp/22, tcp/445]", text)
        self.assertIn("Other 6 networks (implicit deny):", text)


def _emitted_finding_ids():
    """Every finding id phases A and B can emit, read from their source so a new
    id without an explanation fails here."""
    src = inspect.getsource(ipi) + inspect.getsource(ipa)
    ids = set(re.findall(r'\badd\("(\w+)"', src))
    ids |= set(re.findall(r'(?:out|findings)\.append\(\{"id": "(\w+)"', src))
    return ids | set(ipi.PROFILE_FINDINGS)


class TestExplanations(unittest.TestCase):
    def test_every_finding_id_is_explained_in_both_languages(self):
        ids = _emitted_finding_ids()
        self.assertGreaterEqual(len(ids), 16, ids)  # the regexes still see the code
        for fid in sorted(ids):
            for vendor in ("", "fortios", "panos"):
                for part in ("title", "what", "why", "action"):
                    for i in (0, 1):
                        with self.subTest(fid=fid, vendor=vendor, part=part, lang=i):
                            text = ipr.explanation(fid, vendor, part, i)
                            self.assertTrue(text.strip())
                            self.assertNotRegex(text.lower(), r"compromess|compromised|pulit|\bclean\b")

    def test_no_verdict_in_any_report_text(self):
        for table in (ipr._TXT, ipr._FINDING, ipr._LIMIT, ipr._NOT_EVAL_LABEL):
            for key, pair in table.items():
                for text in pair:
                    with self.subTest(key=key):
                        self.assertNotRegex(text.lower(), r"compromess|compromised|pulit|\bclean\b")

    def test_panos_wording_differs_where_the_mechanism_does(self):
        for fid in ("published", "no_inspection", "not_logged", "no_log_destination"):
            self.assertNotEqual(ipr.explanation(fid, "panos", "action", 1),
                                ipr.explanation(fid, "fortios", "action", 1), fid)


def _big_activity(ip, n):
    payload = _activity(ip)
    f = payload["results"][0]["findings"][0]
    f["evidence"] = [{"log_type": "traffic/forward", "total": n + 40, "samples": [
        {"ts": NOW - i, "src": ip, "dst": f"203.0.113.{i % 250 + 1}", "proto": "tcp", "port": 445,
         "action": "accept"} for i in range(n)]}]
    return payload


class TestNewSections(unittest.TestCase):
    def _payload(self, lang):
        p = _payload(lang)
        p["exposure"]["excluded"] = [{"device_ip": "192.0.2.3", "hostname": "fw-branch-01"}]
        p["activity"] = _big_activity("10.0.20.20", ipa.EVIDENCE_ROWS)
        return p

    def test_english(self):
        text = _render(self._payload("en"))
        for phrase in ("What the findings mean", "What it means.", "Why it matters.",
                       "Recommended action.", "Rules that match the address",
                       "Configuration excerpts", "Firewalls selected for this investigation: fw-01 (192.0.2.1).",
                       "Firewalls left out by the operator: fw-branch-01 (192.0.2.3).",
                       "First 10 rows of 200; the full list is in the appendix.",
                       "traffic/forward: 200 of 240 rows read are listed.",
                       'set name "dmz-any"', "logtraffic disable"):
            self.assertIn(phrase, text)

    def test_italian(self):
        text = _render(self._payload("it"))
        for phrase in ("Cosa significano i rilievi", "Cosa significa.", "Perché conta.",
                       "Azione consigliata.", "Regole che citano l'indirizzo",
                       "Estratti della configurazione", "Firewall esclusi dall'operatore",
                       "Prime 10 righe di 200; l'elenco completo è in appendice."):
            self.assertIn(phrase, text)

    def test_all_evidence_rows_and_mono_excerpts_in_landscape_appendix(self):
        doc = Document(io.BytesIO(ipr.render(_dump(self._payload("en")))))
        full = [t for t in doc.tables if t.rows[0].cells[0].text == "#" and len(t.rows) > 11]
        self.assertEqual(len(full[0].rows), 1 + ipa.EVIDENCE_ROWS)
        code = [p for p in doc.paragraphs if p.style.name == "SN Code"]
        self.assertTrue(code[0].text.startswith("edit 20"))
        self.assertEqual(code[0].runs[0].font.name or code[0].style.font.name, "Consolas")
        self.assertEqual(doc.sections[-1].orientation, 1)  # landscape

    def test_no_selection_says_every_firewall(self):
        self.assertIn("Every firewall of the tenant was used.", _render(_payload("en")))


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

    def test_full_size_evidence_is_accepted(self):
        body = _payload("en")
        body["activity"] = _big_activity("10.0.20.20", ipa.EVIDENCE_ROWS)
        self.assertEqual(self._post(body).status_code, 200)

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
        long_excerpt = json.loads(json.dumps(base))
        long_excerpt["exposure"]["results"][0]["firewalls"][0]["policy_excerpts"][0]["text"] = "x" * 5000
        many_rows = json.loads(json.dumps(base))
        many_rows["activity"] = _big_activity("10.0.20.20", ipa.EVIDENCE_ROWS + 1)
        for name, body in (("too_many", too_many), ("bad_ip", bad_ip), ("big", big),
                           ("long_str", long_str), ("long_excerpt", long_excerpt),
                           ("many_rows", many_rows), ("lang", dict(base, lang="fr")),
                           ("no_exposure", {"computed_at": NOW})):
            with self.subTest(name=name):
                self.assertEqual(self._post(body).status_code, 422)

    def test_unauthenticated(self):
        self.assertEqual(self._post(_payload(), auth=False).status_code, 401)

    def test_other_tenant_forbidden(self):
        self.assertEqual(self._post(dict(_payload(), tenant="tenant-b")).status_code, 403)


if __name__ == "__main__":
    unittest.main()
