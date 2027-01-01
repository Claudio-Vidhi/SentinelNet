# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Test di unita' e di integrazione per la Checklist Audit Manutenzione Firewall."""

import html
import os
import re
import tempfile
import unittest
from fastapi.testclient import TestClient

from app_server import app
from core import db
from core.server_texts import EN, localize_html, ui_lang
from security import user_manager
from services import audit_checklist

CSRF = {"X-Requested-With": "SentinelNet"}
PW = "PasswordSicura1!"


class TestAuditChecklist(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp_db.close()
        cls._env = {k: os.environ.get(k) for k in ("SENTINELNET_DATA_DIR", "SENTINELNET_DB_PATH")}
        os.environ["SENTINELNET_DATA_DIR"] = os.path.dirname(cls.tmp_db.name)
        os.environ["SENTINELNET_DB_PATH"] = cls.tmp_db.name

        # Esegue la migrazione DB (v4)
        db.migrate()

    @classmethod
    def tearDownClass(cls):
        # Restore: later tests in this worker must not inherit the shared tmp dir.
        for k, v in cls._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        try:
            os.remove(cls.tmp_db.name)
        except OSError:
            pass

    def test_01_seed_template(self):
        """Verifica il seeding del template v1 e conteggio item."""
        tpl_id = audit_checklist.seed_default_template()
        self.assertGreater(tpl_id, 0)

        tpl = audit_checklist.get_template(tpl_id)
        self.assertIsNotNone(tpl)
        self.assertEqual(tpl["version"], 1)
        self.assertGreaterEqual(len(tpl["items"]), 20)

    def test_02_engagement_lifecycle(self):
        """Verifica la creazione, aggiornamento item e storico dell'engagement."""
        eng = audit_checklist.create_engagement(
            customer_name="Azienda Test Srl",
            onsite_or_remote="onsite",
            interviewee="Mario Rossi (IT Manager)",
        )
        self.assertIsNotNone(eng)
        eng_id = eng["id"]
        self.assertEqual(eng["customer_name"], "Azienda Test Srl")
        self.assertEqual(eng["status"], "draft")

        # Aggiorna valutazione item 1.3 (Prerequisito) -> non_conforme
        eng_updated = audit_checklist.update_item_assessment(
            engagement_id=eng_id,
            item_ref="1.3",
            status="non_conforme",
            severity="alta",
            finding_text="Schema logico di rete non fornito",
            recommendation_text="Richiedere il disegno di rete aggiornato",
        )
        self.assertEqual(eng_updated["status"], "in_progress")

        # Genera relazione HTML e verifica avvertimento prerequisiti
        html_report = audit_checklist.generate_audit_relazione(eng_id)
        self.assertIn("AVVERTIMENTO PREREQUISITI NON SODDISFATTI", html_report)
        self.assertIn("Item 1.3", html_report)

        # Ora imposta tutti i prerequisiti a conforme
        for ref in ["1.3", "1.6", "1.7"]:
            audit_checklist.update_item_assessment(
                engagement_id=eng_id,
                item_ref=ref,
                status="conforme",
                severity="bassa",
            )

        html_report_clean = audit_checklist.generate_audit_relazione(eng_id)
        self.assertNotIn("AVVERTIMENTO PREREQUISITI NON SODDISFATTI", html_report_clean)

    def test_03_api_endpoints_smoke(self):
        """Smoke test degli endpoint FastAPI dell'audit checklist."""
        audit_checklist.seed_default_template()
        try:
            user_manager.create_user("op_audit_checklist", PW, role="operator")
        except Exception:
            pass
        client = TestClient(app)
        r = client.post("/api/auth/login", json={"username": "op_audit_checklist", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        client.headers.update({"Authorization": f"Bearer {r.json()['access_token']}"})

        # GET /api/audit-checklist/templates
        res = client.get("/api/audit-checklist/templates")
        self.assertEqual(res.status_code, 200)
        templates = res.json()
        self.assertGreaterEqual(len(templates), 1)

        # POST /api/audit-checklist/engagements
        res = client.post(
            "/api/audit-checklist/engagements",
            json={"customer_name": "Cliente API Test", "onsite_or_remote": "remote"},
            headers=CSRF,
        )
        self.assertEqual(res.status_code, 201)
        eng_data = res.json()
        eng_id = eng_data["id"]

        # GET /api/audit-checklist/engagements/{id}
        res = client.get(f"/api/audit-checklist/engagements/{eng_id}")
        self.assertEqual(res.status_code, 200)

        # PUT /api/audit-checklist/engagements/{id}/items/1.1
        res = client.put(
            f"/api/audit-checklist/engagements/{eng_id}/items/1.1",
            json={
                "status": "conforme",
                "severity": "osservazione",
                "finding_text": "Report precedente esaminato",
            },
            headers=CSRF,
        )
        self.assertEqual(res.status_code, 200)

        # GET /api/audit-checklist/engagements/{id}/report
        res = client.get(f"/api/audit-checklist/engagements/{eng_id}/report")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers["content-type"], "text/html; charset=utf-8")
        self.assertIn("Relazione Audit Manutenzione Firewall", res.text)
        # The CSP blocks inline handlers and scripts: a button inside the
        # report would be dead. The preview window has the working ones.
        for dead in ("<script", "onclick=", "<button"):
            self.assertNotIn(dead, res.text)

    def test_04_template_item_crud(self):
        """Aggiunta, modifica ed eliminazione di una domanda del template."""
        tpl_id = audit_checklist.seed_default_template()

        # Un engagement gia' aperto PRIMA che la domanda esista.
        eng_id = audit_checklist.create_engagement(customer_name="Cliente CRUD")["id"]

        audit_checklist.create_template_item(
            tpl_id, "9.99",
            section_no=9, section_title="Sezione di prova",
            title="Domanda aggiunta dall'amministratore",
            guidance_why="Motivazione", severity_default="alta",
            is_prerequisite=True, sort_order=999,
        )
        # Backfill: la domanda deve comparire anche nell'audit gia' aperto.
        refs = [i["item_ref"] for i in audit_checklist.get_engagement(eng_id)["items"]]
        self.assertIn("9.99", refs)

        audit_checklist.update_template_item(tpl_id, "9.99", title="Titolo modificato")
        item = next(i for i in audit_checklist.get_template(tpl_id)["items"] if i["ref"] == "9.99")
        self.assertEqual(item["title"], "Titolo modificato")

        # is_prerequisite del template guida l'avvertimento nella relazione.
        audit_checklist.update_item_assessment(eng_id, "9.99", status="non_conforme")
        self.assertIn(
            "AVVERTIMENTO PREREQUISITI NON SODDISFATTI",
            audit_checklist.generate_audit_relazione(eng_id),
        )

        # Valutata -> non eliminabile.
        with self.assertRaises(PermissionError):
            audit_checklist.delete_template_item(tpl_id, "9.99")

        audit_checklist.update_item_assessment(eng_id, "9.99", status="non_valutato")
        audit_checklist.delete_template_item(tpl_id, "9.99")
        refs = [i["ref"] for i in audit_checklist.get_template(tpl_id)["items"]]
        self.assertNotIn("9.99", refs)
        refs = [i["item_ref"] for i in audit_checklist.get_engagement(eng_id)["items"]]
        self.assertNotIn("9.99", refs)

    def test_05_template_item_endpoints_require_admin(self):
        """Gli endpoint di modifica del template sono riservati agli amministratori."""
        client = TestClient(app)
        tpl_id = audit_checklist.seed_default_template()
        res = client.post(
            f"/api/audit-checklist/templates/{tpl_id}/items",
            json={"ref": "9.98", "section_no": 9, "section_title": "X", "title": "Y"},
            headers=CSRF,
        )
        self.assertIn(res.status_code, (401, 403))

    def _report_with(self, text):
        """A report where every text a user can write holds `text`."""
        tpl_id = audit_checklist.seed_default_template()
        ref = "9.97"
        fields = dict.fromkeys(
            ("section_title", "title", "guidance_why", "guidance_good", "guidance_how"), text)
        audit_checklist.create_template_item(
            tpl_id, ref, section_no=9, is_prerequisite=True, sort_order=998, **fields)
        eng_id = audit_checklist.create_engagement(
            customer_name=text, onsite_or_remote=text, interviewee=text,
            assigned_to=text, created_by=text)["id"]
        try:
            # da_verificare: the item is also in the prerequisites and the open points.
            audit_checklist.update_item_assessment(
                eng_id, ref, status="da_verificare", finding_text=text, recommendation_text=text)
            return audit_checklist.generate_audit_relazione(eng_id)
        finally:
            audit_checklist.update_item_assessment(eng_id, ref, status="non_valutato")
            audit_checklist.delete_template_item(tpl_id, ref)

    def _in_english(self, page):
        token = ui_lang.set("en")
        try:
            return localize_html(page)
        finally:
            ui_lang.reset(token)

    def test_06_user_text_is_never_markup_in_the_report(self):
        probe = "<img src=x onerror=alert(1)>"
        page = self._report_with(probe)
        for name, out in (("it", page), ("en", self._in_english(page))):
            with self.subTest(lang=name):
                self.assertNotIn("<img", out.lower())
                # customer x3, interviewee, auditor, mode, section, 3 titles,
                # guidance, 2 findings, recommendation: shown, as text.
                self.assertEqual(14, html.unescape(out).lower().count(probe))

    def test_07_text_already_escaped_by_the_user_stays_text(self):
        # Translating decodes the entities: it must encode them again.
        page = self._in_english(self._report_with("&lt;img src=x&gt; l'utente"))
        self.assertNotIn("<img", page)
        self.assertNotIn("&lt;img", page)
        self.assertIn("&amp;lt;img src=x&amp;gt; l&#x27;utente", page)

    def test_08_english_report_translates_apostrophes_and_symbols(self):
        tpl = audit_checklist.get_template(audit_checklist.seed_default_template())
        eng_id = audit_checklist.create_engagement(customer_name="Cliente EN")["id"]
        # Each title shows in up to three places, each with its own separator.
        for item in tpl["items"]:
            audit_checklist.update_item_assessment(eng_id, item["ref"], status="da_verificare")
        page = self._in_english(audit_checklist.generate_audit_relazione(eng_id))
        shown = " ".join(html.unescape(re.sub(r"<[^>]*>", " ", page)).split())
        texts = {i[k] for i in tpl["items"] for k in ("title", "section_title", "guidance_why")
                 if i[k] in EN}
        self.assertTrue([t for t in texts if "'" in t])
        for text in texts:
            with self.subTest(text=text[:60]):
                self.assertIn(" ".join(EN[text].split()), shown)
                if EN[text] != text:
                    self.assertNotIn(f" {' '.join(text.split())} ", shown)
        for text in ("PREREQUISITES NOT MET", ": Status TO BE CHECKED",
                     "v1 (Firewall Maintenance Audit Checklist v1.0)"):
            self.assertIn(text, shown)
        # The stylesheet is not text: no entities in it.
        self.assertIn("font-family: 'Segoe UI'", page)


if __name__ == "__main__":
    unittest.main()
