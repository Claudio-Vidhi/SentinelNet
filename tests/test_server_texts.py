# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""The server writes in Italian and answers in the language of the interface."""
import unittest

from fastapi.testclient import TestClient

import app_server
from core import server_texts
from core.server_texts import EN, localize, localize_html, source_text, to_english, ui_lang
from scripts.check_i18n_coverage import scan_server, server_texts_missing


class Table(unittest.TestCase):
    def test_every_server_message_has_its_english(self):
        self.assertEqual([], scan_server())

    def test_the_check_sees_a_new_message(self):
        src = "def f(x):\n    raise ValueError(f'Il dispositivo {x} non risponde.')\n"
        self.assertEqual(1, len(server_texts_missing(src, {})))
        self.assertEqual([], server_texts_missing(src, {"Il dispositivo {} non risponde."}))

    def test_both_languages_hold_the_same_values(self):
        for it, en in EN.items():
            with self.subTest(text=it[:60]):
                self.assertEqual(it.count("{}"), en.count("{}"))

    def test_values_land_in_their_place(self):
        self.assertEqual("Device 192.0.2.10 does not belong to tenant 'acme'.",
                         to_english("Apparato 192.0.2.10 non appartiene al tenant 'acme'."))
        # a value with braces or a backslash is text, not a pattern
        self.assertEqual(r"Invalid IP: a{}\1", to_english(r"IP non valido: a{}\1"))

    def test_joined_sentences_are_translated_one_by_one(self):
        self.assertEqual("no backup; no route", to_english("nessun backup; nessuna rotta"))

    def test_command_output_is_left_alone(self):
        text = "Dispositivo " + "x" * 5000 + " non trovato."
        self.assertEqual(text, to_english(text))


class Payloads(unittest.TestCase):
    def setUp(self):
        token = ui_lang.set("en")
        self.addCleanup(ui_lang.reset, token)

    def test_only_sentences_are_translated(self):
        data = {"error": "nessun backup", "hostname": "nessun backup", "warnings": ["nessun backup"]}
        self.assertEqual({"error": "no backup", "hostname": "nessun backup", "warnings": ["no backup"]},
                         localize(data))

    def test_italian_interface_is_untouched(self):
        ui_lang.set("it")
        data = {"error": "nessun backup"}
        self.assertIs(data, localize(data))

    def test_a_question_saved_unchanged_goes_back_to_italian(self):
        # The form shows the English text: saving it as is would change the
        # template for the Italian users too.
        title = "Hardening del sistema operativo dell'apparato di sicurezza"
        self.assertEqual(title, source_text(EN[title]))
        self.assertEqual("My own question", source_text("My own question"))

    def test_a_page_changes_its_text_not_its_markup(self):
        page = localize_html('<html lang="it"><p class="Media">Media</p><p>acme</p></html>')
        self.assertEqual('<html lang="en"><p class="Media">Medium</p><p>acme</p></html>', page)


class OverHttp(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app_server.app)

    def _login(self, lang):
        self.client.cookies.set("sentinelnet_lang", lang)
        r = self.client.post("/api/auth/login", json={"username": "nobody", "password": "wrong"})
        return r.json().get("detail", "")

    def test_the_cookie_chooses_the_language(self):
        it, en = self._login("it"), self._login("en")
        self.assertNotEqual(it, en)
        self.assertEqual(server_texts.to_english(it), en)


if __name__ == "__main__":
    unittest.main()
