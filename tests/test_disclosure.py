# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""One way to open a section, one way to pick among few options: no browser
triangle, and every .seg group keeps its name, its choice and its readers."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "templates" / "dashboard.html").read_text(encoding="utf-8")
CSS = (ROOT / "static" / "css" / "dashboard.css").read_text(encoding="utf-8")
JS = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "static" / "js").glob("*.js")}


class NoTriangles(unittest.TestCase):
    def test_the_native_marker_is_off_for_every_summary(self):
        self.assertRegex(CSS, r"(?m)^summary \{ list-style: none;")
        self.assertRegex(CSS, r"(?m)^summary::-webkit-details-marker \{ display: none; \}")

    def test_no_triangle_glyph_or_icon(self):
        for name, src in {"dashboard.html": HTML, "dashboard.css": CSS, **JS}.items():
            with self.subTest(file=name):
                self.assertIsNone(re.search(r"[▲▼▸▾►◄]|fa-caret-|fa-sort", src))


class SegmentedFilters(unittest.TestCase):
    GROUPS = re.findall(r'<div id="(\w+)" class="seg" role="radiogroup" ([^>]*)>(.*?)</div>', HTML, re.S)

    def test_each_group_is_named_and_has_one_choice(self):
        self.assertEqual(8, len(self.GROUPS))
        for gid, attrs, body in self.GROUPS:
            with self.subTest(group=gid):
                self.assertIn("aria-label", attrs)
                self.assertEqual(1, body.count(" checked>"))
                self.assertLessEqual(body.count("<input"), 4)
                self.assertEqual(body.count("<input"), body.count(f'name="{gid}"'))

    def test_nobody_reads_the_value_of_the_group_element(self):
        for gid, _, _ in self.GROUPS:
            for name, src in JS.items():
                with self.subTest(group=gid, file=name):
                    self.assertIsNone(re.search(rf"getElementById\('{gid}'\)\)*\??\.value", src))


class SameLine(unittest.TestCase):
    def test_notices_centre_their_text_on_the_button(self):
        self.assertRegex(CSS, r"(?m)^\.set-banner \{ display: flex; align-items: center;")
        self.assertIn('id="notifySmtpDisabledBanner" class="set-banner"', HTML)

    def test_showing_a_notice_does_not_undo_its_layout(self):
        for name in ("observability.js", "settings.js", "notifications.js"):
            with self.subTest(file=name):
                self.assertNotRegex(JS[name], r"if \(banner\) banner\.style\.display = '(block|flex)'")


if __name__ == "__main__":
    unittest.main()
