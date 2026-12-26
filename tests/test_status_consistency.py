# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""A device that was never probed is not measurable, on every page; and the
page never relies on an inline handler its own CSP refuses to run."""
import os
import re
import shutil
import subprocess
import unittest
from unittest import mock

from core import core_engine
from routers.observability import _iface_state

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(BASE, *parts), encoding="utf-8") as fh:
        return fh.read()


class MapStatus(unittest.TestCase):
    def _status(self, node_status, scan):
        data = {"nodes": [{"id": "198.51.100.77", "group": "sede-a", "status": node_status}], "links": []}
        with mock.patch("services.ping_monitor.get_status", return_value={"devices": [{"ip": "198.51.100.77", "up": True}]
                                                                         if scan == "ping" else []}), \
             mock.patch("services.inventory_manager.get_detected_versions",
                        return_value={"198.51.100.77": {"status": scan}} if scan not in ("", "ping") else {}), \
             mock.patch("redundancy.service.redundancy_badges_by_ip", return_value={}):
            return core_engine._enrich_map_with_redundancy(data)["nodes"][0]["status"]

    def test_a_manual_device_stays_manual_whatever_was_stored(self):
        for scan in ("", "online", "offline", "ping"):
            with self.subTest(scan=scan):
                self.assertEqual(self._status("manual", scan), "manual")

    def test_a_probed_device_still_follows_the_scan(self):
        self.assertEqual(self._status("unknown", "offline"), "offline")
        self.assertEqual(self._status("unknown", "ping"), "online")


class AdminDownPort(unittest.TestCase):
    def test_shut_by_the_administrator_is_by_design(self):
        self.assertEqual(_iface_state({"link": "down", "admin_status": "down"}, 3), "by_design")
        self.assertEqual(_iface_state({"link": "down", "admin_status": "up"}, 3), "outage")
        self.assertEqual(_iface_state({"link": "down"}, 3), "outage")


class NoInlineHandlers(unittest.TestCase):
    def test_config_analyzer_has_none(self):
        self.assertIsNone(re.search(r'\son[a-z]+="', _read("static", "js", "config-analyzer.js")))


@unittest.skipUnless(shutil.which("node"), "node not available")
class ClientBuckets(unittest.TestCase):
    def test_inventory_home_and_map_agree(self):
        out = subprocess.run([shutil.which("node"), os.path.join(BASE, "tests", "js", "test_status_consistency.mjs")],
                             capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(out.returncode, 0, out.stderr)


if __name__ == "__main__":
    unittest.main()
