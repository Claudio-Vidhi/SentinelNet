# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Runs the self-test of services/visio_export.py (valid package, glued
cables with their formulas, one page per site), so the suite covers it."""

import os
import subprocess
import sys
import unittest

from services.visio_export import _edge_connector

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestVisioExportSelfTest(unittest.TestCase):

    def test_selftest(self):
        proc = subprocess.run([sys.executable, os.path.join("services", "visio_export.py")],
                              capture_output=True, text=True, cwd=_REPO_ROOT)
        self.assertEqual(0, proc.returncode, proc.stderr or proc.stdout)
        self.assertIn("OK (pages)", proc.stdout)

    def test_a_cable_with_bends_leaves_the_box_towards_its_first_bend(self):
        boxes = {"a": {"id": "a", "x": 0, "y": 0, "w": 100, "h": 40},
                 "b": {"id": "b", "x": 300, "y": 200, "w": 100, "h": 40}}
        got = _edge_connector({"source": "a", "target": "b", "bends": [(0, 100), (300, 100)]}, boxes)
        assert got
        self.assertEqual([[0, 20], [0, 100], [300, 100], [300, 180]], [list(p) for p in got["points"]])


if __name__ == "__main__":
    unittest.main()
