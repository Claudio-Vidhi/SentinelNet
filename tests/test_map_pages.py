# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Pages of the 2D map (static/js/map-pages.js): runs the Node harness."""

import os
import shutil
import subprocess
import unittest

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestMapPages(unittest.TestCase):

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_harness(self):
        proc = subprocess.run([shutil.which("node"), os.path.join("tests", "js", "test_map_pages.mjs")],
                              capture_output=True, text=True, encoding="utf-8", cwd=_REPO_ROOT)
        self.assertEqual(0, proc.returncode, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
