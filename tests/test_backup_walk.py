# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Fleet-wide analyses walk the backup folder once, not once per device, and
the analysis memo holds more devices than one pass visits."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from ai import config_analyzer
from core import backup_store, core_engine
from services import inventory_manager

TENANT = "sede-a"


class BackupWalk(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="sentinelnet_walk_")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.dir = os.path.join(self.root, TENANT, "cisco")
        os.makedirs(self.dir)
        p = mock.patch.object(core_engine, "BACKUP_FOLDER", self.root)
        p.start()
        self.addCleanup(p.stop)
        config_analyzer._analyze_device_at.cache_clear()
        self.addCleanup(config_analyzer._analyze_device_at.cache_clear)

    def _write(self, name, mtime=None):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("version 15.2\nhostname switch-01\nend\n")
        if mtime is not None:
            os.utime(path, (mtime, mtime))
        return path

    def _find(self, ip):
        return config_analyzer._find_freshest_backup(ip, TENANT)[0]

    def test_every_file_name_form_is_found(self):
        dash = self._write("core-sw_01-192.0.2.1.txt")
        underscore = self._write("cisco_192.0.2.2.txt")
        bare = self._write("192.0.2.3.txt")
        self._write("switch-1192.0.2.4.txt")       # another address
        self._write("switch-192.0.2.5.json")       # not a backup
        for shared in (False, True):
            with self.subTest(shared=shared):
                with backup_store.single_backup_walk() if shared else mock.MagicMock():
                    self.assertEqual(self._find("192.0.2.1"), dash)
                    self.assertEqual(self._find("192.0.2.2"), underscore)
                    self.assertEqual(self._find("192.0.2.3"), bare)
                    self.assertIsNone(self._find("192.0.2.4"))
                    self.assertIsNone(self._find("192.0.2.5"))

    def test_the_freshest_copy_wins(self):
        self._write("old-192.0.2.1.txt", 100)
        new = self._write("new-192.0.2.1.txt", 200)
        with backup_store.single_backup_walk():
            self.assertEqual(self._find("192.0.2.1"), new)

    def test_the_listing_does_not_outlive_the_block(self):
        with backup_store.single_backup_walk():
            self.assertIsNone(self._find("192.0.2.1"))
        path = self._write("switch-01-192.0.2.1.txt")
        self.assertEqual(self._find("192.0.2.1"), path)
        with backup_store.single_backup_walk():
            self.assertEqual(self._find("192.0.2.1"), path)

    def test_fleet_analysis_walks_once_and_the_second_pass_is_all_hits(self):
        devices = [{"IP": f"192.0.2.{i}", "Group": TENANT, "Vendor": "cisco"}
                   for i in range(1, 201)]
        for d in devices:
            self._write(f"switch-{d['IP']}.txt")
        with mock.patch.object(inventory_manager, "get_all_devices", return_value=devices), \
             mock.patch.object(backup_store, "_backup_index",
                               wraps=backup_store._backup_index) as walk:
            first = config_analyzer.analyze_all()
            self.assertEqual(walk.call_count, 1)
            second = config_analyzer.analyze_all()
        self.assertEqual(len(first["devices"]), 200)
        self.assertEqual(second, first)
        info = config_analyzer._analyze_device_at.cache_info()
        self.assertEqual((info.hits, info.misses), (200, 200))

    def test_the_fleet_response_is_serialized_by_the_handler(self):
        # A plain dict would be converted by FastAPI on the event loop.
        from fastapi import Response
        from routers import analyzer
        with mock.patch.object(inventory_manager, "get_all_devices", return_value=[]), \
             mock.patch.object(analyzer, "user_group_scope", return_value=None):
            answer = analyzer.config_analyzer_all(group="all", current_user={})
        self.assertIsInstance(answer, Response)
        self.assertEqual(bytes(answer.body), b'{"devices":[]}')

    def test_reading_the_history_creates_no_folder(self):
        from services import cve_intel
        from services.config_drift import history
        device = {"IP": "192.0.2.1", "Group": "sede-mai-vista", "Vendor": "cisco"}
        with mock.patch.object(backup_store, "BACKUP_FOLDER", self.root):
            self.assertEqual(history.list_versions(device), [])
            self.assertEqual(cve_intel.load(device), {})
            self.assertFalse(os.path.exists(os.path.join(self.root, "sede-mai-vista")))
            self.assertTrue(history.record_version(device, "hostname switch-01\n"))
            self.assertEqual(len(history.list_versions(device)), 1)


if __name__ == "__main__":
    unittest.main()
