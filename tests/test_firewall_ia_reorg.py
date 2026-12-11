# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify Proposal B firewall IA reorganization: markup placement and RBAC gates."""
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("SENTINELNET_DATA_DIR",
                      tempfile.mkdtemp(prefix="sentinelnet_fwia_"))

from fastapi.testclient import TestClient  # noqa: E402

import app_server  # noqa: E402
from security import security_manager, user_manager  # noqa: E402

TAB_DENIED = "Funzionalita' non abilitata per questo utente."

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts) -> str:
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as f:
        return f.read()


class TestFirewallIaMarkup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = _read("templates", "dashboard.html")

    def _slice(self, start_marker: str, end_marker: str) -> str:
        s = self.html.index(start_marker)
        e = self.html.index(end_marker, s)
        return self.html[s:e]

    def test_hygiene_moved_from_flows_to_netsec_audit(self):
        flows = self._slice('<div id="tab-flows"', '<div id="tab-config"')
        self.assertNotIn('id="trafPill-hygiene"', flows)
        self.assertNotIn('id="trafPane-hygiene"', flows)

        audit = self._slice('<div id="tab-netsec-audit"', '<!-- End #tab-netsec-audit -->')
        self.assertIn('id="subtabBtnHygiene"', audit)
        self.assertIn('id="netsecSubtabHygiene"', audit)
        self.assertIn('id="trafHygBody"', audit)

    def test_live_troubleshooting_moved_to_tab_fw_live_inside_nav_routes(self):
        nav_line = self._slice('id="navRoutes"', '>')
        self.assertIn("tab-fw-live", nav_line)

        fw_live = self._slice('<div id="tab-fw-live"', '<!-- End #tab-fw-live -->')
        for elem_id in (
            'id="fgtLiveTargetSelect"',
            'id="btnFgtLiveConnect"',
            'id="fgtForm-policyLookup"',
            'id="fgtForm-sessions"',
            'id="fgtForm-logs"',
            'id="fgtForm-clientDiagnosis"',
            'id="btnFgtSessionKill"',
            'id="btnFgtSnifferCli"',
        ):
            self.assertIn(elem_id, fw_live)
        kill_btn = fw_live[fw_live.index('id="btnFgtSessionKill"') - 60:fw_live.index('id="btnFgtSessionKill"') + 60]
        self.assertIn("requires-write", kill_btn)

    def test_fortigate_tab_slimmed_to_readonly_state_for_operators(self):
        nav_fgt = self._slice('id="navFortigate"', '</button>')
        self.assertNotIn("requires-admin", nav_fgt)

        fgt = self._slice('<div id="tab-fortigate"', '<!-- TAB: Notifiche Email -->')
        for removed_id in (
            'id="fgtSub-traffic"',
            'id="fgtPane-traffic"',
            'id="fgtPill-policyLookup"',
            'id="fgtPill-advisor"',
            'id="fgtPill-clientDiagnosis"',
        ):
            self.assertNotIn(removed_id, fgt)

        self.assertIn('id="fgtPill-deviceInventory"', fgt)
        for admin_id in ('id="btnFgtManageTargets"', 'id="fgtSub-settings"', 'id="fgtPill-admins"'):
            idx = fgt.index(admin_id)
            self.assertIn("requires-admin", fgt[max(0, idx - 80):idx + 80])


class TestFirewallIaRbacAndTabs(unittest.TestCase):
    PW = "PasswordSicura1!"

    @classmethod
    def setUpClass(cls):
        cls._orig_users = user_manager.USERS_JSON
        user_manager.USERS_JSON = os.path.join(
            tempfile.mkdtemp(prefix="fwia_users_"), "users.json")

    @classmethod
    def tearDownClass(cls):
        user_manager.USERS_JSON = cls._orig_users

    def setUp(self):
        for u in user_manager.list_users():
            user_manager.delete_user(u["username"])
        security_manager._failed_attempts.clear()
        user_manager.create_user("op", self.PW, role="operator")
        user_manager.create_user("audit_only", self.PW, role="operator")
        user_manager.set_allowed_tabs("audit_only", ["tab-netsec-audit"])

    def _as(self, name: str) -> TestClient:
        c = TestClient(app_server.app, raise_server_exceptions=False)
        r = c.post("/api/auth/login", json={"username": name, "password": self.PW})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def test_operator_can_list_fortigate_targets_without_tokens(self):
        targets = [{"ip": "192.0.2.10", "name": "fw-edge-01", "port": 443,
                    "verify_tls": False, "active": True}]
        with mock.patch("routers.fortigate.fortigate_service.list_targets",
                        return_value=targets), \
             mock.patch("routers.fortigate.devices_in_scope",
                        return_value=[{"IP": "192.0.2.10", "Group": "G1"}]):
            op = self._as("op")
            r = op.get("/api/fortigate/targets")
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertEqual(len(body), 1)
            self.assertEqual(body[0]["ip"], "192.0.2.10")
            self.assertNotIn("token", body[0])

    def test_hygiene_reachable_with_only_netsec_audit_tab(self):
        c = self._as("audit_only")
        with mock.patch("routers.firewall_traffic.devices_in_scope", return_value=[]):
            r = c.get("/api/firewall-traffic/hygiene")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotEqual(r.json().get("detail"), TAB_DENIED)

    def test_live_sessions_reachable_with_tab_fw_live(self):
        user_manager.set_allowed_tabs("audit_only", ["tab-fw-live"])
        c = self._as("audit_only")
        from routers.deps import CSRF_HEADER
        r = c.post("/api/fortigate/192.0.2.10/sessions",
                   json={"count": 10}, headers={CSRF_HEADER: "1"})
        self.assertNotEqual(r.json().get("detail"), TAB_DENIED)
