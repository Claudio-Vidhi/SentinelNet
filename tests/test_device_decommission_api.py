# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Bulk decommission / reactivate / delete routes: scope and existence are
checked for every pair before anything is written."""
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

import app_server
from routers.deps import CSRF_HEADER
from security import security_manager, user_manager
from services import inventory_manager, location_manager, probe_manager

H = {CSRF_HEADER: "1"}
PW = "PasswordSicura1!"
A10 = {"ip": "192.0.2.10", "tenant": "tenant-a"}
B20 = {"ip": "192.0.2.20", "tenant": "tenant-b"}


class _Isolated(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="decom_api_")
        for const, name in (("HOSTS_CSV", "network_hosts.csv"),):
            p = patch.object(inventory_manager, const, os.path.join(tmp, name))
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(user_manager, "USERS_JSON", os.path.join(tmp, "users.json"))
        p.start()
        self.addCleanup(p.stop)
        from services import location_manager
        security_manager._failed_attempts.clear()
        inventory_manager.save_groups({"tenant-a": {"description": ""},
                                       "tenant-b": {"description": ""}})
        self.loc_a = location_manager.create_location("tenant-a", "Sede A")
        self.loc_b = location_manager.create_location("tenant-b", "Sede B")
        locs = {"tenant-a": self.loc_a["id"], "tenant-b": self.loc_b["id"]}
        for ip, tenant in (("192.0.2.10", "tenant-a"), ("192.0.2.20", "tenant-a"),
                           ("192.0.2.20", "tenant-b")):
            inventory_manager.add_or_update_device(ip, "cisco", "custom", "u", "p", "", tenant,
                                                   location=locs[tenant])
        user_manager.create_user("adm", PW, role="admin")
        user_manager.create_user("op", PW, role="operator", groups=["tenant-a"])
        user_manager.create_user("view", PW, role="viewer")

    def _as(self, name):
        c = TestClient(app_server.app, raise_server_exceptions=False)
        r = c.post("/api/auth/login", json={"username": name, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        c.headers.update(H)
        return c

    def active(self):
        return sorted(inventory_manager.device_pair(d) for d in inventory_manager.get_all_devices())


class TestRoutes(_Isolated):
    def test_round_trip(self):
        adm = self._as("adm")
        r = adm.post("/api/devices/decommission", json={"devices": [A10, B20]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["count"], 2)
        listed = adm.get("/api/devices/decommissioned").json()["devices"]
        self.assertEqual(sorted(d["IP"] for d in listed), ["192.0.2.10", "192.0.2.20"])
        self.assertTrue(all("Password" not in d for d in listed))
        r = adm.post("/api/devices/reactivate", json={"devices": [A10]})
        self.assertEqual(r.status_code, 200, r.text)
        r = adm.post("/api/devices/delete", json={"devices": [A10, B20]})
        self.assertEqual(r.json()["count"], 2)
        self.assertEqual(self.active(), [("tenant-a", "192.0.2.20")])
        self.assertEqual(inventory_manager.get_decommissioned_devices(), [])

    def test_scoped_operator_out_of_scope_pair_changes_nothing(self):
        r = self._as("op").post("/api/devices/decommission", json={"devices": [A10, B20]})
        self.assertEqual(r.status_code, 403, r.text)
        self.assertEqual(len(self.active()), 3)

    def test_scoped_list_hides_other_tenants(self):
        self._as("adm").post("/api/devices/decommission", json={"devices": [A10, B20]})
        listed = self._as("op").get("/api/devices/decommissioned").json()["devices"]
        self.assertEqual([d["Group"] for d in listed], ["tenant-a"])

    def test_viewer_cannot_act(self):
        r = self._as("view").post("/api/devices/delete", json={"devices": [A10]})
        self.assertEqual(r.status_code, 403, r.text)
        self.assertEqual(len(self.active()), 3)

    def test_unknown_pair_is_404_and_changes_nothing(self):
        r = self._as("adm").post("/api/devices/decommission",
                                 json={"devices": [A10, {"ip": "192.0.2.99", "tenant": "tenant-a"}]})
        self.assertEqual(r.status_code, 404, r.text)
        self.assertEqual(len(self.active()), 3)

    def test_reactivate_needs_a_decommissioned_pair(self):
        r = self._as("adm").post("/api/devices/reactivate", json={"devices": [A10]})
        self.assertEqual(r.status_code, 404, r.text)

    def test_limits(self):
        adm = self._as("adm")
        self.assertEqual(adm.post("/api/devices/delete", json={"devices": []}).status_code, 422)
        many = [{"ip": "192.0.2.1", "tenant": "tenant-a"}] * 1001
        self.assertEqual(adm.post("/api/devices/delete", json={"devices": many}).status_code, 422)


class TestSameIpInTwoTenants(_Isolated):
    """192.0.2.20 exists in tenant-a and tenant-b: every write must land on the
    one the permission check was made on."""

    def row(self, tenant, ip="192.0.2.20"):
        return next(d for d in inventory_manager.get_all_devices()
                    if inventory_manager.device_pair(d) == (tenant, ip))

    def test_scoped_delete_leaves_the_other_tenant(self):
        r = self._as("op").post("/api/delete-device", json={"ip": "192.0.2.20"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.active(), [("tenant-a", "192.0.2.10"), ("tenant-b", "192.0.2.20")])

    def test_unscoped_delete_needs_the_tenant(self):
        adm = self._as("adm")
        self.assertEqual(adm.post("/api/delete-device", json={"ip": "192.0.2.20"}).status_code, 409)
        self.assertEqual(len(self.active()), 3)
        self.assertEqual(adm.post("/api/delete-device", json=B20).status_code, 200)
        self.assertEqual(self.active(), [("tenant-a", "192.0.2.10"), ("tenant-a", "192.0.2.20")])
        self.assertEqual(adm.post("/api/delete-device", json={"ip": "192.0.2.99"}).status_code, 404)

    def test_rename_and_probe_reach_the_named_tenant(self):
        adm = self._as("adm")
        probe = probe_manager.create_probe("same-ip-test", "agent")[0]["id"]
        self.assertEqual(adm.post("/api/rename-device", json={**B20, "hostname": "sw-b"}).status_code, 200)
        r = adm.post("/api/reassign-device-probe", json={**B20, "new_probe": probe})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((self.row("tenant-b")["Hostname"], self.row("tenant-b")["Probe"]), ("sw-b", probe))
        self.assertNotEqual(self.row("tenant-a")["Hostname"], "sw-b")
        self.assertNotEqual(self.row("tenant-a")["Probe"], probe)

    def test_identity_goes_to_the_visible_tenant_only(self):
        url, body = "/api/identities/default/assign", {"identity_id": "default", "ips": ["192.0.2.20"]}
        r = self._as("adm").post(url, json=body).json()
        self.assertEqual((r["assigned"], r["skipped"][0]["reason"]), ([], "ambiguous"))
        r = self._as("op").post(url, json=body)
        self.assertEqual(r.json()["assigned"], ["192.0.2.20"], r.text)
        self.assertEqual(self.row("tenant-a")["Profile"], "default")
        self.assertEqual(self.row("tenant-b")["Profile"], "custom")

    def test_scoped_user_can_add_an_ip_another_tenant_has(self):
        inventory_manager.delete_device("192.0.2.20", "tenant-a")
        r = self._as("op").post("/api/add-device", json={
            "ip": "192.0.2.20", "vendor": "cisco", "profile": "default", "group": "tenant-a",
            "location": self.loc_a["id"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(self.active()), 3)

    def test_creating_an_existing_tenant_does_not_reset_it(self):
        inventory_manager.update_group("tenant-b", "Beta", "note")
        for name in ("tenant-b", " tenant-b ", "Beta"):
            self.assertEqual(self._as("op").post("/api/groups", json={"name": name}).status_code, 409, name)
        self.assertEqual(self._as("op").post("/api/groups", json={"name": "  "}).status_code, 400)
        self.assertEqual(inventory_manager.get_all_groups()["tenant-b"], {"description": "note", "name": "Beta"})


class TestSameIpScanState(_Isolated):
    """Scan results and device actions on an IP two tenants own."""

    IP = "192.0.2.20"

    def setUp(self):
        super().setUp()
        p = patch.object(inventory_manager, "VERSION_DATA_FILE",
                         os.path.join(tempfile.mkdtemp(prefix="scan_"), "detected.json"))
        p.start()
        self.addCleanup(p.stop)

    def scan(self, tenant):
        return inventory_manager.detected_for(
            inventory_manager.get_detected_versions(), self.IP, tenant)

    def test_results_do_not_mix(self):
        up = inventory_manager.update_version_inventory
        up(self.IP, "cisco", "1.0", "online", model="M-A", serial="S-A", tenant="tenant-a")
        self.assertEqual(self.scan("tenant-b"), {})
        up(self.IP, "cisco", "2.0", "offline", tenant="tenant-b")
        self.assertEqual((self.scan("tenant-a")["version"], self.scan("tenant-a")["serial"]), ("1.0", "S-A"))
        self.assertEqual(self.scan("tenant-b")["version"], "2.0")
        self.assertNotIn("S-A", str(self.scan("tenant-b")))

        seen = self._as("adm").get("/api/local-devices").json()["detected_versions"]
        self.assertEqual(seen["tenant-a|" + self.IP]["status"], "online")
        self.assertEqual(seen["tenant-b|" + self.IP]["status"], "offline")
        r = self._as("op").get("/api/local-devices")
        self.assertEqual(r.json()["detected_versions"][self.IP]["version"], "1.0")
        self.assertNotIn("tenant-b", str(r.json()["detected_versions"]))
        self.assertNotIn("by_tenant", r.text)

    def test_result_saved_before_the_split_is_nobodys(self):
        inventory_manager.safe_json_write(inventory_manager.VERSION_DATA_FILE, {
            self.IP: {"version": "1.0", "status": "online"},
            "192.0.2.10": {"version": "3.0", "status": "online"}})
        self.assertEqual(self.scan("tenant-a"), {})
        versions = inventory_manager.get_detected_versions()
        self.assertEqual(inventory_manager.detected_for(versions, "192.0.2.10", "tenant-a")["version"], "3.0")

    def test_result_follows_a_device_to_its_new_tenant(self):
        inventory_manager.delete_device(self.IP, "tenant-b")
        inventory_manager.update_version_inventory(self.IP, "cisco", "1.0", tenant="tenant-a")
        r = self._as("adm").post("/api/reassign-device", json={
            "ip": self.IP, "tenant": "tenant-a", "new_group": "tenant-b", "new_location": self.loc_b["id"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.scan("tenant-b")["version"], "1.0")

    def test_ping_updates_the_named_device(self):
        from core import net_ssh
        adm = self._as("adm")
        with patch("collectors.network_scanner._ping", return_value=True), \
             patch.object(net_ssh, "host_key_scope", return_value=(None, "x")):
            self.assertEqual(adm.get(f"/api/ping/{self.IP}").status_code, 409)
            self.assertEqual(adm.get(f"/api/ping/{self.IP}?tenant=tenant-b").status_code, 200)
            self.assertEqual((self.scan("tenant-a"), self.scan("tenant-b")["status"]), ({}, "online"))
            r = adm.post("/api/ping-check", json={"devices": [{"ip": self.IP, "tenant": "tenant-a"}]})
        self.assertEqual(r.json()["results"], {"tenant-a|" + self.IP: True})

    def test_triage_reaches_the_named_device(self):
        from routers import triage
        with patch.object(triage.core_engine, "run_backup_and_triage",
                          return_value={"status": "success"}) as run:
            r = self._as("adm").post(f"/api/triage/{self.IP}?tenant=tenant-b")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(run.call_args.args[0]["Group"], "tenant-b")

    def test_bulk_commands_reach_the_named_device(self):
        from routers import commands
        body = {"commands": "show version", "mode": "exec"}
        adm = self._as("adm")
        with patch.object(commands.threading, "Thread") as thread:
            self.assertEqual(adm.post("/api/bulk-command", json={**body, "ips": [self.IP]}).status_code, 409)
            thread.assert_not_called()
            for who, tenant in ((adm, "tenant-a"), (adm, "tenant-b")):
                r = who.post("/api/bulk-command", json={**body, "devices": [{"ip": self.IP, "tenant": tenant}]})
                self.assertEqual(r.status_code, 200, r.text)
                self.assertEqual([d["Group"] for d in thread.call_args.kwargs["args"][2]], [tenant])
            r = self._as("op").post("/api/bulk-command", json={**body, "ips": [self.IP]})
            self.assertEqual([d["Group"] for d in thread.call_args.kwargs["args"][2]], ["tenant-a"], r.text)

    def test_terminal_opens_the_named_device(self):
        from routers import commands
        adm = self._as("adm")

        def first_message(query):
            token = adm.post("/api/ws-token").json()["ws_token"]
            with adm.websocket_connect(f"/api/ws-terminal/{self.IP}{query}") as ws:
                ws.send_text(token)
                ws.receive_text()  # "resolving..."
                return ws.receive_text()

        self.assertIn("tenant-b", first_message(""))  # ambiguous: names both and closes
        with patch.object(commands.core_engine, "get_device_credentials",
                          side_effect=commands.core_engine.CredentialResolveError("stop")) as creds:
            self.assertIn("stop", first_message("?tenant=tenant-b"))
        self.assertEqual(creds.call_args.args[0]["Group"], "tenant-b")

    def test_ssh_uses_the_bastion_of_the_named_device(self):
        from core import core_engine, net_ssh
        rows = inventory_manager.get_all_devices()
        for d in rows:
            if d["Group"] == "tenant-b":
                d["Probe"] = "bastion-b"
        inventory_manager.write_devices(rows)
        with patch.object(probe_manager, "get_probe", side_effect=lambda p: {
                "id": p, "mode": "jump" if p == "bastion-b" else "central", "jump_host": "198.51.100.1"}), \
             patch.object(net_ssh, "jump_channel", side_effect=OSError("tunnel")) as tunnel, \
             patch.object(net_ssh, "_scan_host_key", side_effect=OSError("direct")) as direct:
            for d in rows:
                if d["IP"] == self.IP:
                    core_engine.send_custom_command(d, "show version")
        self.assertEqual([c.args[0]["id"] for c in tunnel.call_args_list], ["bastion-b"])
        self.assertEqual(direct.call_count, 1)

    def test_backup_download_stays_in_the_tenant(self):
        from routers import backup
        root = tempfile.mkdtemp(prefix="bk_")
        for i, tenant in enumerate(("tenant-a", "tenant-b")):
            os.makedirs(os.path.join(root, tenant))
            path = os.path.join(root, tenant, f"sw-{self.IP}.txt")
            with open(path, "w") as f:
                f.write(tenant)
            os.utime(path, (i + 1, i + 1))
        with patch.object(backup.core_engine, "BACKUP_FOLDER", root):
            adm, op = self._as("adm"), self._as("op")
            for tenant in ("tenant-a", "tenant-b"):
                r = adm.get(f"/api/download-backup/{self.IP}?tenant={tenant}")
                self.assertEqual(r.text, tenant)
            self.assertEqual(op.get(f"/api/download-backup/{self.IP}").text, "tenant-a")
            self.assertEqual(op.get(f"/api/download-backup/{self.IP}?tenant=tenant-b").status_code, 403)


class TestVendorRegistry(_Isolated):
    def setUp(self):
        super().setUp()
        p = patch.object(inventory_manager, "VENDORS_FILE",
                         os.path.join(tempfile.mkdtemp(prefix="vendors_"), "vendors.json"))
        p.start()
        self.addCleanup(p.stop)

    def test_custom_vendor_round_trip(self):
        from drivers.registry import driver_name_for
        adm = self._as("adm")
        r = adm.post("/api/vendors", json={"name": " Acme ", "driver": "cisco_ios"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(driver_name_for("acme"), "cisco_ios")
        self.assertFalse(adm.get("/api/vendors").json()["acme"]["builtin"])
        rows = inventory_manager.get_all_devices()
        rows[0]["Vendor"] = "acme"
        inventory_manager.write_devices(rows)
        self.assertEqual(adm.post("/api/vendors/delete", json={"name": "acme"}).status_code, 409)
        rows[0]["Vendor"] = "cisco"
        inventory_manager.write_devices(rows)
        self.assertEqual(adm.post("/api/vendors/delete", json={"name": "acme"}).status_code, 200)
        self.assertNotIn("acme", adm.get("/api/vendors").json())

    def test_refused_entries(self):
        adm = self._as("adm")
        for name, driver in (("acme", "mikrotik_routeros"), ("cisco", "hp_procurve"),
                             ("nexus", "cisco_ios"), ("auto", "cisco_ios"), ("../x", "cisco_ios")):
            self.assertEqual(adm.post("/api/vendors", json={"name": name, "driver": driver}).status_code,
                             400, name)
        self.assertEqual(adm.post("/api/vendors/delete", json={"name": "juniper"}).status_code, 400)
        self.assertEqual(self._as("op").post(
            "/api/vendors", json={"name": "acme", "driver": "cisco_ios"}).status_code, 403)

    def test_overridden_builtin_can_be_restored(self):
        inventory_manager.save_vendors({"juniper": {"driver": "missing"}})
        adm = self._as("adm")
        self.assertTrue(adm.get("/api/vendors").json()["juniper"]["overridden"])
        self.assertEqual(adm.post("/api/vendors/delete", json={"name": "juniper"}).status_code, 200)
        self.assertEqual(adm.get("/api/vendors").json()["juniper"],
                         {"driver": "juniper_junos", "builtin": True, "overridden": False})

    def test_ui_can_name_every_driver(self):
        # The dialog lists drivers by the builtin vendor that uses them.
        from drivers.registry import DRIVER_REGISTRY
        self.assertEqual({m["driver"] for m in inventory_manager.default_vendors().values()},
                         set(DRIVER_REGISTRY))


class TestGuardOverHttp(_Isolated):
    def test_reassign_onto_a_decommissioned_pair_is_400(self):
        adm = self._as("adm")
        adm.post("/api/devices/decommission", json={"devices": [B20]})
        r = adm.post("/api/reassign-device", json={"ip": "192.0.2.20", "new_group": "tenant-b", "new_location": self.loc_b["id"]})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("riattivalo", r.json()["detail"])

    def test_promote_onto_a_decommissioned_pair_is_400(self):
        adm = self._as("adm")
        adm.post("/api/devices/decommission", json={"devices": [A10]})
        r = adm.post("/api/promote-device",
                     json={"node_id": "n1", "ip": "192.0.2.10", "group": "tenant-a", "location": self.loc_a["id"]})
        self.assertEqual(r.status_code, 400, r.text)

    def test_csv_import_reports_the_decommissioned_row_and_imports_the_rest(self):
        adm = self._as("adm")
        adm.post("/api/devices/decommission", json={"devices": [A10]})
        csv_data = ("IP,Vendor,Group,Location\n"
                    f"192.0.2.10,cisco,tenant-a,{self.loc_a['id']}\n"
                    f"192.0.2.30,cisco,tenant-a,{self.loc_a['id']}\n")
        r = adm.post("/api/import-csv", json={"csv_data": csv_data})
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["imported"], ["192.0.2.30"])
        self.assertEqual([f["ip"] for f in body["failed"]], ["192.0.2.10"])


class TestOtherWriters(_Isolated):
    def test_agent_push_skips_decommissioned_devices(self):
        # The agent never deletes local rows: it keeps pushing a device the
        # operator decommissioned. That must not 500 the whole push, nor bring
        # the device back (also not under Generale when the agent sends no group).
        d = tempfile.mkdtemp(prefix="decom_agent_")
        p = patch.object(probe_manager, "PROBES_JSON", os.path.join(d, "probes.json"))
        p.start()
        self.addCleanup(p.stop)
        probe, token = probe_manager.create_probe("Lab", "agent")
        location_manager.create_location("tenant-a", "Lab Sede", probe=probe["id"])
        self._as("adm").post("/api/devices/decommission", json={"devices": [A10]})
        devices = [{"ip": "192.0.2.10", "group": "tenant-a"},
                   {"ip": "192.0.2.10", "group": ""},
                   {"ip": "192.0.2.40", "group": "tenant-a"}]
        c = TestClient(app_server.app, raise_server_exceptions=False)
        r = c.post("/api/agent/inventory", json={"devices": devices},
                   headers={"X-Probe-Id": probe["id"], "X-Probe-Token": token})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["updated"], 1)
        active = self.active()
        self.assertNotIn(("tenant-a", "192.0.2.10"), active)
        self.assertNotIn(("Generale", "192.0.2.10"), active)
        self.assertIn(("tenant-a", "192.0.2.40"), active)

    def test_tenant_with_decommissioned_devices_cannot_be_deleted(self):
        adm = self._as("adm")
        adm.post("/api/devices/decommission", json={"devices": [B20]})
        r = adm.post("/api/groups/delete", json={"name": "tenant-b"})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("tenant-b", inventory_manager.get_all_groups())
        self.assertFalse(inventory_manager.delete_group("tenant-b"))


if __name__ == "__main__":
    unittest.main()
