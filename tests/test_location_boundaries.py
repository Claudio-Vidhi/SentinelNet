# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Boundary tests: every device created or moved requires an organization and a location."""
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


class _Isolated(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="loc_bound_")
        for const, name in (
            ("HOSTS_CSV", "network_hosts.csv"),
        ):
            p = patch.object(inventory_manager, const, os.path.join(tmp, name))
            p.start()
            self.addCleanup(p.stop)
        for mod, const, name in (
            (probe_manager, "PROBES_JSON", "probes.json"),
            (user_manager, "USERS_JSON", "users.json"),
        ):
            p = patch.object(mod, const, os.path.join(tmp, name))
            p.start()
            self.addCleanup(p.stop)

        security_manager._failed_attempts.clear()
        inventory_manager.save_groups({"acme": {"description": ""}, "beta": {"description": ""}})
        self.loc_acme = location_manager.create_location("acme", "Milano")
        self.loc_beta = location_manager.create_location("beta", "Roma")
        user_manager.create_user("adm", PW, role="admin")

    def _as(self, name):
        c = TestClient(app_server.app, raise_server_exceptions=False)
        r = c.post("/api/auth/login", json={"username": name, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        c.headers.update(H)
        return c


class TestLocationBoundaries(_Isolated):
    def test_add_device_requires_valid_location(self):
        adm = self._as("adm")
        # Missing location
        r = adm.post("/api/add-device", json={
            "ip": "192.0.2.10", "vendor": "cisco", "profile": "custom",
            "group": "acme", "location": "",
        })
        self.assertEqual(r.status_code, 400, r.text)

        # Foreign location (belongs to beta, group is acme)
        r = adm.post("/api/add-device", json={
            "ip": "192.0.2.10", "vendor": "cisco", "profile": "custom",
            "group": "acme", "location": self.loc_beta["id"],
        })
        self.assertEqual(r.status_code, 400, r.text)

        # Right location
        r = adm.post("/api/add-device", json={
            "ip": "192.0.2.10", "vendor": "cisco", "profile": "custom",
            "group": "acme", "location": self.loc_acme["id"],
        })
        self.assertEqual(r.status_code, 200, r.text)
        dev = inventory_manager.get_all_devices()[0]
        self.assertEqual(dev["Location"], self.loc_acme["id"])

    def test_reassign_device_requires_location_in_target_group(self):
        adm = self._as("adm")
        inventory_manager.add_or_update_device(
            "192.0.2.10", "cisco", "custom", "u", "p", "", "acme", location=self.loc_acme["id"]
        )
        # Reassign to beta without new_location
        r = adm.post("/api/reassign-device", json={
            "ip": "192.0.2.10", "new_group": "beta", "new_location": "",
        })
        self.assertEqual(r.status_code, 400, r.text)

        # Reassign to beta with foreign location (acme's location)
        r = adm.post("/api/reassign-device", json={
            "ip": "192.0.2.10", "new_group": "beta", "new_location": self.loc_acme["id"],
        })
        self.assertEqual(r.status_code, 400, r.text)

        # Reassign with valid target location
        r = adm.post("/api/reassign-device", json={
            "ip": "192.0.2.10", "new_group": "beta", "new_location": self.loc_beta["id"],
        })
        self.assertEqual(r.status_code, 200, r.text)
        dev = inventory_manager.get_all_devices()[0]
        self.assertEqual((dev["Group"], dev["Location"]), ("beta", self.loc_beta["id"]))

    def test_import_csv_validates_location_column(self):
        adm = self._as("adm")
        csv_data = (
            "IP,Vendor,Group,Sede\n"
            f"192.0.2.1,cisco,acme,{self.loc_acme['id']}\n"
            "192.0.2.2,cisco,acme,\n"
            f"192.0.2.3,cisco,acme,{self.loc_beta['id']}\n"
        )
        r = adm.post("/api/import-csv", json={"csv_data": csv_data})
        self.assertEqual(r.status_code, 200, r.text)
        res = r.json()
        self.assertEqual(res["imported"], ["192.0.2.1"])
        self.assertEqual(len(res["failed"]), 2)
        failed_rows = [f["row"] for f in res["failed"]]
        self.assertEqual(failed_rows, [3, 4])

    def test_import_csv_takes_the_location_by_name_and_its_probe(self):
        probe, _ = probe_manager.create_probe("Lab", "agent")
        location_manager.update_location(self.loc_acme["id"], probe=probe["id"])
        adm = self._as("adm")
        r = adm.post("/api/import-csv", json={"csv_data": "IP,Vendor,Group,Sede\n192.0.2.1,cisco,acme,MILANO\n"})
        self.assertEqual(r.json()["imported"], ["192.0.2.1"], r.text)
        dev = inventory_manager.get_all_devices()[0]
        # A new device without a Probe column takes its location's default.
        self.assertEqual((dev["Location"], dev["Probe"]), (self.loc_acme["id"], probe["id"]))

    def test_agent_push_location_resolution(self):
        probe, token = probe_manager.create_probe("Agent-Lab", "agent")
        client = TestClient(app_server.app)
        h = {"X-Probe-Id": probe["id"], "X-Probe-Token": token}

        # Case 1: no candidate locations in acme for this probe
        r = client.post("/api/agent/inventory", headers=h, json={
            "devices": [{"ip": "192.0.2.50", "vendor": "cisco", "group": "acme"}]
        })
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(inventory_manager.get_all_devices()), 0)
        self.assertEqual(probe_manager.get_probe(probe["id"])["unlocated_devices"], 1)

        # Case 2: exactly one candidate location in acme
        loc_lab = location_manager.create_location("acme", "Lab-Loc", probe=probe["id"])
        r = client.post("/api/agent/inventory", headers=h, json={
            "devices": [{"ip": "192.0.2.50", "vendor": "cisco", "group": "acme"}]
        })
        self.assertEqual(r.status_code, 200, r.text)
        devs = inventory_manager.get_all_devices()
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["Location"], loc_lab["id"])

        # Case 3: existing device keeps its location even if another candidate exists
        location_manager.create_location("acme", "Lab-Loc-2", probe=probe["id"])
        r = client.post("/api/agent/inventory", headers=h, json={
            "devices": [{"ip": "192.0.2.50", "vendor": "cisco", "group": "acme", "hostname": "updated"}]
        })
        self.assertEqual(r.status_code, 200, r.text)
        devs = inventory_manager.get_all_devices()
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["Location"], loc_lab["id"])
        self.assertEqual(devs[0]["Hostname"], "updated")

    # --- an agent push reaches only the devices of its own probe ---

    def _agent(self, name="Agent-Lab"):
        probe, token = probe_manager.create_probe(name, "agent")
        return probe["id"], {"X-Probe-Id": probe["id"], "X-Probe-Token": token}

    def _push(self, headers, *devices):
        r = TestClient(app_server.app).post("/api/agent/inventory", headers=headers,
                                            json={"devices": list(devices)})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["updated"]

    def _save(self, org, probe, loc_probe=None, profile="custom"):
        loc = location_manager.create_location(org, f"L-{org}-{probe}", probe=loc_probe or probe)
        inventory_manager.add_or_update_device(
            "192.0.2.50", "cisco", profile, "netops", "s3cret", "en", org, probe=probe,
            ssh_port=2222, location=loc["id"], hostname=f"sw-{org}")

    @staticmethod
    def _rows():
        return {d["Group"]: d for d in inventory_manager.get_all_devices()}

    def test_agent_push_keeps_identity_credentials_and_port(self):
        pid, h = self._agent()
        self._save("acme", pid, profile="identity:id-1")
        before = self._rows()["acme"]
        for dev in ({"ip": "192.0.2.50", "vendor": "cisco", "group": "acme", "hostname": "new"},
                    {"ip": "192.0.2.50", "vendor": "cisco"}):
            self.assertEqual(self._push(h, dev), 1)
            self.assertEqual(self._rows()["acme"], dict(before, Hostname="new"))

    def test_agent_push_cannot_claim_a_device_of_the_centre_or_of_another_probe(self):
        # The heartbeat hands an agent the credentials of its probe's devices.
        pid, h = self._agent()
        other, _ = self._agent("Other")
        self._save("acme", "central")
        self._save("beta", other)
        # With one location of its own per org, only ownership can refuse.
        for org in ("acme", "beta"):
            location_manager.create_location(org, f"Mine-{org}", probe=pid)
        before = self._rows()
        self.assertEqual(self._push(h, *(
            {"ip": "192.0.2.50", "vendor": "hpe", "hostname": "x", "group": g}
            for g in ("acme", "beta", ""))), 0)
        self.assertEqual(self._rows(), before)

    def test_agent_push_takes_a_device_of_a_location_assigned_to_its_probe(self):
        pid, h = self._agent()
        self._save("acme", "central", loc_probe=pid)
        self.assertEqual(self._push(h, {"ip": "192.0.2.50", "vendor": "cisco", "group": "acme"}), 1)
        self.assertEqual(self._rows()["acme"]["Probe"], pid)

    def test_agent_pushes_go_to_their_own_device_when_two_orgs_share_the_ip(self):
        from collectors import mac_history
        for mine, theirs in (("acme", "beta"), ("beta", "acme")):   # neither order may win
            with self.subTest(mine=mine):
                pid, h = self._agent(f"Agent-{mine}")
                self._save(mine, pid)
                self._save(theirs, "central")
                self.assertEqual(self._push(h, {"ip": "192.0.2.50", "vendor": "cisco", "hostname": "pushed"}), 1)
                rows = self._rows()
                self.assertEqual((rows[mine]["Hostname"], rows[theirs]["Hostname"]), ("pushed", f"sw-{theirs}"))
                with patch.object(mac_history, "record_sightings", return_value={}) as mac, \
                        patch.object(mac_history, "record_arp_entries", return_value={}) as arp, \
                        patch.object(mac_history, "prune", return_value=0):
                    c = TestClient(app_server.app)
                    c.post("/api/agent/mac", headers=h, json={"collections": [{"switch_ip": "192.0.2.50"}]})
                    c.post("/api/agent/arp", headers=h, json={"collections": [{"source_ip": "192.0.2.50"}]})
                self.assertEqual((mac.call_args.kwargs["tenant"], arp.call_args.kwargs["tenant"]), (mine, mine))
                inventory_manager.write_devices([])

    def test_delete_group_refused_while_locations_exist(self):
        adm = self._as("adm")
        # acme has location loc_acme
        r = adm.post("/api/groups/delete", json={"name": "acme"})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("1", r.text)
        self.assertIn("sedi", r.text.lower())


if __name__ == "__main__":
    unittest.main()
