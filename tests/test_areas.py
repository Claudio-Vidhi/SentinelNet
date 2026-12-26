# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Areas of a location: the pages of the topology map."""
import sqlite3
import tempfile
import os
from unittest.mock import patch

from services import area_manager, blueprint_checks, csv_import, inventory_manager, inventory_store, location_manager
from tests.test_locations_api import _IsolatedLocationsApi


class TestAreas(_IsolatedLocationsApi):

    def setUp(self):
        super().setUp()
        self.mi = location_manager.create_location("acme", "Milano")["id"]
        self.to = location_manager.create_location("acme", "Torino")["id"]
        self.rm = location_manager.create_location("beta", "Roma")["id"]

    def _device(self, ip, host, loc, org="acme"):
        inventory_manager.add_or_update_device(ip, "cisco", "custom", "u", "p", "", org, location=loc, hostname=host)

    def _area_of(self, ip):
        areas = {a["id"]: a for a in area_manager.list_areas()}
        d = next(d for d in inventory_manager.get_all_devices() if d["IP"] == ip)
        return " / ".join(area_manager.path(area_manager.area_of(d, areas), areas))

    def test_tree_rules(self):
        a = area_manager.create_area(self.mi, "Edificio A", "building")
        f = area_manager.create_area(self.mi, "Piano 1", "floor", a["id"])
        for bad in (lambda: area_manager.create_area(self.mi, "edificio a", "building"),   # twin sibling
                    lambda: area_manager.create_area(self.to, "X", "rack", a["id"]),       # parent elsewhere
                    lambda: area_manager.create_area(self.mi, "A/B", "rack"),
                    lambda: area_manager.create_area(self.mi, "X", "planet"),
                    lambda: area_manager.update_area(a["id"], parent=f["id"])):            # cycle
            with self.assertRaises(ValueError):
                bad()

    def test_deleting_an_area_moves_its_content_up(self):
        a = area_manager.create_area(self.mi, "Edificio A", "building")
        f = area_manager.create_area(self.mi, "Piano 1", "floor", a["id"])
        r = area_manager.create_area(self.mi, "Rack 1", "rack", f["id"])
        self._device("192.0.2.1", "sw-01", self.mi)
        area_manager.assign([("acme", "192.0.2.1")], f["id"])
        self.assertEqual(1, area_manager.delete_area(f["id"]))
        self.assertEqual("Edificio A", self._area_of("192.0.2.1"))
        self.assertEqual(a["id"], area_manager.get_area(r["id"])["parent"])

    def test_an_edit_keeps_the_area_and_a_move_leaves_it(self):
        a = area_manager.create_area(self.mi, "CED", "rack")
        self._device("192.0.2.1", "sw-01", self.mi)
        area_manager.assign([("acme", "192.0.2.1")], a["id"])
        self._device("192.0.2.1", "sw-01b", self.mi)
        self.assertEqual("CED", self._area_of("192.0.2.1"))
        self._device("192.0.2.1", "sw-01b", self.to)
        self.assertEqual("", inventory_manager.get_all_devices()[0]["Area"])
        with self.assertRaises(ValueError):
            area_manager.assign([("acme", "192.0.2.1")], a["id"])

    def test_deleting_the_location_drops_its_areas(self):
        area_manager.create_area(self.mi, "CED", "rack")
        location_manager.update_location(self.mi, name="Milano 2")   # a location write keeps them
        self.assertEqual(1, len(area_manager.list_areas()))
        location_manager.delete_location(self.mi)
        self.assertEqual([], area_manager.list_areas())

    def test_copy_sorts_devices_by_the_job_in_their_name(self):
        rack = area_manager.create_area(self.mi, "Rack", "rack")
        floor = area_manager.create_area(self.mi, "Vendita", "department")
        till = area_manager.create_area(self.mi, "Casse", "department", floor["id"])
        for i, (h, a) in enumerate([("pv-mi-fw-01", rack), ("pv-mi-cas-01", till), ("pv-mi-ap-01", floor),
                                    ("pv-mi-ap-02", till)], 1):
            self._device(f"192.0.2.{i}", h, self.mi)
            area_manager.assign([("acme", f"192.0.2.{i}")], a["id"])
        for i, h in enumerate(["pv-to-fw-01", "pv-to-cas-07", "pv-to-ap-01"], 1):
            self._device(f"198.51.100.{i}", h, self.to)
        preview = area_manager.copy_structure(self.mi, [self.to])
        self.assertEqual([{"location": self.to, "areas": 3, "devices": 2, "unassigned": 1}], preview)
        self.assertEqual(3, len(area_manager.list_areas()))          # nothing written yet
        self.assertEqual(preview, area_manager.copy_structure(self.mi, [self.to], apply=True))
        self.assertEqual("Rack", self._area_of("198.51.100.1"))
        self.assertEqual("Vendita / Casse", self._area_of("198.51.100.2"))
        self.assertEqual("", self._area_of("198.51.100.3"))          # APs sit in two areas: no guess
        again = area_manager.copy_structure(self.mi, [self.to], apply=True)
        self.assertEqual(0, again[0]["areas"])

    def test_csv_names_an_area_by_path_or_name(self):
        a = area_manager.create_area(self.mi, "Edificio A", "building")
        area_manager.create_area(self.mi, "Piano 1", "floor", a["id"])
        text = ("IP,Hostname,Vendor,Group,Location,Area\n"
                "192.0.2.1,a,cisco,acme,Milano,Edificio A / Piano 1\n"
                "192.0.2.2,b,cisco,acme,Milano,piano 1\n"
                "192.0.2.3,c,cisco,acme,Milano,Soffitta\n")
        out = csv_import.apply(text, None, None, {}, None)
        self.assertEqual(3, len(out["imported"]))
        self.assertIn("Soffitta", out["preview"]["rows"][2]["warnings"][0])
        self.assertEqual("Edificio A / Piano 1", self._area_of("192.0.2.1"))
        self.assertEqual("Edificio A / Piano 1", self._area_of("192.0.2.2"))
        self.assertEqual("", self._area_of("192.0.2.3"))

    def test_export_reimports_onto_the_same_places(self):
        a = area_manager.create_area(self.mi, "Edificio A", "building")
        f = area_manager.create_area(self.mi, "Piano 1", "floor", a["id"])
        twin = location_manager.create_location("acme", "Torino")["id"]   # same name as self.to
        self._device("192.0.2.1", "a", self.mi)
        self._device("192.0.2.2", "b", self.mi)
        self._device("192.0.2.3", "c", twin)
        area_manager.assign([("acme", "192.0.2.1")], f["id"])
        place = lambda: {d["IP"]: (d["Location"], d.get("Area", "")) for d in inventory_manager.get_all_devices()}
        before, su = place(), self._login("super_adm")
        with patch.object(area_manager, "list_areas", wraps=area_manager.list_areas) as areas, \
             patch.object(location_manager, "list_locations", wraps=location_manager.list_locations) as locs:
            text = self.client.get("/api/export/devices?columns=ip,hostname,vendor,group,location,area", headers=su).text
        self.assertEqual((1, 1), (areas.call_count, locs.call_count), "read once per export, not per device")
        self.assertIn("Milano,Edificio A / Piano 1", text)
        inventory_manager.delete_devices(list({("acme", ip) for ip in before}))
        self.assertEqual({}, place())
        self.assertEqual(3, len(csv_import.apply(text, None, None, {}, None)["imported"]))
        self.assertEqual(before, place())

    def test_an_older_database_gains_the_column(self):
        path = os.path.join(tempfile.mkdtemp(), "inventory.db")
        conn = sqlite3.connect(path)
        cols = ", ".join(f'"{f}" TEXT' for f in inventory_store.HOST_FIELDS if f != "Area")
        for t, extra in (("hosts", ""), ("decommissioned_hosts", ', "Decommissioned" TEXT, "Decommissioned By" TEXT')):
            conn.execute(f'CREATE TABLE {t} ({cols}{extra}, PRIMARY KEY ("IP", "Group"))')
        conn.execute('INSERT INTO hosts ("IP", "Group") VALUES (\'192.0.2.1\', \'acme\')')
        conn.commit()
        conn.close()
        conn = inventory_store.connect(path)
        self.assertEqual("", inventory_store.read_hosts(conn, "hosts")[0]["Area"])
        conn.close()

    def test_api_scope_and_roles(self):
        adm, op, su = (self._login(u) for u in ("scoped_adm", "scoped_op", "super_adm"))
        area = {"location": self.mi, "name": "CED", "kind": "rack"}
        self.assertEqual(403, self.client.post("/api/areas", json=area, headers=op).status_code)
        self.assertEqual(403, self.client.post("/api/areas", json=dict(area, location=self.rm), headers=adm).status_code)
        aid = self.client.post("/api/areas", json=area, headers=adm).json()["area"]["id"]
        self.assertEqual(400, self.client.post("/api/areas", json=area, headers=adm).status_code)
        other = area_manager.create_area(self.rm, "CED", "rack")["id"]
        self._device("192.0.2.1", "sw-01", self.mi)
        self._device("192.0.2.1", "sw-01", self.rm, "beta")
        dev = lambda t: {"devices": [{"tenant": t, "ip": "192.0.2.1"}], "area": aid}
        self.assertEqual(200, self.client.post("/api/areas/assign", json=dev("acme"), headers=op).status_code)
        self.assertEqual(403, self.client.post("/api/areas/assign", json=dev("beta"), headers=op).status_code)
        self.assertEqual(403, self.client.post("/api/areas/delete", json={"id": other}, headers=adm).status_code)
        self.assertEqual(403, self.client.post("/api/areas/update", json={"id": other, "name": "x"}, headers=adm).status_code)
        self.assertEqual(403, self.client.post("/api/areas/copy", json={"source": self.mi, "targets": [self.rm]}, headers=adm).status_code)
        self.assertEqual(400, self.client.post("/api/areas/copy", json={"source": self.mi, "targets": [self.rm]}, headers=su).status_code)
        got = self.client.get("/api/map/structure", headers=op).json()
        self.assertEqual({self.mi, self.to}, {l["id"] for l in got["locations"]})
        self.assertEqual({"id", "org", "name", "role", "state", "at"}, set(got["locations"][0]))
        self.assertEqual([aid], [a["id"] for a in got["areas"]])
        self.assertEqual(403, self.client.get("/api/map/structure?group=beta", headers=op).status_code)
        # The map keys its nodes by IP: a device no other tenant repeats.
        self._device("192.0.2.9", "sw-09", self.mi)
        area_manager.assign([("acme", "192.0.2.9")], aid)
        node = next(n for n in self.client.get("/api/network-map?group=acme", headers=op).json()["nodes"]
                    if n["id"] == "192.0.2.9")
        self.assertEqual((self.mi, aid), (node["location"], node["area"]))


def test_only_a_measured_vpn_has_a_state():
    loc = lambda name, gw, net: {"name": name, "role": "branch", "gateway": gw, "subnets": [net]}
    view = {"locations": {"a": loc("A", "192.0.2.1", "10.1.0.0/16"), "b": loc("B", "", "10.2.0.0/16"),
                          "c": loc("C", "", "10.3.0.0/16")},
            "links": {"ab": {"a": "a", "b": "b", "kind": "vpn"}, "ac": {"a": "a", "b": "c", "kind": "vpn"},
                      "bc": {"a": "b", "b": "c", "kind": "vpn"}, "m": {"a": "a", "b": "b", "kind": "mpls"}}}
    tunnels = {"192.0.2.1": {"error": "", "tunnels": [
        {"name": "to-b", "up": True, "remote_gw": "", "dst": ["10.2.0.0/16"]},
        {"name": "to-c", "up": False, "remote_gw": "", "dst": ["10.3.0.0/16"]}]}}
    states = blueprint_checks.link_states(view, tunnels, [{"IP": "192.0.2.1", "Vendor": "fortinet"}])
    assert states == {"ab": "up", "ac": "down", "bc": "unknown", "m": "unknown"}
    # The ping of the IP to check: for an MPLS, and over an older tunnel reading.
    view["links"]["m"]["check_ip"], view["links"]["ab"]["check_ip"] = "192.0.2.8", "192.0.2.9"
    lines = {"192.0.2.8": {"up": True}, "192.0.2.9": {"up": False}}
    states = blueprint_checks.link_states(view, tunnels, [{"IP": "192.0.2.1", "Vendor": "fortinet"}], lines)
    assert states == {"ab": "down", "ac": "down", "bc": "unknown", "m": "up"}
