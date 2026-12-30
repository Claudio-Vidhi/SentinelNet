# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Test end-to-end che SIMULA una sede remota (Mode B / agent) contro il
centrale reale, via FastAPI TestClient (nessun processo o rete esterni).

Copre l'intero protocollo agente:
  1. l'admin crea una sede 'agent' e ottiene il token (mostrato una volta);
  2. l'agente si autentica col token (X-Probe-Token) e manda un heartbeat;
  3. l'agente spinge il proprio inventario locale -> compare nel centrale,
     taggato con la sede;
  4. l'agente spinge una MAC-table -> storicizzata con attribuzione alla sede;
  5. l'admin accoda un comando CLI per un device della sede (relay);
  6. l'agente preleva il job in polling, lo esegue (qui simulato) e posta il
     risultato; l'admin lo rilegge come 'done';
  7. token errato / job di un'altra sede vengono rifiutati.

Isola SENTINELNET_DATA_DIR in una dir temporanea PRIMA di importare i moduli,
così non tocca i dati reali.
"""
import os
import tempfile
import unittest

# Isolamento dei file di stato prima degli import dei moduli sotto test.
_TMP = tempfile.mkdtemp(prefix="sentinelnet_remote_")
os.environ["SENTINELNET_DATA_DIR"] = _TMP
os.environ.setdefault("SENTINELNET_JWT_SECRET", "test-secret-remote-probe")

from fastapi.testclient import TestClient  # noqa: E402

import app_server  # noqa: E402
from collectors import mac_history  # noqa: E402

# Mai "admin": questo setUpClass SOVRASCRIVE l'hash dell'account (non usa
# create_user, che si rifiuterebbe), quindi se l'isolamento della directory
# dati saltasse chiuderebbe fuori l'amministratore vero. Con un nome dedicato
# il danno resta un utente di troppo. Vedi tests/__init__.py.
ADMIN = "e2e_admin"
ADMIN_PW = "adminpw12345"          # >= MIN_PASSWORD_LENGTH


class RemoteProbeE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # data_config.DATA_DIR e' un GLOBALE: l'env var qui sopra decide dove
        # puntava all'import, ma ogni altro modulo di test che lo riscrive lo
        # sposta anche per noi, e sullo stesso worker xdist l'ordine di import
        # cambia da una run all'altra (vedi conftest.py). Ripuntarlo QUI lo
        # rende vero mentre girano questi test, qualunque cosa sia successa
        # prima: senza, l'inventario spinto dall'agente e la lettura fatta dal
        # triage finivano in due file diversi e la coda risultava vuota.
        from unittest import mock
        from core import data_config
        from services import inventory_manager
        cls._prev_data_dir = data_config.DATA_DIR
        data_config.DATA_DIR = _TMP
        cls.addClassCleanup(setattr, data_config, "DATA_DIR", cls._prev_data_dir)
        # E l'inventario esplicitamente: get_hosts_csv() risolve da DATA_DIR
        # ogni volta, quindi bastava che un altro modulo importato dopo di noi
        # sullo stesso worker lo spostasse perche' l'inventario spinto
        # dall'agente e la lettura fatta dal triage finissero in due file
        # diversi -- e la coda dei job risultasse vuota.
        _hosts = mock.patch.object(inventory_manager, "get_hosts_csv",
                                   return_value=os.path.join(_TMP, "network_hosts.csv"))
        _hosts.start()
        cls.addClassCleanup(_hosts.stop)
        cls.client = TestClient(app_server.app)
        from security import user_manager
        import bcrypt
        users = user_manager.get_users()
        pw_hash = bcrypt.hashpw(ADMIN_PW.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        users[ADMIN] = {"hashed_password": pw_hash, "role": "admin", "disabled": False}
        user_manager._save_users(users)
        r = cls.client.post("/api/auth/login",
                            json={"username": ADMIN, "password": ADMIN_PW})
        inventory_manager.add_group("Generale")
        cls.admin_h = {"Authorization": "Bearer " + r.json()["access_token"]}

    # --- helper ---
    def _create_agent_probe(self, name):
        r = self.client.post("/api/probes",
                             json={"name": name, "mode": "agent",
                                   "subnets": ["10.9.0.0/24"]},
                             headers=self.admin_h)
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        from services import location_manager
        location_manager.create_location("Generale", f"Loc-{name}", probe=body["probe"]["id"])
        return body["probe"]["id"], body["token"]

    @staticmethod
    def _agent_headers(probe_id, token):
        return {"X-Probe-Id": probe_id, "X-Probe-Token": token}

    def _report_policy(self, sid, token, change):
        r = self.client.post("/api/agent/heartbeat", headers=self._agent_headers(sid, token),
                             json={"policy": {"state": "reviewed", "allowed_subnets": 1,
                                              "change": change}})
        self.assertEqual(r.status_code, 200, r.text)

    # --- test ---

    def test_the_fleet_panel_lists_the_central_and_every_agent(self):
        from core.version import __version__
        sid, token = self._create_agent_probe("Fleet")
        self.client.post("/api/agent/heartbeat",
                         headers=self._agent_headers(sid, token),
                         json={"version": "0.25.0", "commit": "dead123",
                               "branch": "Dev", "dirty": False})
        r = self.client.get("/api/fleet/versions", headers=self.admin_h)
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["central"]["version"], __version__)
        self.assertIn(body["install_kind"], ("git", "exe", "source"))
        agent = next(a for a in body["agents"] if a["probe_id"] == sid)
        self.assertEqual(agent["version"], "0.25.0")
        # Il senso del pannello: un agente indietro rispetto al centrale si vede.
        self.assertTrue(agent["behind"])
        # ADR-0009: an agent that reports no policy shows as such...
        self.assertEqual(agent["policy"], {"state": "none"})
        # ...and one that does shows its state and counts, never its subnets.
        self.client.post("/api/agent/heartbeat", headers=self._agent_headers(sid, token),
                         json={"policy": {"state": "bootstrap", "allowed_subnets": 3, "change": 0}})
        body = self.client.get("/api/fleet/versions", headers=self.admin_h).json()
        agent = next(a for a in body["agents"] if a["probe_id"] == sid)
        self.assertEqual(agent["policy"], {"state": "bootstrap", "allowed_subnets": 3, "change": 0})

    def test_the_fleet_panel_is_admin_only(self):
        # Client dedicato: quello di classe porta il cookie di sessione
        # dell'admin dal login di setUpClass, quindi non e' anonimo.
        anon = TestClient(app_server.app)
        r = anon.get("/api/fleet/versions")
        self.assertIn(r.status_code, (401, 403))

    def test_the_agent_identity_is_stored_on_the_probe(self):
        from core.version import __version__
        from services import probe_manager
        sid, token = self._create_agent_probe("Identity")
        ah = self._agent_headers(sid, token)
        r = self.client.post("/api/agent/heartbeat", headers=ah, json={
            "version": __version__, "commit": "abc1234",
            "branch": "Dev", "dirty": False,
        })
        self.assertEqual(r.status_code, 200, r.text)
        probe = probe_manager.get_probe(sid)
        self.assertEqual(probe["agent_version"], __version__)
        self.assertEqual(probe["agent_commit"], "abc1234")
        self.assertEqual(probe["agent_branch"], "Dev")
        self.assertFalse(probe["agent_dirty"])
    def test_password_policy_enforced_server_side(self):
        # La policy password minima è applicata lato server: un admin che crea
        # un utente con password troppo corta riceve 400 (il controllo JS del
        # browser è solo UX ed è aggirabile con una chiamata diretta).
        r = self.client.post("/api/users", headers=self.admin_h,
                            json={"username": "weakling", "password": "short",
                                  "role": "viewer"})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("almeno", r.json()["detail"])
        # Con una password conforme l'utente viene creato.
        r = self.client.post("/api/users", headers=self.admin_h,
                            json={"username": "gooduser", "password": "longenough1",
                                  "role": "viewer"})
        self.assertEqual(r.status_code, 200, r.text)

    def test_full_agent_lifecycle(self):
        sid, token = self._create_agent_probe("Milano-Remota")
        ah = self._agent_headers(sid, token)

        # 2. heartbeat
        r = self.client.post("/api/agent/heartbeat", headers=ah)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["probe_id"], sid)

        # 3. push inventario locale
        r = self.client.post("/api/agent/inventory", headers=ah, json={"devices": [
            {"ip": "10.9.0.2", "vendor": "cisco", "hostname": "acc-sw-milano"},
            {"ip": "10.9.0.3", "vendor": "fortinet", "hostname": "fgt-milano"},
        ]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["updated"], 2)
        # I device compaiono nel centrale, taggati con la sede.
        from services import inventory_manager
        devs = {d["IP"]: d for d in inventory_manager.get_all_devices()}
        self.assertIn("10.9.0.2", devs)
        self.assertEqual(devs["10.9.0.2"].get("Probe"), sid)

        # 4. push MAC-table -> storicizzata con attribuzione alla sede
        r = self.client.post("/api/agent/mac", headers=ah, json={"collections": [{
            "switch_ip": "10.9.0.2", "switch_name": "acc-sw-milano",
            "rows": [{"mac": "aa:bb:cc:00:09:02", "vlan": "10",
                      "interface": "GigabitEthernet1/0/1"}],
        }]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertGreaterEqual(r.json()["recorded"], 1)
        sightings = mac_history.search(switch_ip="10.9.0.2")
        self.assertTrue(any(s["probe"] == sid for s in sightings))

        # 4b. push ARP -> e' cio' che da' un IP ai client della sede. Senza,
        # la MAC table dice a quale porta stanno ma non chi sono, e ogni vista
        # a valle (Client Map, flow path, diagnosi) parte dall'IP.
        r = self.client.post("/api/agent/arp", headers=ah, json={"collections": [{
            "source_ip": "10.9.0.3", "source_name": "fgt-milano",
            "source_type": "firewall",
            "entries": [{"mac": "aa:bb:cc:00:09:02", "ip": "10.9.0.50",
                         "vlan": "10", "interface": "port1"}],
        }]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertGreaterEqual(r.json()["recorded"], 1)
        bindings = mac_history.search_arp(ip="10.9.0.50")
        self.assertTrue(bindings)
        self.assertEqual(bindings[0]["probe"], sid)
        self.assertEqual(bindings[0]["source_type"], "firewall")
        # Il binding e la posizione fisica si incontrano: e' il join su cui
        # poggia tutta la Client Map.
        cm = mac_history.client_map(ip="10.9.0.50")
        self.assertEqual(cm[0]["switch_ip"], "10.9.0.2")

        # 5. l'admin accoda un comando CLI per il device della sede
        r = self.client.post(f"/api/probes/{sid}/command", headers=self.admin_h,
                            json={"ip": "10.9.0.2", "command": "show version"})
        self.assertEqual(r.status_code, 200, r.text)
        job_id = r.json()["job_id"]

        # 6a. l'agente preleva il job (diventa 'running')
        r = self.client.get("/api/agent/jobs", headers=ah)
        self.assertEqual(r.status_code, 200, r.text)
        jobs = r.json()["jobs"]
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0]["id"], job_id)
        self.assertEqual(jobs[0]["command"], "show version")

        # 6b. l'agente posta il risultato (esecuzione SSH simulata)
        r = self.client.post(f"/api/agent/jobs/{job_id}/result", headers=ah,
                            json={"status": "done", "result": "Cisco IOS XE 17.9"})
        self.assertEqual(r.status_code, 200, r.text)

        # 6c. l'admin rilegge l'esito
        r = self.client.get(f"/api/command-jobs/{job_id}", headers=self.admin_h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["status"], "done")
        self.assertIn("17.9", r.json()["result"])

        # Un secondo poll non ripropone il job già servito.
        r = self.client.get("/api/agent/jobs", headers=ah)
        self.assertEqual(r.json()["jobs"], [])

    def test_l2_interval_round_trips_through_the_heartbeat(self):
        from services import probe_manager
        sid, token = self._create_agent_probe("L2-Interval")
        ah = self._agent_headers(sid, token)
        r = self.client.post("/api/agent/heartbeat", headers=ah,
                             json={"l2_interval": 0})
        self.assertEqual(r.status_code, 200, r.text)
        # 0 must survive: it is "every cycle", not "unset".
        self.assertEqual(probe_manager.get_probe(sid)["l2_interval"], 0)

    def test_backup_interval_round_trips_through_the_heartbeat(self):
        from services import probe_manager
        sid, token = self._create_agent_probe("Backup-Interval")
        ah = self._agent_headers(sid, token)
        r = self.client.post("/api/agent/heartbeat", headers=ah,
                             json={"backup_interval": 900})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(probe_manager.get_probe(sid)["backup_interval"], 900)

    def test_csv_import_assigns_the_probe(self):
        """La colonna Probe veniva letta e buttata via: un inventario esportato
        e reimportato perdeva l'assegnazione alle sedi con agente."""
        sid, _token = self._create_agent_probe("Bologna-Remota")
        from services import location_manager
        loc = location_manager.list_locations("Generale")[-1]
        csv = ("IP,Username,Password,Enable Secret,Hostname,Group,Probe,Vendor,Location\n"
               f"192.0.2.77,admin,Pw1!,,sw-bologna,Generale,{sid},cisco,{loc['id']}\n")
        r = self.client.post("/api/import-csv", headers=self.admin_h,
                             json={"csv_data": csv})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["failed"], [])
        from services import inventory_manager
        dev = next(d for d in inventory_manager.get_all_devices()
                   if d["IP"] == "192.0.2.77" and d.get("Group") == "Generale")
        self.assertEqual(dev["Probe"], sid)
        # E il tenant NON e' stato sovrascritto dalla sede.
        self.assertEqual(dev["Group"], "Generale")

    def test_csv_import_refuses_an_unknown_probe(self):
        """Una sede si inventa con modalita' e token: crearla al volo qui
        produrrebbe un apparato che nessun agente raccogliera' mai."""
        from services import location_manager
        loc = location_manager.create_location("Generale", "Loc-CSV", probe="central")
        csv = ("IP,Hostname,Group,Probe,Vendor,Location\n"
               f"192.0.2.78,sw-fantasma,Generale,sede-inesistente,cisco,{loc['id']}\n")
        r = self.client.post("/api/import-csv", headers=self.admin_h,
                             json={"csv_data": csv})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(r.json()["failed"]), 1)
        self.assertIn("inesistente", r.json()["failed"][0]["error"])

    def test_bad_probe_token_rejected(self):
        r = self.client.post("/api/agent/heartbeat",
                            headers={"X-Probe-Token": "token-inesistente"})
        self.assertEqual(r.status_code, 401)

    def test_relay_blocks_dangerous_command(self):
        sid, token = self._create_agent_probe("Roma-Remota")
        # ADR-0009: an agent reporting no policy gets no bypass job at all.
        r = self.client.post(f"/api/probes/{sid}/command", headers=self.admin_h,
                            json={"ip": "10.9.0.9", "command": "write erase"})
        self.assertEqual(r.status_code, 409, r.text)
        self._report_policy(sid, token, change=1)
        # L'admin BYPASSA la blacklist (M-1): il comando viene accodato.
        r = self.client.post(f"/api/probes/{sid}/command", headers=self.admin_h,
                            json={"ip": "10.9.0.9", "command": "write erase"})
        self.assertEqual(r.status_code, 200, r.text)
        # Un operatore (con blacklist attiva, default) viene invece bloccato.
        r = self.client.post("/api/users", headers=self.admin_h,
                            json={"username": "op_relay", "password": "operatorpw1",
                                  "role": "operator", "groups": []})
        self.assertEqual(r.status_code, 200, r.text)
        # Gli account creati dall'admin devono cambiare password al primo login.
        r = self.client.post("/api/auth/login",
                            json={"username": "op_relay", "password": "operatorpw1"})
        self.assertEqual(r.status_code, 200, r.text)
        op_h = {"Authorization": "Bearer " + r.json()["access_token"]}
        r = self.client.post("/api/auth/change-password", headers=op_h,
                            json={"old_password": "operatorpw1",
                                  "new_password": "operatorpw2"})
        if r.status_code == 200:
            r = self.client.post("/api/auth/login",
                                json={"username": "op_relay", "password": "operatorpw2"})
            op_h = {"Authorization": "Bearer " + r.json()["access_token"]}
        r = self.client.post(f"/api/probes/{sid}/command", headers=op_h,
                            json={"ip": "10.9.0.9", "command": "write erase"})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("blacklist", r.json()["detail"].lower())

    def test_rest_relay_allowlist(self):
        """L'allowlist E' il confine di autorita': senza, un token di sede
        diventa accesso arbitrario alle API di ogni apparato della sede."""
        from services import probe_manager
        for ok in ("monitor/firewall/policy-lookup", "monitor/vpn/ipsec",
                   "monitor/router/ipv4", "log/disk/traffic/forward",
                   "log/memory/traffic/forward"):
            self.assertTrue(probe_manager.rest_path_allowed(ok), ok)
        for bad in (
                "cmdb/firewall/policy",              # scrive configurazione
                "monitor/system/config-script/upload",
                "monitor/firewall/../../cmdb/system/admin",
                "https://altrove.example/api/v2/cmdb/system/admin",
                "monitor/system/config/backup",      # esfiltrerebbe la config
                "", "log/disk/traffic/forward/../../cmdb/system/admin"):
            self.assertFalse(probe_manager.rest_path_allowed(bad), bad)

    def test_rest_job_outside_allowlist_is_refused_at_enqueue(self):
        from services import probe_manager
        sid, _token = self._create_agent_probe("Torino-Remota")
        with self.assertRaises(ValueError):
            probe_manager.enqueue_job(sid, "10.9.0.3",
                                     '{"path": "cmdb/system/admin"}',
                                     kind="rest")
        # E nessun job resta accodato.
        self.assertEqual(probe_manager.list_jobs(sid), [])

    def test_rest_job_reaches_the_agent_with_its_kind(self):
        from services import probe_manager
        sid, token = self._create_agent_probe("Genova-Remota")
        ah = self._agent_headers(sid, token)
        job = probe_manager.enqueue_job(
            sid, "10.9.0.3",
            '{"path": "monitor/firewall/policy-lookup", "params": {"srcip": "10.9.0.50"}}',
            kind="rest")
        r = self.client.get("/api/agent/jobs", headers=ah)
        self.assertEqual(r.status_code, 200, r.text)
        jobs = [j for j in r.json()["jobs"] if j["id"] == job["id"]]
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0]["kind"], "rest")

    def test_agent_refuses_a_path_central_should_not_have_sent(self):
        """Doppio controllo voluto: le credenziali restano nella sede anche se
        il centrale e' compromesso, quindi l'agente non si fida di cio' che
        gli viene dettato."""
        from services.probe_agent import Agent
        agent = Agent.__new__(Agent)   # nessuna connessione, nessuna config
        out = agent._execute_rest_job({"IP": "10.9.0.3"},
                                      '{"path": "cmdb/system/admin"}')
        self.assertEqual(out["status"], "error")
        self.assertIn("non consentito", out["result"])

    def test_job_of_other_probe_cannot_be_completed(self):
        sid_a, tok_a = self._create_agent_probe("SedeA")
        sid_b, tok_b = self._create_agent_probe("SedeB")
        # job per SedeA
        r = self.client.post(f"/api/probes/{sid_a}/command", headers=self.admin_h,
                            json={"ip": "10.9.0.5", "command": "show clock"})
        job_id = r.json()["job_id"]
        # SedeB tenta di chiuderlo col PROPRIO token -> 404 (non è suo)
        r = self.client.post(f"/api/agent/jobs/{job_id}/result",
                            headers=self._agent_headers(sid_b, tok_b),
                            json={"status": "done", "result": "hack"})
        self.assertEqual(r.status_code, 404)

    def test_central_probe_has_no_relay(self):
        r = self.client.post("/api/probes/central/command", headers=self.admin_h,
                            json={"ip": "10.9.0.2", "command": "show version"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("agent", r.json()["detail"].lower())

    def test_vm_agent_test_helper_cli(self):
        from scripts import vm_agent_test_helper
        temp_dir = tempfile.mkdtemp(prefix="vm_helper_test_")
        cfg_path = os.path.join(temp_dir, "agent.json")
        data_dir = os.path.join(temp_dir, "agent-data")

        # Test setup subcommand logic
        args_setup = type("Args", (), {
            "central_url": "http://127.0.0.1:8000",
            "probe_id": "vm-test-probe",
            "token": "dummy-token-123",
            "interval": 10,
            "no_verify_tls": True,
            "data_dir": data_dir,
            "config_output": cfg_path,
        })()

        vm_agent_test_helper.setup_agent(args_setup)
        self.assertTrue(os.path.exists(cfg_path))
        self.assertTrue(os.path.exists(os.path.join(data_dir, "network_hosts.csv")))

        # Test add-device subcommand logic
        args_add = type("Args", (), {
            "ip": "192.168.56.50",
            "hostname": "sw-vm-test",
            "vendor": "cisco",
            "username": "admin",
            "password": "pw",
            "secret": "sec",
            "probe_id": "vm-test-probe",
            "data_dir": data_dir,
        })()

        vm_agent_test_helper.add_device(args_add)
        with open(os.path.join(data_dir, "network_hosts.csv"), "r", encoding="utf-8") as f:
            csv_content = f.read()
        self.assertIn("192.168.56.50", csv_content)
        self.assertIn("sw-vm-test", csv_content)

    def test_vendor_typo_normalization(self):
        from services import inventory_manager
        from core import core_engine
        self.assertEqual(inventory_manager.normalize_vendor("fotinet"), "fortinet")
        self.assertEqual(inventory_manager.normalize_vendor("fortigate"), "fortinet")
        self.assertEqual(inventory_manager.normalize_vendor("palo_alto"), "paloalto")
        cls, _ = core_engine.resolve_driver("fotinet")
    def test_agent_syslog_relay(self):
        from services import probe_manager
        probe_obj, token = probe_manager.create_probe("Syslog Sede", "agent")
        probe_id = probe_obj["id"]
        headers = {"X-Probe-Token": token, "X-Probe-Id": probe_id}

        # Test POST /api/agent/syslog
        payload = {
            "events": [
                {
                    "ts": 1700000000,
                    "src_ip": "192.168.1.10",
                    "raw": "<134>1 2026-07-24T15:00:00Z fgt_test - - - Test Syslog Message"
                }
            ]
        }
        res = self.client.post("/api/agent/syslog", json=payload, headers=headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "success")
        self.assertGreaterEqual(res.json()["ingested"], 1)

        # Test SyslogCollector UDP listener
        from services.probe_agent import SyslogCollector
        import socket, time
        collector = SyslogCollector(port=15514)
        collector.start()
        time.sleep(0.1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(b"<13>Test UDP Syslog Packet", ("127.0.0.1", 15514))
        time.sleep(0.2)
        collector.running = False
        items = collector.drain()
        self.assertGreaterEqual(len(items), 1)
    def test_agent_remote_management_rpc(self):
        from services import probe_manager
        probe_obj, token = probe_manager.create_probe("RPC Sede", "agent")
        probe_id = probe_obj["id"]

        # Enqueue self update & restart endpoints
        res_up = self.client.post(f"/api/probes/{probe_id}/agent/update", headers=self.admin_h)
        self.assertEqual(res_up.status_code, 200)
        self.assertEqual(res_up.json()["status"], "queued")

        res_rst = self.client.post(f"/api/probes/{probe_id}/agent/restart", headers=self.admin_h)
        self.assertEqual(res_rst.status_code, 200)
        self.assertEqual(res_rst.json()["status"], "queued")

        # Test agent _execute_agent_rpc handler
        from services.probe_agent import Agent
        cfg = {"central_url": "http://127.0.0.1:8000", "probe_id": probe_id, "token": token, "syslog_enabled": False}
        agent_inst = Agent(cfg)
        rpc_out = agent_inst._execute_agent_rpc("_agent_self_update")
        self.assertIn("status", rpc_out)
        self.assertIn("git pull", rpc_out["result"])

        # Enqueue inventory get & save endpoints
        res_inv_get = self.client.post(f"/api/probes/{probe_id}/agent/inventory/get", headers=self.admin_h)
        self.assertEqual(res_inv_get.status_code, 200)

        res_inv_save = self.client.post(f"/api/probes/{probe_id}/agent/inventory/save", json={"content": "IP,Vendor\n10.0.1.1,cisco"}, headers=self.admin_h)
        self.assertEqual(res_inv_save.status_code, 200)

        # Test agent _agent_get_inventory and _agent_save_inventory RPC handlers
        rpc_inv_get = agent_inst._execute_agent_rpc("_agent_get_inventory")
        self.assertEqual(rpc_inv_get["status"], "done")

        rpc_inv_save = agent_inst._execute_agent_rpc("_agent_save_inventory IP,Vendor\n10.0.1.1,cisco")
        self.assertEqual(rpc_inv_save["status"], "done")

    def test_agent_saved_inventory_is_readable_by_the_parser(self):
        """L'editor remoto scriveva il CSV verbatim: nessuno verificava che il
        file risultante fosse poi leggibile. Un foglio Excel italiano (punto e
        virgola) e una colonna 'Tenant' al posto di 'Group' bastavano a mandare
        ogni apparato nel gruppo sbagliato o a far esplodere get_all_devices()
        con KeyError: 'IP'."""
        from services import inventory_manager, probe_manager
        from services.probe_agent import Agent

        probe_obj, token = probe_manager.create_probe("Conformita Sede", "agent")
        agent_inst = Agent({"central_url": "http://127.0.0.1:8000",
                            "probe_id": probe_obj["id"], "token": token,
                            "syslog_enabled": False})

        out = agent_inst._execute_agent_rpc(
            "_agent_save_inventory ﻿Indirizzo;Marca;Nome;Tenant\n"
            "192.0.2.77;cisco;switch-77;Tenant_Milano\n")
        self.assertEqual("done", out["status"], out["result"])

        devices = inventory_manager.get_all_devices()
        row = next((d for d in devices if d.get("IP") == "192.0.2.77"), None)
        self.assertIsNotNone(row, devices)
        self.assertEqual("switch-77", row["Hostname"])
        self.assertEqual("Tenant_Milano", row["Group"])   # non 'Generale'
        self.assertEqual("cisco", row["Vendor"])

        # Un salvataggio senza contenuto azzerava il file: ora e' un errore e
        # l'inventario resta quello di prima.
        empty = agent_inst._execute_agent_rpc("_agent_save_inventory")
        self.assertEqual("error", empty["status"])
        self.assertEqual(len(devices), len(inventory_manager.get_all_devices()))

    def test_inventory_save_endpoint_rejects_unreadable_csv(self):
        """Il 400 arriva subito: prima il CSV illeggibile veniva accodato e
        falliva sull'agente, dentro il risultato di un job."""
        from services import probe_manager
        probe_obj, _ = probe_manager.create_probe("Validazione Sede", "agent")
        res = self.client.post(
            f"/api/probes/{probe_obj['id']}/agent/inventory/save",
            json={"content": "Nome,Vendor\nswitch-01,cisco"}, headers=self.admin_h)
        self.assertEqual(400, res.status_code)
        self.assertIn("IP", res.json()["detail"])

    def test_agent_status_push_updates_the_central_state(self):
        sid, token = self._create_agent_probe("Status-Push")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={"devices": [
            {"ip": "10.9.0.20", "vendor": "cisco", "hostname": "switch-01"},
            {"ip": "10.9.0.21", "vendor": "cisco", "hostname": "switch-02"},
        ]})

        r = self.client.post("/api/agent/status", headers=ah, json={"devices": [
            {"ip": "10.9.0.20", "up": True},
            {"ip": "10.9.0.21", "up": False},
        ]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["updated"], 2)

        from services import inventory_manager
        versions = inventory_manager.get_detected_versions()
        self.assertEqual(versions["10.9.0.20"]["status"], "online")
        self.assertEqual(versions["10.9.0.21"]["status"], "offline")

    def test_agent_status_push_uses_the_inventorys_real_vendor(self):
        # A device with no prior detected_versions entry used to fall back
        # to "cisco" even though the inventory scan just above already
        # knows its real vendor.
        sid, token = self._create_agent_probe("Status-Vendor")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={"devices": [
            {"ip": "10.9.0.22", "vendor": "fortinet", "hostname": "fgt-01"},
        ]})

        r = self.client.post("/api/agent/status", headers=ah,
                             json={"devices": [{"ip": "10.9.0.22", "up": True}]})
        self.assertEqual(r.status_code, 200, r.text)

        from services import inventory_manager
        self.assertEqual(
            inventory_manager.get_detected_versions()["10.9.0.22"]["vendor"], "fortinet")

    def test_agent_status_push_cannot_touch_another_probes_device(self):
        # One probe's token must never write another probe's state: the agent
        # job feed is already over-broad (docs/probes.md), and the
        # write path must not inherit that.
        sid_a, token_a = self._create_agent_probe("Status-A")
        sid_b, token_b = self._create_agent_probe("Status-B")
        self.client.post("/api/agent/inventory",
                         headers=self._agent_headers(sid_b, token_b),
                         json={"devices": [{"ip": "10.9.0.30", "vendor": "cisco"}]})

        r = self.client.post("/api/agent/status",
                             headers=self._agent_headers(sid_a, token_a),
                             json={"devices": [{"ip": "10.9.0.30", "up": True}]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["updated"], 0)

        from services import inventory_manager
        self.assertNotIn("10.9.0.30", inventory_manager.get_detected_versions())

    def test_agent_backup_push_lands_in_backup_config_and_versions(self):
        sid, token = self._create_agent_probe("Backup-Push")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={"devices": [
            {"ip": "10.9.0.40", "vendor": "cisco", "hostname": "switch-01"},
        ]})

        r = self.client.post("/api/agent/backup", headers=ah, json={
            "ip": "10.9.0.40", "hostname": "switch-01", "vendor": "cisco",
            "version": "15.2(7)E2", "serial": "ABC1234DEFG",
            "config": "hostname switch-01\n!\nend\n",
        })
        self.assertEqual(r.status_code, 200, r.text)

        saved = r.json()["file"]
        self.assertTrue(os.path.exists(saved))
        with open(saved, encoding="utf-8") as f:
            self.assertIn("hostname switch-01", f.read())

        from services import inventory_manager
        entry = inventory_manager.get_detected_versions()["10.9.0.40"]
        self.assertEqual(entry["status"], "online")
        self.assertEqual(entry["version"], "15.2(7)E2")

    def test_agent_backup_push_populates_config_drift(self):
        # b9ecd63-era gap: a central-poll triage records drift history, an
        # agent-probe push did not, so the Config Drift tab stayed empty.
        sid, token = self._create_agent_probe("Drift-Push")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={"devices": [
            {"ip": "10.9.0.45", "vendor": "cisco", "hostname": "switch-05"},
        ]})

        r = self.client.post("/api/agent/backup", headers=ah, json={
            "ip": "10.9.0.45", "hostname": "switch-05", "vendor": "cisco",
            "version": "15.2(7)E2", "serial": "",
            "config": "hostname switch-05\n!\nend\n",
        })
        self.assertEqual(r.status_code, 200, r.text)

        from services import inventory_manager
        from services.config_drift import history
        device = next(d for d in inventory_manager.get_all_devices()
                     if d["IP"] == "10.9.0.45")
        versions = history.list_versions(device)
        self.assertTrue(versions, "config drift history vuota per la sede agent")

    def test_an_empty_config_is_refused_without_overwriting_a_good_backup(self):
        # A partial or empty push must never overwrite a good stored config.
        sid, token = self._create_agent_probe("Backup-Empty")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.47", "vendor": "cisco"}]})

        good = self.client.post("/api/agent/backup", headers=ah, json={
            "ip": "10.9.0.47", "hostname": "switch-08", "vendor": "cisco",
            "version": "15.2(7)E2", "serial": "",
            "config": "hostname switch-08\n!\nend\n",
        })
        self.assertEqual(good.status_code, 200, good.text)
        saved = good.json()["file"]
        with open(saved, encoding="utf-8") as f:
            good_text = f.read()

        for empty in ("", "   \n\t  "):
            r = self.client.post("/api/agent/backup", headers=ah, json={
                "ip": "10.9.0.47", "hostname": "switch-08", "vendor": "cisco",
                "version": "15.2(7)E2", "serial": "", "config": empty,
            })
            self.assertEqual(r.status_code, 400, r.text)

        with open(saved, encoding="utf-8") as f:
            self.assertEqual(f.read(), good_text)

    def test_an_oversized_config_is_refused_without_writing(self):
        # Truncating is worse than refusing: config drift would report a
        # spurious change and the model classifier would read half a file.
        sid, token = self._create_agent_probe("Backup-Huge")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.41", "vendor": "cisco"}]})

        r = self.client.post("/api/agent/backup", headers=ah, json={
            "ip": "10.9.0.41", "hostname": "switch-02", "vendor": "cisco",
            "version": "1.0", "serial": "",
            "config": "x" * (5 * 1024 * 1024 + 1),
        })
        self.assertEqual(r.status_code, 413, r.text)
        from services import inventory_manager
        self.assertNotIn("10.9.0.41", inventory_manager.get_detected_versions())

    def test_agent_backup_push_carries_model_and_serial(self):
        # push_backup used to hardcode serial "" and run_backup_and_triage
        # never returned model/serial at all, so the model-based classifier
        # never received its input for an agent-probe device.
        sid, token = self._create_agent_probe("Model-Serial-Push")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.46", "vendor": "cisco", "hostname": "switch-06"}]})

        r = self.client.post("/api/agent/backup", headers=ah, json={
            "ip": "10.9.0.46", "hostname": "switch-06", "vendor": "cisco",
            "version": "15.2(7)E2", "model": "WS-C2960X-24", "serial": "FDO12345678",
            "config": "hostname switch-06\n!\nend\n",
        })
        self.assertEqual(r.status_code, 200, r.text)

        from services import inventory_manager
        entry = inventory_manager.get_detected_versions()["10.9.0.46"]
        self.assertEqual(entry.get("model"), "WS-C2960X-24")
        self.assertEqual(entry.get("serial"), "FDO12345678")

    def test_backup_push_cannot_target_another_probes_device(self):
        sid_a, token_a = self._create_agent_probe("Backup-A")
        sid_b, token_b = self._create_agent_probe("Backup-B")
        self.client.post("/api/agent/inventory",
                         headers=self._agent_headers(sid_b, token_b),
                         json={"devices": [{"ip": "10.9.0.42", "vendor": "cisco"}]})

        r = self.client.post("/api/agent/backup",
                             headers=self._agent_headers(sid_a, token_a),
                             json={"ip": "10.9.0.42", "hostname": "switch-03",
                                   "vendor": "cisco", "version": "1.0",
                                   "serial": "", "config": "end\n"})
        self.assertEqual(r.status_code, 404, r.text)

    def test_an_admin_relaying_a_blacklisted_command_carries_the_bypass(self):
        """S4: the central authorises the bypass once, and the job records it.
        Without this the agent re-derived the decision and refused, so the
        same admin and the same command behaved differently at an agent probe
        than at the central."""
        from services import probe_manager
        sid, token = self._create_agent_probe("Bypass-Relay-A")
        # ADR-0009: a policy without change grants is refused before queuing.
        self._report_policy(sid, token, change=0)
        r = self.client.post(f"/api/probes/{sid}/command",
                             json={"ip": "10.9.0.63", "command": "reload"},
                             headers=self.admin_h)
        self.assertEqual(r.status_code, 409, r.text)
        self.assertIn("change", r.json()["detail"])
        self._report_policy(sid, token, change=1)
        r = self.client.post(f"/api/probes/{sid}/command",
                             json={"ip": "10.9.0.63", "command": "reload"},
                             headers=self.admin_h)
        self.assertEqual(r.status_code, 200, r.text)
        job = probe_manager.get_job(r.json()["job_id"])
        self.assertEqual(job["blacklist_bypass"], 1)

    def test_send_command_refuses_a_bypass_the_agent_would_not_run(self):
        # ADR-0009 §6 on the other entry point: the one-shot command API.
        from services import inventory_manager
        sid, token = self._create_agent_probe("Bypass-Send")
        inventory_manager.add_or_update_device("10.9.0.66", "cisco", "custom", "", "", "",
                                               "Generale", probe=sid, require_location=False)
        r = self.client.post("/api/send-command", headers=self.admin_h,
                             json={"ip": "10.9.0.66", "command": "reload"})
        self.assertEqual(r.status_code, 409, r.text)

    def test_a_harmless_relayed_command_carries_no_bypass(self):
        from services import probe_manager
        sid, _token = self._create_agent_probe("Bypass-Relay-B")
        r = self.client.post(f"/api/probes/{sid}/command",
                             json={"ip": "10.9.0.64", "command": "show version"},
                             headers=self.admin_h)
        self.assertEqual(r.status_code, 200, r.text)
        job = probe_manager.get_job(r.json()["job_id"])
        self.assertEqual(job["blacklist_bypass"], 0)

    def test_the_job_queue_accepts_a_triage_kind(self):
        from services import probe_manager
        sid, _token = self._create_agent_probe("Triage-Kind")
        job = probe_manager.enqueue_job(sid, "10.9.0.65", "", requested_by=ADMIN,
                                       kind="triage")
        self.assertEqual(job["kind"], "triage")
        with self.assertRaises(ValueError):
            probe_manager.enqueue_job(sid, "10.9.0.65", "", kind="nonsense")

    def test_triage_on_an_agent_device_is_queued_not_refused(self):
        # b9ecd63 made the direct path refuse. The operator-visible answer is
        # now "queued": the agent runs it and pushes the result back.
        from services import probe_manager
        sid, token = self._create_agent_probe("Triage-Queue")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.70", "vendor": "cisco",
                         "hostname": "switch-01", "group": "Generale"}]})

        r = self.client.post("/api/run-triage", headers=self.admin_h,
                             json={"group": "Generale"})
        self.assertEqual(r.status_code, 200, r.text)

        jobs = probe_manager.list_jobs(sid)
        self.assertTrue(any(j["device_ip"] == "10.9.0.70" and j["kind"] == "triage"
                            for j in jobs), jobs)


    def test_ping_check_does_not_overwrite_the_status_the_agent_just_pushed(self):
        # has_direct_path is False for an agent probe, so ping_check's own
        # probe returns None (not measurable). Writing "unknown" over that
        # would erase the real online/offline the agent pushed moments ago.
        sid, token = self._create_agent_probe("Ping-No-Overwrite")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.80", "vendor": "cisco",
                        "hostname": "switch-01", "group": "Generale"}]})
        self.client.post("/api/agent/status", headers=ah,
                         json={"devices": [{"ip": "10.9.0.80", "up": True}]})

        from services import inventory_manager
        self.assertEqual(
            inventory_manager.get_detected_versions()["10.9.0.80"]["status"], "online")

        r = self.client.post("/api/ping-check", headers=self.admin_h,
                             json={"group": "Generale"})
        self.assertEqual(r.status_code, 200, r.text)

        self.assertEqual(
            inventory_manager.get_detected_versions()["10.9.0.80"]["status"], "online")

    def test_ping_single_does_not_overwrite_the_status_the_agent_just_pushed(self):
        sid, token = self._create_agent_probe("Ping-Single-No-Overwrite")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.81", "vendor": "cisco",
                        "hostname": "switch-02", "group": "Generale"}]})
        self.client.post("/api/agent/status", headers=ah,
                         json={"devices": [{"ip": "10.9.0.81", "up": True}]})

        from services import inventory_manager
        r = self.client.get("/api/ping/10.9.0.81", headers=self.admin_h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIsNone(r.json()["reachable"])

        self.assertEqual(
            inventory_manager.get_detected_versions()["10.9.0.81"]["status"], "online")


    def test_run_triage_with_ips_touches_only_the_selected_devices(self):
        # The inventory's bulk selection sends the chosen IPs: the rest of the
        # group must not be triaged along with them.
        from services import probe_manager
        sid, token = self._create_agent_probe("Triage-Selection")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.72", "vendor": "cisco", "hostname": "switch-01", "group": "Generale"},
                        {"ip": "10.9.0.73", "vendor": "cisco", "hostname": "switch-02", "group": "Generale"}]})

        r = self.client.post("/api/run-triage", headers=self.admin_h,
                             json={"group": "all", "ips": ["10.9.0.72"]})
        self.assertEqual(r.status_code, 200, r.text)

        queued = {j["device_ip"] for j in probe_manager.list_jobs(sid) if j["kind"] == "triage"}
        self.assertEqual(queued, {"10.9.0.72"})

    def test_ping_check_with_ips_reports_only_the_selected_devices(self):
        sid, token = self._create_agent_probe("Ping-Selection")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.82", "vendor": "cisco", "hostname": "switch-01", "group": "Generale"},
                        {"ip": "10.9.0.83", "vendor": "cisco", "hostname": "switch-02", "group": "Generale"}]})

        r = self.client.post("/api/ping-check", headers=self.admin_h,
                             json={"group": "all", "ips": ["10.9.0.82"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(set(r.json()["results"]), {"10.9.0.82"})

    def test_run_triage_does_not_pile_up_duplicate_jobs(self):
        # With the agent offline the queue must not grow without bound: a
        # second run-triage while a triage job is still pending/running for
        # the same device must not enqueue a second copy.
        from services import probe_manager
        sid, token = self._create_agent_probe("Triage-Dedupe")
        ah = self._agent_headers(sid, token)
        self.client.post("/api/agent/inventory", headers=ah, json={
            "devices": [{"ip": "10.9.0.71", "vendor": "cisco",
                        "hostname": "switch-01", "group": "Generale"}]})

        r1 = self.client.post("/api/run-triage", headers=self.admin_h,
                              json={"group": "Generale"})
        self.assertEqual(r1.status_code, 200, r1.text)
        r2 = self.client.post("/api/run-triage", headers=self.admin_h,
                              json={"group": "Generale"})
        self.assertEqual(r2.status_code, 200, r2.text)

        jobs = [j for j in probe_manager.list_jobs(sid)
               if j["device_ip"] == "10.9.0.71" and j["kind"] == "triage"]
        self.assertEqual(len(jobs), 1, jobs)


class CentralDoesNotTouchAgentProbeDevices(unittest.TestCase):
    """Mode B promises the central needs no path to the probe. It did anyway.

    The agent mirrors its inventory into the central so the dashboard can show
    it, and every central-side prober then read those rows as its own devices.
    On a routed lab that is denied ICMP and denied SSH from the central in the
    customer's firewall log; on a real NAT'd probe it is a device permanently
    reported "offline" because the probe cannot arrive.
    """

    AGENT = {"id": "milan", "name": "Milan", "mode": "agent"}
    JUMP = {"id": "roma", "name": "Roma", "mode": "jump"}
    CENTRAL = {"id": "central", "name": "Central", "mode": "central"}

    def test_an_agent_probe_has_no_direct_path(self):
        from unittest import mock
        from services import probe_manager
        with mock.patch.object(probe_manager, "_load", return_value={"milan": self.AGENT}):
            self.assertFalse(probe_manager.has_direct_path("milan"))

    def test_a_central_probe_still_has_one(self):
        from unittest import mock
        from services import probe_manager
        with mock.patch.object(probe_manager, "_load", return_value={"central": self.CENTRAL}):
            self.assertTrue(probe_manager.has_direct_path("central"))

    def test_the_direct_path_check_never_reads_the_locations(self):
        # Asked once per device: a database open each made a 1000-device
        # inventory take seconds.
        from unittest import mock
        from services import location_manager, probe_manager
        with mock.patch.object(location_manager, "probe_subnets",
                               side_effect=AssertionError("locations read")):
            self.assertTrue(probe_manager.has_direct_path("central"))

    def test_a_probe_the_central_does_not_know_keeps_its_direct_path(self):
        # This is what keeps the AGENT itself working: it runs the same code
        # over its local inventory, whose Probe column names a probe absent from
        # its own probes.json. Return False here and the agent would refuse to
        # reach the very devices it exists to manage.
        from unittest import mock
        from services import probe_manager
        with mock.patch.object(probe_manager, "_load", return_value={}):
            self.assertTrue(probe_manager.has_direct_path("milan"))
            self.assertFalse(probe_manager.is_agent_probe("milan"))

    def test_is_agent_probe_separates_agent_from_jump(self):
        # Both lack a direct path, but only the bastion probe is still operated BY
        # the central (tunnelled through the bastion), so the two cannot share
        # one predicate.
        from unittest import mock
        from services import probe_manager
        for probe, expected in ((self.AGENT, True), (self.JUMP, False),
                               (self.CENTRAL, False)):
            with self.subTest(mode=probe["mode"]):
                with mock.patch.object(probe_manager, "get_probe", return_value=probe), \
                     mock.patch.object(probe_manager, "_load", return_value={probe["id"]: probe}):
                    self.assertEqual(probe_manager.is_agent_probe(probe["id"]), expected)
                    if not expected:
                        continue
                    self.assertFalse(probe_manager.has_direct_path(probe["id"]))

    def test_triage_refuses_instead_of_opening_ssh(self):
        from unittest import mock
        from core import core_engine
        from services import probe_manager

        device = {"IP": "192.0.2.20", "Vendor": "cisco", "Group": "Generale",
                  "Probe": "milan"}
        # is_reachable is the TCP/22 probe: reaching it at all is the failure.
        with mock.patch.object(probe_manager, "get_probe", return_value=self.AGENT), \
             mock.patch.object(core_engine, "is_reachable",
                               side_effect=AssertionError("probed the network")):
            out = core_engine.run_backup_and_triage(device)
        self.assertEqual(out["status"], "error")
        self.assertIn("agente", out["message"])

    def test_triage_refuses_a_fortigate_at_an_agent_probe_before_dialling_it(self):
        # The FortiGate branch dispatches BEFORE the agent-probe refusal used
        # to run, so the central still opened a REST/SSH connection to a
        # FortiGate at an agent probe -- the exact thing this mode exists to
        # prevent. The refusal must fire first, with nothing above it that
        # could have opened a connection.
        from unittest import mock
        from core import core_engine
        from services import fortigate_service, probe_manager

        device = {"IP": "192.0.2.21", "Vendor": "fortinet", "Group": "Generale",
                  "Probe": "milan"}
        with mock.patch.object(probe_manager, "get_probe", return_value=self.AGENT), \
             mock.patch.object(fortigate_service, "get_full_config",
                               side_effect=AssertionError("dialled the FortiGate")):
            out = core_engine.run_backup_and_triage(device)
        self.assertEqual(out["status"], "error")
        self.assertIn("agente", out["message"])

    def test_bulk_command_refuses_instead_of_opening_ssh(self):
        from unittest import mock
        from core import core_engine
        from services import probe_manager

        device = {"IP": "192.0.2.20", "Vendor": "cisco", "Group": "Generale",
                  "Probe": "milan"}
        with mock.patch.object(probe_manager, "get_probe", return_value=self.AGENT), \
             mock.patch.object(core_engine, "is_reachable",
                               side_effect=AssertionError("probed the network")):
            out = core_engine.run_bulk_command(device, ["show version"])
        self.assertEqual(out["status"], "error")
        self.assertIn("agente", out["message"])


class CentralManagedDevicePush(unittest.TestCase):
    """With the flag on, the central owns the probe's device list and hands it
    to the agent on the heartbeat it already makes."""

    @classmethod
    def setUpClass(cls):
        # Same bootstrap as RemoteProbeE2E: this class must stand alone, or a
        # filtered run (-k) fails on a user that another class happened to
        # create.
        cls.client = TestClient(app_server.app)
        from security import user_manager
        import bcrypt
        users = user_manager.get_users()
        pw_hash = bcrypt.hashpw(ADMIN_PW.encode("utf-8"),
                                bcrypt.gensalt()).decode("utf-8")
        users[ADMIN] = {"hashed_password": pw_hash, "role": "admin",
                        "disabled": False}
        user_manager._save_users(users)
        r = cls.client.post("/api/auth/login",
                            json={"username": ADMIN, "password": ADMIN_PW})
        assert r.status_code == 200, r.text
        from services import inventory_manager
        inventory_manager.add_group("Generale")
        cls.admin_h = {"Authorization": "Bearer " + r.json()["access_token"]}

    def _probe_with_device(self, name, managed):
        from services import inventory_manager, location_manager
        rr = self.client.post("/api/probes", headers=self.admin_h,
                              json={"name": name, "mode": "agent",
                                    "subnets": ["10.9.0.0/24"]})
        assert rr.status_code == 200, rr.text
        sid, token = rr.json()["probe"]["id"], rr.json()["token"]
        if managed:
            rr = self.client.post("/api/probes/update", headers=self.admin_h,
                                  json={"id": sid, "central_manages_devices": True})
            assert rr.status_code == 200, rr.text
        loc = location_manager.create_location("Generale", f"Loc-{name}", probe=sid)
        inventory_manager.add_or_update_device(
            "10.9.0.90", "cisco", "custom", "admin", "s3cret", "", "Generale",
            probe=sid, ssh_port=22, location=loc["id"])
        return sid, token

    def test_the_flag_off_pushes_nothing(self):
        sid, token = self._probe_with_device("Push-Off", managed=False)
        r = self.client.post("/api/agent/heartbeat",
                         headers={"X-Probe-Id": sid, "X-Probe-Token": token})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn("devices", r.json())

    def test_the_flag_on_pushes_the_probes_devices(self):
        sid, token = self._probe_with_device("Push-On", managed=True)
        r = self.client.post("/api/agent/heartbeat",
                         headers={"X-Probe-Id": sid, "X-Probe-Token": token})
        self.assertEqual(r.status_code, 200, r.text)
        ips = [d["ip"] for d in r.json()["devices"]]
        self.assertIn("10.9.0.90", ips)

    def test_credentials_are_withheld_over_plain_http(self):
        # The TestClient speaks http, which is the point: sending passwords in
        # clear over the customer's network would be worse than not having the
        # feature. Identity still travels.
        sid, token = self._probe_with_device("Push-Http", managed=True)
        r = self.client.post("/api/agent/heartbeat",
                         headers={"X-Probe-Id": sid, "X-Probe-Token": token})
        body = r.json()
        self.assertFalse(body["credentials_included"])
        dev = next(d for d in body["devices"] if d["ip"] == "10.9.0.90")
        self.assertNotIn("password", dev)
        self.assertEqual(dev["vendor"], "cisco")

    def test_credentials_travel_when_the_request_is_https(self):
        sid, token = self._probe_with_device("Push-Https", managed=True)
        r = self.client.post("/api/agent/heartbeat",
                         headers={"X-Probe-Id": sid, "X-Probe-Token": token,
                                  "X-Forwarded-Proto": "https"})
        body = r.json()
        self.assertTrue(body["credentials_included"])
        dev = next(d for d in body["devices"] if d["ip"] == "10.9.0.90")
        self.assertEqual(dev["password"], "s3cret")

    def test_another_probes_devices_are_never_included(self):
        sid_a, token_a = self._probe_with_device("Push-A", managed=True)
        sid_b, _tok_b = self._probe_with_device("Push-B", managed=True)
        from services import inventory_manager, location_manager
        loc_b = location_manager.create_location("Generale", "Loc-B-extra", probe=sid_b)
        inventory_manager.add_or_update_device(
            "10.9.0.91", "cisco", "custom", "u", "p", "", "Generale",
            probe=sid_b, ssh_port=22, location=loc_b["id"])
        r = self.client.post("/api/agent/heartbeat",
                         headers={"X-Probe-Id": sid_a, "X-Probe-Token": token_a})
        ips = [d["ip"] for d in r.json()["devices"]]
        self.assertNotIn("10.9.0.91", ips)


class AgentAppliesCentralDevices(unittest.TestCase):
    """The agent side of the push: add and update, never delete."""

    def _agent(self):
        from services import probe_agent
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent.cfg = {"probe_id": "milan", "interval": 60}
        return agent

    def test_a_pushed_device_is_created_locally(self):
        from services import inventory_manager
        agent = self._agent()
        n = agent.apply_central_devices([
            {"ip": "10.9.0.95", "vendor": "cisco", "group": "Generale",
             "hostname": "switch-01", "ssh_port": 22,
             "username": "admin", "password": "pw", "enable_secret": ""},
        ])
        self.assertEqual(n, 1)
        d = next(x for x in inventory_manager.get_all_devices()
                 if x["IP"] == "10.9.0.95")
        self.assertEqual(d["Probe"], "milan")
        self.assertEqual(d["Vendor"], "cisco")

    def test_a_push_without_credentials_keeps_the_ones_already_held(self):
        from services import inventory_manager
        agent = self._agent()
        agent.apply_central_devices([
            {"ip": "10.9.0.96", "vendor": "cisco", "group": "Generale",
             "username": "admin", "password": "keepme", "enable_secret": ""},
        ])
        before = next(x for x in inventory_manager.get_all_devices()
                      if x["IP"] == "10.9.0.96")["Password"]
        self.assertTrue(before)
        # Second push carries no secrets, as happens over plain http.
        agent.apply_central_devices([
            {"ip": "10.9.0.96", "vendor": "cisco", "group": "Generale"},
        ])
        after = next(x for x in inventory_manager.get_all_devices()
                     if x["IP"] == "10.9.0.96")["Password"]
        self.assertEqual(after, before)

    def test_a_device_missing_from_the_push_is_never_deleted(self):
        # "The central does not know it" is not "remove it": the agent may
        # legitimately hold devices the central has never seen, and the
        # upward push is how it tells it about them.
        from services import inventory_manager
        agent = self._agent()
        agent.apply_central_devices([{"ip": "10.9.0.97", "vendor": "cisco",
                                      "group": "Generale"}])
        agent.apply_central_devices([{"ip": "10.9.0.98", "vendor": "cisco",
                                      "group": "Generale"}])
        ips = {x["IP"] for x in inventory_manager.get_all_devices()}
        self.assertIn("10.9.0.97", ips)
        self.assertIn("10.9.0.98", ips)

    def test_an_empty_or_missing_list_does_nothing(self):
        agent = self._agent()
        self.assertEqual(agent.apply_central_devices(None), 0)
        self.assertEqual(agent.apply_central_devices([]), 0)

    def test_a_malformed_entry_does_not_stop_the_others(self):
        from services import inventory_manager
        agent = self._agent()
        n = agent.apply_central_devices([
            {"ip": "not-an-ip", "vendor": "cisco", "group": "Generale"},
            {"ip": "10.9.0.99", "vendor": "cisco", "group": "Generale"},
        ])
        self.assertEqual(n, 1)
        ips = {x["IP"] for x in inventory_manager.get_all_devices()}
        self.assertIn("10.9.0.99", ips)


class AgentL2Cadence(unittest.TestCase):
    """MAC/ARP collection is the only cycle phase that opens an SSH session to
    every device, and it had no clock of its own: at interval=10 that was six
    sessions a minute per switch, forever, for tables that do not change that
    fast."""

    def _agent(self, l2_interval=300):
        from unittest import mock
        from services import probe_agent
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent.cfg = {"probe_id": "milan", "interval": 10, "l2_interval": l2_interval}
        agent._last_l2 = 0.0
        agent.push_mac = mock.MagicMock()
        agent.push_arp = mock.MagicMock()
        return agent

    def test_the_first_cycle_collects_immediately(self):
        agent = self._agent()
        self.assertTrue(agent.maybe_push_l2([{"IP": "10.9.0.80"}]))
        agent.push_mac.assert_called_once()
        agent.push_arp.assert_called_once()

    def test_a_second_cycle_inside_the_interval_does_not_collect(self):
        agent = self._agent(l2_interval=300)
        agent.maybe_push_l2([{"IP": "10.9.0.80"}])
        self.assertFalse(agent.maybe_push_l2([{"IP": "10.9.0.80"}]))
        self.assertEqual(agent.push_mac.call_count, 1)
        self.assertEqual(agent.push_arp.call_count, 1)

    def test_zero_means_every_cycle_not_disabled(self):
        # Deliberately unlike backup_interval, where 0 disables: collecting
        # every cycle is the behaviour this phase had before it got a clock,
        # so 0 has to be the way back to it.
        agent = self._agent(l2_interval=0)
        agent.maybe_push_l2([{"IP": "10.9.0.80"}])
        agent.maybe_push_l2([{"IP": "10.9.0.80"}])
        self.assertEqual(agent.push_mac.call_count, 2)
        self.assertEqual(agent.push_arp.call_count, 2)

    def test_a_failing_mac_phase_does_not_stop_the_arp_one(self):
        agent = self._agent()
        agent.push_mac.side_effect = RuntimeError("ssh down")
        self.assertTrue(agent.maybe_push_l2([{"IP": "10.9.0.80"}]))
        agent.push_arp.assert_called_once()

    def test_the_default_is_five_minutes(self):
        import sys, json as _json, tempfile as _tf
        from unittest import mock
        from services import probe_agent
        d = _tf.mkdtemp(prefix="sentinelnet_l2cfg_")
        path = os.path.join(d, "agent.json")
        with open(path, "w", encoding="utf-8") as f:
            _json.dump({"central_url": "https://192.0.2.10:8000",
                        "probe_id": "milan", "token": "tok"}, f)
        with mock.patch.object(sys, "argv", ["probe_agent.py", "--config", path]):
            self.assertEqual(probe_agent.load_config()["l2_interval"], 300)


class AgentConfigFileWins(unittest.TestCase):
    """An interval set from the dashboard must survive an agent restart.

    The dashboard's change is persisted into agent.json by the _agent_config
    job, but --interval carried an argparse default of 60 while being applied
    with "if args.interval" — a test of "did the operator pass this flag?"
    that was true on every start. So the file was read, then overwritten by a
    flag nobody had typed.
    """

    BASE = {"central_url": "http://192.0.2.10:8000", "probe_id": "test-probe",
            "token": "tok"}

    def _load(self, argv, cfg):
        import json as _json
        import sys
        import tempfile as _tf
        from unittest import mock
        from services import probe_agent

        d = _tf.mkdtemp(prefix="sentinelnet_agentcfg_")
        path = os.path.join(d, "agent.json")
        with open(path, "w", encoding="utf-8") as f:
            _json.dump(cfg, f)
        with mock.patch.object(sys, "argv", ["probe_agent.py", "--config", path] + argv):
            return probe_agent.load_config()

    def test_the_interval_in_the_config_file_survives(self):
        out = self._load([], dict(self.BASE, interval=5))
        self.assertEqual(out["interval"], 5)

    def test_an_explicit_flag_still_overrides_the_file(self):
        out = self._load(["--interval", "120"], dict(self.BASE, interval=5))
        self.assertEqual(out["interval"], 120)

    def test_a_file_without_an_interval_gets_the_default(self):
        out = self._load([], dict(self.BASE))
        self.assertEqual(out["interval"], 60)


class AgentPushesItsOwnPingResults(unittest.TestCase):
    """The central does not reach an agent probe's devices, so the agent's own
    ping is the only source of up/down for them."""

    def _agent(self):
        from unittest import mock
        from services import probe_agent
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent.cfg = {"probe_id": "milan", "interval": 60}
        agent._post = mock.MagicMock()
        agent._post.return_value.json.return_value = {"status": "success",
                                                      "updated": 2}
        return agent

    def test_every_device_is_reported_including_the_unreachable_one(self):
        # An unreachable device is pushed as down, never omitted: a skipped
        # device silently vanishes from the ping monitor, which is the
        # failure this change exists to remove.
        from unittest import mock

        agent = self._agent()
        devices = [{"IP": "10.9.0.50"}, {"IP": "10.9.0.51"}]
        with mock.patch("collectors.network_scanner._ping",
                        side_effect=lambda ip: ip == "10.9.0.50"):
            agent.push_status(devices)

        path, payload = agent._post.call_args[0]
        self.assertEqual(path, "/api/agent/status")
        self.assertEqual(payload["devices"],
                         [{"ip": "10.9.0.50", "up": True},
                          {"ip": "10.9.0.51", "up": False}])

    def test_no_devices_means_no_call(self):
        agent = self._agent()
        agent.push_status([])
        agent._post.assert_not_called()


class AgentScheduledBackup(unittest.TestCase):
    """The backup interval is deliberately not the polling interval: a 15s
    poll must not mean a config backup every 15 seconds."""

    def _agent(self, backup_interval=3600):
        from unittest import mock
        from services import probe_agent
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent.cfg = {"probe_id": "milan", "interval": 60,
                     "backup_interval": backup_interval}
        agent._last_backup = 0.0
        agent._post = mock.MagicMock()
        agent._post.return_value.json.return_value = {"status": "success",
                                                      "file": "/x"}
        return agent

    def test_a_successful_triage_is_pushed_with_its_config_text(self):
        import tempfile
        from unittest import mock
        from core import core_engine

        agent = self._agent()
        d = tempfile.mkdtemp(prefix="sentinelnet_bk_")
        path = os.path.join(d, "switch-01-10.9.0.60.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("hostname switch-01\nend\n")

        device = {"IP": "10.9.0.60", "Vendor": "cisco", "Group": "Generale"}
        with mock.patch.object(core_engine, "run_backup_and_triage",
                               return_value={"status": "success",
                                             "version": "15.2(7)E2",
                                             "hostname": "switch-01",
                                             "file": path}):
            agent.push_backup(device)

        call_path, payload = agent._post.call_args[0]
        self.assertEqual(call_path, "/api/agent/backup")
        self.assertEqual(payload["ip"], "10.9.0.60")
        self.assertEqual(payload["hostname"], "switch-01")
        self.assertIn("hostname switch-01", payload["config"])

    def test_push_backup_forwards_model_and_serial(self):
        # push_backup used to hardcode serial "" regardless of what
        # run_backup_and_triage returned, dropping the classifier's input.
        import tempfile
        from unittest import mock
        from core import core_engine

        agent = self._agent()
        d = tempfile.mkdtemp(prefix="sentinelnet_bk_")
        path = os.path.join(d, "switch-07-10.9.0.66.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("hostname switch-07\nend\n")

        device = {"IP": "10.9.0.66", "Vendor": "cisco", "Group": "Generale"}
        with mock.patch.object(core_engine, "run_backup_and_triage",
                               return_value={"status": "success",
                                             "version": "15.2(7)E2",
                                             "hostname": "switch-07",
                                             "model": "WS-C2960X-24",
                                             "serial": "FDO12345678",
                                             "file": path}):
            agent.push_backup(device)

        _call_path, payload = agent._post.call_args[0]
        self.assertEqual(payload["model"], "WS-C2960X-24")
        self.assertEqual(payload["serial"], "FDO12345678")

    def test_a_failed_triage_pushes_nothing(self):
        # A partial or empty push must never overwrite a good stored config.
        from unittest import mock
        from core import core_engine

        agent = self._agent()
        device = {"IP": "10.9.0.61", "Vendor": "cisco", "Group": "Generale"}
        with mock.patch.object(core_engine, "run_backup_and_triage",
                               return_value={"status": "error", "message": "boom"}):
            out = agent.push_backup(device)
        agent._post.assert_not_called()
        self.assertEqual(out["status"], "error")

    def test_interval_zero_disables_the_scheduled_phase(self):
        from unittest import mock
        agent = self._agent(backup_interval=0)
        with mock.patch.object(agent, "push_backup") as pb:
            n = agent.maybe_run_backups([{"IP": "10.9.0.62"}])
        pb.assert_not_called()
        self.assertEqual(n, 0)

    def test_the_phase_does_not_run_again_before_its_interval(self):
        from unittest import mock
        agent = self._agent(backup_interval=3600)
        with mock.patch.object(agent, "push_backup",
                               return_value={"status": "success"}) as pb:
            first = agent.maybe_run_backups([{"IP": "10.9.0.63"}])
            second = agent.maybe_run_backups([{"IP": "10.9.0.63"}])
        self.assertEqual(first, 1)
        self.assertEqual(second, 0)
        self.assertEqual(pb.call_count, 1)
        self.assertGreater(agent._last_backup, 0.0)

    def test_a_triage_job_runs_the_local_backup_and_reports_a_short_result(self):
        # The job result column is rendered verbatim in the job-history panel,
        # so it carries a summary and never the config text.
        from unittest import mock
        agent = self._agent()
        agent._get = mock.MagicMock()
        agent._get.return_value.json.return_value = {"jobs": [
            {"id": "j1", "device_ip": "10.9.0.64", "command": "", "kind": "triage"},
        ]}
        posted = []

        def _capture(path, body):
            posted.append((path, body))
            return mock.MagicMock()

        agent._post = mock.MagicMock(side_effect=_capture)

        with mock.patch.object(agent, "push_backup",
                               return_value={"status": "success", "file": "/x"}) as pb:
            agent.run_jobs([{"IP": "10.9.0.64", "Vendor": "cisco"}])

        pb.assert_called_once()
        results = [body for path, body in posted if path.endswith("/result")]
        self.assertEqual(results[0]["status"], "done")
        self.assertNotIn("hostname", results[0]["result"])


class AgentReportsItsRealVersion(unittest.TestCase):
    def test_the_hardcoded_version_literal_is_gone(self):
        # L'heartbeat mandava "2.6.0", una stringa che non corrisponde a nulla
        # nell'albero e che il centrale buttava via. Una risposta sbagliata e'
        # peggio di nessuna: e' cio' che rendeva "l'aggiornamento e' passato?"
        # una domanda senza risposta dalla dashboard.
        import pathlib
        src = (pathlib.Path(__file__).resolve().parents[1]
               / "services" / "probe_agent.py").read_text(encoding="utf-8")
        self.assertNotIn('"2.6.0"', src)

    def test_the_payload_carries_the_real_version_and_git_identity(self):
        from unittest import mock
        from core.version import __version__
        from services import probe_agent
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent.cfg = {"probe_id": "milan", "interval": 60, "syslog_port": 5514}
        # L'heartbeat riporta lo stato REALE del listener, quindi guarda il
        # collector: un Agent costruito con __new__ deve darglielo.
        agent.syslog_collector = None
        agent._start_ts = 0
        agent._post = mock.MagicMock()
        agent._post.return_value.json.return_value = {"ok": True}
        agent.heartbeat()
        _path, payload = agent._post.call_args[0]
        self.assertEqual(payload["version"], __version__)
        for key in ("commit", "branch", "dirty"):
            self.assertIn(key, payload)


class AgentSelfUpdateRestarts(unittest.TestCase):
    """git pull da solo non cambia il processo in esecuzione.

    Il codice nuovo sta sul disco e quello vecchio resta in memoria: il
    pannello flotta continuava a mostrare la versione vecchia e l'unico
    rimedio era un systemctl restart a mano sull'host della sede -- cioe'
    esattamente la shell che questa funzione esiste per evitare."""

    def _agent(self):
        from services import probe_agent
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent.cfg = {"probe_id": "milan"}
        return agent

    def test_a_pull_that_changed_something_restarts_the_agent(self):
        from unittest import mock
        from services import probe_agent
        agent = self._agent()
        with mock.patch("subprocess.run") as run,              mock.patch.object(probe_agent.threading, "Thread") as thread:
            run.return_value = mock.MagicMock(
                returncode=0, stdout="Updating 1234567..89abcde\n 3 files changed\n",
                stderr="")
            out = agent._execute_agent_rpc("_agent_self_update")
        self.assertEqual(out["status"], "done")
        thread.assert_called_once()
        self.assertIn("riavvio", out["result"].lower())

    def test_it_installs_requirements_before_restarting(self):
        # Un aggiornamento che aggiunge una dipendenza, riavviato senza
        # installarla, manda l'agente in crash-loop: systemd lo rialza, il
        # nuovo import fallisce, e la sede resta senza agente. L'ordine
        # (installa, poi riavvia) e' il punto del test.
        from unittest import mock
        from services import probe_agent
        agent = self._agent()
        calls = []

        def _run(argv, **kw):
            calls.append(argv)
            return mock.MagicMock(returncode=0, stdout="3 files changed", stderr="")

        with mock.patch("subprocess.run", side_effect=_run),              mock.patch.object(probe_agent.threading, "Thread") as thread:
            out = agent._execute_agent_rpc("_agent_self_update")
        self.assertEqual(out["status"], "done")
        self.assertEqual(calls[0][:2], ["git", "pull"])
        self.assertIn("-m", calls[1])
        self.assertIn("pip", calls[1])
        self.assertTrue(any("requirements.txt" in a for a in calls[1]), calls[1])
        thread.assert_called_once()

    def test_a_failed_install_does_not_restart(self):
        # Riavviare dopo un'installazione fallita e' esattamente il crash-loop
        # che si vuole evitare: meglio restare sul codice vecchio, che gira.
        from unittest import mock
        from services import probe_agent
        agent = self._agent()

        def _run(argv, **kw):
            if argv[0] == "git":
                return mock.MagicMock(returncode=0, stdout="3 files changed", stderr="")
            return mock.MagicMock(returncode=1, stdout="", stderr="No matching distribution")

        with mock.patch("subprocess.run", side_effect=_run),              mock.patch.object(probe_agent.threading, "Thread") as thread:
            out = agent._execute_agent_rpc("_agent_self_update")
        self.assertEqual(out["status"], "error")
        self.assertIn("dipendenze", out["result"].lower())
        thread.assert_not_called()

    def test_an_up_to_date_pull_does_not_restart(self):
        # Riavviare a vuoto interrompe i job in corso per niente.
        from unittest import mock
        from services import probe_agent
        agent = self._agent()
        with mock.patch("subprocess.run") as run,              mock.patch.object(probe_agent.threading, "Thread") as thread:
            run.return_value = mock.MagicMock(
                returncode=0, stdout="Already up to date.\n", stderr="")
            out = agent._execute_agent_rpc("_agent_self_update")
        self.assertEqual(out["status"], "done")
        thread.assert_not_called()
        self.assertEqual(run.call_count, 1, "nessuna installazione se non e' cambiato nulla")

    def test_a_failed_pull_does_not_restart(self):
        from unittest import mock
        from services import probe_agent
        agent = self._agent()
        with mock.patch("subprocess.run") as run,              mock.patch.object(probe_agent.threading, "Thread") as thread:
            run.return_value = mock.MagicMock(
                returncode=1, stdout="", stderr="error: cannot pull\n")
            out = agent._execute_agent_rpc("_agent_self_update")
        self.assertEqual(out["status"], "error")
        thread.assert_not_called()



class AgentLogTail(unittest.TestCase):
    def test_the_log_tail_rpc_returns_bounded_output(self):
        from unittest import mock
        from services import probe_agent
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent.cfg = {"probe_id": "milan"}
        fake = chr(10).join(f"line {i}" for i in range(1000))
        with mock.patch("subprocess.run") as run:
            run.return_value = mock.MagicMock(returncode=0, stdout=fake, stderr="")
            out = agent._execute_agent_rpc("_agent_logs")
        self.assertEqual(out["status"], "done")
        self.assertLessEqual(len(out["result"].splitlines()), 200)



class RelayCarriesTheBlacklistDecision(unittest.TestCase):
    """S4. M-1 gave admins an audited bypass of the CLI blacklist, and the
    relay dropped it: the job carried the command but not the decision, so
    the agent re-derived it from scratch and refused. Same admin, same
    command, two outcomes depending on where the device lives -- and the
    refusal arrived as a job result, not as an error anyone was watching.

    The flag widens the BLACKLIST only. The REST allowlist is re-verified by
    the agent on purpose (ADR-0008: credentials survive a compromised
    central), and no flag from the central may widen it.
    """

    def _agent(self):
        from services import probe_agent
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent.cfg = {"probe_id": "milan", "interval": 60}
        return agent

    def test_the_queued_job_records_the_bypass_the_central_authorised(self):
        from services import probe_manager
        job = probe_manager.enqueue_job("milan", "10.9.0.60", "reload",
                                       requested_by=ADMIN,
                                       blacklist_bypass=True)
        self.assertEqual(probe_manager.get_job(job["id"])["blacklist_bypass"], 1)

    def test_a_job_without_an_authorised_bypass_records_none(self):
        from services import probe_manager
        job = probe_manager.enqueue_job("milan", "10.9.0.61", "show version",
                                       requested_by=ADMIN)
        self.assertEqual(probe_manager.get_job(job["id"])["blacklist_bypass"], 0)

    def test_the_agent_honours_the_bypass_where_its_policy_grants_change(self):
        # ADR-0009: central's bypass is a request; the local policy grants it.
        import ipaddress
        from unittest import mock
        from services import agent_policy, probe_agent
        net = [ipaddress.ip_network("10.9.0.62/32")]
        agent_policy.install({"allowed": net, "change": net, "state": "reviewed", "path": ""})
        self.addCleanup(agent_policy.install, None)
        agent = self._agent()
        seen = {}

        def spy(device, command, bypass_blacklist=False):
            seen["bypass"] = bypass_blacklist
            return {"status": "success", "output": "ok"}

        with mock.patch.object(probe_agent.core_engine, "send_custom_command", spy),              mock.patch.object(agent, "_get") as get,              mock.patch.object(agent, "_post") as post:
            get.return_value = mock.MagicMock(
                json=lambda: {"jobs": [{"id": "j1", "device_ip": "10.9.0.62",
                                        "command": "reload", "kind": "cli",
                                        "blacklist_bypass": 1}]})
            agent.run_jobs([{"IP": "10.9.0.62", "Vendor": "cisco"}])
            self.assertTrue(post.called)
        self.assertIs(seen["bypass"], True)

    def test_without_the_flag_the_agent_still_applies_the_blacklist(self):
        from unittest import mock
        from services import probe_agent
        agent = self._agent()
        seen = {}

        def spy(device, command, bypass_blacklist=False):
            seen["bypass"] = bypass_blacklist
            return {"status": "success", "output": "ok"}

        with mock.patch.object(probe_agent.core_engine, "send_custom_command", spy),              mock.patch.object(agent, "_get") as get,              mock.patch.object(agent, "_post"):
            get.return_value = mock.MagicMock(
                json=lambda: {"jobs": [{"id": "j2", "device_ip": "10.9.0.62",
                                        "command": "reload", "kind": "cli"}]})
            agent.run_jobs([{"IP": "10.9.0.62", "Vendor": "cisco"}])
        self.assertIs(seen["bypass"], False)

    def test_the_flag_does_not_widen_the_rest_allowlist(self):
        import json as _json
        from unittest import mock
        from services import probe_agent
        agent = self._agent()
        spec = _json.dumps({"path": "cmdb/system/admin", "params": {}})
        with mock.patch.object(agent, "_get") as get,              mock.patch.object(agent, "_post") as post:
            get.return_value = mock.MagicMock(
                json=lambda: {"jobs": [{"id": "j3", "device_ip": "10.9.0.62",
                                        "command": spec, "kind": "rest",
                                        "blacklist_bypass": 1}]})
            agent.run_jobs([{"IP": "10.9.0.62", "Vendor": "fortigate"}])
            out = post.call_args[0][1]
        self.assertEqual(out["status"], "error")
        self.assertIn("non consentito", out["result"])

if __name__ == "__main__":
    unittest.main()


class AgentWlcClientsTest(unittest.TestCase):
    """A WLC at an agent site pushes its wireless clients as MAC rows and their
    MAC<->IP as ARP, like the central scan does."""

    def test_wlc_rows_and_arp_are_pushed(self):
        from unittest import mock
        from services import probe_agent
        from collectors import mac_collector, arp_collector
        agent = probe_agent.Agent.__new__(probe_agent.Agent)
        agent._post = mock.MagicMock()
        wlc = {"IP": "192.0.2.60", "Vendor": "cisco_wlc", "Hostname": "wlc-01"}
        arp = [{"mac": "aa:bb:cc:11:22:01", "ip": "192.0.2.31",
                "vlan": "", "interface": "AP:ap-01"}]
        res = {"rows": [{"mac": "aa:bb:cc:11:22:01", "interface": "AP:ap-01"}],
               "arp": arp, "error": None}
        with mock.patch.object(mac_collector, "collect_wlc", return_value=res), \
                mock.patch.object(arp_collector, "collect_from_device",
                                  return_value={"status": "error", "message": "x"}):
            agent.push_mac([wlc])
            agent.push_arp([wlc])
        mac_call, arp_call = agent._post.call_args_list
        self.assertEqual(mac_call.args[0], "/api/agent/mac")
        self.assertEqual(mac_call.args[1]["collections"][0]["rows"], res["rows"])
        self.assertEqual(arp_call.args[1]["collections"],
                         [{"source_ip": "192.0.2.60", "source_name": "wlc-01",
                           "source_type": "wlc", "entries": arp}])
