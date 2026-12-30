# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Test unitari di fortigate_service (REST primario + fallback SSH, mockati)."""
import json
import os
import tempfile
import unittest
from unittest import mock

from services import fortigate_service as fgs

DEVICE = {"IP": "192.0.2.1", "Vendor": "fortinet", "Profile": "custom",
          "Username": "admin", "Password": "", "Enable Secret": ""}


def _resp(status=200, payload=None, text=""):
    r = mock.Mock()
    r.status_code = status
    r.text = text or json.dumps(payload or {})
    r.json = mock.Mock(return_value=payload if payload is not None else {})
    return r


class TokenStoreTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = fgs.TOKENS_FILE
        fgs.TOKENS_FILE = os.path.join(self._tmp.name, "fortigate_tokens.json")

    def tearDown(self):
        fgs.TOKENS_FILE = self._orig
        self._tmp.cleanup()

    def test_set_get_remove_token(self):
        fgs.set_api_token("192.0.2.1", "tok123", port=8443, verify_tls=True)
        token, port, verify = fgs.get_api_config("192.0.2.1")
        self.assertEqual(token, "tok123")
        self.assertEqual(port, 8443)
        self.assertTrue(verify)
        # il token non compare in chiaro su disco
        raw = open(fgs.TOKENS_FILE, encoding="utf-8").read()
        self.assertNotIn("tok123", raw)
        self.assertIn("192.0.2.1", fgs.token_status())
        fgs.set_api_token("192.0.2.1", "")
        self.assertIsNone(fgs.get_api_config("192.0.2.1")[0])

    def test_default_verify_tls_is_false(self):
        # Senza indicazione esplicita, il default deve restare non-verificato:
        # i FortiGate usano quasi sempre un certificato self-signed.
        fgs.set_api_token("192.0.2.2", "tok")
        _, _, verify = fgs.get_api_config("192.0.2.2")
        self.assertFalse(verify)

    def test_api_get_without_token(self):
        with self.assertRaises(fgs.FortiGateError):
            fgs.api_get("192.0.2.9", "monitor/system/status")


class TestHaGetters(unittest.TestCase):
    @mock.patch("services.fortigate_service.api_get")
    def test_get_ha_status_and_checksums_call_api_get(self, mock_api_get):
        mock_api_get.return_value = {"results": {}}
        dev = {"IP": "10.0.0.1"}
        fgs.get_ha_status(dev)
        # ha-status non esiste in FortiOS 7.4: verificato 404 sul box di lab.
        mock_api_get.assert_called_with("10.0.0.1", "monitor/system/ha-peer")
        fgs.get_ha_checksums(dev)
        mock_api_get.assert_called_with("10.0.0.1", "monitor/system/ha-checksums")


class ApiOrSshTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = fgs.TOKENS_FILE
        fgs.TOKENS_FILE = os.path.join(self._tmp.name, "t.json")

    def tearDown(self):
        fgs.TOKENS_FILE = self._orig
        self._tmp.cleanup()

    def test_api_primary(self):
        fgs.set_api_token(DEVICE["IP"], "tok")
        payload = {"results": [{"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:ff"}]}
        with mock.patch.object(fgs.requests, "request", return_value=_resp(200, payload)):
            out = fgs.get_arp_table(DEVICE)
        self.assertEqual(out["source"], "api")
        self.assertEqual(out["data"][0]["ip"], "10.0.0.5")

    def test_ssh_fallback_when_no_token(self):
        with mock.patch.object(fgs, "ssh_command", return_value="arp output") as m:
            out = fgs.get_arp_table(DEVICE)
        self.assertEqual(out["source"], "ssh")
        self.assertIn("token API", out["api_error"])
        self.assertEqual(out["data"], "arp output")
        m.assert_called_once()

    def test_both_fail(self):
        with mock.patch.object(fgs, "ssh_command",
                               side_effect=fgs.FortiGateError("ssh ko")):
            with self.assertRaises(fgs.FortiGateError) as ctx:
                fgs.get_arp_table(DEVICE)
        self.assertIn("API:", str(ctx.exception))
        self.assertIn("SSH:", str(ctx.exception))

    def test_ssl_cert_error_gives_hint(self):
        fgs.set_api_token(DEVICE["IP"], "tok")
        err = fgs.requests.exceptions.SSLError(
            "certificate verify failed: unable to get local issuer certificate")
        with mock.patch.object(fgs.requests, "request", side_effect=err):
            with self.assertRaises(fgs.FortiGateError) as ctx:
                fgs.api_get(DEVICE["IP"], "monitor/system/status")
        msg = str(ctx.exception)
        self.assertIn("self-signed", msg)
        self.assertIn("Verifica certificato TLS", msg)

    def test_policy_lookup_api_only(self):
        fgs.set_api_token(DEVICE["IP"], "tok")
        payload = {"results": {"policy_id": 7, "success": True}}
        with mock.patch.object(fgs.requests, "request", return_value=_resp(200, payload)) as m:
            out = fgs.policy_lookup(DEVICE, "10.0.0.5", "example.com",
                                    dest_port=443, srcintf="port2")
        self.assertEqual(out["data"]["policy_id"], 7)
        params = m.call_args.kwargs["params"]
        # I nomi sono quelli di FortiOS, non quelli della CLI: `srcip` e un
        # protocollo per nome facevano fallire la lookup con un 4xx che la UI
        # rendeva come "non disponibile su questo dispositivo".
        self.assertEqual(params["sourceip"], "10.0.0.5")
        self.assertNotIn("srcip", params)
        self.assertEqual(params["dest"], "example.com")
        self.assertEqual(params["srcintf"], "port2")
        self.assertEqual(params["protocol"], 6)
        self.assertEqual(params["destport"], 443)

    def test_policy_lookup_icmp_sends_no_port(self):
        params = fgs.policy_lookup_params("10.0.0.5", "8.8.8.8",
                                          protocol="ICMP", srcintf="port2")
        self.assertEqual(params["protocol"], 1)
        self.assertNotIn("destport", params)

    def test_policy_lookup_derives_ingress_interface_from_route(self):
        """srcintf omesso: si deduce dalla rotta verso il client."""
        fgs.set_api_token(DEVICE["IP"], "tok")
        route = {"source": "api", "data": {"matched": True, "interface": "port3"}}
        payload = {"results": {"policy_id": 4}}
        with mock.patch.object(fgs, "get_route_for", return_value=route),              mock.patch.object(fgs.requests, "request", return_value=_resp(200, payload)) as m:
            out = fgs.policy_lookup(DEVICE, "10.0.0.5", "example.com")
        self.assertEqual(out["srcintf"], "port3")
        self.assertEqual(m.call_args.kwargs["params"]["srcintf"], "port3")

    def test_policy_lookup_without_interface_or_route_is_explicit(self):
        fgs.set_api_token(DEVICE["IP"], "tok")
        with mock.patch.object(fgs, "get_route_for",
                               return_value={"data": {"matched": False}}):
            with self.assertRaises(fgs.FortiGateError) as ctx:
                fgs.policy_lookup(DEVICE, "10.0.0.5", "example.com")
        self.assertIn("interfaccia di ingresso", str(ctx.exception))


class SessionsTest(unittest.TestCase):
    """Le due meta' della diagnosi client che fallivano insieme su 7.6.7."""

    def test_the_session_list_path_is_tried_first(self):
        # `monitor/firewall/session` da solo torna 404 su 7.6.7: il body dice
        # path=firewall name=session action="" — il path c'e', l'azione GET no.
        fgs.set_api_token(DEVICE["IP"], "tok")
        with mock.patch.object(fgs.requests, "request",
                               return_value=_resp(200, {"results": []})) as m:
            fgs.get_sessions(DEVICE, src_ip="10.0.1.3")
        self.assertIn("monitor/firewall/session/select", m.call_args.args[1])

    def test_the_older_path_is_the_second_attempt(self):
        fgs.set_api_token(DEVICE["IP"], "tok")
        calls = []

        def answer(method, url, **kw):
            calls.append(url)
            if "session/select" in url:
                return _resp(404, {"path": "firewall", "name": "session"})
            return _resp(200, {"results": [{"policy_id": 1}]})

        with mock.patch.object(fgs.requests, "request", side_effect=answer):
            out = fgs.get_sessions(DEVICE, src_ip="10.0.1.3")
        self.assertEqual(out["source"], "api")
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[1].endswith("monitor/firewall/session"))

    def test_a_multiline_cli_sequence_is_sent_one_line_at_a_time(self):
        """netmiko aspetta il prompt DOPO il comando che gli si passa.

        Passandogliene tre separati da newline aspettava un prompt che
        conteneva tutte e tre le righe: "Pattern not detected", con l'intero
        blocco riportato come pattern cercato. E' l'errore che la sezione
        `sessions` della diagnosi client mostrava a schermo."""
        sent = []

        class FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def send_command(self, command, read_timeout=None):
                sent.append(command)
                return f"out:{command}"

        with mock.patch("core.net_ssh.ConnectHandler", return_value=FakeConn()),              mock.patch.object(fgs, "get_device_credentials", create=True,
                               return_value=("u", "p", "")),              mock.patch("core.core_engine.get_device_credentials",
                        return_value=("u", "p", "")),              mock.patch("core.core_engine.get_device_port", return_value=22):
            out = fgs.ssh_command(DEVICE, "diagnose sys session filter clear\n"
                                          "diagnose sys session filter src 10.0.1.3\n"
                                          "diagnose sys session list")
        self.assertEqual(sent, ["diagnose sys session filter clear",
                                "diagnose sys session filter src 10.0.1.3",
                                "diagnose sys session list"])
        self.assertIn("out:diagnose sys session list", out)

    def test_a_single_command_is_unchanged(self):
        sent = []

        class FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def send_command(self, command, read_timeout=None):
                sent.append(command)
                return "ok"

        with mock.patch("core.net_ssh.ConnectHandler", return_value=FakeConn()),              mock.patch("core.core_engine.get_device_credentials",
                        return_value=("u", "p", "")),              mock.patch("core.core_engine.get_device_port", return_value=22):
            self.assertEqual(fgs.ssh_command(DEVICE, "get system status"), "ok")
        self.assertEqual(sent, ["get system status"])


class PolicyAddressResolutionTest(unittest.TestCase):
    """Gli indirizzi di una policy sono nomi di oggetti: la tabella deve
    poterli mostrare come reti, senza aprire l'address book a parte."""

    def test_subnet_and_range_become_literals(self):
        self.assertEqual(
            fgs._address_literal({"type": "ipmask", "subnet": "192.0.2.0 255.255.255.0"}),
            "192.0.2.0/24")
        self.assertEqual(
            fgs._address_literal({"type": "iprange", "start-ip": "192.0.2.10",
                                  "end-ip": "192.0.2.20"}),
            "192.0.2.10-192.0.2.20")

    def test_fqdn_has_no_literal(self):
        """None, non il nome o una stringa vuota: un FQDN non HA un indirizzo
        finche' non lo si risolve, e inventarne uno sarebbe peggio."""
        self.assertIsNone(fgs._address_literal({"type": "fqdn", "fqdn": "example.com"}))
        self.assertIsNone(fgs._address_literal({"type": "geography", "country": "IT"}))

    def test_resolve_field_expands_names_and_all(self):
        amap = {"LAN": "192.0.2.0/24", "port2 address": "198.51.100.1"}
        self.assertEqual(fgs._resolve_addr_field([{"name": "LAN"}], amap), "192.0.2.0/24")
        self.assertEqual(fgs._resolve_addr_field([{"name": "all"}], amap), "0.0.0.0/0")
        self.assertEqual(fgs._resolve_addr_field([{"name": "port2 address"}], amap),
                         "198.51.100.1")
        self.assertIsNone(fgs._resolve_addr_field([{"name": "web-servers-fqdn"}], amap))

    def test_interface_objects_come_from_the_interface_ip(self):
        """"port2 address" non sta nell'address book: senza questo ramo la
        policy della schermata resta illeggibile."""
        with mock.patch.object(fgs, "get_firewall_addresses", return_value={"data": []}),              mock.patch.object(fgs, "get_interfaces",
                               return_value={"data": [{"name": "port2",
                                                       "ip": "198.51.100.1"}]}),              mock.patch.object(fgs, "get_address_groups", return_value={"data": []}):
            amap = fgs._address_map(DEVICE)
        self.assertEqual(amap["port2 address"], "198.51.100.1")

    def test_group_expands_to_member_literals(self):
        with mock.patch.object(fgs, "get_firewall_addresses", return_value={"data": [
                {"name": "A", "type": "ipmask", "subnet": "192.0.2.0 255.255.255.0"},
                {"name": "B", "type": "ipmask", "subnet": "198.51.100.0 255.255.255.0"}]}),              mock.patch.object(fgs, "get_interfaces", return_value={"data": []}),              mock.patch.object(fgs, "get_address_groups", return_value={"data": [
                 {"name": "G", "member": [{"name": "A"}, {"name": "B"}]}]}):
            amap = fgs._address_map(DEVICE)
        self.assertEqual(amap["G"], "192.0.2.0/24, 198.51.100.0/24")

    def test_address_map_survives_a_missing_source(self):
        """Ogni sorgente e' best-effort: un errore su una non deve far
        fallire l'elenco delle policy."""
        with mock.patch.object(fgs, "get_firewall_addresses",
                               side_effect=fgs.FortiGateError("403")),              mock.patch.object(fgs, "get_interfaces",
                               return_value={"data": [{"name": "port1",
                                                       "ip": "192.0.2.1"}]}),              mock.patch.object(fgs, "get_address_groups",
                               side_effect=fgs.FortiGateError("403")):
            amap = fgs._address_map(DEVICE)
        self.assertEqual(amap, {"port1 address": "192.0.2.1"})


class FirewallCmdbSlimTest(unittest.TestCase):
    """Inventario cmdb 'slim' (address/policy/service) via api_get_cmdb: sola
    REST, con format/filter proiettati come da doc Fortinet 'Using APIs'."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = fgs.TOKENS_FILE
        fgs.TOKENS_FILE = os.path.join(self._tmp.name, "t.json")
        fgs.set_api_token(DEVICE["IP"], "tok")

    def tearDown(self):
        fgs.TOKENS_FILE = self._orig
        self._tmp.cleanup()

    def test_api_get_cmdb_builds_format_and_filter_params(self):
        with mock.patch.object(fgs.requests, "request", return_value=_resp(200, {"results": []})) as m:
            fgs.api_get_cmdb(DEVICE["IP"], "cmdb/firewall/address",
                             fmt="name|type|subnet", flt="name=@LAN")
        params = m.call_args.kwargs["params"]
        self.assertEqual(params["format"], "name|type|subnet")
        self.assertEqual(params["filter"], "name=@LAN")

    def test_get_firewall_addresses(self):
        payload = {"results": [{"name": "LAN", "type": "ipmask",
                                 "subnet": "10.0.0.0 255.255.255.0", "comment": "lan net"}]}
        with mock.patch.object(fgs.requests, "request", return_value=_resp(200, payload)) as m:
            out = fgs.get_firewall_addresses(DEVICE)
        self.assertEqual(out["source"], "api")
        self.assertEqual(out["data"][0]["name"], "LAN")
        url = m.call_args.args[1] if m.call_args.args else m.call_args.kwargs.get("url")
        self.assertIn("cmdb/firewall/address", url)
        self.assertEqual(m.call_args.kwargs["params"]["format"],
                         "name|type|subnet|fqdn|start-ip|end-ip|comment")

    def test_get_firewall_policy_objects(self):
        payload = {"results": [{"policyid": 1, "name": "allow-out", "action": "accept",
                                 "status": "enable"}]}
        with mock.patch.object(fgs.requests, "request", return_value=_resp(200, payload)) as m:
            out = fgs.get_firewall_policy_objects(DEVICE)
        self.assertEqual(out["data"][0]["policyid"], 1)
        self.assertIn("policyid", m.call_args.kwargs["params"]["format"])

    def test_get_firewall_custom_services(self):
        payload = {"results": [{"name": "CUSTOM-8080", "tcp-portrange": "8080"}]}
        with mock.patch.object(fgs.requests, "request", return_value=_resp(200, payload)) as m:
            out = fgs.get_firewall_custom_services(DEVICE)
        self.assertEqual(out["data"][0]["name"], "CUSTOM-8080")
        url = m.call_args.args[1] if m.call_args.args else m.call_args.kwargs.get("url")
        self.assertIn("cmdb/firewall.service/custom", url)

    def test_firewall_addresses_raises_without_token(self):
        fgs.set_api_token(DEVICE["IP"], "")
        with self.assertRaises(fgs.FortiGateError):
            fgs.get_firewall_addresses(DEVICE)


class DiagnoseClientTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = fgs.TOKENS_FILE
        fgs.TOKENS_FILE = os.path.join(self._tmp.name, "t.json")

    def tearDown(self):
        fgs.TOKENS_FILE = self._orig
        self._tmp.cleanup()

    def test_mac_resolved_to_ip_and_sections_best_effort(self):
        arp = {"source": "api", "data": [{"ip": "10.0.0.5", "mac": "AA:BB:CC:DD:EE:FF"}]}
        with mock.patch.object(fgs, "get_device_inventory",
                               side_effect=fgs.FortiGateError("no api")), \
             mock.patch.object(fgs, "get_arp_table", return_value=arp), \
             mock.patch.object(fgs, "get_dhcp_leases", return_value={"source": "api", "data": []}), \
             mock.patch.object(fgs, "get_sessions", return_value={"source": "api", "data": []}), \
             mock.patch.object(fgs, "get_traffic_logs", return_value={"source": "api", "data": []}), \
             mock.patch.object(fgs, "policy_lookup", return_value={"source": "api", "data": {"policy_id": 3}}), \
             mock.patch.object(fgs, "get_wifi_clients", return_value={"source": "api", "data": []}):
            out = fgs.diagnose_client(DEVICE, "aa-bb-cc-dd-ee-ff", dest="example.com")
        self.assertEqual(out["client_type"], "mac")
        self.assertEqual(out["resolved_ip"], "10.0.0.5")
        # sezione fallita riportata come errore, non solleva
        self.assertIn("error", out["sections"]["device_inventory"])
        self.assertEqual(out["sections"]["policy_lookup"]["data"]["policy_id"], 3)


class TrafficLogCategoryTest(unittest.TestCase):
    """Il router deve poter scegliere la categoria di log: i parametri
    esistevano nel service ma nessuno schema li trasportava."""

    @mock.patch("services.fortigate_service.api_get")
    def test_log_type_and_subtype_reach_the_api_path(self, mock_api_get):
        mock_api_get.return_value = {"results": []}
        fgs.get_traffic_logs(DEVICE, log_device="memory",
                             log_type="utm", log_subtype="virus",
                             cli_category="virus")
        path = mock_api_get.call_args[0][1]
        self.assertEqual(path, "log/memory/utm/virus")

    @mock.patch("services.fortigate_service.api_get")
    def test_defaults_are_the_historic_traffic_forward(self, mock_api_get):
        mock_api_get.return_value = {"results": []}
        fgs.get_traffic_logs(DEVICE)
        self.assertEqual(mock_api_get.call_args[0][1], "log/disk/traffic/forward")

    @mock.patch("services.fortigate_service.api_get")
    def test_forward_view_drops_local_rows(self, mock_api_get):
        # La GUI del FortiGate separa Forward Traffic (transito, policy
        # normali) da Local Traffic (verso/da gli IP del FortiGate, local-in
        # policy). Entrambi possono avere policyid 0, quindi l'id non li
        # distingue: il campo che lo fa è `subtype`. Chiedendo forward non
        # deve comparire una riga local.
        mock_api_get.return_value = {"results": [
            {"subtype": "forward", "srcip": "198.51.100.10", "policyid": 2},
            {"subtype": "local", "srcip": "192.0.2.1", "policyid": 0},
            {"subtype": "forward", "srcip": "198.51.100.11", "policyid": 0},
        ]}
        res = fgs.get_traffic_logs(DEVICE, log_subtype="forward")
        self.assertEqual([r["subtype"] for r in res["data"]], ["forward", "forward"])
        self.assertTrue(res["subtype_enforced"])

    @mock.patch("services.fortigate_service.api_get")
    def test_local_view_keeps_only_local_rows(self, mock_api_get):
        mock_api_get.return_value = {"results": [
            {"subtype": "forward", "srcip": "198.51.100.10"},
            {"subtype": "local", "srcip": "192.0.2.1"},
        ]}
        res = fgs.get_traffic_logs(DEVICE, log_subtype="local")
        self.assertEqual([r["srcip"] for r in res["data"]], ["192.0.2.1"])

    @mock.patch("services.fortigate_service.api_get")
    def test_rows_without_subtype_are_never_dropped(self, mock_api_get):
        # Se le righe non dichiarano il sottotipo, filtrare svuoterebbe la
        # vista: "nessun log" è una diagnosi peggiore del problema.
        mock_api_get.return_value = {"results": [
            {"srcip": "198.51.100.10"}, {"srcip": "198.51.100.11"},
        ]}
        res = fgs.get_traffic_logs(DEVICE, log_subtype="forward")
        self.assertEqual(len(res["data"]), 2)
        self.assertFalse(res["subtype_enforced"])

    @mock.patch("services.fortigate_service.api_get")
    def test_enforced_flag_is_false_when_fortios_honoured_the_path(self, mock_api_get):
        mock_api_get.return_value = {"results": [
            {"subtype": "forward"}, {"subtype": "forward"},
        ]}
        res = fgs.get_traffic_logs(DEVICE, log_subtype="forward")
        self.assertEqual(len(res["data"]), 2)
        self.assertFalse(res["subtype_enforced"])

    @mock.patch("services.fortigate_service.api_get")
    def test_subtype_is_also_asked_as_a_filter(self, mock_api_get):
        # `rows` limita le righe che il FortiGate restituisce PRIMA del filtro
        # locale: senza filtro sul sottotipo, chiedere 100 righe forward su un
        # apparato pieno di traffico locale ne restituiva zero.
        mock_api_get.return_value = {"results": [{"subtype": "forward"}]}
        fgs.get_traffic_logs(DEVICE, log_subtype="forward")
        self.assertIn("subtype==forward", mock_api_get.call_args[0][2]["filter"])

    @mock.patch("services.fortigate_service.api_get")
    def test_sterile_subtype_filter_falls_back_to_the_unfiltered_query(self, mock_api_get):
        # Versione che accetta il filtro ma non lo capisce: zero righe. Deve
        # ritentare senza, altrimenti il filtro costa i log che doveva salvare.
        mock_api_get.side_effect = [
            {"results": []},
            {"results": [{"subtype": "forward"}, {"subtype": "local"}]},
        ]
        res = fgs.get_traffic_logs(DEVICE, log_subtype="forward")
        self.assertNotIn("filter", mock_api_get.call_args[0][2])
        self.assertEqual([r["subtype"] for r in res["data"]], ["forward"])
        self.assertTrue(res["subtype_enforced"])

    @mock.patch("services.fortigate_service.api_get")
    def test_rejected_subtype_filter_falls_back_before_changing_log_device(self, mock_api_get):
        # Filtro rifiutato su disk: si ritenta disk senza filtro, non si passa
        # subito a memory (che ha una finestra di log molto più corta).
        mock_api_get.side_effect = [
            fgs.FortiGateError("filtro non supportato"),
            {"results": [{"subtype": "forward"}]},
        ]
        res = fgs.get_traffic_logs(DEVICE, log_subtype="forward")
        self.assertEqual(res["log_device"], "disk")
        self.assertEqual(len(res["data"]), 1)

    @mock.patch("services.fortigate_service.ssh_command")
    @mock.patch("services.fortigate_service.api_get")
    def test_cli_fallback_filters_the_subtype_too(self, mock_api_get, mock_ssh):
        # `execute log filter category traffic` da solo mescola forward, local
        # e multicast: chi chiedeva forward si vedeva il traffico locale. Il
        # percorso REST distingue i due, il fallback deve farlo anche lui.
        mock_api_get.side_effect = fgs.FortiGateError("log REST non disponibile")
        mock_ssh.return_value = "date=2026-08-02 time=10:00:00 srcip=192.0.2.10"
        res = fgs.get_traffic_logs(DEVICE, log_subtype="forward")
        script = mock_ssh.call_args[0][1]
        self.assertIn("execute log filter field subtype forward", script)
        self.assertEqual(res["source"], "ssh")

    @mock.patch("services.fortigate_service.api_get")
    def test_date_range_is_walked_one_day_at_a_time(self, mock_api_get):
        # FortiOS 7.4 risponde HTTP 500 a `date>=`/`date<=` e ripetendo lo
        # stesso campo vince l'ultimo filtro (nessun OR): l'unica forma
        # esatta è `date==<giorno>`, una richiesta per giornata.
        mock_api_get.return_value = {"results": [{"subtype": "forward"}]}
        res = fgs.get_traffic_logs(DEVICE, since="2026-08-01", until="2026-08-03")
        self.assertEqual(res["days_queried"], 3)
        asked = [f for c in mock_api_get.call_args_list
                 for f in c[0][2].get("filter", [])]
        self.assertEqual([f for f in asked if f.startswith("date")],
                         ["date==2026-08-03", "date==2026-08-02", "date==2026-08-01"])
        self.assertFalse([f for f in asked if ">=" in f or "<=" in f])

    @mock.patch("services.fortigate_service.api_get")
    def test_day_walk_stops_as_soon_as_count_is_reached(self, mock_api_get):
        # Camminare tutto l'intervallo quando le righe chieste ci sono già
        # sarebbe una richiesta per giorno senza motivo.
        mock_api_get.return_value = {"results": [{"subtype": "forward"}] * 100}
        res = fgs.get_traffic_logs(DEVICE, count=100,
                                   since="2026-07-01", until="2026-08-03")
        self.assertEqual(len(res["data"]), 100)
        self.assertEqual(mock_api_get.call_count, 1)

    @mock.patch("services.fortigate_service.api_get")
    def test_no_date_filter_by_default(self, mock_api_get):
        mock_api_get.return_value = {"results": []}
        fgs.get_traffic_logs(DEVICE)
        self.assertNotIn("filter", mock_api_get.call_args[0][2] or {})

    def test_open_ended_range_is_capped(self):
        # since senza until arriva a oggi; un intervallo assurdo non deve
        # diventare una richiesta per giorno all'infinito.
        self.assertEqual(fgs._log_range_days(None, None), [])
        self.assertEqual(fgs._log_range_days("2026-08-03", "2026-08-01"), [])
        self.assertEqual(len(fgs._log_range_days("2020-01-01", "2026-08-03")), 31)
        self.assertEqual(fgs._log_range_days("2026-08-02", "2026-08-03"),
                         ["2026-08-03", "2026-08-02"])

    @mock.patch("services.fortigate_service.time.sleep", lambda _: None)
    @mock.patch("services.fortigate_service.api_get")
    def test_partial_search_is_polled_until_ready(self, mock_api_get):
        # La ricerca log è asincrona: la prima risposta può essere
        # `ready: False` con zero righe mentre il motore sta ancora
        # scorrendo. Fermarsi lì mostra "nessun log" a una query piena.
        mock_api_get.side_effect = [
            {"session_id": 7, "ready": False, "total_lines": 0, "results": []},
            {"session_id": 7, "ready": False, "total_lines": 0, "results": []},
            {"session_id": 7, "ready": True, "total_lines": 2, "results": [
                {"subtype": "forward"}, {"subtype": "forward"}]},
        ]
        res = fgs.get_traffic_logs(DEVICE)
        self.assertEqual(len(res["data"]), 2)
        # i poll successivi riprendono la stessa ricerca, non ne aprono altre
        self.assertEqual(mock_api_get.call_args[0][2]["session_id"], 7)

    @mock.patch("services.fortigate_service.api_get")
    def test_response_without_ready_is_not_polled(self, mock_api_get):
        # `ready` assente = risposta non asincrona: attenderla bloccherebbe
        # la pagina per il deadline intero a ogni query.
        mock_api_get.return_value = {"results": [{"subtype": "forward"}]}
        fgs.get_traffic_logs(DEVICE)
        self.assertEqual(mock_api_get.call_count, 1)


class PoliciesWithStatsTest(unittest.TestCase):
    """Le policy mai colpite sono un rilievo d'audit: il join deve
    distinguere 'zero hit' da 'contatore assente'."""

    CONFIG = [
        {"policyid": 1, "name": "allow-web", "action": "accept", "status": "enable"},
        {"policyid": 2, "name": "dead-rule", "action": "accept", "status": "enable"},
        {"policyid": 3, "name": "no-counter", "action": "deny", "status": "enable"},
    ]
    STATS = [
        {"policyid": 1, "hit_count": 42, "bytes": 1024,
         "active_sessions": 3, "last_used": "2026-08-01 10:00:00"},
        {"policyid": 2, "hit_count": 0, "bytes": 0, "active_sessions": 0},
    ]

    def _run(self, stats_side_effect=None):
        with mock.patch.object(fgs, "get_firewall_policy_objects",
                               return_value={"source": "api", "data": self.CONFIG}), \
             mock.patch.object(fgs, "_address_map", return_value={}), \
             mock.patch.object(fgs, "get_policy_stats",
                               side_effect=stats_side_effect,
                               return_value={"source": "api", "data": self.STATS}):
            return fgs.get_policies_with_stats(DEVICE)

    def test_counters_are_joined_on_policyid(self):
        rows = {r["policyid"]: r for r in self._run()["data"]}
        self.assertEqual(rows[1]["hit_count"], 42)
        self.assertEqual(rows[1]["active_sessions"], 3)
        self.assertFalse(rows[1]["never_hit"])

    def test_zero_hit_policy_is_flagged(self):
        rows = {r["policyid"]: r for r in self._run()["data"]}
        self.assertEqual(rows[2]["hit_count"], 0)
        self.assertTrue(rows[2]["never_hit"], "una policy con hit_count 0 è morta")

    def test_policy_absent_from_stats_is_not_flagged_as_dead(self):
        # Nessun contatore != contatore a zero: senza dato non si può dire
        # che la regola sia morta, e marcarla sarebbe un falso positivo.
        rows = {r["policyid"]: r for r in self._run()["data"]}
        self.assertEqual(rows[3]["hit_count"], 0)
        self.assertFalse(rows[3]["never_hit"])

    def test_config_survives_a_stats_failure(self):
        res = self._run(stats_side_effect=fgs.FortiGateError("monitor down"))
        self.assertEqual(len(res["data"]), 3)
        self.assertIn("monitor down", res["stats_error"])
        self.assertFalse(any(r["never_hit"] for r in res["data"]))


class SystemGroupTest(unittest.TestCase):
    @mock.patch("services.fortigate_service.api_get")
    def test_resources_merges_usage_and_time(self, mock_api_get):
        mock_api_get.side_effect = [{"results": {"cpu": 7}}, {"results": {"time": 1}}]
        res = fgs.get_system_resources(DEVICE)
        self.assertEqual([c[0][1] for c in mock_api_get.call_args_list],
                         ["monitor/system/resource/usage", "monitor/system/time"])
        self.assertEqual(res["data"]["usage"], {"cpu": 7})
        self.assertEqual(res["data"]["time"], {"time": 1})

    @mock.patch("services.fortigate_service.api_get")
    def test_ha_merges_status_and_checksums(self, mock_api_get):
        mock_api_get.side_effect = [{"results": {"mode": "a-p"}}, {"results": {"cs": "x"}}]
        res = fgs.get_ha(DEVICE)
        self.assertEqual(res["data"]["status"], {"mode": "a-p"})
        self.assertEqual(res["data"]["checksums"], {"cs": "x"})

    @mock.patch("services.fortigate_service.api_get_cmdb")
    def test_admins_are_projected(self, mock_cmdb):
        mock_cmdb.return_value = {"results": [{"name": "admin"}]}
        fgs.get_admins(DEVICE)
        self.assertEqual(mock_cmdb.call_args[0][1], "cmdb/system/admin")
        self.assertEqual(mock_cmdb.call_args[1]["fmt"], fgs.ADMIN_FIELDS)

    def test_admin_projection_carries_no_secret(self):
        # La proiezione è l'unica barriera fra gli account admin del
        # FortiGate e il browser: nessun campo che possa contenere una
        # credenziale deve comparirci.
        for banned in ("password", "passwd", "secret", "key", "hash"):
            self.assertNotIn(banned, fgs.ADMIN_FIELDS.lower())

    @mock.patch("services.fortigate_service.api_get")
    def test_simple_monitor_getters_hit_the_right_paths(self, mock_api_get):
        mock_api_get.return_value = {"results": []}
        for fn, path in ((fgs.get_banned_users, "monitor/user/banned"),
                         (fgs.get_config_revisions, "monitor/system/config-revision"),
                         (fgs.get_certificates, "monitor/system/available-certificates")):
            fn(DEVICE)
            self.assertEqual(mock_api_get.call_args[0][1], path)


class SdwanHealthTest(unittest.TestCase):
    @mock.patch("services.fortigate_service.api_get")
    def test_hits_the_documented_health_check_path(self, mock_api_get):
        # Percorso confermato da docs/reference/fortios/rest-api.md.
        mock_api_get.return_value = {"results": {}}
        fgs.get_sdwan_health(DEVICE)
        self.assertEqual(mock_api_get.call_args[0][1], "monitor/virtual-wan/health-check")


class FirewallObjectsTest(unittest.TestCase):
    @mock.patch("services.fortigate_service.api_get_cmdb")
    def test_each_getter_hits_its_cmdb_path(self, mock_cmdb):
        mock_cmdb.return_value = {"results": []}
        for fn, path in ((fgs.get_address_groups, "cmdb/firewall/addrgrp"),
                         (fgs.get_service_groups, "cmdb/firewall.service/group"),
                         (fgs.get_vips, "cmdb/firewall/vip"),
                         (fgs.get_ip_pools, "cmdb/firewall/ippool")):
            fn(DEVICE)
            self.assertEqual(mock_cmdb.call_args[0][1], path)

    @mock.patch("services.fortigate_service.api_get_cmdb")
    def test_security_profiles_aggregate_six_families(self, mock_cmdb):
        mock_cmdb.return_value = {"results": [{"name": "default"}]}
        res = fgs.get_security_profiles(DEVICE)
        self.assertEqual(
            set(res["data"]),
            {"antivirus", "ips", "webfilter", "application", "dnsfilter", "ssl_ssh"},
        )
        self.assertEqual(res["data"]["antivirus"], [{"name": "default"}])
        self.assertEqual(res["data"]["dnsfilter"], [{"name": "default"}])
        self.assertEqual(res["data"]["ssl_ssh"], [{"name": "default"}])

    @mock.patch("services.fortigate_service.api_get_cmdb")
    def test_a_missing_profile_family_does_not_sink_the_others(self, mock_cmdb):
        # Una licenza senza IPS non deve svuotare antivirus e webfilter.
        mock_cmdb.side_effect = [{"results": [{"name": "av"}]},
                                 fgs.FortiGateError("404 ips"),
                                 {"results": []}, {"results": []},
                                 {"results": []}, {"results": []}]
        res = fgs.get_security_profiles(DEVICE)
        self.assertEqual(res["data"]["antivirus"], [{"name": "av"}])
        self.assertEqual(res["data"]["ips"], [])
        self.assertIn("ips", res["errors"])


class L7PoliciesSessionsAndAdvisorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = fgs.TOKENS_FILE
        fgs.TOKENS_FILE = os.path.join(self._tmp.name, "t.json")
        fgs.set_api_token(DEVICE["IP"], "tok")

    def tearDown(self):
        fgs.TOKENS_FILE = self._orig
        self._tmp.cleanup()

    def test_policies_with_stats_includes_l7_and_spu_fields(self):
        cfg = [{
            "policyid": 10,
            "name": "web-in",
            "action": "accept",
            "status": "enable",
            "srcaddr": [{"name": "all"}],
            "dstaddr": [{"name": "VIP_Web"}],
            "inspection-mode": "flow",
            "utm-status": "enable",
            "auto-asic-offload": "enable",
            "ips-sensor": "IPS_WebServer_Linux",
            "ssl-ssh-profile": {"name": "SSL_Protect_WebServer"},
        }]
        with mock.patch.object(fgs, "get_firewall_policy_objects", return_value={"source": "api", "data": cfg}), \
             mock.patch.object(fgs, "get_policy_stats", return_value={"source": "api", "data": []}), \
             mock.patch.object(fgs, "_address_map", return_value={}):
            res = fgs.get_policies_with_stats(DEVICE)
        row = res["data"][0]
        self.assertEqual(row["inspection_mode"], "flow")
        self.assertEqual(row["asic_offload"], "enable")
        self.assertIn("IPS:IPS_WebServer_Linux", row["l7_profiles"])
        self.assertIn("SSL:SSL_Protect_WebServer", row["l7_profiles"])

    def test_policy_objects_requests_extended_l7_fields(self):
        with mock.patch.object(fgs.requests, "request", return_value=_resp(200, {"results": []})) as m:
            fgs.get_firewall_policy_objects(DEVICE)
        fmt = m.call_args.kwargs["params"]["format"]
        for field in ("inspection-mode", "utm-status", "auto-asic-offload", "ips-sensor", "dnsfilter-profile", "ssl-ssh-profile"):
            self.assertIn(field, fmt)

    def test_normalize_session_row_and_cli_parsing(self):
        hw_row = fgs.normalize_session_row({"policy_id": 1, "offload": "8/8"})
        self.assertEqual(hw_row["npu_offload"], "hardware")
        self.assertEqual(hw_row["npu_detail"], "NPU")

        cpu_row = fgs.normalize_session_row({"policy_id": 2, "no_ofld_reason": "redir-to-ips"})
        self.assertEqual(cpu_row["npu_offload"], "cpu")
        self.assertEqual(cpu_row["no_ofld_reason"], "redir-to-ips")
        self.assertEqual(cpu_row["npu_detail"], "CPU (redir-to-ips)")

        cli_text = (
            "session info: proto=6 proto_state=01 duration=45 expire=3555\n"
            "policy_id=12 vd=0\n"
            "hook=pre dir=org act=noop 10.10.20.10:51234->198.51.100.20:443(0.0.0.0:0)\n"
            "ofld=8/8\n"
            "session info: proto=17 proto_state=00 duration=10 expire=170\n"
            "policy_id=15 vd=0\n"
            "hook=pre dir=org act=noop 10.10.20.11:5060->203.0.113.5:5060(0.0.0.0:0)\n"
            "no_ofld_reason: helper\n"
        )
        rows = fgs.parse_sessions_cli(cli_text)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["protocol"], "TCP")
        self.assertEqual(rows[0]["npu_offload"], "hardware")
        self.assertEqual(rows[0]["destination_port"], 443)
        self.assertEqual(rows[1]["protocol"], "UDP")
        self.assertEqual(rows[1]["npu_offload"], "cpu")
        self.assertEqual(rows[1]["npu_detail"], "CPU (helper)")

    @mock.patch.object(fgs, "api_get_cmdb", return_value={"results": []})
    def test_advisor_2gb_vs_vm_and_vip_recommendations(self, _cmdb):
        policies = [
            {"policyid": 1, "name": "proxy-rule", "action": "accept", "status": "enable",
             "srcaddr": [{"name": "LAN"}], "dstaddr": [{"name": "all"}], "service": [{"name": "HTTPS"}],
             "inspection-mode": "proxy", "auto-asic-offload": "disable",
             "ips-sensor": "high_security", "ssl-ssh-profile": ""},
            {"policyid": 2, "name": "vip-in", "action": "accept", "status": "enable",
             "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "VIP_Web"}], "service": [{"name": "HTTPS"}],
             "inspection-mode": "flow", "auto-asic-offload": "enable"},
            {"policyid": 3, "name": "bypass-wide", "action": "accept", "status": "enable",
             "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}],
             "inspection-mode": "flow", "auto-asic-offload": "enable"},
            {"policyid": 4, "name": "ok-a", "action": "accept", "status": "enable",
             "srcaddr": [{"name": "A"}], "dstaddr": [{"name": "B"}], "service": [{"name": "HTTPS"}],
             "inspection-mode": "flow", "auto-asic-offload": "enable"},
            {"policyid": 5, "name": "ok-b", "action": "accept", "status": "enable",
             "srcaddr": [{"name": "A"}], "dstaddr": [{"name": "B"}], "service": [{"name": "HTTPS"}],
             "inspection-mode": "flow", "auto-asic-offload": "enable"},
            {"policyid": 6, "name": "heavy-bottom", "action": "accept", "status": "enable",
             "srcaddr": [{"name": "H1"}], "dstaddr": [{"name": "H2"}], "service": [{"name": "SSH"}],
             "inspection-mode": "flow", "auto-asic-offload": "enable", "bytes": 250_000_000},
        ]
        with mock.patch.object(fgs, "get_system_status", return_value={"data": {"model": "FGT60F", "version": "7.4.5"}}), \
             mock.patch.object(fgs, "get_policies_with_stats", return_value={"data": policies}), \
             mock.patch.object(fgs, "get_vips", return_value={"data": [{"name": "VIP_Web"}]}), \
             mock.patch.object(fgs, "get_security_profiles", return_value={"data": {}, "errors": {"dnsfilter": "404"}}):
            res_it = fgs.get_firewall_advisor(DEVICE, lang="it")
            res_en = fgs.get_firewall_advisor(DEVICE, lang="en")

        ids = {r["id"]: r for r in res_en["data"]["recommendations"]}
        self.assertEqual(ids["ADV-PROXY-1"]["severity"], "CRITICAL")
        self.assertEqual(ids["ADV-OFFLOAD-1"]["severity"], "WARN")
        self.assertEqual(ids["ADV-VIP-L7-2"]["severity"], "HIGH")
        self.assertNotIn("ADV-BYPASS-2", ids)  # published service: source "all" is expected
        self.assertIn("ADV-SSL-1", ids)
        self.assertIn("ADV-IPS-1", ids)
        self.assertIn("ADV-BYPASS-3", ids)
        self.assertEqual(ids["ADV-ORDER-6"]["severity"], "INFO")
        self.assertIn("move 6 before 1", ids["ADV-ORDER-6"]["cli"])
        self.assertEqual(ids["ADV-PROFILES-UNAVAIL"]["severity"], "INFO")
        # Structured fields for the advisor UI.
        order = ids["ADV-ORDER-6"]
        self.assertEqual(order["policy"]["position"], 6)
        self.assertEqual(order["highlight"], ["position"])
        self.assertEqual([(c["ok"], c["field"]) for c in order["checks"]],
                         [(False, "position"), (False, "bytes"), (True, "target")])
        self.assertEqual(order["checks"][1]["value"], "238.4 MB")
        self.assertEqual(order["changes"], [{"field": "position", "old": "6", "new": "before policy 1"}])
        self.assertEqual(ids["ADV-PROXY-1"]["changes"],
                         [{"field": "inspection-mode", "old": "proxy", "new": "flow"}])
        bypass = ids["ADV-BYPASS-3"]
        self.assertEqual(set(bypass["highlight"]), {"srcaddr", "dstaddr", "service", "auto-asic-offload"})
        self.assertEqual(bypass["policy"]["srcaddr"], ["all"])
        self.assertEqual(bypass["policy"]["service"], ["ALL"])  # original case kept
        self.assertEqual([c["field"] for c in ids["ADV-PROFILES-UNAVAIL"]["checks"]], ["dnsfilter"])
        self.assertIsNone(ids["ADV-PROFILES-UNAVAIL"]["policy"])
        it_order = {r["id"]: r for r in res_it["data"]["recommendations"]}["ADV-ORDER-6"]
        self.assertEqual(it_order["changes"][0]["new"], "prima della policy 1")
        self.assertNotEqual(res_it["data"]["recommendations"][0]["title"],
                            res_en["data"]["recommendations"][0]["title"])

        # VM unit skips auto-asic-offload warning
        with mock.patch.object(fgs, "get_system_status", return_value={"data": {"model": "FGVM64", "version": "7.6.0"}}), \
             mock.patch.object(fgs, "get_policies_with_stats", return_value={"data": [policies[0]]}), \
             mock.patch.object(fgs, "get_vips", return_value={"data": []}), \
             mock.patch.object(fgs, "get_security_profiles", return_value={"data": {}, "errors": {}}):
            vm_res = fgs.get_firewall_advisor(DEVICE, lang="en")
        vm_ids = {r["id"] for r in vm_res["data"]["recommendations"]}
        self.assertNotIn("ADV-OFFLOAD-1", vm_ids)
        self.assertEqual(vm_res["data"]["sniffer_syntax"], "none")

        # A deny above the heavy rule bounds the move target: never jump it.
        deny_at_3 = [dict(p) for p in policies]
        deny_at_3[2]["action"] = "deny"
        deny_at_5 = [dict(p) for p in policies]
        deny_at_5[4]["action"] = "deny"
        targets = {}
        for name, pols in (("d3", deny_at_3), ("d5", deny_at_5)):
            with mock.patch.object(fgs, "get_system_status", return_value={"data": {"model": "FGT60F"}}), \
                 mock.patch.object(fgs, "get_policies_with_stats", return_value={"data": pols}), \
                 mock.patch.object(fgs, "get_vips", return_value={"data": []}), \
                 mock.patch.object(fgs, "get_security_profiles", return_value={"data": {}, "errors": {}}):
                recs = fgs.get_firewall_advisor(DEVICE, lang="en")["data"]["recommendations"]
            targets[name] = {r["id"]: r for r in recs}.get("ADV-ORDER-6")
        self.assertIn("move 6 before 4", targets["d3"]["cli"])
        self.assertIsNone(targets["d5"])

        # Real REST status: model_name is the product line, model the SKU.
        rest_status = {"model_name": "FortiGate", "model_number": "60F",
                       "model": "FGT60F", "version": "7.4.5"}
        with mock.patch.object(fgs, "get_system_status", return_value={"data": rest_status}), \
             mock.patch.object(fgs, "get_policies_with_stats", return_value={"data": []}), \
             mock.patch.object(fgs, "get_vips", return_value={"data": []}), \
             mock.patch.object(fgs, "get_security_profiles", return_value={"data": {}, "errors": {}}):
            rest_res = fgs.get_firewall_advisor(DEVICE, lang="en")
        self.assertEqual(rest_res["data"]["hardware_profile"]["family"], "entry_2gb")
        self.assertEqual(fgs._attach_hardware_profile(DEVICE, dict(rest_status))
                         ["hardware_profile"]["family"], "entry_2gb")


class TestAdvisorProfileReuse(unittest.TestCase):
    # REST cmdb shapes: multi-value options are space-separated strings,
    # server-cert a member table.
    SENSORS = [
        {"name": "default", "entries": [{"location": "server", "severity": "high critical"}]},
        {"name": "IPS_Logging", "entries": [{"location": "server", "severity": "critical",
                                             "log-packet": "enable"}]},
        {"name": "IPS_Wide", "entries": [{"location": "all", "severity": "high critical"}]},
        {"name": "IPS_DMZ_Loose", "entries": [{"location": "server", "severity": "medium high critical"}]},
        {"name": "IPS_DMZ_Web", "entries": [{"location": "server", "severity": "high critical",
                                             "log-packet": "disable"}]},
        {"name": "IPS_Users", "entries": [{"location": "client", "severity": "high critical"}]},
    ]
    SSL = [
        {"name": "certificate-inspection", "https": {"status": "certificate-inspection"}},
        {"name": "deep-inspection", "https": {"status": "deep-inspection"}, "server-cert-mode": "re-sign"},
        {"name": "SSL_Factory", "https": {"status": "deep-inspection", "min-allowed-ssl-version": "tls-1.2"},
         "server-cert-mode": "replace", "server-cert": [{"name": "Fortinet_Factory"}]},
        {"name": "SSL_Old_TLS", "https": {"status": "deep-inspection", "min-allowed-ssl-version": "tls-1.0"},
         "server-cert-mode": "replace", "server-cert": [{"name": "Cert_Web"}]},
        {"name": "SSL_Web_Server", "https": {"status": "deep-inspection", "min-allowed-ssl-version": "tls-1.2"},
         "server-cert-mode": "replace", "server-cert": [{"name": "Cert_Web"}]},
    ]

    def test_pick_ips_sensor(self):
        self.assertEqual(fgs.pick_ips_sensor(self.SENSORS, "server", {}), "IPS_DMZ_Web")
        self.assertEqual(fgs.pick_ips_sensor(self.SENSORS, "client", {}), "IPS_Users")
        # Usage breaks ties only among equally tight sensors, never over severity.
        self.assertEqual(fgs.pick_ips_sensor(self.SENSORS, "server", {"IPS_DMZ_Loose": 9}), "IPS_DMZ_Web")
        self.assertEqual(fgs.pick_ips_sensor(self.SENSORS[:4], "server", {}), "IPS_DMZ_Loose")
        self.assertEqual(fgs.pick_ips_sensor(self.SENSORS[:3], "server", {}), "")

    def test_pick_ssl_profile(self):
        self.assertEqual(fgs.pick_ssl_profile(self.SSL, {}, server=True), "SSL_Web_Server")
        self.assertEqual(fgs.pick_ssl_profile(self.SSL[:4], {}, server=True), "")
        # Client side: certificate-inspection unless deep is already in use.
        self.assertEqual(fgs.pick_ssl_profile(self.SSL, {}, server=False), "certificate-inspection")
        self.assertEqual(fgs.pick_ssl_profile(self.SSL, {"deep-inspection": 3}, server=False),
                         "deep-inspection")

    def _advisor(self, policies, sensors, ssl, av=(), app=(), ifaces=(), web=(), dns=(),
                 status=None, extra=None):
        by_path = {"cmdb/ips/sensor": sensors, "cmdb/firewall/ssl-ssh-profile": ssl,
                   "cmdb/antivirus/profile": list(av), "cmdb/application/list": list(app),
                   "cmdb/system/interface": list(ifaces),
                   "cmdb/webfilter/profile": list(web), "cmdb/dnsfilter/profile": list(dns),
                   **(extra or {})}

        def cmdb(_ip, path, *a, **k):
            rows = by_path.get(path, [])
            if isinstance(rows, Exception):
                raise rows
            return {"results": rows}
        with mock.patch.object(fgs, "get_system_status",
                               return_value={"data": status or {"model": "FGT100F"}}), \
             mock.patch.object(fgs, "get_policies_with_stats", return_value={"data": policies}), \
             mock.patch.object(fgs, "get_vips", return_value={"data": [{"name": "VIP_Web"}]}), \
             mock.patch.object(fgs, "get_security_profiles", return_value={"data": {}, "errors": {}}), \
             mock.patch.object(fgs, "api_get_cmdb", side_effect=cmdb):
            res = fgs.get_firewall_advisor(DEVICE, lang="en")["data"]
        return res, {r["id"]: r for r in res["recommendations"]}

    def test_advisor_reuses_existing_profiles(self):
        policies = [
            {"policyid": 1, "action": "accept", "status": "enable", "dstaddr": [{"name": "VIP_Web"}]},
            {"policyid": 2, "action": "accept", "status": "enable", "dstaddr": [{"name": "VIP_Web"}],
             "utm-status": "enable", "ips-sensor": "default", "ssl-ssh-profile": "SSL_Web_Server"},
            {"policyid": 3, "action": "accept", "status": "enable", "dstaddr": [{"name": "all"}],
             "utm-status": "enable", "av-profile": "default"},
        ]
        res, ids = self._advisor(policies, self.SENSORS, self.SSL)
        vip = ids["ADV-VIP-L7-1"]
        self.assertEqual(vip["reuses"], ["SSL_Web_Server", "IPS_DMZ_Web"])
        self.assertNotIn("config ips sensor", vip["cli"])
        self.assertNotIn("config firewall ssl-ssh-profile", vip["cli"])
        self.assertIn('set ips-sensor "IPS_DMZ_Web"', vip["cli"])
        self.assertIn("'SSL_Web_Server' (1)", vip["detail"])
        self.assertIn('set ips-sensor "IPS_DMZ_Web"', ids["ADV-IPS-2"]["cli"])
        self.assertEqual(ids["ADV-SSL-3"]["reuses"], ["certificate-inspection"])
        self.assertEqual(res["errors"], {})

        # Nothing suitable on the unit: templates, no reuse claimed.
        _res, ids = self._advisor(policies, self.SENSORS[:3], self.SSL[:1])
        self.assertEqual(ids["ADV-VIP-L7-1"]["reuses"], [])
        self.assertIn("config ips sensor", ids["ADV-VIP-L7-1"]["cli"])
        self.assertIn('edit "IPS_Server_Scoped"', ids["ADV-IPS-2"]["cli"])

    # feature-set: a proxy profile on a flow policy is accepted with a warning
    # only, its proxy features silently skipped.
    AV_FS = [
        {"name": "AV_Proxy", "feature-set": "proxy", "http": {"av-scan": "block"},
         "smtp": {"av-scan": "block"}, "ftp": {"av-scan": "block"}},
        {"name": "AV_Flow", "feature-set": "flow", "http": {"av-scan": "block"}, "smtp": {"av-scan": "block"},
         "ftp": {"av-scan": "monitor"}},
    ]

    def test_featureset_profile_level_fix(self):
        pols = [{"policyid": 1, "action": "accept", "status": "enable", "utm-status": "enable",
                 "av-profile": "AV_Proxy"}]
        _res, ids = self._advisor(pols, [], [], av=self.AV_FS)
        rec = ids["ADV-FEATURESET-1"]
        self.assertEqual(rec["severity"], "WARN")
        self.assertEqual(rec["category"], "Inspection / Feature set")
        self.assertIn('config antivirus profile\n    edit "AV_Proxy"\n        set feature-set flow', rec["cli"])
        self.assertNotIn("config firewall policy", rec["cli"])
        self.assertEqual(rec["changes"], [{"field": "AV_Proxy: feature-set", "old": "proxy", "new": "flow"}])
        self.assertIn("av-profile", rec["highlight"])

    def test_featureset_policy_level_when_proxy_policy_relies(self):
        pols = [{"policyid": 1, "action": "accept", "status": "enable", "utm-status": "enable",
                 "av-profile": "AV_Proxy"},
                {"policyid": 2, "action": "accept", "status": "enable", "utm-status": "enable",
                 "inspection-mode": "proxy", "av-profile": "AV_Proxy"}]
        _res, ids = self._advisor(pols, [], [], av=self.AV_FS)
        rec = ids["ADV-FEATURESET-1"]
        self.assertNotIn("set feature-set", rec["cli"])
        self.assertIn('edit 1\n        set av-profile "AV_Flow"', rec["cli"])
        self.assertEqual(rec["reuses"], ["AV_Flow"])
        self.assertIn({"field": "av-profile", "old": "AV_Proxy", "new": "AV_Flow"}, rec["changes"])
        # Converting the only proxy user to flow: nobody else relies on it, flip it.
        prox = ids["ADV-PROXY-2"]
        self.assertIn("set feature-set flow", prox["cli"])
        self.assertIn("set inspection-mode flow", prox["cli"])
        self.assertTrue(any(not c["ok"] and c["field"] == "av-profile" for c in prox["checks"]))
        self.assertIn({"field": "AV_Proxy: feature-set", "old": "proxy", "new": "flow"}, prox["changes"])

    def test_av_pick_respects_policy_mode(self):
        self.assertEqual(fgs.pick_av_profile(self.AV_FS, {}), "AV_Proxy")
        wan = {"dstintf": [{"name": "wan1"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}]}
        pols = [{"policyid": 3, "action": "accept", "status": "enable", **wan},
                {"policyid": 4, "action": "accept", "status": "enable", "inspection-mode": "proxy", **wan}]
        _res, ids = self._advisor(pols, [], [], av=self.AV_FS, ifaces=[{"name": "wan1", "role": "wan"}])
        self.assertEqual(ids["ADV-AV-3"]["reuses"], ["AV_Flow"])
        self.assertEqual(ids["ADV-AV-4"]["reuses"], ["AV_Proxy"])

    def test_proxy_only_profiles_justify_proxy(self):
        pols = [{"policyid": 5, "action": "accept", "status": "enable", "utm-status": "enable",
                 "inspection-mode": "proxy", "icap-profile": "ICAP_Srv", "av-profile": "AV_Flow"}]
        _res, ids = self._advisor(pols, [], [], av=self.AV_FS)
        self.assertNotIn("ADV-PROXY-5", ids)
        self.assertNotIn("ADV-FEATURESET-5", ids)  # proxy policy + flow profile: fine
        # 2GB on 7.4.4+: proxy is gone, the conversion is forced and loses ICAP.
        _res, ids = self._advisor(pols, [], [], av=self.AV_FS,
                                  status={"model": "FGT60F", "version": "7.4.5"})
        rec = ids["ADV-PROXY-5"]
        self.assertEqual(rec["severity"], "CRITICAL")
        self.assertTrue(any(not c["ok"] and c["field"] == "icap-profile" and c["value"] == "ICAP_Srv"
                            for c in rec["checks"]))
        self.assertIn("icap-profile = ICAP_Srv", rec["risk"])
        self.assertIn("icap-profile", rec["highlight"])
        self.assertEqual(rec["policy"]["icap-profile"], "ICAP_Srv")
        self.assertNotIn("waf-profile", rec["policy"])  # proxy-only fields only when set

    def test_proxy_policy_with_flow_profile_is_quiet(self):
        pols = [{"policyid": 6, "action": "accept", "status": "enable", "utm-status": "enable",
                 "inspection-mode": "proxy", "waf-profile": "WAF_Web", "av-profile": "AV_Flow",
                 "ssl-ssh-profile": "certificate-inspection"}]
        _res, ids = self._advisor(pols, [], [], av=self.AV_FS)
        self.assertFalse([i for i in ids if i.endswith("-6")])

    # Families read only for feature-set: email filter, DLP (7.2+), file filter.
    FS_EXTRA = {
        "cmdb/emailfilter/profile": [{"name": "EF_Proxy", "feature-set": "proxy"},
                                     {"name": "EF_Flow", "feature-set": "flow"}],
        "cmdb/dlp/profile": [{"name": "DLP_Proxy", "feature-set": "proxy"}],
        "cmdb/file-filter/profile": [{"name": "FF_Proxy", "feature-set": "proxy"},
                                     {"name": "FF_Flow"}],
    }

    def test_featureset_extra_families_on_flow_policy(self):
        pols = [{"policyid": 7, "action": "accept", "status": "enable", "utm-status": "enable",
                 "emailfilter-profile": "EF_Proxy", "dlp-profile": "DLP_Proxy",
                 "file-filter-profile": "FF_Proxy"},
                {"policyid": 8, "action": "accept", "status": "enable", "utm-status": "enable",
                 "inspection-mode": "proxy", "emailfilter-profile": "EF_Proxy",
                 "dlp-profile": "DLP_Proxy", "file-filter-profile": "FF_Flow"}]
        _res, ids = self._advisor(pols, [], [], extra=self.FS_EXTRA)
        rec = ids["ADV-FEATURESET-7"]
        # Proxy policy 8 relies on EF/DLP: reassign (existing flow one, else placeholder).
        self.assertIn('set emailfilter-profile "EF_Flow"', rec["cli"])
        self.assertIn('set dlp-profile "<dlp-profile_flow>"', rec["cli"])
        self.assertIn("EF_Flow", rec["reuses"])
        # Nobody proxy uses FF_Proxy: flip it.
        self.assertIn('config file-filter profile\n    edit "FF_Proxy"\n        set feature-set flow', rec["cli"])
        for k in ("emailfilter-profile", "dlp-profile", "file-filter-profile"):
            self.assertIn(k, rec["highlight"])
        self.assertEqual(rec["policy"]["dlp-profile"], "DLP_Proxy")
        self.assertNotIn("icap-profile", rec["policy"])
        # Proxy policy 8 with nothing proxy-only: ADV-PROXY flips the profiles it alone uses.
        prox = ids["ADV-PROXY-8"]
        self.assertIn('config emailfilter profile\n    edit "EF_Proxy"\n        set feature-set flow', prox["cli"])
        self.assertIn('config dlp profile\n    edit "DLP_Proxy"\n        set feature-set flow', prox["cli"])
        self.assertTrue(any(not c["ok"] and c["field"] == "dlp-profile" for c in prox["checks"]))

    def test_featureset_extra_family_missing_is_silent(self):
        pols = [{"policyid": 9, "action": "accept", "status": "enable", "utm-status": "enable",
                 "dlp-profile": "DLP_Proxy"}]
        res, ids = self._advisor(pols, [], [], extra={
            "cmdb/dlp/profile": fgs.FortiGateError("HTTP 404"),
            "cmdb/emailfilter/profile": fgs.FortiGateError("HTTP 404"),
            "cmdb/file-filter/profile": fgs.FortiGateError("HTTP 404")})
        self.assertNotIn("ADV-FEATURESET-9", ids)
        self.assertNotIn("ADV-PROFILES-UNAVAIL", ids)
        self.assertFalse(res.get("errors"))

    # CDR (content-disarm) is proxy-only, set per protocol in the AV profile.
    AV_CDR = [{"name": "AV_CDR", "feature-set": "proxy", "http": {"av-scan": "block"},
               "smtp": {"av-scan": "block", "content-disarm": "enable"}}] + AV_FS

    def test_cdr_justifies_proxy_unless_2gb(self):
        pols = [{"policyid": 10, "action": "accept", "status": "enable", "utm-status": "enable",
                 "inspection-mode": "proxy", "av-profile": "AV_CDR"}]
        _res, ids = self._advisor(pols, [], [], av=self.AV_CDR)
        self.assertNotIn("ADV-PROXY-10", ids)
        _res, ids = self._advisor(pols, [], [], av=self.AV_CDR,
                                  status={"model": "FGT60F", "version": "7.4.5"})
        rec = ids["ADV-PROXY-10"]
        self.assertIn("CDR active on 'AV_CDR'", rec["risk"])
        self.assertTrue(any(not c["ok"] and c["text"].startswith("CDR active on 'AV_CDR'")
                            for c in rec["checks"]))
        # Never flipped: the policy gets a flow AV profile instead.
        self.assertNotIn("set feature-set flow", rec["cli"])
        self.assertIn('set av-profile "AV_Flow"', rec["cli"])
        self.assertTrue(any(c["ok"] and "proxy inspection mode" in c["text"] for c in rec["checks"]))

    def test_cdr_on_flow_policy_not_applied(self):
        pols = [{"policyid": 11, "action": "accept", "status": "enable", "utm-status": "enable",
                 "av-profile": "AV_CDR"}]
        _res, ids = self._advisor(pols, [], [], av=self.AV_CDR[:1])
        rec = ids["ADV-FEATURESET-11"]
        self.assertTrue(any(not c["ok"] and "CDR active on 'AV_CDR': not applied" in c["text"]
                            for c in rec["checks"]))
        self.assertNotIn("set feature-set flow", rec["cli"])
        self.assertIn('set av-profile "<av-profile_flow>"', rec["cli"])

    # FortiOS 7.x REST shapes: per-protocol av-scan, app entries with action.
    AV = [
        {"name": "default", "http": {"av-scan": "block"}, "smtp": {"av-scan": "block"},
         "ftp": {"av-scan": "monitor"}},
        {"name": "AV_Strict", "http": {"av-scan": "block"}, "smtp": {"av-scan": "block"},
         "ftp": {"av-scan": "block"}},
        {"name": "AV_Monitor", "http": {"av-scan": "monitor"}, "smtp": {"av-scan": "block"}},
        {"name": "AV_Legacy64", "http": {"options": "scan"}},
    ]
    APP = [
        {"name": "default", "entries": [{"action": "block"}, {"action": "pass"}]},
        {"name": "APP_Corp", "entries": [{"action": "block"}, {"action": "block"}]},
        {"name": "APP_Watch", "entries": [{"action": "monitor"}], "other-application-action": "pass"},
    ]

    def test_pick_av_and_app(self):
        self.assertEqual(fgs.pick_av_profile(self.AV, {}), "AV_Strict")
        self.assertEqual(fgs.pick_av_profile(self.AV[2:], {}), "")
        self.assertIsNone(fgs._av_weak_protocols(self.AV[3]))
        pick = fgs.pick_blocking_profile
        self.assertEqual(pick("application", self.APP, {}), "APP_Corp")
        self.assertEqual(pick("application", self.APP, {"default": 4}), "default")
        self.assertEqual(pick("application", self.APP[2:], {}), "")
        self.assertTrue(fgs._monitor_only("application", self.APP[2]))
        self.assertFalse(fgs._monitor_only("application", {"entries": [{}]}))  # unknown action
        self.assertFalse(fgs._monitor_only("application", {
            "entries": [{"action": "monitor"}], "other-application-action": "block"}))

    # Web/DNS filter: FortiGuard category rules under ftgd-wf / ftgd-dns.
    WEB = [
        {"name": "WF_Corp", "ftgd-wf": {"filters": [{"category": 26, "action": "block"},
                                                    {"category": 61, "action": "block"}]}},
        {"name": "WF_Watch", "ftgd-wf": {"filters": [{"category": 26, "action": "monitor"},
                                                     {"category": 61, "action": "warning"}]}},
    ]
    DNS = [
        {"name": "DNS_Corp", "ftgd-dns": {"filters": [{"category": 26, "action": "block"}]}},
        {"name": "DNS_Watch", "ftgd-dns": {"filters": [{"category": 26, "action": "monitor"}]}},
    ]

    def test_pick_web_and_dns(self):
        pick = fgs.pick_blocking_profile
        self.assertEqual(pick("webfilter", self.WEB, {"WF_Watch": 9}), "WF_Corp")
        self.assertEqual(pick("dnsfilter", self.DNS, {}), "DNS_Corp")
        self.assertTrue(fgs._monitor_only("webfilter", self.WEB[1]))
        self.assertTrue(fgs._monitor_only("dnsfilter", self.DNS[1]))
        self.assertFalse(fgs._monitor_only("webfilter", {"name": "x"}))  # no rules: unknown

    def test_advisor_av_and_app_control(self):
        wan = {"dstintf": [{"name": "wan1"}]}
        policies = [
            # Broad, no UTM, to WAN: both missing.
            {"policyid": 1, "action": "accept", "status": "enable", **wan,
             "srcaddr": [{"name": "LAN_Net"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}]},
            # Narrow UTM-less bypass to WAN: deliberate, not flagged.
            {"policyid": 2, "action": "accept", "status": "enable", **wan,
             "srcaddr": [{"name": "Srv_32"}], "dstaddr": [{"name": "Cloud_32"}], "service": [{"name": "HTTPS"}]},
            # UTM with monitor-only profiles in use.
            {"policyid": 3, "action": "accept", "status": "enable", **wan, "utm-status": "enable",
             "srcaddr": [{"name": "LAN_Net"}], "dstaddr": [{"name": "all"}], "service": [{"name": "HTTPS"}],
             "av-profile": "AV_Monitor", "application-list": "APP_Watch", "ssl-ssh-profile": "certificate-inspection"},
            # Internal traffic: not Internet-bound.
            {"policyid": 4, "action": "accept", "status": "enable", "dstintf": [{"name": "dmz"}],
             "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}]},
        ]
        ifaces = [{"name": "wan1", "role": "wan"}, {"name": "dmz", "role": "dmz"},
                  {"name": "wan2", "role": "lan"}]
        _res, ids = self._advisor(policies, [], [], self.AV, self.APP, ifaces)

        self.assertEqual(ids["ADV-AV-1"]["reuses"], ["AV_Strict"])
        self.assertIn('set av-profile "AV_Strict"', ids["ADV-AV-1"]["cli"])
        self.assertIn('set application-list "APP_Corp"', ids["ADV-APP-1"]["cli"])
        for rid in ("ADV-AV-2", "ADV-APP-2", "ADV-AV-3", "ADV-APP-3", "ADV-AV-4", "ADV-APP-4"):
            self.assertNotIn(rid, ids)

        av_prof = ids["ADV-AV-PROFILE-AV_Monitor"]
        self.assertIn("config http\n            set av-scan block", av_prof["cli"])
        self.assertNotIn("config smtp", av_prof["cli"])
        self.assertIsNone(av_prof["policy"])
        self.assertEqual(av_prof["profile"]["used_by"], [{"id": "3", "name": ""}])
        self.assertEqual(av_prof["profile"]["fields"],
                         [{"key": "http.av-scan", "value": "monitor"},
                          {"key": "smtp.av-scan", "value": "block"}])
        self.assertEqual(av_prof["highlight"], ["http.av-scan"])
        self.assertEqual(av_prof["changes"], [{"field": "http.av-scan", "old": "monitor", "new": "block"}])
        self.assertEqual([(c["ok"], c["field"]) for c in av_prof["checks"]],
                         [(False, "http.av-scan"), (True, "smtp.av-scan")])
        app_prof = ids["ADV-APP-PROFILE-APP_Watch"]
        self.assertEqual(app_prof["profile"]["kind"], "application")
        self.assertIn({"key": "other-application-action", "value": "pass"}, app_prof["profile"]["fields"])
        # The reuse note is split from the risk; detail keeps both.
        av1 = ids["ADV-AV-1"]
        self.assertIn("AV_Strict", av1["reuse_note"])
        self.assertNotIn("AV_Strict", av1["risk"])
        self.assertEqual(av1["detail"], av1["risk"] + " " + av1["reuse_note"])
        self.assertIn("ADV-APP-PROFILE-APP_Watch", ids)
        # Profiles nobody uses are not reported.
        self.assertNotIn("ADV-AV-PROFILE-default", ids)

        # Nothing reusable: fall back to the built-in name, no reuse claimed.
        _res, ids = self._advisor(policies[:1], [], [], self.AV[2:], self.APP[2:], ifaces)
        self.assertEqual(ids["ADV-AV-1"]["reuses"], [])
        self.assertIn('set av-profile "default"', ids["ADV-AV-1"]["cli"])

    def test_advisor_web_and_dns_filter(self):
        wan = {"dstintf": [{"name": "wan1"}], "srcaddr": [{"name": "LAN_Net"}],
               "dstaddr": [{"name": "all"}]}
        policies = [
            # ALL carries web and DNS: both missing.
            {"policyid": 1, "action": "accept", "status": "enable", **wan, "service": [{"name": "ALL"}]},
            # HTTPS only: web filter applies, DNS filter does not.
            {"policyid": 2, "action": "accept", "status": "enable", **wan, "service": [{"name": "HTTPS"}]},
            # DNS only, with a monitor-only DNS filter in use.
            {"policyid": 3, "action": "accept", "status": "enable", **wan, "service": [{"name": "DNS"}],
             "utm-status": "enable", "dnsfilter-profile": "DNS_Watch"},
            {"policyid": 4, "action": "accept", "status": "enable", **wan, "service": [{"name": "HTTP"}],
             "utm-status": "enable", "webfilter-profile": "WF_Watch"},
        ]
        _res, ids = self._advisor(policies, [], [], ifaces=[{"name": "wan1", "role": "wan"}],
                                  web=self.WEB, dns=self.DNS)

        self.assertEqual(ids["ADV-WEB-1"]["reuses"], ["WF_Corp"])
        self.assertIn('set webfilter-profile "WF_Corp"', ids["ADV-WEB-1"]["cli"])
        self.assertIn('set dnsfilter-profile "DNS_Corp"', ids["ADV-DNS-1"]["cli"])
        self.assertIn("ADV-WEB-2", ids)
        for rid in ("ADV-DNS-2", "ADV-WEB-3", "ADV-DNS-3", "ADV-DNS-4", "ADV-WEB-4"):
            self.assertNotIn(rid, ids)

        wf = ids["ADV-WEB-PROFILE-WF_Watch"]
        self.assertIn('config webfilter profile\n    edit "WF_Watch"\n        config ftgd-wf', wf["cli"])
        self.assertIn("config ftgd-dns", ids["ADV-DNS-PROFILE-DNS_Watch"]["cli"])
        self.assertNotIn("ADV-WEB-PROFILE-WF_Corp", ids)


if __name__ == "__main__":
    unittest.main()
