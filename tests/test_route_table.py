# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Una tabella di routing sola, dagli apparati che gia' la pubblicano.

Non c'e' raccolta nuova: la vista chiama lo stesso get_routes della tab
FortiGate su piu' apparati e ne normalizza le risposte. Quello che va
sorvegliato e' percio' il confine, non il protocollo: lo scope per sede, il
fatto che un apparato irraggiungibile non svuoti la tabella degli altri, e che
un tipo di rotta sconosciuto non venga ribattezzato.
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from fastapi.testclient import TestClient  # noqa: E402

# Nessun SENTINELNET_DATA_DIR nostro, e nessun data_config.DATA_DIR riscritto:
# conftest.py ha gia' scelto la directory della suite e vi ha legato le
# costanti. Ripuntarla qui la sposterebbe per OGNI modulo importato dopo di
# noi sullo stesso worker xdist, e cio' che quel modulo scrive finirebbe dove
# nessun altro lo cerca. Questo modulo non ne ha bisogno: l'inventario e' un
# mock, e gli utenti stanno bene dove stanno tutti gli altri.
import app_server  # noqa: E402
from security import user_manager  # noqa: E402
from services import fortigate_service, route_table  # noqa: E402
from tests import route_exit_samples as samples  # noqa: E402

PASS = "PasswordSicura1!"

FGT_A = {"IP": "192.0.2.1", "Hostname": "fw-edge", "Vendor": "fortinet",
         "Group": "sede-a", "Probe": "central"}
FGT_B = {"IP": "192.0.2.2", "Hostname": "fw-dc", "Vendor": "fortinet",
         "Group": "sede-b", "Probe": "central"}
SWITCH = {"IP": "192.0.2.3", "Hostname": "sw-core", "Vendor": "cisco",
          "Group": "sede-a", "Probe": "central"}

ROUTES_A = [
    {"ip_mask": "10.0.0.0/16", "gateway": "192.0.2.254", "interface": "port1",
     "type": "static", "distance": 10, "metric": 0},
    {"ip_mask": "10.1.0.0/24", "gateway": "", "interface": "port2",
     "type": "connect", "distance": 0, "metric": 0},
    {"ip_mask": "0.0.0.0/0", "gateway": "192.0.2.254", "interface": "port1",
     "type": "BGP", "distance": 20, "metric": 100},
]
IOS_OUTPUT = """Codes: L - local, C - connected, S - static, B - BGP, O - OSPF
       IA - OSPF inter area, D - EIGRP

Gateway of last resort is 192.0.2.254 to network 0.0.0.0

S*    0.0.0.0/0 [1/0] via 192.0.2.254
      10.0.0.0/8 is variably subnetted, 4 subnets, 2 masks
C        10.1.10.0/24 is directly connected, Vlan10
L        10.1.10.1/32 is directly connected, Vlan10
O IA     10.2.0.0/16 [110/20] via 10.1.10.2, 00:05:23, Vlan10
B        192.168.0.0/16 [20/0] via 10.1.10.3, 1d02h
S        172.16.0.0/12 [1/0] via 10.1.10.4
                       [1/0] via 10.1.10.5
"""

# Stessa tabella, impaginata come la scrive IOS quando il prefisso riempie la
# colonna: la rete da sola su una riga, il next-hop su quella dopo.
WRAPPED_OUTPUT = """Gateway of last resort is 192.0.2.254 to network 0.0.0.0

S*    0.0.0.0/0 [1/0] via 192.0.2.254
      10.0.0.0/8 is variably subnetted, 6 subnets, 3 masks
C        10.1.10.0/24 is directly connected, Vlan10
O        10.20.30.0/24
           [110/20] via 10.1.10.2, 1d02h, Vlan10
B        10.40.0.0/16
           [200/0] via 10.1.10.9, 3w4d
B        203.0.113.0/24
           [20/0] via 10.1.10.9, 3w4d
"""

ROUTES_B = [
    {"ip_mask": "172.16.0.0/12", "gateway": "198.51.100.1", "interface": "port5",
     "type": "ospf", "distance": 110, "metric": 20},
]


class TypeNormalisation(unittest.TestCase):
    def test_the_families_the_view_groups_on(self):
        for raw, want in (("connect", "connected"), ("CONNECTED", "connected"),
                          ("static", "static"), ("ospf-external", "ospf"),
                          ("BGP", "bgp"), ("rip", "rip")):
            self.assertEqual(route_table.normalize_type(raw), want, raw)

    def test_an_unknown_type_is_not_renamed(self):
        # Ribattezzare 'static' cio' che il firewall ha chiamato altrimenti e'
        # il genere di dettaglio che poi si legge come un fatto.
        self.assertEqual(route_table.normalize_type("eigrp-ex"), "other")
        self.assertEqual(route_table.normalize_type(""), "unknown")
        self.assertEqual(route_table.normalize_type(None), "unknown")


class DeviceSelection(unittest.TestCase):
    def test_fortigates_over_rest_and_cisco_over_cli(self):
        got = route_table.routable_devices([FGT_A, SWITCH, FGT_B])
        self.assertEqual([d["IP"] for d in got],
                         ["192.0.2.1", "192.0.2.3", "192.0.2.2"])
        self.assertEqual(route_table.route_source(FGT_A), "rest")
        self.assertEqual(route_table.route_source(SWITCH), "ios-cli")

    def test_a_vendor_without_a_parser_stays_out(self):
        # Aruba risponde a `show ip route` con un'altra impaginazione:
        # includerlo qui senza il suo parser darebbe una tabella vuota
        # presentata come "nessuna rotta".
        aruba = {"IP": "192.0.2.4", "Hostname": "sw-aruba", "Vendor": "aruba"}
        self.assertEqual(route_table.route_source(aruba), "")
        self.assertEqual(route_table.routable_devices([aruba]), [])

    def test_a_device_without_an_address_is_skipped(self):
        self.assertEqual(route_table.routable_devices(
            [{"Vendor": "fortinet", "Hostname": "orphan"}]), [])


class SingleDeviceCollection(unittest.TestCase):
    def test_api_rows_are_normalised(self):
        with mock.patch.object(fortigate_service, "get_routes",
                               return_value={"source": "api", "data": ROUTES_A}):
            out = route_table.collect_for(FGT_A)
        self.assertEqual([r["type"] for r in out["rows"]],
                         ["static", "connected", "bgp"])
        first = out["rows"][0]
        self.assertEqual(first["device"], "fw-edge")
        self.assertEqual(first["network"], "10.0.0.0/16")
        self.assertEqual(first["interface"], "port1")
        # Il tipo grezzo resta accanto a quello normalizzato: la vista raggruppa
        # sul secondo, chi sospetta della normalizzazione legge il primo.
        self.assertEqual(out["rows"][2]["raw_type"], "BGP")

    def test_a_cli_text_answer_is_declared_not_parsed(self):
        with mock.patch.object(
                fortigate_service, "get_routes",
                return_value={"source": "ssh", "data": "S* 0.0.0.0/0 [10/0]"}):
            out = route_table.collect_for(FGT_A)
        self.assertNotIn("rows", out)
        self.assertIn("testo CLI", out["error"])

    def test_an_unreachable_device_returns_an_error_not_an_exception(self):
        with mock.patch.object(
                fortigate_service, "get_routes",
                side_effect=fortigate_service.FortiGateError("timeout")):
            out = route_table.collect_for(FGT_A)
        self.assertIn("timeout", out["error"])


SDWAN_HEALTH = {
    "ping-dns": {"wan1": {"status": "up", "latency": 12.5, "jitter": 0.4, "packet_loss": 0},
                 "wan2": {"status": "up", "latency": 30.1, "jitter": 2.0, "packet_loss": 1},
                 "lte": {"status": "down"}},
    "http-saas": {"wan1": {"status": "up", "latency": 40.0, "jitter": 1.0, "packet_loss": 0},
                  "wan2": {"status": "down"},
                  "lte": {"status": "down"}},
}


POLICY_ROUTES = [
    {"seq-num": 1, "status": "enable", "action": "permit",
     "input-device": [{"name": "internal"}], "src": [{"subnet": "10.10.0.0 255.255.255.0"}],
     "dst": [{"subnet": "198.51.100.0 255.255.255.0"}], "dstaddr": [{"name": "saas-net"}],
     "gateway": "203.0.113.254", "output-device": "wan2", "comments": "SaaS via wan2"},
    {"seq-num": 2, "status": "disable", "action": "deny", "input-device": [], "dst": []},
]


class FortiGateContext(unittest.TestCase):
    """The route graph names a next hop from these: interface addresses, HA
    members, IPsec tunnels. Asked only of a FortiGate that answered over REST."""

    def _ctx(self, answer):
        ifaces = {"port1": {"name": "port1", "ip": "203.0.113.9", "mask": 24}}
        tunnels = [{"name": "vpn-branch-b", "rgwy": "198.51.100.7",
                    "proxyid": [{"status": "down"}, {"status": "up"}]},
                   {"name": "vpn-dead", "rgwy": "198.51.100.8", "proxyid": [{"status": "down"}]}]
        with mock.patch.object(fortigate_service, "get_interfaces",
                               return_value={"source": "api", "data": ifaces}) as gi, \
             mock.patch.object(fortigate_service, "get_ha_status",
                               return_value={"results": [{"hostname": "fw-edge", "serial_no": "FGT0001"},
                                                         {"hostname": "fw-edge-b", "serial_no": "FGT0002"}]}), \
             mock.patch.object(fortigate_service, "get_vpn_tunnels",
                               return_value={"source": "api", "data": tunnels}), \
             mock.patch.object(fortigate_service, "get_sdwan_health",
                               return_value={"source": "api", "data": SDWAN_HEALTH}), \
             mock.patch.object(fortigate_service, "get_policy_routes",
                               return_value={"source": "api", "data": POLICY_ROUTES}):
            return route_table.fortigate_context(FGT_A, answer), gi

    def test_policy_routes_are_normalised(self):
        ctx, _ = self._ctx({"source": "api", "rows": [{"type": "static"}]})
        first, second = ctx["policy_routes"]
        self.assertEqual(first, {"seq": 1, "enabled": True, "permit": True, "input": ["internal"],
                                 "src": ["10.10.0.0/24"], "dst": ["198.51.100.0/24", "saas-net"],
                                 "gateway": "203.0.113.254", "output": "wan2", "comment": "SaaS via wan2"})
        self.assertFalse(second["enabled"])
        self.assertFalse(second["permit"], "FortiOS 'deny' = fall back to the routing table")
        self.assertEqual(second["dst"], [], "no dst = any")

    def test_a_live_fortigate_gives_addresses_ha_and_tunnels(self):
        ctx, _ = self._ctx({"source": "api", "rows": [{"type": "static"}]})
        self.assertEqual([a["ip"] for a in ctx["addresses"]], ["203.0.113.9"])
        self.assertEqual([p["hostname"] for p in ctx["ha"]], ["fw-edge", "fw-edge-b"])
        self.assertEqual(ctx["tunnels"], [
            {"name": "vpn-branch-b", "remote_gw": "198.51.100.7", "up": True},
            {"name": "vpn-dead", "remote_gw": "198.51.100.8", "up": False}])

    def test_a_silent_or_backup_only_fortigate_is_not_asked_again(self):
        for answer in ({"error": "timeout"}, {"source": "backup", "rows": [{"type": "static"}]}):
            ctx, gi = self._ctx(answer)
            self.assertEqual(ctx, {"addresses": [], "ha": [], "tunnels": [], "sdwan": [],
                                   "policy_routes": []})
            gi.assert_not_called()

    def test_a_failing_part_leaves_the_others(self):
        with mock.patch.object(fortigate_service, "get_interfaces",
                               return_value={"source": "api", "data": {}}), \
             mock.patch.object(fortigate_service, "get_ha_status",
                               side_effect=fortigate_service.FortiGateError("404")), \
             mock.patch.object(fortigate_service, "get_vpn_tunnels",
                               return_value={"source": "api", "data": [{"name": "t1", "rgwy": "198.51.100.7"}]}), \
             mock.patch.object(fortigate_service, "get_sdwan_health",
                               side_effect=fortigate_service.FortiGateError("404")):
            ctx = route_table.fortigate_context(FGT_A, {"source": "api", "rows": []})
        self.assertEqual(ctx["ha"], [])
        self.assertEqual([t["name"] for t in ctx["tunnels"]], ["t1"])
        self.assertEqual(ctx["sdwan"], [], "no SD-WAN configured (404) is no members, not an error")

    def test_the_trace_reuses_addresses_and_skips_ha_and_ip_pools(self):
        # The path trace already read the interfaces and never reads HA; IP
        # pools only serve source NAT, evaluated only with a source IP.
        from services import path_trace
        addrs = [{"iface": "port1", "ip": "192.0.2.1", "network": "192.0.2.0/24"}]
        with mock.patch.object(fortigate_service, "get_interfaces") as gi, \
             mock.patch.object(fortigate_service, "get_ha_status") as ha, \
             mock.patch.object(fortigate_service, "get_vpn_tunnels", return_value={"data": []}), \
             mock.patch.object(fortigate_service, "get_sdwan_health", return_value={"data": []}), \
             mock.patch.object(fortigate_service, "get_policy_routes", return_value={"data": []}), \
             mock.patch.object(fortigate_service, "get_vips", return_value={"data": []}), \
             mock.patch.object(fortigate_service, "get_ip_pools") as pools, \
             mock.patch("ai.config_analyzer._find_freshest_backup", return_value=(None, None)):
            answer = {"source": "api", "rows": []}
            ctx = route_table.fortigate_context(FGT_A, answer, addrs, False)
            path_trace.collect_hop_context(FGT_A, ctx, answer, False)
        self.assertEqual(ctx["addresses"], addrs)
        gi.assert_not_called()
        ha.assert_not_called()
        pools.assert_not_called()

    def test_sdwan_members_state_from_their_checks(self):
        ctx, _ = self._ctx({"source": "api", "rows": [{"type": "static"}]})
        by = {m["interface"]: m for m in ctx["sdwan"]}
        self.assertEqual(by["wan1"]["state"], "up")
        self.assertEqual(by["wan2"]["state"], "degraded", "one check of two is down")
        self.assertEqual(by["lte"]["state"], "down")
        self.assertEqual(by["wan1"]["checks"][0],
                         {"name": "ping-dns", "status": "up", "latency": 12.5, "jitter": 0.4, "loss": 0})

    def test_sdwan_members_tolerate_odd_shapes(self):
        self.assertEqual(route_table.sdwan_members([]), [])
        self.assertEqual(route_table.sdwan_members({"hc": "x"}), [])


class IosRouteParsing(unittest.TestCase):
    """`show ip route` e' l'unica forma in cui uno switch pubblica la sua RIB.

    Le lettere in prima colonna sono la classificazione che l'apparato fa gia'
    della propria tabella: leggerle e' tradurre. Sbagliarle significa mostrare
    una rotta OSPF come statica, che e' peggio del non mostrarla.
    """

    @classmethod
    def setUpClass(cls):
        cls.rows = route_table.parse_ios_routes(IOS_OUTPUT)

    def test_headers_and_group_lines_are_not_routes(self):
        # 'is variably subnetted' annuncia un blocco: contarlo gonfia ogni
        # totale di una riga per gruppo.
        nets = [r["network"] for r in self.rows]
        self.assertNotIn("10.0.0.0/8", nets)
        self.assertTrue(all(not n.startswith("Codes") for n in nets))
        self.assertEqual(len(self.rows), 7)

    def test_connected_and_local_stay_apart(self):
        # C e' la rete della SVI, L il suo /32. Fonderli fa comparire ogni
        # interfaccia due volte come 'connected'.
        by_net = {r["network"]: r for r in self.rows}
        self.assertEqual(by_net["10.1.10.0/24"]["type"], "connected")
        self.assertEqual(by_net["10.1.10.1/32"]["type"], "local")
        self.assertEqual(by_net["10.1.10.0/24"]["interface"], "Vlan10")
        self.assertEqual(by_net["10.1.10.0/24"]["gateway"], "")

    def test_the_qualifier_does_not_change_the_family(self):
        # 'O IA' e' OSPF quanto 'O'.
        by_net = {r["network"]: r for r in self.rows}
        self.assertEqual(by_net["10.2.0.0/16"]["type"], "ospf")
        self.assertEqual(by_net["10.2.0.0/16"]["distance"], 110)
        self.assertEqual(by_net["10.2.0.0/16"]["metric"], 20)
        self.assertEqual(by_net["10.2.0.0/16"]["interface"], "Vlan10")

    def test_the_default_route_keeps_its_star(self):
        by_net = {r["network"]: r for r in self.rows}
        self.assertEqual(by_net["0.0.0.0/0"]["type"], "static")
        self.assertEqual(by_net["0.0.0.0/0"]["gateway"], "192.0.2.254")

    def test_a_second_next_hop_is_a_second_row(self):
        # Una rotta con due next-hop e' ECMP: tenerne uno solo nasconde meta'
        # del percorso proprio a chi sta cercando dove passa il traffico.
        hops = sorted(r["gateway"] for r in self.rows
                      if r["network"] == "172.16.0.0/12")
        self.assertEqual(hops, ["10.1.10.4", "10.1.10.5"])
        for r in self.rows:
            if r["network"] == "172.16.0.0/12":
                self.assertEqual(r["type"], "static")

    def test_an_age_is_not_mistaken_for_an_interface(self):
        # 'via 10.1.10.3, 1d02h' non ha interfaccia: prendere l'ultimo campo
        # senza guardarlo scriverebbe '1d02h' nella colonna Interfaccia.
        by_net = {r["network"]: r for r in self.rows}
        self.assertEqual(by_net["192.168.0.0/16"]["interface"], "")

    def test_a_prefix_wrapped_onto_its_own_line_keeps_its_route(self):
        # IOS manda a capo quando il prefisso riempie la colonna: la rete su
        # una riga, `[ad/metrica] via ...` su quella dopo. Leggere la seconda
        # come next-hop aggiuntivo della rotta PRECEDENTE fa due danni insieme,
        # ed e' come si presentano in pratica: la rotta appresa sparisce, e la
        # rete di prima compare duplicata sotto il tipo sbagliato.
        rows = route_table.parse_ios_routes(WRAPPED_OUTPUT)
        by_net = {r["network"]: r for r in rows}
        self.assertEqual(by_net["10.20.30.0/24"]["type"], "ospf")
        self.assertEqual(by_net["10.20.30.0/24"]["gateway"], "10.1.10.2")
        self.assertEqual(by_net["10.20.30.0/24"]["interface"], "Vlan10")
        self.assertEqual(by_net["203.0.113.0/24"]["type"], "bgp")
        self.assertEqual(by_net["203.0.113.0/24"]["gateway"], "10.1.10.9")
        self.assertEqual(by_net["203.0.113.0/24"]["distance"], 20)
        # La connessa di prima resta una riga sola e resta connessa.
        conn = [r for r in rows if r["network"] == "10.1.10.0/24"]
        self.assertEqual(len(conn), 1)
        self.assertEqual(conn[0]["type"], "connected")
        self.assertEqual(len(rows), 5)

    def test_a_wrapped_prefix_keeps_its_ecmp_next_hops(self):
        # Due next-hop sotto un prefisso mandato a capo restano due righe di
        # QUELLA rete, non una che ne eredita un'altra.
        rows = route_table.parse_ios_routes(
            "B        203.0.113.0/24\n"
            "           [20/0] via 10.1.10.9, 3w4d\n"
            "           [20/0] via 10.1.10.10, 3w4d\n")
        self.assertEqual([(r["network"], r["type"], r["gateway"]) for r in rows],
                         [("203.0.113.0/24", "bgp", "10.1.10.9"),
                          ("203.0.113.0/24", "bgp", "10.1.10.10")])

    def test_an_l2_switch_answers_with_no_routes(self):
        self.assertEqual(route_table.parse_ios_routes(
            "% Invalid input detected at '^' marker."), [])
        self.assertEqual(route_table.parse_ios_routes(""), [])
        self.assertEqual(route_table.parse_ios_routes(None), [])


class CliCollection(unittest.TestCase):
    def test_the_command_is_fixed(self):
        # Questa vista non e' una shell: l'argv non arriva da nessuna
        # richiesta.
        sent = {}

        def spy(device, command, bypass_blacklist=False):
            sent["cmd"] = command
            return {"status": "success", "output": IOS_OUTPUT}

        with mock.patch.object(route_table, "_is_agent_probe", return_value=False),              mock.patch("core.core_engine.send_custom_command", side_effect=spy):
            out = route_table.collect_for(SWITCH)
        self.assertEqual(sent["cmd"], "show ip route")
        self.assertEqual(len(out["rows"]), 7)
        self.assertEqual(out["source"], "ssh")

    def test_an_agent_probe_is_not_dialled_at_all(self):
        # Il centrale non ha una rotta verso gli apparati di una sede agent:
        # provarci allunga ogni refresh di un timeout per niente.
        with mock.patch.object(route_table, "_is_agent_probe", return_value=True),              mock.patch("core.core_engine.send_custom_command") as ssh:
            out = route_table.collect_for(SWITCH)
        ssh.assert_not_called()
        self.assertIn("agent", out["error"])

    def test_a_switch_without_routing_says_so(self):
        # Sessione riuscita e zero rotte: dirlo evita che l'assenza si legga
        # come un parser rotto.
        with mock.patch.object(route_table, "_is_agent_probe", return_value=False),              mock.patch("core.core_engine.send_custom_command",
                        return_value={"status": "success", "output": ""}):
            out = route_table.collect_for(SWITCH)
        self.assertNotIn("rows", out)
        self.assertIn("nessuna rotta", out["error"])

    def test_a_failed_session_is_an_error_row(self):
        with mock.patch.object(route_table, "_is_agent_probe", return_value=False),              mock.patch("core.core_engine.send_custom_command",
                        return_value={"status": "error", "message": "auth fallita"}):
            out = route_table.collect_for(SWITCH)
        self.assertIn("auth fallita", out["error"])


class GroupCounts(unittest.TestCase):
    def test_it_counts_routes_and_not_traffic(self):
        with mock.patch.object(fortigate_service, "get_routes",
                               return_value={"source": "api", "data": ROUTES_A}):
            rows = route_table.collect_for(FGT_A)["rows"]
        self.assertEqual(route_table.group_counts(rows),
                         {"fw-edge": {"static": 1, "connected": 1, "bgp": 1}})


class Breakdown(unittest.TestCase):
    """Il riepilogo che disegna le barre."""

    def test_the_global_table_is_an_empty_key_not_a_word(self):
        # "global" scritto nel backend restava in inglese col pannello in
        # italiano, e check_i18n_coverage non lo vedeva perche' nasce dal
        # server. La chiave e' un dato, l'etichetta la mette la UI con tr().
        rows = [{"type": "connected", "vrf": ""},
                {"type": "static", "vrf": "VRF-EXAMPLE"}]
        by_vrf = route_table.breakdown(rows)["by_vrf"]
        self.assertIn("", by_vrf)
        self.assertNotIn("global", by_vrf)
        self.assertEqual(by_vrf["VRF-EXAMPLE"], 1)

    def test_totals_add_up(self):
        rows = [{"type": "static", "vrf": "A"}, {"type": "static", "vrf": ""},
                {"type": "local", "vrf": ""}]
        b = route_table.breakdown(rows)
        self.assertEqual(b["total"], 3)
        self.assertEqual(sum(b["by_vrf"].values()), 3)
        self.assertEqual(sum(b["by_type"].values()), 3)
        self.assertEqual(b["by_type"]["static"], 2)


class BackupFallback(unittest.TestCase):
    """When the device does not answer: the statics and connected networks of
    its backup.

    A backup is not the routing table: it has no learned routes and cannot say
    whether a static was active. So the rows must arrive marked (from_backup)
    and dated, and the device error must not disappear behind them."""

    IOS_CONFIG = """hostname sw-core
!
interface Vlan10
 ip address 10.1.10.1 255.255.255.0
!
ip route 0.0.0.0 0.0.0.0 192.0.2.254
ip route 10.2.0.0 255.255.0.0 10.1.10.2 200
ip route vrf CLIENTI 10.9.0.0 255.255.0.0 10.1.10.9
!
end
"""

    @classmethod
    def setUpClass(cls):
        try:
            user_manager.create_user("adm_rt", PASS, role="admin", groups=None)
        except Exception:
            pass

    def _analysis(self, config, ts=1_756_000_000):
        from ai import config_analyzer
        result = dict(config_analyzer.analyze_config(config))
        result["backup_ts"] = ts
        return result

    def _unreachable(self):
        return mock.patch.object(
            route_table, "_collect_live",
            return_value={"device_ip": SWITCH["IP"], "error": "SSH fallito"})

    def test_the_static_routes_of_an_unreachable_switch_come_from_the_backup(self):
        with self._unreachable(), \
             mock.patch("ai.config_analyzer.analyze_device",
                        return_value=self._analysis(self.IOS_CONFIG)):
            out = route_table.collect_for(SWITCH)
        self.assertEqual(out["source"], "backup")
        self.assertEqual({r["network"] for r in out["rows"]},
                         {"0.0.0.0/0", "10.2.0.0/16", "10.9.0.0/16"})
        self.assertTrue(all(r["from_backup"] for r in out["rows"]))
        self.assertTrue(all(r["type"] == "static" for r in out["rows"]))
        # L'errore resta: perche' l'apparato non ha risposto conta quanto le
        # righe che si riescono a mostrare lo stesso.
        self.assertIn("SSH fallito", out["error"])

    def test_a_next_hop_that_is_an_interface_is_not_shown_as_a_gateway(self):
        config = "ip route 10.3.0.0 255.255.0.0 GigabitEthernet0/1\n"
        with self._unreachable(), \
             mock.patch("ai.config_analyzer.analyze_device",
                        return_value=self._analysis(config)):
            out = route_table.collect_for(SWITCH)
        row = out["rows"][0]
        self.assertEqual(row["gateway"], "")
        self.assertEqual(row["interface"], "GigabitEthernet0/1")

    def test_a_vrf_route_is_kept_and_says_which_vrf(self):
        # Prima venivano scartate perche' non c'era una colonna in cui dire
        # di quale VRF fossero. Su un apparato con le VRF erano la maggior
        # parte delle statiche: l'analizzatore le leggeva bene e questa
        # vista le nascondeva, mostrando due rotte dove ce n'erano sei.
        with self._unreachable(), \
             mock.patch("ai.config_analyzer.analyze_device",
                        return_value=self._analysis(self.IOS_CONFIG)):
            out = route_table.collect_for(SWITCH)
        vrf_rows = [r for r in out["rows"] if r["network"] == "10.9.0.0/16"]
        self.assertEqual(len(vrf_rows), 1)
        self.assertTrue(vrf_rows[0]["vrf"], "la riga deve dire di quale VRF e'")
        globals_ = [r for r in out["rows"] if r["network"] == "10.2.0.0/16"]
        self.assertEqual(globals_[0]["vrf"], "", "la globale resta senza VRF")

    def test_a_live_answer_is_completed_by_the_backup_not_replaced(self):
        # `show ip route` senza `vrf ...` stampa la SOLA tabella globale: due
        # righe vive bastavano a non aprire piu' il backup, dove stavano tutte
        # le statiche delle VRF. Ora le due sorgenti si sommano.
        live = {"device_ip": SWITCH["IP"],
                "rows": [{"network": "10.0.0.0/8", "vrf": "", "gateway": ""}]}
        with mock.patch.object(route_table, "_collect_live", return_value=live),              mock.patch("ai.config_analyzer.analyze_device",
                        return_value=self._analysis(self.IOS_CONFIG)):
            out = route_table.collect_for(SWITCH)
        nets = {r["network"] for r in out["rows"]}
        self.assertIn("10.0.0.0/8", nets, "la riga viva non si perde")
        self.assertIn("10.9.0.0/16", nets, "la statica in VRF si aggiunge")

    def test_the_same_route_from_both_sources_appears_once(self):
        # Dedup su (vrf, rete, next-hop): altrimenti ogni statica gia' vista
        # dall'apparato comparirebbe due volte.
        live = {"device_ip": SWITCH["IP"],
                "rows": [{"network": "10.2.0.0/16", "vrf": "",
                          "gateway": "10.1.10.2"}]}
        with mock.patch.object(route_table, "_collect_live", return_value=live),              mock.patch("ai.config_analyzer.analyze_device",
                        return_value=self._analysis(self.IOS_CONFIG)):
            out = route_table.collect_for(SWITCH)
        same = [r for r in out["rows"] if r["network"] == "10.2.0.0/16"]
        self.assertEqual(len(same), 1)
        self.assertFalse(same[0].get("from_backup"),
                         "vince la riga viva, non quella del backup")

    FORTIOS_CONFIG = """config router static
    edit 3
        set dst 198.51.100.0 255.255.255.0
        set blackhole enable
    next
    edit 4
        set dst 203.0.113.0 255.255.255.0
        set gateway 192.0.2.254
        set device "port1"
        set status disable
    next
end
"""

    def test_fortios_blackhole_and_disabled_flags_reach_the_rows(self):
        from ai import config_analyzer
        analysis = dict(config_analyzer.analyze_fortios_config(self.FORTIOS_CONFIG))
        analysis["backup_ts"] = 1_756_000_000
        with mock.patch("ai.config_analyzer.analyze_device", return_value=analysis):
            out = route_table.routes_from_backup(FGT_A)
        rows = {r["network"]: r for r in out["rows"]}
        self.assertIs(rows["198.51.100.0/24"]["blackhole"], True)
        self.assertIs(rows["198.51.100.0/24"]["disabled"], False)
        self.assertIs(rows["203.0.113.0/24"]["disabled"], True)
        self.assertIs(rows["203.0.113.0/24"]["blackhole"], False)

    def test_backup_only_never_asks_the_device(self):
        with mock.patch.object(route_table, "_collect_live",
                               side_effect=AssertionError("live call")),              mock.patch("ai.config_analyzer.analyze_device",
                        return_value=self._analysis(self.IOS_CONFIG)):
            out = route_table.collect_for(SWITCH, backup_only=True)
        self.assertEqual(out["source"], "backup")
        self.assertTrue(out["rows"])

    def test_backup_only_without_a_backup_says_so(self):
        with mock.patch.object(route_table, "_collect_live",
                               side_effect=AssertionError("live call")),              mock.patch("ai.config_analyzer.analyze_device", return_value=None):
            out = route_table.collect_for(SWITCH, backup_only=True)
        self.assertEqual(out, {"device_ip": SWITCH["IP"], "error": "nessun backup"})

    def test_backup_only_with_a_backup_without_statics_says_so(self):
        analysis = {"routing": {"static": []}}
        with mock.patch.object(route_table, "_collect_live",
                               side_effect=AssertionError("live call")), \
             mock.patch("ai.config_analyzer.analyze_device", return_value=analysis), \
             mock.patch("ai.config_analyzer._find_freshest_backup",
                        return_value=(os.devnull, "")):
            out = route_table.collect_for(SWITCH, backup_only=True)
        self.assertEqual(out, {"device_ip": SWITCH["IP"],
                               "error": "nessuna rotta nel backup"})

    SVI_CONFIG = """hostname sw-core
!
interface Vlan10
 ip address 10.1.10.1 255.255.255.0
!
interface Vlan20
 ip address 10.1.20.1 255.255.255.0
 shutdown
!
interface Vlan30
 vrf forwarding CLIENTI
 ip address 10.1.30.1 255.255.255.0
!
"""

    def _collect_from_file(self, config, live=None):
        """collect_for with a real backup file; backup only unless ``live``."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "backup.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(config)
            with mock.patch.object(route_table, "_collect_live", return_value=live), \
                 mock.patch("ai.config_analyzer.analyze_device_cached",
                            return_value=self._analysis(config)), \
                 mock.patch("ai.config_analyzer._find_freshest_backup",
                            return_value=(path, "sede-a")):
                return route_table.collect_for(SWITCH, backup_only=live is None)

    def test_backup_only_shows_connected_networks_and_exit_interfaces(self):
        out = self._collect_from_file(self.SVI_CONFIG + "ip route 10.2.0.0 255.255.0.0 10.1.10.2\n")
        self.assertEqual(
            {(r["type"], r["vrf"], r["network"], r["gateway"], r["interface"], r["distance"])
             for r in out["rows"]},
            {("static", "", "10.2.0.0/16", "10.1.10.2", "Vlan10", None),
             ("connected", "", "10.1.10.0/24", "", "Vlan10", 0),
             # Vlan20 is shut down: absent.
             ("connected", "CLIENTI", "10.1.30.0/24", "", "Vlan30", 0)})
        self.assertTrue(all(r["from_backup"] for r in out["rows"]))

    def test_a_backup_with_only_svis_still_gives_rows(self):
        out = self._collect_from_file(self.SVI_CONFIG)
        self.assertEqual({r["type"] for r in out["rows"]}, {"connected"})

    def test_a_silent_device_gets_the_connected_networks_too(self):
        out = self._collect_from_file(self.SVI_CONFIG, live={"error": "SSH fallito"})
        self.assertIn("10.1.10.0/24", {r["network"] for r in out["rows"]})
        self.assertEqual(out["error"], "SSH fallito")

    def test_a_live_answer_gains_no_connected_network_from_the_backup(self):
        # Vlan10 is configured but the live table lacks it: it is down.
        live = {"rows": [{"network": "10.0.0.0/8", "vrf": "", "gateway": "", "type": "ospf"}]}
        out = self._collect_from_file(self.SVI_CONFIG + "ip route 10.2.0.0 255.255.0.0 10.1.10.2\n", live)
        self.assertEqual({r["network"] for r in out["rows"]}, {"10.0.0.0/8", "10.2.0.0/16"})

    def test_a_failing_parse_keeps_the_statics(self):
        with mock.patch("services.path_trace._parse_hop_backup", side_effect=ValueError("bad")):
            out = self._collect_from_file("ip route 10.2.0.0 255.255.0.0 10.1.10.2\n")
        self.assertEqual([r["network"] for r in out["rows"]], ["10.2.0.0/16"])

    def test_the_api_backup_only_reads_no_device_and_caches_nothing(self):
        client = TestClient(app_server.app)
        r = client.post("/api/auth/login",
                        json={"username": "adm_rt", "password": PASS})
        assert r.status_code == 200, r.text
        from ai import config_analyzer
        analysis = dict(config_analyzer.analyze_fortios_config(self.FORTIOS_CONFIG))
        analysis["backup_ts"] = 1_756_000_000
        with mock.patch("services.inventory_manager.get_all_devices",
                        return_value=[FGT_A]),              mock.patch.object(route_table, "_collect_live",
                               side_effect=AssertionError("live call")),              mock.patch("routers.route_table._cache_put") as put,              mock.patch("routers.route_table.log_audit") as audit,              mock.patch("ai.config_analyzer.analyze_device", return_value=analysis):
            r = client.get(f"/api/routes?device={FGT_A['IP']}&backup_only=1")
        audit.assert_called_once()
        text = audit.call_args.args[0]
        self.assertIn("adm_rt", text)
        self.assertIn(FGT_A["IP"], text)
        self.assertNotIn("SSH", text)
        self.assertEqual(r.status_code, 200, r.text)
        out = r.json()
        self.assertEqual({row["network"] for row in out["rows"]},
                         {"198.51.100.0/24", "203.0.113.0/24"})
        self.assertEqual(out["backup_ts"], {FGT_A["IP"]: 1_756_000_000})
        put.assert_not_called()

    def test_an_object_name_in_network_is_never_matched(self):
        # A FortiOS route to an address object carries the object's name, not
        # a CIDR: the lookup must skip it, not raise or read it as 0.0.0.0/0.
        from services import path_trace
        rows = [{"network": "branch-nets", "type": "static", "gateway": "",
                 "interface": "wan1", "vrf": ""},
                {"network": "198.51.100.0/24", "type": "static",
                 "gateway": "192.0.2.254", "interface": "port1", "vrf": ""}]
        self.assertEqual(path_trace.candidates(rows, "203.0.113.7"), [])
        hit = path_trace.candidates(rows, "198.51.100.7")
        self.assertEqual([r["network"] for r in hit], ["198.51.100.0/24"])

    def test_without_a_backup_the_error_stays_the_answer(self):
        with self._unreachable(), \
             mock.patch("ai.config_analyzer.analyze_device", return_value=None):
            out = route_table.collect_for(SWITCH)
        self.assertEqual(out["error"], "SSH fallito")
        self.assertNotIn("rows", out)

    def test_the_api_names_the_backup_and_its_date(self):
        # La riga nel box degli errori e' l'unico posto in cui la vista dice
        # che quelle rotte hanno una data diversa da "adesso".
        client = TestClient(app_server.app)
        r = client.post("/api/auth/login",
                        json={"username": "adm_rt", "password": PASS})
        assert r.status_code == 200, r.text
        with mock.patch("services.inventory_manager.get_all_devices",
                        return_value=[SWITCH]), \
             self._unreachable(), \
             mock.patch("ai.config_analyzer.analyze_device",
                        return_value=self._analysis(self.IOS_CONFIG)):
            out = client.get(f"/api/routes?device={SWITCH['IP']}").json()
        self.assertTrue(out["rows"])
        self.assertEqual(len(out["errors"]), 1)
        message = out["errors"][0]["error"]
        self.assertIn("SSH fallito", message)
        self.assertIn("backup", message)
        self.assertIn("statiche", message)


class ExitInterfacesFromBackup(unittest.TestCase):
    """Every static whose exit the configuration gives shows it; the others
    stay empty. End to end: detection, analysis and policy parser."""

    FORTIOS = """config system interface
    edit "port1"
        set vrf 5
        set ip 10.1.10.1 255.255.255.0
    next
    edit "port2"
        set ip 10.1.10.1 255.255.255.0
    next
end
config router static
    edit 1
        set dst 10.2.0.0 255.255.0.0
        set gateway 10.1.10.2
    next
    edit 2
        set dst 10.3.0.0 255.255.0.0
        set gateway 192.0.2.254
    next
end
"""

    def _rows(self, vendor, config):
        from ai import config_analyzer
        device = {"IP": "192.0.2.9", "Hostname": "dev-01", "Vendor": vendor, "Group": "sede-a"}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "backup.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(config)
            with mock.patch("services.inventory_manager.get_all_devices", return_value=[device]), \
                 mock.patch("ai.config_analyzer.analyze_device_cached",
                            side_effect=config_analyzer.analyze_device), \
                 mock.patch("ai.config_analyzer._find_freshest_backup",
                            return_value=(path, "sede-a")):
                out = route_table.routes_from_backup(device, connected=True)
        assert out is not None
        return out["rows"]

    def _check(self, vendor, config, statics, connected):
        rows = self._rows(vendor, config)
        found = [(r["vrf"], r["network"], r["gateway"], r["interface"])
                 for r in rows if r["type"] == "static"]
        self.assertEqual(set(found), statics)
        self.assertEqual(len(found), len(statics), "no static twice")
        self.assertEqual({(r["vrf"], r["network"], r["interface"])
                          for r in rows if r["type"] == "connected"}, connected)
        return rows

    def test_ios(self):
        self._check("cisco", samples.IOS_ROUTES, samples.IOS_STATICS, {
            ("", "192.0.2.0/24", "GigabitEthernet0/1"),
            ("", "198.51.100.0/24", "GigabitEthernet0/2"),
            ("RED", "203.0.113.0/24", "GigabitEthernet0/3")})

    def test_nxos(self):
        rows = self._check("cisco_nxos", samples.NXOS_ROUTES, samples.NXOS_STATICS, {
            ("", "192.0.2.0/24", "Ethernet1/1"),
            ("", "198.51.100.0/24", "Ethernet1/2"),
            ("RED", "203.0.113.0/24", "Ethernet1/3")})
        self.assertEqual([r["distance"] for r in rows if r["network"] == "10.20.0.0/16"], [20],
                         "the tag is not the distance")

    def test_junos(self):
        rows = self._check("juniper", samples.JUNOS_ROUTES, samples.JUNOS_STATICS, {
            ("", "192.0.2.0/24", "ge-0/0/1.0"),
            ("", "198.51.100.0/24", "ge-0/0/2.0"),
            ("", "203.0.113.0/24", "ge-0/0/3.0"),
            ("", "10.98.0.0/30", "st0.0"),
            ("RED", "10.99.0.0/24", "ge-0/0/5.0")})
        self.assertEqual({r["gateway"]: r["distance"] for r in rows if r["network"] == "10.32.0.0/16"},
                         {"198.51.100.2": 200, "203.0.113.2": 7})

    def test_panos_set_and_xml(self):
        for config in (samples.PANOS_ROUTES, samples.PANOS_ROUTES_XML):
            with self.subTest(xml=config.startswith("<")):
                self._check("paloalto", config, samples.PANOS_STATICS, {
                    ("", "192.0.2.0/24", "ethernet1/1"),
                    ("", "198.51.100.0/24", "ethernet1/2"),
                    ("RED", "203.0.113.0/24", "ethernet1/3")})

    def test_fortios(self):
        self._check("fortinet", self.FORTIOS, {
            ("", "10.2.0.0/16", "10.1.10.2", "port2"),
            ("", "10.3.0.0/16", "192.0.2.254", "")},
            {("5", "10.1.10.0/24", "port1"), ("", "10.1.10.0/24", "port2")})


class RouteApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for user, role, groups in (("adm_rt", "admin", None),
                                   ("op_a_rt", "operator", ["sede-a"])):
            try:
                user_manager.create_user(user, PASS, role=role, groups=groups)
            except Exception:
                pass

    def _client(self, user):
        c = TestClient(app_server.app)
        r = c.post("/api/auth/login", json={"username": user, "password": PASS})
        assert r.status_code == 200, r.text
        return c

    def _get(self, user, qs="", devices=None, cli=None):
        """La vista non interroga niente da sola: la selezione fa parte della
        richiesta. Se il test non ne indica una, si chiedono tutti."""
        inventory = devices or [FGT_A, FGT_B, SWITCH]

        def fake(device):
            return {"source": "api",
                    "data": ROUTES_A if device["IP"] == FGT_A["IP"] else ROUTES_B}
        cli = cli if cli is not None else {"status": "success", "output": IOS_OUTPUT}
        if "device=" not in qs:
            picked = ",".join(d["IP"] for d in inventory)
            qs = (qs + "&" if qs else "?") + "device=" + picked
        with mock.patch("services.inventory_manager.get_all_devices",
                        return_value=inventory), \
             mock.patch.object(route_table, "_is_agent_probe", return_value=False), \
             mock.patch("core.core_engine.send_custom_command", return_value=cli), \
             mock.patch.object(fortigate_service, "get_routes", side_effect=fake):
            r = self._client(user).get("/api/routes" + qs)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_the_audit_names_who_asked(self):
        # Security review 2026-10-12, L2: the SSH read was logged without a user.
        with mock.patch("routers.route_table.log_audit") as audit:
            self._get("adm_rt")
        self.assertTrue(any("adm_rt" in c.args[0] and FGT_A["IP"] in c.args[0]
                            for c in audit.call_args_list))

    def test_it_needs_a_session(self):
        self.assertIn(TestClient(app_server.app).get("/api/routes").status_code,
                      (401, 403))

    def test_an_admin_sees_every_tenant(self):
        out = self._get("adm_rt")
        self.assertEqual({r["device"] for r in out["rows"]},
                         {"fw-edge", "fw-dc", "sw-core"})
        self.assertEqual(out["devices_queried"], 3)

    def test_without_a_selection_nothing_is_queried(self):
        # Aprire il tab non deve aprire una sessione su ogni apparato della
        # flotta: senza selezione la risposta e' vuota e nessuno viene chiamato.
        with mock.patch("services.inventory_manager.get_all_devices",
                        return_value=[FGT_A, FGT_B, SWITCH]),              mock.patch.object(route_table, "collect_for") as collect:
            r = self._client("adm_rt").get("/api/routes")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["rows"], [])
        self.assertEqual(r.json()["devices_queried"], 0)
        collect.assert_not_called()

    def test_the_selectable_devices_come_from_the_inventory(self):
        # Firewall E switch, senza interrogare nessuno: e' l'elenco che la
        # tendina mostra prima della query.
        with mock.patch("services.inventory_manager.get_all_devices",
                        return_value=[FGT_A, FGT_B, SWITCH]):
            r = self._client("adm_rt").get("/api/routes/devices")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual({d["hostname"] for d in r.json()["devices"]},
                         {"fw-edge", "fw-dc", "sw-core"})

    def test_the_selectable_devices_respect_the_scope(self):
        with mock.patch("services.inventory_manager.get_all_devices",
                        return_value=[FGT_A, FGT_B, SWITCH]):
            r = self._client("op_a_rt").get("/api/routes/devices")
        self.assertEqual({d["hostname"] for d in r.json()["devices"]},
                         {"fw-edge", "sw-core"})

    def test_only_the_selected_device_is_queried(self):
        out = self._get("adm_rt", "?device=" + FGT_A["IP"])
        self.assertEqual({r["device"] for r in out["rows"]}, {"fw-edge"})
        self.assertEqual(out["devices_queried"], 1)

    def test_scope_keeps_another_tenant_out(self):
        # sede-a tiene il firewall e lo switch; fw-dc sta in sede-b.
        out = self._get("op_a_rt")
        self.assertEqual({r["device"] for r in out["rows"]}, {"fw-edge", "sw-core"})

    def test_the_switch_is_queried_over_the_cli(self):
        out = self._get("adm_rt")
        self.assertIn("sw-core", {r["device"] for r in out["rows"]})
        self.assertEqual(out["errors"], [])

    def test_filter_by_type(self):
        # Una rotta BGP per apparato, e vengono da due sorgenti diverse:
        # REST per il firewall, `show ip route` per lo switch.
        out = self._get("adm_rt", "?type=bgp")
        self.assertEqual({(r["device"], r["network"]) for r in out["rows"]},
                         {("fw-edge", "0.0.0.0/0"), ("sw-core", "192.168.0.0/16")})
        self.assertEqual(out["total"], 2)

    def test_search_matches_network_gateway_and_interface(self):
        # 172.16.0.0/12 sta su fw-dc (ospf) e su sw-core con DUE next-hop.
        self.assertEqual(self._get("adm_rt", "?q=172.16")["total"], 3)
        self.assertEqual(self._get("adm_rt", "?q=port5")["total"], 1)
        self.assertEqual(self._get("adm_rt", "?q=Vlan10")["total"], 3)

    def test_the_counts_follow_the_filters(self):
        # Il grafico legge questi numeri: calcolarli prima dei filtri
        # disegnerebbe barre che non corrispondono alla tabella sotto.
        out = self._get("adm_rt", "?type=ospf")
        self.assertEqual(out["counts"], {"fw-dc": {"ospf": 1}, "sw-core": {"ospf": 1}})

    def test_one_unreachable_device_does_not_empty_the_table(self):
        def fake(device):
            if device["IP"] == FGT_B["IP"]:
                raise fortigate_service.FortiGateError("host irraggiungibile")
            return {"source": "api", "data": ROUTES_A}
        with mock.patch("services.inventory_manager.get_all_devices",
                        return_value=[FGT_A, FGT_B]), \
             mock.patch.object(fortigate_service, "get_routes", side_effect=fake):
            r = self._client("adm_rt").get(
                f"/api/routes?device={FGT_A['IP']},{FGT_B['IP']}")
        out = r.json()
        self.assertEqual(len(out["rows"]), 3)
        self.assertEqual(len(out["errors"]), 1)
        self.assertEqual(out["errors"][0]["device_ip"], FGT_B["IP"])

    def test_trace_reuses_cached_routes_when_requested(self):
        from routers import route_table as rt_router
        rt_router.clear_route_cache()
        fake_rows = [
            {**r, "device": SWITCH["Hostname"], "device_ip": SWITCH["IP"], "from_backup": False}
            for r in route_table.parse_ios_routes(IOS_OUTPUT)
        ]
        try:
            with mock.patch("services.inventory_manager.get_all_devices",
                            return_value=[SWITCH]), \
                 mock.patch.object(route_table, "_is_agent_probe", return_value=False), \
                 mock.patch.object(route_table, "collect_for",
                                   return_value={"device_ip": SWITCH["IP"],
                                                 "rows": fake_rows,
                                                 "source": "ssh"}) as collect_mock:
                c = self._client("adm_rt")
                r1 = c.get(f"/api/routes?device={SWITCH['IP']}")
                self.assertEqual(r1.status_code, 200, r1.text)
                self.assertEqual(collect_mock.call_count, 1)

                r2 = c.get(
                    f"/api/routes/trace?device={SWITCH['IP']}&src={SWITCH['IP']}&dst=10.2.0.5&use_cache=1"
                )
                self.assertEqual(r2.status_code, 200, r2.text)
                body2 = r2.json()
                self.assertTrue(body2["cached"])
                self.assertEqual(collect_mock.call_count, 1, "cached trace must not re-query device")

                r3 = c.get(
                    f"/api/routes/trace?device={SWITCH['IP']}&src={SWITCH['IP']}&dst=10.2.0.5&use_cache=0"
                )
                self.assertEqual(r3.status_code, 200, r3.text)
                self.assertFalse(r3.json()["cached"])
                self.assertEqual(collect_mock.call_count, 2, "use_cache=0 forces fresh collection")
        finally:
            rt_router.clear_route_cache()


class RoutesTabIsWiredEndToEnd(unittest.TestCase):
    """Il tab e il suo modulo.

    Un tab lazy registrato a meta' non da' errore visibile: la voce di menu
    c'e', il pannello si apre vuoto e i pulsanti non fanno niente. Le tre
    meta' sono LAZY_TAB_SCRIPTS, la chiamata del loader in switchTab e gli id
    che il modulo aggancia."""

    _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    @classmethod
    def setUpClass(cls):
        read = lambda *parts: open(os.path.join(cls._ROOT, *parts),
                                   encoding="utf-8").read()
        cls.html = read("templates", "dashboard.html")
        cls.core = read("static", "js", "core.js")
        cls.mod = read("static", "js", "routes-view.js")

    def test_the_nav_entry_and_the_panel_both_exist(self):
        self.assertIn('data-tab="tab-routes"', self.html)
        self.assertIn('id="tab-routes"', self.html)

    def test_the_module_is_loaded_and_called_for_that_tab(self):
        self.assertIn("'tab-routes': ['/static/js/routes-view.js']", self.core)
        self.assertIn("tabId === 'tab-routes'", self.core)
        self.assertIn("window.loadRoutesTab = routesTabShown", self.mod)

    def test_the_device_picker_is_not_a_native_multiple_select(self):
        # La <select multiple> nativa non prende il tema, non dice quanti
        # apparati sono scelti e chiede Ctrl/Cmd per fare la cosa piu' comune
        # della vista. Il selettore e' un <details> con caselle e filtro.
        self.assertNotIn("multiple", self.html.split('id="tab-routes"')[1]
                         .split("End #tab-routes")[0])
        self.assertIn('<details class="picker" id="rtDeviceFilter">', self.html)
        self.assertIn('id="rtDeviceSearch"', self.html)
        # Le funzioni condivise vivono in core.js: il modulo le usa, non le
        # riscrive.
        self.assertIn("pickerValues('rtDeviceFilter')", self.mod)
        self.assertIn("renderPickerItems('rtDeviceFilter'", self.mod)

    def test_every_bound_id_exists_in_the_template(self):
        for element_id in ("rtDeviceFilter", "rtSearch", "btnRtRefresh",
                           "btnRtDiffOnly", "rtTally", "rtTypeChips",
                           "rtMxHead", "rtMxBody", "rtMxLegend", "rtErrors",
                           # Analisi di percorso: un id agganciato e assente
                           # dal template non solleva niente, lascia solo un
                           # pulsante muto.
                           "rtTraceSrc", "rtTraceDst", "btnRtTrace",
                           "btnRtTracePlay", "rtTraceVerdict", "rtTraceRail",
                           "rtTraceSteps", "rtProbeBox", "btnRtProbe",
                           "rtProbeOut"):
            self.assertIn(f'id="{element_id}"', self.html,
                          f"{element_id} e' agganciato da routes-view.js ma "
                          "non esiste nel template")

    def test_typing_does_not_query_the_devices(self):
        # The search used to re-run /api/routes on every keystroke, i.e. one
        # SSH session per selected device per pause in typing. Only the
        # explicit button reads the tables now.
        handler = self.mod.split("getElementById('rtSearch')")[1].split("});")[0]
        self.assertNotIn("loadRoutesTab", handler)
        self.assertNotIn("pkt/s", self.mod)

    @unittest.skipUnless(shutil.which("node"), "node non disponibile")
    def test_the_matrix_model(self):
        harness = os.path.join(self._ROOT, "tests", "js", "test_routes_matrix.mjs")
        proc = subprocess.run([shutil.which("node"), harness],
                              capture_output=True, text=True, cwd=self._ROOT)
        self.assertEqual(0, proc.returncode, proc.stderr or proc.stdout)

    @unittest.skipUnless(shutil.which("node"), "node non disponibile")
    def test_the_route_summary_and_anomalies(self):
        harness = os.path.join(self._ROOT, "tests", "js", "test_route_summary.mjs")
        proc = subprocess.run([shutil.which("node"), harness],
                              capture_output=True, text=True, cwd=self._ROOT)
        self.assertEqual(0, proc.returncode, proc.stderr or proc.stdout)

    def test_a_partial_answer_is_shown_and_not_swallowed(self):
        self.assertIn("rtPartial", self.mod)
        self.assertIn('id="rtErrors"', self.html)


class TestRoutesTenantScope(unittest.TestCase):
    """Il selettore di tenant in alto vale anche per questa tab.

    Il backend limita gia' allo scope dell'utente, ma un operatore che ne vede
    piu' di uno si trovava nel picker gli apparati di tutti: la vista si
    chiamava "in scope" e mostrava tutta la flotta."""

    _REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    @unittest.skipUnless(shutil.which("node"), "node non disponibile")
    def test_the_device_picker_follows_the_global_tenant(self):
        harness = os.path.join(self._REPO_ROOT, "tests", "js",
                               "test_routes_tenant_scope.mjs")
        proc = subprocess.run([shutil.which("node"), harness],
                              capture_output=True, text=True,
                              cwd=self._REPO_ROOT)
        self.assertEqual(0, proc.returncode, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
