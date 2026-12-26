# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Two customers on the same IP, reached through whichever VPN is up: the
device answering must be proven to be the named tenant's before any login, and
its config must never be stored as the other's."""
import os
import tempfile
import unittest
from unittest import mock

import paramiko

_TMP = tempfile.mkdtemp(prefix="sentinelnet_identity_")
os.environ["SENTINELNET_DATA_DIR"] = _TMP

from core import core_engine, net_ssh  # noqa: E402
from routers import triage  # noqa: E402
from services import inventory_manager, ping_monitor  # noqa: E402

IP = "192.0.2.20"
KEY_A, KEY_B, KEY_C = (paramiko.ECDSAKey.generate() for _ in range(3))


class _Base(unittest.TestCase):
    TENANTS = ("tenant-a", "tenant-b")

    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="identity_")
        for p in (mock.patch.dict(os.environ, {"SENTINELNET_DATA_DIR": tmp}),
                  mock.patch.object(inventory_manager, "HOSTS_CSV", os.path.join(tmp, "hosts.csv")),
                  mock.patch.object(inventory_manager, "VERSION_DATA_FILE", os.path.join(tmp, "v.json"))):
            p.start()
            self.addCleanup(p.stop)
        net_ssh._refused_keys.clear()
        self.rows = {t: {"IP": IP, "Vendor": "cisco", "Profile": "custom", "Username": "u",
                         "Password": "", "Group": t, "Probe": "central"} for t in self.TENANTS}
        inventory_manager.write_devices(list(self.rows.values()))
        self.addCleanup(inventory_manager.write_devices, [])

    def answers(self, key):
        """The device behind the VPN that is up."""
        return mock.patch.object(net_ssh, "_scan_host_key", return_value=key)

    def confirm(self, tenant, key):
        with self.answers(key), self.assertRaises(net_ssh.DeviceIdentityError) as ctx:
            net_ssh.host_key_scope(IP, 22, tenant)
        self.assertTrue(net_ssh.confirm_device_key(IP, tenant, ctx.exception.fingerprint))
        return ctx.exception.code

    def refused(self, tenant, key):
        with self.answers(key), self.assertRaises(net_ssh.DeviceIdentityError) as ctx:
            net_ssh.host_key_scope(IP, 22, tenant)
        return ctx.exception.code


class TestHostKey(_Base):
    def test_each_tenant_keeps_its_own_key(self):
        self.assertEqual(self.confirm("tenant-a", KEY_A), "host_key_new")
        self.assertEqual(self.refused("tenant-b", KEY_A), "host_key_other")
        self.assertEqual(self.confirm("tenant-b", KEY_B), "host_key_new")
        for tenant, own, other in (("tenant-a", KEY_A, KEY_B), ("tenant-b", KEY_B, KEY_A)):
            with self.answers(own):
                self.assertIsNotNone(net_ssh.host_key_scope(IP, 22, tenant)[1])
            self.assertEqual(self.refused(tenant, other), "host_key_other")

    def test_replaced_device_drops_the_old_key(self):
        self.confirm("tenant-a", KEY_A)
        self.assertEqual(self.confirm("tenant-a", KEY_C), "host_key_changed")
        self.assertEqual(self.refused("tenant-a", KEY_A), "host_key_changed")

    def test_only_a_key_that_was_seen_can_be_confirmed(self):
        self.assertFalse(net_ssh.confirm_device_key(IP, "tenant-a", net_ssh.fingerprint(KEY_A)))
        self.refused("tenant-a", KEY_A)
        self.assertFalse(net_ssh.confirm_device_key(IP, "tenant-b", net_ssh.fingerprint(KEY_A)))

    def test_no_login_on_the_wrong_device(self):
        self.confirm("tenant-a", KEY_A)
        with self.answers(KEY_A), \
             mock.patch.object(core_engine, "is_reachable", return_value=True), \
             mock.patch.object(core_engine, "get_device_credentials", return_value=("u", "p", "")), \
             mock.patch.object(net_ssh, "_netmiko_connect") as login, \
             mock.patch.object(core_engine, "save_backup") as save:
            res = core_engine.run_backup_and_triage(self.rows["tenant-b"])
        self.assertEqual((res["code"], res["inventory_status"]), ("host_key_other", "unknown"))
        login.assert_not_called()
        save.assert_not_called()

    def test_ping_of_the_other_device_is_not_an_online(self):
        self.confirm("tenant-a", KEY_A)
        with self.answers(KEY_A), mock.patch("collectors.network_scanner._ping", return_value=True):
            self.assertIs(triage._ping_device(self.rows["tenant-a"]), True)
            self.assertIsNone(triage._ping_device(self.rows["tenant-b"]))

    def test_monitor_does_not_guess(self):
        with mock.patch.object(ping_monitor, "_check_one") as check:
            ping_monitor._run_cycle()
        check.assert_not_called()
        self.assertEqual(ping_monitor._state[IP]["status"], "unknown")


class TestOwnerIsRemembered(_Base):
    TENANTS = ("tenant-a",)

    def test_key_of_a_lone_device_is_its_tenants_when_a_second_one_appears(self):
        conn = mock.MagicMock()
        conn.remote_conn.get_transport.return_value.get_remote_server_key.return_value = KEY_A
        with mock.patch.object(net_ssh, "_netmiko_connect", return_value=conn), \
             mock.patch.object(net_ssh, "_scan_host_key") as scan:
            net_ssh.ConnectHandler(tenant="tenant-a", host=IP, device_type="cisco_ios")
        scan.assert_not_called()  # one owner: no extra round trip
        inventory_manager.write_devices(
            [self.rows["tenant-a"], {**self.rows["tenant-a"], "Group": "tenant-b"}])
        self.assertEqual(self.refused("tenant-b", KEY_A), "host_key_other")


class TestReplacedDevice(_Base):
    """One owner on the IP: the new key is confirmed from the triage too."""
    TENANTS = ("tenant-a",)

    def triage(self, vendor="cisco"):
        bad = paramiko.BadHostKeyException(IP, KEY_C, KEY_A)
        with self.answers(KEY_C), \
             mock.patch.object(core_engine, "is_reachable", return_value=True), \
             mock.patch.object(core_engine, "get_device_credentials", return_value=("u", "p", "")), \
             mock.patch.object(net_ssh, "_netmiko_connect", side_effect=bad):
            return core_engine.run_backup_and_triage({**self.rows["tenant-a"], "Vendor": vendor})

    def check(self, scope, vendor="cisco"):
        net_ssh._pin_host_key(IP, 22, KEY_A, scope)
        res = self.triage(vendor)
        self.assertEqual((res["code"], res["inventory_status"]), ("host_key_changed", "unknown"))
        self.assertEqual(net_ssh._pinned_host_key(IP, 22, scope), KEY_A)
        self.assertTrue(net_ssh.confirm_device_key(IP, "tenant-a", res["fingerprint"]))
        self.assertEqual(net_ssh._pinned_host_key(IP, 22, scope), KEY_C)

    def test_direct(self):
        self.check(None)

    def test_fortigate_ssh_fallback(self):
        self.check(None, vendor="fortinet")

    def test_behind_a_bastion(self):
        probe = {"id": "probe-a", "mode": "jump", "jump_host": "198.51.100.1", "jump_port": 22}
        with mock.patch.object(net_ssh, "bastion_probe_for", return_value=probe), \
             mock.patch.object(net_ssh, "jump_channel", return_value=mock.MagicMock()):
            self.check("198.51.100.1")


class TestActiveNetwork(_Base):
    ALL = [("tenant-a", IP, 22), ("tenant-b", IP, 22), ("tenant-b", "192.0.2.30", 22)]

    def ask(self, answers, visible=None):
        def scan(host, port):
            if host not in answers:
                raise OSError("unreachable")
            return answers[host]
        with mock.patch.object(net_ssh.socket, "create_connection"), \
             mock.patch.object(net_ssh, "_scan_host_key", side_effect=scan):
            return net_ssh.answering_tenants(self.ALL, visible)

    def test_names_the_customer_whose_keys_answer(self):
        self.assertEqual(self.ask({IP: KEY_A})["asked"], 0)  # nothing confirmed yet
        self.confirm("tenant-a", KEY_A)
        self.confirm("tenant-b", KEY_B)
        net_ssh._pin_host_key("192.0.2.30", 22, KEY_C)  # alone on its IP: common file
        self.assertEqual(self.ask({IP: KEY_A})["tenants"], {"tenant-a": 1})
        self.assertEqual(self.ask({IP: KEY_B, "192.0.2.30": KEY_C}),
                         {"tenants": {"tenant-b": 2}, "asked": 2, "strangers": 0})
        self.assertEqual(self.ask({})["tenants"], {})
        self.assertEqual(self.ask({IP: KEY_C}), {"tenants": {}, "asked": 2, "strangers": 1})
        # A limited user never learns the name of another customer.
        self.assertEqual(self.ask({IP: KEY_A}, ["tenant-b"])["tenants"], {})


class TestSerial(_Base):
    def seen(self, tenant, serial):
        inventory_manager.update_version_inventory(IP, "cisco", "1.0", serial=serial, tenant=tenant)

    def check(self, tenant, serial, config="", accept=""):
        res = core_engine._serial_refusal(self.rows[tenant], serial, config, accept)
        return res and res["code"]

    def test_other_tenants_serial_is_refused_even_at_first_contact(self):
        self.seen("tenant-a", "SER-A")
        self.assertEqual(self.check("tenant-b", "SER-A"), "serial_other")
        self.assertEqual(self.check("tenant-b", "SER-A", accept="SER-A"), "serial_other")
        self.assertIsNone(self.check("tenant-b", "SER-B"))

    def test_changed_serial_needs_a_confirmation(self):
        self.seen("tenant-a", "SER-A")
        self.assertIsNone(self.check("tenant-a", "SER-A"))
        self.assertIsNone(self.check("tenant-a", ""))
        self.assertEqual(self.check("tenant-a", "SER-X"), "serial_changed")
        scan = inventory_manager.detected_for(
            inventory_manager.get_detected_versions(), IP, "tenant-a")
        self.assertEqual((scan["serial"], scan["version"], scan["status"]), ("SER-A", "1.0", "unknown"))
        self.assertIsNone(self.check("tenant-a", "SER-X", accept="SER-X"))

    def test_stack_master_change_is_the_same_device(self):
        self.seen("tenant-a", "SER-A")
        self.assertIsNone(self.check("tenant-a", "SER-2", config="Switch 2 serial SER-A\n"))

    def test_wrong_device_is_not_saved(self):
        self.seen("tenant-a", "SER-A")
        driver = mock.MagicMock()
        driver.return_value.get_serial.return_value = "SER-X"
        driver.return_value.get_version.return_value = "9.9"
        conn = mock.MagicMock()
        conn.__enter__.return_value.find_prompt.return_value = "switch-01#"
        conn.__enter__.return_value.send_command.return_value = "hostname switch-01"
        with mock.patch.object(core_engine, "is_reachable", return_value=True), \
             mock.patch.object(core_engine, "get_device_credentials", return_value=("u", "p", "")), \
             mock.patch.object(core_engine, "resolve_driver", return_value=(driver, "cisco_ios")), \
             mock.patch.object(core_engine, "ConnectHandler", return_value=conn), \
             mock.patch.object(core_engine, "_run_tagged", return_value=""), \
             mock.patch.object(core_engine, "update_device_hostname") as rename, \
             mock.patch.object(core_engine, "save_backup") as save:
            res = core_engine.run_backup_and_triage(self.rows["tenant-a"])
        self.assertEqual((res["code"], res["serial"]), ("serial_changed", "SER-X"))
        save.assert_not_called()
        rename.assert_not_called()


class TestRealHandshake(_Base):
    def test_scan_reads_the_key_without_logging_in(self):
        import socket
        import threading
        srv = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(srv.close)
        auths = []

        class Server(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                auths.append(username)
                return paramiko.AUTH_FAILED

        def serve():
            sock, _ = srv.accept()
            tr = paramiko.Transport(sock)
            tr.add_server_key(KEY_A)
            try:
                tr.start_server(server=Server())
            except Exception:
                pass
        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(net_ssh._scan_host_key("127.0.0.1", srv.getsockname()[1]), KEY_A)
        self.assertEqual(auths, [])


if __name__ == "__main__":
    unittest.main()
