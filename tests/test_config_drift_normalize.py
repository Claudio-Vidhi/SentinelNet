# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Volatile lines must not read as configuration changes.

Every one of these appears in a real backup and changes without anyone
touching the device. If they survive normalisation, the archive grows a new
version on every collection run and the whole feature becomes noise.
"""
import unittest

from services.config_drift import normalize


class VolatileLinesAreStripped(unittest.TestCase):
    def test_ios_byte_count_and_timestamps_are_ignored(self):
        first = (
            "Building configuration...\n"
            "Current configuration : 48210 bytes\n"
            "! Last configuration change at 10:02:11 UTC Mon Aug 19 2026\n"
            "hostname switch-01\n"
            "ntp clock-period 17179860\n"
        )
        second = (
            "Building configuration...\n"
            "Current configuration : 48244 bytes\n"
            "! Last configuration change at 03:14:07 UTC Fri Aug 22 2026\n"
            "hostname switch-01\n"
            "ntp clock-period 17179902\n"
        )
        self.assertEqual(normalize.normalize("cisco", first),
                         normalize.normalize("cisco", second))

    def test_a_real_ios_change_survives(self):
        base = "hostname switch-01\nip http server\n"
        changed = "hostname switch-01\nno ip http server\n"
        self.assertNotEqual(normalize.normalize("cisco", base),
                            normalize.normalize("cisco", changed))

    def test_fortios_config_header_is_ignored(self):
        first = "#config-version=FGT-7.4.1-FW-build2463-230314:opmode=0\nconfig system global\n"
        second = "#config-version=FGT-7.4.1-FW-build2470-230501:opmode=0\nconfig system global\n"
        self.assertEqual(normalize.normalize("fortinet", first),
                         normalize.normalize("fortinet", second))

    def test_a_real_fortios_change_survives(self):
        base = 'config system global\n    set hostname "fw-01"\nend\n'
        changed = 'config system global\n    set hostname "fw-02"\nend\n'
        self.assertNotEqual(normalize.normalize("fortinet", base),
                            normalize.normalize("fortinet", changed))

    def test_an_unknown_vendor_still_normalises_whitespace(self):
        self.assertEqual(normalize.normalize("", "hostname switch-01   \n\n\n"),
                         normalize.normalize("weird-os", "hostname switch-01\n"))

    def test_triage_output_after_the_config_is_not_drift(self):
        # The backup file carries show-command output after the config:
        # CDP holdtimes and LLDP timers change on every run.
        def backup(holdtime):
            return ("hostname switch-01\n"
                    f"\n\n{normalize.TRIAGE_MARKER}\n"
                    "\n--- SHOW CDP NEIGHBORS DETAIL ---\n"
                    f"Holdtime : {holdtime} sec\n")
        self.assertEqual(normalize.normalize("cisco", backup(142)),
                         normalize.normalize("cisco", backup(179)))
        self.assertEqual("hostname switch-01\n", normalize.normalize("cisco", backup(142)))

    def test_rogue_clients_heard_by_a_wlc_are_ignored(self):
        # AireOS writes the clients it hears on the air into its own config.
        base = "config sysname wlc-01\n"
        heard = (base + " rogue client alert AA:BB:CC:DD:EE:FF\n"
                 " rogue client Unknown AA:BB:CC:DD:EE:01\n")
        self.assertEqual(normalize.normalize("cisco_wlc", base),
                         normalize.normalize("cisco_wlc", heard))

    def test_rogue_settings_of_a_wlc_survive(self):
        for line in (" rogue client aaa disable", " rogue ap ssid alarm",
                     " rogue rule enable Known_AP", " rogue detection min-rssi -90",
                     " rogue client contain AA:BB:CC:DD:EE:FF"):
            with self.subTest(line=line):
                self.assertIn(line, normalize.normalize("cisco_wlc", line + "\n"))

    def test_normalisation_is_idempotent(self):
        text = "Current configuration : 10 bytes\nhostname switch-01\n"
        once = normalize.normalize("cisco", text)
        self.assertEqual(once, normalize.normalize("cisco", once))

    def test_a_raw_csv_alias_resolves_to_its_canonical_vendor(self):
        # A hand-written hosts.csv row is never canonicalised on the way in
        # (services.inventory_manager stores Vendor verbatim, lowercased),
        # so "cisco_ios"/"fortigate" reach normalize() as typed. They must
        # get the same rules as their canonical form, not the vendor-neutral
        # fallback.
        text = "Current configuration : 10 bytes\nhostname switch-01\n"
        self.assertEqual(normalize.normalize("cisco_ios", text),
                         normalize.normalize("cisco", text))
        ftext = "#config-version=FGT-7.4.1-FW-build2463-230314:opmode=0\nx\n"
        self.assertEqual(normalize.normalize("fortigate", ftext),
                         normalize.normalize("fortinet", ftext))


if __name__ == "__main__":
    unittest.main()
