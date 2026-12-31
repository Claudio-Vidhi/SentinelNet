# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""L'albero tracciato non contiene dati di un cliente reale.

Questo test esiste perche' `master` e `Dev` hanno lo stesso contenuto: non c'e'
piu' uno strip che, di sponda, teneva fuori dal pubblico i file di sviluppo.
Il confine della privacy e' `git add`, e un confine senza un controllo che lo
sorvegli si sposta da solo.

La logica sta in scripts/check_no_private_data.py, che si esegue anche a mano.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_no_private_data as checker  # noqa: E402


class RealNamesFromBackups(unittest.TestCase):
    """Names in use on a real network (hostname, VTP domain, ACL...) are
    flagged wherever they appear, even as a harmless-looking example."""

    def test_names_are_read_from_the_backups_and_matched(self):
        import tempfile
        root = pathlib.Path(tempfile.mkdtemp(prefix="names_"))
        (root / "Tenant_X" / "cisco").mkdir(parents=True)
        (root / "Tenant_X" / "cisco" / "core-sw-example-192.0.2.1.txt").write_text(
            "hostname core-sw-example\n"
            "VTP Domain Name : EXAMPLE-VTPDOM\n"
            "ip access-list extended ACL-EXAMPLE-NAME\n"
            "Device ID: ap-example-01\n"
            "Device ID: ap-02\n"
            "System Name: (none)\n"
            "System Name: Broadcom\n", encoding="utf-8")
        names = checker.real_names(root)
        for n in ("core-sw-example", "example-vtpdom", "acl-example-name",
                  "ap-example-01", "tenant_x"):
            self.assertIn(n, names)
        self.assertNotIn("cisco", names)   # vendor folder, not a name
        # Role + number, placeholders, chip vendors: the repo's own examples.
        for n in ("ap-02", "(none)", "broadcom"):
            self.assertNotIn(n, names)
        rx = checker._names_regex(names)
        self.assertTrue(rx.search('{"domain": "EXAMPLE-VTPDOM"}'))
        self.assertFalse(rx.search("core-sw-example2"))


class TrackedTreeIsClean(unittest.TestCase):
    def test_no_private_data_in_the_tracked_tree(self):
        problems = checker.scan()
        self.assertEqual(
            problems, [],
            "Dati privati nell'albero tracciato:\n"
            + "\n".join(f"  {rel}:{line}: {what}" for rel, line, what in problems))

    def test_the_state_files_are_ignored_not_merely_absent(self):
        # Un file di stato assente oggi ma NON ignorato torna tracciabile al
        # primo `git add -A` dopo che lo strumento ha girato sulla rete di un
        # cliente. La domanda giusta e' "git lo ignorerebbe?", non "c'e'?".
        for name in ("data/probes.json", "data/users.json", "network_hosts.csv",
                     "data/mac_history.db", "data/identities.json",
                     "agent-data/network_hosts.csv", "data/security/x.md",
                     # Factory reset archives, core/data_config.py.
                     "data.wiped-20300101T000000/ssh_known_hosts",
                     "agent-data.wiped-20300101T000000/locations.json"):
            r = subprocess.run(["git", "check-ignore", "-q", name],
                               cwd=ROOT, capture_output=True)
            self.assertEqual(r.returncode, 0, f"{name} non e' ignorato da git")

    def test_the_scanner_recognises_a_real_looking_address(self):
        # Se il riconoscitore smettesse di funzionare, il test sopra passerebbe
        # sempre e non direbbe piu' nulla.
        self.assertFalse(checker._is_allowed_ip("93.184.216.34"))  # check-private-data: ok, example.com, indirizzo di esempio IANA
        self.assertTrue(checker._is_allowed_ip("192.0.2.10"))
        self.assertTrue(checker._is_allowed_ip("10.9.0.1"))
        self.assertTrue(checker._is_allowed_ip("198.51.100.7"))
        # CGNAT hosts are real devices (carriers, overlay VPNs), the prefix is not.
        self.assertFalse(checker._is_allowed_ip("100.64.0.9"))  # check-private-data: ok, synthetic CGNAT
        self.assertTrue(checker._is_allowed_ip("100.64.0.0"))

    def test_an_address_inside_a_file_name_is_seen(self):
        self.assertEqual(checker._IP_RE.findall("ssh_known_hosts.192.0.2.7"), ["192.0.2.7"])
        self.assertEqual(checker._IP_RE.findall("1.3.6.1.2.1.1"), [])  # SNMP OID


if __name__ == "__main__":
    unittest.main()
