# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""A named ACL saved without sequence numbers still gives every ACE its own id.

They all shared the id 'ext', so the What-If removed the first rule whichever
one was chosen, and every finding read "rule ext"."""
import unittest

from services import whatif_simulator
from services.policy_test.ios import parse_ios_config

CONFIG = """ip access-list extended USERS-IN
 remark web first
 permit tcp any host 192.0.2.10 eq 443
 deny ip any 198.51.100.0 0.0.0.255
 permit ip any any
ip access-list standard MGMT
 permit 192.0.2.5
 permit 192.0.2.6
ip access-list extended MIXED
 5 permit tcp any any eq 22
 permit udp any any eq 53
"""


class NamedAclNumbering(unittest.TestCase):
    def _ids(self, name):
        return [r.id for r in parse_ios_config(CONFIG).acls[name].rules]

    def test_numbered_ten_apart_as_ios_does(self):
        self.assertEqual(self._ids("USERS-IN"), ["10", "20", "30"])
        self.assertEqual(self._ids("MGMT"), ["10", "20"])

    def test_written_numbers_are_kept_and_continued(self):
        self.assertEqual(self._ids("MIXED"), ["5", "15"])

    def test_the_what_if_removes_the_chosen_rule(self):
        env = parse_ios_config(CONFIG)
        orig, _route, _summary = whatif_simulator._apply_change(
            env, "ios", {"action": "delete_rule", "acl": "USERS-IN", "rule_id": "30"})
        self.assertEqual(orig.raw_text.strip(), "permit ip any any")
        self.assertEqual([r.id for r in env.acls["USERS-IN"].rules], ["10", "20"])


if __name__ == "__main__":
    unittest.main()
