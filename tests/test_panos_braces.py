# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""The braces of ``show config running`` read like the same config in ``set``."""

import unittest

from ai import config_analyzer
from core import core_engine
from fw_analyzers import panos
from services import firewall_traffic
from services.netsec_audit import run_netsec_audit
from services.policy_test.panos import parse_panos_config

BRACES = """config {
  mgt-config {
    users {
      admin {
        phash "$1$x;{y}";
      }
    }
  }
  shared {
    address {
      SHARED-NET {
        ip-netmask 192.0.2.0/24;
      }
    }
    log-settings {
      syslog {
        siem {
          server {
            s1 {
              server 192.0.2.9;
            }
          }
        }
      }
    }
  }
  devices {
    localhost.localdomain {
      deviceconfig {
        system {
          hostname fw-pa-01;
          ntp-servers {
            primary-ntp-server {
              ntp-server-address 192.0.2.8;
            }
          }
        }
      }
      network {
        interface {
          ethernet {
            ethernet1/1 {
              layer3 {
                ip {
                  203.0.113.1/24;
                }
              }
            }
          }
        }
        virtual-router {
          default {
            routing-table {
              ip {
                static-route {
                  dflt {
                    destination 0.0.0.0/0;
                    nexthop {
                      ip-address 203.0.113.254;
                    }
                  }
                }
              }
            }
          }
        }
      }
      vsys {
        vsys1 {
          zone {
            untrust {
              network {
                layer3 [ ethernet1/1 ethernet1/3];
              }
            }
          }
          address {
            OLD-HOST {
              ip-netmask 198.51.100.7;
            }
          }
          rulebase {
            security {
              rules {
                "Allow all in" {
                  from untrust;
                  to trust;
                  source any;
                  destination any;
                  service any;
                  application any;
                  action allow;
                  description "first line
second line; with } signs";
                }
                Shared {
                  from untrust;
                  to trust;
                  source SHARED-NET;
                  destination any;
                  service service-https;
                  action allow;
                }
              }
            }
          }
        }
      }
    }
  }
}
"""


class TestPanosBraces(unittest.TestCase):
    def test_policy_routes_and_zones(self):
        env = parse_panos_config(BRACES)
        self.assertEqual(env.hostname, "fw-pa-01")
        self.assertEqual([p.name for p in env.policies], ["Allow all in", "Shared"])
        allow_all = env.policies[0].fields
        self.assertTrue(allow_all.src_ips[0].is_any() and allow_all.dst_ips[0].is_any())
        self.assertFalse(env.policies[1].fields.opaque, "the shared address is known")
        self.assertEqual(env.zones["untrust"], ["ethernet1/1", "ethernet1/3"])
        self.assertEqual([(r.prefix, r.next_hop) for r in env.route_table.routes if r.source == "static"],
                         [("0.0.0.0/0", "203.0.113.254")])

    def test_the_other_readers(self):
        self.assertEqual(config_analyzer.detect_config_type(BRACES), "panos")
        self.assertEqual(core_engine.extract_hostname_from_config(BRACES), "fw-pa-01")
        self.assertEqual([u["name"] for u in firewall_traffic._panos_unused_objects(BRACES)], ["OLD-HOST"])
        self.assertEqual(run_netsec_audit(BRACES), run_netsec_audit(panos.as_set(BRACES)))
        self.assertEqual(panos.analyze(BRACES), panos.analyze(panos.as_set(BRACES)))

    def test_audit_any_any_ignores_the_zones(self):
        from services.netsec_audit import multivendor_rules as mv
        from services.netsec_audit.multivendor_parser import parse_multivendor

        def pan(**over):
            rule = {"from": "untrust", "to": "trust", "source": "any", "destination": "any",
                    "service": "any", "application": "any", "action": "allow", **over}
            text = "\n".join(f"set rulebase security rules r {k} {v}" for k, v in rule.items())
            return mv.check_panos_any_any_policy(parse_multivendor(text, "panos")).status

        def srx(source):
            base = "set security policies from-zone untrust to-zone trust policy p"
            text = (f"{base} match source-address {source}\n{base} match destination-address any\n"
                    f"{base} match application any\n{base} then permit\n"
                    "set security address-book global address lan 192.0.2.0/24\n")
            return mv.check_junos_any_any_policy(parse_multivendor(text, "junos")).status

        self.assertEqual(pan(), "FAIL")
        for narrowed in ({"source": "192.0.2.0/24"}, {"application": "ssl"}, {"service": "service-https"},
                         {"action": "deny"}, {"disabled": "yes"}):
            self.assertEqual(pan(**narrowed), "PASS", narrowed)
        self.assertEqual((srx("any"), srx("lan")), ("FAIL", "PASS"))

    def test_what_is_appended_to_the_backup_is_left_out(self):
        text = BRACES + "\n=== TRIAGE ===\n--- SHOW ARP ---\nx { y;\n"
        self.assertEqual(panos.as_set(text), panos.as_set(BRACES))

    def test_several_vsys_keep_their_name(self):
        text = ("devices {\n fw {\n  vsys {\n   vsys1 {\n    zone {\n     a;\n    }\n   }\n"
                "   vsys2 {\n    zone {\n     b {\n     }\n    }\n   }\n  }\n }\n}\n")
        self.assertEqual(panos.as_set(text), "set vsys vsys1 zone a\nset vsys vsys2 zone b")

    def test_truncated_or_foreign_text_is_left_alone(self):
        junos = "system {\n    host-name r1;\n}\nsecurity {\n    policies {\n    }\n}\n"
        for text in (BRACES[:-40], junos, "set deviceconfig system hostname x", "", None):
            self.assertEqual(panos.as_set(text), text)
