# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Strip the parts of a config that change on their own.

A device rewrites byte counts, timestamps and clock drift without anyone
configuring anything. Hashing the raw text would archive a new version on
every collection run, so drift detection compares configs with those lines
removed.

This applies to the HASH and the DIFF only. The archived file is always the
config exactly as collected — a stripped archive could not be read back or
restored from.
"""
import re

# core_engine appends show-command output (CDP/LLDP holdtimes, licences,
# uptime, disk usage...) to the backup after this line. That is state, not
# configuration: it changes on every run, so drift stops reading here.
TRIAGE_MARKER = "=== NEIGHBOR DISCOVERY ==="

# Lines that change by themselves, whatever the vendor is.
_COMMON = (
    re.compile(r"^\s*Building configuration\.\.\.\s*$", re.IGNORECASE),
    re.compile(r"^\s*$"),
)

_IOS = (
    re.compile(r"^\s*Current configuration\s*:\s*\d+\s*bytes\s*$", re.IGNORECASE),
    re.compile(r"^\s*!\s*Last configuration change .*$", re.IGNORECASE),
    re.compile(r"^\s*!\s*NVRAM config last updated .*$", re.IGNORECASE),
    re.compile(r"^\s*ntp clock-period\s+\d+\s*$", re.IGNORECASE),
    re.compile(r"^\s*!\s*Time:\s.*$", re.IGNORECASE),
)

# AireOS writes the rogue clients it hears on the air into its own config, one
# line per MAC. Only those two automatic states: "rogue client contain <mac>"
# and the rogue rules and settings are decisions someone took.
_AIREOS = _IOS + (
    re.compile(r"^\s*rogue client (?:alert|unknown)\s+(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\s*$",
               re.IGNORECASE),
)

_FORTIOS = (
    re.compile(r"^\s*#config-version=.*$", re.IGNORECASE),
    re.compile(r"^\s*#conf_file_ver=.*$", re.IGNORECASE),
    re.compile(r"^\s*#buildno=.*$", re.IGNORECASE),
    re.compile(r"^\s*#global_vdom=.*$", re.IGNORECASE),
)

_INDUSTRIAL_COMMON = (
    re.compile(r"^\s*[#!]\s*(?:Configuration\s+generated|Generated\s+on|Saved\s+on|System\s+Up\s*Time|System\s+Time|Running\s+release).*$", re.IGNORECASE),
    re.compile(r"^\s*[#!]\s*Last\s+configuration\s+change.*$", re.IGNORECASE),
    re.compile(r"^\s*Current\s+time\s*:.*$", re.IGNORECASE),
)

# Keyed on the canonical vendor values (services.inventory_manager
# .get_all_vendors()). normalize() below runs every vendor string through
# normalize_vendor() first, so a raw CSV spelling like "cisco_ios" or
# "fortigate" resolves to its canonical form here instead of needing its own
# entry — one lookup table, not two.
_BY_VENDOR = {
    "cisco": _IOS,
    "cisco_ie": _IOS,
    "cisco_9800": _IOS,
    "cisco_cbs": _IOS,
    "cisco_wlc": _AIREOS,
    "fortinet": _FORTIOS,
    "siemens_scalance": _INDUSTRIAL_COMMON,
    "hirschmann": _INDUSTRIAL_COMMON,
    "moxa": _INDUSTRIAL_COMMON,
    "westermo": _INDUSTRIAL_COMMON,
    "phoenix_contact": _INDUSTRIAL_COMMON,
}


def normalize(vendor: str, text: str) -> str:
    """Return ``text`` without the lines that change on their own.

    An unknown vendor gets the vendor-neutral rules only: noisier drift is an
    acceptable answer, a crash or a skipped device is not.
    """
    from services import inventory_manager
    vendor = inventory_manager.normalize_vendor(vendor)
    patterns = _COMMON + _BY_VENDOR.get((vendor or "").strip().lower(), ())
    config = (text or "").split("\n" + TRIAGE_MARKER + "\n", 1)[0]
    kept = [line.rstrip()
            for line in config.splitlines()
            if not any(p.match(line) for p in patterns)]
    return "\n".join(kept) + "\n" if kept else ""
