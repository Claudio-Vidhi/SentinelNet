# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""SQLite storage of the inventory: organizations, locations, active and
decommissioned hosts (spec 2026-10-10 inventory-sqlite-import).

Host rows keep the CSV-era shape — dicts keyed by the column names below — so
callers of inventory_manager read what they always read. stdlib only and no
data paths at import: the startup migration imports it before any service."""
import json
import os
import sqlite3
import threading

HOST_FIELDS = ['IP', 'Vendor', 'Profile', 'Username', 'Password', 'Enable Secret', 'Group',
               'Hostname', 'Probe', 'Location', 'SSH Port', 'Transports', 'SNMP Community',
               'SNMP Disabled', 'Purdue Level', 'Process Criticality', 'Maintenance Window',
               'Service Ports', 'Area']
DECOM_FIELDS = ['Decommissioned', 'Decommissioned By']
_FIELDS = {"hosts": HOST_FIELDS, "decommissioned_hosts": HOST_FIELDS + DECOM_FIELDS}


def _host_table(name: str, fields: list) -> str:
    cols = []
    for f in fields:
        if f in ("IP", "Group"):
            cols.append(f'"{f}" TEXT NOT NULL')
        elif f == "Location":
            cols.append('"Location" TEXT REFERENCES locations(id)')
        else:
            cols.append(f'"{f}" TEXT NOT NULL DEFAULT \'\'')
    return (f'CREATE TABLE IF NOT EXISTS {name} ({", ".join(cols)}, '
            f'PRIMARY KEY ("IP", "Group"));')


_SCHEMA = "\n".join([
    "CREATE TABLE IF NOT EXISTS organizations (key TEXT PRIMARY KEY, name TEXT, "
    "description TEXT NOT NULL DEFAULT '', assistant_instructions TEXT NOT NULL DEFAULT '');",
    "CREATE TABLE IF NOT EXISTS locations (id TEXT PRIMARY KEY, "
    "org TEXT NOT NULL REFERENCES organizations(key), name TEXT NOT NULL, "
    "role TEXT NOT NULL, subnets TEXT NOT NULL DEFAULT '[]', "
    "probe TEXT NOT NULL DEFAULT 'central', gateway TEXT);",
    # Areas of a location (services/area_manager): the pages of the map. A
    # host names its area in a plain column, like the other optional ones.
    "CREATE TABLE IF NOT EXISTS areas (id TEXT PRIMARY KEY, "
    "location TEXT NOT NULL REFERENCES locations(id) ON DELETE CASCADE, "
    "parent TEXT REFERENCES areas(id) ON DELETE CASCADE, "
    "name TEXT NOT NULL, kind TEXT NOT NULL);",
    # Links between two locations of one organization (spec 2026-10-11
    # network-blueprint). Stored ordered, so A-B and B-A are one row; a deleted
    # location takes its links with it.
    "CREATE TABLE IF NOT EXISTS links (id TEXT PRIMARY KEY, "
    "org TEXT NOT NULL REFERENCES organizations(key), "
    "a TEXT NOT NULL REFERENCES locations(id) ON DELETE CASCADE, "
    "b TEXT NOT NULL REFERENCES locations(id) ON DELETE CASCADE, "
    "kind TEXT NOT NULL CHECK (kind IN ('vpn', 'wan', 'mpls', 'lan')), "
    "note TEXT NOT NULL DEFAULT '', check_ip TEXT NOT NULL DEFAULT '', "
    "CHECK (a < b), UNIQUE (a, b, kind));",
    "CREATE TABLE IF NOT EXISTS blueprint_drafts (org TEXT PRIMARY KEY "
    "REFERENCES organizations(key) ON DELETE CASCADE, base_rev INTEGER NOT NULL, "
    "source TEXT NOT NULL, ops TEXT NOT NULL, updated_by TEXT NOT NULL DEFAULT '', "
    "updated_at TEXT NOT NULL);",
    # No foreign key: the history of an organization outlives it.
    "CREATE TABLE IF NOT EXISTS blueprint_revisions (org TEXT NOT NULL, rev INTEGER NOT NULL, "
    "at TEXT NOT NULL, by TEXT NOT NULL DEFAULT '', source TEXT NOT NULL, "
    "note TEXT NOT NULL DEFAULT '', snapshot TEXT NOT NULL, PRIMARY KEY (org, rev));",
    "CREATE TABLE IF NOT EXISTS blueprint_observations (org TEXT PRIMARY KEY "
    "REFERENCES organizations(key) ON DELETE CASCADE, at TEXT NOT NULL, data TEXT NOT NULL);",
    # Network segments drawn on the maps (plan 2026-11-03 network-segments).
    # members/excluded hold map node ids, not host rows: a discovered switch
    # outside the inventory can be a member too.
    "CREATE TABLE IF NOT EXISTS segments (id TEXT PRIMARY KEY, "
    "org TEXT NOT NULL REFERENCES organizations(key) ON DELETE CASCADE, "
    "name TEXT NOT NULL, color TEXT NOT NULL, subnets TEXT NOT NULL DEFAULT '[]', "
    "members TEXT NOT NULL DEFAULT '[]', excluded TEXT NOT NULL DEFAULT '[]', "
    "cores TEXT NOT NULL DEFAULT '[]', purdue_level TEXT NOT NULL DEFAULT '', "
    "ot_vlans TEXT NOT NULL DEFAULT '[]');",
    "CREATE TABLE IF NOT EXISTS segment_links (org TEXT NOT NULL "
    "REFERENCES organizations(key) ON DELETE CASCADE, a TEXT NOT NULL, b TEXT NOT NULL, "
    "decision TEXT NOT NULL CHECK (decision IN ('allowed', 'gateway')), "
    "CHECK (a < b), PRIMARY KEY (org, a, b));",
    _host_table("hosts", _FIELDS["hosts"]),
    _host_table("decommissioned_hosts", _FIELDS["decommissioned_hosts"]),
])
_ready: set = set()
_ready_lock = threading.Lock()


def connect(path: str) -> sqlite3.Connection:
    existed = os.path.exists(path)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    with _ready_lock:
        if path not in _ready or not existed:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(_SCHEMA)
            # Databases created before the Blueprint lack the column;
            # CREATE TABLE IF NOT EXISTS does not add it.
            if "gateway" not in {r["name"] for r in conn.execute("PRAGMA table_info(locations)")}:
                conn.execute("ALTER TABLE locations ADD COLUMN gateway TEXT")
            if "check_ip" not in {r["name"] for r in conn.execute("PRAGMA table_info(links)")}:
                conn.execute("ALTER TABLE links ADD COLUMN check_ip TEXT NOT NULL DEFAULT ''")
            # Same for the Blueprint assistant's per-organization instructions
            # (spec 2026-10-11 blueprint-assistant).
            if "assistant_instructions" not in {r["name"] for r in conn.execute("PRAGMA table_info(organizations)")}:
                conn.execute("ALTER TABLE organizations ADD COLUMN assistant_instructions TEXT NOT NULL DEFAULT ''")
            # Zone cores came after the first segments release.
            seg_cols = {r["name"] for r in conn.execute("PRAGMA table_info(segments)")}
            if "cores" not in seg_cols:
                conn.execute("ALTER TABLE segments ADD COLUMN cores TEXT NOT NULL DEFAULT '[]'")
            if "purdue_level" not in seg_cols:
                conn.execute("ALTER TABLE segments ADD COLUMN purdue_level TEXT NOT NULL DEFAULT ''")
            if "ot_vlans" not in seg_cols:
                conn.execute("ALTER TABLE segments ADD COLUMN ot_vlans TEXT NOT NULL DEFAULT '[]'")
            for tbl in ("hosts", "decommissioned_hosts"):
                tbl_cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({tbl})")}
                for col in ("Purdue Level", "Process Criticality", "Maintenance Window",
                            "Service Ports", "Area"):
                    if col not in tbl_cols:
                        conn.execute(f'ALTER TABLE {tbl} ADD COLUMN "{col}" TEXT NOT NULL DEFAULT \'\'')
            _ready.add(path)
    return conn


def _quoted(fields) -> str:
    return ", ".join(f'"{f}"' for f in fields)


def read_hosts(conn, table: str) -> list:
    fields = _FIELDS[table]
    rows = []
    for r in conn.execute(f"SELECT {_quoted(fields)} FROM {table} ORDER BY rowid"):
        row = {f: (r[f] or "") for f in fields}
        # Read defaults the CSV reader applied to legacy rows.
        row["Probe"] = row["Probe"] or "central"
        row["SSH Port"] = row["SSH Port"] or "22"
        rows.append(row)
    return rows


def _values(row: dict, fields) -> tuple:
    out = []
    for f in fields:
        v = row.get(f)
        v = "" if v is None else str(v)
        out.append((v or None) if f == "Location" else v)
    return tuple(out)


def write_hosts(conn, table: str, old: list, new: list) -> None:
    """Turn the table from ``old`` into ``new`` touching only the rows that
    differ. One transaction: a refused row (unknown location) leaves the table
    as it was."""
    fields = _FIELDS[table]
    before = {(r.get("IP"), r.get("Group")): _values(r, fields) for r in old}
    after = {}
    for r in new:
        after[(r.get("IP"), r.get("Group"))] = _values(r, fields)   # duplicate key: last wins
    gone = [k for k in before if k not in after]
    changed = [v for k, v in after.items() if before.get(k) != v]
    sets = ", ".join(f'"{f}" = excluded."{f}"' for f in fields if f not in ("IP", "Group"))
    with conn:
        conn.executemany(f'DELETE FROM {table} WHERE "IP" = ? AND "Group" = ?', gone)
        conn.executemany(
            f"INSERT INTO {table} ({_quoted(fields)}) VALUES ({', '.join('?' * len(fields))}) "
            f'ON CONFLICT ("IP", "Group") DO UPDATE SET {sets}', changed)


def read_orgs(conn) -> dict:
    out = {}
    for r in conn.execute("SELECT key, name, description FROM organizations ORDER BY rowid"):
        entry = {"description": r["description"]}
        if r["name"]:
            entry["name"] = r["name"]
        out[r["key"]] = entry
    return out


def write_orgs(conn, groups: dict) -> None:
    keep = list(groups)
    with conn:
        conn.execute(f"DELETE FROM organizations WHERE key NOT IN ({', '.join('?' * len(keep))})", keep)
        conn.executemany(
            "INSERT INTO organizations (key, name, description) VALUES (?, ?, ?) "
            "ON CONFLICT (key) DO UPDATE SET name = excluded.name, description = excluded.description",
            [(k, v.get("name"), v.get("description") or "") for k, v in groups.items()])


# Not in read_orgs/write_orgs on purpose: write_orgs upserts only name and
# description, so every organization write (create, rename) keeps them.
def read_instructions(conn, org: str) -> str:
    r = conn.execute("SELECT assistant_instructions FROM organizations WHERE key = ?", (org,)).fetchone()
    return r[0] if r else ""


def write_instructions(conn, org: str, text: str) -> None:
    with conn:
        conn.execute("UPDATE organizations SET assistant_instructions = ? WHERE key = ?", (text, org))


def read_locations(conn) -> dict:
    return {r["id"]: {"org": r["org"], "name": r["name"], "role": r["role"],
                      "subnets": json.loads(r["subnets"]), "probe": r["probe"],
                      "gateway": r["gateway"] or ""}
            for r in conn.execute("SELECT * FROM locations ORDER BY id")}


def put_locations(conn, data: dict) -> None:
    """write_locations inside the caller's transaction."""
    keep = list(data)
    conn.execute(f"DELETE FROM locations WHERE id NOT IN ({', '.join('?' * len(keep))})", keep)
    conn.executemany(
        "INSERT INTO locations (id, org, name, role, subnets, probe, gateway) VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (id) DO UPDATE SET org = excluded.org, name = excluded.name, "
        "role = excluded.role, subnets = excluded.subnets, probe = excluded.probe, "
        "gateway = excluded.gateway",
        [(k, v["org"], v["name"], v["role"], json.dumps(v.get("subnets") or []),
          v.get("probe") or "central", v.get("gateway") or None) for k, v in data.items()])


def write_locations(conn, data: dict) -> None:
    with conn:
        put_locations(conn, data)


def read_links(conn) -> dict:
    # check_ip only when set: a link without it stays equal to its copy in the
    # revisions written before the column existed.
    return {r["id"]: dict({"org": r["org"], "a": r["a"], "b": r["b"], "kind": r["kind"], "note": r["note"]},
                          **({"check_ip": r["check_ip"]} if r["check_ip"] else {}))
            for r in conn.execute("SELECT * FROM links ORDER BY id")}


def put_links(conn, links: dict) -> None:
    """Replace the links table with ``links``, inside the caller's transaction."""
    keep = list(links)
    conn.execute(f"DELETE FROM links WHERE id NOT IN ({', '.join('?' * len(keep))})", keep)
    conn.executemany(
        "INSERT INTO links (id, org, a, b, kind, note, check_ip) VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (id) DO UPDATE SET org = excluded.org, a = excluded.a, b = excluded.b, "
        "kind = excluded.kind, note = excluded.note, check_ip = excluded.check_ip",
        [(k, v["org"], v["a"], v["b"], v["kind"], v.get("note") or "", v.get("check_ip") or "")
         for k, v in links.items()])


def write_links(conn, links: dict) -> None:
    with conn:
        put_links(conn, links)
