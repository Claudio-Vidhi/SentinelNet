# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Areas inside a location: building, floor, department, office, rack. They are
the pages of the topology map. A location owns a tree of them and a device
names one in its «Area» column, or none («Da assegnare»).

A device's area counts only while it belongs to the device's own location:
readers go through area_of(), so a device moved elsewhere is unassigned there
instead of keeping a page of the location it left."""
import re
import uuid
from collections import Counter

KINDS = ("building", "floor", "department", "office", "rack")
MAX_NAME = 60
MAX_DEPTH = 6


def _db():
    from services import inventory_manager
    return inventory_manager._db()


def _read(conn) -> dict:
    return {r["id"]: {"id": r["id"], "location": r["location"], "parent": r["parent"] or "",
                      "name": r["name"], "kind": r["kind"]}
            for r in conn.execute("SELECT * FROM areas ORDER BY rowid")}


def list_areas(locations=None) -> list:
    with _db() as conn:
        rows = _read(conn).values()
    return [a for a in rows if locations is None or a["location"] in locations]


def get_area(area_id: str):
    with _db() as conn:
        return _read(conn).get(area_id)


def area_of(device: dict, areas: dict) -> str:
    """The device's area id, "" when it has none in its present location."""
    a = areas.get(device.get("Area") or "")
    return a["id"] if a and a["location"] == device.get("Location") else ""


def path(area_id: str, areas: dict) -> list:
    out = []
    while area_id:
        out.insert(0, areas[area_id]["name"])
        area_id = areas[area_id]["parent"]
    return out


def find_path(location: str, text: str, areas: dict) -> str:
    """Area id for «Edificio A / Piano 1», or for a bare name that only one
    area of the location has. "" when nothing, or more than one, matches."""
    want = [p.strip().casefold() for p in re.split(r"[/›>]", text) if p.strip()]
    mine = [a for a in areas.values() if a["location"] == location]
    hits = [a["id"] for a in mine if [p.casefold() for p in path(a["id"], areas)] == want]
    if not hits and len(want) == 1:
        hits = [a["id"] for a in mine if a["name"].casefold() == want[0]]
    return hits[0] if len(hits) == 1 else ""


def _name(name) -> str:
    name = " ".join(str(name or "").split())
    if not name:
        raise ValueError("Il nome dell'area è obbligatorio.")
    if len(name) > MAX_NAME:
        raise ValueError(f"Nome dell'area troppo lungo: massimo {MAX_NAME} caratteri.")
    if re.search(r"[/›>]", name):
        raise ValueError("Il nome dell'area non può contenere «/», «›» o «>»: separano i livelli nel CSV.")
    return name


def _check(areas: dict, row: dict) -> None:
    """Kind, parent and sibling rules for ``row`` as it would be stored."""
    if row["kind"] not in KINDS:
        raise ValueError(f"Tipo di area non valido: {row['kind']}")
    depth, up = 1, row["parent"]
    while up:
        parent = areas.get(up)
        if up == row["id"]:
            raise ValueError("Un'area non può stare dentro se stessa.")
        if not parent or parent["location"] != row["location"]:
            raise ValueError("L'area che la contiene non esiste in questa sede.")
        depth, up = depth + 1, parent["parent"]
    if depth > MAX_DEPTH:
        raise ValueError(f"Troppi livelli: massimo {MAX_DEPTH}.")
    if any(a["id"] != row["id"] and a["location"] == row["location"] and a["parent"] == row["parent"]
           and a["name"].casefold() == row["name"].casefold() for a in areas.values()):
        raise ValueError(f"Esiste già un'area «{row['name']}» qui.")


def _insert(conn, row: dict) -> None:
    conn.execute("INSERT INTO areas (id, location, parent, name, kind) VALUES (?, ?, ?, ?, ?)",
                 (row["id"], row["location"], row["parent"] or None, row["name"], row["kind"]))


def create_area(location: str, name: str, kind: str, parent: str = "") -> dict:
    from services import inventory_manager, location_manager
    if not location_manager.get_location(location):
        raise ValueError(f"Sede '{location}' inesistente.")
    row = {"id": uuid.uuid4().hex[:12], "location": location, "parent": parent or "",
           "name": _name(name), "kind": kind}
    with inventory_manager._io_lock, _db() as conn, conn:
        _check(_read(conn), row)
        _insert(conn, row)
    return row


def update_area(area_id: str, name=None, kind=None, parent=None) -> dict:
    from services import inventory_manager
    with inventory_manager._io_lock, _db() as conn, conn:
        areas = _read(conn)
        if area_id not in areas:
            raise ValueError("Area inesistente.")
        row = dict(areas[area_id])
        if name is not None:
            row["name"] = _name(name)
        if kind is not None:
            row["kind"] = kind
        if parent is not None:
            row["parent"] = parent
        _check(areas, row)
        conn.execute("UPDATE areas SET name = ?, kind = ?, parent = ? WHERE id = ?",
                     (row["name"], row["kind"], row["parent"] or None, area_id))
    return row


def delete_area(area_id: str) -> int:
    """Remove one area; what it held (areas and devices) moves up one level.
    Returns the number of devices moved."""
    from services import inventory_manager
    with inventory_manager._io_lock:
        with _db() as conn:
            areas = _read(conn)
        area = areas.get(area_id)
        if not area:
            raise ValueError("Area inesistente.")
        taken = {a["name"].casefold() for a in areas.values()
                 if a["location"] == area["location"] and a["parent"] == area["parent"] and a["id"] != area_id}
        clash = [a["name"] for a in areas.values() if a["parent"] == area_id and a["name"].casefold() in taken]
        if clash:
            raise ValueError(f"«{clash[0]}» esiste già al livello superiore: rinominala prima.")
        devices = inventory_manager.get_all_devices()
        mine = [d for d in devices if d.get("Area") == area_id]
        for d in mine:
            d["Area"] = area["parent"]
        if mine:
            inventory_manager.write_devices(devices)
        with _db() as conn, conn:
            conn.execute("UPDATE areas SET parent = ? WHERE parent = ?", (area["parent"] or None, area_id))
            conn.execute("DELETE FROM areas WHERE id = ?", (area_id,))
    return len(mine)


def assign(pairs, area_id: str) -> int:
    """Put the devices (tenant, IP) in the area; "" takes them out of any."""
    from services import inventory_manager
    want = set(pairs)
    with inventory_manager._io_lock:
        area = get_area(area_id) if area_id else None
        if area_id and not area:
            raise ValueError("Area inesistente.")
        devices = inventory_manager.get_all_devices()
        moving = [d for d in devices if inventory_manager.device_pair(d) in want]
        if len(moving) != len(want):
            raise ValueError("Alcuni apparati non sono in inventario.")
        if area and any(d.get("Location") != area["location"] for d in moving):
            raise ValueError("Un apparato può stare solo in un'area della propria sede.")
        for d in moving:
            d["Area"] = area_id
        inventory_manager.write_devices(devices)
    return len(moving)


# --- Same structure on another location --------------------------------------

def _roles(devices: list) -> dict:
    """device pair -> the words of its hostname that tell its job. Words every
    device of the location shares («pv», the town) name the location, digits
    count units: «pv-03-cas-01» and «pv-07-cas-02» are both «cas»."""
    words = {(d["Group"], d["IP"]): re.findall(r"[^\W\d_]+", (d.get("Hostname") or "").split(".")[0].lower())
             for d in devices}
    named = [set(w) for w in words.values() if w]
    shared = set.intersection(*named) if len(named) > 1 else set()
    return {k: tuple(x for x in w if x not in shared) for k, w in words.items()}


def copy_structure(source: str, targets: list, apply: bool = False) -> list:
    """Give ``targets`` the areas of ``source`` and sort their unassigned
    devices by hostname, the way the same kind of device is placed in the
    source. A name whose source devices sit in different areas decides
    nothing: those devices stay unassigned. With apply=False nothing is
    written; the answer is the preview."""
    from services import inventory_manager
    with inventory_manager._io_lock:
        with _db() as conn:
            areas = _read(conn)
        model = [a for a in areas.values() if a["location"] == source]
        if not model:
            raise ValueError("La sede di partenza non ha aree da copiare.")
        devices = inventory_manager.get_all_devices()
        seen: dict = {}
        src = [d for d in devices if d.get("Location") == source]
        roles = _roles(src)
        for d in src:
            seen.setdefault(roles[(d["Group"], d["IP"])], Counter())[area_of(d, areas)] += 1
        place = {k: next(iter(c)) for k, c in seen.items() if k and len(c) == 1 and "" not in c}

        model.sort(key=lambda a: len(path(a["id"], areas)))   # parents first
        out, rows, moved = [], [], 0
        for target in dict.fromkeys(targets):
            if target == source:
                continue
            have = {tuple(p.casefold() for p in path(a["id"], areas)): a["id"]
                    for a in areas.values() if a["location"] == target}
            ids, new = {}, 0
            for a in model:
                key = tuple(p.casefold() for p in path(a["id"], areas))
                if key not in have:
                    have[key] = uuid.uuid4().hex[:12]
                    rows.append(dict(a, id=have[key], location=target, parent=ids.get(a["parent"], "")))
                    new += 1
                ids[a["id"]] = have[key]
            mine = [d for d in devices if d.get("Location") == target]
            roles = _roles(mine)
            todo = [d for d in mine if not area_of(d, areas)]
            hits = [(d, ids[place[roles[(d["Group"], d["IP"])]]]) for d in todo
                    if roles[(d["Group"], d["IP"])] in place]
            for d, area_id in hits:
                d["Area"] = area_id
            moved += len(hits)
            out.append({"location": target, "areas": new, "devices": len(hits),
                        "unassigned": len(todo) - len(hits)})
        if apply:
            with _db() as conn, conn:
                for r in rows:
                    _insert(conn, r)
            if moved:
                inventory_manager.write_devices(devices)
    return out
