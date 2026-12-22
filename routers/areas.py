# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router Areas: the pages of the topology map (services/area_manager)."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from routers.deps import (get_current_user, require_admin, require_operator, require_tab,
                          user_group_scope, assert_group_allowed)
from security.security_manager import log_audit
from services import area_manager, blueprint, inventory_manager, location_manager

router = APIRouter(tags=["Areas"])
_TAB = [Depends(require_tab("tab-map-interactive"))]


class AreaCreateSchema(BaseModel):
    location: str
    name: str
    kind: str = "department"
    parent: str = ""


class AreaUpdateSchema(BaseModel):
    id: str
    name: Optional[str] = None
    kind: Optional[str] = None
    parent: Optional[str] = None


class AreaDeleteSchema(BaseModel):
    id: str


class AreaDevice(BaseModel):
    tenant: str
    ip: str


class AreaAssignSchema(BaseModel):
    devices: List[AreaDevice] = Field(min_length=1, max_length=5000)
    area: str = ""


class AreaCopySchema(BaseModel):
    source: str
    targets: List[str] = Field(min_length=1, max_length=500)
    apply: bool = False


def _location(loc_id: str, user: dict) -> dict:
    loc = location_manager.get_location(loc_id)
    if not loc:
        raise HTTPException(status_code=404, detail="Sede non trovata.")
    assert_group_allowed(user, loc["org"])
    return loc


def _area(area_id: str, user: dict) -> dict:
    area = area_manager.get_area(area_id)
    if not area:
        raise HTTPException(status_code=404, detail="Area non trovata.")
    _location(area["location"], user)
    return area


def _call(fn, *args, **kw):
    try:
        return fn(*args, **kw)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/api/map/structure", dependencies=_TAB)
def map_structure(group: str = "all", current_user = Depends(get_current_user)):
    """Locations, areas and site links behind the map's pages. A link says
    only its kind and state, a location only its state: gateways, checked
    addresses and routes stay in the Blueprint."""
    if group != "all":
        assert_group_allowed(current_user, group)
    scope = user_group_scope(current_user) if group == "all" else {group}
    locs = [l for l in location_manager.list_locations() if scope is None or l["org"] in scope]
    links, sites, devices = [], {}, inventory_manager.get_all_devices()
    for org in sorted({l["org"] for l in locs}):
        got = blueprint.map_states(org, devices)
        links += got["links"]
        sites.update(got["locations"])
    return {"locations": [dict({k: l[k] for k in ("id", "org", "name", "role")}, **sites[l["id"]]) for l in locs],
            "areas": area_manager.list_areas({l["id"] for l in locs}), "links": links}


@router.post("/api/areas", dependencies=_TAB)
def create_area_ep(payload: AreaCreateSchema, current_user = Depends(require_admin)):
    loc = _location(payload.location, current_user)
    area = _call(area_manager.create_area, payload.location, payload.name, payload.kind, payload.parent)
    log_audit(f"Area '{area['name']}' creata nella sede '{loc['id']}' dall'utente '{current_user.get('sub')}'.")
    return {"status": "success", "area": area}


@router.post("/api/areas/update", dependencies=_TAB)
def update_area_ep(payload: AreaUpdateSchema, current_user = Depends(require_admin)):
    area = _area(payload.id, current_user)
    out = _call(area_manager.update_area, payload.id, name=payload.name, kind=payload.kind, parent=payload.parent)
    log_audit(f"Area '{area['name']}' della sede '{area['location']}' aggiornata dall'utente '{current_user.get('sub')}'.")
    return {"status": "success", "area": out}


@router.post("/api/areas/delete", dependencies=_TAB)
def delete_area_ep(payload: AreaDeleteSchema, current_user = Depends(require_admin)):
    area = _area(payload.id, current_user)
    moved = _call(area_manager.delete_area, payload.id)
    log_audit(f"Area '{area['name']}' della sede '{area['location']}' eliminata dall'utente "
              f"'{current_user.get('sub')}': {moved} apparati spostati al livello superiore.")
    return {"status": "success", "devices": moved}


@router.post("/api/areas/assign", dependencies=_TAB)
def assign_area_ep(payload: AreaAssignSchema, current_user = Depends(require_operator)):
    for tenant in {d.tenant for d in payload.devices}:
        assert_group_allowed(current_user, tenant)
    if payload.area:
        _area(payload.area, current_user)
    n = _call(area_manager.assign, [(d.tenant, d.ip) for d in payload.devices], payload.area)
    log_audit(f"{n} apparati spostati nell'area '{payload.area or 'nessuna'}' dall'utente '{current_user.get('sub')}'.")
    return {"status": "success", "devices": n}


@router.post("/api/areas/copy", dependencies=_TAB)
def copy_areas_ep(payload: AreaCopySchema, current_user = Depends(require_admin)):
    src = _location(payload.source, current_user)
    for t in payload.targets:
        # Hostname words learnt in one organization never sort another's devices.
        if _location(t, current_user)["org"] != src["org"]:
            raise HTTPException(status_code=400, detail="La struttura si copia solo tra sedi della stessa organizzazione.")
    out = _call(area_manager.copy_structure, payload.source, payload.targets, apply=payload.apply)
    if payload.apply:
        log_audit(f"Struttura della sede '{src['id']}' copiata in {len(out)} sedi dall'utente '{current_user.get('sub')}'.")
    return {"status": "success", "targets": out}
