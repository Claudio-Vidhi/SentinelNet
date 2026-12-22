# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router Inventario: CRUD dispositivi (aggiunta, rinomina, eliminazione,
import/export CSV, promozione da scoperta, riassegnazione sede). Estratto da
app_server.py (fase 6.6): percorsi, metodi, parametri e risposte identici al
monolite."""

import json
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from routers.deps import require_tab
from pydantic import BaseModel, Field

from services import csv_import, device_history, inventory_manager, probe_manager
from core import core_engine
from security import crypto_vault, identity_manager
from security.security_manager import log_audit
from core.csv_safe import csv_cell as _csv_cell
from routers.deps import (
    get_current_user, require_operator, user_group_scope,
    assert_group_allowed, assert_device_allowed,
)

router = APIRouter(tags=["Inventory"])


class DeviceSchema(BaseModel):
    ip: str = Field(..., pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    vendor: str
    profile: str
    # Vuoto su un dispositivo esistente = lascia invariate le credenziali
    # salvate (vedi add_or_update_device); in creazione i default di
    # core_engine valgono comunque a runtime via get_device_credentials.
    username: str = ""
    password: str = ""
    enable_secret: str = ""
    group: str
    location: str = ""
    probe: str = "central"
    ssh_port: int = Field(22, ge=1, le=65535)
    # §11.6: mappa trasporti per-device {protocollo: porta|None}. None = legacy
    # (deriva ssh-only dalla porta SSH). Validazione in inventory_manager.
    transports: Optional[Dict[str, Optional[int]]] = None
    # Community SNMP v2c in sola lettura (poller di stato). None = lascia
    # invariata quella già salvata; "" = rimuovila.
    snmp_community: Optional[str] = Field(None, max_length=128)
    snmp_disabled: Optional[bool] = None
    # Name read by /api/verify-device. Empty = keep the stored one.
    hostname: str = Field("", max_length=255)
    # Optional IEC 62443 Purdue level (L0, L1, L2, L3, L3.5, L4). None = keep existing.
    purdue_level: Optional[str] = Field(None, max_length=8)
    # Optional OT patching criticality & planned maintenance window. None = keep existing.
    process_criticality: Optional[str] = Field(None, max_length=32)
    maintenance_window: Optional[str] = Field(None, max_length=128)
    # TCP ports the ping monitor checks, e.g. "22,443,3389". None = keep existing.
    service_ports: Optional[str] = Field(None, max_length=128)

class DeviceDelete(BaseModel):
    ip: str
    # Identity is (tenant, IP); needed only when the caller sees the IP twice.
    tenant: Optional[str] = None

class DeviceRenameSchema(BaseModel):
    ip: str
    hostname: str
    tenant: Optional[str] = None

class CSVImportRequest(BaseModel):
    csv_data: str
    org: Optional[str] = None
    location: Optional[str] = None
    decisions: Dict[str, Dict[str, Any]] = {}

class DeviceReassignSchema(BaseModel):
    ip: str
    new_group: str
    new_location: str
    tenant: Optional[str] = None

class DeviceProbeSchema(BaseModel):
    ip: str
    new_probe: str
    tenant: Optional[str] = None

class PromoteDeviceSchema(BaseModel):
    node_id: str
    ip: str = Field(..., pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    vendor: str = "cisco"
    group: str
    location: str
    # Dati ereditati da CDP/LLDP da preservare sul dispositivo promosso.
    model: Optional[str] = None
    version: Optional[str] = None
    device_type: Optional[str] = None
    hostname: Optional[str] = None

class DevicePair(BaseModel):
    ip: str = Field(..., pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    tenant: str

class DeviceBulkSchema(BaseModel):
    devices: list[DevicePair] = Field(..., min_length=1, max_length=1000)

# --- ROTTE DISPOSITIVI (INVENTARIO) ---

@router.get("/api/local-devices")
def get_devices_and_versions(current_user = Depends(get_current_user)):
    from redundancy import service as redundancy_service
    scope = user_group_scope(current_user)
    devices = inventory_manager.get_all_devices()
    versions = inventory_manager.get_detected_versions()
    groups = inventory_manager.get_all_groups()
    if scope is not None:
        devices = [d for d in devices if d.get('Group') in scope]
        groups = {g: v for g, v in groups.items() if g in scope}
    # What the browser gets: a plain result per IP, and one per device under
    # "tenant|IP" where the visible inventory repeats the IP.
    keys = inventory_manager.scan_keys(devices)
    scans = {} if scope is not None else {
        ip: inventory_manager.detected_for(versions, ip) for ip in versions}
    for d in devices:
        scan = inventory_manager.detected_for(versions, d["IP"], d.get("Group"))
        key = keys[inventory_manager.device_pair(d)]
        if scan:
            scans[key] = scan
        elif key != d["IP"]:
            scans[key] = {"version": "Non Scansionato", "status": "unknown"}
        else:
            scans.pop(key, None)
    from security.snmp_defaults import tenants_with_default
    _snmp_default_tenants = tenants_with_default()
    # One store read for the whole fleet: the per-IP lookup re-reads every
    # redundancy group each time it is called.
    badges = redundancy_service.redundancy_badges_by_ip()
    # Age of the backup file for the home "Backup posture" card: same fact the
    # Config Analyzer shows, one walk of the backup tree for the whole fleet.
    from core import backup_store
    backup_ts = backup_store.backup_times()
    # Posizione fisica: due query per l'intera flotta, non una per apparato.
    # Un server gestito non sapeva dire su quale porta stava, e la giunzione
    # (IP -> MAC dall'ARP -> porta dalla MAC table) esisteva gia' tutta.
    from collectors import mac_history
    positions = mac_history.device_positions([d["IP"] for d in devices],
                                             tenants=scope)
    # One lookup per probe, not one per device.
    direct_path = {p: probe_manager.has_direct_path(p)
                   for p in {d.get("Probe") for d in devices}}
    devices_enriched = []
    for d in devices:
        dev_copy = dict(d)
        # Stesso principio della community qui sotto, applicato alle credenziali
        # SSH: cifrate o no, non hanno motivo di arrivare al browser. La UI non
        # le legge (l'export CSV si costruisce la sua whitelist di colonne), e
        # un viewer non deve poter scaricare il cifrato dell'intera flotta.
        dev_copy.pop("Password", None)
        dev_copy.pop("Enable Secret", None)
        dev_copy["redundancy"] = badges.get(d["IP"])
        dev_copy["position"] = positions.get(d["IP"])
        dev_copy["backup_ts"] = backup_ts.get(
            (backup_store.sanitize_filename(d.get("Group") or ""), d["IP"]))
        # ICMP cannot cross the bastion tunnel of a bastion probe: the inventory
        # table's status cell must not paint one of its devices "offline" from
        # a ping it never actually ran (see services.probe_manager.has_direct_path).
        dev_copy["icmp_reachable"] = direct_path[d.get("Probe")]
        dev_copy["manual"] = inventory_manager.is_manual(d)
        # La community non esce mai da qui, nemmeno cifrata: alla UI serve
        # sapere SE il polling SNMP è configurato, non quale sia il segreto.
        # Alla UI serve sapere SE il polling e' configurato e DA DOVE arriva
        # la community: senza il secondo campo, un apparato che eredita e uno
        # con la sua sembrano identici, e l'admin non sa cosa sta modificando.
        own = bool(dev_copy.pop("SNMP Community", ""))
        disabled = str(dev_copy.get("SNMP Disabled") or "").strip() in ("1", "true", "True")
        inherited = (not own) and (not disabled) and \
            (d.get("Group") or "") in _snmp_default_tenants
        dev_copy["snmp_enabled"] = (own or inherited) and not disabled
        dev_copy["snmp_inherited"] = inherited
        v_info = scans.get(keys[inventory_manager.device_pair(d)], {})
        dev_copy["Version"] = d.get("Version") or v_info.get("version") or "Non Rilevata"
        dev_copy["Model"] = d.get("Model") or v_info.get("model") or "Non Rilevato"
        devices_enriched.append(dev_copy)
    return {
        "devices": devices_enriched,
        "detected_versions": scans,
        "groups": groups
    }

# Exportable columns. The key is the stable name the ?columns= query param
# uses, the value is (CSV header, extractor). Every extractor takes the same
# four arguments: inventory device, scan row, redundancy badge (None when
# standalone) and physical member (empty when the row is not exploded per
# member).
_EXPORT_COLUMNS = {
    "hostname":   ("Hostname",   lambda d, s, b, m: d.get("Hostname") or d["IP"]),
    "ip":         ("IP",         lambda d, s, b, m: d["IP"]),
    "vendor":     ("Vendor",     lambda d, s, b, m: d.get("Vendor", "")),
    "model":      ("Model",      lambda d, s, b, m: d.get("Model") or s.get("model", "")),
    "serial":     ("Serial",     lambda d, s, b, m: s.get("serial", "")),
    "group":      ("Tenant",     lambda d, s, b, m: d.get("Group", "")),
    # Names, not ids: _with_place_names() resolves them once per export.
    "location":   ("Location",   lambda d, s, b, m: d.get("_location", "")),
    "area":       ("Area",       lambda d, s, b, m: d.get("_area", "")),
    "probe":      ("Probe",       lambda d, s, b, m: d.get("Probe", "")),
    "version":    ("Version",    lambda d, s, b, m: s.get("version", "Non Scansionato")),
    "status":     ("Status",     lambda d, s, b, m: s.get("status", "unknown")),
    "profile":    ("Profile",    lambda d, s, b, m: d.get("Profile", "")),
    "ssh_port":   ("SSH Port",   lambda d, s, b, m: d.get("SSH Port", "")),
    "transports": ("Transports", lambda d, s, b, m: d.get("Transports", "")),
    "purdue_level": ("Purdue Level", lambda d, s, b, m: d.get("Purdue Level", "")),
    "process_criticality": ("Process Criticality", lambda d, s, b, m: d.get("Process Criticality", "")),
    "maintenance_window": ("Maintenance Window", lambda d, s, b, m: d.get("Maintenance Window", "")),
    "service_ports": ("Service Ports", lambda d, s, b, m: d.get("Service Ports", "")),
    "redundancy_type":   ("Redundancy",        lambda d, s, b, m: (b or {}).get("type", "standalone")),
    "redundancy_role":   ("Redundancy Role",   lambda d, s, b, m: (b or {}).get("role", "")),
    "redundancy_health": ("Redundancy Health", lambda d, s, b, m: (b or {}).get("health", "")),
    "redundancy_name":   ("Redundancy Group",  lambda d, s, b, m: (b or {}).get("name", "")),
    "member_count":      ("Members",           lambda d, s, b, m: (b or {}).get("member_count", "")),
    "member_index":  ("Member #",      lambda d, s, b, m: m.get("index", "")),
    "member_role":   ("Member Role",   lambda d, s, b, m: m.get("role", "")),
    "member_serial": ("Member Serial", lambda d, s, b, m: m.get("serial", "")),
    "member_model":  ("Member Model",  lambda d, s, b, m: m.get("model", "")),
    "member_state":  ("Member State",  lambda d, s, b, m: m.get("state", "")),
}

# Asking for one of these columns means asking for one row per physical unit:
# the serial of every switch in a stack, or of every HA node, does not fit in a
# single row without being concatenated, and a concatenated serial cannot be
# filtered or looked up in a spreadsheet.
_MEMBER_COLUMNS = frozenset(
    k for k in _EXPORT_COLUMNS if k.startswith("member_") and k != "member_count"
)

_DEFAULT_EXPORT_COLUMNS = ["hostname", "ip", "vendor", "group", "version", "status"]


def _csv_filter(raw: str) -> Optional[set]:
    """List-shaped query param: empty means no filter (None), non-empty means
    the set of accepted values."""
    values = {v.strip() for v in (raw or "").split(",") if v.strip()}
    return values or None


@router.get("/api/export/devices/columns", dependencies=[Depends(require_tab("tab-devices"))])
def export_devices_columns(current_user = Depends(get_current_user)):
    """Available columns and defaults, so the UI does not duplicate the
    registry and drift from it."""
    return {
        "columns": [
            {"key": k, "header": h, "per_member": k in _MEMBER_COLUMNS}
            for k, (h, _) in _EXPORT_COLUMNS.items()
        ],
        "default": _DEFAULT_EXPORT_COLUMNS,
    }


def _with_place_names(devices: list) -> list:
    """The devices with the location and area written the way the CSV import
    reads them: a name, and a path such as «Floor 1 / Rack A»."""
    from collections import Counter
    from services import area_manager, location_manager
    locs = {l["id"]: l for l in location_manager.list_locations()}
    areas = {a["id"]: a for a in area_manager.list_areas()}
    same = Counter((l["org"], l["name"].casefold()) for l in locs.values())
    # Two locations with one name: only the id tells the import which one.
    names = {i: l["name"] if same[(l["org"], l["name"].casefold())] == 1 else i for i, l in locs.items()}
    return [dict(d, _location=names.get(d.get("Location") or "", ""),
                 _area=" / ".join(area_manager.path(area_manager.area_of(d, areas), areas))) for d in devices]


def assemble_device_export_rows(
    current_user: dict,
    groups: str = "",
    probes: str = "",
    vendors: str = "",
    redundancy: str = "",
    columns: str = "",
):
    from redundancy import service as redundancy_service

    selected = [c.strip() for c in columns.split(",") if c.strip()] or _DEFAULT_EXPORT_COLUMNS
    unknown = [c for c in selected if c not in _EXPORT_COLUMNS]
    if unknown:
        raise HTTPException(status_code=400, detail=f"Colonne sconosciute: {', '.join(unknown)}")

    want_groups = _csv_filter(groups)
    want_probes = _csv_filter(probes)
    want_vendors = _csv_filter(vendors)
    want_redundancy = _csv_filter(redundancy)

    scope = user_group_scope(current_user)
    devices = inventory_manager.get_all_devices()
    if scope is not None:
        devices = [d for d in devices if d.get('Group') in scope]
    if want_groups is not None:
        devices = [d for d in devices if d.get('Group', '') in want_groups]
    if want_probes is not None:
        devices = [d for d in devices if d.get('Probe', '') in want_probes]
    if want_vendors is not None:
        devices = [d for d in devices if str(d.get('Vendor', '')).lower() in
                   {v.lower() for v in want_vendors}]

    if {"location", "area"} & set(selected):
        devices = _with_place_names(devices)

    versions = inventory_manager.get_detected_versions()
    badges = redundancy_service.redundancy_badges_by_ip()
    explode = any(c in _MEMBER_COLUMNS for c in selected)

    headers = [_EXPORT_COLUMNS[c][0] for c in selected]
    all_rows = []
    for d in devices:
        scan = inventory_manager.detected_for(versions, d["IP"], d.get("Group"))
        badge = badges.get(d["IP"])
        if want_redundancy is not None:
            if ((badge or {}).get("type") or "standalone") not in want_redundancy:
                continue
        members = (badge or {}).get("members") or []
        # With no members (standalone, or a group declared without units) the
        # device still gets one row: the per-member columns come out empty
        # instead of the device vanishing from the export.
        rows = members if (explode and members) else [{}]
        for member in rows:
            all_rows.append([
                _EXPORT_COLUMNS[c][1](d, scan, badge, member)
                for c in selected
            ])

    return headers, all_rows


@router.get("/api/export/devices", dependencies=[Depends(require_tab("tab-devices"))])
def export_devices_csv(
    groups: str = "",
    probes: str = "",
    vendors: str = "",
    redundancy: str = "",
    columns: str = "",
    current_user = Depends(get_current_user),
):
    import csv, io
    headers, rows = assemble_device_export_rows(
        current_user=current_user,
        groups=groups,
        probes=probes,
        vendors=vendors,
        redundancy=redundancy,
        columns=columns,
    )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(headers)
    for r in rows:
        writer.writerow([_csv_cell(val) for val in r])

    content = output.getvalue()
    log_audit(
        f"Export CSV dispositivi richiesto dall'utente '{current_user.get('sub')}' "
        f"(colonne: {columns or ','.join(_DEFAULT_EXPORT_COLUMNS)})."
    )
    from fastapi.responses import Response as FastResponse
    return FastResponse(
        content=content,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinelnet-devices.csv"}
    )


@router.get("/api/export/devices/preview", dependencies=[Depends(require_tab("tab-devices"))])
def preview_devices_export(
    groups: str = "",
    probes: str = "",
    vendors: str = "",
    redundancy: str = "",
    columns: str = "",
    limit: int = 15,
    current_user = Depends(get_current_user),
):
    headers, rows = assemble_device_export_rows(
        current_user=current_user,
        groups=groups,
        probes=probes,
        vendors=vendors,
        redundancy=redundancy,
        columns=columns,
    )
    safe_limit = max(1, min(limit, 100))
    return {
        "headers": headers,
        "rows": rows[:safe_limit],
        "total_rows": len(rows),
    }

@router.post("/api/add-device", dependencies=[Depends(require_tab("tab-devices", "tab-provisioning"))])
def add_device(device: DeviceSchema, current_user = Depends(require_operator)):
    assert_group_allowed(current_user, device.group)
    # "auto" is a request to /api/verify-device, never a stored vendor.
    if device.vendor == 'auto':
        raise HTTPException(status_code=400, detail="Vendor da rilevare: usa Verifica connessione o sceglilo.")

    probe_val = (device.probe or 'central').strip()
    all_probes = {s['id'] for s in probe_manager.list_probes()}
    if probe_val not in all_probes:
        raise HTTPException(status_code=400, detail=f"Sonda '{probe_val}' inesistente")

    try:
        inventory_manager.add_or_update_device(
            device.ip, device.vendor, device.profile,
            device.username, device.password, device.enable_secret, device.group,
            probe=probe_val,
            ssh_port=device.ssh_port, transports=device.transports,
            snmp_community=device.snmp_community,
            snmp_disabled=device.snmp_disabled,
            location=device.location.strip() or None,
            hostname=device.hostname.strip() or None,
            purdue_level=device.purdue_level,
            process_criticality=device.process_criticality,
            maintenance_window=device.maintenance_window,
            service_ports=device.service_ports,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    log_audit(f"Dispositivo '{device.ip}' (vendor: '{device.vendor}', gruppo: '{device.group}', sonda: '{probe_val}') aggiunto/aggiornato dall'utente '{current_user.get('sub')}'.")
    # §11.6: Telnet è in chiaro — traccia esplicitamente l'abilitazione.
    if device.transports and 'telnet' in device.transports:
        log_audit(f"ATTENZIONE: Telnet (trasmissione in chiaro) abilitato per il dispositivo '{device.ip}' dall'utente '{current_user.get('sub')}'.")
    return {"status": "success", "message": "Dispositivo salvato"}

@router.post("/api/verify-device", dependencies=[Depends(require_tab("tab-devices", "tab-provisioning"))])
def verify_device(device: DeviceSchema, current_user = Depends(require_operator)):
    """Login and hostname read with what the provisioning form holds, before
    anything is saved. Same probe as the subnet scan's verify step."""
    assert_group_allowed(current_user, device.group)
    # Only this tenant's own row: the stored password of another tenant's device
    # on the same IP must not be the one tried here.
    existing = next((d for d in inventory_manager.get_all_devices()
                     if inventory_manager.device_pair(d) == (device.group, device.ip)), None)
    # The probe dials from this server: a device behind a site probe is not
    # reachable from here, and a failure would blame the credentials.
    if (device.probe or 'central').strip() != 'central':
        raise HTTPException(status_code=400,
                            detail="La verifica parte dal server centrale: un apparato "
                                   "dietro una sonda si controlla al primo triage.")
    # Visibility before decryption, as in /api/scan-verify.
    if device.profile.startswith('identity:') and not identity_manager.identity_visible_to(
            device.profile[len('identity:'):], user_group_scope(current_user)):
        raise HTTPException(status_code=404, detail="Identita' non trovata.")
    # Empty credential fields on an existing device mean "unchanged", as in
    # add_or_update_device.
    keep = existing or {}
    target = {
        'IP': device.ip, 'Group': device.group, 'Vendor': device.vendor, 'Profile': device.profile,
        'Username': device.username or keep.get('Username', ''),
        'Password': crypto_vault.encrypt_password(device.password)
                    if device.password or not existing else keep.get('Password', ''),
        'Enable Secret': crypto_vault.encrypt_password(device.enable_secret)
                         if device.enable_secret or not existing else keep.get('Enable Secret', ''),
        'SSH Port': str(device.ssh_port),
        'Transports': json.dumps(device.transports) if device.transports else keep.get('Transports', ''),
    }
    # An authentication attempt on the customer network: it gets an audit line.
    log_audit(f"Verifica connessione verso '{device.ip}' (vendor: '{device.vendor}', "
              f"profilo: '{device.profile}') dall'utente '{current_user.get('sub')}'.")
    # Vendor "auto": netmiko's autodetect names it, and the answer says which.
    auto = device.vendor == 'auto'
    res = core_engine.probe_device_auto(target) if auto else core_engine.probe_device(target)
    ok = res.get('status') == 'success'
    return {"ok": ok, "hostname": res.get('hostname') if ok else None,
            "vendor": res.get('vendor') if auto else device.vendor,
            "error": None if ok else res.get('message')}


def _resolve_row(devices: list, current_user, ip: str, tenant: Optional[str]) -> dict:
    """The row of `devices` the caller means. The permission check and the
    write must land on the same (tenant, IP): checking one and then writing by
    IP alone reached the other tenant's device."""
    device = assert_device_allowed(current_user, ip, tenant)
    if not device:
        raise HTTPException(status_code=404, detail="Dispositivo non trovato in inventario.")
    pair = inventory_manager.device_pair(device)
    return next(d for d in devices if inventory_manager.device_pair(d) == pair)


@router.post("/api/delete-device", dependencies=[Depends(require_tab("tab-devices"))])
def delete_device(payload: DeviceDelete, current_user = Depends(require_operator)):
    device = _resolve_row(inventory_manager.get_all_devices(), current_user, payload.ip, payload.tenant)
    group = device.get("Group", "")
    inventory_manager.delete_device(payload.ip, group)
    log_audit(f"Dispositivo '{payload.ip}' (gruppo '{group}') eliminato dall'inventario dall'utente '{current_user.get('sub')}'.")
    return {"status": "success"}


def _bulk_pairs(payload: DeviceBulkSchema, current_user, rows: list) -> list:
    """Every pair in scope and present in ``rows``, checked before anything is
    written: one bad pair fails the whole request with nothing changed."""
    known = {inventory_manager.device_pair(r) for r in rows}
    pairs = []
    for d in payload.devices:
        assert_group_allowed(current_user, d.tenant)
        if (d.tenant, d.ip) not in known:
            raise HTTPException(status_code=404,
                                detail=f"Dispositivo {d.ip} non trovato nel tenant '{d.tenant}'.")
        pairs.append((d.tenant, d.ip))
    return pairs


def _audit_each(pairs: list, verb: str, current_user) -> None:
    user = current_user.get('sub')
    for tenant, ip in pairs:
        log_audit(f"Dispositivo '{ip}' (gruppo '{tenant}') {verb} dall'utente '{user}'.")


@router.get("/api/devices/decommissioned", dependencies=[Depends(require_tab("tab-devices"))])
def list_decommissioned(current_user = Depends(get_current_user)):
    scope = user_group_scope(current_user)
    out = []
    for d in inventory_manager.get_decommissioned_devices():
        if scope is not None and (d.get('Group') or '') not in scope:
            continue
        for secret in ("Password", "Enable Secret", "SNMP Community"):
            d.pop(secret, None)
        out.append(d)
    return {"devices": out}


@router.post("/api/devices/decommission", dependencies=[Depends(require_tab("tab-devices"))])
def decommission_devices(payload: DeviceBulkSchema, current_user = Depends(require_operator)):
    pairs = _bulk_pairs(payload, current_user, inventory_manager.get_all_devices())
    n = inventory_manager.decommission(pairs, current_user.get('sub'))
    _audit_each(pairs, "dismesso", current_user)
    return {"status": "success", "count": n}


@router.post("/api/devices/reactivate", dependencies=[Depends(require_tab("tab-devices"))])
def reactivate_devices(payload: DeviceBulkSchema, current_user = Depends(require_operator)):
    pairs = _bulk_pairs(payload, current_user, inventory_manager.get_decommissioned_devices())
    n = inventory_manager.reactivate(pairs)
    _audit_each(pairs, "riattivato", current_user)
    return {"status": "success", "count": n}


@router.post("/api/devices/delete", dependencies=[Depends(require_tab("tab-devices"))])
def delete_devices(payload: DeviceBulkSchema, current_user = Depends(require_operator)):
    rows = inventory_manager.get_all_devices() + inventory_manager.get_decommissioned_devices()
    pairs = _bulk_pairs(payload, current_user, rows)
    n = inventory_manager.delete_devices(pairs)
    _audit_each(pairs, "eliminato", current_user)
    return {"status": "success", "count": n}

@router.post("/api/rename-device", dependencies=[Depends(require_tab("tab-devices"))])
def rename_device(payload: DeviceRenameSchema, current_user = Depends(require_operator)):
    """Rinomina un dispositivo gestito impostandone manualmente l'hostname (il
    nome mostrato in inventario e sulla mappa). admin/operator, con scoping."""
    device = _resolve_row(inventory_manager.get_all_devices(), current_user, payload.ip, payload.tenant)
    hostname = payload.hostname.strip()
    inventory_manager.update_device_hostname(payload.ip, hostname, device.get("Group", ""))
    log_audit(f"Dispositivo '{payload.ip}' rinominato in '{hostname or '(vuoto)'}' dall'utente '{current_user.get('sub')}'.")
    return {"status": "success"}

# La lettura tollerante del CSV vive in inventory_manager: la usa anche
# l'agente di sede, che gira senza FastAPI. Qui resta il nome storico.
_CSV_ALIASES = inventory_manager._CSV_ALIASES
_canonical_header = inventory_manager._canonical_header
_read_inventory_csv = inventory_manager._read_inventory_csv


@router.post("/api/import-csv/preview", dependencies=[Depends(require_tab("tab-import"))])
def import_csv_preview(payload: CSVImportRequest, current_user = Depends(require_operator)):
    try:
        result = csv_import.classify(payload.csv_data, payload.org, payload.location,
                                     payload.decisions, user_group_scope(current_user))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return csv_import.public(result)


@router.post("/api/import-csv", dependencies=[Depends(require_tab("tab-import"))])
def import_csv(payload: CSVImportRequest, current_user = Depends(require_operator)):
    try:
        out = csv_import.apply(payload.csv_data, payload.org, payload.location,
                               payload.decisions, user_group_scope(current_user))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    log_audit(f"Importazione CSV da '{current_user.get('sub')}': {len(out['imported'])} nuovi, "
              f"{len(out['updated'])} aggiornati, {len(out['skipped'])} saltati, "
              f"{len(out['failed'])} con errori.")
    return out

@router.post("/api/promote-device", dependencies=[Depends(require_tab("tab-map", "tab-map-interactive", "tab-categories"))])
def promote_device(payload: PromoteDeviceSchema, current_user = Depends(require_operator)):
    """Promuove un dispositivo scoperto (CDP/LLDP) a dispositivo gestito,
    aggiungendolo all'inventario così da poter essere sottoposto a triage.
    Le credenziali vanno completate dopo, nella pagina Inventario."""
    assert_group_allowed(current_user, payload.group)
    if payload.group not in inventory_manager.get_all_groups():
        raise HTTPException(status_code=400, detail=f"Sede '{payload.group}' inesistente.")
    from services import location_manager
    loc_obj = location_manager.get_location(payload.location)
    if not loc_obj or loc_obj.get("org") != payload.group:
        raise HTTPException(status_code=400, detail=f"Sede '{payload.location}' inesistente o non appartenente al gruppo '{payload.group}'.")
    existing = next((d for d in inventory_manager.get_all_devices()
                     if inventory_manager.device_pair(d) == (payload.group, payload.ip)), None)
    if existing:
        raise HTTPException(status_code=400, detail=f"Dispositivo {payload.ip} già in inventario.")
    try:
        inventory_manager.add_or_update_device(
            payload.ip, payload.vendor, "custom", "", "", "", payload.group,
            location=payload.location,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    # Trasferisce l'eventuale classificazione manuale dal nodo scoperto all'IP.
    # Il nodo scoperto non era in inventario; da qui in poi appartiene al gruppo
    # in cui è stato promosso.
    inventory_manager.migrate_assignment(payload.node_id, payload.ip,
                                         new_tenant=payload.group)
    # Eredita ciò che è già stato scoperto via CDP/LLDP: categoria, modello,
    # versione e hostname, così il dispositivo promosso non riparte "vuoto".
    meta = {}
    if payload.device_type:
        meta["category"] = payload.device_type
    if payload.model:
        meta["model"] = payload.model
    # Eredita il nome scelto: sia come hostname CSV (tabella/triage) sia come
    # override 'name' (etichetta su mappa e tab Categorie), così resta coerente.
    if payload.hostname:
        meta["name"] = payload.hostname
    if meta:
        inventory_manager.set_device_meta(payload.ip, **meta)
    if payload.version:
        inventory_manager.update_version_inventory(
            payload.ip, payload.vendor, payload.version, "discovered", tenant=payload.group
        )
    if payload.hostname:
        inventory_manager.update_device_hostname(payload.ip, payload.hostname, payload.group)
    log_audit(
        f"Dispositivo scoperto '{payload.node_id}' promosso a gestito "
        f"(IP {payload.ip}, vendor {payload.vendor}, sede {payload.group}) "
        f"da '{current_user.get('sub')}'."
    )
    return {"status": "success"}

@router.post("/api/reassign-device", dependencies=[Depends(require_tab("tab-devices"))])
def reassign_device(payload: DeviceReassignSchema, current_user = Depends(require_operator)):
    """Sposta un dispositivo in un gruppo diverso aggiornando solo il campo Group nel CSV."""
    devices = inventory_manager.get_all_devices()
    groups  = inventory_manager.get_all_groups()

    # Scoping: la sede di origine e quella di destinazione devono essere consentite
    target = _resolve_row(devices, current_user, payload.ip, payload.tenant)
    if payload.new_group not in groups:
        raise HTTPException(
            status_code=400,
            detail=f"Gruppo '{payload.new_group}' non esiste. Crealo prima."
        )
    if not (payload.new_location or "").strip():
        raise HTTPException(status_code=400, detail="Nuova sede obbligatoria.")
    from services import location_manager
    loc_obj = location_manager.get_location(payload.new_location.strip())
    if not loc_obj or loc_obj.get("org") != payload.new_group:
        raise HTTPException(status_code=400, detail=f"Sede '{payload.new_location}' inesistente o non appartenente al gruppo '{payload.new_group}'.")

    assert_group_allowed(current_user, payload.new_group)

    old_group = target.get('Group', '')
    target['Group'] = payload.new_group
    if target.get('Location') != payload.new_location.strip():
        target['Area'] = ''
    target['Location'] = payload.new_location.strip()
    try:
        inventory_manager.write_devices(devices)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    inventory_manager.move_detected(payload.ip, old_group, payload.new_group)

    log_audit(
        f"Dispositivo '{payload.ip}' spostato dal gruppo '{old_group}' "
        f"al gruppo '{payload.new_group}' (sede '{payload.new_location.strip()}') "
        f"dall'utente '{current_user.get('sub')}'."
    )
    return {"status": "success", "message": f"Dispositivo spostato in '{payload.new_group}'"}

@router.post("/api/reassign-device-probe", dependencies=[Depends(require_tab("tab-devices"))])
def reassign_device_probe(payload: DeviceProbeSchema, current_user = Depends(require_operator)):
    """Sposta un dispositivo in un'altra sede aggiornando solo il campo Probe.

    Separata da /api/reassign-device perche' cambia una cosa diversa: il
    tenant e' il confine di autorizzazione, la sede decide COME si raggiunge
    l'apparato (diretto, agente, tunnel sul bastione). Spostarlo su una sede
    jump lo toglie dal ping ICMP e lo mette dietro il bastione al giro dopo.
    """
    from services import probe_manager
    if not probe_manager.get_probe(payload.new_probe):
        raise HTTPException(status_code=400,
                            detail=f"Sonda '{payload.new_probe}' non esiste.")
    devices = inventory_manager.get_all_devices()
    # Il tenant resta il confine di scoping: chi non puo' gestire il tenant del
    # dispositivo non ne cambia nemmeno la sede.
    target = _resolve_row(devices, current_user, payload.ip, payload.tenant)

    old_probe = target.get('Probe', 'central')
    target['Probe'] = payload.new_probe
    inventory_manager.write_devices(devices)

    log_audit(
        f"Dispositivo '{payload.ip}' spostato dalla sonda '{old_probe}' "
        f"alla sonda '{payload.new_probe}' dall'utente '{current_user.get('sub')}'."
    )
    return {"status": "success", "message": f"Dispositivo spostato nella sonda '{payload.new_probe}'"}


@router.get("/api/device-history", dependencies=[Depends(require_tab("tab-devices", "tab-device-history"))])
def list_device_history(tenant: str = "", ip: str = "", current_user=Depends(require_operator)):
    """Added/changed/removed events of the inventory, newest first, within scope."""
    scope = user_group_scope(current_user)
    if tenant:
        if scope is not None and tenant not in scope:
            raise HTTPException(status_code=403, detail="Tenant non consentito.")
        scope = {tenant}
    return {"events": device_history.events(scope, ip.strip(), limit=5000)}


@router.get("/api/device-history/{event_id}/config", dependencies=[Depends(require_tab("tab-devices", "tab-device-history"))])
def device_history_config(event_id: str, current_user=Depends(require_operator)):
    """Newest archived running-config of the device an event names, redacted.

    Read from the event's own snapshot, not the inventory: this is how the
    config of a device that has since been removed stays reachable."""
    from security import redaction
    from services.config_drift import history
    event = device_history.get(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Evento non trovato.")
    assert_group_allowed(current_user, event.get("tenant"))
    device = event["device"]
    versions = history.list_versions(device)
    if not versions:
        raise HTTPException(status_code=404, detail="Nessuna configurazione archiviata.")
    text = history.read_version(device, versions[0]["seen_at"])
    return {"seen_at": versions[0]["seen_at"], "versions": len(versions),
            "text": redaction.redact(text)}
