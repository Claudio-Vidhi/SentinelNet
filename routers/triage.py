# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router Triage. Estratto da app_server.py (fase 6.6): percorsi, metodi,
parametri e risposte identici al monolite."""

import logging
import threading
import time
from typing import Optional, List, Dict
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from routers.deps import require_tab
from pydantic import BaseModel, Field

from services import inventory_manager, probe_manager, triage_scheduler
from core import core_engine, net_ssh
from core.ssh_pool import run_ssh
from security.security_manager import log_audit
from security.user_manager import is_admin
from routers.inventory import DevicePair
from routers.deps import get_current_user, require_operator, user_group_scope, assert_device_allowed, assert_group_allowed

router = APIRouter(tags=["Triage"])

triage_lock = threading.Lock()
triage_job = {
    "status": "idle",
    "total": 0,
    "progress": 0,
    "results": [],
    "current_device": ""
}

class TriageRunRequest(BaseModel):
    group: str = "all"
    # The inventory's bulk selection: None = the whole group. `devices` names
    # each one by (tenant, IP); `ips` alone takes every tenant's match.
    ips: Optional[List[str]] = None
    devices: Optional[List[DevicePair]] = None

class PingCheckRequest(BaseModel):
    group: str = "all"
    ips: Optional[List[str]] = None
    devices: Optional[List[DevicePair]] = None

class HostKeyConfirmRequest(BaseModel):
    tenant: str
    fingerprint: str = Field(..., max_length=100)

class ScheduledTriageRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    tenant: str = Field(..., min_length=1)
    devices: Optional[List[str]] = None
    interval_minutes: int = Field(360, ge=5, le=10080)
    enabled: bool = True
    run_immediately: bool = False


def _selected(devices: list, payload) -> list:
    """The bulk selection of a request, out of the devices in scope."""
    if payload.devices is not None:
        pairs = {(p.tenant, p.ip) for p in payload.devices}
        return [d for d in devices if inventory_manager.device_pair(d) in pairs]
    if payload.ips is not None:
        return [d for d in devices if d['IP'] in set(payload.ips)]
    return devices


def _ping_device(d: dict) -> Optional[bool]:
    """Ping of an inventory device. None = answered, but not known to be this
    device: with an IP that other tenants use too, only the SSH key can tell."""
    from collectors.network_scanner import _ping as icmp_ping
    alive = icmp_ping(d['IP'])
    if alive and net_ssh.other_tenants(d['IP'], d.get('Group')):
        try:
            kind, port = core_engine.get_cli_transport(d)
            if kind != 'ssh':
                return None
            net_ssh.host_key_scope(d['IP'], port, d.get('Group'))
        except Exception as e:
            logging.info("Ping di %s (%s) non attribuibile: %s", d['IP'], d.get('Group'), e)
            return None
    return alive


# --- ROTTE ---

def run_triage_background(devices, on_complete=None):
    global triage_job
    with triage_lock:
        triage_job["status"] = "running"
        triage_job["total"] = len(devices)
        triage_job["progress"] = 0
        triage_job["results"] = []
        triage_job["current_device"] = "Inizializzazione..."
    
    active_ips = set()
    
    def triage_worker(d):
        ip = d['IP']
        with triage_lock:
            active_ips.add(ip)
            triage_job["current_device"] = ", ".join(sorted(active_ips))
            
        try:
            res = core_engine.run_backup_and_triage(d)
        except Exception as e:
            res = {"status": "error", "message": str(e)}
            
        with triage_lock:
            if ip in active_ips:
                active_ips.remove(ip)
            triage_job["current_device"] = ", ".join(sorted(active_ips))
            triage_job["results"].append({"ip": ip, "tenant": d.get("Group"), "result": res})
            triage_job["progress"] += 1

    # Up to 10 workers queue here, but only core_engine.TRIAGE_MAX_CONCURRENT
    # log in at once: the others wait for a free slot instead of failing.
    max_workers = min(10, len(devices)) if devices else 1
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        list(executor.map(triage_worker, devices))

    # An auth failure in a burst is often the AAA throttle, not the credential:
    # retry each one once, alone, after the batch. A real wrong password fails again.
    by_pair = {inventory_manager.device_pair(d): d for d in devices}
    with triage_lock:
        retry = [r for r in triage_job["results"]
                 if (r["result"] or {}).get("inventory_status") == "auth_failed"]
    for entry in retry:
        with triage_lock:
            triage_job["current_device"] = entry["ip"]
        time.sleep(5)
        try:
            res = core_engine.run_backup_and_triage(by_pair[(entry["tenant"], entry["ip"])])
        except Exception as e:
            res = {"status": "error", "message": str(e)}
        with triage_lock:
            entry["result"] = res


    with triage_lock:
        triage_job["status"] = "complete"
        triage_job["current_device"] = ""

    core_engine.maybe_mirror_offsite()

    if callable(on_complete):
        try:
            with triage_lock:
                snapshot = {
                    "status": triage_job["status"],
                    "total": triage_job["total"],
                    "progress": triage_job["progress"],
                    "results": list(triage_job["results"]),
                }
            on_complete(snapshot)
        except Exception as e:
            logging.warning("triage on_complete callback failed: %s", e)

@router.post("/api/run-triage", dependencies=[Depends(require_tab("tab-devices", "tab-home"))])
def run_triage(payload: TriageRunRequest = TriageRunRequest(),
               current_user = Depends(require_operator)):
    global triage_job

    # Determina le sedi da sottoporre a triage, rispettando lo scope dell'utente.
    scope = user_group_scope(current_user)
    if payload.group and payload.group != "all":
        assert_group_allowed(current_user, payload.group)
        target_groups = {payload.group}
    else:
        target_groups = scope  # None = tutte le sedi

    with triage_lock:
        if triage_job["status"] == "running":
            return {"status": "running", "message": "Scansione già in corso", "queued": 0}

        triage_job["status"] = "running"
        triage_job["progress"] = 0
        triage_job["total"] = 0
        triage_job["current_device"] = "Inizializzazione..."

    # Lista costruita UNA VOLTA sola e poi partizionata: le due vie (job
    # accodato per l'agente / triage diretto qui sotto) devono essere
    # complementari per costruzione, non per due filtri scritti a mano che
    # per ora coincidono e domani no.
    devices = inventory_manager.get_all_devices()
    if target_groups is not None:
        devices = [d for d in devices if d.get('Group') in target_groups]
    devices = _selected(devices, payload)
    direct_devices = []
    queued = 0
    for d in devices:
        if inventory_manager.is_manual(d):
            continue  # its config is uploaded by hand; _manual_refusal backs this up
        if probe_manager.is_agent_probe(d.get('Probe')):
            # Il centrale non apre SSH verso una sede con agente: la
            # richiesta diventa un job che l'agente ritira al prossimo
            # polling. Con l'agente offline la coda crescerebbe senza
            # limite a ogni richiesta: se un job di triage per questo
            # apparato e' gia' pendente, non se ne accoda un altro.
            if not probe_manager.has_pending_triage_job(d['Probe'], d['IP']):
                probe_manager.enqueue_job(d['Probe'], d['IP'], "",
                                         requested_by=current_user.get('sub', ''),
                                         kind="triage")
            queued += 1
        else:
            direct_devices.append(d)

    log_audit(
        f"Triage avviato dall'utente '{current_user.get('sub')}' "
        f"(sede: {payload.group})."
    )
    thread = threading.Thread(target=run_triage_background,
                              args=(direct_devices,), daemon=True)
    thread.start()
    return {"status": "running", "message": "Scansione avviata in background",
            "queued": queued}


# --- PIANIFICAZIONI TRIAGE (v13) ---

@router.get("/api/triage/schedules", dependencies=[Depends(require_tab("tab-devices"))])
def get_triage_schedules(current_user = Depends(require_operator)):
    return triage_scheduler.get_schedules(current_user)


@router.post("/api/triage/schedules", dependencies=[Depends(require_tab("tab-devices"))])
def create_triage_schedule(payload: ScheduledTriageRequest, current_user = Depends(require_operator)):
    try:
        return triage_scheduler.create_schedule(payload.model_dump(), current_user)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.put("/api/triage/schedules/{schedule_id}", dependencies=[Depends(require_tab("tab-devices"))])
def update_triage_schedule(schedule_id: int, payload: ScheduledTriageRequest, current_user = Depends(require_operator)):
    try:
        updated = triage_scheduler.update_schedule(schedule_id, payload.model_dump(), current_user)
        if not updated:
            raise HTTPException(status_code=404, detail="Pianificazione non trovata.")
        return updated
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.delete("/api/triage/schedules/{schedule_id}", dependencies=[Depends(require_tab("tab-devices"))])
def delete_triage_schedule(schedule_id: int, current_user = Depends(require_operator)):
    try:
        ok = triage_scheduler.delete_schedule(schedule_id, current_user)
        if not ok:
            raise HTTPException(status_code=404, detail="Pianificazione non trovata.")
        return {"status": "success", "message": "Pianificazione eliminata."}
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))


@router.post("/api/triage/schedules/{schedule_id}/run", dependencies=[Depends(require_tab("tab-devices"))])
def run_triage_schedule_now(schedule_id: int, current_user = Depends(require_operator)):
    sched = triage_scheduler.get_schedule(schedule_id)
    if not sched:
        raise HTTPException(status_code=404, detail="Pianificazione non trovata.")
    if sched["tenant"] != "all":
        assert_group_allowed(current_user, sched["tenant"])
    elif not is_admin(current_user.get("role")):
        scope = user_group_scope(current_user)
        if scope is not None:
            raise HTTPException(status_code=403, detail="Non hai i permessi per eseguire triage su tutti i tenant.")
    result = triage_scheduler.execute_schedule_job(schedule_id, requested_by=current_user.get("sub"))
    return result


@router.get("/api/triage/schedules/{schedule_id}/history", dependencies=[Depends(require_tab("tab-devices"))])
def get_triage_schedule_history(schedule_id: int, current_user = Depends(require_operator)):
    sched = triage_scheduler.get_schedule(schedule_id)
    if not sched:
        raise HTTPException(status_code=404, detail="Pianificazione non trovata.")
    is_adm = is_admin(current_user.get("role"))
    scope = user_group_scope(current_user)
    username = current_user.get("username") or current_user.get("sub", "")
    if not is_adm and sched["created_by"] != username:
        if scope is not None and sched["tenant"] not in scope:
            raise HTTPException(status_code=403, detail="Non hai i permessi per visualizzare lo storico di questa pianificazione.")
    return triage_scheduler.get_schedule_history(schedule_id)


@router.get("/api/active-network", dependencies=[Depends(require_tab("tab-devices"))])
def active_network(current_user = Depends(require_operator)):
    """Which organization's network this server reaches now, by SSH host key."""
    targets = []
    for d in inventory_manager.get_all_devices():
        if inventory_manager.is_manual(d) or not d.get('Group') \
                or not probe_manager.has_direct_path(d.get('Probe')):
            continue
        kind, port = core_engine.get_cli_transport(d)
        if kind == 'ssh':
            targets.append((d['Group'], d['IP'], port))
    return net_ssh.answering_tenants(targets, user_group_scope(current_user))


@router.post("/api/triage/{ip}", dependencies=[Depends(require_tab("tab-devices", "tab-config"))])
async def triage_single_device(ip: str, tenant: str = "", accept_serial: str = "", current_user = Depends(require_operator)):
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        raise HTTPException(status_code=400, detail="IP non valido.")
    device = assert_device_allowed(current_user, ip, tenant or None)
    if not device:
        raise HTTPException(status_code=404, detail=f"Dispositivo {ip} non trovato in inventario.")
    # WP11: la sessione SSH (15-90s) gira sul pool dedicato, non sul threadpool
    # condiviso delle rotte sync.
    if accept_serial:
        log_audit(f"Nuovo seriale '{accept_serial}' confermato per '{ip}' ({device.get('Group')}) "
                  f"dall'utente '{current_user.get('sub')}'.")
        result = await run_ssh(core_engine.run_backup_and_triage, device, accept_serial)
    else:
        result = await run_ssh(core_engine.run_backup_and_triage, device)
    log_audit(f"Triage singolo eseguito su '{ip}' dall'utente '{current_user.get('sub')}': {result.get('status')}.")
    return result

@router.post("/api/triage/{ip}/confirm-host-key", dependencies=[Depends(require_tab("tab-devices", "tab-config"))])
def confirm_host_key(ip: str, payload: HostKeyConfirmRequest, current_user = Depends(require_operator)):
    """The operator says the SSH key just refused is this tenant's device."""
    device = assert_device_allowed(current_user, ip, payload.tenant)
    if not device:
        raise HTTPException(status_code=404, detail=f"Dispositivo {ip} non trovato in inventario.")
    if not net_ssh.confirm_device_key(ip, payload.tenant, payload.fingerprint):
        raise HTTPException(status_code=409, detail="Conferma scaduta: riavvia il triage.")
    log_audit(f"Chiave SSH {payload.fingerprint} confermata per '{ip}' ({payload.tenant}) "
              f"dall'utente '{current_user.get('sub')}'.")
    return {"status": "success"}

@router.get("/api/triage-status")
def get_triage_status(current_user = Depends(get_current_user)):
    with triage_lock:
        return dict(triage_job)

@router.post("/api/ping-check", dependencies=[Depends(require_tab("tab-devices"))])
def ping_check(payload: PingCheckRequest, current_user = Depends(require_operator)):
    """
    Verifica la raggiungibilità SSH (porta 22) di tutti i dispositivi
    nel gruppo selezionato, in parallelo con ThreadPoolExecutor.
    """
    from core.core_engine import is_reachable

    scope = user_group_scope(current_user)
    if payload.group != "all":
        assert_group_allowed(current_user, payload.group)

    devices = inventory_manager.get_all_devices()
    keys = inventory_manager.scan_keys(
        [d for d in devices if scope is None or d.get('Group') in scope])
    if payload.group != "all":
        devices = [d for d in devices if d.get('Group') == payload.group]
    elif scope is not None:
        devices = [d for d in devices if d.get('Group') in scope]
    devices = _selected(devices, payload)
    # A manual device has nothing to ping and its status is "manual", never offline.
    devices = [d for d in devices if not inventory_manager.is_manual(d)]

    # None = not measurable (jump site: ICMP cannot cross the bastion tunnel),
    # same tri-state vocabulary as services.ping_monitor / has_direct_path.
    results: Dict[str, Optional[bool]] = {}

    def _ping(d):
        key = keys[inventory_manager.device_pair(d)]
        if not probe_manager.has_direct_path(d.get('Probe')):
            results[key] = None
            return
        results[key] = _ping_device(d)

    max_workers = min(20, len(devices)) if devices else 1
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        list(executor.map(_ping, devices))

    # Aggiorna lo stato nel file detected_versions.json
    try:
        data = inventory_manager.get_detected_versions()
        for d in devices:
            ip = d['IP']
            alive = results.get(keys[inventory_manager.device_pair(d)], False)
            # None = non misurabile da qui (sede agent/jump): un apparato con
            # agent ha gia' spinto il proprio stato reale via /api/agent/status
            # pochi istanti prima, scriverci sopra "unknown" lo cancellerebbe
            # fino al prossimo ciclo dell'agente.
            if alive is None and not probe_manager.has_direct_path(d.get('Probe')):
                continue
            prev = inventory_manager.detected_for(data, ip, d.get('Group'))
            inventory_manager.update_version_inventory(
                ip, prev.get('vendor', d.get('Vendor', 'cisco')), prev.get('version', 'Non Rilevata'),
                "unknown" if alive is None else "online" if alive else "offline",
                tenant=d.get('Group'))
    except Exception as e:
        logging.warning(f"Stato ping non persistito in detected_versions.json: {e}")

    log_audit(
        f"Ping check completato su {len(devices)} dispositivi "
        f"(gruppo: '{payload.group}') dall'utente '{current_user.get('sub')}')."
    )
    return {"results": results, "group": payload.group, "total": len(devices)}

@router.get("/api/ping/{ip}", dependencies=[Depends(require_tab("tab-devices"))])
def ping_single(ip: str, tenant: str = "", current_user = Depends(require_operator)):
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        raise HTTPException(status_code=400, detail="IP non valido.")
    # Scoping: se il dispositivo è in inventario, deve essere in una sede consentita
    _dev = assert_device_allowed(current_user, ip, tenant or None)
    if _dev is None and tenant:
        raise HTTPException(status_code=404, detail=f"Dispositivo {ip} non trovato in inventario.")
    # None = not measurable (jump site: ICMP cannot cross the bastion tunnel),
    # same tri-state as ping_check above / services.ping_monitor.
    alive: Optional[bool]
    measurable = True
    # A manual device is never probed either: its status stays "manual".
    if _dev is not None and (inventory_manager.is_manual(_dev)
                             or not probe_manager.has_direct_path(_dev.get('Probe'))):
        alive = None
        measurable = False
    elif _dev is not None:
        alive = _ping_device(_dev)
    else:
        from collectors.network_scanner import _ping as icmp_ping
        alive = icmp_ping(ip)

    # Aggiorna lo stato nel file detected_versions.json. None = non misurabile
    # (sede agent/jump): scrivere "unknown" cancellerebbe lo stato reale che
    # una sede agent ha appena spinto via /api/agent/status.
    if measurable:
        try:
            group = (_dev or {}).get("Group")
            prev = inventory_manager.detected_for(inventory_manager.get_detected_versions(), ip, group)
            vendor = prev.get("vendor") or (_dev or {}).get("Vendor", "cisco")
            inventory_manager.update_version_inventory(
                ip, vendor, prev.get("version", "Non Rilevata"),
                "unknown" if alive is None else "online" if alive else "offline", tenant=group)
        except Exception as e:
            logging.warning(f"Stato ping non persistito per '{ip}': {e}")

    alive_txt = "non misurabile (sito jump, manuale o IP condiviso)" if alive is None else ("raggiungibile" if alive else "non raggiungibile")
    log_audit(f"Ping singolo verso '{ip}' eseguito dall'utente '{current_user.get('sub')}': {alive_txt}.")
    return {"ip": ip, "reachable": alive}


