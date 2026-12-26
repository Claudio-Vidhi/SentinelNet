# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router Agent. Estratto da app_server.py (fase 6.6)."""

import re
import time
import logging
from typing import Optional, List, Dict, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from services import probe_manager
from services import inventory_manager
from collectors import mac_history
from security.security_manager import log_audit
from core import backup_store
from core import device_credentials

router = APIRouter(tags=["Agent"])

class AgentDeviceSchema(BaseModel):
    ip: str
    vendor: str = "cisco"
    hostname: str = ""
    group: Optional[str] = None

class AgentInventorySchema(BaseModel):
    devices: List[AgentDeviceSchema] = []

class AgentMacCollection(BaseModel):
    switch_ip: str
    switch_name: str = ""
    rows: List[dict] = []

class AgentMacSchema(BaseModel):
    collections: List[AgentMacCollection] = []

class AgentArpCollection(BaseModel):
    source_ip: str                 # gateway L3 che ha risposto l'ARP
    source_name: str = ""
    source_type: str = ""          # firewall | switch
    entries: List[dict] = []

class AgentArpSchema(BaseModel):
    collections: List[AgentArpCollection] = []

class AgentJobResultSchema(BaseModel):
    status: str = "done"           # "done" | "error"
    result: str = ""

class AgentSyslogItemSchema(BaseModel):
    ts: int = 0
    src_ip: str
    raw: str

class AgentSyslogBatchSchema(BaseModel):
    events: List[AgentSyslogItemSchema] = []

class AgentStatusItemSchema(BaseModel):
    ip: str
    up: bool

class AgentStatusSchema(BaseModel):
    devices: List[AgentStatusItemSchema] = []

MAX_CONFIG_BYTES = 5 * 1024 * 1024

class AgentBackupSchema(BaseModel):
    ip: str
    hostname: str = ""
    vendor: str = "cisco"
    version: str = "Non Rilevata"
    model: str = ""
    serial: str = ""
    config: str

def get_agent_probe(request: Request):
    """Authenticate a probe agent by X-Probe-Token (+ optional X-Probe-Id).
    Header lookup is case-insensitive in Starlette."""
    token = request.headers.get("X-Probe-Token")
    claimed_id = request.headers.get("X-Probe-Id")
    probe_id = probe_manager.authenticate(token)
    if not probe_id or (claimed_id and claimed_id != probe_id):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Token di sonda non valido. Un agente installato prima "
                                   "della 0.52 va reinstallato (reinstall the probe agent).")
    probe_manager.touch_last_seen(probe_id)
    return probe_manager.get_probe(probe_id)

def _devices_for_probe(probe_id: str, with_credentials: bool) -> List[dict]:
    """I dispositivi che il centrale gestisce per questa sede.

    Solo identita' se ``with_credentials`` e' falso. Le credenziali vengono
    risolte in chiaro (get_device_credentials scioglie sia la cifratura della
    chiave del centrale sia le identita' di tenant) perche' l'agente ha una
    chiave Fernet DIVERSA: non potrebbe decifrare il testo cifrato del
    centrale. Le ricifra con la propria appena arrivate.
    """
    out = []
    for d in inventory_manager.get_all_devices():
        if d.get("Probe") != probe_id:
            continue
        if inventory_manager.is_manual(d):
            continue  # an agent must never be handed a device it cannot dial
        item = {
            "ip": d.get("IP"),
            "vendor": d.get("Vendor", "cisco"),
            "group": d.get("Group") or "",
            "hostname": d.get("Hostname", "") or "",
            "ssh_port": d.get("SSH Port") or 22,
        }
        if with_credentials:
            username, password, secret = device_credentials.get_device_credentials(d)
            item["username"] = username or ""
            item["password"] = password or ""
            item["enable_secret"] = secret or ""
        out.append(item)
    return out


@router.post("/api/agent/heartbeat")
def agent_heartbeat(request: Request, payload: Optional[dict] = None,
                    probe = Depends(get_agent_probe)):
    if payload and isinstance(payload, dict):
        probe_id = probe["id"]
        updates = {}
        if "syslog_port" in payload:
            updates["syslog_port"] = payload["syslog_port"]
        if "interval" in payload:
            updates["interval"] = payload["interval"]
        if "backup_interval" in payload:
            updates["backup_interval"] = payload["backup_interval"]
        if "l2_interval" in payload:
            updates["l2_interval"] = payload["l2_interval"]
        # Lo stato REALE del listener, non quello richiesto: l'agente lo
        # riporta guardando il proprio collector, quindi una porta occupata si
        # vede come listener spento invece di restare una bugia nel pannello.
        if "syslog_enabled" in payload:
            updates["syslog_enabled"] = bool(payload["syslog_enabled"])
        if "data_dir" in payload:
            updates["agent_data_dir"] = payload["data_dir"]
        # Identita' del codice che gira nella sede: senza questa, "l'update
        # e' passato?" restava una domanda a cui si rispondeva solo via SSH.
        for key in ("version", "commit", "branch", "dirty"):
            if key in payload:
                updates[f"agent_{key}"] = payload[key]
        # ADR-0009 §6: what the site's local policy allows, as the agent says.
        # Shown to explain refusals; the agent's own check is the boundary.
        pol = payload.get("policy")
        if isinstance(pol, dict):
            try:
                updates["agent_policy"] = {
                    "state": str(pol.get("state", ""))[:16],
                    "allowed_subnets": int(pol.get("allowed_subnets") or 0),
                    "change": int(pol.get("change") or 0)}
            except (TypeError, ValueError):
                pass  # a malformed report is not worth failing the heartbeat

        if updates:
            probe_manager.update_probe(probe_id, **updates)
    resp = {"ok": True, "probe_id": probe["id"], "name": probe["name"],
            "subnets": probe.get("subnets", [])}
    # Push discendente dell'inventario: opzionale per sede, spento di default,
    # cosi' una installazione esistente non cambia comportamento aggiornando.
    if probe.get("central_manages_devices"):
        # Le credenziali viaggiano in chiaro dentro il corpo della risposta:
        # su HTTP sarebbero password in chiaro sulla rete del cliente, cioe'
        # peggio di non avere affatto la funzione. L'identita' dei dispositivi
        # passa comunque, sono solo i segreti a fermarsi.
        secure = request.url.scheme == "https" or             request.headers.get("x-forwarded-proto", "").lower() == "https"
        resp["devices"] = _devices_for_probe(probe["id"], with_credentials=secure)
        resp["credentials_included"] = secure
    return resp

@router.post("/api/agent/inventory")
def agent_push_inventory(payload: AgentInventorySchema, probe = Depends(get_agent_probe)):
    """L'agente spinge il proprio inventario locale: viene rispecchiato sul
    centrale, taggato con la sede. Le credenziali NON sono replicate (i comandi
    passano dal relay, eseguiti in locale dall'agente)."""
    from services import location_manager
    probe_id = probe["id"]
    n = 0
    all_devices = inventory_manager.get_all_devices()
    known = {inventory_manager.device_pair(d) for d in all_devices}
    # The heartbeat hands this agent the credentials of its probe's devices: it
    # may update those and the ones in a location assigned to it, never claim
    # another. Its own row comes last, so it wins when an IP has several.
    probe_locations = {l["id"] for l in location_manager.list_locations() if l.get("probe") == probe_id}
    mine = sorted((d for d in all_devices
                   if d.get("Probe") == probe_id or d.get("Location") in probe_locations),
                  key=lambda d: d.get("Probe") == probe_id)
    mine_by_pair = {inventory_manager.device_pair(d): d for d in mine}
    mine_by_ip = {d.get("IP"): d for d in mine}
    # The agent never deletes its local rows, so it keeps pushing devices the
    # operator decommissioned: skip them, without failing the rest of the push.
    decommissioned_ips = {d.get("IP") for d in inventory_manager.get_decommissioned_devices()}
    for d in payload.devices:
        if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", d.ip):
            continue
        req_group = (d.group or "").strip()
        existing = mine_by_pair.get((req_group, d.ip)) if req_group else mine_by_ip.get(d.ip)
        if not req_group and existing is None and d.ip in decommissioned_ips:
            continue
        group = req_group or (existing or {}).get("Group") or ""
        vendor = inventory_manager.normalize_vendor(d.vendor)
        if group:
            if existing is not None:
                loc = existing.get("Location")
            else:
                candidates = [l for l in location_manager.list_locations(group) if l.get("probe") == probe_id]
                if len(candidates) != 1:
                    log_audit(f"Agente sonda '{probe_id}': dispositivo '{d.ip}' scartato ({len(candidates)} sedi candidate nel gruppo '{group}').")
                    probe_manager.record_unlocated_device(probe_id)
                    continue
                loc = candidates[0]["id"]
        else:
            candidates = [l for l in location_manager.list_locations() if l.get("probe") == probe_id]
            if len(candidates) != 1:
                log_audit(f"Agente sonda '{probe_id}': dispositivo '{d.ip}' scartato ({len(candidates)} sedi candidate).")
                probe_manager.record_unlocated_device(probe_id)
                continue
            loc = candidates[0]["id"]
            group = candidates[0]["org"]
        if existing is None and (group, d.ip) in known:
            log_audit(f"Agente sonda '{probe_id}': dispositivo '{d.ip}' ignorato, appartiene a un'altra sonda.")
            continue
        try:
            # The profile may name an assigned identity: only a new device gets the default.
            inventory_manager.add_or_update_device(
                d.ip, vendor, (existing or {}).get("Profile") or "custom", "", "", "", group,
                probe=probe_id, location=loc)
        except ValueError:
            continue  # decommissioned in this tenant (or invalid): not ours to revive
        if d.hostname:
            inventory_manager.update_device_hostname(d.ip, d.hostname, group)
        n += 1
    log_audit(f"Agente sonda '{probe_id}': inventario aggiornato ({n} dispositivi).")
    return {"status": "success", "updated": n}

def _groups_by_ip(probe_id: str) -> Dict[str, str]:
    """Tenant of each IP as this probe's agent means it: its own device wins,
    since another tenant can use the same IP."""
    devices = sorted(inventory_manager.get_all_devices(), key=lambda d: d.get("Probe") == probe_id)
    return {d["IP"]: d.get("Group") or "" for d in devices}


@router.post("/api/agent/mac")
def agent_push_mac(payload: AgentMacSchema, probe = Depends(get_agent_probe)):
    """L'agente spinge le MAC-table raccolte localmente. Vengono storicizzate con
    attribuzione alla sonda (probe) per il MAC tracker centrale."""
    probe_id = probe["id"]
    total = 0
    groups_by_ip = _groups_by_ip(probe_id)
    for col in payload.collections:
        summ = mac_history.record_sightings(
            col.rows, switch_ip=col.switch_ip, switch_name=col.switch_name,
            tenant=groups_by_ip.get(col.switch_ip) or "", probe=probe_id)
        total += summ.get("new", 0) + summ.get("updated", 0)
    pruned = mac_history.prune()
    log_audit(f"Agente sonda '{probe_id}': {len(payload.collections)} MAC-table ricevute "
              f"({total} avvistamenti, pruned {pruned}).")
    return {"status": "success", "recorded": total, "pruned": pruned}

@router.post("/api/agent/arp")
def agent_push_arp(payload: AgentArpSchema, probe = Depends(get_agent_probe)):
    """L'agente spinge le tabelle ARP raccolte localmente: e' cio' che da' un
    IP ai client della sede remota. Senza, la MAC table dice a quale porta
    stanno ma non chi sono, e ogni vista a valle parte dall'IP."""
    probe_id = probe["id"]
    groups_by_ip = _groups_by_ip(probe_id)
    total = 0
    for col in payload.collections:
        summ = mac_history.record_arp_entries(
            col.entries, source_ip=col.source_ip,
            source_name=col.source_name, source_type=col.source_type,
            # Stessa attribuzione della MAC table: il tenant e' quello
            # dell'apparato che ha raccolto, la sede e' quella dell'agente
            # autenticato — mai un valore scelto dall'agente stesso.
            tenant=groups_by_ip.get(col.source_ip) or "", probe=probe_id)
        total += summ.get("new", 0) + summ.get("updated", 0)
    log_audit(f"Agente sonda '{probe_id}': {len(payload.collections)} tabelle ARP "
              f"ricevute ({total} binding).")
    return {"status": "success", "recorded": total}

@router.post("/api/agent/status")
def agent_push_status(payload: AgentStatusSchema, probe = Depends(get_agent_probe)):
    """Esiti del ping che l'agente esegue sui PROPRI dispositivi.

    Il centrale non raggiunge i dispositivi di una sede con agente (vedi
    probe_manager.has_direct_path): questo push e' l'unica fonte di stato
    up/down per quella sede."""
    probe_id = probe["id"]
    own = {d.get("IP"): d for d in inventory_manager.get_all_devices()
           if d.get("Probe") == probe_id}
    known = inventory_manager.get_detected_versions()
    n = 0
    for d in payload.devices:
        # Il token di una sede non deve poter alterare lo stato di un'altra.
        if d.ip not in own:
            continue
        tenant = own[d.ip].get("Group")
        prev = inventory_manager.detected_for(known, d.ip, tenant)
        # Il vendor reale e' gia' noto dallo scan d'inventario appena sopra:
        # "cisco" resta solo l'ultima spiaggia, non il default di partenza
        # per un apparato senza voce pregressa in detected_versions.
        vendor = own[d.ip].get("Vendor") or "cisco"
        inventory_manager.update_version_inventory(
            d.ip, vendor,
            prev.get("version", "Non Rilevata"),
            "online" if d.up else "offline", tenant=tenant)
        n += 1
    return {"status": "success", "updated": n}

@router.post("/api/agent/backup")
def agent_push_backup(payload: AgentBackupSchema, probe = Depends(get_agent_probe)):
    """Config e versione raccolte dall'agente sui propri dispositivi.

    Passa dalle STESSE funzioni del triage centrale (backup_store.save_backup e
    update_version_inventory), cosi' mappa, config drift e classificazione per
    modello si popolano senza nuovi lettori."""
    probe_id = probe["id"]
    device = next((d for d in inventory_manager.get_all_devices()
                   if d.get("IP") == payload.ip and d.get("Probe") == probe_id), None)
    if device is None:
        raise HTTPException(
            status_code=404,
            detail=f"Dispositivo {payload.ip} non appartiene alla sonda '{probe_id}'.")
    if len(payload.config.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Config oltre il limite di 5 MB: rifiutata, non troncata.")
    if not payload.config.strip():
        # Un push parziale o vuoto non deve MAI sovrascrivere un backup buono
        # gia' salvato: meglio rifiutare qui che scriverlo e perdere lo storico.
        raise HTTPException(
            status_code=400,
            detail="Config vuota: rifiutata, non sovrascrive il backup esistente.")
    sys_name = payload.hostname or payload.ip
    file_path = backup_store.save_backup(device, sys_name, payload.config)
    # Stesso punto unico di storicizzazione di core_engine: senza, la
    # scheda Config Drift resta vuota per ogni sede con agente.
    try:
        from services.config_drift import history
        history.record_version(device, payload.config)
    except Exception as e:
        logging.warning(f"Storico config non aggiornato per {payload.ip}: {e}")
    inventory_manager.update_version_inventory(
        payload.ip, payload.vendor, payload.version, "online",
        model=payload.model or None, serial=payload.serial or None,
        tenant=device.get("Group"))
    if payload.hostname:
        inventory_manager.update_device_hostname(payload.ip, payload.hostname, device.get("Group") or "")
    log_audit(f"Agente sonda '{probe_id}': backup ricevuto per {payload.ip} "
              f"({len(payload.config)} caratteri).")
    return {"status": "success", "file": file_path}

@router.get("/api/agent/jobs")
def agent_poll_jobs(probe = Depends(get_agent_probe)):
    """L'agente preleva i job di comando pendenti (marcati 'running')."""
    return {"jobs": probe_manager.claim_pending_jobs(probe["id"])}

@router.post("/api/agent/jobs/{job_id}/result")
def agent_post_job_result(job_id: str, payload: AgentJobResultSchema,
                          probe = Depends(get_agent_probe)):
    if not probe_manager.complete_job(job_id, probe["id"], payload.status, payload.result):
        raise HTTPException(status_code=404, detail="Job non trovato per questa sonda.")
    return {"status": "success"}

@router.post("/api/agent/syslog")
def agent_push_syslog(payload: AgentSyslogBatchSchema, probe = Depends(get_agent_probe)):
    """L'agente spinge un batch di eventi syslog raccolti localmente nella sede remota."""
    probe_id = probe["id"]
    groups_by_ip = _groups_by_ip(probe_id)
    count = 0
    from observability.ingesters import syslog as syslog_parser
    from core import db
    for item in payload.events:
        raw_bytes = item.raw.encode("utf-8", errors="replace")
        parsed_list = syslog_parser.parse(raw_bytes, item.src_ip)
        for ev in parsed_list:
            tenant = groups_by_ip.get(item.src_ip) or ""
            ts_val = item.ts if item.ts > 0 else int(time.time())
            db.enqueue_write(
                "INSERT INTO syslog_events (ts, tenant, device_ip, severity, action, message, exporter_ip) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (ts_val, tenant, ev.get("device_ip", item.src_ip), ev.get("severity"), ev.get("action"), ev.get("message"), item.src_ip)
            )
            count += 1
    return {"status": "success", "ingested": count}
