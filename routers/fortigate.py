# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router FortiGate LIVE: osservabilità in tempo reale (REST API + fallback
SSH). Estratto da app_server.py (fase 2.2): percorsi, metodi, parametri e
risposte identici al monolite. La logica di business resta in
fortigate_service.py; qui solo routing, auth e scoping per sede."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from routers.deps import require_tab
from pydantic import BaseModel

from services import fortigate_service, inventory_manager
from security.security_manager import log_audit
from routers.deps import (
    get_current_user, require_admin, require_unscoped_admin, require_operator, assert_device_allowed,
    devices_in_scope, user_group_scope,
)

router = APIRouter(tags=["FortiGate"])


# --- Schemi (usati solo da questi endpoint) ---

class FgtTokenSchema(BaseModel):
    ip: str
    token: str = ""                # vuoto = rimuove il token
    port: int = 443
    # Verifica TLS del certificato del FortiGate: default False, perché i
    # FortiGate usano quasi sempre un certificato self-signed appena messi in
    # produzione (con default True la connessione di test fallirebbe sempre
    # con SSLCertVerificationError). Abilitare esplicitamente solo se sul
    # FortiGate è installato un certificato attendibile.
    verify_tls: bool = False
    name: str = ""                  # nome descrittivo (multi-target manager)
    keepalive: bool = False         # sessione HTTPS persistente (riuso connessione)

class FgtActiveTargetSchema(BaseModel):
    ip: str

class FgtTargetUpdateSchema(BaseModel):
    # Aggiornamento parziale: solo i campi forniti vengono modificati.
    # token omesso/vuoto = il token cifrato esistente resta invariato
    # ("•••• invariato" lato UI, ora veritiero).
    name: Optional[str] = None
    port: Optional[int] = None
    verify_tls: Optional[bool] = None
    token: Optional[str] = None
    keepalive: Optional[bool] = None

class FgtPolicyLookupSchema(BaseModel):
    src_ip: str
    dest: str                      # IP o FQDN di destinazione
    protocol: str = "TCP"
    dest_port: int = 443
    srcintf: Optional[str] = None

class FgtSessionQuerySchema(BaseModel):
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    count: int = 100

class FgtLogQuerySchema(BaseModel):
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    action: Optional[str] = None   # accept | deny | ...
    count: int = 100
    log_device: str = "disk"       # disk | memory
    # Categoria del log. Il service costruisce log/{device}/{type}/{subtype}
    # e usa cli_category per il fallback CLI; i default riproducono il
    # traffico forward, cioè il comportamento storico di questo endpoint.
    log_type: str = "traffic"      # traffic | event | utm
    log_subtype: str = "forward"   # forward | local | virus | webfilter | ips | ...
    cli_category: str = "traffic"
    # Intervallo di date YYYY-MM-DD, entrambi opzionali. Omessi = ultime
    # `count` righe, cioè il comportamento storico.
    since: Optional[str] = None
    until: Optional[str] = None

class FgtDiagnoseClientSchema(BaseModel):
    client: str                    # IP o MAC del client da diagnosticare
    dest: Optional[str] = None     # destinazione (IP/FQDN) per il policy lookup
    dest_port: int = 443
    protocol: str = "TCP"


def _fgt_device(ip: str, current_user) -> dict:
    """Risolve un IP in un dispositivo FortiGate dell'inventario, con verifica
    di scoping per sede. 404 se assente, 400 se il vendor non è fortinet."""
    device = assert_device_allowed(current_user, ip)
    if device is None:
        raise HTTPException(status_code=404, detail=f"Device {ip} not found in inventory.")
    if (device.get('Vendor') or '').lower() != 'fortinet':
        raise HTTPException(status_code=400,
                            detail=f"Device {ip} is not a FortiGate (vendor='{device.get('Vendor')}').")
    return device


def _shared_with_other_tenant(ip: str, current_user) -> bool:
    """Tokens are keyed by IP alone: for a scoped caller, an IP that also
    belongs to a device outside its scope is another tenant's token too."""
    scope = user_group_scope(current_user)
    return scope is not None and any(
        d.get("IP") == ip and (d.get("Group") or "") not in scope
        for d in inventory_manager.get_all_devices())


def _assert_not_shared(ip: str, current_user) -> None:
    if _shared_with_other_tenant(ip, current_user):
        raise HTTPException(status_code=403,
                            detail="Indirizzo condiviso con un altro tenant: operazione "
                                   "riservata ad amministratori senza limiti di tenant.")


def _fgt_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except fortigate_service.FortiGateError as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.get("/api/fortigate/tokens", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_token_status(current_user = Depends(require_admin)):
    """IP con token API configurato (i token non vengono mai restituiti)."""
    tokens = fortigate_service.token_status()
    if user_group_scope(current_user) is None:
        return tokens
    ips = {d.get("IP") for d in devices_in_scope(current_user)}
    return {ip: v for ip, v in tokens.items()
            if ip in ips and not _shared_with_other_tenant(ip, current_user)}

@router.post("/api/fortigate/token", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_set_token(payload: FgtTokenSchema, current_user = Depends(require_admin)):
    """Salva (cifrato) il token REST API di un FortiGate; token vuoto lo rimuove."""
    _fgt_device(payload.ip, current_user)
    _assert_not_shared(payload.ip, current_user)
    fortigate_service.set_api_token(payload.ip, payload.token,
                                    port=payload.port, verify_tls=payload.verify_tls,
                                    name=payload.name, keepalive=payload.keepalive)
    action = "configurato" if payload.token else "rimosso"
    log_audit(f"Token API FortiGate {action} per '{payload.ip}' da '{current_user.get('sub')}'.")
    return {"status": "success"}

# Il `group` di ogni target arriva dall'inventario, non dallo store dei token:
# quello e' indicizzato per IP e non ha mai saputo di che sede fosse un
# apparato. Senza il campo la tendina in alto elencava i FortiGate di tutti i
# clienti anche con un tenant scelto, perche' non aveva niente su cui filtrare.
#
# La spiegazione sta qui e non nella docstring perche' quella diventa la
# `description` OpenAPI, che tests/test_router_parity.py confronta con lo
# snapshot golden. Il contratto non cambia — la risposta non ha response_model,
# e un campo in piu' su una lista non tipizzata e' additivo — ma il testo si'.
@router.get("/api/fortigate/targets", dependencies=[Depends(require_tab("tab-fortigate", "tab-policy-test", "tab-ip-investigation", "tab-fw-live"))])
def fgt_list_targets(current_user = Depends(get_current_user)):
    """Elenco dei target FortiGate configurati (nome, porta, TLS, attivo);
    i token non vengono mai restituiti."""
    by_ip = {d.get("IP"): d for d in devices_in_scope(current_user)}
    scoped = user_group_scope(current_user) is not None
    targets = []
    for t in fortigate_service.list_targets():
        dev = by_ip.get(t["ip"])
        # A tenant-scoped caller sees only targets of its own tenants.
        if scoped and (dev is None or _shared_with_other_tenant(t["ip"], current_user)):
            continue
        # Un target senza corrispondenza in inventario resta visibile: e'
        # configurato, e nasconderlo lo renderebbe solo irraggiungibile.
        t["group"] = (dev.get("Group") or "") if dev else ""
        targets.append(t)
    return targets

@router.post("/api/fortigate/targets/active", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_set_active_target(payload: FgtActiveTargetSchema, current_user = Depends(require_unscoped_admin)):
    """Imposta il target FortiGate attivo per la tab LIVE."""
    _fgt_device(payload.ip, current_user)
    fortigate_service.set_active_target(payload.ip)
    log_audit(f"Target FortiGate attivo impostato su '{payload.ip}' da '{current_user.get('sub')}'.")
    return {"status": "success"}

@router.post("/api/fortigate/targets/{ip}/test", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_test_target(ip: str, current_user = Depends(require_admin)):
    """Testa la connessione REST API verso un target FortiGate (timeout breve)."""
    _fgt_device(ip, current_user)
    _assert_not_shared(ip, current_user)
    return fortigate_service.test_connection(ip)

@router.put("/api/fortigate/targets/{ip}", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_update_target(ip: str, payload: FgtTargetUpdateSchema,
                      current_user = Depends(require_admin)):
    """Aggiornamento parziale di un target FortiGate esistente (nome, porta,
    verifica TLS, token). Token omesso/vuoto = resta quello già salvato."""
    _fgt_device(ip, current_user)
    _assert_not_shared(ip, current_user)
    try:
        fortigate_service.update_target(ip, name=payload.name, port=payload.port,
                                        verify_tls=payload.verify_tls,
                                        token=payload.token, keepalive=payload.keepalive)
    except KeyError:
        raise HTTPException(status_code=404,
                            detail=f"Nessun target FortiGate configurato per {ip}.")
    log_audit(f"Target FortiGate '{ip}' aggiornato da '{current_user.get('sub')}'.")
    return {"status": "success"}

@router.get("/api/fortigate/{ip}/status", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_status(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_system_status, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/system/resources", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_system_resources(ip: str, current_user = Depends(get_current_user)):
    """Uso CPU/memoria/disco/sessioni e ora di sistema."""
    return _fgt_call(fortigate_service.get_system_resources, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/system/ha", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_system_ha(ip: str, current_user = Depends(get_current_user)):
    """Stato HA e checksum di sincronizzazione del cluster."""
    return _fgt_call(fortigate_service.get_ha, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/system/admins", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_system_admins(ip: str, current_user = Depends(require_admin)):
    """Account amministrativi del FortiGate (proiettati: nessuna credenziale).
    Admin-only: è l'elenco di chi può amministrare il firewall."""
    log_audit(f"Elenco admin FortiGate richiesto per '{ip}' da '{current_user.get('sub')}'.")
    return _fgt_call(fortigate_service.get_admins, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/system/banned-users", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_system_banned_users(ip: str, current_user = Depends(get_current_user)):
    """Utenti/IP in quarantena."""
    return _fgt_call(fortigate_service.get_banned_users, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/system/config-revisions", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_system_config_revisions(ip: str, current_user = Depends(get_current_user)):
    """Revisioni di configurazione salvate a bordo."""
    return _fgt_call(fortigate_service.get_config_revisions, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/system/certificates", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_system_certificates(ip: str, current_user = Depends(get_current_user)):
    """Certificati disponibili con data di scadenza."""
    return _fgt_call(fortigate_service.get_certificates, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/interfaces", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_interfaces(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_interfaces, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/arp", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_arp(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_arp_table, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/dhcp-leases", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_dhcp_leases(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_dhcp_leases, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/device-inventory", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_device_inventory(ip: str, current_user = Depends(get_current_user)):
    """Device identification FortiOS: MAC/IP/hostname/OS per client rilevato."""
    return _fgt_call(fortigate_service.get_device_inventory, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/policies", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_policies(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_firewall_policies, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/policy-stats", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_policy_stats(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_policy_stats, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/firewall/addresses", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_addresses(ip: str, current_user = Depends(get_current_user)):
    """Oggetti indirizzo firewall (address book), sola lettura."""
    return _fgt_call(fortigate_service.get_firewall_addresses, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/firewall/policy-objects", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_policy_objects(ip: str, current_user = Depends(get_current_user)):
    """Policy firewall (cmdb) con soli campi rilevanti per l'osservabilità."""
    return _fgt_call(fortigate_service.get_firewall_policy_objects, _fgt_device(ip, current_user))

def _shadow_by_policy_id(ip: str, tenant: str) -> dict:
    """Difetti statici per policyid, letti dal backup piu' recente.

    I contatori dicono che una regola non ha mai colpito; non dicono perche'.
    L'analisi statica dice che una regola e' coperta da una precedente; non
    dice se il traffico ci sarebbe mai passato. Le due insieme distinguono
    "regola morta per come e' scritta" da "regola che nessuno ha ancora usato",
    e solo la prima e' un difetto da correggere.

    Il join e' sul backup, non sulla risposta REST: il motore di analisi legge
    il testo della configurazione, e il backup e' la stessa configurazione.
    Senza backup non si sa: si restituisce vuoto e la colonna non compare,
    invece di dichiarare sane delle regole mai esaminate.
    """
    from ai import config_analyzer
    path, _tenant = config_analyzer._find_freshest_backup(ip, tenant)
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            content = fh.read()
    except OSError:
        return {}
    out: dict = {}
    for f in config_analyzer.policy_findings(content, 'fortios'):
        rid = f.get("rule_id")
        if rid:
            out.setdefault(str(rid), []).append(f)
    return out


@router.get("/api/fortigate/{ip}/firewall/policies-with-stats", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_policies_with_stats(ip: str, current_user = Depends(get_current_user)):
    """Policy firewall unite ai contatori runtime (hit, byte, sessioni) e ai
    difetti statici del backup: una sola richiesta invece di due, le regole mai
    colpite sono gia' marcate, e quelle che non possono scattare per come sono
    scritte lo dicono."""
    device = _fgt_device(ip, current_user)
    result = _fgt_call(fortigate_service.get_policies_with_stats, device)
    shadows = _shadow_by_policy_id(ip, device.get("Group") or "")
    if isinstance(result, dict):
        result["shadow_analysis"] = "backup" if shadows else "unavailable"
        for row in (result.get("policies") or result.get("data") or []):
            if isinstance(row, dict):
                row["findings"] = shadows.get(str(row.get("policyid")), [])
    return result

@router.get("/api/fortigate/{ip}/firewall/services", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_services(ip: str, current_user = Depends(get_current_user)):
    """Servizi custom (firewall.service/custom), sola lettura."""
    return _fgt_call(fortigate_service.get_firewall_custom_services, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/firewall/address-groups", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_address_groups(ip: str, current_user = Depends(get_current_user)):
    """Gruppi di indirizzi, sola lettura."""
    return _fgt_call(fortigate_service.get_address_groups, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/firewall/service-groups", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_service_groups(ip: str, current_user = Depends(get_current_user)):
    """Gruppi di servizi, sola lettura."""
    return _fgt_call(fortigate_service.get_service_groups, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/firewall/vips", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_vips(ip: str, current_user = Depends(get_current_user)):
    """Virtual IP (DNAT), sola lettura."""
    return _fgt_call(fortigate_service.get_vips, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/firewall/ip-pools", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_ip_pools(ip: str, current_user = Depends(get_current_user)):
    """IP pool (SNAT), sola lettura."""
    return _fgt_call(fortigate_service.get_ip_pools, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/firewall/security-profiles", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_firewall_security_profiles(ip: str, current_user = Depends(get_current_user)):
    """Profili di sicurezza (antivirus, IPS, webfilter, application control)."""
    return _fgt_call(fortigate_service.get_security_profiles, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/firewall/advisor", dependencies=[Depends(require_tab("tab-fortigate", "tab-netsec-audit"))])
def fgt_firewall_advisor(ip: str, lang: str = "it",
                         current_user = Depends(get_current_user)):
    """Hardware-aware live policy & security profile advisor."""
    return _fgt_call(fortigate_service.get_firewall_advisor,
                     _fgt_device(ip, current_user), lang=lang)

@router.post("/api/fortigate/{ip}/policy-lookup", dependencies=[Depends(require_tab("tab-fortigate", "tab-policy-test", "tab-ip-investigation", "tab-fw-live"))])
def fgt_policy_lookup(ip: str, payload: FgtPolicyLookupSchema,
                      current_user = Depends(get_current_user)):
    """Chiede al FortiGate quale policy matcherebbe il flusso indicato."""
    return _fgt_call(fortigate_service.policy_lookup, _fgt_device(ip, current_user),
                     payload.src_ip, payload.dest, protocol=payload.protocol,
                     dest_port=payload.dest_port, srcintf=payload.srcintf)

@router.post("/api/fortigate/{ip}/sessions", dependencies=[Depends(require_tab("tab-fortigate", "tab-policy-test", "tab-ip-investigation", "tab-fw-live"))])
def fgt_sessions(ip: str, payload: FgtSessionQuerySchema,
                 current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_sessions, _fgt_device(ip, current_user),
                     src_ip=payload.src_ip, dst_ip=payload.dst_ip,
                     dst_port=payload.dst_port, count=payload.count)

@router.delete("/api/fortigate/{ip}/sessions", dependencies=[Depends(require_tab("tab-fortigate", "tab-policy-test", "tab-ip-investigation", "tab-fw-live"))])
def fgt_delete_sessions(ip: str, payload: FgtSessionQuerySchema,
                        current_user = Depends(require_operator)):
    """Termina sessioni attive che matchano i filtri indicati (richiede ruolo operator+)."""
    log_audit(f"Session kill FortiGate '{ip}' da '{current_user.get('sub')}' (src={payload.src_ip}, dst={payload.dst_ip}, dport={payload.dst_port}).")
    return _fgt_call(fortigate_service.delete_sessions, _fgt_device(ip, current_user),
                     src_ip=payload.src_ip, dst_ip=payload.dst_ip, dst_port=payload.dst_port)

@router.get("/api/fortigate/{ip}/routes", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_routes(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_routes, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/vpn/tunnels", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_vpn_tunnels(ip: str, current_user = Depends(get_current_user)):
    """Stato vivo dei tunnel IPsec: quali stanno in piedi adesso, non quali
    sono configurati."""
    return _fgt_call(fortigate_service.get_vpn_tunnels, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/sdwan/health", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_sdwan_health(ip: str, current_user = Depends(get_current_user)):
    """Qualità dei link SD-WAN (latenza, jitter, perdita per SLA)."""
    return _fgt_call(fortigate_service.get_sdwan_health, _fgt_device(ip, current_user))

@router.post("/api/fortigate/{ip}/logs", dependencies=[Depends(require_tab("tab-fortigate", "tab-policy-test", "tab-ip-investigation", "tab-fw-live"))])
def fgt_logs(ip: str, payload: FgtLogQuerySchema,
             current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_traffic_logs, _fgt_device(ip, current_user),
                     src_ip=payload.src_ip, dst_ip=payload.dst_ip,
                     action=payload.action, count=payload.count,
                     log_device=payload.log_device, log_type=payload.log_type,
                     log_subtype=payload.log_subtype,
                     cli_category=payload.cli_category,
                     since=payload.since, until=payload.until)

@router.get("/api/fortigate/{ip}/wifi/clients", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_wifi_clients(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_wifi_clients, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/wifi/aps", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_wifi_aps(ip: str, current_user = Depends(get_current_user)):
    return _fgt_call(fortigate_service.get_managed_aps, _fgt_device(ip, current_user))

@router.get("/api/fortigate/{ip}/full-config", dependencies=[Depends(require_tab("tab-fortigate"))])
def fgt_full_config(ip: str, current_user = Depends(require_operator)):
    """Configurazione completa LIVE (contiene segreti: solo ruolo operator+)."""
    log_audit(f"Full-config FortiGate richiesta per '{ip}' da '{current_user.get('sub')}'.")
    return _fgt_call(fortigate_service.get_full_config, _fgt_device(ip, current_user))

@router.post("/api/fortigate/{ip}/diagnose-client", dependencies=[Depends(require_tab("tab-fortigate", "tab-fw-live"))])
def fgt_diagnose_client(ip: str, payload: FgtDiagnoseClientSchema,
                        current_user = Depends(get_current_user)):
    """Diagnosi aggregata di un client (IP o MAC): inventario device, ARP,
    DHCP, sessioni, policy match verso una destinazione e ultimi log."""
    device = _fgt_device(ip, current_user)
    log_audit(f"Diagnosi client '{payload.client}' su FortiGate '{ip}' da '{current_user.get('sub')}'.")
    return fortigate_service.diagnose_client(device, payload.client,
                                             dest=payload.dest,
                                             dest_port=payload.dest_port,
                                             protocol=payload.protocol)
