# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router Settings. Estratto da app_server.py (fase 6.6): percorsi, metodi,
parametri e risposte identici al monolite."""

import json
import os
import sys
import time

from fastapi import APIRouter, Depends, HTTPException
from routers.deps import require_tab
from pydantic import BaseModel, Field

from core.app_settings import get_app_settings, save_app_settings, effective_port, list_local_ips, PORT
from core import core_engine
from security import crypto_vault, user_manager
from security.security_manager import (
    log_audit, session_settings, SESSION_IDLE_LIMITS, SESSION_MAX_HOURS_LIMIT,
)
from routers.deps import require_admin, require_unscoped_admin, get_current_user, user_group_scope
from routers.deps import require_super_admin
from core import data_config
from services import cert_manager, self_update

_APP_ADV_ENV = {
    "port": "SENTINELNET_PORT",
    "ssl_certfile": "SENTINELNET_SSL_CERTFILE",
    "ssl_keyfile": "SENTINELNET_SSL_KEYFILE",
    "cors_origins": "SENTINELNET_CORS_ORIGINS",
    # Indirizzo pubblico usato nei link inviati per email (recupero password):
    # non si ricava mai dall'header Host della richiesta, che e' del chiamante.
    "app_base_url": "SENTINELNET_BASE_URL",
    "no_browser": "SENTINELNET_NO_BROWSER",
    "retention_flows_days": "SENTINELNET_OBS_RETENTION_FLOWS_DAYS",
    "retention_syslog_days": "SENTINELNET_OBS_RETENTION_SYSLOG_DAYS",
    "retention_events_days": "SENTINELNET_OBS_RETENTION_EVENTS_DAYS",
    "audit_history_days": "SENTINELNET_AUDIT_HISTORY_DAYS",
    "config_drift_keep_versions": "SENTINELNET_DRIFT_KEEP_VERSIONS",
}
_APP_ADV_INT_KEYS = {"port", "retention_flows_days", "retention_syslog_days",
                     "retention_events_days", "audit_history_days",
                     "config_drift_keep_versions"}
_APP_ADV_DEFAULTS = {"port": PORT, "retention_flows_days": 30,
                     "retention_syslog_days": 7, "retention_events_days": 90,
                     "audit_history_days": 365, "config_drift_keep_versions": 0}

router = APIRouter(tags=["Settings"])

class NetworkSettingsSchema(BaseModel):
    host: str

class CliBlacklistSchema(BaseModel):
    cli_blacklist_operators: bool

class UiVariantSchema(BaseModel):
    ui_variant: str = Field(default="default")

# --- ROTTE ---

@router.get("/api/settings/network", dependencies=[Depends(require_tab("tab-settings"))])
def get_network_settings(current_user = Depends(require_unscoped_admin)):
    """Stato attuale del bind IP: host configurato, host effettivo, eventuale
    override via env, porta e IP locali selezionabili."""
    env_host = os.environ.get("SENTINELNET_HOST")
    configured = get_app_settings().get("host")
    effective = env_host or configured or "127.0.0.1"
    return {
        "configured_host": configured,
        "effective_host": effective,
        "env_override": env_host is not None,
        "port": effective_port(),
        "local_ips": list_local_ips(),
    }

@router.post("/api/settings/network", dependencies=[Depends(require_tab("tab-settings"))])
def set_network_settings(payload: NetworkSettingsSchema, current_user = Depends(require_unscoped_admin)):
    """Imposta l'IP di bind (applicato al prossimo riavvio). Valida che l'host
    sia tra gli IP locali enumerati (o 0.0.0.0/127.0.0.1)."""
    host = payload.host.strip()
    valid = set(list_local_ips()) | {"0.0.0.0", "127.0.0.1"}
    if host not in valid:
        raise HTTPException(status_code=400, detail=f"Host '{host}' non valido o non disponibile sulla LAN.")
    save_app_settings({"host": host})
    log_audit(f"IP di bind impostato a '{host}' dall'utente '{current_user.get('sub')}' (applicato al riavvio).")
    return {"status": "success", "restart_required": True, "host": host}

@router.get("/api/settings/cli-blacklist", dependencies=[Depends(require_tab("tab-settings"))])
def get_cli_blacklist_settings(current_user = Depends(require_unscoped_admin)):
    """Stato dell'applicazione della blacklist CLI agli operatori (default: attiva)."""
    return {"cli_blacklist_operators": bool(get_app_settings().get("cli_blacklist_operators", True))}

@router.post("/api/settings/cli-blacklist", dependencies=[Depends(require_tab("tab-settings"))])
def set_cli_blacklist_settings(payload: CliBlacklistSchema, current_user = Depends(require_unscoped_admin)):
    save_app_settings({"cli_blacklist_operators": payload.cli_blacklist_operators})
    log_audit(f"Blacklist comandi CLI per gli operatori "
              f"{'attivata' if payload.cli_blacklist_operators else 'disattivata'} "
              f"dall'utente '{current_user.get('sub')}'.")
    return {"status": "success", "cli_blacklist_operators": payload.cli_blacklist_operators}

@router.get("/api/settings/ui-variant")
def get_ui_variant_settings(current_user = Depends(get_current_user)):
    """Restituisce la variante grafica UI selezionata (default, design-1, design-2, design-3)."""
    variant = get_app_settings().get("ui_variant", "default")
    return {"ui_variant": variant}

@router.post("/api/settings/ui-variant")
def set_ui_variant_settings(payload: UiVariantSchema, current_user = Depends(get_current_user)):
    """Imposta la variante grafica UI."""
    allowed = {"default", "design-1", "design-2", "design-3"}
    variant = payload.ui_variant.strip().lower()
    if variant not in allowed:
        raise HTTPException(status_code=400, detail=f"Variante UI non valida. Valori ammessi: {sorted(list(allowed))}")
    save_app_settings({"ui_variant": variant})
    log_audit(f"Variante UI impostata a '{variant}' dall'utente '{current_user.get('sub')}'.")
    return {"status": "success", "ui_variant": variant}

# NetSec Audit, Flow SIEM e Fortigate Management non hanno piu' un
# flag di attivazione: le tab sono sempre presenti (restano gated dalla sola
# RBAC di nav). Le vecchie chiavi di app_settings.json per questi flag,
# eventualmente rimaste da installazioni precedenti, sono semplicemente
# ignorate: nessuna migrazione necessaria.


@router.get("/api/settings/app", dependencies=[Depends(require_tab("tab-settings"))])
def get_app_advanced_settings(current_user = Depends(require_unscoped_admin)):
    saved = get_app_settings().get("app", {}) or {}
    return {
        "settings": {k: saved.get(k) for k in _APP_ADV_ENV},
        "env_overrides": {k: env in os.environ for k, env in _APP_ADV_ENV.items()},
        "defaults": _APP_ADV_DEFAULTS,
        "data_dir": data_config.DATA_DIR,
    }

@router.post("/api/settings/app", dependencies=[Depends(require_tab("tab-settings"))])
def set_app_advanced_settings(payload: dict, current_user = Depends(require_unscoped_admin)):
    clean = {}
    for k, v in (payload or {}).items():
        if k not in _APP_ADV_ENV:
            raise HTTPException(status_code=400, detail=f"Invalid key: '{k}'.")
        if v in (None, ""):
            clean[k] = None  # torna al default
            continue
        if k in _APP_ADV_INT_KEYS:
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail=f"Invalid value for '{k}'.")
            if k == "port" and not (1 <= v <= 65535):
                raise HTTPException(status_code=400, detail="Invalid port (1-65535).")
            if k in ("audit_history_days", "config_drift_keep_versions"):
                if v < 0:
                    raise HTTPException(status_code=400, detail=f"Invalid value for '{k}'.")
            elif k != "port" and v < 1:
                raise HTTPException(status_code=400, detail=f"Invalid value for '{k}'.")
        elif k == "no_browser":
            v = bool(v)
        else:
            v = str(v).strip()
        clean[k] = v
    saved = dict(get_app_settings().get("app", {}) or {})
    saved.update(clean)
    saved = {k: v for k, v in saved.items() if v is not None}
    # TLS: o entrambi i percorsi o nessuno (coerente con resolve_tls_config).
    if bool(saved.get("ssl_certfile")) != bool(saved.get("ssl_keyfile")):
        raise HTTPException(status_code=400,
                            detail="TLS: set both certificate and key paths, or neither.")
    save_app_settings({"app": saved})
    log_audit(f"Impostazioni applicazione aggiornate da '{current_user.get('sub')}' "
              f"(riavvio richiesto): {clean}.")
    return {"status": "success", "restart_required": True, "settings": saved}


class SessionSettingsSchema(BaseModel):
    idle_minutes: int = Field(ge=SESSION_IDLE_LIMITS[0], le=SESSION_IDLE_LIMITS[1])
    max_hours: int = Field(ge=1, le=SESSION_MAX_HOURS_LIMIT)


@router.get("/api/settings/session", dependencies=[Depends(require_tab("tab-settings"))])
def get_session_settings(current_user = Depends(require_unscoped_admin)):
    """How long a browser session lasts without input, and in total."""
    return {**session_settings(), "idle_limits": list(SESSION_IDLE_LIMITS),
            "max_hours_limit": SESSION_MAX_HOURS_LIMIT}


@router.post("/api/settings/session", dependencies=[Depends(require_tab("tab-settings"))])
def set_session_settings(payload: SessionSettingsSchema,
                         current_user = Depends(require_unscoped_admin)):
    """Applied from the next token issued or renewed, without restart. Sessions
    already open keep the expiry their token carries."""
    if payload.idle_minutes > payload.max_hours * 60:
        raise HTTPException(status_code=400,
                            detail="The idle timeout cannot exceed the maximum session length.")
    save_app_settings({"session": {"idle_minutes": payload.idle_minutes,
                                   "max_hours": payload.max_hours}})
    log_audit(f"Durata sessioni impostata da '{current_user.get('sub')}': "
              f"inattivita' {payload.idle_minutes} min, massimo {payload.max_hours} h.")
    return {"status": "success", **session_settings()}


class PingMonitorSchema(BaseModel):
    enabled: bool
    interval_seconds: int = Field(default=60, ge=5, le=86400)


@router.get("/api/settings/ping-monitor", dependencies=[Depends(require_tab("tab-settings"))])
def get_ping_monitor_settings(current_user = Depends(require_unscoped_admin)):
    """Configurazione corrente del monitor ping continuo."""
    from services import ping_monitor
    return ping_monitor.get_config()


@router.post("/api/settings/ping-monitor", dependencies=[Depends(require_tab("tab-settings"))])
def set_ping_monitor_settings(payload: PingMonitorSchema,
                              current_user = Depends(require_unscoped_admin)):
    """Attiva/disattiva il monitor ping continuo e ne imposta l'intervallo.
    Applicato subito, senza riavvio."""
    from services import ping_monitor
    cfg = ping_monitor.save_config(payload.enabled, payload.interval_seconds,
                                   current_user.get('sub'))
    return {"status": "success", **cfg}


@router.get("/api/ping-monitor/status", dependencies=[Depends(require_tab("tab-home", "tab-map", "tab-map-interactive", "tab-settings"))])
def ping_monitor_status(current_user = Depends(get_current_user)):
    """Stato up/down di tutti i dispositivi monitorati, con scoping per tenant."""
    from services import ping_monitor, inventory_manager, probe_manager
    from routers.deps import user_group_scope
    status = ping_monitor.get_status()
    scope = user_group_scope(current_user)
    if scope is not None:
        ips_in_scope = {
            (d.get("IP") or "").strip()
            for d in inventory_manager.get_all_devices()
            if (d.get("Group") or "") in scope
        }
        # The monitor pings an IP once: the answer is not this tenant's when its
        # own device sits behind a probe and another tenant's is reached directly.
        direct = {(d.get("IP") or "").strip() for d in inventory_manager.get_all_devices()
                  if (d.get("Group") or "") in scope and probe_manager.has_direct_path(d.get("Probe"))}
        status["devices"] = [
            d if d["ip"] in direct else {**d, "up": None, "status": "unknown", "services": []}
            for d in status["devices"] if d["ip"] in ips_in_scope]
        # Tri-state: "up" is None for a bastion-probe device (not measurable, see
        # services/ping_monitor.py), which must not be counted as "down".
        up_count = sum(1 for d in status["devices"] if d["up"] is True)
        down_count = sum(1 for d in status["devices"] if d["up"] is False)
        status["summary"] = {
            "total": len(status["devices"]),
            "up": up_count,
            "down": down_count,
            "unknown": len(status["devices"]) - up_count - down_count,
        }
    return status


class SnmpDefaultSchema(BaseModel):
    tenant: str
    community: str = ""          # "" rimuove il default


@router.get("/api/settings/snmp-defaults")
def snmp_defaults_get(current_user = Depends(get_current_user)):
    """I tenant che hanno una community predefinita. SOLO i nomi.

    Il valore non esce da qui nemmeno cifrato: alla UI serve sapere SE il
    default c'e', non quale sia — stessa regola dei device in
    ``/api/local-devices`` e delle identita'.
    """
    from security.snmp_defaults import tenants_with_default
    scope = user_group_scope(current_user)
    names = tenants_with_default()
    if scope is not None:
        names = {t for t in names if t in scope}
    return {"tenants": sorted(names)}


@router.post("/api/settings/snmp-defaults", dependencies=[Depends(require_tab("tab-groups"))])
def snmp_defaults_set(payload: SnmpDefaultSchema,
                      current_user = Depends(require_admin)):
    """Imposta o rimuove ("" rimuove) la community predefinita di un tenant.

    ``require_admin``: e' una credenziale che vale per OGNI apparato della
    sede, quindi non e' un'impostazione di comodo.
    """
    from security.snmp_defaults import set_tenant_community
    # Stesso vincolo di routers.deps.assert_group_allowed, ma sul nome
    # importato in QUESTO modulo: e' quello che i test mettono in patch.
    scope = user_group_scope(current_user)
    if scope is not None and payload.tenant not in scope:
        raise HTTPException(
            status_code=403,
            detail=f"Group '{payload.tenant}' is not allowed for your profile.")
    set_tenant_community(payload.tenant, payload.community)
    log_audit(f"Community SNMP predefinita del tenant '{payload.tenant}' "
              f"{'impostata' if payload.community else 'rimossa'} da "
              f"'{current_user.get('sub')}'.")
    return {"status": "success"}



class SmtpSettingsSchema(BaseModel):
    enabled: bool = False
    host: str = ""
    port: int = Field(default=587, ge=1, le=65535)
    username: str = ""
    # Vuota = mantieni la password gia' salvata: la UI non la riceve mai
    # indietro, quindi non puo' rimandarla a ogni salvataggio.
    password: str = ""
    from_email: str = ""
    tls_mode: str = Field(default="starttls")


class SmtpTestSchema(BaseModel):
    to: str


@router.get("/api/settings/smtp", dependencies=[Depends(require_tab("tab-settings"))])
def get_smtp_settings(current_user = Depends(require_unscoped_admin)):
    """Configurazione SMTP. La password non esce mai: solo se c'e' o no.

    La redazione sta in mailer.redacted(), non qui: un campo nuovo e' cosi'
    escluso per default invece di dipendere da un elenco da aggiornare."""
    from services import mailer
    return mailer.redacted()


@router.post("/api/settings/smtp", dependencies=[Depends(require_tab("tab-settings"))])
def set_smtp_settings(payload: SmtpSettingsSchema,
                      current_user = Depends(require_unscoped_admin)):
    from services import mailer
    if payload.tls_mode not in mailer.TLS_MODES:
        raise HTTPException(
            status_code=400,
            detail=f"Modalita' TLS non valida: {', '.join(mailer.TLS_MODES)}.")

    current = mailer.get_config()
    password_enc = current["password_enc"]
    if payload.password:
        password_enc = crypto_vault.encrypt_password(payload.password)

    mailer.save_config({
        "enabled": payload.enabled,
        "host": payload.host.strip(),
        "port": payload.port,
        "username": payload.username.strip(),
        "password_enc": password_enc,
        "from_email": payload.from_email.strip(),
        "tls_mode": payload.tls_mode,
    })
    log_audit(f"Impostazioni SMTP aggiornate da '{current_user.get('sub')}' "
              f"(host='{payload.host.strip()}', tls={payload.tls_mode}, "
              f"attivo={payload.enabled}).")
    return {"status": "success"}


@router.post("/api/settings/smtp/test", dependencies=[Depends(require_tab("tab-settings"))])
def test_smtp_settings(payload: SmtpTestSchema,
                       current_user = Depends(require_unscoped_admin)):
    """Invia un messaggio di prova con la configurazione SALVATA: prima si
    salva, poi si prova, altrimenti si collauda qualcosa che non resta."""
    from services import mailer
    try:
        mailer.send_test_email(payload.to.strip())
    except mailer.MailerError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    log_audit(f"Email di test SMTP inviata a '{payload.to.strip()}' "
              f"da '{current_user.get('sub')}'.")
    return {"status": "success"}


class SsoSettingsSchema(BaseModel):
    enabled: bool = False
    provider_name: str = "Single Sign-On"
    client_id: str = ""
    # Vuoto = mantieni il segreto gia' salvato (non torna mai dall'API).
    client_secret: str = ""
    issuer_url: str = ""
    default_role: str = "viewer"
    admin_group: str = ""
    operator_group: str = ""
    auto_provision: bool = False
    sync_roles: bool = False


@router.get("/api/settings/sso", dependencies=[Depends(require_tab("tab-settings"))])
def get_sso_settings(current_user = Depends(require_unscoped_admin)):
    """Configurazione SSO. Il client secret non esce mai: solo se c'e' o no.

    Come per SMTP la redazione sta in sso.redacted()."""
    from security import sso
    return sso.redacted()


@router.post("/api/settings/sso", dependencies=[Depends(require_tab("tab-settings"))])
def set_sso_settings(payload: SsoSettingsSchema, current_user = Depends(require_unscoped_admin)):
    from security import sso, user_manager
    if payload.default_role not in user_manager.VALID_ROLES or payload.default_role == "super_admin":
        raise HTTPException(status_code=400, detail="Ruolo predefinito non valido.")
    issuer = payload.issuer_url.strip().rstrip("/")
    # Il discovery e le chiavi di firma arrivano da questo URL: su HTTP
    # semplice chiunque sia sul percorso puo' sostituirli.
    if issuer and not issuer.startswith("https://"):
        raise HTTPException(status_code=400,
                            detail="L'URL dell'issuer deve usare HTTPS.")
    if payload.enabled and (not issuer or not payload.client_id.strip()):
        raise HTTPException(status_code=400,
                            detail="Per attivare il Single Sign-On servono issuer URL e client ID.")

    current = sso.get_config()
    secret_enc = current["client_secret_enc"]
    if payload.client_secret:
        secret_enc = crypto_vault.encrypt_password(payload.client_secret)

    sso.save_config({
        "enabled": payload.enabled,
        "provider_name": payload.provider_name.strip() or "Single Sign-On",
        "client_id": payload.client_id.strip(),
        "client_secret_enc": secret_enc,
        "issuer_url": issuer,
        "default_role": payload.default_role,
        "admin_group": payload.admin_group.strip(),
        "operator_group": payload.operator_group.strip(),
        "auto_provision": payload.auto_provision,
        "sync_roles": payload.sync_roles,
    })
    log_audit(f"Impostazioni SSO aggiornate da '{current_user.get('sub')}' "
              f"(issuer='{issuer}', attivo={payload.enabled}, "
              f"provisioning automatico={payload.auto_provision}).")
    return {"status": "success"}


@router.get("/api/fleet/versions", dependencies=[Depends(require_tab("tab-settings"))])
def get_fleet_versions(current_user = Depends(require_unscoped_admin)):
    """Cosa sta girando in ogni pezzo della flotta: il centrale e ogni agente.

    Risponde senza SSH alla domanda "l'aggiornamento e' arrivato ovunque?"."""
    from core.version import __version__
    from services import probe_manager
    kind = self_update.install_kind()
    agents = []
    for s in probe_manager.list_probes():
        if s.get("mode") != "agent":
            continue
        v = s.get("agent_version") or ""
        agents.append({
            "probe_id": s["id"], "name": s.get("name", ""),
            "version": v, "commit": s.get("agent_commit", ""),
            "branch": s.get("agent_branch", ""),
            "dirty": bool(s.get("agent_dirty")),
            "last_seen": s.get("last_seen"),
            # Confronto grezzo di stringhe: una versione diversa da quella del
            # centrale e' esattamente cio' che l'operatore deve vedere, e non
            # serve un parser SemVer per dirlo.
            "behind": bool(v) and v != __version__,
            # ADR-0009: absent = an agent too old to report a local policy.
            "policy": s.get("agent_policy") or {"state": "none"},
        })
    # Il pannello deve poter DISABILITARE i pulsanti che qui non funzionano,
    # invece di lasciarli premere e rispondere 409. Erano gia' due rifiuti
    # documentati, ma solo dopo il clic.
    sup = self_update.supervisor()
    return {"central": {"version": __version__, "install_kind": kind},
            "install_kind": kind,
            "supervisor": sup,
            "can_restart": bool(sup),
            # L'installer scrive in Program Files: senza servizio i privilegi
            # non ci sono. Da git basta un supervisore qualsiasi.
            "can_update": (kind == "exe" and sup == "windows-service")
                          or (kind == "git" and bool(sup)),
            "agents": agents}


@router.get("/api/settings/update/check", dependencies=[Depends(require_tab("tab-settings"))])
def check_update(current_user = Depends(require_unscoped_admin)):
    """C'e' una versione piu' recente? Non scarica e non installa niente.

    Separata da POST /api/settings/update di proposito: sapere se c'e'
    un aggiornamento non deve costare l'aggiornamento."""
    if self_update.install_kind() != "exe":
        raise HTTPException(
            status_code=409,
            detail="Controllo disponibile solo per l'installazione da "
                   "installer Windows.")
    from services import exe_update
    try:
        return exe_update.check()
    except exe_update.ExeUpdateError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/api/settings/restart", dependencies=[Depends(require_tab("tab-settings"))])
def restart_application(current_user = Depends(require_unscoped_admin)):
    """Riavvia l'applicazione delegando a un processo separato.

    L'argv e' FISSO su entrambi i sistemi: nulla del corpo della richiesta lo
    raggiunge, altrimenti questa rotta sarebbe una shell remota sulla macchina
    che custodisce le credenziali di ogni sede. Il come sta in
    services/self_update.py."""
    try:
        kind = self_update.restart()
    except self_update.SelfUpdateError as e:
        raise HTTPException(status_code=409, detail=str(e))
    log_audit(f"Riavvio dell'applicazione richiesto da '{current_user.get('sub')}' "
              f"(supervisore: {kind}).")
    return {"status": "scheduled", "supervisor": kind}


@router.post("/api/settings/update", dependencies=[Depends(require_tab("tab-settings"))])
def update_application(current_user = Depends(require_unscoped_admin)):
    """Aggiorna il centrale: git pull, dipendenze, riavvio. In quest'ordine.

    La sequenza e i suoi rifiuti stanno in services/self_update.py; qui resta
    la riga di audit, che e' l'unica parte che ha bisogno di sapere chi ha
    premuto il pulsante."""
    try:
        result = self_update.update()
    except self_update.SelfUpdateError as e:
        raise HTTPException(status_code=409, detail=str(e))
    who = current_user.get("sub")
    if result["status"] == "up-to-date":
        log_audit(f"Aggiornamento richiesto da '{who}': gia' aggiornato.")
    else:
        log_audit(f"Aggiornamento dell'applicazione eseguito da '{who}' "
                  f"(supervisore: {result['supervisor']}).")
    return result


class FactoryResetSchema(BaseModel):
    password: str
    confirm: str = ""


def _reset_marker() -> str:
    return data_config.get_path(data_config.FACTORY_RESET_MARKER)


@router.get("/api/settings/factory-reset", dependencies=[Depends(require_tab("tab-settings"))])
def factory_reset_status(current_user = Depends(require_super_admin)):
    path = _reset_marker()
    info = {}
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                info = json.load(f)
        except (OSError, ValueError):
            info = {}
    return {"pending": os.path.isfile(path), "requested_by": info.get("requested_by"),
            "requested_at": info.get("requested_at"), "data_dir": os.path.dirname(path)}


@router.post("/api/settings/factory-reset", dependencies=[Depends(require_tab("tab-settings"))])
def request_factory_reset(payload: FactoryResetSchema, current_user = Depends(require_super_admin)):
    """Leave the marker and restart: the next start archives the data
    directory before opening anything in it (core.data_config)."""
    if payload.confirm != "RESET":
        raise HTTPException(status_code=400, detail="Scrivere RESET per confermare.")
    user = current_user.get("sub")
    if not user_manager.verify_user(user, payload.password):
        raise HTTPException(status_code=403, detail="Password errata.")
    data_config.atomic_write(_reset_marker(), {
        "requested_by": user,
        "requested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    msg = (f"Reset di fabbrica richiesto da '{user}': la data directory sara' "
           f"archiviata al prossimo avvio.")
    log_audit(msg)
    # The audit log itself moves into the archive: say it where it survives.
    print(f"[SentinelNet] {msg}", file=sys.stderr)
    if not self_update.supervisor():
        return {"status": "pending-restart"}
    try:
        self_update.restart()
    except self_update.SelfUpdateError as e:
        return {"status": "pending-restart", "detail": str(e)}
    return {"status": "restarting"}


@router.delete("/api/settings/factory-reset", dependencies=[Depends(require_tab("tab-settings"))])
def cancel_factory_reset(current_user = Depends(require_super_admin)):
    path = _reset_marker()
    if os.path.isfile(path):
        os.remove(path)
        log_audit(f"Reset di fabbrica annullato da '{current_user.get('sub')}'.")
    return {"status": "cancelled"}


class SelfSignedCertSchema(BaseModel):
    host: str


@router.post("/api/settings/tls/self-signed", dependencies=[Depends(require_tab("tab-settings"))])
def generate_self_signed_cert(payload: SelfSignedCertSchema,
                              current_user = Depends(require_unscoped_admin)):
    """Genera certificato e chiave self-signed per questo host.

    La validazione dell'host e la costruzione dell'X.509 stanno in
    services/cert_manager.py."""
    try:
        result = cert_manager.generate_self_signed(payload.host)
    except cert_manager.CertError as e:
        raise HTTPException(status_code=e.status, detail=str(e))

    # Generare i file e lasciarli scollegati voleva dire che il pannello
    # restava in HTTP finche' qualcuno non impostava a mano due variabili
    # d'ambiente: il certificato c'era, non lo usava nessuno, e non lo diceva
    # niente. Si registrano relativi, cosi' resolve_tls_config li risolve
    # dentro DATA_DIR e valgono uguali da sorgente, da exe e da Docker.
    #
    # Le variabili d'ambiente restano piu' forti di queste impostazioni (le
    # legge per prime resolve_tls_config): un deployment Docker o systemd che
    # le imposta non si vede cambiare il certificato sotto i piedi.
    applied = False
    if not (os.environ.get("SENTINELNET_SSL_CERTFILE")
            or os.environ.get("SENTINELNET_SSL_KEYFILE")):
        # La sezione va RILETTA e aggiornata, non sostituita: save_app_settings
        # fonde solo al primo livello, quindi passare {"app": {...}} con due
        # chiavi cancellerebbe tutte le altre -- app_base_url, port, le
        # retention. Stesso schema di set_app_advanced_settings qui sopra.
        saved = dict(get_app_settings().get("app", {}) or {})
        saved["ssl_certfile"] = os.path.join("certs", "server.crt")
        saved["ssl_keyfile"] = os.path.join("certs", "server.key")
        save_app_settings({"app": saved})
        applied = True

    log_audit(f"Certificato self-signed generato per '{payload.host.strip()}' da "
              f"'{current_user.get('sub')}'"
              + (" e impostato come certificato TLS." if applied
                 else "; SENTINELNET_SSL_* dall'ambiente, impostazioni non toccate."))
    return {**result, "applied": applied}


class TenantTelemetrySchema(BaseModel):
    ping_enabled: bool = True
    snmp_enabled: bool = True
    api_enabled: bool = True
    triage_enabled: bool = True
    ot_safe_mode: bool = False


@router.get("/api/settings/tenant-telemetry", dependencies=[Depends(require_tab("tab-settings"))])
def get_tenant_telemetry_settings(current_user = Depends(require_unscoped_admin)):
    """Restituisce le impostazioni di telemetria (ping, snmp, api, triage) per ciascun tenant."""
    from services.tenant_telemetry import get_tenant_telemetry
    from services.inventory_manager import get_all_groups
    raw_groups = get_all_groups()
    groups = [g["name"] if isinstance(g, dict) else str(g) for g in raw_groups]
    return {g: get_tenant_telemetry(g) for g in groups}


@router.put("/api/settings/tenant-telemetry/{tenant_name}", dependencies=[Depends(require_tab("tab-settings"))])
def set_tenant_telemetry_settings(tenant_name: str, payload: TenantTelemetrySchema, current_user = Depends(require_unscoped_admin)):
    """Aggiorna le impostazioni di telemetria per uno specifico tenant."""
    from services.tenant_telemetry import save_tenant_telemetry
    from services.inventory_manager import get_all_groups
    if tenant_name not in get_all_groups():
        raise HTTPException(status_code=404, detail="Tenant non trovato.")
    return save_tenant_telemetry(tenant_name, payload.model_dump(), current_user.get("sub", "admin"))

