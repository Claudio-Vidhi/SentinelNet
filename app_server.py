# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
import os
import re
import sys
import asyncio
import socket
import threading
import time
import webbrowser

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
import uvicorn
from contextlib import asynccontextmanager

# La console Windows usa una code page legacy (cp1252): senza questo i messaggi
# di avvio in italiano escono con caratteri corrotti ("osservabilit?"). Su
# console gia' UTF-8 e' un no-op; se lo stream non e' riconfigurabile (output
# rediretto a una pipe che non espone reconfigure) si prosegue com'era.
for _stream in (sys.stdout, sys.stderr):
    # getattr, not a try/except AttributeError: reconfigure lives on
    # TextIOWrapper, not on the TextIO protocol sys.stdout is typed as, so the
    # attribute access itself is what the type checker rejects.
    _reconfigure = getattr(_stream, "reconfigure", None)
    if _reconfigure is None:
        continue
    try:
        _reconfigure(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        pass

# The MCP bridge only speaks HTTP to a running server: it needs neither the
# data directory nor the app. Dispatch it before the writability check below,
# which otherwise kills `SentinelNet.exe --mcp` for every non-admin user once
# the Windows service owns C:\ProgramData\SentinelNet.
if "--mcp" in sys.argv:
    from ai import mcp_server
    mcp_server.main()
    sys.exit(0)

from core import data_config
from core import demo_guard

# Before anything can open a socket: in demo mode only loopback is reachable.
demo_guard.install()

# With the Windows service installed the data directory belongs to SYSTEM and
# Administrators only. The exe launched from the shortcut as a normal user then
# died on the first log file it opened, with a traceback that named audit.log
# instead of the reason. os.access ignores Windows ACLs, so actually try.
if os.path.isdir(data_config.DATA_DIR):
    import tempfile
    try:
        tempfile.TemporaryFile(dir=data_config.DATA_DIR).close()
    except PermissionError:
        print(f"ERRORE: la cartella dati {data_config.DATA_DIR} non e' scrivibile da "
              "questo account.\nSe SentinelNet e' installato come servizio Windows, "
              "il pannello si apre dal browser (il servizio deve essere avviato, "
              "services.msc); l'eseguibile non va lanciato a mano.", file=sys.stderr)
        sys.exit(1)

from core import db
from security import crypto_vault  # noqa: F401 (compat: patched by tests as app_server.crypto_vault)

from core.app_settings import (  # noqa: F401
    PORT, _app_adv_setting, get_app_settings, save_app_settings,
    effective_port, list_local_ips, resolve_bind_host,
)

@asynccontextmanager
async def lifespan(app: "FastAPI"):
    # Before anything reads probes.json, the CSV or the SQLite files: the
    # persisted names carried the pre-0.52 spelling (spec 2026-10-09, renamed to probe).
    from core import probe_migration
    from security.security_manager import log_audit
    if data_config.DEMO_MODE:
        # First boot of the demo workspace: seed it before anything reads it.
        from services import demo_seed
        demo_seed.seed()
    data_dir = os.path.dirname(data_config.get_path("users.json"))
    for step in probe_migration.migrate(data_dir):
        log_audit(f"Migrazione sonde: {step}.")
    # Locations from the (organization, probe) pairs (spec 2026-10-09
    # organizations-locations); needs the probe names above.
    from core import location_migration
    for step in location_migration.migrate(data_dir):
        log_audit(f"Migrazione sedi: {step}.")
    # Inventory, organizations and locations to SQLite (spec 2026-10-10);
    # reads the files the two migrations above just wrote. An orphan row stops
    # the server: running on an empty inventory would be worse.
    from core import inventory_migration
    try:
        for step in inventory_migration.migrate(data_dir):
            log_audit(f"Migrazione inventario: {step}.")
    except inventory_migration.MigrationError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        raise

    # Revision 1 of every organization's Blueprint (spec 2026-10-11): the
    # history starts from the model as it is at the first start with it.
    # Idempotent: nothing is recorded when nothing changed.
    from services import blueprint_store, inventory_manager as _inv
    with _inv._db() as _conn, _conn:
        blueprint_store.record_revisions(_conn, "", "migration")

    # Prima di tutto il resto: ripara le ACL dei file che contengono segreti.
    # Sotto il servizio Windows l'irrigidimento falliva (icacls 1332, account
    # macchina non risolvibile) e secret.key restava leggibile da qualunque
    # utente locale -- cioe' la chiave con cui si decifra ogni password di
    # apparato. Correggere il comando non basta: quel file si scrive una volta
    # sola, quindi le installazioni gia' esistenti vanno sanate qui.
    data_config.enforce_sensitive_permissions()

    try:
        db.start_writer()
    except db.SchemaTooNewError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        raise

    # One-shot role ladder upgrade: pre-existing admins become super_admin.
    from security import user_manager
    from security.security_manager import log_audit
    promoted_users = user_manager.migrate_admins_to_super_admin()
    for promoted in promoted_users:
        log_audit(f"Ruolo di '{promoted}' promosso a 'super_admin' dalla migrazione dei ruoli.")
    if promoted_users:
        from security import sso
        sso_cfg = sso.get_config()
        if sso_cfg["enabled"] and sso_cfg["sync_roles"]:
            log_audit(
                "Migrazione ruoli: SSO con sincronizzazione ruoli attiva. Gli account "
                "promossi a 'super_admin' non seguono piu' i gruppi dell'IdP: riportare "
                "ad 'admin' chi deve restare gestito dall'IdP.")

    from observability import listener_manager
    cfg = data_config.obs_config()
    await listener_manager.apply_obs_config(cfg)
    if cfg["enabled"]:
        print("Observability: listener/task avviati da config.")
    else:
        print("Observability: osservabilità disabilitata, nessun listener UDP "
              "in ascolto.")

    from services import audit_checklist
    audit_checklist.seed_default_template()

    from services import ping_monitor, notifications, triage_scheduler
    # Each one contacts devices or mails people: none of them in demo mode.
    if not data_config.DEMO_MODE:
        ping_monitor.start()
        notifications.start_notification_loop()
        triage_scheduler.start_triage_scheduler()

    yield

    triage_scheduler.stop_triage_scheduler()
    notifications.stop_notification_loop()
    ping_monitor.stop()
    # Close the cached SSH transports to the bastion-probe bastions: they are real
    # long-lived sockets kept open for the process lifetime.
    from core import net_ssh
    net_ssh.close_all()
    await listener_manager.shutdown()
    db.stop_writer()

from core.version import __version__

from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from core.server_texts import LanguageMiddleware, LocalizedJSONResponse, localize

app = FastAPI(title="SentinelNet API", version=__version__, lifespan=lifespan,
              default_response_class=LocalizedJSONResponse)


@app.exception_handler(StarletteHTTPException)
async def _http_error(request: Request, exc: StarletteHTTPException):
    exc.detail = localize(exc.detail, sentence=True)
    return await http_exception_handler(request, exc)


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    return LocalizedJSONResponse(status_code=422, content={"detail": jsonable_encoder(exc.errors())})

from core.device_credentials import CredentialDecryptError, CredentialResolveError


# A device without usable credentials is a condition the operator fixes, not a
# server fault: every route that resolves credentials got a bare 500 for it,
# which the panel showed as "Errore:" followed by nothing.
@app.exception_handler(CredentialResolveError)
@app.exception_handler(CredentialDecryptError)
async def _credential_error(request: Request, exc: Exception):
    return LocalizedJSONResponse(status_code=409, content={"detail": str(exc)})


# A device connection attempted in demo mode, from any route that lets it
# propagate (core/demo_guard.py).
@app.exception_handler(demo_guard.DemoModeError)
async def _demo_mode_error(request: Request, exc: Exception):
    return LocalizedJSONResponse(status_code=409, content={"detail": demo_guard.MESSAGE})


@app.middleware("http")
async def demo_mode_middleware(request: Request, call_next):
    if demo_guard.blocked(request.method, request.url.path):
        return LocalizedJSONResponse(status_code=409, content={"detail": demo_guard.MESSAGE})
    return await call_next(request)

@app.get("/api/version")
def get_app_version():
    return {"app": "SentinelNet", "version": __version__}

from routers import fortigate as _fortigate_router
from routers import wlc as _wlc_router
from routers import observability as _observability_router
from routers import auth as _auth_router

from routers import inventory as _inventory_router
from routers import catalog as _catalog_router
from routers import settings as _settings_router
from routers import topology as _topology_router
from routers import triage as _triage_router
from routers import commands as _commands_router
from routers import backup as _backup_router
from routers import cve as _cve_router
from routers import mac as _mac_router
from routers import arp as _arp_router
from routers import analyzer as _analyzer_router
from routers import ai as _ai_router
from routers import provisioner as _provisioner_router
from routers import mcp as _mcp_router
from routers import scan as _scan_router
from routers import probes as _probes_router
from routers import agent as _agent_router
from routers import flow_siem as _flow_siem_router
from routers import audit_checklist as _audit_checklist_router
from routers import diagnosis as _diagnosis_router
from routers import endpoint_inventory as _endpoint_inventory_router
from routers import policy_test as _policy_test_router
from routers import ip_investigation as _ip_investigation_router
from routers import config_drift as _config_drift_router
from routers import cloud_backup as _cloud_backup_router
from routers import route_table as _route_table_router
from routers import firewall_traffic as _firewall_traffic_router
from routers import manual_config as _manual_config_router
from redundancy import router as _redundancy_router

app.include_router(_fortigate_router.router)
app.include_router(_wlc_router.router)
app.include_router(_observability_router.router)
app.include_router(_auth_router.router)
app.include_router(_inventory_router.router)
app.include_router(_catalog_router.router)
app.include_router(_settings_router.router)
app.include_router(_topology_router.router)
app.include_router(_triage_router.router)
app.include_router(_commands_router.router)
app.include_router(_backup_router.router)
app.include_router(_cve_router.router)
app.include_router(_mac_router.router)
app.include_router(_arp_router.router)
app.include_router(_analyzer_router.router)
app.include_router(_ai_router.router)
app.include_router(_provisioner_router.router)
app.include_router(_mcp_router.router)
app.include_router(_scan_router.router)
app.include_router(_probes_router.router)
app.include_router(_agent_router.router)
app.include_router(_flow_siem_router.router)
app.include_router(_audit_checklist_router.router)
app.include_router(_diagnosis_router.router)
app.include_router(_endpoint_inventory_router.router)
app.include_router(_redundancy_router.router)
app.include_router(_policy_test_router.router)
app.include_router(_ip_investigation_router.router)
app.include_router(_config_drift_router.router)
app.include_router(_cloud_backup_router.router)
app.include_router(_route_table_router.router)
app.include_router(_firewall_traffic_router.router)
app.include_router(_manual_config_router.router)
from routers import notifications as _notifications_router
from routers import interface_errors as _interface_errors_router
from routers import locations as _locations_router
app.include_router(_notifications_router.router)
app.include_router(_interface_errors_router.router)
app.include_router(_locations_router.router)
from routers import areas as _areas_router
app.include_router(_areas_router.router)
from routers import blueprint as _blueprint_router
app.include_router(_blueprint_router.router)
from routers import segments as _segments_router
app.include_router(_segments_router.router)
from routers import demo as _demo_router
app.include_router(_demo_router.router)

_default_origins = f"http://localhost:{effective_port()},http://127.0.0.1:{effective_port()}"
ALLOWED_ORIGINS = [
    o.strip()
    for o in (os.environ.get("SENTINELNET_CORS_ORIGINS")
              or _app_adv_setting("cors_origins")
              or _default_origins).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_CSP = (
    # No remote origin is allowed. Fonts, FontAwesome, vis.js and xterm.js all
    # live under static/: an isolated management LAN cannot resolve
    # cdnjs/unpkg/jsdelivr anyway, so those origins loaded nothing and only
    # widened the surface — with an XSS they are permitted destinations to
    # exfiltrate to, or to pull code from. Adding a CDN tag now fails
    # tests/test_csp.py, which is the point: decide about the isolated site
    # first.
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    # data: for the device PDF summary: its preview is a srcdoc iframe, which
    # inherits this policy, and it embeds the fonts it prints with. A data:
    # font is inline bytes, it reaches no host.
    "font-src 'self' data:; "
    "img-src 'self' data:; "
    # Bare ws:/wss: means a socket to ANY host — an exfiltration channel after
    # an XSS. CSP3 'self' already matches same-origin ws(s), and the terminal
    # (cli-modal.js) is the only socket and always targets location.host.
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    # Without base-uri an injected <base href> repoints every relative script
    # src, which is how script-src 'self' gets walked around. form-action stops
    # injected markup from posting the page's data somewhere else.
    "base-uri 'none'; "
    "form-action 'self'; "
    "object-src 'none'"
)

@app.middleware("http")
async def client_tag_middleware(request: Request, call_next):
    """Records which client claims to be making the call, so audit lines say
    whether an action came from the dashboard or from an MCP tool run
    (review item 4). Header-supplied, hence declared, never asserted."""
    from security import security_manager
    security_manager.set_client_tag(
        request.headers.get(security_manager.CLIENT_TAG_HEADER))
    # Only writes are attributed (device history); the route's own
    # dependency still decides whether the token is accepted.
    if request.method != "GET":
        auth = request.headers.get("authorization", "")
        token = auth[7:] if auth.lower().startswith("bearer ") else \
            request.cookies.get("net_session")
        payload = security_manager.verify_access_token(token) if token else None
        security_manager.set_actor((payload or {}).get("sub", ""))
    return await call_next(request)


@app.middleware("http")
async def session_renewal_middleware(request: Request, call_next):
    response = await call_next(request)
    if response.status_code < 400 and request.url.path.startswith("/api/"):
        from routers.auth import renew_session_cookie
        renew_session_cookie(request, response)
    return response


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = _CSP
    return response

# Vendor e font sono pinnati in static/ e cambiano solo di versione: un anno
# di cache e' sicuro.
#
# Il codice dell'app cambia a ogni release, e prima aveva max-age=300: per
# cinque minuti dopo un aggiornamento il browser serviva il JS vecchio senza
# nemmeno chiedere, e l'unico rimedio era che l'utente sapesse fare Ctrl+F5.
# Con "no-cache" il browser chiede sempre, ma StaticFiles risponde con ETag e
# Last-Modified: finche' il file non cambia la risposta e' un 304 vuoto. Su
# una LAN di gestione quel giro vale molto meno di un aggiornamento che non
# si vede. Vale anche per la pagina che elenca quegli asset: rivalidare il JS
# e servire dalla cache l'HTML che lo referenzia non risolverebbe nulla.
@app.middleware("http")
async def cache_control_middleware(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/static/vendor/") or path.startswith("/static/fonts/"):
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    elif path.startswith("/static/") or path == "/":
        response.headers["Cache-Control"] = "no-cache"
    return response

# WP6: per-IP rate limit on the expensive authenticated endpoints (scans,
# triage, bulk commands, audits, terminal tokens). Deliberately generous —
# it exists to stop a stuck script or an abused session from monopolizing the
# device SSH paths, not to meter normal use. In-memory on purpose: a restart
# clears it, and persisting it would add state for no security gain here.
_RATE_LIMIT_PREFIXES = (
    "/api/run-triage", "/api/triage", "/api/scan-subnet", "/api/bulk-command",
    "/api/netsec-audit/scan", "/api/ws-token", "/api/arp/scan", "/api/mac/scan",
)
_RATE_LIMIT_MAX = 30
_RATE_LIMIT_WINDOW_S = 60.0
_rate_hits: dict = {}
_rate_lock = threading.Lock()

@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if request.method == "POST" and request.url.path.startswith(_RATE_LIMIT_PREFIXES):
        ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        with _rate_lock:
            hits = [t for t in _rate_hits.get(ip, []) if now - t < _RATE_LIMIT_WINDOW_S]
            if len(hits) >= _RATE_LIMIT_MAX:
                _rate_hits[ip] = hits
                return LocalizedJSONResponse(
                    status_code=429,
                    content={"detail": "Troppe richieste: rallentare."},
                )
            hits.append(now)
            _rate_hits[ip] = hits
    return await call_next(request)

# Ultimo middleware aggiunto = piu' esterno: comprime il corpo finale.
# I JS pesano (topology.js ~175KB) e la LAN di gestione spesso e' lenta.
app.add_middleware(GZipMiddleware, minimum_size=1024)
# Last added, so outermost: every handler and middleware below knows the language.
app.add_middleware(LanguageMiddleware)

def get_resource_path(relative_path):
    if hasattr(sys, '_MEIPASS'):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.abspath("."), relative_path)

# Mount the static assets (JS/CSS) extracted from dashboard.html
app.mount("/static", StaticFiles(directory=get_resource_path("static")), name="static")

@app.get("/")
def read_index():
    return FileResponse(get_resource_path(os.path.join("templates", "dashboard.html")))


# MCP bridge consent page (security/mcp_grants.py): a page of its own, not a
# dashboard tab, so the client being authorized is all the operator sees.
@app.get("/mcp/authorize", include_in_schema=False)
def read_mcp_authorize():
    return FileResponse(get_resource_path(os.path.join("templates", "mcp_authorize.html")))


# Each tab has its own address (/devices, /settings, ...): a reload or a shared
# link reopens that tab. Only real tab names are served; the rest stays a 404.
# Registered after every router, so it never shadows an API or docs path.
with open(get_resource_path(os.path.join("templates", "dashboard.html")), encoding="utf-8") as _f:
    TAB_SLUGS = frozenset(re.findall(r'<div id="tab-([a-z0-9-]+)" class="tab-content', _f.read()))


@app.get("/{slug}", include_in_schema=False)
def read_tab(slug: str):
    if slug not in TAB_SLUGS:
        raise HTTPException(status_code=404)
    return read_index()

# Reimport contract kept ONLY for names tests actually consume through the
# app_server namespace (the AI-profile helpers and the crypto_vault patch
# point). The routers.deps reimports had no consumers and were removed
# (plan follow-up: reimport contract cleanup).
from routers.ai import (  # noqa: F401
    _get_ai_profiles_raw,
    _mask_ai_profile,
    _find_ai_profile,
    _get_active_ai_profile,
)

def browse_url(scheme: str, host: str, port: int) -> str:
    """L'URL a cui il pannello risponde davvero da questa macchina.

    Non e' sempre localhost: legato a un indirizzo solo, il listener sta su
    QUELLO, e 127.0.0.1 non risponde affatto -- il browser si apriva su una
    pagina che non poteva connettersi. Stessa sostituzione di _port_in_use:
    0.0.0.0 non e' un indirizzo a cui connettersi, per quello diventa
    127.0.0.1.
    """
    target = "127.0.0.1" if host in ("0.0.0.0", "") else host
    return f"{scheme}://{target}:{port}/"


def open_browser(scheme: str = "http", host: str = "127.0.0.1",
                 port: int | None = None):
    time.sleep(1.5)
    # port esplicita e non la costante PORT: cambiata la porta dalle
    # impostazioni, effective_port() e PORT non coincidono piu' e il browser si
    # apriva su quella vecchia.
    webbrowser.open(browse_url(scheme, host, port or effective_port()))


def _windows_service_registered() -> bool:
    """C'e' un servizio SentinelNet registrato su questa macchina?

    Si legge il registro invece di lanciare `sc query`: nessun processo, e la
    risposta serve prima ancora di aprire una porta. Assente = installazione
    desktop, ed e' il caso normale su Linux e nei container.
    """
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services\SentinelNet"):
            return True
    except OSError:
        return False


def _port_in_use(host: str, port: int) -> bool:
    """True when something already listens on host:port.

    The listening port is the single-instance lock: a second launch would die
    on "address already in use" anyway, so we detect it and hand the user over
    to the instance that is already running.
    """
    probe = "127.0.0.1" if host == "0.0.0.0" else host
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        # ponytail: cannot tell our own server from a foreign one on the same
        # port. Probe /api/version if that ever matters.
        return s.connect_ex((probe, port)) == 0


def reset_admin_cli(username=None) -> int:
    """Break-glass recovery of an administrator password from the CLI.

    The only way back in when the last admin is locked out or disabled. It
    needs local access to users.json, i.e. the same privilege that would allow
    editing that file by hand, so it adds no new trust assumption.
    """
    from getpass import getpass
    from security import user_manager
    from security.security_manager import log_audit

    if not user_manager.has_any_user():
        print("ERRORE: nessun utente registrato. Completare prima il setup iniziale.",
              file=sys.stderr)
        return 1

    if username:
        if user_manager.get_role(username) is None:
            print(f"ERRORE: l'utente '{username}' non esiste.", file=sys.stderr)
            return 1
    else:
        username = user_manager.first_admin_username()
        if not username:
            print("ERRORE: nessun amministratore trovato. Indicare l'account con --user.",
                  file=sys.stderr)
            return 1

    print(f"Reimpostazione password di emergenza (break-glass) per '{username}'.")
    if sys.stdin.isatty():
        new_password = getpass("Nuova password: ")
        if new_password != getpass("Conferma password: "):
            print("ERRORE: le password non coincidono.", file=sys.stderr)
            return 1
    else:
        new_password = sys.stdin.readline().rstrip("\n")

    pw_err = user_manager.password_error(new_password)
    if pw_err:
        print(f"ERRORE: {pw_err}", file=sys.stderr)
        return 1

    if not user_manager.reset_password_break_glass(username, new_password):
        print("ERRORE: aggiornamento dell'account non riuscito.", file=sys.stderr)
        return 1

    log_audit(f"Break-glass CLI: password reimpostata per l'utente '{username}'.")
    print(f"Password di '{username}' reimpostata. L'account e' abilitato e al primo "
          "accesso sara' obbligatorio impostare una nuova password.")
    return 0


def _warn_if_running_source_against_installed_data():
    """Avvisa quando un avvio da sorgente sta per usare i dati di produzione.

    L'installer scrive SENTINELNET_DATA_DIR in HKLM, quindi la variabile vale
    per OGNI processo della macchina: su un PC dove l'installer e' passato,
    `uv run python app_server.py` non usa ./data ma apre inventario, DB e
    chiavi dell'installazione vera. Non si puo' ignorare la variabile (in
    Docker e sotto il servizio e' esattamente il modo in cui la cartella si
    dichiara), quindi la si dice: un avvio da sorgente che finisce fuori dal
    repository e' quasi sempre un incidente.
    """
    if getattr(sys, "frozen", False):
        return
    configured = os.environ.get("SENTINELNET_DATA_DIR")
    if not configured:
        return
    try:
        if os.path.commonpath([os.path.abspath(configured), os.getcwd()]) == os.getcwd():
            return          # dentro il repository (o /app in Docker): normale
    except ValueError:
        pass                # unita' diverse su Windows: fuori di sicuro
    print(f"ATTENZIONE: avvio da sorgente, ma SENTINELNET_DATA_DIR punta a "
          f"{configured}\n"
          f"            Sono i dati di un'installazione, non ./data. Per "
          f"lavorare su dati separati:\n"
          f"            $env:SENTINELNET_DATA_DIR='{os.path.join(os.getcwd(), 'data')}'",
          file=sys.stderr)


def main():
    import argparse
    parser = argparse.ArgumentParser(description="SentinelNet Server")
    parser.add_argument("--mcp", action="store_true", help="Esegui il server MCP su stdio")
    parser.add_argument("--no-browser", action="store_true", help="Non aprire il browser all'avvio")
    parser.add_argument("--reset-admin", action="store_true",
                        help="Reimposta da CLI la password di un amministratore (break-glass)")
    parser.add_argument("--user", help="Account da reimpostare con --reset-admin "
                                       "(default: primo amministratore)")
    args, _ = parser.parse_known_args()

    if args.reset_admin:
        sys.exit(reset_admin_cli(args.user))

    _warn_if_running_source_against_installed_data()

    host = resolve_bind_host()
    port = effective_port()

    _env_nb = os.environ.get("SENTINELNET_NO_BROWSER")
    _env_is_nb = _env_nb.lower() in ("true", "1", "yes") if _env_nb is not None else False
    _nb = args.no_browser or _env_is_nb or bool(_app_adv_setting("no_browser"))
    no_browser = _nb or host == "0.0.0.0"

    try:
        ssl_certfile, ssl_keyfile = data_config.resolve_tls_config()
    except data_config.TlsConfigError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        sys.exit(1)

    scheme = "https" if ssl_certfile else "http"

    # Istanza singola: un secondo avvio (doppio clic sul collegamento) apre
    # l'interfaccia di quella gia' in esecuzione invece di morire sulla porta
    # occupata.
    # Con il servizio installato, la porta e' SUA. Il collegamento lanciava un
    # secondo server che se la prendeva per primo, e da quel momento il
    # servizio non riusciva piu' a partire: si avviava, non poteva legarsi
    # all'indirizzo, usciva, e Windows lo mostrava Arrestato pur restando
    # Automatico. Due processi per una porta sola non e' una gara che si vince
    # arbitrando meglio: qui non si scende in campo proprio.
    # SENTINELNET_PORT esclude la guardia: chi nomina la porta non sta
    # contendendo quella del servizio. Il collegamento sul desktop non la
    # passa mai, quindi resta protetto; a restare fuori sono lo smoke test di
    # scripts/build.ps1 e chiunque provi una build su una macchina dove il
    # servizio e' installato — casi in cui la guardia diceva "il servizio non
    # risponde su 127.0.0.1:18443" e usciva con 1, e la build non poteva
    # passare. Se la porta scelta e' comunque quella del servizio, il
    # controllo di istanza singola qui sotto la vede occupata e non la ruba.
    if (not os.environ.get("SENTINELNET_WINDOWS_SERVICE")
            and not os.environ.get("SENTINELNET_PORT")
            and _windows_service_registered()):
        if not getattr(sys, "frozen", False):
            # A source checkout is not the shortcut: it has its own ./data,
            # so it runs side by side on the next port instead of deferring.
            # ponytail: assumes the service sits on the default port, set
            # SENTINELNET_PORT if it does not.
            port += 1
        elif _port_in_use(host, port):
            print(f"SentinelNet e' gestito dal servizio Windows: "
                  f"{browse_url(scheme, host, port)}")
            if not no_browser:
                webbrowser.open(browse_url(scheme, host, port))
            return
        else:
            print(f"Il servizio Windows SentinelNet e' installato ma non risponde "
                  f"su {host}:{port}. Avvialo da services.msc, o riavvia la "
                  f"macchina: questo collegamento non ne apre un secondo, perche' "
                  f"toglierebbe la porta al servizio.", file=sys.stderr)
            sys.exit(1)

    if _port_in_use(host, port):
        # Sotto il servizio Windows la scorciatoia non vale: uscire con 0
        # perche' la porta e' occupata e' un'uscita PULITA, e WinSW la legge
        # come "il servizio ha finito" -> stato Arrestato, senza riprovare e
        # senza dire perche'. Succede ogni volta che c'e' anche un'istanza
        # avviata dal collegamento, e durante un aggiornamento mentre la
        # vecchia sta ancora chiudendo. Si esce con codice != 0: onfailure
        # nell'XML riprova fra dieci secondi, quando la porta si e' liberata.
        if os.environ.get("SENTINELNET_WINDOWS_SERVICE"):
            print(f"Porta {host}:{port} occupata da un altro processo: "
                  f"il servizio riprova fra poco.", file=sys.stderr)
            sys.exit(1)
        print(f"SentinelNet e' gia' in esecuzione: {browse_url(scheme, host, port)}")
        if not no_browser:
            webbrowser.open(browse_url(scheme, host, port))
        return

    # Uvicorn logs the bind address (0.0.0.0 included), not a URL to open.
    print(f"SentinelNet: {browse_url(scheme, host, port)}")
    if not no_browser:
        threading.Thread(target=open_browser, args=(scheme, host, port),
                         daemon=True).start()

    uvicorn.run(app, host=host, port=port, log_level="info",
                ssl_certfile=ssl_certfile, ssl_keyfile=ssl_keyfile)

if __name__ == "__main__":
    main()
