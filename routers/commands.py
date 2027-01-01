# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Router Commands. Estratto da app_server.py (fase 6.6)."""

import asyncio
import contextlib
import logging
import re
import threading
import time
import secrets as _secrets
import uuid
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect, BackgroundTasks, status
from routers.deps import require_tab
from pydantic import BaseModel, Field
from typing import List, Optional

import paramiko
from services import inventory_manager
from security import user_manager
from services import probe_manager
from core import core_engine
from core import net_ssh
from core import ssh_legacy
from security import crypto_vault
from security.security_manager import log_audit
from core.server_texts import server_text
from core.app_settings import get_app_settings
from routers.inventory import DevicePair
from routers.deps import require_operator, assert_device_allowed, assert_group_allowed, user_group_scope

router = APIRouter(tags=["Commands"])


def _prepare_host_keys(client, scope=None):
    """Aggancia il client al known_hosts locale con AutoAddPolicy.

    Con un known_hosts caricato, AutoAddPolicy fissa la chiave al primo
    contatto e la salva; da li' in poi paramiko solleva BadHostKeyException se
    la chiave cambia. Senza, ogni riconnessione riaccetta in silenzio qualunque
    chiave, cioe' un MITM sulla tratta non lascia traccia.

    Il file va creato se manca: AutoAddPolicy salva con save_host_keys(), che
    ricarica il file prima di riscriverlo e su file assente solleva
    FileNotFoundError — a connessione gia' avviata, quindi come "errore di
    connessione" al primo contatto con ogni apparato.
    """
    path = net_ssh._known_hosts_path(scope)
    client.load_host_keys(path)
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

_ws_tokens: dict[str, tuple[str, float]] = {}  # otp -> (username, timestamp)

_bulk_jobs: dict[str, dict] = {}

_bulk_jobs_lock = threading.Lock()

# Dangerous-command policy: lists and matchers live in ONE module
# (security/command_policy.py, WP5). The old names stay as aliases because
# routers/probes.py and the WS terminal import them.
from security.command_policy import (
    INTERACTIVE_PATTERNS as COMMAND_BLACKLIST,
    BULK_ALWAYS_PATTERNS as BULK_DESTRUCTIVE_BLACKLIST,
    matches_interactive as _policy_match_interactive,
    matches_bulk as _policy_match_bulk,
)

class CommandRequest(BaseModel):
    ip: str
    # One command, one line: a newline smuggled several CLI lines past a check
    # that only reads the first. Multi-line runs go through bulk-command.
    command: str = Field(pattern=r"^[^\r\n]*$", max_length=1000)
    tenant: Optional[str] = None   # needed when two tenants share the IP

class BulkCommandRequest(BaseModel):
    ips: List[str] = []
    devices: Optional[List[DevicePair]] = None   # instead of ips: (tenant, IP) pairs
    commands: str
    mode: str = "exec"   # "exec" (show/operational) | "config" (configuration push)
    save: bool = False   # salva la config dopo l'invio (solo mode="config")


# --- ENDPOINTS ---

def is_command_safe(command: str) -> bool:
    """Verifica se il comando contiene stringhe o pattern in blacklist per motivi di sicurezza."""
    return _policy_match_interactive(command) is None

def command_allowed(command: str, current_user) -> bool:
    """Applica la blacklist CLI in base al ruolo (audit M-1): gli admin la
    bypassano sempre; gli operatori vi sono soggetti solo se l'impostazione
    'cli_blacklist_operators' è attiva (default: attiva)."""
    if user_manager.is_admin(current_user.get("role")):
        return True
    if not get_app_settings().get("cli_blacklist_operators", True):
        return True
    return is_command_safe(command)

def is_bulk_command_allowed(command: str) -> bool:
    return _policy_match_bulk(command) is None

def _bypass_note(current_user) -> str:
    """Nota per l'audit log quando un comando in blacklist viene comunque consentito."""
    return ("(blacklist bypassata: admin)" if user_manager.is_admin(current_user.get("role"))
            else "(blacklist disattivata per gli operatori)")

def _run_bulk_job(job_id: str, req: BulkCommandRequest, targets: list):
    commands = [c for c in (line.strip() for line in req.commands.splitlines()) if c]
    config_mode = req.mode == "config"

    def worker(d):
        ip = d["IP"]
        try:
            res = core_engine.run_bulk_command(d, commands, config_mode, req.save)
        except Exception as e:
            res = {"status": "error", "message": str(e)}
        with _bulk_jobs_lock:
            job = _bulk_jobs.get(job_id)
            if job is not None:
                job["results"].append({
                    "ip": ip,
                    "tenant": d.get("Group") or "",
                    "hostname": d.get("Hostname") or ip,
                    "result": res,
                })
                job["progress"] += 1

    max_workers = min(10, len(targets)) if targets else 1
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        list(executor.map(worker, targets))

    with _bulk_jobs_lock:
        if job_id in _bulk_jobs:
            _bulk_jobs[job_id]["status"] = "done"

@router.post("/api/send-command")
async def send_command(payload: CommandRequest, current_user = Depends(require_operator)):
    # Validazione blacklist di sicurezza dei comandi CLI (admin: bypass; operatori: da impostazione)
    blacklist_bypass = not is_command_safe(payload.command)
    if not command_allowed(payload.command, current_user):
        log_audit(f"Tentativo bloccato di esecuzione comando non sicuro '{payload.command}' su '{payload.ip}' dall'utente '{current_user.get('sub')}'.")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Comando non consentito per motivi di sicurezza (in blacklist)."
        )
    if blacklist_bypass:
        log_audit(f"Comando in blacklist '{payload.command}' consentito su '{payload.ip}' "
                  f"all'utente '{current_user.get('sub')}' {_bypass_note(current_user)}.")

    target_device = await asyncio.to_thread(assert_device_allowed, current_user,
                                            payload.ip, payload.tenant)
    if target_device:
        log_audit(f"Comando CLI '{payload.command}' richiesto su dispositivo '{payload.ip}' dall'utente '{current_user.get('sub')}' (One-Shot API).")
        # Dispositivo di una sede agent: il centrale non lo raggiunge via SSH.
        # Il comando passa dalla coda di relay e si attende (breve) l'esito
        # dell'agente, restituendo la stessa forma della via diretta.
        probe = await asyncio.to_thread(probe_manager.get_probe,
                                        target_device.get('Probe') or 'central')
        if probe and probe.get('mode') == 'agent':
            refusal = blacklist_bypass and probe_manager.change_refusal(probe['id'])
            if refusal:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=refusal)
            job = await asyncio.to_thread(
                probe_manager.enqueue_job, probe['id'], payload.ip, payload.command,
                requested_by=current_user.get('sub'),
                blacklist_bypass=blacklist_bypass)
            # L'attesa e' su asyncio, non su time.sleep: la rotta e' async, e
            # un'attesa sincrona qui terrebbe occupato per 90s uno dei ~40
            # thread condivisi da TUTTE le rotte sync dell'app.
            deadline = time.time() + 90       # l'agente fa polling (default 60s)
            while time.time() < deadline:
                await asyncio.sleep(2)
                j = await asyncio.to_thread(probe_manager.get_job, job['id'])
                if j and j['status'] in ('done', 'error'):
                    if j['status'] == 'done':
                        return {"status": "success", "output": j.get('result', '')}
                    return {"status": "error", "message": j.get('result', 'errore agente')}
            return {"status": "queued", "job_id": job['id'],
                    "message": "Comando accodato per la sede agent; esito non ancora "
                               "disponibile (consulta /api/command-jobs/{job_id})."}
        # Sessione SSH da 15-60s: fuori dal loop, o blocca l'intera app.
        res = await asyncio.to_thread(core_engine.send_custom_command,
                                      target_device, payload.command,
                                      bypass_blacklist=blacklist_bypass)
        return res
    raise HTTPException(status_code=404, detail="Dispositivo non presente in inventario")

@router.post("/api/bulk-command", dependencies=[Depends(require_tab("tab-devices"))])
def start_bulk_command(payload: BulkCommandRequest, current_user = Depends(require_operator)):
    """Avvia l'invio degli stessi comandi a più dispositivi (in background)."""
    commands = [c for c in (line.strip() for line in payload.commands.splitlines()) if c]
    if not commands:
        raise HTTPException(status_code=400, detail="Nessun comando fornito.")
    wanted = ([(p.ip, p.tenant) for p in payload.devices] if payload.devices is not None
              else [(ip, None) for ip in payload.ips])
    if not wanted:
        raise HTTPException(status_code=400, detail="Nessun dispositivo selezionato.")

    # Guard di sicurezza: nessun comando distruttivo, in qualsiasi modalità.
    for c in commands:
        if not is_bulk_command_allowed(c):
            log_audit(
                f"Invio massivo bloccato: comando distruttivo '{c}' richiesto "
                f"dall'utente '{current_user.get('sub')}'."
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Comando non consentito per motivi di sicurezza: '{c}'."
            )

    for ip, _tenant in wanted:
        if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
            raise HTTPException(status_code=400, detail=f"IP non valido: {ip}")

    # Scoping: tutti i target devono appartenere a sedi consentite. Resolved here
    # and handed to the job: looking them up again by IP alone sent the commands
    # to whichever tenant came last.
    resolved = [assert_device_allowed(current_user, ip, tenant) for ip, tenant in wanted]
    targets = [d for d in resolved if d]

    job_id = str(uuid.uuid4())
    with _bulk_jobs_lock:
        _bulk_jobs[job_id] = {
            "status":     "running",
            "results":    [],
            "progress":   0,
            "total":      len(targets),
            "started_at": time.time(),
            "owner":      current_user.get("sub"),
        }

    thread = threading.Thread(target=_run_bulk_job, args=(job_id, payload, targets), daemon=True)
    thread.start()

    log_audit(
        f"Invio comandi massivo avviato dall'utente '{current_user.get('sub')}' "
        f"(mode={payload.mode}, save={payload.save}, {len(commands)} comandi su "
        f"{len(targets)} dispositivi, job_id: {job_id})."
    )
    return {"job_id": job_id, "status": "started", "total": len(targets)}

@router.get("/api/bulk-command/{job_id}", dependencies=[Depends(require_tab("tab-devices"))])
def get_bulk_command_status(job_id: str, current_user = Depends(require_operator)):
    with _bulk_jobs_lock:
        # Elimina solo i job conclusi e vecchi (oltre 10 minuti).
        stale = [k for k, v in _bulk_jobs.items()
                 if v.get("status") != "running" and time.time() - v.get("started_at", 0) > 600]
        for k in stale:
            del _bulk_jobs[k]
        job = _bulk_jobs.get(job_id)

    # Another user's job answers exactly like a missing one: CLI output from
    # devices outside the caller's reach must not leak through a job_id.
    if not job or (job.get("owner") != current_user.get("sub")
                   and current_user.get("role") != "super_admin"):
        raise HTTPException(status_code=404, detail=f"Job '{job_id}' non trovato.")
    return {
        "status":   job["status"],
        "results":  job.get("results", []),
        "progress": job.get("progress", 0),
        "total":    job.get("total", 0),
    }

@router.post("/api/ws-token")
def get_ws_token(current_user = Depends(require_operator)):
    """Emette un token OTP monouso valido 30 secondi per aprire un WebSocket."""
    otp = _secrets.token_urlsafe(32)
    _ws_tokens[otp] = (current_user.get("sub"), time.time())
    return {"ws_token": otp}

def _ssh_failure_hint(exc, offer: "dict | None" = None) -> str:
    """Il messaggio che il terminale mostra a video, tradotto in una diagnosi.

    "Error reading SSH protocol banner" è il più fuorviante degli errori di
    paramiko: il TCP si apre e il dispositivo chiude senza presentarsi, quindi
    sembra un guasto di rete mentre la rete funziona. Su FortiOS è quasi sempre
    il lockout dell'amministratore dopo N login falliti
    (``admin-lockout-threshold``, 3 tentativi e 60 secondi di default): finché
    dura, ogni connessione dalla stessa sorgente muore così — comprese quelle
    con le credenziali giuste, il che rende impossibile capire l'accaduto dal
    solo testo di paramiko.
    """
    msg = str(exc) or type(exc).__name__
    if isinstance(exc, net_ssh.BastionAuthError):
        return (msg + "\r\n[Il dispositivo non e' stato contattato: la "
                "sessione si e' fermata al bastione. Correggi l'identita' "
                "del bastione nella scheda Sedi, non le credenziali del "
                "dispositivo in inventario.]")
    if isinstance(exc, paramiko.BadHostKeyException):
        return (msg + "\r\n[La chiave host SSH non e' quella registrata al "
                "primo collegamento. Puo' essere un apparato sostituito o "
                "riconfigurato, oppure qualcuno che si e' interposto sulla "
                "tratta. Se la sostituzione e' reale, avvia il triage "
                "dalla riga in inventario e conferma la nuova chiave.]")
    if offer and ssh_legacy.is_negotiation_failure(exc):
        return (msg + "\r\n[Nessun algoritmo in comune. L'apparato propone:\r\n"
                + ssh_legacy.describe_offer(offer) + "]")
    if "banner" in msg.lower():
        return (msg + "\r\n[Il dispositivo ha accettato la connessione e l'ha "
                "chiusa senza presentarsi: di norma sta rifiutando nuove "
                "sessioni SSH dopo una serie di login falliti (su FortiOS "
                "admin-lockout-threshold, 60s di default). Attendi che la "
                "finestra scada, poi verifica le credenziali in inventario.]")
    return msg


@router.websocket("/api/ws-terminal/{ip}")
async def ws_terminal(websocket: WebSocket, ip: str, tenant: str = ""):
    # The OTP arrives as the FIRST frame, not as a query parameter: a URL is
    # written verbatim into uvicorn's access log, journald, any reverse-proxy
    # log and the browser history, so a token carried there is a secret sitting
    # in plain text on disk. A frame is logged nowhere. This means accepting
    # the socket before knowing who is calling, so nothing is sent until the
    # frame is validated, and a client that never sends it is dropped.
    await websocket.accept()
    try:
        otp = await asyncio.wait_for(websocket.receive_text(), timeout=10)
    except (asyncio.TimeoutError, WebSocketDisconnect):
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await websocket.close(code=1008)
        return
    now = time.time()
    
    # Pulisce vecchi token scaduti (più vecchi di 30 secondi) per evitare accumulo in memoria
    expired = [k for k, v in list(_ws_tokens.items()) if now - v[1] > 30]
    for k in expired:
        _ws_tokens.pop(k, None)
        
    if not otp or otp not in _ws_tokens:
        await websocket.send_text(server_text("[Errore Autenticazione] Token OTP non valido o scaduto. Connessione rifiutata.\r\n"))
        await websocket.close(code=1008)
        return

    username_from_otp, timestamp = _ws_tokens.pop(otp)
    if now - timestamp > 30:
        await websocket.send_text(server_text("[Errore Autenticazione] Token OTP scaduto. Connessione rifiutata.\r\n"))
        await websocket.close(code=1008)
        return

    await websocket.send_text(server_text(f"[1/3] Risoluzione apparato e credenziali ({ip})...\r\n"))

    # L'OTP non passa da ``get_current_user``, quindi i controlli che quello fa
    # per le rotte HTTP vanno rifatti qui: un account cancellato ha ruolo None
    # e nessun gruppo, e la sola verifica di scope piu' sotto lo lascerebbe
    # passare proprio perche' la sua lista di sedi e' vuota.
    _role = user_manager.get_role(username_from_otp)
    if _role is None or user_manager.is_disabled(username_from_otp):
        await websocket.send_text(server_text("[Accesso Negato] Account non attivo.\r\n"))
        await websocket.close(code=1008)
        return

    # 1. The device, by (tenant, IP): the credentials sent are the ones of this
    # row, so the first match of a shared IP would hand them to another tenant.
    # Scoping: l'utente del token OTP deve poter gestire la sede del dispositivo
    try:
        device = assert_device_allowed({"sub": username_from_otp, "role": _role}, ip, tenant or None)
    except HTTPException as e:
        reason = ("Sede non consentita per il tuo profilo." if e.status_code == 403 else e.detail)
        await websocket.send_text(server_text(f"[Accesso Negato] {reason}\r\n"))
        await websocket.close(code=1008)
        return
    if not device:
        await websocket.send_text(server_text("[Errore] Dispositivo non trovato in inventario.\r\n"))
        await websocket.close()
        return

    # No credential resolvable (no identity on the row, none on the site): say
    # so and close. Letting it raise here would drop the socket with no reason
    # on screen, and the old fallback would have dialled the device with the
    # global admin account instead.
    try:
        username, password, _ = core_engine.get_device_credentials(device)
    except (core_engine.CredentialResolveError,
            core_engine.CredentialDecryptError) as e:
        await websocket.send_text(server_text(f"\r\n[Errore Credenziali] {e}\r\n"))
        await websocket.close(code=1008)
        return

    # Porta e trasporto dichiarati in inventario, dalla stessa funzione che usa
    # il triage: qui la porta era fissa a 22 (default di paramiko), quindi un
    # device su porta non standard era raggiungibile dal triage e non dal
    # terminale — la stessa credenziale, due esiti diversi.
    cli_kind, ssh_port = core_engine.get_cli_transport(device)
    if cli_kind != 'ssh':
        # Puntare paramiko a una porta Telnet darebbe di nuovo l'errore
        # "banner", cioè il sintomo meno leggibile per la causa più banale.
        await websocket.send_text(server_text(
            f"\r\n[Errore] Il dispositivo dichiara il trasporto CLI "
            f"'{cli_kind}': il terminale interattivo supporta solo SSH.\r\n"))
        await websocket.close()
        return

    await websocket.send_text(server_text(f"[2/3] Connessione SSH a {username}@{ip}:{ssh_port}...\r\n"))

    # Same bastion hop, and same check of who answers, as every netmiko session
    # (core/net_ssh.py): paramiko here is raw.
    try:
        probe, key_scope = await asyncio.to_thread(
            net_ssh.host_key_scope, ip, ssh_port, device.get("Group"))
    except Exception as e:
        with contextlib.suppress(WebSocketDisconnect):
            await websocket.send_text(server_text(f"\r\n[Errore Connessione] {_ssh_failure_hint(e)}\r\n"))
            await websocket.close()
        return

    client = paramiko.SSHClient()
    _prepare_host_keys(client, key_scope)
    connected = False

    # paramiko e' bloccante: chiamarlo diretto qui fermerebbe l'event loop —
    # e con esso ogni altra rotta async — per tutto il timeout di connessione.
    def _ssh_connect(pwd):
        # Same SHA-1 fallback as every netmiko session (core/ssh_legacy.py).
        ssh_legacy.with_fallback(lambda extra: client.connect(
            ip, port=ssh_port, username=username, password=pwd,
            look_for_keys=False, allow_agent=False, timeout=10,
            disabled_algorithms=extra,
            transport_factory=ssh_legacy.OfferTransport,
            sock=net_ssh.jump_channel(probe, ip, ssh_port) if probe else None), ip)

    try:
        # 2. Primo tentativo di connessione invisibile
        await asyncio.to_thread(_ssh_connect, password)
        connected = True
    except paramiko.AuthenticationException:
        # 3. L'autenticazione è fallita! Chiediamo la password manualmente nel terminale
        await websocket.send_text(server_text(f"\r\n[Errore Autenticazione] Credenziali non valide per l'utente '{username}'.\r\n"))
        await websocket.send_text(server_text(f"Inserisci la password per {username}@{ip}: "))
        
        # Buffer temporaneo per leggere la digitazione dell'utente
        manual_password = ""
        while True:
            try:
                data = await websocket.receive_text()
                if data in ("\r", "\n"):
                    await websocket.send_text(server_text("\r\n[Ritentando connessione...]\r\n"))
                    break
                elif data == "\x7f": # Gestione del tasto backspace
                    manual_password = manual_password[:-1]
                else:
                    manual_password += data
            except WebSocketDisconnect:
                return

        # 4. Secondo tentativo con la password appena digitata
        try:
            await asyncio.to_thread(_ssh_connect, manual_password)
            connected = True
        except Exception as e:
            with contextlib.suppress(WebSocketDisconnect):
                await websocket.send_text(server_text(f"\r\n[Accesso Negato] {_ssh_failure_hint(e)}\r\n"))
                await websocket.close()
            return

    except Exception as e:
        # The browser may already be gone: send_text on a closed socket
        # raises WebSocketDisconnect out of the endpoint, which uvicorn
        # then logs as an unhandled ASGI exception.
        with contextlib.suppress(WebSocketDisconnect):
            offer = getattr(getattr(client, "_transport", None), "remote_offer", None)
            await websocket.send_text(server_text(f"\r\n[Errore Connessione] {_ssh_failure_hint(e, offer)}\r\n"))
            await websocket.close()
            return

    # 5. Connessione riuscita, apriamo la shell interattiva!
    if connected:
        await websocket.send_text(server_text(f"[3/3] Allocazione shell PTY... [Pronto]\r\n\r\n"))
        chan = client.invoke_shell()
        chan.settimeout(0.0)

        # Task per inviare tasti dal Web allo Switch.
        # Applica la stessa blacklist di /api/send-command: i tasti vengono inoltrati
        # per l'echo, ma la riga digitata viene bufferizzata e, all'Invio, se contiene
        # un comando pericoloso, la riga viene annullata (Ctrl-U) invece di essere eseguita.
        async def ws_to_ssh():
            line_buf = ""
            try:
                while True:
                    data = await websocket.receive_text()
                    for ch in data:
                        if ch in ("\r", "\n"):
                            _cmd = line_buf.strip()
                            _ws_user = {"role": _role, "sub": username_from_otp}
                            if _cmd and not command_allowed(_cmd, _ws_user):
                                # Annulla la riga sullo switch (kill-line) e avvisa
                                chan.send(b"\x15")
                                await websocket.send_text(server_text(
                                    "\r\n[Comando bloccato] Operazione non consentita "
                                    "per motivi di sicurezza (in blacklist).\r\n"
                                ))
                                log_audit(
                                    f"Comando da terminale bloccato per blacklist "
                                    f"('{_cmd}') su '{ip}' "
                                    f"dall'utente '{username_from_otp}'."
                                )
                                line_buf = ""
                                continue
                            if _cmd and not is_command_safe(_cmd):
                                log_audit(
                                    f"Comando da terminale in blacklist ('{_cmd}') "
                                    f"consentito su '{ip}' all'utente "
                                    f"'{username_from_otp}' {_bypass_note(_ws_user)}."
                                )
                            line_buf = ""
                            chan.send(ch.encode("utf-8"))
                        elif ch in ("\x7f", "\x08"):  # backspace
                            line_buf = line_buf[:-1]
                            chan.send(ch.encode("utf-8"))
                        elif ch == "\x03":  # Ctrl-C annulla la riga corrente
                            line_buf = ""
                            chan.send(ch.encode("utf-8"))
                        else:
                            line_buf += ch
                            chan.send(ch.encode("utf-8"))
            except WebSocketDisconnect:
                pass
            except Exception as e:
                logging.warning(f"Terminale WS ({ip}): pompa web→ssh terminata: {e}")

        # Task per leggere lo schermo dello Switch verso il Web
        async def ssh_to_ws():
            try:
                while True:
                    if chan.recv_ready():
                        data = chan.recv(1024).decode('utf-8', errors='ignore')
                        await websocket.send_text(data)
                    await asyncio.sleep(0.01) # Previene il blocco del thread
            except Exception as e:
                logging.warning(f"Terminale WS ({ip}): pompa ssh→web terminata: {e}")

        # Avviamo i listener in parallelo
        task1 = asyncio.create_task(ws_to_ssh())
        task2 = asyncio.create_task(ssh_to_ws())
        
        # Aspettiamo che la connessione cada o il WebSocket venga chiuso
        done, pending = await asyncio.wait([task1, task2], return_when=asyncio.FIRST_COMPLETED)
        
        for task in pending:
            task.cancel()
        
        client.close()
        try:
            await websocket.close()
        except Exception:
            pass  # gia' chiuso dal client: nulla da fare

