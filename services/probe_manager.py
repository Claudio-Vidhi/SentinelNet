# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Gestione delle SONDE (come si raggiunge un dispositivo): centrale, agente, bastion.

Ogni sonda ha una modalità:
  - "central": il SentinelNet centrale raggiunge i dispositivi remoti
    direttamente tramite il routing VPN esistente (nessun processo remoto).
  - "agent":   un processo agente leggero gira nella sede remota, si connette
    IN USCITA verso il centrale (HTTPS) e vi spinge inventario, MAC e stato;
    il centrale gli inoltra comandi CLI tramite una coda di job.
  # - "jump": the central reaches remote devices through an SSH bastion
  #   (jump_host/jump_port/jump_identity below); no token, no agent process.
  #   The tunnel itself is built on top of this data model in a later task.

Le sonde sono persistite in probes.json (come user_manager/inventory_manager).
Il token per-sonda è generato una sola volta e memorizzato SOLO come hash
SHA-256: il valore in chiaro è mostrato all'admin al momento della creazione /
rigenerazione e non è più recuperabile.

La coda dei job di comando (relay CLI centrale -> agente) usa SQLite, come
mac_history, così sopravvive ai riavvii del processo.
"""
import os
import json
import time
import uuid
import hashlib
import secrets
import sqlite3
import threading
from typing import Optional

from core import data_config

PROBES_JSON = data_config.get_path("probes.json")
JOBS_DB = data_config.get_path("agent_jobs.db")

DEFAULT_PROBE_ID = "central"
VALID_MODES = ("central", "agent", "jump")

_lock = threading.RLock()
_jobs_lock = threading.Lock()
_jobs_init_done = False


# --- Persistenza probes.json ---

def _default_probes() -> dict:
    return {
        DEFAULT_PROBE_ID: {
            "id": DEFAULT_PROBE_ID,
            "name": "Central",
            "mode": "central",
            "token_hash": None,
            "created": time.time(),
            "last_seen": None,
            "unlocated_devices": 0,
        }
    }


def _load() -> dict:
    if not os.path.exists(PROBES_JSON):
        data = _default_probes()
        _save(data)
        return data
    try:
        with open(PROBES_JSON, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("formato non valido")
    except Exception:
        data = _default_probes()
        _save(data)
        return data
    # Il sito di default 'central' deve esistere sempre.
    if DEFAULT_PROBE_ID not in data:
        data[DEFAULT_PROBE_ID] = _default_probes()[DEFAULT_PROBE_ID]
    return data


def _save(data: dict) -> None:
    # Holds the agent probe token hashes: restrict=True tightens the temp copy
    # before the rename, same order as the key store and users.json.
    data_config.atomic_write(PROBES_JSON, data, restrict=True)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _slugify(name: str) -> str:
    import re
    slug = re.sub(r"[^a-z0-9]+", "-", (name or "").strip().lower()).strip("-")
    return slug or "probe"


def _public(probe: dict) -> dict:
    """Copia del sito senza l'hash del token (aggiunge has_token)."""
    from services import location_manager  # local: location_manager imports us
    d = {k: v for k, v in probe.items() if k != "token_hash"}
    d["has_token"] = bool(probe.get("token_hash"))
    # Subnets belong to locations now; a probe's are those of the locations
    # whose default probe it is (spec 2026-10-09 organizations-locations).
    d["subnets"] = location_manager.probe_subnets(probe.get("id"))
    d["unlocated_devices"] = int(probe.get("unlocated_devices", 0))
    return d


def record_unlocated_device(probe_id: str, count: int = 1) -> None:
    with _lock:
        data = _load()
        probe = data.get(probe_id)
        if probe:
            probe["unlocated_devices"] = int(probe.get("unlocated_devices", 0)) + count
            _save(data)


def _validate_jump(values: dict) -> dict:
    """Normalize and check the bastion fields of a 'jump' probe."""
    host = (values.get("jump_host") or "").strip()
    if not host:
        raise ValueError("Un sito 'jump' richiede jump_host.")
    identity = (values.get("jump_identity") or "").strip()
    if not identity:
        raise ValueError("Un sito 'jump' richiede jump_identity.")
    raw_port = values.get("jump_port")
    if raw_port is None or raw_port == "":
        port = 22
    else:
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            raise ValueError("jump_port non valida.")
    if not (1 <= port <= 65535):
        raise ValueError("jump_port non valida.")
    # Default identity for the DEVICES behind the bastion, distinct from the
    # bastion's own login. Optional: a device row may still name its own
    # identity, which wins. Empty means "no probe default", and the caller
    # falls back to the global admin credentials.
    device_identity = (values.get("device_identity") or "").strip()
    return {"jump_host": host, "jump_port": port, "jump_identity": identity,
            "device_identity": device_identity}


# --- CRUD siti ---

def list_probes() -> list:
    with _lock:
        return [_public(s) for s in _load().values()]


def get_probe(probe_id: str):
    with _lock:
        s = _load().get(probe_id)
        return _public(s) if s else None


def has_direct_path(probe_id: Optional[str]) -> bool:
    """True when the central has a direct IP path to this probe's devices.

    False for the two modes where the central is not meant to touch the
    devices itself:

    * 'jump' — reached exclusively through an SSH tunnel we initiate, so
      neither ICMP nor a raw TCP connect from the central arrives;
    * 'agent' — the probe agent owns the devices and connects outbound to the
      central. A direct probe contradicts the mode's whole premise (no
      inbound path required, credentials kept at the probe) and, wherever the
      network happens to route anyway, it lands on the customer's firewall as
      denied ICMP/SSH coming from the central.

    Callers use it to SKIP a direct probe, never to report the device as
    down: the state is "not measurable". For an agent probe the real status
    arrives from the agent's own pushes.

    A probe id the central does not know returns True, and that is what keeps
    the agent itself working: the agent runs this same code over its local
    inventory, and its own probes.json has no entry for the probe it serves.
    """
    # The stored mode only, not get_probe(): its _public() also reads the
    # locations from the database, and callers ask once per device.
    with _lock:
        probe = _load().get(probe_id or "")
    return not (probe and probe.get("mode") in ("jump", "agent"))


def is_agent_probe(probe_id: Optional[str]) -> bool:
    """True when this probe's devices belong to a probe agent.

    Distinct from ``not has_direct_path``: for a jump probe the central still
    performs the operation, tunnelled through the bastion, so callers there
    only skip the pre-probe. For an agent probe the central must not perform
    it at all — the agent does, and the job queue is how the request reaches
    it. Same "unknown probe means no" rule as above, so the agent's own local
    runs are unaffected.
    """
    probe = get_probe(probe_id or "")
    return bool(probe and probe.get("mode") == "agent")


def create_probe(name: str, mode: str, **kwargs):
    """Crea una sonda. Ritorna (probe_pubblico, token_in_chiaro|None).
    Per i siti in modalità 'agent' viene generato un token (mostrato una volta).
    # For 'jump' probes, kwargs carries jump_host/jump_port/jump_identity
    # (validated by _validate_jump) and no token is generated."""
    name = (name or "").strip()
    if not name:
        raise ValueError("Il nome del sito è obbligatorio.")
    if mode not in VALID_MODES:
        raise ValueError(f"Modalità non valida: {mode}")
    jump_fields = _validate_jump(kwargs) if mode == "jump" else {}
    with _lock:
        data = _load()
        base = _slugify(name)
        probe_id = base
        while probe_id in data:
            probe_id = f"{base}-{uuid.uuid4().hex[:4]}"
        token_plain = None
        token_hash = None
        if mode == "agent":
            token_plain = secrets.token_urlsafe(32)
            token_hash = _hash_token(token_plain)
        data[probe_id] = {
            "id": probe_id,
            "name": name,
            "mode": mode,
            "token_hash": token_hash,
            "created": time.time(),
            "last_seen": None,
            "bastion_verified_ts": None,
            **jump_fields,
        }
        _save(data)
        return _public(data[probe_id]), token_plain


def set_probe_flow_status(probe_id: str, active: bool) -> bool:
    with _lock:
        data = _load()
        probe = data.get(probe_id)
        if not probe:
            return False
        probe["flow_active"] = bool(active)
        _save(data)
        return True


_BASTION_LINK = ("jump_host", "jump_port", "jump_identity")


def update_probe(probe_id: str, name=None, mode=None, **kwargs) -> bool:
    with _lock:
        data = _load()
        probe = data.get(probe_id)
        if not probe:
            return False
        if isinstance(name, dict):
            kwargs.update(name)
            name = kwargs.pop("name", None)
            mode = kwargs.pop("mode", mode)
            kwargs.pop("subnets", None)
        if name is not None and isinstance(name, str) and name.strip():
            probe["name"] = name.strip()
        if mode is not None:
            if mode not in VALID_MODES:
                raise ValueError(f"Modalità non valida: {mode}")
            probe["mode"] = mode
            # Passando a 'central' il token non serve più.
            if mode == "central":
                probe["token_hash"] = None
        # If the resulting mode is 'jump', validate the bastion fields (existing
        # values merged with any incoming kwargs) before the generic passthrough
        # below can write an invalid jump probe.
        if probe["mode"] == "jump":
            before = tuple(probe.get(k) for k in _BASTION_LINK)
            probe.update(_validate_jump({**probe, **kwargs}))
            # A verification vouches for one bastion: pointing the probe at
            # another host, port or login makes it unverified again.
            if tuple(probe.get(k) for k in _BASTION_LINK) != before:
                probe["bastion_verified_ts"] = None
            kwargs = {k: v for k, v in kwargs.items()
                      if k not in ("jump_host", "jump_port", "jump_identity",
                                   "device_identity")}
        for k, v in kwargs.items():
            probe[k] = v
        _save(data)
        return True


def delete_probe(probe_id: str) -> bool:
    if probe_id == DEFAULT_PROBE_ID:
        return False
    with _lock:
        data = _load()
        if probe_id not in data:
            return False
        del data[probe_id]
        _save(data)
        return True


def regenerate_token(probe_id: str):
    """Rigenera il token di un sito agent. Ritorna il token in chiaro o None."""
    with _lock:
        data = _load()
        probe = data.get(probe_id)
        if not probe or probe.get("mode") != "agent":
            return None
        token_plain = secrets.token_urlsafe(32)
        probe["token_hash"] = _hash_token(token_plain)
        _save(data)
        return token_plain


def touch_last_seen(probe_id: str) -> None:
    with _lock:
        data = _load()
        probe = data.get(probe_id)
        if probe:
            probe["last_seen"] = time.time()
            _save(data)


def mark_bastion_verified(probe_id: str) -> bool:
    """Record that the probe's bastion answered a test with a confirmed key."""
    with _lock:
        data = _load()
        probe = data.get(probe_id)
        if not probe:
            return False
        probe["bastion_verified_ts"] = time.time()
        _save(data)
        return True


# --- Autenticazione agente (token per-sede, separata dal JWT utente) ---

def authenticate(token: Optional[str] = None) -> Optional[str]:
    """Ritorna l'id del sito agent il cui token corrisponde, altrimenti None."""
    if not token:
        return None
    h = _hash_token(token)
    with _lock:
        for probe in _load().values():
            if probe.get("mode") == "agent" and probe.get("token_hash") \
                    and secrets.compare_digest(probe["token_hash"], h):
                return probe["id"]
    return None


# --- Coda dei job di comando (relay CLI centrale -> agente), SQLite ---

def _connect():
    conn = sqlite3.connect(JOBS_DB, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


VALID_JOB_KINDS = ("cli", "rest", "triage")

# Percorsi REST che l'agente può eseguire per conto del centrale.
#
# Il relay esiste perché in modalità agent il centrale non raggiunge gli
# apparati, e le domande più utili di una diagnosi (quale policy matcherebbe,
# quali sessioni, quale rotta, il tunnel è su?) non hanno un equivalente CLI
# affidabile — ``policy_lookup`` non ne ha proprio uno.
#
# La lista è il confine di autorità: senza, un token di sede diventerebbe
# accesso arbitrario alle API di ogni apparato della sede, e la separazione fra
# piano agente e piano apparato (roadmap §2) sparirebbe. Sola LETTURA:
# ``monitor/`` e ``log/``. Mai ``cmdb/`` (scrive configurazione), mai
# ``config-script/upload``. Vedi ADR-0008.
REST_RELAY_ALLOWLIST = (
    "monitor/firewall/policy-lookup",
    "monitor/firewall/session",
    "monitor/firewall/policy",
    "monitor/router/ipv4",
    "monitor/vpn/ipsec",
    "monitor/network/arp",
    "monitor/system/interface",
    "monitor/system/status",
    "log/*/traffic/forward",
)


def rest_path_allowed(path: str) -> bool:
    """Il percorso REST è fra quelli che l'agente può eseguire.

    Applicata DUE volte di proposito: dal centrale quando accoda il job, e
    dall'agente prima di eseguirlo. La seconda non è ridondante — il modello
    della modalità agent è che le credenziali restino nella sede anche se il
    centrale viene compromesso, e un centrale compromesso che detta percorsi
    arbitrari annullerebbe proprio quella garanzia.
    """
    import fnmatch

    p = (path or "").strip().lstrip("/")
    if not p or ".." in p or "://" in p:
        return False
    return any(fnmatch.fnmatchcase(p, pat) for pat in REST_RELAY_ALLOWLIST)


def _init_jobs():
    global _jobs_init_done
    with _jobs_lock:
        if _jobs_init_done:
            return
        with _connect() as c:
            c.execute("""
                CREATE TABLE IF NOT EXISTS command_jobs (
                    id           TEXT PRIMARY KEY,
                    probe_id      TEXT NOT NULL,
                    device_ip    TEXT NOT NULL,
                    command      TEXT NOT NULL,
                    status       TEXT NOT NULL DEFAULT 'pending',
                    result       TEXT DEFAULT '',
                    requested_by TEXT DEFAULT '',
                    created      REAL NOT NULL,
                    updated      REAL NOT NULL
                )
            """)
            c.execute("CREATE INDEX IF NOT EXISTS ix_jobs_probe ON command_jobs(probe_id, status)")
            # Migrazione in avanti: i job esistenti sono tutti CLI, ed è il
            # default giusto — un agente vecchio che riceve solo 'cli' continua
            # a funzionare senza sapere che 'rest' esiste.
            cols = {r["name"] for r in c.execute("PRAGMA table_info(command_jobs)")}
            if "kind" not in cols:
                c.execute("ALTER TABLE command_jobs ADD COLUMN kind TEXT NOT NULL DEFAULT 'cli'")
            # La decisione di autorizzazione presa dal centrale viaggia col
            # job: senza, l'agente la rideduce e nega un bypass che era stato
            # concesso e messo in audit. Default 0 = nessun bypass, che e' il
            # valore giusto per i job esistenti e per chi non lo passa.
            if "blacklist_bypass" not in cols:
                c.execute("ALTER TABLE command_jobs "
                          "ADD COLUMN blacklist_bypass INTEGER NOT NULL DEFAULT 0")
        _jobs_init_done = True


def change_refusal(probe_id: str) -> Optional[str]:
    """Why an agent would refuse a configuration change, said before queuing
    it (ADR-0009 §6), or None. The agent's own check stays the boundary: this
    only answers early with what the agent reported in its heartbeat."""
    pol = (get_probe(probe_id) or {}).get("agent_policy") or {}
    if pol.get("state") in (None, "", "none"):
        # An agent too old to report a policy would still honour the bypass:
        # refusing here is the only enforcement it has.
        return ("L'agente della sonda non riporta una policy locale (versione precedente "
                "all'ADR-0009): aggiornalo prima di inviare modifiche.")
    if not pol.get("change"):
        return ("La policy locale dell'agente non concede modifiche su nessun apparato "
                "('change' in device_policy.json, da configurare in sede).")
    return None


def enqueue_job(probe_id: str, device_ip: str, command: str,
                requested_by: str = "", kind: str = "cli",
                blacklist_bypass: bool = False) -> dict:
    """Accoda un lavoro per l'agente della sede.

    ``kind='cli'``: ``command`` è il comando da eseguire in SSH.
    ``kind='rest'``: ``command`` è un JSON ``{"path": ..., "params": {...}}``
    e il percorso deve stare nell'allowlist.

    ``blacklist_bypass``: la blacklist CLI è già stata valutata e bypassata
    dal centrale (M-1, bypass in audit). Allarga SOLO la blacklist: l'agente
    riverifica l'allowlist REST comunque, ed è il punto di ADR-0008.
    """
    if kind not in VALID_JOB_KINDS:
        raise ValueError(f"Tipo di job non valido: {kind}")
    if kind == "rest":
        try:
            spec = json.loads(command)
        except (TypeError, ValueError):
            raise ValueError("Job REST: 'command' deve essere un JSON valido.")
        if not rest_path_allowed(spec.get("path", "")):
            raise ValueError(
                f"Percorso REST non consentito nel relay: {spec.get('path')!r}. "
                f"Consentiti (sola lettura): {', '.join(REST_RELAY_ALLOWLIST)}")
    _init_jobs()
    job_id = uuid.uuid4().hex
    now = time.time()
    with _jobs_lock, _connect() as c:
        c.execute("""INSERT INTO command_jobs
                     (id, probe_id, device_ip, command, kind, blacklist_bypass,
                      status, result, requested_by, created, updated)
                     VALUES (?,?,?,?,?,?, 'pending', '', ?, ?, ?)""",
                   (job_id, probe_id, device_ip, command, kind,
                    1 if blacklist_bypass else 0, requested_by, now, now))
    res = get_job(job_id)
    return res if res is not None else {}


def get_job(job_id: str):
    _init_jobs()
    with _jobs_lock, _connect() as c:
        row = c.execute("SELECT * FROM command_jobs WHERE id=?", (job_id,)).fetchone()
    return dict(row) if row else None


def claim_pending_jobs(probe_id: str, limit: int = 20) -> list:
    """Restituisce i job 'pending' del sito marcandoli 'running' (chiamata
    dall'agente in polling). Operazione atomica sotto lock."""
    _init_jobs()
    now = time.time()
    with _jobs_lock, _connect() as c:
        rows = c.execute(
            "SELECT * FROM command_jobs WHERE probe_id=? AND status='pending' "
            "ORDER BY created ASC LIMIT ?", (probe_id, limit)).fetchall()
        jobs = [dict(r) for r in rows]
        for j in jobs:
            c.execute("UPDATE command_jobs SET status='running', updated=? WHERE id=?",
                      (now, j["id"]))
            j["status"] = "running"
    return jobs


def complete_job(job_id: str, probe_id: str, status: str, result: str) -> bool:
    """Registra l'esito di un job (chiamata dall'agente). Verifica che il job
    appartenga al sito che lo dichiara concluso."""
    _init_jobs()
    if status not in ("done", "error"):
        status = "done"
    now = time.time()
    with _jobs_lock, _connect() as c:
        cur = c.execute(
            "UPDATE command_jobs SET status=?, result=?, updated=? WHERE id=? AND probe_id=?",
            (status, result or "", now, job_id, probe_id))
        return cur.rowcount > 0


def find_recent_rest_result(probe_id: str, device_ip: str, path: str,
                            max_age_s: int = 300):
    """Ultimo job REST concluso per quell'apparato e quel percorso, se recente.

    L'agente esegue in polling (default 60s): una richiesta sincrona non può
    aspettarlo. Il referto quindi accoda e torna subito; alla chiamata
    successiva questo recupera il risultato ormai pronto. ``max_age_s`` evita
    di spacciare per attuale la risposta di mezz'ora fa.

    Ritorna il job (dict) oppure ``None``.
    """
    _init_jobs()
    cutoff = time.time() - max_age_s
    with _jobs_lock, _connect() as c:
        rows = c.execute(
            """SELECT * FROM command_jobs
               WHERE probe_id=? AND device_ip=? AND kind='rest'
                 AND status IN ('done','error') AND updated >= ?
               ORDER BY updated DESC LIMIT 20""",
            (probe_id, device_ip, cutoff)).fetchall()
    for row in rows:
        try:
            if json.loads(row["command"]).get("path") == path:
                return dict(row)
        except (TypeError, ValueError):
            continue
    return None


def has_pending_rest_job(probe_id: str, device_ip: str, path: str) -> bool:
    """Un job identico è già in coda o in esecuzione: non se ne accoda un
    altro a ogni apertura del referto."""
    _init_jobs()
    with _jobs_lock, _connect() as c:
        rows = c.execute(
            """SELECT command FROM command_jobs
               WHERE probe_id=? AND device_ip=? AND kind='rest'
                 AND status IN ('pending','running')""",
            (probe_id, device_ip)).fetchall()
    for row in rows:
        try:
            if json.loads(row["command"]).get("path") == path:
                return True
        except (TypeError, ValueError):
            continue
    return False


def has_pending_triage_job(probe_id: str, device_ip: str) -> bool:
    """Un job di triage per questo apparato e' gia' in coda o in esecuzione.

    Senza, un agente offline vede la coda crescere senza limite a ogni
    richiesta di triage sul gruppo, ed esegue ogni copia accodata al polling
    successivo."""
    _init_jobs()
    with _jobs_lock, _connect() as c:
        row = c.execute(
            """SELECT 1 FROM command_jobs
               WHERE probe_id=? AND device_ip=? AND kind='triage'
                 AND status IN ('pending','running') LIMIT 1""",
            (probe_id, device_ip)).fetchone()
    return row is not None


def list_jobs(probe_id: Optional[str] = None, limit: int = 100) -> list:
    _init_jobs()
    with _jobs_lock, _connect() as c:
        if probe_id:
            rows = c.execute("SELECT * FROM command_jobs WHERE probe_id=? "
                             "ORDER BY created DESC LIMIT ?", (probe_id, limit)).fetchall()
        else:
            rows = c.execute("SELECT * FROM command_jobs ORDER BY created DESC LIMIT ?",
                             (limit,)).fetchall()
    return [dict(r) for r in rows]
