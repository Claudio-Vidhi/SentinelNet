# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
import functools
import json
import logging
import os
import csv
import re
import sqlite3
import threading
import time
from contextlib import closing
from typing import Any, Dict, Optional, Tuple
from security import crypto_vault
from core import data_config
from services import inventory_store

logger = logging.getLogger(__name__)

_DEFAULT_HOSTS_CSV = data_config.get_path("network_hosts.csv")
_DEFAULT_VERSION_DATA_FILE = data_config.get_path("detected_versions.json")
_DEFAULT_VENDORS_FILE = data_config.get_path("vendors.json")

HOSTS_CSV = _DEFAULT_HOSTS_CSV
VERSION_DATA_FILE = _DEFAULT_VERSION_DATA_FILE
VENDORS_FILE = _DEFAULT_VENDORS_FILE

def get_hosts_csv() -> str:
    if HOSTS_CSV != _DEFAULT_HOSTS_CSV:
        return HOSTS_CSV
    return data_config.get_path("network_hosts.csv")

def inventory_db_path() -> str:
    # ponytail: derived from the hosts path instead of its own constant. The
    # agent and ~170 test files already pin get_hosts_csv() to a directory;
    # they get their own database there without a second thing to patch.
    return os.path.join(os.path.dirname(get_hosts_csv()), "inventory.db")


def _db():
    return closing(inventory_store.connect(inventory_db_path()))

def get_vendors_file() -> str:
    if VENDORS_FILE != _DEFAULT_VENDORS_FILE:
        return VENDORS_FILE
    return data_config.get_path("vendors.json")

IP_PATTERN = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")

# --- Trasporti per-device (§11.6) ---
# Protocolli di connessione dichiarabili per apparato e relativa porta di
# default (null nella mappa = usa questa porta di default del protocollo).
# tcp/udp: protocolli generici senza porta di default, la sceglie l'utente.
ALLOWED_TRANSPORTS = ("ssh", "telnet", "netconf", "restconf", "tcp", "udp", "manual")
TRANSPORT_DEFAULT_PORTS = {"ssh": 22, "telnet": 23, "netconf": 830, "restconf": 443}


def parse_transports(device) -> dict:
    """Ritorna la mappa trasporti dichiarati {protocollo: porta|None} di un
    device. Inventari legacy senza colonna 'Transports': sintetizza uno
    ssh-only {'ssh': <SSH Port>|22} per retrocompatibilità."""
    raw = device.get('Transports') if isinstance(device, dict) else None
    if raw:
        try:
            data = json.loads(raw) if isinstance(raw, str) else raw
        except Exception:
            data = None
        if isinstance(data, dict):
            out = {k: v for k, v in data.items() if k in ALLOWED_TRANSPORTS}
            if out:
                return out
    # Legacy: ssh-only derivato dalla colonna 'SSH Port'.
    try:
        p = int(str(device.get('SSH Port') or '').strip() or 22)
    except (ValueError, AttributeError):
        p = 22
    return {"ssh": p}


# Each port costs one TCP connect per monitor cycle per device.
MAX_SERVICE_PORTS = 16


def normalize_service_ports(value) -> str:
    """'22, 3389 443' -> '22,443,3389'. Empty = no service checks.
    Raises ValueError on a non-numeric or out-of-range port."""
    ports = set()
    for tok in re.split(r"[\s,;]+", str(value or "").strip()):
        if not tok:
            continue
        if not tok.isdigit() or not (1 <= int(tok) <= 65535):
            raise ValueError(f"Porta di servizio non valida: '{tok}'.")
        ports.add(int(tok))
    if len(ports) > MAX_SERVICE_PORTS:
        raise ValueError(f"Troppe porte di servizio (max {MAX_SERVICE_PORTS}).")
    return ",".join(str(p) for p in sorted(ports))


def service_ports(device) -> list:
    """The TCP ports the monitor checks on this device (stored normalized)."""
    raw = (device.get("Service Ports") or "") if isinstance(device, dict) else ""
    return [int(p) for p in raw.split(",") if p.isdigit()]


def is_manual(device) -> bool:
    """A device SentinelNet never connects to: its config is uploaded by hand
    (services/manual_config.py), and nothing opens a session or a probe to it."""
    return "manual" in parse_transports(device)


def _validate_transports(transports):
    """Valida/normalizza una mappa {protocollo: porta|None}. Lancia ValueError
    (messaggi in italiano) su chiave o porta non valide. None => None."""
    if transports is None:
        return None
    if not isinstance(transports, dict):
        raise ValueError("Trasporti non validi: atteso un oggetto protocollo→porta.")
    clean = {}
    for proto, port in transports.items():
        if proto not in ALLOWED_TRANSPORTS:
            raise ValueError(f"Protocollo di trasporto non supportato: '{proto}'.")
        if proto == "manual":
            # Nothing reaches a manual device, so a port would mean nothing.
            clean[proto] = None
            continue
        if port is None or port == "":
            clean[proto] = None
            continue
        try:
            p = int(port)
        except (TypeError, ValueError):
            raise ValueError(f"Porta non valida per il protocollo '{proto}': {port}.")
        if not (1 <= p <= 65535):
            raise ValueError(f"Porta non valida per il protocollo '{proto}': {port}.")
        clean[proto] = p
    # Paired with a real transport, a device would be both reached and not.
    if "manual" in clean and len(clean) > 1:
        raise ValueError("Il trasporto 'manual' non si combina con altri protocolli.")
    return clean

# Lock rientrante che serializza le sequenze read-modify-write sui file di stato
# condivisi (CSV inventario e JSON versioni/gruppi). Necessario perché il triage
# e la scansione subnet eseguono fino a 50 worker concorrenti che altrimenti
# sovrascriverebbero gli aggiornamenti reciproci (lost update).
AGENT_MODE = False
_io_lock = threading.RLock()

def safe_json_write(filepath: str, data: dict):
    """Scrittura atomica: alias storico di data_config.atomic_write.

    Il nome resta perche' lo usano una dozzina di chiamanti qui piu'
    identity_manager e snmp_defaults; l'implementazione e' una sola.
    indent=4 e' il formato con cui questi file sono sempre stati scritti.
    """
    data_config.atomic_write(filepath, data, indent=4)

def get_all_groups():
    with _db() as conn:
        return inventory_store.read_orgs(conn)

def save_groups(groups_dict):
    with _db() as conn:
        inventory_store.write_orgs(conn, groups_dict)

# --- Lettura tollerante di un CSV di inventario ---
# Vive qui e non nel router perché la usano due chiamanti: l'import CSV di
# central (routers/inventory.py) e il salvataggio dell'inventario remoto
# dell'agente di sede (services/probe_agent.py), che gira senza FastAPI.

# Intestazioni accettate per ciascun campo. Un CSV di inventario viene quasi
# sempre da un foglio di calcolo passato di mano in mano, e arriva con
# maiuscole diverse, underscore al posto degli spazi o le colonne tradotte.
# Rifiutarlo per questo significa che l'utente deve indovinare la grafia esatta
# leggendo un riquadro di esempio: e' il motivo per cui l'import "non funziona".
_CSV_ALIASES: Dict[str, str] = {
    "ip": "IP", "indirizzo": "IP", "indirizzoip": "IP", "host": "IP",
    "mgmtip": "IP", "ipaddress": "IP",
    "username": "Username", "user": "Username", "utente": "Username",
    "login": "Username",
    "password": "Password", "pass": "Password", "pwd": "Password",
    "enablesecret": "Enable Secret", "enable": "Enable Secret",
    "secret": "Enable Secret", "enablepassword": "Enable Secret",
    "hostname": "Hostname", "nome": "Hostname", "name": "Hostname",
    "device": "Hostname", "nomeapparato": "Hostname",
    # Two distinct concepts, not synonyms:
    #   Group  = tenant, the RBAC boundary: who sees what.
    #   Probe  = how the device is reached: 'central', an agent probe or a
    #            bastion probe.
    # The pre-0.52 spelling is the column's name before the rename: an old export must
    # reimport onto the same probes. 'sede' is reserved for Location.
    "group": "Group", "gruppo": "Group", "tenant": "Group",
    "organization": "Group", "organizzazione": "Group", "org": "Group",
    "probe": "Probe", "sonda": "Probe", "site": "Probe",  # check-site-name: ok
    "location": "Location", "sede": "Location",
    "area": "Area",
    "vendor": "Vendor", "marca": "Vendor", "produttore": "Vendor",
    "brand": "Vendor",
    # Colonne canoniche restanti: senza questi alias un round-trip
    # lettura → scrittura le perdeva silenziosamente.
    "profile": "Profile", "profilo": "Profile",
    "sshport": "SSH Port", "porta": "SSH Port", "portassh": "SSH Port",
    "transports": "Transports", "trasporti": "Transports",
    "snmpcommunity": "SNMP Community", "communitysnmp": "SNMP Community",
    "snmpdisabled": "SNMP Disabled", "snmpescluso": "SNMP Disabled",
    "purduelevel": "Purdue Level", "purdue": "Purdue Level", "livellopurdue": "Purdue Level",
    "serviceports": "Service Ports", "porteservizio": "Service Ports",
}


def _canonical_header(name: str) -> "str | None":
    """Nome canonico della colonna, o ``None`` se non riconosciuta."""
    key = "".join(ch for ch in (name or "").lower() if ch.isalnum())
    return _CSV_ALIASES.get(key)


def _delimiter(header_line: str) -> str:
    # Sniffer di csv: comodo ma sbaglia sui file a colonna singola. Qui si
    # sceglie il separatore piu' presente nell'intestazione, che e' la riga in
    # cui i separatori ci sono per definizione.
    delimiter = max((",", ";", "\t", "|"), key=header_line.count)
    return delimiter if header_line.count(delimiter) else ","


def _csv_columns(raw: str) -> list:
    """Headers as written, with the canonical field each maps to (None =
    ignored): what the import preview shows as «colonne riconosciute»."""
    text = (raw or "").lstrip("﻿").strip()
    if not text:
        return []
    header_line = text.splitlines()[0]
    headers = next(csv.reader([header_line], delimiter=_delimiter(header_line)))
    return [(h.strip(), _canonical_header(h)) for h in headers]


def _read_inventory_csv(raw: str):
    """Righe del CSV come dizionari a chiavi canoniche.

    Tollerante su tre cose che fanno fallire OGNI riga senza dire perche':

    - il BOM che Excel scrive in testa al file, che rinomina la prima colonna
      in ``\\ufeffIP`` e la rende irriconoscibile;
    - il separatore, che nei fogli di calcolo con impostazioni italiane e' ``;``
      e non ``,`` — con la virgola l'intero file diventa una colonna sola;
    - la grafia delle intestazioni (vedi ``_CSV_ALIASES``).

    Solleva ``ValueError`` con un messaggio azionabile quando manca la colonna
    IP, che e' l'unica davvero indispensabile.
    """
    text = (raw or "").lstrip("﻿").strip()
    if not text:
        raise ValueError("File CSV vuoto.")

    header_line = text.splitlines()[0]
    reader = csv.reader(text.splitlines(), delimiter=_delimiter(header_line))
    rows = list(reader)
    if not rows:
        raise ValueError("File CSV vuoto.")

    header = [_canonical_header(h) for h in rows[0]]
    if "IP" not in header:
        raise ValueError(
            "Colonna IP non trovata. Intestazioni lette: %s. "
            "La prima riga deve contenere i nomi delle colonne, "
            "almeno 'IP'." % (", ".join(h.strip() for h in rows[0]) or "(nessuna)"))

    out = []
    for line_no, values in enumerate(rows[1:], start=2):
        if not any((v or "").strip() for v in values):
            continue                      # riga vuota: non e' un errore
        record = {}
        for col, value in zip(header, values):
            if col:
                record[col] = (value or "").strip()
        out.append((line_no, record))
    return out


# Serializes inventory reads and writes in this process: a read-modify-write
# (write_devices diffing against the rows it just read) must not interleave
# with another writer.
_hosts_csv_lock = threading.RLock()


_HOSTS_FIELDS = inventory_store.HOST_FIELDS

_version = 0


def inventory_version() -> int:
    """Changes on every inventory write; a cache signature for readers that
    join against the inventory (core_engine's netmap)."""
    return _version


def write_devices(devices, exempt=frozenset(), relabel=None):
    global _version
    # Two rows with one (IP, organization) would collapse into one in the
    # table: refuse the write instead of silently losing a device.
    seen, dupes = set(), set()
    for d in devices:
        (dupes if device_pair(d) in seen else seen).add(device_pair(d))
    if dupes:
        raise ValueError("; ".join(f"{ip} è già presente nell'organizzazione {org}"
                                   for org, ip in sorted(dupes)))
    # The inventory changes on every write: the IP -> device cache goes stale.
    invalidate_device_ip_cache()
    # Same for analyze_device's memo: inventory Vendor/tenant/hostname drive
    # it, but its key is only (ip, backup mtime), so a corrected Vendor would
    # not expire it on its own. Local import to avoid an import cycle.
    from ai import config_analyzer
    config_analyzer._analyze_device_at.cache_clear()
    with _hosts_csv_lock:
        # Diffed against the table itself, not _rows_cache: write_hosts only
        # touches rows that differ from `old`, so a cache that diverged from
        # the table would make the divergence permanent.
        with _db() as conn:
            old_rows = inventory_store.read_hosts(conn, "hosts")
            _refuse_decommissioned(devices, old_rows, exempt)
            inventory_store.write_hosts(conn, "hosts", old_rows, devices)
        _rows_cache.pop(inventory_db_path(), None)
        _version += 1
        # Diffed against the rows as re-read, so both sides carry the same
        # read defaults. The inventory is already saved: a failing history
        # append must not turn it into an error for the caller.
        try:
            from services import device_history
            device_history.record(old_rows, get_all_devices(), relabel)
        except Exception:
            logger.exception("Storico dispositivi non aggiornato")


# ponytail: in-process cache invalidated by write_devices. A second process
# writing the same inventory.db (none today: central and each agent own
# theirs) would need PRAGMA data_version here.
_rows_cache: dict = {}


def get_all_devices():
    """L'inventario come lista di dict, uno per apparato. Always new dicts:
    callers modify them before writing back."""
    path = inventory_db_path()
    with _hosts_csv_lock:
        rows = _rows_cache.get(path)
        if rows is None:
            with _db() as conn:
                rows = _rows_cache[path] = inventory_store.read_hosts(conn, "hosts")
        return [dict(r) for r in rows]

# --- Cache IP → device per l'attribuzione tenant all'ingest (fase 3.5) ---
# Invalidata a ogni scrittura dell'inventario (write_devices).

_device_ip_cache = None
_device_tenant_ip_cache = None
_device_ip_cache_lock = threading.Lock()


def invalidate_device_ip_cache():
    global _device_ip_cache, _device_tenant_ip_cache
    with _device_ip_cache_lock:
        _device_ip_cache = None
        _device_tenant_ip_cache = None


def get_device_by_ip(ip: str, tenant: Optional[str] = None):
    """Resolve an IP to {'ip', 'hostname', 'tenant', 'probe'}, or None if
    unknown. 'tenant' is the device's Group column, 'probe' its Probe column
    (defaulting to 'central').

    If tenant is given, resolves directly within that tenant:
    (tenant, ip) -> {'ip', 'hostname', 'tenant', 'probe'}.

    If tenant is None:
    If MULTIPLE devices share the same IP, returns the sentinel
    {'collision': True} instead (attribution refused, an anomaly to audit) —
    callers that need a per-key field must check for it first.
    """
    global _device_ip_cache, _device_tenant_ip_cache
    with _device_ip_cache_lock:
        if _device_ip_cache is None or _device_tenant_ip_cache is None:
            ip_cache: Dict[str, Dict[str, Any]] = {}
            tenant_ip_cache: Dict[Tuple[str, str], Dict[str, Any]] = {}
            for d in get_all_devices():
                key = d.get('IP')
                if not key:
                    continue
                tenant_val = d.get('Group') or ""
                dev_entry = {
                    "ip": key,
                    "hostname": d.get('Hostname') or "",
                    "tenant": tenant_val,
                    "probe": d.get('Probe') or 'central',
                }
                tenant_ip_cache[(tenant_val, key)] = dev_entry

                if key in ip_cache:
                    ip_cache[key] = {"collision": True}
                else:
                    ip_cache[key] = dev_entry
            _device_ip_cache = ip_cache
            _device_tenant_ip_cache = tenant_ip_cache

        if tenant is not None:
            return _device_tenant_ip_cache.get((tenant, ip))
        return _device_ip_cache.get(ip)

def _same_device(row: dict, ip: str, group: str) -> bool:
    """Identity is (tenant, IP), not IP.

    Two customers each running 192.168.1.0/24 is ordinary. Keying on IP alone
    meant adding the second tenant's device deleted the first tenant's row.
    """
    return row.get("IP") == ip and row.get("Group") == group


def _merged_row(devices, get_location, ip, vendor, profile, username, password, enable_secret, group,
                probe=None, ssh_port=None, transports=None, snmp_community=None,
                snmp_disabled=None, location=None, require_location=True, hostname=None,
                purdue_level=None, process_criticality=None, maintenance_window=None,
                service_ports=None, area=None) -> dict:
    # Validazione IP robusta
    match = IP_PATTERN.match(ip)
    if not match or not all(0 <= int(octet) <= 255 for octet in match.groups()):
        raise ValueError(f"IP non valido: {ip}")
    # ssh_port=None = preserva la porta del dispositivo esistente (o 22).
    if ssh_port is not None:
        try:
            ssh_port = int(ssh_port)
        except (TypeError, ValueError):
            raise ValueError(f"Porta SSH non valida: {ssh_port}")
        if not (1 <= ssh_port <= 65535):
            raise ValueError(f"Porta SSH non valida: {ssh_port}")
    # Mappa trasporti esplicita (§11.6): validata; None = deriva da esistente/legacy.
    transports = _validate_transports(transports)

    resolved_group = group
    # Preserva l'hostname già rilevato sul dispositivo esistente
    existing = devices.get((resolved_group, ip))

    location_probe = None
    if require_location:
        resolved_location = location if location is not None else (existing.get('Location') if existing else None)
        if not resolved_location:
            raise ValueError("La sede è obbligatoria per un nuovo dispositivo.")
        loc_obj = get_location(resolved_location)
        if not loc_obj or loc_obj.get("org") != resolved_group:
            raise ValueError(f"Sede '{resolved_location}' inesistente o non appartenente al gruppo '{resolved_group}'.")
        location_probe = loc_obj.get("probe")
    else:
        resolved_location = location if location is not None else (existing.get('Location') if existing else "")

    # Credenziali: su un dispositivo GIÀ ESISTENTE un valore vuoto vuole
    # dire "lascia quelle che ci sono", non "cancellale" — stessa regola
    # della community SNMP qui sotto. Senza, ogni salvataggio parziale le
    # azzerava: la modifica da UI obbligava a ridigitare la password per
    # non perderla, e ogni sync dell'agente di sede (routers/agent.py, che
    # le credenziali non le conosce e manda stringhe vuote) riportava ai
    # default i dispositivi che annunciava.
    # In creazione si scrive quello che arriva: il vuoto è già gestito a
    # valle da get_device_credentials, che ricade sui default.
    # ponytail: non c'è modo esplicito di SVUOTARE un enable secret. Se
    # servisse, la strada è la spunta dedicata che la community SNMP ha
    # già, non un sentinel diverso da queste due.
    if existing is not None:
        username = username or existing.get('Username') or ''
        enc_password = crypto_vault.encrypt_password(password) if password \
            else (existing.get('Password') or '')
        enc_secret = crypto_vault.encrypt_password(enable_secret) if enable_secret \
            else (existing.get('Enable Secret') or '')
    else:
        enc_password = crypto_vault.encrypt_password(password)
        enc_secret = crypto_vault.encrypt_password(enable_secret)
    existing_hostname = hostname or (existing.get('Hostname') if existing else None)
    # Preserva la sede esistente se non ne viene indicata una nuova.
    # A new device without an explicit probe takes its location's default.
    resolved_probe = probe or (existing.get('Probe') if existing else None) or location_probe or 'central'
    resolved_port = ssh_port if ssh_port is not None else \
        ((existing.get('SSH Port') if existing else None) or 22)
    # Trasporti: esplicito > esistente (se già migrato) > sintesi ssh-only.
    if transports is not None:
        resolved_transports = transports
    elif existing is not None and existing.get('Transports'):
        resolved_transports = parse_transports(existing)
    else:
        resolved_transports = {"ssh": int(resolved_port)}
    # Rispecchia la porta SSH nella colonna legacy 'SSH Port' per
    # retrocompatibilità di lettura (get_device_port, is_reachable).
    ssh_mirror = resolved_transports.get('ssh')
    if ssh_mirror is None:
        ssh_mirror = resolved_port
    # Community SNMP: None = preserva quella esistente (i moduli che
    # aggiornano un device per altri motivi non devono cancellarla),
    # stringa vuota = rimuovila. Cifrata nel vault come le altre credenziali.
    if snmp_community is None:
        enc_community = (existing.get('SNMP Community') if existing else '') or ''
    else:
        enc_community = crypto_vault.encrypt_password(snmp_community) \
            if snmp_community else ''
    # Esclusione SNMP: None = lascia com'e' (i moduli che aggiornano un
    # device per altri motivi non devono cambiarla), come per la community.
    if snmp_disabled is None:
        disabled_val = (existing.get('SNMP Disabled') if existing else '') or ''
    else:
        disabled_val = '1' if snmp_disabled else ''
    if purdue_level is None:
        resolved_purdue = (existing.get('Purdue Level') if existing else '') or ''
    else:
        from services import purdue_model
        resolved_purdue = purdue_model.normalize_purdue_level(purdue_level)
    if process_criticality is None:
        resolved_crit = (existing.get('Process Criticality') if existing else '') or ''
    else:
        from services import ot_vuln_intel
        resolved_crit = ot_vuln_intel.normalize_process_criticality(process_criticality)
    if maintenance_window is None:
        resolved_window = (existing.get('Maintenance Window') if existing else '') or ''
    else:
        from services import ot_vuln_intel
        resolved_window = ot_vuln_intel.normalize_maintenance_window(maintenance_window)
    if service_ports is None:
        resolved_services = (existing.get('Service Ports') if existing else '') or ''
    else:
        resolved_services = normalize_service_ports(service_ports)
    # An area belongs to one location: a device that changes location leaves it.
    if area is None:
        same = existing is not None and existing.get('Location') == resolved_location
        area = (existing.get('Area') if existing and same else '') or ''
    new_device = {
        'IP': ip, 'Vendor': vendor.lower(), 'Profile': profile,
        'Username': username, 'Password': enc_password, 'Enable Secret': enc_secret,
        'Group': resolved_group,
        'Probe': resolved_probe,
        'Location': resolved_location,
        'SSH Port': str(ssh_mirror),
        'Transports': json.dumps(resolved_transports, separators=(',', ':')),
        'SNMP Community': enc_community,
        'SNMP Disabled': disabled_val,
        'Purdue Level': resolved_purdue,
        'Process Criticality': resolved_crit,
        'Maintenance Window': resolved_window,
        'Service Ports': resolved_services,
        'Area': area,
    }
    if existing_hostname:
        new_device['Hostname'] = existing_hostname
    return new_device

def upsert_devices(entries: list) -> None:
    """Add or update many devices with one inventory write: an import of N rows
    used to rewrite the whole inventory N times. Every entry is validated
    before anything is written."""
    from services import location_manager
    # Each distinct location is read once per call, not once per entry.
    get_location = functools.cache(location_manager.get_location)
    with _io_lock:
        # (Group, IP) is the hosts table's primary key: no duplicates to lose.
        devices = {device_pair(d): d for d in get_all_devices()}
        for e in entries:
            row = _merged_row(devices, get_location, **e)
            devices.pop(device_pair(row), None)   # an updated row moves to the end, as before
            devices[device_pair(row)] = row
        write_devices(list(devices.values()))


def add_or_update_device(ip, vendor, profile, username, password, enable_secret, group,
                         probe=None, ssh_port=None, transports=None, snmp_community=None,
                         snmp_disabled=None, location=None, require_location=True, hostname=None,
                         purdue_level=None, process_criticality=None, maintenance_window=None,
                         service_ports=None):
    upsert_devices([dict(ip=ip, vendor=vendor, profile=profile, username=username,
                         password=password, enable_secret=enable_secret, group=group,
                         probe=probe, ssh_port=ssh_port, transports=transports,
                         snmp_community=snmp_community, snmp_disabled=snmp_disabled,
                         location=location, require_location=require_location,
                         hostname=hostname, purdue_level=purdue_level,
                         process_criticality=process_criticality,
                         maintenance_window=maintenance_window,
                         service_ports=service_ports)])

def delete_device(ip: str, group: Optional[str] = None):
    with _io_lock:
        devices = get_all_devices()
        if group is not None:
            devices = [d for d in devices if not _same_device(d, ip, group)]
        else:
            devices = [d for d in devices if d.get('IP') != ip]
        write_devices(devices)


# --- Decommissioned devices -------------------------------------------------
# A decommissioned device leaves the hosts table for its own table, so the
# ~75 readers of get_all_devices() and every read-rewrite path stop seeing it without a filter any of them could forget (spec 2026-10-09
# device-decommission). Moves write the copy first and remove second: an
# interrupted move leaves the row in both files, never in neither. They hold
# _io_lock like every other read-modify-write of the inventory.
_DECOM_COLS = inventory_store.DECOM_FIELDS


def device_pair(row: dict) -> tuple:
    """Inventory identity: (tenant, IP)."""
    return (row.get("Group"), row.get("IP"))


def get_decommissioned_devices() -> list:
    with _hosts_csv_lock, _db() as conn:
        return inventory_store.read_hosts(conn, "decommissioned_hosts")


def _write_decommissioned(rows: list) -> None:
    global _version
    with _hosts_csv_lock, _db() as conn:
        current = inventory_store.read_hosts(conn, "decommissioned_hosts")
        inventory_store.write_hosts(conn, "decommissioned_hosts", current, rows)
        _version += 1


def _refuse_decommissioned(devices, old_rows, exempt) -> None:
    """A row new to the active file must not be a decommissioned device: two
    copies of one (tenant, IP) would later be reactivated over each other.
    Only new rows are checked, so the leftover of an interrupted move never
    blocks unrelated writes."""
    new = {device_pair(d) for d in devices} - {device_pair(r) for r in old_rows} - set(exempt)
    if not new:
        return
    clash = sorted(new & {device_pair(r) for r in get_decommissioned_devices()})
    if clash:
        raise ValueError("; ".join(
            f"{ip} è dismesso nel tenant {tenant}: riattivalo o eliminalo prima"
            for tenant, ip in clash))


def decommission(pairs, actor: str) -> int:
    want = set(pairs)
    with _io_lock:
        active = get_all_devices()
        moving = [d for d in active if device_pair(d) in want]
        if not moving:
            return 0
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        kept = [r for r in get_decommissioned_devices() if device_pair(r) not in want]
        _write_decommissioned(kept + [dict(d, **{"Decommissioned": stamp,
                                                 "Decommissioned By": actor})
                                      for d in moving])
        write_devices([d for d in active if device_pair(d) not in want],
                      relabel={"removed": "decommissioned"})
    return len(moving)


def reactivate(pairs) -> int:
    want = set(pairs)
    with _io_lock:
        dec = get_decommissioned_devices()
        back = [r for r in dec if device_pair(r) in want]
        if not back:
            return 0
        active = get_all_devices()
        have = {device_pair(d) for d in active}
        restored = [{k: v for k, v in r.items() if k not in _DECOM_COLS}
                    for r in back if device_pair(r) not in have]
        if restored:
            write_devices(active + restored,
                          exempt={device_pair(r) for r in restored},
                          relabel={"added": "reactivated"})
        _write_decommissioned([r for r in dec if device_pair(r) not in want])
    return len(back)


def delete_devices(pairs) -> int:
    want = set(pairs)
    with _io_lock:
        active = get_all_devices()
        n = sum(1 for d in active if device_pair(d) in want)
        if n:
            write_devices([d for d in active if device_pair(d) not in want])
        dec = get_decommissioned_devices()
        gone = [r for r in dec if device_pair(r) in want]
        if gone:
            _write_decommissioned([r for r in dec if device_pair(r) not in want])
            try:
                from services import device_history
                device_history.record(gone, [])
            except Exception:
                logger.exception("Storico dispositivi non aggiornato")
    return n + len(gone)

VENDOR_ALIASES = {
    "fotinet": "fortinet",
    "forti": "fortinet",
    "fortigate": "fortinet",
    "fortios": "fortinet",
    "palo-alto": "paloalto",
    "palo_alto": "paloalto",
    "palo": "paloalto",
    "panos": "paloalto",
    "hp": "hpe",
    "procurve": "hpe",
    "junos": "juniper",
    "juniper_junos": "juniper",
    "cisco_ios": "cisco",
    # Un CSV scritto a mano dice "Ubuntu", non "linux": le distro convergono
    # tutte sullo stesso driver, perche' cambia il packaging, non la CLI.
    "ubuntu": "linux",
    "debian": "linux",
    "rhel": "linux",
    "redhat": "linux",
    "centos": "linux",
    "rocky": "linux",
    "almalinux": "linux",
    "suse": "linux",
    "proxmox": "linux",
    # Windows: si raggiunge via SSH (server OpenSSH, incluso da
    # Windows 10 / Server 2019), quindi un solo driver per tutte le
    # edizioni -- cambia il ruolo della macchina, non i comandi.
    "win": "windows",
    "windows server": "windows",
    "windows_server": "windows",
    "winsrv": "windows",
    "microsoft": "windows",
    # Industrial networking vendors
    "siemens": "siemens_scalance",
    "scalance": "siemens_scalance",
    "siemens scalance": "siemens_scalance",
    "siemens-scalance": "siemens_scalance",
    "belden": "hirschmann",
    "hirschmann_hios": "hirschmann",
    "hirschmann hios": "hirschmann",
    "hios": "hirschmann",
    "moxa_nos": "moxa",
    "moxa eds": "moxa",
    "moxa edr": "moxa",
    "westermo_weos": "westermo",
    "weos": "westermo",
    "phoenix contact": "phoenix_contact",
    "phoenix-contact": "phoenix_contact",
    "phoenixcontact": "phoenix_contact",
    "cisco-ie": "cisco_ie",
    "cisco ie": "cisco_ie",
    "cisco industrial ethernet": "cisco_ie",
    "nxos": "cisco_nxos",
    "nx-os": "cisco_nxos",
    "cisco-nxos": "cisco_nxos",
    "nexus": "cisco_nxos",
}

def normalize_vendor(raw_vendor: "str | None") -> str:
    """Canonicalizza un nome vendor traducendo alias e refusi comuni.

    None e' un ingresso valido -- il corpo lo gestisce da sempre con
    `or ""`, e un inventario legacy senza colonna Vendor lo produce -- ma
    l'annotazione diceva `str` e nascondeva il caso ai chiamanti."""
    v = (raw_vendor or "").lower().strip()
    return VENDOR_ALIASES.get(v, v)

def default_vendors() -> dict:
    """Vendors the application ships with: {name: {driver}}."""
    return {
        "cisco":            {"driver": "cisco_ios"},
        "cisco_ie":         {"driver": "cisco_ie"},
        "cisco_nxos":       {"driver": "cisco_nxos"},
        "cisco_cbs":        {"driver": "cisco_s300"},
        "hpe":              {"driver": "hp_procurve"},
        "juniper":          {"driver": "juniper_junos"},
        "aruba":            {"driver": "aruba_os"},
        "fortinet":         {"driver": "fortinet"},
        "paloalto":         {"driver": "paloalto_panos"},
        "cisco_wlc":        {"driver": "cisco_wlc"},
        "cisco_9800":       {"driver": "cisco_9800"},
        "siemens_scalance": {"driver": "siemens_scalance"},
        "hirschmann":       {"driver": "hirschmann_hios"},
        "moxa":             {"driver": "moxa_nos"},
        "westermo":         {"driver": "westermo_weos"},
        "phoenix_contact":  {"driver": "phoenix_contact"},
        "linux":            {"driver": "linux"},
        "windows":          {"driver": "windows"},
    }

def get_all_vendors() -> dict:
    """Returns {display_name: {driver: str|None}}"""
    defaults = default_vendors()
    vendors_file = get_vendors_file()
    if not os.path.exists(vendors_file):
        safe_json_write(vendors_file, defaults)
        return defaults
    try:
        with open(vendors_file, "r") as f:
            stored = json.load(f)
        merged = {**defaults, **stored}
        clean = {}
        for vname, vmeta in merged.items():
            if isinstance(vmeta, dict):
                clean[vname] = {"driver": vmeta.get("driver")}
            else:
                clean[vname] = {"driver": None}
        return clean
    except Exception:
        return defaults

def save_vendors(vendors: dict):
    safe_json_write(get_vendors_file(), vendors)

# --- CATEGORIE DISPOSITIVI (classificazione manuale + categorie custom) ---

# Categorie predefinite riconosciute dalla classificazione automatica. Restano
# sempre presenti; l'utente può aggiungerne di custom e definire sottocategorie.
BUILTIN_CATEGORIES = {
    "ap":       "Access Point",
    "wlc":      "Wireless LAN Controller",
    "firewall": "Firewall",
    "router":   "Router",
    "switch":   "Switch",
    "server":   "Server",
    "phone":    "Telefono IP",
    "camera":   "Telecamera IP",
    "pc":       "PC / Workstation",
    "other":    "Altro",
}

def _norm_cat_key(key: str) -> str:
    return re.sub(r'[^a-z0-9_-]', '', (key or '').strip().lower().replace(' ', '-'))

def _tenant_key(value) -> str:
    return (value or "").strip()


def _akey(tenant, node_id: str) -> str:
    """Key of a manual assignment: tenant AND node, never the node alone.

    Keyed by node alone, two customers on the same RFC 1918 address shared one
    label: whoever classified 192.0.2.50 in one site renamed it in every other
    site too. A tenant is a network of its own, exactly as in mac_sightings.
    """
    return f"{_tenant_key(tenant)}|{node_id}"


def tenant_for_node(node_id: str) -> str:
    """The tenant a node belongs to, from inventory. A node that is not a managed
    device (discovered via CDP/LLDP and never promoted) has no site of its own."""
    d = next((d for d in get_all_devices() if d['IP'] == node_id), None)
    return _tenant_key(d.get('Group') if d else None)


_META_FIELDS = ("category", "subcategory", "vendor", "model", "ha_group", "name", "ver")

# Manual classification and the per-vendor model catalogue live in SQLite:
# a save touches one row instead of rewriting the whole file. The JSON files
# they replace are imported once and renamed *.migrated (kept, not deleted).
#
# Default rollback journal, not WAL, on purpose: only then does every commit
# bump the file change counter that meta_signature() reads for the network
# map and client caches (WAL leaves it alone).
_META_SCHEMA = """
CREATE TABLE IF NOT EXISTS categories (
  key   TEXT PRIMARY KEY,
  label TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS subcategories (
  category TEXT NOT NULL,
  name     TEXT NOT NULL,
  PRIMARY KEY (category, name)
);
CREATE TABLE IF NOT EXISTS assignments (
  tenant      TEXT NOT NULL,
  node_id     TEXT NOT NULL,
  category    TEXT,
  subcategory TEXT,
  vendor      TEXT,
  model       TEXT,
  ha_group    TEXT,
  name        TEXT,
  ver         TEXT,
  PRIMARY KEY (tenant, node_id)
);
CREATE TABLE IF NOT EXISTS models (
  vendor TEXT NOT NULL,
  model  TEXT NOT NULL,
  PRIMARY KEY (vendor, model)
);
"""
_META_VERSION = 1
_meta_ready: set = set()


def meta_db_path() -> str:
    # Resolved per call: the data dir is pinned by tests and by the launcher,
    # both possibly after this module was imported.
    return data_config.get_path("device_meta.db")


def meta_signature() -> tuple:
    """(file id, SQLite file change counter at header offset 24): the counter
    is bumped by every commit in rollback-journal mode, the id tells a
    recreated file apart. Not mtime: Windows updates it at timer resolution,
    so two saves in a row could share one."""
    try:
        with open(meta_db_path(), "rb") as f:
            return (os.fstat(f.fileno()).st_ino, int.from_bytes(f.read(28)[24:28], "big"))
    except OSError:
        return (0, 0)


def _meta_connect() -> sqlite3.Connection:
    path = meta_db_path()
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    if path not in _meta_ready:
        with _io_lock:
            if path not in _meta_ready:
                global _assign_cache
                with conn:
                    conn.executescript(_META_SCHEMA)
                    if conn.execute("PRAGMA user_version").fetchone()[0] < _META_VERSION:
                        _import_legacy_json(conn)
                        conn.execute(f"PRAGMA user_version = {_META_VERSION}")
                _assign_cache = (None, {})
                _meta_ready.add(path)
    return conn


def _import_legacy_json(conn: sqlite3.Connection):
    """One-time import of device_categories.json / device_models.json."""
    cat_file = data_config.get_path("device_categories.json")
    models_file = data_config.get_path("device_models.json")
    for path in (cat_file, models_file):
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            logger.exception("File legacy illeggibile, non importato: %s", path)
            continue
        if path == cat_file:
            for key, c in (data.get("categories") or {}).items():
                conn.execute("INSERT OR REPLACE INTO categories VALUES (?, ?)",
                             (key, BUILTIN_CATEGORIES.get(key, c.get("label") or key)))
                conn.executemany("INSERT OR IGNORE INTO subcategories VALUES (?, ?)",
                                 [(key, s) for s in c.get("subcategories") or []])
            for k, a in (data.get("assignments") or {}).items():
                # Keys written before they carried the tenant: resolved once,
                # from the site the device has in inventory.
                tenant, node_id = k.split("|", 1) if "|" in k else (tenant_for_node(k), k)
                _write_assignment(conn, tenant, node_id, a)
        else:
            conn.executemany("INSERT OR IGNORE INTO models VALUES (?, ?)",
                             [(v, m) for v, lst in data.items() for m in lst])
        conn.commit()  # before the rename: a failed rename must not lose the import
        os.replace(path, path + ".migrated")


def _write_assignment(conn, tenant, node_id, entry: dict):
    fields = {k: v for k, v in entry.items() if k in _META_FIELDS and v}
    if not fields:
        conn.execute("DELETE FROM assignments WHERE tenant = ? AND node_id = ?",
                     (tenant, node_id))
        return
    conn.execute(
        f"INSERT OR REPLACE INTO assignments (tenant, node_id, {', '.join(_META_FIELDS)}) "
        f"VALUES (?, ?{', ?' * len(_META_FIELDS)})",
        (tenant, node_id, *(fields.get(k) for k in _META_FIELDS)))


def get_device_categories() -> dict:
    """Ritorna {categories: {key: {label, builtin, subcategories[]}}, assignments}.
    Le categorie predefinite sono sempre incluse."""
    with closing(_meta_connect()) as conn:
        stored = {r["key"]: r["label"] for r in conn.execute("SELECT key, label FROM categories")}
        subs: dict = {}
        for r in conn.execute("SELECT category, name FROM subcategories ORDER BY name"):
            subs.setdefault(r["category"], []).append(r["name"])
    categories = {}
    for key, label in BUILTIN_CATEGORIES.items():
        categories[key] = {"label": label, "builtin": True, "subcategories": subs.get(key, [])}
    for key, label in stored.items():
        if key not in BUILTIN_CATEGORIES:
            categories[key] = {"label": label, "builtin": False, "subcategories": subs.get(key, [])}
    return {"categories": categories, "assignments": get_category_assignments()}


# Read on every map rebuild, tab load and client list; a full SELECT costs ~3x
# the signature check. Callers only read the returned dict, never mutate it.
_assign_cache: tuple = (None, {})


def get_category_assignments() -> dict:
    """{'tenant|node_id': {field: value}}, only the fields that are set."""
    global _assign_cache
    path = meta_db_path()
    if path in _meta_ready and _assign_cache[0] == (path, meta_signature()):
        return _assign_cache[1]
    with closing(_meta_connect()) as conn:
        # Signed before the SELECT: a commit in between only costs a re-read.
        key = (path, meta_signature())
        rows = conn.execute("SELECT * FROM assignments").fetchall()
    out = {_akey(r["tenant"], r["node_id"]): {k: r[k] for k in _META_FIELDS if r[k]}
           for r in rows}
    _assign_cache = (key, out)
    return out


def add_category(key: str, label: str, subcategory: str = "") -> bool:
    """Crea una categoria custom (o aggiunge una sottocategoria a una esistente)."""
    key = _norm_cat_key(key)
    if not key:
        return False
    label = label.strip()
    with closing(_meta_connect()) as conn, conn:
        if key in BUILTIN_CATEGORIES:
            conn.execute("INSERT OR IGNORE INTO categories VALUES (?, ?)",
                         (key, BUILTIN_CATEGORIES[key]))
        elif label:
            conn.execute("INSERT OR REPLACE INTO categories VALUES (?, ?)", (key, label))
        else:
            conn.execute("INSERT OR IGNORE INTO categories VALUES (?, ?)", (key, key))
        sub = subcategory.strip()
        if sub:
            conn.execute("INSERT OR IGNORE INTO subcategories VALUES (?, ?)", (key, sub))
    return True


def delete_category(key: str) -> bool:
    """Elimina una categoria custom e libera i dispositivi ad essa assegnati.
    Le categorie predefinite non sono eliminabili."""
    key = _norm_cat_key(key)
    if key in BUILTIN_CATEGORIES:
        return False
    with closing(_meta_connect()) as conn, conn:
        if not conn.execute("DELETE FROM categories WHERE key = ?", (key,)).rowcount:
            return False
        conn.execute("DELETE FROM subcategories WHERE category = ?", (key,))
        conn.execute("DELETE FROM assignments WHERE category = ?", (key,))
    return True


def delete_subcategory(category: str, subcategory: str) -> bool:
    """Rimuove una sottocategoria da una categoria e la sgancia dai dispositivi
    che la usavano."""
    category = _norm_cat_key(category)
    subcategory = (subcategory or '').strip()
    if not category or not subcategory:
        return False
    with closing(_meta_connect()) as conn, conn:
        if not conn.execute("DELETE FROM subcategories WHERE category = ? AND name = ?",
                            (category, subcategory)).rowcount:
            return False
        conn.execute("UPDATE assignments SET subcategory = NULL WHERE subcategory = ?",
                     (subcategory,))
    return True


def migrate_assignment(old_id: str, new_id: str, old_tenant=None, new_tenant=None):
    """Sposta l'assegnazione manuale da un id-nodo a un altro (es. quando un
    dispositivo scoperto viene promosso a gestito e cambia id in IP)."""
    with closing(_meta_connect()) as conn, conn:
        conn.execute("UPDATE OR REPLACE assignments SET tenant = ?, node_id = ? "
                     "WHERE tenant = ? AND node_id = ?",
                     (_tenant_key(new_tenant), new_id, _tenant_key(old_tenant), old_id))


def set_device_meta(node_id: str, tenant=None, **fields) -> bool:
    """Aggiorna in modo incrementale gli attributi manuali di un dispositivo
    (category/subcategory/vendor/model). Stringa vuota = rimuove quel campo.
    category='' riporta il dispositivo alla classificazione automatica.

    ``tenant`` non indicato = si ricava dalla sede che il dispositivo ha in
    inventario, cosi' il chiamante non deve conoscerla."""
    node_id = (node_id or '').strip()
    if not node_id:
        return False
    provided = {k: v for k, v in fields.items() if k in _META_FIELDS and v is not None}
    if not provided:
        return False
    tenant = _tenant_key(tenant if tenant is not None else tenant_for_node(node_id))
    with _io_lock, closing(_meta_connect()) as conn, conn:
        row = conn.execute("SELECT * FROM assignments WHERE tenant = ? AND node_id = ?",
                           (tenant, node_id)).fetchone()
        entry = {k: row[k] for k in _META_FIELDS} if row else {}
        for k, v in provided.items():
            v = v.strip() if isinstance(v, str) else v
            if k == "category" and v:
                cat = _norm_cat_key(v)
                if cat not in BUILTIN_CATEGORIES and not conn.execute(
                        "SELECT 1 FROM categories WHERE key = ?", (cat,)).fetchone():
                    return False
                v = cat
            entry[k] = v
        _write_assignment(conn, tenant, node_id, entry)
    return True

# --- REGISTRO MODELLI (per vendor) ---

def get_models() -> dict:
    """Ritorna {vendor_key: [model, ...]}."""
    out: dict = {}
    with closing(_meta_connect()) as conn:
        for r in conn.execute("SELECT vendor, model FROM models ORDER BY vendor, model"):
            out.setdefault(r["vendor"], []).append(r["model"])
    return out

def add_model(vendor: str, model: str) -> bool:
    vendor = (vendor or '').strip().lower()
    model = (model or '').strip()
    if not vendor or not model:
        return False
    with closing(_meta_connect()) as conn, conn:
        conn.execute("INSERT OR IGNORE INTO models VALUES (?, ?)", (vendor, model))
    return True

def delete_model(vendor: str, model: str) -> bool:
    vendor = (vendor or '').strip().lower()
    model = (model or '').strip()
    with closing(_meta_connect()) as conn, conn:
        return conn.execute("DELETE FROM models WHERE vendor = ? AND model = ?",
                            (vendor, model)).rowcount > 0

def merge_models(vendor: str, canonical: str, duplicates: list) -> int:
    """Fold duplicate spellings of one model into ``canonical``: in the
    catalogue, and on every device whose manual model is one of them, so the
    inspector does not show a spelling the catalogue no longer lists.
    Returns how many devices were rewritten."""
    vendor = (vendor or '').strip().lower()
    canonical = (canonical or '').strip()
    dups = sorted({d.strip() for d in duplicates or [] if d and d.strip() and d.strip() != canonical})
    if not vendor or not canonical or not dups:
        return 0
    marks = ", ".join("?" * len(dups))
    with closing(_meta_connect()) as conn, conn:
        conn.execute(f"DELETE FROM models WHERE vendor = ? AND model IN ({marks})", (vendor, *dups))
        conn.execute("INSERT OR IGNORE INTO models VALUES (?, ?)", (vendor, canonical))
        return conn.execute(
            f"UPDATE assignments SET model = ? WHERE model IN ({marks}) "
            "AND lower(trim(coalesce(vendor, ''))) IN ('', ?)",
            (canonical, *dups, vendor)).rowcount


VENDOR_NVD_MAP = {
    "hewlett packard enterprise": "hpe",
    "hewlett-packard": "hpe",
    "hewlett packard": "hpe",
    "hp": "hpe",
    "hpe": "hpe",
    "aruba networks": "aruba",
    "aruba": "aruba",
    "juniper networks": "juniper",
    "juniper": "juniper",
    "palo alto networks": "palo alto",
    "paloalto": "palo alto",
    "palo alto": "palo alto",
    "linux kernel": "linux",
    "linux": "linux",
    "cisco systems": "cisco",
    "cisco": "cisco",
    "cisco_cbs": "cisco",
    "cisco_wlc": "cisco",
    "cisco_9800": "cisco",
    "cisco_ie": "cisco",
    "fortinet": "fortinet",
    "siemens_scalance": "siemens",
    "siemens scalance": "siemens",
    "scalance": "siemens",
    "siemens": "siemens",
    "hirschmann": "hirschmann",
    "hirschmann_hios": "hirschmann",
    "belden": "hirschmann",
    "moxa": "moxa",
    "moxa_nos": "moxa",
    "westermo": "westermo",
    "westermo_weos": "westermo",
    "phoenix_contact": "phoenix contact",
    "phoenix contact": "phoenix contact",
    "phoenixcontact": "phoenix contact",
    "rockwell": "rockwell automation",
    "rockwell automation": "rockwell automation",
    "allen-bradley": "rockwell automation",
    "allen bradley": "rockwell automation",
    "schneider": "schneider electric",  # check-private-data: ok
    "schneider electric": "schneider electric",  # check-private-data: ok
    "beckhoff": "beckhoff",
    "omron": "omron",
    "wago": "wago",
    "fanuc": "fanuc",
    "abb": "abb",
}

def resolve_euvd_term(vendor_display: str) -> str:
    """Maps a vendor display name to the correct NVD search term."""
    key = (vendor_display or "").strip().lower()
    if key in VENDOR_NVD_MAP:
        return VENDOR_NVD_MAP[key]
    for k, v in VENDOR_NVD_MAP.items():
        if k in key:
            return v
    return key

# --- UTILITIES PER RILEVAMENTO VERSIONI (Richieste dal Core Engine e Server) ---

def _clean_version(v):
    """Normalizza una versione: estrae il token versione pulito conservando
    lettere e parentesi."""
    if not v or not isinstance(v, str):
        return v
    try:
        from core.core_engine import extract_version
        ext = extract_version(v)
        if ext:
            return ext
    except Exception:
        pass
    first = v.splitlines()[0].strip()
    m = re.match(r'^([\w().\-/]+)', first)
    return m.group(1) if m else first

def get_detected_versions():
    if os.path.exists(VERSION_DATA_FILE):
        try:
            with open(VERSION_DATA_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            for entry in data.values():
                if not isinstance(entry, dict):
                    continue
                for info in (entry, *(entry.get("by_tenant") or {}).values()):
                    if info.get('version'):
                        info['version'] = _clean_version(info['version'])
                    if not info.get('model'):
                        info['model'] = 'Non Rilevato'
            return data
        except (OSError, ValueError):
            # Un file corrotto azzera le versioni rilevate di ogni apparato:
            # in UI sembra un'installazione nuova, non una perdita di dati.
            logger.exception("Inventario versioni illeggibile: %s",
                             VERSION_DATA_FILE)
            return {}
    return {}

def detected_for(versions: dict, ip, tenant: Optional[str] = None) -> dict:
    """The scan result of one device, out of get_detected_versions().

    The file is keyed by IP, and two tenants may own the same one: each entry
    holds the last result written for that IP plus one per tenant under
    ``by_tenant``. Without a tenant (a neighbour, not a managed device) the
    answer is the last result."""
    entry = versions.get(ip)
    if not isinstance(entry, dict):
        return {}
    by_tenant = entry.get("by_tenant")
    if tenant and by_tenant:
        return by_tenant.get(tenant) or {}
    # Written before results were kept per tenant: nobody can say whose it is
    # when the IP is shared, and "not scanned" is better than another device's
    # firmware. The next ping or triage settles it.
    if tenant and (get_device_by_ip(ip) or {}).get("collision"):
        return {}
    return {k: v for k, v in entry.items() if k != "by_tenant"}

def scan_keys(devices) -> dict:
    """(tenant, IP) -> key the UI uses for that device's scan result: the IP,
    or "tenant|IP" for an IP that repeats among ``devices``."""
    count: Dict[str, int] = {}
    for d in devices:
        count[d["IP"]] = count.get(d["IP"], 0) + 1
    return {device_pair(d): d["IP"] if count[d["IP"]] == 1 else f"{d.get('Group') or ''}|{d['IP']}"
            for d in devices}

def move_detected(ip: str, old_tenant: str, new_tenant: str) -> None:
    """Keep a device's scan result when it changes tenant."""
    with _io_lock:
        data = get_detected_versions()
        by_tenant = (data.get(ip) or {}).get("by_tenant") or {}
        if old_tenant != new_tenant and old_tenant in by_tenant:
            by_tenant[new_tenant] = by_tenant.pop(old_tenant)
            safe_json_write(VERSION_DATA_FILE, data)

def update_version_inventory(ip, vendor, version, status="online", model=None,
                             serial=None, tenant=None):
    with _io_lock:
        data = get_detected_versions()
        if not tenant:
            tenant = (get_device_by_ip(ip) or {}).get("tenant")
        by_tenant = (data.get(ip) or {}).get("by_tenant") or {}
        entry = dict(detected_for(data, ip, tenant))
        # Quando la lettura e' avvenuta, non solo cosa ha detto: un CVE
        # calcolato su una versione letta tre settimane fa e uno calcolato su
        # una lettura di stamattina non si leggono uguali (correlazione CVE,
        # F2). Stessa convenzione di timestamp del resto dell'archivio.
        from services.config_drift.history import _now
        entry.update({"vendor": vendor, "version": version, "status": status,
                      "seen_at": _now()})
        if model and model != "Non Rilevato":
            entry["model"] = model
        elif "model" not in entry:
            entry["model"] = "Non Rilevato"
        # A failed triage must not erase the serial read by the previous one:
        # the chassis is the same device, an unreachable one just says nothing.
        if serial:
            entry["serial"] = serial
        data[ip] = dict(entry)
        if tenant:
            by_tenant[tenant] = entry
        if by_tenant:
            data[ip]["by_tenant"] = by_tenant
        safe_json_write(VERSION_DATA_FILE, data)

def update_device_hostname(ip: str, hostname: str, group: Optional[str] = None):
    with _io_lock:
        devices = get_all_devices()
        changed = False
        for d in devices:
            if group is not None:
                if _same_device(d, ip, group):
                    if d.get('Hostname') != hostname:
                        d['Hostname'] = hostname
                        changed = True
                    break
            else:
                if d.get('IP') == ip:
                    if d.get('Hostname') != hostname:
                        d['Hostname'] = hostname
                        changed = True
                    break
        if changed:
            write_devices(devices)

def bulk_assign_profile(ips: list, profile: str, tenant_of: Optional[Dict[str, str]] = None):
    """Assegna il valore Profile (es. 'identity:<id>' o 'default') a più
    dispositivi in un'unica scrittura di hosts.csv. Ritorna
    (assigned, not_found): liste di IP.

    ``tenant_of`` (ip -> tenant) says whose device each IP means: two tenants
    may share one."""
    wanted = set(ips)
    assigned, not_found = [], []
    with _io_lock:
        devices = get_all_devices()
        by_ip = {d['IP']: d for d in devices
                 if tenant_of is None or tenant_of.get(d['IP']) == d.get('Group')}
        for ip in wanted:
            d = by_ip.get(ip)
            if d is None:
                not_found.append(ip)
                continue
            d['Profile'] = profile
            assigned.append(ip)
        if assigned:
            write_devices(devices)
    return assigned, not_found

# --- UTILITIES GESTIONE GRUPPI (CRUD) ---

def add_group(group_name: str, description: str = "") -> bool:
    """Aggiunge un nuovo gruppo se non esistente."""
    group_name = group_name.strip()
    if not group_name:
        return False
    with _io_lock:
        groups = get_all_groups()
        if group_name not in groups:
            groups[group_name] = {"description": description or f"Sede {group_name}"}
            save_groups(groups)
            return True
    return False

def resolve_group(value: str) -> Optional[str]:
    """Tenant key for a key or a display name typed by a user, or None."""
    value = (value or "").strip()
    groups = get_all_groups()
    if value in groups:
        return value
    return next((gid for gid, info in groups.items() if info.get("name") == value), None)


def update_group(group_id: str, new_name: str, description: str = "") -> bool:
    """Rename a tenant: only its display name changes.

    The key stays, because it is what hosts.csv, user scopes, identity
    profiles, SNMP defaults, backup folders, SQLite `tenant` columns and the
    site agents' own inventories all store. Rewriting it meant rewriting all of
    them, and the old code rewrote only hosts.csv."""
    group_id = group_id.strip()
    new_name = new_name.strip()
    if not group_id or not new_name:
        return False
    with _io_lock:
        groups = get_all_groups()
        if group_id not in groups:
            return False
        groups[group_id]["name"] = new_name
        if description:
            groups[group_id]["description"] = description
        save_groups(groups)
        return True


def delete_group(group_name: str) -> bool:
    """Remove a tenant with no devices. One with devices is left alone: moving
    them to another tenant silently changed who could see them."""
    group_name = group_name.strip()
    if not group_name:
        return False
    with _io_lock:
        groups = get_all_groups()
        if group_name not in groups or any(d.get('Group') == group_name for d in
                                           get_all_devices() + get_decommissioned_devices()):
            return False
        from services import location_manager
        locs = location_manager.list_locations(group_name)
        if locs:
            raise ValueError(f"L'organizzazione contiene {len(locs)} sedi: eliminale o spostale prima.")
        groups.pop(group_name)
        save_groups(groups)
        return True
