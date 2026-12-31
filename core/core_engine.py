# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
import os
import re
import copy
import time
import logging
import socket
import threading
from typing import Optional, Any, Dict, List, Tuple
from opentelemetry import trace
from core import net_ssh
from core.net_ssh import ConnectHandler
from netmiko.base_connection import BaseConnection
from netmiko.ssh_autodetect import SSHDetect
from services.inventory_manager import (
    update_version_inventory, get_all_devices, get_detected_versions, detected_for,
    update_device_hostname, get_all_vendors, get_category_assignments,
    parse_transports, meta_signature, is_manual,
)
from drivers.linux import sanitize_session
from drivers.windows import prepare_session as prepare_windows_session

def maybe_enable(net_connect, netmiko_type: str, secret: str) -> None:
    """Entra in modalita' privilegiata dove la piattaforma ce l'ha.

    Su Linux netmiko traduce ``enable()`` in ``sudo -s``: ha senso solo se
    l'operatore ha messo la password sudo in Enable Secret, altrimenti la
    sessione resta non privilegiata e i comandi non-root bastano.

    Su una shell Windows ('generic') non esiste niente di equivalente: una
    sessione SSH e' elevata o non lo e', e il comando finirebbe nell'output
    come testo. Nemmeno con un Enable Secret impostato, che su quel vendor non
    significa nulla.
    """
    if netmiko_type == 'generic':
        return
    if netmiko_type in ('linux', 'generic_termserver') and not secret:
        return
    net_connect.enable()
# Vendor → driver → netmiko mapping lives in the drivers layer (plan Phase 3
# items 12/15); re-imported here because existing call sites import these
# names from core_engine.
from drivers.registry import (  # noqa: F401 (reimport contract)
    DRIVER_REGISTRY, VENDOR_DRIVER_DEFAULTS, resolve_driver,
)
from services import probe_manager
from security.security_manager import log_audit
from core import data_config

logging.basicConfig(filename=data_config.get_path('error_log.txt'), level=logging.ERROR, format='%(asctime)s - %(levelname)s - %(message)s')

# Plan Phase 3 item 12: the credential fallback chain lives in
# core/device_credentials.py and the backup storage in core/backup_store.py.
# The names stay re-exported here: call sites and test patch points keep
# working unchanged.
from core.device_credentials import (  # noqa: F401 (re-export)
    DEFAULT_USERNAME, DEFAULT_PASSWORD, DEFAULT_SECRET,
    CredentialDecryptError, CredentialResolveError, get_device_credentials,
)
# BACKUP_FOLDER is a re-exported VALUE, so this name and
# core.backup_store.BACKUP_FOLDER are two bindings of the same string.
# Redirecting the backup tree (tests) must patch core.backup_store.BACKUP_FOLDER:
# patching it here changes only the scans below, and save_backup would keep
# writing into the real tree.
from core.backup_store import (  # noqa: F401 (re-export)
    BACKUP_FOLDER, sanitize_filename, group_backup_dir, save_backup,
    remove_stale_backups, maybe_mirror_offsite,
)

# Substring blacklist applied to commands sent by an operator.
# This is not a sandbox — it is a parachute against a destructive command typed
# by mistake on twenty devices at once; an admin can override it.
# Lists and matchers of the whole dangerous-command policy live in ONE place:
# security/command_policy.py (WP5). This alias keeps the old public name.
from security.command_policy import SYSTEM_SUBSTRINGS as DANGEROUS_COMMANDS


def _failure_status(exc) -> str:
    """Inventory status for a failed triage: 'auth_failed' or 'offline'.

    BastionAuthError is an authentication failure too, but of the SITE's
    bastion login; the message returned alongside says which hop refused, so
    the operator does not rotate the device credential for nothing.
    """
    from core.net_ssh import BastionAuthError
    if isinstance(exc, BastionAuthError):
        return "auth_failed"
    msg = str(exc).lower()
    return "auth_failed" if ("auth" in msg or "credentials" in msg
                             or "credenziali" in msg) else "offline"


def get_device_port(device) -> int:
    """SSH port of the device from inventory ('SSH Port'), fallback 22."""
    try:
        port = int(str(device.get('SSH Port') or '').strip() or 22)
    except (ValueError, AttributeError):
        return 22
    return port if 1 <= port <= 65535 else 22

def get_cli_transport(device):
    """Declared CLI transport of the device (§11.6): returns (kind, port) where
    kind is 'ssh' or 'telnet'. Prefers SSH; uses Telnet only if SSH is not
    declared. For legacy ssh-only devices it preserves EXACTLY the
    historical behavior (ssh + port from 'SSH Port')."""
    try:
        transports = parse_transports(device)
    except Exception:
        transports = None
    if transports and 'manual' in transports:
        # Backstop for every CLI path (terminal, port actions, route
        # collection): a manual device has no credentials, so a session would
        # go out with the defaults to an address nobody said is reachable.
        raise ValueError(f"Il dispositivo {device.get('IP')} e' manuale: "
                         "la sua config si carica a mano, nessuna sessione.")
    if transports:
        if 'ssh' in transports:
            return 'ssh', transports['ssh'] or 22
        if 'telnet' in transports:
            return 'telnet', transports['telnet'] or 23
    return 'ssh', get_device_port(device)


def _cli_device_type(netmiko_type: str, kind: str) -> str:
    """Netmiko variant for Telnet ('_telnet' suffix); unchanged for SSH."""
    if kind == 'telnet' and not netmiko_type.endswith('_telnet'):
        return netmiko_type + '_telnet'
    return netmiko_type


def is_reachable(ip: str, port: int = 22, timeout: int = 2) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except Exception:
        return False

FORTINET_VENDORS = ('fortinet', 'fortigate', 'fortiwifi', 'fortios')

def _wrong_device(device, message: str, code: str, **extra) -> dict:
    """Triage result when the device answering is not, or may not be, the one
    of this row. Nothing it said is stored; the row turns "not measurable"."""
    ip, group = device['IP'], device.get('Group')
    prev = detected_for(get_detected_versions(), ip, group)
    update_version_inventory(ip, device['Vendor'].lower(), prev.get("version") or "Non Rilevata",
                             "unknown", tenant=group)
    log_audit(f"Triage bloccato per '{ip}' ({group}): {message}")
    return {"status": "error", "message": message, "inventory_status": "unknown",
            "code": code, **extra}


def _host_key_refusal(device, exc) -> dict:
    return _wrong_device(device, str(exc), getattr(exc, "code", "host_key_mismatch"),
                         fingerprint=getattr(exc, "fingerprint", ""))


def _serial_refusal(device, serial: str, config: str, accept_serial: str = ""):
    """The error result when the serial just read is not this device's, else None.

    Second check after the SSH host key, and the only one for Telnet and REST."""
    ip, group = device['IP'], device.get('Group')
    serial = (serial or "").strip()
    if not serial:
        return None
    versions = get_detected_versions()
    others = net_ssh.other_tenants(ip, group)
    if any((detected_for(versions, ip, t).get("serial") or "") == serial for t in others):
        return _wrong_device(
            device, f"Su {ip} sta rispondendo il dispositivo di un'altra organizzazione con lo "
                    f"stesso IP, non quello di '{group}'. Controlla la VPN attiva. "
                    "Backup non salvato.", "serial_other")
    known = (detected_for(versions, ip, group).get("serial") or "").strip()
    if not known or known == serial or accept_serial == serial:
        return None
    # Same stack after a master change: the old unit is still listed.
    if re.search(rf'(?<!\w){re.escape(known)}(?!\w)', config):
        return None
    # FortiGate HA answers with the serial of whichever unit is active.
    if not others and re.search(r'^\s*set mode a-[ap]\b', config, re.MULTILINE):
        return None
    return _wrong_device(
        device, f"Il dispositivo che risponde su {ip} ha seriale {serial}, ma quello registrato "
                f"e' {known}. VPN sbagliata o dispositivo sostituito. Backup non salvato.",
        "serial_changed", serial=serial)


def _fortigate_backup_and_triage(device, accept_serial=""):
    """FortiGate triage: full config via REST (with SSH fallback handled by
    fortigate_service.get_full_config), saved in backup-config like the
    other vendors; firmware version from monitor/system/status."""
    import json
    from services import fortigate_service  # lazy import to avoid cycle with get_device_credentials

    ip     = device['IP']
    vendor = device['Vendor'].lower()

    if net_ssh.other_tenants(ip, device.get('Group')):
        try:
            net_ssh.host_key_scope(ip, get_device_port(device), device.get('Group'))
        except net_ssh.DeviceIdentityError as e:
            return _host_key_refusal(device, e)
        except Exception as e:
            # SSH closed on this FortiGate: the serial check below decides.
            logging.info("Chiave SSH di %s non leggibile: %s", ip, e)

    try:
        cfg = fortigate_service.get_full_config(device)
    except Exception as e:
        # The SSH fallback wraps its errors in FortiGateError.
        cause: Optional[BaseException] = e
        while cause is not None:
            if isinstance(cause, net_ssh.DeviceHostKeyError):
                return _host_key_refusal(device, cause)
            cause = cause.__context__
        logging.error(f"Errore su {ip}: {str(e)}")
        st = _failure_status(e)
        update_version_inventory(ip, vendor, "Non Rilevata", st, tenant=device.get('Group'))
        log_audit(f"Triage fallito per FortiGate '{ip}': {str(e)}.")
        return {"status": "error", "message": str(e), "inventory_status": st}

    config_out = cfg["data"] if isinstance(cfg["data"], str) else json.dumps(cfg["data"], ensure_ascii=False)

    version = "Non Rilevata"
    fg_model = "FortiGate"
    fg_serial = ""
    try:
        status = fortigate_service.get_system_status(device)
        data = status.get("data")
        raw = None
        if isinstance(data, dict):
            results = data.get("results") if isinstance(data.get("results"), dict) else {}
            raw = data.get("version") or results.get("version")
            fg_model = data.get("platform") or results.get("platform") or results.get("model") or "FortiGate"
            fg_serial = data.get("serial") or results.get("serial") or ""
        elif isinstance(data, str):
            m = re.search(r'^Version:\s*(.+)$', data, re.MULTILINE)
            if m:
                raw = m.group(1).strip()
            m_mod = re.search(r'Version:\s*([A-Za-z0-9\-_]+)\s+v', data)
            if m_mod:
                fg_model = m_mod.group(1).strip()
            m_sn = re.search(r'Serial-Number:\s*(\S+)', data, re.IGNORECASE)
            if m_sn:
                fg_serial = m_sn.group(1).strip()
        if raw:
            # "FortiGate-VM64 v7.4.12,build2902,..." / "v7.4.12" -> "7.4.12"
            version = extract_version(raw) or raw
    except Exception:
        pass
    refusal = _serial_refusal(device, fg_serial, config_out, accept_serial)
    if refusal:
        return refusal
    update_version_inventory(ip, vendor, version, "online", model=fg_model,
                             serial=fg_serial, tenant=device.get('Group'))

    sys_name = extract_hostname_from_config(config_out) or f"{vendor}_{ip}"
    update_device_hostname(ip, sys_name, device.get('Group'))

    file_path = save_backup(device, sys_name, config_out)
    # The single point every collected config flows through: no second
    # scheduler and no separate collection path for drift.
    config_changed = None  # None = history not written, so not known
    try:
        from services.config_drift import history
        config_changed = history.record_version(device, config_out)
    except Exception as e:
        # History is an observer. A failure here must never fail a backup
        # that succeeded.
        logging.warning(f"Storico config non aggiornato per {device.get('IP')}: {e}")
    log_audit(f"Triage e backup completati con successo per dispositivo '{ip}' "
              f"(Firmware: '{version}', fonte config: {cfg['source']}).")
    return {"status": "success", "version": version, "hostname": sys_name,
            "file": file_path, "source": cfg["source"],
            "model": fg_model, "serial": fg_serial, "config_changed": config_changed}

# Quanto si aspetta la configurazione completa. Non e' un comando come gli
# altri: e' l'intero file, su apparati che lo producono lentamente (AireOS lo
# fa a righe, un WLC con qualche decina di AP ci mette molto piu' dei 10
# secondi di default di netmiko). Aspettare un minuto in piu' costa un minuto;
# non aspettarlo costa il backup.
BACKUP_READ_TIMEOUT = 120


# Accessory commands the triage runs after the config, each output stored
# under its tag. Data rather than branches so the manual-upload guide
# (services/manual_config.py) asks a human for exactly the sections the
# triage collects by itself. FortiGate is absent on purpose: it returns at
# the FORTINET_VENDORS dispatch in _run_backup_and_triage and never runs these.
TRIAGE_EXTRA_COMMANDS = {
    'cisco': [
        ("show cdp neighbors",        "--- SHOW CDP NEIGHBORS ---"),
        ("show cdp neighbors detail",  "--- SHOW CDP NEIGHBORS DETAIL ---"),
        ("show lldp neighbors",        "--- SHOW LLDP NEIGHBORS ---"),
        ("show lldp neighbors detail", "--- SHOW LLDP NEIGHBORS DETAIL ---"),
        ("show switch",                "--- SHOW SWITCH ---"),
        ("show inventory",             "--- SHOW INVENTORY ---"),
        # On a VTP client the VLANs live only here, not in the running-config:
        # parse_show_vlan, the VTP checks and the C1200 converter read these
        # sections. Dropped by mistake in 4d93d696, restored.
        ("show vlan",                  "--- SHOW VLAN ---"),
        ("show vtp status",            "--- SHOW VTP STATUS ---"),
        ("show etherchannel summary",  "--- SHOW ETHERCHANNEL SUMMARY ---"),
        # Archive only (no parser): a complete snapshot of the device.
        ("show spanning-tree summary", "--- SHOW SPANNING-TREE SUMMARY ---"),
        ("show mac address-table",     "--- SHOW MAC ADDRESS-TABLE ---"),
        ("show version",               "--- SHOW VERSION ---"),
        # Transceiver type and speed per port: the map colours cables by
        # medium (copper, MM/SM fibre, DAC) and speed (core/port_media.py).
        ("show interfaces status",     "--- SHOW INTERFACES STATUS ---"),
    ],
    'hpe': [
        ("show lldp info remote-device",        "--- SHOW LLDP NEIGHBORS ---"),
        ("show lldp info remote-device detail", "--- SHOW LLDP NEIGHBORS DETAIL ---"),
        ("show vlans",                          "--- SHOW VLANS ---"),
    ],
    # Same tags as IOS, so the map and the port-channel report read them with
    # the same parsers; only the names of two commands differ.
    'cisco_nxos': [
        ("show cdp neighbors detail",  "--- SHOW CDP NEIGHBORS DETAIL ---"),
        ("show lldp neighbors detail", "--- SHOW LLDP NEIGHBORS DETAIL ---"),
        ("show port-channel summary",  "--- SHOW ETHERCHANNEL SUMMARY ---"),
        ("show interface status",      "--- SHOW INTERFACES STATUS ---"),
    ],
    # Catalyst 9800 is IOS-XE: it answers the switch commands, and
    # 'show chassis' is where an HA pair names both of its members.
    'cisco_9800': [
        ("show cdp neighbors detail",  "--- SHOW CDP NEIGHBORS DETAIL ---"),
        ("show lldp neighbors detail", "--- SHOW LLDP NEIGHBORS DETAIL ---"),
        ("show chassis",               "--- SHOW CHASSIS ---"),
        ("show redundancy",            "--- SHOW REDUNDANCY ---"),
        ("show inventory",             "--- SHOW INVENTORY ---"),
    ],
    # AireOS: 'show redundancy summary' is the only place the HA
    # SSO pair is described, and it is not an IOS command.
    'cisco_wlc': [
        ("show system info",           "--- SYSTEM INFO ---"),
        ("show inventory",             "--- SHOW INVENTORY ---"),
        ("show redundancy summary",    "--- SHOW REDUNDANCY SUMMARY ---"),
    ],
    'paloalto': [
        ("get system status",          "--- SYSTEM STATUS ---"),
        ("show system info",           "--- SYSTEM INFO ---"),
        ("show inventory",             "--- SHOW INVENTORY ---"),
        ("show environment all",       "--- SHOW ENVIRONMENT ALL ---"),
        ("show license all",           "--- SHOW LICENSE ALL ---"),
    ],
    'cisco_ie': [
        ("show cdp neighbors",         "--- SHOW CDP NEIGHBORS ---"),
        ("show cdp neighbors detail",  "--- SHOW CDP NEIGHBORS DETAIL ---"),
        ("show lldp neighbors",        "--- SHOW LLDP NEIGHBORS ---"),
        ("show lldp neighbors detail", "--- SHOW LLDP NEIGHBORS DETAIL ---"),
        ("show inventory",             "--- SHOW INVENTORY ---"),
        ("show vlan",                  "--- SHOW VLAN ---"),
        ("show dlr ring",              "--- SHOW DLR RING ---"),
        ("show rep topology",          "--- SHOW REP TOPOLOGY ---"),
        ("show environment all",       "--- SHOW ENVIRONMENT ALL ---"),
        ("show spanning-tree summary", "--- SHOW SPANNING-TREE SUMMARY ---"),
        ("show mac address-table",     "--- SHOW MAC ADDRESS-TABLE ---"),
        ("show version",               "--- SHOW VERSION ---"),
        ("show interfaces status",     "--- SHOW INTERFACES STATUS ---"),
    ],
    'siemens_scalance': [
        ("show lldp neighbors",        "--- SHOW LLDP NEIGHBORS ---"),
        ("show mrp",                   "--- SHOW MRP ---"),
        ("show interfaces",            "--- SHOW INTERFACES ---"),
        ("show vlan",                  "--- SHOW VLAN ---"),
    ],
    'hirschmann': [
        ("show version",               "--- SHOW VERSION ---"),
        ("show lldp remote-data",      "--- SHOW LLDP NEIGHBORS ---"),
        ("show mrp",                   "--- SHOW MRP ---"),
        ("show interface",             "--- SHOW INTERFACES ---"),
    ],
    'moxa': [
        ("show version",               "--- SHOW VERSION ---"),
        ("show lldp neighbors",        "--- SHOW LLDP NEIGHBORS ---"),
        ("show turbo-ring",            "--- SHOW TURBO-RING ---"),
        ("show interfaces",            "--- SHOW INTERFACES ---"),
    ],
    'westermo': [
        ("show lldp",                  "--- SHOW LLDP NEIGHBORS ---"),
        ("show frnt",                  "--- SHOW FRNT ---"),
        ("show ports",                 "--- SHOW PORTS ---"),
    ],
    'phoenix_contact': [
        ("show lldp neighbors",        "--- SHOW LLDP NEIGHBORS ---"),
        ("show mrp",                   "--- SHOW MRP ---"),
        ("show interfaces",            "--- SHOW INTERFACES ---"),
    ],
}
# read_timeout per vendor; absent = netmiko's default. Windows pays the .NET
# runtime start on the first `powershell -Command`.
TRIAGE_EXTRA_TIMEOUT = {'cisco': 30, 'cisco_ie': 30, 'cisco_nxos': 30, 'cisco_9800': 30, 'cisco_wlc': 30, 'paloalto': 30, 'windows': 45}
# `hostname` comes out as a bare name: it is written in the form
# `hostname <name>` so extract_hostname_from_config recognizes it
# without a dedicated parser (the Linux prompt
# 'user@host:~$' is not usable).
LINUX_TRIAGE_COMMANDS = [
    ("hostname",           "--- HOSTNAME ---"),
    ("uname -srm",         "--- UNAME ---"),
    ("uptime -p",          "--- UPTIME ---"),
    ("uptime -s",          "--- BOOT TIME ---"),
    ("ip -br a",           "--- IP ADDRESS ---"),
    # Counters and MTU per interface in one shot: status,
    # RX-TX bytes/packets, errors and discards.
    ("ip -s link",         "--- LINK STATS ---"),
    # Speed/duplex from sysfs instead of ethtool: same
    # data, no dependency to install and no privilege
    # (on lo and virtuals the files do not exist, hence 2>/dev/null).
    ('for i in /sys/class/net/*; do echo "$(basename $i)'
     ' $(cat $i/speed 2>/dev/null) $(cat $i/duplex 2>/dev/null)"; done',
     "--- LINK SPEED ---"),
    ("ip route",           "--- IP ROUTE ---"),
    ("lsblk",              "--- LSBLK ---"),
    ("lsblk -dno NAME,MODEL,SERIAL,SIZE", "--- DISKS ---"),
    ("lscpu",              "--- LSCPU ---"),
    ("df -hT",             "--- DF ---"),
    ("systemctl --failed", "--- SYSTEMCTL FAILED ---"),
    ("systemctl list-unit-files --state=enabled --no-legend --no-pager",
     "--- SYSTEMCTL ENABLED ---"),
    ("ss -tuln",           "--- LISTENING SOCKETS ---"),
    # Containers: they stay in the non-privileged tier because an
    # operator in the 'docker' group sees them without sudo, and with
    # the privileged tier the session is already root. If docker is
    # not present, 2>/dev/null simply leaves the section empty.
    ("docker ps --format "
     "'{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}' 2>/dev/null",
     "--- CONTAINERS ---"),
    ("docker version --format '{{.Server.Version}}' 2>/dev/null",
     "--- DOCKER VERSION ---"),
    # kubelet is installed on every cluster node, control
    # plane or worker: it answers even where kubectl has no
    # kubeconfig usable from this session.
    ("kubelet --version 2>/dev/null", "--- KUBELET VERSION ---"),
    ("lldpctl",            "--- SHOW LLDP NEIGHBORS ---"),
]
# Privileged tier: available only if the operator declared
# the sudo password (Enable Secret).
LINUX_PRIVILEGED_COMMANDS = [
    ("ss -tulpn",       "--- LISTENING SOCKETS PID ---"),
    ("stat -c '%a %U %G %n' /etc/shadow /etc/passwd /etc/group",
     "--- FILE PERMISSIONS ---"),
    ("sshd -T",         "--- SSHD EFFECTIVE CONFIG ---"),
    ("cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null",
     "--- SUDOERS ---"),
    # dmidecode -s one key at a time: the output becomes
    # "key: value", same form as lscpu, a single parser.
    ('for k in system-manufacturer system-product-name'
     ' system-serial-number bios-version bios-release-date;'
     ' do echo "$k: $(dmidecode -s $k 2>/dev/null)"; done',
     "--- DMIDECODE ---"),
    ("dmidecode -t 17", "--- MEMORY DEVICES ---"),
    ("nft list ruleset 2>/dev/null || iptables -S 2>/dev/null",
     "--- FIREWALL RULES ---"),
]


def triage_extra_commands(vendor: str, privileged: bool = False) -> list:
    """[(command, tag)] the triage runs after the config for this vendor.

    privileged adds Linux's root-only tier (the session has a sudo password).
    """
    if vendor == 'linux':
        return LINUX_TRIAGE_COMMANDS + (LINUX_PRIVILEGED_COMMANDS if privileged else [])
    if vendor == 'windows':
        # The chain lives in drivers/windows.py: every command formats its
        # own delimited output because Windows' text output is localized.
        from drivers.windows import TRIAGE_COMMANDS
        return list(TRIAGE_COMMANDS)
    return list(TRIAGE_EXTRA_COMMANDS.get(vendor, ()))



def _run_tagged(net_connect, cmds, read_timeout=None, prefix_hostname=False):
    """Run accessory triage commands, each output under its tag.

    A command the device does not know must not sink the triage, so a failure
    only drops that section — now logged, where it used to vanish without a
    trace. read_timeout None keeps netmiko's default. prefix_hostname writes
    Linux's bare `hostname` output as `hostname <name>`, the form
    extract_hostname_from_config reads.
    """
    kwargs = {"read_timeout": read_timeout} if read_timeout else {}
    text = ""
    for cmd, tag in cmds:
        try:
            out = net_connect.send_command(cmd, **kwargs)
        except Exception as e:
            logging.debug(f"triage command {cmd!r} failed: {e}")
            continue
        out_str = out if isinstance(out, str) else str(out or "")
        if prefix_hostname and tag == "--- HOSTNAME ---":
            out_str = f"hostname {out_str.strip()}"
        text += f"\n{tag}\n{out_str}"
    return text


# Login slots shared by EVERY triage path (group run, row button, bulk
# selection, agent). Past 4-5 simultaneous SSH logins, AAA servers and device
# login throttles (login block-for, TACACS/RADIUS rate limits) start refusing
# valid credentials, which surfaced as a wall of 'auth failed'. The rest wait.
# ponytail: one global limit; per-location or per-AAA-server slots if a large fleet
# spread across independent sites needs more throughput.
TRIAGE_MAX_CONCURRENT = 3
_TRIAGE_SLOTS = threading.BoundedSemaphore(TRIAGE_MAX_CONCURRENT)


def _manual_refusal(device):
    """The error result for a manual device, None for any other.

    Same shape as the agent-probe refusal, returned before anything resolves
    credentials or dials the device."""
    if not is_manual(device):
        return None
    return {"status": "error",
            "message": (f"Il dispositivo {device.get('IP')} e' manuale: la sua "
                        "config si carica a mano (Importa → Config manuale), "
                        "SentinelNet non apre sessioni verso di esso.")}


def run_backup_and_triage(device, accept_serial=""):
    # accept_serial: the new serial the operator confirmed after a "serial_changed".
    # One trace per device for a scheduled triage, which has no request to
    # hang under: the ssh.connect and ssh.command spans nest here. Opened
    # after the slot is taken, so its duration is the device, not the queue.
    with _TRIAGE_SLOTS:
        with trace.get_tracer("sentinelnet.triage").start_as_current_span(
                "triage.device", attributes={"server.address": str(device.get("IP") or ""),
                                             "device.vendor": str(device.get("Vendor") or "")}) as span:
            result = _run_backup_and_triage(device, accept_serial)
            # Failures come back as {"status": "error"}, not as exceptions:
            # without this an unreachable device shows as a green span.
            if (result or {}).get("status") != "success":
                span.set_status(trace.StatusCode.ERROR,
                                str((result or {}).get("message") or "")[:200])
            return result


def _run_backup_and_triage(device, accept_serial=""):
    refusal = _manual_refusal(device)
    if refusal:
        return refusal
    ip     = device['IP']
    vendor = device['Vendor'].lower()

    # An agent-probe device is not the central's to reach: the agent runs this
    # same triage locally and pushes the result. This MUST run before the
    # FortiGate dispatch below: that branch opens a REST/SSH connection of
    # its own, so a check placed after it would still let the central dial
    # a FortiGate at an agent site over HTTPS -- the exact thing this mode
    # exists to prevent.
    if probe_manager.is_agent_probe(device.get('Probe')):
        return {"status": "error",
                "message": (f"Il dispositivo {ip} appartiene a una sede con agente: "
                            "il triage viene eseguito dall'agente e inviato al "
                            "centrale, non aperto da qui.")}

    # FortiGate: REST-primary (port 443) with internal SSH fallback in the service,
    # so no pre-check on port 22.
    if vendor in FORTINET_VENDORS:
        return _fortigate_backup_and_triage(device, accept_serial)

    cli_kind, ssh_port = get_cli_transport(device)
    # A bastion-probe device has no direct route from the central by design: the
    # session is tunnelled through the bastion by core.net_ssh. Probing the
    # direct path here would always fail and persist a false "offline".
    if probe_manager.has_direct_path(device.get('Probe')) and not is_reachable(ip, ssh_port):
        update_version_inventory(ip, vendor, "Non Rilevata", "offline", tenant=device.get('Group'))
        log_audit(f"Triage fallito per dispositivo '{ip}': non raggiungibile sulla porta {ssh_port} ({cli_kind.upper()}).")
        return {"status": "error", "message": f"Device {ip} non raggiungibile sulla porta {ssh_port} ({cli_kind.upper()})"}

    try:
        username, password, secret = get_device_credentials(device)
    except (CredentialResolveError, CredentialDecryptError) as e:
        # Nothing was sent to the device: say why, and do not mark it
        # auth_failed, which would schedule a retry that cannot succeed.
        log_audit(f"Triage non eseguito per dispositivo '{ip}': {e}")
        return {"status": "error", "message": str(e)}

    # Resolves driver and netmiko device_type BEFORE connecting: a vendor without
    # an associated driver fails immediately, without uselessly opening the SSH session.
    try:
        driver_cls, netmiko_type = resolve_driver(vendor)
    except ValueError as ve:
        log_audit(f"Vendor non supportato per '{ip}': {ve}")
        update_version_inventory(ip, vendor, "Non Rilevata", "error", tenant=device.get('Group'))
        return {"status": "error", "message": str(ve)}

    device_params = {
        'device_type': _cli_device_type(netmiko_type, cli_kind),
        'host': ip,
        'port': ssh_port,
        'username': username,
        'password': password,
        'secret': secret,
        'timeout': 15,
        'auth_timeout': 10,
        'banner_timeout': 10,
    }

    try:
        with ConnectHandler(tenant=device.get('Group'), **device_params) as net_connect:
            if netmiko_type == 'linux':
                sanitize_session(net_connect)
            elif netmiko_type == 'generic':   # windows
                prepare_windows_session(net_connect)
            # Linux has no enable mode: netmiko translates enable() to `sudo -s`. It
            # only makes sense if the operator put the sudo password in Enable
            # Secret; otherwise the session stays non-privileged and non-root
            # commands suffice.
            maybe_enable(net_connect, netmiko_type, secret)
            live_hostname = net_connect.find_prompt().strip().rstrip('#>').strip()

            driver = driver_cls(net_connect)

            version    = driver.get_version()
            model      = driver.get_model() if hasattr(driver, "get_model") else "Non Rilevato"
            serial     = driver.get_serial()
            backup_cmd = driver.get_backup_command()

            # Il backup e' l'uscita piu' grande della sessione, ed era l'unico
            # send_command del triage senza read_timeout: prendeva il default
            # di netmiko, 10 secondi, mentre i comandi accessori qui sotto ne
            # hanno 30. Su un WLC AireOS con qualche decina di AP
            # 'show run-config commands' non ci sta dentro, e netmiko riporta
            # "Pattern not detected: '(<hostname>) >' in output" — che si legge
            # come un prompt sbagliato ed e' invece solo tempo scaduto.
            raw_out = net_connect.send_command(backup_cmd,
                                               read_timeout=BACKUP_READ_TIMEOUT)
            config_out = raw_out if isinstance(raw_out, str) else str(raw_out or "")

            from services.config_drift.normalize import TRIAGE_MARKER
            config_out += f"\n\n{TRIAGE_MARKER}\n"
            extras = triage_extra_commands(vendor, privileged=bool(secret))
            if extras:
                # Linux's bare `hostname` output is written as `hostname <name>`
                # so extract_hostname_from_config reads it.
                config_out += _run_tagged(net_connect, extras,
                                          read_timeout=TRIAGE_EXTRA_TIMEOUT.get(vendor),
                                          prefix_hostname=(vendor == 'linux'))

            refusal = _serial_refusal(device, serial, config_out, accept_serial)
            if refusal:
                return refusal
            update_version_inventory(ip, vendor, version, "online", model=model,
                                     serial=serial, tenant=device.get('Group'))

            hostname_from_cfg = extract_hostname_from_config(config_out)
            sys_name = hostname_from_cfg or live_hostname or f"{vendor}_{ip}"

            update_device_hostname(ip, sys_name, device.get('Group'))

            file_path = save_backup(device, sys_name, config_out)
            # The single point every collected config flows through: no second
            # scheduler and no separate collection path for drift.
            config_changed = None  # None = history not written, so not known
            try:
                from services.config_drift import history
                config_changed = history.record_version(device, config_out)
            except Exception as e:
                # History is an observer. A failure here must never fail a backup
                # that succeeded.
                logging.warning(f"Storico config non aggiornato per {device.get('IP')}: {e}")

            # Redundancy detection: updates/dissolves the group associated
            # with this management IP. A switch stack and a controller HA pair
            # are the same slot on the same key, so exactly ONE upsert runs
            # per device -- see parse_device_redundancy.
            try:
                from redundancy import service as redundancy_service
                group_type, redundancy_members = parse_device_redundancy(config_out, vendor)
                redundancy_service.upsert_redundancy_from_cli(
                    device.get("Group") or "", ip, sys_name,
                    redundancy_members, group_type,
                )
            except Exception as stack_err:
                logging.warning(f"Rilevamento ridondanza fallito per {ip}: {stack_err}")

            log_audit(f"Triage e backup completati con successo per dispositivo '{ip}' (Firmware: '{version}').")
            return {"status": "success", "version": version, "hostname": sys_name, "file": file_path,
                    "model": model, "serial": serial, "config_changed": config_changed}

    except net_ssh.DeviceHostKeyError as e:
        return _host_key_refusal(device, e)
    except Exception as e:
        logging.error(f"Errore su {ip}: {str(e)}")
        st = _failure_status(e)
        update_version_inventory(ip, vendor, "Non Rilevata", st, tenant=device.get('Group'))
        log_audit(f"Triage fallito per dispositivo '{ip}': errore di connessione/autenticazione ({str(e)}).")
        return {"status": "error", "message": str(e), "inventory_status": st}


def probe_device(device):
    """Discovery probe: connects, verifies credentials, reads the hostname.

    Deliberately NOT run_backup_and_triage. A subnet scan touches every host
    with port 22 open, and the full backup is 22+ commands, each with its own
    read timeout: a single host that answers on 22 without being the declared
    vendor costs minutes, and the whole scan looks frozen. Here the cost per
    host is bounded by the connection plus one command.

    Returns {"status": "success", "hostname": str|None} or
            {"status": "error", "message": str}.
    """
    refusal = _manual_refusal(device)
    if refusal:
        return refusal
    vendor = device['Vendor'].lower()
    try:
        _, netmiko_type = resolve_driver(vendor)
    except ValueError as e:
        return {"status": "error", "message": str(e)}

    username, password, secret = get_device_credentials(device)
    cli_kind, cli_port = get_cli_transport(device)
    device_params = {
        'device_type': _cli_device_type(netmiko_type, cli_kind),
        'host': device['IP'],
        'port': cli_port,
        'username': username,
        'password': password,
        'secret': secret,
        'timeout': 15,
        'auth_timeout': 10,
        'banner_timeout': 10,
    }
    try:
        with ConnectHandler(tenant=device.get('Group'), **device_params) as net_connect:
            if netmiko_type in ('linux', 'generic'):
                # Senza questa, le sequenze di "shell integration" cambiano il
                # prompt a ogni comando e ogni lettura va in timeout.
                # On Windows the prompt is a path, not a name; `hostname` is
                # the same command on cmd.exe.
                if netmiko_type == 'linux':
                    sanitize_session(net_connect)
                else:
                    prepare_windows_session(net_connect)
                out = net_connect.send_command("hostname", read_timeout=10)
                hostname = (out if isinstance(out, str) else str(out or "")).strip()
            else:
                hostname = net_connect.find_prompt().strip().rstrip('#>').strip()
        return {"status": "success", "hostname": hostname or None}
    except Exception as e:
        # Senza questa riga la scansione dice "0 SSH ok" e nient'altro:
        # credenziali sbagliate e "non e' un server SSH" diventano lo stesso
        # esito muto. Una riga per host con la 22 aperta, non per host vivo.
        logging.warning("Probe di %s fallito: %s", device['IP'], e)
        return {"status": "error", "message": str(e)}


# netmiko autodetect type -> SentinelNet vendor. Only the types a driver here
# speaks: anything else is reported and the user picks the vendor by hand.
AUTODETECT_VENDORS = {
    'cisco_ios': 'cisco', 'cisco_xe': 'cisco',
    'cisco_wlc': 'cisco_wlc', 'cisco_wlc_85': 'cisco_wlc',
    'hp_procurve': 'hpe', 'juniper_junos': 'juniper', 'fortinet': 'fortinet',
    'paloalto_panos': 'paloalto', 'linux': 'linux',
    'hirschmann_hios': 'hirschmann', 'moxa_nos': 'moxa',
}


class _VendorDetect(SSHDetect):
    """netmiko's SSHDetect, dialled through core.net_ssh so host-key pinning,
    legacy algorithms and bastion tunnels apply as on every other session.
    The body is SSHDetect.__init__ with our ConnectHandler in place of netmiko's."""
    def __init__(self, **params):
        self.connection = ConnectHandler(device_type='autodetect', global_cmd_verify=False, **params)
        time.sleep(3)  # as upstream: let the login banner finish
        self.initial_buffer = BaseConnection._test_channel_read(self.connection)
        self.potential_matches = {}
        self._results_cache = {}


def probe_device_auto(device):
    """probe_device for a device whose vendor is not known yet: netmiko's SSH
    autodetect names it first. Returns probe_device's result plus 'vendor'.
    Slower than probe_device: autodetect tries a handful of show commands."""
    refusal = _manual_refusal(device)
    if refusal:
        return refusal
    username, password, secret = get_device_credentials(device)
    cli_kind, cli_port = get_cli_transport(device)
    if cli_kind != 'ssh':
        return {"status": "error", "message": "Il vendor si rileva solo via SSH: sceglilo a mano."}
    try:
        guess = _VendorDetect(tenant=device.get('Group'), host=device['IP'],
                              port=cli_port, username=username,
                              password=password, secret=secret, timeout=15,
                              auth_timeout=10, banner_timeout=10).autodetect()
    except Exception as e:
        logging.warning("Rilevamento vendor di %s fallito: %s", device['IP'], e)
        return {"status": "error", "message": str(e)}
    vendor = AUTODETECT_VENDORS.get(guess or '')
    if not vendor:
        detail = f" ({guess})" if guess else ""
        return {"status": "error", "message": f"Vendor non riconosciuto{detail}: sceglilo a mano."}
    res = probe_device({**device, 'Vendor': vendor})
    res['vendor'] = vendor
    return res


def send_custom_command(device, command: str, bypass_blacklist: bool = False,
                        read_timeout=None):
    refusal = _manual_refusal(device)
    if refusal:
        return refusal
    # bypass_blacklist=True when the caller (API) has already authorized the
    # command based on role (admin, or blacklist disabled for operators).
    if not bypass_blacklist and any(cmd in command.lower() for cmd in DANGEROUS_COMMANDS):
        return {"status": "error", "message": "Comando non consentito dalla policy di sicurezza aziendale (Blacklisted)"}

    vendor = device['Vendor'].lower()
    try:
        _, netmiko_type = resolve_driver(vendor)
    except ValueError as e:
        return {"status": "error", "message": str(e)}

    username, password, secret = get_device_credentials(device)
    cli_kind, cli_port = get_cli_transport(device)
    device_params = {
        'device_type': _cli_device_type(netmiko_type, cli_kind),
        'host': device['IP'],
        'port': cli_port,
        'username': username,
        'password': password,
        'secret': secret,
        'timeout': 15,
        'auth_timeout': 10,
        'banner_timeout': 10,
    }
    try:
        with ConnectHandler(tenant=device.get('Group'), **device_params) as net_connect:
            if netmiko_type == 'linux':
                sanitize_session(net_connect)
            elif netmiko_type == 'generic':   # windows
                prepare_windows_session(net_connect)
            maybe_enable(net_connect, netmiko_type, secret)
            # read_timeout None keeps netmiko's 10 s: enough for a show, not
            # for a traceroute, which then dies with "Pattern not detected".
            kwargs = {"read_timeout": read_timeout} if read_timeout else {}
            output = net_connect.send_command(command, **kwargs)
            log_audit(f"Comando CLI '{command}' eseguito con successo sul dispositivo '{device['IP']}'.")
            return {"status": "success", "output": output}
    except Exception as e:
        log_audit(f"Esecuzione comando CLI '{command}' fallita sul dispositivo '{device['IP']}': {str(e)}")
        return {"status": "error", "message": str(e)}


# Platforms where a change is only a candidate until it is committed.
_COMMIT_PLATFORMS = ('juniper_junos', 'paloalto_panos')
_COMMIT_DONE = re.compile(
    r"commit complete|commit confirmed will be|configuration committed successfully", re.I)
_CANDIDATE_REFUSED = re.compile(
    r"^\s*(?:syntax error|unknown command|invalid syntax|invalid value|error:|server error).*",
    re.I | re.M)


def _commit_candidate(conn, commands, output, save_after) -> str:
    """Make the pushed candidate active; returns the commit's output.

    Raises ValueError when the changes are not active. A commit typed by the
    operator is left alone: a second one would confirm a 'commit confirmed'.
    """
    if all(c.lower().startswith(("run ", "show ")) for c in commands):
        return ""   # nothing was changed
    pending = "le modifiche restano nella configurazione candidate e non sono attive"
    if any(re.match(r"commit\b(?!\s+check)", c, re.I) for c in commands):
        if _COMMIT_DONE.search(output):
            return ""
        raise ValueError(f"commit non confermato dall'apparato: {pending}")
    if not save_after:
        raise ValueError(f"commit non richiesto: {pending}")
    refused = _CANDIDATE_REFUSED.search(output)
    if refused:   # half a change must not go live
        raise ValueError(f"commit non eseguito, comando rifiutato "
                         f"({refused.group(0).strip()}): {pending}")
    try:
        return conn.commit()
    except Exception as e:
        raise ValueError(f"commit fallito: {pending}. {e}") from e


def run_bulk_command(device, commands, config_mode=False, save_after=False):
    """Runs the same list of commands on a device.

    - config_mode=False: operational commands (show/exec), one by one.
    - config_mode=True:  pushes commands into configuration mode (send_config_set),
      and optionally saves the config (save_after; a commit on Junos and
      PAN-OS) — used to apply changes in bulk across multiple devices.
    The destructive-commands blacklist is applied upstream (API side).
    """
    refusal = _manual_refusal(device)
    if refusal:
        return refusal
    ip = device['IP']
    cli_kind, ssh_port = get_cli_transport(device)
    # See run_backup_and_triage: an agent-probe device is reached by its agent,
    # through the job queue, never by an SSH session opened here.
    if probe_manager.is_agent_probe(device.get('Probe')):
        return {"status": "error",
                "message": (f"Il dispositivo {ip} appartiene a una sede con agente: "
                            "i comandi passano dalla coda job dell'agente, non da "
                            "una sessione SSH aperta dal centrale.")}
    # See run_backup_and_triage: no direct probe for a bastion-only site.
    if probe_manager.has_direct_path(device.get('Probe')) and not is_reachable(ip, ssh_port):
        return {"status": "error", "message": f"Device {ip} non raggiungibile sulla porta {ssh_port} ({cli_kind.upper()})"}

    vendor = device['Vendor'].lower()
    try:
        _, netmiko_type = resolve_driver(vendor)
    except ValueError as e:
        return {"status": "error", "message": str(e)}

    username, password, secret = get_device_credentials(device)
    device_params = {
        'device_type': _cli_device_type(netmiko_type, cli_kind),
        'host': ip,
        'port': ssh_port,
        'username': username,
        'password': password,
        'secret': secret,
        'timeout': 20,
        'auth_timeout': 10,
        'banner_timeout': 10,
    }

    try:
        with ConnectHandler(tenant=device.get('Group'), **device_params) as net_connect:
            if netmiko_type == 'linux':
                sanitize_session(net_connect)
            elif netmiko_type == 'generic':   # windows
                prepare_windows_session(net_connect)
            maybe_enable(net_connect, netmiko_type, secret)
            if config_mode:
                output = net_connect.send_config_set(commands)
                # These platforms persist each change at once: no save step.
                needs_commit = netmiko_type in _COMMIT_PLATFORMS
                if needs_commit or (
                        save_after and netmiko_type not in ('fortinet', 'linux', 'generic')):
                    try:
                        output += "\n" + (
                            _commit_candidate(net_connect, commands, output, save_after)
                            if needs_commit else net_connect.save_config())
                    except Exception as se:
                        reason = str(se) or "non supportato per questo vendor"
                        output += f"\n[Salvataggio configurazione non riuscito: {reason}]"
                        log_audit(
                            f"Configurazione massiva ({len(commands)} comandi) inviata a "
                            f"'{ip}' ma NON salvata: {reason}"
                        )
                        return {"status": "partial", "output": output}
                log_audit(
                    f"Configurazione massiva ({len(commands)} comandi, save={save_after}) "
                    f"applicata con successo su '{ip}'."
                )
            else:
                parts = []
                for cmd in commands:
                    res = net_connect.send_command(cmd)
                    res_str = res if isinstance(res, str) else str(res or "")
                    parts.append(f"=== {cmd} ===\n" + res_str)
                output = "\n\n".join(parts)
                log_audit(
                    f"Comandi operativi massivi ({len(commands)}) eseguiti con successo su '{ip}'."
                )
            return {"status": "success", "output": output}
    except Exception as e:
        log_audit(f"Invio comandi massivo fallito su '{ip}': {str(e)}")
        return {"status": "error", "message": str(e)}


# ---------------------------------------------------------------------------
# NETWORK MAPPING ENGINE
# ---------------------------------------------------------------------------

def extract_hostname_from_config(content: str) -> Optional[str]:
    """Extracts the hostname from configuration lines (Cisco, HPE, and industrial switches)."""
    if re.search(r'^\s*config system global\s*$', content, re.MULTILINE):
        return _fortios_global_hostname(content)
    match = re.search(r'^\s*hostname\s+(\S+)', content, re.MULTILINE | re.IGNORECASE)
    if match:
        # PAN-OS ends the line with a semicolon.
        return match.group(1).strip().rstrip(';').strip('"')
    match = re.search(r'^\s*hostname\s+"([^"]+)"', content, re.MULTILINE | re.IGNORECASE)
    if match:
        return match.group(1).strip()
    # FortiOS: `set hostname "X"` inside config system global
    match = re.search(r'^\s*set\s+hostname\s+"?([^"\n]+)"?', content, re.MULTILINE | re.IGNORECASE)
    if match:
        return match.group(1).strip()
    # Industrial CLI (`sysname X`, `system-name X`, or `System Name : X`)
    match = re.search(r'^\s*(?:sysname|system-name|system\s+name\s*:)\s+"?([^\s"\r\n]+)"?',
                      content, re.MULTILINE | re.IGNORECASE)
    if match:
        return match.group(1).strip()
    return None


def _fortios_global_hostname(content: str) -> Optional[str]:
    """`set hostname` directly inside `config system global` (also nested in
    `config global` on multi-VDOM). Other blocks (webfilter, auto-script, ...)
    carry their own `set hostname`; multi-line quoted strings are skipped."""
    stack: List[str] = []
    in_quote = False
    for raw in content.splitlines():
        line = raw.strip()
        odd = len(re.findall(r'(?<!\\)"', line)) % 2 == 1
        if in_quote:
            in_quote = not odd
            continue
        in_quote = odd
        low = line.lower()
        if low.startswith(('config ', 'edit ')):
            stack.append(low)
        elif low in ('next', 'end'):
            if stack:
                stack.pop()
        elif not odd and stack and stack[-1] == 'config system global':
            m = re.match(r'set\s+hostname\s+"?([^"]+)"?\s*$', line, re.IGNORECASE)
            if m:
                return m.group(1).strip()
    return None


def extract_mgmt_vlan(content: str, mgmt_ip: str) -> str | None:
    """Deduces the management VLAN: looks for the SVI interface (interface VlanN)
    whose `ip address` matches the node's management IP. If the management
    IP sits on a routed interface (e.g. GigabitEthernet0/0 in Mgmt-vrf)
    there is no VLAN and None is returned (the frontend shows only the IP)."""
    if not content or not mgmt_ip:
        return None
    # "interface Vlan<N> ... ip address <ip>" blocks: the exact IP is matched.
    for m in re.finditer(r'^\s*interface\s+Vlan(\d+)\s*$(.*?)(?=^\s*interface\s|\Z)',
                         content, re.MULTILINE | re.IGNORECASE | re.DOTALL):
        vlan_id, block = m.group(1), m.group(2)
        if re.search(r'^\s*ip address\s+' + re.escape(mgmt_ip) + r'\b',
                     block, re.MULTILINE | re.IGNORECASE):
            return vlan_id
    return None


def _parse_sys_description(block: str) -> str | None:
    """
    Extracts the System Description from an LLDP detail block.

    The IOS-XE format has the description on NON-indented lines after the tag:

        System Description:
        Cisco IOS Software [IOSXE]... Version 17.16.1a ...
        Technical Support: ...

    The Ubuntu/Linux format is analogous:

        System Description:
        Ubuntu 24.04.2 LTS Linux 6.8.0-59-generic ...

    Strategy: captures all text between "System Description:" and the next
    recognizable key field or end of block. Collapses whitespace, truncates to 200 chars.
    """
    terminators = (
        r'Time remaining|System Capabilities|Enabled Capabilities|'
        r'Management Addresses|Auto Negotiation|Physical media|'
        r'Media Attachment|Vlan ID|Peer Source MAC|Port id|Local Intf|'
        r'Chassis id|Port Description|System Name'
    )
    pattern = re.compile(
        r'System Description:\s*\n'
        r'(.*?)'
        r'(?=\n\s*(?:' + terminators + r')|\Z)',
        re.IGNORECASE | re.DOTALL
    )
    m = pattern.search(block)
    if m:
        raw = m.group(1).strip()
        if raw:
            return re.sub(r'\s+', ' ', raw)[:200]

    # Fallback: description on the same line (HPE, old IOS)
    m2 = re.search(r'System Description:\s*([^\n\r]+)', block, re.IGNORECASE)
    if m2:
        return m2.group(1).strip()

    return None


# Keywords to classify the device type from hostname,
# System Description (LLDP), Platform and Capabilities (CDP). The evaluation
# order in classify_device_type establishes the priority.
_TYPE_SUBSTRINGS = {
    "firewall": ("fortigate", "fortinet", "fortiwifi", "fortios", "palo alto",
                 "paloalto", "pan-os", "panos", "firepower", "sonicwall",
                 "checkpoint", "check point", "firewall"),
    "wlc":      ("air-ct", "wism", "wireless lan controller", "wireless controller",
                 "mobility controller", "c9800", "vwlc", "wlc"),
    "ap":       ("air-ap", "aironet", "accesspoint", "access-point", "access point",
                 "wifi", "wlan"),
    "router":   ("router", "isr", "asr", "csr"),
    "phone":    ("ipphone", "ip phone", "phone", "voip"),
    "camera":   ("camera", "nvr", "videosorveglianza"),
    "server":   ("server", "esxi", "vmware", "nas", "ubuntu", "debian",
                 "linux", "windows server", "proxmox"),
    "pc":       ("workstation", "desktop", "laptop", "client"),
}
# Short/ambiguous keywords: matched only as isolated tokens to avoid false
# positives (e.g. "ap" inside "naples", "fw" inside "software").
_TYPE_TOKENS = {
    "firewall": ("asa", "ftd", "srx", "fw", "pa"),
    "router":   ("rtr",),
    "phone":    ("tel",),
    "server":   ("srv", "host"),
    "pc":       ("pc",),
}
_TYPE_ORDER = ("firewall", "wlc", "ap", "router", "phone", "camera", "server", "pc")
# Positive keywords for "switch", searched ONLY in description/platform (never
# in the hostname: a hostname like "sw-wifi-floor2" must not be confused with an
# AP). This evidence takes precedence over "ap" keywords based on hostname.
_SWITCH_SUBSTRINGS = ("catalyst", "ws-c", "c9200", "c9300", "c9500", "switch")
# Direct evidence of access point from description/platform. Cisco lightweight
# APs announce CDP Capabilities "Router Trans-Bridge": without this check the
# Capabilities (which take precedence) classify them as "router".
# "ap software" comes from the LLDP System Description; the model pattern
# covers the CDP-only case, where the only signal is the Platform.
_AP_SUBSTRINGS = ("ap software", "air-ap", "air-cap", "aironet")
_AP_MODEL_RE = re.compile(r'\b(?:c9\d{3}ax|cw91\d{2})')
# Router models: an L3 router announces CDP Capabilities "Router Switch IGMP"
# exactly like a multilayer switch, so Capabilities alone would classify it
# as "switch". The model in the Platform is more specific.
_ROUTER_MODEL_RE = re.compile(r'\b(?:isr|asr|csr)\d')

# Model number -> device type, built from Cisco's own product-family lists.
#
# The model is the only field that names the hardware. Everything else lies:
# CDP Capabilities are coarse (a lightweight AP announces "Router
# Trans-Bridge", an L3 switch and a router both announce "Router Switch
# IGMP"), and a hostname is whatever the last technician typed. So when a
# model is recognised here, nothing below gets a vote.
#
# First match wins, and the order is the whole point, because Cisco reuses the
# same number across product lines:
#   * "Catalyst" spans the campus switches, the 8000 routers, the 9800
#     controller and the 9124/9136/9163 outdoor APs, so the name alone
#     classifies nothing;
#   * 9200/9300/9500/9800 name both Catalyst and Nexus families, so Nexus is
#     claimed first;
#   * Firepower 9300 would otherwise read as a Catalyst 9300 switch;
#   * every Catalyst / Cisco Wireless AP is a 91xx (9105 through 9179), and
#     that is exactly what separates them from the 92xx-96xx switches.
# The Aironet families (1540-4800) are matched only behind their AIR- prefix:
# bare "2800"/"3800" collide with the ISR generations of the same numbers.
_MODEL_TYPE_RULES = (
    ("firewall", r"\basa5\d|\bfpr-?\d|firepower|\bftd\b"),
    ("switch",   r"nexus|\bn[23579]k\b"),
    # (?!\d) rather than \b after a family number: a real model string glues the
    # variant straight onto it ("C9115AXI-E", "C9800-CL"), and \b would demand a
    # separator that is not there while still refusing "C93180YC".
    ("wlc",      r"air-ct|\b(?:c-?)?9800(?!\d)|wism|mobility express"),
    ("ap",       r"air-(?:ap|cap|lap|sap)|aironet|\b(?:c|cw|iw)?91\d{2}(?!\d)"),
    # Before the switches, because the Catalyst 8000 edge platforms are
    # routers and would otherwise be claimed by the bare "catalyst" keyword.
    ("router",   r"\b(?:isr|asr|csr)\d|\bc?8[1-5]\d{2}(?!\d)|\bc11\d{2}(?!\d)"
                 r"|\bir1\d{3}(?!\d)|\bncs\d|\besr\d{4}(?!\d)"),
    ("switch",   r"ws-c|catalyst|\b(?:c-?)?9[2-6]\d{2}(?!\d)|\bcbs\d{3}(?!\d)"
                 r"|\b(?:2960|3560|3650|3750|3850|4500|4900|4948|6500|6800|6807|6880)(?!\d)"
                 r"|\bie-?\d{4}(?!\d)|\bme-3400(?!\d)"),
)


def classify_by_model(*fields: str) -> str | None:
    """Device type deduced from a model number, or None if none is recognised.

    Several fields because the model reaches us under a different name per
    source: ``model`` from the device's own backup, ``platform`` from CDP, and
    the System Description from LLDP, which usually spells the model out too.
    """
    text = " ".join(f for f in fields if f).lower()
    if not text.strip():
        return None
    for dtype, rx in _MODEL_TYPE_RULES:
        if re.search(rx, text):
            return dtype
    return None


def _has_token(text: str, token: str) -> bool:
    return bool(re.search(r'(?:^|[^a-z0-9])' + re.escape(token) + r'(?:[^a-z0-9]|$)', text))


def classify_device_type(hostname: str = "", description: str = "",
                         platform: str = "", capabilities: str = "",
                         model: str = "") -> str:
    """Deduces the device type by combining hostname, System Description (LLDP),
    Platform and Capabilities (CDP). Returns: firewall|wlc|ap|router|phone|camera|
    server|pc|switch."""
    text = " ".join(filter(None, [hostname, description, platform])).lower()
    caps = (capabilities or "").lower()
    if not text.strip() and not caps.strip():
        return "client"
    # A recognised model number settles it: see _MODEL_TYPE_RULES.
    by_model = classify_by_model(model, platform, description)
    if by_model:
        return by_model
    # A precise model in Platform/System Description beats the Capabilities:
    # CDP bits are coarse (a lightweight AP declares "Router Trans-Bridge",
    # an L3 router "Router Switch IGMP" like any multilayer switch).
    _dp = " ".join(filter(None, [description, platform])).lower()
    # CDP/LLDP Capabilities are the most reliable signal: a device that
    # declares itself "Switch" must not be reclassified for a keyword in the name
    # (e.g. hostname with "wifi" or an "AP" segment).
    if ("switch" in caps and "access point" not in caps and "wlan" not in caps
            and not _ROUTER_MODEL_RE.search(_dp)):
        return "switch"
    if any(s in _dp for s in _AP_SUBSTRINGS) or _AP_MODEL_RE.search(_dp):
        return "ap"
    # Capabilities take absolute precedence over hostname/description/platform:
    # e.g. "Router" Capabilities must not lose to a hostname with a weak token
    # like "srv-core-01" (site naming convention), which otherwise would
    # match "server" before even looking at the capabilities.
    if caps.strip():
        for t in _TYPE_ORDER:
            if any(s in caps for s in _TYPE_SUBSTRINGS.get(t, ())):
                return t
    # "switch" evidence from description/platform (CDP/LLDP), NEVER from hostname:
    # beats "ap" keywords based only on the hostname (e.g. "sw-wifi-floor2"
    # with platform "Cisco Catalyst 9300" -> switch, not ap).
    # "FW: V1.2.3" and "fw_version" label a firmware, not a firewall.
    fw_label = re.compile(r'\bfw(?=:|[ _-]?version)')
    desc_plat = fw_label.sub('', " ".join(filter(None, [description, platform])).lower())
    switch_evidence = any(s in desc_plat for s in _SWITCH_SUBSTRINGS)
    # Platform+Description (CDP/LLDP) take precedence over the hostname, which is
    # the weakest signal: e.g. hostname "fw-edge1" with platform "Cisco ISR4321"
    # is a router, not a firewall just because the name contains the "fw" token.
    # Evaluated FIRST and SEPARATELY from the hostname (never merged into a single
    # string), otherwise a weak token in the name would beat real evidence.
    for t in _TYPE_ORDER:
        if t == "ap" and switch_evidence:
            return "switch"
        if any(s in desc_plat for s in _TYPE_SUBSTRINGS.get(t, ())):
            return t
        if any(_has_token(desc_plat, tok) for tok in _TYPE_TOKENS.get(t, ())):
            return t
    if switch_evidence:
        return "switch"
    # Last: the hostname alone, the weakest signal.
    hostname_l = fw_label.sub('', (hostname or "").lower())
    for t in _TYPE_ORDER:
        if any(s in hostname_l for s in _TYPE_SUBSTRINGS.get(t, ())):
            return t
        if any(_has_token(hostname_l, tok) for tok in _TYPE_TOKENS.get(t, ())):
            return t
    # No reliable clue: generic type, never guess "switch".
    return "client"


# Firmware versions: extracts a clean version number from a free-form string
# (LLDP/CDP System Description), useful for CVE checking.
#   "FortiGate-120G v7.4.11, ..."            -> "7.4.11"
#   "...IOS Software ... Version 17.16.1a ..." -> "17.16.1a"
def extract_version(text: str) -> str | None:
    if not text:
        return None
    m = re.search(r'\bv(?:ersion)?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?[a-z0-9().]*)',
                  text, re.IGNORECASE)
    if not m:
        m = re.search(r'(?<![\w.])([0-9]+\.[0-9]+(?:\.[0-9]+)+[a-z0-9().]*)', text)
    if not m:
        return None
    return m.group(1).strip().strip('.,);')


# Vendor clues from Platform/Description/hostname (CDP/LLDP). Returns the vendor
# key (consistent with the vendors registry) or None.
def guess_vendor(platform: str = "", description: str = "", hostname: str = "") -> str | None:
    text = " ".join(filter(None, [platform, description, hostname])).lower()
    if not text.strip():
        return None
    if "forti" in text:
        return "fortinet"
    if "palo" in text or "pan-os" in text or "panos" in text or re.search(r'\bpa-\d', text):
        return "paloalto"
    if "scalance" in text or "siemens" in text or re.search(r'\b6gk5\d', text):
        return "siemens_scalance"
    if "hirschmann" in text or "hios" in text or "belden" in text:
        return "hirschmann"
    if "moxa" in text or re.search(r'\b(eds|edr)-\d', text):
        return "moxa"
    if "westermo" in text or "weos" in text:
        return "westermo"
    if "phoenix contact" in text or "fl switch" in text or "mguard" in text:
        return "phoenix_contact"
    if re.search(r'\b(ie-\d{4}|cgs-\d{4})\b', text) or "industrial ethernet" in text:
        return "cisco_ie"
    if "aruba" in text:
        return "aruba"
    if "procurve" in text or "hpe" in text or re.search(r'\bhp\b', text):
        return "hpe"
    if "juniper" in text or "junos" in text or re.search(r'\b(srx|ex\d|mx\d|qfx)\b', text):
        return "juniper"
    if ("cisco" in text or "catalyst" in text or "nexus" in text
            or re.search(r'\b(air-|ws-c|c9\d|n9k)', text)):
        return "cisco"
    return None


# Device model from Platform (CDP) or System Description (LLDP).
#   "cisco WS-C3750E-24TD"  -> "WS-C3750E-24TD"
#   "AIR-CT3504-K9"         -> "AIR-CT3504-K9"
#   "FortiGate-120G v7.4.11" -> "FortiGate-120G"
def extract_model(platform: str = "", description: str = "") -> str | None:
    if platform:
        p = re.sub(r'^(cisco|juniper|aruba|hpe|hp|fortinet|palo\s?alto)\s+',
                   '', platform.strip(), flags=re.IGNORECASE)
        p = p.split(',')[0].strip()
        if p:
            return p
    if description:
        # "Siemens, <family>, <model>, <order no.>, HW: ..., FW: ..., <serial>"
        m = re.match(r'Siemens, [^,]+, ([^,]+)', description)
        if m:
            return m.group(1).strip()
        m = re.search(r'\b([A-Za-z][A-Za-z0-9]*-[A-Za-z0-9][\w/-]*)', description)
        if m:
            return m.group(1)
    return None


# Model from the device's own backup (best-effort, multi-vendor).
# dmidecode returns these placeholders when the manufacturer has not written
# anything into SMBIOS: they are literal strings, not models.
_DMI_PLACEHOLDERS = ("not specified", "to be filled by o.e.m.", "system product name",
                     "default string", "unknown", "none", "n/a")


def _linux_model(content: str) -> str | None:
    """Model of a Linux host: the hardware product, or the hypervisor if it is a VM.

    On a VM there is no machine model, and leaving the column empty says
    less than the hypervisor name: "VM (VMware)" is what the operator also
    sees in the virtualization console.
    """
    dmi = _backup_section(content, 'DMIDECODE') or ""
    m = re.search(r'^system-product-name:\s*(.+)$', dmi, re.IGNORECASE | re.MULTILINE)
    if m:
        value = m.group(1).strip()
        if value and value.lower() not in _DMI_PLACEHOLDERS:
            return value
    # Without the privileged tier dmidecode does not run: lscpu still declares
    # the hypervisor, which on a VM is the only hardware identity that exists.
    lscpu = _backup_section(content, 'LSCPU') or ""
    m = re.search(r'^Hypervisor vendor:\s*(.+)$', lscpu, re.IGNORECASE | re.MULTILINE)
    if m and m.group(1).strip():
        return f"VM ({m.group(1).strip()})"
    return None


def extract_model_from_backup(content: str) -> str | None:
    # A Linux artifact is recognized by the files the driver writes into it.
    # It must be intercepted BEFORE the Cisco patterns: 'Model:' in lscpu is the
    # CPU model number (e.g. "186"), and it ended up in the column instead of the machine.
    if _backup_section(content, '/etc/os-release') is not None:
        return _linux_model(content)

    # CDP/LLDP blocks describe OTHER devices (phones, APs, peer switches):
    # their 'Model:'/'Platform:' must never end up in the chassis model.
    neighbor_sections = (
        'SHOW CDP NEIGHBORS',
        'SHOW CDP NEIGHBORS DETAIL',
        'SHOW LLDP NEIGHBORS',
        'SHOW LLDP NEIGHBORS DETAIL',
    )
    filtered_lines = []
    skipping = False
    for line in content.splitlines():
        header = re.match(r'^---\s*(.*?)\s*---\s*$', line)
        if header:
            section = header.group(1).strip().strip('-').strip()
            if section:
                skipping = section.upper() in neighbor_sections
                if not skipping:
                    filtered_lines.append(line)
                continue
        if not skipping:
            filtered_lines.append(line)
    filtered = '\n'.join(filtered_lines)

    for pat in (
        r'Model [Nn]umber\s*:\s*(\S+)',
        r'^\s*Model\s*:\s*(\S+)',
        r'cisco\s+(\S+)\s*\([^)]*\)\s*processor',
        r'Hardware:\s*(\S+)',
    ):
        m = re.search(pat, filtered, re.IGNORECASE | re.MULTILINE)
        if m:
            return m.group(1).strip().strip(',')

    # If no explicit pattern survives, the first PID is read from the
    # SHOW INVENTORY block: it is the chassis product id (not of modules/SFPs).
    inventory = _backup_section(content, 'SHOW INVENTORY')
    if inventory is not None:
        m = re.search(r'^\s*PID\s*:\s*(.*)$', inventory, re.IGNORECASE | re.MULTILINE)
        if m:
            pid = m.group(1).split(',', 1)[0].strip().strip(',')
            if pid:
                return pid
    return None


def extract_serial_from_backup(content: str) -> str | None:
    """Extracts chassis serial number from switch/device backup content."""
    if not content:
        return None
    # 1. SHOW INVENTORY block (first chassis PID / SN)
    inventory = _backup_section(content, 'SHOW INVENTORY')
    if inventory is not None:
        m = re.search(r'\bSN\s*:\s*(\S+)', inventory, re.IGNORECASE)
        if m:
            sn = m.group(1).split(',')[0].strip().strip('"')
            if sn and sn.upper() not in ("N/A", "NONE", ""):
                return sn

    # Filter out CDP/LLDP neighbor sections to prevent grabbing neighbor serials
    neighbor_sections = (
        'SHOW CDP NEIGHBORS',
        'SHOW CDP NEIGHBORS DETAIL',
        'SHOW LLDP NEIGHBORS',
        'SHOW LLDP NEIGHBORS DETAIL',
    )
    filtered_lines = []
    skipping = False
    for line in content.splitlines():
        header = re.match(r'^---\s*(.*?)\s*---\s*$', line)
        if header:
            section = header.group(1).strip().strip('-').strip()
            if section:
                skipping = section.upper() in neighbor_sections
                if not skipping:
                    filtered_lines.append(line)
                continue
        if not skipping:
            filtered_lines.append(line)
    filtered = '\n'.join(filtered_lines)

    for pat in (
        r'System [Ss]erial [Nn]umber\s*:\s*(\S+)',
        r'Processor board ID\s+(\S+)',
        r'Serial-Number\s*:\s*(\S+)',
        r'Serial Number\s*:\s*(\S+)',
        r'^\s*serial\s*:\s*(\S+)',
    ):
        m = re.search(pat, filtered, re.IGNORECASE | re.MULTILINE)
        if m:
            sn = m.group(1).split(',')[0].strip().strip('"')
            if sn and sn.upper() not in ("N/A", "NONE", ""):
                return sn
    return None


def extract_ap_serials_from_config(content: str) -> list:
    """Extract AP inventory {name, serial, model} from WLC config/backup text."""
    if not content:
        return []
    aps = []
    # 1. AireOS / IOS-XE inventory blocks or show ap inventory all
    current_name = None
    current_model = None
    for line in content.splitlines():
        m_name = re.match(r'(?:NAME:\s*"([^"]+)"|AP Name\s*:\s*(\S+))', line, re.IGNORECASE)
        if m_name:
            current_name = (m_name.group(1) or m_name.group(2)).strip()
            current_model = None
            continue
        m_pid = re.search(r'PID:\s*(\S+)', line, re.IGNORECASE)
        if m_pid:
            current_model = m_pid.group(1).split(',')[0].strip()
        m_sn = re.search(r'\bSN\s*:\s*(\S+)', line, re.IGNORECASE)
        if m_sn and current_name:
            sn = m_sn.group(1).strip().strip(',').strip('"')
            if sn and sn.upper() not in ("N/A", "NONE", ""):
                aps.append({
                    "name": current_name,
                    "serial": sn,
                    "model": current_model or "",
                })
            current_name = None
            current_model = None

    # 2. FortiGate WTP configuration: config wireless-controller wtp -> edit "SERIAL"
    wtp_blocks = re.findall(r'config\s+wireless-controller\s+wtp(.*?)(?:end\b|config\s+)', content, re.DOTALL | re.IGNORECASE)
    for block in wtp_blocks:
        for m_edit in re.finditer(r'edit\s+"?([A-Z0-9_\-]+)"?', block, re.IGNORECASE):
            wtp_id = m_edit.group(1).strip()
            if re.match(r'^(?:FP|FAP|FS|FGT)[A-Z0-9]{8,}$', wtp_id, re.IGNORECASE):
                name_match = re.search(rf'edit\s+"?{re.escape(wtp_id)}"?.*?(?:set\s+name\s+"?([^"\n\r]+)"?|next\b)', block, re.DOTALL | re.IGNORECASE)
                ap_name = (name_match.group(1).strip() if (name_match and name_match.group(1)) else wtp_id)
                aps.append({
                    "name": ap_name,
                    "serial": wtp_id,
                    "model": "FortiAP",
                })
    return aps


def _backup_section(content: str, tag: str) -> str | None:
    """Returns the text block appended to the backup under '--- <TAG> ---'."""
    sec = re.search(rf'--- {tag} ---\s*\n(.*?)(?=\n--- |\n===|\Z)',
                    content, re.DOTALL | re.IGNORECASE)
    return sec.group(1) if sec else None


# Stack unit state (Cisco) -> MemberState of redundancy.models
_STACK_STATE_MAP = {
    'ready': 'ready',
    'provisioned': 'provisioned',
    'v-mismatch': 'version_mismatch',
    'version mismatch': 'version_mismatch',
    'removed': 'rp_down',
}


def _parse_stack_cisco(content: str) -> list[dict]:
    """Units of a StackWise stack from 'show switch' + 'show inventory'."""
    members: dict[int, dict] = {}

    block = _backup_section(content, 'SHOW SWITCH')
    if block:
        # E.g.: "*1       Active   0c6e.e2xx.xxxx     15     V02     Ready"
        # The middle columns (mac/priority/hw) vary by platform: only
        # index, role and final state are anchored, without leaving the row.
        for m in re.finditer(
            r'^[ \t]*\*?[ \t]*(\d+)[ \t]+(Active|Standby|Member|Master|Slave)[ \t]+'
            r'(?:\S+[ \t]+)*?(Ready|Provisioned|V-Mismatch|Version Mismatch|Removed)[ \t]*$',
            block, re.MULTILINE | re.IGNORECASE,
        ):
            idx = int(m.group(1))
            role_raw = m.group(2).lower()
            members[idx] = {
                'member_index': idx,
                'role': 'master' if role_raw in ('active', 'master') else 'member',
                'serial': None,
                'model': None,
                'state': _STACK_STATE_MAP.get(m.group(3).lower(), 'ready'),
            }

    # 'show inventory': NAME: "Switch 1" ... PID: WS-C3850-24XS-S , VID: V02, SN: FOCxxxx
    # The FIRST occurrence per unit counts: subsequent entries with the same
    # prefix are components (power supplies, fans), not the chassis.
    inv = _backup_section(content, 'SHOW INVENTORY')
    if inv:
        for m in re.finditer(
            r'NAME:\s*"(?:Switch|Chassis)?\s*(\d+)[^"]*".{0,200}?'
            r'PID:\s*(\S+).{0,120}?SN:\s*(\S+)',
            inv, re.DOTALL | re.IGNORECASE,
        ):
            idx = int(m.group(1))
            unit = members.setdefault(idx, {
                'member_index': idx, 'role': 'member', 'state': 'ready',
                'serial': None, 'model': None,
            })
            if unit['serial'] is None:
                unit['model'] = m.group(2).strip().strip(',')
                unit['serial'] = m.group(3).strip().strip(',')

    return [members[i] for i in sorted(members)]


_STACK_PARSERS = {'cisco': _parse_stack_cisco}


def parse_switch_stack(content: str, vendor: str) -> list[dict] | None:
    """Physical units of a stack from the backup text, or None if the device
    is not a stack (or the vendor is not supported)."""
    parser = _STACK_PARSERS.get(str(vendor or '').lower())
    if not parser:
        return None
    members = parser(content)
    return members if len(members) >= 2 else None


def parse_device_redundancy(content: str, vendor: str):
    """(group_type, members) for this device's redundancy, members None if none.

    A device is a switch stack OR a controller HA pair, never both, and the
    group is keyed on its management IP. Deciding here keeps the triage to a
    single upsert: running both would make the second one dissolve the group
    the first had just written.
    """
    from redundancy.models import GroupType
    from redundancy.parsers.cisco_wlc import SSO_PARSERS, parse_wlc_sso
    if str(vendor or '').lower() in SSO_PARSERS:
        return GroupType.SSO, parse_wlc_sso(content, vendor)
    return GroupType.STACK, parse_switch_stack(content, vendor)


def parse_vtp_status(content: str) -> tuple[str | None, str | None]:
    """Extracts (vtp_mode, vtp_domain) from the device itself: first from
    'show vtp status', then from the running-config, finally from the most
    frequent VTP domain announced by CDP neighbors (useful to estimate the extent)."""
    mode = domain = None

    sec = re.search(r'--- SHOW VTP STATUS ---\s*\n(.*?)(?=\n--- |\n===|\Z)',
                    content, re.DOTALL | re.IGNORECASE)
    if sec:
        block = sec.group(1)
        mm = re.search(r'VTP Operating Mode\s*:\s*(\S+)', block, re.IGNORECASE)
        dm = re.search(r'VTP Domain Name\s*:\s*(\S+)', block, re.IGNORECASE)
        if mm:
            mode = mm.group(1).strip()
        if dm:
            domain = dm.group(1).strip()

    if not mode:
        cm = re.search(r'^\s*vtp\s+mode\s+(\S+)', content, re.MULTILINE | re.IGNORECASE)
        if cm:
            mode = cm.group(1).strip().capitalize()
    if not domain:
        cd = re.search(r'^\s*vtp\s+domain\s+(\S+)', content, re.MULTILINE | re.IGNORECASE)
        if cd:
            domain = cd.group(1).strip().strip("'\"")

    if not domain:
        cdp_doms = re.findall(r"VTP Management Domain:\s*'([^']+)'", content, re.IGNORECASE)
        if cdp_doms:
            domain = max(set(cdp_doms), key=cdp_doms.count)

    return mode, domain


def parse_cdp_lldp_neighbors(content: str) -> list:
    """
    Parses the CDP and LLDP neighbor tables present in the backup file.
    Returns a list of dicts with keys:
        neighbor_id, neighbor_ip, local_port, remote_port, version
    """
    neighbors: list[dict] = []

    # ------------------------------------------------------------------
    # 1. CDP Neighbors Detail (Cisco) — block parsing to also capture
    #    Platform/Capabilities (device type), Version and VTP Management Domain.
    # ------------------------------------------------------------------
    cdp_detail_section = re.search(
        r'--- SHOW CDP NEIGHBORS DETAIL ---\s*\n(.*?)(?=\n--- [A-Z]|\n===|\Z)',
        content, re.DOTALL | re.IGNORECASE
    )
    cdp_detail_body = cdp_detail_section.group(1) if cdp_detail_section else content
    # Some releases print no dashed line between neighbors.
    for block in re.split(r'(?im)-{15,}|^(?=[ \t]*Device ID:)', cdp_detail_body):
        dev_m = re.search(r'Device ID:\s*([^\n\r]+)', block, re.IGNORECASE)
        if not dev_m:
            continue
        # NX-OS announces 'hostname(serial)': with the serial the name matches
        # neither the inventory nor the same neighbor seen via LLDP.
        device_id  = re.sub(r'(?<=.)\([0-9A-Z]{11}\)$', '', dev_m.group(1).strip())
        # The management address is what identifies the device in the inventory;
        # the interface address is only the fallback.
        mgmt_m     = re.search(r'M(?:ana)?ge?m(?:en)?t address\(es\):(.*)', block, re.IGNORECASE | re.DOTALL)
        ip_re      = r'IP(?:v4)? address:\s*([0-9]+(?:\.[0-9]+){3})'
        ip_m       = ((re.search(ip_re, mgmt_m.group(1), re.IGNORECASE) if mgmt_m else None)
                      or re.search(ip_re, block, re.IGNORECASE))
        iface_m    = re.search(r'Interface:\s*([^,\n]+),\s*Port ID \(outgoing port\):[ \t]*([^\n\r]*)',
                               block, re.IGNORECASE)
        plat_m     = re.search(r'Platform:\s*([^,\n]+?)\s*,\s*Capabilities:\s*([^\n\r]*)',
                               block, re.IGNORECASE)
        ver_m      = re.search(r'Version\s*:\s*\n?(.*?)(?=\n\s*(?:Technical Support|advertisement|Copyright|VTP|Native VLAN|Duplex|Management|Holdtime)|\Z)',
                               block, re.IGNORECASE | re.DOTALL)
        vtp_m      = re.search(r"VTP Management Domain:\s*'?([^'\n\r]+)'?", block, re.IGNORECASE)
        platform     = plat_m.group(1).strip() if plat_m else None
        capabilities = plat_m.group(2).strip() if plat_m else None
        ver_text     = ver_m.group(1).strip() if ver_m else None
        neighbors.append({
            "neighbor_id": device_id,
            "neighbor_ip": ip_m.group(1).strip() if ip_m else None,
            "local_port":  iface_m.group(1).strip() if iface_m else "Unknown",
            "remote_port": (iface_m.group(2).strip() if iface_m else "") or "Unknown",
            "version":     extract_version(ver_text) if ver_text else None,
            "platform":    platform,
            "capabilities": capabilities,
            "vtp_domain":  vtp_m.group(1).strip().strip("'") if vtp_m else None,
            "_cdp": True,
        })

    # ------------------------------------------------------------------
    # 2. CDP Neighbors summary (fallback if no detail)
    # ------------------------------------------------------------------
    if not neighbors:
        cdp_section = re.search(
            r'--- SHOW CDP NEIGHBORS ---\s*\n(.*?)(\n---|\Z)', content, re.DOTALL | re.IGNORECASE
        )
        if cdp_section:
            lines   = cdp_section.group(1).strip().split('\n')
            started = False
            for line in lines:
                if "Device ID" in line or "Local Intrfce" in line:
                    started = True
                    continue
                if not started or not line.strip() or line.startswith("Capability") or line.startswith("---"):
                    continue
                parts = re.split(r'\s{2,}', line.strip())
                if len(parts) >= 5:
                    neighbors.append({
                        "neighbor_id": parts[0].strip(),
                        "neighbor_ip": None,
                        "local_port":  parts[1].strip(),
                        "remote_port": parts[-1].strip(),
                        "version": None,
                    })

    # ------------------------------------------------------------------
    # 3. LLDP remote-device table (HPE)
    # ------------------------------------------------------------------
    lldp_section = re.search(
        r'Local Port\s+\|\s+Chassis ID.*?\n(.*?)(?=\n---|\Z)', content, re.DOTALL | re.IGNORECASE
    )
    if lldp_section:
        for line in lldp_section.group(1).strip().split('\n'):
            if '-' in line and '+' in line:
                continue
            parts = [p.strip() for p in line.split('|')]
            if len(parts) >= 5:
                local_port = parts[0]
                port_id    = parts[2]
                sys_name   = parts[4]
                if sys_name and sys_name not in ('System Name', '----------'):
                    neighbors.append({
                        "neighbor_id": sys_name,
                        "neighbor_ip": None,
                        "local_port":  local_port,
                        "remote_port": port_id,
                        "version": None,
                    })

    # ------------------------------------------------------------------
    # 4. LLDP detail IP harvest (legacy Cisco formats)
    # ------------------------------------------------------------------
    # The gaps are bounded on purpose. With an unbounded `.*?` under DOTALL,
    # every "System Name" not followed by a "PortId" made the engine scan to
    # the end of the file: 21 of 30 real backups hit that, it cost ~0.8s per
    # pass and matched nothing at all. One LLDP entry's fields sit within a few
    # hundred characters of each other, never megabytes apart.
    lldp_details_old = re.findall(
        r'System Name\s*:\s*([^\n\r]+).{0,2000}?PortId\s*:\s*([^\n\r]+)'
        r'.{0,2000}?IPv4 Address\s*:\s*([^\n\r]+)',
        content, re.DOTALL | re.IGNORECASE
    )
    for sys_name, port_id, ip in lldp_details_old:
        neighbors.append({
            "neighbor_id": sys_name.strip(),
            "neighbor_ip": ip.strip(),
            "local_port":  "Unknown",
            "remote_port": port_id.strip(),
            "version": None,
        })

    # ------------------------------------------------------------------
    # 5. LLDP neighbors summary — Cisco "show lldp neighbors"
    # ------------------------------------------------------------------
    lldp_summary: list[dict] = []
    lldp_cisco_section = re.search(
        r'--- SHOW LLDP NEIGHBORS ---\s*\n(.*?)(\n---|\Z)', content, re.DOTALL | re.IGNORECASE
    )
    if lldp_cisco_section:
        lines   = lldp_cisco_section.group(1).strip().split('\n')
        started = False
        for line in lines:
            if "Device ID" in line or "Local Intf" in line:
                started = True
                continue
            if (not started or not line.strip() or line.startswith("Capability")
                    or line.startswith("---") or "Total entries" in line):
                continue
            parts = re.split(r'\s{2,}', line.strip())
            if len(parts) >= 5:
                lldp_summary.append({
                    "neighbor_id": parts[0].strip(),
                    "neighbor_ip": None,
                    "local_port":  parts[1].strip(),
                    "remote_port": parts[-1].strip(),
                    "version": None,
                })

    # ------------------------------------------------------------------
    # 6. LLDP neighbors detail — Cisco IOS / IOS-XE
    #
    #  Real IOS-XE format:
    #    ------------------------------------------------
    #    Local Intf: Et0/1
    #    System Name: sw2.lab.local
    #    System Description:
    #    Cisco IOS Software [IOSXE]... Version 17.16.1a ...   <- NOT indented
    #    Technical Support: ...
    #    Management Addresses:
    #        IP: 192.168.31.183                               <- 4 spaces
    #    ------------------------------------------------
    #
    #  Ubuntu LLDP format:
    #    System Description:
    #    Ubuntu 24.04.2 LTS Linux 6.8.0-59-generic ...       <- NOT indented
    # ------------------------------------------------------------------
    lldp_detail_section = re.search(
        r'--- SHOW LLDP NEIGHBORS DETAIL ---\s*\n(.*?)(?=\n--- [A-Z]|\n===|\Z)',
        content, re.DOTALL | re.IGNORECASE
    )
    detail_ports: set[str] = set()
    if lldp_detail_section:
        lldp_body = lldp_detail_section.group(1)
        # NX-OS prints no separator: each neighbor starts at its Chassis id.
        nxos_lldp = re.search(r'^\s*Local Port id:', lldp_body, re.IGNORECASE | re.MULTILINE)
        raw_blocks = re.split(r'(?im)^(?=[ \t]*Chassis id:)' if nxos_lldp else r'-{20,}', lldp_body)

        for block in raw_blocks:
            if not block.strip():
                continue

            local_port_m = re.search(r'(?:Local Intf|Local Port id):\s*([^\n\r]+)', block, re.IGNORECASE)
            port_id_m    = re.search(r'Port id:\s*([^\n\r]+)',          block, re.IGNORECASE)
            port_desc_m  = re.search(r'Port Description:\s*([^\n\r]+)', block, re.IGNORECASE)
            sys_name_m   = re.search(r'System Name:\s*([^\n\r]+)',      block, re.IGNORECASE)
            chassis_m    = re.search(r'Chassis id:\s*([^\n\r]+)',       block, re.IGNORECASE)

            # Management IP: indented IOS-XE or alternative formats
            ip_m = (
                re.search(
                    r'Management Addresses?:.*?^\s+IP:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)',
                    block, re.IGNORECASE | re.MULTILINE | re.DOTALL
                )
                or re.search(
                    r'(?:Management Address\s*[-\u2013]\s*IPv4|Management Address|IP Address):\s*'
                    r'([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)',
                    block, re.IGNORECASE
                )
            )

            # System Description — handles both indented and non-indented
            version_str = _parse_sys_description(block)
            if local_port_m:
                detail_ports.add(_normalize_iface(local_port_m.group(1)))

            # PLCs, drives and PCs leave System Name out, or put the product
            # name in it; their own name is the chassis id.
            name    = sys_name_m.group(1).strip() if sys_name_m else ""
            chassis = chassis_m.group(1).strip() if chassis_m else ""
            if name.lower() in ("null", "(none)", "not advertised"):
                name = ""
            by_chassis = False
            if ((not name or ' ' in name) and chassis and ' ' not in chassis
                    and not _mac_key(chassis) and not _looks_like_ip(chassis)):
                name, by_chassis = chassis, True
            elif not name and version_str:
                name, by_chassis = chassis, True
            # A bare MAC with no description says nothing the MAC table does not.
            if not name:
                continue

            remote_port = "Unknown"
            port_id = port_id_m.group(1).strip() if port_id_m else ""
            # PROFINET: "port-001.<station name>"
            port_id = re.sub(r'^(port-\d{3})\..*', r'\1', port_id)
            # The description is free text once someone configures it ('to core'):
            # a port id that is an interface name wins. A MAC or an index does not.
            if re.fullmatch(r'[A-Za-z][A-Za-z-]*\d+(?:[/.:]\d+)*', port_id) and not _mac_key(port_id):
                remote_port = port_id
            elif port_desc_m and port_desc_m.group(1).strip() != "null":
                remote_port = port_desc_m.group(1).strip()
            elif port_id:
                remote_port = port_id

            neighbors.append({
                "neighbor_id": name,
                "neighbor_ip": ip_m.group(1).strip() if ip_m else None,
                "local_port":  local_port_m.group(1).strip() if local_port_m else "Unknown",
                "remote_port": remote_port,
                "version":     extract_version(version_str or ""),
                "description": version_str,
                # Often the neighbour's MAC; some devices put their name here.
                "chassis_id":  chassis or None,
                # An endpoint, not a network device: see uplink_ports_from_backup.
                "named_by_chassis": by_chassis,
            })
    neighbors.extend(n for n in lldp_summary
                     if _normalize_iface(n["local_port"]) not in detail_ports)

    # ------------------------------------------------------------------
    # Smart deduplication — keeps the richest entry
    # per (local_port, base_hostname) pair.
    # ------------------------------------------------------------------
    merged: dict = {}
    for n in neighbors:
        neigh_id = str(n.get("neighbor_id") or "")
        local_port = str(n.get("local_port") or "")
        base_id  = base_hostname(neigh_id)
        key      = (_normalize_iface(local_port), base_id.lower())

        if key not in merged:
            merged[key] = dict(n)
        else:
            existing = merged[key]
            if n.get("neighbor_ip") and not existing.get("neighbor_ip"):
                existing["neighbor_ip"] = n["neighbor_ip"]
            if n.get("version") and not existing.get("version"):
                existing["version"] = n["version"]
            for fld in ("platform", "capabilities", "vtp_domain", "description", "chassis_id"):
                if n.get(fld) and not existing.get(fld):
                    existing[fld] = n[fld]
            # Over a CDP port name only its own short form wins: an industrial
            # switch calls the same port "port-002" in LLDP.
            if (n.get("remote_port") and n["remote_port"] != "Unknown"
                    and (existing.get("remote_port") == "Unknown"
                         or (len(n["remote_port"]) < len(existing.get("remote_port", ""))
                             and (not existing.get("_cdp")
                                  or _normalize_iface(n["remote_port"])
                                  == _normalize_iface(existing["remote_port"]))))):
                existing["remote_port"] = n["remote_port"]

    # ------------------------------------------------------------------
    # Consolidation by PHYSICAL PORT: CDP and LLDP on the same port describe
    # the SAME neighbor, sometimes with different names (e.g. hostname via LLDP,
    # MAC/serial via CDP). They are merged into a single entry so as not to duplicate the
    # node, recording alternative names/versions (name_options) for the user's
    # possible choice. Aggregated or unknown ports are not consolidated.
    by_port: dict = {}
    singles: list = []
    for n in merged.values():
        lp = (n.get("local_port") or "").strip()
        # The key uses the NORMALIZED interface so "GigabitEthernet1/0/34"
        # (CDP) and "Gi1/0/34" (LLDP) fall on the same physical port.
        norm = _normalize_iface(lp)
        if not lp or lp.lower() == "unknown" or _is_portchannel_port(lp):
            singles.append(n)
        else:
            by_port.setdefault(norm, []).append(n)

    def _looks_like_mac(name: str) -> bool:
        s = re.sub(r'[.:\-]', '', (name or '')).lower()
        return bool(re.fullmatch(r'[0-9a-f]{12}', s))

    final: list = []
    for group in by_port.values():
        # Several CDP neighbors on one port are several devices behind a hub or
        # an unmanaged switch, not one device with two names. Same IP = same
        # device, seen twice after a rename.
        cdp = [e for e in group if e.get("_cdp")]
        ips = [e["neighbor_ip"] for e in cdp if e.get("neighbor_ip")]
        if len(cdp) > 1 and len(ips) == len(cdp) == len(set(ips)):
            # LLDP may repeat one of them under another name: same IP, no extra node.
            final.extend(e for e in group if e.get("_cdp") or e.get("neighbor_ip") not in ips)
            continue
        # Same for LLDP: several chassis ids are several devices.
        by_chassis_id: dict = {}
        for e in group:
            if e.get("chassis_id"):
                by_chassis_id.setdefault(_mac_key(e["chassis_id"]) or e["chassis_id"].lower(), e)
        if len(by_chassis_id) > 1:
            seen_ips = {e["neighbor_ip"] for e in by_chassis_id.values()}
            final.extend(by_chassis_id.values())
            final.extend(e for e in group
                         if not e.get("chassis_id") and e.get("neighbor_ip") not in seen_ips)
            continue
        if len(group) == 1:
            final.append(group[0])
            continue
        # Canonical: prefer a readable hostname (not MAC), then whoever has version/IP.
        group.sort(
            key=lambda e: (
                0 if _looks_like_mac(e["neighbor_id"]) else 1,
                1 if e.get("version") else 0,
                1 if e.get("neighbor_ip") else 0,
            ),
            reverse=True,
        )
        canonical = dict(group[0])
        options = {}  # name -> version (dedup by name, keeps the first useful version)
        for e in group:
            nm = e["neighbor_id"]
            if nm not in options or (not options[nm] and e.get("version")):
                options[nm] = e.get("version")
        for other in group[1:]:
            for fld in ("neighbor_ip", "version", "platform", "capabilities",
                        "vtp_domain", "description", "remote_port"):
                if other.get(fld) and not canonical.get(fld):
                    canonical[fld] = other[fld]
        # Real conflict only if the NAMES differ: in that case the user chooses.
        if len(options) > 1:
            canonical["name_options"] = [{"name": k, "version": v} for k, v in options.items()]
        final.append(canonical)

    final.extend(singles)
    for n in final:
        n.pop("_cdp", None)
    return final


# Aggregated interface name patterns (Port-Channel / LAG / bundle) for the
# main vendors. Used to highlight aggregated links on the map.
PORTCHANNEL_RE = re.compile(
    r'^(?:'
    r'po\d+|'                     # Cisco IOS short:  Po1
    r'port-?channel\d*|'          # Cisco IOS long:   Port-channel1
    r'trk\d+|'                    # HP ProCurve:      Trk1
    r'lag\s*\d+|'                 # Aruba/generic:    lag 1
    r'ae\d+|'                     # Juniper:          ae0
    r'bridge-aggregation\d*|'     # HPE Comware:      Bridge-Aggregation1
    r'bagg\d+|'                   # HPE Comware short: BAGG1
    r'bundle-ether\d*|'           # Cisco IOS-XR:     Bundle-Ether1
    r'eth-trunk\d*'               # Huawei:           Eth-Trunk1
    r')',
    re.IGNORECASE,
)


def _is_portchannel_port(port: str) -> bool:
    """True if the interface name indicates an aggregate (Port-Channel/LAG)."""
    return bool(port and PORTCHANNEL_RE.match(port.strip()))


def base_hostname(name: str) -> str:
    """Hostname without its domain. A MAC ("aabb.cc00.0001"), an IP, a product
    name with spaces and a name whose first label is only a number have no
    domain to remove: cut at the dot, different devices became one."""
    first = name.split('.')[0]
    return name if first.isdigit() or ' ' in name or _mac_key(name) else first


def _looks_like_ip(value: str) -> bool:
    """True if the string is an IPv4 dotted-quad (and not a hostname)."""
    return bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', (value or '').strip()))


# Known interface abbreviations (Cisco-like) → canonical code, to make the
# long forms of the config ("Ethernet0/1") match the short ones
# announced by CDP/LLDP ("Et0/1").
_IFACE_ALIASES = {
    'ethernet': 'et', 'eth': 'et', 'et': 'et',
    'gigabitethernet': 'gi', 'gigabit': 'gi', 'gig': 'gi', 'gi': 'gi', 'ge': 'gi',
    'tengigabitethernet': 'te', 'tengige': 'te', 'tengig': 'te', 'te': 'te',
    'twogigabitethernet': 'tw', 'tw': 'tw', 'fivegigabitethernet': 'fi', 'fi': 'fi',
    'twentyfivegige': 'twe', 'twe': 'twe',
    'fortygigabitethernet': 'fo', 'fortygige': 'fo', 'fo': 'fo',
    'hundredgige': 'hu', 'hu': 'hu',
    'fastethernet': 'fa', 'fast': 'fa', 'fa': 'fa',
    'portchannel': 'po', 'port-channel': 'po', 'po': 'po',
    'vlan': 'vl', 'vl': 'vl', 'loopback': 'lo', 'lo': 'lo',
}


def _normalize_iface(name: str) -> str:
    """Normalizes an interface name to 'code+number' (e.g. Et0/1 → et0/1)."""
    if not name:
        return ''
    name = name.strip()
    m = re.match(r'^([A-Za-z][A-Za-z\-]*?)\s*([\d/\.:]+)\s*$', name)
    if not m:
        return name.lower().replace(' ', '')
    prefix = m.group(1).lower().replace('-', '')
    return f"{_IFACE_ALIASES.get(prefix, prefix)}{m.group(2)}"


def _pick_same_name(candidates, source_ip, ports, neigh_ip, devices_by_ip,
                    port_macs, own_macs):
    """Which of several inventoried devices sharing a hostname a CDP/LLDP
    neighbour is. Two switches called SW01 in two locations are two devices;
    the name alone linked every SW01 neighbour to whichever was read first.

    In order: the announced IP is one of them; the MAC table of the
    announcing switch shows, on the local port (or its Port-channel), a MAC
    that belongs to exactly one of them (its own interfaces, or its address
    in a gateway's ARP table); the one in the announcer's location, then in
    its tenant. None when every candidate's MACs are known and none of them
    is on that port: the neighbour is a third device, drawn as discovered.
    ``port_macs(switch_ip, iface)`` and ``own_macs(ip)`` return sets.
    """
    if neigh_ip in candidates:
        return neigh_ip
    seen = set()
    for port in ports:
        seen |= port_macs(source_ip, port)
    if seen:
        mine = {c: own_macs(c) for c in candidates}
        hits = [c for c in candidates if mine[c] & seen]
        if len(hits) == 1:
            return hits[0]
        if not hits and all(mine.values()):
            return None
    src = devices_by_ip.get(source_ip, {})
    for key in ("Location", "Group"):
        same = [c for c in candidates if src.get(key) and devices_by_ip.get(c, {}).get(key) == src.get(key)]
        if len(same) == 1:
            return same[0]
    return candidates[0]


def port_mac_table(switch_ip: str) -> dict:
    """The MACs the MAC tracker saw on each port of a switch, keyed by the
    normalized interface name (a Port-channel counts as a port too)."""
    from collectors import mac_history
    mac_history.init_db()
    by_port: dict = {}
    with mac_history._connect() as c:
        for r in c.execute("SELECT mac, interface, port_channel FROM mac_sightings WHERE switch_ip = ?",
                           (switch_ip,)):
            for port in (r["interface"], r["port_channel"]):
                if port:
                    by_port.setdefault(_normalize_iface(port), set()).add(r["mac"])
    return by_port


def _mac_key(value) -> str:
    """12 lowercase hex digits when ``value`` is a MAC in any notation, else ''."""
    value = (value or '').strip()
    hexes = re.sub(r'[^0-9a-fA-F]', '', value)
    return hexes.lower() if len(hexes) == 12 and re.fullmatch(r'[0-9A-Fa-f.:\-]+', value) else ''


def _same_discovered(a: dict, b: dict, port_macs) -> bool:
    """Are two announcements of the same unmanaged neighbour name one device?
    ``a``/``b``: {loc, chassis, seen: (switch_ip, local_port)}.

    The name alone merged two identical boxes in two sites (same model, same
    factory name, even the same factory IP) into one node cabled to both. A
    MAC answers it when there is one: an LLDP chassis id that is a MAC, else
    the MAC tables of the two local ports. Without MACs, the location does.
    """
    ca, cb = _mac_key(a["chassis"]), _mac_key(b["chassis"])
    if ca and cb:
        return ca == cb
    if a["chassis"] and b["chassis"] and not ca and not cb:
        if base_hostname(a["chassis"]).lower() != base_hostname(b["chassis"]).lower():
            return False
        # A factory name repeats; the description, which carries
        # model and serial on industrial devices, does not.
        if a.get("desc") and b.get("desc") and a["desc"] != b["desc"]:
            return False
    ma, mb = port_macs(*a["seen"]), port_macs(*b["seen"])
    if ma and mb:
        return bool(ma & mb)
    return a["loc"] == b["loc"]


def parse_channel_groups(config: str) -> dict:
    """Maps physical interface → Port-channel name by reading 'channel-group N'
    in the interface blocks of the running-config (Cisco IOS/IOS-XE).

    E.g.:  interface Ethernet0/1 / channel-group 10 mode active
           →  {'et0/1': 'Port-channel10'}
    """
    mapping: dict = {}
    current_iface = None
    for line in config.splitlines():
        m = re.match(r'^interface\s+(\S+)', line)
        if m:
            current_iface = m.group(1)
            continue
        if current_iface:
            cg = re.search(r'channel-group\s+(\d+)', line)
            if cg:
                mapping[_normalize_iface(current_iface)] = f"Port-channel{cg.group(1)}"
    return mapping


# Physical interface patterns (exclude SVI/Vlan/Loopback/Tunnel/Port-channel).
_PHYS_IFACE_RE = re.compile(
    r'^(?:Gigabit|TenGigabit|TwentyFiveGig|FortyGigabit|HundredGig|Fast|TwoGigabit)?'
    r'Ethernet[\d/.]+$|^(?:Gi|Te|Twe|Fo|Hu|Fa|Eth|Et)[\d/.]+$',
    re.IGNORECASE,
)


def parse_shutdown_interfaces(config: str) -> set:
    """Interfaces with ``shutdown`` in the running-config.

    This is the portion of truth the backup already contains and that the
    report ignored: a shut-down member remains a member of the aggregate, but does not compose it.
    Showing it green next to the others makes one believe the bundle is intact.
    """
    shut: set = set()
    current = None
    for line in config.splitlines():
        m = re.match(r'^interface\s+(\S+)', line)
        if m:
            current = m.group(1)
            continue
        if current and re.match(r'^\s+shutdown\s*$', line):
            shut.add(current)
            current = None      # a single line is enough to mark it
    return shut


def parse_portchannel_summary(config: str) -> dict:
    """Summarizes the Port-channels of a device (Cisco IOS/IOS-XE):
      - portchannels: {Po name: [member interfaces]}
      - singles: physical interfaces NOT in any Port-channel
    Read from the 'interface' blocks of the running-config (channel-group N)."""
    portchannels: dict = {}
    singles: list = []
    members_seen: set = set()
    current_iface = None
    for line in config.splitlines():
        m = re.match(r'^interface\s+(\S+)', line)
        if m:
            current_iface = m.group(1)
            continue
        if current_iface:
            cg = re.search(r'channel-group\s+(\d+)', line)
            if cg:
                po = f"Port-channel{cg.group(1)}"
                portchannels.setdefault(po, []).append(current_iface)
                members_seen.add(current_iface)
    # Second pass: physical interfaces declared but not members of an aggregate.
    for line in config.splitlines():
        m = re.match(r'^interface\s+(\S+)', line)
        if m:
            name = m.group(1)
            if name in members_seen:
                continue
            if _PHYS_IFACE_RE.match(name) and name not in singles:
                singles.append(name)
    return {"portchannels": portchannels, "singles": singles}


def parse_etherchannel_status(content: str) -> dict:
    """Operational state of Port-channels from 'show etherchannel summary'.
    Returns {PoNumber: {status, up, total, issue, issue_msg, members:{iface:flag}}}.
    Member flag: P=in aggregate, D=down, s=suspended, I=stand-alone, w=waiting...
    Po flag: U=in use, D=down."""
    sec = re.search(r'--- SHOW ETHERCHANNEL SUMMARY ---\s*\n(.*?)(?=\n--- |\n===|\Z)',
                    content, re.DOTALL | re.IGNORECASE)
    if not sec:
        return {}
    result = {}
    # Members wrap onto indented lines: bring them back onto the group's row.
    body = re.sub(r'\r?\n[ \t]+(?=[A-Za-z][\w/.]*\d\([\w-]+\))', ' ', sec.group(1))
    for m in re.finditer(r'^[ \t]*\d+[ \t]+Po(\d+)\(([A-Za-z]+)\)[ \t]+\S+[ \t]+(.*)$',
                         body, re.MULTILINE):
        num, po_flags, ports = m.group(1), m.group(2), m.group(3)
        members = re.findall(r'(\S+?)\(([\w-]+)\)', ports)
        total = len(members)
        up = sum(1 for _, fl in members if fl in ('P', 'bndl'))
        po_up = ('U' in po_flags) and ('D' not in po_flags)
        issue = (not po_up) or (up < total)
        if not po_up:
            issue_msg = "Port-channel DOWN"
        elif up < total:
            issue_msg = f"{total - up}/{total} interfacce non aggregate"
        else:
            issue_msg = ""
        result[num] = {
            "status": "up" if po_up else "down",
            "up": up, "total": total,
            "issue": issue, "issue_msg": issue_msg,
            "members": {ifc: fl for ifc, fl in members},
        }
    return result


def get_portchannel_report(group_filter=None) -> list:
    """Cached wrapper: see _get_portchannel_report for the real logic.

    Parsing every backup took ~1s per request. It reads exactly the files the
    network-map signature already tracks, so it rides the same invalidation.
    The result is deep-copied on the way out because the caller decorates the
    members with live SNMP state, which would otherwise poison the cache.
    """
    # The inventory is part of the key, not just the backups: the report joins
    # the two, and a device added or removed changes the answer with every
    # backup file untouched. Reading it costs ~1ms against the ~1s it guards.
    def signature():
        return (_netmap_signature(),
                tuple(sorted((d.get("IP", ""), d.get("Group", "")) for d in get_all_devices())))
    cached = _cached_by_signature(_pcreport_cache, signature, group_filter or "all",
                                  lambda: _get_portchannel_report(group_filter))
    return copy.deepcopy(cached)


def _get_portchannel_report(group_filter=None) -> list:
    """Port-channel report per device (for the Adjacency List tab). Reads the
    backups and returns [{ip, hostname, group, portchannels, singles}], filtered by group."""
    devices = get_all_devices()
    ip_to_device = {d['IP']: d for d in devices}
    report = []
    if not os.path.exists(BACKUP_FOLDER):
        return report
    for root, _dirs, files in os.walk(BACKUP_FOLDER):
        # .history holds archived config versions, not current backups: without
        # this the report grows one row per archived version per switch.
        _dirs[:] = [d for d in _dirs if d not in (".history", ".ot-vault")]
        for fn in files:
            if not fn.endswith('.txt'):
                continue
            ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', fn)
            if not ip_match:
                continue
            ip = ip_match.group(1)
            dev = ip_to_device.get(ip)
            if dev is None:
                # Backup of a device no longer in inventory: without this
                # filter it would reappear as a duplicate of the same switch at an
                # old IP, with data from weeks ago — therefore not even hideable with
                # the tenant filter.
                continue
            group = dev.get('Group') or ""
            if group_filter and group_filter != "all" and group != group_filter:
                continue
            try:
                with open(os.path.join(root, fn), 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
            except Exception:
                continue
            summary = parse_portchannel_summary(content)
            hostname = extract_hostname_from_config(content) or fn[:-4].rsplit('-', 1)[0]

            # Neighbor connected to each interface (from CDP/LLDP), to attribute
            # a device name to the Port-channel.
            neigh_by_port = {}
            for nb in parse_cdp_lldp_neighbors(content):
                lp = _normalize_iface(nb.get("local_port") or "")
                if lp and nb.get("neighbor_id"):
                    neigh_by_port.setdefault(lp, nb["neighbor_id"])

            ec_status = parse_etherchannel_status(content)
            shut = parse_shutdown_interfaces(content)
            pcs = []
            for po, members in summary["portchannels"].items():
                neighbors = []
                for m in members:
                    nm = neigh_by_port.get(_normalize_iface(m))
                    base = base_hostname(nm) if nm else nm
                    if base and base not in neighbors:
                        neighbors.append(base)
                num = re.sub(r'\D', '', po)  # "Port-channel8" -> "8"
                st = ec_status.get(num, {})
                pcs.append({
                    "name": po,
                    "members": members,
                    # Members shut down by configuration: separate field so as
                    # not to change the shape of ``members``, which has other readers.
                    "shut_members": [m for m in members if m in shut],
                    "neighbors": neighbors,
                    "status": st.get("status"),           # up|down|None(unknown)
                    "up": st.get("up"),
                    "total": st.get("total"),
                    "issue": st.get("issue", False),
                    "issue_msg": st.get("issue_msg", ""),
                })

            try:
                backup_ts = int(os.path.getmtime(os.path.join(root, fn)))
            except OSError:
                backup_ts = None
            report.append({
                "ip": ip,
                "hostname": hostname,
                "group": group,
                # When the backup was taken: without it, a "2/2 UP" from two
                # weeks ago and one from three minutes ago read the same.
                "backup_ts": backup_ts,
                "portchannels": pcs,
                "singles": summary["singles"],
            })
    report.sort(key=lambda r: r["hostname"].lower())
    return report


# Cache of generate_network_map: the recursive scan of BACKUP_FOLDER with
# regex parsing of every .txt file is expensive and is invoked on every request
# from multiple endpoints (device-classification, topology, network-map, mac uplinks).
# The cache is invalidated by an economical "signature" (count + max mtime of the
# backups, signature of the category-assignments store) computed with a single
# os.walk/stat pass, much lighter than the full scan it replaces.
_netmap_cache: dict = {"sig": None, "by_filter": {}, "sig_ts": 0.0, "last_sig": None}
# Same signature, different payload: the port-channel report parses the very
# same backup files.
_pcreport_cache: dict = {"sig": None, "by_filter": {}}
# One request computes, the others wait for its result: without it every request
# that arrives while the cache is cold repeats the same seconds of parsing, and
# they slow each other down. Taken only on a miss.
_netmap_lock = threading.RLock()


def _cached_by_signature(cache: dict, signature, key: str, compute):
    """cache["by_filter"][key], computed once per signature."""
    if cache["sig"] == signature():
        hit = cache["by_filter"].get(key)
        if hit is not None:
            return hit
    with _netmap_lock:
        sig = signature()  # again: the wait may have outlived the first one
        if cache["sig"] != sig:
            cache["sig"] = sig
            cache["by_filter"] = {}
        # Kept aside: an invalidation during compute() replaces the dict, and
        # the result computed before it must not land in the new one.
        by_filter = cache["by_filter"]
        hit = by_filter.get(key)
        if hit is None:
            hit = by_filter[key] = compute()
        return hit


def _netmap_signature():
    now = time.time()
    if _netmap_cache.get("last_sig") is not None and (now - _netmap_cache.get("sig_ts", 0)) < 4.0:
        return _netmap_cache["last_sig"]
    count = 0
    max_mtime = 0.0
    if os.path.exists(BACKUP_FOLDER):
        for root, _dirs, files in os.walk(BACKUP_FOLDER):
            _dirs[:] = [d for d in _dirs if d not in (".history", ".ot-vault")]
            for f in files:
                if not f.endswith('.txt'):
                    continue
                count += 1
                try:
                    mtime = os.path.getmtime(os.path.join(root, f))
                except OSError:
                    continue
                if mtime > max_mtime:
                    max_mtime = mtime
    cat_mtime = meta_signature()
    # The inventory belongs in the signature too: both cached reports join the
    # backups against it for group and hostname, so adding or removing a device
    # changes the answer without any backup file changing.
    from services.inventory_manager import inventory_version
    inv = inventory_version()
    # MAC data too: it tells apart devices sharing a name, so a MAC scan has
    # to redraw the map.
    from collectors import mac_history
    sig = (count, max_mtime, cat_mtime, inv, mac_history.data_version())
    _netmap_cache["last_sig"] = sig
    _netmap_cache["sig_ts"] = now
    return sig


def _enrich_map_with_redundancy(data: dict) -> dict:
    from redundancy import service as redundancy_service
    from services.inventory_manager import get_detected_versions
    try:
        from services import ping_monitor
        pm_status = ping_monitor.get_status()
        pm_devices = {d["ip"]: d for d in pm_status.get("devices", [])}
    except Exception:
        pm_devices = {}
    versions = get_detected_versions()
    badges = redundancy_service.redundancy_badges_by_ip()

    nodes = data.get("nodes", [])
    links = list(data.get("links", []))
    nodes_decorated = []
    for n in nodes:
        node_copy = dict(n)
        nid = n.get("id")
        scan = detected_for(versions, nid, n.get("group"))
        # A manual device is never probed: not measurable, whatever an older
        # scan stored for it. Live status: continuous ping monitor is authoritative when available,
        # otherwise detected_versions, otherwise preserve discovered/parsed status.
        if n.get("status") == "manual":
            pass
        elif nid in pm_devices:
            # Tri-state: "up" is None for a bastion-probe device (bastion tunnel,
            # no ICMP) — not measurable, must not render as a false "offline".
            pm_up = pm_devices[nid].get("up")
            node_copy["status"] = "online" if pm_up is True else "offline" if pm_up is False else "unknown"
            node_copy["services"] = pm_devices[nid].get("services") or []
        elif scan.get("status"):
            node_copy["status"] = scan["status"]
        elif n.get("status") != "discovered":
            node_copy["status"] = n.get("status", "unknown")

        if scan.get("version"):
            node_copy["version"] = scan["version"]
        if scan.get("vendor"):
            node_copy["vendor"] = scan["vendor"]

        node_copy["redundancy"] = badges.get(n["id"])
        nodes_decorated.append(node_copy)

    node_ids = {n["id"] for n in nodes_decorated}
    all_groups = redundancy_service.list_groups()
    for g in all_groups:
        if g.get("group_type") == "ha_pair":
            members = g.get("members", [])
            ips = [m.get("device_ip") for m in members if m.get("device_ip") and m.get("device_ip") in node_ids]
            if len(ips) == 2:
                links.append({
                    "source": ips[0],
                    "target": ips[1],
                    "kind": "redundancy_heartbeat",
                    "local_port": "HA",
                    "remote_port": "HA",
                    "is_portchannel": False,
                    "member_count": 1,
                })
    return {"nodes": nodes_decorated, "links": links}


def generate_network_map(group_filter=None) -> dict:
    """Cached wrapper: see _generate_network_map for the real logic.
    Callers (routers/catalog.py, topology.py, mac.py) only read the
    result without mutating it, so it is safe to share the cache object."""
    cached = _cached_by_signature(_netmap_cache, _netmap_signature, group_filter or "all",
                                  lambda: _generate_network_map(group_filter))
    return _enrich_map_with_redundancy(cached)


def _generate_network_map(group_filter=None) -> dict:
    """Scans backup-config and generates nodes + links for the topological map."""
    devices      = get_all_devices()
    ip_to_device = {d['IP']: d for d in devices}
    hostname_to_ip: dict = {}
    nodes_map: dict      = {}
    links: list          = []

    # Manual category overrides (user assignments) per node-id: they take
    # precedence over automatic classification from hostname/CDP/LLDP.
    try:
        category_assignments = get_category_assignments()
    except Exception:
        category_assignments = {}

    def apply_category(node_id, auto_type, tenant=None):
        from services.inventory_manager import _akey
        a = category_assignments.get(_akey(tenant, node_id))
        return a.get("category", auto_type) if a and a.get("category") else auto_type

    # Read backup files. Backups are organized in subfolders per group
    # (feature: separate backups per site), so the scan is recursive and
    # continues to recognize legacy files saved in the root.
    backup_files = []
    if os.path.exists(BACKUP_FOLDER):
        for root, _dirs, files in os.walk(BACKUP_FOLDER):
            # .history holds archived config versions: os.walk is topdown, so
            # without this an archived file is visited after its current
            # backup and last-write-wins overwrites the map with stale data.
            _dirs[:] = [d for d in _dirs if d not in (".history", ".ot-vault")]
            for f in files:
                if f.endswith('.txt'):
                    backup_files.append(os.path.join(root, f))

    parsed_devices: dict = {}
    for file_path in backup_files:
        filename = os.path.basename(file_path)
        ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', filename)
        if not ip_match:
            continue
        ip = ip_match.group(1)
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except Exception:
            continue
        hostname = extract_hostname_from_config(content)
        if not hostname:
            parts    = filename[:-4].split('-')
            hostname = "-".join(parts[:-1]) if len(parts) >= 2 else filename[:-4]
        vtp_mode, vtp_domain = parse_vtp_status(content)
        parsed_devices[ip] = {
            "hostname": hostname,
            "content": content,
            "file": file_path,
            "iface_pc": parse_channel_groups(content),
            "vtp_mode": vtp_mode,
            "vtp_domain": vtp_domain,
        }
        hostname_to_ip[hostname.lower()] = ip

    # Pre-scan of CDP/LLDP announcements from all backups to build a lookup
    # hostname/ip -> {platform, capabilities, description}. It serves to pass
    # real platform/capabilities to the classification of inventoried nodes:
    # without this, a switch announced as a neighbor by another device but
    # with "wifi"/"wlan" in the hostname (e.g. "SW-WIFI-01") would be classified
    # as an AP for lack of better signals (only hostname+vendor).
    neighbor_info: dict = {}
    for _ip, _info in parsed_devices.items():
        # Parsed once and kept: the links loop further down walks the same
        # backups again, and parsing each file twice was half the cost of
        # building the map.
        _content = _info["content"]
        _info["neighbors"] = parse_cdp_lldp_neighbors(_content)
        for _n in _info["neighbors"]:
            _nid  = _n["neighbor_id"]
            _base = base_hostname(_nid)
            _entry = {
                "platform":     _n.get("platform") or "",
                "capabilities": _n.get("capabilities") or "",
                "description":  _n.get("description") or "",
            }
            for _key in (_nid.lower(), _base.lower(), _n.get("neighbor_ip")):
                if _key:
                    neighbor_info.setdefault(_key, _entry)

        # Harvest AP serials from any WLC / switch backup configurations
        try:
            from services import ap_store
            _aps = extract_ap_serials_from_config(_content)
            if _aps:
                _group = ip_to_device.get(_ip, {}).get('Group') or ""
                ap_store.record_aps(_ip, _group, _aps)
        except Exception:
            logging.warning(f"AP serial harvest failed for {_ip}", exc_info=True)

    # Nodi inventariati
    versions = get_detected_versions()
    for ip, d in ip_to_device.items():
        pinfo  = parsed_devices.get(ip, {})
        label  = pinfo.get("hostname", ip)
        scan   = detected_for(versions, ip, d.get('Group'))
        # Never scanned is not a fault: "unknown", not "offline".
        status = "manual" if is_manual(d) else scan.get("status", "unknown")
        vendor = d.get('Vendor', 'cisco')
        # The vendor participates in classification: a Fortinet/Palo Alto device
        # is a firewall even if the hostname does not say so. If the node was
        # announced as a CDP/LLDP neighbor by another device, also use
        # real platform/capabilities/System Description (see neighbor_info).
        _ninfo = (neighbor_info.get(label.lower())
                  or neighbor_info.get(label.split('.')[0].lower())
                  or neighbor_info.get(ip)
                  or {})
        # The model the device states in its own backup, which is the strongest
        # signal there is and used to be computed for display only, three lines
        # below the classification that needed it: an inventoried switch with
        # no CDP neighbour to describe it was classified from its hostname
        # alone, so "SW06-LAB" reporting WS-C2960X came out as whatever token
        # the name happened to contain.
        model = extract_model_from_backup(pinfo.get("content", "")) if pinfo else None
        auto_type = classify_device_type(
            label,
            description=_ninfo.get("description") or vendor,
            platform=_ninfo.get("platform", ""),
            capabilities=_ninfo.get("capabilities", ""),
            model=model or scan.get("model") or "",
        )
        nodes_map[ip] = {
            "id":          ip,
            "label":       label,
            "group":       d.get('Group') or "",
            "status":      status,
            "device_type": apply_category(ip, auto_type, d.get('Group')),
            "vendor":      vendor,
            "version":     scan.get("version"),
            "vtp_mode":    pinfo.get("vtp_mode"),
            "vtp_domain":  pinfo.get("vtp_domain"),
            "model":       model,
            "serial":      (scan.get("serial")
                           or (extract_serial_from_backup(pinfo.get("content", "")) if pinfo else None)),
            # Management IP and VLAN shown inside the box on the minimalist
            # map. The IP is the inventory one (node id); the VLAN is
            # deduced from the SVI with that IP (None if on a routed interface).
            "mgmt_ip":     ip,
            "mgmt_vlan":   extract_mgmt_vlan(pinfo.get("content", ""), ip) if pinfo else None,
        }

    # Enrich the hostname→IP map with the hostnames known from the inventory
    # (CSV Hostname field) and with the "base" forms without FQDN domain. It serves to
    # collapse a neighbor onto the real node even when CDP/LLDP announces the
    # IP of any SVI (e.g. Vlan1) different from the management IP with which
    # the device is inventoried.
    for ip, d in ip_to_device.items():
        hn = (d.get('Hostname') or '').strip()
        if hn:
            hostname_to_ip.setdefault(hn.lower(), ip)
            hostname_to_ip.setdefault(hn.split('.')[0].lower(), ip)
    for hn_key in list(hostname_to_ip.keys()):
        hostname_to_ip.setdefault(hn_key.split('.')[0], hostname_to_ip[hn_key])

    # Every device answering to a name, not just the first: a hostname reused
    # in two locations needs _pick_same_name to tell the two apart.
    name_candidates: dict = {}
    def _add_name(name, dev_ip):
        for key in {name.lower(), name.split('.')[0].lower()}:
            lst = name_candidates.setdefault(key, [])
            if dev_ip not in lst:
                lst.append(dev_ip)
    for dev_ip, pinfo in parsed_devices.items():
        _add_name(pinfo["hostname"], dev_ip)
    for dev_ip, d in ip_to_device.items():
        if (d.get('Hostname') or '').strip():
            _add_name(d['Hostname'].strip(), dev_ip)

    # MAC data, read only for an ambiguous name and once per device.
    _port_mac_cache: dict = {}
    _own_mac_cache: dict = {}
    def _port_macs(switch_ip, iface):
        if switch_ip not in _port_mac_cache:
            _port_mac_cache[switch_ip] = port_mac_table(switch_ip)
        return _port_mac_cache[switch_ip].get(_normalize_iface(iface), set())
    def _own_macs(dev_ip):
        if dev_ip not in _own_mac_cache:
            from collectors import mac_history
            _own_mac_cache[dev_ip] = mac_history.own_macs(dev_ip)
        return _own_mac_cache[dev_ip]

    # Links + discovered nodes. Links are accumulated per node pair so as to
    # collapse the physical members of an aggregate (Port-Channel/LACP) into a single
    # logical link: CDP/LLDP announces the member interfaces (Et0/1, Et0/2),
    # not the Port-channel interface, so the aggregate is recognized only
    # by cross-referencing the config (channel-group) and/or the presence of multiple physical links.
    link_acc: Dict[Tuple[str, str], Any] = {}
    disc_meta: dict = {}   # discovered node id -> where its name was first seen
    for ip, info in parsed_devices.items():
        iface_pc_local = info.get("iface_pc", {})

        for neigh in info["neighbors"]:
            neigh_id    = neigh["neighbor_id"]
            neigh_ip    = neigh["neighbor_ip"]
            local_port  = neigh["local_port"]
            remote_port = neigh["remote_port"]
            neigh_ver   = neigh.get("version")
            neigh_desc  = neigh.get("description")
            neigh_plat  = neigh.get("platform")
            neigh_caps  = neigh.get("capabilities")
            neigh_dom   = neigh.get("vtp_domain")

            base_neigh_id = base_hostname(neigh_id)

            # --- Robust target node resolution (IP fix + duplicate dedup) ---
            # 1. Hostname → known management IP. It has PRIORITY over the IP announced by
            #    CDP/LLDP: the neighbor may announce the IP of any SVI (e.g.
            #    Vlan1) and not the one with which it is inventoried; relying on it
            #    would create a duplicate node with the wrong address.
            target_ip = (hostname_to_ip.get(neigh_id.lower())
                         or hostname_to_ip.get(base_neigh_id.lower()))
            same_name = [c for c in (name_candidates.get(neigh_id.lower())
                                     or name_candidates.get(base_neigh_id.lower()) or [])
                         if c != ip]
            if len(same_name) > 1:
                po = iface_pc_local.get(_normalize_iface(local_port))
                target_ip = _pick_same_name(same_name, ip, [p for p in (local_port, po) if p],
                                            neigh_ip, ip_to_device, _port_macs, _own_macs)

            # 2. Announced IP, only if it matches an already-known real node.
            if not target_ip and neigh_ip and neigh_ip in nodes_map:
                target_ip = neigh_ip

            # 3. External neighbor: key by hostname (so the same switch
            #    announced with different VLAN IPs by multiple devices does not duplicate),
            #    otherwise by announced IP.
            if not target_ip:
                if base_neigh_id and not _looks_like_ip(base_neigh_id):
                    target_ip = f"discovered_{sanitize_filename(base_neigh_id)}"
                    # The same name seen from another site is another device
                    # unless the MACs say it is the same one.
                    here = {"loc": ip_to_device.get(ip, {}).get('Location') or '',
                            "chassis": neigh.get("chassis_id") or '', "desc": neigh_desc, "seen": (ip, local_port)}
                    key, n = target_ip, 1
                    while key in disc_meta and not _same_discovered(disc_meta[key], here, _port_macs):
                        n += 1
                        key = f"{target_ip}~{n}"
                    disc_meta.setdefault(key, here)
                    target_ip = key
                else:
                    target_ip = neigh_ip or f"discovered_{sanitize_filename(base_neigh_id)}"

            if target_ip not in nodes_map:
                # Create discovered node: type deduced from Platform/Capabilities (CDP) and
                # System Description (LLDP), version and VTP domain if available.
                # The node inherits the group/tenant of the device that discovered it.
                auto_type = classify_device_type(
                    base_neigh_id, neigh_desc or "", neigh_plat or "", neigh_caps or ""
                )
                source_group = ip_to_device.get(ip, {}).get('Group') or ""
                nodes_map[target_ip] = {
                    "id":          target_ip,
                    "label":       base_neigh_id,
                    "group":       source_group,
                    "status":      "discovered",
                    # Not the neighbour's site: a discovered node is not in
                    # inventory, so tenant_for_node() files it under empty tenant
                    # and it must be read back from there. It acquires a site
                    # when it is promoted, and migrate_assignment moves it.
                    "device_type": apply_category(target_ip, auto_type),
                    "vendor":      guess_vendor(neigh_plat or "", neigh_desc or "", base_neigh_id) or "discovered",
                    "version":     neigh_ver,
                    # IP announced via CDP/LLDP (may differ from the node IP)
                    "reported_ip": neigh_ip,
                    "vtp_domain":  neigh_dom,
                    "platform":    neigh_plat,
                    "model":       extract_model(neigh_plat or "", neigh_desc or ""),
                    "name_options": neigh.get("name_options"),
                }
            else:
                node = nodes_map[target_ip]
                # Update version if the node exists but does not yet have a valid version
                existing_ver = node.get("version")
                if neigh_ver and (not existing_ver
                                  or existing_ver in ("Non Rilevata", "Unknown", "")):
                    node["version"] = neigh_ver
                # Report the announced IP if different from the real management IP:
                # it is the indicator of the "wrong IP" problem that the workaround fixes.
                if neigh_ip and neigh_ip != target_ip and not node.get("reported_ip"):
                    node["reported_ip"] = neigh_ip
                if neigh_dom and not node.get("vtp_domain"):
                    node["vtp_domain"] = neigh_dom
                # Model/platform of an inventoried node obtained from a neighbor's
                # CDP (a device does not announce its own platform to itself).
                if neigh_plat and not node.get("platform"):
                    node["platform"] = neigh_plat
                if not node.get("model"):
                    mdl = extract_model(neigh_plat or "", neigh_desc or "")
                    if mdl:
                        node["model"] = mdl

            # --- Aggregate (Port-Channel) recognition on the current member ---
            # ONLY the local interface of the reporting device is counted: it is
            # the only reliable data. The neighbor's "outgoing port" is an estimate and
            # may not match the real name on the other side (hence the risk
            # of false aggregates if endpoints are paired up).
            ln = _normalize_iface(local_port)
            rn = _normalize_iface(remote_port)
            local_pc  = iface_pc_local.get(ln)
            remote_pc = parsed_devices.get(target_ip, {}).get("iface_pc", {}).get(rn)

            link_key: Tuple[str, str] = (min(ip, target_ip), max(ip, target_ip))
            existing_acc = link_acc.get(link_key)
            acc: Dict[str, Any]
            if existing_acc is None:
                acc = {
                    "source": ip, "target": target_ip,
                    "src_ports": {}, "tgt_ports": {},      # reliable local interfaces per side
                    "src_guess": {}, "tgt_guess": {},      # estimated interfaces (neighbor's outgoing port)
                    "src_pc": set(), "tgt_pc": set(),      # aggregate name per-side (Po may differ between A and B)
                    "pc_names": set(), "name_pc": False,
                }
                link_acc[link_key] = acc
            else:
                acc = existing_acc

            if _is_portchannel_port(local_port) or _is_portchannel_port(remote_port):
                acc["name_pc"] = True

            # Assign the interfaces to the correct side based on who is reporting.
            # A CDP/LLDP entry without its port line says "Unknown": not a
            # member, and kept it was drawn on the map as a port of the bundle.
            mine, guess = (("src_ports", "tgt_guess") if ip == acc["source"]
                           else ("tgt_ports", "src_guess"))
            if local_port != "Unknown":
                acc[mine][ln] = local_port
            if remote_port != "Unknown":
                acc[guess][rn] = remote_port
            if ip == acc["source"]:
                # local_pc belongs to the source, remote_pc (estimate) to the target.
                if local_pc:  acc["src_pc"].add(local_pc)
                if remote_pc: acc["tgt_pc"].add(remote_pc)
            else:  # ip == acc["target"]
                if local_pc:  acc["tgt_pc"].add(local_pc)
                if remote_pc: acc["src_pc"].add(remote_pc)

            if local_pc:
                acc["pc_names"].add(local_pc)
            if remote_pc:
                acc["pc_names"].add(remote_pc)

    # Link emission. A link is an aggregate (Port-Channel/LAG) if:
    #  - the config declares a channel-group (pc_names), or
    #  - an announced interface is already a Port-channel (name_pc), or
    #  - BOTH sides report ≥2 distinct local interfaces toward the same
    #    neighbor (symmetric bundle). The symmetry avoids the false positive of a
    #    single cable with discordant "outgoing port" names between the two ends.
    for acc in link_acc.values():
        src, tgt = acc["source"], acc["target"]
        # Reliable interfaces (reported by the side itself); fallback to estimates.
        src_list = list((acc["src_ports"] or acc["src_guess"]).values())
        tgt_list = list((acc["tgt_ports"] or acc["tgt_guess"]).values())

        symmetric_bundle = len(acc["src_ports"]) > 1 and len(acc["tgt_ports"]) > 1
        pc_names = sorted(acc["pc_names"])
        is_pc = bool(pc_names) or acc["name_pc"] or symmetric_bundle

        # Port-channel name to show: from the config if known, otherwise
        # any Port-channel interface announced directly.
        pc_name = pc_names[0] if pc_names else None
        if not pc_name and acc["name_pc"]:
            pc_name = next((p for p in src_list + tgt_list if _is_portchannel_port(p)), None)

        member_count = max(len(src_list), len(tgt_list)) or 1

        # Aggregate name per-side: the Port-channel can have a different id on the two
        # devices (e.g. Po1 on A, Po4 on B). Each side is kept separately
        # to label the two ends of the bundle independently.
        local_pc  = sorted(acc["src_pc"])[0] if acc["src_pc"] else None
        remote_pc = sorted(acc["tgt_pc"])[0] if acc["tgt_pc"] else None
        # Fallback: if a side has no channel-group in config but announces a
        # Port-channel, use that. Never the common pc_name: that is the OTHER
        # side's id as often as not (Po8 on the core labelled the access
        # switch's end too). An unknown end stays None and the map says so.
        if not local_pc:
            local_pc = next((p for p in src_list if _is_portchannel_port(p)), None)
        if not remote_pc:
            remote_pc = next((p for p in tgt_list if _is_portchannel_port(p)), None)

        links.append({
            "source":         src,
            "target":         tgt,
            "local_port":     src_list[0] if src_list else "Unknown",
            "remote_port":    tgt_list[0] if tgt_list else "Unknown",
            "local_ports":    src_list,
            "remote_ports":   tgt_list,
            "is_portchannel": is_pc,
            "pc_name":        pc_name,
            "local_pc":       local_pc if is_pc else None,
            "remote_pc":      remote_pc if is_pc else None,
            "pc_names":       pc_names,
            "member_count":   member_count,
        })

    # Per-port facts of each cable end the backup owns: mode (access/trunk)
    # and, from 'show interfaces status', medium and speed. Keyed by the port
    # name as the link carries it, so the map looks them up as drawn.
    from core import port_media
    facts_of = {}
    for link in links:
        for end, ports in ((link["source"], link["local_ports"]), (link["target"], link["remote_ports"])):
            dev = parsed_devices.get(end)
            if not dev or end not in nodes_map:
                continue
            if end not in facts_of:
                facts_of[end] = port_media.port_facts(dev["content"])
            for p in ports:
                f = facts_of[end].get(_normalize_iface(p))
                if f:
                    nodes_map[end].setdefault("port_info", {})[p] = f

    # Manual overrides chosen by the user (name/version to resolve CDP/LLDP
    # conflicts, but also vendor/model reclassified by hand in the Categories tab):
    # they must be reflected on the map node so that, e.g., the vendor used
    # by the EUVD query is the real one and not the device hostname.
    # Keyed by (tenant, node) like apply_category: a node outside inventory is
    # filed under empty tenant.
    from services.inventory_manager import _akey
    for node_id, node in nodes_map.items():
        tenant = ip_to_device[node_id].get('Group') if node_id in ip_to_device else None
        a = category_assignments.get(_akey(tenant, node_id))
        if not a:
            continue
        if a.get("name"):
            node["label"] = a["name"]
        if a.get("ver"):
            node["version"] = a["ver"]
        if a.get("vendor"):
            node["vendor"] = a["vendor"]
        if a.get("model"):
            node["model"] = a["model"]

    nodes = list(nodes_map.values())

    # Filter by group
    if group_filter and group_filter != "all":
        group_node_ids = {n["id"] for n in nodes if n["group"] == group_filter}
        boundary_ids   = set()
        for link in links:
            if link["source"] in group_node_ids:
                boundary_ids.add(link["target"])
            if link["target"] in group_node_ids:
                boundary_ids.add(link["source"])

        valid_node_ids = group_node_ids | boundary_ids
        nodes = []
        for n in nodes_map.values():
            if n["id"] in group_node_ids:
                nodes.append(n)
            elif n["id"] in boundary_ids:
                boundary_node                = dict(n)
                boundary_node["is_boundary"] = True
                nodes.append(boundary_node)

        links = [l for l in links
                 if l["source"] in valid_node_ids and l["target"] in valid_node_ids]

    return {"nodes": nodes, "links": links}


def invalidate_netmap_cache():
    _netmap_cache["by_filter"] = {}
    _pcreport_cache["by_filter"] = {}

