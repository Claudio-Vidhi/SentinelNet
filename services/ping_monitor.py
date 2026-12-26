# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Continuous ICMP monitor for inventory devices.

Enabled from Settings: a background thread pings every inventory device at a
user-defined interval and keeps per-device state (up/down, last check,
transitions) in memory. The same round pings the «IP to check» of the links
between locations (Network Blueprint), kept apart: they are not devices, so
they count nowhere and raise no notification.

Configuration stored in app_settings.json::

    {"ping_monitor": {"enabled": true, "interval_seconds": 60}}

The worker re-reads the configuration on every cycle, so enable/disable and
interval changes apply immediately without a restart.
"""

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from core.app_settings import get_app_settings, save_app_settings
from security.security_manager import log_audit

_log = logging.getLogger("sentinelnet.ping")

DEFAULT_INTERVAL = 60
MIN_INTERVAL = 5
MAX_INTERVAL = 86400

_lock = threading.Lock()
_state = {}          # ip -> {up, last_check, last_change, checks, fails}
_lines = {}          # (org, ip) -> {up, last_check}: IPs to check of the links
_thread = None       # worker thread
_stop = threading.Event()
_cycle = threading.Event()   # wake the worker immediately on config change
_last_run = None     # timestamp of the last completed cycle


def get_config() -> dict:
    cfg = get_app_settings().get("ping_monitor") or {}
    enabled = bool(cfg.get("enabled", False))
    try:
        interval = int(cfg.get("interval_seconds") or DEFAULT_INTERVAL)
    except (TypeError, ValueError):
        interval = DEFAULT_INTERVAL
    interval = max(MIN_INTERVAL, min(MAX_INTERVAL, interval))
    return {"enabled": enabled, "interval_seconds": interval}


def save_config(enabled: bool, interval_seconds: int, username: str) -> dict:
    interval_seconds = max(MIN_INTERVAL, min(MAX_INTERVAL, int(interval_seconds)))
    save_app_settings({"ping_monitor": {
        "enabled": bool(enabled),
        "interval_seconds": interval_seconds,
    }})
    log_audit(f"Ping monitor {'enabled' if enabled else 'disabled'} "
              f"(interval {interval_seconds}s) by user '{username}'.")
    _cycle.set()  # worker re-reads the new configuration immediately
    return {"enabled": bool(enabled), "interval_seconds": interval_seconds}


def _ping_one(ip: str) -> tuple:
    from collectors.network_scanner import _ping as icmp_ping
    try:
        return ip, bool(icmp_ping(ip))
    except Exception:
        return ip, False


def _check_one(item: tuple) -> tuple:
    """ICMP plus one TCP connect per declared service port.
    Returns (ip, icmp_up, {port: open})."""
    from core.core_engine import is_reachable
    ip, ports = item
    _, icmp_up = _ping_one(ip)
    # timeout=1 as in scan_subnet: this runs devices x ports every cycle.
    return ip, icmp_up, {p: is_reachable(ip, p, timeout=1) for p in ports}


def _line_targets(direct_tenants: dict) -> dict:
    """(org, ip) -> whether a ping from here says something about the line.
    Not when either end is reached through a bastion or an agent, nor when
    another tenant uses the same address: the answer could be anyone's."""
    from services import inventory_manager, inventory_store, probe_manager
    from services.tenant_telemetry import is_telemetry_enabled
    with inventory_manager._db() as conn:
        links, locs = inventory_store.read_links(conn), inventory_store.read_locations(conn)
    out: dict = {}
    users: dict = {}
    for k in links.values():
        ip = k.get("check_ip")
        if ip:
            out[(k["org"], ip)] = (is_telemetry_enabled(k["org"], "ping")
                                   and all(probe_manager.has_direct_path(locs[s]["probe"]) for s in (k["a"], k["b"])))
            users.setdefault(ip, set(direct_tenants.get(ip, ()))).add(k["org"])
    return {(org, ip): ok and len(users[ip]) < 2 for (org, ip), ok in out.items()}


def _run_cycle() -> None:
    """One ping round over the full inventory."""
    global _last_run
    from services import inventory_manager, probe_manager
    from services.tenant_telemetry import is_telemetry_enabled
    devices = inventory_manager.get_all_devices()
    # Map IP -> Probe so a bastion-probe device can be excluded from ICMP without
    # losing its identity (a plain set of IPs would drop the Probe column).
    ip_probe = {}
    direct_tenants: dict = {}   # ip -> tenants whose device is reached from here
    ip_ports = {}   # ip -> declared service ports (union if the IP repeats across tenants)
    for d in devices:
        if inventory_manager.is_manual(d):
            continue  # never reachable by design: a ping would only paint it red
        tenant = d.get("Group") or d.get("tenant") or ""
        if probe_manager.has_direct_path(d.get("Probe") or "central"):
            direct_tenants.setdefault((d.get("IP") or "").strip(), set()).add(tenant)
        if not is_telemetry_enabled(tenant, "ping"):
            continue
        ip = (d.get("IP") or "").strip()
        if ip:
            # Shared by two tenants: measurable if either is reached from here.
            if ip not in ip_probe or not probe_manager.has_direct_path(ip_probe[ip]):
                ip_probe[ip] = d.get("Probe") or "central"
            ip_ports.setdefault(ip, set()).update(inventory_manager.service_ports(d))
    lines = _line_targets(direct_tenants)

    # A jump site is reachable over SSH only: ICMP cannot cross the bastion
    # tunnel, so these devices are never pinged and are reported "unknown"
    # rather than a false "down".
    # Same for an IP that two tenants reach directly: which of the two answers
    # depends on the VPN that is up, and a ping cannot tell.
    pingable_ips = sorted(ip for ip, probe in ip_probe.items()
                          if probe_manager.has_direct_path(probe)
                          and len(direct_tenants.get(ip, ())) < 2)
    unknown_ips = sorted(ip for ip in ip_probe if ip not in pingable_ips)

    results = {}
    service_results = {}
    line_ips = {ip for (_, ip), ok in lines.items() if ok}
    targets = sorted(line_ips.union(pingable_ips))
    if targets:
        # Same parallelism level as subnet scan: enough to avoid serializing
        # hundreds of pings, low enough not to saturate the network.
        work = [(ip, sorted(ip_ports.get(ip, ()))) for ip in targets]
        with ThreadPoolExecutor(max_workers=min(50, max(4, len(targets)))) as pool:
            for ip, icmp_up, services in pool.map(_check_one, work):
                # A host that drops ICMP but answers on a declared port is up:
                # Windows servers discard ping by default.
                results[ip] = icmp_up or any(services.values())
                service_results[ip] = services

    now = time.time()
    line_state = {key: {"up": results[key[1]] if ok else None, "last_check": now} for key, ok in lines.items()}
    results = {ip: results[ip] for ip in pingable_ips}
    events_to_emit = []
    with _lock:
        _lines.clear()
        _lines.update(line_state)
        for ip, up in results.items():
            new_status = "up" if up else "down"
            prev = _state.get(ip)
            if prev is None:
                prev = _state[ip] = {
                    "up": up, "status": new_status,
                    "last_check": now, "last_change": now,
                    "checks": 1, "fails": 0 if up else 1,
                    "consecutive_count": 1,
                    "reported_status": new_status,
                }
            else:
                if prev["up"] != up:
                    prev["last_change"] = now
                    prev["consecutive_count"] = 1
                else:
                    prev["consecutive_count"] = prev.get("consecutive_count", 1) + 1

                prev["up"] = up
                prev["status"] = new_status
                prev["last_check"] = now
                prev["checks"] += 1
                if not up:
                    prev["fails"] += 1

                # Conferma dopo 2 cicli consecutivi con lo stesso esito (anti-flapping)
                if prev["consecutive_count"] == 2 and prev.get("reported_status") != new_status:
                    prev["reported_status"] = new_status
                    events_to_emit.append((ip, None, new_status))
            _update_services(prev, ip, up, service_results.get(ip, {}), events_to_emit)
        for ip in unknown_ips:
            # No history to carry forward: a bastion-probe device has nothing to
            # transition from/to, it is simply not measurable.
            _state[ip] = {
                "up": None, "status": "unknown",
                "last_check": now, "last_change": now,
                "checks": 0, "fails": 0,
            }
        # Devices removed from inventory drop out of the state.
        for ip in list(_state.keys()):
            if ip not in ip_probe:
                del _state[ip]
        _last_run = now

    for ip, port, stat in events_to_emit:
        try:
            from services import notifications
            if port is not None:
                # Same kinds as the device events: a subscriber to device.down
                # wants to hear that RDP died, and a new kind would be missing
                # from every preference list already saved.
                notifications.emit(
                    kind="device.down" if stat == "down" else "device.up",
                    device_ip=ip,
                    severity="high" if stat == "down" else "low",
                    title=(f"Servizio non raggiungibile: {ip}:{port}" if stat == "down"
                           else f"Servizio tornato disponibile: {ip}:{port}"),
                    ctx={"ip": ip, "port": port, "status": stat},
                    dedup_key=f"svc:{ip}:{port}:{stat}",
                )
            elif stat == "down":
                notifications.emit(
                    kind="device.down",
                    device_ip=ip,
                    severity="high",
                    title=f"Dispositivo non raggiungibile: {ip}",
                    ctx={"ip": ip, "status": "down"},
                    dedup_key=f"ping:{ip}:down",
                )
            else:
                notifications.emit(
                    kind="device.up",
                    device_ip=ip,
                    severity="low",
                    title=f"Dispositivo tornato online: {ip}",
                    ctx={"ip": ip, "status": "up"},
                    dedup_key=f"ping:{ip}:up",
                )
        except Exception:
            _log.warning("ping notification failed for %s", ip, exc_info=True)


def _update_services(rec: dict, ip: str, host_up: bool, services: dict,
                     events: list) -> None:
    """Per-port state with the same 2-cycle confirmation as the host. While the
    host is down its ports say nothing new: device.down already covers it, and
    one alert per port on top would be noise."""
    old = {s["port"]: s for s in rec.get("services", [])}
    out = []
    for port, is_open in sorted(services.items()):
        status = "up" if is_open else "down"
        s = old.get(port)
        if s is None:
            s = {"port": port, "up": is_open, "count": 1, "reported": status}
        else:
            s["count"] = s["count"] + 1 if s["up"] == is_open else 1
            s["up"] = is_open
            # >= 2, not == 2: a port that stayed closed through a host outage
            # must still be reported once the host is back.
            if host_up and s["count"] >= 2 and s["reported"] != status:
                s["reported"] = status
                events.append((ip, port, status))
        out.append(s)
    rec["services"] = out


def _worker() -> None:
    while not _stop.is_set():
        cfg = get_config()
        if not cfg["enabled"]:
            # Disabled: idle wait; _cycle.set() wakes the worker immediately
            # when an admin re-enables the monitor.
            _cycle.wait(timeout=2.0)
            _cycle.clear()
            continue
        try:
            _run_cycle()
        except Exception as e:
            _log.error("ping-monitor cycle failed: %s", e, exc_info=True)
        # Sleep for the configured interval, but wake immediately if the
        # configuration changes (disable or new interval).
        _cycle.wait(timeout=cfg["interval_seconds"])
        _cycle.clear()


def start() -> None:
    """Start the worker (idempotent). Called from the app lifespan."""
    global _thread
    with _lock:
        if _thread is not None and _thread.is_alive():
            return
        _stop.clear()
        _thread = threading.Thread(target=_worker, name="ping-monitor", daemon=True)
        _thread.start()


def stop() -> None:
    """Stop the worker. Called on app shutdown."""
    global _thread
    _stop.set()
    _cycle.set()
    with _lock:
        t = _thread
        _thread = None
    if t is not None:
        t.join(timeout=5)


def get_status() -> dict:
    """Current state for the UI/API. Includes ALL devices; tenant scoping is
    applied by the router, as everywhere else."""
    cfg = get_config()
    with _lock:
        devices = [
            {"ip": ip, **st,
             "services": [{"port": s["port"], "up": s["up"]} for s in st.get("services", [])]}
            for ip, st in sorted(_state.items())
        ]
        last_run = _last_run
    up_count = sum(1 for d in devices if d["up"] is True)
    down_count = sum(1 for d in devices if d["up"] is False)
    unknown_count = len(devices) - up_count - down_count
    return {
        "enabled": cfg["enabled"],
        "interval_seconds": cfg["interval_seconds"],
        "last_run": last_run,
        "devices": devices,
        "summary": {"total": len(devices), "up": up_count, "down": down_count,
                    "unknown": unknown_count},
    }


def reachability() -> tuple:
    """({ip: record}, {(org, ip): record}): devices and checked line IPs of the
    last round. Both empty with the monitor off: an old answer is not a state."""
    if not get_config()["enabled"]:
        return {}, {}
    with _lock:
        return {ip: dict(st) for ip, st in _state.items()}, dict(_lines)
