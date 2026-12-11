# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation, phase E1: commands to run on the device.

Pure and deterministic: build_checklist(phase A result, phase B result | None)
returns, per firewall that places the IP, the read-only (or clearly labelled
active) commands that close the gaps the analysis actually hit, plus an
always-present "suspicious activity hunt" that does on the device what phase B
does through the API. Used by both endpoints and by the report renderer, so the
same input always gives the same list. Never a configuration command: the only
`config`/`edit`/`end` lines are the FortiOS multi-VDOM context.

Texts live here in both languages (it, en): the report renders server-side and
the UI shows the item as returned, so there is one source for every sentence.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional, Tuple

VENDORS = ("fortios", "panos")
MAX_LOOKUPS = 5          # rule-confirmation flows per firewall
MAX_HIT_POLICIES = 10    # policies whose hit counters are listed
MAX_HUNT_NETS = 8        # internal networks given their own session query
RISKY_OUT = (23, 25, 445, 3389)
LATERAL = (22, 23, 445, 3389, 5985, 5900, 102, 502)
LOG_LIMITS = ("no_evidence", "logs_truncated", "memory_logs", "no_log_source",
              "log_type_unavailable", "time_budget", "agent_probe", "not_connected")
# FortiOS log categories by number (execute log filter category <n>).
CAT_TRAFFIC, CAT_VIRUS, CAT_WEB, CAT_IPS, CAT_ANOMALY, CAT_APP, CAT_DNS = 0, 2, 3, 4, 7, 10, 15

_T: Dict[str, Tuple[str, str]] = {
    # Gap-driven checks.
    "arp_t": ("Presenza in rete (ARP)", "Presence on the network (ARP)"),
    "arp_w_absent": ("Nessun FortiGate interrogato ha ora una voce ARP per {ip}: confermare sul "
                     "firewall che ne è il gateway.",
                     "No FortiGate queried has an ARP entry for {ip} now: confirm on the firewall that "
                     "is its gateway."),
    "arp_w_unread": ("Presenza attuale di {ip} non verificata: tabella ARP non letta ({why}).",
                     "Current presence of {ip} not checked: ARP table not read ({why})."),
    "ping_t": ("Ping dall'interfaccia del firewall", "Ping from the firewall interface"),
    "ping_w": ("Con l'ARP vuota, un ping dall'interfaccia {intf} ({src}) rinfresca la voce ARP e "
               "dice se l'apparato risponde ora.",
               "With no ARP entry, a ping from interface {intf} ({src}) refreshes the ARP entry and "
               "tells whether the device answers now."),
    "ping_n": ("Attivo: invia 5 echo ICMP a {ip} e si ferma da solo. Un apparato che filtra ICMP non "
               "risponde anche se acceso: dopo il ping rileggere l'ARP.",
               "Active: sends 5 ICMP echoes to {ip} and stops by itself. A device that filters ICMP "
               "does not answer even when on: read the ARP table again after the ping."),
    "dev_t": ("Identità dell'apparato (MAC, hostname)", "Device identity (MAC, hostname)"),
    "dev_w": ("MAC e hostname di {ip} non risolti dall'analisi: device detection e lease DHCP del "
              "firewall che ne è il gateway.",
              "MAC and hostname of {ip} not resolved by the analysis: device detection and DHCP "
              "leases of the firewall that is its gateway."),
    "dev_n": ("Il nome del comando di device detection dipende dalla versione: diagnose user device "
              "list fino a FortiOS 7.0, diagnose user-device-store dal 7.2. Le lease esistono solo se "
              "il FortiGate è il server DHCP.",
              "The device-detection command depends on the version: diagnose user device list up to "
              "FortiOS 7.0, diagnose user-device-store from 7.2. Leases exist only if the FortiGate is "
              "the DHCP server."),
    "dev_w_pa": ("MAC e hostname di {ip} non risolti dall'analisi: mappatura utente-IP del firewall.",
                 "MAC and hostname of {ip} not resolved by the analysis: the firewall's user-IP "
                 "mapping."),
    "sess_t": ("Sessioni attive", "Live sessions"),
    "sess_w": ("Il firewall è {placement} per {ip}: le sessioni attive, con {ip} come origine e come "
               "destinazione, mostrano cosa sta facendo ora.",
               "The firewall is {placement} for {ip}: live sessions with {ip} as source and as "
               "destination show what it is doing now."),
    "gateway": ("gateway", "the gateway"),
    "transit": ("di transito", "a transit hop"),
    "look_t": ("Conferma della regola: {proto}/{port} {src} → {dst}",
               "Rule confirmation: {proto}/{port} {src} → {dst}"),
    "look_w_unknown": ("Flusso di prova indeterminato offline (policy {pid}): il firewall dice quale "
                       "policy lo decide davvero.",
                       "Probe flow undetermined offline (policy {pid}): the firewall states which "
                       "policy really decides it."),
    "look_w_high": ("Policy {pid} consente questo flusso ed è citata dal rilievo ad alta gravità "
                    "{finding}: confermare sul firewall che sia lei a deciderlo.",
                    "Policy {pid} allows this flow and is cited by the high-severity finding {finding}: "
                    "confirm on the firewall that it is the one deciding it."),
    "look_n": ("Policy lookup via REST API; non genera traffico. Nella GUI la stessa funzione è in "
               "Policy & Objects → Firewall Policy → Policy Lookup. Per incollare qui il risultato "
               "serve la risposta JSON della chiamata REST.",
               "Policy lookup through the REST API; it generates no traffic. In the GUI the same "
               "function is under Policy & Objects → Firewall Policy → Policy Lookup. To paste the "
               "result here, use the JSON answer of the REST call."),
    "hits_t": ("Contatori di utilizzo delle policy", "Policy hit counters"),
    "hits_w": ("Policy che consentono il traffico di {ip}, citate dai rilievi {findings}: {pids}. Hit "
               "count e ultimo utilizzo dicono se sono in uso.",
               "Policies allowing {ip}'s traffic, cited by findings {findings}: {pids}. Hit count and "
               "last use tell whether they are in use."),
    "logs_t": ("Log sul dispositivo", "Logs on the device"),
    "logs_w": ("Attività da verificare sul dispositivo: {why}. I log locali di {ip}, come origine e "
               "come destinazione.",
               "Activity to check on the device: {why}. The local logs of {ip}, as source and as "
               "destination."),
    "trace_t": ("Traccia del flusso (debug flow)", "Flow trace (debug flow)"),
    "trace_w": ("Il traffico di {ip} è consentito senza essere registrato dalle policy {pids}: la "
                "traccia mostra il traffico che vi passa.",
                "{ip}'s traffic is allowed without being logged by policy {pids}: the trace shows the "
                "traffic going through it."),
    "trace_n": ("Attivo: debug sul piano dati, impatto sulla CPU. Eseguirlo per poco tempo, si ferma "
                "da solo dopo 20 pacchetti; fermarlo comunque con i comandi indicati.",
                "Active: data-plane debug, CPU impact. Run it briefly; it stops by itself after 20 "
                "packets; stop it anyway with the commands shown."),
    "vpn_t": ("Utenti VPN collegati", "Connected VPN users"),
    "vpn_w": ("{ip} è raggiungibile dagli utenti SSL-VPN (policy {pids}): utenti collegati ora e log "
              "degli eventi VPN.",
              "{ip} is reachable by SSL-VPN users (policy {pids}): users connected now and VPN event "
              "logs."),
    "sw_t": ("Sullo switch, non sul firewall", "On the switch, not the firewall"),
    "sw_w": ("Il traffico nello stesso segmento non attraversa il firewall: MAC e porta di {ip} si "
             "leggono sullo switch di accesso. Esempi in sintassi Cisco.",
             "Same-segment traffic never crosses the firewall: MAC and port of {ip} are read on the "
             "access switch. Cisco-style examples."),
    # Why the logs were not (fully) read.
    "r_activity_not_run": ("attività non verificata", "activity not checked"),
    "r_not_queried": ("firewall non interrogato via API", "firewall not queried through the API"),
    "r_no_evidence": ("nessuna evidenza", "no evidence"),
    "r_logs_truncated": ("log troncati", "logs truncated"),
    "r_memory_logs": ("log solo in memoria", "logs in memory only"),
    "r_no_log_source": ("nessuna sorgente di log", "no log source"),
    "r_log_type_unavailable": ("tipi di log non disponibili", "log types unavailable"),
    "r_time_budget": ("tempo massimo superato", "time limit exceeded"),
    "r_agent_probe": ("apparato dietro un agent", "device behind an agent"),
    "r_not_connected": ("nessun token API", "no API token"),
    "r_arp_unavailable": ("tabella ARP non leggibile", "ARP table unreadable"),
    # Suspicious activity hunt.
    "h_traffic_t": ("Traffico avviato da {ip}", "Traffic started by {ip}"),
    "h_traffic_w": ("Molte destinazioni o porte distinte ({t_activity_scan}) e volumi alti verso una "
                    "destinazione ({t_activity_large_upload}).",
                    "Many distinct destinations or ports ({t_activity_scan}) and large volumes to one "
                    "destination ({t_activity_large_upload})."),
    "h_traffic_n": ("Contare dstip e dstport distinti; sommare sentbyte per dstip (oltre 500 MB verso "
                    "un indirizzo internet).",
                    "Count distinct dstip and dstport; sum sentbyte per dstip (over 500 MB to an "
                    "internet address)."),
    "h_denied_t": ("Connessioni negate", "Denied connections"),
    "h_denied_w": ("Molte connessioni avviate da {ip} e negate verso internet e reti interne ({t_activity_denied}).",
                   "Many connections started by {ip} and denied towards the internet and internal networks ({t_activity_denied})."),
    "h_risky_t": ("Porte a rischio verso internet", "Risky ports to the internet"),
    "h_risky_w": ("Traffico su 23, 25, 445, 3389 verso indirizzi internet ({t_activity_risky_outbound}).",
                  "Traffic on 23, 25, 445, 3389 to internet addresses ({t_activity_risky_outbound})."),
    "h_dns_t": ("DNS verso resolver esterni", "DNS to external resolvers"),
    "h_dns_w": ("Query DNS dirette verso resolver che non sono quelli aziendali ({t_dns_any}).",
                "Direct DNS queries to resolvers that are not the company ones ({t_dns_any})."),
    "h_dns_n": ("Righe con dstip diverso dai resolver interni.",
                "Rows whose dstip is not an internal resolver."),
    "h_sec_t": ("Eventi di sicurezza", "Security events"),
    "h_sec_w": ("Eventi IPS, antivirus, filtro web e DNS, anomalie verso internet e reti interne ({t_activity_security_event}).",
                "IPS, antivirus, web and DNS filter, anomaly events towards internet and internal networks ({t_activity_security_event})."),
    "h_anon_t": ("Proxy e anonimizzatori", "Proxies and anonymisers"),
    "h_anon_w": ("Applicazioni proxy o di anonimizzazione ({t_activity_anonymizer}).",
                 "Proxy or anonymising applications ({t_activity_anonymizer})."),
    "h_anon_n": ("Righe con categoria applicativa Proxy (tor, psiphon, ultrasurf...).",
                 "Rows with application category Proxy (tor, psiphon, ultrasurf...)."),
    "h_gui_t": ("Viste della GUI", "GUI views"),
    "h_gui_w": ("Riepiloghi già pronti per {ip} ({t_activity_security_event}, {t_activity_large_upload}).",
                "Ready-made summaries for {ip} ({t_activity_security_event}, {t_activity_large_upload})."),
    "h_gui_n": ("FortiView: Sources, Destinations e Threats filtrati su {ip}; FortiAnalyzer: la "
                "vista degli indicatori di compromissione (IOC). Nessun comando CLI.",
                "FortiView: Sources, Destinations and Threats filtered on {ip}; FortiAnalyzer: the "
                "indicators of compromise (IOC) view. No CLI command."),
    "h_gui_n_pa": ("ACC filtrato su {ip} (applicazioni, volumi, minacce); Monitor > Logs > Traffic con "
                   "filtro (addr.src in {ip}). Nessun comando CLI.",
                   "ACC filtered on {ip} (applications, volumes, threats); Monitor > Logs > Traffic "
                   "with filter (addr.src in {ip}). No CLI command."),
    "h_lat_t": ("Porte di amministrazione e OT verso le reti interne",
                "Admin and OT ports to the internal networks"),
    "h_lat_w": ("Movimento laterale: {ip} verso 22, 23, 445, 3389, 5985, 5900, 102, 502 "
                "({t_lateral_admin}). Reti interne: {nets}.",
                "Lateral movement: {ip} to 22, 23, 445, 3389, 5985, 5900, 102, 502 ({t_lateral_admin}). "
                "Internal networks: {nets}."),
    "h_lat_n": ("Righe con dstip nelle reti interne elencate.",
                "Rows whose dstip is in the internal networks listed."),
    "h_isess_t": ("Sessioni verso le reti interne", "Sessions to the internal networks"),
    "h_isess_w": ("Molti host interni contattati nelle reti sopra elencate ({t_activity_scan}).",
                  "Many internal hosts contacted in the networks listed above ({t_activity_scan})."),
    "h_idenied_t": ("Connessioni negate verso le reti interne", "Denied connections to the internal networks"),
    "h_idenied_w": ("Connessioni negate verso le reti interne ({t_activity_denied}). Reti: {nets}.",
                    "Denied connections to the internal networks ({t_activity_denied}). Networks: {nets}."),
    "h_iattack_t": ("Attacchi verso le reti interne", "Attacks on the internal networks"),
    "h_iattack_w": ("Eventi IPS e anomalie con {ip} come origine ({t_activity_security_event}). Reti: "
                    "{nets}.",
                    "IPS and anomaly events with {ip} as source ({t_activity_security_event}). Networks: "
                    "{nets}."),
    "h_izone_t": ("Traffico verso le zone interne", "Traffic to the internal zones"),
    "h_izone_w": ("Traffico e sessioni di {ip} verso le zone interne {zones} ({t_activity_scan}, "
                  "{t_activity_denied}).",
                  "Traffic and sessions of {ip} to the internal zones {zones} ({t_activity_scan}, "
                  "{t_activity_denied})."),
    "no_nets": ("nessuna dal backup", "none in the backup"),
}


def _titles(n: int) -> Dict[str, str]:
    """{t_<finding id>: "title"} in language n: prose names findings by their report title."""
    # Imported here: the report module imports this one.
    from services.ip_investigation_report import _EXPLAIN
    return {f"t_{fid}": f"“{e['title'][n]}”" for fid, e in _EXPLAIN.items() if "title" in e}


def _fmt(key: str, n: int, **kw: Any) -> str:
    return _T[key][n].format(**_titles(n), **kw)


def _both(key: str, **kw: Any) -> Dict[str, str]:
    return {"it": _fmt(key, 0, **kw), "en": _fmt(key, 1, **kw)}


def _ftitles(fids: List[str]) -> Tuple[str, str]:
    """Finding titles in both languages, for prose that cites findings."""
    it, en = _titles(0), _titles(1)
    return ", ".join(it.get(f"t_{f}", f) for f in fids), ", ".join(en.get(f"t_{f}", f) for f in fids)


def _item(iid: str, vendor: str, title: Dict[str, str], why: Dict[str, str], commands: List[str],
          refs: List[str], note: Optional[Dict[str, str]] = None, active: bool = False,
          stop: Optional[List[str]] = None, parse: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
    # parse: the phase E2 evidence kind its pasted output is read as (None = not parsed).
    return {"id": iid, "vendor": vendor, "kind": "active" if active else "read_only",
            "title": title, "why": why, "commands": commands, "note": note,
            "stop": stop or [], "refs": refs, "parse": parse, **extra}


def _wrap(lines: List[str], vdom: str) -> List[str]:
    """FortiOS multi-VDOM: run in the IP's VDOM (same context as manual-config)."""
    return ["config vdom", f"edit {vdom}", *lines, "end"] if vdom and lines else lines


def _fgt_logs(device: str, filters: List[Tuple[str, str]], category: int = CAT_TRAFFIC) -> List[str]:
    # Filters add up (AND): every query starts from a reset.
    return (["execute log filter reset", f"execute log filter device {device}",
             f"execute log filter category {category}"]
            + [f"execute log filter field {k} {v}" for k, v in filters] + ["execute log display"])


def _fgt_logs_multi(device: str, base_filters: List[Tuple[str, str]],
                    variants: List[Tuple[Optional[int], Optional[Tuple[str, str]]]],
                    category: int = CAT_TRAFFIC) -> List[str]:
    """Emit filter reset/device/base filters once, then update category or one field per display."""
    lines = ["execute log filter reset", f"execute log filter device {device}"]
    if variants and variants[0][0] is None:
        lines.append(f"execute log filter category {category}")
    lines.extend(f"execute log filter field {k} {v}" for k, v in base_filters)
    for cat, extra in variants:
        if cat is not None:
            lines.append(f"execute log filter category {cat}")
        if extra is not None:
            lines.append(f"execute log filter field {extra[0]} {extra[1]}")
        lines.append("execute log display")
    return lines


def _cisco_mac(mac: str) -> str:
    h = "".join(c for c in mac.lower() if c in "0123456789abcdef")
    return ".".join(h[i:i + 4] for i in (0, 4, 8)) if len(h) == 12 else mac


def _nets_text(nets: List[Dict[str, Any]]) -> Tuple[str, str]:
    if not nets:
        return _T["no_nets"]
    s = ", ".join(f"{n.get('name') or n['prefix']} ({n['prefix']})" if n.get("name") != n["prefix"]
                  else n["prefix"] for n in nets)
    return s, s


def _proto_num(proto: str) -> int:
    return {"tcp": 6, "udp": 17, "icmp": 1}.get(proto, 6)


def _lookups(fw: Dict[str, Any], findings: List[Dict[str, Any]]) -> List[Tuple[Dict[str, Any], str, str]]:
    """(probe, reason "unknown"|"high", finding id) per flow to confirm, capped."""
    probes = fw.get("probes") or []
    out: List[Tuple[Dict[str, Any], str, str]] = []
    seen = set()
    for p in probes:
        key = (p.get("policy_id"), p.get("class"))
        if p.get("verdict") == "UNKNOWN" and key not in seen:
            seen.add(key)
            out.append((p, "unknown", ""))
    done = set()
    for f in findings:
        if f.get("severity") != "high" or f.get("firewall") != fw["device_ip"]:
            continue
        for pid in f.get("policy_ids") or []:
            if pid in done:
                continue
            p = next((p for p in probes if p.get("policy_id") == pid and p.get("verdict") == "PERMIT"), None)
            if p is not None:
                done.add(pid)
                out.append((p, "high", f["id"]))
    return out[:MAX_LOOKUPS]


def _gap_items(fw: Dict[str, Any], exp: Dict[str, Any], act: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ip, vendor, fw_ip = exp["ip"], fw.get("config_type") or "", fw["device_ip"]
    vdom, vsys = fw.get("vdom") or "", fw.get("vsys") or "vsys1"
    fgt = vendor == "fortios"
    gateway = fw.get("placement") == "gateway"
    intf, src = fw.get("interface") or "", fw.get("interface_ip") or ""
    findings = [f for f in exp.get("findings") or [] if f.get("status") == "fired"]
    mine = [f for f in findings if f.get("firewall") == fw_ip]
    act_fws = {a["device_ip"]: a for a in (act or {}).get("firewalls") or []}
    act_lims = (act or {}).get("limits") or []
    lim_ids = {lm["id"] for lm in act_lims if lm.get("firewall") in ("", fw_ip)}
    items: List[Dict[str, Any]] = []
    cli = (lambda lines: _wrap(lines, vdom)) if fgt else (lambda lines: lines)

    # 1. Presence: skipped entirely once any ARP table shows the IP.
    present = any(a.get("arp") for a in act_fws.values())
    if gateway and not present:
        if "not_present_now" in lim_ids:
            why, refs = _both("arp_w_absent", ip=ip), ["not_present_now"]
        else:
            r = ("activity_not_run" if act is None else "arp_unavailable" if "arp_unavailable" in lim_ids
                 else "not_queried")
            why = {k: _fmt("arp_w_unread", n, ip=ip, why=_T[f"r_{r}"][n])
                   for n, k in enumerate(("it", "en"))}
            refs = [r]
        items.append(_item("arp", vendor, _both("arp_t"), why,
                           cli(["get system arp", "diagnose ip arp list"]) if fgt else ["show arp all"], refs,
                           parse="arp"))
        if fgt:
            ping = cli(([f"execute ping-options source {src}"] if src else []) + [f"execute ping {ip}"])
            stop = ["Ctrl+C", "execute ping-options reset"]
        else:
            ping = [f"ping source {src} host {ip}" if src else f"ping host {ip}"]
            stop = ["Ctrl+C"]
        items.append(_item("ping", vendor, _both("ping_t"), _both("ping_w", intf=intf or "-", src=src or "-"),
                           ping, refs, note=_both("ping_n", ip=ip), active=True, stop=stop))

    # 2. Identity: the gateway's own view of the device.
    mac = (exp.get("identity") or {}).get("mac") or next(
        (a["arp"].get("mac") for a in act_fws.values() if a.get("arp") and a["arp"].get("mac")), None)
    if gateway and not mac:
        if fgt:
            items.append(_item("identity", vendor, _both("dev_t"), _both("dev_w", ip=ip),
                               cli(["diagnose user device list",
                                    "diagnose user-device-store device memory list",
                                    "execute dhcp lease-list"]), ["identity_unresolved"],
                               note=_both("dev_n")))
        else:
            items.append(_item("identity", vendor, _both("dev_t"), _both("dev_w_pa", ip=ip),
                               [f"show user ip-user-mapping ip {ip}"], ["identity_unresolved"]))

    # 3. Live sessions, both directions.
    if fgt:
        sess = cli(["diagnose sys session filter clear", f"diagnose sys session filter src {ip}",
                    "diagnose sys session list", "diagnose sys session filter clear",
                    f"diagnose sys session filter dst {ip}", "diagnose sys session list"])
    else:
        sess = [f"show session all filter source {ip}", f"show session all filter destination {ip}"]
    items.append(_item("sessions", vendor, _both("sess_t"),
                       {k: _fmt("sess_w", n, ip=ip, placement=_T[fw.get("placement") or "transit"][n])
                        for n, k in enumerate(("it", "en"))}, sess, [fw.get("placement") or ""],
                       parse="sessions"))

    # 4. Rule confirmation per undetermined or high-finding flow.
    for n, (p, reason, fid) in enumerate(_lookups(fw, findings), 1):
        pid = p.get("policy_id") or "-"
        if reason == "unknown":
            why = _both("look_w_unknown", pid=pid)
        else:
            ft = _ftitles([fid])
            why = {k: _fmt("look_w_high", n, pid=pid, finding=ft[n]) for n, k in enumerate(("it", "en"))}
        refs = ["unknown_probes"] if reason == "unknown" else [fid]
        proto, port = p.get("proto") or "tcp", p.get("port") or 0
        # Inbound FortiOS VIPs are matched on external IP and external port in policy-lookup.
        vip_in = bool(fgt and p.get("class") == "inbound" and p.get("extip"))
        dest_ip = (p.get("extip") if vip_in else p.get("dst")) or "-"
        dest_port = (p.get("ext_port") or port) if vip_in else port
        title = _both("look_t", proto=proto, port=dest_port, src=p.get("src") or "-", dst=dest_ip)
        # The phase A verdict the pasted answer is compared with.
        probe = {"src": p.get("src"), "dst": dest_ip, "proto": proto, "port": dest_port,
                 "verdict": p.get("verdict"), "policy_id": p.get("policy_id")}
        if fgt:
            q = (f"GET /api/v2/monitor/firewall/policy-lookup?srcintf={p.get('ingress') or intf}"
                 f"&sourceip={p.get('src')}&dest={dest_ip}&protocol={_proto_num(proto)}"
                 + (f"&destport={dest_port}" if proto in ("tcp", "udp") else "") + (f"&vdom={vdom}" if vdom else ""))
            items.append(_item(f"lookup-{n}", vendor, title, why, [q], refs, note=_both("look_n"),
                               parse="lookup", probe=probe))
        else:
            q = (f"test security-policy-match from {p.get('from_zone') or '<from-zone>'} "
                 f"to {p.get('to_zone') or '<to-zone>'} source {p.get('src')} destination {dest_ip} "
                 f"protocol {_proto_num(proto)}" + (f" destination-port {dest_port}" if proto in ("tcp", "udp") else ""))
            items.append(_item(f"lookup-{n}", vendor, title, why, [q], refs, parse="lookup", probe=probe))

    # 5. Hit counters of every allowing policy a finding cites.
    pids = sorted({pid for f in mine for pid in f.get("policy_ids") or []})[:MAX_HIT_POLICIES]
    if pids:
        fids = sorted({f["id"] for f in mine if f.get("policy_ids")})
        cmds = (cli([f"diagnose firewall iprope show 100004 {pid}" for pid in pids]) if fgt
                else [f"show rule-hit-count vsys {vsys} rule-base security rules all"])
        ft = _ftitles(fids)
        # FortiOS iprope output is not parsed: its format is not documented in docs/reference.
        items.append(_item("hits", vendor, _both("hits_t"),
                           {k: _fmt("hits_w", n, ip=ip, findings=ft[n], pids=", ".join(pids))
                            for n, k in enumerate(("it", "en"))}, cmds, fids,
                           parse=None if fgt else "hits", policies=pids))

    # 6. Logs on the device: whenever phase B did not read them in full.
    if act is None:
        reasons = ["activity_not_run"]
    elif not fgt or fw_ip not in act_fws or any(lm.get("firewall") == fw_ip and lm["id"] in ("agent_probe", "not_connected")
                                               for lm in act_lims):
        reasons = [lm["id"] for lm in act_lims if lm.get("firewall") == fw_ip
                   and lm["id"] in ("agent_probe", "not_connected")] or ["not_queried"]
    else:
        reasons = [r for r in LOG_LIMITS if r in lim_ids]
    if reasons:
        reasons = list(dict.fromkeys(reasons))
        why = {k: _fmt("logs_w", n, ip=ip, why=", ".join(_T[f"r_{r}"][n] for r in reasons))
               for n, k in enumerate(("it", "en"))}
        if fgt:
            dev = (act_fws.get(fw_ip) or {}).get("log_source") or fw.get("log_device") or "disk"
            if dev == "disk" and fw.get("log_device") == "memory":
                dev = "memory"
            cmds = cli(_fgt_logs(dev, [("srcip", ip)]) + _fgt_logs(dev, [("dstip", ip)]))
        else:
            cmds = [f"show log traffic src in {ip}", f"show log traffic dst in {ip}",
                    f"show log threat src in {ip}", f"show log threat dst in {ip}"]
        items.append(_item("logs", vendor, _both("logs_t"), why, cmds, reasons, parse="logs"))

    # 7. Not-logged policies: an active trace (FortiOS only).
    unlogged = sorted({pid for f in mine if f["id"] == "not_logged" for pid in f.get("policy_ids") or []})
    if fgt and unlogged:
        items.append(_item("trace", vendor, _both("trace_t"),
                           _both("trace_w", ip=ip, pids=", ".join(unlogged)),
                           cli(["diagnose debug reset", f"diagnose debug flow filter addr {ip}",
                                "diagnose debug flow show function-name enable", "diagnose debug enable",
                                "diagnose debug flow trace start 20"]),
                           ["not_logged"], note=_both("trace_n"), active=True,
                           stop=["diagnose debug disable", "diagnose debug reset"]))

    # 8. VPN users (FortiOS: inbound_vpn only fires there).
    vpn = sorted({pid for f in mine if f["id"] == "inbound_vpn" for pid in f.get("policy_ids") or []})
    if fgt and vpn:
        items.append(_item("vpn", vendor, _both("vpn_t"), _both("vpn_w", ip=ip, pids=", ".join(vpn)),
                           cli(["get vpn ssl monitor", "diagnose firewall auth list",
                                "execute log filter reset", "execute log filter category event",
                                "execute log filter field subtype vpn", "execute log display"]),
                           ["inbound_vpn"]))
    return items


def _hunt(fw: Dict[str, Any], ip: str, act: Optional[Dict[str, Any]] = None) -> Dict[str, List[Dict[str, Any]]]:
    vendor, vdom = fw.get("config_type") or "", fw.get("vdom") or ""
    nets = fw.get("internal_nets") or []
    nets_txt = _nets_text(nets)

    def with_nets(key: str, **kw: Any) -> Dict[str, str]:
        return {k: _fmt(key, n, ip=ip, nets=nets_txt[n], **kw) for n, k in enumerate(("it", "en"))}

    if vendor == "fortios":
        def cli(lines: List[str]) -> List[str]:
            return _wrap(lines, vdom)

        act_fws = {a["device_ip"]: a for a in (act or {}).get("firewalls") or []}
        dev = (act_fws.get(fw["device_ip"]) or {}).get("log_source") or fw.get("log_device") or "disk"
        if dev == "disk" and fw.get("log_device") == "memory":
            dev = "memory"
        out = [
            _item("h-traffic", vendor, _both("h_traffic_t", ip=ip), _both("h_traffic_w"),
                  cli(_fgt_logs(dev, [("srcip", ip)])), ["activity_scan", "activity_large_upload"],
                  note=_both("h_traffic_n"), parse="logs"),
            _item("h-denied", vendor, _both("h_denied_t"), _both("h_denied_w", ip=ip),
                  cli(_fgt_logs(dev, [("srcip", ip), ("action", "deny")])), ["activity_denied"], parse="logs"),
            _item("h-risky", vendor, _both("h_risky_t"), _both("h_risky_w"),
                  cli(_fgt_logs_multi(dev, [("srcip", ip)],
                                      [(None, ("dstport", str(p))) for p in RISKY_OUT])),
                  ["activity_risky_outbound"], parse="logs"),
            _item("h-dns", vendor, _both("h_dns_t"), _both("h_dns_w"),
                  cli(_fgt_logs(dev, [("srcip", ip), ("dstport", "53")])), ["dns_any"], note=_both("h_dns_n"),
                  parse="logs"),
            _item("h-security", vendor, _both("h_sec_t"), _both("h_sec_w"),
                  cli(_fgt_logs_multi(dev, [("srcip", ip)],
                                      [(c, None) for c in (CAT_IPS, CAT_VIRUS, CAT_WEB, CAT_DNS, CAT_ANOMALY)])),
                  ["activity_security_event"], parse="logs"),
            _item("h-anonymizer", vendor, _both("h_anon_t"), _both("h_anon_w"),
                  cli(_fgt_logs(dev, [("srcip", ip)], CAT_APP)), ["activity_anonymizer"], note=_both("h_anon_n"),
                  parse="logs"),
            _item("h-gui", vendor, _both("h_gui_t"), _both("h_gui_w", ip=ip), [],
                  ["activity_security_event", "activity_large_upload"], note=_both("h_gui_n", ip=ip)),
        ]
        sess: List[str] = []
        if nets[:MAX_HUNT_NETS]:
            sess = ["diagnose sys session filter clear", f"diagnose sys session filter src {ip}"]
            for n in nets[:MAX_HUNT_NETS]:
                net = ipaddress.IPv4Network(n["prefix"], strict=False)
                sess += [f"diagnose sys session filter dst {net.network_address} {net.broadcast_address}",
                         "diagnose sys session list"]
        internal = [
            _item("h-lateral", vendor, _both("h_lat_t"), with_nets("h_lat_w"),
                  cli(_fgt_logs_multi(dev, [("srcip", ip)],
                                      [(None, ("dstport", str(p))) for p in LATERAL])),
                  ["lateral_admin"], note=_both("h_lat_n"), parse="logs"),
        ]
        if sess:
            internal.append(_item("h-int-sessions", vendor, _both("h_isess_t"), _both("h_isess_w"),
                                    cli(sess), ["activity_scan"], parse="sessions"))
        return {"internet": out, "internal": internal}

    q = f"show log traffic src in {ip}"
    out = [
        _item("h-traffic", vendor, _both("h_traffic_t", ip=ip), _both("h_traffic_w"),
              [f"show session all filter source {ip} count yes", f"show session all filter source {ip}"],
              ["activity_scan", "activity_large_upload"], note=_both("h_traffic_n"), parse="sessions"),
        _item("h-denied", vendor, _both("h_denied_t"), _both("h_denied_w", ip=ip),
              [f"{q} action equal deny"], ["activity_denied"], parse="logs"),
        _item("h-risky", vendor, _both("h_risky_t"), _both("h_risky_w"),
              [f"{q} dport equal {p}" for p in RISKY_OUT], ["activity_risky_outbound"], parse="logs"),
        _item("h-dns", vendor, _both("h_dns_t"), _both("h_dns_w"), [f"{q} dport equal 53"], ["dns_any"],
              note=_both("h_dns_n"), parse="logs"),
        _item("h-security", vendor, _both("h_sec_t"), _both("h_sec_w"),
              [f"show log threat src in {ip}", f"show log url src in {ip}", f"show log wildfire src in {ip}"],
              ["activity_security_event"], parse="logs"),
        _item("h-gui", vendor, _both("h_gui_t"), _both("h_gui_w", ip=ip), [],
              ["activity_security_event", "activity_large_upload", "activity_anonymizer"],
              note=_both("h_gui_n_pa", ip=ip)),
    ]
    zones = sorted({n["zone"] for n in nets if n.get("zone") and n["zone"] != fw.get("zone")})
    internal = [_item("h-lateral", vendor, _both("h_lat_t"), with_nets("h_lat_w"),
                      [f"{q} dport equal {p}" for p in LATERAL], ["lateral_admin"], note=_both("h_lat_n"),
                      parse="logs")]
    if zones:
        internal.append(_item("h-int-zones", vendor, _both("h_izone_t"),
                              _both("h_izone_w", ip=ip, zones=", ".join(zones)),
                              [ln for z in zones for ln in (f"{q} to equal {z}", f"{q} to equal {z} action equal deny",
                                                            f"show session all filter source {ip} to {z}")],
                              ["activity_scan", "activity_denied"]))
    return {"internet": out, "internal": internal}


def build_checklist(exp: Dict[str, Any], act: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Per firewall placing the IP: gap-driven checks and the hunt; then the switch note."""
    ip = exp["ip"]
    groups: List[Dict[str, Any]] = []
    for fw in exp.get("firewalls") or []:
        if fw.get("placement") not in ("gateway", "transit") or fw.get("config_type") not in VENDORS:
            continue
        groups.append({"firewall": fw["device_ip"], "hostname": fw.get("hostname") or fw["device_ip"],
                       "vendor": fw["config_type"], "vdom": fw.get("vdom") or "",
                       "vsys": fw.get("vsys") or "", "items": _gap_items(fw, exp, act),
                       "hunt": _hunt(fw, ip, act)})
    # same_segment_invisible is always present: the switch is the only witness.
    mac = (exp.get("identity") or {}).get("mac") or next(
        (a["arp"].get("mac") for a in (act or {}).get("firewalls") or [] if a.get("arp") and a["arp"].get("mac")), None)
    sw = [f"show ip arp {ip}"] + ([f"show mac address-table address {_cisco_mac(mac)}"] if mac else [])
    groups.append({"firewall": "", "hostname": "", "vendor": "switch", "vdom": "", "vsys": "",
                   "items": [_item("switch", "switch", _both("sw_t"), _both("sw_w", ip=ip), sw,
                                   ["same_segment_invisible"])],
                   "hunt": {"internet": [], "internal": []}})
    return groups
