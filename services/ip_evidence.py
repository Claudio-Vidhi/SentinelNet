# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation, phase E2: the output of the checklist commands, pasted back.

Pure, deterministic and stateless: parse(kind, vendor, text, ip, ...) recognises
the command output, keeps the rows about the IP and derives insights in both
languages, reusing the existing parsers (ARP, FortiOS sessions) and phase B's
row normalisation, thresholds and finding builders. Text that is not recognised
raises EvidenceError (the API answers 422): a paste is never guessed into
evidence. Nothing is stored or logged: pasted output is customer data.
"""

from __future__ import annotations

import datetime
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from collectors.arp_collector import parse_arp_output
from services import fortigate_service as fgs
from services import ip_activity as ipa
from services.ip_checklist import LATERAL
from services.ip_investigation import book_name, parse_book

KINDS = ("arp", "sessions", "lookup", "hits", "logs")
TEXT_CAP = 200_000       # characters per pasted output
ROWS_SHOWN = 20          # table rows returned per paste (the count says how many more)

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Pager artefacts: FortiOS "--More--", PAN-OS less ("lines 1-20", "(END)").
_PAGER = re.compile(r"-+\s*More\s*-+|\(END\)|^\s*lines \d+-\d+.*$", re.I | re.M)
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")

_T: Dict[str, Tuple[str, str]] = {
    "understood": ("Riconosciuto: {fmt}. Righe lette: {n}.", "Recognised: {fmt}. Rows read: {n}."),
    # ARP.
    "arp_present": ("{ip} è presente ora: voce ARP {mac} sull'interfaccia {intf}. Questo dato prevale "
                    "sull'assenza dall'ARP e sul MAC non risolto riportati dall'analisi.",
                    "{ip} is present now: ARP entry {mac} on interface {intf}. This supersedes the "
                    "ARP absence and the unresolved MAC reported by the analysis."),
    "arp_absent": ("Nessuna voce ARP per {ip} su {n} voci lette: l'apparato non ha scambiato traffico "
                   "di recente con questo firewall (spento, scollegato o dietro un altro gateway).",
                   "No ARP entry for {ip} among {n} entries read: the device has not exchanged traffic "
                   "with this firewall recently (off, unplugged or behind another gateway)."),
    "arp_many": ("{ip} compare con più MAC ({macs}): indirizzo condiviso o in conflitto.",
                 "{ip} appears with more than one MAC ({macs}): shared or conflicting address."),
    # Sessions.
    "sess_count": ("{n} sessioni attive riguardano {ip}: {out} avviate da {ip}, {inn} dirette a {ip}.",
                   "{n} live sessions involve {ip}: {out} started by {ip}, {inn} towards {ip}."),
    "sess_scope": ("Sessioni avviate da {ip}: {inet} verso internet, {internal} verso indirizzi interni.",
                   "Sessions started by {ip}: {inet} to the internet, {internal} to internal addresses."),
    "sess_none": ("Nessuna sessione attiva per {ip} in questo output.",
                  "No live session for {ip} in this output."),
    "sess_other": ("Nessuna delle {n} sessioni incollate ha {ip} come origine o destinazione: "
                   "controllare il filtro usato.",
                   "None of the {n} pasted sessions has {ip} as source or destination: check the "
                   "filter used."),
    "sess_counted": ("Il firewall conta {n} sessioni per il filtro usato.",
                     "The firewall counts {n} sessions for the filter used."),
    "lateral": ("Traffico verso porte di amministrazione o OT su indirizzi interni: {list}.",
                "Traffic to admin or OT ports on internal addresses: {list}."),
    "no_thresholds": ("Nessuna soglia dell'analisi dell'attività è superata da queste righe.",
                      "No threshold of the activity analysis is exceeded by these rows."),
    # Rule confirmation.
    "look_confirmed": ("Confermato dal firewall: {fw_pol} decide questo flusso, come nell'analisi "
                       "del backup.",
                       "Confirmed by the firewall: {fw_pol} decides this flow, as in the backup "
                       "analysis."),
    "look_contradicted": ("Diverso dall'analisi del backup (backup obsoleto?): il firewall indica "
                          "{fw_pol}, il backup {bk_pol}.",
                          "Different from the backup analysis (outdated backup?): the firewall "
                          "states {fw_pol}, the backup {bk_pol}."),
    "look_settled": ("Il firewall indica {fw_pol}: l'analisi del backup non determinava questo "
                     "flusso.",
                     "The firewall states {fw_pol}: the backup analysis did not determine this flow."),
    "look_found": ("Il firewall indica {fw_pol}.", "The firewall states {fw_pol}."),
    "look_nomatch": ("Il firewall non ha restituito una policy per questo flusso: controllare "
                     "interfaccia di ingresso e parametri della ricerca.",
                     "The firewall returned no policy for this flow: check the ingress interface "
                     "and the lookup parameters."),
    "scope_inet": ("internet", "internet"),
    "scope_internal": ("interna", "internal"),
    "PERMIT": ("consente", "allows"),
    "DENY": ("nega", "denies"),
    "UNKNOWN": ("indeterminato", "undetermined"),
    "policy": ("la policy {id}", "policy {id}"),
    "rule": ("la regola {id}", "rule {id}"),
    "implicit": ("la regola di negazione implicita", "the implicit deny rule"),
    # Hit counters.
    "hits_used": ("Regola {name}: {hits} hit, ultimo {last}.", "Rule {name}: {hits} hits, last {last}."),
    "hits_never": ("Regola {name}: mai usata (0 hit) dall'ultimo azzeramento dei contatori.",
                   "Rule {name}: never used (0 hits) since the counters were last reset."),
    "hits_missing": ("Regola {name}: assente da questo output.", "Rule {name}: not in this output."),
    "hits_summary": ("{n} regole lette, {zero} senza hit.", "{n} rules read, {zero} with no hits."),
    # Logs.
    "logs_read": ("{n} righe di log lette, {mine} riguardano {ip} ({traffic} di traffico, {sec} di "
                  "sicurezza).",
                  "{n} log rows read, {mine} involve {ip} ({traffic} traffic, {sec} security)."),
    "logs_none": ("Nessuna riga di log per {ip} in questo output.", "No log row for {ip} in this output."),
}

_FORMATS = {
    "fgt_arp": "FortiOS get system arp", "fgt_arp_diag": "FortiOS diagnose ip arp list",
    "pa_arp": "PAN-OS show arp all", "fgt_sess": "FortiOS diagnose sys session list",
    "pa_sess": "PAN-OS show session all", "fgt_lookup": "FortiOS policy-lookup (REST)",
    "pa_lookup": "PAN-OS test security-policy-match", "pa_hits": "PAN-OS show rule-hit-count",
    "fgt_logs": "FortiOS execute log display", "pa_logs": "PAN-OS show log",
}

_HEADS: Dict[str, Tuple[List[str], List[str]]] = {
    "arp": (["IP", "MAC", "Interfaccia"], ["IP", "MAC", "Interface"]),
    "sessions": (["Destinazione", "Servizio", "Sessioni", "Ambito"],
                 ["Destination", "Service", "Sessions", "Scope"]),
    "lookup": (["Secondo il firewall", "Azione", "Secondo il backup"],
               ["According to the firewall", "Action", "According to the backup"]),
    "hits": (["Regola", "Hit", "Ultimo hit"], ["Rule", "Hits", "Last hit"]),
    "logs": (["Ora", "Tipo", "Origine", "Destinazione", "Servizio", "Azione"],
             ["Time", "Type", "Source", "Destination", "Service", "Action"]),
}

_ERR = {
    "arp": "The text is not recognised as ARP table output (get system arp, diagnose ip arp list, "
           "show arp all).",
    "sessions": "The text is not recognised as session list output (diagnose sys session list, "
                "show session all).",
    "lookup": "The text is not recognised as a rule lookup answer (FortiOS policy-lookup JSON, "
              "PAN-OS test security-policy-match).",
    "hits": "The text is not recognised as PAN-OS show rule-hit-count output.",
    "hits_fortios": "Pasting FortiOS iprope hit counters is not supported: their output format is "
                    "not documented here. Read hit count and last use in the GUI policy list.",
    "logs": "The text is not recognised as log output (execute log display key=value records, "
            "show log traffic|threat).",
}


class EvidenceError(ValueError):
    """Pasted text not recognised for the requested kind."""


def _both(key: str, **kw: Any) -> Dict[str, str]:
    it, en = _T[key]
    return {"it": it.format(**kw), "en": en.format(**kw)}


def _insight(level: str, key: str, **kw: Any) -> Dict[str, Any]:
    return {"id": key, "level": level, "text": _both(key, **kw)}


def _clean(text: str) -> str:
    text = _ANSI.sub("", text).replace("\x08", "").replace("\r\n", "\n").replace("\r", "\n")
    return _PAGER.sub("", text)


# --- ARP ---------------------------------------------------------------------

_ARP_HEAD = re.compile(r"hardware addr|hw address|maximum of entries|total arp entries|\bindex=\d+", re.I)


def _arp(vendor: str, text: str, ip: str) -> Dict[str, Any]:
    rows, fmts = [], set()
    for line in text.splitlines():
        found = parse_arp_output(line)
        if not found:
            continue
        e = found[0]
        ifname = re.search(r"\bifname=(\S+)", line)
        if ifname:
            intf, fmt = ifname.group(1), "fgt_arp_diag"
        elif vendor == "panos":
            # show arp all: the first column is the interface.
            first = line.split()[0]
            intf, fmt = (first if first != e["ip"] else e["interface"]), "pa_arp"
        else:
            intf, fmt = e["interface"], "fgt_arp"
        fmts.add(fmt)
        row = {"ip": e["ip"], "mac": e["mac"].lower(), "interface": intf}
        if row not in rows:
            rows.append(row)
    if not rows:
        if not _ARP_HEAD.search(text):
            raise EvidenceError(_ERR["arp"])
        fmts.add("fgt_arp_diag" if "index=" in text else "pa_arp" if vendor == "panos" else "fgt_arp")
    mine = [r for r in rows if r["ip"] == ip]
    insights = []
    if mine:
        insights.append(_insight("ok", "arp_present", ip=ip, mac=mine[0]["mac"],
                                 intf=mine[0]["interface"] or "-"))
        macs = sorted({r["mac"] for r in mine})
        if len(macs) > 1:
            insights.append(_insight("warn", "arp_many", ip=ip, macs=", ".join(macs)))
    else:
        insights.append(_insight("warn", "arp_absent", ip=ip, n=len(rows)))
    return {"fmts": fmts, "count": len(rows), "insights": insights,
            "rows": [[r["ip"], r["mac"], r["interface"] or "-"] for r in mine],
            "arp": {"present": bool(mine), "mac": mine[0]["mac"] if mine else None,
                    "interface": mine[0]["interface"] if mine else None}}


# --- Sessions ----------------------------------------------------------------

_PA_SRC = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\[(\d+)\]/([^/\s]+)/(\d+)")
_PA_DST = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\[(\d+)\]/([^/\s(]+)")
_PA_SESS_HEAD = re.compile(r"Src\[Sport\]|No Active Sessions|sessions that match filter", re.I)


def _panos_sessions(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    pending: Optional[Dict[str, Any]] = None
    for line in text.splitlines():
        src = _PA_SRC.search(line)
        if src:
            pending = {"src": src.group(1), "proto": src.group(4)}
            continue
        dst = _PA_DST.search(line)
        if dst and pending is not None:
            out.append(dict(pending, dst=dst.group(1), dport=int(dst.group(2))))
            pending = None
    return out


def _lateral(rows: List[Dict[str, Any]], book: list) -> Optional[Dict[str, Any]]:
    """Accepted traffic from the IP to internal addresses on admin/OT ports (checklist LATERAL)."""
    hits = sorted({(r["dst"], r["port"]) for r in rows
                   if r["dir"] == "out" and r["port"] in LATERAL and r["dst"] and not ipa._is_global(r["dst"])
                   and r["action"] not in ipa.DENY_ACTIONS})
    if not hits:
        return None
    return _insight("warn", "lateral", list=", ".join(f"{_named(book, d)}:{p}" for d, p in hits[:10])
                    + (f" (+{len(hits) - 10})" if len(hits) > 10 else ""))


def _named(book: list, ip: str) -> str:
    name = book_name(book, ip) if book else ""
    return f"{ip} ({name})" if name else ip


def _activity(rows: List[Dict[str, Any]], book: list) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Phase B's summary and findings over the pasted rows, plus the lateral insight."""
    summary = ipa.analyze(rows)
    extra = [x for x in [_lateral(rows, book)] if x]
    if rows and not summary["findings"]:
        extra.append(_insight("info", "no_thresholds"))
    return summary, extra


def _sessions(vendor: str, text: str, ip: str, book: list) -> Dict[str, Any]:
    counted = re.search(r"total session (\d+)|sessions that match filter:\s*(\d+)", text, re.I)
    if vendor == "fortios":
        if "session info:" not in text and not counted:
            raise EvidenceError(_ERR["sessions"])
        sess = [{"src": r["source"], "dst": r.get("destination") or "", "dport": r.get("destination_port") or 0,
                 "proto": r.get("protocol") or ""} for r in fgs.parse_sessions_cli(text) if r.get("source")]
        fmt = "fgt_sess"
    else:
        sess = _panos_sessions(text)
        if not sess and not _PA_SESS_HEAD.search(text):
            raise EvidenceError(_ERR["sessions"])
        fmt = "pa_sess"
    rows = [ipa._norm({"srcip": s["src"], "dstip": s["dst"], "dstport": s["dport"], "proto": s["proto"],
                       "action": "accept"}, "traffic/forward", "out" if s["src"] == ip else "in")
            for s in sess if ip in (s["src"], s["dst"])]
    insights = []
    if counted:
        insights.append(_insight("info", "sess_counted", n=counted.group(1) or counted.group(2)))
    if sess and not rows:
        insights.append(_insight("warn", "sess_other", n=len(sess), ip=ip))
    elif not rows:
        insights.append(_insight("info", "sess_none", ip=ip))
    out = [r for r in rows if r["dir"] == "out"]
    if rows:
        insights.append(_insight("info", "sess_count", n=len(rows), ip=ip, out=len(out),
                                 inn=len(rows) - len(out)))
    if out:
        inet = sum(ipa._is_global(r["dst"]) for r in out)
        insights.append(_insight("info", "sess_scope", ip=ip, inet=inet, internal=len(out) - inet))
    summary, extra = _activity(rows, book)
    return {"fmts": {fmt}, "count": len(sess), "insights": insights + extra, "findings": summary["findings"],
            "rows": [[_named(book, d["ip"]), f"{d['proto']}/{d['port']}", d["count"],
                      _both("scope_inet" if d["internet"] else "scope_internal")]
                     for d in summary["top_destinations"]]}


# --- Rule confirmation -------------------------------------------------------

_PA_RULE = re.compile(r'^\s*"?([^"{};\n]+?)(?:;\s*index:\s*(\d+))?"?\s*\{\s*$', re.M)
_PA_ACTION = re.compile(r"^\s*action\s+([\w-]+)\s*;", re.M)
_PA_DEFAULT_DENY = {"interzone-default"}


def _lookup_answer(vendor: str, text: str) -> Tuple[Optional[str], Optional[str], bool]:
    """(policy id or rule name, action, implicit deny). (None, None, False) = no match."""
    if vendor == "fortios":
        start, end = text.find("{"), text.rfind("}")
        try:
            obj = json.loads(text[start:end + 1]) if 0 <= start < end else None
        except ValueError:
            obj = None
        res = obj.get("results", obj) if isinstance(obj, dict) else None
        if isinstance(res, list):
            res = res[0] if res else {}
        if not isinstance(res, dict) or not {"policy_id", "policyid", "success"} & set(res):
            raise EvidenceError(_ERR["lookup"])
        pid = res.get("policy_id", res.get("policyid"))
        if res.get("success") is False or pid is None or not str(pid).isdigit():
            return None, None, False
        action = str(res.get("action") or "").lower() or None
        return str(int(pid)), action, int(pid) == 0
    rule = _PA_RULE.search(text)
    if not rule:
        if re.search(r"no (rule|policy) match|no matching (rule|policy)", text, re.I):
            return None, None, False
        raise EvidenceError(_ERR["lookup"])
    action = _PA_ACTION.search(text)
    name = rule.group(1).strip()
    return name, action.group(1).lower() if action else None, name in _PA_DEFAULT_DENY


def _lookup(vendor: str, text: str, probe: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    pid, action, implicit = _lookup_answer(vendor, text)
    unit = "policy" if vendor == "fortios" else "rule"

    def pol(i: int, ident: Optional[str], impl: bool) -> str:
        return _T["implicit"][i] if impl else _T[unit][i].format(id=ident)

    bk_pid = (probe or {}).get("policy_id") or ""
    bk_verdict = (probe or {}).get("verdict") or ""
    bk_implicit = bk_verdict == "DENY" and not bk_pid
    if pid is None:
        status, insights = "no_match", [_insight("warn", "look_nomatch")]
    else:
        if probe is None:
            status, key, level = "no_probe", "look_found", "info"
        elif bk_verdict == "UNKNOWN":
            status, key, level = "settled", "look_settled", "info"
        elif (implicit and bk_implicit) or (not implicit and pid == bk_pid):
            status, key, level = "confirmed", "look_confirmed", "ok"
        else:
            status, key, level = "contradicted", "look_contradicted", "warn"
        insights = [{"id": key, "level": level, "text": {
            lang: _T[key][i].format(fw_pol=pol(i, pid, implicit), bk_pol=pol(i, bk_pid, bk_implicit))
            for i, lang in enumerate(("it", "en"))}}]
    # Table cells per language: "<policy> (<backup verdict>)" on the backup side.
    fw_cell = {lang: pol(i, pid, implicit) if pid is not None else "-" for i, lang in enumerate(("it", "en"))}
    bk_cell = {lang: "-" if probe is None else
               pol(i, bk_pid, bk_implicit) + (f" ({_T[bk_verdict][i]})" if bk_verdict in _T else "")
               for i, lang in enumerate(("it", "en"))}
    return {"fmts": {"fgt_lookup" if vendor == "fortios" else "pa_lookup"}, "count": int(pid is not None),
            "insights": insights, "rows": [[fw_cell, action or "-", bk_cell]],
            "lookup": {"policy": pid, "action": action, "implicit": implicit, "status": status}}


# --- Hit counters (PAN-OS) ---------------------------------------------------

_PA_HIT = re.compile(r"^(?P<name>\S.*?)\s+(?P<hits>\d+)\s+"
                     r"(?P<last>-|[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4})(?:\s|$)")


def _hits(vendor: str, text: str, policies: List[str]) -> Dict[str, Any]:
    if vendor != "panos":
        raise EvidenceError(_ERR["hits_fortios"])
    rules: Dict[str, Tuple[int, str]] = {}
    for line in text.splitlines():
        m = _PA_HIT.match(line)
        if m and not line.lstrip().lower().startswith("rule name"):
            rules[m.group("name").strip()] = (int(m.group("hits")), m.group("last"))
    if not rules and not re.search(r"Rule Name\s+Hit Count", text):
        raise EvidenceError(_ERR["hits"])
    insights = []
    for name in policies:
        if name not in rules:
            insights.append(_insight("info", "hits_missing", name=name))
        elif rules[name][0]:
            insights.append(_insight("ok", "hits_used", name=name, hits=rules[name][0], last=rules[name][1]))
        else:
            insights.append(_insight("warn", "hits_never", name=name))
    insights.append(_insight("info", "hits_summary", n=len(rules), zero=sum(not h for h, _ in rules.values())))
    shown = [n for n in policies if n in rules] or list(rules)
    return {"fmts": {"pa_hits"}, "count": len(rules), "insights": insights,
            "rows": [[n, rules[n][0], rules[n][1]] for n in shown]}


# --- Logs --------------------------------------------------------------------

_KV = re.compile(r'([\w-]+)=("(?:[^"\\]|\\.)*"|\S*)')
_FGT_LOG_TYPES = {"ips", "virus", "webfilter", "dns", "app-ctrl", "anomaly"}
_PA_TS = re.compile(r"^\s*(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s")
_PA_ACTIONS = {"allow", "deny", "drop", "reset-client", "reset-server", "reset-both", "drop-icmp",
               "drop-all-packets", "alert", "block", "block-url", "sinkhole", "block-continue"}
_PA_SEV = {"critical", "high", "medium", "low", "informational"}


def _fgt_records(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for chunk in re.split(r"(?=\bdate=\d{4}-\d{2}-\d{2}\b)", text):
        if not chunk.startswith("date="):
            continue
        raw = {k: v[1:-1] if v.startswith('"') and v.endswith('"') and len(v) > 1 else v
               for k, v in _KV.findall(chunk)}
        typ, sub = (raw.get("type") or "").lower(), (raw.get("subtype") or "").lower()
        if typ == "traffic":
            label = f"traffic/{sub}"
        else:
            label = sub if sub in _FGT_LOG_TYPES else typ if typ in _FGT_LOG_TYPES else ""
        out.append({"raw": raw, "type": label})
    return out


def _pa_records(text: str) -> List[Dict[str, Any]]:
    threat = bool(re.search(r"show log threat|\bseverity\b|threat ?(name|id)", text, re.I))
    recs: List[Tuple[str, List[str]]] = []
    for line in text.splitlines():
        start = _PA_TS.match(line)
        if start:
            recs.append((start.group(1), [line]))
        elif recs and line.strip() and not line.strip().startswith(("=", "-")) and ">" not in line:
            recs[-1][1].append(line)
    out = []
    for stamp, rec in recs:
        toks = " ".join(rec).split()
        ips = [(n, tok) for n, tok in enumerate(toks) if _IPV4.fullmatch(tok)]
        if len(ips) < 2:
            continue
        low = [tok.lower() for tok in toks]
        port = toks[ips[1][0] - 1] if toks[ips[1][0] - 1].isdigit() else ""
        ts = datetime.datetime.strptime(stamp, "%Y/%m/%d %H:%M:%S").timestamp()
        raw = {"srcip": ips[0][1], "dstip": ips[1][1], "dstport": port, "eventtime": ts,
               "proto": next((tok for tok in low if tok in ("tcp", "udp", "icmp")), ""),
               "action": next((tok for tok in low if tok in _PA_ACTIONS), ""),
               "severity": next((tok for tok in low if tok in _PA_SEV), "")}
        out.append({"raw": raw, "type": "ips" if threat else "traffic/forward"})
    return out


def _logs(vendor: str, text: str, ip: str, book: list) -> Dict[str, Any]:
    if vendor == "fortios":
        recs = _fgt_records(text)
        if not recs and not re.search(r"\b0 logs? (found|returned)", text, re.I):
            raise EvidenceError(_ERR["logs"])
        fmt = "fgt_logs"
    else:
        recs = _pa_records(text)
        if not recs and not re.search(r"^\s*Time\s+.*Source", text, re.M):
            raise EvidenceError(_ERR["logs"])
        fmt = "pa_logs"
    rows = []
    for rec in recs:
        raw, label = rec["raw"], rec["type"]
        if label not in ipa.TRAFFIC_TYPES and label not in _FGT_LOG_TYPES:
            continue  # event logs and traffic subtypes phase B does not read
        src, dst = str(raw.get("srcip") or ""), str(raw.get("dstip") or "")
        if ip not in (src, dst):
            continue
        rows.append(ipa._norm(raw, label, "out" if src == ip else "in"))
    traffic = sum(r["type"] in ipa.TRAFFIC_TYPES for r in rows)
    insights = [_insight("info", "logs_read", n=len(recs), mine=len(rows), ip=ip, traffic=traffic,
                         sec=len(rows) - traffic) if rows else _insight("info", "logs_none", ip=ip)]
    summary, extra = _activity(rows, book)
    newest = sorted(rows, key=lambda r: -(r["ts"] or 0))
    return {"fmts": {fmt}, "count": len(recs), "insights": insights + extra, "findings": summary["findings"],
            "rows": [[datetime.datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S") if r["ts"] else "-",
                      r["type"], _named(book, r["src"]), _named(book, r["dst"]),
                      f"{r['proto']}/{r['port'] or ''}".strip("/"), r["action"] or "-"] for r in newest]}


# --- Entry point -------------------------------------------------------------

def parse(kind: str, vendor: str, text: str, ip: str, *, probe: Optional[Dict[str, Any]] = None,
          policies: Optional[List[str]] = None, book: Optional[List[Dict[str, Any]]] = None,
          firewall: str = "", hostname: str = "") -> Dict[str, Any]:
    """Parsed evidence for one pasted output. Raises EvidenceError when not recognised."""
    text = _clean(text or "")
    if not text.strip():
        raise EvidenceError("The pasted text is empty.")
    parsed_book = parse_book(book or [])
    if kind == "arp":
        res = _arp(vendor, text, ip)
    elif kind == "sessions":
        res = _sessions(vendor, text, ip, parsed_book)
    elif kind == "lookup":
        res = _lookup(vendor, text, probe)
    elif kind == "hits":
        res = _hits(vendor, text, policies or [])
    elif kind == "logs":
        res = _logs(vendor, text, ip, parsed_book)
    else:
        raise EvidenceError(f"Unknown kind '{kind}'.")
    fmt = " + ".join(sorted(_FORMATS[f] for f in res.pop("fmts")))
    rows = res.pop("rows")
    tables = {lang: {"head": _HEADS[kind][i],
                     # A cell is a string, or {"it", "en"} when it is a word of the sentence.
                     "rows": [[c[lang] if isinstance(c, dict) else str(c) for c in r] for r in rows[:ROWS_SHOWN]]}
              for i, lang in enumerate(("it", "en"))}
    findings = [dict(f, source="pasted", firewall=firewall, hostname=hostname)
                for f in res.pop("findings", [])]
    return dict(res, kind=kind, vendor=vendor, format=fmt,
                understood=_both("understood", fmt=fmt, n=res["count"]),
                table=tables, more=max(0, len(rows) - ROWS_SHOWN), findings=findings)
