# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation, phase C: the customer report (.docx).

Renders only what the client sends back (phase A and, if run, phase B
results): nothing is queried here. Written for the customer's IT manager, so
every sentence is deterministic and worded as exposure or observed fact,
never as a verdict ("compromised", "clean").
"""

import datetime
import io
from typing import Any, Dict, List, Optional, cast

from docx import Document
from docx.shared import Pt, RGBColor
from docx.styles.style import ParagraphStyle

from services.netsec_audit.docx_export import _set_cell_background
from services.status_report.docx_render import _table

# Product palette, as in the compliance report.
C_NAVY = RGBColor(15, 23, 42)
C_SLATE = RGBColor(71, 85, 105)
_SEV_FILL = {"high": "fee2e2", "medium": "fef3c7", "low": "f1f5f9", "info": "f1f5f9"}

_TXT: Dict[str, tuple] = {
    "title": ("Indagine su indirizzi IP", "IP investigation"),
    "question_h": ("La domanda", "The question"),
    "question": ("Gli indirizzi IP indicati hanno fatto qualcosa di sospetto, verso internet "
                 "o verso altri server?",
                 "Did the IP addresses below do something suspicious, to the internet or to "
                 "other servers?"),
    "scope_h": ("Perimetro", "Scope"),
    "ips": ("Indirizzi", "Addresses"),
    "tenant": ("Tenant", "Tenant"),
    "all_tenants": ("tutti i tenant visibili", "all visible tenants"),
    "window": ("Finestra dei log", "Log window"),
    "not_checked_short": ("non verificata", "not checked"),
    "computed": ("Risultati calcolati il", "Results computed on"),
    "generated": ("Documento generato il", "Document generated on"),
    "provenance": ("Questo documento è stato generato dai risultati calcolati il {ts} e "
                   "dalle fonti elencate sotto; non riesegue l'analisi.",
                   "This document was generated from results computed on {ts} and from the "
                   "sources listed below; it does not re-run the analysis."),
    "method_h": ("Metodo", "Method"),
    "method": (
        "L'analisi ha due parti distinte. L'esposizione si legge dall'ultimo backup della "
        "configurazione di ciascun firewall: indica cosa ogni indirizzo è autorizzato a "
        "raggiungere, quali controlli di sicurezza lo ispezionano e se il suo traffico "
        "viene registrato, non cosa abbia fatto. L'attività osservata si legge dai log e "
        "dalle sessioni dei FortiGate nella finestra indicata: sono fatti registrati, "
        "riportati con le righe di log su cui si basano. Nessuna delle due parti emette "
        "un giudizio sull'indirizzo; l'assenza di righe di log è riportata come assenza "
        "di evidenze, non come assenza di problemi.",
        "The analysis has two distinct parts. Exposure is read from the latest "
        "configuration backup of each firewall: it states what each address is allowed "
        "to reach, which security controls inspect it and whether its traffic is logged, "
        "not what it did. Observed activity is read from the FortiGate logs and sessions "
        "in the stated window: these are recorded facts, reported with the log rows they "
        "rest on. Neither part passes a verdict on the address; no log rows is reported "
        "as no evidence, not as no problem."),
    "sources_h": ("Fonti", "Sources"),
    "firewall": ("Firewall", "Firewall"),
    "backup": ("Backup della configurazione", "Configuration backup"),
    "log_source": ("Fonte dei log", "Log source"),
    "no_backup": ("nessun backup", "no backup"),
    "unsupported": ("formato non supportato", "unsupported format"),
    "not_queried": ("non interrogato", "not queried"),
    "summary_h": ("Sintesi", "Summary"),
    "address": ("Indirizzo", "Address"),
    "summary": ("Sintesi", "Summary"),
    "identity_h": ("Identità", "Identity"),
    "mac": ("Indirizzo MAC", "MAC address"),
    "arp_source": ("Visto da", "Seen by"),
    "last_seen": ("Ultima osservazione", "Last seen"),
    "not_resolved": ("non risolto", "not resolved"),
    "placement": ("Posizione", "Placement"),
    "interface": ("Interfaccia / zona", "Interface / zone"),
    "objects": ("Oggetti indirizzo", "Address objects"),
    "vips": ("Pubblicazioni (VIP/NAT)", "Publications (VIP/NAT)"),
    "gateway": ("gateway (subnet connessa)", "gateway (connected subnet)"),
    "transit": ("transito (raggiunto via rotta)", "transit (reached through a route)"),
    "activity_h": ("Attività osservata", "Observed activity"),
    "exposure_h": ("Esposizione dalla configurazione", "Exposure from configuration"),
    "limits_h": ("Limiti dell'analisi", "Analysis limits"),
    "severity": ("Gravità", "Severity"),
    "finding": ("Rilievo", "Finding"),
    "policies": ("Policy", "Policies"),
    "no_findings": ("Nessun rilievo.", "No findings."),
    "activity_not_run": ("L'attività non è stata verificata: i log non sono stati interrogati.",
                         "Activity was not checked: the logs were not queried."),
    "evidence_h": ("Righe di log di esempio", "Sample log rows"),
    "log_type": ("Tipo di log", "Log type"),
    "time": ("Ora", "Time"),
    "destination": ("Destinazione", "Destination"),
    "port": ("Porta", "Port"),
    "action": ("Azione", "Action"),
    "appendix_h": ("Appendice", "Appendix"),
    "matrix_h": ("Flussi di prova", "Probe flows"),
    "matrix_intro": ("Esito di ogni flusso di prova secondo le policy del backup, con la "
                     "policy che lo decide.",
                     "Outcome of each probe flow under the backup's policies, with the "
                     "deciding policy."),
    "internet": ("Verso internet", "To the internet"),
    "lateral": ("Verso altre subnet", "To other subnets"),
    "inbound": ("Da internet (VIP)", "From the internet (VIP)"),
    "target": ("Destinazione", "Target"),
    "allow": ("consentito", "allowed"),
    "deny": ("negato", "denied"),
    "unknown": ("indeterminato", "undetermined"),
    "top_dest_h": ("Destinazioni principali", "Top destinations"),
    "count": ("Connessioni", "Connections"),
    "sent": ("Inviati", "Sent"),
    "rcvd": ("Ricevuti", "Received"),
    "scope": ("Ambito", "Scope"),
    "scope_internet": ("internet", "internet"),
    "scope_internal": ("interno", "internal"),
    "none": ("nessuna", "none"),
    # Summary sentence pieces.
    "act_not_checked": ("Attività osservata: non verificata.", "Observed activity: not checked."),
    "act_no_evidence": ("Attività osservata: nessuna evidenza disponibile.",
                        "Observed activity: no evidence available."),
    "act_count": ("Attività osservata: {n}.", "Observed activity: {n}."),
    "exp_count": ("Esposizione: {n}.", "Exposure: {n}."),
    "exp_not_eval": ("{n} controlli non valutati per il vendor.",
                     "{n} checks not evaluated for the vendor."),
    "finding_1": ("1 rilievo", "1 finding"),
    "finding_n": ("{n} rilievi", "{n} findings"),
    "high_of": (" ({h} di gravità alta)", " ({h} high)"),
    "sev_high": ("Alta", "High"),
    "sev_medium": ("Media", "Medium"),
    "sev_low": ("Bassa", "Low"),
    "sev_info": ("Info", "Info"),
    "not_evaluated": ("Non valutato", "Not evaluated"),
}

# Finding and limit sentences, same wording as the UI (i18n.js ipiF*/ipiAct*).
_FINDING: Dict[str, tuple] = {
    "outbound_any": ("Può raggiungere internet su ogni porta provata ({ports}) tramite regole "
                     "con servizio ALL.",
                     "Can reach the internet on every tested port ({ports}) through rules with "
                     "service ALL."),
    "outbound_risky": ("Può raggiungere internet su porte a rischio: {ports}.",
                       "Can reach the internet on risky ports: {ports}."),
    "dns_any": ("Può interrogare DNS esterni direttamente ({ports}), non solo i resolver interni.",
                "Can query external DNS directly ({ports}), not only internal resolvers."),
    "published": ("È pubblicato su internet tramite {vips} su {ports}.",
                  "Is published to the internet through {vips} on {ports}."),
    "lateral_admin": ("Può raggiungere porte di amministrazione in altre zone: {targets}.",
                      "Can reach admin ports in other zones: {targets}."),
    "broad_rule": ("Il traffico consentito passa da una regola senza alcun filtro: qualsiasi "
                   "indirizzo, servizio e interfaccia.",
                   "Allowed traffic goes through a rule with no filter at all: any address, "
                   "service and interface."),
    "no_inspection": ("Una policy che consente il suo traffico non ha profili di sicurezza "
                      "(IPS, antivirus, web/URL filter, DNS filter).",
                      "A policy allowing its traffic has no security profile (IPS, antivirus, "
                      "web/URL filter, DNS filter)."),
    "not_logged": ("Una policy che consente il suo traffico non lo registra.",
                   "A policy allowing its traffic does not log it."),
    "no_log_destination": ("I log del suo traffico non escono dal firewall: nessuna destinazione "
                           "esterna, o la policy che lo consente non ha un profilo di inoltro "
                           "dei log.",
                           "Logs of its traffic do not leave the firewall: no off-box "
                           "destination, or the policy allowing it has no log forwarding "
                           "profile."),
    "activity_scan": ("Ha contattato {hosts} host distinti, e fino a {ports} porte distinte su "
                      "un solo host ({host}).",
                      "Contacted {hosts} distinct hosts, and up to {ports} distinct ports on a "
                      "single host ({host})."),
    "activity_denied": ("Ha avviato {count} connessioni negate dal firewall.",
                        "Started {count} connections denied by the firewall."),
    "activity_risky_outbound": ("Traffico consentito verso indirizzi internet su porte a "
                                "rischio: {ports}.",
                                "Allowed traffic to internet addresses on risky ports: {ports}."),
    "activity_security_event": ("{count} eventi di sicurezza registrati ({types}).",
                                "{count} security events logged ({types})."),
    "activity_large_upload": ("Ha inviato più di 500 MB verso una singola destinazione "
                              "internet ({hosts}, max {mb} MB).",
                              "Sent more than 500 MB to a single internet destination "
                              "({hosts}, max {mb} MB)."),
    "activity_anonymizer": ("Traffico applicativo verso proxy o anonimizzatori: {apps}.",
                            "Application traffic to proxies or anonymisers: {apps}."),
}
_NOT_EVAL_LABEL = {
    "no_inspection": ("Ispezione di sicurezza", "Security inspection"),
    "not_logged": ("Log del traffico", "Traffic logging"),
    "no_log_destination": ("Destinazione dei log", "Log destination"),
}
_LIMIT: Dict[str, tuple] = {
    "same_segment_invisible": (
        "Il traffico verso host della stessa VLAN o dello stesso hypervisor non attraversa il "
        "firewall: non è coperto da questa analisi. \"Altri server\" è verificato solo per i "
        "server in altre zone.",
        "Traffic to hosts in the same VLAN or on the same hypervisor never crosses the "
        "firewall: this analysis does not cover it. \"Other servers\" is answered only for "
        "servers in other zones."),
    "not_checked": ("L'attività non è stata verificata: questo documento riporta solo "
                    "l'esposizione dalla configurazione.",
                    "Activity was not checked: this document reports only the exposure from "
                    "configuration."),
    "not_evaluated": ("{firewall}: {finding} non valutato per questo vendor ({vendor}).",
                      "{firewall}: {finding} not evaluated for this vendor ({vendor})."),
    "not_logged_config": ("L'indagine sull'esposizione ha rilevato policy che non registrano il "
                          "traffico di questo indirizzo: l'attività passata da quelle policy "
                          "manca per configurazione.",
                          "The exposure check found policies that do not log this address's "
                          "traffic: activity through those policies is missing by "
                          "configuration."),
    "dynamic_routing": ("{firewall}: routing dinamico presente, le rotte apprese non sono nel "
                        "backup.",
                        "{firewall}: dynamic routing present, learned routes are not in the "
                        "backup."),
    "unknown_probes": ("{firewall}: {count} flussi di prova con esito indeterminato (oggetti "
                       "non risolvibili offline).",
                       "{firewall}: {count} probe flows undetermined (objects not resolvable "
                       "offline)."),
    "not_placed": ("Nessun firewall del tenant ha questo indirizzo su una subnet connessa o su "
                   "una rotta specifica.",
                   "No firewall in the tenant has this address on a connected subnet or a "
                   "specific route."),
    "no_evidence": ("Nessuna evidenza disponibile: nessuna fonte ha restituito righe per questo "
                    "indirizzo. Non significa \"niente di sospetto\".",
                    "No evidence available: no source returned any row for this address. "
                    "This does not mean \"nothing suspicious\"."),
    "logs_truncated": ("{firewall}: log {type} troncati a {cap} righe; coprono solo fino al "
                       "{oldest}, la finestra inizia prima.",
                       "{firewall}: {type} logs truncated at {cap} rows; they only reach back "
                       "to {oldest}, the window starts earlier."),
    "memory_logs": ("{firewall}: log letti dalla memoria, che conserva solo poche ore di "
                    "traffico.",
                    "{firewall}: logs read from memory, which keeps only a few hours of "
                    "traffic."),
    "no_log_source": ("{firewall}: nessuna sorgente di log (disco, FortiAnalyzer, memoria) ha "
                      "risposto.",
                      "{firewall}: no log source (disk, FortiAnalyzer, memory) answered."),
    "log_type_unavailable": ("{firewall}: log {type} non disponibili su questo apparato.",
                             "{firewall}: {type} logs not available on this device."),
    "time_budget": ("{firewall}: tempo massimo superato, {count} interrogazioni dei log saltate.",
                    "{firewall}: time limit exceeded, {count} log queries skipped."),
    "sessions_unavailable": ("{firewall}: sessioni attive non leggibili.",
                             "{firewall}: active sessions could not be read."),
    "agent_probe": ("{firewall}: apparato dietro un agent, attività non verificata.",
                    "{firewall}: device behind an agent, activity not checked."),
    "not_connected": ("{firewall}: nessun token API configurato, attività non verificata.",
                      "{firewall}: no API token configured, activity not checked."),
}


class _Fmt(dict):
    def __missing__(self, key: str) -> str:
        return "-"


def _fmt_ts(ts: Optional[float]) -> str:
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "-"


def render(req: Dict[str, Any]) -> bytes:
    en = req.get("lang") == "en"
    i = 1 if en else 0

    def t(key: str, **kw: Any) -> str:
        return _TXT[key][i].format_map(_Fmt(kw)) if kw else _TXT[key][i]

    def count_text(n: int, high: int) -> str:
        s = t("finding_1") if n == 1 else t("finding_n", n=n)
        return s + (t("high_of", h=high) if high else "")

    def sev(code: str) -> str:
        return _TXT.get(f"sev_{code}", (code, code))[i]

    exposure = req["exposure"]
    activity = req.get("activity")
    act_by_ip = {r["ip"]: r for r in (activity or {}).get("results", [])}
    names: Dict[str, str] = {}
    for fw in exposure.get("firewalls", []) + (activity or {}).get("firewalls", []):
        names[fw["device_ip"]] = f"{fw.get('hostname') or fw['device_ip']} ({fw['device_ip']})"

    def fw_label(ip: str) -> str:
        return names.get(ip, ip) if ip else ""

    def limit_text(lim: Dict[str, Any]) -> str:
        kw = {k: v for k, v in lim.items() if v is not None}
        kw["firewall"] = fw_label(lim.get("firewall") or "")
        if lim.get("oldest"):
            kw["oldest"] = _fmt_ts(lim["oldest"])
        pair = _LIMIT.get(lim["id"])
        return pair[i].format_map(_Fmt(kw)) if pair else lim["id"]

    def finding_text(f: Dict[str, Any]) -> str:
        pair = _FINDING.get(f["id"])
        return pair[i].format_map(_Fmt(f.get("params") or {})) if pair else f["id"]

    def summary(ip: str, findings: List[Dict[str, Any]]) -> str:
        act = act_by_ip.get(ip)
        if act is None:
            parts = [t("act_not_checked")]
        elif any(lim["id"] == "no_evidence" for lim in act["limits"]):
            parts = [t("act_no_evidence")]
        else:
            fs = act["findings"]
            parts = [t("act_count", n=count_text(len(fs), sum(f["severity"] == "high" for f in fs)))]
        fired = [f for f in findings if f["status"] == "fired" and f["id"] != "same_segment_invisible"]
        parts.append(t("exp_count", n=count_text(len(fired), sum(f["severity"] == "high" for f in fired))))
        not_eval = sum(f["status"] == "not_evaluated" for f in findings)
        if not_eval:
            parts.append(t("exp_not_eval", n=not_eval))
        return " ".join(parts)

    doc = Document()
    normal = cast(ParagraphStyle, doc.styles["Normal"])
    normal.font.name = "Arial"
    normal.font.size = Pt(10)
    for name in ("Title", "Heading 1", "Heading 2", "Heading 3"):
        style = cast(ParagraphStyle, doc.styles[name])
        style.font.name = "Arial"
        style.font.color.rgb = C_NAVY

    def sev_table(header: List[str], rows: List[List[Any]], codes: List[str]) -> None:
        table = _table(doc, header, rows)
        for row, code in zip(table.rows[1:], codes):
            _set_cell_background(row.cells[0], _SEV_FILL.get(code, "f1f5f9"))

    results = exposure["results"]
    computed = _fmt_ts(req.get("computed_at"))

    # 1. First page: question, scope, method, sources, summary.
    doc.add_heading(f"SentinelNet  |  {t('title')}", level=0)
    doc.add_heading(t("question_h"), level=1)
    doc.add_paragraph(t("question")).runs[0].bold = True
    doc.add_heading(t("scope_h"), level=1)
    window = t("not_checked_short")
    if activity:
        window = f"{activity['window']} ({_fmt_ts(activity['since'])} - {_fmt_ts(activity['until'])})"
    _table(doc, [t("ips"), t("tenant"), t("window"), t("computed"), t("generated")],
           [[", ".join(r["ip"] for r in results), req.get("tenant") or t("all_tenants"), window,
             computed, _fmt_ts(datetime.datetime.now().timestamp())]])
    p = doc.add_paragraph(t("provenance", ts=computed))
    p.paragraph_format.space_before = Pt(8)
    doc.add_heading(t("method_h"), level=1)
    doc.add_paragraph(t("method"))

    doc.add_heading(t("sources_h"), level=1)
    act_fw = {fw["device_ip"]: fw for fw in (activity or {}).get("firewalls", [])}
    rows = []
    for fw in exposure.get("firewalls", []):
        backup = (_fmt_ts(fw.get("backup_ts")) if fw.get("status") == "ok"
                  else t("no_backup") if fw.get("status") == "no_backup" else t("unsupported"))
        a = act_fw.get(fw["device_ip"])
        rows.append([fw_label(fw["device_ip"]), backup, (a or {}).get("log_source") or t("not_queried")])
    for ip, a in act_fw.items():
        if not any(fw["device_ip"] == ip for fw in exposure.get("firewalls", [])):
            rows.append([fw_label(ip), "-", a.get("log_source") or t("not_queried")])
    _table(doc, [t("firewall"), t("backup"), t("log_source")], rows)

    doc.add_heading(t("summary_h"), level=1)
    _table(doc, [t("address"), t("summary")], [[r["ip"], summary(r["ip"], r["findings"])] for r in results])

    # 2. Per IP.
    for r in results:
        ip = r["ip"]
        act = act_by_ip.get(ip)
        doc.add_page_break()
        doc.add_heading(ip, level=1)
        p = doc.add_paragraph()
        run = p.add_run(summary(ip, r["findings"]))
        run.bold = True
        run.font.color.rgb = C_SLATE

        doc.add_heading(t("identity_h"), level=2)
        idn = r.get("identity") or {}
        _table(doc, [t("mac"), t("arp_source"), t("last_seen")],
               [[idn.get("mac") or t("not_resolved"), idn.get("arp_source") or "-",
                 idn.get("last_seen") or "-"]])
        placed = [fw for fw in r["firewalls"] if fw.get("placement") in ("gateway", "transit")]
        if placed:
            doc.add_paragraph()
            _table(doc, [t("firewall"), t("placement"), t("interface"), t("objects"), t("vips")],
                   [[fw_label(fw["device_ip"]), t(fw["placement"]),
                     " / ".join(x for x in (fw.get("interface"), fw.get("zone")) if x) or "-",
                     ", ".join(f"{o['name']} ({o['prefix']})" for o in fw.get("address_objects") or []) or "-",
                     ", ".join(f"{v.get('name') or ''} {v.get('extip') or ''} [{v.get('ports')}]"
                               for v in fw.get("vips") or []) or t("none")]
                    for fw in placed])

        doc.add_heading(t("activity_h"), level=2)
        if act is None:
            doc.add_paragraph(t("activity_not_run"))
        elif not act["findings"]:
            doc.add_paragraph(t("no_findings"))
        else:
            fs = act["findings"]
            sev_table([t("severity"), "#", t("finding"), t("firewall")],
                      [[sev(f["severity"]), n, finding_text(f), fw_label(f.get("firewall") or "")]
                       for n, f in enumerate(fs, 1)], [f["severity"] for f in fs])
            ev = [[n, e["log_type"], _fmt_ts(s.get("ts")), s.get("dst") or "", s.get("port") or "",
                   s.get("action") or ""]
                  for n, f in enumerate(fs, 1) for e in f.get("evidence") or [] for s in e["samples"]]
            if ev:
                doc.add_paragraph(t("evidence_h")).runs[0].bold = True
                _table(doc, ["#", t("log_type"), t("time"), t("destination"), t("port"), t("action")], ev)

        doc.add_heading(t("exposure_h"), level=2)
        fired = [f for f in r["findings"] if f["status"] == "fired" and f["id"] != "same_segment_invisible"]
        if fired:
            sev_table([t("severity"), t("finding"), t("firewall"), t("policies")],
                      [[sev(f["severity"]), finding_text(f), fw_label(f.get("firewall") or ""),
                        ", ".join(f.get("policy_ids") or []) or "-"] for f in fired],
                      [f["severity"] for f in fired])
        else:
            doc.add_paragraph(t("no_findings"))

        doc.add_heading(t("limits_h"), level=2)
        limits: List[str] = []
        if act is None:
            limits.append(_LIMIT["not_checked"][i])
        elif any(f["id"] == "not_logged" and f["status"] == "fired" for f in r["findings"]):
            limits.append(_LIMIT["not_logged_config"][i])
        for f in r["findings"]:
            if f["status"] == "not_evaluated":
                limits.append(_LIMIT["not_evaluated"][i].format_map(_Fmt(
                    firewall=fw_label(f.get("firewall") or ""),
                    finding=_NOT_EVAL_LABEL.get(f["id"], (f["id"], f["id"]))[i],
                    vendor=(f.get("params") or {}).get("vendor") or "")))
        for lim in r["limits"] + (act["limits"] if act else []):
            limits.append(limit_text(lim))
        limits.append(_LIMIT["same_segment_invisible"][i])
        for text in dict.fromkeys(limits):  # dedup, keep order
            doc.add_paragraph(text, style="List Bullet")

    # 3. Appendix: probe matrix and top destinations.
    doc.add_page_break()
    doc.add_heading(t("appendix_h"), level=1)
    for r in results:
        doc.add_heading(r["ip"], level=2)
        for fw in r["firewalls"]:
            probes = fw.get("probes") or []
            if not probes:
                continue
            doc.add_heading(f"{t('matrix_h')} - {fw_label(fw['device_ip'])}", level=3)
            doc.add_paragraph(t("matrix_intro"))
            for klass in ("internet", "lateral", "inbound"):
                ps = [p for p in probes if p["class"] == klass]
                if not ps:
                    continue
                cols = list(dict.fromkeys(f"{p['proto']}/{p['port']}" for p in ps))
                targets = list(dict.fromkeys(p["target"] for p in ps))
                cell = {(p["target"], f"{p['proto']}/{p['port']}"): p for p in ps}
                rows = []
                for tg in targets:
                    row: List[Any] = [tg]
                    for c in cols:
                        p = cell.get((tg, c))
                        if p is None:
                            row.append("")
                            continue
                        verdict = (t("allow") if p["verdict"] == "PERMIT" else t("deny")
                                   if p["verdict"] == "DENY" else t("unknown"))
                        row.append(verdict + (f" #{p['policy_id']}" if p.get("policy_id") else ""))
                    rows.append(row)
                doc.add_paragraph(t(klass)).runs[0].bold = True
                _table(doc, [t("target")] + cols, rows)
        act = act_by_ip.get(r["ip"])
        for fw in (act or {}).get("firewalls", []):
            dests = fw.get("top_destinations") or []
            if not dests:
                continue
            doc.add_heading(f"{t('top_dest_h')} - {fw_label(fw['device_ip'])}", level=3)
            _table(doc, [t("destination"), t("port"), t("count"), t("sent"), t("rcvd"), t("scope")],
                   [[d["ip"], f"{d.get('proto') or ''}/{d.get('port') or ''}", d["count"],
                     f"{d['sent'] / 1e6:.1f} MB", f"{d['rcvd'] / 1e6:.1f} MB",
                     t("scope_internet") if d.get("internet") else t("scope_internal")]
                    for d in dests])

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
