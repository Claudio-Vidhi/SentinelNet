# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""IP investigation, phase C: the customer report (.docx).

Renders only what the client sends back (phase A and, if run, phase B
results, plus the device output pasted in phase E2, parsed again here):
nothing is queried here. Written for the customer's IT manager, so
every sentence is deterministic and worded as exposure or observed fact,
never as a verdict ("compromised", "clean").
"""

import datetime
import io
from typing import Any, Dict, List, Optional, cast

from docx import Document
from docx.enum.section import WD_ORIENT, WD_SECTION
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor
from docx.styles.style import ParagraphStyle

from services import ip_evidence
from services.ip_checklist import build_checklist
from services.ip_investigation import book_name, parse_book
from services.netsec_audit.docx_export import _set_cell_background

# Product palette, as in the compliance report.
C_NAVY = RGBColor(15, 23, 42)
C_SLATE = RGBColor(71, 85, 105)
C_BLUE = RGBColor(30, 58, 95)
C_GREEN = RGBColor(21, 128, 61)
C_AMBER = RGBColor(180, 83, 9)
_SEV_FILL = {"high": "fee2e2", "medium": "fef3c7", "low": "f1f5f9", "info": "f1f5f9"}
EVIDENCE_INLINE = 10  # log rows shown next to the findings; the rest go to the appendix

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
    "none_m": ("nessuno", "none"),
    # Firewall selection.
    "selection_all": ("Sono stati usati tutti i firewall del tenant.",
                      "Every firewall of the tenant was used."),
    "selected": ("Firewall selezionati per questa indagine: {list}.",
                 "Firewalls selected for this investigation: {list}."),
    "left_out": ("Firewall esclusi dall'operatore: {list}. Quello che solo loro vedono non è "
                 "coperto da questo documento.",
                 "Firewalls left out by the operator: {list}. What only they see is not covered "
                 "by this document."),
    # Explanations.
    "explain_h": ("Cosa significano i rilievi", "What the findings mean"),
    "what": ("Cosa significa.", "What it means."),
    "why": ("Perché conta.", "Why it matters."),
    "action_rec": ("Azione consigliata.", "Recommended action."),
    # Evidence.
    "evidence_more": ("Prime {shown} righe di {n}; l'elenco completo è in appendice.",
                      "First {shown} rows of {n}; the full list is in the appendix."),
    "evidence_all_h": ("Righe di log", "Log rows"),
    "evidence_capped": ("{type}: riportate {shown} righe su {total} lette.",
                        "{type}: {shown} of {total} rows read are listed."),
    "source": ("Origine", "Source"),
    # Matching rules and excerpts.
    "rules_h": ("Regole che citano l'indirizzo", "Rules that match the address"),
    "rules_intro": ("Ogni regola attiva la cui origine o destinazione contiene l'indirizzo, "
                    "anche tramite \"any\". \"Esplicita\" indica un oggetto che lo contiene; "
                    "\"via any\" indica che è contenuto solo perché la regola accetta qualsiasi "
                    "indirizzo.",
                    "Every enabled rule whose source or destination contains the address, "
                    "\"any\" included. \"Explicit\" means an object that contains it; \"via "
                    "any\" means it is contained only because the rule accepts any address."),
    "rule_id": ("ID", "ID"),
    "name": ("Nome", "Name"),
    "interfaces": ("Interfacce", "Interfaces"),
    "service": ("Servizio", "Service"),
    "match": ("Corrispondenza", "Match"),
    "profiles": ("Profili", "Profiles"),
    "logging": ("Log", "Logging"),
    "explicit": ("esplicita", "explicit"),
    "via_any": ("via any", "via any"),
    "src_short": ("orig.", "src"),
    "dst_short": ("dest.", "dst"),
    "permit": ("consenti", "allow"),
    "excerpts_h": ("Estratti della configurazione", "Configuration excerpts"),
    "excerpts_intro": ("Il blocco di configurazione di ogni policy citata da un rilievo, copiato "
                       "dal backup. Solo quei blocchi sono riportati; valori simili a credenziali "
                       "sono oscurati.",
                       "The configuration block of every policy cited by a finding, copied from "
                       "the backup. Only those blocks are reproduced; credential-like values are "
                       "redacted."),
    "policy_n": ("Policy {id}", "Policy {id}"),
    "vdom": ("VDOM/vsys {vdom}", "VDOM/vsys {vdom}"),
    "excerpt_truncated": ("Blocco troncato a 4 KB.", "Block truncated at 4 KB."),
    "excerpts_omitted": ("Altre {n} policy citate non sono riportate.",
                         "{n} more cited policies are not reproduced."),
    "appendix_intro": ("Dettaglio a supporto dei rilievi: regole, configurazione, flussi di prova "
                       "e righe di log.",
                       "Detail behind the findings: rules, configuration, probe flows and log "
                       "rows."),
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
    # Phase D: directions, publications, presence, closing questions.
    "internal_in": ("Da altre reti interne", "From other internal networks"),
    "vpn_in": ("Da utenti SSL-VPN", "From SSL-VPN users"),
    "presence": ("Presente ora (ARP)", "Present now (ARP)"),
    "presence_yes": ("sì: {mac} su {intf} ({fw})", "yes: {mac} on {intf} ({fw})"),
    "presence_no": ("nessuna voce ARP sui FortiGate interrogati",
                    "no ARP entry on the FortiGates queried"),
    "presence_unknown": ("non verificata", "not checked"),
    "presence_no_pasted": ("nessuna voce ARP nell'output incollato da {fw}",
                           "no ARP entry in the output pasted from {fw}"),
    "directions_h": ("Esposizione per direzione", "Exposure by direction"),
    "directions_intro": ("Per ogni direzione: cosa consentono le policy del backup, cosa bloccano "
                         "(protezioni presenti), se le policy che consentono registrano il traffico "
                         "e l'attività osservata in quella direzione. Ogni riga cita la policy che "
                         "decide i flussi di prova. I flussi di prova sono un campione fisso di porte "
                         "e destinazioni: un flusso fuori dal campione può essere consentito comunque.",
                         "For each direction: what the backup's policies allow, what they block "
                         "(protections in place), whether the allowing policies log the traffic, and "
                         "the activity observed in that direction. Every row cites the policy that "
                         "decides the probe flows. The probe flows are a fixed sample of ports and "
                         "destinations: a flow outside the sample can still be allowed."),
    "dir_out_internet": ("{ip} → internet", "{ip} → internet"),
    "dir_out_internal": ("{ip} → reti interne", "{ip} → internal networks"),
    "dir_in_internet": ("Internet → {ip}", "Internet → {ip}"),
    "dir_in_internal": ("Reti interne e VPN → {ip}", "Internal networks and VPN → {ip}"),
    "allowed_h": ("Traffico consentito", "Allowed traffic"),
    "blocked_h": ("Bloccato: protezioni presenti", "Blocked: protections in place"),
    "nothing_allowed": ("Nessun traffico consentito tra i flussi di prova testati.",
                        "No traffic allowed among the tested probe flows."),
    "nothing_blocked": ("Nessun blocco rilevato tra i flussi di prova testati.",
                        "No block triggered among the tested probe flows."),
    "no_probes": ("Nessun flusso di prova in questa direzione.", "No probe flow in this direction."),
    "probed": ("Flussi provati", "Probed flows"),
    "stops": ("Cosa ferma", "What it stops"),
    "implicit_deny": ("deny implicito (policy 0)", "implicit deny (policy 0)"),
    "above_note": ("Policy {pid}: prima di lei, le policy {ids} consentono l'uscita ad altri host.",
                   "Policy {pid}: above it, policies {ids} allow other hosts out."),
    "undetermined_line": ("Indeterminati offline (oggetti o condizioni non valutabili dal backup): "
                          "policy {ids}.",
                          "Undetermined offline (objects or conditions the backup cannot settle): "
                          "policies {ids}."),
    "logging_ok": ("Tutte le policy che consentono questi flussi registrano il traffico.",
                   "Every policy allowing these flows logs the traffic."),
    "logging_missing": ("Policy che consentono questi flussi senza registrarli: {ids}.",
                        "Policies allowing these flows without logging them: {ids}."),
    "logging_not_eval": ("Registrazione del traffico non valutata per questo vendor.",
                         "Traffic logging not evaluated for this vendor."),
    "observed_dir": ("Attività osservata in questa direzione: righe di traffico {rows} (negate "
                     "{denied}); principali: {peers}.",
                     "Activity observed in this direction: traffic rows {rows} (denied {denied}); "
                     "main peers: {peers}."),
    "observed_none": ("Attività osservata in questa direzione: nessuna riga di traffico.",
                      "Activity observed in this direction: no traffic rows."),
    "observed_not_checked": ("Attività osservata in questa direzione: non verificata.",
                             "Activity observed in this direction: not checked."),
    "published_h": ("Servizi pubblicati", "Published services"),
    "published_intro": ("Ogni porta pubblicata da un VIP verso questo indirizzo, con la policy che "
                        "la consente e i suoi controlli.",
                        "Every port a VIP publishes to this address, with the policy allowing it "
                        "and its controls."),
    "publication": ("Pubblicazione", "Publication"),
    "external": ("Esterno", "External"),
    "internal": ("Interno", "Internal"),
    "outcome": ("Esito", "Outcome"),
    "schedule": ("Schedule", "Schedule"),
    "ips_col": ("IPS", "IPS"),
    "appctrl": ("Controllo applicazioni", "Application control"),
    "yes": ("sì", "yes"),
    "no": ("no", "no"),
    "any_source": ("qualsiasi", "any"),
    "not_read": ("non letto", "not read"),
    "need_h": ("Informazioni che ci servono", "Information we need from you"),
    "need_intro": ("Per completare l'analisi ci servono le informazioni seguenti.",
                   "To complete the analysis we need the following information."),
    "need_present": ("{ips}: l'apparato non risulta presente in rete ora (nessuna voce ARP). "
                     "Confermate se è in esercizio e, se è spento, da quando.",
                     "{ips}: the device does not appear on the network now (no ARP entry). Please "
                     "confirm whether it is in operation and, if it is off, since when."),
    "need_window": ("{ips}: i log disponibili coprono meno della finestra richiesta o sono solo in "
                    "memoria. Indicateci l'intervallo di tempo di interesse.",
                    "{ips}: the available logs cover less than the requested window or are kept "
                    "in memory only. Please give us the time interval of interest."),
    "need_published": ("{ips}: risultano servizi pubblicati su internet. Confermate se queste "
                       "pubblicazioni servono ancora.",
                       "{ips}: services are published to the internet. Please confirm whether "
                       "these publications are still needed."),
    "need_alert": ("Condividete i dettagli dell'allarme o della segnalazione che ha originato la "
                   "richiesta: fonte, data e ora, indirizzi coinvolti.",
                   "Please share the details of the alert or report that originated the request: "
                   "source, date and time, addresses involved."),
    "pasted_count": ("Verifiche sul dispositivo ({checks}): {n}.", "Device checks ({checks}): {n}."),
    # Phase E2: checklist output pasted back.
    "ran_h": ("Verifiche eseguite sul dispositivo", "Checks run on the device"),
    "ran_intro": ("Output dei comandi di verifica incollato dal tecnico. SentinelNet lo rilegge alla "
                  "generazione del report: righe riconosciute e osservazioni derivano da quell'output.",
                  "Output of the verification commands pasted by the engineer. SentinelNet reads it "
                  "again when the report is generated: recognised rows and observations derive from "
                  "that output."),
    "ran_when": ("Incollato il {ts}. {understood}", "Pasted on {ts}. {understood}"),
    "ran_more": ("Altre {n} righe non riportate.", "{n} more rows not shown."),
    "pasted_src": ("output incollato", "pasted output"),
    # Phase E1: commands to run on the device.
    "chk_h": ("Verifiche da eseguire sul dispositivo", "Checks to run on the device"),
    "chk_intro": ("Comandi di sola lettura che chiudono i limiti di questa analisi, generati da ciò che "
                  "l'analisi ha rilevato. Le voci attive generano traffico o carico: sono indicate, con "
                  "il comando che le ferma. Nessun comando modifica la configurazione.",
                  "Read-only commands that close the limits of this analysis, generated from what the "
                  "analysis found. Active items generate traffic or load: they are marked, with the "
                  "command that stops them. No command changes the configuration."),
    "hunt_h": ("Ricerca di attività sospette", "Suspicious activity hunt"),
    "hunt_intro": ("Comandi per cercare sul firewall i comportamenti che l'analisi dell'attività cerca "
                   "via API: utili quando il firewall non ha un token, è dietro un agent o i log non "
                   "escono dall'apparato.",
                   "Commands to look on the firewall for the behaviours the activity analysis looks for "
                   "through the API: useful when the firewall has no token, sits behind an agent or its "
                   "logs stay on the device."),
    "hunt_internet": ("Verso internet", "Towards the internet"),
    "hunt_internal": ("Verso le reti interne", "Towards the internal networks"),
    "kind_read_only": ("sola lettura", "read-only"),
    "kind_active": ("ATTIVO", "ACTIVE"),
    "stop": ("Per fermarlo", "To stop it"),
    "switch_label": ("Switch di accesso", "Access switch"),
    "gui_only": ("Nessun comando CLI.", "No CLI command."),
    "glance_h": ("In sintesi", "At a glance"),
    "glance_out_inet": ("Uscita internet", "Internet outbound"),
    "glance_in_inet": ("Pubblicazioni internet (VIP)", "Internet publications (VIP)"),
    "glance_internal": ("Raggiungibilità interna / VPN", "Internal / VPN reachability"),
    "glance_logging": ("Visibilità dei log", "Logging visibility"),
    "glance_allowed_via": ("consentita via policy {pids}", "allowed via policies {pids}"),
    "glance_blocked_by": ("bloccata ({why})", "blocked ({why})"),
    "glance_stateful_vip": ("NB: il traffico di risposta verso internet sulle sessioni avviate tramite i VIP pubblicati è comunque consentito (firewall stateful).",
                            "Note: return traffic to the internet on sessions initiated through published VIPs is still allowed (stateful firewall)."),
    "glance_vips_none": ("nessuna pubblicazione rilevata", "no publications detected"),
    "glance_in_int_out": ("in uscita: {out}; in ingresso: {inn}", "outbound: {out}; inbound: {inn}"),
    "glance_none_short": ("nessun flusso di prova consentito", "no probe flow allowed"),
    "glance_logs_blind": ("policy senza log del traffico normale: {pids}",
                          "policies without normal-traffic logging: {pids}"),
    "glance_logs_ok": ("tutte le policy che consentono i flussi di prova registrano il traffico",
                       "every policy allowing probe flows logs the traffic"),
    "actions_h": ("Azioni prioritarie", "Priority actions"),
    "actions_intro": ("Riepilogo operativo delle azioni consigliate per i rilievi emersi, in ordine di gravità.",
                      "Operational summary of recommended actions for the findings raised, ordered by severity."),
    "col_ips_pols": ("Indirizzi / policy", "Addresses / policies"),
    "col_action": ("Azione consigliata", "Recommended action"),
    "more_supernets": ("(+{n} supernet)", "(+{n} supernets)"),
    "matrix_implicit_other": ("Altre {n} reti (deny implicito): {nets}",
                              "Other {n} networks (implicit deny): {nets}"),
}
DIR_KEYS = ("out_internet", "out_internal", "in_internet", "in_internal")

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
    "published_cleartext": ("Servizi in chiaro pubblicati su internet tramite {vips}: {ports}.",
                            "Cleartext services published to the internet through {vips}: "
                            "{ports}."),
    "published_ot": ("Protocolli industriali (OT) pubblicati su internet tramite {vips}: {ports}.",
                     "Industrial (OT) protocols published to the internet through {vips}: "
                     "{ports}."),
    "published_unrestricted": ("La pubblicazione tramite {vips} ({ports}) accetta qualsiasi "
                               "origine, in qualsiasi momento.",
                               "The publication through {vips} ({ports}) accepts any source, at "
                               "any time."),
    "inbound_internal_any": ("È raggiungibile su ogni servizio da altre reti interne: {sources}.",
                             "Is reachable on every service from other internal networks: "
                             "{sources}."),
    "inbound_vpn": ("È raggiungibile dagli utenti SSL-VPN ({pools}; utenti/gruppi: {users}) su "
                    "{ports}.",
                    "Is reachable by SSL-VPN users ({pools}; users/groups: {users}) on {ports}."),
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
        "Il traffico verso host della stessa VLAN non attraversa il "
        "firewall: non è coperto da questa analisi. \"Altri server\" è verificato solo per i "
        "server in altre zone.",
        "Traffic to hosts in the same VLAN never crosses the "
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
    "inbound_truncated": ("{firewall}: flussi in ingresso provati solo da {cap} reti interne/VPN; "
                          "{count} reti non provate.",
                          "{firewall}: inbound probes run from {cap} internal/VPN networks only; "
                          "{count} networks not probed."),
    "vpn_pool_unresolved": ("{firewall}: pool SSL-VPN {type} non risolvibile dal backup, accesso "
                            "VPN non verificato.",
                            "{firewall}: SSL-VPN pool {type} cannot be resolved from the backup, "
                            "VPN access not checked."),
    "vpn_not_evaluated": ("{firewall}: accesso degli utenti VPN non valutato per questo vendor "
                          "({type}).",
                          "{firewall}: VPN user access not evaluated for this vendor ({type})."),
    "not_present_now": ("Nessun FortiGate interrogato ({count}) ha ora una voce ARP per questo "
                        "indirizzo. Un FortiGate ha voci ARP solo per le sue subnet connesse: dove "
                        "è il gateway dell'indirizzo, l'apparato può essere spento o scollegato.",
                        "No FortiGate queried ({count}) has an ARP entry for this address "
                        "now. A FortiGate holds ARP entries only for its connected subnets: where "
                        "it is the address's gateway, the device may be off or disconnected."),
    "silence_offline": ("L'assenza di righe di log può essere spiegata dall'apparato spento o "
                        "scollegato, non dall'assenza di attività.",
                        "The lack of log rows may be explained by the device being off or "
                        "disconnected, not by absence of activity."),
    "arp_unavailable": ("{firewall}: tabella ARP non leggibile, presenza attuale non verificata.",
                        "{firewall}: ARP table could not be read, current presence not checked."),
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


# Per-finding explanation for the customer: what it means, why it matters,
# what to do. Generic per finding id (the facts are in the finding sentence and
# the tables), "@panos" overrides the vendor-specific wording. Exposure and
# observed fact only: never a verdict on the address.
_EXPLAIN: Dict[str, Dict[str, tuple]] = {
    "outbound_any": {
        "title": ("Internet su ogni porta", "Internet on any port"),
        "what": ("Le regole del firewall consentono a questo indirizzo di aprire connessioni verso "
                 "internet su qualsiasi porta e protocollo.",
                 "The firewall rules let this address open connections to the internet on any "
                 "port and protocol."),
        "why": ("Se il sistema venisse usato da un attaccante o da software indesiderato, nulla "
                "nella configurazione limita dove può inviare dati o da dove può ricevere comandi.",
                "If the system were misused by an attacker or unwanted software, nothing in the "
                "configuration limits where it can send data or receive commands from."),
        "action": ("Limitare i servizi consentiti a quelli che il sistema usa davvero (ad esempio "
                   "HTTPS verso destinazioni note) e negare il resto.",
                   "Restrict the allowed services to those the system actually uses (for example "
                   "HTTPS to known destinations) and deny the rest."),
    },
    "outbound_risky": {
        "title": ("Porte a rischio verso internet", "Risky ports to the internet"),
        "what": ("Il sistema può raggiungere internet su porte che di norma non escono dalla rete: "
                 "Telnet (23), SMTP (25), SMB (445) o RDP (3389).",
                 "The system can reach the internet on ports that normally stay inside the "
                 "network: Telnet (23), SMTP (25), SMB (445) or RDP (3389)."),
        "why": ("Sono porte di amministrazione remota, condivisione file e invio diretto di posta: "
                "in uscita sono un canale tipico per diffondere malware, inviare spam o trasferire "
                "dati.",
                "These are remote administration, file sharing and direct mail ports: outbound, "
                "they are a typical channel to spread malware, send spam or move data out."),
        "action": ("Negare queste porte verso internet, salvo un'esigenza documentata; in quel caso "
                   "limitarle alle destinazioni necessarie.",
                   "Deny these ports to the internet unless there is a documented need; in that "
                   "case limit them to the required destinations."),
    },
    "dns_any": {
        "title": ("DNS esterno diretto", "Direct external DNS"),
        "what": ("Il sistema può interrogare server DNS su internet direttamente, invece di passare "
                 "solo dai resolver interni.",
                 "The system can query DNS servers on the internet directly, instead of going "
                 "only through the internal resolvers."),
        "why": ("Il DNS diretto aggira il filtro DNS e i log dei resolver interni, e può essere "
                "usato come canale nascosto per trasferire dati.",
                "Direct DNS bypasses DNS filtering and the internal resolvers' logs, and can be "
                "used as a covert channel to move data."),
        "action": ("Consentire il DNS solo verso i resolver interni o autorizzati e negare la porta "
                   "53 verso il resto di internet.",
                   "Allow DNS only to the internal or authorised resolvers and deny port 53 to "
                   "the rest of the internet."),
    },
    "published": {
        "title": ("Pubblicato su internet", "Published to the internet"),
        "what": ("Un VIP (NAT di destinazione) rende il sistema raggiungibile da internet sulle "
                 "porte indicate.",
                 "A VIP (destination NAT) makes the system reachable from the internet on the "
                 "listed ports."),
        "why": ("Qualsiasi host su internet può tentare connessioni verso il servizio pubblicato: "
                "vulnerabilità o credenziali deboli del servizio sono esposte direttamente.",
                "Any host on the internet can attempt connections to the published service: its "
                "vulnerabilities or weak credentials are directly exposed."),
        "action": ("Verificare che la pubblicazione serva ancora, limitarla alle origini e alle "
                   "porte necessarie e applicare un profilo IPS alla policy che la consente.",
                   "Check that the publication is still needed, limit it to the required sources "
                   "and ports, and apply an IPS profile to the policy that allows it."),
    },
    "published@panos": {
        "what": ("Una regola NAT di destinazione rende il sistema raggiungibile da internet sulle "
                 "porte indicate.",
                 "A destination NAT rule makes the system reachable from the internet on the "
                 "listed ports."),
        "action": ("Verificare che la pubblicazione serva ancora, limitarla alle origini e alle "
                   "porte necessarie e applicare un profilo Vulnerability Protection alla regola "
                   "di sicurezza che la consente.",
                   "Check that the publication is still needed, limit it to the required sources "
                   "and ports, and apply a Vulnerability Protection profile to the security rule "
                   "that allows it."),
    },
    "published_cleartext": {
        "title": ("Servizi in chiaro su internet", "Cleartext services on the internet"),
        "what": ("Tra i servizi pubblicati ci sono protocolli che non cifrano il traffico "
                 "(HTTP, Telnet, FTP, VNC, SNMP).",
                 "The published services include protocols that do not encrypt the traffic "
                 "(HTTP, Telnet, FTP, VNC, SNMP)."),
        "why": ("Credenziali e dati di queste sessioni attraversano internet in chiaro; spesso "
                "sono interfacce di gestione, non pensate per essere esposte.",
                "Credentials and data of these sessions cross the internet in clear text; they "
                "are often management interfaces, not designed to be exposed."),
        "action": ("Rimuovere la pubblicazione o sostituirla con un accesso tramite VPN; se deve "
                   "restare, usare la variante cifrata del protocollo e limitare le origini.",
                   "Remove the publication or replace it with access through a VPN; if it must "
                   "stay, use the encrypted variant of the protocol and limit the sources."),
    },
    "published_ot": {
        "title": ("Protocolli OT su internet", "OT protocols on the internet"),
        "what": ("Tra i servizi pubblicati ci sono protocolli industriali (S7, Modbus, DNP3, "
                 "EtherNet/IP).",
                 "The published services include industrial protocols (S7, Modbus, DNP3, "
                 "EtherNet/IP)."),
        "why": ("Questi protocolli non prevedono autenticazione né cifratura: chi li raggiunge può "
                "leggere o modificare lo stato dell'impianto.",
                "These protocols have no authentication or encryption: whoever reaches them can "
                "read or change the state of the plant."),
        "action": ("Rimuovere la pubblicazione e consentire l'accesso remoto solo tramite VPN verso "
                   "una postazione di teleassistenza dedicata.",
                   "Remove the publication and allow remote access only through a VPN to a "
                   "dedicated remote-support workstation."),
    },
    "published_unrestricted": {
        "title": ("Pubblicazione senza limiti di origine", "Publication with no source limit"),
        "what": ("La policy che consente la pubblicazione accetta qualsiasi indirizzo di origine e "
                 "non ha una fascia oraria (schedule always).",
                 "The policy allowing the publication accepts any source address and has no time "
                 "window (schedule always)."),
        "why": ("Il servizio è raggiungibile da qualsiasi host su internet in qualsiasi momento, "
                "scanner automatici compresi.",
                "The service is reachable from any host on the internet at any time, automated "
                "scanners included."),
        "action": ("Limitare l'origine agli indirizzi che devono accedere (o almeno a un oggetto "
                   "geografico) e, se l'accesso serve solo in certe ore, applicare uno schedule.",
                   "Limit the source to the addresses that need access (or at least a geography "
                   "object) and, if access is needed only at certain hours, apply a schedule."),
    },
    "published_unrestricted@panos": {
        "what": ("La regola di sicurezza che consente la pubblicazione accetta qualsiasi indirizzo "
                 "di origine (gli schedule PAN-OS non sono letti dal backup).",
                 "The security rule allowing the publication accepts any source address (PAN-OS "
                 "schedules are not read from the backup)."),
    },
    "inbound_internal_any": {
        "title": ("Raggiungibile da altre reti su ogni servizio",
                  "Reachable from other networks on every service"),
        "what": ("Una regola consente a un'altra rete interna di raggiungere questo indirizzo su "
                 "qualsiasi porta e protocollo.",
                 "A rule lets another internal network reach this address on any port and "
                 "protocol."),
        "why": ("Un sistema di quella rete usato da un attaccante o da malware raggiunge anche "
                "questo, compresi i servizi di gestione: la segmentazione tra le due reti non "
                "filtra nulla.",
                "A system on that network misused by an attacker or malware reaches this one "
                "too, management services included: segmentation between the two networks "
                "filters nothing."),
        "action": ("Consentire da quella rete solo i servizi necessari, verso questo indirizzo, e "
                   "negare il resto.",
                   "Allow from that network only the required services, to this address, and "
                   "deny the rest."),
    },
    "inbound_vpn": {
        "title": ("Raggiungibile dagli utenti VPN", "Reachable by VPN users"),
        "what": ("Una policy consente agli utenti collegati in SSL-VPN di raggiungere questo "
                 "indirizzo sulle porte indicate.",
                 "A policy lets users connected through SSL-VPN reach this address on the listed "
                 "ports."),
        "why": ("Un account VPN con credenziali deboli o rubate diventa un accesso diretto a "
                "questo sistema.",
                "A VPN account with weak or stolen credentials becomes direct access to this "
                "system."),
        "action": ("Limitare l'accesso ai gruppi che ne hanno bisogno e ai soli servizi necessari, "
                   "con autenticazione a più fattori sulla VPN.",
                   "Limit access to the groups that need it and to the required services only, "
                   "with multi-factor authentication on the VPN."),
    },
    "lateral_admin": {
        "title": ("Porte di amministrazione verso altre zone", "Admin ports to other zones"),
        "what": ("Il sistema può raggiungere porte di amministrazione (SSH, Telnet, SMB, RDP, "
                 "WinRM) su host in altre subnet o zone.",
                 "The system can reach administration ports (SSH, Telnet, SMB, RDP, WinRM) on "
                 "hosts in other subnets or zones."),
        "why": ("Sono i protocolli con cui ci si sposta da un sistema all'altro dentro la rete: se "
                "il sistema venisse usato da un attaccante, potrebbe raggiungere quelle zone.",
                "These are the protocols used to move from one system to another inside the "
                "network: if the system were misused by an attacker, it could reach those "
                "zones."),
        "action": ("Consentire l'amministrazione solo da postazioni o jump host dedicati e negarla "
                   "dagli altri sistemi.",
                   "Allow administration only from dedicated workstations or jump hosts and deny "
                   "it from other systems."),
    },
    "broad_rule": {
        "title": ("Regola senza filtri", "Rule with no filter"),
        "what": ("Il traffico consentito passa da una regola che accetta qualsiasi origine, "
                 "destinazione e servizio, senza vincolo su almeno un'interfaccia.",
                 "Allowed traffic goes through a rule that accepts any source, destination and "
                 "service, with no constraint on at least one interface."),
        "why": ("Una regola così ampia consente anche flussi che nessuno ha previsto e nasconde le "
                "regole più specifiche che la seguono.",
                "A rule this broad also allows flows nobody planned for, and hides the more "
                "specific rules after it."),
        "action": ("Sostituire la regola con regole specifiche per origine, destinazione e "
                   "servizio, poi disattivarla.",
                   "Replace the rule with rules specific to source, destination and service, "
                   "then disable it."),
    },
    "no_inspection": {
        "title": ("Traffico senza ispezione", "Traffic not inspected"),
        "what": ("Una policy che consente il traffico di questo sistema non applica profili di "
                 "sicurezza (IPS, antivirus, filtro web o DNS).",
                 "A policy allowing this system's traffic applies no security profile (IPS, "
                 "antivirus, web or DNS filter)."),
        "why": ("Il traffico passa senza ispezione: exploit, malware o accessi a siti malevoli "
                "attraverso quella policy non vengono rilevati né bloccati.",
                "The traffic passes uninspected: exploits, malware or visits to malicious sites "
                "through that policy are neither detected nor blocked."),
        "action": ("Abilitare sulla policy i profili adatti al traffico: almeno IPS; antivirus e "
                   "filtro web/DNS per il traffico verso internet.",
                   "Enable the profiles that fit the traffic on the policy: IPS at least; "
                   "antivirus and web/DNS filtering for internet traffic."),
    },
    "no_inspection@panos": {
        "what": ("Una regola di sicurezza che consente il traffico di questo sistema non ha "
                 "profili di sicurezza né un gruppo di profili.",
                 "A security rule allowing this system's traffic has no security profile and no "
                 "profile group."),
        "action": ("Assegnare alla regola un gruppo di profili (antivirus, anti-spyware, "
                   "Vulnerability Protection, filtro URL).",
                   "Assign a profile group to the rule (antivirus, anti-spyware, Vulnerability "
                   "Protection, URL filtering)."),
    },
    "not_logged": {
        "title": ("Traffico non registrato", "Traffic not logged"),
        "what": ("Una policy che consente il traffico di questo sistema non lo registra nei log "
                 "(logtraffic disable, oppure utm senza profili attivi).",
                 "A policy allowing this system's traffic does not log it (logtraffic disable, "
                 "or utm without active profiles)."),
        "why": ("Senza log non si può ricostruire a posteriori cosa abbia fatto il sistema "
                "attraverso quella policy: quell'attività manca per configurazione.",
                "Without logs there is no way to reconstruct afterwards what the system did "
                "through that policy: that activity is missing by configuration."),
        "action": ("Registrare tutte le sessioni sulla policy (logtraffic all).",
                   "Log all sessions on the policy (logtraffic all)."),
    },
    "not_logged@panos": {
        "what": ("Una regola di sicurezza che consente il traffico di questo sistema non lo "
                 "registra (Log at Session End disattivato).",
                 "A security rule allowing this system's traffic does not log it (Log at Session "
                 "End disabled)."),
        "action": ("Abilitare Log at Session End sulla regola.",
                   "Enable Log at Session End on the rule."),
    },
    "no_log_destination": {
        "title": ("Log solo sul firewall", "Logs kept on the firewall only"),
        "what": ("I log del firewall restano sull'apparato: non è configurata una destinazione "
                 "esterna (FortiAnalyzer, FortiCloud o syslog).",
                 "The firewall's logs stay on the device: no off-box destination is configured "
                 "(FortiAnalyzer, FortiCloud or syslog)."),
        "why": ("I log locali hanno capienza limitata, vengono sovrascritti in fretta e non sono "
                "disponibili se l'apparato si guasta.",
                "Local logs have limited capacity, are overwritten quickly and are unavailable "
                "if the device fails."),
        "action": ("Inviare i log a FortiAnalyzer, FortiCloud o a un server syslog.",
                   "Send the logs to FortiAnalyzer, FortiCloud or a syslog server."),
    },
    "no_log_destination@panos": {
        "what": ("I log di questo traffico non escono dal firewall: manca un server syslog o "
                 "Panorama, oppure la regola che lo consente non ha un profilo di inoltro dei log.",
                 "Logs of this traffic do not leave the firewall: there is no syslog server or "
                 "Panorama, or the rule allowing it has no log forwarding profile."),
        "action": ("Configurare un server syslog o Panorama e assegnare alla regola un profilo di "
                   "inoltro dei log.",
                   "Configure a syslog server or Panorama and assign a log forwarding profile to "
                   "the rule."),
    },
    "same_segment_invisible": {
        "title": ("Traffico nello stesso segmento", "Same-segment traffic"),
        "what": ("Il traffico tra host della stessa VLAN non attraversa "
                 "il firewall.",
                 "Traffic between hosts in the same VLAN does not "
                 "cross the firewall."),
        "why": ("Quel traffico non compare né nella configurazione analizzata né nei log del "
                "firewall: questa indagine non lo copre.",
                "That traffic appears neither in the analysed configuration nor in the firewall "
                "logs: this investigation does not cover it."),
        "action": ("Se serve visibilità su quel traffico, usare una segmentazione più fine o i log "
                   "degli switch.",
                   "If visibility on that traffic is needed, use finer segmentation or the "
                   "switch logs."),
    },
    "activity_scan": {
        "title": ("Molte destinazioni contattate", "Many destinations contacted"),
        "what": ("Nella finestra analizzata il sistema ha contattato molti host distinti, o molte "
                 "porte sullo stesso host.",
                 "In the analysed window the system contacted many distinct hosts, or many "
                 "ports on the same host."),
        "why": ("È il comportamento di una scansione della rete; può anche essere legittimo "
                "(monitoraggio, inventario, backup).",
                "This is how a network scan behaves; it can also be legitimate (monitoring, "
                "inventory, backup)."),
        "action": ("Verificare con il responsabile del sistema se l'attività è prevista; se non lo "
                   "è, esaminare i processi in esecuzione sul sistema.",
                   "Check with the system owner whether the activity is expected; if not, "
                   "examine the processes running on the system."),
    },
    "activity_denied": {
        "title": ("Molte connessioni negate", "Many denied connections"),
        "what": ("Il firewall ha negato molte connessioni avviate da questo sistema.",
                 "The firewall denied many connections started by this system."),
        "why": ("Può indicare un'applicazione configurata male, oppure tentativi di raggiungere "
                "destinazioni non autorizzate.",
                "It can point to a misconfigured application, or to attempts to reach "
                "destinations that are not allowed."),
        "action": ("Esaminare destinazioni e porte negate nelle righe di log e individuare il "
                   "processo che le genera.",
                   "Review the denied destinations and ports in the log rows and identify the "
                   "process generating them."),
    },
    "activity_risky_outbound": {
        "title": ("Traffico su porte a rischio verso internet", "Traffic on risky ports to the internet"),
        "what": ("Il firewall ha consentito traffico da questo sistema verso indirizzi internet su "
                 "porte a rischio (23, 25, 445, 3389).",
                 "The firewall allowed traffic from this system to internet addresses on risky "
                 "ports (23, 25, 445, 3389)."),
        "why": ("Queste connessioni sono avvenute: su queste porte passano amministrazione "
                "remota, condivisione file e posta diretta.",
                "These connections took place: remote administration, file sharing and direct "
                "mail run on these ports."),
        "action": ("Verificare le destinazioni nelle righe di log, negare queste porte verso "
                   "internet e controllare il sistema.",
                   "Check the destinations in the log rows, deny these ports to the internet and "
                   "check the system."),
    },
    "activity_security_event": {
        "title": ("Eventi di sicurezza registrati", "Security events logged"),
        "what": ("I profili di sicurezza del firewall (IPS, antivirus, filtro web/DNS, anomalie) "
                 "hanno registrato eventi legati a questo sistema.",
                 "The firewall's security profiles (IPS, antivirus, web/DNS filter, anomaly) "
                 "logged events involving this system."),
        "why": ("Ogni evento è traffico che ha corrisposto a una firma o a una categoria di "
                "rischio; l'azione registrata dice se è stato bloccato.",
                "Each event is traffic that matched a signature or a risk category; the logged "
                "action states whether it was blocked."),
        "action": ("Esaminare ogni evento (tipo, dettaglio, azione) e, per quelli non bloccati, "
                   "verificare il sistema coinvolto.",
                   "Review each event (type, detail, action) and, for those not blocked, check "
                   "the system involved."),
    },
    "activity_large_upload": {
        "title": ("Grande volume in uscita", "Large outbound volume"),
        "what": ("Il sistema ha inviato più di 500 MB verso una singola destinazione internet "
                 "nella finestra analizzata.",
                 "The system sent more than 500 MB to a single internet destination in the "
                 "analysed window."),
        "why": ("Grandi volumi in uscita possono essere backup o sincronizzazioni legittime, ma "
                "anche un trasferimento di dati non autorizzato.",
                "Large outbound volumes can be legitimate backups or synchronisation, but also "
                "an unauthorised data transfer."),
        "action": ("Identificare la destinazione e verificare con il responsabile del sistema che "
                   "il trasferimento sia previsto.",
                   "Identify the destination and check with the system owner that the transfer "
                   "is expected."),
    },
    "activity_anonymizer": {
        "title": ("Proxy o anonimizzatori", "Proxies or anonymisers"),
        "what": ("Il firewall ha classificato parte del traffico del sistema come proxy o "
                 "servizio di anonimizzazione.",
                 "The firewall classified part of the system's traffic as a proxy or "
                 "anonymising service."),
        "why": ("Questi servizi nascondono la destinazione reale del traffico e aggirano i "
                "controlli del firewall.",
                "These services hide the real destination of the traffic and bypass the "
                "firewall's controls."),
        "action": ("Individuare l'applicazione che genera il traffico e bloccare la categoria se "
                   "non è autorizzata.",
                   "Identify the application generating the traffic and block the category if it "
                   "is not authorised."),
    },
}


def explanation(fid: str, vendor: str, part: str, i: int) -> str:
    """One part of a finding's explanation, vendor wording first. KeyError = missing text."""
    return _EXPLAIN.get(f"{fid}@{vendor}", {}).get(part, _EXPLAIN[fid][part])[i]


class _Fmt(dict):
    def __missing__(self, key: str) -> str:
        return "-"


def _fmt_ts(ts: Optional[float]) -> str:
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "-"


def _set_rpr_lang(rpr: Any, bcp47: str) -> None:
    lang_el = rpr.find(qn("w:lang"))
    if lang_el is not None:
        rpr.remove(lang_el)
    rpr.append(parse_xml(f'<w:lang {nsdecls("w")} w:val="{bcp47}"/>'))


def _styled_table(
    doc: Any,
    header: List[str],
    rows: List[List[Any]],
    weights: Optional[List[float]] = None,
    font_size: float = 8.5,
) -> Any:
    """Create a fixed-width table fitting the current section margins without row splits."""
    sect = doc.sections[-1]
    avail_emu = int(sect.page_width - sect.left_margin - sect.right_margin)
    avail_twips = max(2000, round(avail_emu / 635))
    w_list = weights if (weights and len(weights) == len(header)) else [1.0] * len(header)
    w_sum = sum(w_list) or 1.0
    col_twips = [max(360, round(avail_twips * w / w_sum)) for w in w_list]
    if col_twips:
        col_twips[-1] += avail_twips - sum(col_twips)

    table = doc.add_table(rows=1, cols=len(header))
    table.autofit = False
    table.alignment = WD_TABLE_ALIGNMENT.CENTER

    tbl_pr = table._tbl.tblPr
    tbl_w = tbl_pr.find(qn("w:tblW"))
    if tbl_w is not None:
        tbl_pr.remove(tbl_w)
    tbl_pr.append(parse_xml(f'<w:tblW {nsdecls("w")} w:w="{avail_twips}" w:type="dxa"/>'))
    layout = tbl_pr.find(qn("w:tblLayout"))
    if layout is not None:
        tbl_pr.remove(layout)
    tbl_pr.append(parse_xml(f'<w:tblLayout {nsdecls("w")} w:type="fixed"/>'))
    borders = tbl_pr.find(qn("w:tblBorders"))
    if borders is not None:
        tbl_pr.remove(borders)
    tbl_pr.append(parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        '<w:top w:val="single" w:sz="4" w:space="0" w:color="cbd5e1"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="cbd5e1"/>'
        '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="cbd5e1"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="cbd5e1"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="e2e8f0"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="e2e8f0"/>'
        '</w:tblBorders>'
    ))
    mar = tbl_pr.find(qn("w:tblCellMar"))
    if mar is not None:
        tbl_pr.remove(mar)
    tbl_pr.append(parse_xml(
        f'<w:tblCellMar {nsdecls("w")}>'
        '<w:top w:w="55" w:type="dxa"/><w:left w:w="80" w:type="dxa"/>'
        '<w:bottom w:w="55" w:type="dxa"/><w:right w:w="80" w:type="dxa"/>'
        '</w:tblCellMar>'
    ))

    grid = table._tbl.tblGrid
    for old_gc in list(grid):
        grid.remove(old_gc)
    for cw in col_twips:
        gc = OxmlElement("w:gridCol")
        gc.set(qn("w:w"), str(cw))
        grid.append(gc)

    def _set_cell(cell: Any, text: str, cw: int, bold: bool = False, header_cell: bool = False) -> None:
        tc_pr = cell._tc.get_or_add_tcPr()
        old_w = tc_pr.find(qn("w:tcW"))
        if old_w is not None:
            tc_pr.remove(old_w)
        tc_pr.append(parse_xml(f'<w:tcW {nsdecls("w")} w:w="{cw}" w:type="dxa"/>'))
        p = cell.paragraphs[0]
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        run = p.add_run(text)
        run.font.name = "Arial"
        run.font.size = Pt(font_size)
        run.bold = bold
        if header_cell:
            run.font.color.rgb = C_NAVY

    hdr_tr_pr = table.rows[0]._tr.get_or_add_trPr()
    hdr_tr_pr.append(OxmlElement("w:tblHeader"))
    hdr_tr_pr.append(OxmlElement("w:cantSplit"))
    for idx, h in enumerate(header):
        cell = table.rows[0].cells[idx]
        _set_cell(cell, str(h), col_twips[idx], bold=True, header_cell=True)
        _set_cell_background(cell, "f1f5f9")

    for rdata in rows:
        row = table.add_row()
        row._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))
        for idx, value in enumerate(rdata):
            _set_cell(row.cells[idx], "" if value is None else str(value), col_twips[idx])

    return table


def render(req: Dict[str, Any]) -> bytes:
    en = req.get("lang") == "en"
    i = 1 if en else 0
    lang = "en" if en else "it"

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
        text = pair[i].format_map(_Fmt(f.get("params") or {})) if pair else f["id"]
        return text + (f" ({t('pasted_src')})" if f.get("source") == "pasted" else "")

    def summary(ip: str, findings: List[Dict[str, Any]]) -> str:
        act = act_by_ip.get(ip)
        if act is None:
            parts = [t("act_not_checked")]
        elif any(lim["id"] == "no_evidence" for lim in act["limits"]):
            parts = [t("act_no_evidence")]
        else:
            fs = act["findings"]
            parts = [t("act_count", n=count_text(len(fs), sum(f["severity"] == "high" for f in fs)))]
        ps = pasted_findings.get(ip) or []
        if ran.get(ip):
            parts.append(t("pasted_count", checks=len(ran[ip]),
                           n=count_text(len(ps), sum(f["severity"] == "high" for f in ps))))
        fired = [f for f in findings if f["status"] == "fired" and f["id"] != "same_segment_invisible"]
        parts.append(t("exp_count", n=count_text(len(fired), sum(f["severity"] == "high" for f in fired))))
        not_eval = sum(f["status"] == "not_evaluated" for f in findings)
        if not_eval:
            parts.append(t("exp_not_eval", n=not_eval))
        return " ".join(parts)

    doc = Document()
    props = doc.core_properties
    props.author = ""
    props.comments = ""
    props.last_modified_by = ""
    props.title = ""
    props.subject = ""
    props.keywords = ""
    props.category = ""
    now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    props.created = now_utc
    props.modified = now_utc
    sect0 = doc.sections[0]
    sect0.top_margin = Inches(0.6)
    sect0.bottom_margin = Inches(0.6)
    sect0.left_margin = Inches(0.55)
    sect0.right_margin = Inches(0.55)
    normal = cast(ParagraphStyle, doc.styles["Normal"])
    normal.font.name = "Arial"
    normal.font.size = Pt(10)
    bcp47 = "en-US" if en else "it-IT"
    rpr_def = doc.styles.element.find(f"./{qn('w:docDefaults')}/{qn('w:rPrDefault')}/{qn('w:rPr')}")
    if rpr_def is not None:
        _set_rpr_lang(rpr_def, bcp47)
    _set_rpr_lang(normal.element.get_or_add_rPr(), bcp47)

    heading_specs = {
        "Title": (18, 0, 8, False),
        "Heading 1": (13.5, 14, 6, True),
        "Heading 2": (11.5, 12, 4, False),
        "Heading 3": (10, 8, 3, False),
    }
    for name, (sz, sb, sa, underline) in heading_specs.items():
        style = cast(ParagraphStyle, doc.styles[name])
        style.font.name = "Arial"
        style.font.size = Pt(sz)
        style.font.bold = True
        style.font.color.rgb = C_NAVY
        style.paragraph_format.space_before = Pt(sb)
        style.paragraph_format.space_after = Pt(sa)
        _set_rpr_lang(style.element.get_or_add_rPr(), bcp47)
        if underline:
            style.element.get_or_add_pPr().append(parse_xml(
                f'<w:pBdr {nsdecls("w")}><w:bottom w:val="single" w:sz="8" w:space="4" w:color="cbd5e1"/></w:pBdr>'
            ))

    # Config excerpts: monospace on a light tone, tight lines, never split or spellchecked by Word.
    code = cast(ParagraphStyle, doc.styles.add_style("SN Code", WD_STYLE_TYPE.PARAGRAPH))
    code.base_style = normal
    code.font.name = "Consolas"
    code.font.size = Pt(8)
    code.paragraph_format.space_before = Pt(2)
    code.paragraph_format.space_after = Pt(8)
    code.paragraph_format.line_spacing = 1.0
    code.paragraph_format.keep_together = True
    code.element.get_or_add_rPr().append(parse_xml(f'<w:noProof {nsdecls("w")}/>'))

    def sev_table(
        header: List[str],
        rows: List[List[Any]],
        codes: List[str],
        weights: Optional[List[float]] = None,
        font_size: float = 8.0,
    ) -> None:
        table = _styled_table(doc, header, rows, weights=weights, font_size=font_size)
        for row, code in zip(table.rows[1:], codes):
            _set_cell_background(row.cells[0], _SEV_FILL.get(code, "f1f5f9"))

    def label(text: str, color: RGBColor = C_SLATE) -> None:
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(7)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.keep_with_next = True
        r_ = p.add_run(text)
        r_.bold = True
        r_.font.size = Pt(9)
        r_.font.color.rgb = color

    def code_block(text: str) -> None:
        p = doc.add_paragraph(style="SN Code")
        p._p.get_or_add_pPr().append(parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:fill="f1f5f9"/>'))
        lines = text.split("\n")
        for n, line in enumerate(lines):
            run = p.add_run(line)
            if n < len(lines) - 1:
                run.add_break()

    vendor_of = {fw["device_ip"]: fw.get("config_type") or "" for fw in exposure.get("firewalls", [])}
    books = {fw["device_ip"]: parse_book(fw.get("address_book") or [])
             for fw in exposure.get("firewalls", [])}

    def named(fw_ip: str, ip: str) -> str:
        """Address with the backup's object name, when the firewall's book has one."""
        name = book_name(books.get(fw_ip) or [], ip) if ip else ""
        return f"{ip} ({name})" if name else ip

    def explain(findings: List[Dict[str, Any]]) -> None:
        """What / why / action once per finding id (and vendor), citing the table rows."""
        groups: Dict[tuple, List[int]] = {}
        for n, f in enumerate(findings, 1):
            vendor = vendor_of.get(f.get("firewall") or "", "")
            groups.setdefault((f["id"], "panos" if vendor == "panos" else ""), []).append(n)
        if not groups:
            return
        doc.add_heading(t("explain_h"), level=3)
        for (fid, vendor), nums in groups.items():
            if fid not in _EXPLAIN:
                continue
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(6)
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.keep_with_next = True
            p.add_run(explanation(fid, vendor, "title", i)).bold = True
            p.add_run("  " + ", ".join(f"#{n}" for n in nums)).font.color.rgb = C_SLATE
            for part, key in (("what", "what"), ("why", "why"), ("action", "action_rec")):
                q = doc.add_paragraph()
                q.paragraph_format.left_indent = Pt(12)
                q.paragraph_format.space_after = Pt(2)
                q.add_run(t(key) + " ").bold = True
                q.add_run(explanation(fid, vendor, part, i))

    def evidence_rows(fs: List[Dict[str, Any]]) -> List[List[Any]]:
        return [[n, e["log_type"], _fmt_ts(s.get("ts")), named(f.get("firewall") or "", s.get("src") or ""),
                 named(f.get("firewall") or "", s.get("dst") or ""),
                 f"{s.get('proto') or ''}/{s.get('port') or ''}".strip("/"), s.get("action") or ""]
                for n, f in enumerate(fs, 1) for e in f.get("evidence") or [] for s in e["samples"]]

    def yes_no(v: Optional[bool]) -> str:
        return t("not_evaluated").lower() if v is None else t("yes") if v else t("no")

    def presence(act: Optional[Dict[str, Any]], ip: str) -> str:
        fws = (act or {}).get("firewalls") or []
        hits = [fw for fw in fws if fw.get("arp")]
        if hits:
            out = "; ".join(t("presence_yes", mac=fw["arp"].get("mac") or "-",
                              intf=fw["arp"].get("interface") or "-", fw=fw_label(fw["device_ip"]))
                            for fw in hits)
        else:
            out = t("presence_no") if any(fw.get("arp_read") for fw in fws) else t("presence_unknown")
        # A pasted ARP table is newer than phase B: shown next to it, marked by source.
        for e, _item, parsed in ran.get(ip) or []:
            arp = parsed.get("arp")
            if arp is None:
                continue
            fw = fw_label(e["firewall"])
            out += "; " + (t("presence_yes", mac=arp["mac"], intf=arp["interface"] or "-", fw=fw)
                           + f" ({t('pasted_src')})" if arp["present"] else t("presence_no_pasted", fw=fw))
        return out

    def peers_text(g: Dict[str, Any]) -> str:
        by_ports: Dict[str, List[str]] = {}
        for p in g.get("peers") or []:
            by_ports.setdefault(p.get("ports") or "", []).append(p["target"])
        parts = []
        for ports, targets in by_ports.items():
            if len(targets) == 1:
                parts.append(f"{targets[0]}: {ports}" if ports else targets[0])
            else:
                joined = ", ".join(targets)
                parts.append(f"{joined} [{ports}]" if ports else joined)
        return "; ".join(parts)

    def format_iface(fw: Dict[str, Any]) -> str:
        intf = fw.get("interface") or ""
        alias = fw.get("interface_alias") or ""
        zone = fw.get("zone") or ""
        gw = fw.get("interface_ip") or ""
        head = f"{intf} ({alias})" if alias and alias != intf else intf
        base = " / ".join(x for x in (head, zone) if x) or "-"
        return f"{base} · gw {gw}" if gw else base

    def format_objects(objs: List[Dict[str, Any]]) -> str:
        if not objs:
            return "-"
        specific, broad = [], []
        for o in objs:
            pfx = o.get("prefix") or ""
            try:
                plen = int(pfx.split("/")[1]) if "/" in pfx else 32
            except ValueError:
                plen = 32
            (specific if plen >= 17 else broad).append(f"{o['name']} ({pfx})")
        if specific:
            shown = ", ".join(specific[:6])
            if len(specific) > 6:
                shown += f" (+{len(specific) - 6})"
            return f"{shown} {t('more_supernets', n=len(broad))}" if broad else shown
        shown = ", ".join(broad[:6])
        return f"{shown} (+{len(broad) - 6})" if len(broad) > 6 else shown

    def add_glance(r: Dict[str, Any]) -> None:
        placed = [fw for fw in r["firewalls"] if fw.get("directions")]
        if not placed:
            return
        out_allow, out_block = [], []
        int_out, int_in = [], []
        pub_items, pub_allowed = [], False
        blind_pids: List[str] = []
        for fw in placed:
            dirs = fw.get("directions") or {}
            oi = dirs.get("out_internet") or {}
            for g in oi.get("allowed") or []:
                if g.get("policy_id"):
                    out_allow.append(g["policy_id"])
            for g in oi.get("blocked") or []:
                if g.get("policy_id"):
                    out_block.append(f"policy {g['policy_id']}" + (f" ({g['policy_name']})" if g.get("policy_name") else ""))
                elif g.get("implicit"):
                    out_block.append(t("implicit_deny"))
            for g in (dirs.get("out_internal") or {}).get("allowed") or []:
                if g.get("policy_id"):
                    int_out.append(f"#{g['policy_id']} ({len(g.get('peers') or [])})")
            for g in (dirs.get("in_internal") or {}).get("allowed") or []:
                if g.get("policy_id"):
                    int_in.append(f"#{g['policy_id']} ({len(g.get('peers') or [])})")
            for x in fw.get("published") or []:
                if x.get("verdict") == "PERMIT":
                    pub_allowed = True
                    pub_items.append(
                        f"{x.get('vip') or ''} ({x.get('extip') or '-'}:{x.get('ext_port') or '*'} -> "
                        f"{x.get('proto')}/{x.get('port')}, policy {x.get('policy_id') or '-'})"
                    )
            for dk in DIR_KEYS:
                for g in (dirs.get(dk) or {}).get("allowed") or []:
                    if g.get("not_logged") and g.get("policy_id") and g["policy_id"] not in blind_pids:
                        blind_pids.append(g["policy_id"])

        doc.add_heading(t("glance_h"), level=2)
        out_txt = (t("glance_allowed_via", pids=", ".join(dict.fromkeys(out_allow)))
                   if out_allow else t("glance_blocked_by", why="; ".join(dict.fromkeys(out_block)) or t("implicit_deny")))
        if not out_allow and pub_allowed:
            out_txt += " " + t("glance_stateful_vip")
        bullets = [
            (t("glance_out_inet"), out_txt),
            (t("glance_in_inet"), "; ".join(pub_items) if pub_items else t("glance_vips_none")),
            (t("glance_internal"), t("glance_in_int_out",
                                     out=", ".join(int_out) if int_out else t("glance_none_short"),
                                     inn=", ".join(int_in) if int_in else t("glance_none_short"))),
            (t("glance_logging"), t("glance_logs_blind", pids=", ".join(blind_pids))
             if blind_pids else t("glance_logs_ok")),
        ]
        for lbl, txt in bullets:
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.space_after = Pt(2)
            p.add_run(lbl + ": ").bold = True
            p.add_run(txt)

    def observed(act: Optional[Dict[str, Any]], key: str) -> str:
        if act is None:
            return t("observed_not_checked")
        ds = [(fw["device_ip"], (fw.get("directions") or {}).get(key)) for fw in act.get("firewalls") or []]
        ds = [(ip, d) for ip, d in ds if d and d.get("rows")]
        if not ds:
            return t("observed_none")
        peers = ", ".join(f"{named(ip, p['ip'])}:{p.get('port') or '-'} ({p['count']})"
                          for ip, d in ds for p in d.get("peers") or [])
        return t("observed_dir", rows=sum(d["rows"] for _ip, d in ds),
                 denied=sum(d.get("denied") or 0 for _ip, d in ds), peers=peers or "-")

    def direction_sections(r: Dict[str, Any], act: Optional[Dict[str, Any]]) -> None:
        placed = [fw for fw in r["firewalls"] if fw.get("directions")]
        if not placed:
            return
        doc.add_heading(t("directions_h"), level=2)
        intro = doc.add_paragraph()
        intro.paragraph_format.space_after = Pt(6)
        irun = intro.add_run(t("directions_intro"))
        irun.font.size = Pt(9)
        irun.font.color.rgb = C_SLATE

        def small_note(text: str, color: RGBColor = C_SLATE) -> None:
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(6)
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(3)
            r_ = p.add_run(text)
            r_.font.size = Pt(8.5)
            r_.font.color.rgb = color

        for key in DIR_KEYS:
            banner = doc.add_heading(t(f"dir_{key}", ip=r["ip"]), level=3)
            banner.paragraph_format.space_before = Pt(10)
            banner.paragraph_format.space_after = Pt(4)
            banner.paragraph_format.keep_with_next = True
            for r_ in banner.runs:
                r_.font.size = Pt(10.5)
                r_.bold = True
                r_.font.color.rgb = C_NAVY
            bpr = banner._p.get_or_add_pPr()
            bpr.append(parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:fill="e2e8f0"/>'))
            bpr.append(parse_xml(
                f'<w:pBdr {nsdecls("w")}>'
                '<w:top w:val="single" w:sz="4" w:space="4" w:color="cbd5e1"/>'
                '<w:left w:val="single" w:sz="24" w:space="8" w:color="1e3a5f"/>'
                '<w:bottom w:val="single" w:sz="4" w:space="4" w:color="cbd5e1"/>'
                '</w:pBdr>'
            ))
            for fw in placed:
                d = fw["directions"].get(key) or {}
                allowed, blocked = d.get("allowed") or [], d.get("blocked") or []
                undetermined = d.get("undetermined") or []
                if len(placed) > 1:
                    label(fw_label(fw["device_ip"]), C_NAVY)
                if not (allowed or blocked or undetermined):
                    small_note(t("no_probes"))
                    continue
                if allowed:
                    label(t("allowed_h"), C_GREEN)
                    _styled_table(doc, [t("policies"), t("name"), t("source"), t("destination"), t("service"),
                                        t("probed"), t("logging")],
                                  [[g.get("policy_id") or "-", g.get("policy_name") or "", g.get("src_names") or "-",
                                    g.get("dst_names") or "-", g.get("service") or "-", peers_text(g),
                                    g.get("logging") or "-"] for g in allowed],
                                  weights=[0.55, 1.0, 1.0, 1.0, 0.85, 1.85, 0.95], font_size=7.5)
                    missing = [g["policy_id"] for g in allowed if g.get("not_logged") and g.get("policy_id")]
                    if missing:
                        small_note(t("logging_missing", ids=", ".join(missing)), C_AMBER)
                    elif all(g.get("not_logged") is None for g in allowed):
                        small_note(t("logging_not_eval"))
                    else:
                        small_note(t("logging_ok"))
                else:
                    small_note(t("nothing_allowed"))
                if blocked:
                    label(t("blocked_h"), C_BLUE)
                    _styled_table(doc, [t("policies"), t("name"), t("stops")],
                                  [[g.get("policy_id") or t("implicit_deny"), g.get("policy_name") or "",
                                    peers_text(g)] for g in blocked],
                                  weights=[1.1, 1.4, 4.7], font_size=8.0)
                    for g in blocked:
                        if g.get("above"):
                            small_note(t("above_note", pid=g.get("policy_id"), ids=g["above"]))
                else:
                    small_note(t("nothing_blocked"))
                if undetermined:
                    small_note(t("undetermined_line", ids=", ".join(
                        g.get("policy_id") or "-" for g in undetermined)), C_AMBER)
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(10)
            ppr = p._p.get_or_add_pPr()
            ppr.append(parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:fill="f8fafc"/>'))
            ppr.append(parse_xml(
                f'<w:pBdr {nsdecls("w")}>'
                '<w:top w:val="single" w:sz="4" w:space="3" w:color="e2e8f0"/>'
                '<w:left w:val="single" w:sz="12" w:space="6" w:color="94a3b8"/>'
                '<w:bottom w:val="single" w:sz="4" w:space="3" w:color="cbd5e1"/>'
                '</w:pBdr>'
            ))
            orun = p.add_run(observed(act, key))
            orun.font.size = Pt(8.5)
            orun.font.color.rgb = C_SLATE

    def published_table(r: Dict[str, Any]) -> None:
        rows = [(fw, x) for fw in r["firewalls"] for x in fw.get("published") or []]
        if not rows:
            return
        doc.add_heading(t("published_h"), level=2)
        doc.add_paragraph(t("published_intro"))
        verdict = {"PERMIT": t("allow"), "DENY": t("deny")}
        _styled_table(doc, [t("publication"), t("external"), t("internal"), t("service"), t("outcome"),
                            t("policies"), t("source"), t("schedule"), t("ips_col"), t("appctrl")],
                      [[x.get("vip") or "", f"{x.get('extip') or '-'}:{x.get('ext_port') or '*'}",
                        f"{x.get('proto')}/{x.get('port')}", x.get("label") or "-",
                        verdict.get(x.get("verdict") or "", t("unknown")), x.get("policy_id") or "-",
                        (x.get("src_names") or "-") + ("" if x.get("src_restricted") is not False
                                                       else f" ({t('any_source')})"),
                        x.get("schedule") or t("not_read"), yes_no(x.get("ips")), yes_no(x.get("appctrl"))]
                       for fw, x in rows],
                      weights=[1.25, 1.15, 0.75, 0.65, 0.7, 0.5, 0.95, 0.7, 0.45, 0.75], font_size=7.5)

    ev_header = ["#", t("log_type"), t("time"), t("source"), t("destination"), t("port"), t("action")]

    results = exposure["results"]
    computed = _fmt_ts(req.get("computed_at"))
    checklists = {r["ip"]: build_checklist(r, act_by_ip.get(r["ip"])) for r in results}

    # Phase E2: every pasted output parsed again here; a paste that no longer
    # matches the results it claims to belong to is refused (EvidenceError -> 422).
    exp_fws = {fw["device_ip"]: fw for fw in exposure.get("firewalls", [])}
    ran: Dict[str, List[tuple]] = {}
    pasted_findings: Dict[str, List[Dict[str, Any]]] = {}
    for e in req.get("evidence") or []:
        fw = exp_fws.get(e["firewall"])
        if e["ip"] not in checklists or fw is None or fw.get("config_type") not in ("fortios", "panos"):
            raise ip_evidence.EvidenceError(
                f"Pasted output for {e['ip']} on {e['firewall']} does not belong to these results.")
        group = next((g for g in checklists[e["ip"]] if g["firewall"] == e["firewall"]), {})
        item = next((x for x in [*group.get("items", []), *(group.get("hunt") or {}).get("internet", []),
                                 *(group.get("hunt") or {}).get("internal", [])] if x["id"] == e["item"]), None)
        parsed = ip_evidence.parse(e["kind"], fw["config_type"], e["text"], e["ip"],
                                   probe=(item or {}).get("probe"), policies=(item or {}).get("policies"),
                                   book=fw.get("address_book") or [], firewall=e["firewall"],
                                   hostname=fw.get("hostname") or e["firewall"])
        ran.setdefault(e["ip"], []).append((e, item, parsed))
        pasted_findings.setdefault(e["ip"], []).extend(parsed["findings"])

    # 1. First page: question, scope, method, sources, summary.
    doc.add_heading(f"SentinelNet  |  {t('title')}", level=0)
    doc.add_heading(t("question_h"), level=1)
    doc.add_paragraph(t("question")).runs[0].bold = True
    doc.add_heading(t("scope_h"), level=1)
    window = t("not_checked_short")
    if activity:
        window = f"{activity['window']} ({_fmt_ts(activity['since'])} - {_fmt_ts(activity['until'])})"
    _styled_table(doc, [t("ips"), t("tenant"), t("window"), t("computed"), t("generated")],
                  [[", ".join(r["ip"] for r in results), req.get("tenant") or t("all_tenants"), window,
                    computed, _fmt_ts(datetime.datetime.now().timestamp())]],
                  weights=[1.5, 1.0, 2.2, 1.25, 1.25], font_size=8.5)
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
    _styled_table(doc, [t("firewall"), t("backup"), t("log_source")], rows,
                  weights=[2.4, 1.6, 2.2], font_size=8.5)
    selected = list(dict.fromkeys(
        [fw["device_ip"] for fw in exposure.get("firewalls", [])] + list(act_fw)))
    left_out = {e["device_ip"]: e for e in exposure.get("excluded", []) + (activity or {}).get("excluded", [])
                if e["device_ip"] not in selected}
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(8)
    if left_out:
        p.add_run(t("selected", list=", ".join(fw_label(ip) for ip in selected) or t("none_m")))
        p.add_run(" " + t("left_out", list=", ".join(
            f"{e.get('hostname') or e['device_ip']} ({e['device_ip']})" for e in left_out.values())))
    else:
        p.add_run(t("selection_all"))

    doc.add_heading(t("summary_h"), level=1)
    _styled_table(doc, [t("address"), t("summary")], [[r["ip"], summary(r["ip"], r["findings"])] for r in results],
                  weights=[1.4, 5.8], font_size=8.5)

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

        add_glance(r)

        doc.add_heading(t("identity_h"), level=2)
        idn = r.get("identity") or {}
        _styled_table(doc, [t("mac"), t("arp_source"), t("last_seen"), t("presence")],
                      [[idn.get("mac") or t("not_resolved"), idn.get("arp_source") or "-",
                        idn.get("last_seen") or "-", presence(act, ip)]],
                      weights=[1.5, 1.4, 1.3, 3.0], font_size=8.0)
        placed = [fw for fw in r["firewalls"] if fw.get("placement") in ("gateway", "transit")]
        if placed:
            doc.add_paragraph()
            _styled_table(doc, [t("firewall"), t("placement"), t("interface"), t("objects"), t("vips")],
                          [[fw_label(fw["device_ip"]), t(fw["placement"]), format_iface(fw),
                            format_objects(fw.get("address_objects") or []),
                            ", ".join(f"{v.get('name') or ''} {v.get('extip') or ''} [{v.get('ports')}]"
                                      for v in fw.get("vips") or []) or t("none")]
                           for fw in placed],
                          weights=[1.5, 1.0, 1.6, 1.9, 1.2], font_size=8.0)

        doc.add_heading(t("activity_h"), level=2)
        fs = (act["findings"] if act else []) + (pasted_findings.get(ip) or [])
        if act is None:
            doc.add_paragraph(t("activity_not_run"))
        elif not fs:
            doc.add_paragraph(t("no_findings"))
        if fs:
            sev_table([t("severity"), "#", t("finding"), t("firewall")],
                      [[sev(f["severity"]), n, finding_text(f), fw_label(f.get("firewall") or "")]
                       for n, f in enumerate(fs, 1)], [f["severity"] for f in fs],
                      weights=[0.8, 0.4, 4.4, 1.6])
            ev = evidence_rows(fs)
            if ev:
                label(t("evidence_h"))
                _styled_table(doc, ev_header, ev[:EVIDENCE_INLINE],
                              weights=[0.4, 1.1, 1.15, 1.55, 1.55, 0.75, 0.7], font_size=7.5)
                if len(ev) > EVIDENCE_INLINE:
                    doc.add_paragraph(t("evidence_more", shown=EVIDENCE_INLINE, n=len(ev))
                                      ).runs[0].font.color.rgb = C_SLATE
            explain(fs)

        if ran.get(ip):
            doc.add_heading(t("ran_h"), level=2)
            doc.add_paragraph(t("ran_intro"))
            for e, item, parsed in ran[ip]:
                title = item["title"][lang] if item else parsed["format"]
                label(f"{title}  ·  {fw_label(e['firewall'])}")
                doc.add_paragraph(t("ran_when", ts=_fmt_ts(e["pasted_at"]), understood=parsed["understood"][lang]))
                for ins in parsed["insights"]:
                    doc.add_paragraph(ins["text"][lang], style="List Bullet")
                table = parsed["table"][lang]
                if table["rows"]:
                    _styled_table(doc, table["head"], table["rows"], font_size=8.0)
                if parsed["more"]:
                    doc.add_paragraph(t("ran_more", n=parsed["more"])).runs[0].font.color.rgb = C_SLATE

        doc.add_heading(t("exposure_h"), level=2)
        fired = [f for f in r["findings"] if f["status"] == "fired" and f["id"] != "same_segment_invisible"]
        if fired:
            sev_table([t("severity"), "#", t("finding"), t("firewall"), t("policies")],
                      [[sev(f["severity"]), n, finding_text(f), fw_label(f.get("firewall") or ""),
                        ", ".join(f.get("policy_ids") or []) or "-"] for n, f in enumerate(fired, 1)],
                      [f["severity"] for f in fired], weights=[0.8, 0.4, 3.8, 1.35, 0.85])
            explain(fired)
        else:
            doc.add_paragraph(t("no_findings"))
        published_table(r)
        direction_sections(r, act)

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

    # Consolidated priority actions across all investigated IPs.
    action_groups: Dict[tuple, Dict[str, Any]] = {}
    for r in results:
        act = act_by_ip.get(r["ip"])
        all_f = ([f for f in r["findings"] if f.get("status") == "fired" and f["id"] != "same_segment_invisible"]
                 + ((act or {}).get("findings") or []) + (pasted_findings.get(r["ip"]) or []))
        for f in all_f:
            fid = f["id"]
            if fid not in _EXPLAIN:
                continue
            vendor = "panos" if vendor_of.get(f.get("firewall") or "", "") == "panos" else ""
            key = (f.get("severity") or "info", fid, vendor)
            g = action_groups.setdefault(key, {"ips": {}, "sev": f.get("severity") or "info",
                                               "fid": fid, "vendor": vendor})
            pids = g["ips"].setdefault(r["ip"], [])
            for pid in f.get("policy_ids") or []:
                if pid not in pids:
                    pids.append(pid)
    if action_groups:
        sev_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
        ordered = sorted(action_groups.values(), key=lambda g: (sev_rank.get(g["sev"], 9), g["fid"]))
        doc.add_heading(t("actions_h"), level=1)
        doc.add_paragraph(t("actions_intro"))
        act_rows, act_codes = [], []
        for g in ordered:
            refs = "; ".join(f"{ip} (policy {', '.join(pids)})" if pids else ip for ip, pids in g["ips"].items())
            act_rows.append([sev(g["sev"]), f"{explanation(g['fid'], g['vendor'], 'title', i)} — {refs}",
                             explanation(g["fid"], g["vendor"], "action", i)])
            act_codes.append(g["sev"])
        sev_table([t("severity"), t("col_ips_pols"), t("col_action")], act_rows, act_codes,
                  weights=[0.85, 2.2, 4.15], font_size=8.0)

    # Closing questions, each only under its trigger (plus the alert, always).
    doc.add_heading(t("need_h"), level=1)
    doc.add_paragraph(t("need_intro"))

    def ips_with(pred) -> str:
        return ", ".join(r["ip"] for r in results if pred(r))

    def act_limit(r: Dict[str, Any], ids: tuple) -> bool:
        return any(lim["id"] in ids for lim in (act_by_ip.get(r["ip"]) or {}).get("limits") or [])

    def pasted_present(r: Dict[str, Any]) -> bool:
        return any((parsed.get("arp") or {}).get("present") for _e, _i, parsed in ran.get(r["ip"]) or [])

    for key, ips in (("need_present", ips_with(lambda r: act_limit(r, ("not_present_now",))
                                               and not pasted_present(r))),
                     ("need_window", ips_with(lambda r: act_limit(r, ("logs_truncated", "memory_logs")))),
                     ("need_published", ips_with(lambda r: any(
                         f["id"].startswith("published") and f["status"] == "fired"
                         for f in r["findings"])))):
        if ips:
            doc.add_paragraph(t(key, ips=ips), style="List Bullet")
    doc.add_paragraph(t("need_alert"), style="List Bullet")

    # 3. Appendix, landscape: wide rule tables and CLI blocks read without wrapping.
    sect = doc.add_section(WD_SECTION.NEW_PAGE)
    sect.orientation = WD_ORIENT.LANDSCAPE
    sect.page_width, sect.page_height = sect.page_height, sect.page_width
    sect.top_margin = Inches(0.55)
    sect.bottom_margin = Inches(0.55)
    sect.left_margin = Inches(0.5)
    sect.right_margin = Inches(0.5)
    doc.add_heading(t("appendix_h"), level=1)
    doc.add_paragraph(t("appendix_intro"))

    def group_label(g: Dict[str, Any]) -> str:
        if g["vendor"] == "switch":
            return t("switch_label")
        extra = f"VDOM {g['vdom']}" if g.get("vdom") else f"vsys {g['vsys']}" if g.get("vsys") else ""
        return fw_label(g["firewall"]) + (f"  ·  {extra}" if extra else "")

    def check_item(item: Dict[str, Any]) -> None:
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(6)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.keep_with_next = True
        p.add_run(item["title"][lang]).bold = True
        kind = p.add_run(f"  [{t('kind_' + item['kind'])}]")
        kind.bold = item["kind"] == "active"
        kind.font.color.rgb = C_NAVY if item["kind"] == "active" else C_SLATE
        q = doc.add_paragraph(item["why"][lang])
        q.paragraph_format.keep_with_next = True
        if item.get("note"):
            n = doc.add_paragraph(item["note"][lang])
            n.runs[0].font.color.rgb = C_SLATE
            n.paragraph_format.keep_with_next = bool(item["commands"])
        if item["commands"]:
            code_block("\n".join(item["commands"]))
        if item.get("stop"):
            s = doc.add_paragraph()
            s.paragraph_format.keep_with_next = True
            s.add_run(t("stop") + ":").bold = True
            code_block("\n".join(item["stop"]))

    def side(code: Optional[str]) -> str:
        return t(code) if code in ("explicit", "via_any") else "-"

    for n_ip, r in enumerate(results):
        if n_ip:
            doc.add_page_break()
        doc.add_heading(r["ip"], level=2)
        for fw in r["firewalls"]:
            rules = fw.get("matching_rules") or []
            excerpts = fw.get("policy_excerpts") or []
            probes = fw.get("probes") or []
            if not (rules or excerpts or probes):
                continue
            doc.add_heading(fw_label(fw["device_ip"]), level=3)
            if rules:
                label(t("rules_h"))
                doc.add_paragraph(t("rules_intro"))
                _styled_table(doc, [t("rule_id"), t("name"), t("interfaces"), t("source"), t("destination"),
                                    t("service"), t("action"), t("match"), t("profiles"), t("logging")],
                              [[m["id"], m.get("name") or "",
                                f"{m.get('srcintf') or 'any'} → {m.get('dstintf') or 'any'}",
                                m.get("src_names") or "-", m.get("dst_names") or "-", m.get("service") or "-",
                                t("permit") if m.get("action") == "permit" else t("deny")
                                if m.get("action") == "deny" else t("unknown"),
                                f"{t('src_short')} {side(m.get('src'))}, {t('dst_short')} {side(m.get('dst'))}",
                                m.get("profiles") or t("none_m"), m.get("logging") or "-"]
                               for m in rules],
                              weights=[0.5, 1.0, 1.35, 1.15, 1.15, 0.95, 0.75, 1.0, 1.15, 0.85], font_size=7.5)
            if excerpts:
                label(t("excerpts_h"))
                doc.add_paragraph(t("excerpts_intro"))
                for ex in excerpts:
                    head = t("policy_n", id=ex["policy_id"])
                    if ex.get("vdom"):
                        head += "  ·  " + t("vdom", vdom=ex["vdom"])
                    p = doc.add_paragraph()
                    p.paragraph_format.keep_with_next = True
                    p.paragraph_format.space_after = Pt(0)
                    p.add_run(head).bold = True
                    if ex.get("truncated"):
                        p.add_run("  " + t("excerpt_truncated")).font.color.rgb = C_SLATE
                    code_block(ex["text"])
                if fw.get("excerpts_omitted"):
                    doc.add_paragraph(t("excerpts_omitted", n=fw["excerpts_omitted"]))
            if probes:
                label(t("matrix_h"))
                doc.add_paragraph(t("matrix_intro"))
            for klass in ("internet", "lateral", "inbound", "internal_in", "vpn_in"):
                ps = [p for p in probes if p["class"] == klass]
                if not ps:
                    continue
                cols = list(dict.fromkeys(f"{p['proto']}/{p['port']}" for p in ps))
                targets = list(dict.fromkeys(p["target"] for p in ps))
                cell = {(p["target"], f"{p['proto']}/{p['port']}"): p for p in ps}
                rows: List[List[Any]] = []
                implicit_targets: List[str] = []
                for tg in targets:
                    row_cells = [cell.get((tg, c)) for c in cols]
                    if row_cells and all(
                        p is not None and p["verdict"] == "DENY" and not p.get("policy_id")
                        for p in row_cells
                    ):
                        implicit_targets.append(tg)
                        continue
                    row: List[Any] = [tg]
                    for p in row_cells:
                        if p is None:
                            row.append("")
                            continue
                        verdict = (t("allow") if p["verdict"] == "PERMIT" else t("deny")
                                   if p["verdict"] == "DENY" else t("unknown"))
                        row.append(verdict + (f" #{p['policy_id']}" if p.get("policy_id") else ""))
                    rows.append(row)
                if len(implicit_targets) > 2:
                    rows.append(
                        [t("matrix_implicit_other", n=len(implicit_targets), nets=", ".join(implicit_targets))]
                        + [t("deny")] * len(cols)
                    )
                else:
                    for tg in implicit_targets:
                        rows.append([tg] + [t("deny") if cell.get((tg, c)) else "" for c in cols])
                doc.add_paragraph(t(klass)).runs[0].italic = True
                _styled_table(doc, [t("source") if klass in ("internal_in", "vpn_in") else t("target")] + cols,
                              rows, weights=[2.6] + [1.0] * len(cols), font_size=7.5)
        act = act_by_ip.get(r["ip"])
        fs = ((act or {}).get("findings") or []) + (pasted_findings.get(r["ip"]) or [])
        ev = evidence_rows(fs)
        if len(ev) > EVIDENCE_INLINE:
            doc.add_heading(f"{t('evidence_all_h')} - {t('activity_h')}", level=3)
            for f in fs:
                for e in f.get("evidence") or []:
                    if (e.get("total") or 0) > len(e["samples"]):
                        doc.add_paragraph(t("evidence_capped", type=e["log_type"],
                                            shown=len(e["samples"]), total=e["total"]))
            _styled_table(doc, ev_header, ev,
                          weights=[0.45, 1.2, 1.3, 2.0, 2.0, 0.85, 0.85], font_size=7.5)
        for fw in (act or {}).get("firewalls", []):
            dests = fw.get("top_destinations") or []
            if not dests:
                continue
            doc.add_heading(f"{t('top_dest_h')} - {fw_label(fw['device_ip'])}", level=3)
            _styled_table(doc, [t("destination"), t("port"), t("count"), t("sent"), t("rcvd"), t("scope")],
                          [[named(fw["device_ip"], d["ip"]), f"{d.get('proto') or ''}/{d.get('port') or ''}", d["count"],
                            f"{d['sent'] / 1e6:.1f} MB", f"{d['rcvd'] / 1e6:.1f} MB",
                            t("scope_internet") if d.get("internet") else t("scope_internal")]
                           for d in dests],
                          weights=[3.0, 1.0, 1.0, 1.1, 1.1, 1.2], font_size=8.0)

        checklist = checklists[r["ip"]]
        if checklist:
            doc.add_heading(f"{t('chk_h')} - {r['ip']}", level=3)
            doc.add_paragraph(t("chk_intro"))
            for g in checklist:
                label(group_label(g))
                for item in g["items"]:
                    check_item(item)
            hunts = [g for g in checklist if g["hunt"]["internet"] or g["hunt"]["internal"]]
            if hunts:
                doc.add_heading(f"{t('hunt_h')} - {r['ip']}", level=3)
                doc.add_paragraph(t("hunt_intro"))
                for g in hunts:
                    label(group_label(g))
                    for key in ("internet", "internal"):
                        doc.add_paragraph(t(f"hunt_{key}")).runs[0].italic = True
                        for item in g["hunt"][key]:
                            check_item(item)

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
