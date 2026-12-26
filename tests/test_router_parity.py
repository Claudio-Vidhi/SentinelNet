# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Parity test del refactor router (fase 2.6): lo schema OpenAPI post-refactor
deve coincidere con lo snapshot golden pre-refactor (tests_data/
openapi_golden.json) per percorsi, metodi, parametri, request/response.
Unica differenza ammessa: i ``tags`` (i router ne aggiungono).

Harness riusabile: aggiungere prefissi a MIGRATED_PREFIXES man mano che altri
domini vengono estratti (6.6)."""

import json
import os
import tempfile
import unittest

os.environ.setdefault("SENTINELNET_DATA_DIR", tempfile.mkdtemp(prefix="sentinelnet_parity_"))

import app_server  # noqa: E402

from typing import Any

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOLDEN = os.path.join(_REPO_ROOT, "tests_data", "openapi_golden.json")

# Prefissi degli endpoint già migrati nei router modulari.
MIGRATED_PREFIXES = ("/api/fortigate", "/api/wlc", "/api/auth", "/api/users", "/api/local-devices", "/api/export", "/api/add-device", "/api/delete-device", "/api/rename-device", "/api/import-csv", "/api/promote-device", "/api/reassign-device", "/api/groups", "/api/vendors", "/api/models", "/api/device-categories", "/api/device-classification", "/api/settings", "/api/topology", "/api/network-map", "/api/portchannels", "/api/map/export", "/api/run-triage", "/api/triage", "/api/ping", "/api/send-command", "/api/bulk-command", "/api/ws-token", "/api/ws-terminal", "/api/download-backup", "/api/search", "/api/mac", "/api/config-analyzer")

def _clean_anyof(obj: Any) -> Any:
    if isinstance(obj, dict):
        if "anyOf" in obj and len(obj["anyOf"]) == 2 and any(isinstance(x, dict) and x.get("type") == "null" for x in obj["anyOf"]):
            non_null = [x for x in obj["anyOf"] if isinstance(x, dict) and x.get("type") != "null"][0]
            res = {k: v for k, v in obj.items() if k != "anyOf"}
            res.update(non_null)
            return _clean_anyof(res)
        return {k: _clean_anyof(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean_anyof(x) for x in obj]
    return obj


def _normalize(op: dict) -> dict:
    out = dict(op)
    out.pop("tags", None)  # i router aggiungono tag: differenza voluta
    return _clean_anyof(out)


class TestRouterParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(GOLDEN, encoding="utf-8") as f:
            cls.golden = json.load(f)
        cls.current = app_server.app.openapi()

    # Percorsi rimossi DELIBERATAMENTE dal prodotto. Si elencano qui invece di
    # rigenerare il golden: il golden e' la memoria di cosa esisteva, e
    # riscriverlo per far passare un parity fallito cancellerebbe proprio la
    # guardia che serve. Ogni voce va motivata.
    #
    # /api/provisioner/fgt/push-ssh, /api/provisioner/fgt/push-serial:
    #   il push FortiGate (SSH, REST e console/seriale) e' stato rimosso ad
    #   agosto 2026 — il modo di lavorare corrente non ne ha bisogno. Resta
    #   generate; il push Cisco e' intatto.
    # /api/provisioner/fgt/generate: il generatore day-0 FortiGate e' stato
    #   dismesso a ottobre 2026 (UI, endpoint, servizio e tool MCP): la pagina
    #   "Nuova configurazione" resta solo per gli switch Cisco.
    # /api/provisioner/download, /api/provisioner/fgt/download:
    #   dead code (audit 2026-08): nessun chiamante in static/js, nessun form
    #   nel template, nessun test. Il download avviene client-side dalla
    #   risposta dei rispettivi /generate. Restano generate e i push.
    # /api/models, /api/models/delete:
    #   deprecate nella 0.31.0 e rimosse nella 0.33.0, come annunciato nel
    #   CHANGELOG. Nessun chiamante in-tree le usava: il catalogo modelli si
    #   aggiorna da POST /api/device-categories/assign, che chiama add_model()
    #   da se', ed e' la via che usa la UI. add_model/delete_model in
    #   inventory_manager restano, hanno altri chiamanti.
    # /api/ai/chat, /api/ai/conversations*: the in-app AI chat was removed in
    #   0.65.0 (tab, saved conversations, AI-proposed config push). External
    #   LLM clients go through the MCP server; the contextual assists
    #   (classification, Blueprint, config generator) and the provider
    #   profiles stay.
    # /api/observability/flowgraph: fed the Traffic tab's Overview (KPI strip,
    #   top talkers, protocols, tenant card), removed in 0.65.0 with that view.
    #   /hosts, /host-series and /protocol-distribution went with it; they sit
    #   in NEW_PREFIXES, which filters both sides, so they need no entry here.
    # /api/observability/top: the Flows view and MCP get_top_talkers, removed
    #   in 0.65.0 with the NetFlow/IPFIX/sFlow collectors that fed it.
    # /api/observability/anomalies (+ /{event_id}/status): incident-backed
    #   (Home counter, MCP get_anomalies), removed in 0.65.0 with the incidents
    #   engine. The /api/incidents routes went too; they sit in the prefix
    #   lists, which filter both sides. The two interface routes moved to
    #   /api/observability/interfaces[/expected].
    # /api/observability/syslog: raw syslog feed, no caller left once the Flows
    #   view went (0.65.0); the Traffic tab search reads /api/flow-siem/events.
    ALLOWED_REMOVED_PATHS = ("/api/provisioner/fgt/generate",
                             "/api/provisioner/fgt/push-ssh",
                             "/api/provisioner/fgt/push-serial",
                             "/api/provisioner/download",
                             "/api/provisioner/fgt/download",
                             "/api/models",
                             "/api/models/delete",
                             "/api/ai/chat",
                             "/api/ai/conversations",
                             "/api/ai/conversations/{conversation_id}",
                             "/api/observability/flowgraph",
                             "/api/observability/top",
                             "/api/observability/syslog",
                             "/api/observability/anomalies",
                             "/api/observability/anomalies/{event_id}/status")

    def test_all_golden_paths_still_exist(self):
        missing = [p for p in self.golden["paths"]
                   if p not in self.current["paths"]
                   and p not in self.ALLOWED_REMOVED_PATHS]
        self.assertEqual(missing, [], f"endpoint spariti dal refactor: {missing}")

    # Percorsi NUOVI legittimi (funzionalità aggiunte dopo lo snapshot golden).
    ALLOWED_NEW_PREFIXES = ("/api/active-network", "/api/triage/{ip}/confirm-host-key", "/api/observability", "/api/settings/app", "/api/settings/netsec-audit", "/api/settings/flow-siem-preview", "/api/settings/audit-checklist", "/api/flow-siem", "/api/arp", "/api/ai", "/api/provisioner", "/api/mcp", "/api/probes", "/api/mac/settings/sequential", "/api/command-jobs", "/api/agent", "/api/fortigate/{ip}/firewall", "/api/fortigate/targets", "/api/identities", "/api/config-analyzer/convert", "/api/config-analyzer/summary/pdf", "/api/redundancy", "/api/netsec-audit", "/api/audit-checklist", "/api/incidents", "/api/settings/incidents", "/api/diagnose", "/api/fortigate/{ip}/system", "/api/fortigate/{ip}/vpn", "/api/fortigate/{ip}/sdwan", "/api/endpoints", "/api/settings/snmp-defaults", "/api/settings/ping-monitor", "/api/ping-monitor", "/api/settings/ui-variant", "/api/mac/port-control", "/api/wlc", "/api/scan-verify", "/api/verify-device", "/api/version", "/api/reassign-device-probe", "/api/policy-test", "/api/export/devices/columns", "/api/export/devices/preview", "/api/import-csv/preview", "/api/drift", "/api/locations", "/api/areas", "/api/map/structure", "/api/blueprint",
                          # Network status report for auditors (spec 2026-11-13).
                          "/api/reports",
                          # Classification export (serial + neighbour columns), shipped in 0.12.0.
                          "/api/export/classification",
                          # Offsite SFTP backup mirror (cloud-backup plan).
                          "/api/cloud-backup",
                          # Server di posta: prerequisito del recupero password
                          # via email e degli inviti utente.
                          "/api/settings/smtp",
                          # Recupero password via email: richiesta del link, sua
                          # redenzione e indirizzo di recupero dell'utente.
                          "/api/auth/forgot-password", "/api/auth/reset-password",
                          "/api/users/email",
                          # Inviti utente via email: emissione e accettazione.
                          "/api/users/invite", "/api/auth/accept-invite",
                          # Account lifecycle: approval of invited accounts,
                          # admin-sent reset link, own profile, sign out everywhere.
                          "/api/users/approve", "/api/users/send-reset",
                          "/api/profile", "/api/auth/verify-email", "/api/auth/logout-all",
                          # Single Sign-On OIDC: configurazione, avvio del login e
                          # ritorno dall'identity provider.
                          "/api/settings/sso", "/api/auth/sso",
                    # MCP Client: la tab in preview e' stata rimossa, non
                    # promossa. Come per fortigate-preview il filtro vale su
                    # entrambi i lati, quindi copre anche la sparizione.
                    "/api/mcp-client",
                    # Pannello versioni della flotta (centrale + agenti).
                    "/api/fleet",
                    # Proposte AI nel tab Dispositivi: classificazione,
                    # nomi e doppioni del catalogo modelli.
                    "/api/device-classification/ai-", "/api/device-models/",
                    # Riavvio dell'applicazione dal pannello (unit oneshot).
                    "/api/settings/restart",
                    # Aggiornamento del centrale dal pannello (pull, dipendenze, riavvio).
                    "/api/settings/update",
                    # Certificato self-signed generato dal pannello.
                    "/api/settings/tls",
                    # Durata delle sessioni decisa dall'amministratore.
                    "/api/settings/session",
                    # Tabelle di routing di piu' apparati in una vista sola.
                    "/api/routes",
                    # Traffico per policy firewall, aggregato sugli apparati
                    # in scope (vista "Per policy" del tab Traffico).
                    "/api/firewall-traffic",
                    # Correlazione CVE: snapshot per apparato, vista
                    # prioritizzata e resoconto per tenant.
                    "/api/cve",
                    # Notifiche email (preferenze, regole admin, log).
                    "/api/notifications",
                    # Triage automatico programmato.
                    "/api/triage/schedules",
                    # Telemetria per tenant.
                    "/api/settings/tenant-telemetry",
                    # Contatori di errore delle interfacce (finestra e on demand).
                    "/api/interface-errors",
                    # Device lifecycle log of the inventory.
                    "/api/device-history",
                    # Manual config upload for unreachable devices.
                    "/api/manual-config",
                    # IP investigation, phase A (exposure from firewall backups).
                    "/api/ip-investigation",
                    # Bulk decommission / reactivate / delete.
                    "/api/devices/",
                    # Factory reset, archived at the next start.
                    "/api/settings/factory-reset",
                    # Schema map layout proposed by the AI (anonymous graph only).
                    "/api/map/ai-layout",
                    # Map layout saved on the server per user ("Salva disposizione").
                    "/api/map/layout",
                    # Network segments on the maps (plan 2026-11-03).
                    "/api/segments",
                    # OT Config / Project Vault (versioned SHA-256 artifacts).
                    "/api/ot-vault",
                    # Demo mode on a synthetic workspace (docs/demo.md).
                    "/api/demo/")

    def test_no_unexpected_new_paths(self):
        new = [p for p in self.current["paths"]
               if p not in self.golden["paths"]
               and not p.startswith(self.ALLOWED_NEW_PREFIXES)]
        self.assertEqual(new, [], f"endpoint aggiunti fuori dai domini attesi: {new}")

    # Operazioni la cui DESCRIZIONE è cambiata per estensioni volute, a
    # parametri e risposta invariati per i client esistenti.
    ALLOWED_CHANGED_OPERATIONS = (
        # Optional 'tenant' query param: which device, when two tenants share
        # the IP. Additive.
        ("get", "/api/ping/{ip}"),
        ("post", "/api/triage/{ip}"),
        ("get", "/api/download-backup/{ip_or_filename}"),
        ("get", "/api/config-analyzer/{ip}"),
        # S1: il logout revoca il token, non solo il cookie. Cambia SOLO la
        # descrizione (la docstring che lo dice), e va detta a chi chiama la
        # rotta da un client programmatico: il Bearer smette di valere.
        ("post", "/api/auth/logout"),
        ("delete", "/api/fortigate/{ip}/sessions"),
        # Il report Port-channel ora unisce due sorgenti (configurazione per i
        # membri, SNMP per lo stato) e aggiunge campi: nessun campo rimosso.
        ("get", "/api/portchannels"),
        # Rinomina/eliminazione tenant sono passate a require_admin: la voce di
        # nav "Gestione Tenant" e' requires-admin e un gate solo lato UI sarebbe
        # cosmetico. Cambia SOLO la descrizione (la docstring che motiva il
        ("post", "/api/groups/rename"),
        ("post", "/api/groups/delete"),
        ("get", "/api/mac/locate"),
        # Inventory export: optional query params (groups, probes, vendors,
        # redundancy, columns) plus the column registry served alongside it.
        # Purely additive -- omitting them all yields the historic six-column
        # export -- but the operation's parameters change. Covered by
        # test_export_customizable.TestColumnSelection
        # .test_no_columns_asked_keeps_the_historic_export.
        ("get", "/api/export/devices"),
    )

    ALLOWED_ADDED_OPERATIONS = (
        ("delete", "/api/fortigate/{ip}/sessions"),
    )

    def test_migrated_operations_identical(self):
        for path, ops in self.golden["paths"].items():
            if not path.startswith(MIGRATED_PREFIXES):
                continue
            # Una rimozione voluta la dichiara ALLOWED_REMOVED_PATHS, che
            # test_all_golden_paths_still_exist gia' consulta: senza lo stesso
            # salto qui, togliere una rotta migrata fallirebbe comunque, e
            # l'unico modo di passare sarebbe riscrivere il golden.
            if path in self.ALLOWED_REMOVED_PATHS:
                continue
            self.assertIn(path, self.current["paths"])
            cur_ops = self.current["paths"][path]
            allowed_added = {m for m, p in self.ALLOWED_ADDED_OPERATIONS if p == path}
            self.assertEqual(set(ops), set(cur_ops) - allowed_added, f"metodi diversi su {path}")
            for method, op in ops.items():
                if (method, path) in self.ALLOWED_CHANGED_OPERATIONS:
                    continue
                self.assertEqual(
                    json.dumps(_normalize(op), sort_keys=True),
                    json.dumps(_normalize(cur_ops[method]), sort_keys=True),
                    f"contratto cambiato: {method.upper()} {path}",
                )

    # Schemi con estensioni volute dopo lo snapshot golden (nuovi campi opzionali,
    # retrocompatibili): FgtTokenSchema ha guadagnato `name` per il multi-target
    # manager (Task 2, FortiGate LIVE).
    # FgtLogQuerySchema ha guadagnato log_type/log_subtype/cli_category: i
    # parametri esistevano già in get_traffic_logs ma nessuno schema li
    # trasportava, quindi la categoria di log era irraggiungibile via HTTP.
    # Aggiunta puramente additiva (campi opzionali con i default storici):
    # nessun client esistente cambia comportamento.
    ALLOWED_CHANGED_SCHEMAS = ("CSVImportRequest", "FgtTokenSchema", "AgentDeviceSchema", "DeviceSchema",
                               "FgtLogQuerySchema")

    def test_migrated_schemas_identical(self):
        golden_schemas = self.golden.get("components", {}).get("schemas", {})
        cur_schemas = self.current.get("components", {}).get("schemas", {})
        for name, schema in golden_schemas.items():
            if not name.startswith(("Fgt",)):
                continue
            if name in self.ALLOWED_CHANGED_SCHEMAS:
                continue
            self.assertIn(name, cur_schemas, f"schema {name} sparito")
            self.assertEqual(
                json.dumps(schema, sort_keys=True),
                json.dumps(cur_schemas.get(name, {}), sort_keys=True),
                f"schema {name} cambiato",
            )


# ---------------------------------------------------------------------------
# Parity test post-destructuring (fase 6.6 finale): verifica che l'OpenAPI
# completa post-estrazione router sia IDENTICA a quella pre-estrazione (salvo
# i tag per-router ed i nuovi endpoint aggiunti legittimamente).
# ---------------------------------------------------------------------------

PRE_DESTRUCTURE = os.path.join(_REPO_ROOT, "tests_data", "openapi_pre_destructure.json")


class TestFullParity(unittest.TestCase):

    # NEW_PREFIXES filtra entrambi i lati del confronto, quindi copre anche
    # i percorsi RIMOSSI: /api/settings/fortigate-preview era il flag della
    # tab FortiGate in anteprima, sparito quando la tab è diventata normale.
    NEW_PREFIXES = ("/api/active-network", "/api/triage/{ip}/confirm-host-key", "/api/mac/settings/sequential", "/api/config-analyzer/summary/pdf", "/api/mcp/authorize", "/api/mcp/token", "/api/mcp/session", "/api/mcp/grants", "/api/mcp/my-grants", "/api/redundancy", "/api/agent/syslog", "/api/observability/protocol-distribution", "/api/probes/{probe_id}/agent", "/api/probes/test-bastion", "/api/reassign-device-probe", "/api/settings/netsec-audit", "/api/settings/flow-siem-preview", "/api/settings/audit-checklist", "/api/settings/fortigate-preview", "/api/flow-siem", "/api/wlc/{ip}/diagnose-client", "/api/ws-token", "/api/wlc/{ip}/wlan-summary", "/api/netsec-audit", "/api/audit-checklist", "/api/incidents", "/api/settings/incidents", "/api/observability/events", "/api/ai/conversations", "/api/diagnose", "/api/agent/arp", "/api/locations", "/api/areas", "/api/map/structure", "/api/blueprint",
                    "/api/routes", "/api/firewall-traffic",
                    # Network status report for auditors (spec 2026-11-13).
                    "/api/reports",
                    "/api/observability/hosts",
                    "/api/observability/host-series",
                    # Relay dell'agente: stato dei dispositivi e push della config.
                    "/api/agent/status", "/api/agent/backup", "/api/endpoints",
                    "/api/fortigate/{ip}/firewall/policies-with-stats", "/api/fortigate/{ip}/system", "/api/fortigate/{ip}/vpn", "/api/fortigate/{ip}/sdwan",
                    "/api/fortigate/{ip}/firewall/address-groups", "/api/fortigate/{ip}/firewall/service-groups", "/api/fortigate/{ip}/firewall/vips", "/api/fortigate/{ip}/firewall/ip-pools", "/api/fortigate/{ip}/firewall/security-profiles", "/api/fortigate/{ip}/firewall/advisor",
                    "/api/settings/snmp-defaults",
                    # Monitor ping continuo: configurazione (sotto /api/settings)
                    # e stato letto dal tab Impostazioni.
                    "/api/settings/ping-monitor", "/api/ping-monitor", "/api/settings/ui-variant",
                    "/api/observability/prune-logs",
                    # Interfaces tab routes, moved from /api/incidents in 0.65.0.
                    "/api/observability/interfaces",
                    "/api/mac/port-control", "/api/wlc/{ip}/ap-summary", "/api/wlc/{ip}/client-summary", "/api/wlc/{ip}/client/{mac}", "/api/wlc/{ip}/rogue-aps", "/api/wlc/{ip}/status", "/api/wlc/{ip}/overview",
                    # La scansione non tenta piu' il login: l'autenticazione e'
                    # diventata un passo esplicito e opzionale, su un endpoint suo.
                    "/api/scan-verify", "/api/verify-device", "/api/version", "/api/policy-test",
                    "/api/export/devices/columns", "/api/export/devices/preview", "/api/import-csv/preview", "/api/drift",
                    # Classification export (serial + neighbour columns), shipped in 0.12.0.
                    "/api/export/classification",
                    # Offsite SFTP backup mirror (cloud-backup plan).
                    "/api/cloud-backup",
                    # Server di posta: prerequisito del recupero password
                    # via email e degli inviti utente.
                    "/api/settings/smtp",
                    # Recupero password via email: richiesta del link, sua
                    # redenzione e indirizzo di recupero dell'utente.
                    "/api/auth/forgot-password", "/api/auth/reset-password",
                    "/api/users/email",
                    # Inviti utente via email: emissione e accettazione.
                    "/api/users/invite", "/api/auth/accept-invite",
                          # Account lifecycle: approval of invited accounts,
                          # admin-sent reset link, own profile, sign out everywhere.
                          "/api/users/approve", "/api/users/send-reset",
                          "/api/profile", "/api/auth/verify-email", "/api/auth/logout-all",
                    # Single Sign-On OIDC: configurazione, avvio del login e
                    # ritorno dall'identity provider.
                    "/api/settings/sso", "/api/auth/sso",
                    # MCP Client: la tab in preview e' stata RIMOSSA, non
                    # promossa. Come per fortigate-preview il filtro vale su
                    # entrambi i lati, quindi copre anche la sparizione.
                    "/api/mcp-client",
                    # Pannello versioni della flotta (centrale + agenti).
                    "/api/fleet",
                    # Proposte AI nel tab Dispositivi: classificazione,
                    # nomi e doppioni del catalogo modelli.
                    "/api/device-classification/ai-", "/api/device-models/",
                    # Riavvio dell'applicazione dal pannello (unit oneshot).
                    "/api/settings/restart",
                    # Aggiornamento del centrale dal pannello (pull, dipendenze, riavvio).
                    "/api/settings/update",
                    # Certificato self-signed generato dal pannello.
                    "/api/settings/tls",
                    # Durata delle sessioni decisa dall'amministratore.
                    "/api/settings/session",
                    # Correlazione CVE: snapshot per apparato, vista
                    # prioritizzata e resoconto per tenant.
                    "/api/cve",
                    # Notifiche email (preferenze, regole admin, log).
                    "/api/notifications",
                    # Triage automatico programmato.
                    "/api/triage/schedules",
                    # Telemetria per tenant.
                    "/api/settings/tenant-telemetry",
                    # Contatori di errore delle interfacce (finestra e on demand).
                    "/api/interface-errors",
                    # Device lifecycle log of the inventory.
                    "/api/device-history",
                    # Manual config upload for unreachable devices.
                    "/api/manual-config",
                    # IP investigation, phase A (exposure from firewall backups).
                    "/api/ip-investigation",
                    # Bulk decommission / reactivate / delete.
                    "/api/devices/",
                    # Factory reset, archived at the next start.
                    "/api/settings/factory-reset",
                    # Schema map layout proposed by the AI (anonymous graph only).
                    "/api/map/ai-layout",
                    # Map layout saved on the server per user ("Salva disposizione").
                    "/api/map/layout",
                    # Network segments on the maps (plan 2026-11-03).
                    "/api/segments",
                    # OT Project Vault (plan OT expansion §5).
                    "/api/ot-vault",
                    # Demo mode on a synthetic workspace (docs/demo.md).
                    "/api/demo/")
    # Come NEW_PREFIXES, filtra entrambi i lati: copre anche FortigatePreviewSchema,
    # rimosso insieme al flag di preview /api/settings/fortigate-preview.
    NEW_SCHEMAS = ("HostKeyConfirmRequest", "DeviceProbeSchema", "GroupWrite", "MemberWrite", "AgentSyslogBatchSchema", "AgentSyslogItemSchema", "AgentConfigUpdateSchema", "AgentInventorySaveSchema", "AlertSuppressSchema", "VisioExportSchema", "FlowControlSchema", "AgentMacSchema", "AgentItemSchema", "AgentMacItemSchema", "NetSecAuditSchema", "ReportPdfSchema", "CreateEngagementRequest", "UpdateEngagementMetadataRequest", "UpdateItemAssessmentRequest", "AddEvidenceRequest", "TemplateItemRequest", "AiConversationSchema", "AiConversationUpdateSchema", "ClientDiagnosisSchema", "AgentArpSchema", "AgentArpCollection", "AgentBackupSchema", "AgentStatusItemSchema", "AgentStatusSchema", "FortigatePreviewSchema",
                    # Schemi delle notifiche email (regole admin e preferenze).
                    "UserPrefsSchema", "RuleSchema",
                    # Sidebar favorites (/api/profile/favorites).
                    "FavoritesSchema",
                    # ARP/MAC scans one login at a time.
                    "MacSequentialSchema",
                    # Visio export split into one page per site (optional, additive).
                    "VisioPageSchema",
                    # Bulk decommission / reactivate / delete.
                    "DevicePair", "DeviceBulkSchema",
                    # Factory reset.
                    "FactoryResetSchema",
                    # Proposte AI nel tab Dispositivi.
                    "AiSuggestSchema", "AiModelsSchema", "ModelMergeSchema",
                    # Triage automatico programmato.
                    "ScheduledTriageRequest",
                    # Telemetria per tenant.
                    "TenantTelemetrySchema",
                    "InterfaceErrorsReadSchema",
                   # Traceroute dall'apparato per l'analisi di percorso: unica
                   # rotta di questa vista che manda pacchetti, in POST sotto
                   # /api/routes (gia' in NEW_PREFIXES).
                   "ProbeSchema",
                   # Schemi del router MCP Client, rimosso con la sua tab.
                   "PreviewSchema", "ServerSchema", "CallSchema",
                   # Bounce della porta di accesso trovata dalla diagnosi: unica
                   # scrittura della tab, rotta sotto /api/diagnose (già in NEW_PREFIXES).
                   "PortBounceSchema",
                   # Bodies of POST /api/manual-config/{preview,import}.
                   "ManualPreviewSchema", "ManualImportSchema",
                    # Certificato self-signed generato dal pannello: schema
                    # del solo host per POST /api/settings/tls/self-signed.
                    "SelfSignedCertSchema",
                    # Default SNMP di tenant: schema nuovo per le rotte sotto
                    # /api/settings/snmp-defaults (già in NEW_PREFIXES).
                    "SnmpDefaultSchema",
                    # Monitor ping continuo: schema della configurazione
                    # (enabled + interval_seconds) per POST
                    # /api/settings/ping-monitor (già in NEW_PREFIXES).
                    "PingMonitorSchema", "SessionSettingsSchema", "UiVariantSchema", "PortControlSchema", "ShunIpSchema", "PruneLogsSchema",
                    # Rilevamento del gateway via traceroute: schema del corpo
                    # di POST /api/diagnose/traceroute-gateway (rotta sotto
                    # /api/diagnose, gia' in NEW_PREFIXES).
                    "TracerouteGatewaySchema",
                    # Config drift: corpo di PUT /api/drift/baseline/{tenant}
                    # (rotta gia' in NEW_PREFIXES).
                    "BaselineSchema",
                    # Corpo di POST /api/scan-verify (rotta gia' in NEW_PREFIXES):
                    # IP selezionati + vendor + identita' con cui provare il login.
                    "ScanVerifyRequest", "FlowRequest",
                    # Corpo di POST /api/policy-test/{ip}/prove (rotta gia' in
                    # ALLOWED_NEW_PREFIXES, come FlowRequest): il pacchetto
                    # testimone di una segnalazione piu' la regola che secondo
                    # la segnalazione lo intercetta.
                    "ProofRequest",
                    # Body of POST /api/ip-investigation (route already in NEW_PREFIXES).
                    "InvestigationRequest",
                    # Body of POST /api/ip-investigation/activity (phase B, same prefix).
                    "ActivityRequest",
                    # Body of POST /api/ip-investigation/report (phase C, same prefix):
                    # the phase A/B results posted back for rendering.
                    "ReportRequest", "RptFinding", "RptSample", "RptEvidence", "RptActFinding",
                    "RptLimit", "RptProbe", "RptObject", "RptVip", "RptExpFirewall",
                    "RptIdentity", "RptExpResult", "RptFirewall", "RptExposure",
                    "RptDestination", "RptActFirewall", "RptActResult", "RptActFwInfo",
                    "RptActivity", "RptRule", "RptExcerpt", "RptFwRef",
                    # Phase D additions to the same report body.
                    "RptPeer", "RptGroup", "RptDirection", "RptPublished", "RptBookEntry",
                    "RptArp", "RptActPeer", "RptActDirection",
                    # Phase E1: internal networks named by the device checklist.
                    "RptNet",
                    # Phase E2: POST /api/ip-investigation/evidence (same prefix) and
                    # the raw pasted outputs carried by the report body.
                    "EvidenceRequest", "EvProbe", "RptPasted",
                    # Offsite SFTP backup mirror config (cloud-backup plan,
                    # route already covered by NEW_PREFIXES).
                    "CloudBackupSettingsSchema",
                    # Configurazione del server di posta e destinatario
                    # dell'email di prova (rotte gia' in NEW_PREFIXES).
                    "SmtpSettingsSchema", "SmtpTestSchema",
                    # Corpi del recupero password via email (rotte gia' in
                    # NEW_PREFIXES).
                    "ForgotPasswordSchema", "ResetPasswordSchema", "UserEmailSchema",
                    # Corpi degli inviti utente (rotte gia' in NEW_PREFIXES).
                    "InviteUserSchema", "AcceptInviteSchema",
                    # MCP bridge browser sign-in (routes already in NEW_PREFIXES).
                    "McpAuthorizeSchema", "McpTokenSchema", "McpSessionSchema", "McpRevokeSchema",
                    # Account lifecycle (routes already in NEW_PREFIXES).
                    "UserNameSchema", "ProfileEmailSchema", "VerifyEmailSchema",
                    # Configurazione SSO (rotta gia' in NEW_PREFIXES).
                    "SsoSettingsSchema",
                    # Probe wizard (2026-09-23): body of the draft bastion test,
                    # POST /api/probes/test-bastion/draft (already in NEW_PREFIXES).
                    "BastionDraftSchema",
                    "LocationCreateSchema", "LocationUpdateSchema", "LocationDeleteSchema",
                    "DraftAddSchema", "DraftReplaceSchema", "ApplySchema",
                    # Blueprint assistant (spec 2026-10-11, routes under /api/blueprint).
                    "AssistantDescribeSchema", "AssistantDeriveSchema", "InstructionsSchema", "AssistantDraftSchema",
                    "DossierSnapshotSchema",
                    # AI layout of the Schema map.
                    "AiLayoutSchema", "AiLayoutNode", "AiLayoutLink",
                    "MapLayoutSchema",
                    # Network segments (routes under /api/segments).
                    "SegmentSaveSchema", "SegmentDeleteSchema", "SegmentLinkSchema",
                    # Areas of a location, the pages of the map (routes under /api/areas).
                    "AreaCreateSchema", "AreaUpdateSchema", "AreaDeleteSchema", "AreaAssignSchema", "AreaCopySchema", "AreaDevice",
                    # OT vulnerability intelligence / air-gap bundles (routes under /api/cve/ot).
                    "AirgapModeSchema", "BundleImportSchema", "FeedSyncSchema", "TrustedKeySchema",
                    # OT Project Vault upload body (routes under /api/ot-vault).
                    "OtVaultUploadSchema",
                    # Firewall Hygiene & Change What-If Simulator schemas.
                    "SnapshotRequest", "WhatIfChange", "WhatIfRequest",
                    # Network status report phase B (routes under /api/reports/network-status).
                    "StatusSnapshotSchema")
    ALLOWED_CHANGED_OPERATIONS = (
        # Optional 'tenant' query param: which device, when two tenants share
        # the IP. Additive.
        ("get", "/api/ping/{ip}"),
        ("post", "/api/triage/{ip}"),
        ("get", "/api/download-backup/{ip_or_filename}"),
        ("get", "/api/config-analyzer/{ip}"),
        # S1: il logout revoca il token, non solo il cookie. Cambia SOLO la
        # descrizione (la docstring che lo dice), e va detta a chi chiama la
        # rotta da un client programmatico: il Bearer smette di valere.
        ("post", "/api/auth/logout"),
        ("delete", "/api/fortigate/{ip}/sessions"),
        # Rinomina/eliminazione tenant ora require_admin: cambia solo la
        # descrizione (docstring che motiva il vincolo), parametri e
        # risposta invariati. Chi puo' chiamarli e' coperto da
        # test_rbac_scope.test_tenant_rename_and_delete_are_admin_only.
        ("post", "/api/groups/rename"),
        ("post", "/api/groups/delete"),
        ("post", "/api/agent/heartbeat"),
        # Poller SNMP: la config accetta la chiave in più ``snmp_poll_s``.
        # Aggiunta puramente additiva — nessun client esistente cambia — ma la
        # descrizione dell'operazione elenca le chiavi ammesse, e quella è
        # cambiata.
        ("post", "/api/observability/config"),
        # Port-channel: stato vivo da SNMP accanto ai membri da configurazione.
        # Campi aggiunti, nessuno rimosso.
        ("get", "/api/portchannels"),
        # Policy FortiGate: accanto ai contatori runtime arrivano i difetti
        # statici letti dal backup (``shadow_analysis`` e ``findings`` per
        # riga). Aggiunta puramente additiva — nessun campo rimosso o
        # ritipizzato — ma la descrizione dell'operazione la dichiara.
        ("get", "/api/fortigate/{ip}/firewall/policies-with-stats"),
        # Description only: the docstring listed NetFlow among the sources of
        # the event feed; the flow collectors were removed in 0.65.0.
        ("get", "/api/observability/events"),
        # Origine MAC: query param ``tenant`` opzionale, e la risposta ora ha
        # una voce per (MAC, tenant) invece che per MAC. Vedi
        # TestRouterParity.ALLOWED_CHANGED_OPERATIONS per il motivo.
        ("get", "/api/mac/locate"),
        # SIEM: query param ``tenant`` opzionale per lo scoping, sulle tre
        # rotte di lettura. Aggiunta additiva — omettendolo il comportamento
        # e' quello storico — ma i parametri dell'operazione cambiano.
        ("get", "/api/flow-siem/events"),
        ("get", "/api/flow-siem/histogram"),
        ("get", "/api/flow-siem/facets"),
        # Inventory export: see TestRouterParity.ALLOWED_CHANGED_OPERATIONS.
        ("get", "/api/export/devices"),
        # Added optional frm / to time range filtering.
        ("get", "/api/arp/client-map"),
        ("get", "/api/arp/search"),
        ("get", "/api/endpoints/list"),
        # Description only: both docstrings named /api/ai/chat, removed in 0.65.0.
        ("get", "/api/ai/profiles"),
        ("post", "/api/ai/generate-config"),
        # Audit checklist: 9 rotte erano raggiungibili senza autenticazione.
        # Cambia SOLO il requisito di sicurezza (Depends get_current_user /
        # require_operator), parametri e risposta invariati.
        ("get", "/api/audit-checklist/templates"),
        ("get", "/api/audit-checklist/templates/{template_id}"),
        ("get", "/api/audit-checklist/engagements"),
        ("post", "/api/audit-checklist/engagements"),
        ("get", "/api/audit-checklist/engagements/{engagement_id}"),
        ("patch", "/api/audit-checklist/engagements/{engagement_id}"),
        ("put", "/api/audit-checklist/engagements/{engagement_id}/items/{item_ref}"),
        ("post", "/api/audit-checklist/engagements/{engagement_id}/evidence"),
        ("get", "/api/audit-checklist/engagements/{engagement_id}/report"),
    )

    ALLOWED_ADDED_OPERATIONS = (
        ("delete", "/api/fortigate/{ip}/sessions"),
    )

    # FgtLogQuerySchema: vedi TestRouterParity.ALLOWED_CHANGED_SCHEMAS.
    # SubnetScanRequest: la scansione e' diventata solo scoperta (ping + porte
    # TCP configurabili): vendor, group, auto_add e use_default_creds sono
    # rimossi, il login vive in /api/scan-verify con un'identita' esplicita.
    # ProbeCreateSchema/ProbeUpdateSchema: the jump-host plan, Task 5, adds jump_host,
    # jump_port, jump_identity (all optional) so /api/probes can create and
    # update bastion-mode probes; no existing field removed or retyped.
    # SwitchProvisionSSHSchema: the jump-host plan adds ssh_probe (optional,
    # defaults to ""), the probe id of a day-0 target that is not in the
    # inventory yet, so the push can be tunnelled through a bastion; no
    # existing field removed or retyped.
    # FgtTokenSchema/FgtTargetUpdateSchema: optional 'keepalive' (default
    # False / None = unchanged), the per-FortiGate persistent HTTPS session.
    # Additive, no field removed or retyped.
    ALLOWED_CHANGED_SCHEMAS = ("FgtTokenSchema", "FgtTargetUpdateSchema", "CSVImportRequest", "AgentDeviceSchema", "DeviceSchema", "DeviceReassignSchema", "PromoteDeviceSchema",
                               "FgtLogQuerySchema", "IdentitySchema",
                               "SubnetScanRequest", "AiGenerateConfigSchema",
                               # Optional 'ips' (default None = whole group): the
                               # inventory's bulk selection. Additive, no field retyped.
                               "PingCheckRequest", "TriageRunRequest",
                               "ProbeCreateSchema", "ProbeUpdateSchema",
                               "SwitchProvisionSSHSchema",
                               # Campo 'email' opzionale (default ""): indirizzo
                               # di recupero password. Puramente additivo, un
                               # client che lo omette crea l'utente come prima.
                               "UserCreateSchema",
                               "VendorSchema",
                               # Optional 'tenant': which device, when two
                               # tenants share the IP. Additive.
                               "DeviceDelete", "DeviceRenameSchema",
                               # Optional 'devices' ({ip, tenant}) next to 'ips'.
                               "BulkCommandRequest",
                               # 'command' gained pattern (one line) and maxLength:
                               # a newline smuggled extra CLI lines past the
                               # blacklist (security review 2026-10-12, M1).
                               "CommandRequest", "ProbeCommandSchema",
                               # Optional 'bends' (default none): the way round
                               # of a cable to a wrapped row. Additive.
                               "VisioEdgeSchema")

    @classmethod
    def setUpClass(cls):
        with open(PRE_DESTRUCTURE, encoding="utf-8") as f:
            cls.snap = json.load(f)
        cls.current = app_server.app.openapi()

    # Vedi TestRouterParity.ALLOWED_REMOVED_PATHS/_SCHEMAS: rimozioni volute,
    # non regressioni del destructuring.
    REMOVED_PATHS = TestRouterParity.ALLOWED_REMOVED_PATHS
    REMOVED_SCHEMAS = ("FortiGateProvisionSchema", "FortiGateProvisionSSHSchema", "FortiGateProvisionSerialSchema",
                       "ModelSchema",
                       # In-app AI chat, removed in 0.65.0.
                       "AiChatMessage", "AiChatSchema", "FlowKeySchema",
                       "AiConversationSchema", "AiConversationUpdateSchema")

    def test_path_set_identical(self):
        snap_paths = [p for p in self.snap["paths"]
                      if not p.startswith(self.NEW_PREFIXES)
                      and p not in self.REMOVED_PATHS]
        cur_paths = [p for p in self.current["paths"] if not p.startswith(self.NEW_PREFIXES)]
        self.assertEqual(sorted(snap_paths), sorted(cur_paths),
                         "l'insieme dei percorsi è cambiato")

    def test_every_operation_identical(self):
        for path, ops in self.snap["paths"].items():
            if path not in self.current["paths"]:
                continue
            cur_ops = self.current["paths"][path]
            allowed_added = {m for m, p in self.ALLOWED_ADDED_OPERATIONS if p == path}
            self.assertEqual(set(ops), set(cur_ops) - allowed_added, f"metodi diversi su {path}")
            for method, op in ops.items():
                if (method, path) in self.ALLOWED_CHANGED_OPERATIONS:
                    continue
                self.assertEqual(
                    json.dumps(_normalize(op), sort_keys=True),
                    json.dumps(_normalize(cur_ops[method]), sort_keys=True),
                    f"contratto cambiato: {method.upper()} {path}",
                )

    def test_every_schema_identical(self):
        snap_schemas = {k: v for k, v in self.snap.get("components", {}).get("schemas", {}).items()
                        if k not in self.NEW_SCHEMAS and k not in self.REMOVED_SCHEMAS}
        cur_schemas = {k: v for k, v in self.current.get("components", {}).get("schemas", {}).items() if k not in self.NEW_SCHEMAS}
        self.assertEqual(sorted(snap_schemas), sorted(cur_schemas),
                         "l'insieme degli schemi componenti è cambiato")
        for name, schema in snap_schemas.items():
            if name in self.ALLOWED_CHANGED_SCHEMAS:
                continue
            self.assertEqual(
                json.dumps(schema, sort_keys=True),
                json.dumps(cur_schemas[name], sort_keys=True),
                f"schema {name} cambiato",
            )


if __name__ == "__main__":
    unittest.main()
