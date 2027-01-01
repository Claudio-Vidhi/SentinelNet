# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""English for the texts the server writes in Italian.

The code raises and returns its messages in Italian, in some 800 places. They are
translated once, on the way out, when the interface is in English: the browser says
so with the ``sentinelnet_lang`` cookie (static/js/i18n.js). Without the cookie, as
for a script that calls the API, nothing changes.

``{}`` stands for a value the code puts in the sentence, in the same order in both
languages. A message with no entry here is left as it is:
``scripts/check_i18n_coverage.py --strict`` fails when one is missing.
"""
import html
import re
from contextvars import ContextVar
from functools import lru_cache
from http.cookies import CookieError, SimpleCookie
from typing import Any

from fastapi.responses import JSONResponse

ui_lang: ContextVar[str] = ContextVar("ui_lang", default="it")

# Fields that carry a sentence for the user. Names and values the user typed are
# not here, so they are never touched.
SENTENCES = frozenset({
    "detail", "error", "errors", "message", "msg", "reason", "note", "notes", "warning",
    "warnings", "hint", "scope", "result", "section_title", "guidance_why",
    "guidance_good", "guidance_how", "template_name", "title",
})
_PYDANTIC = "Value error, "


@lru_cache(maxsize=1)
def _patterns():
    """Sentences with values in them, grouped by how they start."""
    out: dict[str, list[tuple[re.Pattern[str], str]]] = {}
    # Longest first: the most specific sentence wins.
    for source in sorted((s for s in EN if "{}" in s), key=len, reverse=True):
        rx = re.compile("(.*?)".join(re.escape(p) for p in source.split("{}")), re.S)
        out.setdefault(source.split("{}")[0][:4], []).append((rx, EN[source]))
    return out


def to_english(text: str) -> str:
    if text in EN:
        return EN[text]
    if text.startswith(_PYDANTIC):
        return _PYDANTIC + to_english(text[len(_PYDANTIC):])
    if len(text) > 2000:   # command output, not a sentence
        return text
    for start, patterns in _patterns().items():
        if not text.startswith(start):
            continue
        for rx, english in patterns:
            m = rx.fullmatch(text)
            if m:
                # A value can be a message too: "Errore: {another message}".
                values = iter(EN.get(v) or (to_english(v) if len(v) > 20 else v) for v in m.groups())
                return re.sub(r"\{\}", lambda _: next(values), english)
    # Several sentences joined in one note.
    return "; ".join(map(to_english, text.split("; "))) if "; " in text else text


def server_text(text: str) -> str:
    """The sentence in the language of whoever asked."""
    return to_english(text) if ui_lang.get() == "en" else text


def source_text(text: Any) -> Any:
    """Back to Italian a sentence that was shown translated and comes back unchanged
    from a form: saving it in English would change it for everybody."""
    if ui_lang.get() != "en" or not isinstance(text, str):
        return text
    return next((it for it, en in EN.items() if en == text), text)


def localize(value: Any, sentence: bool = False) -> Any:
    """A copy of a payload with its sentences in the reader's language."""
    if ui_lang.get() != "en":
        return value
    if isinstance(value, str):
        return to_english(value) if sentence else value
    if isinstance(value, dict):
        return {k: localize(v, k in SENTENCES and not isinstance(v, dict)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [localize(v, sentence and isinstance(v, str)) for v in value]
    return value


def localize_html(page: str) -> str:
    """Same for a page built by the server: only the text between the tags."""
    if ui_lang.get() != "en":
        return page

    def one(m):
        text = m.group(1)
        core = " ".join(html.unescape(text).split())
        english = to_english(core)
        # Untranslated text stays byte for byte: a stylesheet has no entities.
        return m.group() if english == core else ">" + text.replace(text.strip(), html.escape(english)) + "<"
    return re.sub(r">([^<>]+)<", one, page).replace('<html lang="it">', '<html lang="en">')


class LocalizedJSONResponse(JSONResponse):
    def render(self, content: Any) -> bytes:
        return super().render(localize(content))


class LanguageMiddleware:
    """Reads the cookie once per request, WebSockets included."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            raw = b"; ".join(v for k, v in scope["headers"] if k == b"cookie").decode("latin-1")
            try:
                cookie = SimpleCookie(raw).get("sentinelnet_lang")
            except CookieError:
                cookie = None
            ui_lang.set("en" if cookie is not None and cookie.value == "en" else "it")
        await self.app(scope, receive, send)


EN: dict[str, str] = {
    "nomi non disponibili: aggiungere l'output di 'show vlan brief' al file per importarli":
        "names not available: add the output of 'show vlan brief' to the file to import them",
    "Quota del provider {} superata (HTTP 429): limite di richieste o di token/minuto raggiunto. Riduci il contesto allegato (meno dispositivi/config, o abbassa il budget contesto nel profilo AI) oppure riprova tra qualche minuto.":
        "Provider {} quota exceeded (HTTP 429): request or tokens-per-minute limit reached. Attach less context (fewer devices or configs, or a lower context budget in the AI profile) or try again in a few minutes.",
    "API key Anthropic mancante.":
        "Anthropic API key missing.",
    "API key OpenAI mancante.":
        "OpenAI API key missing.",
    "API key Gemini mancante.":
        "Gemini API key missing.",
    "Provider non supportato: '{}'.":
        "Unsupported provider: '{}'.",
    "Elenco modelli non supportato per il provider '{}'.":
        "Model list not supported for provider '{}'.",
    "Nessun messaggio da inviare.":
        "No message to send.",
    "Limite di {} richieste/minuto verso il provider AI superato. Riprova tra {}s.":
        "Limit of {} requests per minute to the AI provider exceeded. Try again in {}s.",
    "Conversione non supportata: {} -> {} (supportate: {})":
        "Unsupported conversion: {} -> {} (supported: {})",
    "comando globale richiesto dal Catalyst 1200":
        "global command required by the Catalyst 1200",
    "la direzione supera {} caratteri":
        "the direction is longer than {} characters",
    "la direzione contiene un indirizzo IP o MAC":
        "the direction contains an IP or MAC address",
    "la direzione contiene un nome che sembra un hostname":
        "the direction contains a name that looks like a hostname",
    "la direzione contiene un numero che potrebbe essere un modello o una VLAN":
        "the direction contains a number that could be a model or a VLAN",
    "la direzione nomina un dispositivo o una sede della mappa":
        "the direction names a device or a location on the map",
    "autorizzazione annullata nel browser":
        "authorization cancelled in the browser",
    "autorizzazione non completata in tempo":
        "authorization not completed in time",
    "client MCP non ancora autorizzato: completa l'accesso nella pagina aperta nel browser":
        "MCP client not authorized yet: complete the sign-in on the page opened in the browser",
    "accesso MCP revocato: autorizza di nuovo nel browser":
        "MCP access revoked: authorize again in the browser",
    "nessuna entry ARP (non ruota VLAN?)":
        "no ARP entry (does it not route VLANs?)",
    "Lettura CLI dei contatori non supportata per il vendor '{}'.":
        "Reading counters over the CLI is not supported for vendor '{}'.",
    "Output del comando non riconosciuto: nessun contatore letto.":
        "Command output not recognized: no counter read.",
    "MAC interfacce non ottenibili ({}).":
        "Interface MACs not available ({}).",
    "MAC-table non ottenibile ({}).":
        "MAC table not available ({}).",
    "MAC-table non ottenibile (CLI): {}":
        "MAC table not available (CLI): {}",
    "MAC non riconoscibile":
        "MAC not recognizable",
    "nessun tenant visibile":
        "no visible tenant",
    "Rete troppo grande: {} indirizzi, massimo {} (/20) per scansione.":
        "Network too large: {} addresses, at most {} (/20) per scan.",
    "Intervallo non scansionabile: {}.":
        "Range cannot be scanned: {}.",
    "Formato non valido: '{}'. Atteso: 'IP/PREFIX', 'IP/MASK', oppure 'IP MASK'.":
        "Invalid format: '{}'. Expected: 'IP/PREFIX', 'IP/MASK' or 'IP MASK'.",
    "Indirizzo di rete non valido '{}': {}":
        "Invalid network address '{}': {}",
    "Impossibile costruire l'indirizzo pubblico: il server è in ascolto su tutte le interfacce. Impostare 'app_base_url' nelle impostazioni avanzate (es. https://sentinelnet.example.com).":
        "Cannot build the public address: the server listens on all interfaces. Set 'app_base_url' in the advanced settings (e.g. https://sentinelnet.example.com).",
    "Nome file non valido.":
        "Invalid file name.",
    "IP apparato mancante.":
        "Device IP missing.",
    "Estensione file OT non supportata: {}":
        "Unsupported OT file extension: {}",
    "Tipo artefatto OT non valido: {}":
        "Invalid OT artifact type: {}",
    "Versione artefatto OT '{}' non trovata.":
        "OT artifact version '{}' not found.",
    "File artefatto OT '{}' mancante su disco.":
        "OT artifact file '{}' missing on disk.",
    "Verifica SHA-256 fallita per {}: atteso {}, calcolato {}":
        "SHA-256 check failed for {}: expected {}, computed {}",
    "Il dispositivo {} e' manuale: la sua config si carica a mano, nessuna sessione.":
        "Device {} is manual: its config is uploaded by hand, no session.",
    "Il dispositivo {} e' manuale: la sua config si carica a mano (Importa → Config manuale), SentinelNet non apre sessioni verso di esso.":
        "Device {} is manual: its config is uploaded by hand (Import → Manual config), SentinelNet opens no session to it.",
    "commit non confermato dall'apparato: {}":
        "commit not confirmed by the device: {}",
    "commit non richiesto: {}":
        "commit not requested: {}",
    "commit non eseguito, comando rifiutato ({}): {}":
        "commit not run, command refused ({}): {}",
    "Il dispositivo {} appartiene a una sede con agente: il triage viene eseguito dall'agente e inviato al centrale, non aperto da qui.":
        "Device {} belongs to a location with an agent: the agent runs the triage and sends it to the central node, it is not opened from here.",
    "Device {} non raggiungibile sulla porta {} ({})":
        "Device {} not reachable on port {} ({})",
    "Il vendor si rileva solo via SSH: sceglilo a mano.":
        "The vendor is detected over SSH only: pick it by hand.",
    "Vendor non riconosciuto{}: sceglilo a mano.":
        "Vendor not recognized{}: pick it by hand.",
    "Comando non consentito dalla policy di sicurezza aziendale (Blacklisted)":
        "Command not allowed by the company security policy (Blacklisted)",
    "Il dispositivo {} appartiene a una sede con agente: i comandi passano dalla coda job dell'agente, non da una sessione SSH aperta dal centrale.":
        "Device {} belongs to a location with an agent: commands go through the agent's job queue, not through an SSH session opened by the central node.",
    "Configurazione TLS incompleta: la variabile {} non è impostata. Impostare entrambe le variabili SENTINELNET_SSL_CERTFILE e SENTINELNET_SSL_KEYFILE, oppure nessuna delle due.":
        "Incomplete TLS configuration: variable {} is not set. Set both SENTINELNET_SSL_CERTFILE and SENTINELNET_SSL_KEYFILE, or neither.",
    "Il file indicato da {} non esiste o non è leggibile: {}":
        "The file named by {} does not exist or cannot be read: {}",
    "Impossibile leggere il file indicato da {} ({}): {}":
        "Cannot read the file named by {} ({}): {}",
    "Migrazione di '{}' in {} fallita: {}. Spostare il file a mano prima di riavviare.":
        "Migration of '{}' to {} failed: {}. Move the file by hand before restarting.",
    "observability.db ha schema versione {}, ma questo codice supporta al massimo la {}. Aggiornare SentinelNet oppure ripristinare il database precedente.":
        "observability.db has schema version {}, but this code supports at most {}. Update SentinelNet or restore the previous database.",
    "Nessuna credenziale per il dispositivo {}: il dispositivo non ha un'identita' assegnata e la sua sede non dichiara un'identita' di default. Assegna un'identita' al dispositivo prima di connetterti.":
        "No credentials for device {}: the device has no assigned identity and its location declares no default identity. Assign an identity to the device before connecting.",
    "Il dispositivo {} e' manuale: nessuna credenziale, nessuna sessione.":
        "Device {} is manual: no credentials, no session.",
    "Indirizzo {} fuori da allowed_subnets della policy locale dell'agente ({}): nessuna credenziale.":
        "Address {} outside allowed_subnets of the agent's local policy ({}): no credentials.",
    "Credenziali del dispositivo {} non decifrabili (chiave cambiata o token corrotto): connessione rifiutata finche' non vengono reinserite.":
        "Credentials of device {} cannot be decrypted (changed key or corrupt token): connection refused until they are entered again.",
    "Enable secret del dispositivo {} non decifrabile (chiave cambiata o token corrotto).":
        "Enable secret of device {} cannot be decrypted (changed key or corrupt token).",
    "Nessuna credenziale per il dispositivo {}: la riga di inventario non contiene utente e password e la sua sede non dichiara un'identita' di default. Assegna un'identita' al dispositivo prima di connetterti.":
        "No credentials for device {}: the inventory row has no username and password and its location declares no default identity. Assign an identity to the device before connecting.",
    "Migrazione inventario interrotta: righe con sede inesistente: {}":
        "Inventory migration stopped: rows with a location that does not exist: {}",
    "L'IP {} e' usato da piu' organizzazioni: prima di collegarsi va confermato che risponde il dispositivo di '{}' (chiave SSH {}).{} Avvia il triage dalla sua riga in inventario per confermarlo. Nessuna credenziale inviata.":
        "IP {} is used by more than one organization: before connecting, confirm that the device of '{}' is the one answering (SSH key {}).{} Run the triage from its inventory row to confirm it. No credentials sent.",
    "Login nella shell dello switch non riuscito: credenziali rifiutate.":
        "Sign-in to the switch shell failed: credentials refused.",
    "Identita' {} non trovata.":
        "Identity {} not found.",
    "Su {} sta rispondendo il dispositivo di un'altra organizzazione con lo stesso IP, non quello di '{}'. Controlla la VPN attiva. Nessuna credenziale inviata.":
        "The device answering on {} belongs to another organization with the same IP, not to '{}'. Check the active VPN. No credentials sent.",
    "Il dispositivo {} presenta una chiave host SSH diversa da quella registrata in ssh_known_hosts. Se il dispositivo e' stato reinstallato, rimuovere quella riga dal file; altrimenti la tratta non e' fidata.":
        "Device {} presents an SSH host key different from the one recorded in ssh_known_hosts. If the device was reinstalled, remove that line from the file; otherwise the path is not trusted.",
    "Il bastione {} della sede '{}' ha rifiutato l'utente '{}': credenziali del bastione, non del dispositivo.":
        "Bastion {} of location '{}' refused user '{}': these are the bastion's credentials, not the device's.",
    "Il bastione {} della sede '{}' presenta una chiave host diversa da quella registrata. Se il bastione e' stato reinstallato, rimuovere la riga '{}' da ssh_known_hosts; altrimenti la tratta non e' fidata.":
        "Bastion {} of location '{}' presents a host key different from the recorded one. If the bastion was reinstalled, remove line '{}' from ssh_known_hosts; otherwise the path is not trusted.",
    "Vendor '{}' non supportato: nessun driver associato (driver='{}').":
        "Vendor '{}' not supported: no driver associated (driver='{}').",
    "Token di sonda non valido. Un agente installato prima della 0.52 va reinstallato (reinstall the probe agent).":
        "Invalid probe token. An agent installed before 0.52 must be reinstalled (reinstall the probe agent).",
    "Dispositivo {} non appartiene alla sonda '{}'.":
        "Device {} does not belong to probe '{}'.",
    "Config oltre il limite di 5 MB: rifiutata, non troncata.":
        "Config over the 5 MB limit: refused, not truncated.",
    "Config vuota: rifiutata, non sovrascrive il backup esistente.":
        "Empty config: refused, the existing backup is not overwritten.",
    "Job non trovato per questa sonda.":
        "Job not found for this probe.",
    "L'invio di configurazioni non redatte è consentito solo verso LLM locali (provider 'ollama' o endpoint OpenAI-compatible su host locale/privato).":
        "Unredacted configurations may be sent only to a local LLM (provider 'ollama' or an OpenAI-compatible endpoint on a local or private host).",
    "Nessun profilo AI configurato/attivo. Un amministratore deve crearne uno prima.":
        "No AI profile configured or active. An administrator must create one first.",
    "API key non configurata per il profilo AI attivo.":
        "API key not configured for the active AI profile.",
    "Dispositivo {} non trovato.":
        "Device {} not found.",
    "Nessun backup trovato per {}.":
        "No backup found for {}.",
    "Il nome del profilo è obbligatorio.":
        "The profile name is required.",
    "Profilo AI non trovato.":
        "AI profile not found.",
    "Nessun provider AI configurato.":
        "No AI provider configured.",
    "Nessun backup di configurazione disponibile per il tenant '{}'.":
        "No configuration backup available for tenant '{}'.",
    "API key non configurata per il profilo AI '{}'.":
        "API key not configured for AI profile '{}'.",
    "Tenant e hostname sono obbligatori.":
        "Tenant and hostname are required.",
    "Sede/tenant '{}' non trovata.":
        "Location/tenant '{}' not found.",
    "Impossibile leggere il backup di {}.":
        "Cannot read the backup of {}.",
    "Profilo AI specificato non trovato.":
        "The given AI profile was not found.",
    "Dispositivo non consentito per il tuo profilo.":
        "Device not allowed for your profile.",
    "Report troppo grande per la stampa.":
        "Report too large to print.",
    "Nessun browser Chrome o Edge trovato per la stampa del report. Impostare SENTINELNET_BROWSER con il percorso dell'eseguibile.":
        "No Chrome or Edge browser found to print the report. Set SENTINELNET_BROWSER to the path of the executable.",
    "HTML non ammesso per la stampa.":
        "HTML not allowed for printing.",
    "Nessuna configurazione da analizzare: seleziona un dispositivo specifico con un backup disponibile, oppure carica un file di configurazione.":
        "No configuration to analyse: select a device with an available backup, or upload a configuration file.",
    "Snapshot non trovato.":
        "Snapshot not found.",
    "Audit non trovato.":
        "Audit not found.",
    "Stampa del report fallita. {}":
        "Printing the report failed. {}",
    "Errore durante la generazione del file Word: {}":
        "Error while generating the Word file: {}",
    "Tenant '{}' non consentito.":
        "Tenant '{}' not allowed.",
    "Impossibile leggere il risultato memorizzato.":
        "Cannot read the stored result.",
    "Stampa del report scaduta.":
        "Printing the report timed out.",
    "Sede non trovata.":
        "Location not found.",
    "Area non trovata.":
        "Area not found.",
    "La struttura si copia solo tra sedi della stessa organizzazione.":
        "The structure can be copied only between locations of the same organization.",
    "Nessun dispositivo idoneo per la scansione ARP.":
        "No device suitable for the ARP scan.",
    "Template non trovato":
        "Template not found",
    "Engagement non trovato":
        "Engagement not found",
    "Impossibile creare l'account.":
        "Cannot create the account.",
    "Credenziali amministratore non valide o utente non registrato.":
        "Invalid administrator credentials or unregistered user.",
    "Archivio utenti corrotto: registrazione non consentita. Ripristinare users.json.":
        "Corrupt user store: registration not allowed. Restore users.json.",
    "Setup già completato. Registrazione non consentita.":
        "Setup already completed. Registration not allowed.",
    "Lo username è obbligatorio.":
        "The username is required.",
    "Archivio utenti non disponibile: accesso sospeso. Ripristinare users.json.":
        "User store not available: sign-in suspended. Restore users.json.",
    "Troppi tentativi di accesso falliti. Riprova più tardi.":
        "Too many failed sign-in attempts. Try again later.",
    "Password attuale non corretta.":
        "Current password is wrong.",
    "Indirizzo email non valido.":
        "Invalid email address.",
    "Link di conferma non valido o scaduto.":
        "Invalid or expired confirmation link.",
    "Account non disponibile.":
        "Account not available.",
    "Ruolo non valido.":
        "Invalid role.",
    "Username obbligatorio.":
        "Username required.",
    "Indicare una password, oppure un'email a cui inviare il link per sceglierla.":
        "Give a password, or an email address to send the link for choosing one.",
    "Utente già esistente.":
        "User already exists.",
    "Deve restare almeno un super amministratore attivo.":
        "At least one active super administrator must remain.",
    "Utente non trovato.":
        "User not found.",
    "Non puoi disabilitare il tuo stesso account.":
        "You cannot disable your own account.",
    "Troppe richieste di recupero. Riprova più tardi.":
        "Too many recovery requests. Try again later.",
    "L'utente non ha un indirizzo email di recupero.":
        "The user has no recovery email address.",
    "Account disabilitato o in attesa di approvazione.":
        "Account disabled or awaiting approval.",
    "Link di reimpostazione non valido o scaduto.":
        "Invalid or expired reset link.",
    "Aggiornamento della password fallito.":
        "Password update failed.",
    "Esiste già un account con questo indirizzo.":
        "An account with this address already exists.",
    "Invito non valido o scaduto.":
        "Invalid or expired invitation.",
    "Single Sign-On non abilitato.":
        "Single Sign-On not enabled.",
    "Accesso rifiutato dall'IdP: {}":
        "Access refused by the IdP: {}",
    "Sessione di login scaduta o non valida.":
        "Sign-in session expired or invalid.",
    "Account disabilitato. Contatta un amministratore.":
        "Account disabled. Contact an administrator.",
    "Account in attesa di approvazione da parte di un amministratore.":
        "Account awaiting approval by an administrator.",
    "Nessun account SentinelNet per questa identità. Contatta un amministratore.":
        "No SentinelNet account for this identity. Contact an administrator.",
    "Account in attesa di approvazione.":
        "Account awaiting approval.",
    "File di backup non trovato per questo dispositivo.":
        "Backup file not found for this device.",
    "Path non consentito.":
        "Path not allowed.",
    "Apparato {} non trovato.":
        "Device {} not found.",
    "Artefatto OT supera la dimensione massima consentita.":
        "The OT artifact exceeds the maximum allowed size.",
    "Errore connessione NVD NIST: {}":
        "NVD NIST connection error: {}",
    "Contenuto base64 non valido.":
        "Invalid base64 content.",
    "Backup non consentito per il tuo profilo.":
        "Backup not allowed for your profile.",
    "Serve un amministratore, o un client MCP autorizzato a proporre bozze del Blueprint.":
        "An administrator is required, or an MCP client authorized to propose Blueprint drafts.",
    "Origine non valida: {}":
        "Invalid source: {}",
    "Impossibile eliminare il gruppo":
        "Cannot delete the group",
    "Il nome del gruppo è obbligatorio.":
        "The group name is required.",
    "Esiste già un gruppo '{}'.":
        "A group '{}' already exists.",
    "Gruppo non trovato.":
        "Group not found.",
    "Rinomina non riuscita.":
        "Rename failed.",
    "Il gruppo contiene {} apparati: spostali o eliminali prima di eliminarlo.":
        "The group contains {} devices: move or delete them before deleting it.",
    "Il gruppo ha {} apparati dismessi: riattivali o eliminali prima di eliminarlo.":
        "The group has {} decommissioned devices: reactivate or delete them before deleting it.",
    "L'organizzazione contiene {} sedi: eliminale o spostale prima di eliminarla.":
        "The organization contains {} locations: delete or move them before deleting it.",
    "Nome vendor non valido: usare lettere, cifre, '-' e '_'.":
        "Invalid vendor name: use letters, digits, '-' and '_'.",
    "'{}' è già riconosciuto dall'applicazione.":
        "'{}' is already recognized by the application.",
    "Vendor non trovato.":
        "Vendor not found.",
    "Vendor di sistema non eliminabile.":
        "A system vendor cannot be deleted.",
    "Chiave categoria non valida.":
        "Invalid category key.",
    "Categoria di sistema o inesistente.":
        "System category, or category that does not exist.",
    "Sottocategoria non trovata.":
        "Subcategory not found.",
    "Aggiornamento non valido.":
        "Invalid update.",
    "Nessun dispositivo scoperto da analizzare.":
        "No discovered device to analyse.",
    "Nessun vendor con piu' di un modello nel catalogo.":
        "No vendor with more than one model in the catalogue.",
    "Serve un utente senza restrizioni di sede.":
        "A user with no location restrictions is required.",
    "Modelli non presenti nel catalogo.":
        "Models not in the catalogue.",
    "Vendor usato da {} apparati: cambia il loro vendor prima di eliminarlo.":
        "Vendor used by {} devices: change their vendor before deleting it.",
    "Mirror offsite non configurato.":
        "Offsite mirror not configured.",
    "Dispositivo non presente in inventario":
        "Device not in inventory",
    "Comando non consentito per motivi di sicurezza (in blacklist).":
        "Command not allowed for security reasons (blacklisted).",
    "Nessun comando fornito.":
        "No command given.",
    "Nessun dispositivo selezionato.":
        "No device selected.",
    "Job '{}' non trovato.":
        "Job '{}' not found.",
    "Comando non consentito per motivi di sicurezza: '{}'.":
        "Command not allowed for security reasons: '{}'.",
    "IP non valido: {}":
        "Invalid IP: {}",
    "Comando accodato per la sede agent; esito non ancora disponibile (consulta /api/command-jobs/{job_id}).":
        "Command queued for the agent location; result not available yet (see /api/command-jobs/{job_id}).",
    "Versione non trovata.":
        "Version not found.",
    "Tenant non consentito.":
        "Tenant not allowed.",
    "Apparato {} non appartiene al tenant '{}'.":
        "Device {} does not belong to tenant '{}'.",
    "Nessuna configurazione archiviata.":
        "No archived configuration.",
    "Seleziona un tenant.":
        "Select a tenant.",
    "Modalita' air-gap attiva: usa l'importazione di un pacchetto firmato.":
        "Air-gap mode active: import a signed bundle instead.",
    "Solo gli amministratori possono registrare una nuova chiave di firma.":
        "Only administrators can register a new signing key.",
    "Chiave '{}' non trovata.":
        "Key '{}' not found.",
    "Errore sincronizzazione feed CISA: {}":
        "CISA feed sync error: {}",
    "Errore connessione NVD: {}":
        "NVD connection error: {}",
    "Operazione riservata ad amministratori senza limiti di tenant.":
        "Reserved to administrators without tenant limits.",
    "{} esiste in piu' tenant ({}). Specificare il tenant.":
        "{} exists in more than one tenant ({}). Specify the tenant.",
    "Funzionalita' non abilitata per questo utente.":
        "Feature not enabled for this user.",
    "Apparato {} non in inventario.":
        "Device {} not in inventory.",
    "Parametro switch obbligatorio":
        "Parameter switch required",
    "contatori non disponibili: {}":
        "counters not available: {}",
    "Evento {} non trovato o non accessibile.":
        "Event {} not found or not accessible.",
    "Indirizzo condiviso con un altro tenant: operazione riservata ad amministratori senza limiti di tenant.":
        "Address shared with another tenant: reserved to administrators without tenant limits.",
    "Nessun target FortiGate configurato per {}.":
        "No FortiGate target configured for {}.",
    "Dispositivo non trovato.":
        "Device not found.",
    "Vendor da rilevare: usa Verifica connessione o sceglilo.":
        "Vendor still to detect: use Test connection or pick it.",
    "Sonda '{}' inesistente":
        "Probe '{}' does not exist",
    "Dispositivo salvato":
        "Device saved",
    "La verifica parte dal server centrale: un apparato dietro una sonda si controlla al primo triage.":
        "The test starts from the central server: a device behind a probe is checked at its first triage.",
    "Identita' non trovata.":
        "Identity not found.",
    "Dispositivo non trovato in inventario.":
        "Device not found in inventory.",
    "Sede '{}' inesistente.":
        "Location '{}' does not exist.",
    "Sede '{}' inesistente o non appartenente al gruppo '{}'.":
        "Location '{}' does not exist or does not belong to group '{}'.",
    "Dispositivo {} già in inventario.":
        "Device {} already in inventory.",
    "Gruppo '{}' non esiste. Crealo prima.":
        "Group '{}' does not exist. Create it first.",
    "Nuova sede obbligatoria.":
        "New location required.",
    "Dispositivo spostato in '{}'":
        "Device moved to '{}'",
    "Sonda '{}' non esiste.":
        "Probe '{}' does not exist.",
    "Dispositivo spostato nella sonda '{}'":
        "Device moved to probe '{}'",
    "Evento non trovato.":
        "Event not found.",
    "Dispositivo {} non trovato nel tenant '{}'.":
        "Device {} not found in tenant '{}'.",
    "Nessun dispositivo idoneo per la scansione MAC.":
        "No device suitable for the MAC scan.",
    "Parametro mac obbligatorio":
        "Parameter mac required",
    "Formato di parsing non valido.":
        "Invalid parsing format.",
    "Il comando deve essere di sola lettura (show/display/get).":
        "The command must be read-only (show/display/get).",
    "Device '{}' non trovato o non consentito.":
        "Device '{}' not found or not allowed.",
    "Azione non valida. Utilizzare 'shutdown' o 'no-shutdown'.":
        "Invalid action. Use 'shutdown' or 'no-shutdown'.",
    "'{}' va verso '{}': e' un uplink, non una porta d'accesso. Spegnerla staccherebbe tutto quello che ci sta dietro.":
        "'{}' goes to '{}': it is an uplink, not an access port. Shutting it down would disconnect everything behind it.",
    "client_mac obbligatorio per lo spegnimento: senza il MAC non si puo' verificare che la porta sia ancora quella di quel client.":
        "client_mac is required to shut a port down: without the MAC there is no way to check that the port still belongs to that client.",
    "Config vuota: niente da caricare.":
        "Empty config: nothing to upload.",
    "Vendor '{}' non supportato.":
        "Vendor '{}' not supported.",
    "Sonda '{}' inesistente.":
        "Probe '{}' does not exist.",
    "{} e' gia' in inventario come dispositivo raggiungibile: il prossimo triage sovrascriverebbe la config caricata.":
        "{} is already in inventory as a reachable device: the next triage would overwrite the uploaded config.",
    "Codice di autorizzazione non valido o scaduto.":
        "Invalid or expired authorization code.",
    "Accesso MCP revocato o non valido.":
        "MCP access revoked or invalid.",
    "Accesso MCP non trovato.":
        "MCP access not found.",
    "Nessun indirizzo email configurato nel profilo utente.":
        "No email address configured in the user profile.",
    "Regola non trovata.":
        "Rule not found.",
    "Nessun destinatario specificato.":
        "No recipient given.",
    "Severità non valida: {}":
        "Invalid severity: {}",
    "Modalità deve essere 'immediate' o 'digest'":
        "Mode must be 'immediate' or 'digest'",
    "Intervallo digest non valido. Valori ammessi: {}":
        "Invalid digest interval. Allowed values: {}",
    "Da 1 a 20 destinatari per regola":
        "From 1 to 20 recipients per rule",
    "Tipo evento non valido: {}":
        "Invalid event type: {}",
    "Formato orario non valido: atteso HH:MM":
        "Invalid time format: HH:MM expected",
    "Indirizzo email non valido: '{}'":
        "Invalid email address: '{}'",
    "tenant e device_ip sono richiesti.":
        "tenant and device_ip are required.",
    "La fine della finestra precede l'inizio.":
        "The window ends before it starts.",
    "'{}' non valido.":
        "'{}' not valid.",
    "Analisi flussi e regole non supportata per configurazioni '{}'. Vendor supportati: {}.":
        "Flow and rule analysis not supported for '{}' configurations. Supported vendors: {}.",
    "Impronta non piu' valida per questo bastione: ripetere il test.":
        "Fingerprint no longer valid for this bastion: run the test again.",
    "Sonda non trovata.":
        "Probe not found.",
    "Sonda non eliminabile o inesistente.":
        "Probe does not exist or cannot be deleted.",
    "La sonda non e' in modalita' jump.":
        "The probe is not in jump mode.",
    "Host, porta o identita' del bastione non validi.":
        "Invalid host, port or identity of the bastion.",
    "Sonda inesistente o non in modalità agent.":
        "Probe does not exist or is not in agent mode.",
    "Il relay comandi è disponibile solo per sedi in modalità agent.":
        "The command relay is available only for locations in agent mode.",
    "IP non valido.":
        "Invalid IP.",
    "Dispositivo '{}' non fra le sedi consentite.":
        "Device '{}' not among the allowed locations.",
    "Job non trovato.":
        "Job not found.",
    "Gestione agente disponibile solo per sedi in modalità agent.":
        "Agent management available only for locations in agent mode.",
    "Gestione flusso disponibile solo per sedi in modalità agent.":
        "Flow management available only for locations in agent mode.",
    "{} e' gia' in inventario: il wizard day-0 riscrive policy, rotte e indirizzi e non va usato su un apparato gia' gestito.":
        "{} is already in inventory: the day-0 wizard rewrites policies, routes and addresses and must not be used on a device already managed.",
    "Nome, username e password sono obbligatori per nuove identita'.":
        "Name, username and password are required for a new identity.",
    "Nome e username sono obbligatori.":
        "Name and username are required.",
    "identity_id nel body e nel percorso non coincidono.":
        "identity_id in the body and in the path do not match.",
    "admin_user e' obbligatorio: senza utente locale il device rifiuta il login su console e SSH.":
        "admin_user is required: without a local user the device refuses sign-in on console and SSH.",
    "admin_password e' obbligatoria per admin_user.":
        "admin_password is required for admin_user.",
    "snmpv3 richiede auth_pass e priv_pass: i default storici erano credenziali note.":
        "snmpv3 needs auth_pass and priv_pass: the old defaults were publicly known credentials.",
    "Protocollo '{}' non valido (usa tcp, udp, icmp, ip).":
        "Invalid protocol '{}' (use tcp, udp, icmp, ip).",
    "{} non e' fra gli apparati selezionati e interrogabili.":
        "{} is not among the devices selected and available for queries.",
    "'{}' non e' un indirizzo IPv4 valido.":
        "'{}' is not a valid IPv4 address.",
    "{} esiste in piu' tenant ({}): restringere la selezione a uno solo.":
        "{} exists in more than one tenant ({}): narrow the selection to one.",
    "Rete non dichiarata su una sede delle tue organizzazioni: aggiungi la subnet alla sede prima di scansionarla.":
        "Network not declared on any location of your organizations: add the subnet to the location before scanning it.",
    "Sito jump: la scansione ICMP non e' possibile.":
        "Jump site: an ICMP scan is not possible.",
    "Host '{}' non valido o non disponibile sulla LAN.":
        "Host '{}' not valid or not available on the LAN.",
    "Modalita' TLS non valida: {}.":
        "Invalid TLS mode: {}.",
    "Ruolo predefinito non valido.":
        "Invalid default role.",
    "L'URL dell'issuer deve usare HTTPS.":
        "The issuer URL must use HTTPS.",
    "Per attivare il Single Sign-On servono issuer URL e client ID.":
        "Turning on Single Sign-On needs an issuer URL and a client ID.",
    "Controllo disponibile solo per l'installazione da installer Windows.":
        "Check available only for an installation made with the Windows installer.",
    "Scrivere RESET per confermare.":
        "Type RESET to confirm.",
    "Tenant non trovato.":
        "Tenant not found.",
    "La mappa non ha apparati da disporre.":
        "The map has no devices to arrange.",
    "Chiavi non ammesse: {}":
        "Keys not allowed: {}",
    "Sede non consentita.":
        "Location not allowed.",
    "Direzione non inviata: {}. Indica gli apparati per tipo o selezionali sulla mappa.":
        "Direction not sent: {}. Name the devices by type or select them on the map.",
    "Dati della mappa non anonimi: invio bloccato.":
        "Map data not anonymous: sending blocked.",
    "Risposta AI non utilizzabile: {}":
        "Unusable AI answer: {}",
    "Pianificazione non trovata.":
        "Schedule not found.",
    "Dispositivo {} non trovato in inventario.":
        "Device {} not found in inventory.",
    "Conferma scaduta: riavvia il triage.":
        "Confirmation expired: start the triage again.",
    "Non hai i permessi per visualizzare lo storico di questa pianificazione.":
        "You do not have permission to see the history of this schedule.",
    "Scansione già in corso":
        "Scan already running",
    "Non hai i permessi per eseguire triage su tutti i tenant.":
        "You do not have permission to run a triage on all tenants.",
    "Credenziali dell'identita' '{}' non decifrabili (la chiave secret.key e' cambiata): reinserisci password ed enable secret nell'identita'.":
        "Credentials of identity '{}' cannot be decrypted (the secret.key key has changed): enter password and enable secret again in the identity.",
    "DPAPI non disponibile su piattaforme non-Windows.":
        "DPAPI not available on platforms other than Windows.",
    "CryptProtectData ha restituito un errore.":
        "CryptProtectData returned an error.",
    "CryptUnprotectData ha restituito un errore.":
        "CryptUnprotectData returned an error.",
    "{} e' stata cifrata da un altro account Windows e questo processo non puo' leggerla. Avvia SentinelNet una volta con l'account che l'ha creata (la chiave viene convertita e da quel momento la legge anche il servizio), oppure, se non ci sono ancora apparati salvati, cancella secret.key e jwt_secret.key dalla cartella dati.":
        "{} was encrypted by another Windows account and this process cannot read it. Start SentinelNet once with the account that created it (the key is converted and from then on the service can read it too) or, if no device is saved yet, delete secret.key and jwt_secret.key from the data folder.",
    "Il file della chiave JWT è vuoto.":
        "The JWT key file is empty.",
    "Impossibile caricare la chiave segreta JWT da '{}': {}. Impostare SENTINELNET_JWT_SECRET oppure garantire l'accesso al file.":
        "Cannot load the JWT secret key from '{}': {}. Set SENTINELNET_JWT_SECRET or grant access to the file.",
    "L'IdP non ha fornito un identificativo utente utilizzabile.":
        "The IdP gave no usable user identifier.",
    "URL dell'issuer non configurato.":
        "Issuer URL not configured.",
    "Scambio del codice rifiutato dall'IdP (HTTP {}).":
        "Code exchange refused by the IdP (HTTP {}).",
    "L'IdP non ha restituito un id_token.":
        "The IdP returned no id_token.",
    "Nonce non corrispondente: possibile replay del login.":
        "Nonce mismatch: possible replay of the sign-in.",
    "Richiesta del token fallita: {}":
        "Token request failed: {}",
    "Risposta del token endpoint non valida.":
        "Invalid answer from the token endpoint.",
    "id_token non valido: {}":
        "Invalid id_token: {}",
    "Verifica dell'id_token non riuscita: {}":
        "Checking the id_token failed: {}",
    "Il file utenti e' vuoto: archivio account da ripristinare.":
        "The user file is empty: account store to be restored.",
    "Il file utenti ha un formato inatteso.":
        "The user file has an unexpected format.",
    "Il file utenti e' corrotto: {}":
        "The user file is corrupt: {}",
    "Il file utenti non e' leggibile: {}":
        "The user file cannot be read: {}",
    "{}: '{}' deve essere una lista di subnet.":
        "{}: '{}' must be a list of subnets.",
    "{}: subnet non valida in '{}': {}":
        "{}: invalid subnet in '{}': {}",
    "{}: JSON non valido: {}":
        "{}: invalid JSON: {}",
    "Il nome dell'area è obbligatorio.":
        "The area name is required.",
    "Il nome dell'area non può contenere «/», «›» o «>»: separano i livelli nel CSV.":
        "The area name cannot contain «/», «›» or «>»: they separate the levels in the CSV.",
    "Tipo di area non valido: {}":
        "Invalid area type: {}",
    "Esiste già un'area «{}» qui.":
        "An area «{}» already exists here.",
    "Un'area non può stare dentro se stessa.":
        "An area cannot be inside itself.",
    "L'area che la contiene non esiste in questa sede.":
        "The area that contains it does not exist in this location.",
    "«{}» esiste già al livello superiore: rinominala prima.":
        "«{}» already exists one level up: rename it first.",
    "Alcuni apparati non sono in inventario.":
        "Some devices are not in inventory.",
    "Un apparato può stare solo in un'area della propria sede.":
        "A device can only be in an area of its own location.",
    "La sede di partenza non ha aree da copiare.":
        "The source location has no areas to copy.",
    "Il riferimento (ref) dell'item e' obbligatorio":
        "The reference (ref) of the item is required",
    "Gravita' '{}' non valida":
        "Invalid severity '{}'",
    "Nessun campo da aggiornare":
        "No field to update",
    "Template audit {} non trovato":
        "Audit template {} not found",
    "Stato non valido: {}":
        "Invalid status: {}",
    "Gravita non valida: {}":
        "Invalid severity: {}",
    "Tipo evidenza non valido: {}":
        "Invalid evidence type: {}",
    "Engagement {} non trovato":
        "Engagement {} not found",
    "Impossibile inserire il template audit v1":
        "Cannot insert the v1 audit template",
    "Esiste gia' un item con riferimento '{}'":
        "An item with reference '{}' already exists",
    "Item '{}' non trovato nel template {}":
        "Item '{}' not found in template {}",
    "Item '{}' gia' valutato negli audit di: {}. Eliminarlo cancellerebbe valutazioni gia' raccolte.":
        "Item '{}' already evaluated in the audits of: {}. Deleting it would erase evaluations already collected.",
    "Item {} non trovato nell'engagement {}":
        "Item {} not found in engagement {}",
    "Il preset non aggiunge nulla a questo modello.":
        "The preset adds nothing to this model.",
    "Nessuna modifica da aggiungere.":
        "No change to add.",
    "Nessuna bozza aperta.":
        "No open draft.",
    "Il modello è cambiato dopo la bozza: revisione {} → {}.":
        "The model changed after the draft: revision {} → {}.",
    "C'è già una bozza aperta: applicala o scartala prima del ripristino.":
        "There is already an open draft: apply or discard it before restoring.",
    "Il modello è già uguale alla revisione {}.":
        "The model already equals revision {}.",
    "La sede '{}' contiene {} apparati: spostali o eliminali prima.":
        "Location '{}' contains {} devices: move or delete them first.",
    "L'assistente non ha prodotto una bozza valida: {}":
        "The assistant produced no valid draft: {}",
    "la risposta non è un oggetto JSON con una lista \"ops\"":
        "the answer is not a JSON object with an \"ops\" list",
    "Descrivi la rete: il testo è vuoto.":
        "Describe the network: the text is empty.",
    "operazione {}: non è un oggetto":
        "operation {}: not an object",
    "nessun campo da modificare":
        "no field to change",
    "Il numero di sedi va da 1 a {}.":
        "The number of locations goes from 1 to {}.",
    "sede '{}' inesistente in questa organizzazione":
        "location '{}' does not exist in this organization",
    "il nome della sede è obbligatorio":
        "the location name is required",
    "nome della sede troppo lungo: massimo {} caratteri":
        "location name too long: at most {} characters",
    "ruolo non valido: {}":
        "invalid role: {}",
    "IP da controllare già usato da un altro collegamento: {}":
        "IP to check already used by another link: {}",
    "riferimento non valido: {}":
        "invalid reference: {}",
    "id non valido: {}":
        "invalid id: {}",
    "sonda '{}' inesistente":
        "probe '{}' does not exist",
    "IP da controllare non valido: {}":
        "invalid IP to check: {}",
    "un collegamento unisce due sedi diverse":
        "a link joins two different locations",
    "tipo di collegamento non valido: {}":
        "invalid link type: {}",
    "collegamento già presente":
        "link already present",
    "gateway non valido: {}":
        "invalid gateway: {}",
    "sede in modalita' agent: il centrale non raggiunge l'apparato":
        "location in agent mode: the central node does not reach the device",
    "solo testo CLI: tunnel non leggibili":
        "CLI text only: tunnels cannot be read",
    "Un certificato esiste gia'. Rimuovi o archivia {} e {} prima di generarne uno nuovo.":
        "A certificate already exists. Remove or archive {} and {} before generating a new one.",
    "Indirizzo IPv4 non valido.":
        "Invalid IPv4 address.",
    "Host non valido: usare un indirizzo IPv4 o un nome DNS.":
        "Invalid host: use an IPv4 address or a DNS name.",
    "Nessun primo hop (gateway) rilevato da traceroute verso {}":
        "No first hop (gateway) found by traceroute to {}",
    "indirizzo mai osservato e non compreso in nessuna subnet dichiarata delle sedi":
        "address never seen and not inside any declared subnet of the locations",
    "{} FortiGate in {} e il gateway del client ({}) non è fra loro: impossibile dire quale sia sul percorso":
        "{} FortiGates in {} and the client's gateway ({}) is not among them: cannot tell which one is on the path",
    "sede '{}' in modalita' agent: richiesta accodata, l'agente la eseguira' al prossimo poll (max ~60s). Rilancia la diagnosi fra poco.":
        "location '{}' in agent mode: request queued, the agent runs it at its next poll (max ~60s). Run the diagnosis again shortly.",
    "nessun binding ARP noto per questo IP: serve una scansione ARP del gateway che ruota la VLAN di questo client, oppure cerca per MAC — la posizione fisica si ricava dalla sola MAC table":
        "no known ARP binding for this IP: run an ARP scan of the gateway that routes this client's VLAN, or search by MAC — the physical position comes from the MAC table alone",
    "Target non specificato":
        "Target not given",
    "'{}' non e' un indirizzo IP valido":
        "'{}' is not a valid IP address",
    "'{}' non risulta in nessuna sede del tuo profilo: non c'è un binding ARP osservato né una subnet dichiarata che lo contenga":
        "'{}' is not in any location of your profile: there is neither an observed ARP binding nor a declared subnet that contains it",
    "nessuno snapshot SNMP recente per {}:{} (SNMP non configurato su questo apparato?)":
        "no recent SNMP snapshot for {}:{} (is SNMP not configured on this device?)",
    "VLAN della porta sconosciuta":
        "VLAN of the port unknown",
    "nessun backup di configurazione per {}":
        "no configuration backup for {}",
    "nessuna interfaccia in modo trunk nella config":
        "no interface in trunk mode in the config",
    "posizione fisica sconosciuta: niente porta da esaminare":
        "physical position unknown: no port to examine",
    "switch di accesso sconosciuto":
        "access switch unknown",
    "la porta è stata spostata di VLAN dopo l'ultima scansione MAC: rilancia una MAC scan per riallineare la Client Map":
        "the port changed VLAN after the last MAC scan: run a MAC scan again to realign the Client Map",
    "nessun FortiGate con token API in {}: quelli configurati stanno altrove e non governano questo client":
        "no FortiGate with an API token in {}: the configured ones are elsewhere and do not govern this client",
    "l'agente ha risposto con un errore: {}":
        "the agent answered with an error: {}",
    "sede '{}' in modalita' agent: il centrale non raggiunge questo apparato in REST diretta":
        "location '{}' in agent mode: the central node does not reach this device over direct REST",
    "il firewall che fronteggia la destinazione non e' fra i target configurati: la sua policy non e' verificabile":
        "the firewall in front of the destination is not among the configured targets: its policy cannot be checked",
    "IP del client sconosciuto":
        "Client IP unknown",
    "posizione del client sconosciuta: nessun binding noto per questo MAC":
        "client position unknown: no known binding for this MAC",
    "il client non risulta su {} ma su {}: rilancia la diagnosi":
        "the client is not on {} but on {}: run the diagnosis again",
    "età della posizione non determinabile: rilancia una scansione MAC prima di agire":
        "age of the position cannot be determined: run a MAC scan before acting",
    "posizione vecchia di {}s (soglia {}s): rilancia una scansione MAC prima di agire":
        "position {}s old (limit {}s): run a MAC scan before acting",
    "MAC sconosciuto: lo storico si interroga per MAC":
        "MAC unknown: the history is searched by MAC",
    "serve un IP sorgente noto e una destinazione":
        "a known source IP and a destination are needed",
    "MAC mai visto: né un binding ARP né un avvistamento nelle MAC table raccolte. Serve una scansione MAC degli switch di accesso":
        "MAC never seen: neither an ARP binding nor a sighting in the collected MAC tables. Run a MAC scan of the access switches",
    "MAC '{}' non ha un IP ARP associato. Inserisci un indirizzo IP.":
        "MAC '{}' has no associated ARP IP. Enter an IP address.",
    "{} non risulta in modo trunk nella config di {}":
        "{} is not in trunk mode in the config of {}",
    "'{}' non e' un indirizzo IP":
        "'{}' is not an IP address",
    "posizione sconosciuta: niente da riaggiornare":
        "position unknown: nothing to refresh",
    "dato entro la soglia":
        "data within the limit",
    "riscansione non riuscita: il referto usa il dato vecchio":
        "new scan failed: the report uses the old data",
    "dopo la riscansione il client non risulta più: posizione precedente, ora storica":
        "after the new scan the client no longer appears: previous position, now historical",
    "mirror offsite non configurato: host mancante":
        "offsite mirror not configured: host missing",
    "git non e' installato su questo host: il mirror di ridondanza non puo' essere attivato.":
        "git is not installed on this host: the redundancy mirror cannot be turned on.",
    "La release {} non contiene un installer SentinelNet-Setup-X.Y.Z.exe.":
        "Release {} contains no SentinelNet-Setup-X.Y.Z.exe installer.",
    "La release non dichiara un'impronta SHA-256 per l'installer: scaricalo a mano dalla pagina delle release.":
        "The release declares no SHA-256 fingerprint for the installer: download it by hand from the releases page.",
    "L'impronta dell'installer scaricato non corrisponde a quella dichiarata da GitHub: file scartato, nessuna esecuzione.":
        "The fingerprint of the downloaded installer does not match the one declared by GitHub: file discarded, nothing was run.",
    "Aggiornamento dell'eseguibile disponibile solo su Windows.":
        "Updating the executable is available only on Windows.",
    "Aggiornamento automatico disponibile solo con il servizio Windows installato: l'installer scrive in Program Files e servono privilegi che questa istanza non ha. Scarica l'installer dalla pagina delle release e lancialo a mano, oppure reinstalla spuntando \"Esegui SentinelNet come servizio Windows\".":
        "Automatic update is available only with the Windows service installed: the installer writes to Program Files and needs privileges this instance does not have. Download the installer from the releases page and run it by hand, or reinstall with \"Run SentinelNet as a Windows service\" ticked.",
    "Impossibile contattare GitHub: {}":
        "Cannot reach GitHub: {}",
    "Risposta di GitHub non leggibile: {}":
        "Unreadable answer from GitHub: {}",
    "URL dell'installer inatteso: non e' GitHub.":
        "Unexpected installer URL: it is not GitHub.",
    "Installer piu' grande del previsto: interrotto.":
        "Installer larger than expected: stopped.",
    "risposta non interpretabile":
        "answer cannot be interpreted",
    "Nessun token API configurato per {}.":
        "No API token configured for {}.",
    "REST API {}: token non valido o scaduto (401). Verificare anche i trusted host dell'api-user.":
        "REST API {}: invalid or expired token (401). Check the trusted hosts of the api-user too.",
    "REST API {}: accesso negato (403), profilo accprofile dell'api-user insufficiente.":
        "REST API {}: access denied (403), the accprofile of the api-user is not enough.",
    "Protocollo '{}' non riconosciuto.":
        "Protocol '{}' not recognized.",
    "REST API {} non raggiungibile: certificato TLS non attendibile ({}). Il FortiGate usa probabilmente un certificato self-signed: disabilitare 'Verifica certificato TLS' nella configurazione del token oppure installare un certificato attendibile sul FortiGate.":
        "REST API {} not reachable: TLS certificate not trusted ({}). The FortiGate probably uses a self-signed certificate: turn off 'Verify TLS certificate' in the token configuration or install a trusted certificate on the FortiGate.",
    "REST API {} non raggiungibile: {}":
        "REST API {} not reachable: {}",
    "firewall/address disponibile solo via REST API: {}":
        "firewall/address available only over the REST API: {}",
    "firewall/policy (slim) disponibile solo via REST API: {}":
        "firewall/policy (slim) available only over the REST API: {}",
    "firewall.service/custom disponibile solo via REST API: {}":
        "firewall.service/custom available only over the REST API: {}",
    "policy-lookup richiede l'interfaccia di ingresso e non è deducibile da una rotta verso {}: indicarla.":
        "policy-lookup needs the ingress interface and it cannot be derived from a route to {}: name it.",
    "policy-lookup disponibile solo via REST API: {}":
        "policy-lookup available only over the REST API: {}",
    "'{}' non è un indirizzo IP valido.":
        "'{}' is not a valid IP address.",
    "tabella di routing disponibile solo via REST API: {}":
        "routing table available only over the REST API: {}",
    "Troppe porte di servizio (max {}).":
        "Too many service ports (max {}).",
    "Trasporti non validi: atteso un oggetto protocollo→porta.":
        "Invalid transports: a protocol→port object is expected.",
    "Il trasporto 'manual' non si combina con altri protocolli.":
        "The 'manual' transport cannot be combined with other protocols.",
    "File CSV vuoto.":
        "Empty CSV file.",
    "Colonna IP non trovata. Intestazioni lette: {}. La prima riga deve contenere i nomi delle colonne, almeno 'IP'.":
        "IP column not found. Headers read: {}. The first row must hold the column names, at least 'IP'.",
    "Porta di servizio non valida: '{}'.":
        "Invalid service port: '{}'.",
    "Protocollo di trasporto non supportato: '{}'.":
        "Unsupported transport protocol: '{}'.",
    "Porta non valida per il protocollo '{}': {}.":
        "Invalid port for protocol '{}': {}.",
    "Porta SSH non valida: {}":
        "Invalid SSH port: {}",
    "La sede è obbligatoria per un nuovo dispositivo.":
        "The location is required for a new device.",
    "Ruolo non valido: {}":
        "Invalid role: {}",
    "Il nome della sede è obbligatorio.":
        "The location name is required.",
    "La sede contiene {} apparati: spostali o eliminali prima.":
        "The location contains {} devices: move or delete them first.",
    "Subnet non valida: {}":
        "Invalid subnet: {}",
    "Autenticazione SMTP richiesta ma TLS disabilitato: impostare STARTTLS oppure SSL.":
        "SMTP authentication requested but TLS disabled: set STARTTLS or SSL.",
    "Servizio SMTP non configurato o disabilitato.":
        "SMTP service not configured or disabled.",
    "Indirizzo mittente (from) non configurato.":
        "Sender address (from) not configured.",
    "Indirizzo destinatario non valido: '{}'.":
        "Invalid recipient address: '{}'.",
    "Il server SMTP non offre STARTTLS: connessione rifiutata.":
        "The SMTP server does not offer STARTTLS: connection refused.",
    "Criticita' processo non valida: '{}'. Valori ammessi: {}.":
        "Invalid process criticality: '{}'. Allowed values: {}.",
    "Finestra di manutenzione troppo lunga (max {} caratteri).":
        "Maintenance window too long (max {} characters).",
    "Chiave pubblica non Ed25519.":
        "Public key is not Ed25519.",
    "Chiave pubblica mancante.":
        "Public key missing.",
    "Formato bundle non riconosciuto.":
        "Bundle format not recognized.",
    "Versione bundle non supportata: {}.":
        "Unsupported bundle version: {}.",
    "Integrita' compromessa: SHA-256 del payload non corrisponde.":
        "Integrity compromised: the SHA-256 of the payload does not match.",
    "Chiave pubblica di verifica non valida.":
        "Invalid public verification key.",
    "Chiave pubblica non valida: {}":
        "Invalid public key: {}",
    "Firma digitale Ed25519 non valida.":
        "Invalid Ed25519 digital signature.",
    "Errore verifica firma: {}":
        "Signature check error: {}",
    "Chiave privata di firma non valida.":
        "Invalid private signing key.",
    "Chiave di firma '{}' non attendibile. Registrare la chiave pubblica o abilitare trust esplicito.":
        "Signing key '{}' not trusted. Register the public key or turn on explicit trust.",
    "Chiave pubblica assente nel bundle.":
        "Public key missing from the bundle.",
    "Key ID incoerente con la chiave pubblica allegata.":
        "Key ID does not match the attached public key.",
    "nessuna configurazione policy/ACL disponibile":
        "no policy/ACL configuration available",
    "nessun dato policy/ACL":
        "no policy/ACL data",
    "IP sorgente non specificato: policy/ACL non valutabile":
        "Source IP not given: policy/ACL cannot be evaluated",
    "nessun backup disponibile per valutare le ACL":
        "no backup available to evaluate the ACLs",
    "Nome di interfaccia non valido: {}":
        "Invalid interface name: {}",
    "Bounce non supportato per '{}': la sintassi di questo vendor non è verificata e indovinarla su un apparato in produzione non è accettabile.":
        "Bounce not supported for '{}': the syntax of this vendor is not verified, and guessing it on a production device is not acceptable.",
    "Un sito 'jump' richiede jump_host.":
        "A 'jump' site needs jump_host.",
    "Un sito 'jump' richiede jump_identity.":
        "A 'jump' site needs jump_identity.",
    "jump_port non valida.":
        "invalid jump_port.",
    "Il nome del sito è obbligatorio.":
        "The site name is required.",
    "Modalità non valida: {}":
        "Invalid mode: {}",
    "Tipo di job non valido: {}":
        "Invalid job type: {}",
    "formato non valido":
        "invalid format",
    "Percorso REST non consentito nel relay: {}. Consentiti (sola lettura): {}":
        "REST path not allowed in the relay: {}. Allowed (read-only): {}",
    "Job REST: 'command' deve essere un JSON valido.":
        "REST job: 'command' must be valid JSON.",
    "Livello Purdue non valido: {}":
        "Invalid Purdue level: {}",
    "Formato VLAN OT non valido.":
        "Invalid OT VLAN format.",
    "VLAN OT non valida: {}":
        "Invalid OT VLAN: {}",
    "nessuna rotta nel backup":
        "no route in the backup",
    "nessun backup":
        "no backup",
    "dispositivo manuale: rotte dalla config caricata":
        "manual device: routes from the uploaded config",
    "sede in modalita' agent: il centrale non raggiunge questo apparato":
        "location in agent mode: the central node does not reach this device",
    "solo testo CLI: la tabella per questo apparato e' leggibile nella tab FortiGate":
        "CLI text only: the table of this device can be read in the FortiGate tab",
    "nessuna rotta nella risposta: switch senza routing, oppure output in un formato non riconosciuto":
        "no route in the answer: a switch without routing, or output in an unrecognized format",
    "Troppi apparati in un segmento.":
        "Too many devices in a segment.",
    "Nome del segmento obbligatorio (massimo 60 caratteri).":
        "Segment name required (at most 60 characters).",
    "Colore non valido: {}":
        "Invalid colour: {}",
    "Una zona ha al massimo 2 core.":
        "A zone has at most 2 cores.",
    "Collegamento non valido.":
        "Invalid link.",
    "Decisione non valida: {}":
        "Invalid decision: {}",
    "Avvio del processo esterno fallito (Win32_Process.Create: {}): {}":
        "Starting the external process failed (Win32_Process.Create: {}): {}",
    "L'applicazione non e' gestita da un supervisore: un riavvio la spegnerebbe soltanto. Riavviala da systemd o dal gestore servizi di Windows.":
        "The application is not run by a supervisor: a restart would only shut it down. Restart it from systemd or from the Windows service manager.",
    "Installazione '{}': non c'e' ne' un repository git da cui aggiornare ne' un installer da cui ripartire. Reinstalla da sorgenti, oppure usa l'installer per Windows.":
        "Installation '{}': there is neither a git repository to update from nor an installer to start from. Reinstall from source, or use the Windows installer.",
    "L'applicazione non e' gestita da un supervisore: l'aggiornamento non potrebbe essere applicato.":
        "The application is not run by a supervisor: the update could not be applied.",
    "Dipendenze non installate, riavvio annullato (resta in esecuzione la versione precedente, che funziona):\n{}":
        "Dependencies not installed, restart cancelled (the previous version, which works, keeps running):\n{}",
    "Avvio del processo esterno fallito: {}":
        "Starting the external process failed: {}",
    "sudo ha rifiutato il comando di riavvio: {}":
        "sudo refused the restart command: {}",
    "git non disponibile: {}":
        "git not available: {}",
    "Riavvio non disponibile: {}":
        "Restart not available: {}",
    "Snapshot non confrontabili: schema {} contro {}.":
        "Snapshots cannot be compared: schema {} against {}.",
    "Snapshot di tenant diversi.":
        "Snapshots of different tenants.",
    "Tenant non specificato":
        "Tenant not given",
    "Il nome della pianificazione è obbligatorio.":
        "The schedule name is required.",
    "Il tenant (sede) è obbligatorio.":
        "The tenant (location) is required.",
    "Triage avviato per {} apparati diretti ({} remoti).":
        "Triage started for {} direct devices ({} remote).",
    "Non hai i permessi per il tenant '{}'.":
        "You do not have permission for tenant '{}'.",
    "Il campo 'devices' deve essere una lista di IP.":
        "The 'devices' field must be a list of IPs.",
    "Permesso negato per modificare questa pianificazione.":
        "Permission denied to change this schedule.",
    "Permesso negato per eliminare questa pianificazione.":
        "Permission denied to delete this schedule.",
    "Dispositivo {} non presente in inventario.":
        "Device {} not in inventory.",
    "Dispositivo {} appartiene al gruppo '{}', non '{}'.":
        "Device {} belongs to group '{}', not '{}'.",
    "Dispositivo {} fuori dallo scope consentito.":
        "Device {} outside the allowed scope.",
    "Triage già in corso, esecuzione rimandata.":
        "Triage already running, run postponed.",
    "Utente '{}' disabilitato.":
        "User '{}' disabled.",
    "Id di tab non valido: {}":
        "Invalid tab id: {}",
    "nessun apparato del tenant '{}' ha un'interfaccia L3 per la VLAN {}":
        "no device of tenant '{}' has an L3 interface for VLAN {}",
    "tenant del client sconosciuto: senza confine la ricerca potrebbe restituire l'apparato di un'altra rete":
        "client tenant unknown: without a boundary the search could return a device of another network",
    "{} apparati instradano la VLAN {} e nessuno e' distinguibile dall'indirizzo del client: quale sia il suo gateway non si puo' dire":
        "{} devices route VLAN {} and none can be told apart by the client's address: which one is its gateway cannot be said",
    "nessuna interfaccia L3 trovata per la VLAN {}, ma {} apparati del tenant sono senza backup ({}): la risposta e' ignota, non 'nessuna rotta'":
        "no L3 interface found for VLAN {}, but {} devices of the tenant have no backup ({}): the answer is unknown, not 'no route'",
    "MAC address non valido: '{}'":
        "Invalid MAC address: '{}'",
    "Il servizio '{}' richiede un MAC address.":
        "Service '{}' needs a MAC address.",
    "{} Anteprima conversione {} -> {} — SentinelNet Config Converter\n{} {} elementi mappati, {} non mappati (vedi elenco 'unmapped').\n":
        "{} Conversion preview {} -> {} — SentinelNet Config Converter\n{} {} items mapped, {} not mapped (see the 'unmapped' list).\n",
    "interfaccia in uscita FortiOS '{}' non riportata (PAN-OS usa il virtual-router)":
        "FortiOS egress interface '{}' not carried over (PAN-OS uses the virtual router)",
    "regola NAT associata rilevata: source-translation non riportata, verificare manualmente":
        "associated NAT rule found: source translation not carried over, check by hand",
    "descrizione riportata come commento separato (PAN-OS non ha description sull'interfaccia L3)":
        "description carried over as a separate comment (PAN-OS has no description on an L3 interface)",
    "VLAN assenti dal running-config (VTP): il Catalyst 1200 non supporta VTP, vanno create localmente":
        "VLANs missing from the running-config (VTP): the Catalyst 1200 does not support VTP, create them locally",
    "interfaccia '{}' non riconosciuta":
        "interface '{}' not recognized",
    "'{}': porta uplink, la numerazione dipende dal modello C1200 (4G/4X): assegnarla a mano":
        "'{}': uplink port, the numbering depends on the C1200 model (4G/4X): assign it by hand",
    "blocco senza configurazione traducibile":
        "block with no configuration that can be translated",
    "hostname normalizzato: il C1200 ammette solo lettere, cifre e trattini":
        "hostname normalized: the C1200 allows only letters, digits and hyphens",
    "'{}' non esiste sul C1200: usato il metodo piu' vicino ({})":
        "'{}' does not exist on the C1200: the closest method is used ({})",
    "rotta di default convertita in default-gateway (in modalita' L2 il C1200 non ha rotte statiche)":
        "default route converted to default-gateway (in L2 mode the C1200 has no static routes)",
    "ACL di restrizione non riportata: sul C1200 si indica direttamente l'IP della management station":
        "restriction ACL not carried over: on the C1200 the IP of the management station is given directly",
    "'{}': membro di stack {}, il C1200 non e' stackable":
        "'{}': member of stack {}, the C1200 is not stackable",
    "'{}': porta del modulo uplink, la numerazione dipende dal modello C1200 (4G/4X): assegnarla a mano":
        "'{}': uplink module port, the numbering depends on the C1200 model (4G/4X): assign it by hand",
    "porta routed (no switchport): sul Catalyst 1200 l'indirizzo va su una interface vlan":
        "routed port (no switchport): on the Catalyst 1200 the address goes on an interface vlan",
    "voice VLAN {}: il C1200 la configura solo a livello globale ('voice vlan id'), la porta va resa membro taggata in modalita' general":
        "voice VLAN {}: the C1200 sets it only globally ('voice vlan id'), the port must become a tagged member in general mode",
    "non convertite: {}":
        "not converted: {}",
    "hash IOS non portabile sul C1200: impostare la password in chiaro alla prima configurazione":
        "IOS hash not portable to the C1200: set the password in clear text at first configuration",
    "LACP passive non esiste sul C1200: usato 'auto' (LACP attivo)":
        "LACP passive does not exist on the C1200: 'auto' used (active LACP)",
    "nome '{}' non applicabile a un range di VLAN: assegnarlo con 'name' sotto interface vlan":
        "name '{}' cannot apply to a VLAN range: assign it with 'name' under interface vlan",
    "PAgP ({}) non esiste sul C1200: convertito in LACP 'auto', l'altro capo del link deve usare LACP":
        "PAgP ({}) does not exist on the C1200: converted to LACP 'auto', the other end of the link must use LACP",
    "switchport/STP della porta membro non riportati: sul C1200 li eredita da po{}":
        "switchport/STP of the member port not carried over: on the C1200 it inherits them from po{}",
    "BPDU guard/filter per porta non disponibile sul Catalyst 1200":
        "per-port BPDU guard/filter not available on the Catalyst 1200",
    "port-security: sul Catalyst 1200 e' 'port security' con parametri diversi, da rivedere a mano":
        "port-security: on the Catalyst 1200 it is 'port security' with different parameters, to review by hand",
    "le modifiche restano nella configurazione candidate e non sono attive":
        "the changes stay in the candidate configuration and are not active",
    "Il dispositivo che risponde su {} ha seriale {}, ma quello registrato e' {}. VPN sbagliata o dispositivo sostituito. Backup non salvato.":
        "The device answering on {} has serial {}, but the recorded one is {}. Wrong VPN or replaced device. Backup not saved.",
    "Su {} sta rispondendo il dispositivo di un'altra organizzazione con lo stesso IP, non quello di '{}'. Controlla la VPN attiva. Backup non salvato.":
        "The device answering on {} belongs to another organization with the same IP, not to '{}'. Check the active VPN. Backup not saved.",
    "{}/{} interfacce non aggregate":
        "{}/{} interfaces not aggregated",
    " Questa chiave era gia' nota per l'IP prima che fosse condiviso.":
        " This key was already known for the IP before it was shared.",
    "Il dispositivo che risponde su {} non e' quello registrato per '{}' (chiave SSH diversa: {}). VPN sbagliata o dispositivo sostituito. Nessuna credenziale inviata.":
        "The device answering on {} is not the one recorded for '{}' (different SSH key: {}). Wrong VPN or replaced device. No credentials sent.",
    "   <-- non supportato":
        "   <-- not supported",
    "porta di accesso sconosciuta (manca una MAC scan)":
        "access port unknown (a MAC scan is missing)",
    "DLR perdita di ridondanza ({}: partial fault)":
        "DLR loss of redundancy ({}: partial fault)",
    "{} perdita di ridondanza (A={}, B={})":
        "{} loss of redundancy (A={}, B={})",
    "errore nell'ultimo ciclo":
        "error in the last cycle",
    "Remoto non leggibile":
        "Remote cannot be read",
    "(blacklist disattivata per gli operatori)":
        " (blacklist turned off for operators)",
    "{}\r\n[Il dispositivo non e' stato contattato: la sessione si e' fermata al bastione. Correggi l'identita' del bastione nella scheda Sedi, non le credenziali del dispositivo in inventario.]":
        "{}\r\n[The device was not contacted: the session stopped at the bastion. Correct the bastion's identity in the Probes tab, not the device credentials in inventory.]",
    "{}\r\n[La chiave host SSH non e' quella registrata al primo collegamento. Puo' essere un apparato sostituito o riconfigurato, oppure qualcuno che si e' interposto sulla tratta. Se la sostituzione e' reale, avvia il triage dalla riga in inventario e conferma la nuova chiave.]":
        "{}\r\n[The SSH host key is not the one recorded at the first connection. It may be a replaced or reconfigured device, or someone sitting on the path. If the replacement is real, run the triage from the inventory row and confirm the new key.]",
    "{}\r\n[Nessun algoritmo in comune. L'apparato propone:\r\n{}]":
        "{}\r\n[No algorithm in common. The device offers:\r\n{}]",
    "{}\r\n[Il dispositivo ha accettato la connessione e l'ha chiusa senza presentarsi: di norma sta rifiutando nuove sessioni SSH dopo una serie di login falliti (su FortiOS admin-lockout-threshold, 60s di default). Attendi che la finestra scada, poi verifica le credenziali in inventario.]":
        "{}\r\n[The device accepted the connection and closed it without introducing itself: usually it is refusing new SSH sessions after a series of failed sign-ins (on FortiOS admin-lockout-threshold, 60s by default). Wait for the window to expire, then check the credentials in inventory.]",
    "[1/3] Risoluzione apparato e credenziali ({})...\r\n":
        "[1/3] Resolving device and credentials ({})...\r\n",
    "Sede non consentita per il tuo profilo.":
        "Location not allowed for your profile.",
    "[Errore Autenticazione] Token OTP non valido o scaduto. Connessione rifiutata.\r\n":
        "[Authentication error] Invalid or expired OTP token. Connection refused.\r\n",
    "[Errore Autenticazione] Token OTP scaduto. Connessione rifiutata.\r\n":
        "[Authentication error] OTP token expired. Connection refused.\r\n",
    "[Accesso Negato] Account non attivo.\r\n":
        "[Access denied] Account not active.\r\n",
    "[Errore] Dispositivo non trovato in inventario.\r\n":
        "[Error] Device not found in inventory.\r\n",
    "\r\n[Errore] Il dispositivo dichiara il trasporto CLI '{}': il terminale interattivo supporta solo SSH.\r\n":
        "\r\n[Error] The device declares CLI transport '{}': the interactive terminal supports SSH only.\r\n",
    "[Accesso Negato] {}\r\n":
        "[Access denied] {}\r\n",
    "\r\n[Errore Credenziali] {}\r\n":
        "\r\n[Credentials error] {}\r\n",
    "\r\n[Errore Autenticazione] Credenziali non valide per l'utente '{}'.\r\n":
        "\r\n[Authentication error] Invalid credentials for user '{}'.\r\n",
    "Inserisci la password per {}@{}: ":
        "Enter the password for {}@{}: ",
    "\r\n[Errore Connessione] {}\r\n":
        "\r\n[Connection error] {}\r\n",
    "errore agente":
        "agent error",
    "\r\n[Accesso Negato] {}\r\n":
        "\r\n[Access denied] {}\r\n",
    "\r\n[Comando bloccato] Operazione non consentita per motivi di sicurezza (in blacklist).\r\n":
        "\r\n[Command blocked] Operation not allowed for security reasons (blacklisted).\r\n",
    "Fornisce il quadro storico di vulnerabilità ed evoluzioni della rete cliente.":
        "Gives the history of vulnerabilities and changes in the customer's network.",
    "Richiedere al cliente i report degli audit passati.":
        "Ask the customer for the reports of past audits.",
    "Procurarsi le copie delle procedure di sicurezza aziendali relative alla rete":
        "Get copies of the company security procedures that concern the network",
    "La configurazione deve rispecchiare le policy formali del cliente.":
        "The configuration must follow the customer's formal policies.",
    "Procedure di sicurezza documentate e aggiornate disponibili.":
        "Documented and up-to-date security procedures available.",
    "Verificare con il responsabile IT o Security Manager.":
        "Check with the IT or security manager.",
    "Procurarsi lo schema logico di rete e le connessioni fisiche del firewall":
        "Get the logical network diagram and the physical connections of the firewall",
    "Prerequisito fondamentale per l'audit; senza di esso la valutazione è parziale.":
        "Basic prerequisite of the audit; without it the assessment is partial.",
    "Schema di rete logico e fisico completo, aggiornato e coerente.":
        "Complete, current and consistent logical and physical network diagram.",
    "Ottenere diagrammi di rete o disegni tecnici del perimetro.":
        "Get network diagrams or technical drawings of the perimeter.",
    "Identificare le connettività agli ISP e le VPN configurate sul firewall":
        "Identify the ISP connections and the VPNs configured on the firewall",
    "Evita di interrompere servizi critici e garantisce mappatura completa delle rotte/tunnel.":
        "Avoids interrupting critical services and gives a full map of routes and tunnels.",
    "Lista completa di linee WAN, backup e tunnel VPN attivi.":
        "Complete list of WAN lines, backup lines and active VPN tunnels.",
    "Controllare configurazione interfacce e rotte statiche/BGP/OSPF.":
        "Check the interface configuration and the static/BGP/OSPF routes.",
    "Apparati EOL o senza supporto espongono la rete a vulnerabilità unpatched.":
        "EOL or unsupported devices expose the network to unpatched vulnerabilities.",
    "Versione firmware supportata, contratto di manutenzione attivo e hardware non EOL.":
        "Supported firmware version, active maintenance contract and hardware not EOL.",
    "Verificare lo stato della licenza e versione OS su portale vendor.":
        "Check licence status and OS version on the vendor portal.",
    "Verificare l'accesso ai LOG (Syslog / FortiAnalyzer / Cloud)":
        "Check access to the LOGS (Syslog / FortiAnalyzer / Cloud)",
    "Senza log centralizzati e consultabili non è possibile tracciare incidenti o auditare accessi.":
        "Without central, searchable logs incidents cannot be traced nor accesses audited.",
    "Log inviati a server sicuro con retention adeguata e accessibili.":
        "Logs sent to a secure server with adequate retention, and accessible.",
    "Verificare la presenza di invio Syslog o FortiAnalyzer funzionante.":
        "Check that Syslog or FortiAnalyzer forwarding is present and works.",
    "Controllare accesso ai backup di configurazione, frequenza e consistenza":
        "Check access to configuration backups, their frequency and consistency",
    "Prerequisito critico per garantire il ripristino in caso di guasto o disastro.":
        "Critical prerequisite to guarantee recovery after a failure or a disaster.",
    "Verificare data ed esito dell'ultimo test di Disaster Recovery / Business Continuity":
        "Check date and outcome of the last Disaster Recovery / Business Continuity test",
    "Il test reale richiede il cutover degli apparati principali.":
        "A real test requires the cutover of the main devices.",
    "Test di DR eseguito negli ultimi 12 mesi con esito positivo documentato.":
        "DR test carried out in the last 12 months with a documented positive outcome.",
    "Intervistare il referente IT e richiedere il verbale di test DR.":
        "Interview the IT contact and ask for the DR test report.",
    "Adeguatezza e sicurezza dei locali che ospitano i firewall":
        "Adequacy and security of the rooms that host the firewalls",
    "Procedura di restringimento accesso ai locali fisici al solo personale autorizzato":
        "Procedure that restricts access to the physical rooms to authorized staff only",
    "Accessi fisici incontrollati permettono manomissioni o furto di apparati.":
        "Uncontrolled physical access allows tampering or theft of devices.",
    "Verificare modalità di accesso alla sala server.":
        "Check how the server room is accessed.",
    "Adeguatezza cablaggio hardware e architettura ad alta affidabilità (HA)":
        "Adequacy of hardware cabling and high availability (HA) architecture",
    "Grovigli di cavi sui moduli o mancanza di HA allungano i tempi di ripristino.":
        "Tangled cables on the modules or a missing HA lengthen recovery times.",
    "Verificare stato del cluster e cablaggio rack.":
        "Check the cluster status and the rack cabling.",
    "Adeguatezza alimentazione elettrica e continuità (UPS)":
        "Adequacy of power supply and continuity (UPS)",
    "Ispezionare le prese di alimentazione degli apparati.":
        "Inspect the power connections of the devices.",
    "Hardening del sistema operativo dell'apparato di sicurezza":
        "Hardening of the security device's operating system",
    "Servizi di gestione superflui attivi aumentano la superficie d'attacco.":
        "Unneeded management services left active widen the attack surface.",
    "Verificare le opzioni di gestione e porte aperte sul firewall.":
        "Check the management options and the open ports on the firewall.",
    "L'accesso amministrativo aperto a qualsiasi IP espone a tentativi di brute force.":
        "Administrative access open to any IP exposes to brute force attempts.",
    "Utenti nominali con trusthost limitati a subnet di gestione sicure.":
        "Named users with trusthosts limited to secure management subnets.",
    "Revisione profili di accesso e privilegi degli amministratori":
        "Review of administrators' access profiles and privileges",
    "Applicare il principio del minimo privilegio agli utenti gestionali.":
        "Apply the principle of least privilege to management users.",
    "Profili personalizzati con permessi di sola lettura dove opportuno.":
        "Custom profiles with read-only permissions where appropriate.",
    "Rimuovere utenti generici o limitarli ad uso Disaster Recovery con password in cassaforte":
        "Remove generic users or limit them to Disaster Recovery use with the password in a safe",
    "Account generici condivisi impediscono l'imputabilità delle modifiche.":
        "Shared generic accounts make changes impossible to attribute.",
    "Account 'admin' di default disabilitato o protetto in cassaforte credenziali.":
        "Default 'admin' account disabled or protected in a credentials vault.",
    "Controllare la presenza dell'utente admin di default attivo.":
        "Check whether the default admin user is active.",
    "Identificare chi può consultare i log di navigazione oltre la retention di 7 giorni":
        "Identify who can read browsing logs beyond the 7-day retention",
    "Normativa privacy e Statuto dei Lavoratori richiedono protezione da controllo a distanza.":
        "Privacy law and the Italian Workers' Statute require protection from remote monitoring.",
    "Accesso ai log di navigazione tracciato, cifrato e limitato al DPO / soggetti autorizzati.":
        "Access to browsing logs traced, encrypted and limited to the DPO / authorized people.",
    "Intervistare la direzione IT sui ruoli abilitati alla visione dei log web.":
        "Interview IT management about the roles allowed to see web logs.",
    "Verificare che l'archivio dei log sia cifrato e protetto in transito e a riposo":
        "Check that the log archive is encrypted and protected in transit and at rest",
    "Verificare la cifratura dell'inoltro log nella configurazione.":
        "Check the encryption of log forwarding in the configuration.",
    "Processi di gestione firewall":
        "Firewall management processes",
    "Esistenza di una catena di autorizzazione formale per le modifiche di configurazione":
        "Existence of a formal authorization chain for configuration changes",
    "Modifiche estemporanee prive di Change Approval provocano buchi di sicurezza e disservizi.":
        "Improvised changes without Change Approval cause security holes and outages.",
    "Procedura di Change Management con approvazione scritta prima di ogni modifica.":
        "Change Management procedure with written approval before every change.",
    "Richiedere la procedura aziendale di Change Management.":
        "Ask for the company Change Management procedure.",
    "Verifica a campione sull'approvazione formale delle ultime modifiche effettuate":
        "Sample check on the formal approval of the latest changes made",
    "Accerta che la procedura di change sia effettivamente applicata nella pratica.":
        "Confirms that the change procedure is really applied in practice.",
    "Confrontare il log delle modifiche sul firewall con il sistema di ticketing.":
        "Compare the change log on the firewall with the ticketing system.",
    "Verifica della tracciabilità delle utenze amministrative e dei ruoli operativi":
        "Check of the traceability of administrative users and operating roles",
    "Ogni operatore deve accedere con la propria utenza nominale.":
        "Every operator must sign in with their own named account.",
    "Nessun account generico o condiviso tra tecnici o fornitori terzi.":
        "No generic or shared account among technicians or third-party suppliers.",
    "Verifica data/ora di sistema e sincronizzazione con server NTP affidabile":
        "Check of system date/time and synchronization with a reliable NTP server",
    "Ora non sincronizzata rende i log inutilizzabili per la correlazione di eventi ed indagini.":
        "A clock out of sync makes logs useless for event correlation and investigations.",
    "Data/ora corretta sincronizzata con almento 2 server NTP di fiducia.":
        "Correct date/time synchronized with at least 2 trusted NTP servers.",
    "Verificare la configurazione `config system ntp` e lo stato di sincronizzazione.":
        "Check the `config system ntp` configuration and the synchronization status.",
    "Verifica aggiornamento firmware e patch di sicurezza applicate":
        "Check of firmware updates and security patches applied",
    "Firmware non aggiornati contengono vulnerabilità note pubblicamente e facilmente sfruttabili.":
        "Outdated firmware contains publicly known and easily exploited vulnerabilities.",
    "Verificare versione OS corrente e confrontare con matrice firmware vendor.":
        "Check the current OS version and compare it with the vendor's firmware matrix.",
    "Verifica vulnerabilità note e bollettini di sicurezza pubblicati per la versione in uso":
        "Check of known vulnerabilities and security bulletins published for the version in use",
    "Identifica exploit specifici non ancora mitigati dall'organizzazione.":
        "Identifies specific exploits the organization has not mitigated yet.",
    "Nessuna vulnerabilità critica (CVSS >= 8.0) priva di mitigazione o patch.":
        "No critical vulnerability (CVSS >= 8.0) without mitigation or patch.",
    "Consultare i PSIRT advisory Fortinet per la versione specifica.":
        "Consult the Fortinet PSIRT advisories for the specific version.",
    "Verifica licenze attive ed effettiva usabilità delle funzionalità gestite":
        "Check of active licences and real usability of the managed features",
    "Licenze scadute disabilitano gli aggiornamenti dei pattern IPS/Antivirus/WebFilter.":
        "Expired licences stop the updates of IPS/Antivirus/WebFilter patterns.",
    "Tutte le licenze UTM/FortiGuard attive con scadenza superiore a 30 giorni.":
        "All UTM/FortiGuard licences active with more than 30 days to expiry.",
    "Verificare lo stato delle licenze nella dashboard o via CLI.":
        "Check licence status in the dashboard or via CLI.",
    "Verifica utilizzo CPU, RAM ed interfacce di rete nelle ore di picco":
        "Check of CPU, RAM and network interface usage at peak hours",
    "Saturazione di risorse causa drop di pacchetti, latenza o reboot d'emergenza.":
        "Resource saturation causes packet drops, latency or emergency reboots.",
    "RAM < 70% e CPU < 55% nelle ore lavorative per garantire margine operativo.":
        "RAM < 70% and CPU < 55% in working hours to leave operating margin.",
    "Verificare i grafici di prestazione o il comando `get system performance status`.":
        "Check the performance charts or the `get system performance status` command.",
    "Analisi log di sistema per identificare anomalie o malfunzionamenti hardware/software":
        "Analysis of system logs to identify anomalies or hardware/software faults",
    "Evidenzia guasti imminenti (es. flappato di link, errori di memoria o dischi).":
        "Reveals imminent failures (e.g. link flapping, memory or disk errors).",
    "Assenza di messaggi d'errore critici o warning ricorrenti negli ultimi 7 giorni.":
        "No critical error messages or recurring warnings in the last 7 days.",
    "Consultare il log eventi di sistema del firewall.":
        "Consult the firewall's system event log.",
    "Configurazione base e policy di sicurezza":
        "Basic configuration and security policies",
    "Valutare la collocazione dell'apparato nella topologia e la segmentazione di rete":
        "Evaluate the position of the device in the topology and the network segmentation",
    "Verificare che la rete sia suddivisa in zone di sicurezza omogenee (LAN, DMZ, IoT, Guest).":
        "Check that the network is divided into homogeneous security zones (LAN, DMZ, IoT, Guest).",
    "Segmentazione efficace con regole di isolamento tra le zone.":
        "Effective segmentation with isolation rules between zones.",
    "Analizzare interfacce, VLAN e policy di routing.":
        "Analyse interfaces, VLANs and routing policies.",
    "Verificare punto unico d'ingresso/uscita per isolare la rete da internet":
        "Check for a single entry/exit point to isolate the network from the internet",
    "Connessioni sconosciute o punti d'uscita bypassano i controlli di sicurezza perimetrici.":
        "Unknown connections or exit points bypass the perimeter security controls.",
    "Tutto il traffico verso internet passa dal firewall unico o dal cluster in HA.":
        "All internet traffic goes through the single firewall or the HA cluster.",
    "Verificare le rotte di default e le interfacce attestate su WAN.":
        "Check the default routes and the interfaces facing the WAN.",
    "Revisione policy con oggetti troppo generici (ANY) in sorgente o destinazione":
        "Review of policies with too generic objects (ANY) as source or destination",
    "Ricercare policy con `srcaddr all` o `dstaddr all` oltre al traffico outbound web.":
        "Look for policies with `srcaddr all` or `dstaddr all` beyond outbound web traffic.",
    "Servizi in chiaro (HTTP, FTP, Telnet) su internet permettono l'intercettazione delle credenziali.":
        "Clear-text services (HTTP, FTP, Telnet) on the internet allow credentials to be intercepted.",
    "Solo protocolli cifrati (HTTPS, SSH, IPsec/SSL VPN) esposti su IP pubblici.":
        "Only encrypted protocols (HTTPS, SSH, IPsec/SSL VPN) exposed on public IPs.",
    "Controllare VIP e policy inbound con destinazione server interni.":
        "Check VIPs and inbound policies towards internal servers.",
    "Rimozione o disabilitazione di policy, oggetti e tunnel VPN inutilizzati":
        "Removal or disabling of unused policies, objects and VPN tunnels",
    "Riduce l'ingombro della configurazione ed evita riattivazioni accidentali di falle sfortunate.":
        "Reduces the size of the configuration and avoids reopening holes by accident.",
    "Nessuna policy con hit-count 0 negli ultimi 90 giorni.":
        "No policy with hit-count 0 in the last 90 days.",
    "Verificare gli oggetti inutilizzati e l'hit-count delle regole.":
        "Check unused objects and the hit-count of the rules.",
    "Protegge gli endpoint aziendali da malware, phishing e C2 botnet.":
        "Protects company endpoints from malware, phishing and C2 botnets.",
    "WebFilter e Application Control attivi su tutte le policy LAN->WAN con botnet block abilitato.":
        "WebFilter and Application Control active on all LAN->WAN policies with botnet block enabled.",
    "Controllare la configurazione dei profili UTM applicati al traffico outbound.":
        "Check the configuration of the UTM profiles applied to outbound traffic.",
    "Server pubblici sono costantemente sotto attacco exploit automatizzati.":
        "Public servers are constantly under automated exploit attacks.",
    "Profilo IPS attivo con blocco automatico e quarantena IP >= 60 giorni su firme critiche.":
        "IPS profile active with automatic block and IP quarantine >= 60 days on critical signatures.",
    "Esaminare il profilo IPS associato ai Virtual IP.":
        "Examine the IPS profile associated with the Virtual IPs.",
    "Solo server autorizzati possono effettuare chiamate DNS ed NTP esterne":
        "Only authorized servers may make external DNS and NTP requests",
    "Previene il tunneling DNS, l'esfiltrazione dati ed il malware che usa server DNS arbitrari.":
        "Prevents DNS tunnelling, data exfiltration and malware that uses arbitrary DNS servers.",
    "Verificare le regole di uscite verso le porte 53/UDP e 123/UDP.":
        "Check the egress rules towards ports 53/UDP and 123/UDP.",
    "Accesso VPN Client (SSL/IPsec) protetto da autenticazione forte / 2FA":
        "Client VPN access (SSL/IPsec) protected by strong authentication / 2FA",
    "Le sole credenziali statiche compromesse sono la causa primaria di intrusioni via VPN.":
        "Compromised static credentials alone are the main cause of intrusions over VPN.",
    "Autenticazione a Due Fattori (2FA / OTP / SAML MFA) obbligatoria per tutti gli utenti VPN.":
        "Two-Factor Authentication (2FA / OTP / SAML MFA) mandatory for all VPN users.",
    "Passaggio AI non riuscito, restano le proposte dalle configurazioni: {}":
        "The AI step failed, the proposals from the configurations remain: {}",
    "{} peer IPsec verso indirizzi che non sono apparati di questa organizzazione.":
        "{} IPsec peers towards addresses that are not devices of this organization.",
    "{}: {} apparati con rotta di default, gateway da scegliere a mano.":
        "{}: {} devices with a default route, gateway to be chosen by hand.",
    "nessun binding ARP per questo MAC in questo tenant: IP e gateway restano ignoti, la posizione fisica arriva dalla MAC table. Le sezioni che dipendono dal firewall non hanno un indirizzo su cui lavorare":
        "no ARP binding for this MAC in this tenant: IP and gateway stay unknown, the physical position comes from the MAC table. The sections that depend on the firewall have no address to work on",
    "MAC mai visto su una porta di accesso: manca una scansione MAC, o il client è dietro un apparato non gestito":
        "MAC never seen on an access port: a MAC scan is missing, or the client is behind an unmanaged device",
    "un solo campione nella finestra: impossibile dire se i contatori stanno salendo":
        "a single sample in the window: cannot say whether the counters are rising",
    "solo i trunk di questo switch, non l'intero percorso":
        "only the trunks of this switch, not the whole path",
    "solo i trunk dello switch di accesso: nessun gateway noto per questo client, quindi non c'è una catena da percorrere":
        "only the trunks of the access switch: no known gateway for this client, so there is no chain to follow",
    "solo i trunk dello switch di accesso: la topologia non collega quell'apparato al gateway (servono i backup con CDP/LLDP dei salti intermedi)":
        "only the trunks of the access switch: the topology does not connect that device to the gateway (backups with CDP/LLDP of the hops in between are needed)",
    "VLAN non ammessa su: {}":
        "VLAN not allowed on: {}",
    "una delle due estremita' non e' collocabile: il confronto fra sedi non e' possibile":
        "one of the two ends cannot be placed: comparing the locations is not possible",
    "sorgente e destinazione nella stessa sede":
        "source and destination in the same location",
    "salti senza configurazione nota: {}":
        "hops with no known configuration: {}",
    "gateway ARP del client":
        "ARP gateway of the client",
    "host: obbligatorio":
        "host: required",
    "username: obbligatorio":
        "username: required",
    "remote_root: obbligatorio":
        "remote_root: required",
    "key_path: obbligatorio con autenticazione a chiave":
        "key_path: required with key authentication",
    "password: obbligatoria con autenticazione a password":
        "password: required with password authentication",
    "remote_root: percorso assoluto obbligatorio (deve iniziare con /)":
        "remote_root: absolute path required (it must start with /)",
    "nessuna: la connessione fallirà finché non assegni un'identità":
        "none: the connection will fail until you assign an identity",
    "credenziali proprie della riga":
        "the row's own credentials",
    "userà l'identità della sonda {}":
        "will use the identity of probe {}",
    "userà l'account globale":
        "will use the global account",
    "IP mancante o non valido":
        "IP missing or invalid",
    "Organizzazione mancante: scegli una destinazione o aggiungi la colonna":
        "Organization missing: pick a destination or add the column",
    "Organizzazione '{}' non consentita per il tuo profilo":
        "Organization '{}' not allowed for your profile",
    "Sede '{}' inesistente o non appartenente a '{}'":
        "Location '{}' does not exist or does not belong to '{}'",
    "area '{}' inesistente nella sede: apparato da assegnare":
        "area '{}' does not exist in the location: device to be assigned",
    "IP già presente in una riga precedente del file":
        "IP already present in an earlier row of the file",
    "fuori dalle subnet della sede":
        "outside the subnets of the location",
    "Apparato dismesso: riattivalo o eliminalo prima":
        "Decommissioned device: reactivate or delete it first",
    "Fuori dalle subnet di {}: rientra in {}":
        "Outside the subnets of {}: it falls in {}",
    "nessuna ACL applicata sulle interfacce del salto":
        "no ACL applied on the interfaces of the hop",
    "nessuna rotta":
        "no route",
    "non interrogato":
        "not queried",
    "SentinelNet - Agente di sede":
        "SentinelNet - Location agent",
    "Percorso REST non consentito: {}":
        "REST path not allowed: {}",
    "errore":
        "error",
    "Errore git pull: {}":
        "git pull error: {}",
    "Dispositivo {} non in inventario locale.":
        "Device {} not in the local inventory.",
    "{}\n[pip] installazione delle dipendenze fallita (code={}), riavvio annullato:\n{}":
        "{}\n[pip] installing the dependencies failed (code={}), restart cancelled:\n{}",
    "journalctl non disponibile: {}":
        "journalctl not available: {}",
    "Errore lettura inventario locale: {}":
        "Error reading the local inventory: {}",
    "Inventario locale salvato con successo ({} apparati).":
        "Local inventory saved ({} devices).",
    "CSV non valido: {}":
        "Invalid CSV: {}",
    "Errore salvataggio inventario: {}":
        "Error saving the inventory: {}",
    "applicata in memoria e salvata su disco (config_file)":
        "applied in memory and saved to disk (config_file)",
    "applicata SOLO in memoria: nessun config_file attivo (agente avviato da flag CLI), verra' persa al riavvio":
        "applied ONLY in memory: no active config_file (agent started from CLI flags), it will be lost at restart",
    "Configurazione agent aggiornata ({}): {}":
        "Agent configuration updated ({}): {}",
    "Modifica non concessa dalla policy locale dell'agente per {} ('change' in {}).":
        "Change not granted by the agent's local policy for {} ('change' in {}).",
    "Configurazione rifiutata dall'agente: chiavi non consentite o di tipo errato {}. Consentite: {}.":
        "Configuration refused by the agent: keys not allowed or of the wrong type {}. Allowed: {}.",
    "Errore aggiornamento config: {}":
        "Config update error: {}",
    "L'agente della sonda non riporta una policy locale (versione precedente all'ADR-0009): aggiornalo prima di inviare modifiche.":
        "The probe's agent reports no local policy (version older than ADR-0009): update it before sending changes.",
    "La policy locale dell'agente non concede modifiche su nessun apparato ('change' in device_policy.json, da configurare in sede).":
        "The agent's local policy grants changes on no device ('change' in device_policy.json, to be set on site).",
    "Pre-Audit raccolta informazioni":
        "Pre-audit information gathering",
    "Procurarsi e leggere i report relativi ai precedenti audit":
        "Get and read the reports of previous audits",
    "Report precedenti archiviati e analizzati prima dell'intervento.":
        "Previous reports archived and analysed before the work starts.",
    "Ottenere informazioni hardware/firmware, contratti e date End-Of-Life":
        "Get hardware/firmware information, contracts and End-Of-Life dates",
    "Backup automatici periodici cifrati su storage esterno verificati.":
        "Periodic, automatic, encrypted backups on external storage, verified.",
    "Verificare data e dimensione dell'ultimo backup disponibile.":
        "Check date and size of the last available backup.",
    "Sicurezza fisica e ambiente operativo":
        "Physical security and operating environment",
    "Condizioni ambientali avverse causano guasti hardware prematuri.":
        "Adverse environmental conditions cause early hardware failures.",
    "Locale CED dedicato, condizionato (18-25°C), controllo accessi e antincendio.":
        "Dedicated, air-conditioned server room (18-25°C), access control and fire protection.",
    "Ispezione visiva o intervista in loco.":
        "Visual inspection or interview on site.",
    "Registro accessi o badge nominali attivi 24/7.":
        "Access register or named badges active 24/7.",
    "Apparati in HA cluster, cavi Cat6 etichettati e passati ordinatamente.":
        "Devices in an HA cluster, Cat6 cables labelled and neatly routed.",
    "Sbalzi o blackout senza UPS ridondato provocano corruzione dati o spegnimenti improvvisi.":
        "Power surges or blackouts without a redundant UPS cause data corruption or sudden shutdowns.",
    "Doppio alimentatore collegato a due linee UPS distinte e monitorate.":
        "Dual power supply connected to two separate, monitored UPS lines.",
    "Servizi inutilizzati disabilitati (es. Telnet, HTTP, USB auto-install).":
        "Unused services disabled (e.g. Telnet, HTTP, USB auto-install).",
    "Accessi amministrativi e log":
        "Administrative access and logs",
    "Identificare utenti amministratori e reti sorgente permesse (Trusthosts)":
        "Identify administrator users and allowed source networks (trusthosts)",
    "Esaminare `config system admin` e i relativi trusthost.":
        "Examine `config system admin` and its trusthosts.",
    "Analizzare `config system accprofile` e le associazioni agli utenti.":
        "Analyse `config system accprofile` and its assignment to users.",
    "Log in chiaro inviati in rete possono essere intercettati o alterati.":
        "Logs sent in clear text over the network can be intercepted or altered.",
    "Inoltro log via TLS/HTTPS cifrato verso FortiAnalyzer o Syslog-ng.":
        "Log forwarding over encrypted TLS/HTTPS to FortiAnalyzer or Syslog-ng.",
    "Tutte le ultime 5 modifiche a campione corrispondono a ticket approvati.":
        "All of the last 5 sampled changes correspond to approved tickets.",
    "Verificare l'elenco utenti e i ruoli sul firewall.":
        "Check the user list and the roles on the firewall.",
    "Sistema operativo firewall":
        "Firewall operating system",
    "Versione firmware allineata alla patch release raccomandata dal produttore.":
        "Firmware version aligned with the patch release recommended by the manufacturer.",
    "Regole permissive consentono movimento laterale e traffico indesiderato.":
        "Permissive rules allow lateral movement and unwanted traffic.",
    "Tutte le policy definiscono indirizzi e porte specifici (eccezione egress internet).":
        "All policies define specific addresses and ports (except internet egress).",
    "Servizi esposti pubblicamente utilizzano protocolli cifrati":
        "Publicly exposed services use encrypted protocols",
    "Policy verso internet bloccano categorie pericolose, botnet e contenuto rischioso":
        "Policies towards the internet block dangerous categories, botnets and risky content",
    "Policy che espongono server verso l'esterno hanno profilo IPS configurato correttamente":
        "Policies that expose servers to the outside have a correctly configured IPS profile",
    "Policy outbound DNS/NTP limitate ai soli resolver/NTP aziendali ufficiali.":
        "Outbound DNS/NTP policies limited to the official company resolvers/NTP.",
    "Verificare `config vpn ssl settings` e l'impostazione two-factor sui gruppi utenti.":
        "Check `config vpn ssl settings` and the two-factor setting on user groups.",
    "Troppe richieste: rallentare.":
        "Too many requests: slow down.",
    "Connessione SSH fallita: {}":
        "SSH connection failed: {}",
    "Contenuto artefatto vuoto.":
        "Empty artifact content.",
    "Artefatto OT troppo grande ({} byte > {}).":
        "OT artifact too large ({} bytes > {}).",
    "commit fallito: {}. {}":
        "commit failed: {}. {}",
    "Scrittura fallita su '{}': {}":
        "Writing to '{}' failed: {}",
    "Fornire 'text' oppure 'ip'.":
        "Give 'text' or 'ip'.",
    "Parametri 'code' o 'state' mancanti.":
        "Parameters 'code' or 'state' missing.",
    "Primo account amministratore creato correttamente.":
        "First administrator account created.",
    "Account disabilitato.":
        "Account disabled.",
    "Organizzazione '{}' inesistente.":
        "Organization '{}' does not exist.",
    "Modifica {}: {}":
        "Change {}: {}",
    "Gruppo creato":
        "Group created",
    "Nomi gruppo obbligatori.":
        "Group names required.",
    "Driver '{}' inesistente.":
        "Driver '{}' does not exist.",
    "Colonne sconosciute: {}":
        "Unknown columns: {}",
    "Profilo '{}' sconosciuto.":
        "Unknown profile '{}'.",
    "IP e comando obbligatori.":
        "IP and command required.",
    "Tenant '{}' inesistente.":
        "Tenant '{}' does not exist.",
    "Tool sconosciuti: {}":
        "Unknown tools: {}",
    "Errori durante l'invio: {}":
        "Errors while sending: {}",
    "Tenant fuori dalle sedi consentite.":
        "Tenant outside the allowed locations.",
    "Tenant in OT Safe Mode ({}): scansione attiva disabilitata.":
        "Tenant in OT Safe Mode ({}): active scanning disabled.",
    "Tenant in OT Safe Mode ({}): verifica attiva disabilitata.":
        "Tenant in OT Safe Mode ({}): active checks disabled.",
    "Password errata.":
        "Wrong password.",
    "Disposizione troppo grande.":
        "Layout too large.",
    "Scansione avviata in background":
        "Scan started in the background",
    "Pianificazione eliminata.":
        "Schedule deleted.",
    "Discovery OIDC fallita: {}":
        "OIDC discovery failed: {}",
    "Discovery OIDC incompleta: manca '{}'.":
        "OIDC discovery incomplete: '{}' is missing.",
    "Nome dell'area troppo lungo: massimo {} caratteri.":
        "Area name too long: at most {} characters.",
    "Troppi livelli: massimo {}.":
        "Too many levels: at most {}.",
    "Area inesistente.":
        "Area does not exist.",
    "Revisione inesistente.":
        "Revision does not exist.",
    "Revisione {} inesistente.":
        "Revision {} does not exist.",
    "Testo troppo lungo: massimo {} caratteri.":
        "Text too long: at most {} characters.",
    "Istruzioni troppo lunghe: massimo {} caratteri.":
        "Instructions too long: at most {} characters.",
    "Bozza troppo grande: massimo {} operazioni.":
        "Draft too large: at most {} operations.",
    "Preset sconosciuto: {}":
        "Unknown preset: {}",
    "campo sconosciuto: {}":
        "unknown field: {}",
    "operazione malformata":
        "malformed operation",
    "operazione malformata: {}":
        "malformed operation: {}",
    "operazione sconosciuta: {}":
        "unknown operation: {}",
    "collegamento '{}' inesistente":
        "link '{}' does not exist",
    "snapshot illeggibile":
        "unreadable snapshot",
    "dato oltre soglia: riscansionati gateway e switch":
        "data over the limit: gateway and switch scanned again",
    "Download fallito: {}":
        "Download failed: {}",
    "Avvio dell'installer fallito: {}":
        "Starting the installer failed: {}",
    "L'organizzazione contiene {} sedi: eliminale o spostale prima.":
        "The organization contains {} locations: delete or move them first.",
    "Invio email fallito: {}":
        "Sending the email failed: {}",
    "Modalita' air-gap attiva: sincronizzazione online disabilitata.":
        "Air-gap mode active: online synchronization disabled.",
    "Bundle incompleto: payload, hash, chiave o firma mancanti.":
        "Incomplete bundle: payload, hash, key or signature missing.",
    "policy lookup live fallito: {}":
        "live policy lookup failed: {}",
    "backup illeggibile: {}":
        "unreadable backup: {}",
    "VLAN OT fuori intervallo (1-4094): {}":
        "OT VLAN out of range (1-4094): {}",
    "Segmento '{}' inesistente.":
        "Segment '{}' does not exist.",
    "git pull fallito:\n{}":
        "git pull failed:\n{}",
    "Al massimo {} preferiti.":
        "At most {} favourites.",
    "Servizio WLC sconosciuto: '{}'":
        "Unknown WLC service: '{}'",
    "SSH fallito":
        "SSH failed",
    "Checklist Audit Manutenzione Firewall v1.0":
        "Firewall Maintenance Audit Checklist v1.0",
    "I seguenti prerequisiti fondamentali per l'audit non sono stati soddisfatti o risultano da verificare:":
        "These basic prerequisites of the audit were not met or are still to be checked:",
    "Impatto sulla relazione:":
        "Effect on the report:",
    "In assenza di tali prerequisiti, il presente audit risponde ad una valutazione":
        "Without these prerequisites this audit is a",
    "parziale e superficiale":
        "partial and superficial",
    "della sicurezza perimetrale. Le valutazioni contenute devono essere considerate valide con riserva fino al completamento delle verifiche mancanti.":
        "assessment of perimeter security. Its evaluations are valid with reservations until the missing checks are completed.",
    "Stato Valutazione":
        "Evaluation status",
    "Numero Item":
        "Number of items",
    "Gravità Anomalie (Non Conformi/Parziali)":
        "Severity of findings (Non-compliant/Partial)",
    "Conteggio":
        "Count",
    "Conforme":
        "Compliant",
    "Parziale":
        "Partial",
    "Non Conforme":
        "Non-compliant",
    "Da Verificare":
        "To be checked",
    "Non Applicabile / Non Valutato":
        "Not applicable / Not evaluated",
    "Critica":
        "Critical",
    "Alta":
        "High",
    "Media":
        "Medium",
    "Bassa / Osservazione":
        "Low / Observation",
    "Totale Item":
        "Total items",
    "Sezione {} — {}":
        "Section {} — {}",
    "Item {}: {}":
        "Item {}: {}",
    "Item {} — {}":
        "Item {} — {}",
    "Item {} - {}":
        "Item {} - {}",
    "⚠️ AVVERTIMENTO PREREQUISITI NON SODDISFATTI":
        "⚠️ WARNING: PREREQUISITES NOT MET",
    ": Stato":
        ": Status",
    "v{} (Checklist Audit Manutenzione Firewall v1.0)":
        "v{} (Firewall Maintenance Audit Checklist v1.0)",
    "Guida audit:":
        "Audit guidance:",
    "Rilievo / Riscontro:":
        "Finding:",
    "Raccomandazione:":
        "Recommendation:",
    "Nessun rilievo segnalato.":
        "No finding reported.",
    "Nessuna raccomandazione specifica.":
        "No specific recommendation.",
    ": In attesa di riscontro dal cliente":
        ": Waiting for the customer's answer",
    "Punti Aperti da Chiarire con il Cliente":
        "Open points to clarify with the customer",
    "Relazione Audit Manutenzione Firewall - {}":
        "Firewall Maintenance Audit Report - {}",
    "Relazione Audit Manutenzione Firewall":
        "Firewall Maintenance Audit Report",
    "Cliente:":
        "Customer:",
    "Stato Audit:":
        "Audit status:",
    "Modalità:":
        "Mode:",
    "Intervistato:":
        "Interviewee:",
    "Auditor / Ingegnere:":
        "Auditor / Engineer:",
    "Data Generazione:":
        "Generated on:",
    "Sintesi Esecutiva":
        "Executive summary",
    "DOCUMENTO CONFIDENZIALE":
        "CONFIDENTIAL DOCUMENT",
    "- Generato da SentinelNet Audit Engine. Destinato esclusivamente al cliente {}. Vietata la diffusione non autorizzata.":
        "- Generated by SentinelNet Audit Engine. Intended only for the customer {}. Unauthorized distribution is forbidden.",
    "CONFORME":
        "COMPLIANT",
    "NON_CONFORME":
        "NON-COMPLIANT",
    "PARZIALE":
        "PARTIAL",
    "DA_VERIFICARE":
        "TO BE CHECKED",
    "NON_APPLICABILE":
        "NOT APPLICABLE",
    "NON_VALUTATO":
        "NOT EVALUATED",
    "[2/3] Connessione SSH a {}@{}:{}...\r\n":
        "[2/3] SSH connection to {}@{}:{}...\r\n",
    "\r\n[Ritentando connessione...]\r\n":
        "\r\n[Trying to connect again...]\r\n",
    "[3/3] Allocazione shell PTY... [Pronto]\r\n\r\n":
        "[3/3] Allocating PTY shell... [Ready]\r\n\r\n",
}
