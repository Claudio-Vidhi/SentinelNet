// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// ===== Fortigate Management tab — token API + oggetti firewall live =====
// La tab e' admin-only (nav-item requires-admin), non piu' dietro un flag di
// preview. Questa è l'unica proprietaria della UI token/oggetti FortiGate:
// il duplicato che viveva in tab-provisioner (provisioning.js) è stato
// rimosso. Le stringhe derivate dal FortiGate passano sempre da
// escapeHtml(x) (jsStr definito in core.js).

// Registro delle viste di sola lettura. Ogni voce dice DOVE prendere i dati
// e QUALI colonne mostrarne: un solo loader e un solo renderer li servono
// tutte, aggiungerne una costa tre righe. `pick` estrae il ramo giusto per
// le risposte annidate (risorse, HA, profili).
const FGT_DATASETS = {
    // --- Overview ---
    // pick assente: si tiene l'intero {status, checksums} (Finding 3 —
    // un cluster "in sync" con checksum divergenti è il caso che conta).
    ha:        { url: ip => `/api/fortigate/${ip}/system/ha`, cols: [] },
    resources: { url: ip => `/api/fortigate/${ip}/system/resources`, pick: d => (d || {}).usage, cols: [] },
    // --- Network ---
    // monitor/system/interface non ha un campo `status`: lo stato del link sta
    // in `link` (booleano), e i contatori sono tx_bytes/rx_bytes.
    interfaces:   { url: ip => `/api/fortigate/${ip}/interfaces`,
                    cols: [['name','colFgtIfName'], ['alias','colFgtIfAlias'], ['ip','colFgtIfIp'],
                           ['mask','colFgtIfMask'], ['mac','colFgtIfMac'], ['link','colFgtIfStatus','badge'],
                           ['speed','colFgtIfSpeed'], ['tx_bytes','colFgtIfTx','bytes'],
                           ['rx_bytes','colFgtIfRx','bytes']] },
    arp:          { url: ip => `/api/fortigate/${ip}/arp`,
                    cols: [['ip','colFgtArpIp'], ['mac','colFgtArpMac'], ['interface','colFgtArpIntf'], ['age','colFgtArpAge']] },
    dhcp:         { url: ip => `/api/fortigate/${ip}/dhcp-leases`,
                    cols: [['ip','colFgtDhcpIp'], ['mac','colFgtDhcpMac'], ['hostname','colFgtDhcpHost'],
                           ['expire_time','colFgtDhcpExpire','time'], ['interface','colFgtDhcpIntf']] },
    routes:       { url: ip => `/api/fortigate/${ip}/routes`,
                    cols: [['ip_mask','colFgtRouteDest'], ['gateway','colFgtRouteGw'], ['interface','colFgtRouteIntf'],
                           ['type','colFgtRouteType'], ['distance','colFgtRouteDist'], ['metric','colFgtRouteMetric']] },
    vpn:          { url: ip => `/api/fortigate/${ip}/vpn/tunnels`,
                    cols: [['name','colFgtVpnName'], ['rgwy','colFgtVpnPeer'], ['status','colFgtVpnStatus','badge'],
                           ['incoming_bytes','colFgtVpnIn','bytes'], ['outgoing_bytes','colFgtVpnOut','bytes']] },
    sdwan:        { url: ip => `/api/fortigate/${ip}/sdwan/health`,
                    cols: [['name','colFgtSdwanName'], ['status','colFgtSdwanStatus','badge'], ['latency','colFgtSdwanLatency'],
                           ['jitter','colFgtSdwanJitter'], ['packet_loss','colFgtSdwanLoss','meter']] },
    // --- Firewall ---
    addresses:    { url: ip => `/api/fortigate/${ip}/firewall/addresses`,
                    cols: [['name','colFgtAddrName'], ['type','colFgtAddrType'], ['subnet','colFgtAddrSubnet'],
                           ['fqdn','colFgtAddrFqdn'], ['comment','colFgtAddrComment']] },
    addressGroups:{ url: ip => `/api/fortigate/${ip}/firewall/address-groups`,
                    cols: [['name','colFgtGrpName'], ['member','colFgtGrpMembers'], ['comment','colFgtGrpComment']] },
    services:     { url: ip => `/api/fortigate/${ip}/firewall/services`,
                    cols: [['name','colFgtSvcName'], ['tcp-portrange','colFgtSvcTcp'],
                           ['udp-portrange','colFgtSvcUdp'], ['comment','colFgtSvcComment']] },
    serviceGroups:{ url: ip => `/api/fortigate/${ip}/firewall/service-groups`,
                    cols: [['name','colFgtGrpName'], ['member','colFgtGrpMembers'], ['comment','colFgtGrpComment']] },
    vips:         { url: ip => `/api/fortigate/${ip}/firewall/vips`,
                    cols: [['name','colFgtVipName'], ['extip','colFgtVipExt'], ['mappedip','colFgtVipMapped'],
                           ['extintf','colFgtVipIntf'], ['portforward','colFgtVipPf','badge'], ['comment','colFgtVipComment']] },
    ipPools:      { url: ip => `/api/fortigate/${ip}/firewall/ip-pools`,
                    cols: [['name','colFgtPoolName'], ['type','colFgtPoolType'],
                           ['startip','colFgtPoolStart'], ['endip','colFgtPoolEnd']] },
    policies:     { url: ip => `/api/fortigate/${ip}/firewall/policies-with-stats`,
                    cols: [['policyid','colFgtPolId'], ['name','colFgtPolName'],
                           ['srcintf','colFgtPolSrcIntf'], ['dstintf','colFgtPolDstIntf'],
                           ['srcaddr','colFgtPolSrcAddr'], ['srcaddr_ips','colFgtPolSrcAddrIps'],
                           ['dstaddr','colFgtPolDstAddr'], ['dstaddr_ips','colFgtPolDstAddrIps'],
                           ['service','colFgtPolService'], ['action','colFgtPolAction','badge'],
                           ['status','colFgtPolStatus','badge'], ['inspection_mode','colFgtPolMode','badge'],
                           ['asic_offload','colFgtPolOffload','badge'], ['l7_profiles','colFgtPolProfiles'],
                           ['hit_count','colFgtPolHits'],
                           ['active_sessions','colFgtPolSessions'], ['last_used','colFgtPolLastUsed','time']] },
    // Quale policy matcherebbe un flusso: risposta a oggetto singolo, resa
    // come tabella chiave/valore (cols vuoto -> ramo isKv del renderer).
    policyLookup: { url: ip => `/api/fortigate/${ip}/policy-lookup`, method: 'POST',
                    body: () => ({ src_ip: _fgtVal('fgtLookupSrc'), dest: _fgtVal('fgtLookupDst'),
                                   protocol: _fgtVal('fgtLookupProto') || 'TCP',
                                   dest_port: parseInt(_fgtVal('fgtLookupPort')) || 443,
                                   srcintf: _fgtVal('fgtLookupIntf') || null }),
                    requires: 'fgtLookupSrc', cols: [] },
    advisor:      { url: ip => `/api/fortigate/${ip}/firewall/advisor`, withLang: true, cols: [] },
    securityProfiles: { url: ip => `/api/fortigate/${ip}/firewall/security-profiles`, cols: [] },
    // --- Traffic ---
    deviceInventory:{ url: ip => `/api/fortigate/${ip}/device-inventory`,
                    cols: [['hostname','colFgtDevHost'], ['mac','colFgtDevMac'], ['ipv4_address','colFgtDevIp'],
                           ['os_name','colFgtDevOs'], ['detected_interface','colFgtDevIntf'], ['is_online','colFgtDevOnline','badge']] },
    sessions:     { url: ip => `/api/fortigate/${ip}/sessions`, method: 'POST',
                    body: () => ({ src_ip: _fgtVal('fgtSessSrc') || null, dst_ip: _fgtVal('fgtSessDst') || null,
                                   dst_port: parseInt(_fgtVal('fgtSessPort')) || null, count: 100 }),
                    pick: d => (d && Array.isArray(d.details)) ? d.details : d,
                    cols: [['protocol','colFgtSessProto'], ['source','colFgtSessSrc'], ['source_port','colFgtSessSport'],
                           ['destination','colFgtSessDst'], ['destination_port','colFgtSessDport'],
                           ['policy_id','colFgtSessPolicy'], ['duration','colFgtSessDuration'],
                           ['npu_detail','colFgtSessNpu','npu']] },
    logs:         { url: ip => `/api/fortigate/${ip}/logs`, method: 'POST',
                    body: () => ({ src_ip: _fgtVal('fgtLogSrc') || null, dst_ip: _fgtVal('fgtLogDst') || null,
                                   action: _fgtVal('fgtLogAction') || null,
                                   count: parseInt(_fgtVal('fgtLogCount')) || 100,
                                   log_device: _fgtVal('fgtLogDevice') || 'disk',
                                   log_type: _fgtVal('fgtLogType') || 'traffic',
                                   log_subtype: _fgtVal('fgtLogSubtype') || 'forward',
                                   cli_category: _fgtVal('fgtLogType') || 'traffic',
                                   since: _fgtVal('fgtLogSince') || null,
                                   until: _fgtVal('fgtLogUntil') || null }),
                    cols: [['date','colFgtLogDate'], ['time','colFgtLogTime'], ['srcip','colFgtLogSrc'],
                           ['srcport','colFgtLogSport'], ['dstip','colFgtLogDst'], ['dstport','colFgtLogDport'],
                           ['proto','colFgtLogProto'], ['action','colFgtLogAction','badge'],
                           ['policyid','colFgtLogPolicy'], ['service','colFgtLogService'],
                           ['app','colFgtLogApp'], ['sentbyte','colFgtLogSent','bytes'],
                           ['rcvdbyte','colFgtLogRcvd','bytes']] },
    // Diagnosi client: unica rotta della tab che risponde SENZA l'involucro
    // {source, data} — torna {client, sections:{...}} perché nasce per l'AI e
    // per MCP. Per questo `pick` legge il secondo argomento, il corpo intero.
    clientDiagnosis:{ url: ip => `/api/fortigate/${ip}/diagnose-client`, method: 'POST',
                    body: () => ({ client: _fgtVal('fgtDiagClient'),
                                   dest: _fgtVal('fgtDiagDst') || null,
                                   dest_port: parseInt(_fgtVal('fgtDiagPort')) || 443,
                                   protocol: _fgtVal('fgtDiagProto') || 'TCP' }),
                    pick: (_data, body) => body,
                    requires: 'fgtDiagClient',
                    cols: [['section','colFgtDiagSection'], ['outcome','colFgtDiagOutcome','badge'],
                           ['detail','colFgtDiagDetail']] },
    // --- Security ---
    admins:       { url: ip => `/api/fortigate/${ip}/system/admins`,
                    cols: [['name','colFgtAdminName'], ['accprofile','colFgtAdminProfile'],
                           ['trusthost1','colFgtAdminTrust'], ['two-factor','colFgtAdmin2fa','badge'], ['comments','colFgtAdminComment']] },
    bannedUsers:  { url: ip => `/api/fortigate/${ip}/system/banned-users`,
                    cols: [['ip_address','colFgtBanIp'], ['cause','colFgtBanCause'], ['expires','colFgtBanExpires','time']] },
    certificates: { url: ip => `/api/fortigate/${ip}/system/certificates`,
                    cols: [['name','colFgtCertName'], ['type','colFgtCertType'], ['status','colFgtCertStatus','badge'],
                           ['valid_to','colFgtCertExpiry','time'], ['issuer','colFgtCertIssuer']] },
    configRevisions:{ url: ip => `/api/fortigate/${ip}/system/config-revisions`,
                    cols: [['id','colFgtRevId'], ['date','colFgtRevDate','time'], ['admin','colFgtRevAdmin'], ['comment','colFgtRevComment']] },
    // --- WiFi ---
    wifiAps:      { url: ip => `/api/fortigate/${ip}/wifi/aps`,
                    cols: [['name','colFgtApName'], ['status','colFgtApStatus','badge'], ['ip','colFgtApIp'],
                           ['os_version','colFgtApVersion'], ['clients','colFgtApClients']] },
    wifiClients:  { url: ip => `/api/fortigate/${ip}/wifi/clients`,
                    cols: [['hostname','colFgtWcHost'], ['mac','colFgtWcMac'], ['ip','colFgtWcIp'],
                           ['ssid','colFgtWcSsid'], ['signal','colFgtWcSignal'], ['channel','colFgtWcChannel']] },
    // --- Settings ---
    // Contiene segreti (operator+ lato rotta): mai caricata di default, solo
    // dietro al pulsante esplicito in Impostazioni.
    fullConfig:   { url: ip => `/api/fortigate/${ip}/full-config`, cols: [] },
};

// Valore di un input, stringa vuota se l'elemento non c'è ancora.
function _fgtVal(id) {
    const el = document.getElementById(id);
    return el ? String(el.value || '').trim() : '';
}

let fgtDatasetRows = {};   // key -> { rows, source, apiError, error }
let fgtConnectedTarget = ''; // target IP per cui sono state autorizzate le chiamate API
let fgtCurrentHwProfile = null; // hardware profile resolved for connected target

// Un solo loader per tutte le viste. Un dataset che fallisce non è un
// errore della tab: su un FortiGate senza SD-WAN o senza controller WiFi
// il 502 è la risposta giusta, e la vista si rende vuota con il motivo nel
// title invece di sparare un toast rosso.
// Session kill: same filters as the sessions view, DELETE instead of POST.
// The route accepts an empty filter set and would then drop every session on
// the firewall, so an empty form is refused here rather than sent.
async function fgtKillSessions() {
    const ip = fgtCurrentTarget();
    if (!ip) return;
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    const src = _fgtVal('fgtSessSrc');
    const dst = _fgtVal('fgtSessDst');
    const port = _fgtVal('fgtSessPort');
    if (!src && !dst && !port) {
        showToast(L.msgFgtKillNeedsFilter || (tr('fgtSetAtLeastOne')), 'warning');
        return;
    }
    const shown = [src && `src=${src}`, dst && `dst=${dst}`, port && `dport=${port}`]
        .filter(Boolean).join(', ');
    const question = tr('fgtKillTheSessionsMatching', {shown: shown, ip: ip});
    if (!await uiConfirm(question)) return;
    const body = {};
    if (src) body.src_ip = src;
    if (dst) body.dst_ip = dst;
    if (port) body.dst_port = parseInt(port, 10);
    const res = await apiFetch(`/api/fortigate/${encodeURIComponent(ip)}/sessions`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    if (!res || !res.ok) {
        const e = res ? await res.json().catch(() => ({})) : {};
        showToast(e.detail || (tr('fgtSessionKillFailed')), 'error');
        return;
    }
    showToast(tr('fgtSessionsKilled'), 'success');
    loadFgtDataset('sessions');
}

async function loadFgtDataset(key) {
    const spec = FGT_DATASETS[key];
    if (!spec) return;
    const ip = fgtCurrentTarget();
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    const en = currentLang === 'en';
    if (!ip) {
        const host = document.getElementById('fgtView-' + key);
        if (host) {
            host.innerHTML = _fgtEmpty(fgtNoTargetText());
        }
        return;
    }
    if (!fgtConnectedTarget || fgtConnectedTarget !== ip) {
        const host = document.getElementById('fgtView-' + key);
        if (host) {
            host.innerHTML = _fgtEmpty(L.fgtSelectPrompt || (tr('fgtTargetSelectedClickQuery')));
        }
        return;
    }
    // Viste che interrogano un flusso o un client: aprire la pill le carica,
    // e senza il campo obbligatorio partirebbe una richiesta con la domanda
    // vuota. Il firewall risponderebbe pure — a un'altra domanda.
    if (spec.requires && !_fgtVal(spec.requires)) {
        const host = document.getElementById('fgtView-' + key);
        if (host) {
            const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
            host.innerHTML = _fgtEmpty(L.msgFgtFormRequired
                || (tr('fgtFillTheFormAbove')));
        }
        return;
    }
    // Il corpo si costruisce UNA volta e si conserva: la vista lo rimostra, e
    // rileggerlo dal form al momento del disegno mostrerebbe la domanda che
    // l'utente sta scrivendo ora al posto di quella a cui il firewall ha
    // risposto.
    const sent = spec.body ? spec.body() : {};
    const opts = spec.method === 'POST'
        ? { method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(sent) }
        : undefined;
    try {
        let url = spec.url(encodeURIComponent(ip));
        if (spec.withLang) {
            url += `?lang=${encodeURIComponent(currentLang || 'it')}`;
        }
        const res = await apiFetch(url, opts);
        if (res && res.ok) {
            const body = await res.json();
            // Secondo argomento: il corpo intero, per le rotte che non usano
            // l'involucro {source, data} (vedi clientDiagnosis).
            const data = spec.pick ? spec.pick(body.data, body) : body.data;
            fgtDatasetRows[key] = {
                rows: _fgtRows(data, spec),
                raw: data, source: body.source, apiError: body.api_error || null,
                sent,
                // policy-lookup risponde anche con l'interfaccia di ingresso
                // effettivamente usata, dedotta dalla rotta quando non e'
                // stata indicata: senza, il verdetto non e' interpretabile.
                srcintf: body.srcintf || null,
                errors: body.errors || null, error: null,
                // Eco della query effettiva (i log la restituiscono): serve a
                // distinguere "il firewall non ha quei log" da "abbiamo
                // chiesto un'altra cosa".
                query: { log_device: body.log_device, log_type: body.log_type,
                         log_subtype: body.log_subtype,
                         subtype_enforced: body.subtype_enforced,
                         days_queried: body.days_queried },
            };
        } else {
            const err = res ? await res.json().catch(() => ({})) : {};
            fgtDatasetRows[key] = { rows: [], raw: null, source: null, apiError: null,
                                    error: err.detail || 'HTTP ' + (res ? res.status : '?') };
        }
    } catch (e) {
        fgtDatasetRows[key] = { rows: [], raw: null, source: null, apiError: null, error: String(e) };
    }
    renderFgtDataset(key);
}

// Le risposte del service sono {source, data, api_error?} e `data` può
// essere lista, dict o testo CLI grezzo quando è scattato il fallback SSH.
// Il vecchio renderer conosceva solo il primo caso.
function renderFgtDataset(key) {
    const host = document.getElementById('fgtView-' + key);
    if (!host) return;
    const spec = FGT_DATASETS[key];
    const st = fgtDatasetRows[key];
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};

    if (!st) { host.innerHTML = _fgtEmpty(L.msgFgtNotLoaded || (tr('fgtNotLoaded'))); return; }
    if (st.error) {
        host.innerHTML = _fgtEmpty(tr('fgtNotAvailableOnThis'), st.error);
        return;
    }

    // Fallback SSH: dirlo. "REST non ha risposto e stiamo leggendo la CLI"
    // non è la stessa cosa di "il firewall ha risposto", e finora la UI lo
    // nascondeva.
    const badge = st.source === 'ssh'
        ? `<div style="margin-bottom:8px;"><span class="status warn" title="${escapeHtml(st.apiError || '')}">
             <i class="fa-solid fa-terminal"></i> ${escapeHtml(L.badgeFgtSshFallback || (tr('fgtCliFallbackRestFailed')))}</span></div>`
        : '';

    // Eco della query che il FortiGate ha effettivamente servito. Senza,
    // "questi non sono i log forward" è indistinguibile da "abbiamo chiesto
    // altro": il service restituisce log_device/log_type/log_subtype proprio
    // per poterlo dire, e finora nessuno lo mostrava.
    const eq = st.query || {};
    const qEcho = (eq.log_type || eq.log_subtype || eq.log_device)
        ? `<div style="margin-bottom:8px; font-size:11px; color:var(--text-muted);">
             ${escapeHtml(L.lblFgtLogEffective || (tr('fgtExecutedQuery')))}:
             <code style="font-family:var(--font-code);">log/${escapeHtml(eq.log_device || '?')}/${escapeHtml(eq.log_type || '?')}/${escapeHtml(eq.log_subtype || '?')}</code>
             ${eq.subtype_enforced ? `<span class="status warn" style="margin-left:8px;"
                  title="${escapeHtml(L.msgFgtSubtypeEnforcedHint || (tr('fgtFortiosReturnedOtherSubtypes')))}">${escapeHtml(L.badgeFgtSubtypeEnforced || (tr('fgtSubtypeFiltered')))}</span>` : ''}
             ${eq.days_queried ? `<span style="margin-left:8px;">${escapeHtml(
                  (L.lblFgtLogDaysQueried || (tr('fgtNDaySQueried')))
                      .replace('{n}', String(eq.days_queried)))}${
                  eq.days_queried >= 31 ? ' — ' + escapeHtml(L.msgFgtLogRangeCapped
                      || (tr('fgtRangeCappedAtDays'))) : ''}</span>` : ''}
           </div>`
        : '';
    const head = badge + qEcho;

    // Testo grezzo: configurazione completa, oppure l'uscita CLI di un
    // dataset che è caduto sul fallback SSH. In entrambi i casi sono migliaia
    // di righe, e un blocco unico senza ricerca non si consulta: si filtra per
    // riga e si racchiude in <details> (nativo: nessun toggle da scrivere).
    if (typeof st.raw === 'string') {
        const fi = document.getElementById('fgtFilter-' + key);
        if (fi) fi.style.display = '';          // c'è qualcosa da cercare, ora
        const q = (_fgtVal('fgtFilter-' + key) || '').toLowerCase();
        const all = st.raw.split('\n');
        const lines = q ? all.filter(l => l.toLowerCase().includes(q)) : all;
        const counter = q ? `${lines.length} / ${all.length}` : `${all.length}`;
        host.innerHTML = head + `<details open>
            <summary style="cursor:pointer; font-size:12px; color:var(--text-muted); margin-bottom:8px;">
              ${escapeHtml(counter)} ${escapeHtml(L.lblFgtLines || (tr('fgtLines')))}</summary>
            <pre style="font-family:var(--font-code); font-size:12px; background:var(--surface);
            border:1px solid var(--border); border-radius:0; padding:12px; margin:0;
            white-space:pre-wrap; max-height:420px; overflow:auto;">${escapeHtml(lines.join('\n'))}</pre>
          </details>`;
        return;
    }
    if (key === 'clientDiagnosis') { renderFgtClientDiagnosis(host, st, head); return; }
    if (key === 'advisor') { renderFgtAdvisor(host, st, head); return; }
    if (!st.rows.length) { host.innerHTML = head + _fgtEmpty(L.msgFgtObjEmpty || (tr('fgtNoData'))); return; }

    // Le risorse sono serie storiche, non un dict piatto: hanno un renderer
    // proprio (piccoli multipli + sparkline). Vedi renderFgtResources.
    if (key === 'resources') { renderFgtResources(host, st.rows[0] || {}, badge); return; }

    // Quale policy matcherebbe un flusso e' una RISPOSTA, non un dizionario:
    // l'operatore vuole leggere consentito/negato e il numero di policy, non
    // cercarli fra le chiavi. La risposta grezza resta sotto, per intero.
    if (key === 'policyLookup') { renderFgtPolicyLookup(host, st, head, L); return; }

    // Un dict singolo (HA) diventa una tabella chiave/valore.
    const isKv = st.rows.length === 1 && !spec.cols.some(([k]) => k in (st.rows[0] || {}));
    const filter = (_fgtVal('fgtFilter-' + key) || '').toLowerCase();
    const html = isKv ? _fgtKvTable(st.rows[0], st.errors) : _fgtColTable(spec.cols, st.rows, filter, L, key);
    host.innerHTML = head + html;
}

function _fgtEmpty(msg, title) {
    return `<div style="text-align:center; padding:20px; color:var(--text-muted); font-size:13px;"
        ${title ? `title="${escapeHtml(title)}"` : ''}>${escapeHtml(msg)}</div>`;
}

function _fgtCell(v) {
    if (Array.isArray(v)) v = v.map(x => (x && typeof x === 'object') ? (x.name || JSON.stringify(x)) : x).join(', ');
    if (v === null || v === undefined || v === '') return '—';
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
}

// --- Formattatori di colonna -----------------------------------------------
// Terzo elemento opzionale di una voce `cols`. Ricevono il valore GREZZO del
// dispositivo e restituiscono HTML: sono l'unico punto della tab in cui si
// costruisce markup attorno a un dato del FortiGate, quindi ognuno DEVE far
// passare il valore da escapeHtml(...) prima di interpolarlo. Un
// formattatore che dimentica di farlo è una XSS con sorgente il firewall.

// Stati che il FortiOS scrive in mille modi diversi per dire la stessa cosa.
const _FGT_OK = ['up', 'enable', 'enabled', 'online', 'accept', 'in-sync', 'insync', 'true', 'ok', 'valid', 'flow', 'hardware'];
const _FGT_BAD = ['down', 'disable', 'disabled', 'offline', 'deny', 'out-of-sync', 'false', 'expired', 'blocked', 'error'];

function _fgtNpuReasonHint(raw) {
    const low = String(raw || '').toLowerCase();
    if (low.includes('redir-to-ips')) return tr('fgtNpuReasonIps');
    if (low.includes('proxy') || low.includes('redir-to-av')) return tr('fgtNpuReasonProxy');
    if (low.includes('npu-disabled')) return tr('fgtNpuReasonDisabled');
    if (low.includes('non-npu-intf')) return tr('fgtNpuReasonNonNpu');
    if (low.includes('helper')) return tr('fgtNpuReasonHelper');
    if (low.includes('local')) return tr('fgtNpuReasonLocal');
    return '';
}

const FGT_FMT = {
    // Pastiglia verde/rossa/gialla. Riusa .status del design system invece di
    // inventare colori: gli stessi tre stati compaiono già altrove nell'app.
    badge(v) {
        if (v === null || v === undefined || v === '') return '—';
        const raw = String(typeof v === 'boolean' ? v : v).toLowerCase().trim();
        const kind = _FGT_OK.includes(raw) ? 'ok' : _FGT_BAD.includes(raw) ? 'bad' : 'warn';
        return `<span class="status ${kind}">${escapeHtml(String(v))}</span>`;
    },
    npu(v) {
        if (v === null || v === undefined || v === '') return '—';
        const raw = String(v).trim();
        if (!raw) return '—';
        if (raw.toUpperCase() === 'NPU') {
            return '<span class="status ok">NPU</span>';
        }
        const hint = _fgtNpuReasonHint(raw);
        return `<span class="status warn"${hint ? ` title="${escapeHtml(hint)}"` : ''}>${escapeHtml(raw)}</span>`;
    },
    // Barra 0-100. FortiOS restituisce spesso [{current: N}] invece di N.
    meter(v) {
        const n = Number(Array.isArray(v) ? (v[0] || {}).current : v);
        if (!isFinite(n)) return '—';
        const pct = Math.max(0, Math.min(100, n));
        const kind = pct >= 90 ? 'bad' : pct >= 75 ? 'warn' : 'ok';
        return `<span class="fgt-meter"><span class="fgt-meter-bar"><span class="fgt-meter-fill ${kind}"
            style="width:${pct}%"></span></span><span class="fgt-meter-num">${escapeHtml(pct.toFixed(0))}%</span></span>`;
    },
    // Epoch (secondi o millisecondi) -> data locale. 1786009452 non dice
    // niente a chi guarda una scadenza DHCP.
    time(v) {
        const n = Number(v);
        if (!isFinite(n) || n <= 0) return _fgtCell(v) === '—' ? '—' : escapeHtml(_fgtCell(v));
        // Sotto ~10^11 è in secondi, sopra in millisecondi.
        const d = new Date(n < 1e11 ? n * 1000 : n);
        if (isNaN(d.getTime())) return escapeHtml(String(v));
        return `<span title="${escapeHtml(String(v))}">${escapeHtml(d.toLocaleString())}</span>`;
    },
    // Contatori di byte: 14680064 non si legge, 14.0 MB sì.
    bytes(v) {
        const n = Number(v);
        if (!isFinite(n)) return _fgtCell(v) === '—' ? '—' : escapeHtml(_fgtCell(v));
        const u = ['B', 'KB', 'MB', 'GB', 'TB'];
        let i = 0, x = n;
        while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
        return escapeHtml((i ? x.toFixed(1) : String(x)) + ' ' + u[i]);
    },
};

// Righe di una risposta. Alcuni endpoint FortiOS non restituiscono una lista
// ma una MAPPA con chiave il nome dell'oggetto (monitor/system/interface ->
// {"port1": {...}, "port2": {...}}). Trattarla come riga singola incollava
// l'intero JSON in una cella: se la vista dichiara delle colonne e i valori
// sono tutti oggetti, la mappa è un elenco e va srotolata.
function _fgtRows(data, spec) {
    if (Array.isArray(data)) return data;
    if (data == null) return [];
    if (spec.cols.length && typeof data === 'object') {
        const vals = Object.values(data);
        if (vals.length && vals.every(v => v && typeof v === 'object' && !Array.isArray(v))) return vals;
    }
    return [data];
}

// Valore di cella già pronto per il DOM: col formattatore se la colonna ne
// dichiara uno, altrimenti testo escapato come sempre.
function _fgtFmtCell(row, key, fmt) {
    const v = row ? row[key] : undefined;
    if (fmt && FGT_FMT[fmt]) return FGT_FMT[fmt](v);
    return escapeHtml(_fgtCell(v));
}

// --- Risorse di sistema: piccoli multipli con sparkline ---------------------
// monitor/system/resource/usage NON è un valore puntuale: ogni metrica porta
// `current` più `historical` con finestre 1-min ... 24-hour, ognuna una lista
// di coppie [timestamp_ms, valore]. Renderla come dump chiave/valore
// significava incollare a schermo migliaia di numeri.
//
// Quattro metriche con unità diverse (percentuali contro un conteggio di
// sessioni) non vanno su un grafico solo: sarebbero due scale y sullo stesso
// piano, cioè una correlazione inventata. Una card per metrica.

const FGT_RES_WINDOWS = ['1-min', '10-min', '30-min', '1-hour', '12-hour', '24-hour'];
const FGT_RES_METRICS = [
    // chiave API, etichetta, unità ('pct' = soglie di stato, 'num' = neutro)
    ['cpu', 'CPU', 'pct'],
    ['mem', 'Memory|Memoria', 'pct'],
    ['disk', 'Disk|Disco', 'pct'],
    ['session', 'Sessions|Sessioni', 'num'],
];
let fgtResWindow = '1-hour';

function fgtSetResWindow(w) {
    fgtResWindow = w;
    renderFgtDataset('resources');
}

// FortiOS annida la metrica in un array di un elemento su alcune versioni.
function _fgtResEntry(v) { return Array.isArray(v) ? (v[0] || {}) : (v || {}); }

function _fgtSparkline(points, kind, w, h) {
    // Percentuali con scala fissa 0-100: auto-scalare farebbe sembrare una
    // salita drammatica un passaggio dal 5% al 6%.
    const vals = points.map(p => p[1]);
    const top = kind === 'pct' ? 100 : Math.max(1, ...vals);
    const n = points.length;
    const x = i => (n < 2 ? 0 : (i / (n - 1)) * w);
    const y = v => h - (Math.max(0, Math.min(top, v)) / top) * h;
    const line = points.map((p, i) => `${x(i).toFixed(1)},${y(p[1]).toFixed(1)}`).join(' ');
    const avg = vals.reduce((a, b) => a + b, 0) / (vals.length || 1);
    const last = points[n - 1];
    const stroke = kind !== 'pct' ? 'var(--primary)'
        : last && last[1] >= 90 ? 'var(--danger)'
        : last && last[1] >= 75 ? 'var(--warning)' : 'var(--success)';
    // ponytail: tooltip nativo via <title> invece di un crosshair su misura.
    // I valori sono comunque leggibili (attuale + min/media/max sotto la card
    // e la vista tabellare), quindi il crosshair aggiungerebbe JS senza
    // sbloccare un dato. Se servirà leggere il singolo campione, il passo
    // successivo è un layer nearest-point sul mousemove dell'svg.
    const when = t => { try { return new Date(t).toLocaleString(); } catch (e) { return String(t); } };
    const unit = kind === 'pct' ? '%' : '';
    const tip = last ? `${when(last[0])} — ${last[1]}${unit}` : '';
    return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" width="100%" height="${h}"
        style="display:block; overflow:visible;" role="img"
        aria-label="${escapeHtml(`${vals.length} campioni, min ${Math.min(...vals)}${unit}, max ${Math.max(...vals)}${unit}`)}">
        <title>${escapeHtml(tip)}</title>
        <line x1="0" y1="${y(avg).toFixed(1)}" x2="${w}" y2="${y(avg).toFixed(1)}"
              stroke="var(--border)" stroke-width="1" vector-effect="non-scaling-stroke"/>
        <polyline points="${line}" fill="none" stroke="${stroke}" stroke-width="2"
              stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke"/>
        ${last ? `<circle cx="${x(n - 1).toFixed(1)}" cy="${y(last[1]).toFixed(1)}" r="3"
              fill="${stroke}" stroke="var(--surface)" stroke-width="2" vector-effect="non-scaling-stroke"/>` : ''}
      </svg>`;
}

function renderFgtResources(host, usage, badge) {
    const en = currentLang === 'en';
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    const lbl = s => { const [e, i] = s.split('|'); return i && !en ? i : e; };

    // Una sola riga di filtro sopra TUTTE le card: un selettore per card
    // rispondrebbe a domande diverse in grafici affiancati.
    const bar = `<div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px;">` +
        FGT_RES_WINDOWS.map(w =>
            `<button type="button" class="ca-pill${w === fgtResWindow ? ' active' : ''}"
                 data-fgt-res-win="${escapeHtml(w)}">${escapeHtml(w)}</button>`).join('') +
        `</div>`;

    const cards = FGT_RES_METRICS.map(([k, label, kind]) => {
        const e = _fgtResEntry(usage[k]);
        const hist = (e.historical || {})[fgtResWindow] || {};
        // FortiOS elenca i campioni dal più recente: si ordina per tempo
        // crescente, altrimenti la sparkline scorre all'indietro.
        const pts = (Array.isArray(hist.values) ? hist.values : [])
            .filter(p => Array.isArray(p) && p.length >= 2)
            .slice().sort((a, b) => a[0] - b[0]);
        const unit = kind === 'pct' ? '%' : '';
        const cur = e.current;
        const stat = (name, v) => `<span style="color:var(--text-muted);">${escapeHtml(name)}
            <strong style="color:var(--text); font-variant-numeric:tabular-nums;">${escapeHtml(
                v == null ? '—' : String(v) + unit)}</strong></span>`;
        return `<div class="panel" style="margin:0; padding:14px;">
            <div style="display:flex; align-items:baseline; justify-content:space-between; gap:8px;">
              <span style="font-size:11px; text-transform:uppercase; color:var(--text-muted); font-weight:700; letter-spacing:.04em;">${escapeHtml(lbl(label))}</span>
              <span style="font-family:var(--font-display); font-size:21px;">${escapeHtml(cur == null ? '—' : String(cur) + unit)}</span>
            </div>
            <div style="margin:10px 0 8px; min-height:48px;">${pts.length
                ? _fgtSparkline(pts, kind, 240, 48)
                : `<div style="font-size:12px; color:var(--text-muted); padding:14px 0;">${escapeHtml(L.msgFgtNoHistory || (tr('fgtNoHistoryInThis')))}</div>`}</div>
            <div style="display:flex; gap:12px; font-size:11px; flex-wrap:wrap;">
              ${stat(tr('fgtMin'), hist.min)}${stat(tr('fgtAvg'), hist.average)}${stat('max', hist.max)}
            </div>
          </div>`;
    }).join('');

    // Gemello tabellare: i valori restano leggibili senza passare dal grafico.
    const rows = FGT_RES_METRICS.map(([k, label, kind]) => {
        const e = _fgtResEntry(usage[k]);
        const h = (e.historical || {})[fgtResWindow] || {};
        const u = kind === 'pct' ? '%' : '';
        const c = v => `<td style="padding:6px 12px; font-family:var(--font-code); font-size:12px; font-variant-numeric:tabular-nums;">${escapeHtml(v == null ? '—' : String(v) + u)}</td>`;
        return `<tr style="border-bottom:1px solid var(--border);">
            <td style="padding:6px 12px; font-weight:600;">${escapeHtml(lbl(label))}</td>
            ${c(e.current)}${c(h.min)}${c(h.average)}${c(h.max)}</tr>`;
    }).join('');
    const table = `<details style="margin-top:12px;">
        <summary style="cursor:pointer; font-size:12px; color:var(--text-muted);">${escapeHtml(L.lblFgtTableView || (tr('fgtTableView')))}</summary>
        <div class="table-wrap" style="margin-top:8px;"><table style="width:100%; font-size:13px; border-collapse:collapse;">
          <thead><tr style="border-bottom:1px solid var(--border); background:var(--surface-3);">
            <th style="padding:6px 12px; text-align:left;"></th>
            <th style="padding:6px 12px; text-align:left;">${escapeHtml(tr('fgtCurrent'))}</th>
            <th style="padding:6px 12px; text-align:left;">min</th>
            <th style="padding:6px 12px; text-align:left;">${escapeHtml(tr('fgtAvg'))}</th>
            <th style="padding:6px 12px; text-align:left;">max</th>
          </tr></thead><tbody>${rows}</tbody></table></div>
      </details>`;

    host.innerHTML = badge + bar +
        `<div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:12px;">${cards}</div>` +
        table;
}

// `errors` (opzionale): mappa chiave->motivo per i rami che sono falliti
// senza far fallire l'intero dataset (es. security-profiles per famiglia
// senza licenza). Si evidenzia la riga col motivo nel title.
// Il verdetto di una policy-lookup, ricavato SOLO da cio' che il firewall ha
// detto. FortiOS risponde con `policy_id` e `success`; l'azione della policy
// non e' in questa risposta, sta nella policy stessa — che la pill Policy ha
// gia' scaricato quando e' stata aperta. Se non c'e', si mostra il numero e si
// dice dove leggerla, invece di indovinare un consentito/negato.
function _fgtLookupVerdict(data, policiesRows) {
    const d = data || {};
    const id = (d.policy_id !== undefined && d.policy_id !== null) ? Number(d.policy_id) : null;
    if (d.success === false || id === null || Number.isNaN(id)) {
        return { kind: 'nomatch', color: 'var(--warning)', icon: 'fa-circle-question',
                 label: tr('fgtLookupNoMatch'), note: tr('fgtLookupNoMatchNote') };
    }
    // policyid 0 e' la deny implicita di FortiOS: una corrispondenza vera, e
    // la risposta piu' frequente quando qualcosa "non passa".
    if (id === 0) {
        return { kind: 'deny', color: 'var(--danger)', icon: 'fa-ban', policyId: 0,
                 label: tr('fgtLookupDenied'), note: tr('fgtLookupImplicitDeny') };
    }
    const pol = (policiesRows || []).find(r => Number(r.policyid) === id) || null;
    const action = pol && String(pol.action || '').toLowerCase();
    if (action === 'accept') {
        return { kind: 'accept', color: 'var(--success)', icon: 'fa-circle-check',
                 policyId: id, policyName: pol.name, label: tr('fgtLookupAllowed') };
    }
    if (action === 'deny') {
        return { kind: 'deny', color: 'var(--danger)', icon: 'fa-ban',
                 policyId: id, policyName: pol.name, label: tr('fgtLookupDenied') };
    }
    return { kind: 'matched', color: 'var(--primary)', icon: 'fa-circle-info',
             policyId: id, policyName: pol && pol.name,
             label: tr('fgtLookupMatched'), note: tr('fgtLookupOpenPolicies') };
}

function renderFgtPolicyLookup(host, st, head, L) {
    const data = st.raw || {};
    const sent = st.sent || {};
    const v = _fgtLookupVerdict(data, (fgtDatasetRows.policies || {}).rows);
    host.innerHTML = head + _fgtVerdictHtml(v, {
        src: sent.src_ip, dest: sent.dest, port: sent.dest_port, protocol: sent.protocol,
        srcintf: st.srcintf, derived: !!st.srcintf && !sent.srcintf }) + `
      <details>
        <summary style="cursor:pointer; font-size:12px; color:var(--text-muted); margin-bottom:8px;">
          ${escapeHtml(tr('fgtLookupRawAnswer'))}</summary>
        ${_fgtKvTable(data, st.errors)}
      </details>`;
}

// Verdict banner plus the flow it answers for. Shared by the Policy lookup
// pill and the client diagnosis: the same question gets the same answer.
// `flow` is optional: without one (no destination asked) only the banner.
function _fgtVerdictHtml(v, flow) {
    const dash = '<span style="color:var(--text-muted);">—</span>';
    const policyLine = (v.policyId === undefined || v.policyId === null)
        ? ''
        : `<div style="font-size:13px; opacity:.85;">${escapeHtml(tr('fgtLookupPolicyN', { n: v.policyId }))}${
              v.policyName ? ' · ' + escapeHtml(v.policyName) : ''}</div>`;
    const f = flow || null;
    // ICMP has no port: showing ':443' next to it read as part of the question.
    const port = f && f.port && String(f.protocol).toUpperCase() !== 'ICMP' ? ':' + escapeHtml(String(f.port)) : '';
    return `
      <div style="border:1px solid ${v.color};
                  background:color-mix(in srgb, ${v.color} 8%, transparent);
                  padding:14px 16px; margin-bottom:12px;">
        <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
          <i class="fa-solid ${v.icon}" style="color:${v.color}; font-size:17px;" aria-hidden="true"></i>
          <strong style="font-size:17px; color:${v.color}; letter-spacing:.3px;">${escapeHtml(v.label)}</strong>
          ${policyLine}
        </div>
        ${v.note ? `<div style="margin-top:6px; font-size:12px; color:var(--text-muted);">${escapeHtml(v.note)}</div>` : ''}
      </div>
      ${f ? `
      <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;
                  font-family:var(--font-code); font-size:13px; background:var(--surface-2);
                  border:1px solid var(--border); padding:10px 14px; margin-bottom:12px;">
        <strong>${f.src ? escapeHtml(f.src) : dash}</strong>
        <i class="fa-solid fa-arrow-right" style="color:var(--text-muted);" aria-hidden="true"></i>
        <strong>${f.dest ? escapeHtml(f.dest) + port : dash}</strong>
        <span class="badge">${escapeHtml(f.protocol || 'TCP')}</span>
        <span style="color:var(--text-muted); font-family:var(--font-main, sans-serif); font-size:12px;">
          ${escapeHtml(tr('fgtLookupIngress'))}: ${f.srcintf ? escapeHtml(f.srcintf) : dash}${
            f.derived ? ' <em>(' + escapeHtml(tr('fgtLookupIngressDerived')) + ')</em>' : ''}
        </span>
      </div>` : ''}`;
}

// --- Client diagnosis ---------------------------------------------------------
// The operator asks two things: does the firewall see this client, and does
// its traffic to the destination pass. The verdict answers the second first;
// each row below says what one source knows about THIS client. The old view
// printed "OK" when the API answered and the size of the whole ARP/DHCP table,
// which read as "the client is fine" whatever the truth was.

const _FGT_DIAG_IP = ['ip', 'ipv4_address', 'ip_address', 'ip_addr'];
const _FGT_DIAG_MAC = ['mac', 'mac_address', 'macaddr'];
const _fgtMacKey = (s) => String(s || '').toLowerCase().replace(/[^0-9a-f]/g, '');
const _FGT_DIAG_DENY = ['deny', 'block', 'blocked', 'dropped', 'ip-conn'];

function _fgtDiagRows(body, sent) {
    const secs = body.sections || {};
    const isMac = body.client_type === 'mac';
    const ip = isMac ? body.resolved_ip : body.client;
    const mac = isMac ? _fgtMacKey(body.client) : '';
    const isClient = (e) => !!e && typeof e === 'object' && (
        (!!ip && _FGT_DIAG_IP.some(k => String(e[k] || '') === ip)) ||
        (!!mac && _FGT_DIAG_MAC.some(k => _fgtMacKey(e[k]) === mac)));
    // CLI text (SSH fallback): whole-token search, so 10.0.1.2 is not 10.0.1.20.
    const needle = String(ip || body.client || '');
    const inText = (t) => !!needle && new RegExp(
        `(^|[^0-9a-f.:])${needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}($|[^0-9a-f])`, 'i').test(t);
    const names = {
        device_inventory: tr('fgtDiagSecInventory'), arp: tr('fgtDiagSecArp'),
        dhcp_leases: tr('fgtDiagSecDhcp'), sessions: tr('fgtDiagSecSessions'),
        traffic_logs: tr('fgtDiagSecLogs'), wifi_clients: tr('fgtDiagSecWifi'),
    };
    const rows = [];
    const row = (name, kind, outcome, detail) =>
        rows.push({ label: names[name] || name, kind, outcome, detail: detail || '' });

    for (const [name, raw] of Object.entries(secs)) {
        if (name === 'policy_lookup') continue;          // it is the verdict
        const s = raw || {};
        const data = s.data;
        if (s.error) { row(name, 'bad', tr('fgtDiagError'), s.error); continue; }
        if (name === 'sessions') {
            let n = null;
            if (Array.isArray(data)) n = data.length;
            else if (data && Array.isArray(data.details)) n = data.details.length;
            else if (typeof data === 'string') {
                const m = data.match(/total session[s]?\s*:?\s*(\d+)/i);
                n = m ? Number(m[1]) : null;
            }
            if (n === null) row(name, 'warn', '—', _fgtCell(data).slice(0, 300));
            else if (n > 0) row(name, 'ok', tr('fgtDiagSessions', { n }));
            else row(name, 'warn', tr('fgtDiagNoSessions'), tr('fgtDiagNoSessionsNote'));
        } else if (name === 'traffic_logs') {
            const logs = Array.isArray(data) ? data : [];
            if (!logs.length) { row(name, 'warn', tr('fgtDiagNoLogs')); continue; }
            const deny = logs.filter(l => _FGT_DIAG_DENY.includes(String(l.action || '').toLowerCase())).length;
            const toDest = sent.dest ? logs.filter(l => String(l.dstip || '') === sent.dest).length : 0;
            row(name, deny ? 'warn' : 'ok', String(logs.length),
                tr('fgtDiagLogs', { n: logs.length, deny }) +
                (sent.dest ? ' · ' + tr('fgtDiagLogsToDest', { n: toDest, dest: sent.dest }) : ''));
        } else if (Array.isArray(data)) {
            const hit = data.find(isClient);
            if (hit) {
                const parts = [isMac ? (hit.ip || hit.ipv4_address) : (hit.mac || hit.mac_address),
                               hit.hostname || hit.host, hit.interface || hit.detected_interface,
                               hit.ssid, hit.os_name];
                row(name, 'ok', tr('fgtDiagFound'), parts.filter(Boolean).map(String).join(' · '));
            } else {
                row(name, 'warn', tr('fgtDiagNotFound'), tr('fgtDiagNotInTable', { n: data.length }));
            }
        } else if (typeof data === 'string') {
            const hit = inText(data);
            row(name, hit ? 'ok' : 'warn', hit ? tr('fgtDiagFound') : tr('fgtDiagNotFound'), tr('fgtDiagCliText'));
        } else {
            row(name, 'warn', '—', _fgtCell(data).slice(0, 300));
        }
    }
    return rows;
}

function renderFgtClientDiagnosis(host, st, head) {
    const body = st.raw || {};
    const sent = st.sent || {};
    const secs = body.sections || {};
    const ip = body.client_type === 'mac' ? body.resolved_ip : body.client;
    const pl = secs.policy_lookup;
    const info = { color: 'var(--text-muted)', icon: 'fa-circle-info' };
    let verdict;
    if (!sent.dest) {
        verdict = _fgtVerdictHtml({ ...info, label: tr('fgtDiagNoDestTitle'), note: tr('fgtDiagNoDest') });
    } else if (!ip) {
        verdict = _fgtVerdictHtml({ ...info, label: tr('fgtDiagNoIpTitle'), note: tr('fgtDiagNoIp') });
    } else if (!pl || pl.error) {
        verdict = _fgtVerdictHtml({ color: 'var(--warning)', icon: 'fa-triangle-exclamation',
                                    label: tr('fgtDiagLookupFailed'), note: (pl && pl.error) || '' });
    } else {
        verdict = _fgtVerdictHtml(_fgtLookupVerdict(pl.data, (fgtDatasetRows.policies || {}).rows), {
            src: ip, dest: sent.dest, port: sent.dest_port, protocol: sent.protocol,
            srcintf: pl.srcintf, derived: !!pl.srcintf });
    }
    const rows = _fgtDiagRows(body, sent).map(r => `<tr style="border-bottom:1px solid var(--border);">
        <td style="padding:8px 12px; font-weight:600; width:24%;">${escapeHtml(r.label)}</td>
        <td style="padding:8px 12px; width:16%;"><span class="status ${r.kind}">${escapeHtml(r.outcome)}</span></td>
        <td style="padding:8px 12px; font-size:12px;">${escapeHtml(r.detail)}</td></tr>`).join('');
    host.innerHTML = head + verdict + `
      <div class="table-wrap" style="margin-top:0;"><table style="width:100%; font-size:13px; border-collapse:collapse;">
        <thead><tr>
          <th style="text-align:left; padding:8px 12px;">${escapeHtml(tr('colFgtDiagSection'))}</th>
          <th style="text-align:left; padding:8px 12px;">${escapeHtml(tr('colFgtDiagOutcome'))}</th>
          <th style="text-align:left; padding:8px 12px;">${escapeHtml(tr('colFgtDiagDetail'))}</th>
        </tr></thead><tbody>${rows}</tbody></table></div>
      ${pl && !pl.error ? `<details style="margin-top:12px;">
        <summary style="cursor:pointer; font-size:12px; color:var(--text-muted); margin-bottom:8px;">
          ${escapeHtml(tr('fgtLookupRawAnswer'))}</summary>
        ${_fgtKvTable(pl.data || {}, null)}
      </details>` : ''}`;
}

function _fgtKvTable(obj, errors) {
    const rows = Object.entries(obj || {}).map(([k, v]) => {
        const err = errors && errors[k];
        const warn = err ? 'color:var(--warning);' : '';
        const title = err ? ` title="${escapeHtml(err)}"` : '';
        return `<tr style="border-bottom:1px solid var(--border);">
           <td style="padding:8px 12px; font-weight:600; width:32%;">${escapeHtml(k)}</td>
           <td style="padding:8px 12px; font-family:var(--font-code); font-size:12px;${warn}"${title}>${escapeHtml(_fgtCell(v))}</td>
         </tr>`;
    }).join('');
    return `<div class="table-wrap" style="margin-top:0;"><table style="width:100%; font-size:13px; border-collapse:collapse;"><tbody>${rows}</tbody></table></div>`;
}

function renderFgtAdvisor(host, st, head) {
    const data = st.raw || {};
    const hw = data.hardware_profile || null;
    if (hw) fgtCurrentHwProfile = hw;
    const summary = data.summary || {};
    const recs = Array.isArray(data.recommendations) ? data.recommendations : [];

    let hwHtml = '';
    if (hw) {
        const notesHtml = Array.isArray(hw.notes) && hw.notes.length
            ? `<ul style="margin:8px 0 0 18px; padding:0; font-size:12px; color:var(--text-muted);">${
                hw.notes.map(n => `<li>${escapeHtml(n)}</li>`).join('')}</ul>`
            : '';
        hwHtml = `<div class="panel" style="margin:0 0 12px; padding:12px 14px;">
            <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap;">
              <strong><i class="fa-solid fa-microchip" style="color:var(--primary);"></i> ${escapeHtml(tr('fgtAdvisorHwTitle'))}</strong>
              <span style="font-family:var(--font-code); font-size:12px;">${escapeHtml(hw.model || '—')}${hw.version ? ' · v' + escapeHtml(hw.version) : ''}</span>
            </div>
            <div style="display:flex; gap:14px; flex-wrap:wrap; margin-top:6px; font-size:12px; color:var(--text-muted);">
              <span>${escapeHtml(tr('fgtAdvisorFamily'))}: <strong style="color:var(--text);">${escapeHtml(hw.family || 'generic')}</strong></span>
              <span>${escapeHtml(tr('fgtAdvisorNpu'))}: <strong style="color:var(--text);">${escapeHtml((hw.npu || '?') + ' / ' + (hw.cp || '?'))}</strong></span>
              <span>${escapeHtml(tr('fgtAdvisorRam'))}: <strong style="color:var(--text);">${escapeHtml(hw.ram_tier || 'unknown')}</strong></span>
            </div>
            ${notesHtml}
          </div>`;
    }

    host.innerHTML = head + hwHtml + '<div class="fgt-adv"></div>';
    fgtAdvisorMount(host.querySelector('.fgt-adv'), recs, summary);
}

// --- Advisor: master-detail view ---------------------------------------------
// Shared with the Security Audit tab, which runs the same advisor on a config
// backup (netsec-audit.js). Selection, severity filter and grouping live per
// container element: rendering the container again starts from scratch.
const FGT_ADV_SEVS = ['CRITICAL', 'HIGH', 'WARN', 'INFO'];
const FGT_ADV_PROFILES = [['ssl-ssh-profile', 'SSL'], ['av-profile', 'AV'], ['webfilter-profile', 'Web'],
    ['application-list', 'App'], ['dnsfilter-profile', 'DNS'], ['ips-sensor', 'IPS']];
// Proxy-only and feature-set-only profiles: the snapshot carries them only when set.
const FGT_ADV_PROXY_PROFILES = [['icap-profile', 'ICAP'], ['waf-profile', 'WAF'],
    ['videofilter-profile', 'Video'], ['casb-profile', 'CASB'], ['ssh-filter-profile', 'SSH'],
    ['emailfilter-profile', 'Email'], ['dlp-profile', 'DLP'], ['file-filter-profile', 'File']];
const _fgtAdvState = new WeakMap();

const _fgtAdvSev = (r) => String(r.severity || 'INFO').toUpperCase();
const _fgtAdvList = (v) => Array.isArray(v) ? v.join(', ') : String(v == null ? '' : v);
const _fgtAdvDot = (sev) => `<span class="fgt-adv-dot sev-${escapeHtml(sev)}" aria-hidden="true"></span>`;
const _fgtAdvCause = () => `<span class="fgt-adv-cause">● ${escapeHtml(tr('fgtAdvCause'))}</span>`;
const _fgtAdvVdom = (vd) => vd ? `<span class="badge">${escapeHtml(tr('fgtAdvisorVdom', { name: vd }))}</span>` : '';

function _fgtAdvGroupKey(r) {
    const vd = r.vdom || '';
    if (r.policy_id) return `p|${vd}|${r.policy_id}`;
    if (r.profile) return `f|${vd}|${r.profile.kind}|${r.profile.name}`;
    return `g|${vd}`;
}

function fgtAdvisorMount(el, recs, summary) {
    if (!el) return;
    const list = Array.isArray(recs) ? recs : [];
    _fgtAdvState.set(el, { recs: list, summary: summary || {}, sev: '', mode: 'policy',
                           sel: list.length ? list[0].id : '' });
    el.addEventListener('click', (e) => _fgtAdvClick(el, e));
    _fgtAdvRender(el);
}
window.fgtAdvisorMount = fgtAdvisorMount;

function _fgtAdvClick(el, e) {
    const st = _fgtAdvState.get(el);
    const b = e.target.closest('[data-action^="fgt-adv-"]');
    if (!st || !b) return;
    const act = b.dataset.action;
    const val = b.dataset.id || b.dataset.sev || b.dataset.mode || '';
    if (act === 'fgt-adv-pick') {
        st.sel = val;
        const r = st.recs.find(x => x.id === val);
        if (r && st.sev && _fgtAdvSev(r) !== st.sev) st.sev = '';
    } else if (act === 'fgt-adv-sev') {
        st.sev = val;
        const vis = st.recs.filter(r => !st.sev || _fgtAdvSev(r) === st.sev);
        if (vis.length && !vis.some(r => r.id === st.sel)) st.sel = vis[0].id;
    } else if (act === 'fgt-adv-mode') {
        st.mode = val === 'sev' ? 'sev' : 'policy';
    } else {
        return;
    }
    _fgtAdvRender(el);
    // The clicked button was replaced: put keyboard focus back on its twin, or
    // on the detail when the list sits above it (narrow screens).
    if (act === 'fgt-adv-pick' && window.matchMedia('(max-width: 1000px)').matches) {
        const h = el.querySelector('.fgt-adv-title');
        if (h) { h.focus(); h.scrollIntoView({ block: 'start' }); }
        return;
    }
    const twin = Array.from(el.querySelectorAll(`[data-action="${act}"]`))
        .find(x => (x.dataset.id || x.dataset.sev || x.dataset.mode || '') === val);
    if (twin) twin.focus();
}

function _fgtAdvRender(el) {
    const st = _fgtAdvState.get(el);
    if (!st) return;
    const recs = st.recs, summary = st.summary;
    const count = `<span class="fgt-adv-count">${escapeHtml(tr('fgtAdvisorCount', {
        total: summary.total != null ? summary.total : recs.length,
        policies: summary.policies_analyzed != null ? summary.policies_analyzed : 0,
    }))}</span>`;
    if (!recs.length) {
        el.innerHTML = `<div class="fgt-adv-bar">${count}</div>
          <div class="panel" style="margin:0; padding:14px; color:var(--success);"><i class="fa-solid fa-circle-check"></i> ${escapeHtml(tr('fgtAdvisorClean'))}</div>`;
        return;
    }
    const chip = (sev, label, n) => `<button type="button" class="chip-choice fgt-adv-chip" data-action="fgt-adv-sev"
        data-sev="${escapeHtml(sev)}" aria-pressed="${st.sev === sev}">${sev ? _fgtAdvDot(sev) : ''}${escapeHtml(label)} <b>${n}</b></button>`;
    const seg = (mode, key) => `<button type="button" class="chip-choice" data-action="fgt-adv-mode"
        data-mode="${mode}" aria-pressed="${st.mode === mode}">${escapeHtml(tr(key))}</button>`;
    const bar = `<div class="fgt-adv-bar">
        <div class="fgt-adv-chips" role="group" aria-label="${escapeHtml(tr('fgtAdvSevFilter'))}">${
            chip('', tr('fgtAdvSevAll'), recs.length)}${
            FGT_ADV_SEVS.map(s => chip(s, s, recs.filter(r => _fgtAdvSev(r) === s).length)).join('')}</div>
        ${count}
        <div class="fgt-adv-seg" role="group" aria-label="${escapeHtml(tr('fgtAdvGroupBy'))}">${
            seg('policy', 'fgtAdvByPolicy')}${seg('sev', 'fgtAdvBySeverity')}</div>
      </div>`;
    const vis = recs.filter(r => !st.sev || _fgtAdvSev(r) === st.sev);
    const sel = vis.find(r => r.id === st.sel);
    el.innerHTML = bar + `<div class="fgt-adv-md">
        <div class="fgt-adv-list">${_fgtAdvListHtml(vis, st)}</div>
        <div class="fgt-adv-detail" tabindex="0" role="region" aria-label="${escapeHtml(tr('fgtAdvDetailRegion'))}">${sel ? _fgtAdvDetailHtml(sel, recs)
            : `<div class="fgt-adv-empty">${escapeHtml(tr('fgtAdvNone'))}</div>`}</div>
      </div>`;
}

function _fgtAdvItem(r, st) {
    const sev = _fgtAdvSev(r);
    const meta = [r.category || ''];
    if (st.mode === 'sev') {
        if (r.vdom) meta.push(tr('fgtAdvisorVdom', { name: r.vdom }));
        meta.push(r.policy_id ? tr('fgtAdvisorPolicyRef', { id: r.policy_id })
            : r.profile ? tr('fgtAdvProfileGroup', { name: r.profile.name }) : tr('fgtAdvisorAllPolicies'));
    }
    return `<button type="button" class="fgt-adv-item" data-action="fgt-adv-pick" data-id="${escapeHtml(r.id)}"
        aria-pressed="${r.id === st.sel}">${_fgtAdvDot(sev)}<span class="visually-hidden">${escapeHtml(sev)}</span>
        <span><span class="fgt-adv-ti">${escapeHtml(r.title || '')}</span>
        <span class="fgt-adv-ca">${escapeHtml(meta.filter(Boolean).join(' · '))}</span></span></button>`;
}

function _fgtAdvFlowMini(p) {
    const a = (k) => escapeHtml(_fgtAdvList(p[k]) || '—');
    return `${a('srcintf')} <i>→</i> ${a('dstintf')} <i>·</i> ${a('srcaddr')} <i>→</i> ${a('dstaddr')} <i>·</i> ${a('service')}`;
}

function _fgtAdvListHtml(vis, st) {
    if (st.mode === 'sev') return vis.map(r => _fgtAdvItem(r, st)).join('');
    const groups = new Map();
    vis.forEach(r => {
        const k = _fgtAdvGroupKey(r);
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(r);
    });
    return Array.from(groups.values()).map(rs => {
        const r0 = rs[0];  // recs arrive sorted by severity: the first is the worst
        let title, sub = '';
        if (r0.policy_id) {
            title = `<span class="fgt-adv-mono">#${escapeHtml(r0.policy_id)}</span> ${escapeHtml(r0.policy_name || '')}`;
            if (r0.policy) sub = _fgtAdvFlowMini(r0.policy);
        } else if (r0.profile) {
            title = escapeHtml(tr('fgtAdvProfileGroup', { name: r0.profile.name }));
            sub = escapeHtml([r0.category || '',
                tr('fgtAdvUsedBy', { n: (r0.profile.used_by || []).length })].filter(Boolean).join(' · '));
        } else {
            title = escapeHtml(tr('fgtAdvisorAllPolicies'));
        }
        return `<div class="fgt-adv-grp"><div class="fgt-adv-grp-h">
            <div class="fgt-adv-grp-t">${_fgtAdvDot(_fgtAdvSev(r0))}<span>${title}</span>${_fgtAdvVdom(r0.vdom)}</div>
            ${sub ? `<div class="fgt-adv-flowmini">${sub}</div>` : ''}</div>
            ${rs.map(r => _fgtAdvItem(r, st)).join('')}</div>`;
    }).join('');
}

function _fgtAdvPolicyCard(p, hl, vdom) {
    const L = _fgtAdvList;
    const hit = (...keys) => keys.some(k => hl.has(k));
    const node = (on, label, v, s) => `<div class="fgt-adv-node${on ? ' hit' : ''}">
        <div class="k">${escapeHtml(label)}${on ? _fgtAdvCause() : ''}</div><div class="v">${escapeHtml(v || '—')}</div>
        ${s ? `<div class="s">${escapeHtml(s)}</div>` : ''}</div>`;
    const row = (on, label, v) => `<div class="k${on ? ' hit' : ''}">${escapeHtml(label)}</div>
        <div class="v${on ? ' hit' : ''}">${v}${on ? _fgtAdvCause() : ''}</div>`;
    const traffic = p.bytes != null ? [
        FGT_FMT.bytes(p.bytes),
        p.hit_count != null ? escapeHtml(tr('fgtAdvHits', { n: p.hit_count })) : '',
        p.last_used ? escapeHtml(tr('fgtAdvLastUsed')) + ' ' + FGT_FMT.time(p.last_used) : '',
    ].filter(Boolean).join(' · ') : '';
    const action = String(p.action || '').toUpperCase();
    const prof = FGT_ADV_PROFILES.map(([k, lab]) => `<span class="fgt-adv-prof${p[k] ? '' : ' none'}${
        hl.has(k) ? ' hit' : ''}"><b>${lab}</b>${escapeHtml(p[k] || '—')}</span>`).join('')
        + FGT_ADV_PROXY_PROFILES.filter(([k]) => p[k]).map(([k, lab]) => `<span class="fgt-adv-prof${
            hl.has(k) ? ' hit' : ''}"><b>${lab}</b>${escapeHtml(p[k])}</span>`).join('');
    return `<div class="fgt-adv-card">
      <div class="fgt-adv-card-top"><b class="fgt-adv-mono">#${escapeHtml(p.id)}</b><b>${escapeHtml(p.name || '')}</b>
        ${_fgtAdvVdom(vdom)}<span class="badge">${escapeHtml(tr('fgtAdvPositionTag', { n: p.position }))}</span>
        ${traffic ? `<span class="fgt-adv-traffic">${traffic}</span>` : ''}</div>
      <div class="fgt-adv-flow">
        ${node(hit('srcintf', 'srcaddr'), tr('fgtAdvFrom') + (p.src_is_wan ? ' · WAN' : ''), L(p.srcintf), L(p.srcaddr))}
        <span class="fgt-adv-arrow" aria-hidden="true">→</span>
        <div class="fgt-adv-gate"><span class="status ${action === 'ACCEPT' ? 'ok' : 'bad'}">${escapeHtml(action || '—')}</span>
          <div class="s">${escapeHtml(L(p.service))}</div></div>
        <span class="fgt-adv-arrow" aria-hidden="true">→</span>
        ${node(hit('dstintf', 'dstaddr'), tr('fgtAdvTo') + (p.dst_is_wan ? ' · WAN' : '') + (p.is_vip ? ' · VIP' : ''),
               L(p.dstintf), p.vip || L(p.dstaddr))}
      </div>
      <div class="fgt-adv-kv">
        ${row(hit('service'), tr('fgtAdvService'), escapeHtml(L(p.service) || '—'))}
        ${row(hit('nat'), 'NAT', escapeHtml(p.nat || '—'))}
        ${row(hit('inspection-mode', 'auto-asic-offload'), tr('fgtAdvInspection'),
              escapeHtml(`${p['inspection-mode'] || '—'} · asic-offload ${p['auto-asic-offload'] || '—'}`))}
        ${row(hit('utm-status', ...FGT_ADV_PROFILES.map(x => x[0]), ...FGT_ADV_PROXY_PROFILES.map(x => x[0])), tr('fgtAdvProfiles'),
              `<span class="fgt-adv-soft">utm ${escapeHtml(p['utm-status'] || '—')}</span>${prof}`)}
        ${row(hit('position'), tr('fgtAdvPosition'),
              escapeHtml('#' + p.position) + (p.bytes != null ? ' · ' + FGT_FMT.bytes(p.bytes) : ''))}
      </div></div>`;
}

function _fgtAdvProfileCard(f, hl, category) {
    const rows = (f.fields || []).map(x => {
        const on = hl.has(x.key);
        return `<div class="k${on ? ' hit' : ''}">${escapeHtml(x.key)}</div>
          <div class="v${on ? ' hit' : ''}">${escapeHtml(x.value || tr('fgtAdvEmpty'))}${on ? _fgtAdvCause() : ''}</div>`;
    }).join('');
    const used = (f.used_by || []).map(u =>
        `<span class="fgt-adv-prof">#${escapeHtml(u.id)}${u.name ? ' ' + escapeHtml(u.name) : ''}</span>`).join('');
    return `<div class="fgt-adv-card">
      <div class="fgt-adv-card-top"><b class="fgt-adv-mono">${escapeHtml(f.name || '')}</b>
        <span class="badge">${escapeHtml(category || f.kind || '')}</span></div>
      <div class="fgt-adv-kv">${rows}
        <div class="k">${escapeHtml(tr('fgtAdvUsedByPolicies'))}</div><div class="v">${used || '—'}</div></div></div>`;
}

function _fgtAdvDetailHtml(r, recs) {
    const sev = _fgtAdvSev(r);
    const hl = new Set(r.highlight || []);
    const sec = (key, body) => `<section class="fgt-adv-sec"><h4>${escapeHtml(tr(key))}</h4>${body}</section>`;
    const checks = Array.isArray(r.checks) ? r.checks : [];
    const fv = (c) => c.field ? `${c.field} = ${c.value || tr('fgtAdvEmpty')}` : (c.value || '');
    const sevCls = (sev === 'CRITICAL' || sev === 'HIGH') ? 'bad' : sev === 'WARN' ? 'warn' : 'idle';
    let html = `<div class="fgt-adv-dh"><span class="status ${sevCls}">${escapeHtml(sev)}</span>
        <span class="badge">${escapeHtml(r.category || '')}</span>${_fgtAdvVdom(r.vdom)}
        <span class="fgt-adv-mono fgt-adv-id">${escapeHtml(r.id)}</span></div>
      <h3 class="fgt-adv-title" tabindex="-1">${escapeHtml(r.title || '')}</h3>`;
    if (r.policy) html += sec('fgtAdvPolicyInUse', _fgtAdvPolicyCard(r.policy, hl, r.vdom));
    else if (r.profile) html += sec('fgtAdvProfileInUse', _fgtAdvProfileCard(r.profile, hl, r.category));

    const bad = checks.filter(c => !c.ok), good = checks.filter(c => c.ok);
    let why = '';
    if (bad.length) {
        why += `<ul class="fgt-adv-why">${bad.map(c => `<li><span class="fgt-adv-ic" aria-hidden="true">!</span>
            <div><div>${escapeHtml(c.text || '')}</div>${fv(c) ? `<div class="fgt-adv-f">${escapeHtml(fv(c))}</div>` : ''}</div></li>`).join('')}</ul>`;
    }
    if (good.length) {
        why += `<div class="fgt-adv-ok"><div class="fgt-adv-ok-h">${escapeHtml(tr('fgtAdvNotProblems'))}</div>${
            good.map(c => `<div><span class="fgt-adv-tick" aria-hidden="true">✓</span> ${escapeHtml(c.text || '')}${
                fv(c) ? ` <span class="fgt-adv-f">· ${escapeHtml(fv(c))}</span>` : ''}</div>`).join('')}</div>`;
    }
    const risk = r.risk || r.detail || '';
    if (risk) why += `<div class="fgt-adv-risk"><i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i>
        <div><b>${escapeHtml(tr('fgtAdvRisk'))}:</b> ${escapeHtml(risk)}</div></div>`;
    if (why) html += sec('fgtAdvProblems', why);

    const changes = Array.isArray(r.changes) ? r.changes : [];
    let fix = '';
    if (changes.length) {
        fix += `<table class="fgt-adv-diff"><thead><tr><th scope="col">${escapeHtml(tr('fgtAdvField'))}</th>
            <th scope="col">${escapeHtml(tr('fgtAdvCurrent'))}</th><th scope="col">${escapeHtml(tr('fgtAdvProposed'))}</th></tr></thead>
            <tbody>${changes.map(c => `<tr><td>${escapeHtml(c.field || '')}</td><td class="old">${escapeHtml(c.old || '—')}</td>
            <td class="new">${escapeHtml(c.new || '—')}</td></tr>`).join('')}</tbody></table>`;
    }
    if (r.reuse_note) fix += `<div class="fgt-adv-reuse"><i class="fa-solid fa-recycle" aria-hidden="true"></i> ${escapeHtml(r.reuse_note)}</div>`;
    if (r.cli) {
        // The copy button sits beside the <summary>, not inside it: a button
        // nested in the summary's own button role is unreachable to a reader.
        fix += `<div class="fgt-cli-wrap fgt-adv-cli">
            <button type="button" class="btn btn-secondary btn-small" data-action="fgt-copy-cli">
              <i class="fa-regular fa-copy" aria-hidden="true"></i> ${escapeHtml(tr('btnFgtCopyCli'))}</button>
            <details><summary>${escapeHtml(tr('fgtAdvisorCliRemediation'))}</summary>
              <pre class="fgt-cli-snippet">${escapeHtml(r.cli)}</pre></details></div>`;
    }
    if (fix) html += sec('fgtAdvChange', fix);

    const key = _fgtAdvGroupKey(r);
    const sib = r.policy_id ? recs.filter(x => x.id !== r.id && _fgtAdvGroupKey(x) === key) : [];
    if (sib.length) {
        html += sec('fgtAdvMore', `<div class="fgt-adv-sib">${sib.map(s => `<button type="button" class="chip-choice"
            data-action="fgt-adv-pick" data-id="${escapeHtml(s.id)}">${_fgtAdvDot(_fgtAdvSev(s))}${escapeHtml(s.title || '')}</button>`).join('')}</div>`);
    }
    return html;
}

// Copy the CLI snippet next to a [data-action="fgt-copy-cli"] button.
function fgtCopyCli(copyBtn) {
    const wrap = copyBtn.closest('.fgt-cli-wrap');
    const pre = wrap ? wrap.querySelector('.fgt-cli-snippet') : null;
    const txt = pre ? (pre.textContent || '') : '';
    if (!txt) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(() => showToast(tr('fgtCliCopied'), 'success')).catch(() => {});
    } else {
        const ta = document.createElement('textarea');
        ta.value = txt;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        showToast(tr('fgtCliCopied'), 'success');
    }
}
window.fgtCopyCli = fgtCopyCli;

function fgtBuildSnifferCli(filters, hwProfile) {
    const src = String((filters && filters.src) || '').trim();
    const dst = String((filters && filters.dst) || '').trim();
    const port = String((filters && filters.port) || '').trim();
    const intf = String((filters && filters.intf) || '').trim();
    if (!src && !dst && !port && !intf) {
        return { error: tr('fgtSnifferNeedFilter'), cli: '', note: '' };
    }
    const exprParts = [];
    if (src) exprParts.push(`host ${src}`);
    if (dst && dst !== src) exprParts.push(`host ${dst}`);
    if (port) exprParts.push(`port ${port}`);
    const pktExpr = exprParts.join(' and ');
    const pktIntf = intf || 'any';
    const stdLine = `diagnose sniffer packet ${pktIntf} "${pktExpr}" 4 0 l`;
    if (hwProfile && hwProfile.is_vm) {
        return { error: '', cli: stdLine, note: tr('fgtSnifferVmNote') };
    }
    const lines = ['diagnose npu sniffer filter clear'];
    if (intf) lines.push(`diagnose npu sniffer filter intf ${intf}`);
    if (src) lines.push(`diagnose npu sniffer filter srcip ${src}`);
    if (dst) lines.push(`diagnose npu sniffer filter dstip ${dst}`);
    if (port) lines.push(`diagnose npu sniffer filter dport ${port}`);
    lines.push('diagnose npu sniffer start');
    lines.push(stdLine);
    lines.push('diagnose npu sniffer stop');
    lines.push('diagnose npu sniffer filter clear');
    return { error: '', cli: lines.join('\n'), note: tr('fgtSnifferWarn') };
}

function fgtRenderSnifferCli() {
    const box = document.getElementById('fgtSnifferCliBox');
    if (!box) return;
    const res = fgtBuildSnifferCli({
        src: _fgtVal('fgtSessSrc'),
        dst: _fgtVal('fgtSessDst'),
        port: _fgtVal('fgtSessPort'),
        intf: _fgtVal('fgtSessIntf'),
    }, fgtCurrentHwProfile);
    if (res.error) {
        box.style.display = 'none';
        box.innerHTML = '';
        showToast(res.error, 'warning');
        return;
    }
    box.style.display = '';
    box.innerHTML = `<div class="panel fgt-cli-wrap" style="margin:0; padding:12px 14px;">
        <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:6px;">
          <strong style="font-size:13px;"><i class="fa-solid fa-terminal" style="color:var(--primary);"></i> ${escapeHtml(tr('fgtSnifferTitle'))}</strong>
          <button type="button" class="btn btn-secondary btn-small" style="width:auto;" data-action="fgt-copy-cli">
            <i class="fa-regular fa-copy"></i> ${escapeHtml(tr('btnFgtCopyCli'))}
          </button>
        </div>
        ${res.note ? `<div style="font-size:12px; color:var(--warning); margin-bottom:8px;">${escapeHtml(res.note)}</div>` : ''}
        <pre class="fgt-cli-snippet" style="font-family:var(--font-code); font-size:12px; background:var(--surface-2); border:1px solid var(--border); padding:10px; margin:0; white-space:pre-wrap; overflow:auto;">${escapeHtml(res.cli)}</pre>
      </div>`;
}

// `key` serve al dettaglio riga: la riga cliccata è ritrovata per indice
// nell'array ORIGINALE (non in quello filtrato), altrimenti con un filtro
// attivo si aprirebbe il dettaglio di un'altra riga.
function _fgtColTable(cols, rows, filter, L, key) {
    const text = r => cols.map(([k]) => _fgtCell(r ? r[k] : undefined)).join(' ').toLowerCase();
    const idx = rows.map((r, i) => i);
    const shown = filter ? idx.filter(i => text(rows[i]).includes(filter)) : idx;
    const head = `<th style="padding:8px 6px; width:22px;"></th>` +
        cols.map(([, lk]) => `<th style="padding:8px 12px; text-align:left;">${escapeHtml(L[lk] || lk)}</th>`).join('');
    const body = shown.map(i => {
        const r = rows[i];
        // Una policy con contatore a zero è un rilievo d'audit, non una riga
        // qualunque: si evidenzia.
        //
        // I difetti statici dal backup e i contatori rispondono a due domande
        // diverse. "Mai colpita" puo' voler dire solo che quel traffico non si
        // e' ancora presentato. "Coperta da una regola precedente" dice che non
        // potrebbe scattare comunque. Insieme non lasciano scampo: e' una
        // regola morta, e va segnalata piu' forte di entrambe le meta'.
        const defects = (r && r.findings) || [];
        const blocked = defects.some(f => f.key === 'shadowed' || f.key === 'unreachable');
        const confirmedDead = blocked && r && r.never_hit;
        const dead = confirmedDead ? 'color:var(--danger);'
                   : (blocked || (r && r.never_hit)) ? 'color:var(--warning);' : '';
        const mark = confirmedDead
            ? `<i class="fa-solid fa-circle-xmark" style="color:var(--danger); font-size:10px;" title="${escapeHtml(L.lblFgtPolDeadRule || 'Regola morta: coperta da una precedente e mai colpita')}"></i>`
            : blocked
            ? `<i class="fa-solid fa-triangle-exclamation" style="color:var(--warning); font-size:10px;" title="${escapeHtml(L.lblFgtPolShadowed || 'Coperta da una regola precedente')}"></i>`
            : `<i class="fa-solid fa-chevron-right" style="font-size:10px;"></i>`;
        const tds = cols.map(([k, , fmt]) =>
            `<td style="padding:8px 12px; font-family:var(--font-code); font-size:12px;${dead}">${_fgtFmtCell(r, k, fmt)}</td>`).join('');
        // Le colonne mostrano una manciata di campi; un log di traffico ne ha
        // decine (porte, interfacce, byte, app, country, sessionid...). Il
        // dettaglio apre la riga GREZZA, come il pannello Details della GUI
        // del FortiGate, invece di allargare la tabella a 40 colonne.
        return `<tr class="fgt-row" style="border-bottom:1px solid var(--border); cursor:pointer;"
                    data-fgt-key="${escapeHtml(key)}" data-fgt-idx="${i}"
                    title="${escapeHtml(L.lblFgtRowDetails || 'Dettagli')}">
              <td style="padding:8px 6px; color:var(--text-muted);">${mark}</td>
              ${tds}</tr>
            <tr class="fgt-row-detail" style="display:none;"><td colspan="${cols.length + 1}" style="padding:0 12px 12px;"></td></tr>`;
    }).join('');
    return `<div class="table-wrap" style="margin-top:0;">
        <table style="width:100%; font-size:13px; border-collapse:collapse;">
          <thead><tr style="border-bottom:1px solid var(--border); background:var(--surface-3);">${head}</tr></thead>
          <tbody>${body}</tbody>
        </table></div>`;
}

// Apre/chiude il dettaglio di una riga. Costruito alla prima apertura: con
// 100 log da ~40 campi, renderli tutti in anticipo sarebbe 4000 righe di DOM
// che nessuno guarda.
function fgtToggleRow(key, idx, tr) {
    const detail = tr.nextElementSibling;
    if (!detail || !detail.classList.contains('fgt-row-detail')) return;
    const open = detail.style.display !== 'none';
    const chevron = tr.querySelector('i');
    if (open) {
        detail.style.display = 'none';
        if (chevron) chevron.className = 'fa-solid fa-chevron-right';
        return;
    }
    const cell = detail.firstElementChild;
    if (cell && !cell.dataset.built) {
        const row = ((fgtDatasetRows[key] || {}).rows || [])[idx] || {};
        cell.innerHTML = _fgtKvTable(row);
        cell.dataset.built = '1';
    }
    detail.style.display = '';
    if (chevron) chevron.className = 'fa-solid fa-chevron-down';
}

// --- Caricamento tab ---
function loadFgtTab() {
    if (fgtPane === 'settings' && !document.body.classList.contains('role-admin')) {
        fgtPane = 'overview';
    }
    populateFgtPrevDeviceSelects();
    loadFgtTargets().then(() => {
        fgtDatasetRows = {};   // target può essere cambiato: niente dati stantii
        fgtSwitchView(fgtPane);
    });
}

let fgtLiveActivePill = 'policyLookup';

function loadFgtLiveTab() {
    loadFgtTargets().then(() => {
        fgtDatasetRows = {};
        fgtPickView('live', fgtLiveActivePill || 'policyLookup');
    });
}
window.loadFgtLiveTab = loadFgtLiveTab;

// Fortinet devices of the inventory, inside the tenant selected at the top.
function fgtInventoryDevices() {
    const tenant = window.globalSelectedTenant || 'all';
    return (globalDevices || []).filter(dev =>
        (dev.Vendor || '').toLowerCase() === 'fortinet' && (tenant === 'all' || dev.Group === tenant));
}

function populateFgtPrevDeviceSelects() {
    const fgtDevices = fgtInventoryDevices();
    const opts = `<option value="" data-i18n="optFgtSelectDevice">${tr('optFgtSelectDevice')}</option>` +
        fgtDevices.map(dev =>
            `<option value="${escapeHtml(dev.IP)}" title="${escapeHtml(dev.Hostname || dev.IP)}">${escapeHtml(dev.IP)} (${escapeHtml(dev.Hostname || 'unknown')})</option>`
        ).join('');
    ['fgtPrevTokenDevice'].forEach(id => {
        const select = document.getElementById(id);
        if (!select) return;
        const currentValue = select.value;
        select.innerHTML = opts;
        if (currentValue) select.value = currentValue;
    });
}

// --- Token API (admin-only) ---

async function loadFgtPrevTokens() {
    try {
        const res = await apiFetch('/api/fortigate/tokens');
        if (!res || !res.ok) {
            document.getElementById('fgtPrevTokensEmpty').style.display = '';
            document.getElementById('fgtPrevTokensTable').style.display = 'none';
            return;
        }
        renderFgtPrevTokensTable(await res.json());
    } catch (e) {
        console.error('Errore caricamento token FortiGate:', e);
    }
}

function renderFgtPrevTokensTable(tokens) {
    const tbody = document.getElementById('fgtPrevTokensTableBody');
    const emptyMsg = document.getElementById('fgtPrevTokensEmpty');
    const table = document.getElementById('fgtPrevTokensTable');
    if (!tbody) return;

    const entries = Object.entries(tokens || {});
    if (!entries.length) {
        tbody.innerHTML = '';
        table.style.display = 'none';
        emptyMsg.style.display = '';
        return;
    }

    table.style.display = '';
    emptyMsg.style.display = 'none';
    tbody.innerHTML = entries.map(([ip, conf]) => {
        const port = conf.port || 443;
        const verifyTls = conf.verify_tls !== false ? tr('otCompYes') : 'No';
        const status = '<span class="status ok"><i class="fa-solid fa-check"></i> ' + tr('fgtConfigured') + '</span>';
        return `<tr style="border-bottom:1px solid var(--border);">
            <td style="padding:8px 12px;">${escapeHtml(ip)}</td>
            <td style="padding:8px 12px;">${port}</td>
            <td style="padding:8px 12px;">${verifyTls}</td>
            <td style="padding:8px 12px;">${status}</td>
        </tr>`;
    }).join('');
}

async function saveFgtPrevToken() {
    const ip = document.getElementById('fgtPrevTokenDevice').value.trim();
    const token = document.getElementById('fgtPrevTokenValue').value;
    const port = parseInt(document.getElementById('fgtPrevTokenPort').value) || 443;
    const verifyTls = document.getElementById('fgtPrevTokenVerifyTls').checked;
    const st = document.getElementById('fgtPrevTokenStatus');

    if (!ip) { showToast(tr('fgtSelectAFortigateDevice'), 'warning'); return; }
    if (port < 1 || port > 65535) { showToast(tr('fgtInvalidPort'), 'error'); return; }
    if (!token) { showToast(tr('fgtEnterAToken'), 'warning'); return; }

    const res = await apiFetch('/api/fortigate/token', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, token, port, verify_tls: verifyTls })
    });
    if (res && res.ok) {
        showToast(tr('fgtTokenSavedSuccessfullyEncrypted'), 'success');
        document.getElementById('fgtPrevTokenValue').value = '';
        document.getElementById('fgtPrevTokenPort').value = '443';
        document.getElementById('fgtPrevTokenVerifyTls').checked = true;
        document.getElementById('fgtPrevTokenDevice').value = '';
        if (st) st.textContent = '';
        await loadFgtPrevTokens();
    } else {
        const err = res ? await res.json().catch(() => ({})) : {};
        showToast(`${tr('uiError')}${err.detail || (tr('fgtTokenSaveFailed'))}`, 'error');
    }
}

async function removeFgtPrevToken() {
    const ip = document.getElementById('fgtPrevTokenDevice').value.trim();
    if (!ip) { showToast(tr('fgtSelectAFortigateDevice'), 'warning'); return; }
    if (!await uiConfirm(tr('fgtRemoveTheApiToken', {ip: ip}))) return;

    const res = await apiFetch('/api/fortigate/token', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, token: "", port: 443, verify_tls: false })
    });
    if (res && res.ok) {
        showToast(tr('fgtTokenRemovedSuccessfully'), 'success');
        document.getElementById('fgtPrevTokenDevice').value = '';
        await loadFgtPrevTokens();
    } else {
        const err = res ? await res.json().catch(() => ({})) : {};
        showToast(`${tr('uiError')}${err.detail || (tr('fgtTokenRemovalFailed'))}`, 'error');
    }
}

async function testFgtPrevToken() {
    const ip = document.getElementById('fgtPrevTokenDevice').value.trim();
    if (!ip) { showToast(tr('fgtSelectAFortigateDevice'), 'warning'); return; }

    const statusDiv = document.getElementById('fgtPrevTokenStatus');
    statusDiv.textContent = tr('fgtTesting');
    statusDiv.style.color = 'var(--text-muted)';

    const res = await apiFetch(`/api/fortigate/${encodeURIComponent(ip)}/status`);
    if (res && res.ok) {
        const data = await res.json();
        const source = data.source || 'unknown';
        const results = data.data || {};
        let hostname = results.hostname || results.host || 'Unknown';
        let version = results.version || results.FortiOS_version || 'Unknown';
        if (results.results) {
            hostname = results.results.hostname || hostname;
            version = results.results.version || version;
        }
        let msg = `Test OK (${source}): ${hostname} v${version}`;
        if (source === 'ssh' && data.api_error) {
            msg += tr('fgtRestApiFailed', {api_error: data.api_error});
        }
        showToast(msg, 'success');
        statusDiv.textContent = msg;
        statusDiv.style.color = 'var(--success)';
    } else {
        const err = res ? await res.json().catch(() => ({})) : {};
        const msg = `${tr('fgtTestFailed')}${err.detail || (tr('fgtDeviceUnreachable'))}`;
        showToast(msg, 'error');
        statusDiv.textContent = msg;
        statusDiv.style.color = 'var(--danger)';
    }
}

// --- Multi-target FortiGate: selettore + modale di gestione ---------------
// Ogni FortiGate configurato (services/fortigate_service.py, JSON con
// "_active" per il target corrente) può avere un nome descrittivo. Il
// selettore in testa alla tab imposta il target attivo lato server; il
// modale "Gestisci FortiGate" elenca/aggiunge/modifica/rimuove i target e
// ne testa la connessione. Stringhe derivate dal FortiGate/inventario
// passano sempre da escapeHtml(x).

// L'IP su cui operano tutte le viste: il target attivo scelto in testa alla tab.
function fgtCurrentTarget() {
    const liveActive = document.getElementById('tab-fw-live')?.classList.contains('active');
    if (liveActive) return _fgtVal('fgtLiveTargetSelect') || _fgtVal('fgtTargetSelect');
    return _fgtVal('fgtTargetSelect');
}

let fgtTargetsCache = [];

async function loadFgtTargets() {
    try {
        const res = await apiFetch('/api/fortigate/targets');
        fgtTargetsCache = (res && res.ok) ? await res.json() : [];
    } catch (e) {
        console.error('Errore caricamento target FortiGate:', e);
        fgtTargetsCache = [];
    }
    renderFgtTargetSelect();
}

function renderFgtTargetSelect() {
    const selects = ['fgtTargetSelect', 'fgtLiveTargetSelect']
        .map(id => document.getElementById(id))
        .filter(Boolean);
    if (!selects.length) return;
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    const tenant = window.globalSelectedTenant || 'all';
    const targets = tenant === 'all'
        ? fgtTargetsCache
        : fgtTargetsCache.filter(t => !t.group || t.group === tenant);
    const html = (!fgtTargetsCache.length || !targets.length)
        ? `<option value="">${escapeHtml(L.optFgtNoTargets || '-- nessun target configurato --')}</option>`
        : targets.map(t => {
            const label = `${t.name || t.ip} (${t.ip})`;
            return `<option value="${escapeHtml(t.ip)}" ${t.active ? 'selected' : ''}>${escapeHtml(label)}</option>`;
        }).join('');
    selects.forEach(sel => { sel.innerHTML = html; });
    syncFgtKillButton();
}

// Ending sessions needs a firewall to end them on.
function syncFgtKillButton() {
    const kill = /** @type {HTMLButtonElement|null} */ (document.getElementById('btnFgtSessionKill'));
    if (kill) kill.disabled = !_fgtVal('fgtLiveTargetSelect');
}

// Empty view without a target: how to add the first one, or pick one.
function fgtNoTargetText() {
    if (fgtTargetsCache.length) return tr('fgtNoTargetSelected');
    // Only an administrator has the button the first text points to.
    return tr(isAdminRole(currentRole) ? 'fgtNoTargetYet' : 'fgtNoTargetAskAdmin');
}

async function onFgtTargetSelectChange(e) {
    const srcEl = e && e.target;
    const ip = (srcEl && srcEl.value) || fgtCurrentTarget();
    ['fgtTargetSelect', 'fgtLiveTargetSelect'].forEach(id => {
        const el = document.getElementById(id);
        if (el && ip && el.value !== ip) el.value = ip;
    });
    syncFgtKillButton();
    fgtConnectedTarget = '';
    fgtCurrentHwProfile = null;
    fgtDatasetRows = {};
    const sbox = document.getElementById('fgtSnifferCliBox');
    if (sbox) { sbox.style.display = 'none'; sbox.innerHTML = ''; }
    if (ip && document.body.classList.contains('role-admin')) {
        await apiFetch('/api/fortigate/targets/active', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip })
        });
    }
    if (document.getElementById('tab-fw-live')?.classList.contains('active')) {
        fgtPickView('live', fgtLiveActivePill || 'policyLookup');
    } else {
        fgtSwitchView(fgtPane);
    }
}

function openFgtManageModal() {
    populateFgtMgrDeviceSelect();
    resetFgtMgrForm();
    renderFgtMgrTable();
    openModal('fgtManageModal');
}

function closeFgtManageModal() {
    closeModal('fgtManageModal');
}

function populateFgtMgrDeviceSelect() {
    const fgtDevices = fgtInventoryDevices();
    const sel = document.getElementById('fgtMgrIp');
    if (!sel) return;
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    const current = sel.value;
    sel.innerHTML = `<option value="">${escapeHtml(L.optFgtSelectDevice || '-- seleziona dispositivo --')}</option>` +
        fgtDevices.map(dev =>
            `<option value="${escapeHtml(dev.IP)}">${escapeHtml(dev.IP)} (${escapeHtml(dev.Hostname || 'unknown')})</option>`
        ).join('');
    if (current) sel.value = current;
}

function renderFgtMgrTable() {
    const tbody = document.getElementById('fgtMgrTableBody');
    const table = document.getElementById('fgtMgrTable');
    const emptyMsg = document.getElementById('fgtMgrEmpty');
    if (!tbody) return;
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};

    if (!fgtTargetsCache.length) {
        tbody.innerHTML = '';
        table.style.display = 'none';
        emptyMsg.style.display = '';
        return;
    }
    table.style.display = '';
    emptyMsg.style.display = 'none';

    tbody.innerHTML = fgtTargetsCache.map(t => {
        const ip = escapeHtml(t.ip);
        const name = escapeHtml(t.name || '');
        const tlsBadge = t.verify_tls
            ? `<span class="status ok">${escapeHtml(L.badgeFgtTestOk || 'OK')}</span>`
            : `<span class="status warn">off</span>`;
        return `<tr style="border-bottom:1px solid var(--border);" data-ip="${ip}">
            <td style="padding:8px 12px;">${name || '—'}${t.keepalive
                ? ` <span class="badge" title="${escapeHtml(tr('lblFgtKeepalive'))}">${escapeHtml(tr('badgeFgtKeepalive'))}</span>` : ''}</td>
            <td style="padding:8px 12px; font-family:var(--font-code);">${ip}</td>
            <td style="padding:8px 12px;">${t.port}</td>
            <td style="padding:8px 12px;">${tlsBadge}</td>
            <td style="padding:8px 12px; text-align:center;">
                <input type="radio" name="fgtMgrActiveRadio" aria-label="${escapeHtml(tr('colFgtMgrActive'))} ${ip}" ${t.active ? 'checked' : ''} data-fgt-action="activate-target" data-ip="${ip}">
            </td>
            <td style="padding:8px 12px; text-align:center;">
                <button type="button" class="btn btn-secondary btn-small" style="width:auto; margin:0;" data-fgt-action="test-target" data-ip="${ip}">${L.btnFgtMgrTest || '<i class="fa-solid fa-plug"></i>'}</button>
                <span class="fgt-mgr-test-result" style="margin-left:6px; font-size:11px;"></span>
            </td>
            <td style="padding:8px 12px; text-align:right; white-space:nowrap;">
                <button type="button" class="btn btn-secondary btn-small" style="width:auto; margin:0;" data-fgt-action="edit-target" data-ip="${ip}" title="${tr('uiEdit')}"><i class="fa-solid fa-pen"></i></button>
                <button type="button" class="btn btn-danger btn-small" style="width:auto; margin:0;" data-fgt-action="delete-target" data-ip="${ip}">${L.btnFgtMgrDelete || '<i class="fa-solid fa-trash"></i>'}</button>
            </td>
        </tr>`;
    }).join('');
}

function resetFgtMgrForm() {
    document.getElementById('fgtMgrEditIp').value = '';
    document.getElementById('fgtMgrName').value = '';
    const ipSel = document.getElementById('fgtMgrIp');
    if (ipSel) { ipSel.value = ''; ipSel.disabled = false; }
    document.getElementById('fgtMgrPort').value = '443';
    document.getElementById('fgtMgrVerifyTls').checked = true;
    document.getElementById('fgtMgrKeepalive').checked = false;
    const tokenInput = document.getElementById('fgtMgrToken');
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    tokenInput.value = '';
    tokenInput.placeholder = L.phFgtMgrTokenNew || 'token API';
    const st = document.getElementById('fgtMgrStatus');
    if (st) st.textContent = '';
}

function editFgtMgrTarget(ip) {
    const t = fgtTargetsCache.find(x => x.ip === ip);
    if (!t) return;
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    document.getElementById('fgtMgrEditIp').value = t.ip;
    document.getElementById('fgtMgrName').value = t.name || '';
    const ipSel = document.getElementById('fgtMgrIp');
    if (ipSel) { ipSel.value = t.ip; ipSel.disabled = true; }
    document.getElementById('fgtMgrPort').value = t.port || 443;
    document.getElementById('fgtMgrVerifyTls').checked = !!t.verify_tls;
    document.getElementById('fgtMgrKeepalive').checked = !!t.keepalive;
    const tokenInput = document.getElementById('fgtMgrToken');
    tokenInput.value = '';
    tokenInput.placeholder = L.phFgtMgrTokenEdit || '•••• invariato';
}

async function saveFgtMgrTarget() {
    const editIp = document.getElementById('fgtMgrEditIp').value.trim();
    const ip = editIp || document.getElementById('fgtMgrIp').value.trim();
    const name = document.getElementById('fgtMgrName').value.trim();
    const port = parseInt(document.getElementById('fgtMgrPort').value) || 443;
    const verifyTls = document.getElementById('fgtMgrVerifyTls').checked;
    const keepalive = document.getElementById('fgtMgrKeepalive').checked;
    const token = document.getElementById('fgtMgrToken').value;
    const st = document.getElementById('fgtMgrStatus');
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};

    if (!ip) { showToast(tr('fgtSelectAFortigateDevice'), 'warning'); return; }
    if (port < 1 || port > 65535) { showToast(tr('fgtInvalidPort'), 'error'); return; }

    let res;
    if (editIp) {
        // Modifica: aggiornamento parziale via PUT, token omesso/vuoto = resta
        // quello già salvato ("•••• invariato" è quindi veritiero).
        res = await apiFetch(`/api/fortigate/targets/${encodeURIComponent(editIp)}`, {
            method: 'PUT', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, port, verify_tls: verifyTls, keepalive, token: token || null })
        });
    } else {
        // Nuovo target: il token è obbligatorio (flusso esistente di creazione).
        if (!token) { showToast(tr('fgtEnterAToken'), 'warning'); return; }
        res = await apiFetch('/api/fortigate/token', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip, token, port, verify_tls: verifyTls, keepalive, name })
        });
    }
    if (res && res.ok) {
        showToast(L.msgFgtTargetSaved || 'Target FortiGate salvato.', 'success');
        if (st) st.textContent = '';
        resetFgtMgrForm();
        await loadFgtTargets();
        renderFgtMgrTable();
        populateFgtPrevDeviceSelects();
    } else {
        const err = res ? await res.json().catch(() => ({})) : {};
        showToast(`${tr('uiError')}${err.detail || ''}`, 'error');
    }
}

async function activateFgtMgrTarget(ip) {
    const res = await apiFetch('/api/fortigate/targets/active', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip })
    });
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    if (res && res.ok) {
        showToast(L.msgFgtTargetActivated || 'Target FortiGate attivo aggiornato.', 'success');
        await loadFgtTargets();
        renderFgtMgrTable();
    } else {
        await toastApiError(res);
    }
}

async function testFgtMgrTarget(ip, btn) {
    const row = btn.closest('tr');
    const resultSpan = row ? row.querySelector('.fgt-mgr-test-result') : null;
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    if (resultSpan) resultSpan.textContent = tr('fgtTesting');
    const res = await apiFetch(`/api/fortigate/targets/${encodeURIComponent(ip)}/test`, { method: 'POST' });
    const data = res ? await res.json().catch(() => ({ ok: false })) : { ok: false };
    if (resultSpan) {
        if (data.ok) {
            resultSpan.innerHTML = `<span class="status ok">${escapeHtml(L.badgeFgtTestOk || 'OK')}${data.version ? ' v' + escapeHtml(data.version) : ''}</span>`;
        } else {
            resultSpan.innerHTML = `<span class="status bad" title="${escapeHtml(data.error || '')}">${escapeHtml(L.badgeFgtTestFail || 'Fallito')}</span>`;
        }
    }
}

async function deleteFgtMgrTarget(ip) {
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    if (!await uiConfirm(L.confirmFgtTargetDelete || 'Rimuovere questo target FortiGate?')) return;
    const res = await apiFetch('/api/fortigate/token', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, token: '', port: 443, verify_tls: false })
    });
    if (res && res.ok) {
        showToast(L.msgFgtTargetDeleted || 'Target FortiGate rimosso.', 'success');
        resetFgtMgrForm();
        await loadFgtTargets();
        renderFgtMgrTable();
        populateFgtPrevDeviceSelects();
    } else {
        const err = res ? await res.json().catch(() => ({})) : {};
        showToast(`${tr('uiError')}${err.detail || ''}`, 'error');
    }
}

// --- Sotto-tab -------------------------------------------------------------
// Panes locali, non tab-content separate: condividono un solo target e un
// solo contesto di dispositivo, quindi switchTab() non c'entra.
const FGT_PANES = ['overview', 'network', 'firewall', 'security', 'wifi', 'settings'];
// Prima vista di ogni pane: si carica da sola quando il pane si apre.
const FGT_PANE_DEFAULT = {
    network: 'interfaces', firewall: 'addresses',
    security: 'bannedUsers', wifi: 'wifiAps', live: 'policyLookup',
};
let fgtPane = 'overview';

function fgtSwitchView(pane) {
    if (pane === 'settings' && !document.body.classList.contains('role-admin')) {
        pane = 'overview';
    }
    fgtPane = pane;
    FGT_PANES.forEach(p => {
        const el = document.getElementById('fgtPane-' + p);
        if (el) el.style.display = p === pane ? '' : 'none';
        const btn = document.getElementById('fgtSub-' + p);
        if (btn) btn.classList.toggle('active', p === pane);
    });
    if (pane === 'overview') { renderFgtOverview(); return; }
    if (pane === 'settings') { loadFgtPrevTokens(); loadFgtTargets(); return; }
    const key = FGT_PANE_DEFAULT[pane];
    if (key) fgtPickView(pane, key);
}

// Sceglie la vista dentro un pane. Carica solo alla prima apertura: i dati
// restano finché non si preme Aggiorna, altrimenti ogni click rifà una
// chiamata REST al firewall.
function fgtPickView(pane, key) {
    if (pane === 'live') fgtLiveActivePill = key;
    const scopeSel = pane === 'live' ? '#tab-fw-live' : ('#fgtPane-' + pane);
    Object.keys(FGT_DATASETS).forEach(k => {
        const view = document.getElementById('fgtView-' + k);
        const pill = document.getElementById('fgtPill-' + k);
        const filter = document.getElementById('fgtFilter-' + k);
        const form = document.getElementById('fgtForm-' + k);
        if (view && pill) {  // solo le viste del pane corrente hanno una pill
            if (k === key) {
                view.style.display = ''; pill.classList.add('active');
                if (filter) filter.style.display = '';
                if (form) form.style.display = '';
            } else if (pill.closest(scopeSel)) {
                view.style.display = 'none'; pill.classList.remove('active');
                if (filter) filter.style.display = 'none';
                if (form) form.style.display = 'none';
            }
        }
    });
    if (!fgtDatasetRows[key]) loadFgtDataset(key); else renderFgtDataset(key);
}

// Ricarica esplicita della vista aperta nel pane corrente.
function refreshFgtView() {
    const liveActive = document.getElementById('tab-fw-live')?.classList.contains('active');
    const scopeSel = liveActive ? '#tab-fw-live' : ('#fgtPane-' + fgtPane);
    const open = Object.keys(FGT_DATASETS).find(k => {
        const v = document.getElementById('fgtView-' + k);
        return v && v.style.display !== 'none' && v.closest(scopeSel);
    });
    if (open) loadFgtDataset(open);
}

// --- Panoramica ------------------------------------------------------------
// Bespoke: quattro numeri in evidenza, non una tabella. Il resto della tab
// passa dal registro.
async function renderFgtOverview() {
    const ip = fgtCurrentTarget();
    const host = document.getElementById('fgtOverviewTiles');
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    if (!host) return;
    if (!ip) {
        host.style.display = 'block';
        host.innerHTML = _fgtEmpty(fgtNoTargetText());
        return;
    }
    if (!fgtConnectedTarget || fgtConnectedTarget !== ip) {
        host.style.display = 'block';
        host.innerHTML = `<div class="panel" style="text-align:center; padding:32px; color:var(--text-muted); font-size:13.5px;">
            <i class="fa-solid fa-shield-halved fa-2x" style="color:var(--primary); margin-bottom:12px; opacity:0.7; display:block;"></i>
            ${escapeHtml(L.fgtSelectPrompt || (tr('fgtTargetSelectedClickQuery2')))}
        </div>`;
        return;
    }

    const [status, resources, ha] = await Promise.all([
        apiFetch(`/api/fortigate/${encodeURIComponent(ip)}/status`).then(r => r && r.ok ? r.json() : null).catch(() => null),
        apiFetch(`/api/fortigate/${encodeURIComponent(ip)}/system/resources`).then(r => r && r.ok ? r.json() : null).catch(() => null),
        apiFetch(`/api/fortigate/${encodeURIComponent(ip)}/system/ha`).then(r => r && r.ok ? r.json() : null).catch(() => null),
    ]);

    const s = (status && status.data) || {};
    fgtCurrentHwProfile = s.hardware_profile || null;
    const u = (resources && resources.data && resources.data.usage) || {};
    const num = v => (Array.isArray(v) ? (v[0] || {}).current : v);

    // Tessera "valore": il corpo è già HTML, quindi chi la chiama passa o una
    // stringa escapata o l'uscita di un formattatore (che escapa da sé).
    const tile = (label, bodyHtml) => `<div class="panel" style="margin:0; padding:14px;">
        <div style="font-size:11px; text-transform:uppercase; color:var(--text-muted); font-weight:700; letter-spacing:.04em;">${escapeHtml(label)}</div>
        <div style="margin-top:8px; font-family:var(--font-display); font-size:21px; line-height:1.2;">${bodyHtml}</div>
      </div>`;
    const plain = v => escapeHtml(v == null || v === '' ? '—' : String(v));
    // Una percentuale come barra: 62 da solo non dice se sia molto o poco.
    const gauge = v => `<div style="font-size:13px;">${FGT_FMT.meter(v)}</div>`;

    // HA: lo stato del cluster E l'allineamento dei checksum.
    const h = (ha && ha.data) || {};
    const hstat = (h.status && (h.status.mode || h.status.group_name)) || null;
    const csums = Array.isArray(h.checksums) ? h.checksums : null;
    const inSync = csums && csums.length > 1
        ? csums.every(c => JSON.stringify((c || {}).checksum) === JSON.stringify((csums[0] || {}).checksum))
        : null;
    const haBody = !hstat
        ? plain(null)
        : FGT_FMT.badge(hstat) + (inSync === null ? '' :
            ` ${FGT_FMT.badge(inSync ? (tr('fgtInSync')) : 'out-of-sync')}`);

    const hw = s.hardware_profile || null;
    const hwLabel = hw ? [hw.model, hw.npu, hw.ram_tier].filter(Boolean).join(' · ') : '';

    host.style.display = 'grid';
    host.style.gridTemplateColumns = 'repeat(auto-fit, minmax(190px, 1fr))';
    host.style.gap = '12px';
    host.innerHTML =
        tile('Hostname', plain(s.hostname)) +
        tile('FortiOS', plain(s.version)) +
        (hwLabel ? tile(tr('fgtTileHardware'), plain(hwLabel)) : '') +
        tile('HA', haBody) +
        tile('CPU', gauge(u.cpu)) +
        tile(tr('fgtMemory'), gauge(u.mem)) +
        tile(tr('fgtDisk'), gauge(u.disk)) +
        tile(tr('fgtSessions'), plain(num(u.session)));

    loadFgtDataset('resources');
    loadFgtDataset('ha');
}

async function connectAndLoadFgt(btnOverride) {
    const ip = fgtCurrentTarget();
    const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
    if (!ip) {
        showToast(tr('fgtSelectAFortigateTarget'), 'warning');
        return;
    }
    const liveActive = document.getElementById('tab-fw-live')?.classList.contains('active');
    const btn = (btnOverride instanceof HTMLElement ? btnOverride : null)
        || document.getElementById(liveActive ? 'btnFgtLiveConnect' : 'btnFgtConnect');
    const origHtml = btn ? btn.innerHTML : '';
    if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> ${tr('uiQuerying')}`;
    }
    try {
        if (document.body.classList.contains('role-admin')) {
            await apiFetch('/api/fortigate/targets/active', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ip })
            });
        }
        fgtConnectedTarget = ip;
        fgtDatasetRows = {};
        if (liveActive) {
            fgtPickView('live', fgtLiveActivePill || 'policyLookup');
        } else if (fgtPane === 'overview') {
            await renderFgtOverview();
        } else {
            const key = FGT_PANE_DEFAULT[fgtPane];
            if (key) loadFgtDataset(key);
        }
        showToast(tr('fgtFortigateApiQueriedSuccessfully'), 'success');
    } catch (e) {
        console.error('Errore chiamata API FortiGate:', e);
        showToast((tr('fgtErrorQueryingFortigateApi')) + ((e && e.message) || e), 'error');
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = origHtml;
        }
    }
}

// Delegated and static event listeners
document.getElementById('fgtTargetSelect')?.addEventListener('change', onFgtTargetSelectChange);
document.getElementById('fgtLiveTargetSelect')?.addEventListener('change', onFgtTargetSelectChange);

// Cambiare tenant ridisegna la tendina. I dati gia' a schermo non sono un
// problema: le viste confrontano fgtConnectedTarget con l'IP selezionato e,
// se non coincidono, chiedono di premere Query invece di mostrare quelli
// del firewall precedente.
window.addEventListener('globalTenantChanged', () => {
    fgtConnectedTarget = '';
    renderFgtTargetSelect();
    populateFgtPrevDeviceSelects();
    populateFgtMgrDeviceSelect();
});
document.getElementById('btnFgtConnect')?.addEventListener('click', (e) => connectAndLoadFgt(e.currentTarget));
document.getElementById('btnFgtLiveConnect')?.addEventListener('click', (e) => connectAndLoadFgt(e.currentTarget));
document.getElementById('btnFgtManageTargets')?.addEventListener('click', openFgtManageModal);

document.getElementById('fgtSubtabBar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-fgt-view]');
    if (btn && btn.dataset.fgtView) fgtSwitchView(btn.dataset.fgtView);
});

function _handleFgtTabClick(e) {
    const pill = e.target.closest('.ca-pill[data-fgt-section]');
    if (pill && pill.dataset.fgtSection && pill.dataset.fgtPill) {
        fgtPickView(pill.dataset.fgtSection, pill.dataset.fgtPill);
        return;
    }
    if (e.target.closest('[data-action="fgt-refresh"]')) {
        refreshFgtView();
        return;
    }
    const copyBtn = e.target.closest('[data-action="fgt-copy-cli"]');
    if (copyBtn) {
        fgtCopyCli(copyBtn);
        return;
    }
    const winBtn = e.target.closest('[data-fgt-res-win]');
    if (winBtn && winBtn.dataset.fgtResWin) {
        fgtSetResWindow(winBtn.dataset.fgtResWin);
        return;
    }
    const row = e.target.closest('.fgt-row[data-fgt-key]');
    if (row && row.dataset.fgtKey && row.dataset.fgtIdx != null) {
        fgtToggleRow(row.dataset.fgtKey, Number(row.dataset.fgtIdx), row);
        return;
    }
}

document.getElementById('tab-fortigate')?.addEventListener('click', _handleFgtTabClick);
document.getElementById('tab-fw-live')?.addEventListener('click', _handleFgtTabClick);

document.getElementById('tab-fortigate')?.addEventListener('input', (e) => {
    const input = e.target.closest('.fgt-filter-input[data-fgt-dataset]');
    if (input && input.dataset.fgtDataset) {
        renderFgtDataset(input.dataset.fgtDataset);
    }
});
document.getElementById('tab-fw-live')?.addEventListener('input', (e) => {
    const input = e.target.closest('.fgt-filter-input[data-fgt-dataset]');
    if (input && input.dataset.fgtDataset) {
        renderFgtDataset(input.dataset.fgtDataset);
    }
});

// The <tbody> renderFgtMgrTargets() fills: bind the delegated listener here,
// not to an id that does not exist.
document.getElementById('fgtMgrTableBody')?.addEventListener('click', (e) => {
    const el = e.target.closest('[data-fgt-action]');
    if (!el || !el.dataset.ip) return;
    const action = el.dataset.fgtAction;
    const ip = el.dataset.ip;
    if (action === 'activate-target') activateFgtMgrTarget(ip);
    else if (action === 'test-target') testFgtMgrTarget(ip, el);
    else if (action === 'edit-target') editFgtMgrTarget(ip);
    else if (action === 'delete-target') deleteFgtMgrTarget(ip);
});

document.getElementById('btnFgtLookupRun')?.addEventListener('click', () => loadFgtDataset('policyLookup'));
document.getElementById('btnFgtSessLoad')?.addEventListener('click', () => loadFgtDataset('sessions'));
document.getElementById('btnFgtSessionKill')?.addEventListener('click', fgtKillSessions);
document.getElementById('btnFgtSnifferCli')?.addEventListener('click', fgtRenderSnifferCli);
document.getElementById('btnFgtLogLoad')?.addEventListener('click', () => loadFgtDataset('logs'));
document.getElementById('btnFgtDiagRun')?.addEventListener('click', () => loadFgtDataset('clientDiagnosis'));
// ICMP has no port: a live 443 next to it looked like part of the question.
document.getElementById('fgtDiagProto')?.addEventListener('change', (e) => {
    const port = /** @type {HTMLInputElement|null} */ (document.getElementById('fgtDiagPort'));
    if (port) port.disabled = /** @type {HTMLSelectElement} */ (e.target).value === 'ICMP';
});
document.getElementById('btnFgtTokenSave')?.addEventListener('click', saveFgtPrevToken);
document.getElementById('btnFgtTokenRemove')?.addEventListener('click', removeFgtPrevToken);
document.getElementById('btnFgtTokenTest')?.addEventListener('click', testFgtPrevToken);
document.getElementById('btnFgtFullConfigLoad')?.addEventListener('click', () => loadFgtDataset('fullConfig'));

document.getElementById('fgtManageModal')?.addEventListener('click', (e) => {
    if (e.target.id === 'fgtManageModal' || e.target.closest('#btnCloseFgtManage')) {
        closeFgtManageModal();
    }
});
document.getElementById('btnSaveFgtMgrTarget')?.addEventListener('click', saveFgtMgrTarget);
document.getElementById('btnResetFgtMgrForm')?.addEventListener('click', resetFgtMgrForm);

