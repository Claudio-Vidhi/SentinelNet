// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
    // --- OBSERVABILITY SETTINGS (§11.5a) ---

    const OBS_LISTENERS = ['syslog'];
    // The default port is platform-dependent: the server sends it as
    // d[listener].default_port (GET /api/observability/config).

    async function loadObsSettings() {
        if (!isAdminRole(currentRole)) return;
        const box = document.getElementById('obsSettingsBody');
        if (!box) return;
        const res = await apiFetch('/api/observability/config');
        if (!res || !res.ok) { box.innerHTML = ''; return; }
        const d = await res.json();
        renderObsSettings(d);
    }

    function renderObsSettings(d) {
        const box = document.getElementById('obsSettingsBody');
        if (!box) return;
        const L = i18n[currentLang];
        const listenerRows = OBS_LISTENERS.map(l => {
            const lc = d[l] || {};
            return `
            <div style="display:flex; align-items:center; gap:10px; margin-bottom:8px;">
                <label style="display:flex; align-items:center; gap:8px; min-width:120px; cursor:pointer;">
                    <input type="checkbox" id="obs_${l}_enabled" ${lc.enabled ? 'checked' : ''}>
                    <span style="font-size:13px; text-transform:uppercase;">${l}</span>
                </label>
                <input id="obs_${l}_port" type="number" min="1" max="65535"
                       aria-label="${escapeHtml(l.toUpperCase() + ' ' + tr('lblNetPort'))}"
                       value="${lc.port != null ? lc.port : ''}"
                       placeholder="${lc.default_port}"
                       style="width:100px; padding:6px 10px; border-radius:0; border:1px solid var(--border);
                              background:var(--surface-3); color:var(--text); font-family:var(--font-code); font-size:12px;">
                <span style="font-size:11px; color:var(--text-muted);">UDP · ${L.hintObsDefaultPort || 'porta predefinita'} ${lc.default_port}</span>
            </div>`;
        }).join('');
        box.innerHTML = `
            <label style="display:flex; align-items:center; gap:10px; cursor:pointer; margin-bottom:14px;">
                <input type="checkbox" id="obs_enabled" ${d.enabled ? 'checked' : ''}>
                <span style="font-size:13px; font-weight:700;" data-i18n="lblObsEnabled">${tr('lblObsEnabled')}</span>
            </label>
            <div class="form-group" style="max-width:280px;">
                <label for="obs_bind" data-i18n="lblObsBind">${tr('lblObsBind')}</label>
                <input id="obs_bind" type="text" value="${escapeHtml(d.bind || '')}" style="padding-left:12px;">
            </div>
            <div class="form-group" style="max-width:200px;">
                <label for="obs_api_poll_s" data-i18n="lblObsApiPoll">${tr('lblObsApiPoll')}</label>
                <input id="obs_api_poll_s" type="number" min="1" value="${d.api_poll_s != null ? d.api_poll_s : ''}" style="padding-left:12px;">
            </div>
            <div class="form-group" style="max-width:280px;">
                <label for="obs_snmp_poll_s" data-i18n="lblObsSnmpPoll">${tr('lblObsSnmpPoll')}</label>
                <input id="obs_snmp_poll_s" type="number" min="0" value="${d.snmp_poll_s != null ? d.snmp_poll_s : 0}" style="padding-left:12px;">
                <small style="color:var(--text-muted); font-size:11px;" data-i18n="hintObsSnmpPoll">${tr('hintObsSnmpPoll')}</small>
            </div>
            <div class="form-group" style="max-width:280px;">
                <label for="obs_linux_poll_s" data-i18n="lblObsLinuxPoll">${tr('lblObsLinuxPoll')}</label>
                <input id="obs_linux_poll_s" type="number" min="0" value="${d.linux_poll_s != null ? d.linux_poll_s : 0}" style="padding-left:12px;">
                <small style="color:var(--text-muted); font-size:11px;" data-i18n="hintObsLinuxPoll">${tr('hintObsLinuxPoll')}</small>
            </div>
            <div style="margin-top:10px; margin-bottom:2px; font-size:12px; color:var(--text-muted); text-transform:uppercase; font-weight:700;" data-i18n="lblObsListeners">${tr('lblObsListeners')}</div>
            <div style="margin-bottom:8px; font-size:12px; color:var(--text-muted);">${L.hintObsListeners || "Attiva il listener e indica la porta UDP su cui SentinelNet resta in ascolto, poi configura l'invio syslog dei dispositivi verso questo host su quella porta. Le modifiche ai listener vengono applicate subito, senza riavviare l'applicazione."}</div>
            ${listenerRows}
            <div style="margin-top:12px;">
                <button id="btnSaveObsSettings" class="btn btn-primary btn-small" data-action="save-obs-settings" data-i18n="btnSave">
                    <i class="fa-solid fa-floppy-disk"></i> ${escapeHtml(L.btnSave || (tr('uiSave')))}
                </button>
            </div>
            <div id="obsSettingsError" style="margin-top:10px; font-size:12px; color:var(--danger);"></div>
            <div id="obsHealthBox" style="margin-top:18px; padding-top:14px; border-top:1px solid var(--border);"></div>`;
        loadObsHealth();
    }

    // Stato della pipeline: finora esisteva solo come rotta, e per sapere se un
    // listener era davvero in ascolto bisognava chiamarla a mano.
    async function loadObsHealth() {
        const box = document.getElementById('obsHealthBox');
        if (!box) return;
        const L = i18n[currentLang];
        const res = await apiFetch('/api/observability/health');
        if (!res || !res.ok) { box.innerHTML = ''; return; }
        const h = await res.json();
        const listeners = h.listeners || {};
        const badges = Object.keys(listeners).map(name => {
            const active = listeners[name] && listeners[name].active;
            return `<span class="status ${active ? 'ok' : 'warn'}" style="margin-right:6px;">
                        <span class="led ${active ? 'led-success' : 'led-warning'}"></span>${escapeHtml(name)}
                    </span>`;
        }).join('') || `<span style="color:var(--text-muted); font-size:12px;">${escapeHtml(tr('obsNoListener'))}</span>`;
        const mb = (h.db_size_bytes || 0) / (1024 * 1024);
        // WP7: la perdita dati della pipeline e' uno stato dichiarato, non un
        // contatore nascosto: writer fermo (scritture scartate) o scarti per
        // coda piena dall'avvio.
        const dbh = h.db_health || {};
        const writerChip = dbh.writer_dead
            ? `<span class="status error"><span class="led led-danger"></span>${escapeHtml(tr('obsStoppedWritesDiscarded'))}</span>`
            : dbh.degraded
                ? `<span class="status warn"><span class="led led-warning"></span>${escapeHtml(tr('obsDrops'))} (${dbh.writes_dropped_queue_full || 0})</span>`
                : `<span class="status ok"><span class="led led-success"></span>ok</span>`;
        box.innerHTML = `
            <h4 style="margin:0 0 10px; font-size:13px; text-transform:uppercase; letter-spacing:.06em; color:var(--text-muted);">
                <i class="fa-solid fa-heart-pulse" style="color:var(--primary);"></i>
                ${escapeHtml(L.obsHealthTitle || (tr('obsPipelineHealth')))}
            </h4>
            <div style="display:flex; gap:16px; flex-wrap:wrap; align-items:center; font-size:12px; margin-bottom:12px;">
                <span>${escapeHtml(tr('obsEnabled'))}:
                    <span class="status ${h.enabled ? 'ok' : 'warn'}">${h.enabled ? (tr('obsYes')) : 'no'}</span></span>
                <span>${escapeHtml(tr('obsListeners'))}: ${badges}</span>
                <span>${escapeHtml(tr('obsWriter'))}: ${writerChip}</span>
                <span>DB: <b>${mb.toFixed(1)} MB</b></span>
                <span>${escapeHtml(tr('obsSchema'))}: <b>${escapeHtml(String(h.schema_version ?? '—'))}</b></span>
            </div>
            <p style="margin:0 0 8px; font-size:12px; color:var(--text-muted);">
                ${escapeHtml(tr('obsABackgroundJobAlready'))}
            </p>
            <div style="display:flex; gap:8px; align-items:flex-end; flex-wrap:wrap;">
                <div class="form-group" style="margin-bottom:0; max-width:170px;">
                    <label for="obsPruneDays">${escapeHtml(L.obsPruneDays || (tr('obsKeepLastDays')))}</label>
                    <input id="obsPruneDays" type="number" min="1" max="3650" value="30" style="padding-left:12px;">
                </div>
                <button id="btnPruneObsLogs" class="btn btn-danger btn-small" style="width:auto; margin:0;" data-action="prune-obs-logs">
                    <i class="fa-solid fa-broom"></i> ${escapeHtml(L.obsPruneRun || (tr('obsPurgeOlderLogs')))}
                </button>
            </div>`;
    }

    // Permanent deletion: syslog_events older than the threshold.
    async function pruneObsLogs() {
        const days = parseInt(document.getElementById('obsPruneDays')?.value, 10);
        if (!days || days < 1) {
            showToast(tr('obsEnterARetentionIn'), 'warning');
            return;
        }
        const question = tr('obsPermanentlyDeleteSyslogEvents', {days: days});
        if (!confirm(question)) return;
        const res = await apiFetch('/api/observability/prune-logs', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ days })
        });
        if (!res || !res.ok) {
            showToast(tr('obsPurgeFailed'), 'error');
            return;
        }
        showToast(tr('obsOldLogsPurged'), 'success');
        loadObsHealth();
    }

    async function saveObsSettings() {
        const errEl = document.getElementById('obsSettingsError');
        if (errEl) errEl.textContent = '';
        const payload = {
            enabled: document.getElementById('obs_enabled').checked,
            bind: document.getElementById('obs_bind').value.trim(),
            api_poll_s: parseInt(document.getElementById('obs_api_poll_s').value, 10),
            snmp_poll_s: parseInt(document.getElementById('obs_snmp_poll_s').value, 10) || 0,
            linux_poll_s: parseInt(document.getElementById('obs_linux_poll_s').value, 10) || 0
        };
        OBS_LISTENERS.forEach(l => {
            payload[`${l}_enabled`] = document.getElementById(`obs_${l}_enabled`).checked;
            const port = parseInt(document.getElementById(`obs_${l}_port`).value, 10);
            if (!isNaN(port)) payload[`${l}_port`] = port;
        });
        const res = await apiFetch('/api/observability/config', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (!res || !res.ok) {
            const e = res ? await res.json() : null;
            const msg = (e && e.detail) || (tr('uiSaveError'));
            if (errEl) errEl.textContent = msg; else alert(msg);
            return;
        }
        const data = await res.json();
        const banner = document.getElementById('obsRestartBanner');
        if (data && data.restart_required) {
            if (banner) banner.style.display = '';
            showToast(tr('msgObsRestartRequired') || 'Riavvio richiesto per applicare le modifiche.', 'warning');
        } else {
            if (banner) banner.style.display = 'none';
            showToast(tr('msgObsApplied') || 'Modifiche applicate.', 'success');
        }
    }

    // --- TRAFFIC TAB ----------------------------------------------------------
    // Autenticazione via cookie HttpOnly (apiFetch): nessun token lato JS.
    let flowsRefreshTimer = null;
    let _flowsSelectedTenants = new Set();

    function _syncFlowsSelectedTenants() {
        const t = window.globalSelectedTenant;
        _flowsSelectedTenants = (t && t !== 'all')
            ? new Set([t])
            : new Set(Object.keys(globalGroups || {}));
    }
    _syncFlowsSelectedTenants();

    // Single source of truth for the Traffico tab. Every view reads the window
    // and the tenant from here: the tab used to carry three independent window
    // selects (flows, protocol chart, SIEM), so a 15m top talker could sit next
    // to a 24h chart with nothing on screen saying so.
    const trafState = {
        window: '1h',
        autoRefresh: true,
    };
    let _trafView = 'search';

    // One loader per view: switching pill loads only the view being opened.
    const TRAF_LOADERS = {
        search:    () => loadFlowSiemTab(),
        policies:  () => trafPoliciesShown(),
    };

    // Una lista sola: aggiungere una pill e dimenticare questo array lasciava
    // il pane precedente visibile sotto quello nuovo.
    const TRAF_VIEWS = ['search', 'policies'];

    function trafSwitchView(view) {
        if (!document.getElementById('trafPane-' + view)) return;
        _trafView = view;
        for (const v of TRAF_VIEWS) {
            const pane = document.getElementById('trafPane-' + v);
            const pill = document.getElementById('trafPill-' + v);
            if (pane) pane.style.display = (v === view) ? '' : 'none';
            if (pill) pill.classList.toggle('active', v === view);
        }
        const loader = TRAF_LOADERS[view];
        if (loader) loader();
    }

    // --- VISTA "PER POLICY": i contatori che il firewall tiene da se' --------
    // Non e' telemetria di rete come il resto del tab: byte e sessioni per
    // policy vivono SUL FortiGate e sono cumulativi dall'ultimo azzeramento.
    // La finestra del tab non li filtra, e il pannello lo dice a schermo: 850
    // MB letti sotto un selettore "ultime 6 ore" si leggono come 850 MB in sei
    // ore, che e' sbagliato di un ordine di grandezza.

    let _trafPolicies = [];
    let _trafPolErrors = [];
    let _trafPolDevSeq = 0;
    let _trafPolSeq = 0;
    let _trafHygSeq = 0;

    function trafPolSelectedDevices() {
        return pickerValues('trafPolDevice');
    }

    function trafPolFilters() {
        const val = id => {
            const el = /** @type {HTMLInputElement|HTMLSelectElement|null} */ (
                document.getElementById(id));
            return el ? el.value : '';
        };
        return { device: trafPolSelectedDevices().join(','),
                 action: segValue('trafPolAction'), q: val('trafPolSearch') };
    }

    // I firewall scegliibili arrivano dall'inventario, non dalle righe
    // tornate: la lista deve esistere PRIMA di interrogare qualcuno.
    async function loadTrafPolDeviceList() {
        const seq = ++_trafPolDevSeq;
        const tenant = window.globalSelectedTenant || 'all';
        const qs = tenant !== 'all' ? `?tenant=${encodeURIComponent(tenant)}` : '';
        let devices = [];
        try {
            const res = await apiFetch('/api/firewall-traffic/devices' + qs);
            if (res && res.ok) devices = (await res.json()).devices || [];
        } catch (e) { devices = []; }
        if (seq !== _trafPolDevSeq) return;
        if (tenant !== 'all') devices = devices.filter(d => d.group === tenant);
        renderPickerItems('trafPolDevice', devices
            .sort((a, b) => (a.hostname || '').localeCompare(b.hostname || ''))
            .map(d => ({ value: d.ip, label: d.hostname || d.ip, hint: d.ip })));
    }

    // Aprire la vista popola la tendina e si ferma li'. Interrogare da soli
    // tutti i firewall gestiti apre una sessione REST per apparato, e i
    // contatori per policy non cambiano abbastanza da giustificarlo.
    async function trafPoliciesShown() {
        await loadTrafPolDeviceList();
        renderTrafPolErrors();
        renderTrafPolicies(null);
    }

    async function loadTrafPolicies() {
        const seq = ++_trafPolSeq;
        const f = trafPolFilters();
        if (!f.device) {
            _trafPolicies = [];
            _trafPolErrors = [];
            renderTrafPolErrors();
            renderTrafPolicies(null);
            return;
        }
        const tenant = window.globalSelectedTenant || 'all';
        const tenantQs = tenant !== 'all' ? `&tenant=${encodeURIComponent(tenant)}` : '';
        const url = `/api/firewall-traffic/policies?device=${encodeURIComponent(f.device)}`
            + `&action=${encodeURIComponent(f.action)}&q=${encodeURIComponent(f.q.trim())}${tenantQs}`;
        const body = document.getElementById('trafPolBody');
        if (body) {
            body.innerHTML = `<tr><td colspan="9" style="padding:20px; text-align:center;
                color:var(--text-muted);">${escapeHtml(tr('trafPolLoading'))}</td></tr>`;
        }
        let totals = { total_bytes: 0, total_sessions: 0 };
        try {
            const res = await apiFetch(url);
            if (!res || !res.ok) throw new Error('HTTP ' + (res ? res.status : '?'));
            const data = await res.json();
            if (seq !== _trafPolSeq) return;
            _trafPolicies = data.rows || [];
            _trafPolErrors = data.errors || [];
            totals = data;
        } catch (e) {
            if (seq !== _trafPolSeq) return;
            _trafPolicies = [];
            _trafPolErrors = [{ device_ip: '', error: String(e) }];
        }
        renderTrafPolErrors();
        renderTrafPolicies(totals);
    }

    function renderTrafPolErrors() {
        const box = document.getElementById('trafPolErrors');
        if (!box) return;
        if (!_trafPolErrors.length) { box.style.display = 'none'; box.innerHTML = ''; return; }
        box.style.display = '';
        box.innerHTML = `<div style="border:1px solid var(--warning);
              background:color-mix(in srgb, var(--warning) 8%, transparent); padding:10px 14px; font-size:12px;">
            <strong>${escapeHtml(tr('trafPolPartial', { n: _trafPolErrors.length }))}</strong>
            <ul style="margin:6px 0 0; padding-left:18px;">${
                _trafPolErrors.map(e => `<li><span style="font-family:var(--font-code);">${
                    escapeHtml(e.device_ip || '?')}</span> &mdash; ${escapeHtml(e.error)}</li>`).join('')}</ul>
          </div>`;
    }

    function _fmtDeltaPair(d7, d30) {
        const a = (d7 === null || d7 === undefined) ? '—' : `+${d7}`;
        const b = (d30 === null || d30 === undefined) ? '—' : `+${d30}`;
        return `${a} / ${b}`;
    }

    function renderTrafPolicies(totals) {
        const tbody = document.getElementById('trafPolBody');
        const totalsBox = document.getElementById('trafPolTotals');
        if (!tbody) return;
        if (totalsBox) {
            totalsBox.textContent = tr('trafPolTotals', {
                n: _trafPolicies.length,
                bytes: fmtBytes((totals && totals.total_bytes) || 0),
                sessions: (totals && totals.total_sessions) || 0,
            });
        }
        if (!_trafPolicies.length) {
            const msg = trafPolSelectedDevices().length ? tr('trafPolEmpty') : tr('trafPolPickDevices');
            tbody.innerHTML = `<tr><td colspan="9" style="padding:20px; text-align:center;
                color:var(--text-muted);">${escapeHtml(msg)}</td></tr>`;
            return;
        }
        // Barra in scala sulla policy piu' carica della vista: si sta leggendo
        // il confronto fra regole, non la loro quota sul totale.
        const max = Math.max(..._trafPolicies.map(r => r.bytes || 0), 1);
        const dash = '<span style="color:var(--text-muted);">&mdash;</span>';
        tbody.innerHTML = _trafPolicies.map(r => {
            const deny = r.action === 'deny';
            const actionColor = deny ? 'var(--danger)' : 'var(--success)';
            const pct = Math.max(1, Math.round(((r.bytes || 0) / max) * 100));
            // never_hit distingue "contatore a zero" da "nessun contatore":
            // una policy di cui non sappiamo nulla non e' una regola morta.
            const traffic = r.bytes
                ? `<div style="position:relative; height:14px; background:var(--surface-3); overflow:hidden; min-width:120px;">
                     <div style="height:100%; width:${pct}%; background:${actionColor};"></div>
                     <span style="position:absolute; right:4px; top:50%; transform:translateY(-50%);
                           font-size:10px; font-family:var(--font-code); color:var(--text);">${
                               escapeHtml(fmtBytes(r.bytes))}</span>
                   </div>`
                : (r.never_hit
                    ? `<span class="badge" style="border-color:var(--warning); color:var(--warning);">${
                          escapeHtml(tr('trafPolNeverHit'))}</span>`
                    : dash);
            const flow = `${escapeHtml(r.srcaddr || '?')} &rarr; ${escapeHtml(r.dstaddr || '?')}`;
            const ips = [r.srcaddr_ips, r.dstaddr_ips].filter(Boolean).join(' -> ');
            const disabled = r.status && r.status !== 'enable';
            const deltaText = _fmtDeltaPair(r.delta_hits_7d, r.delta_hits_30d);
            return `<tr style="border-top:1px solid var(--border); font-size:12px; ${
                       disabled ? 'opacity:.55;' : ''}">
                <td style="padding:6px 8px;">${escapeHtml(r.device)}</td>
                <td style="padding:6px 8px; text-align:right; font-family:var(--font-code);">${
                    r.policyid === null || r.policyid === undefined ? dash : escapeHtml(String(r.policyid))}</td>
                <td style="padding:6px 8px;">${r.name ? escapeHtml(r.name) : dash}${
                    disabled ? ` <span class="badge" style="border-color:var(--text-muted); color:var(--text-muted);">${
                        escapeHtml(tr('trafPolDisabled'))}</span>` : ''}</td>
                <td style="padding:6px 8px; font-family:var(--font-code);" ${
                    ips ? `title="${escapeHtml(ips)}"` : ''}>${flow}</td>
                <td style="padding:6px 8px;">${r.service ? escapeHtml(r.service) : dash}</td>
                <td style="padding:6px 8px; font-weight:700; color:${actionColor};">${
                    escapeHtml((r.action || '').toUpperCase() || 'N/D')}</td>
                <td style="padding:6px 8px;">${traffic}</td>
                <td style="padding:6px 8px; text-align:right; font-family:var(--font-code);">${escapeHtml(deltaText)}</td>
                <td style="padding:6px 8px; text-align:right; font-family:var(--font-code);">${
                    escapeHtml(String(r.active_sessions || 0))}</td>
            </tr>`;
        }).join('');
    }

    // --- VISTA "IGIENE & DELTA TRACKER" -------------------------------------

    async function loadTrafHygiene() {
        const seq = ++_trafHygSeq;
        const box = document.getElementById('trafHygBody');
        const devSel = document.getElementById('trafHygDevice');
        const daysEl = document.getElementById('trafHygDays');
        if (!box) return;
        const devFilter = devSel ? devSel.value : '';
        const days = Math.max(1, parseInt((daysEl && daysEl.value) || '30', 10) || 30);

        box.innerHTML = `<div class="panel" style="text-align:center; padding:30px; color:var(--text-muted);">
            <i class="fa-solid fa-circle-notch fa-spin fa-2x"></i>
            <div style="margin-top:10px;">${escapeHtml(tr('trafHygLoading'))}</div>
        </div>`;

        try {
            const tenant = window.globalSelectedTenant || 'all';
            const tenantQs = tenant !== 'all' ? `&tenant=${encodeURIComponent(tenant)}` : '';
            const url = `/api/firewall-traffic/hygiene?device=${encodeURIComponent(devFilter)}&days=${days}${tenantQs}`;
            const res = await apiFetch(url);
            if (!res || !res.ok) throw new Error('HTTP ' + (res ? res.status : '?'));
            const data = await res.json();
            if (seq !== _trafHygSeq) return;
            if (devSel && Array.isArray(data.eligible_devices)) {
                const cur = devSel.value;
                devSel.innerHTML = `<option value="">${escapeHtml(tr('trafHygAllDevices'))}</option>` +
                    data.eligible_devices.map(d =>
                        `<option value="${escapeHtml(d.ip)}">${escapeHtml(d.hostname)} (${escapeHtml(d.ip)} · ${escapeHtml((d.vendor || '').toUpperCase())})</option>`
                    ).join('');
                devSel.value = data.eligible_devices.some(d => d.ip === cur) ? cur : '';
            }
            renderTrafHygiene(data);
        } catch (e) {
            if (seq !== _trafHygSeq) return;
            box.innerHTML = `<div class="panel" style="color:var(--danger); padding:16px;">${escapeHtml(String(e))}</div>`;
        }
    }

    function _renderSnippetDetails(item) {
        return `<details style="margin-top:6px;">
            <summary style="cursor:pointer; font-size:11px; color:var(--text); font-weight:600;">${escapeHtml(tr('trafHygDryRun'))} / ${escapeHtml(tr('trafHygRollback'))}</summary>
            <div style="margin-top:6px; display:grid; grid-template-columns:1fr 1fr; gap:8px;">
                <div>
                    <div style="font-size:10px; text-transform:uppercase; color:var(--text-muted); margin-bottom:2px;">${escapeHtml(tr('trafHygDryRun'))}</div>
                    <pre style="margin:0; padding:8px; background:var(--surface-3); border:1px solid var(--border); font-size:11px; overflow:auto;">${escapeHtml(item.cli_dry_run || '')}${item.api_dry_run ? '\n# API: ' + escapeHtml(item.api_dry_run) : ''}</pre>
                </div>
                <div>
                    <div style="font-size:10px; text-transform:uppercase; color:var(--text-muted); margin-bottom:2px;">${escapeHtml(tr('trafHygRollback'))}</div>
                    <pre style="margin:0; padding:8px; background:var(--surface-3); border:1px solid var(--border); font-size:11px; overflow:auto;">${escapeHtml(item.cli_rollback || '')}</pre>
                </div>
            </div>
        </details>`;
    }

    function renderTrafHygiene(data) {
        const box = document.getElementById('trafHygBody');
        if (!box) return;
        const s = data.summary || {};
        const dead = data.dead_policies || [];
        const unused = data.unused_objects || [];
        const tighten = data.tightenable_rules || [];
        const opt = data.optimization_candidates || [];
        const deltas = data.policy_deltas || [];

        const kpi = (label, val, col) => `
            <div class="panel" style="padding:12px 16px;">
                <div style="font-size:11px; text-transform:uppercase; color:var(--text-muted);">${escapeHtml(label)}</div>
                <div style="font-size:24px; font-weight:700; color:${col}; font-family:var(--font-code);">${escapeHtml(String(val || 0))}</div>
            </div>`;

        const deadHtml = dead.length ? dead.map(d => `
            <div style="padding:10px 12px; border:1px solid var(--border); border-left:2px solid var(--warning); background:var(--lamp-warn-wash); margin-bottom:8px;">
                <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                    <strong>${escapeHtml(d.device)} &middot; #${escapeHtml(String(d.policyid))} ${escapeHtml(d.name || '')}</strong>
                    <span class="badge badge-warning">0 hit / ${escapeHtml(String(data.window_days || 30))}d</span>
                </div>
                <div style="font-size:12px; margin-top:4px; font-family:var(--font-code);">
                    ${escapeHtml(d.srcaddr || 'any')} &rarr; ${escapeHtml(d.dstaddr || 'any')} (${escapeHtml(d.service || 'ALL')})
                </div>
                <div style="font-size:11px; color:var(--text-muted); margin-top:2px;">${escapeHtml(tr('trafHygReason'))}: ${escapeHtml(TRAF_HYG_REASONS[d.reason] ? tr(TRAF_HYG_REASONS[d.reason]) : d.reason || '')}</div>
                ${_renderSnippetDetails(d)}
            </div>`).join('')
            : `<div style="font-size:12px; color:var(--text-muted); padding:8px 0;">${escapeHtml(tr('trafHygEmptyDead'))}</div>`;

        const unusedHtml = unused.length ? unused.map(u => `
            <div style="padding:10px 12px; border:1px solid var(--border); background:var(--surface-2); margin-bottom:8px;">
                <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                    <strong>${escapeHtml(u.device)} &middot; <code>${escapeHtml(u.name)}</code></strong>
                    <span class="badge">${escapeHtml(u.kind || 'object')}</span>
                </div>
                ${u.detail ? `<div style="font-size:11px; color:var(--text-muted); font-family:var(--font-code); margin-top:3px;">${escapeHtml(u.detail)}</div>` : ''}
                ${_renderSnippetDetails(u)}
            </div>`).join('')
            : `<div style="font-size:12px; color:var(--text-muted); padding:8px 0;">${escapeHtml(tr('trafHygEmptyUnused'))}</div>`;

        const tightenHtml = tighten.length ? tighten.map(t => `
            <div style="padding:10px 12px; border:1px solid var(--border); border-left:2px solid var(--danger); background:var(--lamp-fault-wash); margin-bottom:8px;">
                <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                    <strong>${escapeHtml(t.device)} &middot; #${escapeHtml(String(t.policyid))} ${escapeHtml(t.name || '')}</strong>
                    <span class="badge badge-danger">${escapeHtml(tr('trafHygObserved'))}: ${escapeHtml(String(t.observed_flows || 0))}</span>
                </div>
                <div style="font-size:12px; margin-top:4px;">
                    <code>${escapeHtml(t.current || '')}</code>
                    &rarr; <code>${escapeHtml((t.suggested_src || []).join(', '))} &rarr; ${escapeHtml((t.suggested_dst || []).join(', '))} (${escapeHtml((t.suggested_services || []).join(', '))})</code>
                </div>
                ${_renderSnippetDetails(t)}
            </div>`).join('')
            : `<div style="font-size:12px; color:var(--text-muted); padding:8px 0;">${escapeHtml(tr('trafHygEmptyTighten'))}</div>`;

        const optHtml = opt.length ? opt.map(o => `
            <div style="padding:10px 12px; border:1px solid var(--border); border-left:2px solid var(--primary); background:var(--surface-2); margin-bottom:8px;">
                <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                    <strong>${escapeHtml(o.device)} &middot; #${escapeHtml(String(o.policyid))} ${escapeHtml(o.name || '')}</strong>
                    <span class="badge">${escapeHtml(o.kind === 'reorder_top' ? tr('trafHygOptReorder') : tr('trafHygOptBypass'))} &middot; ${escapeHtml(fmtBytes(o.bytes || 0))} &middot; ${escapeHtml(tr('trafHygOptPos', { pos: o.position || 0 }))}</span>
                </div>
                <div style="font-size:11px; color:var(--text-muted); margin-top:4px;">${escapeHtml(tr('trafHygReason'))}: ${escapeHtml(o.reason || '')}</div>
                ${_renderSnippetDetails(o)}
            </div>`).join('')
            : `<div style="font-size:12px; color:var(--text-muted); padding:8px 0;">${escapeHtml(tr('trafHygEmptyOptimize'))}</div>`;

        const deltaRows = deltas.slice(0, 30).map(r => `
            <tr style="border-top:1px solid var(--border); font-size:12px;">
                <td style="padding:6px 8px;">${escapeHtml(r.device)}</td>
                <td style="padding:6px 8px; font-family:var(--font-code);">${escapeHtml(String(r.policyid || ''))}</td>
                <td style="padding:6px 8px;">${escapeHtml(r.name || '—')}</td>
                <td style="padding:6px 8px; text-align:right; font-family:var(--font-code);">${escapeHtml(String(r.hit_count || 0))}</td>
                <td style="padding:6px 8px; text-align:right; font-family:var(--font-code);">${escapeHtml(_fmtDeltaPair(r.delta_hits_7d, r.delta_hits_30d))}</td>
                <td style="padding:6px 8px; text-align:right; font-family:var(--font-code);">${escapeHtml(fmtBytes(r.bytes || 0))}</td>
            </tr>`).join('');

        box.innerHTML = `
            <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(140px, 1fr)); gap:12px; margin-bottom:14px;">
                ${kpi(tr('trafHygKpiDead'), s.dead_policies, 'var(--warning)')}
                ${kpi(tr('trafHygKpiUnused'), s.unused_objects, 'var(--primary)')}
                ${kpi(tr('trafHygKpiTighten'), s.tightenable_rules, 'var(--danger)')}
                ${kpi(tr('trafHygKpiOptimize'), s.optimization_candidates, 'var(--primary)')}
                ${kpi(tr('trafHygKpiTracked'), s.policies_tracked, 'var(--success)')}
            </div>
            <div class="panel" style="margin-bottom:14px;">
                <h4 style="margin:0 0 10px; font-size:13px;">${escapeHtml(tr('trafHygSecTighten'))}</h4>
                ${tightenHtml}
            </div>
            <div class="panel" style="margin-bottom:14px;">
                <h4 style="margin:0 0 10px; font-size:13px;">${escapeHtml(tr('trafHygSecOptimize'))}</h4>
                ${optHtml}
            </div>
            <div class="panel" style="margin-bottom:14px;">
                <h4 style="margin:0 0 10px; font-size:13px;">${escapeHtml(tr('trafHygSecDead'))}</h4>
                ${deadHtml}
            </div>
            <div class="panel" style="margin-bottom:14px;">
                <h4 style="margin:0 0 10px; font-size:13px;">${escapeHtml(tr('trafHygSecUnused'))}</h4>
                ${unusedHtml}
            </div>
            <div class="panel">
                <h4 style="margin:0 0 10px; font-size:13px;">${escapeHtml(tr('trafHygSecDeltas'))}</h4>
                <div class="table-container" style="max-height:320px; overflow:auto;">
                    <table style="width:100%; border-collapse:collapse;">
                        <thead>
                            <tr>
                                <th style="text-align:left; padding:6px 8px;">${escapeHtml(tr('trafPolColDevice'))}</th>
                                <th style="text-align:left; padding:6px 8px;">${escapeHtml(tr('trafPolColId'))}</th>
                                <th style="text-align:left; padding:6px 8px;">${escapeHtml(tr('trafPolColName'))}</th>
                                <th style="text-align:right; padding:6px 8px;">Hits</th>
                                <th style="text-align:right; padding:6px 8px;">${escapeHtml(tr('trafPolColDelta'))}</th>
                                <th style="text-align:right; padding:6px 8px;">${escapeHtml(tr('trafPolColTraffic'))}</th>
                            </tr>
                        </thead>
                        <tbody>${deltaRows || '<tr><td colspan="6" style="padding:12px; color:var(--text-muted); text-align:center;">—</td></tr>'}</tbody>
                    </table>
                </div>
            </div>`;
    }

    async function captureTrafSnapshot() {
        const devSel = document.getElementById('trafHygDevice');
        const device = devSel ? devSel.value : '';
        const tenant = window.globalSelectedTenant || 'all';
        try {
            const res = await apiFetch('/api/firewall-traffic/snapshot', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ device, tenant: tenant !== 'all' ? tenant : '' }),
            });
            if (!res || !res.ok) throw new Error('HTTP ' + (res ? res.status : '?'));
            const d = await res.json();
            showToast(tr('trafHygSnapshotSaved', { n: d.snapshots_saved || 0, d: d.devices_snapshotted || 0 }), 'success');
            loadTrafHygiene();
        } catch (e) {
            showToast(tr('trafHygSnapshotErr'), 'error');
        }
    }

    function trafSetWindow(value) {
        trafState.window = value;
        trafRefresh();
    }

    function trafRefresh() {
        const loader = TRAF_LOADERS[_trafView];
        if (loader) loader();
    }

    function flowsTabShown() {
        // Header controls mirror trafState, not the other way round.
        setSeg('trafWindow', trafState.window);
        trafSwitchView(_trafView);
        startFlowsAutoRefresh();
        checkObsStatusBanner();
    }

    // Banner di stato: l'assenza di dati era silenziosa quando l'osservabilità
    // era spenta o nessun listener attivo. /health è solo-admin: 403 → nascosto.
    // Fixed sentences of services/firewall_traffic.analyze_hygiene.
    const TRAF_HYG_REASONS = {
        '0 hits over 30d snapshot window': 'trafHygWhy30d',
        '0 hits in recorded snapshots': 'trafHygWhySnaps',
        'Counter never hit (0 hits / 0 B)': 'trafHygWhyNever',
    };

    async function checkObsStatusBanner() {
        const banner = document.getElementById('flowsObsBanner');
        if (!banner) return;
        try {
            const res = await apiFetch('/api/observability/health');
            // 403: not an admin, nothing to say. No response: apiFetch already told the user.
            if (!res || res.status === 403) { banner.style.display = 'none'; return; }
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const h = await res.json();
            const listeners = h.listeners || {};
            const anyActive = Object.values(listeners).some(l => l && l.active);
            const badge = document.getElementById('flowSiemStreamBadge');
            if (badge && !(h.enabled && anyActive)) {
                badge.className = 'status idle';
                badge.innerHTML = `<span class="led led-discovered"></span>${escapeHtml(tr('obsNoSource'))}`;
            }
            if (!h.enabled) {
                banner.textContent = tr('obsObservabilityDisabledNoListener');
                banner.style.display = 'block';
            } else if (!anyActive) {
                banner.textContent = tr('obsObservabilityEnabledButNo');
                banner.style.display = 'block';
            } else {
                banner.style.display = 'none';
            }
        } catch (e) {
            banner.textContent = tr('obsHealthUnavailable');
            banner.style.display = 'block';
        }
    }

    function startFlowsAutoRefresh() {
        stopFlowsAutoRefresh();
        flowsRefreshTimer = setInterval(() => {
            const active = document.getElementById('tab-flows')?.classList.contains('active');
            const auto = document.getElementById('trafAutoRefresh')?.checked;
            if (active && auto && !document.hidden) trafRefresh();
        }, 30000);
    }

    function stopFlowsAutoRefresh() {
        if (flowsRefreshTimer) { clearInterval(flowsRefreshTimer); flowsRefreshTimer = null; }
    }

    // Pausa quando la pagina non è visibile; refresh immediato al ritorno.
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden &&
            document.getElementById('tab-flows')?.classList.contains('active')) {
            trafRefresh();
        }
    });

    function fmtBytes(b) {
        if (!b) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        const i = Math.min(Math.floor(Math.log(b) / Math.log(1024)), units.length - 1);
        return (b / Math.pow(1024, i)).toFixed(i ? 1 : 0) + ' ' + units[i];
    }

    // Expose functions globally for UI
    window.loadObsHealth = loadObsHealth;
    window.pruneObsLogs = pruneObsLogs;
    window.trafSelectedTenants = () => {
        _syncFlowsSelectedTenants();
        return new Set(_flowsSelectedTenants);
    };
    window.trafState = trafState;
    window.trafSwitchView = trafSwitchView;
    window.trafSetWindow = trafSetWindow;
    window.trafRefresh = trafRefresh;
    window.loadTrafHygiene = loadTrafHygiene;

    document.getElementById('obsSettingsBody')?.addEventListener('click', (e) => {
        if (e.target.closest('[data-action="save-obs-settings"]')) saveObsSettings();
        if (e.target.closest('[data-action="prune-obs-logs"]')) pruneObsLogs();
    });

    // Static event listeners for Traffic / Flows / Observability tab
    document.getElementById('trafWindow')?.addEventListener('change', (e) => trafSetWindow(e.target.value));
    document.getElementById('btnTrafRefresh')?.addEventListener('click', trafRefresh);
    document.getElementById('trafPills')?.addEventListener('click', (e) => {
        const pill = e.target.closest('[data-traf-view]');
        if (pill && pill.dataset.trafView) trafSwitchView(pill.dataset.trafView);
    });
    let _trafPolSearchTimer = null;
    document.getElementById('trafPolSearch')?.addEventListener('input', () => {
        clearTimeout(_trafPolSearchTimer);
        _trafPolSearchTimer = setTimeout(loadTrafPolicies, 350);
    });
    // Cambiare la selezione non fa partire la query: si sceglie e si preme
    // Interroga. Ogni firewall in piu' e' una sessione REST in piu'.
    document.getElementById('btnTrafPolRun')?.addEventListener('click', loadTrafPolicies);
    document.getElementById('trafPolAction')?.addEventListener('change', loadTrafPolicies);
    document.getElementById('btnTrafHygRun')?.addEventListener('click', loadTrafHygiene);
    document.getElementById('trafHygDevice')?.addEventListener('change', loadTrafHygiene);
    document.getElementById('btnTrafHygSnapshot')?.addEventListener('click', captureTrafSnapshot);

    // Listen for global tenant changes and update the traffic filter.
    window.addEventListener('globalTenantChanged', (/** @type {CustomEvent} */ e) => {
        const tenant = e.detail && e.detail.tenant;
        if (tenant && tenant !== 'all') {
            _flowsSelectedTenants = new Set([tenant]);
        } else {
            _flowsSelectedTenants = new Set(Object.keys(globalGroups || {}));
        }
        const hygDev = document.getElementById('trafHygDevice');
        if (hygDev instanceof HTMLSelectElement) hygDev.value = '';
        ++_trafPolSeq;
        _trafPolicies = [];
        _trafPolErrors = [];
        if (document.getElementById('tab-flows')?.classList.contains('active')) {
            trafRefresh();
            if (_trafView !== 'policies') loadTrafPolDeviceList();
        } else {
            loadTrafPolDeviceList();
        }
    });
