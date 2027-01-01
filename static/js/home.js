// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// --- OPERATIONS HOME (landing) ---
// Estratto dal blocco inline di templates/dashboard.html (CSP senza
// 'unsafe-inline'). Dipende dai globali di i18n.js/core.js/devices.js,
// che nel markup caricano prima di questo file.

// Mirror renderDeviceTable's canonical status mapping: status is on
// globalVersions[device.IP].status, NOT on the device object itself.
// Devices reachable only through an SSH bastion. They are excluded from the
// online/attention counters on purpose (no ICMP crosses the tunnel, so any
// up/down there would be invented), which used to make them vanish from Home
// altogether. The status shown is the last SSH triage outcome, which is a real
// measurement -- it went through the bastion and talked to the device.
function renderBastionPanel(devices) {
    const panel = document.getElementById('homeBastionPanel');
    const body = document.getElementById('homeBastionBody');
    if (!panel || !body) return;
    if (!devices.length) { panel.style.display = 'none'; return; }
    panel.style.display = '';
    const L = i18n[currentLang];
    const count = document.getElementById('homeBastionCount');
    if (count) count.textContent = `${devices.length} ${L.homeBastionDevices}`;
    body.innerHTML = devices.slice(0, 8).map(d => {
        // scan.status here comes from the triage (update_version_inventory),
        // never from a ping: the ping monitor reports 'unknown' for these.
        const scan = scanOf(d) || {};
        const triaged = scan.status && scan.status !== 'unknown';
        const info = triaged ? homeStatusInfo(scan.status) : homeStatusInfo('unknown');
        const label = triaged
            ? (i18n[currentLang][info.key] || scan.status)
            : L.homeBastionNeverTriaged;
        const host = d.Hostname ? escapeHtml(d.Hostname) : '<span style="color:var(--text-muted)">&mdash;</span>';
        return `<tr>
            <td>${host}</td>
            <td><code>${escapeHtml(d.IP || '')}</code></td>
            <td><span class="badge">${escapeHtml(d.Probe || 'central')}</span></td>
            <td><span class="status ${info.cls}"><span class="led ${info.led}"></span>${escapeHtml(label)}</span></td>
        </tr>`;
    }).join('');
}

// After the locations migration, until an admin confirms the locations it
// created. An organization still literally named after the old fallback
// tenant is pointed out with its device count: it is no longer special.
function renderLocationsBanner(devs) {
    const banner = document.getElementById('homeLocationsBanner');
    if (!banner) return;
    banner.hidden = !(locationsReviewPending && isAdminRole(currentRole));
    if (banner.hidden) return;
    const legacy = devs.filter(d => d.Group === 'Generale').length;  // check-generale: ok
    document.getElementById('homeLocationsBannerText').textContent = tr('homeLocationsReview')
        + (legacy ? ' ' + tr('homeLegacyOrgDevices', { n: legacy }) : '');
}

document.getElementById('btnDismissLocationsReview')?.addEventListener('click', async () => {
    const res = await apiFetch('/api/locations/dismiss-review', { method: 'POST' });
    if (!res || !res.ok) { showToast(tr('uiError'), 'error'); return; }
    locationsReviewPending = false;
    document.getElementById('homeLocationsBanner').hidden = true;
});

function homeStatusInfo(status) {
    if (status === 'online')      return { cls: 'ok',   led: 'led-success', key: 'homeStOnline' };
    if (status === 'auth_failed') return { cls: 'warn', led: 'led-warning', key: 'homeStAuth' };
    // A bastion-probe device: the SSH bastion tunnel carries no ICMP, so this is
    // not measurable, never a confirmed down. Reusing led-discovered (the
    // existing "not confirmed" grey/dashed lamp) rather than the red fault lamp.
    if (status === 'unknown')     return { cls: 'idle', led: 'led-discovered', key: 'homeStUnknown' };
    if (status === 'never')       return { cls: 'idle', led: 'led-discovered', key: 'devStNever' };
    if (status === 'manual')      return { cls: 'idle', led: 'led-discovered', key: 'devStManual' };
    return { cls: 'bad', led: 'led-danger', key: 'homeStOffline' };
}

let _pingRefreshTimer = null;
// ip -> declared service ports the ping monitor found closed.
let _homeSvcDown = {};

async function loadHome() {
    // Reset any previous auto-refresh timer; it will be re-armed below if
    // the ping monitor is still active.
    if (_pingRefreshTimer) { clearInterval(_pingRefreshTimer); _pingRefreshTimer = null; }
    // Reuse the globals cached at login; fetch only if empty (same shape as appInit).
    if (!globalDevices || globalDevices.length === 0) {
        const res = await apiFetch('/api/local-devices');
        if (res && res.ok) {
            const data = await res.json();
            globalDevices  = data.devices || [];
            if (data.groups) globalGroups = data.groups;
            globalVersions = data.detected_versions || {};
        }
    }
    // When the continuous ping monitor is active, its results are the
    // authoritative source for up/down state — fresher than the last scan.
    _homeSvcDown = {};
    try {
        const pmRes = await apiFetch('/api/ping-monitor/status');
        if (pmRes && pmRes.ok) {
            const pm = await pmRes.json();
            if (pm.enabled && pm.devices && pm.devices.length) {
                pm.devices.forEach(d => {
                    const down = (d.services || []).filter(s => !s.up).map(s => s.port);
                    if (down.length && d.up) _homeSvcDown[d.ip] = down;
                    // d.status is the tri-state the ping monitor already computed
                    // server-side: for a bastion-probe device (bastion tunnel, no ICMP)
                    // d.up is null and d.status is 'unknown' — never collapse that
                    // to 'offline', it would report a false down.
                    // 'unknown' from the monitor means "I could not measure
                    // this" (bastion probe: no ICMP through the bastion), not "the
                    // state is unknown". Writing it over a status the SSH
                    // triage established would erase a real result with a
                    // non-result, which is what made a triaged jump device go
                    // back to an em dash on the next render.
                    pingMonitorScans(d.ip).forEach(scan => {
                        if (d.status !== 'unknown') scan.status = d.up ? 'online' : 'offline';
                        else if (!scan.status) scan.status = 'unknown';
                    });
                });
                // Keep the home tab live: re-poll at the monitor cadence.
                // loadHome() is cheap here — globalDevices is cached, so
                // only the ping status and the render are repeated.
                const ms = Math.max(5, pm.interval_seconds || 60) * 1000;
                // A hidden browser tab has nobody to show the result to.
                _pingRefreshTimer = setInterval(() => { if (!document.hidden) loadHome(); }, ms);
            }
        }
    } catch (_) { /* monitor endpoint optional */ }
    // The sidebar tenant scopes the whole overview: counts, verdicts, bays, queue.
    const scopeTenant = window.globalSelectedTenant;
    const devs = (globalDevices || []).filter(d => !scopeTenant || scopeTenant === 'all' || d.Group === scopeTenant);

    let online = 0;
    let notMeasurable = 0;
    const attention = [];
    // Out of the counters, but not out of sight: these get their own panel.
    const viaBastion = [];
    devs.forEach(d => {
        const scan = scanOf(d) || {};
        // Uploaded by hand, never probed: outside both counters, like a
        // bastion-probe device, but not listed as "via bastion".
        if (d.manual || scan.status === 'manual') { notMeasurable++; return; }
        // Never scanned and reachable from here: not a fault, nothing was measured.
        if (!scan.status && d.icmp_reachable !== false) { notMeasurable++; return; }
        // A bastion-probe device has no measurable reachability: the bastion tunnel
        // carries no ICMP. It is neither online nor something to act on, so it
        // stays out of both counters and out of the percentage's denominator.
        // Without this a customer whose whole estate sits behind one bastion
        // read "Online: 0", "0% of the fleet", "Needs attention: 40 of 40",
        // permanently — while the bays right below correctly said "not
        // measurable". icmp_reachable comes from /api/local-devices, scan.status
        // from the ping monitor; either one is enough to know.
        if (d.icmp_reachable === false || scan.status === 'unknown') {
            notMeasurable++;
            viaBastion.push(d);
            return;
        }
        if (scan.status === 'online') {
            // A host that answers with a declared service closed is degraded, not online.
            if (_homeSvcDown[d.IP]) attention.push(d); else online++;
        }
        else attention.push(d); // auth_failed / offline / missing
    });

    const setText = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    setText('homeKpiTotal', devs.length);
    setText('homeKpiOnline', online);
    setText('homeKpiAttention', attention.length);

    // Righe di contesto sotto ogni bay: un numero nudo non dice se sia molto.
    const L = i18n[currentLang];
    // The percentage is honest about what it can see: the denominator is the
    // measurable part of the fleet, and when nothing is measurable there is no
    // percentage to give, only the state itself.
    const measurable = devs.length - notMeasurable;
    setText('homeStatOnline', measurable
        ? `${Math.round((online / measurable) * 100)}% ${L.homeOfFleet}`
        : L.homeStUnknown);
    setText('homeStatAttention', `${L.homeOutOf} ${measurable}`);
    if (!measurable) {
        // Nothing was measured: a zero would read as a result.
        setText('homeKpiOnline', '—');
        setText('homeKpiAttention', '—');
        setText('homeStatAttention', L.homeStUnknown);
    }

    // Cartiglio del disegno: revisione = istante dell'ultima lettura.
    setText('homeOnelineRev', new Date().toLocaleString(tr('homeEnGb')));

    renderHomeVerdicts(devs);
    loadHomeRiskVerdicts();
    renderFleetOneline(devs);

    const body = document.getElementById('homeAttentionBody');
    if (body) {
        if (attention.length === 0) {
            const okMsg = tr(measurable ? 'homeNoAttention' : 'homeNothingMeasurable');
            body.innerHTML = `<tr><td colspan="4" style="color:var(--text-muted); text-align:center; padding:16px;">${okMsg}</td></tr>`;
        } else {
            body.innerHTML = attention.slice(0, 8).map(d => {
                const scan  = scanOf(d) || {};
                const svcDown = scan.status === 'online' && _homeSvcDown[d.IP];
                const info  = svcDown ? { cls: 'warn', led: 'led-warning', key: 'homeStServiceDown' }
                                      : homeStatusInfo(scan.status);
                const label = (i18n[currentLang][info.key] || scan.status || 'offline')
                            + (svcDown ? ` (${svcDown.join(', ')})` : '');
                const host  = d.Hostname ? escapeHtml(d.Hostname) : '<span style="color:var(--text-muted)">&mdash;</span>';
                return `<tr>
                    <td><span class="status ${info.cls}"><span class="led ${info.led}"></span>${escapeHtml(label)}</span></td>
                    <td>${host}</td>
                    <td><code>${escapeHtml(d.IP || '')}</code></td>
                    <td><span class="badge" style="cursor:pointer;" data-action="open-inventory-tenant" data-tenant="${escapeHtml(d.Group || '')}" title="${escapeHtml(d.Group || '')}">${escapeHtml(orgLabel(d.Group || ''))}</span></td>
                </tr>`;
            }).join('');
        }
    }

    renderBastionPanel(viaBastion);
    renderLocationsBanner(devs);
}

/** How many lines the evidence of a verdict card opens. */
function setEvidenceCount(key, n) {
    const el = document.getElementById('evidence' + key + 'Count');
    if (el) el.textContent = String(n);
}

function verdictBadgeText(state) {
    return { ok: 'OK', warn: tr('homeBadgeWarn'), crit: tr('homeBadgeCrit'), na: tr('uiNotAvailable') }[state];
}

function renderHomeVerdicts(devs) {
    // The big number of each verdict card; `of` adds the "/ total" denominator.
    const setVerdictValue = (key, value, of) => {
        const v = document.getElementById('value' + key);
        const o = document.getElementById('of' + key);
        if (v) v.textContent = String(value);
        if (o) o.textContent = of ? `/ ${of}` : '';
    };

    // 1. Raggiungibilità
    let online = 0, offline = 0, authFailed = 0;
    const reachEvidences = [];
    devs.forEach(d => {
        const scan = scanOf(d) || {};
        // Same devices the counters above leave out: uploaded by hand, behind a
        // bastion, or never scanned.
        if (d.manual || !scan.status || ['manual', 'unknown'].includes(scan.status) || d.icmp_reachable === false) {
            return;
        }
        if (scan.status === 'online') {
            online++;
        } else if (scan.status === 'auth_failed') {
            authFailed++;
            reachEvidences.push(`${d.Hostname || d.IP} (${d.IP}) — ${tr('homeAuthFailed')}`);
        } else {
            offline++;
            reachEvidences.push(`${d.Hostname || d.IP} (${d.IP}) — ${tr('homeUnreachable')}`);
        }
    });

    const measurable = online + offline + authFailed;
    setVerdictValue('Reachability', measurable ? online : '—', measurable);

    const vReach = document.getElementById('verdictReachability');
    const bReach = document.getElementById('badgeReachability');
    const sReach = document.getElementById('summaryReachability');
    const eReach = document.getElementById('evidenceReachability');
    const ebReach = document.getElementById('evidenceReachBody');
    if (vReach && bReach && sReach) {
        // Nothing measured is not "all fine".
        const reach = !measurable ? 'na' : offline > 0 ? 'crit' : authFailed > 0 ? 'warn' : 'ok';
        vReach.className = 'panel verdict-card state-' + reach;
        bReach.className = 'status-badge ' + reach;
        bReach.textContent = verdictBadgeText(reach);
        if (offline > 0 || authFailed > 0) {
            sReach.textContent = tr('homeDeviceSUnreachableAuthentication', {offline: offline, authFailed: authFailed});
            if (eReach && ebReach) {
                eReach.style.display = '';
                setEvidenceCount('Reachability', reachEvidences.length);
                ebReach.innerHTML = reachEvidences.map(e => `<div>• ${escapeHtml(e)}</div>`).join('');
            }
        } else {
            sReach.textContent = measurable ? tr('homeAllMeasurableDevicesAre', {online: online}) : tr('homeNothingMeasurable');
            if (eReach) eReach.style.display = 'none';
        }
    }

    // 2. Backup
    let noBackup = 0, staleBackup = 0;
    const backupEvidences = [];
    const nowSec = Date.now() / 1000;
    devs.forEach(d => {
        const bTs = d.backup_ts;
        if (!bTs) {
            noBackup++;
            backupEvidences.push(`${d.Hostname || d.IP} (${d.IP}) — ${tr('homeNeverBackedUp')}`);
        } else if ((nowSec - bTs) > 7 * 86400) {
            staleBackup++;
            backupEvidences.push(`${d.Hostname || d.IP} (${d.IP}) — ${tr('homeBackupOlderThanDays')}`);
        }
    });

    setVerdictValue('Backup', devs.length ? devs.length - noBackup - staleBackup : '—', devs.length);

    const vBackup = document.getElementById('verdictBackup');
    const bBackup = document.getElementById('badgeBackup');
    const sBackup = document.getElementById('summaryBackup');
    const eBackup = document.getElementById('evidenceBackup');
    const ebBackup = document.getElementById('evidenceBackupBody');
    if (vBackup && bBackup && sBackup) {
        const hasBackupIssue = noBackup > 0 || staleBackup > 0;
        // No devices is not "all backed up".
        const backup = !devs.length ? 'na' : hasBackupIssue ? 'warn' : 'ok';
        vBackup.className = 'panel verdict-card state-' + backup;
        bBackup.className = 'status-badge ' + backup;
        bBackup.textContent = verdictBadgeText(backup);
        if (hasBackupIssue) {
            sBackup.textContent = tr('homeDeviceSWithoutRecent', {staleBackup: noBackup + staleBackup});
            if (eBackup && ebBackup) {
                eBackup.style.display = '';
                setEvidenceCount('Backup', Math.min(backupEvidences.length, 10));
                ebBackup.innerHTML = backupEvidences.slice(0, 10).map(e => `<div>• ${escapeHtml(e)}</div>`).join('');
            }
        } else {
            sBackup.textContent = tr(devs.length ? 'homeAllDevicesHaveRecent' : 'homeBackupNoDevices');
            if (eBackup) eBackup.style.display = 'none';
        }
    }

    // 3-4. CVE and config drift live in their own stores, not in detected_versions:
    // loadHomeRiskVerdicts() fetches them after the cheap verdicts are painted.
}

// Paint one risk card. state: 'ok' | 'warn' | 'crit' | 'na' (nothing to judge).
function setRiskVerdict(key, state, value, summary, evidence) {
    const card = document.getElementById('verdict' + key);
    const badge = document.getElementById('badge' + key);
    const text = document.getElementById('summary' + key);
    const details = document.getElementById('evidence' + key);
    const body = document.getElementById(key === 'Cve' ? 'evidenceCveBody' : 'evidenceDriftBody');
    if (!card || !badge || !text) return;
    card.className = 'panel verdict-card state-' + state;
    badge.className = 'status-badge ' + state;
    badge.textContent = verdictBadgeText(state);
    const v = document.getElementById('value' + key);
    const o = document.getElementById('of' + key);
    if (v) v.textContent = String(value);
    if (o) o.textContent = '';
    text.textContent = summary;
    if (details && body) {
        details.style.display = evidence.length ? '' : 'none';
        setEvidenceCount(key, evidence.length);
        body.innerHTML = evidence.map(e => `<div>• ${escapeHtml(e)}</div>`).join('');
    }
}

// Only a 403 is about the role. Anything else (a server not restarted after an
// update answers 404) must not be blamed on permissions.
function riskFailureText(res) {
    if (res && res.status === 403) return tr('homeVerdictNoAccess');
    return tr('homeVerdictLoadFailed', { status: res ? res.status : '—' });
}

async function loadHomeRiskVerdicts() {
    const tenant = encodeURIComponent(window.globalSelectedTenant || 'all');

    // CVE: the same per-tenant summary the Threat Intel report uses.
    const cveRes = await apiFetch(`/api/cve/summary?tenant=${tenant}`);
    if (cveRes && cveRes.ok) {
        const rows = (await cveRes.json()).tenants || [];
        let critical = 0, high = 0, devices = 0, evaluated = 0;
        const evidence = [];
        rows.forEach(r => {
            critical += r.counts.critical;
            high += r.counts.high;
            devices += r.devices;
            (r.devices_detail || []).forEach(d => {
                if (d.confidence !== 'none') evaluated++;
                if (d.counts.critical || d.counts.high) {
                    evidence.push(`${d.hostname || d.ip} (${d.ip}) — ${tr('homeCveDeviceCounts', { critical: d.counts.critical, high: d.counts.high })}`);
                }
            });
        });
        if (!evaluated) {
            setRiskVerdict('Cve', 'na', '\u2014', tr('homeCveNotEvaluated'), []);
        } else {
            setRiskVerdict('Cve', critical ? 'crit' : (high ? 'warn' : 'ok'), critical,
                tr('homeCveCoverage', { critical, high, evaluated, devices }), evidence.slice(0, 10));
        }
    } else {
        setRiskVerdict('Cve', 'na', '\u2014', riskFailureText(cveRes), []);
    }

    // Config drift: devices whose latest config breaks their tenant baseline.
    const driftRes = await apiFetch(`/api/drift/summary?tenant=${tenant}`);
    if (driftRes && driftRes.ok) {
        const d = await driftRes.json();
        if (!d.checked && d.no_baseline && d.no_baseline.length) {
            setRiskVerdict('Drift', 'na', '\u2014',
                tr('homeDriftNoBaseline', { tenants: d.no_baseline.join(', ') }), []);
        } else if (!d.checked) {
            setRiskVerdict('Drift', 'na', '\u2014', tr('homeDriftNotChecked'), []);
        } else {
            setRiskVerdict('Drift', d.deviating.length ? 'warn' : 'ok', d.deviating.length,
                tr('homeDriftCoverage', { deviating: d.deviating.length, checked: d.checked }),
                d.deviating.slice(0, 10).map(x => `${x.hostname || x.ip} (${x.ip}) — ${tr('homeDriftDeviceCount', { n: x.deviations })}`));
        }
    } else {
        setRiskVerdict('Drift', 'na', '\u2014', riskFailureText(driftRes), []);
    }
}

// Una bay per tenant: e' l'estate a essere indicizzata. Lo stato della bay e'
// il peggiore dei suoi apparati, perche' su un quadro una sbarra in allarme
// si vede prima del dettaglio che l'ha causata.
function renderFleetOneline(devs) {
    const host = document.getElementById('homeOnelineBays');
    if (!host) return;
    const L = i18n[currentLang];

    const bays = new Map();
    devs.forEach(d => {
        const tenant = (d.Group || '').trim() || L.homeBayUnassigned;
        if (!bays.has(tenant)) bays.set(tenant, { total: 0, down: 0, warn: 0, idle: 0, unknown: 0 });
        const b = bays.get(tenant);
        b.total++;
        const st = d.manual ? 'manual' : (scanOf(d) || {}).status || (d.icmp_reachable === false ? 'unknown' : '');
        if (!st) b.idle++;                                   // mai interrogato
        // 'unknown': bastion-probe device, no ICMP through the bastion — not
        // measurable, NOT a confirmed down. Its own bucket, not merged into
        // 'down' (that painted a bastion-only tenant's bay red as an outage).
        else if (st === 'unknown') b.unknown++;
        else if (st === 'manual') b.unknown++;
        else if (st === 'offline') b.down++;
        else if (st !== 'online') b.warn++;
    });

    if (bays.size === 0) {
        host.innerHTML = `<p class="oneline-empty">${escapeHtml(L.homeOnelineEmpty)}</p>`;
        return;
    }

    // Molte bay non stanno sulla sbarra: si mostrano le piu' grandi e si
    // raccoglie la coda in una bay di riepilogo, come un quadro di gruppo.
    const sorted = [...bays.entries()].sort((a, b) => b[1].total - a[1].total);
    const shown = sorted.slice(0, 6);
    const rest  = sorted.slice(6);

    // Peggiore stato della bay:
    // - 'idle': nessun apparato della bay è mai stato scansionato
    // - 'down': TUTTI gli apparati della bay sono giù (interruttore aperto / irraggiungibile)
    // - 'unknown': TUTTI gli apparati non-idle della bay sono su un sito jump
    //   (nessun ICMP attraverso il bastione) — non misurabile, MAI un'interruzione:
    //   una sede raggiunta solo via bastione non deve sembrare un'interruzione.
    // - 'warn': un mix di giù/attenzione/non misurabile (degradato / attenzione)
    // - 'up': tutti gli apparati operativi (eccitato)
    const state = b => (!b || !b.total || b.idle === b.total) ? 'idle'
                     : (b.down === b.total) ? 'down'
                     : (b.unknown > 0 && b.unknown + b.idle === b.total) ? 'unknown'
                     : (b.down > 0 || b.warn > 0 || b.unknown > 0 || b.idle > 0) ? 'warn'
                     : 'up';
    let html = shown.map(([name, b]) => `
        <button type="button" class="oneline-bay" data-state="${state(b)}"
                data-action="open-inventory-tenant" data-tenant="${escapeHtml(name)}"
                title="${escapeHtml(name)}">
          <span class="oneline-drop"></span><span class="oneline-sw"></span>
          <span class="oneline-node">
            <span class="oneline-count">${b.total}</span>
            <span class="oneline-name">${escapeHtml(name)}</span>
            <span class="oneline-sub">${b.down ? escapeHtml(`${b.down} ${L.homeBayDown}`)
                 : b.unknown ? escapeHtml(`${b.unknown} ${L.homeBayUnknown}`)
                 : (b.idle === b.total) ? escapeHtml(L.homeBayUnscanned)
                 : b.idle ? escapeHtml(`${b.idle} ${L.homeBayUnscanned}`)
                 : b.warn ? escapeHtml(`${b.warn} ${L.homeBayWarn}`)
                 : escapeHtml(L.homeBayAllUp)}</span>
          </span>
        </button>`).join('');

    if (rest.length) {
        const agg = rest.reduce((a, [, b]) => ({
            total: a.total + b.total, down: a.down + b.down,
            warn: a.warn + b.warn, idle: a.idle + b.idle,
            unknown: a.unknown + b.unknown
        }), { total: 0, down: 0, warn: 0, idle: 0, unknown: 0 });
        html += `
        <button type="button" class="oneline-bay" data-state="${state(agg)}"
                data-action="switch-tab" data-tab="tab-devices">
          <span class="oneline-drop"></span><span class="oneline-sw"></span>
          <span class="oneline-node">
            <span class="oneline-count">${agg.total}</span>
            <span class="oneline-name">${escapeHtml(`+${rest.length} ${L.homeBayOther}`)}</span>
            <span class="oneline-sub">${escapeHtml(L.homeBayOtherSub)}</span>
          </span>
        </button>`;
    }
    host.innerHTML = html;
}

// Apre l'inventario gia' filtrato sul tenant della bay cliccata.
function openInventoryForTenant(tenant) {
    const sel = document.getElementById('filterGroupSelect');
    if (sel) {
        const hasOption = Array.from(sel.options).some(o => o.value === tenant);
        sel.value = hasOption ? tenant : 'all';
    }
    renderDeviceTable();
    switchTab('tab-devices');
}


document.getElementById('btnHomeRunTriage')?.addEventListener('click', () => {
    if (typeof startGroupTriage === 'function') {
        startGroupTriage('all');
    }
});

document.getElementById('homeOnelineBays')?.addEventListener('click', (e) => {
    const bay = e.target.closest('[data-action]');
    if (!bay) return;
    const act = bay.dataset.action;
    if (act === 'open-inventory-tenant' && bay.dataset.tenant) {
        openInventoryForTenant(bay.dataset.tenant);
    } else if (act === 'switch-tab' && bay.dataset.tab) {
        switchTab(bay.dataset.tab);
    }
});

document.getElementById('homeAttentionBody')?.addEventListener('click', (e) => {
    const el = e.target.closest('[data-action="open-inventory-tenant"]');
    if (el && el.dataset.tenant) {
        openInventoryForTenant(el.dataset.tenant);
    }
});

