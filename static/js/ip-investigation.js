// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// ===== IP investigation (phase A + B) =====
// Phase A: exposure of a few IPs read from the tenant's firewall backups:
// placement, identity, matching rules, probe verdicts and findings.
// Phase B (on demand): observed activity from FortiGate logs and sessions via API.
// Phase C: customer .docx rendered by the server from the results shown here.
// Phase D: exposure by direction (inbound from internal networks and VPN too),
// published services, protections, current ARP presence, object names.
// Phase E1: per IP, the commands to run on the device (gap checks + hunt),
// built server-side in both languages and refreshed after phase B.
// Phase E2: under each item with a parser, its output pasted back and parsed
// server-side into evidence; kept in the page only and sent with the report.

(function () {
    // Literal tr() calls: a key built at runtime escapes the i18n coverage check.
    /** @type {Record<string, (p: any) => string>} */
    const FINDING_TEXT = {
        outbound_any: p => tr('ipiFOutboundAny', p),
        outbound_risky: p => tr('ipiFOutboundRisky', p),
        dns_any: p => tr('ipiFDnsAny', p),
        published: p => tr('ipiFPublished', p),
        lateral_admin: p => tr('ipiFLateralAdmin', p),
        broad_rule: p => tr('ipiFBroadRule', p),
        no_inspection: p => tr('ipiFNoInspection', p),
        not_logged: p => tr('ipiFNotLogged', p),
        no_log_destination: p => tr('ipiFNoLogDestination', p),
        published_cleartext: p => tr('ipiFPublishedCleartext', p),
        published_ot: p => tr('ipiFPublishedOt', p),
        published_unrestricted: p => tr('ipiFPublishedUnrestricted', p),
        inbound_internal_any: p => tr('ipiFInboundInternalAny', p),
        inbound_vpn: p => tr('ipiFInboundVpn', p),
        same_segment_invisible: p => tr('ipiFSameSegment', p),
    };
    /** @type {Record<string, (p: any) => string>} */
    const LIMIT_TEXT = {
        dynamic_routing: p => tr('ipiLimDynamicRouting', p),
        unknown_probes: p => tr('ipiLimUnknownProbes', p),
        not_placed: p => tr('ipiLimNotPlaced', p),
        inbound_truncated: p => tr('ipiLimInboundTruncated', p),
        vpn_pool_unresolved: p => tr('ipiLimVpnPoolUnresolved', p),
        vpn_not_evaluated: p => tr('ipiLimVpnNotEvaluated', p),
    };
    /** @type {Record<string, () => string>} */
    const CLASS_TEXT = {
        internet: () => tr('ipiClassInternet'),
        lateral: () => tr('ipiClassLateral'),
        inbound: () => tr('ipiClassInbound'),
        internal_in: () => tr('ipiClassInternalIn'),
        vpn_in: () => tr('ipiClassVpnIn'),
    };
    /** @type {Array<[string, (p: any) => string]>} */
    const DIRECTIONS = [
        ['out_internet', p => tr('ipiDirOutInternet', p)],
        ['out_internal', p => tr('ipiDirOutInternal', p)],
        ['in_internet', p => tr('ipiDirInInternet', p)],
        ['in_internal', p => tr('ipiDirInInternal', p)],
    ];
    /** @type {Record<string, () => string>} */
    const PLACEMENT_TEXT = {
        gateway: () => tr('ipiPlacementGateway'),
        transit: () => tr('ipiPlacementTransit'),
        no_backup: () => tr('ipiNoBackup'),
        unsupported: () => tr('ipiUnsupported'),
    };
    /** @type {Record<string, () => string>} */
    const NOT_EVAL_LABEL = {
        no_inspection: () => tr('ipiLblNoInspection'),
        not_logged: () => tr('ipiLblNotLogged'),
        no_log_destination: () => tr('ipiLblNoLogDestination'),
    };
    /** @type {Record<string, (p: any) => string>} */
    const ACT_FINDING_TEXT = {
        activity_scan: p => tr('ipiActFScan', p),
        activity_denied: p => tr('ipiActFDenied', p),
        activity_risky_outbound: p => tr('ipiActFRisky', p),
        activity_security_event: p => tr('ipiActFSecurity', p),
        activity_large_upload: p => tr('ipiActFLargeUpload', p),
        activity_anonymizer: p => tr('ipiActFAnonymizer', p),
    };
    /** @type {Record<string, (p: any) => string>} */
    const ACT_LIMIT_TEXT = {
        no_evidence: p => tr('ipiActLimNoEvidence', p),
        logs_truncated: p => tr('ipiActLimTruncated', { ...p, oldest: fmtTime(p.oldest) }),
        memory_logs: p => tr('ipiActLimMemory', p),
        no_log_source: p => tr('ipiActLimNoSource', p),
        log_type_unavailable: p => tr('ipiActLimTypeUnavailable', p),
        time_budget: p => tr('ipiActLimTimeBudget', p),
        sessions_unavailable: p => tr('ipiActLimSessions', p),
        agent_probe: p => tr('ipiActLimAgentProbe', p),
        not_connected: p => tr('ipiActLimNotConnected', p),
        not_present_now: p => tr('ipiActLimNotPresent', p),
        silence_offline: p => tr('ipiActLimSilenceOffline', p),
        arp_unavailable: p => tr('ipiActLimArpUnavailable', p),
        same_segment_invisible: p => tr('ipiFSameSegment', p),
    };
    /** @type {Record<string, () => string>} */
    const FW_STATUS_TEXT = {
        ok: () => tr('ipiActStatusOk'),
        not_connected: () => tr('ipiActStatusNotConnected'),
        agent_probe: () => tr('ipiActStatusAgentProbe'),
    };
    /** @type {Record<string, () => string>} */
    const DEV_API_TEXT = {
        token: () => tr('ipiDevApiToken'),
        no_token: () => tr('ipiDevApiNoToken'),
        agent_probe: () => tr('ipiDevApiAgent'),
        'n/a': () => tr('ipiDevApiNa'),
    };
    // Log rows shown per evidence group before the "show all" expander.
    const EVIDENCE_PREVIEW = 5;
    let ipiTenant = '';
    // Tenant firewalls for the picker; null = not loaded (no restriction sent).
    /** @type {any[]|null} */
    let ipiDevices = null;
    // Phase A finding ids per IP, to flag activity missing by configuration.
    /** @type {Record<string, string[]>} */
    let ipiExposure = {};
    // Last responses, posted back as-is for the report (the server only renders).
    /** @type {any} */
    let ipiLastExposure = null;
    let ipiExposureAt = 0;
    /** @type {any} */
    let ipiLastActivity = null;
    // Phase E2: parsed pastes by `${ip}|${firewall}|${item id}`, and the checklist
    // items they belong to (probe, policies). Never stored: pasted output is customer data.
    /** @type {Map<string, any>} */
    const ipiEvidence = new Map();
    /** @type {Map<string, any>} */
    const ipiChkItems = new Map();
    const MAX_PASTED = 40;  // ReportRequest.evidence cap
    let ipiPasteSeq = 0;

    function clearEvidence() {
        ipiEvidence.clear();
        ipiChkItems.clear();
    }

    function setReportEnabled() {
        const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('btnIpiReport'));
        if (btn) btn.disabled = !ipiLastExposure;
    }

    function sameIps(a, b) {
        return [...a].sort().join(',') === [...b].sort().join(',');
    }

    function loadIpInvestigationTab() {
        loadIpiDevices();
    }

    function currentTenant() {
        const g = window.globalSelectedTenant;
        return (g && g !== 'all') ? g : '';
    }

    async function loadIpiDevices() {
        const box = document.getElementById('ipiDevices');
        if (!box) return;
        ipiDevices = null;
        box.innerHTML = `<p class="form-hint">${escapeHtml(tr('ipiDevLoading'))}</p>`;
        updateRunState();
        try {
            const res = await apiFetch('/api/ip-investigation/firewalls?tenant=' + encodeURIComponent(currentTenant()));
            if (!res || !res.ok) throw new Error(res ? String(res.status) : '');
            const data = await res.json();
            ipiDevices = data.firewalls || [];
            renderDevices();
        } catch (e) {
            box.innerHTML = `<p class="form-hint">${escapeHtml(tr('ipiDevLoadFailed'))}</p>`;
        }
        updateRunState();
    }

    function renderDevices() {
        const box = document.getElementById('ipiDevices');
        if (!box || !ipiDevices) return;
        if (!ipiDevices.length) {
            box.innerHTML = '';
            return;
        }
        const rows = ipiDevices.map((d, n) => `<tr>
            <td><input type="checkbox" class="ipi-dev-cb" id="ipiDev${n}" value="${escapeHtml(d.device_ip)}" checked></td>
            <td><label for="ipiDev${n}">${escapeHtml(d.hostname)}</label></td>
            <td>${escapeHtml(d.device_ip)}</td>
            <td>${escapeHtml(d.vendor)}</td>
            <td>${escapeHtml(d.has_backup ? tr('ipiDevBackupYes') : tr('ipiDevBackupNo'))}</td>
            <td>${escapeHtml((DEV_API_TEXT[d.api] || (() => d.api))())}</td></tr>`).join('');
        // A short pick list: no sorting, no column picker.
        const th = label => `<th scope="col" data-no-sort="1">${escapeHtml(label)}</th>`;
        box.innerHTML = `<div class="ipi-scroll"><table class="rt-cand ipi-dev-table" data-no-colpicker><thead><tr>
            <th scope="col" data-no-sort="1"><input type="checkbox" id="ipiDevAll" checked aria-label="${escapeHtml(tr('ipiDevAll'))}"></th>
            ${th(tr('ipiDevHost'))}${th('IP')}${th(tr('ipiDevVendor'))}${th(tr('ipiDevBackup'))}${th(tr('ipiDevApi'))}
            </tr></thead><tbody>${rows}</tbody></table></div>
            <p id="ipiDevCount" class="form-hint"></p>`;
    }

    /** Checked firewall IPs, or null when the picker is not loaded. */
    function selectedDevices() {
        if (!ipiDevices) return null;
        return Array.from(document.querySelectorAll('#ipiDevices .ipi-dev-cb'))
            .filter(cb => cb instanceof HTMLInputElement && cb.checked)
            .map(cb => /** @type {HTMLInputElement} */ (cb).value);
    }

    function updateRunState() {
        const sel = selectedDevices();
        let reason = '';
        if (ipiDevices && !ipiDevices.length) reason = tr('ipiNoFirewalls');
        else if (sel && !sel.length) reason = tr('ipiDevNoneSelected');
        ['btnIpiRun', 'btnIpiActivity'].forEach(id => {
            const b = /** @type {HTMLButtonElement|null} */ (document.getElementById(id));
            if (b) b.disabled = !!reason;
        });
        const why = document.getElementById('ipiDevReason');
        if (why) {
            why.hidden = !reason;
            why.innerHTML = reason ? `<i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i> ${escapeHtml(reason)}` : '';
        }
        const all = /** @type {HTMLInputElement|null} */ (document.getElementById('ipiDevAll'));
        if (all && sel && ipiDevices) {
            all.checked = sel.length === ipiDevices.length;
            all.indeterminate = sel.length > 0 && sel.length < ipiDevices.length;
        }
        const count = document.getElementById('ipiDevCount');
        if (count && sel && ipiDevices) count.textContent = tr('ipiDevCount', { n: sel.length, total: ipiDevices.length });
    }

    function onDeviceToggle(e) {
        const t = e.target;
        if (!(t instanceof HTMLInputElement)) return;
        if (t.id === 'ipiDevAll') {
            document.querySelectorAll('#ipiDevices .ipi-dev-cb').forEach(cb => {
                if (cb instanceof HTMLInputElement) cb.checked = t.checked;
            });
        }
        updateRunState();
    }

    function requestBody(extra) {
        const devices = selectedDevices();
        return JSON.stringify(Object.assign({}, extra, devices ? { devices } : {}));
    }

    function parseIps(text) {
        return text.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
    }

    function fmtTs(ts) {
        return ts ? new Date(ts * 1000).toLocaleString() : tr('ipiBackupUnknown');
    }

    function fmtTime(ts) {
        return ts ? new Date(ts * 1000).toLocaleString() : '-';
    }

    function ipToInt(ip) {
        const o = String(ip || '').split('.').map(Number);
        if (o.length !== 4 || o.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
    }

    /** @type {Map<string, any[]>} */
    const bookCache = new Map();

    /** Object name(s) for an address from a firewall's address book: same rule as
     *  ip_investigation.book_name (most specific object, else interface, else ""). */
    function bookName(fwIp, ip) {
        const ipInt = ipToInt(ip);
        if (ipInt === null) return '';
        if (!bookCache.has(fwIp)) {
            const fw = ((ipiLastExposure || {}).firewalls || []).find(f => f.device_ip === fwIp);
            bookCache.set(fwIp, ((fw || {}).address_book || []).map(e => {
                const [net, len] = String(e.prefix).split('/');
                const n = Number(len);
                const mask = n === 0 ? 0 : (0xFFFFFFFF << (32 - n)) >>> 0;
                return { net: ipToInt(net), mask, len: n, name: e.name, kind: e.kind || 'object' };
            }).filter(e => e.net !== null));
        }
        /** @type {Record<string, {len: number, names: string[]}>} */
        const best = {};
        for (const e of bookCache.get(fwIp) || []) {
            if (((ipInt & e.mask) >>> 0) !== e.net) continue;
            const cur = best[e.kind];
            if (!cur || e.len > cur.len) best[e.kind] = { len: e.len, names: [e.name] };
            else if (e.len === cur.len && !cur.names.includes(e.name)) cur.names.push(e.name);
        }
        const hit = best.object || best.interface;
        return hit ? hit.names.sort().slice(0, 3).join(', ') : '';
    }

    function named(fwIp, ip) {
        const name = bookName(fwIp, ip);
        return name ? `${ip} (${name})` : String(ip || '');
    }

    async function runIpInvestigation() {
        const input = /** @type {HTMLTextAreaElement|null} */ (document.getElementById('ipiInput'));
        const out = document.getElementById('ipiResults');
        if (!input || !out) return;
        const ips = parseIps(input.value);
        if (!ips.length) {
            out.innerHTML = `<div class="panel">${escapeHtml(tr('ipiNoInput'))}</div>`;
            return;
        }
        ipiTenant = currentTenant();
        out.innerHTML = `<div class="panel">${escapeHtml(tr('ipiRunning'))}</div>`;
        try {
            const res = await apiFetch('/api/ip-investigation', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: requestBody({ ips, tenant: ipiTenant }),
            });
            const data = res ? await res.json().catch(() => ({})) : {};
            if (!res || !res.ok) {
                const detail = Array.isArray(data.detail)
                    ? data.detail.map(d => d.msg).join('; ')
                    : (data.detail || tr('ipiErrGeneric'));
                out.innerHTML = `<div class="panel">${escapeHtml(tr('ptErrorPrefix'))} ${escapeHtml(detail)}</div>`;
                return;
            }
            ipiExposure = {};
            (data.results || []).forEach(r => {
                ipiExposure[r.ip] = (r.findings || []).filter(f => f.status === 'fired').map(f => f.id);
            });
            const ipsNow = (data.results || []).map(r => r.ip);
            if (ipiLastActivity && !sameIps(ipsNow, (ipiLastActivity.results || []).map(r => r.ip))) {
                ipiLastActivity = null;  // activity of other IPs does not belong in this report
            }
            ipiLastExposure = data;
            clearEvidence();  // pastes belong to the run they were checked against
            bookCache.clear();
            ipiExposureAt = Date.now() / 1000;
            setReportEnabled();
            out.innerHTML = renderBanner(data.firewalls || [], data.excluded || [])
                + (data.results || []).map(renderResult).join('');
        } catch (e) {
            out.innerHTML = `<div class="panel">${escapeHtml(tr('ipiErrGeneric'))}</div>`;
        }
    }

    function excludedLine(excluded) {
        return excluded.length
            ? `<div class="form-hint">${escapeHtml(tr('ipiDevExcluded', { list: excluded.map(e => `${e.hostname} (${e.device_ip})`).join(', ') }))}</div>`
            : '';
    }

    function renderBanner(firewalls, excluded) {
        if (!firewalls.length) {
            return `<div class="panel">${escapeHtml(tr('ipiNoFirewalls'))}</div>`;
        }
        const rows = firewalls.map(fw => {
            const state = fw.status === 'ok' ? fmtTs(fw.backup_ts)
                : (PLACEMENT_TEXT[fw.status] || (() => fw.status))();
            return `<li>${escapeHtml(fw.hostname)} (${escapeHtml(fw.device_ip)}): ${escapeHtml(state)}</li>`;
        }).join('');
        return `<div class="panel"><strong>${escapeHtml(tr('ipiPhaseNote'))}</strong>
            <div class="form-hint">${escapeHtml(tr('ipiBackupAges'))}</div><ul>${rows}</ul>${excludedLine(excluded)}</div>`;
    }

    function renderResult(r) {
        const id = r.identity || {};
        const mac = id.resolved
            ? `${escapeHtml(id.mac)} (${escapeHtml(tr('ipiArpFrom', { src: id.arp_source || '', seen: id.last_seen || '' }))})`
            : escapeHtml(tr('ipiNotResolved'));
        const placed = (r.firewalls || []).filter(f => f.placement === 'gateway' || f.placement === 'transit');
        const fwCards = placed.map(fw => renderFirewall(fw, r.ip)).join('');
        const findings = (r.findings || []).map(renderFinding).join('');
        const limits = (r.limits || []).map(l =>
            `<li>${escapeHtml((LIMIT_TEXT[l.id] || (() => l.id))(l))}</li>`).join('');
        return `<div class="panel">
            <h3>${escapeHtml(r.ip)}</h3>
            <div><strong>${escapeHtml(tr('ipiMac'))}:</strong> ${mac}</div>
            ${fwCards}
            <h4>${escapeHtml(tr('ipiFindings'))}</h4>
            <div style="display:flex; flex-direction:column; gap:8px;">${findings}</div>
            ${limits ? `<h4>${escapeHtml(tr('ipiLimits'))}</h4><ul>${limits}</ul>` : ''}
            <div class="ipi-chk" data-ipi-chk="${escapeHtml(r.ip)}">${renderChecklist(r.checklist || [], r.ip)}</div>
        </div>`;
    }

    /** Item text in the UI language (the server sends both). */
    function inLang(t) {
        return t ? (t[currentLang] || t.en || '') : '';
    }

    function cmdBlock(lines, title) {
        return `<div class="ipi-chk-cmd"><pre class="ipi-excerpt">${escapeHtml(lines.join('\n'))}</pre>
            <button type="button" class="btn btn-secondary btn-small" data-action="ipi-copy"
                aria-label="${escapeHtml(tr('ipiChkCopyLabel', { title }))}"><i class="fa-regular fa-copy" aria-hidden="true"></i> ${escapeHtml(tr('ipiChkCopy'))}</button></div>`;
    }

    /** One insight: a lamp by geometry (ok filled, warn half-filled), info without one. */
    function renderInsight(x) {
        const lamp = x.level === 'ok' ? '<span class="cls-iso ok" aria-hidden="true"></span>'
            : x.level === 'warn' ? '<span class="cls-iso warn" aria-hidden="true"></span>' : '';
        return `<li class="ipi-ins is-${escapeHtml(x.level)}" data-insight="${escapeHtml(x.id)}">${lamp}<span>${escapeHtml(inLang(x.text))}</span></li>`;
    }

    function renderParsed(d) {
        const tbl = (d.table || {})[currentLang] || (d.table || {}).en || { head: [], rows: [] };
        const table = tbl.rows.length
            ? `<div class="ipi-scroll"><table class="rt-cand" data-no-colpicker><thead><tr>${
                tbl.head.map(h => `<th scope="col" data-no-sort="1">${escapeHtml(h)}</th>`).join('')}</tr></thead><tbody>${
                tbl.rows.map(r => `<tr>${r.map(c => `<td>${escapeHtml(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`
            : '';
        return `<div class="ipi-paste-res"><p class="ipi-paste-ok">${escapeHtml(inLang(d.understood))}</p>
            <ul class="ipi-ins-list">${(d.insights || []).map(renderInsight).join('')}</ul>
            ${(d.findings || []).map(renderActFinding).join('')}${table}
            ${d.more ? `<p class="form-hint">${escapeHtml(tr('ipiPasteMore', { n: d.more }))}</p>` : ''}</div>`;
    }

    function pasteBlock(key, title) {
        const id = `ipiPaste${++ipiPasteSeq}`;
        const ev = ipiEvidence.get(key);
        return `<details class="ipi-paste"${ev ? ' open' : ''}><summary>${escapeHtml(tr('ipiPasteSummary'))}</summary>
            <label for="${id}" class="ipi-legend">${escapeHtml(tr('ipiPasteLabel', { title }))}</label>
            <textarea id="${id}" class="ipi-paste-text" rows="6" spellcheck="false">${escapeHtml(ev ? ev.text : '')}</textarea>
            <div class="ipi-actions"><button type="button" class="btn btn-secondary btn-small" data-action="ipi-parse"
                data-key="${escapeHtml(key)}">${escapeHtml(tr('ipiPasteRun'))}</button>
                <span class="form-hint">${escapeHtml(tr('ipiPasteHint'))}</span></div>
            <div class="ipi-paste-out" aria-live="polite">${ev ? renderParsed(ev.result) : ''}</div></details>`;
    }

    async function parsePasted(btn) {
        const key = btn.dataset.key || '';
        const it = ipiChkItems.get(key);
        const box = btn.closest('.ipi-paste');
        const ta = box ? box.querySelector('textarea') : null;
        const out = box ? box.querySelector('.ipi-paste-out') : null;
        if (!it || !(ta instanceof HTMLTextAreaElement) || !(out instanceof HTMLElement)) return;
        const [ip, firewall] = key.split('|');
        const msg = text => { out.innerHTML = `<p class="form-hint">${escapeHtml(text)}</p>`; };
        if (!ta.value.trim()) return msg(tr('ipiPasteEmpty'));
        if (!ipiEvidence.has(key) && ipiEvidence.size >= MAX_PASTED) return msg(tr('ipiPasteLimit', { n: MAX_PASTED }));
        const fw = ((ipiLastExposure || {}).firewalls || []).find(f => f.device_ip === firewall) || {};
        btn.disabled = true;
        msg(tr('ipiPasteRunning'));
        try {
            const res = await apiFetch('/api/ip-investigation/evidence', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ tenant: ipiTenant, ip, firewall, kind: it.parse, text: ta.value,
                    probe: it.probe || null, policies: it.policies || [], address_book: fw.address_book || [] }),
            });
            const data = res ? await res.json().catch(() => ({})) : {};
            if (!res || !res.ok) {
                ipiEvidence.delete(key);
                const detail = Array.isArray(data.detail) ? data.detail.map(d => d.msg).join('; ')
                    : (data.detail || tr('ipiErrGeneric'));
                return msg(`${tr('ipiPasteFailed')} ${detail}`);
            }
            ipiEvidence.set(key, { ip, firewall, item: it.id, kind: it.parse, text: ta.value,
                pasted_at: Date.now() / 1000, result: data });
            out.innerHTML = renderParsed(data);
        } catch (e) {
            msg(tr('ipiErrGeneric'));
        } finally {
            btn.disabled = false;
        }
    }

    function renderCheckItem(it, ip, fw) {
        const active = it.kind === 'active';
        const title = inLang(it.title);
        let paste = '';
        if (it.parse && fw) {
            const key = `${ip}|${fw}|${it.id}`;
            ipiChkItems.set(key, it);
            paste = pasteBlock(key, title);
        }
        // State by geometry and text: a half-filled isolator marks the active items.
        const kind = active
            ? `<span class="ipi-chk-kind is-active"><span class="cls-iso warn" aria-hidden="true"></span>${escapeHtml(tr('ipiChkActive'))}</span>`
            : `<span class="ipi-chk-kind">${escapeHtml(tr('ipiChkReadOnly'))}</span>`;
        return `<li class="ipi-chk-item${active ? ' is-active' : ''}" data-refs="${escapeHtml((it.refs || []).join(' '))}">
            <div class="ipi-chk-head"><span class="ipi-chk-title">${escapeHtml(title)}</span>${kind}</div>
            <p class="ipi-chk-why">${escapeHtml(inLang(it.why))}</p>
            ${it.note ? `<p class="form-hint">${escapeHtml(inLang(it.note))}</p>` : ''}
            ${(it.commands || []).length ? cmdBlock(it.commands, title) : ''}
            ${(it.stop || []).length ? `<div class="ipi-legend">${escapeHtml(tr('ipiChkStop'))}</div>${cmdBlock(it.stop, `${title} · ${tr('ipiChkStop')}`)}` : ''}
            ${paste}
        </li>`;
    }

    function renderChecklist(groups, ip) {
        if (!groups.length) return '';
        const body = groups.map(g => {
            const scope = g.vdom ? ` · VDOM ${g.vdom}` : g.vsys ? ` · vsys ${g.vsys}` : '';
            const head = g.vendor === 'switch' ? tr('ipiChkSwitch') : `${g.hostname} (${g.firewall})${scope}`;
            const hunt = g.hunt || {};
            const huntItems = (hunt.internet || []).length + (hunt.internal || []).length;
            const sub = (key, label) => (hunt[key] || []).length
                ? `<div class="ipi-legend">${escapeHtml(label)}</div><ul class="ipi-chk-list">${hunt[key].map(it => renderCheckItem(it, ip, g.firewall)).join('')}</ul>` : '';
            return `<section class="ipi-chk-fw"><h5>${escapeHtml(head)}</h5>
                <ul class="ipi-chk-list">${(g.items || []).map(it => renderCheckItem(it, ip, g.firewall)).join('')}</ul>
                ${huntItems ? `<details class="ipi-hunt"><summary>${escapeHtml(tr('ipiHuntH'))} (${huntItems})</summary>
                    ${sub('internet', tr('ipiHuntInternet'))}${sub('internal', tr('ipiHuntInternal'))}</details>` : ''}
            </section>`;
        }).join('');
        const n = groups.reduce((a, g) => a + (g.items || []).length, 0);
        return `<details class="ipi-chk-box" open><summary class="ipi-chk-sum">${escapeHtml(tr('ipiChkH'))} (${n})</summary>
            <p class="form-hint">${escapeHtml(tr('ipiChkIntro'))}</p>${body}</details>`;
    }

    /** After phase B: the checklist of each IP recomputed with what it found. */
    function refreshChecklists(results) {
        results.forEach(r => {
            if (!r.checklist) return;
            const box = Array.from(document.querySelectorAll('#ipiResults [data-ipi-chk]'))
                .find(el => el instanceof HTMLElement && el.dataset.ipiChk === r.ip);
            if (box) box.innerHTML = renderChecklist(r.checklist, r.ip);
            const exp = ((ipiLastExposure || {}).results || []).find(x => x.ip === r.ip);
            if (exp) exp.checklist = r.checklist;
        });
    }

    function copyCommands(btn) {
        const pre = btn.closest('.ipi-chk-cmd')?.querySelector('pre');
        navigator.clipboard?.writeText(pre ? pre.textContent || '' : '')
            .then(() => showToast(tr('mcCopied'), 'success'))
            .catch(() => showToast(tr('alertError'), 'error'));
    }

    function yesNo(v) {
        return v === null || v === undefined ? tr('ipiNotEvaluatedBadge').toLowerCase() : v ? tr('ipiYes') : tr('ipiNo');
    }

    function renderPublished(rows) {
        if (!rows.length) return '';
        const verdict = v => v === 'PERMIT' ? tr('ipiAllow') : v === 'DENY' ? tr('ipiDeny') : tr('ipiUnknown');
        const th = label => `<th scope="col">${escapeHtml(label)}</th>`;
        const body = rows.map(x => `<tr><td>${escapeHtml(x.vip)}</td>
            <td>${escapeHtml(`${x.extip || '-'}:${x.ext_port || '*'}`)}</td>
            <td>${escapeHtml(`${x.proto}/${x.port}`)}</td><td>${escapeHtml(x.label || '-')}</td>
            <td>${escapeHtml(verdict(x.verdict))}</td><td>${escapeHtml(x.policy_id || '-')}</td>
            <td>${escapeHtml((x.src_names || '-') + (x.src_restricted === false ? ` (${tr('ipiAnySource')})` : ''))}</td>
            <td>${escapeHtml(x.schedule || tr('ipiNotRead'))}</td><td>${escapeHtml(yesNo(x.ips))}</td>
            <td>${escapeHtml(yesNo(x.appctrl))}</td></tr>`).join('');
        return `<h5 class="ipi-sub-h">${escapeHtml(tr('ipiPublishedH'))}</h5><div class="ipi-scroll"><table class="rt-cand"><thead><tr>
            ${th(tr('ipiPubVip'))}${th(tr('ipiPubExternal'))}${th(tr('ipiPubInternal'))}${th(tr('ipiService'))}
            ${th(tr('ipiPubOutcome'))}${th(tr('ipiPolicy'))}${th(tr('ipiSrc'))}${th(tr('ipiPubSchedule'))}
            ${th(tr('ipiPubIps'))}${th(tr('ipiPubAppctrl'))}</tr></thead><tbody>${body}</tbody></table></div>`;
    }

    function renderGroup(g, blocked) {
        const head = g.policy_id
            ? `${tr('ipiPolicy')} ${g.policy_id}${g.policy_name ? ` ${g.policy_name}` : ''}`
            : tr('ipiImplicitDeny');
        const rule = g.policy_id && !blocked ? ` · ${g.src_names || '-'} → ${g.dst_names || '-'} · ${g.service || '-'}` : '';
        const log = !blocked && g.policy_id ? ` · ${g.logging || '-'}` : '';
        const peers = (g.peers || []).map(p => `<li>${escapeHtml(`${p.target}: ${p.ports}`)}</li>`).join('');
        const above = g.above ? `<div class="form-hint">${escapeHtml(tr('ipiAboveNote', { ids: g.above }))}</div>` : '';
        return `<li><span class="ipi-dir-rule">${escapeHtml(head)}</span>${escapeHtml(rule + log)}<ul class="ipi-peers">${peers}</ul>${above}</li>`;
    }

    function renderDirections(fw, ip) {
        const dirs = fw.directions || {};
        const sections = DIRECTIONS.map(([key, title]) => {
            const d = dirs[key] || {};
            const allowed = d.allowed || [], blocked = d.blocked || [], unknown = d.undetermined || [];
            let body;
            if (!allowed.length && !blocked.length && !unknown.length) {
                body = `<p class="form-hint">${escapeHtml(tr('ipiNoProbes'))}</p>`;
            } else {
                const missing = allowed.filter(g => g.not_logged && g.policy_id).map(g => g.policy_id);
                const logLine = !allowed.length ? ''
                    : missing.length ? tr('ipiLogMissing', { ids: missing.join(', ') })
                    : allowed.every(g => g.not_logged === null || g.not_logged === undefined) ? tr('ipiLogNotEval')
                    : tr('ipiLogOk');
                body = `<div class="ipi-legend">${escapeHtml(tr('ipiAllowedH'))}</div>`
                    + (allowed.length ? `<ul class="ipi-dir-list">${allowed.map(g => renderGroup(g, false)).join('')}</ul>`
                        : `<p class="form-hint">${escapeHtml(tr('ipiNothingAllowed'))}</p>`)
                    + (logLine ? `<p class="form-hint">${escapeHtml(logLine)}</p>` : '')
                    + `<div class="ipi-legend">${escapeHtml(tr('ipiBlockedH'))}</div>`
                    + (blocked.length ? `<ul class="ipi-dir-list">${blocked.map(g => renderGroup(g, true)).join('')}</ul>`
                        : `<p class="form-hint">${escapeHtml(tr('ipiNothingBlocked'))}</p>`)
                    + (unknown.length ? `<p class="form-hint">${escapeHtml(tr('ipiUndeterminedLine', { ids: unknown.map(g => g.policy_id || '-').join(', ') }))}</p>` : '');
            }
            return `<section class="ipi-dir"><h5>${escapeHtml(title({ ip }))}</h5>${body}</section>`;
        }).join('');
        return `<h5 class="ipi-sub-h">${escapeHtml(tr('ipiDirectionsH'))}</h5><div class="ipi-dirs">${sections}</div>`;
    }

    function renderFirewall(fw, ip) {
        const objs = (fw.address_objects || []).map(o => `${o.name} (${o.prefix})`).join(', ') || '-';
        const vips = (fw.vips || []).map(v => `${v.name} ${v.extip} [${v.ports}]`).join(', ') || '-';
        const rules = (fw.matching_rules || []).map(m =>
            `<tr><td>${escapeHtml(m.id)}</td><td>${escapeHtml(m.name || '')}</td><td>${escapeHtml(m.action)}</td>`
            + `<td>${escapeHtml(`${m.srcintf || 'any'} → ${m.dstintf || 'any'}`)}</td>`
            + `<td>${escapeHtml(`${m.src_names || '-'} (${sideText(m.src)})`)}</td>`
            + `<td>${escapeHtml(`${m.dst_names || '-'} (${sideText(m.dst)})`)}</td>`
            + `<td>${escapeHtml(m.service || '-')}</td><td>${escapeHtml(m.profiles || tr('ipiNone'))}</td>`
            + `<td>${escapeHtml(m.logging || '-')}</td></tr>`).join('');
        const excerpts = (fw.policy_excerpts || []).map(x => `<div class="ipi-excerpt-h">${escapeHtml(tr('ipiPolicy'))} ${escapeHtml(x.policy_id)}${
            x.vdom ? ` · ${escapeHtml(x.vdom)}` : ''}${x.truncated ? ` · ${escapeHtml(tr('ipiExcerptTruncated'))}` : ''}</div>
            <pre class="ipi-excerpt">${escapeHtml(x.text)}</pre>`).join('')
            + (fw.excerpts_omitted ? `<p class="form-hint">${escapeHtml(tr('ipiExcerptsOmitted', { n: fw.excerpts_omitted }))}</p>` : '');
        return `<div class="pt-finding-card" style="margin:10px 0;">
            <div><strong>${escapeHtml(fw.hostname)}</strong> (${escapeHtml(fw.device_ip)}) — ${escapeHtml((PLACEMENT_TEXT[fw.placement] || (() => fw.placement))())}</div>
            <div>${escapeHtml(tr('ipiInterface'))}: ${escapeHtml(fw.interface || '-')}${fw.zone ? ` · ${escapeHtml(tr('ipiZone'))}: ${escapeHtml(fw.zone)}` : ''}</div>
            <div>${escapeHtml(tr('ipiAddrObjects'))}: ${escapeHtml(objs)}</div>
            <div>${escapeHtml(tr('ipiVips'))}: ${escapeHtml(vips)}</div>
            ${renderPublished(fw.published || [])}
            ${fw.directions ? renderDirections(fw, ip) : ''}
            <details><summary>${escapeHtml(tr('ipiMatchingRules'))} (${(fw.matching_rules || []).length})</summary>
                <div class="ipi-scroll"><table class="rt-cand"><thead><tr><th>${escapeHtml(tr('ipiPolicy'))}</th><th>${escapeHtml(tr('ipiName'))}</th>
                <th>${escapeHtml(tr('ipiAction'))}</th><th>${escapeHtml(tr('ipiIntf'))}</th><th>${escapeHtml(tr('ipiSrc'))}</th>
                <th>${escapeHtml(tr('ipiDst'))}</th><th>${escapeHtml(tr('ipiService'))}</th><th>${escapeHtml(tr('ipiProfiles'))}</th>
                <th>${escapeHtml(tr('ipiLogging'))}</th></tr></thead>
                <tbody>${rules}</tbody></table></div></details>
            ${excerpts ? `<details><summary>${escapeHtml(tr('ipiExcerpts'))} (${(fw.policy_excerpts || []).length})</summary>${excerpts}</details>` : ''}
            <details><summary>${escapeHtml(tr('ipiProbeMatrix'))}</summary>${renderMatrix(fw.probes || [])}</details>
        </div>`;
    }

    function sideText(side) {
        if (side === 'explicit') return tr('ipiExplicit');
        if (side === 'via_any') return tr('ipiViaAny');
        return '-';
    }

    function renderMatrix(probes) {
        return ['internet', 'lateral', 'inbound', 'internal_in', 'vpn_in'].map(cls => {
            const ps = probes.filter(p => p.class === cls);
            if (!ps.length) return '';
            const cols = [...new Set(ps.map(p => `${p.proto}/${p.port}`))];
            const targets = [...new Set(ps.map(p => p.target))];
            const body = targets.map(t => {
                const cells = cols.map(c => {
                    const p = ps.find(x => x.target === t && `${x.proto}/${x.port}` === c);
                    if (!p) return '<td></td>';
                    const v = p.verdict === 'PERMIT' ? tr('ipiAllow') : p.verdict === 'DENY' ? tr('ipiDeny') : tr('ipiUnknown');
                    return `<td>${escapeHtml(v)}${p.policy_id ? ` #${escapeHtml(p.policy_id)}` : ''}</td>`;
                }).join('');
                return `<tr><th scope="row">${escapeHtml(t)}</th>${cells}</tr>`;
            }).join('');
            return `<h5>${escapeHtml(CLASS_TEXT[cls]())}</h5><div class="ipi-scroll"><table class="rt-cand"><thead><tr><th></th>`
                + cols.map(c => `<th>${escapeHtml(c)}</th>`).join('') + `</tr></thead><tbody>${body}</tbody></table></div>`;
        }).join('');
    }

    function renderFinding(f) {
        const notEval = f.status === 'not_evaluated';
        const cls = notEval ? '' : f.severity === 'high' ? 'is-high' : f.severity === 'medium' ? 'is-medium' : '';
        const badge = f.severity === 'high' ? 'badge badge-danger' : f.severity === 'medium' ? 'badge badge-warning' : 'badge';
        const text = notEval
            ? tr('ipiNotEvaluated', { finding: (NOT_EVAL_LABEL[f.id] || (() => f.id))(), vendor: (f.params || {}).vendor || '' })
            : (FINDING_TEXT[f.id] || (() => f.id))(f.params || {});
        const fwLabel = f.hostname ? `${f.hostname} (${f.firewall})` : '';
        const link = f.flow && f.firewall
            ? `<button type="button" class="btn btn-secondary btn-small" data-action="ipi-open-trace"
                data-fw="${escapeHtml(f.firewall)}" data-src="${escapeHtml(f.flow.src_ip)}"
                data-dst="${escapeHtml(f.flow.dst_ip)}" data-proto="${escapeHtml(f.flow.proto)}"
                data-port="${escapeHtml(String(f.flow.dport || ''))}" style="width:auto; margin:0;">
                <i class="fa-solid fa-route" aria-hidden="true"></i> ${escapeHtml(tr('ipiOpenTrace'))}</button>`
            : '';
        return `<div class="pt-finding-card ${cls}">
            <div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                <span>${escapeHtml(text)}</span>
                <span class="${badge}">${escapeHtml(notEval ? tr('ipiNotEvaluatedBadge') : String(f.severity || '').toUpperCase())}</span>
            </div>
            <div class="form-hint">${escapeHtml(fwLabel)}${f.policy_ids && f.policy_ids.length
                ? ` · ${escapeHtml(tr('ipiPolicy'))} ${escapeHtml(f.policy_ids.join(', '))}` : ''}</div>
            ${link}
        </div>`;
    }

    async function runIpActivity() {
        const input = /** @type {HTMLTextAreaElement|null} */ (document.getElementById('ipiInput'));
        const win = /** @type {HTMLSelectElement|null} */ (document.getElementById('ipiWindow'));
        const out = document.getElementById('ipiActivityResults');
        if (!input || !win || !out) return;
        const ips = parseIps(input.value);
        if (!ips.length) {
            out.innerHTML = `<div class="panel">${escapeHtml(tr('ipiNoInput'))}</div>`;
            return;
        }
        out.innerHTML = `<div class="panel">${escapeHtml(tr('ipiActRunning'))}</div>`;
        try {
            const res = await apiFetch('/api/ip-investigation/activity', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                // Phase A of the same IPs travels along: the checklist is recomputed with phase B.
                body: requestBody(Object.assign({ ips, tenant: currentTenant(), window: win.value },
                    ipiLastExposure && sameIps(ips, (ipiLastExposure.results || []).map(r => r.ip))
                        ? { exposure: ipiLastExposure } : {})),
            });
            const data = res ? await res.json().catch(() => ({})) : {};
            if (!res || !res.ok) {
                const detail = Array.isArray(data.detail)
                    ? data.detail.map(d => d.msg).join('; ')
                    : (data.detail || tr('ipiErrGeneric'));
                out.innerHTML = `<div class="panel">${escapeHtml(tr('ptErrorPrefix'))} ${escapeHtml(detail)}</div>`;
                return;
            }
            ipiLastActivity = data;
            refreshChecklists(data.results || []);
            out.innerHTML = renderActivityBanner(data) + (data.results || []).map(renderActivity).join('');
        } catch (e) {
            out.innerHTML = `<div class="panel">${escapeHtml(tr('ipiErrGeneric'))}</div>`;
        }
    }

    function fmtMb(b) {
        return `${((b || 0) / 1e6).toFixed(1)} MB`;
    }

    function renderActivityBanner(data) {
        const fws = data.firewalls || [];
        if (!fws.length) return `<div class="panel">${escapeHtml(tr('ipiActNoFortigates'))}</div>`;
        const rows = fws.map(fw => {
            const st = (FW_STATUS_TEXT[fw.status] || (() => fw.status))();
            const src = fw.log_source ? ` · ${tr('ipiActSourceUsed', { source: fw.log_source })}` : '';
            return `<li>${escapeHtml(fw.hostname)} (${escapeHtml(fw.device_ip)}): ${escapeHtml(st + src)}</li>`;
        }).join('');
        return `<div class="panel"><strong>${escapeHtml(tr('ipiActTitle', { since: fmtTime(data.since), until: fmtTime(data.until) }))}</strong>
            <ul>${rows}</ul>${excludedLine(data.excluded || [])}</div>`;
    }

    function renderActivity(r) {
        const findings = (r.findings || []).map(renderActFinding).join('')
            || `<div class="form-hint">${escapeHtml(tr('ipiActNoFindings'))}</div>`;
        const limits = (r.limits || []).map(l =>
            `<li>${escapeHtml((ACT_LIMIT_TEXT[l.id] || (() => l.id))(l))}</li>`);
        if ((ipiExposure[r.ip] || []).includes('not_logged')) {
            limits.unshift(`<li>${escapeHtml(tr('ipiActLimNotLoggedConfig'))}</li>`);
        }
        const local = r.local_events || { count: 0, rows: [] };
        const localRows = (local.rows || []).map(e => `<tr><td>${escapeHtml(fmtTime(e.ts))}</td>
            <td>${escapeHtml(e.device_ip || '')}</td><td>${escapeHtml(e.event_type || '')}</td>
            <td>${escapeHtml(e.src_ip || '')}</td><td>${escapeHtml(e.dst_ip || '')}</td>
            <td>${escapeHtml(String(e.dst_port || ''))}</td><td>${escapeHtml(e.action || '')}</td></tr>`).join('');
        return `<div class="panel">
            <h3>${escapeHtml(tr('ipiActFor', { ip: r.ip }))}</h3>
            <h4>${escapeHtml(tr('ipiFindings'))}</h4>
            <div style="display:flex; flex-direction:column; gap:8px;">${findings}</div>
            ${(r.firewalls || []).map(renderActFirewall).join('')}
            <details><summary>${escapeHtml(tr('ipiActLocalEvents', { count: local.count }))}</summary>
                <table class="rt-cand"><thead><tr><th>${escapeHtml(tr('ipiActTime'))}</th><th>${escapeHtml(tr('ipiActDevice'))}</th>
                <th>${escapeHtml(tr('ipiActType'))}</th><th>${escapeHtml(tr('ipiSrc'))}</th><th>${escapeHtml(tr('ipiDst'))}</th>
                <th>${escapeHtml(tr('ipiActPort'))}</th><th>${escapeHtml(tr('ipiAction'))}</th></tr></thead>
                <tbody>${localRows}</tbody></table></details>
            <h4>${escapeHtml(tr('ipiLimits'))}</h4><ul>${limits.join('')}</ul>
        </div>`;
    }

    function renderActFirewall(fw) {
        const s = fw.sessions;
        const sessions = s
            ? tr('ipiActSessions', { src: s.as_source ?? '-', dst: s.as_destination ?? '-' }) + (s.capped ? ` (${tr('ipiActCapped')})` : '')
            : tr('ipiActSessionsNone');
        const dests = (fw.top_destinations || []).map(d => `<tr><td>${escapeHtml(named(fw.device_ip, d.ip))}</td>
            <td>${escapeHtml(`${d.proto || ''}/${d.port || ''}`)}</td><td>${escapeHtml(String(d.count))}</td>
            <td>${escapeHtml(fmtMb(d.sent))}</td><td>${escapeHtml(fmtMb(d.rcvd))}</td>
            <td>${escapeHtml(d.internet ? tr('ipiActInternet') : tr('ipiActInternal'))}</td></tr>`).join('');
        const countries = (fw.top_countries || []).map(c => `${c.country} (${c.count})`).join(', ') || '-';
        const sec = (fw.security_events || []).map(e => `<tr><td>${escapeHtml(fmtTime(e.ts))}</td>
            <td>${escapeHtml(e.type)}</td><td>${escapeHtml(e.level || '')}</td><td>${escapeHtml(e.action || '')}</td>
            <td>${escapeHtml(e.src || '')} → ${escapeHtml(e.dst || '')}</td>
            <td>${escapeHtml([e.detail, e.category].filter(Boolean).join(' · '))}</td></tr>`).join('');
        return `<div class="pt-finding-card" style="margin:10px 0;">
            <div><strong>${escapeHtml(fw.hostname)}</strong> (${escapeHtml(fw.device_ip)})
                · ${escapeHtml(tr('ipiActSourceUsed', { source: fw.log_source || '-' }))}</div>
            <div>${escapeHtml(sessions)}</div>
            ${fw.arp_read ? `<div>${escapeHtml(tr('ipiPresence'))}: ${escapeHtml(fw.arp
                ? tr('ipiPresenceYes', { mac: fw.arp.mac || '-', intf: fw.arp.interface || '-' }) : tr('ipiPresenceNo'))}</div>` : ''}
            <div>${escapeHtml(tr('ipiActDenied', { out: (fw.denied || {}).out || 0, in: (fw.denied || {}).in || 0 }))}</div>
            <div>${escapeHtml(tr('ipiActCountries'))}: ${escapeHtml(countries)}</div>
            <details><summary>${escapeHtml(tr('ipiActTopDest'))} (${(fw.top_destinations || []).length})</summary>
                <table class="rt-cand"><thead><tr><th>${escapeHtml(tr('ipiDst'))}</th><th>${escapeHtml(tr('ipiActPort'))}</th>
                <th>${escapeHtml(tr('ipiActCount'))}</th><th>${escapeHtml(tr('ipiActSent'))}</th><th>${escapeHtml(tr('ipiActRcvd'))}</th>
                <th>${escapeHtml(tr('ipiActScope'))}</th></tr></thead><tbody>${dests}</tbody></table></details>
            <details><summary>${escapeHtml(tr('ipiActSecEvents'))} (${(fw.security_events || []).length})</summary>
                <table class="rt-cand"><thead><tr><th>${escapeHtml(tr('ipiActTime'))}</th><th>${escapeHtml(tr('ipiActType'))}</th>
                <th>${escapeHtml(tr('ipiActLevel'))}</th><th>${escapeHtml(tr('ipiAction'))}</th><th>${escapeHtml(tr('ipiActFlow'))}</th>
                <th>${escapeHtml(tr('ipiActDetail'))}</th></tr></thead><tbody>${sec}</tbody></table></details>
        </div>`;
    }

    function renderActFinding(f) {
        const cls = f.severity === 'high' ? 'is-high' : f.severity === 'medium' ? 'is-medium' : '';
        const badge = f.severity === 'high' ? 'badge badge-danger' : f.severity === 'medium' ? 'badge badge-warning' : 'badge';
        const text = (ACT_FINDING_TEXT[f.id] || (() => f.id))(f.params || {});
        const line = x => `<li>${escapeHtml(`${fmtTime(x.ts)} ${named(f.firewall, x.src)} → ${named(f.firewall, x.dst)}:${x.port || ''} ${x.action || ''}`)}</li>`;
        const ev = (f.evidence || []).map(e => {
            const rest = e.samples.slice(EVIDENCE_PREVIEW);
            const more = rest.length
                ? `<details><summary>${escapeHtml(tr('ipiActShowAll', { n: e.samples.length }))}</summary><ul>${rest.map(line).join('')}</ul></details>`
                : '';
            const capped = e.total > e.samples.length
                ? `<div class="form-hint">${escapeHtml(tr('ipiActEvidenceCapped', { shown: e.samples.length, total: e.total }))}</div>`
                : '';
            return `<li><strong>${escapeHtml(e.log_type)}</strong><ul>${e.samples.slice(0, EVIDENCE_PREVIEW).map(line).join('')}</ul>${more}${capped}</li>`;
        }).join('');
        return `<div class="pt-finding-card ${cls}">
            <div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                <span>${escapeHtml(text)}</span>
                <span class="${badge}">${escapeHtml(String(f.severity || '').toUpperCase())}</span>
            </div>
            <div class="form-hint">${escapeHtml(f.hostname ? `${f.hostname} (${f.firewall})` : '')}</div>
            <details class="ipi-ev"><summary>${escapeHtml(tr('ipiActEvidence'))}</summary><ul>${ev}</ul></details>
        </div>`;
    }

    async function exportIpiReport() {
        if (!ipiLastExposure) return;
        const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('btnIpiReport'));
        if (btn) btn.disabled = true;
        try {
            const res = await apiFetch('/api/ip-investigation/report', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    lang: currentLang,
                    tenant: ipiTenant,
                    computed_at: ipiExposureAt,
                    exposure: ipiLastExposure,
                    activity: ipiLastActivity,
                    // Raw pasted texts only: the server parses them again.
                    evidence: [...ipiEvidence.values()].map(e => ({ ip: e.ip, firewall: e.firewall, item: e.item,
                        kind: e.kind, text: e.text, pasted_at: e.pasted_at })),
                }),
            });
            if (!res || !res.ok) throw new Error(res ? String(res.status) : '');
            const cd = res.headers.get('Content-Disposition') || '';
            const m = cd.match(/filename="([^"]+)"/);
            const url = URL.createObjectURL(await res.blob());
            const a = document.createElement('a');
            a.href = url;
            a.download = m ? m[1] : 'ip-investigation.docx';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        } catch (e) {
            showToast(tr('ipiReportFailed') + (e instanceof Error ? e.message : String(e)), 'error');
        } finally {
            setReportEnabled();
        }
    }

    function openTrace(btn) {
        const d = btn.dataset;
        window.ptPendingContext = {
            tenant: ipiTenant,
            device_ip: d.fw,
            src_ip: d.src,
            dst_ip: d.dst,
            proto: d.proto,
            dport: d.port,
            subtab: 'whatif',
            autoRun: false,
        };
        switchTab('tab-policy-test');
    }

    document.getElementById('btnIpiRun')?.addEventListener('click', runIpInvestigation);
    document.getElementById('btnIpiActivity')?.addEventListener('click', runIpActivity);
    document.getElementById('btnIpiReport')?.addEventListener('click', exportIpiReport);
    document.getElementById('ipiDevices')?.addEventListener('change', onDeviceToggle);
    document.getElementById('ipiResults')?.addEventListener('click', e => {
        const t = e.target;
        const btn = t instanceof Element ? t.closest('[data-action="ipi-open-trace"]') : null;
        if (btn instanceof HTMLElement) openTrace(btn);
        const copy = t instanceof Element ? t.closest('[data-action="ipi-copy"]') : null;
        if (copy instanceof HTMLElement) copyCommands(copy);
        const parse = t instanceof Element ? t.closest('[data-action="ipi-parse"]') : null;
        if (parse instanceof HTMLButtonElement) parsePasted(parse);
    });
    // Results belong to the tenant they were computed for.
    window.addEventListener('globalTenantChanged', () => {
        ['ipiResults', 'ipiActivityResults'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = '';
        });
        ipiExposure = {};
        ipiLastExposure = null;
        ipiLastActivity = null;
        clearEvidence();
        setReportEnabled();
        loadIpiDevices();
    });

    window.loadIpInvestigationTab = loadIpInvestigationTab;
})();
