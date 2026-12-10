// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// ===== IP investigation (phase A) =====
// Exposure of a few IPs read from the tenant's firewall backups: placement,
// identity, matching rules, probe verdicts and findings. Never observed activity.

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
        same_segment_invisible: p => tr('ipiFSameSegment', p),
    };
    /** @type {Record<string, (p: any) => string>} */
    const LIMIT_TEXT = {
        dynamic_routing: p => tr('ipiLimDynamicRouting', p),
        unknown_probes: p => tr('ipiLimUnknownProbes', p),
        not_placed: p => tr('ipiLimNotPlaced', p),
    };
    /** @type {Record<string, () => string>} */
    const CLASS_TEXT = {
        internet: () => tr('ipiClassInternet'),
        lateral: () => tr('ipiClassLateral'),
        inbound: () => tr('ipiClassInbound'),
    };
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
    let ipiTenant = '';

    function loadIpInvestigationTab() {
        // Nothing to fetch up front: the analysis runs on demand.
    }

    function parseIps(text) {
        return text.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
    }

    function fmtTs(ts) {
        return ts ? new Date(ts * 1000).toLocaleString() : tr('ipiBackupUnknown');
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
        const g = window.globalSelectedTenant;
        ipiTenant = (g && g !== 'all') ? g : '';
        out.innerHTML = `<div class="panel">${escapeHtml(tr('ipiRunning'))}</div>`;
        try {
            const res = await apiFetch('/api/ip-investigation', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ips, tenant: ipiTenant }),
            });
            const data = res ? await res.json().catch(() => ({})) : {};
            if (!res || !res.ok) {
                const detail = Array.isArray(data.detail)
                    ? data.detail.map(d => d.msg).join('; ')
                    : (data.detail || tr('ipiErrGeneric'));
                out.innerHTML = `<div class="panel">${escapeHtml(tr('ptErrorPrefix'))} ${escapeHtml(detail)}</div>`;
                return;
            }
            out.innerHTML = renderBanner(data.firewalls || [])
                + (data.results || []).map(renderResult).join('');
        } catch (e) {
            out.innerHTML = `<div class="panel">${escapeHtml(tr('ipiErrGeneric'))}</div>`;
        }
    }

    function renderBanner(firewalls) {
        if (!firewalls.length) {
            return `<div class="panel">${escapeHtml(tr('ipiNoFirewalls'))}</div>`;
        }
        const rows = firewalls.map(fw => {
            const state = fw.status === 'ok' ? fmtTs(fw.backup_ts)
                : (PLACEMENT_TEXT[fw.status] || (() => fw.status))();
            return `<li>${escapeHtml(fw.hostname)} (${escapeHtml(fw.device_ip)}): ${escapeHtml(state)}</li>`;
        }).join('');
        return `<div class="panel"><strong>${escapeHtml(tr('ipiPhaseNote'))}</strong>
            <div class="form-hint">${escapeHtml(tr('ipiBackupAges'))}</div><ul>${rows}</ul></div>`;
    }

    function renderResult(r) {
        const id = r.identity || {};
        const mac = id.resolved
            ? `${escapeHtml(id.mac)} (${escapeHtml(tr('ipiArpFrom', { src: id.arp_source || '', seen: id.last_seen || '' }))})`
            : escapeHtml(tr('ipiNotResolved'));
        const placed = (r.firewalls || []).filter(f => f.placement === 'gateway' || f.placement === 'transit');
        const fwCards = placed.map(renderFirewall).join('');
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
        </div>`;
    }

    function renderFirewall(fw) {
        const objs = (fw.address_objects || []).map(o => `${o.name} (${o.prefix})`).join(', ') || '-';
        const vips = (fw.vips || []).map(v => `${v.name} ${v.extip} [${v.ports}]`).join(', ') || '-';
        const rules = (fw.matching_rules || []).map(m =>
            `<tr><td>${escapeHtml(m.id)}</td><td>${escapeHtml(m.name || '')}</td><td>${escapeHtml(m.action)}</td>`
            + `<td>${escapeHtml(sideText(m.src))}</td><td>${escapeHtml(sideText(m.dst))}</td></tr>`).join('');
        return `<div class="pt-finding-card" style="margin:10px 0;">
            <div><strong>${escapeHtml(fw.hostname)}</strong> (${escapeHtml(fw.device_ip)}) — ${escapeHtml((PLACEMENT_TEXT[fw.placement] || (() => fw.placement))())}</div>
            <div>${escapeHtml(tr('ipiInterface'))}: ${escapeHtml(fw.interface || '-')}${fw.zone ? ` · ${escapeHtml(tr('ipiZone'))}: ${escapeHtml(fw.zone)}` : ''}</div>
            <div>${escapeHtml(tr('ipiAddrObjects'))}: ${escapeHtml(objs)}</div>
            <div>${escapeHtml(tr('ipiVips'))}: ${escapeHtml(vips)}</div>
            <details><summary>${escapeHtml(tr('ipiMatchingRules'))} (${(fw.matching_rules || []).length})</summary>
                <table class="rt-cand"><thead><tr><th>${escapeHtml(tr('ipiPolicy'))}</th><th>${escapeHtml(tr('ipiName'))}</th>
                <th>${escapeHtml(tr('ipiAction'))}</th><th>${escapeHtml(tr('ipiSrc'))}</th><th>${escapeHtml(tr('ipiDst'))}</th></tr></thead>
                <tbody>${rules}</tbody></table></details>
            <details><summary>${escapeHtml(tr('ipiProbeMatrix'))}</summary>${renderMatrix(fw.probes || [])}</details>
        </div>`;
    }

    function sideText(side) {
        if (side === 'explicit') return tr('ipiExplicit');
        if (side === 'via_any') return tr('ipiViaAny');
        return '-';
    }

    function renderMatrix(probes) {
        return ['internet', 'lateral', 'inbound'].map(cls => {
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
            return `<h5>${escapeHtml(CLASS_TEXT[cls]())}</h5><table class="rt-cand"><thead><tr><th></th>`
                + cols.map(c => `<th>${escapeHtml(c)}</th>`).join('') + `</tr></thead><tbody>${body}</tbody></table>`;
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
    document.getElementById('ipiResults')?.addEventListener('click', e => {
        const t = e.target;
        const btn = t instanceof Element ? t.closest('[data-action="ipi-open-trace"]') : null;
        if (btn instanceof HTMLElement) openTrace(btn);
    });
    // Results belong to the tenant they were computed for.
    window.addEventListener('globalTenantChanged', () => {
        const out = document.getElementById('ipiResults');
        if (out) out.innerHTML = '';
    });

    window.loadIpInvestigationTab = loadIpInvestigationTab;
})();
