// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// static/js/blueprint-dossier.js
// ===== Tenant Network Dossier (Blueprint sub-tab) =====
// Deterministic, read-only as-built summary derived from tenant backups and
// stored Blueprint observations, with inline claims and deep-links to
// existing diagnostic tabs.

(function () {
    let dossierOrg = '';
    let dossierSubtab = 'intended'; // 'intended' | 'dossier'
    let dossierSection = 'vlans';   // 'vlans' | 'trunks' | 'portchannels' | 'stp' | 'routes' | 'zones' | 'exposed'
    let dossierData = null;
    let dossierSeq = 0; // only the last load may draw: the organization can change meanwhile
    let dossierSearch = '';
    let drawerOpener = /** @type {HTMLElement|null} */ (null); // gets the focus back when the detail closes
    let selectedFwKey = '';
    let dossierSnapshots = null;
    let dossierSnapMax = 0;
    let findingSev = ''; // '' = every severity
    let findingDev = ''; // '' = every device
    let dossierTarget = ''; // row a finding points at: "<device ip>::<item>"
    let dossierDiff = null;

    const $ = (id) => document.getElementById(id);

    function provLabel(prov) {
        if (prov === 'LIVE_CHECKED') return tr('bpDossierProvLive');
        if (prov === 'SNAPSHOT') return tr('bpDossierProvSnapshot');
        if (prov === 'CONFIGURED_ONLY') return tr('bpDossierProvConfigured');
        if (prov === 'NOT_CHECKED_LIVE') return tr('bpDossierProvNotChecked');
        if (prov === 'UNSUPPORTED_VENDOR') return tr('bpDossierProvUnsupported');
        return tr('bpDossierProvUnknown');
    }

    function provClass(prov) {
        if (prov === 'LIVE_CHECKED' || prov === 'SNAPSHOT') return 'is-ok'; // colour only for what was seen working
        return 'is-muted';
    }

    function provBadge(prov) {
        return `<span class="bp-dossier-badge ${provClass(prov)}">${escapeHtml(provLabel(prov))}</span>`;
    }

    function anomalyLabel(code) {
        if (code === 'vlan_name_mismatch') return tr('bpDossierAnomVlanName');
        if (code === 'vlan_no_gateway') return tr('bpDossierAnomVlanNoGw');
        if (code === 'vlan_not_in_blueprint') return tr('bpDossierAnomNotInBp');
        if (code === 'access_vlan_missing_on_trunks') return tr('bpDossierAnomTrunkMissing');
        if (code === 'portchannel_down') return tr('bpDossierAnomPoDown');
        if (code === 'member_not_bundled') return tr('bpDossierAnomPoMember');
        if (code === 'legacy_stp_mode') return tr('bpDossierAnomStpLegacy');
        if (code === 'no_bpduguard_default') return tr('bpDossierAnomNoBpduGuard');
        if (code === 'zone_open') return tr('bpDossierAnomZoneOpen');
        if (code === 'zone_any_any') return tr('bpDossierAnomZoneAny');
        if (code === 'zone_risky_ports') return tr('bpDossierAnomZoneRisky');
        if (code === 'exposed_risky_vip') return tr('bpDossierAnomExposedRisky');
        if (code === 'orphan_vip') return tr('bpDossierAnomOrphanVip');
        if (code === 'vpn_tunnel_down') return tr('bpDossierAnomVpnDown');
        if (code === 'missing_ntp') return tr('bpDossierAnomMissingNtp');
        if (code === 'missing_syslog') return tr('bpDossierAnomMissingSyslog');
        if (code === 'inconsistent_ntp') return tr('bpDossierAnomDiffNtp');
        if (code === 'inconsistent_dns') return tr('bpDossierAnomDiffDns');
        if (code === 'inconsistent_syslog') return tr('bpDossierAnomDiffSyslog');
        if (code === 'svi_missing_dhcp_helper') return tr('bpDossierAnomDhcpHelper');
        if (code === 'ha_degraded') return tr('bpDossierAnomHaDegraded');
        if (code === 'single_uplink_spof') return tr('bpDossierAnomSpof');
        if (code === 'access_ports_on_vlan1') return tr('bpDossierAnomVlan1');
        if (code === 'access_ports_no_bpduguard') return tr('bpDossierAnomAccessNoBpdu');
        return code;
    }

    // Codes of the server -> words. What is not here (a port, a protocol) is shown as it is.
    const CODE_KEYS = {
        no_backup: 'bpDossierCovNoBackup', UNSUPPORTED_VENDOR: 'bpDossierProvUnsupported', unreadable: 'bpDossierCodeUnreadable',
        PUBLISHED_ACTIVE: 'bpDossierCodePublic', PUBLISHED_RESTRICTED: 'bpDossierCodeRestricted',
        SHADOWED_OR_UNKNOWN: 'bpDossierCodeShadowed', ORPHAN_VIP: 'bpDossierCodeOrphan',
        ANY_ANY: 'bpDossierCodeAnyAny', OPEN: 'bpDossierCodeOpen', ANY_SOURCE_ALL: 'bpDossierCodeAnySource', SCOPED: 'bpDossierCodeScoped', DENY: 'bpDossierCodeDeny', OPAQUE: 'bpDossierCodeOpaque',
        up: 'bpDossierCodeUp', down: 'bpDossierCodeDown', not_checked_live: 'bpDossierProvNotChecked', configured: 'bpDossierProvConfigured',
        bundled: 'bpDossierCodeBundled', suspended: 'bpDossierCodeSuspended', standalone: 'bpDossierCodeStandalone', other: 'bpDossierProvUnknown',
        healthy: 'bpDossierCodeHealthy', degraded: 'bpDossierCodeDegraded', critical: 'bpDossierCodeCritical', unknown: 'bpDossierProvUnknown',
        ALL_PORTS: 'bpDossierCodeAllPorts', UNRESOLVED: 'bpDossierCodeUnresolved',
        RISKY: 'bpDossierCodeRisky', CLEARTEXT: 'bpDossierCodeCleartext',
        permit: 'bpDossierCodePermit', deny: 'bpDossierCodeDenyRule',
        True: 'bpDossierCodeYes', False: 'bpDossierCodeNo',
    };
    const VPN_KINDS = { ipsec: 'IPsec', ssl_vpn: 'SSL-VPN', ios_tunnel: 'Tunnel' };

    /** "RISKY:3389" keeps its value after the translated word. */
    function codeLabel(code) {
        const [head, ...rest] = String(code ?? '').split(':');
        if (!Object.hasOwn(CODE_KEYS, head)) return String(code ?? '');
        const word = tr(CODE_KEYS[head]);
        return rest.length ? `${word}: ${rest.join(':')}` : word;
    }

    function setSubtab(next) {
        dossierSubtab = next === 'dossier' ? 'dossier' : 'intended';
        const onDossier = dossierSubtab === 'dossier';
        const intended = $('bpPaneIntended');
        const dossier = $('bpPaneDossier');
        if (intended) intended.hidden = onDossier;
        if (dossier) dossier.hidden = !onDossier;
        // These act on the expected network only.
        ['btnBpCheck', 'btnBpPreset', 'btnBpHistory', 'btnBpAssistant'].forEach((id) => { const b = $(id); if (b) b.hidden = onDossier; });
        const desc = $('bpDesc');
        if (desc) {
            const key = onDossier ? 'descBpDossier' : 'descBlueprint';
            desc.setAttribute('data-i18n', key);
            desc.textContent = tr(key);
        }
        document.querySelectorAll('#bpSubtabBar [data-bp-subtab]').forEach((btn) => {
            const on = btn.getAttribute('data-bp-subtab') === dossierSubtab;
            btn.classList.toggle('active', on);
            btn.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        if (onDossier && dossierOrg && (!dossierData || dossierData.org !== dossierOrg)) {
            loadDossier(false);
        }
    }

    const GROUPS = {
        switching: ['vlans', 'trunks', 'portchannels', 'stp', 'edge'],
        routing: ['routes', 'vpn'],
        firewall: ['zones', 'exposed'],
        resilience: ['redundancy', 'services'],
        diff: ['diff'],
    };
    const groupOf = (sec) => Object.keys(GROUPS).find((g) => GROUPS[g].includes(sec)) || 'switching';

    /** Opens a group on its first section that has something to show. */
    function setGroup(group) {
        const secs = GROUPS[group] || GROUPS.switching;
        setSection(secs.find((s) => sectionCount(s) > 0) || secs[0]);
    }

    function setSection(sec) {
        dossierSection = sec;
        const group = groupOf(sec);
        document.querySelectorAll('#bpDossierGroupBar [data-dossier-group]').forEach((btn) => {
            const on = btn.getAttribute('data-dossier-group') === group;
            btn.classList.toggle('active', on);
            btn.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        document.querySelectorAll('#bpDossierSectionBar [data-dossier-section]').forEach((btn) => {
            const name = btn.getAttribute('data-dossier-section') || '';
            /** @type {HTMLElement} */ (btn).hidden = !GROUPS[group].includes(name);
            btn.setAttribute('aria-pressed', name === sec ? 'true' : 'false');
        });
        const bar = $('bpDossierToolbar');
        if (bar) bar.hidden = sec === 'diff';
        closeDrawer();
        if (sec === 'diff' && dossierOrg && dossierSnapshots === null) {
            loadSnapshots();
        }
        renderSection();
    }

    function announce(text) {
        const live = $('bpDossierLive');
        if (live) live.textContent = text;
    }

    /** ISO string or epoch seconds, as the user reads a date. */
    function when(v) {
        const d = new Date(typeof v === 'number' ? v * 1000 : v);
        return Number.isNaN(d.getTime()) ? String(v || '') : d.toLocaleString(document.documentElement.lang || 'it', { dateStyle: 'short', timeStyle: 'short' });
    }

    /** What the server said, or the status it answered with. */
    async function failureText(res) {
        if (!res) return tr('bpDossierErrNetwork');
        const body = await res.json().catch(() => null);
        return body && typeof body.detail === 'string' ? body.detail : `HTTP ${res.status}`;
    }

    async function loadDossier(force) {
        const orgSel = /** @type {HTMLSelectElement|null} */ ($('bpOrgSelect'));
        const org = dossierOrg || (orgSel ? orgSel.value : '');
        if (!org) return;
        dossierOrg = org;
        if (!force && dossierData && dossierData.org === org) {
            renderAll();
            return;
        }
        const seq = ++dossierSeq;
        const body = $('bpDossierBody');
        const refresh = /** @type {HTMLButtonElement|null} */ ($('btnBpDossierRefresh'));
        // A refresh keeps the data on screen until the new one is here.
        const refreshing = !!(dossierData && dossierData.org === org);
        if (!refreshing) {
            ['bpDossierCoverage', 'bpDossierFindings'].forEach((id) => { const e = $(id); if (e) e.innerHTML = ''; });
            if (body) body.innerHTML = `<p class="bp-meta">${escapeHtml(tr('bpDossierLoading'))}</p>`;
        }
        announce(tr('bpDossierLoading'));
        if (refresh) refresh.disabled = true;
        const res = await apiFetch(`/api/blueprint/${encodeURIComponent(org)}/dossier`).catch(() => null);
        const data = res && res.ok ? await res.json() : null;
        if (seq !== dossierSeq) return;
        if (refresh) refresh.disabled = false;
        if (!data) {
            const msg = `${tr('bpDossierErrLoad')} ${await failureText(res)}`;
            announce(msg);
            if (refreshing) showToast(msg, 'error');
            else if (body) body.innerHTML = `<p>${escapeHtml(msg)}</p><button type="button" class="btn btn-secondary btn-small bp-dossier-inlinebtn" data-dossier-action="retry">${escapeHtml(tr('bpDossierRetry'))}</button>`;
            return;
        }
        dossierData = data;
        if (!refreshing) selectedFwKey = '';
        renderAll();
        announce(tr('bpDossierRefreshed'));
        if (refreshing) showToast(tr('bpDossierRefreshed'), 'success');
    }

    function matchesSearch(text) {
        const q = dossierSearch.trim().toLowerCase();
        if (!q) return true;
        return String(text || '').toLowerCase().includes(q);
    }

    function renderAll() {
        renderCoverage();
        renderFindings();
        renderCounts();
        renderSection();
    }

    const SEV_ICON = { error: 'fa-circle-xmark', warning: 'fa-triangle-exclamation', info: 'fa-circle-info' };
    const SEV_CLASS = { error: 'is-err', warning: 'is-warn', info: 'is-muted' };
    const SEV_KEY = { error: 'bpDossierSevErr', warning: 'bpDossierSevWarn', info: 'bpDossierSevInfo' };
    const icon = (name) => `<i class="fa-solid ${name}" aria-hidden="true"></i>`;

    /** One row per problem: who has it, why it matters, what to do. */
    function renderFindings() {
        const box = $('bpDossierFindings');
        if (!box || !dossierData) return;
        const list = dossierData.findings || [];
        box.hidden = false;
        if (!list.length) {
            const read = (dossierData.coverage?.parsed || 0) + (dossierData.coverage?.partial || 0);
            box.innerHTML = `<p class="bp-meta">${escapeHtml(tr(read ? 'bpDossierNoFindings' : 'bpDossierNothingRead'))}</p>`;
            return;
        }
        // A VLAN problem names several devices.
        const devicesOf = (f) => String(f.device_name || '').split(', ').filter(Boolean);
        const devices = [...new Set(list.flatMap(devicesOf))].sort();
        if (findingDev && !devices.includes(findingDev)) findingDev = '';
        const forDevice = list.filter((f) => !findingDev || devicesOf(f).includes(findingDev));
        const filtered = forDevice.filter((f) => !findingSev || f.severity === findingSev);
        // The server sorts by severity, and a Map keeps the order of arrival.
        const groups = new Map();
        filtered.forEach((f) => { if (!groups.has(f.code)) groups.set(f.code, []); groups.get(f.code).push(f); });
        const row = ([code, items]) => {
            const sev = items[0].severity;
            const names = [...new Set(items.map((f) => f.detail))];
            return `<details class="bp-dossier-problem">
                <summary class="sum-row">
                    <span class="bp-dossier-sev ${SEV_CLASS[sev]}">${icon(SEV_ICON[sev])}<span class="visually-hidden">${escapeHtml(tr(SEV_KEY[sev]))}</span></span>
                    <strong>${escapeHtml(anomalyLabel(code))}</strong>
                    <span class="bp-dossier-cnt">${items.length}</span>
                    <span class="bp-dossier-names">${escapeHtml(names.join(', '))}</span>
                </summary>
                <div class="bp-dossier-advice">
                    <p>${escapeHtml(tr(`bpDossierWhy_${code}`))}</p>
                    <p><strong>${escapeHtml(tr('bpDossierWhatToDo'))}</strong> ${escapeHtml(tr(`bpDossierFix_${code}`))}</p>
                    <div class="bp-dossier-chips">${items.map((f) => `<button type="button" class="bp-dossier-chip" data-finding-sec="${escapeHtml(f.section)}" data-finding-target="${escapeHtml(f.target)}" data-finding-dev="${escapeHtml(f.device_ip)}">${escapeHtml(f.detail)}</button>`).join('')}</div>
                </div>
            </details>`;
        };
        const all = [...groups];
        const errors = all.filter(([, items]) => items[0].severity === 'error').length;
        // Who filters wants to see what is left, all of it.
        const shown = findingSev || findingDev ? all.length : Math.max(errors, 3);
        const rest = all.slice(shown);
        const totals = Object.keys(SEV_ICON).map((sev) => [sev, forDevice.filter((f) => f.severity === sev).length]).filter(([sev, n]) => n || sev === findingSev);
        box.innerHTML = `
            <div class="bp-dossier-findings-head">
                <h3>${escapeHtml(tr('bpDossierFindingsTitle'))}</h3>
                ${totals.map(([sev, n]) => `<button type="button" class="chip-choice bp-dossier-sev ${SEV_CLASS[sev]}" aria-pressed="${sev === findingSev}" data-finding-filter="${sev}">${icon(SEV_ICON[sev])} ${escapeHtml(tr(SEV_KEY[sev]))}: ${n}</button>`).join('')}
                <select id="bpDossierFindingDev" aria-label="${escapeHtml(tr('bpDossierFilterDevice'))}">
                    <option value="">${escapeHtml(tr('bpDossierAllDevices'))}</option>
                    ${devices.map((d) => `<option value="${escapeHtml(d)}" ${d === findingDev ? 'selected' : ''}>${escapeHtml(d)}</option>`).join('')}
                </select>
            </div>
            ${all.length ? '' : `<p class="bp-meta">${escapeHtml(tr('bpDossierNoFindingsFilter'))}</p>`}
            ${all.slice(0, shown).map(row).join('')}
            ${rest.length ? `<details class="bp-dossier-more"><summary>${escapeHtml(tr('bpDossierFindingsMore', { n: rest.length }))}</summary>${rest.map(row).join('')}</details>` : ''}
        `;
    }

    function renderCoverage() {
        const el = $('bpDossierCoverage');
        if (!el || !dossierData) return;
        const c = dossierData.coverage || {};
        const read = (c.parsed || 0) + (c.partial || 0);
        const gaps = (c.devices || []).filter((d) => d.status !== 'parsed' && d.status !== 'partial');
        const obsTxt = dossierData.observed_at
            ? tr('bpDossierObsAt', { when: when(dossierData.observed_at) })
            : tr('bpDossierNoLiveObs');
        el.innerHTML = `
            <span><strong>${escapeHtml(tr('bpDossierCovRead', { n: read, tot: c.total_devices || 0 }))}</strong></span>
            ${gaps.length ? `<details class="bp-dossier-cov-det"><summary>${escapeHtml(tr('bpDossierCovShowGaps', { n: gaps.length }))}</summary><ul>${
                gaps.map((d) => `<li><strong>${escapeHtml(d.name)}</strong> (${escapeHtml(d.ip)}), ${escapeHtml(d.vendor || '?')}: ${escapeHtml(codeLabel(d.status))}</li>`).join('')
            }</ul></details>` : ''}
            <span class="bp-meta">${escapeHtml(tr('bpDossierGenerated', { when: when(dossierData.generated_at) }))} · ${escapeHtml(obsTxt)}</span>
        `;
    }

    const COUNT_KEYS = {
        vlans: 'vlans', trunks: 'trunks', portchannels: 'portchannels', stp: 'stp_switches', routes: 'route_entries', zones: 'firewalls',
        exposed: 'exposed_servers', vpn: 'vpn', services: 'infra_services', redundancy: 'redundancy', edge: 'edge_security',
    };
    const sectionCount = (sec) => dossierData?.summary_counts?.[COUNT_KEYS[sec]] || 0;

    function renderCounts() {
        if (!dossierData) return;
        Object.keys(COUNT_KEYS).forEach((sec) => {
            const span = document.querySelector(`#bpDossierSectionBar [data-cnt="${sec}"]`);
            if (span) span.textContent = String(sectionCount(sec));
            span?.closest('button')?.classList.toggle('is-zero', !sectionCount(sec));
        });
        // How many errors and warnings wait inside each group.
        Object.keys(GROUPS).forEach((g) => {
            const span = /** @type {HTMLElement|null} */ (document.querySelector(`#bpDossierGroupBar [data-alert="${g}"]`));
            if (!span) return;
            const mine = (dossierData.findings || []).filter((f) => f.severity !== 'info' && GROUPS[g].includes(f.section));
            const sev = mine.some((f) => f.severity === 'error') ? 'error' : 'warning';
            span.hidden = !mine.length;
            span.className = `bp-dossier-alert bp-dossier-sev ${SEV_CLASS[sev]}`;
            span.innerHTML = `${icon(SEV_ICON[sev])} ${mine.length}`;
        });
    }

    /** Says why there is nothing: the search, or the backups. */
    function emptyHtml() {
        if (dossierSearch.trim()) {
            return `<p>${escapeHtml(tr('bpDossierNoMatch', { q: dossierSearch.trim() }))}</p>
                <button type="button" class="btn btn-secondary btn-small bp-dossier-inlinebtn" data-dossier-action="clear-search">${escapeHtml(tr('bpDossierClearSearch'))}</button>`;
        }
        const c = dossierData.coverage || {};
        const read = (c.parsed || 0) + (c.partial || 0);
        return `<p class="bp-meta">${escapeHtml(read ? tr('bpDossierEmpty', { n: read, tot: c.total_devices || 0 }) : tr('bpDossierNothingRead'))}</p>`;
    }

    function clearSearch() {
        dossierSearch = '';
        const inp = /** @type {HTMLInputElement|null} */ ($('bpDossierSearch'));
        if (inp) inp.value = '';
    }

    /** Attribute that lets a finding reach its row. */
    const rowKey = (ip, item) => `data-row-key="${escapeHtml(`${ip}::${item}`)}"`;

    function markTarget() {
        if (!dossierTarget) return;
        const el = [...document.querySelectorAll('#bpDossierBody [data-row-key]')].find((e) => e.getAttribute('data-row-key') === dossierTarget);
        dossierTarget = '';
        if (!el) return;
        el.classList.add('is-target');
        el.scrollIntoView({ block: 'center' });
        /** @type {HTMLElement|null} */ (el.querySelector('button'))?.focus({ preventScroll: true });
    }

    function renderSection() {
        const body = $('bpDossierBody');
        if (!body || !dossierData) return;
        if (dossierSection === 'vlans') body.innerHTML = renderVlans();
        else if (dossierSection === 'trunks') body.innerHTML = renderTrunks();
        else if (dossierSection === 'portchannels') body.innerHTML = renderPortChannels();
        else if (dossierSection === 'stp') body.innerHTML = renderStp();
        else if (dossierSection === 'routes') body.innerHTML = renderRoutes();
        else if (dossierSection === 'zones') body.innerHTML = renderZones();
        else if (dossierSection === 'exposed') body.innerHTML = renderExposed();
        else if (dossierSection === 'vpn') body.innerHTML = renderVpn();
        else if (dossierSection === 'services') body.innerHTML = renderServices();
        else if (dossierSection === 'redundancy') body.innerHTML = renderRedundancy();
        else if (dossierSection === 'edge') body.innerHTML = renderEdge();
        else if (dossierSection === 'diff') body.innerHTML = renderDiff();
        markTarget();
    }

    function renderVlans() {
        const rows = (dossierData.vlans || []).filter((v) =>
            matchesSearch([v.vlan_id, ...Object.values(v.names_by_device || {}), ...v.devices, ...(v.gateways || []).map((g) => g.ip)].join(' ')));
        if (!rows.length) return emptyHtml();
        return `<table class="data-table bp-dossier-table"><thead><tr>
            <th>VLAN</th><th>${escapeHtml(tr('bpDossierColNames'))}</th>
            <th>${escapeHtml(tr('bpDossierColGateways'))}</th>
            <th>${escapeHtml(tr('bpDossierColPorts'))}</th>
            <th>${escapeHtml(tr('bpDossierColBlueprint'))}</th>
            <th>${escapeHtml(tr('bpDossierColProvenance'))}</th>
        </tr></thead><tbody>${rows.map((v, idx) => {
            const names = [...new Set(Object.values(v.names_by_device || {}))];
            const gwTxt = (v.gateways || []).map((g) => `${g.device_name}: ${g.ip}`).join(', ') || '—';
            const bpHtml = v.in_blueprint
                ? `<span class="bp-dossier-badge is-ok">${escapeHtml(tr('bpDossierInBp'))}</span>`
                : (v.gateways && v.gateways.length
                    ? `<button type="button" class="bp-dossier-badge is-warn bp-dossier-linkbtn" data-dossier-action="derive-bp">${escapeHtml(tr('bpDossierNotInBp'))}</button>`
                    : `<span class="bp-dossier-badge is-muted">L2</span>`);
            const anoms = (v.anomalies || []).filter((a) => a !== 'vlan_not_in_blueprint')
                .map((a) => `<span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span>`).join(' ');
            return `<tr class="bp-dossier-row" ${rowKey('', v.vlan_id)} data-item-kind="vlan" data-item-idx="${idx}" data-vlan-id="${escapeHtml(v.vlan_id)}">
                <td><button type="button" class="bp-dossier-rowbtn">${escapeHtml(v.vlan_id)}</button></td>
                <td>${escapeHtml(names.join(' / ') || '—')} ${anoms}</td>
                <td class="bp-dossier-mono">${escapeHtml(gwTxt)}</td>
                <td>${v.access_port_count || 0}</td>
                <td>${bpHtml}</td>
                <td>${provBadge(v.provenance)}</td>
            </tr>`;
        }).join('')}</tbody></table>`;
    }

    function renderTrunks() {
        const rows = (dossierData.trunks || []).filter((t) =>
            matchesSearch([t.device_name, t.device_ip, t.interface, t.allowed_vlans, t.description].join(' ')));
        if (!rows.length) return emptyHtml();
        return `<table class="data-table bp-dossier-table"><thead><tr>
            <th>${escapeHtml(tr('bpDossierColDevice'))}</th>
            <th>${escapeHtml(tr('bpDossierColFlags'))}</th>
            <th>${escapeHtml(tr('bpDossierColIface'))}</th>
            <th>${escapeHtml(tr('bpDossierColAllowedVlans'))}</th>
            <th>${escapeHtml(tr('bpDossierColNativeVlan'))}</th>
            <th>${escapeHtml(tr('bpDossierColProvenance'))}</th>
        </tr></thead><tbody>${rows.map((t, idx) => {
            const flags = [
                t.shutdown ? `<span class="bp-dossier-badge is-muted">shutdown</span>` : '',
                t.channel_group ? `<span class="bp-dossier-badge is-cfg">Po${escapeHtml(t.channel_group)}</span>` : '',
                ...(t.anomalies || []).map((a) => `<span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span>`),
            ].filter(Boolean).join(' ') || '—';
            return `<tr class="bp-dossier-row" ${rowKey(t.device_ip, t.interface)} data-item-kind="trunk" data-item-idx="${idx}" data-dev-ip="${escapeHtml(t.device_ip)}" data-iface="${escapeHtml(t.interface)}">
                <td><button type="button" class="bp-dossier-rowbtn">${escapeHtml(t.device_name)}</button></td>
                <td>${flags}</td>
                <td class="bp-dossier-mono">${escapeHtml(t.interface)}</td>
                <td class="bp-dossier-mono">${escapeHtml(t.allowed_vlans)}</td>
                <td>${escapeHtml(t.native_vlan)}</td>
                <td>${provBadge(t.provenance)}</td>
            </tr>`;
        }).join('')}</tbody></table>`;
    }

    function renderPortChannels() {
        const rows = (dossierData.portchannels || []).filter((p) =>
            matchesSearch([p.device_name, p.device_ip, p.port_channel, p.protocol, ...(p.members || []).map((m) => m.port)].join(' ')));
        if (!rows.length) return emptyHtml();
        return `<table class="data-table bp-dossier-table"><thead><tr>
            <th>${escapeHtml(tr('bpDossierColDevice'))}</th>
            <th>Port-Channel</th>
            <th>${escapeHtml(tr('bpDossierColProtocol'))}</th>
            <th>${escapeHtml(tr('bpDossierColStatus'))}</th>
            <th>${escapeHtml(tr('bpDossierColMembers'))}</th>
            <th>${escapeHtml(tr('bpDossierColProvenance'))}</th>
        </tr></thead><tbody>${rows.map((p, idx) => {
            const memTxt = (p.members || []).map((m) => `${m.port}${m.flags ? '(' + m.flags + ')' : ''}`).join(', ') || '—';
            const anoms = (p.anomalies || []).map((a) => `<span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span>`).join(' ');
            return `<tr class="bp-dossier-row" ${rowKey(p.device_ip, p.port_channel)} data-item-kind="portchannel" data-item-idx="${idx}" data-dev-ip="${escapeHtml(p.device_ip)}" data-group="${escapeHtml(p.group)}">
                <td><button type="button" class="bp-dossier-rowbtn">${escapeHtml(p.device_name)}</button></td>
                <td class="bp-dossier-mono">${escapeHtml(p.port_channel)}</td>
                <td>${escapeHtml(p.protocol)}</td>
                <td>${escapeHtml(codeLabel(p.status))} ${anoms}</td>
                <td class="bp-dossier-mono">${escapeHtml(memTxt)}</td>
                <td>${provBadge(p.provenance)}</td>
            </tr>`;
        }).join('')}</tbody></table>`;
    }

    function renderStp() {
        const rows = (dossierData.stp || []).filter((s) =>
            matchesSearch([s.device_name, s.device_ip, s.mode, ...(s.root_bridge_for || [])].join(' ')));
        if (!rows.length) return emptyHtml();
        return `<table class="data-table bp-dossier-table"><thead><tr>
            <th>${escapeHtml(tr('bpDossierColDevice'))}</th>
            <th>${escapeHtml(tr('bpDossierColFlags'))}</th>
            <th>${escapeHtml(tr('bpDossierColMode'))}</th>
            <th>${escapeHtml(tr('bpDossierColRootFor'))}</th>
            <th>${escapeHtml(tr('bpDossierColGuards'))}</th>
            <th>${escapeHtml(tr('bpDossierColProvenance'))}</th>
        </tr></thead><tbody>${rows.map((s) => {
            const guards = [
                s.portfast_default ? 'portfast-default' : '',
                s.bpduguard_default ? 'bpduguard-default' : '',
                s.guard_ports && s.guard_ports.length ? `${tr('bpDossierColIface')}: ${s.guard_ports.length}` : '',
            ].filter(Boolean).join(', ') || '—';
            const anoms = (s.anomalies || []).map((a) => `<span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span>`).join(' ') || '—';
            const rootTxt = (s.root_bridge_for || []).join(', ') || (s.root_primary_vlans && s.root_primary_vlans.length ? `cfg: ${s.root_primary_vlans.join(',')}` : '—');
            return `<tr class="bp-dossier-row" ${rowKey(s.device_ip, s.device_name)} data-item-kind="stp" data-dev-ip="${escapeHtml(s.device_ip)}">
                <td><button type="button" class="bp-dossier-rowbtn">${escapeHtml(s.device_name)}</button></td>
                <td>${anoms}</td>
                <td>${escapeHtml(codeLabel(s.mode))}</td>
                <td class="bp-dossier-mono">${escapeHtml(rootTxt)}</td>
                <td>${escapeHtml(guards)}</td>
                <td>${provBadge(s.provenance)}</td>
            </tr>`;
        }).join('')}</tbody></table>`;
    }

    function renderRoutes() {
        const devs = (dossierData.routes || []).filter((d) =>
            matchesSearch([d.device_name, d.device_ip, ...(d.protocols || []), ...(d.routes || []).map((r) => `${r.network} ${r.gateway} ${r.interface}`)].join(' ')));
        if (!devs.length) return emptyHtml();
        return devs.map((d) => {
            const dyn = d.dynamic_routing_present
                ? `<span class="bp-dossier-badge is-warn">${escapeHtml(tr('bpDossierDynRouting'))}: ${escapeHtml((d.protocols || []).join(', '))}</span>`
                : '';
            const rows = (d.routes || []).filter((r) => !dossierSearch || matchesSearch(`${d.device_name} ${r.network} ${r.gateway} ${r.interface}`));
            return `<div class="bp-dossier-card">
                <div class="bp-dossier-card-head">
                    <strong>${escapeHtml(d.device_name)}</strong> <span class="bp-meta">${escapeHtml(d.device_ip)}</span>
                    ${dyn} ${provBadge(d.provenance)}
                    <button type="button" class="btn btn-secondary btn-small" data-dossier-action="open-trace" data-dev-ip="${escapeHtml(d.device_ip)}">${escapeHtml(tr('bpDossierBtnTrace'))}</button>
                </div>
                <table class="data-table bp-dossier-table"><thead><tr>
                    <th>${escapeHtml(tr('bpDossierColPrefix'))}</th><th>Gateway</th><th>${escapeHtml(tr('bpDossierColIface'))}</th><th>${escapeHtml(tr('bpDossierColType'))}</th><th>VRF</th>
                </tr></thead><tbody>${rows.map((r) => `<tr>
                    <td class="bp-dossier-mono">${escapeHtml(r.network)}</td>
                    <td class="bp-dossier-mono">${escapeHtml(r.gateway || (r.blackhole ? 'blackhole' : '—'))}</td>
                    <td class="bp-dossier-mono">${escapeHtml(r.interface || '—')}</td>
                    <td>${escapeHtml(r.type)}</td>
                    <td>${escapeHtml(r.vrf || '—')}</td>
                </tr>`).join('')}</tbody></table>
            </div>`;
        }).join('');
    }

    function renderZones() {
        const matrices = dossierData.zones_matrix || [];
        if (!matrices.length) return emptyHtml();
        const keyOf = (m) => `${m.device_ip}::${m.vdom}`;
        if (!selectedFwKey || !matrices.some((m) => keyOf(m) === selectedFwKey)) {
            selectedFwKey = keyOf(matrices[0]);
        }
        const strip = `<div class="bp-dossier-fw-strip">${matrices.map((m) => {
            const k = keyOf(m);
            const active = k === selectedFwKey ? 'active' : '';
            const riskBadge = m.risky_cells ? `<span class="bp-dossier-badge is-warn">${m.risky_cells}</span>` : '';
            return `<button type="button" class="btn btn-secondary btn-small ${active}" aria-pressed="${k === selectedFwKey}" data-dossier-action="pick-fw" data-fw-key="${escapeHtml(k)}">${escapeHtml(m.device_name)} (${escapeHtml(m.vdom)}) ${riskBadge}</button>`;
        }).join('')}</div>`;
        const cur = matrices.find((m) => keyOf(m) === selectedFwKey) || matrices[0];
        const zones = cur.zones || [];
        const cellMap = new Map();
        (cur.cells || []).forEach((c) => cellMap.set(`${c.src}::${c.dst}`, c));

        const header = `<tr><th>${escapeHtml(tr('bpDossierSrcDst'))}</th>${zones.map((z) => `<th>${escapeHtml(z)}</th>`).join('')}</tr>`;
        const bodyRows = zones.map((src) => {
            const tds = zones.map((dst) => {
                const c = cellMap.get(`${src}::${dst}`);
                if (!c) return `<td class="bp-dossier-cell is-empty">—</td>`;
                if (!matchesSearch(`${src} ${dst} ${(c.risk_tags || []).join(' ')}`)) {
                    return `<td class="bp-dossier-cell is-dim">·</td>`;
                }
                const risks = (c.risk_tags || []).filter((t) => t !== c.posture && t !== 'ANY_SOURCE_ALL');
                const danger = c.posture === 'ANY_ANY' || c.posture === 'OPEN';
                const cls = danger ? 'is-danger' : c.posture === 'SCOPED' && risks.length ? 'is-risky' : '';
                const sym = danger ? SEV_ICON.error : c.posture === 'SCOPED' ? (risks.length ? SEV_ICON.warning : 'fa-filter') : c.posture === 'OPAQUE' ? 'fa-circle-question' : 'fa-ban';
                const more = risks.length > 2 ? ` +${risks.length - 2}` : '';
                return `<td class="bp-dossier-cell ${cls}" ${rowKey(cur.device_ip, `${src} ${dst}`)}>
                    <button type="button" class="bp-dossier-cell-btn" data-dossier-action="open-cell" data-fw-key="${escapeHtml(keyOf(cur))}" data-src="${escapeHtml(src)}" data-dst="${escapeHtml(dst)}">
                        <span>${icon(sym)} ${escapeHtml(codeLabel(c.posture))}</span>
                        ${risks.length ? `<small>${escapeHtml(risks.slice(0, 2).map(codeLabel).join(', ') + more)}</small>` : ''}
                        <small>${escapeHtml(tr('bpDossierCellCounts', { p: c.permit_count, d: c.deny_count }))}</small>
                    </button>
                </td>`;
            }).join('');
            return `<tr><th>${escapeHtml(src)}</th>${tds}</tr>`;
        }).join('');

        return `${strip}<div class="bp-dossier-matrix-wrap"><table class="data-table bp-dossier-matrix"><thead>${header}</thead><tbody>${bodyRows}</tbody></table></div>`;
    }

    function renderExposed() {
        const rows = (dossierData.exposed_servers || []).filter((e) =>
            matchesSearch([e.device_name, e.vip_name, e.extip, e.mappedip, ...(e.services || []), ...(e.risk_tags || [])].join(' ')));
        if (!rows.length) return emptyHtml();
        return `<table class="data-table bp-dossier-table"><thead><tr>
            <th>${escapeHtml(tr('bpDossierColDevice'))}</th>
            <th>${escapeHtml(tr('bpDossierColFlags'))}</th>
            <th>VIP</th>
            <th>${escapeHtml(tr('bpDossierColExtIp'))}</th>
            <th>${escapeHtml(tr('bpDossierColMappedIp'))}</th>
            <th>${escapeHtml(tr('bpDossierColStatus'))}</th>
            <th>${escapeHtml(tr('bpDossierColServices'))}</th>
        </tr></thead><tbody>${rows.map((e, idx) => {
            const stCls = e.status === 'PUBLISHED_ACTIVE' ? 'is-warn' : e.status === 'PUBLISHED_RESTRICTED' ? 'is-ok' : 'is-muted';
            const tags = (e.risk_tags || []).map((t) => `<span class="bp-dossier-badge is-warn">${escapeHtml(codeLabel(t))}</span>`).join(' ') || '—';
            return `<tr class="bp-dossier-row" ${rowKey(e.device_ip, e.vip_name)} data-item-kind="exposed" data-item-idx="${idx}" data-vip="${escapeHtml(e.vip_name)}" data-dev-ip="${escapeHtml(e.device_ip)}">
                <td><button type="button" class="bp-dossier-rowbtn">${escapeHtml(e.device_name)}</button> (${escapeHtml(e.vdom)})</td>
                <td>${tags}</td>
                <td>${escapeHtml(e.vip_name)}</td>
                <td class="bp-dossier-mono">${escapeHtml(e.extip)}</td>
                <td class="bp-dossier-mono">${escapeHtml(e.mappedip)}</td>
                <td><span class="bp-dossier-badge ${stCls}">${escapeHtml(codeLabel(e.status))}</span></td>
                <td class="bp-dossier-mono">${escapeHtml((e.services || []).join(', ') || '—')}</td>
            </tr>`;
        }).join('')}</tbody></table>`;
    }

    function renderVpn() {
        const rows = (dossierData.vpn || []).filter((v) =>
            matchesSearch([v.device_name, v.device_ip, v.name, v.kind, v.remote_gw, ...(v.selectors || []), ...(v.pools || [])].join(' ')));
        if (!rows.length) return emptyHtml();
        return `<table class="data-table bp-dossier-table"><thead><tr>
            <th>${escapeHtml(tr('bpDossierColDevice'))}</th>
            <th>${escapeHtml(tr('bpDossierColType'))}</th>
            <th>Tunnel</th>
            <th>${escapeHtml(tr('bpDossierColPeer'))}</th>
            <th>${escapeHtml(tr('bpDossierColSelectors'))}</th>
            <th>${escapeHtml(tr('bpDossierColStatus'))}</th>
            <th>${escapeHtml(tr('bpDossierColProvenance'))}</th>
        </tr></thead><tbody>${rows.map((v) => {
            const selTxt = (v.selectors && v.selectors.length ? v.selectors : v.pools || []).join(', ') || '—';
            const stCls = v.status === 'up' ? 'is-ok' : v.status === 'down' ? 'is-warn' : 'is-muted';
            return `<tr class="bp-dossier-row" ${rowKey(v.device_ip, v.name)} data-item-kind="vpn" data-dev-ip="${escapeHtml(v.device_ip)}" data-vpn-name="${escapeHtml(v.name)}">
                <td><button type="button" class="bp-dossier-rowbtn">${escapeHtml(v.device_name)}</button></td>
                <td>${escapeHtml(VPN_KINDS[v.kind] || v.kind)}</td>
                <td class="bp-dossier-mono">${escapeHtml(v.name)}</td>
                <td class="bp-dossier-mono">${escapeHtml(v.remote_gw || '—')}</td>
                <td class="bp-dossier-mono">${escapeHtml(selTxt)}</td>
                <td><span class="bp-dossier-badge ${stCls}">${escapeHtml(codeLabel(v.status))}</span></td>
                <td>${provBadge(v.provenance)}</td>
            </tr>`;
        }).join('')}</tbody></table>`;
    }

    function renderServices() {
        const rows = (dossierData.infra_services || []).filter((s) =>
            matchesSearch([s.device_name, s.device_ip, ...(s.ntp || []), ...(s.dns || []), ...(s.syslog || []), ...(s.aaa || []), ...(s.snmp || []), ...(s.anomalies || [])].join(' ')));
        if (!rows.length) return emptyHtml();
        return `<table class="data-table bp-dossier-table"><thead><tr>
            <th>${escapeHtml(tr('bpDossierColDevice'))}</th>
            <th>${escapeHtml(tr('bpDossierColFlags'))}</th>
            <th>NTP</th>
            <th>DNS</th>
            <th>Syslog</th>
            <th>DHCP Relay</th>
            <th>AAA / SNMP</th>
        </tr></thead><tbody>${rows.map((s) => {
            const dhcpTxt = (s.dhcp_helpers || []).map((h) => `${h.iface}: ${h.servers.join(',')}`).join(' | ') || '—';
            const aaaSnmp = [...(s.aaa || []), ...(s.snmp || [])].join(', ') || '—';
            const anoms = (s.anomalies || []).map((a) => `<span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span>`).join(' ') || '—';
            return `<tr class="bp-dossier-row" ${rowKey(s.device_ip, s.device_name)} data-item-kind="service" data-dev-ip="${escapeHtml(s.device_ip)}">
                <td><button type="button" class="bp-dossier-rowbtn">${escapeHtml(s.device_name)}</button></td>
                <td>${anoms}</td>
                <td class="bp-dossier-mono">${escapeHtml((s.ntp || []).join(', ') || '—')}</td>
                <td class="bp-dossier-mono">${escapeHtml((s.dns || []).join(', ') || '—')}</td>
                <td class="bp-dossier-mono">${escapeHtml((s.syslog || []).join(', ') || '—')}</td>
                <td class="bp-dossier-mono">${escapeHtml(dhcpTxt)}</td>
                <td class="bp-dossier-mono">${escapeHtml(aaaSnmp)}</td>
            </tr>`;
        }).join('')}</tbody></table>`;
    }

    function renderRedundancy() {
        const red = dossierData.redundancy || {};
        const groups = (red.groups || []).filter((g) => matchesSearch([g.name, g.group_type, g.health, g.logical_device_ip].join(' ')));
        const fhrp = (red.fhrp || []).filter((f) => matchesSearch([f.device_name, f.interface, f.protocol, f.vip].join(' ')));
        const spof = (red.spof_switches || []).filter((s) => matchesSearch([s.device_name, s.device_ip, ...(s.anomalies || [])].join(' ')));
        if (!groups.length && !fhrp.length && !spof.length) return emptyHtml();

        const parts = [];
        if (groups.length) {
            parts.push(`<h4 class="bp-dossier-subhead">${escapeHtml(tr('bpDossierRedGroups'))}</h4><table class="data-table bp-dossier-table"><thead><tr>
                <th>${escapeHtml(tr('bpDossierColNames'))}</th><th>${escapeHtml(tr('bpDossierColType'))}</th><th>${escapeHtml(tr('bpDossierColStatus'))}</th><th>${escapeHtml(tr('bpDossierColMembers'))}</th>
            </tr></thead><tbody>${groups.map((g) => {
                const st = (g.health || 'unknown').toLowerCase();
                const cls = st === 'healthy' ? 'is-ok' : (st === 'degraded' || st === 'critical' || st === 'down') ? 'is-err' : 'is-muted';
                return `<tr ${rowKey(g.logical_device_ip || '', g.name)}><td><strong>${escapeHtml(g.name)}</strong></td><td>${escapeHtml(g.group_type)}</td><td><span class="bp-dossier-badge ${cls}">${escapeHtml(codeLabel(st))}</span></td><td>${(g.members || []).length}</td></tr>`;
            }).join('')}</tbody></table>`);
        }
        if (fhrp.length) {
            parts.push(`<h4 class="bp-dossier-subhead">HSRP / VRRP</h4><table class="data-table bp-dossier-table"><thead><tr>
                <th>${escapeHtml(tr('bpDossierColDevice'))}</th><th>${escapeHtml(tr('bpDossierColIface'))}</th><th>${escapeHtml(tr('bpDossierColProtocol'))}</th><th>VIP</th><th>${escapeHtml(tr('bpDossierColFlags'))}</th>
            </tr></thead><tbody>${fhrp.map((f) => `<tr>
                <td><strong>${escapeHtml(f.device_name)}</strong></td><td class="bp-dossier-mono">${escapeHtml(f.interface)}</td>
                <td>${escapeHtml(f.protocol)} #${escapeHtml(f.group)}</td><td class="bp-dossier-mono">${escapeHtml(f.vip || '—')}</td>
                <td>prio ${f.priority}${f.preempt ? ' · preempt' : ''}</td>
            </tr>`).join('')}</tbody></table>`);
        }
        if (spof.length) {
            parts.push(`<h4 class="bp-dossier-subhead">${escapeHtml(tr('bpDossierRedUplinks'))}</h4><table class="data-table bp-dossier-table"><thead><tr>
                <th>${escapeHtml(tr('bpDossierColDevice'))}</th><th>${escapeHtml(tr('bpDossierColFlags'))}</th><th>${escapeHtml(tr('bpDossierRedUp'))}</th><th>${escapeHtml(tr('bpDossierRedDown'))}</th><th>${escapeHtml(tr('bpDossierRedPeer'))}</th><th>${escapeHtml(tr('bpDossierRedUnknown'))}</th>
            </tr></thead><tbody>${spof.map((s) => {
                const anoms = (s.anomalies || []).map((a) => `<span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span>`).join(' ')
                    || ((s.unknown || []).length ? `<span class="bp-dossier-badge is-muted">${escapeHtml(tr('bpDossierRedNotSure'))}</span>` : `<span class="bp-dossier-badge is-ok">OK</span>`);
                const cells = [s.uplinks, s.downlinks, s.peers, s.unknown].map((l) => `<td class="bp-dossier-mono">${escapeHtml((l || []).join(', ') || '—')}</td>`).join('');
                return `<tr ${rowKey(s.device_ip, s.device_name)}><td><strong>${escapeHtml(s.device_name)}</strong></td><td>${anoms}</td>${cells}</tr>`;
            }).join('')}</tbody></table>`);
        }
        return parts.join('');
    }

    function renderEdge() {
        const edge = dossierData.edge_security || {};
        const acls = (edge.acls || []).filter((a) => matchesSearch([a.device_name, a.interface, a.acl_in, a.acl_out, a.ip].join(' ')));
        const sws = (edge.switches || []).filter((s) => matchesSearch([s.device_name, s.device_ip, ...(s.anomalies || [])].join(' ')));
        if (!acls.length && !sws.length) return emptyHtml();

        const parts = [];
        if (sws.length) {
            parts.push(`<h4 class="bp-dossier-subhead">${escapeHtml(tr('bpDossierEdgeHygiene'))}</h4><table class="data-table bp-dossier-table"><thead><tr>
                <th>${escapeHtml(tr('bpDossierColDevice'))}</th><th>${escapeHtml(tr('bpDossierColFlags'))}</th><th>${escapeHtml(tr('bpDossierColPorts'))}</th><th>VLAN 1</th><th>No PortFast</th><th>No BPDU Guard</th>
            </tr></thead><tbody>${sws.map((s) => {
                const anoms = (s.anomalies || []).map((a) => `<span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span>`).join(' ') || `<span class="bp-dossier-badge is-ok">OK</span>`;
                return `<tr class="bp-dossier-row" ${rowKey(s.device_ip, s.device_name)} data-item-kind="edge-sw" data-dev-ip="${escapeHtml(s.device_ip)}">
                    <td><button type="button" class="bp-dossier-rowbtn">${escapeHtml(s.device_name)}</button></td><td>${anoms}</td><td>${s.active_access_ports}</td>
                    <td>${(s.default_vlan1_ports || []).length}</td><td>${(s.missing_portfast_ports || []).length}</td><td>${(s.missing_bpduguard_ports || []).length}</td>
                </tr>`;
            }).join('')}</tbody></table>`);
        }
        if (acls.length) {
            parts.push(`<h4 class="bp-dossier-subhead">${escapeHtml(tr('bpDossierEdgeAcls'))}</h4><table class="data-table bp-dossier-table"><thead><tr>
                <th>${escapeHtml(tr('bpDossierColDevice'))}</th><th>${escapeHtml(tr('bpDossierColIface'))}</th><th>IP</th><th>ACL IN</th><th>ACL OUT</th>
            </tr></thead><tbody>${acls.map((a) => `<tr>
                <td><strong>${escapeHtml(a.device_name)}</strong></td><td class="bp-dossier-mono">${escapeHtml(a.interface)}</td>
                <td class="bp-dossier-mono">${escapeHtml(a.ip || '—')}</td>
                <td class="bp-dossier-mono">${escapeHtml(a.acl_in || '—')}</td><td class="bp-dossier-mono">${escapeHtml(a.acl_out || '—')}</td>
            </tr>`).join('')}</tbody></table>`);
        }
        return parts.join('');
    }

    async function loadSnapshots() {
        const org = dossierOrg;
        if (!org) return;
        const res = await apiFetch(`/api/blueprint/${encodeURIComponent(org)}/dossier/snapshots`);
        if (res && res.ok) {
            const body = await res.json();
            if (org !== dossierOrg) return;
            dossierSnapshots = body.snapshots || [];
            dossierSnapMax = body.max || 0;
            if (dossierSection === 'diff') renderSection();
        }
    }

    async function saveDossierSnapshot() {
        if (!dossierOrg) return;
        const lblEl = /** @type {HTMLInputElement|null} */ ($('bpDossierSnapLabel'));
        const label = lblEl ? lblEl.value.trim() : '';
        const res = await apiFetch(`/api/blueprint/${encodeURIComponent(dossierOrg)}/dossier/snapshots`, {
            method: 'POST',
            body: JSON.stringify({ label }),
        });
        if (!res || !res.ok) {
            showToast(await failureText(res), 'error');
            return;
        }
        if (lblEl) lblEl.value = '';
        await loadSnapshots();
        showToast(tr('bpDossierSnapSaved'), 'success');
    }

    async function runDossierDiff() {
        if (!dossierOrg) return;
        const baseSel = /** @type {HTMLSelectElement|null} */ ($('bpDossierDiffBase'));
        const tgtSel = /** @type {HTMLSelectElement|null} */ ($('bpDossierDiffTarget'));
        const base = baseSel ? baseSel.value : '';
        const target = tgtSel ? tgtSel.value : 'current';
        if (!base) return;
        const res = await apiFetch(`/api/blueprint/${encodeURIComponent(dossierOrg)}/dossier/diff?base=${encodeURIComponent(base)}&compare_to=${encodeURIComponent(target)}`);
        if (!res || !res.ok) {
            showToast(await failureText(res), 'error');
            return;
        }
        const diff = await res.json();
        if (diff.org !== dossierOrg) return;
        dossierDiff = diff;
        renderSection();
    }

    const DIFF_SECTIONS = {
        vlans: 'bpDossierSecVlans', trunks: 'bpDossierSecTrunks', portchannels: 'bpDossierSecPortChannels', stp: 'bpDossierSecStp',
        routes: 'bpDossierSecRoutes', zones: 'bpDossierSecZones', exposed: 'bpDossierSecExposed', vpn: 'bpDossierSecVpn',
        services: 'bpDossierSecServices', ha: 'bpDossierRedGroups', fhrp: 'bpDossierDiffFhrp', uplinks: 'bpDossierRedUplinks',
        edge: 'bpDossierEdgeHygiene', acls: 'bpDossierEdgeAcls',
    };
    const DIFF_FIELDS = {
        names: 'bpDossierColNames', gateways: 'bpDossierColGateways', access_port_count: 'bpDossierColPorts', devices: 'bpDossierColDevices',
        allowed_vlans: 'bpDossierColAllowedVlans', native_vlan: 'bpDossierColNativeVlan', status: 'bpDossierColStatus',
        protocol: 'bpDossierColProtocol', members: 'bpDossierColMembers', member_count: 'bpDossierColMembers', mode: 'bpDossierColMode',
        root_bridge_for: 'bpDossierColRootFor', root_primary_vlans: 'bpDossierColRootFor', vlan_priorities: 'bpDossierFieldPriority',
        priority: 'bpDossierFieldPriority', interface: 'bpDossierColIface', type: 'bpDossierColType', distance: 'bpDossierFieldDistance',
        posture: 'bpDossierColStatus', rules: 'bpDossierColRules', extip: 'bpDossierColExtIp', mappedip: 'bpDossierColMappedIp',
        extport: 'bpDossierFieldExtPort', mappedport: 'bpDossierFieldMappedPort', services: 'bpDossierColServices',
        remote_gw: 'bpDossierColPeer', selectors: 'bpDossierColSelectors', pools: 'bpDossierColSelectors',
        uplinks: 'bpDossierRedUp', downlinks: 'bpDossierRedDown', peers: 'bpDossierRedPeer', unknown: 'bpDossierRedUnknown',
    };
    // Names that are the same in both languages, or commands of the device.
    const DIFF_FIELD_NAMES = {
        shutdown: 'Shutdown', channel_group: 'Port-Channel', portfast_default: 'PortFast default', bpduguard_default: 'BPDU Guard default',
        ntp: 'NTP', dns: 'DNS', syslog: 'Syslog', aaa: 'AAA', snmp: 'SNMP', dhcp_helpers: 'DHCP Relay', vip: 'VIP', preempt: 'Preempt',
        default_vlan1_ports: 'VLAN 1', missing_portfast_ports: 'No PortFast', missing_bpduguard_ports: 'No BPDU Guard',
        acl_in: 'ACL IN', acl_out: 'ACL OUT',
    };

    function renderDiffSection(sec, d) {
        const lines = [
            ...(d.added || []).map((l) => `<li><span class="bp-dossier-badge is-ok">+</span> ${escapeHtml(l)}</li>`),
            ...(d.removed || []).map((l) => `<li><span class="bp-dossier-badge is-err">−</span> ${escapeHtml(l)}</li>`),
            ...(d.changed || []).map((c) => `<li><span class="bp-dossier-badge is-warn">~</span> ${escapeHtml(c.label)}<ul>${(c.fields || []).map((f) => {
                const name = DIFF_FIELDS[f.field] ? tr(DIFF_FIELDS[f.field]) : (DIFF_FIELD_NAMES[f.field] || f.field);
                const side = (v) => `<span class="bp-dossier-mono">${escapeHtml(codeLabel(v) || '—')}</span>`;
                return `<li>${escapeHtml(name)}: ${side(f.before)} → ${side(f.after)}</li>`;
            }).join('')}</ul></li>`),
        ];
        const skipped = (d.not_comparable || []).length
            ? `<p class="bp-meta">${escapeHtml(tr('bpDossierDiffSkipped'))}: ${escapeHtml(d.not_comparable.join(', '))}</p>` : '';
        if (!lines.length && !skipped) return '';
        return `<details class="bp-dossier-diff-sec" open><summary>${escapeHtml(tr(DIFF_SECTIONS[sec]))} (${lines.length})</summary><ul>${lines.join('')}</ul>${skipped}</details>`;
    }

    function renderDiff() {
        const snaps = dossierSnapshots || [];
        // Drawing the result must not reset the two choices it answers.
        const optsFor = (chosen) => snaps.map((s) => `<option value="${escapeHtml(s.id)}" ${s.id === chosen ? 'selected' : ''}>${escapeHtml(when(s.created_at))}${s.label ? ' — ' + escapeHtml(s.label) : ''}</option>`).join('');
        const targetOpts = `<option value="current">${escapeHtml(tr('bpDossierDiffCurrent'))}</option>${optsFor(dossierDiff?.target?.id)}`;
        let deltaHtml = `<p class="bp-meta">${escapeHtml(snaps.length ? tr('bpDossierDiffPickPrompt') : tr('bpDossierDiffNoSnaps'))}</p>`;
        if (dossierDiff && dossierDiff.sections) {
            const fDelta = dossierDiff.findings || { new: [], resolved: [] };
            const touched = Object.entries(dossierDiff.sections).filter(([, d]) =>
                (d.added || []).length || (d.removed || []).length || (d.changed || []).length);
            const secRows = touched.map(([sec, d]) => {
                const a = (d.added || []).length;
                const r = (d.removed || []).length;
                const c = (d.changed || []).length;
                return `<tr><td><strong>${escapeHtml(tr(DIFF_SECTIONS[sec]))}</strong></td><td><span class="bp-dossier-badge is-ok">+${a}</span></td><td><span class="bp-dossier-badge is-err">-${r}</span></td><td><span class="bp-dossier-badge is-warn">~${c}</span></td></tr>`;
            }).join('');
            const newF = (fDelta.new || []).map((f) => `<li><span class="bp-dossier-badge is-err">${escapeHtml(anomalyLabel(f.code))}</span> ${escapeHtml(f.detail)}</li>`).join('');
            const resF = (fDelta.resolved || []).map((f) => `<li><span class="bp-dossier-badge is-ok">${escapeHtml(anomalyLabel(f.code))}</span> ${escapeHtml(f.detail)}</li>`).join('');
            deltaHtml = `
                ${touched.length ? '' : `<p class="bp-meta">${escapeHtml(tr('bpDossierDiffNone'))}</p>`}
                <table class="data-table bp-dossier-table" ${touched.length ? '' : 'hidden'}><thead><tr>
                    <th>${escapeHtml(tr('bpDossierDiffSec'))}</th><th>${escapeHtml(tr('bpDossierDiffAdded'))}</th><th>${escapeHtml(tr('bpDossierDiffRemoved'))}</th><th>${escapeHtml(tr('bpDossierDiffChanged'))}</th>
                </tr></thead><tbody>${secRows}</tbody></table>
                ${Object.entries(dossierDiff.sections).map(([sec, d]) => renderDiffSection(sec, d)).join('')}
                ${newF ? `<h4 class="bp-dossier-subhead">${escapeHtml(tr('bpDossierDiffNewFindings'))}</h4><ul>${newF}</ul>` : ''}
                ${resF ? `<h4 class="bp-dossier-subhead">${escapeHtml(tr('bpDossierDiffResolvedFindings'))}</h4><ul>${resF}</ul>` : ''}
            `;
        }
        return `
            <div class="bp-dossier-diff-bar">
                <input type="text" id="bpDossierSnapLabel" maxlength="120" placeholder="${escapeHtml(tr('bpDossierSnapLabelPh'))}" aria-label="${escapeHtml(tr('bpDossierSnapLabelPh'))}">
                <button type="button" class="btn btn-primary btn-small" data-dossier-action="save-snap">${escapeHtml(tr('bpDossierBtnSaveSnap'))}</button>
                <select id="bpDossierDiffBase" aria-label="${escapeHtml(tr('bpDossierDiffBaseAria'))}">${optsFor(dossierDiff?.base?.id) || `<option value="">—</option>`}</select>
                <select id="bpDossierDiffTarget" aria-label="${escapeHtml(tr('bpDossierDiffTargetAria'))}">${targetOpts}</select>
                <button type="button" class="btn btn-secondary btn-small" data-dossier-action="run-diff" ${snaps.length ? '' : 'disabled'}>${escapeHtml(tr('bpDossierBtnCompare'))}</button>
            </div>
            ${dossierSnapMax ? `<p class="bp-meta">${escapeHtml(tr(snaps.length >= dossierSnapMax ? 'bpDossierSnapFull' : 'bpDossierSnapKeep', { n: dossierSnapMax }))}</p>` : ''}
            ${deltaHtml}
        `;
    }

    function openDrawer(title, html) {
        const drawer = $('bpDossierDrawer');
        const ttl = $('bpDossierDrawerTitle');
        const body = $('bpDossierDrawerBody');
        if (!drawer || !ttl || !body) return;
        ttl.textContent = title;
        body.innerHTML = html;
        drawer.hidden = false;
        drawerOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        $('btnBpDossierDrawerClose')?.focus();
    }

    function closeDrawer() {
        const drawer = $('bpDossierDrawer');
        if (drawer) drawer.hidden = true;
    }

    function openVlanDrawer(vid) {
        const v = (dossierData?.vlans || []).find((x) => String(x.vlan_id) === String(vid));
        if (!v) return;
        const names = Object.entries(v.names_by_device || {}).map(([d, n]) => `<li>${escapeHtml(d)}: <strong>${escapeHtml(n)}</strong></li>`).join('') || '<li>—</li>';
        const gws = (v.gateways || []).map((g) => `<li>${escapeHtml(g.device_name)} (${escapeHtml(g.ip)})</li>`).join('') || '<li>—</li>';
        openDrawer(`VLAN ${v.vlan_id}`, `
            <p>${provBadge(v.provenance)}</p>
            <h4>${escapeHtml(tr('bpDossierColNames'))}</h4><ul>${names}</ul>
            <h4>${escapeHtml(tr('bpDossierColGateways'))}</h4><ul>${gws}</ul>
            <p class="bp-meta">${escapeHtml(tr('bpDossierColDevices'))}: ${escapeHtml((v.devices || []).join(', '))}</p>
            <div class="bp-dossier-drawer-actions">
                <button type="button" class="btn btn-secondary btn-small" data-dossier-action="open-trace" data-dev-ip="${escapeHtml((v.gateways && v.gateways[0]?.device_ip) || '')}">${escapeHtml(tr('bpDossierBtnTrace'))}</button>
            </div>
        `);
    }

    function openCellDrawer(fwKey, src, dst) {
        const m = (dossierData?.zones_matrix || []).find((x) => `${x.device_ip}::${x.vdom}` === fwKey);
        const c = m && (m.cells || []).find((x) => x.src === src && x.dst === dst);
        if (!m || !c) return;
        const rulesHtml = (c.rules || []).map((r) => `
            <div class="bp-dossier-rule">
                <div><strong>#${escapeHtml(r.id)}</strong> ${escapeHtml(r.name)} <span class="bp-dossier-badge">${icon(r.action === 'permit' ? 'fa-check' : 'fa-ban')} ${escapeHtml(codeLabel(r.action))}</span>${r.disabled ? ` <span class="bp-dossier-badge is-muted">${escapeHtml(tr('bpDossierRuleOff'))}</span>` : ''} ${(r.risk_tags || []).map((t) => `<span class="bp-dossier-badge ${t === 'ANY_ANY' || t === 'ANY_SOURCE_ALL' ? 'is-err' : 'is-warn'}">${escapeHtml(codeLabel(t))}</span>`).join(' ')}</div>
                <div class="bp-dossier-mono">${escapeHtml(r.src)} → ${escapeHtml(r.dst)} (${escapeHtml(r.service)})</div>
                ${r.raw_excerpt ? `<details><summary>${escapeHtml(tr('bpDossierRuleConfig'))}</summary><pre class="bp-dossier-pre">${escapeHtml(r.raw_excerpt)}</pre></details>` : ''}
            </div>
        `).join('');
        openDrawer(`${m.device_name} (${m.vdom}): ${src} → ${dst}`, `
            <p>${provBadge(m.provenance)} <span class="bp-meta">${escapeHtml(codeLabel(c.posture))}</span></p>
            <div class="bp-dossier-drawer-actions">
                <button type="button" class="btn btn-primary btn-small" data-dossier-action="open-policy-test" data-dev-ip="${escapeHtml(m.device_ip)}">${escapeHtml(tr('bpDossierBtnPolicyTest'))}</button>
            </div>
            ${rulesHtml}
        `);
    }

    function openExposedDrawer(devIp, vipName) {
        const e = (dossierData?.exposed_servers || []).find((x) => x.device_ip === devIp && x.vip_name === vipName);
        if (!e) return;
        const rules = (e.rules || []).map((r) => `<li>#${escapeHtml(r.id)} ${escapeHtml(r.name)}</li>`).join('') || '<li>—</li>';
        openDrawer(`${e.vip_name} (${e.extip} → ${e.mappedip})`, `
            <p>${provBadge(e.provenance)} <span class="bp-dossier-badge is-cfg">${escapeHtml(codeLabel(e.status))}</span></p>
            <p class="bp-dossier-mono">${escapeHtml(e.extintf)} | ${escapeHtml((e.services || []).join(', ') || 'ALL')}</p>
            <h4>${escapeHtml(tr('bpDossierColRules'))}</h4><ul>${rules}</ul>
            <div class="bp-dossier-drawer-actions">
                <button type="button" class="btn btn-primary btn-small" data-dossier-action="open-ipi" data-ip="${escapeHtml(e.mappedip)}">${escapeHtml(tr('bpDossierBtnIpInv'))}</button>
                <button type="button" class="btn btn-secondary btn-small" data-dossier-action="open-policy-test" data-dev-ip="${escapeHtml(e.device_ip)}">${escapeHtml(tr('bpDossierBtnPolicyTest'))}</button>
            </div>
        `);
    }

    function handleActionClick(btn) {
        const act = btn.getAttribute('data-dossier-action');
        if (act === 'derive-bp') {
            setSubtab('intended');
            document.getElementById('btnBpAssistant')?.click();
        } else if (act === 'pick-fw') {
            selectedFwKey = btn.getAttribute('data-fw-key') || '';
            closeDrawer();
            renderSection();
        } else if (act === 'open-cell') {
            openCellDrawer(btn.getAttribute('data-fw-key') || '', btn.getAttribute('data-src') || '', btn.getAttribute('data-dst') || '');
        } else if (act === 'open-trace') {
            const ip = btn.getAttribute('data-dev-ip') || '';
            window.rtPendingTrace = { tenant: dossierOrg, devices: ip ? [ip] : [] };
            if (typeof switchTab === 'function') switchTab('tab-routes');
        } else if (act === 'open-policy-test') {
            const ip = btn.getAttribute('data-dev-ip') || '';
            window.ptPendingContext = { tenant: dossierOrg, device_ip: ip };
            if (typeof switchTab === 'function') switchTab('tab-policy-test');
        } else if (act === 'open-ipi') {
            const inp = /** @type {HTMLTextAreaElement|null} */ ($('ipiInput'));
            if (inp) inp.value = btn.getAttribute('data-ip') || '';
            if (typeof switchTab === 'function') switchTab('tab-ip-investigation');
        } else if (act === 'clear-search') {
            clearSearch();
            renderSection();
            $('bpDossierSearch')?.focus();
        } else if (act === 'retry') {
            loadDossier(true);
        } else if (act === 'save-snap') {
            saveDossierSnapshot();
        } else if (act === 'run-diff') {
            runDossierDiff();
        }
    }

    setSection(dossierSection); // only the sections of the open group are on screen

    // ---- bindings ----------------------------------------------------------
    document.getElementById('bpSubtabBar')?.addEventListener('click', (e) => {
        const btn = e.target instanceof Element ? e.target.closest('[data-bp-subtab]') : null;
        if (btn) setSubtab(btn.getAttribute('data-bp-subtab'));
    });

    document.getElementById('bpDossierSectionBar')?.addEventListener('click', (e) => {
        const btn = e.target instanceof Element ? e.target.closest('[data-dossier-section]') : null;
        if (btn) setSection(btn.getAttribute('data-dossier-section') || 'vlans');
    });

    document.getElementById('bpDossierGroupBar')?.addEventListener('click', (e) => {
        const btn = e.target instanceof Element ? e.target.closest('[data-dossier-group]') : null;
        if (btn) setGroup(btn.getAttribute('data-dossier-group') || 'switching');
    });

    document.getElementById('bpPaneDossier')?.addEventListener('keydown', (e) => {
        const drawer = $('bpDossierDrawer');
        if (e.key !== 'Escape' || !drawer || drawer.hidden) return;
        closeDrawer();
        drawerOpener?.focus();
    });

    // Bound after the handler of i18n.js, which has already switched the language.
    document.getElementById('langSelect')?.addEventListener('change', () => {
        closeDrawer();
        if (dossierData) renderAll();
    });

    window.addEventListener('bpGatewaysObserved', () => {
        if (dossierSubtab === 'dossier') loadDossier(true);
        else dossierData = null;
    });

    document.getElementById('bpDossierSearch')?.addEventListener('input', (e) => {
        const inp = /** @type {HTMLInputElement} */ (e.target);
        dossierSearch = inp.value || '';
        renderSection();
        const n = document.querySelectorAll('#bpDossierBody [data-row-key]').length;
        announce(tr('bpDossierResults', { n }));
    });

    document.getElementById('btnBpDossierRefresh')?.addEventListener('click', () => loadDossier(true));
    document.getElementById('btnBpDossierDrawerClose')?.addEventListener('click', () => {
        closeDrawer();
        drawerOpener?.focus();
    });

    document.getElementById('bpDossierBody')?.addEventListener('click', (e) => {
        const t = e.target instanceof Element ? e.target : null;
        if (!t) return;
        const actBtn = t.closest('[data-dossier-action]');
        if (actBtn) {
            handleActionClick(actBtn);
            return;
        }
        const row = t.closest('.bp-dossier-row');
        if (!row) return;
        const kind = row.getAttribute('data-item-kind');
        if (kind === 'vlan') openVlanDrawer(row.getAttribute('data-vlan-id') || '');
        else if (kind === 'exposed') openExposedDrawer(row.getAttribute('data-dev-ip') || '', row.getAttribute('data-vip') || '');
        else if (kind === 'trunk') {
            const devIp = row.getAttribute('data-dev-ip') || '';
            const iface = row.getAttribute('data-iface') || '';
            const item = (dossierData?.trunks || []).find((x) => x.device_ip === devIp && x.interface === iface);
            if (item) {
                openDrawer(`${item.device_name} — ${item.interface}`, `
                    <p>${provBadge(item.provenance)}</p>
                    <p class="bp-dossier-mono">${escapeHtml(tr('bpDossierColAllowedVlans'))}: ${escapeHtml(item.allowed_vlans)}</p>
                    <p class="bp-dossier-mono">${escapeHtml(tr('bpDossierColNativeVlan'))}: ${escapeHtml(item.native_vlan)}</p>
                    ${(item.anomalies || []).map((a) => `<p><span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span></p>`).join('')}
                `);
            }
        } else if (kind === 'portchannel') {
            const devIp = row.getAttribute('data-dev-ip') || '';
            const grp = row.getAttribute('data-group') || '';
            const item = (dossierData?.portchannels || []).find((x) => x.device_ip === devIp && String(x.group) === String(grp));
            if (item) {
                const mems = (item.members || []).map((m) => `<li>${escapeHtml(m.port)} — ${escapeHtml(codeLabel(m.status))}${m.flags ? ` (${escapeHtml(m.flags)})` : ''}</li>`).join('');
                openDrawer(`${item.device_name} — ${item.port_channel}`, `
                    <p>${provBadge(item.provenance)} <span class="bp-meta">${escapeHtml(item.protocol)} | ${escapeHtml(codeLabel(item.status))}</span></p>
                    <ul>${mems}</ul>
                `);
            }
        } else if (kind === 'stp') {
            const devIp = row.getAttribute('data-dev-ip') || '';
            const item = (dossierData?.stp || []).find((x) => x.device_ip === devIp);
            if (item) {
                openDrawer(`${item.device_name} — STP (${codeLabel(item.mode)})`, `
                    <p>${provBadge(item.provenance)}</p>
                    <p>${escapeHtml(tr('bpDossierColRootFor'))}: ${escapeHtml((item.root_bridge_for || []).join(', ') || '—')}</p>
                    <p>PortFast default: ${item.portfast_default ? 'ON' : 'OFF'} | BPDU Guard default: ${item.bpduguard_default ? 'ON' : 'OFF'}</p>
                `);
            }
        } else if (kind === 'vpn') {
            const devIp = row.getAttribute('data-dev-ip') || '';
            const vname = row.getAttribute('data-vpn-name') || '';
            const item = (dossierData?.vpn || []).find((x) => x.device_ip === devIp && x.name === vname);
            if (item) {
                const listItems = (item.selectors && item.selectors.length ? item.selectors : item.pools || [])
                    .map((s) => `<li>${escapeHtml(s)}</li>`).join('') || '<li>—</li>';
                openDrawer(`${item.device_name} — ${item.name}`, `
                    <p>${provBadge(item.provenance)} <span class="bp-meta">${escapeHtml(VPN_KINDS[item.kind] || item.kind)} | ${escapeHtml(codeLabel(item.status))}</span></p>
                    <p class="bp-dossier-mono">${escapeHtml(tr('bpDossierColPeer'))}: ${escapeHtml(item.remote_gw || '—')}</p>
                    <h4>${escapeHtml(tr('bpDossierColSelectors'))}</h4><ul>${listItems}</ul>
                `);
            }
        } else if (kind === 'service') {
            const devIp = row.getAttribute('data-dev-ip') || '';
            const item = (dossierData?.infra_services || []).find((x) => x.device_ip === devIp);
            if (item) {
                const helpers = (item.dhcp_helpers || []).map((h) => `<li>${escapeHtml(h.iface)}: ${escapeHtml(h.servers.join(', '))}</li>`).join('') || '<li>—</li>';
                openDrawer(`${item.device_name} (${item.device_ip})`, `
                    <p>${provBadge(item.provenance)}</p>
                    <p class="bp-dossier-mono">NTP: ${escapeHtml((item.ntp || []).join(', ') || '—')}</p>
                    <p class="bp-dossier-mono">DNS: ${escapeHtml((item.dns || []).join(', ') || '—')}</p>
                    <p class="bp-dossier-mono">Syslog: ${escapeHtml((item.syslog || []).join(', ') || '—')}</p>
                    <p class="bp-dossier-mono">AAA: ${escapeHtml((item.aaa || []).join(', ') || '—')}</p>
                    <p class="bp-dossier-mono">SNMP: ${escapeHtml((item.snmp || []).join(', ') || '—')}</p>
                    <h4>DHCP Relay</h4><ul>${helpers}</ul>
                    ${(item.anomalies || []).map((a) => `<span class="bp-dossier-badge is-warn">${escapeHtml(anomalyLabel(a))}</span>`).join(' ')}
                `);
            }
        } else if (kind === 'edge-sw') {
            const devIp = row.getAttribute('data-dev-ip') || '';
            const item = (dossierData?.edge_security?.switches || []).find((x) => x.device_ip === devIp);
            if (item) {
                openDrawer(`${item.device_name} — ${tr('bpDossierEdgeHygiene')}`, `
                    <p>${provBadge(item.provenance)}</p>
                    <p class="bp-dossier-mono">VLAN 1: ${escapeHtml((item.default_vlan1_ports || []).join(', ') || '—')}</p>
                    <p class="bp-dossier-mono">No PortFast: ${escapeHtml((item.missing_portfast_ports || []).join(', ') || '—')}</p>
                    <p class="bp-dossier-mono">No BPDU Guard: ${escapeHtml((item.missing_bpduguard_ports || []).join(', ') || '—')}</p>
                `);
            }
        }
    });

    document.getElementById('bpDossierFindings')?.addEventListener('change', (e) => {
        if (!(e.target instanceof HTMLSelectElement) || e.target.id !== 'bpDossierFindingDev') return;
        findingDev = e.target.value;
        renderFindings();
        $('bpDossierFindingDev')?.focus();
    });

    document.getElementById('btnBpDossierExport')?.addEventListener('click', async () => {
        const btn = /** @type {HTMLButtonElement} */ ($('btnBpDossierExport'));
        const org = dossierOrg;
        if (!org) return;
        btn.disabled = true;
        try {
            const res = await apiFetch(`/api/blueprint/${encodeURIComponent(org)}/dossier/export?lang=${currentLang}`).catch(() => null);
            if (!res || !res.ok) { showToast(`${tr('bpDossierExportFailed')} ${await failureText(res)}`, 'error'); return; }
            const url = URL.createObjectURL(await res.blob());
            const a = document.createElement('a');
            a.href = url;
            a.download = `dossier-${org.replace(/[^A-Za-z0-9_.-]/g, '_')}.docx`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
        } finally {
            btn.disabled = false;
        }
    });

    document.getElementById('bpDossierFindings')?.addEventListener('click', (e) => {
        const sevBtn = e.target instanceof Element ? e.target.closest('[data-finding-filter]') : null;
        if (sevBtn) {
            const sev = sevBtn.getAttribute('data-finding-filter') || '';
            findingSev = findingSev === sev ? '' : sev;
            renderFindings();
            /** @type {HTMLElement|null} */ (document.querySelector(`#bpDossierFindings [data-finding-filter="${sev}"]`))?.focus();
            return;
        }
        const chip = e.target instanceof Element ? e.target.closest('[data-finding-sec]') : null;
        if (!chip) return;
        const sec = chip.getAttribute('data-finding-sec') || 'vlans';
        const target = chip.getAttribute('data-finding-target') || '';
        clearSearch();
        dossierTarget = `${chip.getAttribute('data-finding-dev') || ''}::${target}`;
        if (sec === 'zones') {
            const dev = chip.getAttribute('data-finding-dev');
            const m = (dossierData?.zones_matrix || []).find((x) => x.device_ip === dev
                && (x.cells || []).some((c) => `${c.src} ${c.dst}` === target));
            if (m) selectedFwKey = `${m.device_ip}::${m.vdom}`;
        }
        setSection(sec);
    });

    document.getElementById('bpDossierDrawerBody')?.addEventListener('click', (e) => {
        const btn = e.target instanceof Element ? e.target.closest('[data-dossier-action]') : null;
        if (btn) handleActionClick(btn);
    });

    window.addEventListener('bpOrgChanged', (e) => {
        const org = e instanceof CustomEvent && e.detail ? e.detail.org : '';
        dossierOrg = org || '';
        dossierData = null;
        dossierSnapshots = null;
        dossierDiff = null;
        dossierSeq++;
        dossierTarget = '';
        findingSev = '';
        findingDev = '';
        clearSearch();
        closeDrawer();
        if (dossierSubtab === 'dossier' && dossierOrg) loadDossier(true);
    });
})();
