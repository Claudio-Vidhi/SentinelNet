// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// static/js/devices.js
// Estratto da templates/dashboard.html: tab-devices (Inventario dispositivi),
// tab-groups (Gruppi/Tenant), Vendor CRUD, triage on-demand/di gruppo, subnet
// scanner in background e CSV import/export. Globals di stato scoping
// triage/scan/device-edit (isTriagePolling, editingDeviceIp, wasTriageRunning,
// _scanJobInterval, pingInProgress) vivono qui perche' usati solo da questo
// modulo.
//
// updateTopologyMapNodeStatus (Visio overlay) belongs to topology.js, which
// core.js lazy-loads only for the map and categories tabs. Calling it bare
// from here is a ReferenceError whenever the user has not opened one of those
// tabs first, so every call goes through setMapNodeStatus below, which treats
// the map overlay as optional. Do not "simplify" it back to a direct call.

    // Globals di stato per triage/scan/device-edit, scoped a questo modulo.
    let isTriagePolling = false;
    let editingDeviceIp = null;   // §11.5b: IP del dispositivo in modifica (null = modalità aggiunta)
    let wasTriageRunning = false;
    let _scanJobInterval = null;

    // Solo i NOMI dei tenant con un default: la community non arriva mai al
    // browser, quindi la tabella puo' dire "configurata" e nient'altro.
    let snmpDefaultTenants = [];

    async function loadSnmpDefaults() {
        const res = await apiFetch('/api/settings/snmp-defaults');
        if (!res || !res.ok) return;
        snmpDefaultTenants = (await res.json()).tenants || [];
        renderGroupsTable();
    }

    async function setTenantSnmp(tenant) {
        const L = i18n[currentLang];
        const value = await uiPrompt(L.promptTenantSnmp, '');
        if (value === null) return;               // annullato: non toccare nulla
        const res = await apiFetch('/api/settings/snmp-defaults', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ tenant: tenant, community: value })
        });
        if (res && res.ok) loadSnmpDefaults();
        else await toastApiError(res);
    }

    function renderGroupsTable() {
        const groupBody = document.getElementById('groupsTableBody');
        if (!groupBody) return;
        groupBody.innerHTML = '';
        Object.keys(globalGroups).forEach(g => {
            let desc = globalGroups[g].description || "Tenant";
            if (desc === "Sede Principale predefinita") {
                desc = tr('devDefaultMainTenant');
            } else if (desc.startsWith("Sede secondaria ")) {
                const nm = desc.slice("Sede secondaria ".length);
                desc = (tr('devSecondaryTenant')) + nm;
            }
            const btnText = tr('devIClassFaSolid');
            const renameText = tr('devIClassFaSolid2');
            const renameBtn = `<button type="button" class="btn btn-secondary btn-small" data-action="rename-group" data-g="${escapeHtml(g)}">${renameText}</button>`;

            const hasSnmp = snmpDefaultTenants.includes(g);
            const snmpCell = `<td>
                <span style="font-size:11px; color:${hasSnmp ? 'var(--success)' : 'var(--text-muted)'}; border:1px solid ${hasSnmp ? 'var(--success)' : 'var(--border)'}; border-radius:0; padding:1px 6px;">
                    ${hasSnmp ? (tr('devConfigured'))
                              : (tr('devNotSet'))}</span>
                ${isAdminRole(currentRole)
                    ? `<button type="button" class="btn btn-secondary btn-small" data-action="set-tenant-snmp" data-g="${escapeHtml(g)}">${tr('btnSetTenantSnmp')}</button>`
                    : ''}</td>`;

            groupBody.innerHTML += `<tr>
                <td><strong>${escapeHtml(orgLabel(g))}</strong>${orgLabel(g) !== g ? ` <small style="color:var(--text-muted);">(${escapeHtml(g)})</small>` : ""}</td>
                <td><span style="color:var(--text-muted); font-size:13px;">${escapeHtml(desc)}</span></td>
                ${snmpCell}
                <td>${currentRole === 'viewer'
                    ? '<span style="color:var(--text-muted)">—</span>'
                    : `${canOpenTab('tab-blueprint') ? `<button type="button" class="btn btn-secondary btn-small" data-action="open-blueprint" data-g="${escapeHtml(g)}">${escapeHtml(tr('btnOpenBlueprint'))}</button>` : ''}${renameBtn}<button type="button" class="btn btn-secondary btn-small" data-action="delete-group" data-g="${escapeHtml(g)}" style="color:var(--danger);">${btnText}</button>`}</td>
            </tr>
            <tr class="org-locations"><td colspan="4">${renderOrgLocations(g)}</td></tr>`;
        });
    }

    const LOCATION_ROLE_KEYS = {
        hq: 'locRole_hq', branch: 'locRole_branch', datacenter: 'locRole_datacenter',
        warehouse: 'locRole_warehouse', other: 'locRole_other',
    };

    // The locations of one organization, under its row in the Organizations tab.
    function renderOrgLocations(org) {
        const canEdit = isAdminRole(currentRole);
        const probeName = id => ((_probesCache || []).find(p => p.id === id) || {}).name || id;
        const rows = globalLocations.filter(l => l.org === org).map(l => `<tr>
            <td><strong>${escapeHtml(l.name)}</strong></td>
            <td>${escapeHtml(tr(LOCATION_ROLE_KEYS[l.role] || 'locRole_other'))}</td>
            <td style="font-size:12px;">${(l.subnets || []).map(escapeHtml).join(', ') || '—'}</td>
            <td>${escapeHtml(probeName(l.probe))}</td>
            <td>${l.devices || 0}</td>
            <td style="white-space:nowrap;">${currentRole !== 'viewer' && canOpenTab('tab-import')
                ? `<button type="button" class="inv-icon-btn" data-action="loc-import" data-org="${escapeHtml(l.org)}" data-loc="${escapeHtml(l.id)}" title="${escapeHtml(tr('locImportDevices'))}" aria-label="${escapeHtml(tr('locImportDevices'))}"><i class="fa-solid fa-file-import"></i></button>` : ''}${canEdit
                ? `<button type="button" class="inv-icon-btn" data-action="edit-location" data-loc="${escapeHtml(l.id)}" title="${escapeHtml(tr('btnEditLocation'))}" aria-label="${escapeHtml(tr('btnEditLocation'))}"><i class="fa-solid fa-pen"></i></button>
                   <button type="button" class="inv-icon-btn danger" data-action="delete-location" data-loc="${escapeHtml(l.id)}" title="${escapeHtml(tr('btnDeleteLocation'))}" aria-label="${escapeHtml(tr('btnDeleteLocation'))}"><i class="fa-solid fa-trash-can"></i></button>`
                : ''}</td>
        </tr>`).join('');
        return `<table class="org-loc-table">
            <thead><tr><th>${escapeHtml(tr('thLocation'))}</th><th>${escapeHtml(tr('lblLocationRole'))}</th><th>${escapeHtml(tr('thLocationSubnets'))}</th>
                <th>${escapeHtml(tr('lblLocationProbe'))}</th><th>${escapeHtml(tr('thLocationDevices'))}</th><th></th></tr></thead>
            <tbody>${rows || `<tr><td colspan="6" class="inv-muted">${escapeHtml(tr('noLocations'))}</td></tr>`}</tbody>
        </table>${canEdit ? `<button type="button" class="btn btn-secondary btn-small" data-action="new-location" data-g="${escapeHtml(org)}" style="width:auto; margin-top:6px;"><i class="fa-solid fa-plus"></i> ${escapeHtml(tr('btnNewLocation'))}</button>` : ''}`;
    }

    let editingLocation = null;   // location being edited; null when creating
    let locationModalOrg = '';

    // onCreated(locationId): called after a new location is saved (the wizard
    // selects it).
    let _onLocationCreated = null;
    async function openLocationModal(org, locId, onCreated) {
        const loc = locId ? locationById(locId) : null;
        _onLocationCreated = onCreated || null;
        editingLocation = loc;
        locationModalOrg = loc ? loc.org : org;
        document.getElementById('locationModalTitle').textContent = tr(loc ? 'btnEditLocation' : 'btnNewLocation');
        document.getElementById('locOrgName').textContent = orgLabel(locationModalOrg);
        document.getElementById('locName').value = loc ? loc.name : '';
        document.getElementById('locRole').value = loc ? loc.role : 'branch';
        document.getElementById('locSubnets').value = loc ? (loc.subnets || []).join('\n') : '';
        _probesCache = null;   // a probe created meanwhile must be offered
        const probes = await loadDeviceProbes();
        const current = loc ? loc.probe : 'central';
        document.getElementById('locProbe').innerHTML = probes.map(p =>
            `<option value="${escapeHtml(p.id)}"${p.id === current ? ' selected' : ''}>${escapeHtml(p.name || p.id)}</option>`).join('');
        document.getElementById('locApplyWrap').hidden = !loc;
        document.getElementById('locApplyProbe').checked = false;
        document.getElementById('locSaveError').textContent = '';
        openModal('locationModal');
    }

    async function saveLocation() {
        const body = {
            name: document.getElementById('locName').value.trim(),
            role: document.getElementById('locRole').value,
            subnets: document.getElementById('locSubnets').value.split(/[\s,]+/).filter(Boolean),
            probe: document.getElementById('locProbe').value,
        };
        if (editingLocation) {
            body.id = editingLocation.id;
            body.apply_probe_to_devices = document.getElementById('locApplyProbe').checked;
        } else {
            body.org = locationModalOrg;
        }
        const res = await apiFetch(editingLocation ? '/api/locations/update' : '/api/locations', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
        });
        if (res && res.ok) {
            const created = editingLocation ? null : ((await res.json().catch(() => ({}))).location || null);
            closeModal('locationModal');
            refreshInventory();
            if (created && _onLocationCreated) await _onLocationCreated(created.id);
            return;
        }
        const err = res ? await res.json().catch(() => ({})) : {};
        document.getElementById('locSaveError').textContent = err.detail || tr('uiError');
    }
    window.openNewLocation = (org, onCreated) => openLocationModal(org, null, onCreated);

    async function deleteLocation(locId) {
        const loc = locationById(locId);
        if (!loc || !await uiConfirm(tr('confirmDeleteLocation', { name: loc.name }))) return;
        const res = await apiFetch('/api/locations/delete', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: locId }),
        });
        if (res && res.ok) { refreshInventory(); return; }
        // The server's refusal carries the device count: show it as is.
        const err = res ? await res.json().catch(() => ({})) : {};
        uiAlert(err.detail || tr('uiError'));
    }

    document.getElementById('btnSaveLocation')?.addEventListener('click', saveLocation);

    document.getElementById('groupsTableBody')?.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-action]');
        if (!btn) return;
        const action = btn.dataset.action;
        const g = btn.dataset.g;
        if (action === 'rename-group') renameGroup(g);
        else if (action === 'set-tenant-snmp') setTenantSnmp(g);
        else if (action === 'delete-group') deleteGroup(g);
        else if (action === 'new-location') openLocationModal(g, null);
        else if (action === 'edit-location') openLocationModal('', btn.dataset.loc);
        else if (action === 'delete-location') deleteLocation(btn.dataset.loc);
        else if (action === 'loc-import') window.openAddDevices({ src: 'csv', group: btn.dataset.org, location: btn.dataset.loc });
        else if (action === 'open-blueprint') { window.bpPendingOrg = g; switchTab('tab-blueprint'); }
    });

    // KPI row sopra la tabella inventario: stessa mappatura stato->led usata per le righe della tabella.
    // A bastion-probe device has no ICMP, but the SSH triage does reach it through
    // the bastion and its outcome is persisted (detected_versions, written by
    // update_version_inventory). So "not measurable" applies only until that
    // outcome exists: showing the em dash regardless threw the triage result
    // away on every re-render, and the ONLINE the triage had just painted
    // vanished as soon as the user left the tab and came back.
    function jumpStatusIsUnmeasurable(d) {
        if (d.icmp_reachable !== false) return false;
        const st = (scanOf(d) || {}).status;
        return !st || st === 'unknown';
    }

    // One bucket per device, shared by the tab counts, the tab filter and the row pill.
    function inventoryStatusBucket(d) {
        // A manual device is never probed: "not measurable", never offline.
        if (d.manual) return 'unknown';
        // Bastion probe: same "not measurable" bucket as the row's pill (icmp_reachable is
        // set per-device by /api/local-devices). Without this a bastion-probe device never
        // triaged falls into offline and the "Offline: N" tab contradicts the row.
        if (jumpStatusIsUnmeasurable(d)) return 'unknown';
        const st = (scanOf(d) || {}).status;
        // Never scanned: nothing was measured, so nothing is down.
        if (!st) return 'unknown';
        return ['online', 'auth_failed', 'unknown'].includes(st) ? st : 'offline';
    }

    // Counts follow the tenant select (like the rows), not the search box.
    function updateInventoryKpis(selectedGroup) {
        const counts = { online: 0, offline: 0, auth_failed: 0, unknown: 0 };
        const pool = (globalDevices || []).filter(d => selectedGroup === 'all' || d.Group === selectedGroup);
        pool.forEach(d => { counts[inventoryStatusBucket(d)]++; });
        const setText = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
        setText('invKpiAll', pool.length);
        setText('invKpiOnline', counts.online);
        setText('invKpiOffline', counts.offline);
        setText('invKpiAuthFailed', counts.auth_failed);
        setText('invKpiUnknown', counts.unknown);
    }

    // Status tab filter and bulk selection. Both survive re-renders; the
    // selection is pruned to devices that still exist.
    let invStatusFilter = 'all';
    // Keyed by tenant + IP: two tenants may own the same address, and the
    // lifecycle actions (decommission, reactivate, delete) act on one of them.
    const selectedDevices = new Set();
    const selKey = d => JSON.stringify([d.Group || '', d.IP]);
    const selectedPairs = () => [...selectedDevices].map(k => {
        const [tenant, ip] = JSON.parse(k);
        return { tenant, ip };
    });
    let _decomCache = null;  // GET /api/devices/decommissioned; null = not loaded yet

    async function loadDecommissioned() {
        const res = await apiFetch('/api/devices/decommissioned');
        _decomCache = (res && res.ok) ? (await res.json()).devices : [];
    }

    function syncInventorySelection() {
        const decom = invStatusFilter === 'decommissioned';
        const pool = decom ? (_decomCache || []) : (globalDevices || []);
        const known = new Set(pool.map(selKey));
        selectedDevices.forEach(k => { if (!known.has(k)) selectedDevices.delete(k); });
        ['btnSelTriage', 'btnSelPing', 'btnSelCommands', 'btnSelDecommission'].forEach(id => {
            const b = document.getElementById(id);
            if (b) b.hidden = decom;
        });
        const re = document.getElementById('btnSelReactivate');
        if (re) re.hidden = !decom;
        const bar = document.getElementById('invSelectionBar');
        if (bar) bar.hidden = selectedDevices.size === 0;
        const count = document.getElementById('invSelectionCount');
        if (count) count.textContent = tr('invSelectedCount', { n: selectedDevices.size });
        const all = /** @type {HTMLInputElement|null} */ (document.getElementById('invSelectAll'));
        const boxes = Array.from(document.querySelectorAll('#deviceTableBody input[data-action="select-device"]'));
        if (all) {
            const on = boxes.filter(b => /** @type {HTMLInputElement} */ (b).checked).length;
            all.checked = boxes.length > 0 && on === boxes.length;
            all.indeterminate = on > 0 && on < boxes.length;
        }
    }

    function openDeviceFacet(facet, ip) {
        const tabMap = { fortigate: 'tab-fortigate', wlc: 'tab-wlc', redundancy: 'tab-redundancy' };
        const tabId = tabMap[facet];
        if (!tabId) return;
        switchTab(tabId);
        // Pre-select the device after the tab's lazy module has loaded.
        setTimeout(() => {
            const selMap = { fortigate: 'fgtTargetSelect', wlc: 'wlcTargetSelect' };
            const selId = selMap[facet];
            if (selId) {
                const sel = document.getElementById(selId);
                if (sel instanceof HTMLSelectElement) {
                    sel.value = ip;
                    sel.dispatchEvent(new Event('change', { bubbles: true }));
                }
            }
        }, 200);
    }

    function _renderDeviceChips(d) {
        const v = (d.Vendor || '').toLowerCase();
        const L = i18n[currentLang] || {};
        if (!v) return '<span style="color:var(--text-muted)">—</span>';
        const chips = [];
        if (v === 'fortinet') {
            chips.push(`<button class="chip" data-action="open-facet" data-facet="fortigate" data-ip="${escapeHtml(d.IP)}" style="font-size:11px; padding:2px 8px; cursor:pointer; border:1px solid var(--border); border-radius:0; background:var(--surface-3); color:var(--text); font-family:inherit;">FortiGate</button>`);
            chips.push(`<button class="chip" data-action="open-facet" data-facet="redundancy" data-ip="${escapeHtml(d.IP)}" style="font-size:11px; padding:2px 8px; cursor:pointer; border:1px solid var(--border); border-radius:0; background:var(--surface-3); color:var(--text); font-family:inherit;">HA</button>`);
        }
        if (v === 'cisco_wlc' || v === 'cisco_9800') {
            chips.push(`<button class="chip" data-action="open-facet" data-facet="wlc" data-ip="${escapeHtml(d.IP)}" style="font-size:11px; padding:2px 8px; cursor:pointer; border:1px solid var(--border); border-radius:0; background:var(--surface-3); color:var(--text); font-family:inherit;">WLC</button>`);
        }
        return chips.length ? chips.join(' ') : '<span style="color:var(--text-muted)">—</span>';
    }

    // Decommissioned rows: no live status, no row actions, only what the
    // lifecycle bar needs (selection) and who parked the device and when.
    function renderDecommissionedRows(devBody, selectedGroup, term, isViewer) {
        (_decomCache || []).forEach(d => {
            if (selectedGroup !== 'all' && d.Group !== selectedGroup) return;
            if (term && ![d.IP, d.Hostname, d.Vendor, d.Group, locationLabel(d.Location), d.Probe, d['Decommissioned By']]
                .some(x => (x || '').toString().toLowerCase().includes(term))) return;
            const key = selKey(d);
            const selected = selectedDevices.has(key);
            const when = d.Decommissioned ? new Date(d.Decommissioned).toLocaleDateString() : '—';
            const by = tr('invDecomBy', { date: when, user: d['Decommissioned By'] || '—' });
            devBody.insertAdjacentHTML('beforeend', `<tr class="inv-decommissioned${selected ? ' is-selected' : ''}">
                ${isViewer ? '' : `<td class="inv-check"><input type="checkbox" data-action="select-device" data-key="${escapeHtml(key)}"
                    ${selected ? 'checked' : ''} aria-label="${escapeHtml(tr('ariaSelectDevice', { ip: d.IP }))}"></td>`}
                <td><span class="status" title="${escapeHtml(by)}">${escapeHtml(tr('invDecomStatus'))}</span></td>
                <td><div class="inv-host">
                    <span class="inv-host-name">${d.Hostname ? escapeHtml(d.Hostname) : '<span class="inv-muted">—</span>'}</span>
                    <span class="inv-host-where">${escapeHtml(orgLabel(d.Group))} · ${escapeHtml(locationLabel(d.Location))} · ${escapeHtml(d.Probe || 'central')}</span>
                </div></td>
                <td><strong>${escapeHtml(d.IP)}</strong></td>
                <td>${escapeHtml((d.Vendor || '').toUpperCase())}</td>
                <td><span class="inv-muted">${escapeHtml(by)}</span></td>
                <td><span class="inv-muted">—</span></td>
            </tr>`);
        });
        if (!devBody.children.length) {
            devBody.innerHTML = `<tr><td colspan="${isViewer ? 6 : 7}" class="inv-muted" style="text-align:center; padding:32px;">${escapeHtml(tr('invDecomEmpty'))}</td></tr>`;
        }
    }

    function renderDeviceTable() {
        const filterSelect  = document.getElementById('filterGroupSelect');
        const selectedGroup = filterSelect ? filterSelect.value : 'all';
        updateInventoryKpis(selectedGroup);

        // The Probe column needs the probe list, and every caller of this
        // function is synchronous. Fetch it once in the background and repaint
        // when it lands; until then each row offers only its own probe, so the
        // table is never blocked on the request.
        if (_probesCache === null) loadDeviceProbes().then(renderDeviceTable);
        if (_decomCache === null) loadDecommissioned().then(renderDeviceTable);
        const decomCount = document.getElementById('invKpiDecommissioned');
        if (decomCount) decomCount.textContent = _decomCache
            ? String(_decomCache.filter(d => selectedGroup === 'all' || d.Group === selectedGroup).length) : '—';

        const devBody = document.getElementById('deviceTableBody');
        if (!devBody) return;

        const term = (document.getElementById('deviceSearch')?.value || '').trim().toLowerCase();
        const isViewer = currentRole === 'viewer';

        devBody.innerHTML = '';
        if (invStatusFilter === 'decommissioned') {
            renderDecommissionedRows(devBody, selectedGroup, term, isViewer);
            syncInventorySelection();
            return;
        }
        // Written once at the end: innerHTML += per row re-parses every previous
        // row, and a thousand devices froze the page.
        const rows = [];
        globalDevices.forEach(d => {
            if (selectedGroup !== 'all' && d.Group !== selectedGroup) return;
            const bucket = inventoryStatusBucket(d);
            if (invStatusFilter !== 'all' && bucket !== invStatusFilter) return;

            const scan = scanOf(d) || { version: tr('devNotScanned'), status: "unknown" };

            // Barra di ricerca: filtra su IP, hostname, vendor, gruppo, versione, stato
            if (term) {
                const haystack = [d.IP, d.Hostname, d.Vendor, d.Group, locationLabel(d.Location), d.Probe, scan.version, scan.status]
                    .map(x => (x || '').toString().toLowerCase()).join(' ');
                if (!haystack.includes(term)) return;
            }

            // Bastion probe: ICMP cannot cross the bastion tunnel, so "offline" there would
            // be a ping that never ran, not a real down: the bucket says "not measurable".
            const neverScanned = !d.manual && !(scanOf(d) || {}).status;
            const info = homeStatusInfo(d.manual ? 'manual' : neverScanned && bucket === 'unknown' ? 'never' : bucket);
            const pillTitle = d.manual
                ? tr('devConfigOf', { date: d.backup_ts ? new Date(d.backup_ts * 1000).toLocaleDateString() : '—' })
                : (bucket === 'unknown' && !neverScanned ? tr('jumpLimitsPing') : '');
            const statusLabel = tr(info.key);
            const selected = selectedDevices.has(selKey(d));
            const ipAttr = escapeHtml(d.IP);

            const probeOptions = (current) => (_probesCache || []).map(st => {
                const mode = st.mode === 'jump' ? ' [bastion]' : (st.mode === 'agent' ? ' [agent]' : '');
                return `<option value="${escapeHtml(st.id)}" ${st.id === current ? 'selected' : ''}>${
                    escapeHtml(st.name || st.id)}${escapeHtml(mode)}</option>`;
            }).join('') || `<option value="${escapeHtml(current)}" selected>${escapeHtml(current)}</option>`;

            // Every location in scope, grouped by organization: picking one in
            // another organization moves the device there too.
            const locationOptions = (d.Location && locationById(d.Location) ? ''
                : `<option value="" selected>${escapeHtml(tr('optNoLocation'))}</option>`)
                + locationOptionsHtml(d.Location || '', null);
            const safeIp = d.IP.replace(/\./g, "_");

            let versionText = scan.version;
            if (currentLang === 'en') {
                if (versionText === 'Non Scansionato') versionText = 'Not Scanned';
                if (versionText === 'Non Rilevata') versionText = 'Not Detected';
            }

            // Organization · location · probe under the hostname: plain text for
            // a viewer, inline selects for whoever may move the device.
            const where = isViewer
                ? `<span id="badge_${safeIp}">${escapeHtml(orgLabel(d.Group))}</span><span aria-hidden="true">·</span><span>${escapeHtml(locationLabel(d.Location))}</span><span aria-hidden="true">·</span><span>${escapeHtml(d.Probe || 'central')}</span>`
                : `<span id="badge_${safeIp}">${escapeHtml(orgLabel(d.Group))}</span>
                   <span aria-hidden="true">·</span>
                   <select id="grpsel_${safeIp}" class="inv-inline-select" data-action="reassign-device" data-ip="${ipAttr}"
                      title="${tr('devMoveToAnotherLocation')}" aria-label="${tr('devMoveToAnotherLocation')}">${locationOptions}</select>
                   <span aria-hidden="true">·</span>
                   <select class="inv-inline-select" data-action="reassign-device-probe" data-ip="${ipAttr}"
                      title="${tr('devMoveToAnotherProbe')}" aria-label="${tr('devMoveToAnotherProbe')}">${probeOptions(d.Probe || 'central')}</select>`;

            const iconBtn = (action, icon, title, extra = '') =>
                `<button type="button" class="inv-icon-btn${extra}" data-action="${action}" data-ip="${ipAttr}" title="${escapeHtml(title)}" aria-label="${escapeHtml(`${title} ${d.Hostname || d.IP}`)}"><i class="fa-solid ${icon}"></i></button>`;

            rows.push(`<tr class="${selected ? 'is-selected' : ''}" data-tenant="${escapeHtml(d.Group || '')}">
                ${isViewer ? '' : `<td class="inv-check"><input type="checkbox" data-action="select-device" data-ip="${ipAttr}" data-key="${escapeHtml(selKey(d))}" ${selected ? 'checked' : ''}
                    aria-label="${escapeHtml(tr('ariaSelectDevice', { ip: d.IP }))}"></td>`}
                <td data-sort-value="${bucket}">
                  <span class="status ${info.cls}"${pillTitle ? ` title="${escapeHtml(pillTitle)}"` : ''}><span class="led ${info.led}"></span>${escapeHtml(statusLabel)}</span>
                </td>
                <td data-sort-value="${escapeHtml(d.Hostname || '')}">
                  <div class="inv-host">
                    <span class="inv-host-name">${d.Hostname ? escapeHtml(d.Hostname) : '<span class="inv-muted">—</span>'}${
                      nameTwins(d.IP).length ? `<button type="button" class="inv-twin" data-action="open-name-twins" data-ip="${ipAttr}"
                        title="${escapeHtml(tr('twinBadgeTitle', { list: nameTwins(d.IP).map(t => `${t.IP} (${locationLabel(t.Location)})`).join(', ') }))}"><i class="fa-solid fa-clone" aria-hidden="true"></i> ${
                        escapeHtml(tr('twinBadge'))}</button>` : ''}${isViewer ? '' : `
                      <button type="button" class="inv-rename" data-action="rename-device" data-ip="${ipAttr}" title="${tr('uiRenameDevice')}" aria-label="${escapeHtml(`${tr('uiRenameDevice')} ${d.Hostname || d.IP}`)}"><i class="fa-solid fa-pen"></i></button>`}</span>
                    <span class="inv-host-where">${where}</span>
                  </div>
                </td>
                <td data-sort-value="${ipAttr}"><strong>${ipAttr}</strong></td>
                <td>
                  <div class="inv-vendor">
                    ${d.Vendor
                        ? `<span>${escapeHtml(d.Vendor.toUpperCase())}</span>`
                        : `<span class="inv-vendor-missing" title="${escapeHtml(tr('devNoVendorSetBackup'))}">${escapeHtml(tr('devNotSet2'))}</span>`}
                    <code>${escapeHtml(versionText)}</code>
                  </div>
                </td>
                <td style="white-space:nowrap;">${_renderDeviceChips(d)}</td>
                <td><div class="inv-row-actions">
                    ${isViewer ? '<span class="inv-muted">—</span>' : (d.manual ? [
                        // No ping/triage/CLI/edit: nothing connects to it, and the
                        // edit form has no 'manual' transport to save back.
                        iconBtn('upload-manual-config', 'fa-file-arrow-up', tr('devUploadConfig')),
                        iconBtn('download-backup', 'fa-download', tr('devDownloadBackup')),
                        iconBtn('ot-vault', 'fa-vault', tr('devOtVault')),
                        iconBtn('delete-device', 'fa-trash-can', tr('uiDelete'), ' danger'),
                    ] : [
                        iconBtn('ping-device', 'fa-wifi', tr('devPingDevice')),
                        iconBtn('triage-device', 'fa-bolt-lightning', tr('devTriageDevice')),
                        iconBtn('open-cli', 'fa-terminal', 'CLI'),
                        iconBtn('edit-device', 'fa-pen', tr('devEditDevice')),
                        iconBtn('download-backup', 'fa-download', tr('devDownloadBackup')),
                        iconBtn('ot-vault', 'fa-vault', tr('devOtVault')),
                        iconBtn('delete-device', 'fa-trash-can', tr('uiDelete'), ' danger'),
                    ]).join('')}
                </div></td>
            </tr>`);
        });
        devBody.innerHTML = rows.join('');

        // Stato vuoto: guida l'utente invece di mostrare una tabella nuda
        if (!devBody.children.length) {
            const msg = globalDevices.length === 0
                ? tr('emptyInventory')
                : tr('emptyInventoryFiltered');
            devBody.innerHTML = `<tr><td colspan="${isViewer ? 6 : 7}" style="text-align:center; padding:32px; color:var(--text-muted); font-size:13px;">
                <i class="fa-solid fa-circle-info" style="margin-right:6px;"></i>${msg}
            </td></tr>`;
        }
        syncInventorySelection();
    }

    document.getElementById('deviceTableBody')?.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-action]');
        if (!btn) return;
        const action = btn.dataset.action;
        const ip = btn.dataset.ip;
        // Two organizations may own the same IP: the row says which one.
        const tenant = btn.closest('tr')?.dataset.tenant;
        if (action === 'open-cli') openCliModal(ip, tenant);
        else if (action === 'edit-device') editDevice(ip, tenant);
        else if (action === 'delete-device') deleteDevice(ip, tenant);
        else if (action === 'ping-device') pingSingleDevice(ip, btn, tenant);
        else if (action === 'triage-device') triageSingleDevice(ip, btn, tenant);
        else if (action === 'rename-device') renameDevice(ip, tenant);
        else if (action === 'open-name-twins') openNameTwins(ip);
        else if (action === 'download-backup') downloadBackup(ip, tenant);
        else if (action === 'ot-vault') openOtVault(ip, tenant);
        else if (action === 'upload-manual-config') window.openManualConfigWizard(ip, tenant);
        else if (action === 'open-facet') openDeviceFacet(btn.dataset.facet, ip);
    });

    document.getElementById('deviceTableBody')?.addEventListener('change', (e) => {
        const probeSel = e.target.closest('select[data-action="reassign-device-probe"]');
        if (probeSel && probeSel.dataset.ip) {
            reassignDeviceProbe(probeSel.dataset.ip, probeSel.value, probeSel, probeSel.closest('tr')?.dataset.tenant);
            return;
        }
        const sel = e.target.closest('select[data-action="reassign-device"]');
        if (sel && sel.dataset.ip) {
            reassignDevice(sel.dataset.ip, sel.value, sel, sel.closest('tr')?.dataset.tenant);
        }
    });

    // --- DEVICE CRUD ---

    document.getElementById('devProfile').addEventListener('change', (e) => {
        document.getElementById('customCredsForm').style.display = e.target.value === 'custom' ? 'block' : 'none';
    });

    // "+" beside the form's tenant: create it and pick it here.
    document.getElementById('btnInlineNewTenant').addEventListener('click', () => openNewTenant(async (name) => {
        document.getElementById('devGroupSelect').value = name;
        populateDevLocationOptions('');
        await refreshIdentityOptions();
    }));

    // Validazione IP inline + hint duplicato con link rapido a modifica.
    document.getElementById('devIp').addEventListener('input', () => {
        const v = document.getElementById('devIp').value.trim();
        const hint = document.getElementById('devIpHint');
        const ipRe = /^(\d{1,3}\.){3}\d{1,3}$/;
        if (!v) { hint.style.display = 'none'; return; }
        if (!ipRe.test(v) || v.split('.').some(o => +o > 255)) {
            hint.style.display = 'block'; hint.style.color = 'var(--danger)';
            hint.innerHTML = tr('hintIpInvalid');
            return;
        }
        const existing = (globalDevices || []).find(d => d.IP === v);
        if (existing && !editingDeviceIp) {
            hint.style.display = 'block'; hint.style.color = 'var(--warning)';
            hint.innerHTML = `${tr('hintIpExists')} <a href="#" data-action="edit-device-hint" data-ip="${escapeHtml(v)}">${tr('hintIpEditLink')}</a>`;
        } else { hint.style.display = 'none'; }
    });

    document.getElementById('devIpHint')?.addEventListener('click', (e) => {
        const a = e.target.closest('[data-action="edit-device-hint"]');
        if (a && a.dataset.ip) {
            e.preventDefault();
            editDevice(a.dataset.ip);
        }
    });

    // devGroupSelect change listener + IDENTITIES CRUD (renderIdentitiesPanel/
    // editIdentity/deleteIdentity/btnNewIdentity/btnCancelIdentity/btnSaveIdentity):
    // MOVED to static/js/provisioning.js.
    // refreshIdentityOptions/renderIdentitiesPanel: MOVED to static/js/core.js
    // (shared with editDevice below and with the Groups tab's btnCreateGroup handler).

    // §11.6: gestione trasporti per-device (checkbox + porta per protocollo).
    const TRANSPORT_PROTOS = ['ssh', 'telnet', 'netconf', 'restconf', 'tcp', 'udp'];
    const TRANSPORT_LABELS = { ssh: 'SSH', telnet: 'Telnet', netconf: 'NETCONF', restconf: 'RESTCONF', tcp: 'TCP', udp: 'UDP' };
    const _trCap = (p) => p.charAt(0).toUpperCase() + p.slice(1);

    function updateTelnetWarn() {
        const on = document.getElementById('trTelnetEnabled').checked;
        document.getElementById('trTelnetWarn').style.display = on ? 'block' : 'none';
    }

    // Riepilogo mostrato nel <summary> del pannello collassabile #devTransports
    // (es. "SSH:22, NETCONF:830"), tenuto allineato ad ogni modifica di
    // checkbox/porta. Nessun data-i18n qui dentro: i nomi dei protocolli non
    // si traducono, quindi changeLanguage() non deve toccare questo nodo.
    function updateTransportsSummary() {
        const parts = [];
        for (const p of TRANSPORT_PROTOS) {
            if (!document.getElementById('tr' + _trCap(p) + 'Enabled').checked) continue;
            const port = document.getElementById('tr' + _trCap(p) + 'Port').value.trim();
            parts.push(TRANSPORT_LABELS[p] + (port ? ':' + port : ''));
        }
        document.getElementById('devTransportsSummary').textContent =
            parts.length ? parts.join(', ') : tr('lblTransportsNone');
    }

    document.getElementById('trTelnetEnabled').addEventListener('change', updateTelnetWarn);
    for (const p of TRANSPORT_PROTOS) {
        document.getElementById('tr' + _trCap(p) + 'Enabled').addEventListener('change', updateTransportsSummary);
        document.getElementById('tr' + _trCap(p) + 'Port').addEventListener('input', updateTransportsSummary);
    }

    // Legge il form in una mappa {protocollo: porta|null} coi soli protocolli abilitati.
    function readTransportsForm() {
        const out = {};
        for (const p of TRANSPORT_PROTOS) {
            if (!document.getElementById('tr' + _trCap(p) + 'Enabled').checked) continue;
            const raw = document.getElementById('tr' + _trCap(p) + 'Port').value.trim();
            out[p] = raw ? (parseInt(raw, 10) || null) : null;
        }
        return out;
    }

    // Popola il form dai trasporti del device (mappa {proto: porta|null}).
    // Assenza => default ssh-only sulla porta indicata.
    function setTransportsForm(transports, fallbackSshPort) {
        let map = transports;
        if (!map || typeof map !== 'object' || !Object.keys(map).length) {
            map = { ssh: parseInt(fallbackSshPort, 10) || 22 };
        }
        // tcp/udp non hanno una porta di default: l'utente deve inserirla.
        const defaults = { ssh: 22, telnet: 23, netconf: 830, restconf: 443 };
        for (const p of TRANSPORT_PROTOS) {
            const enabled = Object.prototype.hasOwnProperty.call(map, p);
            document.getElementById('tr' + _trCap(p) + 'Enabled').checked = enabled;
            document.getElementById('tr' + _trCap(p) + 'Port').value =
                (enabled && map[p]) ? map[p] : (defaults[p] ?? '');
        }
        updateTelnetWarn();
        updateTransportsSummary();
        // Auto-espandi il pannello se il device non usa i default (solo SSH:22):
        // mai nascondere uno stato non-standard all'utente.
        const isDefaultState = document.getElementById('trSshEnabled').checked
            && document.getElementById('trSshPort').value === '22'
            && !document.getElementById('trTelnetEnabled').checked
            && !document.getElementById('trNetconfEnabled').checked
            && !document.getElementById('trRestconfEnabled').checked;
        document.getElementById('devTransports').open = !isDefaultState;
    }

    // Status line under the form: replaces the alert() pop-ups.
    function setDevFormStatus(state, text) {
        const box = document.getElementById('devFormStatus');
        if (!box) return;
        box.hidden = !state;
        if (!state) return;
        box.dataset.state = state;
        box.textContent = text;
    }

    function deviceFormPayload() {
        const probeSel = document.getElementById('devProbeSelect');
        const purdueSel = document.getElementById('devPurdueLevel');
        const critSel = document.getElementById('devProcessCriticality');
        const maintInput = document.getElementById('devMaintenanceWindow');
        const payload = {
            ip: document.getElementById('devIp').value.trim(),
            vendor: document.getElementById('devVendor').value,
            profile: document.getElementById('devProfile').value,
            username: document.getElementById('devUser').value,
            password: document.getElementById('devPass').value,
            enable_secret: document.getElementById('devSecret').value,
            group: document.getElementById('devGroupSelect').value,
            location: document.getElementById('devLocationSelect').value,
            probe: (probeSel && probeSel.value) ? probeSel.value : 'central',
            purdue_level: purdueSel ? purdueSel.value : '',
            process_criticality: critSel ? critSel.value : '',
            maintenance_window: maintInput ? maintInput.value.trim() : '',
            service_ports: document.getElementById('devServicePorts').value.trim(),
            transports: readTransportsForm()
        };

        // La community non viene mai rimandata indietro dal server: campo vuoto
        // significa "lasciala com'è", non "cancellala". Per rimuoverla serve la
        // spunta esplicita, così un salvataggio distratto non spegne il polling.
        const snmp = document.getElementById('devSnmp');
        const snmpClear = document.getElementById('devSnmpClear');
        if (snmpClear && snmpClear.checked) payload.snmp_community = '';
        else if (snmp && snmp.value) payload.snmp_community = snmp.value;
        const snmpDisabled = document.getElementById('devSnmpDisabled');
        if (snmpDisabled) payload.snmp_disabled = snmpDisabled.checked;
        return payload;
    }

    document.getElementById('btnVerifyDevice')?.addEventListener('click', async () => {
        const payload = deviceFormPayload();
        if (!payload.ip) { setDevFormStatus('error', tr('alertEnterIp')); return; }
        // The probe dials from the central server (see /api/verify-device).
        if (payload.probe !== 'central') { setDevFormStatus('info', tr('devVerifyProbe')); return; }
        const btn = document.getElementById('btnVerifyDevice');
        btn.disabled = true;
        setDevFormStatus('info', tr('devVerifyRunning', { ip: payload.ip }));
        try {
            const res = await apiFetch('/api/verify-device', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
            });
            if (!res) return;
            const data = await res.json().catch(() => ({}));
            if (!res.ok) setDevFormStatus('error', tr('devVerifyFail', { err: data.detail || res.status }));
            else if (data.ok && payload.vendor === 'auto' && data.vendor) {
                // The detected vendor replaces "auto", so Save stores a real one.
                const sel = document.getElementById('devVendor');
                sel.value = data.vendor;
                sel.dispatchEvent(new Event('change'));
                setDevFormStatus('ok', tr('devVerifyOkVendor', { host: data.hostname || payload.ip, vendor: data.vendor.toUpperCase() }));
            }
            else if (data.ok) setDevFormStatus('ok', tr('devVerifyOk', { host: data.hostname || payload.ip }));
            else setDevFormStatus('error', tr('devVerifyFail', { err: data.error || '' }));
        } finally {
            btn.disabled = false;
        }
    });

    document.getElementById('btnSaveDevice').addEventListener('click', async () => {
        const payload = deviceFormPayload();
        if (!payload.ip) { setDevFormStatus('error', tr('alertEnterIp')); return; }
        if (!payload.location) { setDevFormStatus('error', tr('alertSelectLocation')); return; }
        if (payload.vendor === 'auto') { setDevFormStatus('error', tr('devVendorAutoSave')); return; }

        // In modifica i campi credenziali vuoti significano "invariate":
        // add_or_update_device preserva quelle già salvate. Si compilano solo
        // per cambiarle.
        const res = await apiFetch('/api/add-device', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(payload)
        });
        if(res && res.ok) {
            closeModal('deviceFormSheet');
            showToast(tr('devSavedMsg', { ip: payload.ip }), 'success');
            refreshInventory();
        } else if (res) {
            const err = await res.json().catch(() => ({}));
            setDevFormStatus('error', `${tr('alertFirstSetupError')}${err.detail || tr('alertSaveDeviceError')}`);
        }
    });

    // The form in "add" mode, optionally prefilled by the wizard's
    // "full form" link: { group, location, ip }.
    async function openDeviceForm(prefill = {}) {
        await loadDeviceForm();
        resetDeviceForm();
        const groupSel = document.getElementById('devGroupSelect');
        if (prefill.group && prefill.group in globalGroups && groupSel.value !== prefill.group) {
            groupSel.value = prefill.group;
            populateDevLocationOptions('');
            await refreshIdentityOptions();
        }
        if (prefill.location) {
            populateDevLocationOptions(prefill.location);
            document.getElementById('devLocationSelect').dispatchEvent(new Event('change'));
        }
        if (prefill.ip) document.getElementById('devIp').value = prefill.ip;
        openModal('deviceFormSheet');
        document.getElementById('devIp').focus();
    }
    window.openDeviceForm = openDeviceForm;

    // Pre-compila il form di provisioning con i dati del dispositivo esistente
    // per la modifica (§11.5b). Password/secret restano vuoti perché il server
    // non li restituisce mai: lasciarli vuoti ora vuol dire "invariate", si
    // compilano solo per cambiarle. Stessa regola della community SNMP.
    // tenant omitted: the first device with that IP, for callers that only know the IP.
    const findDevice = (ip, tenant) => globalDevices.find(d =>
        d.IP === ip && (tenant === undefined || (d.Group || '') === tenant));

    async function editDevice(ip, tenant) {
        const dev = findDevice(ip, tenant);
        if (!dev) return;
        // Selects first: refilling them afterwards would reset tenant/profile.
        await loadDeviceForm();
        editingDeviceIp = ip;

        document.getElementById('devGroupSelect').value = dev.Group || '';
        populateDevLocationOptions(dev.Location || '');
        const probeSel = document.getElementById('devProbeSelect');
        if (probeSel) {
            if (typeof populateProbeOptions === 'function') {
                await populateProbeOptions(dev.Probe || 'central');
            } else {
                probeSel.value = dev.Probe || 'central';
            }
        }
        const ipInput = document.getElementById('devIp');
        ipInput.value = dev.IP;
        ipInput.readOnly = true;
        ipInput.style.opacity = '0.7';
        let devTransports = null;
        try { devTransports = dev.Transports ? JSON.parse(dev.Transports) : null; } catch (e) { devTransports = null; }
        setTransportsForm(devTransports, dev['SSH Port']);
        // A vendor no longer in the list would leave the field empty, and saving
        // would drop it: keep it as its own entry.
        const vendorSel = /** @type {HTMLSelectElement} */ (document.getElementById('devVendor'));
        const vendor = (dev.Vendor || '').toLowerCase();
        if (vendor && ![...vendorSel.options].some(o => o.value === vendor)) vendorSel.add(new Option(vendor, vendor));
        vendorSel.value = vendor;
        const purdueSelEdit = document.getElementById('devPurdueLevel');
        if (purdueSelEdit) purdueSelEdit.value = dev['Purdue Level'] || '';
        const critSelEdit = document.getElementById('devProcessCriticality');
        if (critSelEdit) critSelEdit.value = dev['Process Criticality'] || '';
        const maintEdit = document.getElementById('devMaintenanceWindow');
        if (maintEdit) maintEdit.value = dev['Maintenance Window'] || '';
        document.getElementById('devServicePorts').value = (dev['Service Ports'] || '').replace(/,/g, ', ');
        updateDevSecretField();
        // Il segreto non torna dal server: il placeholder dice solo SE c'è.
        document.getElementById('devSnmp').value = '';
        document.getElementById('devSnmp').placeholder = dev.snmp_inherited
            ? tr('hintSnmpInherited')
            : (dev.snmp_enabled
                ? (tr('devConfiguredLeaveBlankTo'))
                : '—');
        document.getElementById('devSnmpClear').checked = false;
        const dsd = document.getElementById('devSnmpDisabled');
        if (dsd) dsd.checked = !!dev['SNMP Disabled'];

        // loadDeviceForm() loaded the identities of the previous tenant, and
        // setting devGroupSelect above fires no 'change': reload them for the
        // device's own tenant.
        const profileIsIdentity = (dev.Profile || '').startsWith('identity:');
        // Il profilo desiderato va esplicitato come "preserve": 'default' non
        // può contare sul valore residuo della select (potrebbe restare
        // 'custom' da una modifica precedente), quindi si passa sempre un
        // valore concreto invece di fare affidamento sul fallback di keep.
        const desiredProfile = profileIsIdentity ? dev.Profile
            : (dev.Profile === 'custom' ? 'custom' : 'default');
        await refreshIdentityOptions(desiredProfile);
        document.getElementById('customCredsForm').style.display =
            document.getElementById('devProfile').value === 'custom' ? 'block' : 'none';
        document.getElementById('devUser').value = dev.Username || '';
        // Il server non restituisce mai password e secret: il placeholder dice
        // che restano quelle salvate, come già fa la community SNMP.
        const keepPh = tr('devUnchangedFillInOnly');
        for (const id of ['devPass', 'devSecret']) {
            const el = document.getElementById(id);
            el.value = '';
            el.placeholder = keepPh;
        }

        document.getElementById('devFormTitle').innerHTML = tr('titleEditDevice');
        document.getElementById('devEditNotice').style.display = 'block';
        document.getElementById('devSnmpClearRow').hidden = false;
        setDevFormStatus(null);
        document.getElementById('btnSaveDevice').innerHTML = tr('btnUpdateDevice');
        openModal('deviceFormSheet');
    }

    // Riporta il form di provisioning in modalità "aggiunta" (§11.5b).
    function resetDeviceForm() {
        editingDeviceIp = null;
        const ipInput = document.getElementById('devIp');
        ipInput.value = '';
        ipInput.readOnly = false;
        ipInput.style.opacity = '';
        document.getElementById('devProfile').value = 'default';
        populateDevLocationOptions('');
        const probeSelReset = document.getElementById('devProbeSelect');
        if (probeSelReset) probeSelReset.value = 'central';
        const purdueSelReset = document.getElementById('devPurdueLevel');
        if (purdueSelReset) purdueSelReset.value = '';
        const critSelReset = document.getElementById('devProcessCriticality');
        if (critSelReset) critSelReset.value = '';
        const maintReset = document.getElementById('devMaintenanceWindow');
        if (maintReset) maintReset.value = '';
        document.getElementById('devServicePorts').value = '';
        setTransportsForm(null, 22);
        document.getElementById('customCredsForm').style.display = 'none';
        document.getElementById('devUser').value = '';
        for (const id of ['devPass', 'devSecret']) {
            const el = document.getElementById(id);
            el.value = '';
            el.placeholder = '';
        }
        document.getElementById('devSnmp').value = '';
        document.getElementById('devSnmp').placeholder = '—';
        document.getElementById('devSnmpClear').checked = false;
        document.getElementById('devSnmpClearRow').hidden = true;
        setDevFormStatus(null);
        const dsdReset = document.getElementById('devSnmpDisabled');
        if (dsdReset) dsdReset.checked = false;
        document.getElementById('devFormTitle').innerHTML = tr('titleProvisioning');
        document.getElementById('devEditNotice').style.display = 'none';
        document.getElementById('btnSaveDevice').innerHTML = tr('btnSaveDevice');
    }

    const LIFECYCLE = {
        decommission: { title: 'invBulkDecomTitle', text: 'invBulkDecomText', confirm: 'invBulkDecomConfirm' },
        reactivate: { title: 'invBulkReactTitle', text: 'invBulkReactText', confirm: 'invBulkReactConfirm' },
        delete: { title: 'invBulkDelTitle', text: 'invBulkDelText', confirm: 'invBulkDelConfirm' },
    };
    let _lifecycleAction = null;
    const _el = id => /** @type {HTMLElement} */ (document.getElementById(id));

    function openLifecycleModal(action) {
        if (!selectedDevices.size) return;
        _lifecycleAction = action;
        const m = LIFECYCLE[action];
        const pool = invStatusFilter === 'decommissioned' ? (_decomCache || []) : globalDevices;
        const byKey = new Map(pool.map(d => [selKey(d), d]));
        // One device reads singular («1 apparato»): the key has a "1" variant.
        const one = selectedDevices.size === 1 ? '1' : '';
        _el('invBulkTitle').textContent = tr(m.title + one, { n: selectedDevices.size });
        _el('invBulkText').textContent = tr(m.text);
        _el('invBulkList').innerHTML = [...selectedDevices].map(k => {
            const [tenant, ip] = JSON.parse(k);
            const d = byKey.get(k) || {};
            return `<li><b>${escapeHtml(d.Hostname || ip)}</b> <span class="inv-muted">${escapeHtml(ip)} · ${escapeHtml(orgLabel(tenant))}</span></li>`;
        }).join('');
        const btn = _el('btnInvBulkConfirm');
        btn.textContent = tr(m.confirm);
        btn.classList.toggle('btn-danger', action === 'delete');
        btn.classList.toggle('btn-primary', action !== 'delete');
        openModal('invBulkModal');
    }

    async function runLifecycleAction() {
        const action = _lifecycleAction;
        const btn = /** @type {HTMLButtonElement} */ (_el('btnInvBulkConfirm'));
        btn.disabled = true;
        try {
            const res = await apiFetch(`/api/devices/${action}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ devices: selectedPairs() }),
            });
            const data = res ? await res.json().catch(() => ({})) : {};
            if (!res || !res.ok) {
                showToast(typeof data.detail === 'string' ? data.detail : tr('invBulkFailed'), 'error');
                return;
            }
            closeModal('invBulkModal');
            showToast(tr(data.count === 1 ? 'invBulkDone1' : 'invBulkDone', { n: data.count }));
            selectedDevices.clear();
            _decomCache = null;
            await refreshInventory();
            renderDeviceTable();
        } finally {
            btn.disabled = false;
        }
    }

    async function deleteDevice(ip, tenant) {
        if(await uiConfirm(tr('confirmDeleteDevice').replace("{ip}", ip))) {
            const res = await apiFetch('/api/delete-device', { 
                method: 'POST', 
                headers: {'Content-Type': 'application/json'}, 
                body: JSON.stringify({ ip, tenant })
            });
            if (res && res.ok) {
                refreshInventory();
            } else {
                await toastApiError(res);
            }
        }
    }

    // Rinomina un dispositivo gestito (imposta manualmente l'hostname mostrato).
    async function renameDevice(ip, tenant) {
        const dev = findDevice(ip, tenant);
        const current = dev ? (dev.Hostname || '') : '';
        const label = tr('promptRenameDevice').replace("{ip}", ip);
        const name = await uiPrompt(label, current);
        if (name === null) return;                 // annullato
        if (name.trim() === (current || '').trim()) return;  // nessuna modifica
        const res = await apiFetch('/api/rename-device', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ ip, tenant, hostname: name.trim() })
        });
        if (res && res.ok) {
            refreshInventory();
        } else if (res) {
            uiAlert(tr('alertRenameDeviceError'));
        }
    }

    // --- GRUPPI CRUD ---

    // One dialog creates a tenant wherever it is asked for (Organizations, the
    // device form, the wizard); onCreated(name) lets the caller select it.
    let _onTenantCreated = null;
    function openNewTenant(onCreated) {
        _onTenantCreated = onCreated || null;
        const input = document.getElementById('newGroupName');
        input.value = '';
        openModal('newTenantModal');
        input.focus();
    }
    window.openNewTenant = openNewTenant;
    document.getElementById('btnOpenNewTenant')?.addEventListener('click', () => openNewTenant());

    document.getElementById('btnCreateGroup').addEventListener('click', async () => {
        const name = document.getElementById('newGroupName').value.trim();
        if(!name) return;
        
        // Descrizione canonica in forma IT: renderGroupsTable la traduce per lingua.
        const description = `Sede secondaria ${name}`;
        const res = await apiFetch('/api/groups', { 
            method: 'POST', 
            headers: {'Content-Type': 'application/json'}, 
            body: JSON.stringify({ name: name, description: description }) 
        });
        if(res && res.ok) {
            closeModal('newTenantModal');
            await refreshInventory();
            // Il CRUD dei tenant e' l'unico caso che tocca anche
            // snmpDefaultTenants: refreshInventory() non lo rilegge.
            loadSnmpDefaults();
            if (_onTenantCreated) await _onTenantCreated(name);
        } else if (res) {
            const e = await res.json().catch(() => ({}));
            uiAlert(typeof e.detail === 'string' ? e.detail : tr('alertGroupCreateError'));
        }
    });

    async function deleteGroup(name) {
        if(await uiConfirm(tr('confirmDeleteGroup').replace("{name}", orgLabel(name)))) {
            const res = await apiFetch('/api/groups/delete', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ name: name })
            });
            if(res && res.ok) {
                refreshInventory().then(loadSnmpDefaults);
            } else if (res) {
                const e = await res.json().catch(() => ({}));
                uiAlert(e.detail || tr('alertGroupDeleteError'));
            }
        }
    }

    async function renameGroup(oldName) {
        // oldName is the key and stays the key: only the display name changes.
        const current = orgLabel(oldName);
        const newName = await uiPrompt(tr('devNewNameForTenant', {oldName: current}), current);
        if (newName === null) return;
        const trimmed = newName.trim();
        if (!trimmed || trimmed === current) return;
        const res = await apiFetch('/api/groups/rename', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ old_name: oldName, new_name: trimmed })
        });
        if (res && res.ok) {
            refreshInventory().then(loadSnmpDefaults);
        } else {
            const e = res ? await res.json().catch(()=>({})) : {};
            uiAlert(e.detail || (tr('devRenameFailed')));
        }
    }

    // --- VENDOR CRUD ---

    // buildVendorOptions/renderVendorTable: MOVED to static/js/core.js
    // (shared with static/js/provisioning.js's populateProvisioningFormSelects
    // and with static/js/i18n.js's changeLanguage).

    async function loadVendors() {
        const res = await apiFetch('/api/vendors');
        if (!res || !res.ok) return;
        globalVendors = await res.json();
        renderVendorTable();
        const devVendorSel = document.getElementById('devVendor');
        if (devVendorSel) devVendorSel.innerHTML = autoVendorOption(devVendorSel.value) + buildVendorOptions(devVendorSel.value || 'cisco');
        const scanVendorSel = document.getElementById('scanVerifyVendorSelect');
        if (scanVendorSel) scanVendorSel.innerHTML = buildScanVendorOptions(scanVendorSel.value);
    }

    async function addVendor() {
        const name = document.getElementById('newVendorName').value.trim().toLowerCase();
        const drv  = document.getElementById('newVendorDriver').value;
        if (!name) { uiAlert(tr('alertVendorRequired')); return; }
        const res = await apiFetch('/api/vendors', {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({name, driver: drv})
        });
        if (res && res.ok) {
            document.getElementById('newVendorName').value = '';
            closeModal('addVendorModal');
            await loadVendors();
        } else {
            await toastApiError(res);
        }
    }

    async function deleteVendor(name) {
        const key = globalVendors[name]?.overridden ? 'confirmRestoreVendor' : 'confirmDeleteVendor';
        if (!await uiConfirm(tr(key).replace("{name}", name))) return;
        const res = await apiFetch('/api/vendors/delete', {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({name})
        });
        if (res && res.ok) await loadVendors();
        else await toastApiError(res);
    }

    // --- BACKGROUND JOBS (polling triage in background) ---

    // Triage globale: con una sola sede parte subito, con più sedi apre il selettore
    document.getElementById("btnRunTriage").addEventListener("click", () => {
        const groups = Object.keys(globalGroups);
        if (groups.length <= 1) {
            startGroupTriage(groups[0] || 'all');
        } else {
            openTriageScopeModal();
        }
    });

    // Triage Sede: analizza la sede attualmente filtrata; se "tutte", apre il selettore
    function triageCurrentTenant() {
        const g = document.getElementById('filterGroupSelect')?.value || 'all';
        if (g === 'all') {
            const groups = Object.keys(globalGroups);
            if (groups.length <= 1) { startGroupTriage(groups[0] || 'all'); }
            else { openTriageScopeModal(); }
        } else {
            startGroupTriage(g);
        }
    }

    // Which customer's network the server is on: by SSH host key, no login.
    async function checkActiveNetwork() {
        const btn = document.getElementById('btnActiveNetwork');
        btn.disabled = true;
        showToast(tr('netChecking'), 'info');
        const res = await apiFetch('/api/active-network');
        btn.disabled = false;
        if (!res || !res.ok) { await toastApiError(res); return; }
        const { tenants, asked, strangers } = await res.json();
        const found = Object.keys(tenants);
        if (strangers) showToast(tr('netStrangers', { n: strangers }), 'error');
        if (found.length === 1) {
            const g = found[0];
            if (!await uiConfirm(tr('netOne', { org: orgLabel(g), n: tenants[g] }))) return;
            const filter = document.getElementById('filterGroupSelect');
            if (filter) { filter.value = g; renderDeviceTable(); }
            startGroupTriage(g);
        } else if (found.length) {
            showToast(tr('netMany', { orgs: found.map(orgLabel).join(', ') }), 'info');
            openTriageScopeModal(found);
        } else {
            uiAlert(asked ? tr('netNone', { n: asked }) : tr('netNoKeys'));
        }
    }

    // groups: only these organizations; omitted = all of them.
    function openTriageScopeModal(groups) {
        const list = document.getElementById('triageScopeList');
        document.getElementById('btnStartGroupTriageAll').style.display = groups ? 'none' : '';
        list.innerHTML = (groups || Object.keys(globalGroups)).map(g =>
            `<button class="btn btn-secondary" data-action="triage-scope-group" data-g="${escapeHtml(g)}"
                 style="justify-content:flex-start; gap:10px;">
               <i class="fa-solid fa-location-dot" style="color:var(--primary);"></i> ${escapeHtml(orgLabel(g))}
             </button>`).join('');
        openModal('triageScopeModal');
    }

    document.getElementById('triageScopeList')?.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-action="triage-scope-group"]');
        if (btn && btn.dataset.g) {
            startGroupTriage(btn.dataset.g);
        }
    });

    function closeTriageScopeModal() {
        closeModal('triageScopeModal');
    }

    // devices: the bulk selection ({ip, tenant}); omitted = every device of the group.
    async function startGroupTriage(group, devices) {
        const res = await apiFetch("/api/run-triage", {
            method: "POST",
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(Array.isArray(devices) ? { group, devices } : { group })
        });
        if (res && res.ok) {
            closeTriageScopeModal();
            startTriageStatusPolling();
            const body = await res.json();
            // A group made entirely of agent-probe devices queues jobs and
            // runs zero direct triages: without this the progress box just
            // completes at 0/0 with no explanation.
            if (body.queued > 0) {
                showToast(tr('triageQueuedForAgentProbes', { n: body.queued }), 'info');
            }
        } else {
            await toastApiError(res);
        }
    }

    function startTriageStatusPolling() {
        if (isTriagePolling) return;
        isTriagePolling = true;
        pollTriageStatus();
    }

    async function pollTriageStatus() {
        try {
            const res = await apiFetch("/api/triage-status");
            if (!res || !res.ok) { isTriagePolling = false; return; }
            const statusData = await res.json();
            
            const pbox = document.getElementById("triageProgressBox");
            if (statusData.status === "running") {
                wasTriageRunning = true;
                pbox.style.display = "flex";
                const total = statusData.total || 1;
                const progress = statusData.progress || 0;
                const pct = Math.round((progress / total) * 100);
                
                document.getElementById("triageProgressPct").innerText = `${pct}%`;
                const processingText = tr('devProcessing');
                document.getElementById("triageProgressMsg").innerText = `${processingText}: ${statusData.current_device} (${progress}/${total})`;
                document.getElementById("triageProgressBarFill").style.transform = `scaleX(${pct / 100})`;
                
                setTimeout(pollTriageStatus, 1500);
            } else {
                pbox.style.display = "none";
                isTriagePolling = false;
                if (wasTriageRunning) {
                    wasTriageRunning = false;
                    refreshInventory();
                    const results = statusData.results || [];
                    const succeeded = results.filter(r => r.result && r.result.status === 'success');
                    const failed = results.length - succeeded.length;
                    showToast(tr('triageDone', { ok: succeeded.length, failed,
                        changed: succeeded.filter(r => r.result.config_changed).length }), failed ? 'warning' : '');
                    const blocked = results.filter(r => r.result && r.result.code).map(r => `${orgLabel(r.tenant)} ${r.ip}`);
                    if (blocked.length) showToast(tr('triageIdentityBlocked', { ips: blocked.join(', ') }), 'error');
                }
            }
        } catch {
            isTriagePolling = false;
        }
    }

    // --- SUBNET SCANNER ---

    // Discovery rows currently on screen. verify is null until the user runs
    // the optional verify step (see verifySelectedScanRows).
    let _scanRows = [];

    // --- SUB-SCAN BACKGROUND JOB & ALERTING STATE ---
    window._activeSubnetScanJob = window._activeSubnetScanJob || {
        jobId: null,
        type: 'scan',
        network: '',
        ports: '22',
        total: 0,
        progress: 0,
        status: 'idle',
        results: [],
        isVerify: false,
    };

    function playNotificationChime() {
        try {
            const AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (!AudioCtx) return;
            const ctx = new AudioCtx();
            const now = ctx.currentTime;

            const osc1 = ctx.createOscillator();
            const gain1 = ctx.createGain();
            osc1.type = 'sine';
            osc1.frequency.setValueAtTime(587.33, now); // D5
            gain1.gain.setValueAtTime(0.12, now);
            gain1.gain.exponentialRampToValueAtTime(0.001, now + 0.3);
            osc1.connect(gain1);
            gain1.connect(ctx.destination);
            osc1.start(now);
            osc1.stop(now + 0.3);

            const osc2 = ctx.createOscillator();
            const gain2 = ctx.createGain();
            osc2.type = 'sine';
            osc2.frequency.setValueAtTime(880, now + 0.12); // A5
            gain2.gain.setValueAtTime(0.12, now + 0.12);
            gain2.gain.exponentialRampToValueAtTime(0.001, now + 0.55);
            osc2.connect(gain2);
            gain2.connect(ctx.destination);
            osc2.start(now + 0.12);
            osc2.stop(now + 0.55);
        } catch (e) {
            // AudioContext blocked
        }
    }

    function sendDesktopNotification(title, body) {
        if (!('Notification' in window)) return;
        if (Notification.permission === 'granted') {
            try {
                const n = new Notification(title, { body });
                n.onclick = () => {
                    window.focus();
                    switchToDevicesAndOpenScan();
                };
            } catch (e) {}
        } else if (Notification.permission === 'default') {
            Notification.requestPermission();
        }
    }

    function switchToDevicesAndOpenScan() {
        if (typeof switchTab === 'function') {
            switchTab('tab-devices');
        }
        openSubnetScanModal();
    }

    function updateFloatingScanWidget() {
        const widget = document.getElementById('floatingScanWidget');
        if (!widget) return;
        const job = window._activeSubnetScanJob;
        const modal = document.getElementById('subnetScanModal');
        const isModalOpen = modal && modal.style.display !== 'none' && modal.style.display !== '';

        if (!job || job.status !== 'running' || isModalOpen) {
            widget.style.display = 'none';
            return;
        }

        const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
        const titleEl = document.getElementById('floatingScanTitle');
        const subEl = document.getElementById('floatingScanSubtitle');
        if (titleEl) {
            titleEl.textContent = job.isVerify
                ? (L.lblScanVerifyRunningShort || (tr('devVerifyingCredentials')))
                : (L.lblScanRunningShort ? L.lblScanRunningShort.replace('{net}', job.network) : (tr('devScanning', {network: job.network})));
        }
        if (subEl) {
            const pct = job.total > 0 ? Math.round((job.progress / job.total) * 100) : 0;
            subEl.textContent = `${job.progress}/${job.total} host (${pct}%)`;
        }
        widget.style.display = 'flex';
    }

    function showScanCompletionAlert(msg, onAction) {
        const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
        const old = document.querySelector('.scan-complete-toast');
        if (old) old.remove();

        const el = document.createElement('div');
        el.className = 'scan-complete-toast';
        el.style.cssText = 'position:fixed; bottom:24px; right:24px; z-index:10070;'
            + 'padding:12px 18px; border-radius:0; font-size:13px;'
            + 'font-family:var(--font-prose); color:var(--text);'
            + 'background:var(--surface-3); box-shadow:var(--shadow-float);'
            + 'border:1px solid var(--success, #10b981);'
            + 'display:flex; align-items:center; gap:12px; max-width:520px;';

        const icon = document.createElement('i');
        icon.className = 'fa-solid fa-circle-check';
        icon.style.cssText = 'color:var(--success); font-size:var(--font-size-lg); flex-shrink:0;';
        el.appendChild(icon);

        const text = document.createElement('span');
        text.style.flex = '1';
        text.textContent = msg;
        el.appendChild(text);

        const btn = document.createElement('button');
        btn.className = 'btn btn-primary btn-small';
        btn.style.cssText = 'width:auto; margin:0; padding:4px 10px; font-size:12px; flex-shrink:0; cursor:pointer;';
        btn.textContent = L.btnViewResults || (tr('devViewResults'));
        btn.onclick = () => {
            el.remove();
            if (onAction) onAction();
        };
        el.appendChild(btn);

        const closeBtn = document.createElement('i');
        closeBtn.className = 'fa-solid fa-xmark';
        closeBtn.style.cssText = 'color:var(--text-muted); cursor:pointer; font-size:14px; margin-left:4px;';
        closeBtn.onclick = () => el.remove();
        el.appendChild(closeBtn);

        document.body.appendChild(el);
        setTimeout(() => { if (el.parentNode) el.remove(); }, 14000);
    }

    function addScanPort(port) {
        const input = document.getElementById('scanPortsInput');
        const ports = input.value.split(',').map(s => s.trim()).filter(Boolean);
        if (!ports.includes(String(port))) ports.push(String(port));
        input.value = ports.join(',');
    }

    function openSubnetScanModal() {
        // Populate group select from current globalGroups cache
        const sel = document.getElementById('scanGroupSelect');
        if (sel) {
            sel.innerHTML = '';
            Object.keys(globalGroups).forEach(g => {
                const opt = document.createElement('option');
                opt.value = g;
                opt.textContent = g;
                sel.appendChild(opt);
            });
        }

        const job = window._activeSubnetScanJob;
        const bgBtn = document.getElementById('btnScanRunBackground');

        if (job && job.status === 'running') {
            // Restore active running scan state
            if (job.network) document.getElementById('scanNetworkInput').value = job.network;
            if (job.ports) document.getElementById('scanPortsInput').value = job.ports;
            document.getElementById('subnetScanResults').style.display = 'block';
            const pct = job.total > 0 ? Math.round((job.progress / job.total) * 100) : 0;
            document.getElementById('subnetScanProgressBar').style.transform = `scaleX(${pct / 100})`;
            document.getElementById('subnetScanStatus').textContent = tr('devScanningHostsProcessed', {progress: job.progress, total: job.total});

            const btn = document.getElementById('btnAvviaScan');
            btn.disabled = true;
            btn.innerHTML = tr('devIClassFaSolid3');
            if (bgBtn) bgBtn.style.display = 'inline-flex';
        } else if (job && job.status === 'done' && _scanRows.length > 0) {
            // Restore finished results
            if (job.network) document.getElementById('scanNetworkInput').value = job.network;
            if (job.ports) document.getElementById('scanPortsInput').value = job.ports;
            document.getElementById('subnetScanResults').style.display = 'block';
            document.getElementById('subnetScanProgressBar').style.transform = 'scaleX(1)';
            scanStartButtonIdle();
            if (bgBtn) bgBtn.style.display = 'none';
            renderScanResults(_scanRows);
        } else {
            _scanRows = [];
            document.getElementById('subnetScanResults').style.display = 'none';
            document.getElementById('scanActionsBar').style.display = 'none';
            document.getElementById('subnetScanResultsTable').innerHTML = '';
            document.getElementById('subnetScanStatus').textContent = '';
            document.getElementById('scanNetworkInput').value = '';
            document.getElementById('scanPortsInput').value = '22';
            document.getElementById('scanVerifyVendorSelect').innerHTML = buildScanVendorOptions('');
            scanStartButtonIdle();
            if (bgBtn) bgBtn.style.display = 'none';
        }

        openModal('subnetScanModal', closeSubnetScanModal);
        updateFloatingScanWidget();
    }

    function closeSubnetScanModal() {
        // Leaving scan running in background: do not cancel interval if running!
        const modal = document.getElementById('subnetScanModal');
        if (modal) closeModal(modal);
        updateFloatingScanWidget();
    }

    function scanStartButtonIdle() {
        const b = document.getElementById('btnAvviaScan');
        if (!b) return;
        b.disabled = false;
        b.innerHTML = tr('devIClassFaSolid4');
    }

    async function startSubnetScan() {
        if (_scanJobInterval) { clearInterval(_scanJobInterval); _scanJobInterval = null; }

        const network = document.getElementById('scanNetworkInput').value.trim();
        if (!network) { document.getElementById('scanNetworkInput').focus(); return; }
        const ports = document.getElementById('scanPortsInput').value
            .split(',').map(s => parseInt(s.trim(), 10)).filter(n => !isNaN(n));

        const btn = document.getElementById('btnAvviaScan');
        btn.disabled = true;
        btn.innerHTML = tr('devIClassFaSolid5');
        _scanRows = [];
        document.getElementById('subnetScanResults').style.display = 'block';
        document.getElementById('scanActionsBar').style.display = 'none';
        document.getElementById('subnetScanResultsTable').innerHTML = '';
        document.getElementById('subnetScanProgressBar').style.transform = 'scaleX(0)';
        document.getElementById('subnetScanStatus').textContent =
            tr('devStartingScan');

        const bgBtn = document.getElementById('btnScanRunBackground');
        if (bgBtn) bgBtn.style.display = 'inline-flex';

        // Request browser notification permission if not yet decided
        if ('Notification' in window && Notification.permission === 'default') {
            Notification.requestPermission();
        }

        const res = await apiFetch('/api/scan-subnet', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ network, ports }),
        });
        if (!res || !res.ok) {
            const err = res ? await res.json() : { detail: tr('uiNetworkError') };
            document.getElementById('subnetScanStatus').textContent =
                (tr('uiError')) +
                (err.detail || (tr('devUnableToStartScan')));
            if (bgBtn) bgBtn.style.display = 'none';
            scanStartButtonIdle();
            return;
        }
        const { job_id, total_hosts } = await res.json();
        document.getElementById('subnetScanStatus').textContent = tr('devScanStartedHostsTo', {total_hosts: total_hosts});
        btn.innerHTML = tr('devIClassFaSolid3');
        pollScanJob(job_id, total_hosts, network, ports.join(','));
    }

    function pollScanJob(jobId, totalHosts, network, portsStr) {
        window._activeSubnetScanJob = {
            jobId,
            type: 'scan',
            network: network || '',
            ports: portsStr || '22',
            total: totalHosts,
            progress: 0,
            status: 'running',
            results: [],
            isVerify: false,
            startTime: Date.now()
        };
        updateFloatingScanWidget();

        _scanJobInterval = setInterval(async () => {
            const res = await apiFetch(`/api/scan-subnet/${jobId}`);
            if (!res || !res.ok) {
                clearInterval(_scanJobInterval); _scanJobInterval = null;
                window._activeSubnetScanJob.status = 'error';
                updateFloatingScanWidget();
                const bgBtn = document.getElementById('btnScanRunBackground');
                if (bgBtn) bgBtn.style.display = 'none';
                const st = document.getElementById('subnetScanStatus');
                if (st) st.textContent = tr('devErrorDuringPolling');
                scanStartButtonIdle();
                return;
            }
            const data = await res.json();
            const total = data.total || totalHosts;
            const pct = total > 0 ? Math.round((data.progress / total) * 100) : 0;

            window._activeSubnetScanJob.progress = data.progress;
            window._activeSubnetScanJob.total = total;
            updateFloatingScanWidget();

            const pBar = document.getElementById('subnetScanProgressBar');
            if (pBar) pBar.style.transform = `scaleX(${pct / 100})`;
            const st = document.getElementById('subnetScanStatus');
            if (st) {
                st.textContent = tr('devScanningHostsProcessed2', {progress: data.progress, total: total});
            }

            if (data.status !== 'running') {
                clearInterval(_scanJobInterval); _scanJobInterval = null;
                window._activeSubnetScanJob.status = data.status;
                window._activeSubnetScanJob.results = data.results || [];
                updateFloatingScanWidget();
                scanStartButtonIdle();
                const bgBtn = document.getElementById('btnScanRunBackground');
                if (bgBtn) bgBtn.style.display = 'none';
                if (pBar) pBar.style.transform = 'scaleX(1)';

                if (data.status === 'error') {
                    if (st) st.textContent = tr('devScanFinishedWithError');
                    return;
                }
                _scanRows = (data.results || []).map(r => ({ ...r, verify: null }));
                renderScanResults(_scanRows);

                // Multi-channel completion alert
                const count = _scanRows.length;
                const netStr = window._activeSubnetScanJob.network || network || 'subnet';
                const alertMsg = tr('devSubnetScanCompletedFound', {count: count, netStr: netStr});

                playNotificationChime();
                sendDesktopNotification('SentinelNet', alertMsg);

                const modal = document.getElementById('subnetScanModal');
                const isModalOpen = modal && modal.style.display !== 'none' && modal.style.display !== '';
                if (!isModalOpen || document.hidden) {
                    showScanCompletionAlert(alertMsg, () => {
                        switchToDevicesAndOpenScan();
                    });
                } else {
                    showToast(alertMsg, 'success');
                }
            }
        }, 2000);
    }

    function selectedScanIps() {
        return Array.from(document.querySelectorAll('.scan-row-cb:checked'))
            .map(cb => cb.dataset.ip);
    }

    function refreshScanActionButtons() {
        const n = selectedScanIps().length;
        const L = i18n[currentLang] || {};
        const identity = document.getElementById('scanIdentitySelect')?.value;
        const vendor = document.getElementById('scanVerifyVendorSelect')?.value;
        const verifyBtn = document.getElementById('btnScanVerify');
        const addBtn = document.getElementById('btnScanAddSelected');
        const okBtn = document.getElementById('btnScanSelectVerified');
        if (okBtn) {
            const ok = _scanRows.filter(r => r.verify && r.verify.ok).length;
            okBtn.textContent = tr('btnScanSelectVerified', { n: ok });
            okBtn.style.display = ok ? '' : 'none';
        }
        if (verifyBtn) {
            verifyBtn.textContent = (L.btnScanVerify || 'Verifica selezionati ({n})').replace('{n}', n);
            verifyBtn.disabled = n === 0 || !identity || !vendor;
        }
        if (addBtn) {
            addBtn.textContent = (L.btnScanAddSelected || 'Aggiungi selezionati ({n})').replace('{n}', n);
            addBtn.disabled = n === 0;
        }
    }

    function renderScanResults(rows) {
        const L = i18n[currentLang] || {};
        const st = document.getElementById('subnetScanStatus');
        if (st) {
            st.textContent = (L.scanFoundCount || 'Trovati {n} host').replace('{n}', rows.length);
        }

        const tableEl = document.getElementById('subnetScanResultsTable');
        const actionsBar = document.getElementById('scanActionsBar');
        if (!tableEl) return;

        if (rows.length === 0) {
            tableEl.innerHTML = `<div style="padding:14px; color:var(--text-muted); font-size:13px;">${
                escapeHtml(L.scanNoHosts || 'Nessun host ha risposto.')}</div>`;
            if (actionsBar) actionsBar.style.display = 'none';
            return;
        }

        const header = `<div style="display:grid; grid-template-columns:28px 130px 48px 1fr 1fr;
                    align-items:center; gap:8px; padding:8px 12px; position:sticky; top:0;
                    background:var(--surface-3); border-bottom:1px solid var(--border);
                    font-size:11px; text-transform:uppercase; color:var(--text-muted);">
            <input type="checkbox" id="scanSelectAll" aria-label="${escapeHtml(tr('ariaSelectAllDevices'))}" data-action="toggle-all-scan-rows"
                   style="width:14px; height:14px; accent-color:var(--primary); cursor:pointer;">
            <span>IP</span>
            <span>${escapeHtml(L.scanColPing || 'Ping')}</span>
            <span>${escapeHtml(L.scanColPorts || 'Porte aperte')}</span>
            <span>${escapeHtml(L.scanColVerify || 'Verifica')}</span>
          </div>`;

        const body = rows.map(r => {
            const ports = (r.open_ports && r.open_ports.length)
                ? escapeHtml(r.open_ports.join(', '))
                : '<span style="color:var(--text-muted)">—</span>';
            let verifyCell = '<span style="color:var(--text-muted)">—</span>';
            if (r.verify && r.verify.ok) {
                verifyCell = `<span style="color:var(--primary)">✓ ${
                    escapeHtml(r.verify.hostname || '')}${r.verify.vendor ? ' · ' + escapeHtml(r.verify.vendor.toUpperCase()) : ''}</span>`;
            } else if (r.verify) {
                verifyCell = `<span style="color:var(--danger)" title="${
                    escapeHtml(r.verify.error || '')}">✗ ${
                    escapeHtml((r.verify.error || '').slice(0, 40))}</span>`;
            }
            return `<div style="display:grid; grid-template-columns:28px 130px 48px 1fr 1fr;
                        align-items:center; gap:8px; padding:8px 12px;
                        border-bottom:1px solid var(--border); font-size:12px;">
                <input type="checkbox" class="scan-row-cb" aria-label="${escapeHtml(tr('ariaSelectDevice', { ip: r.ip }))}" data-ip="${escapeHtml(r.ip)}"
                       data-action="refresh-scan-action-buttons"
                       style="width:14px; height:14px; accent-color:var(--primary); cursor:pointer;">
                <span style="font-family:var(--font-code); color:var(--primary);">${escapeHtml(r.ip)}</span>
                <span style="color:${r.alive ? 'var(--primary)' : 'var(--text-muted)'};">${r.alive ? '✓' : '✗'}</span>
                <span style="font-family:var(--font-code);">${ports}</span>
                <span>${verifyCell}</span>
              </div>`;
        }).join('');

        tableEl.innerHTML = header + body;
        if (actionsBar) actionsBar.style.display = 'flex';
        populateScanIdentitySelect();
        const vendorSel = document.getElementById('scanVerifyVendorSelect');
        if (vendorSel) {
            vendorSel.innerHTML = buildScanVendorOptions(vendorSel.value);
            vendorSel.onchange = refreshScanActionButtons;
        }
        refreshScanActionButtons();
    }

    document.getElementById('subnetScanResultsTable')?.addEventListener('change', (e) => {
        const master = e.target.closest('#scanSelectAll');
        if (master) {
            toggleAllScanRows(master);
            return;
        }
        if (e.target.closest('.scan-row-cb')) {
            refreshScanActionButtons();
        }
    });

    function toggleAllScanRows(master) {
        document.querySelectorAll('.scan-row-cb').forEach(cb => { cb.checked = master.checked; });
        refreshScanActionButtons();
    }

    // After a verify round only the hosts that answered to the identity are
    // worth adding: pick them in one click instead of unticking the failures.
    function selectVerifiedScanRows() {
        const ok = new Set(_scanRows.filter(r => r.verify && r.verify.ok).map(r => r.ip));
        document.querySelectorAll('.scan-row-cb').forEach(cb => { cb.checked = ok.has(cb.dataset.ip); });
        const master = document.getElementById('scanSelectAll');
        if (master) master.checked = false;
        refreshScanActionButtons();
    }

    async function populateScanIdentitySelect() {
        const sel = document.getElementById('scanIdentitySelect');
        if (!sel) return;
        const L = i18n[currentLang] || {};
        const res = await apiFetch('/api/identities');
        const identities = (res && res.ok) ? (await res.json()).identities || [] : [];
        sel.innerHTML = `<option value="">${
            escapeHtml(L.optScanNoIdentity || '— nessuna (solo scoperta) —')}</option>` +
            identities.map(i => `<option value="${escapeHtml(i.id)}">${
                escapeHtml(i.name)} (${escapeHtml(i.username)})</option>`).join('');
        sel.onchange = refreshScanActionButtons;
    }

    async function verifySelectedScanRows() {
        const ips = selectedScanIps();
        const identityId = document.getElementById('scanIdentitySelect')?.value;
        const vendor = document.getElementById('scanVerifyVendorSelect')?.value;
        if (!ips.length || !identityId) return;

        const L = i18n[currentLang] || {};
        const verifyBtn = document.getElementById('btnScanVerify');
        if (verifyBtn) verifyBtn.disabled = true;

        const bgBtn = document.getElementById('btnScanRunBackground');
        if (bgBtn) bgBtn.style.display = 'inline-flex';

        const res = await apiFetch('/api/scan-verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ips, vendor, identity_id: identityId }),
        });
        if (!res || !res.ok) {
            const err = res ? await res.json() : { detail: tr('uiNetworkError') };
            const st = document.getElementById('subnetScanStatus');
            if (st) st.textContent = (tr('uiError')) + (err.detail || '');
            if (bgBtn) bgBtn.style.display = 'none';
            refreshScanActionButtons();
            return;
        }
        const { job_id } = await res.json();

        window._activeSubnetScanJob = {
            jobId: job_id,
            type: 'verify',
            network: '',
            ports: '',
            total: ips.length,
            progress: 0,
            status: 'running',
            results: [],
            isVerify: true,
            startTime: Date.now()
        };
        updateFloatingScanWidget();

        const interval = setInterval(async () => {
            const poll = await apiFetch(`/api/scan-subnet/${job_id}`);
            if (!poll || !poll.ok) {
                clearInterval(interval);
                window._activeSubnetScanJob.status = 'error';
                updateFloatingScanWidget();
                if (bgBtn) bgBtn.style.display = 'none';
                const st = document.getElementById('subnetScanStatus');
                if (st) st.textContent = tr('devErrorDuringPolling');
                refreshScanActionButtons();
                return;
            }
            const data = await poll.json();
            window._activeSubnetScanJob.progress = data.progress;
            window._activeSubnetScanJob.total = data.total;
            updateFloatingScanWidget();

            const st = document.getElementById('subnetScanStatus');
            if (st) {
                st.textContent = (L.scanVerifyRunning || 'Verifica in corso — {done}/{total}...')
                    .replace('{done}', data.progress).replace('{total}', data.total);
            }

            if (data.status !== 'running') {
                clearInterval(interval);
                window._activeSubnetScanJob.status = data.status;
                updateFloatingScanWidget();
                if (bgBtn) bgBtn.style.display = 'none';

                if (data.status === 'error') {
                    if (st) st.textContent = tr('devVerifyFinishedWithError');
                    refreshScanActionButtons();
                    return;
                }
                const selected = new Set(ips);
                (data.results || []).forEach(v => {
                    const row = _scanRows.find(r => r.ip === v.ip);
                    if (row) row.verify = v;
                });
                renderScanResults(_scanRows);
                document.querySelectorAll('.scan-row-cb').forEach(cb => {
                    cb.checked = selected.has(cb.dataset.ip);
                });
                refreshScanActionButtons();

                const okCount = (data.results || []).filter(r => r.ok).length;
                const alertMsg = tr('devCredentialVerificationCompletedSucceeded', {okCount: okCount, length: ips.length});

                playNotificationChime();
                sendDesktopNotification('SentinelNet', alertMsg);

                const modal = document.getElementById('subnetScanModal');
                const isModalOpen = modal && modal.style.display !== 'none' && modal.style.display !== '';
                if (!isModalOpen || document.hidden) {
                    showScanCompletionAlert(alertMsg, () => {
                        switchToDevicesAndOpenScan();
                    });
                } else {
                    showToast(alertMsg, 'success');
                }
            }
        }, 2000);
    }

    async function addSelectedScanRows() {
        const group = document.getElementById('scanGroupSelect').value;
        const vendorSel = document.getElementById('scanVerifyVendorSelect').value;
        const identityId = document.getElementById('scanIdentitySelect').value;
        const ips = selectedScanIps();
        const location = await pickLocation(group);
        if (!location) return;

        for (const ip of ips) {
            // Vendor and identity are both what the user picked in this modal:
            // choosing them is the user talking, not the program guessing.
            // Empty stays empty — each select has an entry for that.
            // The identity used to be written only after a successful verify,
            // on the theory that an untested credential should not be recorded.
            // What that did in practice was drop the identity silently and let
            // the device fall through to the global admin account: a wrong
            // credential substituted for an unproven one. The explicit choice
            // wins, and an unresolvable one now fails loudly (see
            // core/device_credentials.py CredentialResolveError).
            // "auto" is the user choosing detection: each host takes the vendor
            // its check detected, and one with no detection goes in with none.
            const detected = _scanRows.find(r => r.ip === ip)?.verify?.vendor || '';
            const body = {
                ip,
                vendor: vendorSel === 'auto' ? detected : vendorSel,
                profile: identityId ? `identity:${identityId}` : 'default',
                username: '', password: '', enable_secret: '', group, location,
            };
            await apiFetch('/api/add-device', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
            });
        }
        refreshInventory();
        closeSubnetScanModal();
    }

    async function downloadBackup(ip, tenant) {
        try {
            const res = await apiFetch(`/api/download-backup/${ip}${tenantQuery(tenant)}`);
            if (!res || !res.ok) {
                uiAlert(tr('alertDownloadError'));
                return;
            }
            const blob = await res.blob();
            const disposition = res.headers.get('content-disposition');
            let filename = `${ip}.txt`;
            if (disposition && disposition.indexOf('attachment') !== -1) {
                const filenameRegex = /filename[^;=\n]*=((['"]).*?\2|[^;\n]*)/;
                const matches = filenameRegex.exec(disposition);
                if (matches != null && matches[1]) { 
                    filename = matches[1].replace(/['"]/g, '');
                }
            }
            
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.style.display = 'none';
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            window.URL.revokeObjectURL(url);
            document.body.removeChild(a);
        } catch (err) {
            uiAlert(tr('alertNetworkDownloadError'));
        }
    }

    // --- CUSTOMIZABLE CSV EXPORT ---

    // Columns come from /api/export/devices/columns: the registry lives in the
    // backend, so no second copy here that could drift away from it.
    let exportColumns = [];
    const EXPORT_PREFS_KEY = 'sentinelnet.exportPrefs';

    function readExportPrefs() {
        try { return JSON.parse(localStorage.getItem(EXPORT_PREFS_KEY)) || {}; }
        catch (e) { return {}; }
    }

    function checkedValues(containerId) {
        return Array.from(document.querySelectorAll(`#${containerId} input:checked`))
            .map(el => el.value);
    }

    function renderCheckList(containerId, values, checked) {
        const box = document.getElementById(containerId);
        const want = new Set(checked || []);
        box.innerHTML = values.map(v => `
            <label style="display:flex; align-items:center; gap:6px; font-size:12px; padding:2px 0; cursor:pointer;">
              <input type="checkbox" value="${escapeHtml(v.value)}" ${want.has(v.value) ? 'checked' : ''}
                     style="width:14px; height:14px; accent-color:var(--primary); cursor:pointer;">
              <span>${escapeHtml(v.label)}</span>
            </label>`).join('');
    }
    // Shared with topology.js, which lazy-loads separately and cannot assume
    // devices.js has already run.
    window.renderCheckList = renderCheckList;

    function updateMemberHint() {
        const perMember = new Set(exportColumns.filter(c => c.per_member).map(c => c.key));
        const hit = checkedValues('exportColumnList').some(k => perMember.has(k));
        document.getElementById('exportMemberHint').style.display = hit ? 'block' : 'none';
    }

    let devExportPreviewTimer = null;

    function renderExportPreviewTable(containerId, badgeId, statusId, data) {
        const container = document.getElementById(containerId);
        const badge = document.getElementById(badgeId);
        const status = document.getElementById(statusId);
        const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};

        if (badge) {
            badge.textContent = `${data.total_rows || 0} ${L.lblExportRowsCount || 'righe'}`;
        }
        if (status) {
            status.textContent = (data.total_rows > (data.rows || []).length)
                ? `(${(L.lblExportShowingFirst || 'Prime {n} righe').replace('{n}', (data.rows || []).length)})`
                : '';
        }
        if (!container) return;
        if (!data.rows || !data.rows.length) {
            container.innerHTML = `<div style="color:var(--text-muted); padding:10px; font-size:12px;">${escapeHtml(L.lblExportNoData || 'Nessun record corrisponde ai filtri')}</div>`;
            return;
        }
        container.innerHTML = `
            <table style="width:100%; border-collapse:collapse; white-space:nowrap; font-size:11px;">
              <thead>
                <tr style="position:sticky; top:0; background:var(--surface-3); border-bottom:1px solid var(--border); z-index:1;">
                  ${data.headers.map(h => `<th style="padding:4px 8px; text-align:left; font-weight:600; color:var(--text); border-right:1px solid var(--border-subtle, rgba(255,255,255,0.05));">${escapeHtml(h)}</th>`).join('')}
                </tr>
              </thead>
              <tbody>
                ${data.rows.map((row, idx) => `
                  <tr style="border-bottom:1px solid var(--border-subtle, rgba(255,255,255,0.05)); background:${idx % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.02)'};">
                    ${row.map(cell => `<td style="padding:3px 8px; color:var(--text); border-right:1px solid var(--border-subtle, rgba(255,255,255,0.05));">${escapeHtml(cell === null || cell === undefined ? '' : String(cell))}</td>`).join('')}
                  </tr>
                `).join('')}
              </tbody>
            </table>`;
    }

    async function updateDeviceExportPreview() {
        if (devExportPreviewTimer) clearTimeout(devExportPreviewTimer);
        devExportPreviewTimer = setTimeout(async () => {
            const cols = checkedValues('exportColumnList');
            const container = document.getElementById('deviceExportPreviewContainer');
            const badge = document.getElementById('deviceExportPreviewBadge');
            const status = document.getElementById('deviceExportPreviewStatus');
            const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};

            if (!cols.length) {
                if (badge) badge.textContent = `0 ${L.lblExportRowsCount || 'righe'}`;
                if (status) status.textContent = '';
                if (container) {
                    container.innerHTML = `<div style="color:var(--warning); padding:10px; font-size:12px;">${escapeHtml(L.alertExportNoColumns || 'Seleziona almeno una colonna')}</div>`;
                }
                return;
            }
            if (status) status.textContent = L.lblExportLoading || 'Caricamento...';
            const qs = new URLSearchParams({
                groups: checkedValues('exportFilterGroups').join(','),
                probes: checkedValues('exportFilterProbes').join(','),
                vendors: checkedValues('exportFilterVendors').join(','),
                redundancy: checkedValues('exportFilterRedundancy').join(','),
                columns: cols.join(','),
                limit: '15',
            });
            const res = await apiFetch('/api/export/devices/preview?' + qs.toString());
            if (!res || !res.ok) {
                if (status) status.textContent = '';
                return;
            }
            const data = await res.json();
            renderExportPreviewTable('deviceExportPreviewContainer', 'deviceExportPreviewBadge', 'deviceExportPreviewStatus', data);
        }, 150);
    }

    function applyDeviceColumnPreset(presetKeys) {
        const want = new Set(presetKeys);
        const boxes = Array.from(document.querySelectorAll('#exportColumnList input'));
        boxes.forEach(b => { b.checked = want.has(b.value); });
        updateMemberHint();
        updateDeviceExportPreview();
    }

    async function openDeviceExportModal() {
        if (!exportColumns.length) {
            const res = await apiFetch("/api/export/devices/columns");
            if (!res || !res.ok) {
                uiAlert(tr('alertExportError'));
                return;
            }
            const data = await res.json();
            exportColumns = data.columns;
            const prefs = readExportPrefs();
            if (!prefs.columns) prefs.columns = data.default;
            localStorage.setItem(EXPORT_PREFS_KEY, JSON.stringify(prefs));
        }
        const prefs = readExportPrefs();
        const uniq = (key) => Array.from(new Set(globalDevices.map(d => d[key]).filter(Boolean)))
            .sort().map(v => ({ value: v, label: v }));

        renderCheckList('exportFilterGroups', uniq('Group'), prefs.groups);
        renderCheckList('exportFilterProbes', uniq('Probe'), prefs.probes);
        renderCheckList('exportFilterVendors', uniq('Vendor'), prefs.vendors);
        renderCheckList('exportFilterRedundancy', [
            { value: 'standalone', label: 'standalone' },
            { value: 'stack', label: 'stack' },
            { value: 'ha_pair', label: 'ha_pair' },
            { value: 'sso', label: 'sso' },
        ], prefs.redundancy);
        renderCheckList('exportColumnList',
            exportColumns.map(c => ({ value: c.key, label: c.header + (c.per_member ? ' *' : '') })),
            prefs.columns);
        updateMemberHint();
        openModal('deviceExportModal');
        updateDeviceExportPreview();
    }

    async function exportDeviceCsv() {
        const prefs = {
            groups: checkedValues('exportFilterGroups'),
            probes: checkedValues('exportFilterProbes'),
            vendors: checkedValues('exportFilterVendors'),
            redundancy: checkedValues('exportFilterRedundancy'),
            columns: checkedValues('exportColumnList'),
        };
        if (!prefs.columns.length) {
            uiAlert(tr('alertExportNoColumns'));
            return;
        }
        localStorage.setItem(EXPORT_PREFS_KEY, JSON.stringify(prefs));
        const qs = new URLSearchParams();
        for (const [k, v] of Object.entries(prefs)) if (v.length) qs.set(k, v.join(','));

        const res = await apiFetch("/api/export/devices?" + qs.toString());
        if (!res || !res.ok) {
            uiAlert(tr('alertExportError'));
            return;
        }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "sentinelnet-devices-" + new Date().toISOString().slice(0,10) + ".csv";
        a.click();
        URL.revokeObjectURL(url);
        closeModal('deviceExportModal');
    }

    // Probes for the inventory's Probe column. Cached: the list changes only when
    // an admin edits it in the Probes tab, and renderDevices runs on every poll.
    let _probesCache = null;

    async function loadDeviceProbes() {
        if (_probesCache) return _probesCache;
        const res = await apiFetch('/api/probes');
        _probesCache = (res && res.ok) ? (await res.json()).probes || [] : [];
        return _probesCache;
    }

    async function reassignDeviceProbe(ip, newProbe, selectEl, tenant) {
        const dev = findDevice(ip, tenant);
        if (!dev || newProbe === (dev.Probe || 'central')) return;
        const previous = dev.Probe || 'central';
        selectEl.disabled = true;
        try {
            const res = await apiFetch('/api/reassign-device-probe', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ip, tenant, new_probe: newProbe })
            });
            if (res && res.ok) {
                dev.Probe = newProbe;
                // The probe decides HOW the device is reached, so the row's
                // reachability semantics change with it: a bastion probe has no
                // ICMP. Re-fetch rather than guess the new state here.
                refreshInventory();
            } else {
                selectEl.value = previous;
                const e = res ? await res.json() : {};
                uiAlert((tr('uiError')) + (e.detail || ''));
            }
        } finally {
            selectEl.disabled = false;
        }
    }

    // The inline select picks a location; its organization comes with it.
    async function reassignDevice(ip, newLocation, selectEl, tenant) {
        const dev = findDevice(ip, tenant);
        const loc = locationById(newLocation);
        const original = dev?.Location || '';
        if (!dev || !loc || newLocation === original) return;

        selectEl.disabled = true;
        try {
            const res = await apiFetch("/api/reassign-device", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ ip, tenant, new_group: loc.org, new_location: loc.id })
            });
            if (res && res.ok) {
                refreshInventory();
            } else {
                const err = res ? await res.json() : null;
                const errDetail = err?.detail || (tr('devUnknownError'));
                uiAlert(`${tr('alertReassignmentError')}${errDetail}`);
                selectEl.value = original;
            }
        } catch (err) {
            uiAlert(tr('alertNetworkReassignmentError'));
            selectEl.value = original;
        }
        selectEl.disabled = false;
    }

    // topology.js is lazy-loaded only for the map/categories tabs (see
    // LAZY_TAB_SCRIPTS in core.js), so on the devices tab the identifier is
    // simply not there. Calling it bare threw a ReferenceError that aborted
    // the caller mid-way: a successful triage was repainted OFFLINE by its own
    // catch, and the button was left spinning forever.
    function setMapNodeStatus(ip, status) {
        window.updateTopologyMapNodeStatus?.(ip, status);
    }

    let pingInProgress = false;

    // key: a globalVersions key, see scanKey(). Map nodes are keyed by IP alone.
    function setDeviceStatus(key, status) {
        if (!globalVersions[key]) globalVersions[key] = { version: tr('devNotScanned'), vendor: "cisco" };
        globalVersions[key].status = status;
        setMapNodeStatus(key.split('|').pop(), status);
    }

    async function pingSingleDevice(ip, btnEl, tenant) {
        btnEl.disabled = true;
        btnEl.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i>';
        try {
            const res = await apiFetch(`/api/ping/${ip}${tenantQuery(tenant)}`);
            if (res && res.ok) {
                const data = await res.json();
                // null = not measurable (bastion probe: ICMP cannot cross the bastion
                // tunnel, see routers/triage.py's ping_single), never a false OFFLINE.
                setDeviceStatus(scanKey(ip, tenant), data.reachable === null ? "unknown" : (data.reachable ? "online" : "offline"));
            }
        } catch (e) { }
        renderDeviceTable();
    }

    // The device that answered may be another customer's on the same IP. True
    // when the operator confirmed it is this one and the triage can run again.
    async function confirmDeviceIdentity(ip, tenant, data) {
        const org = tenant ? orgLabel(tenant) : '';
        if (data.code === 'serial_changed') {
            return uiConfirm(tr('triageConfirmSerial', { msg: data.message, org }));
        }
        if (data.code !== 'host_key_new' && data.code !== 'host_key_changed') return false;
        if (!await uiConfirm(tr('triageConfirmKey', { msg: data.message, org }))) return false;
        const res = await apiFetch(`/api/triage/${ip}/confirm-host-key`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ tenant, fingerprint: data.fingerprint })
        });
        if (res && res.ok) return true;
        await toastApiError(res);
        return false;
    }

    async function triageSingleDevice(ip, btnEl, tenant, acceptSerial) {
        const key = scanKey(ip, tenant);
        btnEl.disabled = true;
        btnEl.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i>';
        let failure = null;
        let refused = null;
        const query = new URLSearchParams();
        if (tenant) query.set('tenant', tenant);
        if (acceptSerial) query.set('accept_serial', acceptSerial);
        try {
            const res = await apiFetch(`/api/triage/${ip}?${query}`, { method: "POST" });
            if (res && res.ok) {
                const data = await res.json();
                if (data.status === "success") {
                    setDeviceStatus(key, "online");
                    if (data.version) globalVersions[key].version = data.version;
                    const dev = findDevice(ip, tenant);
                    if (dev && data.hostname) dev.Hostname = data.hostname;
                    const outcome = data.config_changed === true ? 'triageOkChanged'
                        : data.config_changed === false ? 'triageOkUnchanged' : 'triageOk';
                    showToast(tr(outcome, { name: data.hostname || ip }));
                } else {
                    setDeviceStatus(key, data.inventory_status || "offline");
                    if (data.code) refused = data;
                    failure = data.message || tr('devUnknownError');
                }
            } else {
                await toastApiError(res);
            }
        } catch (e) {
            setDeviceStatus(key, "offline");
        }
        renderDeviceTable();
        if (refused && ['host_key_new', 'host_key_changed', 'serial_changed'].includes(refused.code)) {
            if (await confirmDeviceIdentity(ip, tenant, refused)) {
                await triageSingleDevice(ip, btnEl, tenant, refused.serial || acceptSerial);
            }
            return;
        }
        if (failure) uiAlert(`${tr('alertTriageFailed')}${failure}`);
    }

    // devices: the bulk selection ({ip, tenant}); omitted = every device of the tenant in the filter.
    async function runPingCheck(devices) {
        if (pingInProgress) return;
        pingInProgress = true;

        const btn = document.getElementById("btnPingCheck");
        const filterSelect = document.getElementById("filterGroupSelect");
        const group = Array.isArray(devices) ? "all" : (filterSelect ? filterSelect.value : "all");
        const groupLabel = group === "all" ? tr('allTenants') : group;

        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> ${tr('pingingBtnText').replace("{group}", groupLabel)}`;

        try {
            const res = await apiFetch("/api/ping-check", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(Array.isArray(devices) ? { group, devices } : { group })
            });
            if (res && res.ok) {
                const data = await res.json();
                applyPingResultsToTable(data.results);
            } else {
                uiAlert(tr('alertPingError'));
            }
        } catch (err) {
            console.error("Ping check error:", err);
        }

        btn.innerHTML = tr('btnPingCheck');
        btn.disabled = false;
        pingInProgress = false;
    }

    function applyPingResultsToTable(results) {
        // null = not measurable (bastion probe: ICMP cannot cross the bastion tunnel,
        // see routers/triage.py's ping_check), never a false OFFLINE.
        Object.entries(results || {}).forEach(([key, alive]) => {
            setDeviceStatus(key, alive === null ? "unknown" : (alive ? "online" : "offline"));
        });
        renderDeviceTable();
    }

    async function loadRedundancyGroups() {
        try {
            const res = await apiFetch('/api/redundancy/groups');
            if (!res || !res.ok) return [];
            const data = await res.json();
            return data.results || [];
        } catch (e) {
            return [];
        }
    }
    window.loadRedundancyGroups = loadRedundancyGroups;

    document.getElementById('filterGroupSelect')?.addEventListener('change', renderDeviceTable);
    document.getElementById('deviceSearch')?.addEventListener('input', renderDeviceTable);
    document.getElementById('btnActiveNetwork')?.addEventListener('click', checkActiveNetwork);
    document.getElementById('btnTriageTenant')?.addEventListener('click', triageCurrentTenant);
    document.getElementById('btnPingCheck')?.addEventListener('click', () => runPingCheck());
    document.getElementById('btnSubnetScan')?.addEventListener('click', openSubnetScanModal);
    document.getElementById('btnBulkCommand')?.addEventListener('click', () => {
        if (typeof openBulkCommandModal === 'function') openBulkCommandModal();
    });
    document.getElementById('btnExportDevices')?.addEventListener('click', openDeviceExportModal);

    // A menu item ran: close the tenant-actions menu so it does not linger over the table.
    document.querySelector('#tab-devices .inv-actions-menu')?.addEventListener('click', (e) => {
        if (e.target.closest('button')) e.target.closest('details')?.removeAttribute('open');
    });

    document.querySelector('#tab-devices .inv-tabs')?.addEventListener('click', (e) => {
        const tab = e.target.closest('[data-inv-status]');
        if (!tab) return;
        const wasDecom = invStatusFilter === 'decommissioned';
        invStatusFilter = tab.dataset.invStatus;
        // Active and decommissioned rows take different actions: never mix them.
        if (wasDecom !== (invStatusFilter === 'decommissioned')) selectedDevices.clear();
        document.querySelectorAll('#tab-devices .inv-tab').forEach(t => {
            const on = t === tab;
            t.classList.toggle('active', on);
            t.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
        renderDeviceTable();
    });

    document.getElementById('deviceTableBody')?.addEventListener('change', (e) => {
        const box = e.target.closest('input[data-action="select-device"]');
        if (!box) return;
        if (box.checked) selectedDevices.add(box.dataset.key);
        else selectedDevices.delete(box.dataset.key);
        box.closest('tr')?.classList.toggle('is-selected', box.checked);
        syncInventorySelection();
    });

    document.getElementById('invSelectAll')?.addEventListener('change', (e) => {
        const on = e.target.checked;
        document.querySelectorAll('#deviceTableBody input[data-action="select-device"]').forEach(box => {
            box.checked = on;
            if (on) selectedDevices.add(box.dataset.key);
            else selectedDevices.delete(box.dataset.key);
            box.closest('tr')?.classList.toggle('is-selected', on);
        });
        syncInventorySelection();
    });

    document.getElementById('btnSelTriage')?.addEventListener('click', () => startGroupTriage('all', selectedPairs()));
    document.getElementById('btnSelPing')?.addEventListener('click', () => runPingCheck(selectedPairs()));
    document.getElementById('btnSelCommands')?.addEventListener('click', () => openBulkCommandModal([...selectedDevices]));
    document.getElementById('btnSelDecommission')?.addEventListener('click', () => openLifecycleModal('decommission'));
    document.getElementById('btnSelReactivate')?.addEventListener('click', () => openLifecycleModal('reactivate'));
    document.getElementById('btnSelDelete')?.addEventListener('click', () => openLifecycleModal('delete'));
    document.getElementById('btnInvBulkConfirm')?.addEventListener('click', runLifecycleAction);
    document.getElementById('btnInvBulkCancel')?.addEventListener('click', () => closeModal('invBulkModal'));
    document.getElementById('btnCloseInvBulk')?.addEventListener('click', () => closeModal('invBulkModal'));
    document.getElementById('btnSelClear')?.addEventListener('click', () => {
        selectedDevices.clear();
        renderDeviceTable();
    });
    document.getElementById('btnRunDeviceExport')?.addEventListener('click', exportDeviceCsv);
    document.getElementById('exportColumnList')?.addEventListener('change', () => {
        updateMemberHint();
        updateDeviceExportPreview();
    });
    ['exportFilterGroups', 'exportFilterProbes', 'exportFilterVendors', 'exportFilterRedundancy'].forEach(id => {
        document.getElementById(id)?.addEventListener('change', updateDeviceExportPreview);
    });
    document.getElementById('btnExportColsToggle')?.addEventListener('click', () => {
        const boxes = Array.from(document.querySelectorAll('#exportColumnList input'));
        const turnOn = boxes.some(b => !b.checked);
        boxes.forEach(b => { b.checked = turnOn; });
        updateMemberHint();
        updateDeviceExportPreview();
    });
    document.getElementById('btnExportPresetDevDefault')?.addEventListener('click', () => {
        applyDeviceColumnPreset(['hostname', 'ip', 'vendor', 'group', 'version', 'status']);
    });
    document.getElementById('btnExportPresetDevAll')?.addEventListener('click', () => {
        applyDeviceColumnPreset(exportColumns.map(c => c.key));
    });
    document.getElementById('btnExportPresetDevHw')?.addEventListener('click', () => {
        applyDeviceColumnPreset(['hostname', 'ip', 'vendor', 'model', 'serial', 'version', 'member_index', 'member_role', 'member_serial', 'member_model']);
    });
    document.getElementById('btnExportPresetDevNet')?.addEventListener('click', () => {
        applyDeviceColumnPreset(['hostname', 'ip', 'group', 'probe', 'ssh_port', 'transports', 'status', 'redundancy_type', 'redundancy_health']);
    });
    document.getElementById('deviceExportModal')?.addEventListener('click', (e) => {
        if (e.target.id === 'deviceExportModal' || e.target.closest('#btnCloseDeviceExport')) {
            closeModal('deviceExportModal');
        }
    });
    document.getElementById('btnAddVendor')?.addEventListener('click', addVendor);

    // Subnet Scan modal listeners
    document.getElementById('btnCloseSubnetScan')?.addEventListener('click', closeSubnetScanModal);
    document.getElementById('btnScanRunBackground')?.addEventListener('click', () => {
        closeSubnetScanModal();
        const L = (typeof i18n !== 'undefined' && i18n[currentLang]) || {};
        showToast(L.msgScanRunningBackground || (tr('devScanIsContinuingIn')), 'info');
    });
    document.getElementById('floatingScanWidget')?.addEventListener('click', () => {
        switchToDevicesAndOpenScan();
    });
    document.getElementById('subnetScanModal')?.addEventListener('click', (e) => {
        const portBtn = e.target.closest('[data-action="add-scan-port"]');
        if (portBtn && portBtn.dataset.port) {
            addScanPort(Number(portBtn.dataset.port));
        }
    });
    document.getElementById('btnAvviaScan')?.addEventListener('click', startSubnetScan);
    document.getElementById('btnScanVerify')?.addEventListener('click', verifySelectedScanRows);
    document.getElementById('btnScanAddSelected')?.addEventListener('click', addSelectedScanRows);
    document.getElementById('btnScanSelectVerified')?.addEventListener('click', selectVerifiedScanRows);

    // Triage Scope modal listeners
    document.getElementById('btnCloseTriageScope')?.addEventListener('click', closeTriageScopeModal);
    document.getElementById('btnStartGroupTriageAll')?.addEventListener('click', () => startGroupTriage('all'));

    // --- SCHEDULED TRIAGE (v13) ---
    let _schedulesCache = [];

    function openScheduledTriageModal() {
        hideScheduleForm();
        hideScheduleHistory();
        loadAndRenderSchedules();
        openModal('modalScheduledTriage');
    }

    function closeScheduledTriageModal() {
        closeModal('modalScheduledTriage');
    }

    function showScheduleForm(isEdit, sched) {
        const card = document.getElementById('scheduledTriageFormCard');
        if (!card) return;
        card.style.display = 'block';
        const titleEl = document.getElementById('schedFormTitle');
        if (titleEl) titleEl.textContent = isEdit ? tr('titleEditSchedule') : tr('titleNewSchedule');
        const editIdEl = document.getElementById('schedEditId');
        if (editIdEl) editIdEl.value = isEdit && sched ? String(sched.id) : '';
        const nameEl = document.getElementById('schedNameInput');
        if (nameEl) nameEl.value = isEdit && sched ? sched.name : '';
        const intervalEl = document.getElementById('schedIntervalSelect');
        if (intervalEl) intervalEl.value = isEdit && sched ? String(sched.interval_minutes) : '360';
        const runImmEl = document.getElementById('schedRunImmediately');
        if (runImmEl) runImmEl.checked = false;
        const enEl = document.getElementById('schedEnabled');
        if (enEl) enEl.checked = isEdit && sched ? Boolean(sched.enabled) : true;

        // Populate tenant select
        const tenantSelect = document.getElementById('schedTenantSelect');
        if (tenantSelect) {
            tenantSelect.innerHTML = '';
            const isAdm = currentRole === 'admin' || currentRole === 'super_admin';
            if (isAdm) {
                const optAll = document.createElement('option');
                optAll.value = 'all';
                optAll.textContent = tr('optFilterAll');
                tenantSelect.appendChild(optAll);
            }
            Object.keys(globalGroups).forEach(g => {
                const opt = document.createElement('option');
                opt.value = g;
                opt.textContent = g;
                tenantSelect.appendChild(opt);
            });
            if (isEdit && sched) {
                tenantSelect.value = sched.tenant;
            } else {
                // A new schedule starts in the tenant selected at the top.
                tenantSelect.value = tenantSelectSeed('', Object.keys(globalGroups), tenantSelect.value);
            }
        }

        const hasSpecificDevices = isEdit && sched && Array.isArray(sched.devices) && sched.devices.length > 0;
        const scopeAllRadio = document.getElementById('schedScopeAll');
        const scopeCustomRadio = document.getElementById('schedScopeCustom');
        if (hasSpecificDevices && scopeCustomRadio) {
            scopeCustomRadio.checked = true;
        } else if (scopeAllRadio) {
            scopeAllRadio.checked = true;
        }
        updateDevicePickerVisibility();
        renderSchedDevicePicker(hasSpecificDevices ? sched.devices : []);
    }

    function hideScheduleForm() {
        const card = document.getElementById('scheduledTriageFormCard');
        if (card) card.style.display = 'none';
    }

    function updateDevicePickerVisibility() {
        const box = document.getElementById('schedDevicePickerBox');
        const isCustom = document.getElementById('schedScopeCustom')?.checked;
        if (box) box.style.display = isCustom ? 'block' : 'none';
    }

    function renderSchedDevicePicker(selectedIps) {
        const list = document.getElementById('schedDeviceList');
        if (!list) return;
        const tenant = document.getElementById('schedTenantSelect')?.value || 'all';
        const term = (document.getElementById('schedDeviceSearch')?.value || '').trim().toLowerCase();

        let devs = globalDevices || [];
        if (tenant !== 'all') {
            devs = devs.filter(d => d.Group === tenant);
        }

        const selectedSet = new Set(selectedIps || []);
        list.querySelectorAll('input[data-sched-dev-ip]:checked').forEach(cb => {
            selectedSet.add(cb.value);
        });

        list.innerHTML = '';
        devs.forEach(d => {
            const label = `${d.Hostname || tr('ifThDevice')} (${d.IP}) ${d.Vendor || ''}`;
            if (term && !label.toLowerCase().includes(term)) return;
            const isChecked = selectedSet.has(d.IP);
            const row = document.createElement('label');
            row.style.cssText = 'display:flex; align-items:center; gap:8px; font-size:12px; padding:3px 6px; border-radius:4px; cursor:pointer;';
            row.innerHTML = `
                <input type="checkbox" aria-label="${escapeHtml(label)}" value="${escapeHtml(d.IP)}" ${isChecked ? 'checked' : ''} data-sched-dev-ip="1">
                <span><strong>${escapeHtml(d.IP)}</strong> &mdash; ${escapeHtml(d.Hostname || '')} <small style="color:var(--text-muted);">(${escapeHtml(orgLabel(d.Group || ''))})</small></span>
            `;
            list.appendChild(row);
        });

        updateSelectedDevCount();
    }

    function updateSelectedDevCount() {
        const list = document.getElementById('schedDeviceList');
        const cntEl = document.getElementById('schedSelectedDevCount');
        if (!list || !cntEl) return;
        const checked = list.querySelectorAll('input[data-sched-dev-ip]:checked').length;
        cntEl.textContent = String(checked);
    }

    async function loadAndRenderSchedules() {
        const listWrap = document.getElementById('scheduledTriageList');
        if (!listWrap) return;
        listWrap.innerHTML = '<div style="padding:16px; text-align:center; color:var(--text-muted);"><i class="fa-solid fa-circle-notch fa-spin"></i></div>';
        try {
            const res = await apiFetch('/api/triage/schedules');
            if (!res || !res.ok) {
                listWrap.innerHTML = `<div style="padding:16px; color:var(--danger); text-align:center;">${escapeHtml(tr('devUnknownError'))}</div>`;
                return;
            }
            _schedulesCache = await res.json();
            renderSchedulesList();
        } catch {
            listWrap.innerHTML = `<div style="padding:16px; color:var(--danger); text-align:center;">${escapeHtml(tr('devUnknownError'))}</div>`;
        }
    }

    function renderSchedulesList() {
        const listWrap = document.getElementById('scheduledTriageList');
        if (!listWrap) return;
        listWrap.innerHTML = '';
        if (!_schedulesCache || _schedulesCache.length === 0) {
            listWrap.innerHTML = `
                <div style="padding: 24px; text-align: center; color: var(--text-muted); border: 1px dashed var(--border); border-radius: 8px;">
                    <i class="fa-solid fa-calendar-xmark" style="font-size: 28px; margin-bottom: 8px; opacity: 0.6;"></i>
                    <p style="margin: 0; font-size: 13px;">${escapeHtml(tr('schedNoSchedules'))}</p>
                </div>
            `;
            return;
        }

        _schedulesCache.forEach(s => {
            const card = document.createElement('div');
            card.className = 'panel';
            card.style.cssText = 'padding: 12px 14px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; display: flex; flex-direction: column; gap: 8px;';

            const nextDate = s.next_run_ts ? new Date(s.next_run_ts * 1000).toLocaleString() : tr('schedNeverRun');
            const lastDate = s.last_run_ts ? new Date(s.last_run_ts * 1000).toLocaleString() : tr('schedNeverRun');

            let statusBadge = '';
            if (s.last_status === 'success') {
                statusBadge = `<span class="badge" style="background:rgba(34,197,94,0.15); color:var(--success);"><i class="fa-solid fa-check"></i> ${escapeHtml(tr('schedStatusSuccess'))}</span>`;
            } else if (s.last_status === 'failed') {
                statusBadge = `<span class="badge" style="background:rgba(239,68,68,0.15); color:var(--danger);"><i class="fa-solid fa-xmark"></i> ${escapeHtml(tr('schedStatusFailed'))}</span>`;
            } else if (s.last_status === 'partial_failure') {
                statusBadge = `<span class="badge" style="background:rgba(234,179,8,0.15); color:var(--warning);"><i class="fa-solid fa-triangle-exclamation"></i> ${escapeHtml(tr('schedStatusPartial'))}</span>`;
            } else if (s.last_status === 'running') {
                statusBadge = `<span class="badge" style="background:rgba(59,130,246,0.15); color:var(--primary);"><i class="fa-solid fa-circle-notch fa-spin"></i> ${escapeHtml(tr('schedStatusRunning'))}</span>`;
            } else {
                statusBadge = `<span class="badge" style="background:var(--surface-3); color:var(--text-muted);">${escapeHtml(tr('schedStatusIdle'))}</span>`;
            }

            const deviceScopeLabel = (s.devices && s.devices.length > 0)
                ? tr('schedDevicesCount', { count: s.devices.length })
                : tr('schedAllDevices', { count: s.tenant === 'all' ? (globalDevices || []).length : (globalDevices || []).filter(d => d.Group === s.tenant).length });

            const isWrite = currentRole !== 'viewer';

            card.innerHTML = `
                <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: 10px;">
                    <div>
                        <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px; flex-wrap: wrap;">
                            <strong style="font-size: 13.5px;">${escapeHtml(s.name)}</strong>
                            <span class="badge" style="background: var(--surface-3); color: var(--text);"><i class="fa-solid fa-location-dot" style="color:var(--primary);"></i> ${escapeHtml(s.tenant === 'all' ? tr('optFilterAll') : s.tenant)}</span>
                            <span class="badge" style="background: var(--surface-3); color: var(--text-muted);"><i class="fa-solid fa-clock"></i> ${escapeHtml(tr('schedEveryInterval', { m: s.interval_minutes }))}</span>
                            <span class="badge" style="background: var(--surface-3); color: var(--text-muted);"><i class="fa-solid fa-network-wired"></i> ${escapeHtml(deviceScopeLabel)}</span>
                        </div>
                        <div style="font-size: 11.5px; color: var(--text-muted); display: flex; gap: 14px; flex-wrap: wrap;">
                            <span>${escapeHtml(tr('schedNextRun', { time: nextDate }))}</span>
                            <span>${escapeHtml(tr('schedLastRun', { time: lastDate }))}</span>
                            ${s.last_summary ? `<span>&bull; ${escapeHtml(s.last_summary)}</span>` : ''}
                        </div>
                    </div>
                    <div style="display: flex; align-items: center; gap: 8px;">
                        ${statusBadge}
                        <label class="switch" style="transform: scale(0.8); margin:0;" title="${escapeHtml(tr('lblSchedEnabled'))}">
                            <input type="checkbox" ${s.enabled ? 'checked' : ''} ${!isWrite ? 'disabled' : ''} data-action="toggle-sched" data-id="${s.id}">
                            <span class="slider round"></span>
                        </label>
                    </div>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 6px; padding-top: 6px; border-top: 1px solid var(--border); margin-top: 2px;">
                    ${isWrite ? `
                    <button type="button" class="btn btn-secondary btn-small" data-action="run-sched" data-id="${s.id}" title="${escapeHtml(tr('schedRunNow'))}">
                        <i class="fa-solid fa-play" style="color:var(--success);"></i> ${escapeHtml(tr('schedRunNow'))}
                    </button>
                    ` : ''}
                    <button type="button" class="btn btn-secondary btn-small" data-action="history-sched" data-id="${s.id}" title="${escapeHtml(tr('schedHistory'))}">
                        <i class="fa-solid fa-clock-rotate-left"></i> ${escapeHtml(tr('schedHistory'))}
                    </button>
                    ${isWrite ? `
                    <button type="button" class="btn btn-secondary btn-small" data-action="edit-sched" data-id="${s.id}" title="${escapeHtml(tr('schedEdit'))}">
                        <i class="fa-solid fa-pen"></i> ${escapeHtml(tr('schedEdit'))}
                    </button>
                    <button type="button" class="btn btn-secondary btn-small" style="color:var(--danger);" data-action="delete-sched" data-id="${s.id}" title="${escapeHtml(tr('schedDelete'))}">
                        <i class="fa-solid fa-trash"></i> ${escapeHtml(tr('schedDelete'))}
                    </button>
                    ` : ''}
                </div>
            `;
            listWrap.appendChild(card);
        });
    }

    async function saveScheduleForm() {
        const name = (document.getElementById('schedNameInput')?.value || '').trim();
        if (!name) {
            uiAlert(tr('lblSchedName'));
            return;
        }
        const tenant = document.getElementById('schedTenantSelect')?.value;
        const interval_minutes = Number(document.getElementById('schedIntervalSelect')?.value || 360);
        const enabled = document.getElementById('schedEnabled')?.checked ?? true;
        const run_immediately = document.getElementById('schedRunImmediately')?.checked ?? false;

        let devices = null;
        if (document.getElementById('schedScopeCustom')?.checked) {
            const checkedBoxes = document.querySelectorAll('#schedDeviceList input[data-sched-dev-ip]:checked');
            devices = Array.from(checkedBoxes).map(cb => cb.value);
        }

        const payload = {
            name,
            tenant,
            devices,
            interval_minutes,
            enabled,
            run_immediately,
        };

        const editId = document.getElementById('schedEditId')?.value;
        const url = editId ? `/api/triage/schedules/${editId}` : '/api/triage/schedules';
        const method = editId ? 'PUT' : 'POST';

        try {
            const res = await apiFetch(url, {
                method,
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (res && res.ok) {
                showToast(editId ? tr('schedUpdatedSuccess') : tr('schedCreatedSuccess'), 'success');
                hideScheduleForm();
                await loadAndRenderSchedules();
                if (run_immediately) {
                    startTriageStatusPolling();
                }
            } else {
                const err = await res.json().catch(() => ({}));
                uiAlert(err.detail || tr('devUnknownError'));
            }
        } catch {
            uiAlert(tr('devUnknownError'));
        }
    }

    async function toggleScheduleEnabled(id, enabled) {
        const sched = _schedulesCache.find(s => s.id === id);
        if (!sched) return;
        const payload = {
            name: sched.name,
            tenant: sched.tenant,
            devices: sched.devices,
            interval_minutes: sched.interval_minutes,
            enabled: enabled,
            run_immediately: false,
        };
        try {
            const res = await apiFetch(`/api/triage/schedules/${id}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (res && res.ok) {
                sched.enabled = enabled;
            } else {
                await toastApiError(res);
                await loadAndRenderSchedules();  // the switch goes back to what is saved
            }
        } catch { }
    }

    async function runScheduleNow(id) {
        try {
            const res = await apiFetch(`/api/triage/schedules/${id}/run`, { method: 'POST' });
            if (res && res.ok) {
                const data = await res.json();
                showToast(data.message || tr('schedRunTriggered'), 'info');
                startTriageStatusPolling();
                await loadAndRenderSchedules();
            } else {
                const err = await res.json().catch(() => ({}));
                uiAlert(err.detail || tr('devUnknownError'));
            }
        } catch {
            uiAlert(tr('devUnknownError'));
        }
    }

    async function deleteScheduleItem(id) {
        const sched = _schedulesCache.find(s => s.id === id);
        const name = sched ? sched.name : String(id);
        if (!await uiConfirm(tr('schedConfirmDelete', { name }))) return;

        try {
            const res = await apiFetch(`/api/triage/schedules/${id}`, { method: 'DELETE' });
            if (res && res.ok) {
                showToast(tr('schedDeletedSuccess'), 'success');
                await loadAndRenderSchedules();
            } else {
                const err = await res.json().catch(() => ({}));
                uiAlert(err.detail || tr('devUnknownError'));
            }
        } catch {
            uiAlert(tr('devUnknownError'));
        }
    }

    async function openScheduleHistory(id) {
        const listWrap = document.getElementById('scheduledTriageListWrap');
        const historyPanel = document.getElementById('scheduledTriageHistoryPanel');
        const tableWrap = document.getElementById('schedHistoryTableWrap');
        if (!listWrap || !historyPanel || !tableWrap) return;

        listWrap.style.display = 'none';
        hideScheduleForm();
        historyPanel.style.display = 'block';
        tableWrap.innerHTML = '<div style="padding:16px; text-align:center; color:var(--text-muted);"><i class="fa-solid fa-circle-notch fa-spin"></i></div>';

        try {
            const res = await apiFetch(`/api/triage/schedules/${id}/history`);
            if (!res || !res.ok) {
                tableWrap.innerHTML = `<div style="padding:16px; color:var(--danger);">${escapeHtml(tr('devUnknownError'))}</div>`;
                return;
            }
            const logs = await res.json();
            if (!logs || logs.length === 0) {
                tableWrap.innerHTML = `<div style="padding:20px; text-align:center; color:var(--text-muted);">${escapeHtml(tr('schedNoHistory'))}</div>`;
                return;
            }
            let html = `
                <table style="width:100%; border-collapse:collapse; font-size:12px;">
                    <thead>
                        <tr style="border-bottom:1px solid var(--border); text-align:left;">
                            <th style="padding:6px 8px;">${escapeHtml(tr('schedColTime'))}</th>
                            <th style="padding:6px 8px;">${escapeHtml(tr('schedColTenant'))}</th>
                            <th style="padding:6px 8px;">${escapeHtml(tr('schedColDevices'))}</th>
                            <th style="padding:6px 8px;">${escapeHtml(tr('schedColStatus'))}</th>
                            <th style="padding:6px 8px;">${escapeHtml(tr('schedColSummary'))}</th>
                        </tr>
                    </thead>
                    <tbody>
            `;
            logs.forEach(l => {
                const dStr = new Date(l.ts * 1000).toLocaleString();
                let stBadge = l.status;
                if (l.status === 'success') {
                    stBadge = `<span class="badge" style="background:rgba(34,197,94,0.15); color:var(--success);">${escapeHtml(tr('schedStatusSuccess'))}</span>`;
                } else if (l.status === 'failed') {
                    stBadge = `<span class="badge" style="background:rgba(239,68,68,0.15); color:var(--danger);">${escapeHtml(tr('schedStatusFailed'))}</span>`;
                } else if (l.status === 'partial_failure') {
                    stBadge = `<span class="badge" style="background:rgba(234,179,8,0.15); color:var(--warning);">${escapeHtml(tr('schedStatusPartial'))}</span>`;
                }
                html += `
                    <tr style="border-bottom:1px solid var(--border);">
                        <td style="padding:6px 8px; white-space:nowrap;">${escapeHtml(dStr)}</td>
                        <td style="padding:6px 8px;">${escapeHtml(l.tenant)}</td>
                        <td style="padding:6px 8px;">${l.device_count}</td>
                        <td style="padding:6px 8px;">${stBadge}</td>
                        <td style="padding:6px 8px; color:var(--text-muted);">${escapeHtml(l.summary || '')}</td>
                    </tr>
                `;
            });
            html += '</tbody></table>';
            tableWrap.innerHTML = html;
        } catch {
            tableWrap.innerHTML = `<div style="padding:16px; color:var(--danger);">${escapeHtml(tr('devUnknownError'))}</div>`;
        }
    }

    function hideScheduleHistory() {
        const listWrap = document.getElementById('scheduledTriageListWrap');
        const historyPanel = document.getElementById('scheduledTriageHistoryPanel');
        if (listWrap) listWrap.style.display = 'block';
        if (historyPanel) historyPanel.style.display = 'none';
    }

    // Scheduled Triage event listeners
    document.getElementById('btnScheduledTriage')?.addEventListener('click', openScheduledTriageModal);
    document.getElementById('btnCloseScheduledTriage')?.addEventListener('click', closeScheduledTriageModal);
    document.getElementById('btnOpenNewScheduleForm')?.addEventListener('click', () => showScheduleForm(false));
    document.getElementById('btnCancelScheduleForm')?.addEventListener('click', hideScheduleForm);
    document.getElementById('btnSaveSchedule')?.addEventListener('click', saveScheduleForm);
    document.getElementById('btnCloseSchedHistory')?.addEventListener('click', hideScheduleHistory);

    document.getElementById('schedTenantSelect')?.addEventListener('change', () => {
        renderSchedDevicePicker([]);
    });

    document.querySelectorAll('input[name="schedDeviceScope"]').forEach(radio => {
        radio.addEventListener('change', updateDevicePickerVisibility);
    });

    document.getElementById('schedDeviceSearch')?.addEventListener('input', () => {
        renderSchedDevicePicker();
    });

    document.getElementById('schedDeviceList')?.addEventListener('change', (e) => {
        if (e.target.matches('input[data-sched-dev-ip]')) {
            updateSelectedDevCount();
        }
    });

    document.getElementById('scheduledTriageList')?.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-action]');
        if (!btn) return;
        const action = btn.dataset.action;
        const id = Number(btn.dataset.id);
        if (!id) return;

        if (action === 'run-sched') {
            runScheduleNow(id);
        } else if (action === 'history-sched') {
            openScheduleHistory(id);
        } else if (action === 'edit-sched') {
            const sched = _schedulesCache.find(s => s.id === id);
            if (sched) showScheduleForm(true, sched);
        } else if (action === 'delete-sched') {
            deleteScheduleItem(id);
        }
    });

    document.getElementById('scheduledTriageList')?.addEventListener('change', (e) => {
        if (e.target.matches('input[data-action="toggle-sched"]')) {
            const id = Number(e.target.dataset.id);
            if (id) {
                toggleScheduleEnabled(id, e.target.checked);
            }
        }
    });

    // --- OT CONFIG / PROJECT VAULT ---

    let _otVaultIp = '';
    let _otVaultTenant = '';

    function _otVaultFormatBytes(n) {
        const val = Number(n) || 0;
        if (val < 1024) return `${val} B`;
        if (val < 1024 * 1024) return `${(val / 1024).toFixed(1)} KB`;
        return `${(val / (1024 * 1024)).toFixed(2)} MB`;
    }

    async function openOtVault(ip, tenant) {
        _otVaultIp = String(ip || '');
        _otVaultTenant = tenant || '';
        const dev = findDevice(_otVaultIp, tenant);
        const sub = document.getElementById('otVaultDeviceSubtitle');
        if (sub) {
            const name = dev && dev.Hostname ? `${dev.Hostname} · ` : '';
            const vend = dev && dev.Vendor ? ` (${dev.Vendor})` : '';
            sub.textContent = `${name}${_otVaultIp}${vend}`;
        }
        const fIn = document.getElementById('otVaultFileInput');
        if (fIn) fIn.value = '';
        const vIn = document.getElementById('otVaultVersionInput');
        if (vIn) vIn.value = '';
        const nIn = document.getElementById('otVaultNotesInput');
        if (nIn) nIn.value = '';
        openModal('otVaultModal');
        await refreshOtVault();
    }

    async function refreshOtVault() {
        const listEl = document.getElementById('otVaultList');
        const bannerEl = document.getElementById('otVaultIntegrityBanner');
        if (!listEl || !_otVaultIp) return;
        listEl.innerHTML = `<div style="padding:16px; text-align:center; color:var(--text-muted); font-size:12px;">${escapeHtml(tr('otVaultLoading'))}</div>`;
        try {
            const res = await apiFetch(`/api/ot-vault/${encodeURIComponent(_otVaultIp)}${tenantQuery(_otVaultTenant)}`);
            if (!res || !res.ok) {
                listEl.innerHTML = `<div class="alert-box alert-danger">${escapeHtml(tr('otVaultLoadError'))}</div>`;
                return;
            }
            const data = await res.json();
            renderOtVaultList(data.versions || [], data.integrity || {});
        } catch (_err) {
            if (bannerEl) bannerEl.textContent = '';
            listEl.innerHTML = `<div class="alert-box alert-danger">${escapeHtml(tr('otVaultLoadError'))}</div>`;
        }
    }

    function renderOtVaultList(versions, integrity) {
        const listEl = document.getElementById('otVaultList');
        const bannerEl = document.getElementById('otVaultIntegrityBanner');
        if (!listEl) return;

        const statusMap = {};
        (integrity && integrity.results ? integrity.results : []).forEach(r => {
            statusMap[r.version_id] = r.status;
        });

        if (bannerEl) {
            if (!versions.length) {
                bannerEl.textContent = tr('otVaultEmptyBanner');
                bannerEl.style.color = 'var(--text-muted)';
            } else if (integrity && integrity.ok === false) {
                bannerEl.textContent = tr('otVaultIntegrityBad');
                bannerEl.style.color = 'var(--danger, #ef4444)';
            } else {
                bannerEl.textContent = tr('otVaultIntegrityOk').replace('{n}', String(versions.length));
                bannerEl.style.color = 'var(--success, #22c55e)';
            }
        }

        if (!versions.length) {
            listEl.innerHTML = `<div style="padding:20px; text-align:center; color:var(--text-muted); font-size:12px;">${escapeHtml(tr('otVaultEmpty'))}</div>`;
            return;
        }

        const isAdmin = typeof currentRole !== 'undefined' && (currentRole === 'admin' || currentRole === 'super_admin');
        listEl.innerHTML = versions.map(v => {
            const st = statusMap[v.version_id] || 'ok';
            const stBadge = st === 'ok'
                ? `<span style="color:#16a34a; font-weight:600; font-size:11px;">SHA-256 OK</span>`
                : `<span style="color:#dc2626; font-weight:700; font-size:11px;">${escapeHtml(st.toUpperCase())}</span>`;
            const revHtml = v.project_version ? ` · <code>${escapeHtml(v.project_version)}</code>` : '';
            const notesHtml = v.notes ? `<div style="font-size:11px; color:var(--text-muted); margin-top:3px;">${escapeHtml(v.notes)}</div>` : '';
            const delBtn = isAdmin
                ? `<button type="button" class="btn btn-secondary btn-small" data-action="ot-vault-delete" data-vid="${escapeHtml(v.version_id)}" aria-label="${escapeHtml(tr('uiDelete'))}" title="${escapeHtml(tr('uiDelete'))}"><i class="fa-solid fa-trash-can"></i></button>`
                : '';
            return `<div style="display:flex; justify-content:space-between; align-items:center; gap:10px; padding:10px; border-bottom:1px solid var(--border);">
                <div style="min-width:0; flex:1;">
                    <div style="font-weight:600; font-size:13px; overflow:hidden; text-overflow:ellipsis;">${escapeHtml(v.filename)}${revHtml}</div>
                    <div style="font-size:11px; color:var(--text-muted); margin-top:2px;">
                        <span>${escapeHtml(v.artifact_type || '')}</span> ·
                        <span>${escapeHtml(_otVaultFormatBytes(v.size))}</span> ·
                        <span>${escapeHtml(v.uploaded_at || '')}</span> ·
                        ${stBadge}
                    </div>
                    <div style="font-size:11px; font-family:monospace; color:var(--text-muted); word-break:break-all; margin-top:2px;">${escapeHtml(v.sha256 || '')}</div>
                    ${notesHtml}
                </div>
                <div style="display:flex; gap:6px; flex-shrink:0;">
                    <button type="button" class="btn btn-secondary btn-small" data-action="ot-vault-download" data-vid="${escapeHtml(v.version_id)}" aria-label="${escapeHtml(tr('otVaultDownload'))}" title="${escapeHtml(tr('otVaultDownload'))}"><i class="fa-solid fa-download"></i></button>
                    ${delBtn}
                </div>
            </div>`;
        }).join('');
    }

    function _readFileAsBase64(file) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => {
                const res = String(reader.result || '');
                const idx = res.indexOf(',');
                resolve(idx >= 0 ? res.slice(idx + 1) : res);
            };
            reader.onerror = () => reject(reader.error || new Error('File read error'));
            reader.readAsDataURL(file);
        });
    }

    async function uploadOtVaultArtifact() {
        const fIn = /** @type {HTMLInputElement|null} */ (document.getElementById('otVaultFileInput'));
        const file = fIn && fIn.files && fIn.files[0];
        if (!file) {
            showToast(tr('otVaultPickFile'), 'warning');
            return;
        }
        const typeEl = /** @type {HTMLSelectElement|null} */ (document.getElementById('otVaultTypeSelect'));
        const revEl = /** @type {HTMLInputElement|null} */ (document.getElementById('otVaultVersionInput'));
        const noteEl = /** @type {HTMLInputElement|null} */ (document.getElementById('otVaultNotesInput'));
        const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('btnOtVaultUpload'));
        if (btn) btn.disabled = true;
        try {
            const content_b64 = await _readFileAsBase64(file);
            const res = await apiFetch(`/api/ot-vault/${encodeURIComponent(_otVaultIp)}${tenantQuery(_otVaultTenant)}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    filename: file.name,
                    content_b64,
                    artifact_type: typeEl ? typeEl.value : '',
                    project_version: revEl ? revEl.value : '',
                    notes: noteEl ? noteEl.value : '',
                }),
            });
            if (!res || !res.ok) {
                const err = res ? await res.json().catch(() => ({})) : {};
                showToast((err && err.detail) || tr('otVaultUploadError'), 'error');
                return;
            }
            const out = await res.json();
            showToast(out.deduplicated ? tr('otVaultDeduplicated') : tr('otVaultUploaded'), 'success');
            if (fIn) fIn.value = '';
            if (noteEl) noteEl.value = '';
            await refreshOtVault();
        } catch (_err) {
            showToast(tr('otVaultUploadError'), 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function verifyOtVaultIntegrity() {
        if (!_otVaultIp) return;
        const res = await apiFetch(`/api/ot-vault/${encodeURIComponent(_otVaultIp)}/verify${tenantQuery(_otVaultTenant)}`, { method: 'POST' });
        if (!res || !res.ok) {
            showToast(tr('otVaultVerifyError'), 'error');
            return;
        }
        const check = await res.json();
        showToast(check.ok ? tr('otVaultVerifyPass') : tr('otVaultIntegrityBad'), check.ok ? 'success' : 'error');
        await refreshOtVault();
    }

    async function downloadOtVaultArtifact(vid) {
        if (!_otVaultIp || !vid) return;
        try {
            const res = await apiFetch(`/api/ot-vault/${encodeURIComponent(_otVaultIp)}/download/${encodeURIComponent(vid)}${tenantQuery(_otVaultTenant)}`);
            if (!res || !res.ok) {
                const err = res ? await res.json().catch(() => ({})) : {};
                showToast((err && err.detail) || tr('alertDownloadError'), 'error');
                return;
            }
            const blob = await res.blob();
            const disp = res.headers.get('content-disposition') || '';
            let fname = 'artifact.bin';
            const match = /filename[^;=\n]*=((['"]).*?\2|[^;\n]*)/.exec(disp);
            if (match && match[1]) fname = match[1].replace(/['"]/g, '');
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.style.display = 'none';
            a.href = url;
            a.download = fname;
            document.body.appendChild(a);
            a.click();
            window.URL.revokeObjectURL(url);
            document.body.removeChild(a);
        } catch (_err) {
            showToast(tr('alertNetworkDownloadError'), 'error');
        }
    }

    async function deleteOtVaultArtifact(vid) {
        if (!_otVaultIp || !vid) return;
        const res = await apiFetch(`/api/ot-vault/${encodeURIComponent(_otVaultIp)}/${encodeURIComponent(vid)}${tenantQuery(_otVaultTenant)}`, { method: 'DELETE' });
        if (!res || !res.ok) {
            showToast(tr('otVaultDeleteError'), 'error');
            return;
        }
        showToast(tr('otVaultDeleted'), 'info');
        await refreshOtVault();
    }

    document.getElementById('btnCloseOtVaultModal')?.addEventListener('click', () => closeModal('otVaultModal'));
    document.getElementById('btnOtVaultUpload')?.addEventListener('click', uploadOtVaultArtifact);
    document.getElementById('btnOtVaultVerify')?.addEventListener('click', verifyOtVaultIntegrity);
    document.getElementById('otVaultList')?.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-action]');
        if (!btn) return;
        const vid = btn.dataset.vid;
        if (btn.dataset.action === 'ot-vault-download') downloadOtVaultArtifact(vid);
        else if (btn.dataset.action === 'ot-vault-delete') deleteOtVaultArtifact(vid);
    });

