// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// --- INVIO COMANDI MASSIVO (BULK) ---
// Estratto dal blocco inline di templates/dashboard.html (CSP senza
// 'unsafe-inline').

let _bulkJobInterval = null;

// preselect: selKey() of the devices to tick on open (the inventory's bulk
// selection). A target is tenant + IP: two tenants may own the same address.
function openBulkCommandModal(preselect = []) {
    // Popola il filtro gruppo
    const gf = document.getElementById('bulkGroupFilter');
    gf.innerHTML = `<option value="all">${tr('optFilterAll')}</option>` +
        Object.keys(globalGroups).map(g => `<option value="${escapeHtml(g)}">${escapeHtml(orgLabel(g))}</option>`).join('');
    // A preselection can span tenants: show them all so none is hidden and lost.
    gf.value = preselect.length ? 'all' : tenantSelectSeed('', Object.keys(globalGroups), 'all');

    document.getElementById('bulkSelectAll').checked = false;
    document.getElementById('bulkMode').value = 'exec';
    document.getElementById('bulkSave').checked = false;
    document.getElementById('bulkCommands').value = '';
    document.getElementById('bulkResults').style.display = 'none';
    document.getElementById('bulkResultsList').innerHTML = '';
    document.getElementById('bulkStatus').textContent = '';
    const btn = document.getElementById('btnBulkRun');
    btn.disabled = false;
    btn.innerHTML = tr('btnBulkRun');

    renderBulkTargets();
    if (preselect.length) {
        const wanted = new Set(preselect);
        document.querySelectorAll('#bulkTargetList .bulk-target').forEach(cb => { cb.checked = wanted.has(cb.value); });
        syncBulkSelectAll();
    }
    openModal('bulkCommandModal');
}

function closeBulkCommandModal() {
    if (_bulkJobInterval) { clearInterval(_bulkJobInterval); _bulkJobInterval = null; }
    closeModal('bulkCommandModal');
}

function renderBulkTargets() {
    const group = document.getElementById('bulkGroupFilter').value;
    // Preserva le selezioni correnti durante il re-render
    const checked = new Set(getSelectedBulkTargets());
    const list = document.getElementById('bulkTargetList');
    const rows = globalDevices
        .filter(d => group === 'all' || d.Group === group)
        .map(d => {
            const isOn = checked.has(selKey(d)) ? 'checked' : '';
            const hn = d.Hostname ? escapeHtml(d.Hostname) : '<span style="color:var(--text-muted)">—</span>';
            return `<label style="display:flex; align-items:center; gap:8px; padding:5px 6px; font-size:12px; cursor:pointer; border-radius:0;">
                <input type="checkbox" class="bulk-target" value="${escapeHtml(selKey(d))}" ${isOn}>
                <span style="font-family:var(--font-code); color:var(--primary);">${escapeHtml(d.IP)}</span>
                <span>${hn}</span>
                <span class="badge" style="margin-left:auto;">${escapeHtml(orgLabel(d.Group))}</span>
            </label>`;
        }).join('');
    list.innerHTML = rows || `<div style="padding:12px; color:var(--text-muted); font-size:12px;">${tr('bulkNoDevicesInThis')}</div>`;
    syncBulkSelectAll();
}

function toggleAllBulkTargets(on) {
    document.querySelectorAll('#bulkTargetList .bulk-target').forEach(cb => { cb.checked = on; });
}

function syncBulkSelectAll() {
    const boxes = [...document.querySelectorAll('#bulkTargetList .bulk-target')];
    const all = boxes.length > 0 && boxes.every(cb => cb.checked);
    document.getElementById('bulkSelectAll').checked = all;
}

function getSelectedBulkTargets() {
    return [...document.querySelectorAll('#bulkTargetList .bulk-target:checked')].map(cb => cb.value);
}

async function startBulkCommand() {
    if (_bulkJobInterval) { clearInterval(_bulkJobInterval); _bulkJobInterval = null; }

    const devices = getSelectedBulkTargets().map(k => {
        const [tenant, ip] = JSON.parse(k);
        return { tenant, ip };
    });
    const commands = document.getElementById('bulkCommands').value;
    const mode = document.getElementById('bulkMode').value;
    const save = document.getElementById('bulkSave').checked;

    if (devices.length === 0) { alert(tr('bulkSelectAtLeastOne')); return; }
    if (!commands.trim()) { alert(tr('bulkEnterAtLeastOne')); return; }

    const btn = document.getElementById('btnBulkRun');
    btn.disabled = true;
    btn.innerHTML = tr('bulkIClassFaSolid');
    document.getElementById('bulkResults').style.display = 'block';
    document.getElementById('bulkResultsList').innerHTML = '';
    document.getElementById('bulkProgressBar').style.transform = 'scaleX(0)';
    document.getElementById('bulkStatus').textContent = tr('bulkStarting');

    const res = await apiFetch('/api/bulk-command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ devices, commands, mode, save }),
    });
    if (!res || !res.ok) {
        const err = res ? await res.json() : { detail: tr('uiNetworkError') };
        document.getElementById('bulkStatus').textContent =
            (tr('uiError')) + (err.detail || '');
        btn.disabled = false;
        btn.innerHTML = tr('btnBulkRun');
        return;
    }
    const { job_id, total } = await res.json();
    pollBulkJob(job_id, total);
}

function pollBulkJob(jobId, total) {
    _bulkJobInterval = setInterval(async () => {
        const res = await apiFetch(`/api/bulk-command/${jobId}`);
        if (!res || !res.ok) {
            clearInterval(_bulkJobInterval); _bulkJobInterval = null;
            const b = document.getElementById('btnBulkRun');
            b.disabled = false; b.innerHTML = tr('btnBulkRun');
            return;
        }
        const data = await res.json();
        const pct = total > 0 ? Math.round((data.progress / total) * 100) : 0;
        document.getElementById('bulkProgressBar').style.transform = `scaleX(${pct / 100})`;
        document.getElementById('bulkStatus').textContent =
            tr('bulkRunningDevices', {progress: data.progress, total: total});
        renderBulkResults(data.results || []);

        if (data.status !== 'running') {
            clearInterval(_bulkJobInterval); _bulkJobInterval = null;
            document.getElementById('bulkProgressBar').style.transform = 'scaleX(1)';
            const ok  = (data.results || []).filter(r => r.result && r.result.status === 'success').length;
            const err = (data.results || []).length - ok;
            document.getElementById('bulkStatus').textContent =
                tr('bulkCompletedOkErrors', {ok: ok, err: err});
            const b = document.getElementById('btnBulkRun');
            b.disabled = false; b.innerHTML = tr('btnBulkRun');
        }
    }, 1500);
}

function renderBulkResults(results) {
    const list = document.getElementById('bulkResultsList');
    list.innerHTML = results.map(r => {
        const ok = r.result && r.result.status === 'success';
        const incomplete = r.result && r.result.status === 'partial';
        const body = r.result ? (r.result.message || r.result.output || '') : '';
        return `<details style="border-bottom:1px solid var(--border);">
            <summary style="padding:8px 12px; cursor:pointer; display:flex; align-items:center; gap:8px; font-size:12px; list-style:none;">
                <span style="color:${ok ? 'var(--success)' : incomplete ? 'var(--warning)' : 'var(--danger)'}; font-weight:700;">${ok ? 'OK' : incomplete ? tr('bulkIncomplete') : 'KO'}</span>
                <strong>${escapeHtml(r.hostname || r.ip)}</strong>
                <span style="font-family:var(--font-code); color:var(--text-muted);">${escapeHtml(r.ip)}</span>
                <span class="badge" style="margin-left:auto;">${escapeHtml(orgLabel(r.tenant))}</span>
            </summary>
            <pre style="margin:0; padding:10px 12px; background:var(--surface); color:var(--text); font-family:var(--font-code); font-size:11px; white-space:pre-wrap; word-break:break-word; max-height:220px; overflow:auto;">${escapeHtml(body) || '<span style="color:var(--text-muted)">—</span>'}</pre>
        </details>`;
    }).join('');
}

document.getElementById('bulkCommandModal')?.addEventListener('click', (e) => {
    if (e.target.id === 'bulkCommandModal' || e.target.closest('#btnCloseBulkCommand')) {
        closeBulkCommandModal();
    }
});
document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && document.getElementById('bulkCommandModal')?.style.display === 'flex') {
        closeBulkCommandModal();
    }
});

document.getElementById('bulkTargetList')?.addEventListener('change', (e) => {
    if (e.target.classList.contains('bulk-target')) {
        syncBulkSelectAll();
    }
});

document.getElementById('bulkGroupFilter')?.addEventListener('change', renderBulkTargets);
document.getElementById('bulkSelectAll')?.addEventListener('change', (e) => toggleAllBulkTargets(e.target.checked));
document.getElementById('btnBulkRun')?.addEventListener('click', startBulkCommand);


