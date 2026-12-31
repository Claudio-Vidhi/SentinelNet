// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
//
// Manual config upload for devices SentinelNet cannot reach: the commands to
// run, the session logs dropped in, one review card per file, then one POST
// per device. Opened from the Import tab and from a manual device's row.
(function () {
    const $ = (id) => document.getElementById(id);
    // fixed: a manual device being re-uploaded from its row (fields locked).
    // gen: bumped on every (re)open and review entry so a slower async run can tell it is stale.
    // vdom: the last valid name typed in the multi-VDOM block.
    const mc = { guide: null, files: [], rows: [], results: null, fixed: null, gen: 0, vdom: 'root' };

    // Analysis id -> [label key, tab that shows it].
    const ANALYSIS_TABS = {
        analyzer: ['mcAnAnalyzer', 'tab-config'],
        audit: ['mcAnAudit', 'tab-netsec-audit'],
        policy: ['mcAnPolicy', 'tab-policy-test'],
        drift: ['mcAnDrift', 'tab-config-drift'],
        routes: ['mcAnRoutes', 'tab-routes'],
        cve: ['mcAnCve', 'tab-security'],
    };

    const optionsHtml = (items, current, blankLabel) =>
        (blankLabel !== undefined ? `<option value="">${escapeHtml(blankLabel)}</option>` : '')
        + items.map(([value, label]) => `<option value="${escapeHtml(value)}"${value === current ? ' selected' : ''}>${escapeHtml(label)}</option>`).join('');

    const vendorItems = () => (mc.guide?.vendors || []).map((v) => [v.vendor, v.vendor.toUpperCase()]);

    async function loadGuide() {
        if (mc.guide) return mc.guide;
        const res = await apiFetch('/api/manual-config/guide');
        if (!res || !res.ok) return null;
        mc.guide = await res.json();
        $('mcVendor').innerHTML = optionsHtml(vendorItems(), '');
        return mc.guide;
    }

    function vendorValue() {
        const sel = $('mcVendor');
        return sel instanceof HTMLSelectElement ? sel.value : '';
    }

    function renderGuide() {
        const v = (mc.guide?.vendors || []).find((x) => x.vendor === vendorValue());
        if (!v) return;
        $('mcPaging').textContent = v.paging || tr('mcNoPaging');
        $('mcCommands').textContent = v.commands.join('\n');
        // Per-section commands replace the backup command (commands[0]); the info ones stay.
        $('mcSectionsBlock').hidden = !v.sections.length;
        $('mcSections').textContent = [...v.sections, ...v.commands.slice(1)].join('\n');
        $('mcVdomBlock').hidden = !v.sections_vdom.global;
        renderVdom();
        $('mcNotes').innerHTML = v.notes.map((k) => `<li>${escapeHtml(tr(k))}</li>`).join('');
    }

    // A VDOM name FortiOS accepts; anything else keeps the last valid one.
    function vdomName(value, last) {
        const v = String(value || '').trim();
        return /^[A-Za-z0-9_-]{1,31}$/.test(v) ? v : last;
    }

    // Multi-VDOM: paging (system console is global) and global sections under
    // config global, the rest in the VDOM; the info commands run in global.
    function vdomCommands(split, paging, info, name) {
        return ['config global', ...(paging ? [paging] : []), ...split.global, ...info, 'end',
            'config vdom', `edit ${name}`, ...split.vdom, 'end'].join('\n');
    }

    function renderVdom() {
        const v = (mc.guide?.vendors || []).find((x) => x.vendor === vendorValue());
        if (!v?.sections_vdom.global) return;
        const input = $('mcVdomName');
        mc.vdom = vdomName(input instanceof HTMLInputElement ? input.value : '', mc.vdom);
        $('mcVdomCommands').textContent = vdomCommands(v.sections_vdom, v.paging, v.commands.slice(1), mc.vdom);
    }

    function addFiles(list) {
        for (const f of Array.from(list || [])) {
            if (mc.fixed && mc.files.length) break; // a row re-upload takes one file
            if (!mc.files.some((x) => x.name === f.name && x.size === f.size)) mc.files.push(f);
        }
        renderFileList();
        wizard.refresh();
    }

    function renderFileList() {
        $('mcFileList').innerHTML = mc.files.map((f, i) => `<li>
            <span>${escapeHtml(f.webkitRelativePath || f.name)} · ${Math.max(1, Math.round(f.size / 1024))} KB</span>
            <button type="button" class="inv-icon-btn" data-action="mc-remove-file" data-index="${i}"
              aria-label="${escapeHtml(tr('mcRemoveFile', { name: f.name }))}"><i class="fa-solid fa-xmark"></i></button>
          </li>`).join('');
    }

    async function previewFields(row) {
        const res = await apiFetch('/api/manual-config/preview', {
            method: 'POST', body: JSON.stringify({ text: row.text, vendor: row.vendor }) });
        const p = res && res.ok ? await res.json() : null;
        return {
            candidates: p?.ip_candidates || [],
            hostname: mc.fixed?.hostname || p?.hostname || '',
            version: p?.version || '',
            model: p?.model || '',
            structured: !!p?.structured,
            analyses: p?.analyses || [],
            sniffed: p?.sniffed_vendor || '',
            warnings: p?.warnings || [],
            error: p ? '' : tr('mcPreviewFailed'),
        };
    }

    // A card's vendor was changed: read the same file again under it.
    async function repreview(i) {
        const gen = mc.gen;
        const row = mc.rows[i];
        const vendor = row.vendor;
        const fields = await previewFields(row);
        if (gen !== mc.gen || mc.rows[i] !== row || row.vendor !== vendor) return;
        for (const f of row.edited) delete fields[f]; // typed by hand: the user wins
        Object.assign(row, fields);
        row.ip = row.ip || mc.fixed?.ip || fields.candidates[0] || '';
        renderReview();
        wizard.refresh();
        $('mcReviewBody').querySelector(`[data-row="${i}"] [data-field="vendor"]`)?.focus();
    }

    async function enterReview() {
        const vendor = vendorValue();
        const gen = ++mc.gen;
        const rows = [];
        $('mcReviewBody').innerHTML = `<p class="form-hint">${escapeHtml(tr('mcReading'))}</p>`;
        mc.rows = [];
        for (const file of mc.files) {
            const text = await file.text();
            const row = { file, text, vendor };
            const fields = await previewFields(row);
            if (gen !== mc.gen) return; // superseded by a newer run or a reopen
            rows.push({
                ...row, ...fields,
                ip: mc.fixed?.ip || fields.candidates[0] || '',
                group: mc.fixed?.group || '',
                location: mc.fixed?.location || '',
                probe: mc.fixed?.probe || 'central',
                category: '',
                edited: new Set(),
            });
        }
        if (gen !== mc.gen) return;
        mc.rows = rows;
        fillApplyAll();
        renderReview();
        wizard.refresh();
    }

    // The location carries its organization: picking one sets both, and
    // prefills the probe with the location's default.
    const locationSelect = (attrs, current, blankLabel) =>
        `<select ${attrs} aria-label="${escapeHtml(tr('mcLblLocation'))}"><option value="">${escapeHtml(blankLabel)}</option>${locationOptionsHtml(current, null)}</select>`;
    function setLocation(row, locId) {
        const loc = locationById(locId);
        row.location = locId;
        row.group = loc ? loc.org : '';
        if (loc) row.probe = loc.probe;
    }
    function probeItems() { return (mc.guide?.probes || []).map((s) => [s.id, s.name]); }
    function categoryItems() { return Object.entries(mc.guide?.categories || {}).map(([k, c]) => [k, c.label]); }

    function fillApplyAll() {
        $('mcApplyAll').hidden = !!mc.fixed;
        $('mcAllLocation').innerHTML = `<option value="">${escapeHtml(tr('mcAllNone'))}</option>${locationOptionsHtml('', null)}`;
        $('mcAllProbe').innerHTML = optionsHtml(probeItems(), '', tr('mcAllNone'));
        $('mcAllCategory').innerHTML = optionsHtml(categoryItems(), '', tr('mcAllNone'));
    }

    function renderReview() {
        const lock = mc.fixed ? ' disabled' : '';
        $('mcReviewBody').innerHTML = mc.rows.map((r, i) => `
          <fieldset class="mc-card" data-row="${i}">
            <legend>${escapeHtml(r.file.webkitRelativePath || r.file.name)}</legend>
            ${r.error ? `<p class="form-hint" role="alert">${escapeHtml(r.error)}</p>` : ''}
            ${r.warnings.map((k) => `<p class="form-hint" role="alert">${escapeHtml(tr(k))}</p>`).join('')}
            ${r.sniffed && r.sniffed !== r.vendor ? `<p class="form-hint" role="alert">${escapeHtml(tr('mcVendorMismatch', { chosen: r.vendor.toUpperCase(), detected: r.sniffed.toUpperCase() }))}</p>` : ''}
            <div class="mc-grid">
              <label>${escapeHtml(tr('mcLblVendor'))}<select data-field="vendor"${lock}>${optionsHtml(vendorItems(), r.vendor)}</select></label>
              <label>${escapeHtml(tr('mcLblHostname'))}<input data-field="hostname" value="${escapeHtml(r.hostname)}"${lock}></label>
              <label>IP<input data-field="ip" list="mcIps${i}" value="${escapeHtml(r.ip)}" inputmode="decimal"${lock}></label>
              <datalist id="mcIps${i}">${r.candidates.map((c) => `<option value="${escapeHtml(c)}"></option>`).join('')}</datalist>
              <label>${escapeHtml(tr('mcLblLocation'))}${locationSelect(`data-field="location"${lock}`, r.location, '')}</label>
              <label>${escapeHtml(tr('mcLblProbe'))}<select data-field="probe"${lock}>${optionsHtml(probeItems(), r.probe)}</select></label>
              <label>${escapeHtml(tr('mcLblCategory'))}<select data-field="category">${optionsHtml(categoryItems(), r.category, tr('mcCategoryAuto'))}</select></label>
              <label>${escapeHtml(tr('mcLblVersion'))}<input data-field="version" value="${escapeHtml(r.version)}"></label>
            </div>
            <p class="mc-analyses">${escapeHtml(tr('mcUnlocks'))}
              ${r.analyses.map((a) => `<span class="chip">${escapeHtml(tr(ANALYSIS_TABS[a][0]))}</span>`).join(' ')}</p>
            ${r.structured ? '' : `<p class="form-hint">${escapeHtml(tr('mcPlainFileHint'))}</p>`}
          </fieldset>`).join('');
    }

    function applyAll() {
        const read = (id) => { const el = $(id); return el instanceof HTMLSelectElement ? el.value : ''; };
        const location = read('mcAllLocation');
        const values = { probe: read('mcAllProbe'), category: read('mcAllCategory') };
        mc.rows.forEach((r) => {
            if (location) setLocation(r, location);
            for (const [k, v] of Object.entries(values)) if (v) r[k] = v;
        });
        renderReview();
        wizard.refresh();
    }

    async function importAll() {
        const gen = mc.gen;
        const next = $('manualConfigWizard').querySelector('[data-wizard-next]');
        if (next instanceof HTMLButtonElement) next.disabled = true; // no double import
        const results = [];
        try {
            for (const r of mc.rows) {
                if (gen !== mc.gen) break; // sheet closed or reopened: stop posting
                const res = await apiFetch('/api/manual-config/import', {
                    method: 'POST',
                    body: JSON.stringify({
                        text: r.text, vendor: r.vendor, ip: r.ip.trim(), group: r.group, location: r.location,
                        probe: r.probe, hostname: r.hostname.trim(), category: r.category,
                        version: r.version.trim(), model: r.model,
                    }),
                });
                let body = null;
                try { body = res ? await res.json() : null; } catch (e) { body = null; }
                const detail = body && body.detail;
                results.push({
                    row: r, ok: !!(res && res.ok),
                    detail: typeof detail === 'string' ? detail : (detail ? JSON.stringify(detail) : ''),
                    analyses: (body && body.analyses) || [],
                });
            }
            try { await refreshInventory(); } catch (e) { /* the results are still worth showing */ }
            if (gen !== mc.gen) return; // sheet closed and reopened meanwhile
            mc.results = results;
            wizard.goTo('result');
        } catch (e) {
            showToast(tr('alertError'), 'error');
        } finally {
            if (gen === mc.gen && next instanceof HTMLButtonElement) next.disabled = false;
        }
    }

    function renderResult() {
        $('mcResultList').innerHTML = mc.results.map((x) => `<li>
            <span class="led ${x.ok ? 'led-success' : 'led-danger'}"></span>
            <strong>${escapeHtml(x.row.hostname || x.row.ip)}</strong> <code>${escapeHtml(x.row.ip)}</code>
            ${x.ok
                ? x.analyses.map((a) => `<button type="button" class="chip" data-switch-tab="${ANALYSIS_TABS[a][1]}">${escapeHtml(tr(ANALYSIS_TABS[a][0]))}</button>`).join(' ')
                : `<span class="form-hint">${escapeHtml(x.detail || tr('alertError'))}</span>`}
          </li>`).join('');
    }

    const wizard = createWizard('manualConfigWizard', {
        steps: [
            { id: 'guide', label: 'mcStepGuide', skip: () => !!mc.results,
              onEnter: renderGuide, validate: () => !!vendorValue() },
            { id: 'files', label: 'mcStepFiles', skip: () => !!mc.results,
              validate: () => mc.files.length > 0 },
            { id: 'review', label: 'mcStepReview', skip: () => !!mc.results, onEnter: enterReview,
              validate: () => mc.rows.length > 0 && mc.rows.every((r) => r.ip.trim() && r.location && !r.error),
              finishLabel: 'mcBtnImport' },
            { id: 'result', label: 'mcStepResult', skip: () => !mc.results,
              onEnter: renderResult, finishLabel: 'btnClose' },
        ],
        onFinish: async (stepId) => {
            if (stepId === 'result') { wizard.close(); return; }
            await importAll();
        },
    });

    async function openManualConfigWizard(ip, tenant) {
        mc.gen++;
        Object.assign(mc, { files: [], rows: [], results: null, fixed: null });
        const form = $('mcForm');
        if (form instanceof HTMLFormElement) form.reset();
        renderFileList();
        if (!(await loadGuide())) { showToast(tr('alertError'), 'error'); return; }
        if (ip) {
            const d = (globalDevices || []).find((x) => x.IP === ip && x.manual && (!tenant || x.Group === tenant));
            if (d) {
                mc.fixed = { ip: d.IP, group: d.Group, location: d.Location || '', probe: d.Probe || 'central', hostname: d.Hostname || '' };
                const sel = $('mcVendor');
                // An unknown vendor leaves the first option selected: the guide step must stay usable.
                if (sel instanceof HTMLSelectElement && d.Vendor) {
                    const v = d.Vendor.toLowerCase();
                    if (Array.from(sel.options).some((o) => o.value === v)) sel.value = v;
                }
            }
        }
        const input = $('mcFileInput');
        if (input instanceof HTMLInputElement) input.multiple = !mc.fixed;
        // Any close (Cancel, Esc, backdrop) stales the running preview/import loops.
        wizard.open({ onClose: () => { mc.gen++; } });
    }
    window.openManualConfigWizard = openManualConfigWizard;

    $('mcVendor')?.addEventListener('change', renderGuide);

    const zone = $('mcDropZone');
    zone?.addEventListener('click', (e) => {
        if (e.target instanceof HTMLInputElement) return;
        $('mcFileInput').click();
    });
    zone?.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('is-over'); });
    zone?.addEventListener('dragleave', () => zone.classList.remove('is-over'));
    zone?.addEventListener('drop', (e) => {
        e.preventDefault();
        zone.classList.remove('is-over');
        addFiles(e.dataTransfer?.files);
    });
    $('mcVdomName')?.addEventListener('input', renderVdom);
    // Enter in the VDOM name (the guide step's only text field) must not submit the page.
    $('mcForm')?.addEventListener('submit', (e) => e.preventDefault());
    for (const id of ['mcFileInput', 'mcFolderInput']) {
        $(id)?.addEventListener('change', (e) => {
            const t = e.target;
            if (!(t instanceof HTMLInputElement)) return;
            addFiles(t.files);
            t.value = '';
        });
    }

    $('manualConfigWizard')?.addEventListener('click', (e) => {
        const t = e.target instanceof Element ? e.target.closest('[data-action], [data-switch-tab]') : null;
        if (!(t instanceof HTMLElement)) return;
        // core.js switches the tab on the same click; the sheet must not stay over it.
        if (t.dataset.switchTab) { wizard.close(); return; }
        const action = t.dataset.action;
        if (action === 'mc-copy' || action === 'mc-copy-sections' || action === 'mc-copy-vdom') {
            const list = action === 'mc-copy' ? 'mcCommands' : 'mcSections';
            // The multi-VDOM block already holds the paging, inside config global.
            const text = action === 'mc-copy-vdom' ? $('mcVdomCommands').textContent
                : [$('mcPaging').textContent, $(list).textContent].filter(Boolean).join('\n');
            navigator.clipboard?.writeText(text)
                .then(() => showToast(tr('mcCopied'), 'success'))
                .catch(() => showToast(tr('alertError'), 'error'));
        } else if (action === 'mc-pick-folder') {
            $('mcFolderInput').click();
        } else if (action === 'mc-remove-file') {
            mc.files.splice(Number(t.dataset.index), 1);
            renderFileList();
            wizard.refresh();
        } else if (action === 'mc-apply-all') {
            applyAll();
        }
    });

    const onFieldEdit = (e) => {
        const t = e.target;
        if (!(t instanceof HTMLInputElement || t instanceof HTMLSelectElement)) return;
        const card = t.closest('[data-row]');
        if (!(card instanceof HTMLElement) || !t.dataset.field) return;
        const i = Number(card.dataset.row);
        const field = t.dataset.field;
        if (field === 'location') {
            setLocation(mc.rows[i], t.value);
            if (e.type === 'change') { renderReview(); wizard.refresh(); }
            return;
        }
        mc.rows[i][field] = t.value;
        // A select fires both input and change: re-read the file once, on change.
        if (field === 'vendor') { if (e.type === 'change') repreview(i); }
        else mc.rows[i].edited.add(field);
    };
    $('mcReviewBody')?.addEventListener('input', onFieldEdit);
    $('mcReviewBody')?.addEventListener('change', onFieldEdit);
})();
