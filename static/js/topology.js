// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// static/js/topology.js
// Estratto da templates/dashboard.html: tab-map (Topologia, report Port-Channel),
// tab-map-interactive (mappa vis.js classica + mappa minimalista stile Visio,
// legenda, filtri dispositivi/link, overlay Visio con contenitori Sede e fasci
// Port-Channel/vPC/peer) e tab-categories (Pannello Dispositivi & Categorie,
// classificazione manuale, risoluzione conflitti CDP/LLDP). networkInstance e
// categoriesData vivono qui perche' usati solo da questo modulo.
//
// showPortConfig/closePortConfigModal/openPortInAnalyzer/expandIface e i globali
// caFocusIp/caFocusPort sono stati promossi a static/js/core.js: sono invocati
// anche dal tab MAC-tracker/ARP (ancora inline in dashboard.html) e da
// static/js/config-analyzer.js, quindi non sono esclusivi di questo modulo.

    // La lista adjacency testuale è stata rimossa (non human-readable): il tab
    // mostra solo il report Port-Channel; la topologia vive nella mappa 2D.
    async function loadTopology() {
        const groupSelect = document.getElementById('topologyGroupSelect');
        const selectedGroup = groupSelect ? groupSelect.value : '';
        const reset = /** @type {HTMLButtonElement|null} */ (document.getElementById('btnResetPortchannels'));
        if (reset) reset.disabled = !selectedGroup;
        loadPortchannelReport(selectedGroup);
    }

    // Abbrevia un nome di interfaccia per le etichette compatte sui link
    // (es. "Ethernet0/1" → "Et0/1", "GigabitEthernet1/0/1" → "Gi1/0/1").
    function shortIface(name) {
        if (!name) return '';
        return String(name)
            .replace(/^TenGigabitEthernet/i, 'Te')
            .replace(/^FortyGigabitEthernet/i, 'Fo')
            .replace(/^GigabitEthernet/i, 'Gi')
            .replace(/^FastEthernet/i, 'Fa')
            .replace(/^Ethernet/i, 'Et')
            .replace(/^Port-channel/i, 'Po');
    }

    // Port-channel name on each end of a link. The id often differs between
    // the two devices (Po8 on the core, Po1 on the access switch), and one
    // shared name hid which was which. '?' marks the end whose config is not
    // known: borrowing the other end's name would show a Po that is not there.
    function pcEnds(l) {
        const fallback = l.pc_name ? shortIface(l.pc_name)
            : (l.member_count > 1 ? `LAG ×${l.member_count}` : 'LAG');
        const a = l.local_pc ? shortIface(l.local_pc) : '';
        const b = l.remote_pc ? shortIface(l.remote_pc) : '';
        if (!a && !b) return { local: fallback, remote: fallback, same: true, text: fallback };
        const local = a || '?', remote = b || '?';
        return { local, remote, same: local === remote,
                 text: local === remote ? local : `${local} ⇄ ${remote}` };
    }

    // A mid-cable label cannot say which end is which, so its order does:
    // the device drawn on the left (or above, for a vertical cable) is
    // written first. `s` = {prefix, a, b, same, am?, bm?}, a/am = link source.
    function sideLabel(s, aFirst) {
        const [x, y, xm, ym] = aFirst ? [s.a, s.b, s.am, s.bm] : [s.b, s.a, s.bm, s.am];
        let t = s.prefix + (s.same ? x : `${x} ⇄ ${y}`);
        if (xm && ym) t += `\n${xm} ⇄ ${ym}`;
        return t;
    }

    function aIsLeft(pos, from, to) {
        const a = pos[from], b = pos[to];
        if (!a || !b) return true;
        return Math.abs(b.x - a.x) >= Math.abs(b.y - a.y) ? a.x <= b.x : a.y <= b.y;
    }

    let cachedPortchannelsData = null;
    let cachedTopologyNodes = [];
    // Adiacenze dell'ultima mappa caricata: il pannello laterale ci legge i
    // vicini del nodo scelto (porta locale ⇄ porta remota, Port-Channel).
    let cachedTopologyLinks = [];
    let currentSelectedNodeId = null;

    // Riquadro Port-Channel per switch: aggregati + interfacce membro e interfacce
    // fisiche singole non aggregate (stile elenco).
    async function loadPortchannelReport(selectedGroup) {
        const box = document.getElementById("portchannelReport");
        if (!box) return;
        // Nessun Tenant scelto: non si interroga il backend e non si stampa
        // nulla. Aprire il tab elencando d'ufficio TUTTI i tenant mescolava
        // reti di clienti diversi senza che nessuno l'avesse chiesto.
        if (!selectedGroup) {
            cachedPortchannelsData = null;
            box.innerHTML = `<p style="color:var(--text-muted); font-size:13px;">${escapeHtml(tr('topoChooseATenantTo'))}</p>`;
            return;
        }
        try {
            const res = await apiFetch('/api/portchannels?group=' + encodeURIComponent(selectedGroup));
            if (!res || !res.ok) { box.innerHTML = ''; return; }
            const data = await res.json();
            cachedPortchannelsData = data;
            const devices = (data.devices || []).filter(d => (d.portchannels || []).length);
            if (!devices.length) {
                box.innerHTML = `<p style="color:var(--text-muted); font-size:13px;">${tr('topoNoPortChannelData')}</p>`;
                return;
            }
            const toText = tr('topoTo');
            // backupAgeLabel() sta in core.js: lo stesso dato lo mostra anche il
            // Config Analyzer, e una seconda copia della formula divergerebbe.
            const age = ts => ts ? ` · ${backupAgeLabel(ts)}` : '';
            box.innerHTML = devices.map(d => {
                const pcs = (d.portchannels || []).slice().sort((a,b)=>{
                    const na=parseInt(String(a.name).replace(/\D/g,''))||0, nb=parseInt(String(b.name).replace(/\D/g,''))||0; return na-nb;
                });
                const pcHtml = pcs.length ? pcs.map(po => {
                    const neigh = (po.neighbors && po.neighbors.length)
                        ? `<span style="font-size:11px; color:var(--primary);"> <i class="fa-solid fa-arrow-right-long"></i> ${toText} <strong>${po.neighbors.map(escapeHtml).join(', ')}</strong></span>`
                        : `<span style="font-size:11px; color:var(--text-muted);"> <i class="fa-solid fa-arrow-right-long"></i> ${tr('topoUnknownNeighbor')}</span>`;
                    // Stato operativo. Lo stato VIVO (SNMP) vince sul backup:
                    // descrive adesso, non l'ultimo salvataggio.
                    let stateBadge = '';
                    if (po.live_total) {
                        const ok = po.live_up === po.live_total;
                        const col = ok ? 'var(--lamp-up-ink)' : 'var(--lamp-fault-ink)';
                        stateBadge = `<span title="${tr('topoLiveSnmpState')}" style="font-size:10px; color:${col}; border:1px solid ${col}; border-radius:0; padding:1px 6px; margin-left:6px;"><i class="fa-solid fa-tower-broadcast"></i> ${po.live_up}/${po.live_total} UP</span>`;
                    } else if (po.status === 'up' && !po.issue) {
                        stateBadge = `<span title="${tr('topoAllMembersBundled')}" style="font-size:10px; color:var(--success); border:1px solid var(--success); border-radius:0; padding:1px 6px; margin-left:6px;"><i class="fa-solid fa-circle-check"></i> ${po.up}/${po.total} UP</span>`;
                    } else if (po.issue) {
                        const down = po.status === 'down';
                        stateBadge = `<span title="${escapeHtml(po.issue_msg||'')}" style="font-size:10px; color:${down?'var(--lamp-fault-ink)':'var(--lamp-warn-ink)'}; border:1px solid ${down?'var(--lamp-fault)':'var(--lamp-warn)'}; border-radius:0; padding:1px 6px; margin-left:6px;"><i class="fa-solid fa-triangle-exclamation"></i> ${escapeHtml(po.issue_msg || (tr('topoIssue')))}</span>`;
                    }
                    return `<div style="margin-bottom:6px;">
                        <span style="display:inline-block; font-weight:700; color:var(--warning); font-size:12px; min-width:120px;"><i class="fa-solid fa-link"></i> ${escapeHtml(po.name)}</span>
                        <span style="font-family:var(--font-code); font-size:12px;">${(po.members||[]).map(m => {
                            const st = (po.live || {})[m];
                            const shut = (po.shut_members || []).includes(m);
                            const down = shut || (st && String(st.link).toLowerCase() === 'down');
                            const title = shut ? (tr('topoAdministrativelyShut'))
                                : (down ? (tr('topoLinkDown')) : '');
                            // Un membro spento resta membro, ma non compone il
                            // bundle: mostrarlo verde come gli altri fa credere
                            // che l'aggregato sia integro.
                            return `<span style="color:${down ? 'var(--lamp-fault-ink)' : 'var(--lamp-up-ink)'};"${title ? ` title="${escapeHtml(title)}"` : ''}>${escapeHtml(m)}${shut ? ' ⛔' : ''}</span>`;
                        }).join(', ')}</span>
                        <span style="font-size:11px; color:var(--text-muted);"> (${(po.members||[]).length} ${tr('topoMembers')})</span>
                        ${stateBadge}
                        ${neigh}
                    </div>`;
                }).join('')
                    : `<div style="font-size:12px; color:var(--text-muted);">${tr('topoNoPortChannels')}</div>`;
                return `<div style="background:var(--surface-2); border:1px solid var(--border); border-radius:0; padding:14px; margin-bottom:12px;">
                    <h4 style="font-size:14px; margin-bottom:10px;"><i class="fa-solid fa-network-wired" style="color:var(--primary);"></i> ${escapeHtml(d.hostname)} <span style="color:var(--text-muted); font-weight:400; font-size:12px;">${escapeHtml(d.ip)} · ${escapeHtml(d.group)}</span>${age(d.backup_ts)}</h4>
                    ${pcHtml}
                </div>`;
            }).join('');
        } catch (e) {
            box.innerHTML = '';
        }
    }

    // Apre/chiude la legenda della mappa su richiesta dell'utente.
    function toggleLegend() {
        const body = document.getElementById("legendBody");
        const btn = document.getElementById("legendToggleBtn");
        if (!body) return;
        const hidden = body.style.display === 'none';
        body.style.display = hidden ? 'flex' : 'none';
        document.getElementById('networkLegend').classList.toggle('is-closed', !hidden);
        if (btn) { btn.innerHTML = `<i class="fa-solid fa-chevron-${hidden ? 'down' : 'up'}"></i>`; btn.setAttribute('aria-expanded', String(hidden)); }
    }

    // --- VIS.JS TOPOLOGY GRAPH VIEW ---

    let networkInstance = null;
    // Piani correnti della vista "A livelli" e Sede a cui si riferiscono: servono
    // al trascinamento verticale, che riassegna il piano del nodo mosso.
    let layeredAssigned = {};
    // AI layout (runMapAiLayout): row order for packSchemaRows, and what Undo restores.
    let schemaAiOrder = null, mapAiUndo = null;
    let layeredGroup = 'all';
    // Row a dragged card would land in ({ lv, y }), drawn under the map.
    let layeredDrop = null;
    // Hierarchy view: selected cards whose cables run animated towards their
    // neighbours (drawLayeredLinks); the rest of the map fades.
    let layeredFocus = new Set(), layeredAnimRaf = 0;
    // Focus as it was when the pointer went down: tells a second click on
    // the only lit card (turn it off) from a first one.
    let layeredFocusBefore = new Set();
    document.getElementById('networkGraphContainer')?.addEventListener('pointerdown', () => { layeredFocusBefore = new Set(layeredFocus); }, true);
    function setLayeredFocus(ids) {
        layeredFocus = new Set(ids);
        if (networkInstance) networkInstance.redraw();
        cancelAnimationFrame(layeredAnimRaf);
        layeredAnimRaf = 0;
        if (!layeredFocus.size || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        // ponytail: a full overlay redraw at ~16 fps while something is
        // selected; on very large sites a cheaper partial redraw would be next.
        let last = 0;
        const tick = t => {
            if (!layeredFocus.size || !networkInstance || getMapView() !== 'layered') { layeredAnimRaf = 0; return; }
            const box = document.getElementById('networkGraphContainer');
            if (t - last > 60 && box && box.offsetParent) { last = t; networkInstance.redraw(); }
            layeredAnimRaf = requestAnimationFrame(tick);
        };
        layeredAnimRaf = requestAnimationFrame(tick);
    }
    // Membro → gruppo aperto che lo contiene: il doppio click su un membro
    // richiude il suo gruppo.
    let layeredGroupOfChild = {};
    let lastRenderedNodeIds = [];
    let lastNetworkView = null;   // view of the instance being replaced (renderNetwork)
    let viewPositions = {}, viewPosGroup = null;   // view -> {id: {x, y}}, for one site selection
    // Map state parsed from localStorage: each reader runs now and again
    // when a layout saved on the server is written back (syncMapLayout).
    const mapStateReaders = [];
    function readMapState(read) { read(); mapStateReaders.push(read); }

    // Optional names of the hierarchy levels, per site selection:
    // {"<gruppo>": ["", "Core", ...]}. Empty by default: no "Level 1" text.
    let layeredLevelNames = {};
    readMapState(() => { try { layeredLevelNames = JSON.parse(localStorage.getItem('layeredLevelNames') || '{}'); } catch (e) { layeredLevelNames = {}; } });

    // Generatore dinamico di schede SVG ad alta tecnologia per i nodi del network
    // Metadati per tipo di apparato: colore distintivo (feature: colori per tipo
    // di device) ed etichette bilingue. "switch" è il default.
    const DEVICE_TYPE_META = {
        firewall: { color: "#ff6b7c", it: "Firewall",      en: "Firewall" },
        wlc:      { color: "#b76bff", it: "WLC",           en: "WLC" },
        ap:       { color: "#38bdf8", it: "Access Point",  en: "Access Point" },
        router:   { color: "#5ecf8d", it: "Router",        en: "Router" },
        switch:   { color: "#4f8ef7", it: "Switch",        en: "Switch" },
        server:   { color: "#f7b84f", it: "Server",        en: "Server" },
        phone:    { color: "#38d9c0", it: "Telefono IP",   en: "IP Phone" },
        camera:   { color: "#e8a33d", it: "Telecamera IP", en: "IP Camera" },
        pc:       { color: "#a3a3a3", it: "PC",            en: "PC" },
        other:    { color: "#8d9bb0", it: "Altro",         en: "Other" },
    };
    // ===== Vista "A livelli": assegnazione dei piani =====
    // Il tipo di apparato da solo NON basta: core, distribuzione e accesso sono
    // tutti "switch", quindi finivano sulla stessa riga e il disegno restava
    // piatto. Il piano viene dedotto dalla TOPOLOGIA (distanza in salti dalle
    // radici); l'utente lo corregge trascinando il nodo in verticale.
    const TIER_LEVEL = { firewall: 0, router: 1, wlc: 1, switch: 2, ap: 3, server: 3, phone: 4, camera: 4, pc: 4, other: 3 };
    // Radici candidate in ordine di preferenza: chi sta al confine con l'esterno.
    const ROOT_TYPES = ['firewall', 'router'];
    const LAYERED_SEPARATION = 190;   // row pitch: 56px cards, port tags in between, clusters up to ~140px
    const LAYERED_PITCH = 250;        // card centre to card centre on one row (cards ~220px)
    const LAYERED_WRAP = 6;           // more leaves than this under one parent go on several rows
    const LAYERED_RAIL = 40;          // room left of those rows for the cables that go down to them
    // Rows wrapped by tidyLayeredTree: the same level drawn on several lines.
    // extra: {level: rows added}; at: {id: {x, y, row, block}} of the wrapped
    // cards, block: {left, width, rows, top} shared by the cards of one parent.
    let layeredWraps = { extra: {}, at: {} };
    // Line of the drawing where a level starts, and the level a line belongs to.
    const layeredLine = lv => Object.entries(layeredWraps.extra).reduce((t, [l, n]) => t + (Number(l) < lv ? n : 0), lv);
    function layeredLevelAt(y) {
        const line = Math.round(y / LAYERED_SEPARATION);
        let lv = 0;
        while (layeredLine(lv + 1) <= line) lv++;
        return lv;
    }
    // Bends of a cable that ends on a wrapped row, for the editable exports:
    // down the left of the block instead of across the rows above. [] otherwise.
    function layeredBends(from, to, pos) {
        const [up, id] = pos[from].y < pos[to].y ? [from, to] : [to, from], w = layeredWraps.at[id];
        if (!w || !w.row || Math.abs(pos[id].x - w.x) > 1 || Math.abs(pos[id].y - w.y) > 1 || pos[up].y > w.block.top - 1) return [];
        const x = w.block.left - 14, pts = [[pos[up].x, w.block.top - 70], [x, w.block.top - 70], [x, w.y - 70], [w.x, w.y - 70]];
        return up === from ? pts : pts.reverse();
    }
    // Where a card stands in its parent's order: its x, or for a wrapped card
    // its place reading the block's rows one after the other.
    function layeredOrderX(id, p) {
        const w = layeredWraps.at[id];
        if (!w) return p.x;
        const b = w.block, row = Math.max(0, Math.min(b.rows - 1, Math.round((p.y - b.top) / LAYERED_SEPARATION)));
        return b.left + (row + Math.max(0, Math.min(0.999, (p.x - b.left) / b.width))) / b.rows * b.width;
    }

    function tierLevel(t) {
        return TIER_LEVEL[t] === undefined ? TIER_LEVEL.other : TIER_LEVEL[t];
    }

    // Override manuali per Sede: {"<gruppo>": {"<id>": livello}}. Stessa forma e
    // stessa persistenza della checklist dispositivi.
    let layeredLevels = {};
    readMapState(() => { try { layeredLevels = JSON.parse(localStorage.getItem('layeredLevels') || '{}'); } catch (e) { layeredLevels = {}; } });
    function saveLayeredLevels() { localStorage.setItem('layeredLevels', JSON.stringify(layeredLevels)); }
    function setLayeredLevel(group, id, level) {
        const m = layeredLevels[group] || (layeredLevels[group] = {});
        m[id] = level;
        saveLayeredLevels();
    }
    // Preset level names from what each row holds ({ level: [device_type] }):
    // firewall/router only -> Firewall; the top switch row -> Core, the
    // lowest -> Access, those in between -> Distribution; AP only ->
    // Wireless; a WLC without switches -> Controller; anything else ->
    // Endpoint. A name the user wrote always wins (layeredLevelName).
    function layeredAutoNames(rowTypes) {
        const sw = Object.keys(rowTypes).map(Number).filter(lv => rowTypes[lv].includes('switch')).sort((a, b) => a - b);
        const out = {};
        Object.keys(rowTypes).map(Number).forEach(lv => {
            const t = rowTypes[lv], only = ok => t.every(ok);
            out[lv] = only(x => x === 'firewall' || x === 'router') ? 'topoTierFirewall'
                : t.includes('switch') ? (lv === sw[0] ? 'topoTierCore' : lv === sw[sw.length - 1] ? 'topoTierAccess' : 'topoTierDistribution')
                : only(x => x === 'ap') ? 'topoTierWireless'
                : t.includes('wlc') ? 'topoTierController' : 'topoTierEndpoint';
        });
        return out;   // i18n keys
    }
    // Name of each level on the current map: the user's, else the preset.
    function layeredLevelNamer() {
        const rows = {};
        if (networkInstance) networkInstance.body.data.nodes.forEach(nd => {
            const lv = layeredAssigned[nd.id] || 0;
            (rows[lv] || (rows[lv] = [])).push(((nd.nodeDataVal || {}).device_type) || 'other');
        });
        const names = layeredLevelNames[layeredGroup] || [];
        // Once the user names any level, the presets step aside: the levels
        // left unnamed read "Level N" instead of a name they did not choose.
        const auto = names.some(Boolean) ? {} : layeredAutoNames(rows);
        // Several rows with the same preset (three Distribution rows) get a
        // number, top to bottom, so each label names one row.
        const preset = lv => {
            const same = Object.keys(auto).map(Number).filter(l => auto[l] === auto[lv]).sort((a, b) => a - b);
            return same.length > 1 ? `${tr(auto[lv])} ${same.indexOf(lv) + 1}` : tr(auto[lv]);
        };
        return lv => names[lv] || (auto[lv] ? preset(lv) : tr('topoLevelN', { n: lv + 1 }));
    }
    // Several cards at once, from the card menu or Alt+arrows. to(id) gives the
    // new level, or null to hand the card back to the automatic one.
    function moveLayeredLevels(ids, to) {
        const m = layeredLevels[layeredGroup] || (layeredLevels[layeredGroup] = {});
        ids.forEach(id => {
            const lv = to(id);
            if (lv === null) delete m[id]; else m[id] = Math.max(0, lv);
        });
        saveLayeredLevels();
        // A free-move position would keep the card on its old row.
        const free = layeredFreePos[mapPosKey()];
        if (free) { ids.forEach(id => { delete free[id]; }); saveLayeredFreePos(); }
        // Keep them selected (and lit), so Alt+arrow can be pressed again.
        return Promise.resolve(redrawInteractiveMap()).then(() => {
            if (!networkInstance) return;
            const keep = ids.filter(id => networkInstance.body.data.nodes.get(id));
            networkInstance.selectNodes(keep);
            if (getMapView() === 'layered') setLayeredFocus(keep);
        });
    }
    function resetLayeredLevels(group) {
        delete layeredLevels[group];
        saveLayeredLevels();
        delete layeredRowOrder[group];
        saveLayeredRowOrder();
        redrawInteractiveMap();
    }

    // Cores chosen by hand, up to two per location (a core pair):
    // {"<tenant>": {"<zone>": ["<id>", "<id>"]}}. Both views start their rows
    // from them. The deduction starts from the border (firewall/router) or the
    // best connected device; where that is not the real core of a site, the
    // user names it and that site's levels are redone from there.
    let layeredRoots = {};
    readMapState(() => { try { layeredRoots = JSON.parse(localStorage.getItem('layeredRoots') || '{}'); } catch (e) { layeredRoots = {}; } });
    // Older saves: a bare id per tenant, then one id per location.
    const rootsOf = group => {
        const r = layeredRoots[group];
        const m = typeof r === 'string' ? { [zoneKeyOf(r) || '']: r } : (r || {});
        const out = {};
        Object.entries(m).forEach(([z, v]) => { out[z] = (Array.isArray(v) ? v : [v]).filter(Boolean); });
        return out;
    };
    // The core pair named in the Core menu for the tenant, if any.
    const corePairOf = group => Object.values(rootsOf(group)).find(l => l.length === 2) || null;
    function setLayeredRoots(group, zone, ids) {
        const roots = rootsOf(group);
        const list = [...new Set(ids.filter(Boolean))].slice(0, 2);
        if (list.length) roots[zone] = list; else delete roots[zone];
        // Un piano riassegnato a mano su questo nodo vincerebbe sul suo
        // ruolo di radice, lasciandolo a meta' mappa.
        if (layeredLevels[group] && list.some(id => id in layeredLevels[group])) {
            list.forEach(id => { delete layeredLevels[group][id]; });
            saveLayeredLevels();
        }
        layeredRoots[group] = roots;
        localStorage.setItem('layeredRoots', JSON.stringify(layeredRoots));
        redrawInteractiveMap();
    }

    // "Core" menu in the map toolbar, for both views: per location, a first
    // and a second core picked among its switches, routers and firewalls.
    // suggested: the pair the Schema ladder finds on its own, marked in the list.
    function fillMapCoreMenu(nodesData, group, suggested) {
        const box = document.getElementById('mapCoreList');
        if (!box) return;
        const roots = rootsOf(group), zones = new Map(), hint = new Set(suggested || []);
        nodesData.filter(n => ['switch', 'router', 'firewall'].includes(n.device_type)).forEach(n => {
            const z = mapZones[n.id] || { key: '', label: '' };
            if (!zones.has(z.key)) zones.set(z.key, { label: z.label, nodes: [] });
            zones.get(z.key).nodes.push(n);
        });
        const many = zones.size > 1;
        const count = document.getElementById('mapCoreCount');
        const picked = Object.values(roots).reduce((t, l) => t + l.length, 0);
        if (count) count.textContent = picked ? `(${picked})` : '';
        if (!zones.size) { box.innerHTML = `<div class="map-core-empty">${escapeHtml(tr('topoCoreNone'))}</div>`; return; }
        box.innerHTML = [...zones.entries()].map(([key, z]) => {
            const sel = roots[key] || [];
            const select = slot => {
                const name = tr(slot ? 'topoCore2For' : 'topoCoreFor', { zone: z.label || '—' });
                const first = slot ? tr('topoCore2None') : tr('topoCoreAuto');
                return `<select class="map-core" data-zone="${attrEsc(key)}" data-slot="${slot}" aria-label="${attrEsc(name)}"${slot && !sel[0] ? ' disabled' : ''}>
                    <option value="">${escapeHtml(first)}</option>${
                    z.nodes.filter(n => !slot || n.id !== sel[0]).map(n => `<option value="${attrEsc(n.id)}"${sel[slot] === n.id ? ' selected' : ''}>${
                        escapeHtml(n.label || n.id)}${hint.has(n.id) ? ` (${escapeHtml(tr('topoCoreSuggested'))})` : ''}</option>`).join('')}</select>`;
            };
            return `<div class="map-core-row">${many ? `<span class="map-core-zone">${escapeHtml(z.label || '—')}</span>` : ''}${select(0)}${select(1)}</div>`;
        }).join('');
    }

    // ===== Vista "A livelli": raggruppamento delle foglie =====
    // Otto access point appesi allo stesso switch sono otto riquadri che dicono
    // la stessa cosa. Le foglie dello stesso TIPO sotto lo STESSO padre
    // diventano un riquadro solo; un click lo apre, un doppio click su un
    // membro lo richiude. Solo apparati terminali: switch e router non si
    // raggruppano mai, sono la struttura della mappa.
    const GROUPABLE_TYPES = ['ap', 'phone', 'camera', 'pc', 'server', 'client'];
    const GROUP_MIN = 3;
    const GROUP_PREFIX = 'grp:';

    // Gruppi aperti per Sede: {"<gruppo>": ["grp:<padre>:<tipo>", ...]}
    let layeredExpanded = {};
    readMapState(() => { try { layeredExpanded = JSON.parse(localStorage.getItem('layeredExpanded') || '{}'); } catch (e) { layeredExpanded = {}; } });
    function saveLayeredExpanded() { localStorage.setItem('layeredExpanded', JSON.stringify(layeredExpanded)); }
    function toggleLayeredGroup(group, key) {
        const arr = layeredExpanded[group] || (layeredExpanded[group] = []);
        const idx = arr.indexOf(key);
        if (idx === -1) arr.push(key); else arr.splice(idx, 1);
        saveLayeredExpanded();
        if (getMapView() === 'minimal') schemaRetidy = 'group';
        redrawInteractiveMap();
    }
    // Free move: cards go anywhere and stay there, per site:
    // {"<site>": {"<id>": {x, y}}}. Off, the automatic layout is back;
    // "Riordina mappa" forgets the site's positions.
    let layeredFree = false;
    readMapState(() => { layeredFree = localStorage.getItem('layeredFree') === '1'; });
    // Hierarchy-map cable labels: toolbar settings, per-link size flips (a
    // click on a tag) and hand offsets (a drag). Browser-only conveniences.
    const loadTagJson = (k, d) => { try { return JSON.parse(localStorage.getItem(k) || 'null') || d; } catch (e) { return d; } };
    const LAYERED_TAG_DEFAULTS = { size: 'big', form: 'abbr', place: 'auto', lane: true };
    let layeredTagCfg = { ...LAYERED_TAG_DEFAULTS }, layeredTagFlip = {}, layeredTagAdjust = {};
    readMapState(() => {
        layeredTagCfg = Object.assign({ ...LAYERED_TAG_DEFAULTS }, loadTagJson('layeredTagCfg', {}));
        layeredTagFlip = loadTagJson('layeredTagFlip', {});
        layeredTagAdjust = loadTagJson('layeredTagAdjust', {});
    });
    let layeredTagHits = [];   // rebuilt on every draw: {key, link, x, y, w, h}
    function saveLayeredTags() {
        try {
            localStorage.setItem('layeredTagCfg', JSON.stringify(layeredTagCfg));
            localStorage.setItem('layeredTagFlip', JSON.stringify(layeredTagFlip));
            localStorage.setItem('layeredTagAdjust', JSON.stringify(layeredTagAdjust));
        } catch (e) { /* private window: settings last until reload */ }
    }
    let layeredFreePos = {};
    readMapState(() => { try { layeredFreePos = JSON.parse(localStorage.getItem('layeredFreePos') || '{}'); } catch (e) { layeredFreePos = {}; } });
    function saveLayeredFreePos() { localStorage.setItem('layeredFreePos', JSON.stringify(layeredFreePos)); }
    // Free move off: the left-to-right order of a site's cards, set by a
    // horizontal drag and kept by tidyLayeredTree: {"<site>": [ids]}.
    let layeredRowOrder = {};
    readMapState(() => { try { layeredRowOrder = JSON.parse(localStorage.getItem('layeredRowOrder') || '{}'); } catch (e) { layeredRowOrder = {}; } });
    function saveLayeredRowOrder() { localStorage.setItem('layeredRowOrder', JSON.stringify(layeredRowOrder)); }
    // Cards drawn now, by x; the ones not drawn (filtered out, say) keep their
    // old order after them. The other side of a group drawn now (its card, or
    // its members) is dropped: tidy derives it from this side.
    function recordLayeredRowOrder() {
        const now = networkInstance.getPositions(), at = {};
        Object.keys(now).forEach(id => { at[id] = layeredOrderX(id, now[id]); });
        const ids = Object.keys(now).sort((a, b) => at[a] - at[b]);
        const openGroups = new Set(ids.map(id => layeredGroupOfChild[id]));
        layeredRowOrder[layeredGroup] = ids.concat((layeredRowOrder[layeredGroup] || [])
            .filter(id => !now[id] && !now[layeredGroupOfChild[id]] && !openGroups.has(id)));
        saveLayeredRowOrder();
    }
    function collapseAllLayeredGroups(group) {
        delete layeredExpanded[group];
        saveLayeredExpanded();
        redrawInteractiveMap();
    }

    // Sostituisce le foglie raggruppabili con un nodo aggregato. Restituisce i
    // nodi/link da disegnare e, per i gruppi aperti, la mappa membro → gruppo
    // (serve al doppio click per richiudere).
    function groupLayeredLeaves(nodesData, linksData, group) {
        const expanded = new Set(layeredExpanded[group] || []);
        const degree = new Map();
        const firstLink = new Map();
        nodesData.forEach(n => degree.set(n.id, 0));
        linksData.forEach(l => {
            if (!degree.has(l.source) || !degree.has(l.target)) return;
            degree.set(l.source, degree.get(l.source) + 1);
            degree.set(l.target, degree.get(l.target) + 1);
            if (!firstLink.has(l.source)) firstLink.set(l.source, l);
            if (!firstLink.has(l.target)) firstLink.set(l.target, l);
        });

        const buckets = new Map();
        nodesData.forEach(n => {
            if (!GROUPABLE_TYPES.includes(n.device_type) || degree.get(n.id) !== 1) return;
            const l = firstLink.get(n.id);
            const parent = l.source === n.id ? l.target : l.source;
            const key = `${GROUP_PREFIX}${parent}:${n.device_type}`;
            const b = buckets.get(key) || { key, parent, type: n.device_type, members: [] };
            b.members.push(n);
            buckets.set(key, b);
        });

        const groupOfChild = {};
        const collapsed = [];
        buckets.forEach(b => {
            if (b.members.length < GROUP_MIN) return;
            b.members.forEach(m => { groupOfChild[m.id] = b.key; });
            if (!expanded.has(b.key)) collapsed.push(b);
        });
        if (!collapsed.length) return { nodes: nodesData, links: linksData, groupOfChild };

        const hidden = new Set();
        collapsed.forEach(b => b.members.forEach(m => hidden.add(m.id)));
        const nodes = nodesData.filter(n => !hidden.has(n.id));
        const links = linksData.filter(l => !hidden.has(l.source) && !hidden.has(l.target));
        collapsed.forEach(b => {
            const parentNode = nodesData.find(n => n.id === b.parent) || {};
            // Lo stato dell'aggregato è il peggiore dei membri: un gruppo "su"
            // che nasconde un apparato giù sarebbe una bugia.
            const statuses = b.members.map(m => m.status);
            const status = statuses.includes('offline') ? 'offline'
                : (statuses.includes('online') ? 'online' : (statuses[0] || 'discovered'));
            nodes.push({
                id: b.key,
                label: `${b.members.length} × ${deviceTypeLabel(b.type)}`,
                group: parentNode.group,
                status: status,
                device_type: b.type,
                vendor: b.members[0] && b.members[0].vendor,
                is_group: true,
                member_count: b.members.length,
                members: b.members,
            });
            links.push({ source: b.parent, target: b.key, kind: 'group',
                         member_count: b.members.length });
        });
        return { nodes, links, groupOfChild };
    }

    // Analisi della configurazione per IP: una sola chiamata per apparato, il
    // risultato serve solo a riempire la sezione VLAN del pannello.
    const drawerAnalysisCache = new Map();
    let drawerFetchToken = 0;

    function renderDrawerPortChannels(ip, hostname, topNode) {
        const pcListEl = document.getElementById('drawerPortChannelList');
        if (!pcListEl) return;
        let pcItems = [];
        if (cachedPortchannelsData && cachedPortchannelsData.devices) {
            const pcDev = cachedPortchannelsData.devices.find(d => d.ip === ip || d.hostname === hostname);
            if (pcDev && pcDev.portchannels && pcDev.portchannels.length) pcItems = pcDev.portchannels;
        }
        if (!pcItems.length && topNode.portchannels && topNode.portchannels.length) {
            pcItems = topNode.portchannels;
        }
        if (!pcItems.length) {
            // Gli aggregati che la mappa conosce dai link valgono comunque:
            // meglio dire "Po1 verso X" che "nessun Port-Channel".
            pcItems = (cachedTopologyLinks || [])
                .filter(l => l.is_portchannel && (l.source === topNode.id || l.target === topNode.id))
                .map(l => {
                    const mine = l.source === topNode.id;
                    const other = (cachedTopologyNodes || []).find(n => n.id === (mine ? l.target : l.source));
                    const ends = pcEnds(l);
                    const theirs = mine ? ends.remote : ends.local;
                    const neighbor = (other && other.label) || (mine ? l.target : l.source);
                    return {
                        // This device's own Po, and the neighbour's next to its name.
                        name: mine ? ends.local : ends.remote,
                        members: (mine ? l.local_ports : l.remote_ports) || [],
                        neighbor: ends.same ? neighbor : `${neighbor} (${theirs})`,
                    };
                });
        }
        const pcCountEl = document.getElementById('drawerPortChannelCount');
        if (pcCountEl) pcCountEl.textContent = pcItems.length ? `(${pcItems.length})` : '';
        if (!pcItems.length) {
            const noPcTxt = tr('topoNoPortChannelsConfigured');
            pcListEl.innerHTML = `<div style="font-size:12px; color:var(--text-muted);">${escapeHtml(noPcTxt)}</div>`;
            return;
        }
        const membersTxt = tr('topoMembers2');
        const towardTxt = tr('topoToward');
        pcListEl.innerHTML = pcItems.map(pc => {
            const members = (pc.members || pc.interfaces || []).map(shortIface).join(', ') || '—';
            const neigh = (pc.neighbors && pc.neighbors.length) ? pc.neighbors.join(', ') : (pc.neighbor || '—');
            // Lo stato dal vivo, quando il report ce l'ha: "2/2 su".
            const live = (pc.live_total ? `${pc.live_up}/${pc.live_total} ${tr('topoUp')}` : 'LACP ACTIVE');
            const allUp = !pc.live_total || pc.live_up === pc.live_total;
            return `<div class="drawer-list-item">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                    <strong style="color:var(--primary); font-family:var(--font-data); font-size:12.5px;">${escapeHtml(shortIface(pc.name || 'Po'))}</strong>
                    <span class="badge badge-${allUp ? 'success' : 'danger'}" style="font-size:10px;">${escapeHtml(live)}</span>
                </div>
                <div style="font-size:11.5px; color:var(--text-muted);">
                    <span>${membersTxt}: <code style="font-size:11px;">${escapeHtml(members)}</code></span>
                </div>
                ${neigh !== '—' ? `<div style="font-size:11.5px; color:var(--text-muted); margin-top:2px;">
                    <span>${towardTxt}: <strong>${escapeHtml(neigh)}</strong></span>
                </div>` : ''}
            </div>`;
        }).join('');
    }

    // "GigabitEthernet1/0/4" e "Gi1/0/4" sono la stessa porta: il nome della
    // config e quello annunciato da CDP/LLDP vanno confrontati abbreviati.
    function ifaceKey(name) {
        return shortIface(String(name || '')).toLowerCase().replace(/\s+/g, '');
    }

    // VLAN di una porta di accesso/trunk, dalla config dello switch che la
    // ospita: è così che si sa in quale VLAN vive un apparato che una config
    // propria non ce l'ha (access point, telefono, telecamera).
    function vlansFromSwitchPort(analysis, portName) {
        if (!analysis || !portName) return [];
        const key = ifaceKey(portName);
        const iface = (analysis.interfaces || []).find(i => ifaceKey(i.name) === key);
        if (!iface) return [];
        const tags = [];
        if (iface.access_vlan) tags.push(`${iface.access_vlan} (access)`);
        if (iface.voice_vlan) tags.push(`${iface.voice_vlan} (voice)`);
        if (iface.trunk_native) tags.push(`${iface.trunk_native} (native)`);
        String(iface.trunk_allowed || '').split(',')
            .map(v => v.trim()).filter(Boolean)
            .forEach(v => tags.push(v));
        return tags;
    }

    function renderDrawerVlans(ip, topNode, dev, analysis, fromPort) {
        const vlanEl = document.getElementById('drawerVlanTags');
        if (!vlanEl) return;
        let tags = [];
        let source = '';
        if (analysis && Array.isArray(analysis.vlans) && analysis.vlans.length) {
            // "10 (Data)" — id e nome dalla configurazione; l'SVI marca le VLAN
            // che questo apparato instrada, non solo commuta.
            tags = analysis.vlans.map(v => `${v.id}${v.name ? ` (${v.name})` : ''}${v.svi ? ' ⇢' : ''}`);
        }
        if (!tags.length && fromPort && fromPort.tags.length) {
            tags = fromPort.tags;
            source = `${tr('topoFrom')} ${fromPort.neighbor} · ${shortIface(fromPort.port)}`;
        }
        if (!tags.length && Array.isArray(topNode.vlans) && topNode.vlans.length) {
            tags = topNode.vlans;
        }
        if (!tags.length && dev.VLANs) {
            tags = Array.isArray(dev.VLANs) ? dev.VLANs : String(dev.VLANs).split(',').map(s => s.trim()).filter(Boolean);
        }
        if (!tags.length && topNode.mgmt_vlan) tags = [`${topNode.mgmt_vlan} (mgmt)`];
        if (!tags.length && topNode.vtp_domain) tags = [`VTP: ${topNode.vtp_domain}`];
        vlanEl.innerHTML = (tags.length
            ? tags.map(v => `<span class="drawer-tag">${escapeHtml(String(v))}</span>`).join('')
            : `<span style="font-size:12px; color:var(--text-muted);">${escapeHtml(tr('topoDefaultTrunk'))}</span>`)
            + (source ? `<div style="width:100%; font-size:11px; color:var(--text-muted); margin-top:4px;">${escapeHtml(source)}</div>` : '');
    }

    // Riempie le due sezioni che dipendono dal backend. Il token evita che la
    // risposta di un nodo finisca nel pannello di un altro nodo scelto nel
    // frattempo.
    async function fillDrawerFromBackend(nodeId, ip, hostname, topNode, dev) {
        const token = ++drawerFetchToken;
        const stillCurrent = () => token === drawerFetchToken && currentSelectedNodeId === nodeId;

        if (!cachedPortchannelsData) {
            const sel = document.getElementById('interactiveGroupSelect');
            try {
                const res = await apiFetch('/api/portchannels?group=' + encodeURIComponent(sel ? sel.value : 'all'));
                if (res && res.ok) cachedPortchannelsData = await res.json();
            } catch (_) {}
            if (stillCurrent()) renderDrawerPortChannels(ip, hostname, topNode);
        }

        // Le VLAN si leggono dalla configurazione salvata.
        const analysis = await fetchAnalysis(ip);
        if (analysis && (analysis.vlans || []).length) {
            if (stillCurrent()) renderDrawerVlans(ip, topNode, dev, analysis);
            return;
        }

        // Un access point (o un telefono, o una telecamera) una config non ce
        // l'ha: le sue VLAN sono scritte sulla porta dello switch che lo
        // alimenta, ed è quella che va letta.
        const uplink = (cachedTopologyLinks || [])
            .filter(l => l.source === nodeId || l.target === nodeId)
            .map(l => {
                const mine = l.source === nodeId;
                const otherId = mine ? l.target : l.source;
                const ports = (mine ? l.remote_ports : l.local_ports) || [mine ? l.remote_port : l.local_port];
                return { otherId, port: (ports || []).filter(Boolean)[0] };
            })
            .find(u => u.port && /^\d{1,3}(\.\d{1,3}){3}$/.test(u.otherId));
        if (!uplink) return;
        const upAnalysis = await fetchAnalysis(uplink.otherId);
        const tags = vlansFromSwitchPort(upAnalysis, uplink.port);
        if (!tags.length || !stillCurrent()) return;
        const other = (cachedTopologyNodes || []).find(n => n.id === uplink.otherId);
        renderDrawerVlans(ip, topNode, dev, null,
                          { tags, neighbor: (other && other.label) || uplink.otherId, port: uplink.port });
    }

    // In cache va la PROMESSA, non il risultato: due click ravvicinati sullo
    // stesso nodo facevano ripartire due volte l'analisi del backup lato
    // server, perché il risultato arrivava solo dopo l'await.
    function fetchAnalysis(ip) {
        if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return Promise.resolve(null);
        let pending = drawerAnalysisCache.get(ip);
        if (!pending) {
            const group = (cachedTopologyNodes || []).find(n => n.id === ip)?.group;
            const known = (globalDevices || []).some(d => d.IP === ip && d.Group === group);
            pending = apiFetch('/api/config-analyzer/' + encodeURIComponent(ip) + tenantQuery(known ? group : ''))
                .then(res => (res && res.ok) ? res.json() : null)
                .catch(() => null);
            drawerAnalysisCache.set(ip, pending);
        }
        return pending;
    }

    // Tooltip dell'aggregato: i membri, con il loro indirizzo quando c'è.
    function groupTooltip(n) {
        const container = document.createElement("div");
        const rows = (n.members || []).map(m => {
            const addr = m.display_ip || (String(m.id).includes('.') ? m.id : '');
            return `<div style="font-size:11px; color:var(--text-muted);">${escapeHtml(m.label || m.id)}${addr ? ` · ${escapeHtml(addr)}` : ''}</div>`;
        }).join('');
        container.innerHTML = `<div style="background:var(--surface-2); border:1px solid var(--border); padding:10px 12px; max-width:260px;">
            <div style="font-weight:700; font-size:12px; margin-bottom:6px;">${escapeHtml(n.label)}</div>
            ${rows}
            <div style="font-size:10.5px; color:var(--text-muted); margin-top:6px;">${escapeHtml(tr('topoClickToExpandDouble'))}</div>
        </div>`;
        return container;
    }

    // Piano di ogni nodo: BFS dalle radici (firewall, poi router, altrimenti il
    // nodo con più adiacenze). Chi resta irraggiungibile ricade sul tipo di
    // apparato. Gli override dell'utente vincono su tutto.
    function computeLayeredLevels(nodesData, linksData, group) {
        const adj = new Map();
        nodesData.forEach(n => adj.set(n.id, []));
        linksData.forEach(l => {
            // A cable between two locations (a WAN uplink, a discovered device
            // seen from both sides) does not make one site hang off the other.
            if (adj.has(l.source) && adj.has(l.target) && zoneKeyOf(l.source) === zoneKeyOf(l.target)) {
                adj.get(l.source).push(l.target);
                adj.get(l.target).push(l.source);
            }
        });
        // Cores chosen by hand, up to two per location (older saves: a bare id,
        // or one id per location).
        const chosen = layeredRoots[group];
        const picked = new Set([].concat(...(typeof chosen === 'string' ? [chosen] : Object.values(chosen || {}))));
        const upRefs = new Set(nodesData.filter(n => n.is_up).map(n => n.id));
        const depth = new Map();
        const walk = start => {
            let frontier = start, d = 0;
            while (frontier.length) {
                const next = [];
                frontier.forEach(id => {
                    if (depth.has(id)) return;
                    depth.set(id, d);
                    adj.get(id).forEach(nb => { if (!depth.has(nb)) next.push(nb); });
                });
                frontier = next;
                d++;
            }
        };
        // Every connected part (a location, once the cables between locations
        // are set aside) gets its own root: the core chosen by hand for it,
        // else its border devices (firewall/router), else its best connected
        // one. A lone device keeps its per-type tier.
        for (const n of nodesData) {
            if (depth.has(n.id) || !adj.get(n.id).length) continue;
            const part = [], seen = new Set([n.id]), stack = [n.id];
            while (stack.length) {
                const id = stack.pop();
                part.push(id);
                adj.get(id).forEach(nb => { if (!seen.has(nb)) { seen.add(nb); stack.push(nb); } });
            }
            const typeOf = new Map(nodesData.map(x => [x.id, x.device_type]));
            let r = part.filter(id => picked.has(id));
            // A connector towards the border of the site (map-pages.js) is the
            // uplink of the page: it stands above, not among the leaves.
            if (!r.length) r = part.filter(id => upRefs.has(id));
            for (const t of ROOT_TYPES) {
                if (r.length) break;
                r = part.filter(id => typeOf.get(id) === t);
            }
            if (!r.length) r = [part.slice().sort((a, b) => adj.get(b).length - adj.get(a).length)[0]];
            walk(r);
        }
        const overrides = layeredLevels[group] || {};
        const levels = {};
        nodesData.forEach(n => {
            levels[n.id] = overrides[n.id] !== undefined
                ? overrides[n.id]
                : (depth.has(n.id) ? depth.get(n.id) : tierLevel(n.device_type));
        });
        return levels;
    }
    function deviceTypeMeta(t) { return DEVICE_TYPE_META[t] || DEVICE_TYPE_META.other; }
    function deviceTypeLabel(t) { return mapCatLabel(t || 'other'); }

    // Colore stabile per dominio VTP (feature: range dominio VTP).
    const VTP_PALETTE = ["#b76bff","#4f8ef7","#3be188","#ffb84d","#ff6b7c","#38d9c0","#f7b84f","#8d6bff","#e879f9","#22d3ee"];
    function vtpDomainColor(domain) {
        if (!domain) return "#5a6473";
        let h = 0;
        for (let i = 0; i < domain.length; i++) h = (h * 31 + domain.charCodeAt(i)) >>> 0;
        return VTP_PALETTE[h % VTP_PALETTE.length];
    }

    // Categorie di apparato da mostrare sulla mappa (persistite). Default: solo
    // infrastruttura (switch/router/firewall/wlc); il resto si abilita a scelta.
    const MAP_DEFAULT_CATS = ['switch', 'router', 'firewall', 'wlc'];
    let mapCatVis;
    readMapState(() => {
        try { mapCatVis = JSON.parse(localStorage.getItem('mapCatVis')); } catch (e) { mapCatVis = null; }
        if (!mapCatVis || typeof mapCatVis !== 'object') {
            mapCatVis = {};
            Object.keys(DEVICE_TYPE_META).forEach(k => { mapCatVis[k] = MAP_DEFAULT_CATS.includes(k); });
        }
    });
    function isMapCatVisible(c) {
        // Categorie note (DEVICE_TYPE_META) sono sempre seminate in mapCatVis.
        // Le categorie dinamiche (custom o "client") non ancora viste vengono
        // trattate come "other": nascoste finché l'utente non le abilita, ma
        // comunque presenti/gestibili nel menu una volta apparse in mappa.
        if (Object.prototype.hasOwnProperty.call(mapCatVis, c)) return mapCatVis[c] !== false;
        return false;
    }
    function toggleMapCat(cat, on) {
        mapCatVis[cat] = on;
        localStorage.setItem('mapCatVis', JSON.stringify(mapCatVis));
        redrawInteractiveMap();
    }
    // Metadati (colore + etichetta) per una categoria di mappa, incluse quelle
    // dinamiche non presenti in DEVICE_TYPE_META (es. "client" o categorie
    // custom create dall'utente).
    function mapCatMeta(k) {
        if (DEVICE_TYPE_META[k]) return DEVICE_TYPE_META[k];
        if (k === 'client') return { color: DEVICE_TYPE_META.other.color, it: i18n.it.devTypeClient, en: i18n.en.devTypeClient };
        return { color: DEVICE_TYPE_META.other.color, it: k, en: k };
    }
    function mapCatLabel(k) { const m = mapCatMeta(k); return currentLang === 'en' ? m.en : m.it; }
    function renderMapCatMenu(nodesData) {
        const box = document.getElementById('mapCatList');
        if (!box) return;
        // Menu = categorie built-in + qualsiasi device_type dinamico presente
        // nei nodi correnti (custom category, "client", ecc.), così anche
        // queste diventano filtrabili invece di restare sempre visibili.
        const cats = Object.keys(DEVICE_TYPE_META);
        (nodesData || []).forEach(n => {
            if (n.device_type && !cats.includes(n.device_type)) cats.push(n.device_type);
        });
        box.innerHTML = cats.map(k => `
            <label style="display:flex; align-items:center; gap:8px; font-size:12px; padding:3px 0; cursor:pointer; color:var(--text);">
                <input type="checkbox" ${isMapCatVisible(k)?'checked':''} data-action="toggle-map-cat" data-k="${escapeHtml(k)}" style="accent-color:var(--primary);">
                <span style="display:inline-block; width:10px; height:10px; border-radius:0; background:${mapCatMeta(k).color};"></span>
                ${mapCatLabel(k)}
            </label>`).join('');
    }

    document.getElementById('mapCatList')?.addEventListener('change', (e) => {
        const cb = e.target.closest('input[data-action="toggle-map-cat"]');
        if (cb && cb.dataset.k) {
            toggleMapCat(cb.dataset.k, cb.checked);
        }
    });

    // Costruisce la legenda dei colori per tipo di apparato sotto la mappa.
    function renderDeviceTypeLegend() {
        const box = document.getElementById("deviceTypeLegend");
        if (!box) return;
        box.innerHTML = Object.keys(DEVICE_TYPE_META).map(t => {
            const m = DEVICE_TYPE_META[t];
            return `<div class="legend-item"><span style="width:12px;height:12px;border-radius:0;background:${m.color};display:inline-block;"></span><span>${deviceTypeLabel(t)}</span></div>`;
        }).join("");
    }

    // ===== Stack (StackWise & co.) =====
    // Il badge arriva dal backend su ogni nodo come n.redundancy (vedi
    // redundancy/service.py device_redundancy_badge). Testo unico riusato da
    // mappa classica, mappa minimal, tooltip e tab Dispositivi.
    const STACK_COLOR = '#ff8c42';

    function nodeStack(n) {
        const r = n && n.redundancy;
        return (r && r.type === 'stack') ? r : null;
    }

    // "2 × Cisco WS-C3850-24XS-S in STACK" — conteggio e modello dai dati.
    function stackLine(stack, vendorTxt, fallbackModel) {
        const parts = [vendorTxt, stack.model || fallbackModel || ''].filter(Boolean).join(' ').trim();
        const n = stack.member_count;
        if (!parts) return tr('topoUnitsInStack', {n: n});
        return `${n} × ${parts} in STACK`;
    }

    // Node state → colours and text, read from the active theme tokens:
    // the SVG is painted on canvas and cannot resolve var(--...).
    function nodeStatusMeta(status, isBoundary) {
        const lamp = k => ({ color: cssVar(`--lamp-${k}-ink`, '#93a0a8'), glow: cssVar(`--lamp-${k}`, '#6c7a83') });
        if (isBoundary) return { color: cssVar('--text-soft', '#909ba2'), glow: 'transparent', text: tr('topoExternal'), problem: false };
        if (status === 'online')      return { ...lamp('up'),    text: 'ONLINE',   problem: false };
        if (status === 'offline')     return { ...lamp('fault'), text: 'OFFLINE',  problem: true };
        if (status === 'auth_failed') return { ...lamp('warn'),  text: 'AUTH ERR', problem: true };
        if (status === 'discovered')  return { ...lamp('idle'),  text: tr('topoDiscovered'), problem: false };
        // Bastion-probe device: the SSH bastion tunnel carries no ICMP, so
        // reachability is not measurable — never paint it as the red
        // "offline" fault lamp, that would be a false down.
        if (status === 'manual')      return { ...lamp('idle'),  text: tr('devStManual'), problem: false };
        if (status === 'unknown')     return { ...lamp('idle'),  text: tr('mapStatusUnknown'), problem: false };
        return { ...lamp('idle'), text: 'OFFLINE', problem: false };
    }

    // Vector icon (viewBox 24) for each device type.
    function nodeIconSvg(deviceType, typeColor) {
        let iconSvg = "";
        if (deviceType === "router") {
            // Icona router
            iconSvg = `<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z" fill="${typeColor}"/>`;
        } else if (deviceType === "ap") {
            // Icona Access Point (Wi-Fi)
            iconSvg = `<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15.92c-.32.05-.65.08-1 .08s-.68-.03-1-.08v-2.12c.32.08.65.12 1 .12s.68-.04 1-.12v2.12zm0-4.22c-.32.12-.65.18-1 .18s-.68-.06-1-.18v-3.8c.32.18.65.28 1 .28s.68-.1 1-.28v3.8zm0-5.8c-.32.22-.65.34-1 .34s-.68-.12-1-.34V4.18c.32.28.65.44 1 .44s.68-.16 1-.44v3.28z" fill="${typeColor}"/>`;
        } else if (deviceType === "wlc") {
            // Icona WLC (controller wireless: tower + base)
            iconSvg = `<path d="M12 8a2 2 0 0 0-2 2c0 .74.4 1.38 1 1.72V21h2v-9.28c.6-.34 1-.98 1-1.72a2 2 0 0 0-2-2zM7.05 6.05 5.64 4.64a9 9 0 0 0 0 10.72l1.41-1.41a7 7 0 0 1 0-7.9zm9.9 0a7 7 0 0 1 0 7.9l1.41 1.41a9 9 0 0 0 0-10.72l-1.41 1.41zM4.46 3.46 3.05 2.05a13 13 0 0 0 0 16.9l1.41-1.41a11 11 0 0 1 0-14.08zm16.49-1.41-1.41 1.41a11 11 0 0 1 0 14.08l1.41 1.41a13 13 0 0 0 0-16.9z" fill="${typeColor}"/>`;
        } else if (deviceType === "firewall") {
            // Icona Firewall (muro di mattoni + scudo)
            iconSvg = `<path d="M3 3h18v4H3V3zm0 6h6v4H3V9zm8 0h10v4H11V9zM3 15h10v4H3v-4zm12 0h6v4h-6v-4z" fill="${typeColor}"/>`;
        } else if (deviceType === "server") {
            // Icona Server 2U Rack
            iconSvg = `<path d="M19 13H5c-1.1 0-2 .9-2 2v3c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2v-3c0-1.1-.9-2-2-2zm-8 4H5v-2h6v2zm8 0h-2v-2h2v2zm0-10H5c-1.1 0-2 .9-2 2v3c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2V9c0-1.1-.9-2-2-2zm-8 4H5V9h6v2zm8 0h-2V9h2v2z" fill="${typeColor}"/>`;
        } else if (deviceType === "phone") {
            // Icona Telefono IP
            iconSvg = `<path d="M20 15.5c-1.2 0-2.4-.2-3.6-.6-.3-.1-.7 0-1 .2l-2.2 2.2c-2.8-1.4-5.1-3.8-6.6-6.6l2.2-2.2c.3-.3.4-.7.2-1-.4-1.2-.6-2.4-.6-3.6 0-.6-.4-1-1-1H3.5c-.6 0-1 .4-1 1C2.5 17 7 21.5 16.5 21.5c.6 0 1-.4 1-1V16.5c0-.6-.4-1-1-1z" fill="${typeColor}"/>`;
        } else if (deviceType === "camera") {
            // Icona Telecamera IP (corpo + obiettivo)
            iconSvg = `<path d="M4 6h11a2 2 0 0 1 2 2v1.6l4-2.4v9.6l-4-2.4V17a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2zm5.5 3a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7z" fill="${typeColor}"/>`;
        } else if (deviceType === "pc") {
            // Icona Workstation PC
            iconSvg = `<path d="M21 2H3c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h7l-2 3v1h8v-1l-2-3h7c1.1 0 2-.9 2-2V4c0-1.1-.9-2-2-2zm0 12H3V4h18v10z" fill="${typeColor}"/>`;
        } else {
            // Icona Switch rack standard
            iconSvg = `<path d="M20 18c1.1 0 1.99-.9 1.99-2L22 6c0-1.1-.9-2-2-2H4c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2H0v2h24v-2h-4zM4 6h16v10H4V6zm3 2h2v2H7V8zm0 4h2v2H7v-2zm4-4h2v2h-2V8zm0 4h2v2h-2v-2zm4-4h2v2h-2V8zm0 4h2v2h-2v-2z" fill="${typeColor}"/>`;
        }

        return iconSvg;
    }

    // System fonts: an SVG image drawn on canvas cannot load the page fonts.
    const SVG_FONT = 'Segoe UI, Roboto, Helvetica, Arial, sans-serif';
    const SVG_MONO = 'Consolas, Menlo, monospace';

    // Classic card height: 62px, plus 20px per STACK/VTP band.
    function classicCardHeight(bands) { return 62 + (bands ? 20 * bands + 2 : 0); }

    // Classic card: type chip, name, address and state in words. Flat: the
    // old gradient, shadow and pair of badges took room without saying more.
    // The border turns to the state colour only when something is wrong.
    function createNodeSvg(label, ip, deviceType, status, isBoundary, vendor, vtp, stack, model) {
        const st = nodeStatusMeta(status, isBoundary);
        const typeColor = deviceTypeMeta(deviceType).color;
        const muted = cssVar('--text-muted', '#94a3b8');
        vtp = vtp || {};
        let border = cssVar('--border', '#233245');
        const bands = [];
        if (stack) {
            bands.push({ color: STACK_COLOR, text: `STACK ×${stack.member_count}${stack.model ? ' · ' + stack.model : ''}`.slice(0, 34) });
        }
        if (vtp.showDomain && vtp.domain) {
            const dcol = vtpDomainColor(vtp.domain);
            border = dcol;
            const dEsc = String(vtp.domain).slice(0, 24);
            const modeEsc = vtp.mode ? String(vtp.mode).toLowerCase() : '';
            bands.push({ color: dcol, text: `VTP: ${(modeEsc ? `${dEsc} · ${modeEsc}` : dEsc).slice(0, 30)}` });
        }
        if (st.problem) border = st.color;
        const cardH = classicCardHeight(bands.length);
        const bandsSvg = bands.map((b, i) => {
            const y = 62 + 20 * i;
            return `<rect x="12" y="${y}" width="196" height="15" rx="4" fill="${b.color}" fill-opacity="0.13" stroke="${b.color}" stroke-opacity="0.45"/>
          <text x="110" y="${y + 10.5}" font-family="${SVG_FONT}" font-size="8.5" font-weight="800" fill="${b.color}" text-anchor="middle">${escapeHtml(b.text)}</text>`;
        }).join('');
        const vendorTxt = (vendor && vendor !== 'discovered' ? vendor : tr('topoNeighbor')).toUpperCase();
        // Model under the name when known (the address moves to the state
        // row), otherwise the address there and vendor · type on the right.
        const right = model ? ip : `${vendorTxt} · ${deviceTypeLabel(deviceType)}`.slice(0, 28);
        const second = model
            ? `<text x="48" y="37" font-family="${SVG_FONT}" font-size="10.5" fill="${muted}">${escapeHtml(String(model).slice(0, 26))}</text>`
            : `<text x="48" y="37" font-family="${SVG_MONO}" font-size="10.5" fill="${muted}">${escapeHtml(ip)}</text>`;
        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="220" height="${cardH}" viewBox="0 0 220 ${cardH}">
          <rect x="2" y="3" width="216" height="${cardH - 4}" rx="10" fill="#000" fill-opacity="0.18"/>
          <rect x="1" y="1" width="218" height="${cardH - 4}" rx="10" fill="${cssVar('--surface', '#121a24')}" stroke="${border}" stroke-width="${st.problem ? 2 : 1}"/>
          <rect x="10" y="10" width="28" height="28" rx="7" fill="${typeColor}" fill-opacity="0.14" stroke="${typeColor}" stroke-opacity="0.55"/>
          <g transform="translate(15, 15) scale(0.75)">${nodeIconSvg(deviceType, typeColor)}</g>
          <text x="48" y="22" font-family="${SVG_FONT}" font-size="13" font-weight="700" fill="${cssVar('--text', '#f1f5f9')}">${escapeHtml(label)}</text>
          ${second}
          <circle cx="15" cy="49" r="3.5" fill="${st.glow}"/>
          <text x="23" y="52.5" font-family="${SVG_FONT}" font-size="9.5" font-weight="700" fill="${st.color}">${escapeHtml(st.text)}</text>
          <text x="208" y="52.5" font-family="${model ? SVG_MONO : SVG_FONT}" font-size="${model ? 9.5 : 8.5}" font-weight="700" letter-spacing="${model ? 0 : 0.4}" fill="${muted}" text-anchor="end">${escapeHtml(right)}</text>
          ${bandsSvg}
        </svg>`;
        return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
    }

    // Collapsed group of leaves (layered view): one dot per member, red when
    // it is down, so an offline AP shows without opening the group.
    const CLUSTER_COLS = 8, CLUSTER_MAX = 48;
    function createGroupClusterSvg(n) {
        const members = n.members || [];
        const shown = members.slice(0, CLUSTER_MAX);
        const W = 180, H = 34 + Math.max(1, Math.ceil(shown.length / CLUSTER_COLS)) * 17;
        const typeColor = deviceTypeMeta(n.device_type).color;
        const fault = cssVar('--lamp-fault', '#ef4444'), idle = cssVar('--lamp-idle', '#6c7a83');
        const off = members.filter(m => m.status === 'offline').length;
        const dots = shown.map((m, i) => {
            const fill = m.status === 'offline' ? fault : (m.status === 'online' ? typeColor : idle);
            return `<circle cx="${17 + (i % CLUSTER_COLS) * 19}" cy="${35 + Math.floor(i / CLUSTER_COLS) * 17}" r="6" fill="${fill}" fill-opacity="${m.status === 'offline' ? 1 : 0.7}"/>`;
        }).join('');
        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">
          <rect x="1" y="1" width="${W - 2}" height="${H - 2}" rx="10" fill="${cssVar('--surface-3', '#1d2a3b')}" fill-opacity="0.6" stroke="${off ? fault : cssVar('--border', '#233245')}"/>
          <text x="10" y="17" font-family="${SVG_FONT}" font-size="11" font-weight="700" fill="${cssVar('--text', '#f1f5f9')}">${escapeHtml(deviceTypeLabel(n.device_type))} ×${members.length}</text>
          ${off ? `<text x="${W - 10}" y="17" font-family="${SVG_MONO}" font-size="9.5" font-weight="700" fill="${fault}" text-anchor="end">${off} OFFLINE</text>` : ''}
          ${dots}
        </svg>`;
        return { image: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg), size: Math.min(W, H) / 2 };
    }

    // A node's image and vis.js size for the current view. vis.js scales
    // the image so that its short side measures 2 × size.
    function nodeVisual(n, status, vendor, vtp, stack) {
        // Groups of leaves only exist in the hierarchy view.
        if (n.is_group) return createGroupClusterSvg(n);
        if (n.is_ref) return mapRefVisual(n);   // connector to another page
        const bands = (stack ? 1 : 0) + ((vtp && vtp.showDomain && vtp.domain) ? 1 : 0);
        return { image: createNodeSvg(n.label || String(n.id), String(n.id), n.device_type, status, n.is_boundary, vendor, vtp, stack, stack ? '' : (n.model || n.platform || '')),
                 size: Math.round(classicCardHeight(bands) * 0.45) };
    }

    // Declared service ports from the ping monitor: green open, red closed.
    function serviceRow(services) {
        if (!services || !services.length) return '';
        const ports = services.map(s =>
            `<span style="color:var(--lamp-${s.up ? 'up' : 'fault'}-ink); font-weight:700;">● ${escapeHtml(String(s.port))}</span>`).join(' ');
        return `<tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">${escapeHtml(tr('topoServices'))}</td><td style="font-size: 11px; padding: 2px 0; border: none; background:none;">${ports}</td></tr>`;
    }

    // Generatore dinamico del Tooltip HTML premium per ciascun apparato (al passaggio del mouse)
    function createNodeTooltip(n, scan, resolvedVendor) {
        let statusLed = "";
        if (n.status === "online") statusLed = `<span style="color: var(--lamp-up-ink); font-weight: bold;">● ONLINE</span>`;
        else if (n.status === "offline") statusLed = `<span style="color: var(--lamp-fault-ink); font-weight: bold;">● OFFLINE</span>`;
        else if (n.status === "auth_failed") statusLed = `<span style="color: var(--lamp-warn-ink); font-weight: bold;">● AUTH FAILED</span>`;
        else if (n.status === "discovered") statusLed = `<span style="color: var(--lamp-idle-ink); font-weight: bold;">● DISCOVERED</span>`;
        else if (n.status === "manual") statusLed = `<span style="color: var(--lamp-idle-ink); font-weight: bold;">● ${escapeHtml(tr('devStManual'))}</span>`;
        else if (n.status === "unknown") statusLed = `<span style="color: var(--lamp-idle-ink); font-weight: bold;">● ${escapeHtml(tr('mapStatusUnknown'))}</span>`;
        
        const firmware = (n.version) ? n.version : ((scan && scan.version) ? scan.version : (tr('topoNotDetectedOffline')));
        const vendorName = (resolvedVendor && resolvedVendor !== 'discovered') ? resolvedVendor : (tr('topoLldpCdpNeighbor'));
        
        const titleText = tr('topoDeviceMetadata');
        const labelIpText = tr('topoIpAddress');
        const labelGroupText = tr('topoTenant');
        const labelStatusText = tr('topoNetworkStatus');

        // IP annunciato via CDP/LLDP diverso dall'IP di management reale: il vicino
        // ha pubblicato l'indirizzo di una SVI (es. Vlan1). Lo mostriamo come nota.
        // Stack: numero di unità fisiche + elenco compatto (ruolo · serial).
        const stackInfo = nodeStack(n);
        const stackRow = stackInfo ? `
            <tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">Stack:</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; color:${STACK_COLOR};">${escapeHtml(stackLine(stackInfo, '', n.model))}${stackInfo.health === 'degraded' ? ' <i class="fa-solid fa-triangle-exclamation"></i>' : ''}<div style="font-weight: 400; font-size: 10px; color: var(--text-muted); margin-top: 2px;">${(stackInfo.members || []).map(m => escapeHtml(`${m.role || '?'} · ${m.serial || '—'}`)).join('<br>')}</div></td></tr>` : '';

        const reportedRow = (n.reported_ip && n.reported_ip !== n.id) ? `
            <tr style="border: none;"><td style="color: var(--warning); font-size: 11px; padding: 2px 0; border: none; background:none;">${tr('topoAnnouncedIp')}</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; color:var(--warning);" title="${tr('topoCdpLldpAdvertisedA')}">${escapeHtml(n.reported_ip)} <i class="fa-solid fa-triangle-exclamation"></i></td></tr>` : '';

        const htmlString = `
        <div style="font-family: var(--font-main); min-width: 230px; color: var(--text);">
          <div style="font-size: 14px; font-weight: 700; margin-bottom: 8px; border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 6px; color: var(--primary); display: flex; align-items: center; gap: 8px;">
            <i class="fa-solid fa-network-wired"></i> ${titleText}
          </div>
          <table style="width: 100%; border-collapse: collapse; background: transparent;">
            <tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; width: 90px; border: none; background:none;">Hostname:</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; color:var(--text);">${escapeHtml(n.label)}</td></tr>
            <tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">${labelIpText}</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; color:var(--text);">${escapeHtml(n.status === 'discovered' ? (n.reported_ip || '—') : n.id)}</td></tr>
            <tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">Vendor:</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; text-transform: uppercase; color:#fff;">${escapeHtml(vendorName)}</td></tr>
            <tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">${labelGroupText}</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; color:var(--text);">${escapeHtml(n.group)}</td></tr>
            <tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">${labelStatusText}</td><td style="font-size: 11px; padding: 2px 0; border: none; background:none;">${statusLed}</td></tr>
            <tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">${tr('topoType')}</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; color:${deviceTypeMeta(n.device_type).color};">${escapeHtml(deviceTypeLabel(n.device_type))}</td></tr>
            <tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">Firmware:</td><td style="font-size: 11px; padding: 2px 0; border: none; background:none;"><code style="font-family: var(--font-code); color: var(--primary); font-size: 10px;">${escapeHtml(firmware)}</code></td></tr>
            ${(n.vtp_domain || n.vtp_mode) ? `<tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">VTP:</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; color:${vtpDomainColor(n.vtp_domain)};">${escapeHtml([n.vtp_domain, n.vtp_mode].filter(Boolean).join(' · '))}</td></tr>` : ''}
            ${nodePurdueLevel(n) ? `<tr style="border: none;"><td style="color: var(--text-muted); font-size: 11px; padding: 2px 0; border: none; background:none;">${escapeHtml(tr('topoPurdueLevel'))}</td><td style="font-weight: 700; font-size: 11px; padding: 2px 0; border: none; background:none; color:var(--primary);">${escapeHtml(nodePurdueLevel(n))}</td></tr>` : ''}
            ${stackRow}
            ${reportedRow}
            ${serviceRow(n.services)}
          </table>
        </div>
        `;
        const container = document.createElement("div");
        container.innerHTML = htmlString;
        return container;
    }

    // ===== Checklist dispositivi (filtro esplicito per Sede/Gruppo) =====
    // ponytail: storage minimale, solo le ESCLUSIONI (default = tutto visibile),
    // indicizzate per Sede così la scelta non si mescola tra tenant diversi.
    // {"<gruppo>": ["id1","id2", ...]}
    let deviceFilterHidden = {};
    readMapState(() => { try { deviceFilterHidden = JSON.parse(localStorage.getItem('deviceFilterHidden') || '{}'); } catch (e) { deviceFilterHidden = {}; } });
    function saveDeviceFilterHidden() { localStorage.setItem('deviceFilterHidden', JSON.stringify(deviceFilterHidden)); }
    function isDeviceHidden(group, id) {
        const arr = deviceFilterHidden[group];
        return !!(arr && arr.includes(id));
    }
    function toggleDeviceFilter(group, id, hidden) {
        const arr = deviceFilterHidden[group] || (deviceFilterHidden[group] = []);
        const idx = arr.indexOf(id);
        if (hidden && idx === -1) arr.push(id);
        if (!hidden && idx !== -1) arr.splice(idx, 1);
        saveDeviceFilterHidden();
        redrawInteractiveMap();
    }
    // Popola la checklist coi dispositivi della Sede selezionata (dati grezzi,
    // prima del filtro per categoria/scoperti: la checklist mostra sempre tutto).
    function renderDeviceFilterMenu(nodesData, group) {
        const box = document.getElementById('deviceFilterList');
        if (!box) return;
        // Solo i dispositivi del Tenant scelto: i nodi "boundary" degli altri
        // tenant restano in mappa ma non compaiono nella checklist. Se il
        // dispositivo è in inventario fa fede il SUO tenant, non quello
        // ereditato via CDP/LLDP dallo switch che lo ha scoperto.
        if (group !== 'all' && Array.isArray(nodesData)) {
            nodesData = nodesData.filter(n => {
                const inv = globalDevices.find(d => d.IP === n.id);
                return (inv ? inv.Group : n.group) === group;
            });
        }
        if (!nodesData || !nodesData.length) {
            box.innerHTML = `<div style="font-size:12px; color:var(--text-muted);">${tr('uiNoDevices')}</div>`;
            return;
        }
        box.innerHTML = nodesData.map(n => `
            <label data-search="${attrEsc(((n.label || '') + ' ' + n.id + ' ' + (n.display_ip || '')).toLowerCase())}" style="display:flex; align-items:center; gap:8px; padding:3px 0; font-size:12px; cursor:pointer; color:var(--text);">
                <input type="checkbox" ${isDeviceHidden(group, n.id) ? '' : 'checked'} data-action="toggle-device-filter" data-group="${attrEsc(group)}" data-node-id="${attrEsc(n.id)}" style="accent-color:var(--primary);">
                <span>${escapeHtml(n.label || n.id)}</span>
            </label>`).join('');
        filterDeviceFilterList();
    }
    // Search box of the Devices menu: hides the rows that match neither the
    // name nor the IP. A hidden row keeps its tick.
    function filterDeviceFilterList() {
        const input = /** @type {HTMLInputElement|null} */ (document.getElementById('deviceFilterSearch'));
        const q = input ? input.value.trim().toLowerCase() : '';
        let shown = 0;
        document.querySelectorAll('#deviceFilterList label[data-search]').forEach(l => {
            const hit = !q || (l.getAttribute('data-search') || '').includes(q);
            // The row's inline display:flex would beat the hidden attribute.
            /** @type {HTMLElement} */ (l).style.display = hit ? 'flex' : 'none';
            if (hit) shown++;
        });
        const none = document.getElementById('deviceFilterEmpty');
        if (none) none.hidden = !q || shown > 0;
    }
    document.getElementById('deviceFilterSearch')?.addEventListener('input', filterDeviceFilterList);

    document.getElementById('deviceFilterList')?.addEventListener('change', (e) => {
        const cb = e.target.closest('input[data-action="toggle-device-filter"]');
        if (cb && cb.dataset.group && cb.dataset.nodeId) {
            toggleDeviceFilter(cb.dataset.group, cb.dataset.nodeId, !cb.checked);
        }
    });

    // Nessuna Sede scelta: la mappa resta vuota. Disegnare d'ufficio TUTTE le
    // sedi mescolava reti di tenant diversi appena si apriva la tab, oltre a
    // interrogare il backend per dati che nessuno aveva chiesto.
    // Also the wait for another tenant's map, and its failure.
    function showMapPlaceholder(txt = tr('topoChooseATenantTo2')) {
        lastMapGroup = null;
        if (networkInstance) { networkInstance.destroy(); networkInstance = null; }
        cachedTopologyNodes = [];
        cachedTopologyLinks = [];
        closeTopologyNodeDrawer();
        const container = document.getElementById("networkGraphContainer");
        if (!container) return;
        container.style.background = '';
        ['mapShell', 'mapToolbar'].forEach(id => document.getElementById(id).classList.remove('is-overview'));
        ['mapCrumbs', 'mapSummary'].forEach(id => { document.getElementById(id).innerHTML = ''; });
        ['mapNav', 'mapSide'].forEach(id => { document.getElementById(id).hidden = true; });
        container.innerHTML = `<div style="display:flex; align-items:center; justify-content:center; height:100%; color:var(--text-muted); font-size:14px; gap:8px;"><i class="fa-solid fa-diagram-project"></i>${escapeHtml(txt)}</div>`;
    }

    // Ultimo payload disegnato: aprire un gruppo o cambiare piano è una scelta
    // di disegno, non un dato nuovo. Prima ogni click rifaceva due chiamate al
    // backend e ricostruiva la scheda SVG di ogni nodo.
    let lastMapPayload = null;
    let lastMapGroup = null;
    // Positions are kept per page of the map (map-pages.js): the same device
    // stands elsewhere on another page.
    const mapPosKey = () => (lastMapGroup || '') + mapPageKey();
    function redrawInteractiveMap() {
        const sel = document.getElementById('interactiveGroupSelect');
        const same = lastMapPayload && lastMapGroup === (sel ? sel.value : '');
        return loadInteractiveMap({ fromCache: same });
    }

    async function loadInteractiveMap(opts) {
        const groupSelect = document.getElementById('interactiveGroupSelect');
        const selectedGroup = groupSelect ? groupSelect.value : '';
        if (!selectedGroup) { showMapPlaceholder(); return; }
        if (lastMapGroup !== selectedGroup) showMapPlaceholder(tr('epiLoading'));
        await (mapLayoutSync = mapLayoutSync || syncMapLayout());
        const fromCache = !!(opts && opts.fromCache) && lastMapPayload
                          && lastMapGroup === selectedGroup;

        // Sync fresh live reachability from ping monitor when available
        try {
            const pmRes = fromCache ? null : await apiFetch('/api/ping-monitor/status');
            if (pmRes && pmRes.ok) {
                const pm = await pmRes.json();
                if (pm.devices && pm.devices.length) {
                    pm.devices.forEach(d => {
                        // d.status is the tri-state the ping monitor already computed
                        // server-side: for a bastion-probe device (bastion tunnel, no ICMP)
                        // d.up is null and d.status is 'unknown' — never collapse that
                        // to 'offline', it would paint the map with a false down.
                        const state = d.status === 'unknown' ? 'unknown' : (d.up ? 'online' : 'offline');
                        pingMonitorScans(d.ip).forEach(scan => { scan.status = state; });
                    });
                }
            }
        } catch (_) {}

        let data = lastMapPayload;
        if (!fromCache) {
            const [res] = await Promise.all([apiFetch("/api/network-map?group=" + encodeURIComponent(selectedGroup)), mapPagesFetch(selectedGroup)]);
            if (!res || !res.ok) {
                if (lastMapGroup !== selectedGroup) showMapPlaceholder(tr('mpMapError'));
                return;
            }
            data = await res.json();
            lastMapPayload = data;
            lastMapGroup = selectedGroup;
        }
        await loadMapSegments(selectedGroup, !fromCache);
        if (mapPagesPlace(data, selectedGroup)) {
            // Areas or locations below: map-pages.js drew the overview.
            closeTopologyNodeDrawer();
            if (networkInstance) { networkInstance.destroy(); networkInstance = null; }
            viewPosGroup = null;
            return;
        }
        cachedTopologyNodes = data.nodes || [];
        cachedTopologyLinks = data.links || [];

        // Stato degli interruttori di filtro/evidenziazione della mappa
        const showVtpDomain    = document.getElementById("toggleVtpDomain")?.checked || false;
        const showDiscovered   = document.getElementById("toggleDiscovered")?.checked || false;

        renderDeviceTypeLegend();
        const pageIds = mapPageDevices(), pageNodes = data.nodes.filter(n => pageIds.has(n.id));
        renderMapCatMenu(pageNodes);
        renderDeviceFilterMenu(pageNodes, selectedGroup);

        // Filtra i nodi: terminali (server/telefoni/PC) e access point sono nascosti
        // di default, lasciando in mappa solo switch e router.
        let filteredNodesData = data.nodes.filter(n => {
            // I dispositivi scoperti (CDP/LLDP) si vedono solo col toggle "Mostra
            // Scoperti". La visibilità per TIPO è governata dal selettore Categorie.
            if (n.id === mpFocusId) return true;   // searched for: always drawn
            if (n.status === 'discovered' && !showDiscovered) return false;
            // Esclusione manuale via checklist dispositivi (per Sede/Gruppo).
            if (isDeviceHidden(selectedGroup, n.id)) return false;
            return isMapCatVisible(n.device_type);
        });

        // Mantieni solo i link i cui due estremi sono ancora visibili
        const validNodeIds = new Set(filteredNodesData.map(n => n.id));
        let filteredLinksData = data.links.filter(l => validNodeIds.has(l.source) && validNodeIds.has(l.target));
        const onPage = mapPageGraph(filteredNodesData, filteredLinksData);
        filteredNodesData = onPage.nodes;
        filteredLinksData = onPage.links;
        mapZones = assignZones(filteredNodesData, filteredLinksData, selectedGroup === 'all');

        // La nuova mappa minimalista riusa gli STESSI dati e filtri: cambia solo la
        // resa grafica. I Port-Channel qui sono visibili di default (etichetta
        // aggregata con le interfacce membro), senza bisogno di alcun interruttore.
        updateMapViewButtons();
        fillMapCoreMenu(filteredNodesData, selectedGroup);
        // Both views: the drawer's "set as core" and the Schema core pair read it.
        layeredGroup = selectedGroup;
        if (getMapView() === 'minimal') {
            const hoverInfo = document.getElementById("toggleMinimalHover")?.checked || false;
            // "Collapsed group": the hierarchy's grouping of leaves (3+ APs
            // under one switch become one box, opened with a click).
            layeredGroupOfChild = {};
            if (schemaApMode() === 'group') {
                const grouped = groupLayeredLeaves(filteredNodesData, filteredLinksData, selectedGroup);
                layeredGroupOfChild = grouped.groupOfChild;
                grouped.nodes.forEach(n => { if (n.is_group) mapZones[n.id] = topoZone(n); });
                filteredNodesData = grouped.nodes;
                filteredLinksData = grouped.links;
            }
            const { nodes, edges, options, bundles, groupsInfo, ladder, segModel, suggested } = buildMinimalGraph(filteredNodesData, filteredLinksData, { showVtpDomain, hoverInfo, group: selectedGroup });
            fillMapCoreMenu(filteredNodesData, selectedGroup, suggested);
            const hasOverlay = (bundles && bundles.length) || (groupsInfo && groupsInfo.length > 1);
            // Conservati per l'export Visio: il .vsdx replica ESATTAMENTE il
            // disegno dell'overlay (cavi paralleli, etichette porta, pillole).
            minimalOverlayData = { bundles, groupsInfo, nodes, ladder };
            updateLadderHint(ladder);
            // A new map: the focused node may be gone (filter, tenant).
            schemaFocusId = null;
            mapSegmentModel = segModel;
            renderMinimalLegend();   // after the model: it lists the open bypass findings
            renderSegPanel();
            renderNetwork(nodes, edges, options, MINIMAL_MAP_STYLE.background,
                          hasOverlay ? (ctx => drawMinimalOverlay(ctx, bundles, groupsInfo)) : null);
            return;
        }
        minimalOverlayData = null;
        updateLadderHint(null);
        mapSegmentModel = segModelFor(filteredNodesData, filteredLinksData, corePairOf(selectedGroup));
        renderSegPanel();

        const isPurdue = getMapView() === 'purdue';

        // Piani della vista "A livelli" (ignorati dalle altre viste). I piani si
        // calcolano sulla topologia VERA, prima di comprimere le foglie: il
        // nodo aggregato eredita poi il piano dei suoi membri.
        layeredGroupOfChild = {};
        if (!isPurdue) {
            layeredAssigned = computeLayeredLevels(filteredNodesData, filteredLinksData, selectedGroup);
            const grouped = groupLayeredLeaves(filteredNodesData, filteredLinksData, selectedGroup);
            layeredGroupOfChild = grouped.groupOfChild;
            grouped.nodes.forEach(n => {
                if (n.is_group) mapZones[n.id] = topoZone(n);
                if (n.is_group) {
                    layeredAssigned[n.id] = Math.min(...n.members.map(m => layeredAssigned[m.id] || 0));
                }
            });
            filteredNodesData = grouped.nodes;
            filteredLinksData = grouped.links;
        }

        const nodePurdueMap = {};
        filteredNodesData.forEach(n => { nodePurdueMap[n.id] = nodePurdueLevel(n); });

        // Trasforma nodi filtrati per l'interfaccia interattiva Vis.js
        const nodes = filteredNodesData.map(n => {
            const scan = globalVersions[scanKey(n.id, n.group)] || { version: tr('topoNotDetected'), status: n.status };
            const effectiveStatus = mapNodeStatus(n);
            n.status = effectiveStatus;
            
            // Risolve robustamente il vendor sul client confrontando l'IP con l'anagrafica di globalDevices
            const matchedDev = globalDevices.find(d => d.IP === n.id);
            const resolvedVendor = (n.vendor && n.vendor !== 'discovered')
                ? n.vendor
                : (matchedDev && matchedDev.Vendor ? matchedDev.Vendor : 'discovered');

            const vtp = { domain: n.vtp_domain, mode: n.vtp_mode, showDomain: showVtpDomain };
            const stack = nodeStack(n);

            return {
                id: n.id,
                shape: "image",
                // image + size: card, or cluster for a group of leaves.
                ...nodeVisual(n, effectiveStatus, resolvedVendor, vtp, stack),
                // A group's tooltip lists its members: what is inside shows
                // without opening it.
                title: n.is_group ? groupTooltip(n) : n.is_ref ? mapRefTooltip(n) : createNodeTooltip(n, scan, resolvedVendor),
                labelVal: n.label,
                deviceTypeVal: n.device_type,
                isBoundaryVal: n.is_boundary || false,
                vendorVal: resolvedVendor,
                vtpVal: vtp,
                purdueVal: nodePurdueMap[n.id] || '',
                nodeDataVal: n
            };
        });

        // Trasforma archi filtrati per Vis.js con indicazioni di porta super leggibili ed eleganti
        const edges = filteredLinksData.map(l => {
            // Cavo verso un aggregato di foglie: non è un collegamento fisico,
            // quindi tratteggiato e senza etichette di porta.
            if (l.kind === 'group') {
                return {
                    from: l.source,
                    to: l.target,
                    // The cluster already shows the count.
                    label: '',
                    dashes: [4, 4],
                    color: { color: hexToRgba(cssVar('--text-soft', '#8d9bb0'), 0.55), highlight: cssVar('--text-soft', '#c4bdf7') },
                    width: 1.5,
                    arrows: { to: { enabled: false } },
                    kind: 'group'
                };
            }
            if (l.kind === 'redundancy_heartbeat') {
                return {
                    from: l.source,
                    to: l.target,
                    label: 'HA',
                    dashes: true,
                    physics: false,
                    color: { color: '#f9a825', highlight: '#f9a825' },
                    width: 2,
                    kind: 'redundancy_heartbeat'
                };
            }
            const isPC      = !!l.is_portchannel;

            // Interfacce membro per lato (liste affidabili dal backend)
            const localPorts  = (Array.isArray(l.local_ports)  && l.local_ports.length)  ? l.local_ports  : [l.local_port];
            const remotePorts = (Array.isArray(l.remote_ports) && l.remote_ports.length) ? l.remote_ports : [l.remote_port];

            // Nome dell'aggregato per estremo (Po8 sul core, Po1 sull'accesso),
            // altrimenti "LAG ×N" quando ci sono più link fisici verso lo stesso vicino.
            const ends = pcEnds(l);

            // Interfacce membro compatte: Et0/1+Et0/2 ⇄ Et0/0+Et0/2
            const localMembers  = localPorts.map(shortIface).filter(Boolean).join('+');
            const remoteMembers = remotePorts.map(shortIface).filter(Boolean).join('+');

            const pcBadge = isPC ? `
              <div style="display:inline-flex; align-items:center; gap:6px; font-size:10px; font-weight:700; color:var(--warning); background:color-mix(in srgb, var(--warning) 12%, transparent); border:1px solid color-mix(in srgb, var(--warning) 30%, transparent); padding:2px 7px; border-radius:0; margin-bottom:8px;">
                <i class="fa-solid fa-link"></i> ${tr('topoAggregated')} · ${escapeHtml(ends.text)}${l.member_count > 1 ? ` · ${l.member_count} ${tr('topoMembers')}` : ''}
              </div>` : '';

            const conduitState = isPurdue ? purdueConduitState(nodePurdueMap[l.source], nodePurdueMap[l.target]) : 'normal';
            const conduitBadge = conduitState === 'violation'
                ? `<div style="display:inline-flex; align-items:center; gap:6px; font-size:10px; font-weight:700; color:#ef4444; background:rgba(239,68,68,0.12); border:1px solid rgba(239,68,68,0.35); padding:2px 7px; margin-bottom:8px;"><i class="fa-solid fa-triangle-exclamation"></i> ${escapeHtml(tr('purdueEdgeViolation'))}</div>`
                : (conduitState === 'dmz'
                    ? `<div style="display:inline-flex; align-items:center; gap:6px; font-size:10px; font-weight:700; color:#06b6d4; background:rgba(6,182,212,0.12); border:1px solid rgba(6,182,212,0.35); padding:2px 7px; margin-bottom:8px;"><i class="fa-solid fa-shield-halved"></i> ${escapeHtml(tr('purdueEdgeDmz'))}</div>`
                    : '');

            // Interfacce membro per lato, con il Port-channel di quel lato.
            const memberRows = (isPC && (localMembers || remoteMembers)) ? `
              <div style="margin-top:8px; border-top:1px solid rgba(255,255,255,0.08); padding-top:6px; font-family:var(--font-code); font-size:10px;">
                <div style="color:var(--text-muted); font-size:9px; text-transform:uppercase; margin-bottom:4px;">${tr('topoMemberInterfaces')}</div>
                <div style="display:flex; justify-content:space-between; gap:10px; padding:1px 0;"><span style="color:var(--text-muted);">${escapeHtml(l.source)}</span><span><b style="color:var(--warning);">${escapeHtml(ends.local)}</b> <span style="color:var(--success);">${escapeHtml(localMembers || '—')}</span></span></div>
                <div style="display:flex; justify-content:space-between; gap:10px; padding:1px 0;"><span style="color:var(--text-muted);">${escapeHtml(l.target)}</span><span><b style="color:var(--warning);">${escapeHtml(ends.remote)}</b> <span style="color:var(--success);">${escapeHtml(remoteMembers || '—')}</span></span></div>
              </div>` : '';

            // Generatore del Tooltip HTML premium al passaggio sul collegamento
            const linkTooltip = `
            <div style="font-family: var(--font-main); min-width: 240px; color: var(--text);">
              <div style="font-size: 13px; font-weight: 700; margin-bottom: 8px; border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 6px; color: var(--primary); display: flex; align-items: center; gap: 8px;">
                <i class="fa-solid fa-circle-nodes"></i> ${tr('topoInterconnectionLink')}
              </div>
              ${conduitBadge}
              ${pcBadge}
              <div style="display: grid; grid-template-columns: 1fr 30px 1fr; gap: 8px; align-items: center; font-size: 11px; line-height: 1.4;">
                <div>
                  <span style="color: var(--text-muted); font-size: 9px; display: block; text-transform: uppercase; margin-bottom: 2px;">${tr('topoSource')}</span>
                  <strong style="font-size:11px; color:var(--text);">${escapeHtml(l.source)}</strong>
                  <code style="color: var(--success); display: block; font-family: var(--font-code); margin-top: 2px; font-size: 10px;">${escapeHtml(isPC ? (l.pc_name ? shortIface(l.pc_name) : (localMembers || l.local_port)) : l.local_port) || (tr('topoPortNA'))}</code>
                </div>
                <div style="color: var(--primary); font-size: 14px; text-align: center;"><i class="fa-solid fa-right-left"></i></div>
                <div style="text-align: right;">
                  <span style="color: var(--text-muted); font-size: 9px; display: block; text-transform: uppercase; margin-bottom: 2px;">${tr('topoDestination')}</span>
                  <strong style="font-size:11px; color:var(--text);">${escapeHtml(l.target)}</strong>
                  <code style="color: var(--success); display: block; font-family: var(--font-code); margin-top: 2px; font-size: 10px;">${escapeHtml(isPC ? (remoteMembers || l.remote_port) : l.remote_port) || (tr('topoPortNA'))}</code>
                </div>
              </div>
              ${memberRows}
            </div>
            `;
            const container = document.createElement("div");
            container.innerHTML = linkTooltip;

            return {
                from: l.source,
                to: l.target,
                title: container, // HTML Tooltip DOM element
                arrows: { to: { enabled: false } },
                conduitState,
                // ponytail: dati "piatti" (no oggetti color vis.js) usati solo dall'export Visio
                // Il colore finisce nel .vsdx: Visio vuole un #RRGGBB, e un
                // "var(--x)" cadeva nel fallback viola di _hex_to_rgb_fraction().
                exportVal: { isPortChannel: isPC, pcEnds: ends, color: isPC ? PC_COPPER : cssVar('--text-soft', '#8d9bb0') }
            };
        });

        if (isPurdue) {
            nodes.forEach(nd => { nd.level = PURDUE_LEVEL_ROW[nd.purdueVal || ''] ?? 6; });
            edges.forEach((e, i) => {
                e.lnk = filteredLinksData[i];
                if (e.kind === 'group' || e.kind === 'redundancy_heartbeat') return;
                if (e.conduitState === 'violation') {
                    e.color = { color: '#ef4444', highlight: '#ef4444' };
                    e.dashes = [8, 4];
                    e.width = 3;
                    e.label = 'IEC 62443 !';
                    e.font = { color: '#ef4444', size: 11, strokeWidth: 2, strokeColor: '#0f172a' };
                } else if (e.conduitState === 'dmz') {
                    e.color = { color: '#06b6d4', highlight: '#22d3ee' };
                    e.dashes = false;
                    e.width = 2.5;
                    e.label = 'DMZ L3.5';
                    e.font = { color: '#06b6d4', size: 10, strokeWidth: 2, strokeColor: '#0f172a' };
                } else {
                    const isPC = e.lnk && e.lnk.is_portchannel;
                    e.color = { color: isPC ? PC_COPPER : hexToRgba(cssVar('--text-soft', '#8d9bb0'), 0.65), highlight: cssVar('--primary', '#0ea5e9') };
                    e.dashes = false;
                    e.width = isPC ? 2.2 : 1.5;
                }
            });
            renderNetwork(nodes, edges, purdueMapOptions(), '', null, drawPurdueBands);
            return;
        }

        // Hierarchy view: vis.js places each level (layeredMapOptions), the
        // cables are drawn by the overlay (bus per parent, one line per Po
        // member), so the vis.js edges only keep tooltip and selection.
        nodes.forEach(nd => { nd.level = layeredAssigned[nd.id] || 0; });
        edges.forEach((e, i) => Object.assign(e, {
            lnk: filteredLinksData[i], label: '', dashes: false, width: 0.0001,
            color: { color: 'rgba(0,0,0,0)', highlight: 'rgba(0,0,0,0)', hover: 'rgba(0,0,0,0)' }
        }));
        renderNetwork(nodes, edges, layeredMapOptions(), '', drawLayeredLinks, drawLayeredColumns);
    }

    // ===== Purdue Model (IEC 62443) helpers & view =====
    const PURDUE_LEVEL_ROW = { L4: 0, 'L3.5': 1, L3: 2, L2: 3, L1: 4, L0: 5, '': 6 };
    const PURDUE_ROWS = [
        { code: 'L4',   row: 0, key: 'purdueLaneL4',  color: '#3b82f6' },
        { code: 'L3.5', row: 1, key: 'purdueLaneL35', color: '#06b6d4' },
        { code: 'L3',   row: 2, key: 'purdueLaneL3',  color: '#22c55e' },
        { code: 'L2',   row: 3, key: 'purdueLaneL2',  color: '#eab308' },
        { code: 'L1',   row: 4, key: 'purdueLaneL1',  color: '#f97316' },
        { code: 'L0',   row: 5, key: 'purdueLaneL0',  color: '#ef4444' },
        { code: '',     row: 6, key: 'purdueLaneUnk', color: '#64748b' },
    ];
    function nodePurdueLevel(n) {
        if (!n) return '';
        if (n.purdue_level) return n.purdue_level;
        const dev = (globalDevices || []).find(d => d.IP === (n.display_ip || n.id) || d.IP === n.id);
        if (dev && dev['Purdue Level']) return dev['Purdue Level'];
        const segId = mapSegmentModel && mapSegmentModel.of && mapSegmentModel.of[n.id];
        if (segId) {
            const seg = (mapSegments.segments || []).find(s => s.id === segId);
            if (seg && seg.purdue_level) return seg.purdue_level;
        }
        return '';
    }
    function purdueConduitState(lvA, lvB) {
        if (!lvA || !lvB || lvA === lvB) return 'normal';
        const pair = new Set([lvA, lvB]);
        const hasShop = pair.has('L0') || pair.has('L1');
        const hasOt = hasShop || pair.has('L2');
        if (hasOt && pair.has('L4')) return 'violation';
        if (hasShop && pair.has('L3')) return 'violation';
        if (pair.has('L3.5') && (hasOt || pair.has('L3') || pair.has('L4'))) return 'dmz';
        return 'normal';
    }
    function purdueMapOptions() {
        return {
            layout: { improvedLayout: false, randomSeed: 42, hierarchical: { enabled: true, direction: 'UD', sortMethod: 'directed', levelSeparation: 145, nodeSpacing: 240, treeSpacing: 260, shakeTowards: 'roots' } },
            physics: { enabled: false },
            interaction: { hover: true, hoverConnectedEdges: true, selectConnectedEdges: true, tooltipDelay: 150, dragNodes: true, dragView: true, zoomView: true, multiselect: true },
            nodes: { shadow: { enabled: false } },
            edges: { smooth: { type: 'cubicBezier', forceDirection: 'vertical', roundness: 0.35 }, shadow: { enabled: false } }
        };
    }
    function drawPurdueBands(ctx) {
        if (!networkInstance) return;
        drawDotGrid(ctx);
        const pos = networkInstance.getPositions();
        const rows = {};
        let minX = Infinity, maxX = -Infinity;
        networkInstance.body.data.nodes.forEach(nd => {
            const bb = networkInstance.getBoundingBox(nd.id);
            if (!bb || !pos[nd.id]) return;
            minX = Math.min(minX, bb.left);
            maxX = Math.max(maxX, bb.right);
            const row = PURDUE_LEVEL_ROW[nd.purdueVal || ''] ?? 6;
            const r = rows[row] || (rows[row] = { top: Infinity, bottom: -Infinity });
            r.top = Math.min(r.top, bb.top);
            r.bottom = Math.max(r.bottom, bb.bottom);
        });
        const keys = Object.keys(rows).map(Number).sort((a, b) => a - b);
        if (!keys.length) return;
        const x0 = minX - 180, x1 = maxX + 80;
        ctx.save();
        keys.forEach(rowIdx => {
            const meta = PURDUE_ROWS.find(p => p.row === rowIdx) || PURDUE_ROWS[6];
            const b = rows[rowIdx];
            const y0 = b.top - 22, y1 = b.bottom + 22;
            ctx.globalAlpha = 0.08;
            ctx.fillStyle = meta.color;
            roundRectPath(ctx, x0, y0, x1 - x0, y1 - y0, 10);
            ctx.fill();
            ctx.globalAlpha = 0.55;
            ctx.strokeStyle = meta.color;
            ctx.lineWidth = meta.code === 'L3.5' ? 2 : 1;
            ctx.setLineDash(meta.code === 'L3.5' ? [6, 4] : []);
            ctx.stroke();
            ctx.setLineDash([]);
            ctx.globalAlpha = 1;
            ctx.font = `700 12px ${cssVar('--font-legend', 'sans-serif')}`;
            ctx.fillStyle = meta.color;
            ctx.textAlign = 'left';
            ctx.textBaseline = 'top';
            ctx.fillText(tr(meta.key).toUpperCase(), x0 + 14, y0 + 10);
        });
        ctx.restore();
    }

    // ===== Map view selector (Schema / Hierarchy / Purdue) =====
    // La scelta è ricordata in localStorage. Entrambe le viste condividono dati,
    // filtri, interruttori, selettore Sede/Categorie e istanza Vis.js.
    // The overview is gone: a saved 'classic' opens the hierarchy, whose
    // free move does what the overview was kept for.
    const MAP_VIEWS = ['minimal', 'layered', 'purdue'];
    let mapViewMode = 'layered';
    readMapState(() => { mapViewMode = MAP_VIEWS.includes(localStorage.getItem('mapViewMode')) ? localStorage.getItem('mapViewMode') : 'layered'; });
    function getMapView() { return mapViewMode; }
    function updateMapViewButtons() {
        const m = document.getElementById('mapViewMinimalBtn');
        const l = document.getElementById('mapViewLayeredBtn');
        const p = document.getElementById('mapViewPurdueBtn');
        if (m) m.setAttribute('aria-pressed', String(mapViewMode === 'minimal'));
        if (l) l.setAttribute('aria-pressed', String(mapViewMode === 'layered'));
        if (p) p.setAttribute('aria-pressed', String(mapViewMode === 'purdue'));
        const links = document.getElementById('mapViewLinks');
        if (links) links.hidden = mapViewMode !== 'minimal';
        // The AI layout works in both views; an undo belongs to the view it came from.
        const aiUndo = document.getElementById('mapAiUndoBtn');
        if (aiUndo) aiUndo.hidden = !mapAiUndo || mapAiUndo.view !== mapViewMode;
        const lrw = document.getElementById('layeredResetWrap');
        if (lrw) lrw.style.display = mapViewMode === 'layered' ? 'inline-flex' : 'none';
        const fr = document.getElementById('toggleLayeredFree');
        if (fr) fr.checked = layeredFree;
        const ltb = document.getElementById('layeredTidyBtn');
        if (ltb) ltb.style.display = layeredFree ? 'inline-block' : 'none';
        // L'interruttore "Info al passaggio" riguarda solo la nuova mappa.
        const hw = document.getElementById('minimalHoverWrap');
        if (hw) hw.style.display = mapViewMode === 'minimal' ? 'inline-flex' : 'none';
        const tb = document.getElementById('schemaTidyBtn');
        if (tb) tb.style.display = mapViewMode === 'minimal' ? 'inline-block' : 'none';
        const hc = document.getElementById('toggleMinimalHover');
        if (hc) hc.checked = localStorage.getItem('minimalHoverInfo') === '1';
        // Schema readability controls (focus, port labels, wrap, grouped uplinks).
        const srw = document.getElementById('schemaReadWrap');
        if (srw) srw.style.display = mapViewMode === 'minimal' ? 'inline-flex' : 'none';
        syncSchemaReadControls();
        // Color-picker/legenda dei tipi di link: visibile solo sulla nuova mappa.
        const lw = document.getElementById('minimalLegendWrap');
        if (lw) { lw.style.display = mapViewMode === 'minimal' ? 'inline-flex' : 'none'; if (mapViewMode === 'minimal') renderMinimalLegend(); }
        // Floating legend: each view lists its own symbols.
        const ls = document.getElementById('legendSchema'), lh = document.getElementById('legendHierarchy');
        if (ls) ls.style.display = mapViewMode === 'minimal' ? 'flex' : 'none';
        if (lh) lh.style.display = mapViewMode === 'minimal' ? 'none' : 'flex';
        const lc = document.getElementById('legendCableMode');
        if (lc) lc.hidden = mapViewMode !== 'minimal';
        // Gestione categorie personalizzate: visibile solo sulla nuova mappa.
        const cm = document.getElementById('minimalCustomCatMenu');
        if (cm) { cm.style.display = mapViewMode === 'minimal' ? 'inline-block' : 'none'; if (mapViewMode === 'minimal') renderMinimalCustomCatPanel(); }
    }
    function syncSchemaReadControls() {
        const f = /** @type {HTMLInputElement|null} */ (document.getElementById('toggleSchemaFocus'));
        const w = /** @type {HTMLInputElement|null} */ (document.getElementById('toggleSchemaWrap'));
        const g = /** @type {HTMLInputElement|null} */ (document.getElementById('toggleSchemaGroupUplinks'));
        const l = /** @type {HTMLSelectElement|null} */ (document.getElementById('schemaPortLabels'));
        if (f) f.checked = schemaPref('schemaFocus', '1') === '1';
        if (w) w.checked = schemaWraps();
        if (g) g.checked = schemaPref('schemaGroupUplinks', '0') === '1';
        const cn = /** @type {HTMLInputElement|null} */ (document.getElementById('toggleSchemaCorePortNear'));
        if (cn) cn.checked = schemaPref('schemaCorePortNear', '0') === '1';
        if (l) l.value = schemaPortLabelMode();
        const ap = /** @type {HTMLSelectElement|null} */ (document.getElementById('schemaApMode'));
        if (ap) ap.value = schemaApMode();
        const lay = /** @type {HTMLSelectElement|null} */ (document.getElementById('schemaLayout'));
        if (lay) lay.value = schemaLayout();
        const cc = /** @type {HTMLSelectElement|null} */ (document.getElementById('schemaCableColors'));
        if (cc) cc.value = cableColorMode();
    }
    function schemaPortLabelMode() {
        const v = schemaPref('schemaPortLabels', 'all');
        return v === 'focus' || v === 'none' ? v : 'all';
    }
    // The two presets of the approved preview. Wrapping re-runs the tidy
    // only when it changes, since the tidy drops manual moves.
    const SCHEMA_PRESETS = {
        recommended: { schemaFocus: '1', schemaPortLabels: 'focus', schemaWrap: '1', schemaGroupUplinks: '0' },
        overview:    { schemaFocus: '1', schemaPortLabels: 'none',  schemaWrap: '1', schemaGroupUplinks: '1' },
    };
    function applySchemaPreset(name) {
        const p = SCHEMA_PRESETS[name];
        const wrapChanged = schemaWraps() !== (p.schemaWrap === '1');
        Object.entries(p).forEach(([k, v]) => setSchemaPref(k, v));
        syncSchemaReadControls();
        if (wrapChanged) packSchemaRows();
        else if (networkInstance) networkInstance.redraw();
    }
    function setMapView(mode) {
        mapViewMode = MAP_VIEWS.includes(mode) ? mode : 'layered';
        localStorage.setItem('mapViewMode', mapViewMode);
        updateMapViewButtons();
        redrawInteractiveMap();
    }

    // "Salva disposizione": the map's localStorage keys, copied to the server
    // for this user. routers/topology.py MAP_LAYOUT_KEYS holds the same list
    // and refuses any other key.
    const MAP_LAYOUT_KEYS = ['mapViewMode', 'schemaPositions', 'purduePositions',
        'layeredLevels', 'layeredLevelNames', 'layeredRoots', 'layeredExpanded',
        'layeredFree', 'layeredFreePos', 'layeredRowOrder', 'layeredTagCfg', 'layeredTagFlip', 'layeredTagAdjust',
        'mapCatVis', 'deviceFilterHidden', 'mapBackbones', 'mapRenew', 'mapAccessOk',
        'minimalLinkColors', 'minimalCustomCats', 'minimalLabelAdjust', 'minimalHoverInfo',
        'mapTitleBlock', 'schemaFocus', 'schemaWrap', 'schemaGroupUplinks', 'schemaCorePortNear',
        'schemaPortLabels', 'schemaApMode', 'schemaLayout', 'cableColors'];
    let mapLayoutSync = null;   // the first map load of the page waits for it
    // A save newer than the one this browser last saw replaces the local keys;
    // the same one leaves them, so autosaves made since then stay.
    async function syncMapLayout() {
        try {
            const res = await apiFetch('/api/map/layout');
            if (!res || !res.ok) return;
            const data = await res.json();
            if (!data.layout || data.saved_at === localStorage.getItem('mapLayoutSyncedAt')) return;
            Object.entries(data.layout).forEach(([k, v]) => localStorage.setItem(k, String(v)));
            localStorage.setItem('mapLayoutSyncedAt', data.saved_at);
            mapStateReaders.forEach(read => read());
            // Controls set once at load from the old values.
            [['layeredTagSize', 'size'], ['layeredTagForm', 'form'], ['layeredTagPlace', 'place']].forEach(([id, f]) => {
                const el = /** @type {HTMLSelectElement|null} */ (document.getElementById(id));
                if (el) el.value = layeredTagCfg[f];
            });
            const lane = /** @type {HTMLInputElement|null} */ (document.getElementById('toggleLayeredPcLane'));
            if (lane) lane.checked = !!layeredTagCfg.lane;
            updateMapViewButtons();
        } catch (e) { /* the map draws from what this browser holds */ }
    }
    async function saveMapLayout() {
        const hint = document.getElementById('mapLayoutHint');
        const say = t => { if (hint) hint.textContent = t; };
        // Positions kept only in the drawing go to storage first (the ladder's are not saved: it is recomputed).
        saveSchemaPositions();
        savePurduePositions();
        const keys = {};
        try { MAP_LAYOUT_KEYS.forEach(k => { const v = localStorage.getItem(k); if (v !== null) keys[k] = v; }); } catch (e) { /* nothing stored */ }
        const res = await apiFetch('/api/map/layout', { method: 'PUT', body: JSON.stringify({ keys }) });
        if (!res) { say(tr('mapLayoutSaveFailed', { detail: tr('errServerUnreachable') })); return; }
        const data = await res.json().catch(() => ({}));
        if (!res.ok) { say(tr('mapLayoutSaveFailed', { detail: typeof data.detail === 'string' ? data.detail : res.status })); return; }
        try { localStorage.setItem('mapLayoutSyncedAt', data.saved_at); } catch (e) { /* the next load just applies it again */ }
        say(tr('mapLayoutSaved'));
    }

    // Hierarchy view: same cards, data, tooltips and drawer as the overview.
    // vis.js packs each subtree under its parent from the levels we assign;
    // a hand-made row layout spread a large site over a sparse, unreadable
    // width.
    function layeredMapOptions() {
        return {
            layout: { improvedLayout: false, randomSeed: 42, hierarchical: { enabled: true, direction: 'UD', sortMethod: 'directed', levelSeparation: LAYERED_SEPARATION, nodeSpacing: LAYERED_PITCH, treeSpacing: 300, shakeTowards: 'roots' } },
            physics: { enabled: false },
            interaction: { hover: true, hoverConnectedEdges: true, selectConnectedEdges: true, tooltipDelay: 150, dragNodes: true, dragView: true, zoomView: true, multiselect: true },
            nodes: { shadow: { enabled: false } },
            edges: { smooth: false, shadow: { enabled: false } }
        };
    }

    // Crea/ricrea l'istanza Vis.js condivisa e congela il layout a stabilizzazione
    // completata (usata da entrambe le viste).
    function renderNetwork(nodes, edges, options, background, afterDraw, beforeDraw) {
        const container = document.getElementById("networkGraphContainer");
        // Sfondo per-vista: la mappa minimalista usa il bianco, la classica torna
        // allo sfondo scuro definito nel CSS (#networkGraphContainer).
        container.style.background = background || '';

        // --- Conserva le posizioni tra un refresh e l'altro ---------------------
        // Ogni ricaricamento dati (polling triage/scan, cambio tab, toggle) ricrea
        // l'istanza Vis.js. Senza intervento la fisica riparte da zero e i nodi
        // "saltano", perdendo le posizioni trascinate dall'utente. Catturiamo le
        // posizioni correnti PRIMA di distruggere e le riapplichiamo ai nodi
        // omonimi; se TUTTI i nodi sono già noti spegniamo del tutto la fisica così
        // la mappa resta immobile (niente reset). I nodi nuovi mantengono la fisica.
        // Each view keeps its own positions: opened after the hierarchy, the
        // overview used to inherit its rows. The Schema ones also outlive a
        // reload (saved per site in the browser).
        const group = mapPosKey();
        const view = getMapView(), hierarchy = view === 'layered';
        // Same map drawn again (a level moved, a group opened): keep the
        // user's zoom and position instead of fitting the whole site again.
        const keepView = networkInstance && lastNetworkView === view && viewPosGroup === group
            ? { scale: networkInstance.getScale(), position: networkInstance.getViewPosition() } : null;
        // Another site or page: the drawing on screen says nothing about this one.
        if (viewPosGroup !== group) { viewPositions = {}; viewPosGroup = group; }
        else if (networkInstance && lastNetworkView) viewPositions[lastNetworkView] = networkInstance.getPositions();
        const prevPos = viewPositions[view] || (view === 'minimal' ? loadSchemaPositions(group)
            : view === 'purdue' ? loadSchemaPositions(group, 'purduePositions') : null);
        // Hierarchy view: the layout owns y (the level) and x; a horizontal
        // drag survives as the row order tidyLayeredTree follows.
        if (prevPos && !hierarchy) {
            nodes.forEach(nd => {
                const p = prevPos[nd.id];
                if (p) { nd.x = p.x; nd.y = p.y; }
            });
        }
        lastNetworkView = view;
        layeredWraps = { extra: {}, at: {} };   // vis.js starts from one line per level
        const allKnown = !!prevPos && nodes.length > 0 && nodes.every(nd => prevPos[nd.id]);
        if (allKnown) {
            // Clona per non mutare l'oggetto opzioni del chiamante e disattiva fisica.
            options = Object.assign({}, options, { physics: false });
        }

        // Ordine dei nodi disegnati: lo usa la navigazione da tastiera per
        // passare da un apparato al successivo senza toccare il mouse.
        lastRenderedNodeIds = nodes.map(nd => nd.id);
        const graphData = { nodes: new vis.DataSet(nodes), edges: new vis.DataSet(edges) };
        if (networkInstance) networkInstance.destroy();
        networkInstance = new vis.Network(container, graphData, options);
        // vis.js redraws the whole map once per moveNode(): laying out a thousand
        // devices queued a thousand full redraws and froze the page. Physics is
        // off in every view, so moving is just x/y plus one redraw next frame.
        const net = networkInstance;
        net.moveNode = (id, x, y) => {
            const node = net.body.nodes[id];
            if (!node) return;
            // vis.js refreshes the box only when it draws the node: fitting or
            // drawing the backdrop before that would use the old place.
            const b = node.shape.boundingBox, dx = Number(x) - node.x, dy = Number(y) - node.y;
            b.left += dx; b.right += dx; b.top += dy; b.bottom += dy;
            node.x = Number(x);
            node.y = Number(y);
            net.body.emitter.emit('_requestRedraw');
        };
        visKeepZoom(net);
        // Overlay disegnato in coordinate rete (ctx già trasformato da vis.js):
        // usato dalla vista minimalista per i fasci Port-Channel/vPC in stile Visio.
        if (typeof afterDraw === 'function') {
            networkInstance.on('afterDrawing', afterDraw);
        }
        // Zoom bar level: every frame, so wheel, fit and animations all show.
        const zoomLabel = document.getElementById('mapZoomLevel');
        networkInstance.on('afterDrawing', () => {
            const t = Math.round(networkInstance.getScale() * 100) + '%';
            if (zoomLabel && zoomLabel.textContent !== t) zoomLabel.textContent = t;
        });
        // Under nodes and cables: site zones (classic), plane bands (layered).
        if (typeof beforeDraw === 'function') {
            networkInstance.on('beforeDrawing', beforeDraw);
        }
        // Network segments, both views: areas under everything, the editor's draft over it.
        networkInstance.on('beforeDrawing', drawSegmentAreas);
        networkInstance.on('afterDrawing', drawSegmentDraft);
        // Nella nuova mappa i riquadri non possono MAI sovrapporsi: al termine
        // di ogni trascinamento il nodo mosso viene respinto fuori dai riquadri
        // che intersecherebbe (Fix no node overlapping).
        if (getMapView() === 'minimal') {
            // "Column" mode: a switch dragged takes its APs along, at the
            // same distance, so they never need moving one by one.
            let followers = [];
            const follow = () => followers.forEach(f => {
                const pp = networkInstance.getPosition(f.p);
                networkInstance.moveNode(f.id, pp.x + f.dx, pp.y + f.dy);
            });
            networkInstance.on('dragStart', p => {
                followers = [];
                if (schemaApMode() !== 'column' || !minimalOverlayData || !p.nodes || !p.nodes.length) return;
                const cols = schemaColumnsNow(), moving = new Set(p.nodes.map(String));
                p.nodes.forEach(pid => (cols[pid] || []).forEach(id => {
                    if (moving.has(String(id))) return;
                    const pp = networkInstance.getPosition(pid), lp = networkInstance.getPosition(id);
                    followers.push({ p: pid, id, dx: lp.x - pp.x, dy: lp.y - pp.y });
                }));
            });
            networkInstance.on('dragging', follow);
            networkInstance.on('dragEnd', p => {
                if (p.nodes && p.nodes.length) { resolveNodeOverlaps(p.nodes); follow(); saveSchemaPositions(); }
                followers = [];
            });
        }
        // Vista "A livelli": trascinare un nodo IN VERTICALE lo sposta di piano e
        // la scelta resta (per Sede). A horizontal move changes the card's
        // place in the row order, also kept per site (layeredRowOrder).
        layeredFocus = new Set();
        if (getMapView() === 'layered') {
            // Selection = focus: a click lights the card's cables, Ctrl+click
            // adds cards, a click on the empty map clears. A second plain
            // click on the only lit card turns it off.
            networkInstance.on('select', p => setLayeredFocus(p.nodes));
            networkInstance.on('click', p => {
                const ev = p.event && p.event.srcEvent;
                if (ev && (ev.ctrlKey || ev.metaKey)) return;
                if (p.nodes.length === 1 && layeredFocusBefore.size === 1 && layeredFocusBefore.has(p.nodes[0])) {
                    networkInstance.unselectAll();
                    setLayeredFocus([]);
                }
            });
            let dragFrom = null;
            networkInstance.on('dragStart', p => {
                dragFrom = (p.nodes && p.nodes.length)
                    ? networkInstance.getPositions(p.nodes)[p.nodes[0]] : null;
            });
            // While dragging, the row the card will land in lights up with its
            // name: the vertical move was there but nothing showed it.
            networkInstance.on('dragging', p => {
                if (layeredFree || !dragFrom || !p.nodes || !p.nodes.length) return;
                const id = p.nodes[0];
                const lv = layeredLevelAt(networkInstance.getPositions([id])[id].y);
                if (layeredDrop && layeredDrop.lv === lv) return;
                layeredDrop = { id, lv, y: layeredLine(lv) * LAYERED_SEPARATION };
                networkInstance.redraw();
            });
            networkInstance.on('dragEnd', p => {
                layeredDrop = null;
                // Free move: wherever it lands, no level change, kept per site.
                if (layeredFree) {
                    dragFrom = null;
                    if (!p.nodes || !p.nodes.length) return;
                    const saved = layeredFreePos[mapPosKey()] || (layeredFreePos[mapPosKey()] = {});
                    Object.assign(saved, networkInstance.getPositions(p.nodes));
                    saveLayeredFreePos();
                    return;
                }
                if (!dragFrom || !p.nodes || !p.nodes.length) return;
                const id = p.nodes[0];
                const to = networkInstance.getPositions([id])[id];
                const lv = layeredLevelAt(to.y);
                dragFrom = null;
                // The drop x sets the card's place in the order; the tidy
                // layout then gives it its slot (on this row, or the new one).
                recordLayeredRowOrder();
                // Same level: back onto its row, in its new place.
                if (lv === (layeredAssigned[id] || 0)) { tidyLayeredTree(); networkInstance.redraw(); return; }
                setLayeredLevel(layeredGroup, id, lv);
                redrawInteractiveMap();
            });
        }
        // Eventi di selezione nodo: apre il pannello ispettore laterale (Node Drawer).
        // Sull'aggregato di foglie il click apre il gruppo invece del pannello:
        // un riquadro "8 × Access Point" non ha un ispettore da mostrare.
        networkInstance.on('selectNode', p => {
            if (!p.nodes || !p.nodes.length) return;
            const id = String(p.nodes[0]);
            // Segment editor, "pick on the map": a click adds or removes the device.
            if (segPickOn()) {
                networkInstance.unselectAll();
                if (!id.startsWith(GROUP_PREFIX)) segToggle(id);
                return;
            }
            if (id.startsWith(GROUP_PREFIX)) {
                toggleLayeredGroup(layeredGroup, id);
                return;
            }
            if (mapFollowRef(networkInstance.body.data.nodes.get(id)?.nodeDataVal)) return;
            openTopologyNodeDrawer(p.nodes[0]);
        });
        // Doppio click su un membro di un gruppo aperto: lo richiude.
        networkInstance.on('doubleClick', p => {
            if (!p.nodes || !p.nodes.length) return;
            const key = layeredGroupOfChild[p.nodes[0]];
            if (!key) return;
            toggleLayeredGroup(layeredGroup, key);
        });
        networkInstance.on('deselectNode', () => {
            closeTopologyNodeDrawer();
        });
        networkInstance.on('click', p => {
            if (!p.nodes || !p.nodes.length) closeTopologyNodeDrawer();
            // Schema focus follows the click: a node focuses, empty space clears.
            // On 'click' rather than select/deselect, whose order vis does not fix.
            if (getMapView() === 'minimal') {
                const on = /** @type {HTMLInputElement|null} */ (document.getElementById('toggleSchemaFocus'))?.checked;
                const id = on && p.nodes && p.nodes.length ? String(p.nodes[0]) : null;
                if (id !== schemaFocusId) applySchemaFocus(id);
            }
        });

        let mapFrozen = false;
        const isMinimal = getMapView() === 'minimal';
        const freezeLayout = () => {
            // Fix A: forma esplicita {enabled:false} (non solo lo shorthand booleano)
            // così vis.js disattiva anche il solver di stabilizzazione, non solo il
            // rendering della fisica: sulla mappa minimalista, con riquadri grandi e
            // avoidOverlap:1, il solver può non emettere mai 'stabilized' e restare
            // in animazione perenne se non forzato esplicitamente allo stop.
            if (networkInstance && !mapFrozen) {
                mapFrozen = true;
                networkInstance.setOptions({ physics: { enabled: false } });
            }
        };
        // Schema: nothing known → full layout; some devices new → only those
        // are placed, at the end of their row.
        if (isMinimal) networkInstance.once('afterDrawing', growSchemaColumnParents);
        // The ladder is laid out from the plan on every render, never from saved positions.
        if (isMinimal && (!allKnown || schemaRetidy || schemaLadderActive())) {
            const full = schemaRetidy || !!schemaLadderActive();
            // A new layout was asked for: the old view says nothing about it.
            const keep = schemaRetidy === true ? null : keepView;
            schemaRetidy = false;
            networkInstance.once('afterDrawing', () => {
                const known = nodes.filter(nd => prevPos && prevPos[nd.id]).map(nd => nd.id);
                if (!known.length || full) { packSchemaRows(keep); return; }
                placeNewSchemaNodes(known);
                if (keep) networkInstance.moveTo({ ...keep, animation: false });
            });
        } else if (isMinimal) {
            // A saved layout whose boxes overlap (saved by an older build under
            // the ladder, or boxes grown since) is laid out again.
            // A few boxes grown into a neighbour (wider port labels, a taller
            // AP column) are only pushed apart: a full tidy drops every manual move.
            networkInstance.once('afterDrawing', () => {
                if (keepView) networkInstance.moveTo({ ...keepView, animation: false }); else fitMap(1);
                const over = schemaBoxesOverlap();
                if (over.length > networkInstance.body.nodeIndices.length / 2) packSchemaRows(keepView);
                else if (over.length) { resolveNodeOverlaps(over); saveSchemaPositions(); }
            });
        }
        if (isMinimal && schemaPlaceColumns) {
            schemaPlaceColumns = false;
            networkInstance.once('afterDrawing', placeSchemaColumns);
        }
        // Hierarchy view: vis.js lays the rows out again on every render, so
        // the tidy pass always runs, in the saved row order.
        // vis.js fits the cards only, which cuts the site headers drawn
        // above them; step back a little on the first frame.
        if (hierarchy) {
            networkInstance.once('afterDrawing', () => {
                tidyLayeredTree();
                // vis.js pins a hierarchical card's y (options.fixed.y), so a
                // vertical drag never moved it and the level never changed.
                // The rows are ours anyway (tidy pass): let the card follow
                // the mouse, dragEnd snaps it to a level.
                Object.values(networkInstance.body.nodes).forEach(n => { if (n.options.fixed) n.options.fixed.y = false; });
                const free = layeredFree && layeredFreePos[mapPosKey()];
                if (free) Object.keys(free).forEach(id => { if (nodes.some(nd => nd.id === id)) networkInstance.moveNode(id, free[id].x, free[id].y); });
                // A first draw fits the site (vis.js centred the cards before
                // the tidy pass moved them); a redraw stays where the user was.
                if (keepView) { networkInstance.moveTo({ ...keepView, animation: false }); return; }
                fitMap(0.85);
            });
        } else if (view === 'purdue') {
            networkInstance.on('dragEnd', p => { if (p.nodes && p.nodes.length) savePurduePositions(); });
            networkInstance.once('afterDrawing', () => {
                Object.values(networkInstance.body.nodes).forEach(n => { if (n.options.fixed) n.options.fixed.y = false; });
                // The hierarchical layout ignores the x/y given to the nodes:
                // the dragged (or saved) positions go back on top of it.
                if (prevPos) {
                    Object.keys(prevPos).forEach(id => { if (networkInstance.body.nodes[id]) networkInstance.moveNode(id, prevPos[id].x, prevPos[id].y); });
                    if (!allKnown) placeNewPurdueNodes(prevPos);
                }
                if (keepView) { networkInstance.moveTo({ ...keepView, animation: false }); return; }
                fitMap(0.88);
            });
        }
        networkInstance.once('stabilizationIterationsDone', freezeLayout);
        networkInstance.once('stabilized', freezeLayout);
        // Sulla mappa minimalista il solver barnesHut con riquadri grandi/avoidOverlap
        // può non stabilizzarsi mai: fallback più aggressivo (2.5s) per non lasciarla
        // in animazione percepibile "per sempre". La classica resta a 5s (invariata).
        networkInstance.once('afterDrawing', () => setTimeout(freezeLayout, isMinimal ? 2500 : 5000));
    }

    // Hierarchy view: vis.js fills each row in id order, so siblings were
    // scattered, buses of different parents ran over each other, and a
    // device hanging on one access switch could sit at the far end of the
    // row with its cable across the whole site. The rows are kept, the x
    // is redone as a tidy tree: every device has one parent (the nearest
    // linked device above it), each subtree gets the width of its leaves,
    // and a parent sits centred over its children. Sites stay side by side.
    // ponytail: one pitch for every card; a narrower leaf cluster only
    // leaves extra room.
    const LAYERED_TENANT_GAP = 160;
    // First view of a drawing: all of it. A page too wide to be read that way
    // opens on its top row at a readable size; the zoom bar still fits it all.
    const MAP_READABLE = 0.7;
    function fitMap(margin) {
        networkInstance.fit();
        const scale = networkInstance.getScale() * margin;
        if (scale >= MAP_READABLE || !mapPageKey() || mapPageKey().endsWith('*')) { networkInstance.moveTo({ scale }); return; }
        const boxes = networkInstance.body.nodeIndices.map(id => networkInstance.getBoundingBox(id));
        const top = Math.min(...boxes.map(b => b.top)), row = boxes.filter(b => b.top < top + 40);
        const x = row.reduce((t, b) => t + (b.left + b.right) / 2, 0) / row.length;
        networkInstance.moveTo({ scale: MAP_READABLE, position: { x, y: top + networkInstance.canvas.frame.canvas.clientHeight / 2 / MAP_READABLE - 90 } });
    }
    function tidyLayeredTree() {
        const pos = networkInstance.getPositions(), ids = Object.keys(pos), adj = {}, kids = {}, isKid = {}, parentOf = {};
        // One line per level while the tree is built: a tidy after a drag
        // starts from rows already wrapped, in the order they read.
        const shown = {};
        ids.forEach(id => { shown[id] = layeredOrderX(id, pos[id]); });
        ids.forEach(id => { pos[id] = { x: shown[id], y: (layeredAssigned[id] || 0) * LAYERED_SEPARATION }; });
        const nodesDs = networkInstance.body.data.nodes;
        // Blocks side by side per location (the zone), not per tenant.
        const tenantOf = id => { const nd = nodesDs.get(id); return nd && nd.nodeDataVal ? topoZone(nd.nodeDataVal).key : ''; };
        networkInstance.body.data.edges.forEach(e => {
            (adj[e.from] || (adj[e.from] = [])).push(e.to);
            (adj[e.to] || (adj[e.to] = [])).push(e.from);
        });
        // Saved row order (layeredRowOrder): ranked cards by rank, unranked
        // ones (new devices) after them by x; equal ranks by x. A group just
        // opened takes its card's rank, a group just closed its best member's.
        // tidy spaces the cards, so the order never makes them overlap.
        const rank = {};
        (layeredRowOrder[layeredGroup] || []).forEach((id, i) => { rank[id] = i; });
        const own = { ...rank };
        Object.entries(layeredGroupOfChild).forEach(([m, g]) => {
            if (own[m] === undefined && own[g] !== undefined) rank[m] = own[g];
            if (own[g] === undefined && own[m] !== undefined) rank[g] = Math.min(rank[g] ?? Infinity, own[m]);
        });
        const byOrder = (a, b) => ((rank[a] ?? Infinity) - (rank[b] ?? Infinity)) || (pos[a].x - pos[b].x);
        ids.sort(byOrder).forEach(id => {
            const ups = (adj[id] || []).filter(n => pos[n] && pos[n].y < pos[id].y - 1 && tenantOf(n) === tenantOf(id))
                .sort((a, b) => (pos[b].y - pos[a].y) || (Math.abs(pos[a].x - pos[id].x) - Math.abs(pos[b].x - pos[id].x)));
            if (!ups.length) return;
            (kids[ups[0]] || (kids[ups[0]] = [])).push(id);
            isKid[id] = parentOf[id] = ups[0];
        });
        // A card's slot is as wide as its widest port tag: a Po with four
        // members is wider than the card and ran over the next device's.
        const meas = document.createElement('canvas').getContext('2d');
        meas.font = `600 10px ${cssVar('--font-data', 'monospace')}`;
        const tagW = {};
        networkInstance.body.data.edges.forEach(e => {
            const l = e.lnk;
            if (!l || !pos[e.from] || !pos[e.to]) return;
            const down = pos[e.from].y > pos[e.to].y ? e.from : e.to;
            const ends = l.is_portchannel ? pcEnds(l) : { local: '', remote: '' };
            [[ends.local, l.local_ports, l.local_port], [ends.remote, l.remote_ports, l.remote_port]].forEach(([po, ps, p]) => {
                const ports = ((ps && ps.length) ? ps : [p]).map(shortIface).filter(Boolean).join(' · ');
                const w = (po ? meas.measureText(po).width + 14 : 0) + (ports ? meas.measureText(ports).width + 14 : 0);
                tagW[down] = Math.max(tagW[down] || 0, w + 30);
            });
        });
        // Other parents with nothing of their own (the second firewall of a
        // pair) join the root that owns their child: the pair becomes one
        // block centred over the child, and the subtree widens to hold it.
        const below = id => (adj[id] || []).find(n => pos[n] && pos[n].y > pos[id].y + 1 && parentOf[n]);
        const beside = ids.filter(id => !isKid[id] && !kids[id] && below(id));
        const satOf = {};
        beside.forEach(id => {
            const p = parentOf[below(id)];
            if (!parentOf[p] && Math.abs(pos[p].y - pos[id].y) < 1) (satOf[p] || (satOf[p] = [])).push(id);
        });
        const inBlock = new Set([].concat(...Object.values(satOf)));
        // Many leaves under one parent, on one level: rows of LAYERED_WRAP, as
        // one block that takes the place of its first leaf. A child with
        // devices below it stays on the first row.
        const wraps = { extra: {}, at: {} }, slots = {}, colW = {};
        Object.entries(kids).forEach(([p, ks]) => {
            const leaves = {}, blockOf = {};
            ks.filter(k => !(adj[k] || []).some(n => pos[n] && pos[n].y > pos[k].y + 1)).forEach(k => (leaves[pos[k].y] || (leaves[pos[k].y] = [])).push(k));
            Object.values(leaves).filter(l => l.length > LAYERED_WRAP).forEach(l => {
                const lv = layeredAssigned[l[0]] || 0, rows = Math.ceil(l.length / LAYERED_WRAP), b = { ids: l, rows, left: 0, width: 0, top: 0 };
                wraps.extra[lv] = Math.max(wraps.extra[lv] || 0, rows - 1);
                l.forEach(k => { blockOf[k] = b; });
            });
            slots[p] = ks.filter(k => !blockOf[k] || blockOf[k].ids[0] === k).map(k => blockOf[k] || k);
        });
        const width = {};
        const col = b => colW[b.ids[0]] || (colW[b.ids[0]] = Math.max(...b.ids.map(span)));
        const slotW = s => typeof s === 'string' ? span(s) : LAYERED_RAIL + LAYERED_WRAP * col(s);
        const span = id => width[id] || (width[id] = Math.max(LAYERED_PITCH * (1 + (satOf[id] || []).length), tagW[id] || 0,
            (slots[id] || []).reduce((t, s) => t + slotW(s), 0)));
        const place = (id, left) => {
            const ks = slots[id] || [], mids = [];
            let l = left;
            ks.forEach(s => {
                if (typeof s === 'string') { place(s, l); mids.push(pos[s].x); }
                else {
                    s.left = l + LAYERED_RAIL; s.width = LAYERED_WRAP * col(s);
                    s.ids.forEach((k, i) => {
                        pos[k].x = s.left + (i % LAYERED_WRAP + 0.5) * col(s);
                        wraps.at[k] = { x: pos[k].x, y: 0, row: Math.floor(i / LAYERED_WRAP), block: s };
                    });
                    mids.push(s.left + s.width / 2);
                }
                l += slotW(s);
            });
            pos[id].x = ks.length ? (mids[0] + mids[mids.length - 1]) / 2 : left + span(id) / 2;
        };
        let left = 0, prevTenant = null;
        ids.filter(id => !isKid[id] && !beside.includes(id))
            .sort((a, b) => tenantOf(a).localeCompare(tenantOf(b)) || byOrder(a, b))
            .forEach(id => {
                if (prevTenant !== null && tenantOf(id) !== prevTenant) left += LAYERED_TENANT_GAP;
                prevTenant = tenantOf(id);
                place(id, left);
                const block = [id].concat(satOf[id] || []), half = (block.length - 1) / 2 * LAYERED_PITCH;
                if (block.length > 1) {
                    const c = Math.min(Math.max(pos[id].x, left + half + LAYERED_PITCH / 2), left + span(id) - half - LAYERED_PITCH / 2);
                    block.forEach((b, j) => { pos[b].x = c - half + j * LAYERED_PITCH; });
                }
                left += span(id);
            });
        // The rest (its partner sits lower, or has a parent): beside it when
        // there is room, else at the end of the row.
        const taken = ids.filter(id => !beside.includes(id) || inBlock.has(id));
        beside.filter(id => !inBlock.has(id)).forEach(id => {
            const p = pos[parentOf[below(id)]];
            const free = x => taken.every(o => Math.abs(pos[o].y - pos[id].y) > 1 || Math.abs(pos[o].x - x) >= LAYERED_PITCH);
            const x = [1, -1, 2, -2, 3, -3].map(k => p.x + k * LAYERED_PITCH).find(free);
            pos[id].x = x !== undefined ? x : (left += LAYERED_PITCH) - LAYERED_PITCH / 2;
            taken.push(id);
        });
        // The levels below a wrapped one step down to make room for its rows.
        layeredWraps = wraps;
        ids.forEach(id => {
            const w = wraps.at[id];
            pos[id].y = (layeredLine(layeredAssigned[id] || 0) + (w ? w.row : 0)) * LAYERED_SEPARATION;
            if (w) { w.y = pos[id].y; w.block.top = pos[id].y - w.row * LAYERED_SEPARATION; }
            networkInstance.moveNode(id, pos[id].x, pos[id].y);
        });
    }

    function roundRectPath(ctx, x, y, w, h, r) {
        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.arcTo(x + w, y, x + w, y + h, r);
        ctx.arcTo(x + w, y + h, x, y + h, r);
        ctx.arcTo(x, y + h, x, y, r);
        ctx.arcTo(x, y, x + w, y, r);
        ctx.closePath();
    }

    // Hierarchy view backdrop: a dot grid that pans and zooms with the map.
    function drawDotGrid(ctx) {
        const scale = networkInstance.getScale();
        if (scale < 0.5) return;   // ponytail: too dense to read below half zoom, and costly
        const c = document.getElementById('networkGraphContainer');
        const a = networkInstance.DOMtoCanvas({ x: 0, y: 0 });
        const b = networkInstance.DOMtoCanvas({ x: c.clientWidth, y: c.clientHeight });
        const step = 24, s = 1.6 / scale;
        ctx.save();
        ctx.fillStyle = cssVar('--border', '#233245');
        for (let x = Math.floor(a.x / step) * step; x < b.x; x += step) {
            for (let y = Math.floor(a.y / step) * step; y < b.y; y += step) ctx.fillRect(x, y, s, s);
        }
        ctx.restore();
    }

    // --- Map zones: one per location, not per tenant -------------------------
    const ip4n = ip => {
        const p = String(ip || '').split('.');
        if (p.length !== 4 || p.some(x => !/^\d{1,3}$/.test(x) || +x > 255)) return null;
        return ((+p[0] << 24) >>> 0) + (+p[1] << 16) + (+p[2] << 8) + +p[3];
    };
    const inCidr = (a, cidr) => {
        const [net, len] = String(cidr).split('/');
        const n = ip4n(net), l = Number(len);
        if (n === null || !(l >= 0 && l <= 32)) return false;
        const mask = l ? (0xFFFFFFFF << (32 - l)) >>> 0 : 0;
        return ((a & mask) >>> 0) === ((n & mask) >>> 0);
    };
    /** The location a map node sits in: a managed device's own, else the
     *  location of its tenant whose subnets hold its address (a discovered
     *  switch), else the tenant itself. Keyed by id: two locations of one
     *  tenant may share a name. `withOrg` prefixes the tenant, for the
     *  all-tenants view where "HQ" alone would be ambiguous. */
    function topoZoneOwn(n, withOrg) {
        const ip = n.display_ip || n.id;
        const dev = globalDevices.find(d => d.IP === ip);
        let loc = dev && dev.Location ? locationById(dev.Location) : null;
        const a = ip4n(ip);
        if (!loc && a !== null) {
            loc = globalLocations.find(l => l.org === n.group && (l.subnets || []).some(c => inCidr(a, c))) || null;
        }
        if (!loc) return null;
        return { key: loc.id, label: withOrg ? `${n.group} · ${loc.name}` : loc.name };
    }

    // Zone of every node on the current map, set by loadInteractiveMap. A
    // device with no location of its own (a discovered switch outside every
    // declared subnet) takes the zone of the nearest located device it is
    // cabled to: it hangs off that site. Only with no located neighbour at
    // all does it fall back to its tenant.
    let mapZones = {};
    function assignZones(nodesData, linksData, withOrg) {
        const out = {}, adj = {};
        nodesData.forEach(n => { const z = topoZoneOwn(n, withOrg); if (z) out[n.id] = z; });
        linksData.forEach(l => {
            (adj[l.source] || (adj[l.source] = [])).push(l.target);
            (adj[l.target] || (adj[l.target] = [])).push(l.source);
        });
        let frontier = Object.keys(out);
        while (frontier.length) {
            const next = [];
            frontier.forEach(id => (adj[id] || []).forEach(nb => {
                if (!out[nb]) { out[nb] = out[id]; next.push(nb); }
            }));
            frontier = next;
        }
        nodesData.forEach(n => { if (!out[n.id]) out[n.id] = { key: 'org|' + (n.group || ''), label: n.group || '' }; });
        return out;
    }

    // --- Network segments (plan 2026-11-03): separate networks inside a site --
    // Saved per tenant ({segments, links} from /api/segments), loaded with the map.
    let mapSegments = { segments: [], links: [] }, mapSegmentsOrg = null;
    // What the map draws from them, rebuilt on every render (segmentModel).
    let mapSegmentModel = null;
    // Stroke of each saved colour (segment_manager.COLORS); areas use it faded.
    const SEGMENT_COLORS = { amber: '#d97706', teal: '#0d9488', violet: '#7c3aed', rose: '#e11d48', lime: '#65a30d', sky: '#0284c7' };
    const SEGMENT_FINDING_COLOR = '#f97316';

    // Per-port facts from the backups (core/port_media.py): the configured
    // mode and, once 'show interfaces status' is read, medium and speed.
    let mapPortInfo = {};
    let mapAccessUplink = { ports: new Set(), nodes: new Set() };
    const portFact = (id, port) => (port && (mapPortInfo[id] || {})[port]) || null;
    const accessPort = (id, port) => mapAccessUplink.ports.has(id + '\u0000' + port);
    // Either end of a bundle at device id is an access-mode uplink port.
    const endAccess = (b, id) => b.members.some(mm => accessPort(id, b.from === id ? mm.local : mm.remote));
    /** Uplinks that are not trunks: a cable whose port, on either end, is
     *  configured access carries one VLAN only, and the switch behind it is
     *  out of reach. Behind = the end farther from the cores (higher level);
     *  at the same level, the end facing the access port. Only a switch
     *  behind counts: an AP or a host on an access port is the norm. */
    function accessUplinks(bundles, typeOf, levelOf, fact) {
        const ports = new Set(), nodes = new Set();
        bundles.forEach(b => {
            if (b.type === 'keepalive' || b.from === b.to) return;
            b.members.forEach(mm => {
                [[b.from, mm.local, b.to], [b.to, mm.remote, b.from]].forEach(([id, port, other]) => {
                    const f = fact(id, port);
                    if (!f || f.mode !== 'access') return;
                    // An endpoint on the port is the norm, whatever the levels say:
                    // an AP reached by a shorter path sits above its own switch.
                    if (GROUPABLE_TYPES.includes(typeOf(other))) return;
                    const behind = levelOf(other) < levelOf(id) ? id : other;
                    if (typeOf(behind) !== 'switch') return;
                    ports.add(id + '\u0000' + port);
                    nodes.add(behind);
                });
            });
        });
        return { ports, nodes };
    }
    // A port of an uplink that is not a trunk: white on black, as in the legend.
    function fillPortText(ctx, t, x, y, blk) {
        if (!blk) { ctx.fillText(t, x, y); return; }
        const w = ctx.measureText(t).width, h = 11;
        const l = ctx.textAlign === 'right' ? x - w : ctx.textAlign === 'center' ? x - w / 2 : x;
        const top = ctx.textBaseline === 'top' ? y : ctx.textBaseline === 'bottom' ? y - h
            : ctx.textBaseline === 'middle' ? y - h / 2 : y - 8;
        const prev = ctx.fillStyle;
        ctx.fillStyle = '#000000';
        ctx.fillRect(l - 2, top - 1, w + 4, h + 1);
        ctx.fillStyle = '#ffffff';
        ctx.fillText(t, x, y);
        ctx.fillStyle = prev;
    }
    // Cable colours by medium and speed (the project legend). A DAC is drawn
    // like the others, one pixel thicker; a backbone (marked by hand) is a
    // wide band in the colour of its medium.
    const CABLE_PALETTE = {
        'copper-100M': '#00FF33', 'copper-1G': '#FF99CC', 'fiber-100M': '#FFFF00',
        'mm-1G': '#FF6600', 'sm-1G': '#0000CC', 'mm-10G': '#C00000', 'sm-10G': '#008080', 'dac-10G': '#7030A0',
        'mm-25G': '#9999FF', 'sm-25G': '#CC66FF', 'dac-25G': '#0070C0', 'mm-40G': '#FFBB99', 'sm-40G': '#FF00FF',
        'dac-40G': '#B04000', 'mm-100G': '#C0D080', 'sm-100G': '#6B7A2A', 'dac-100G': '#006400',
    };
    const BACKBONE_PALETTE = { mm: '#A0410D', sm: '#00FFFF', copper: '#C0C0C0' };
    const SPEED_ORDER = ['100M', '1G', '10G', '25G', '40G', '100G'];
    /** The palette key of a cable ('mm-10G', 'copper-1G'...): the medium read
     *  at either end, the slower end's speed. null when either is unknown. */
    function cableKey(b, fact) {
        let medium = null, speed = null;
        b.members.forEach(mm => {
            const a = fact(b.from, mm.local) || {}, c = fact(b.to, mm.remote) || {};
            medium = medium || a.medium || c.medium || null;
            [a.speed, c.speed].filter(Boolean).forEach(v => {
                if (!speed || SPEED_ORDER.indexOf(v) < SPEED_ORDER.indexOf(speed)) speed = v;
            });
        });
        if (!medium || !speed) return null;
        // ponytail: copper above 1G (10GBase-T) has no colour of its own in the legend: it reads as 1G.
        if (medium === 'copper') return speed === '100M' ? 'copper-100M' : 'copper-1G';
        if (speed === '100M') return 'fiber-100M';
        const k = `${medium}-${speed}`;
        return CABLE_PALETTE[k] ? k : null;
    }
    let mapBackbones = new Set();
    readMapState(() => { try { mapBackbones = new Set(JSON.parse(localStorage.getItem('mapBackbones') || '[]')); } catch (e) { mapBackbones = new Set(); } });
    // Devices marked by hand "to be replaced": yellow, as in the project legend.
    let mapRenew = new Set();
    readMapState(() => { try { mapRenew = new Set(JSON.parse(localStorage.getItem('mapRenew') || '[]')); } catch (e) { mapRenew = new Set(); } });
    let mapRenewShown = false;
    // Uplinks in access the user accepted as intended (a customer's design): not flagged.
    let mapAccessOk = new Set();
    readMapState(() => { try { mapAccessOk = new Set(JSON.parse(localStorage.getItem('mapAccessOk') || '[]')); } catch (e) { mapAccessOk = new Set(); } });   // the map drawn now has one: the legend lists it
    const cableColorMode = () => (schemaPref('cableColors', 'type') === 'media' ? 'media' : 'type');
    // Style of a cable under the project legend, or null for the usual one.
    function cableStyle(b, baseLw) {
        const key = cableKey(b, portFact);
        if (mapBackbones.has(pillKey(b))) {
            const m = key ? key.split('-')[0] : null;
            return { color: BACKBONE_PALETTE[m === 'dac' ? 'copper' : m] || linkColor(b.type === 'pc' ? 'pc' : 'link'), lw: 5, dash: null };
        }
        if (cableColorMode() !== 'media' || !key) return null;
        return { color: CABLE_PALETTE[key], lw: baseLw + (key.startsWith('dac') ? 1 : 0), dash: null };
    }

    /** Membership, cores, gateways and findings of the saved segments on one map.
     *  Membership: members, then subnets (address in a CIDR), minus excluded;
     *  one node, one segment; site cores never join. Zone cores (0-2, left
     *  then right): the saved ones, else the zone's firewalls (members, or
     *  outside every segment with a cable into it) when there are 1 or 2; with
     *  3+ none is picked (ambiguous) and the editor asks. A zone core is not
     *  a member, so one firewall can be the core of two zones. Gateways: the
     *  zone cores, else members with a neighbour outside (firewalls first).
     *  A cable across zones whose zone-side end is not a gateway is a
     *  finding: a possible firewall bypass. Decided "gateway", its outside end
     *  becomes an extra gateway of that segment. */
    function segmentModel(nodesData, linksData, saved, cores) {
        const coreSet = new Set(cores || []), segs = saved.segments || [];
        const typeOf = {}, labelOf = {}, nbrs = {};
        nodesData.forEach(n => { typeOf[n.id] = n.device_type; labelOf[n.id] = n.label || n.id; });
        const pairs = new Map();
        linksData.forEach(l => {
            if (l.source === l.target) return;
            const [a, b] = [l.source, l.target].sort();
            pairs.set(a + '\u0000' + b, [a, b]);
            (nbrs[a] || (nbrs[a] = new Set())).add(b);
            (nbrs[b] || (nbrs[b] = new Set())).add(a);
        });
        const manual = {};
        segs.forEach(s => { manual[s.id] = (s.cores || []).filter(id => typeOf[id] !== undefined && !coreSet.has(id)).slice(0, 2); });
        const manualAll = new Set(Object.values(manual).flat());
        const of = {};
        segs.forEach(s => (s.members || []).forEach(id => {
            if (!of[id] && !coreSet.has(id) && !manualAll.has(id) && !(s.excluded || []).includes(id)) of[id] = s.id;
        }));
        nodesData.forEach(n => {
            if (of[n.id] || coreSet.has(n.id) || manualAll.has(n.id)) return;
            const a = ip4n(n.display_ip || n.id);
            if (a === null) return;
            const s = segs.find(s => !(s.excluded || []).includes(n.id) && (s.subnets || []).some(c => inCidr(a, c)));
            if (s) of[n.id] = s.id;
        });
        const byLabel = (x, y) => String(labelOf[x]).localeCompare(String(labelOf[y]), undefined, { numeric: true });
        const zc = {}, ambiguous = {};
        segs.forEach(s => {
            if (manual[s.id].length) { zc[s.id] = manual[s.id]; return; }
            const fws = nodesData.filter(n => n.device_type === 'firewall' && !coreSet.has(n.id) && !(s.excluded || []).includes(n.id)
                && (of[n.id] === s.id || (!of[n.id] && [...(nbrs[n.id] || [])].some(nb => of[nb] === s.id))))
                .map(n => n.id).sort(byLabel);
            zc[s.id] = fws.length <= 2 ? fws : [];
            if (fws.length > 2) ambiguous[s.id] = fws.length;
        });
        const coreSegs = {};
        Object.entries(zc).forEach(([sid, ids]) => ids.forEach(id => {
            delete of[id];
            (coreSegs[id] || (coreSegs[id] = [])).push(sid);
        }));
        // Same side of every zone border: same zone, or a zone and one of its cores.
        const same = (x, y) => of[x] === of[y] || (!!of[x] && (coreSegs[y] || []).includes(of[x]))
            || (!!of[y] && (coreSegs[x] || []).includes(of[y]));
        const outside = id => [...(nbrs[id] || [])].some(nb => !same(id, nb));
        const gateways = {};
        segs.forEach(s => {
            if (zc[s.id].length) { gateways[s.id] = new Set(zc[s.id]); return; }
            const edge = Object.keys(of).filter(id => of[id] === s.id && outside(id));
            const fw = edge.filter(id => typeOf[id] === 'firewall');
            gateways[s.id] = new Set(fw.length ? fw : edge);
        });
        const decision = {};
        (saved.links || []).forEach(l => { decision[l.a + '\u0000' + l.b] = l.decision; });
        const findings = [];
        pairs.forEach(([a, b], key) => {
            if (same(a, b)) return;
            const bad = [a, b].some(id => of[id] && !gateways[of[id]].has(id));
            if (bad) findings.push({ a, b, segA: of[a] || null, segB: of[b] || null, decision: decision[key] || null });
        });
        findings.filter(f => f.decision === 'gateway').forEach(f => {
            if (f.segA) gateways[f.segA].add(f.b);
            if (f.segB) gateways[f.segB].add(f.a);
        });
        return { of, cores: zc, ambiguous, gateways, findings };
    }

    /** Segments the map suggests ("detect"): with the firewalls taken out, each
     *  part of 2+ devices that no longer reaches the cores (or, without cores,
     *  the largest part) and is not already in a saved segment. Its firewalls
     *  join it by hand; its CIDRs are the /24s of the other members. Only a
     *  proposal: the user confirms before anything is saved. */
    function proposeSegments(nodesData, linksData, cores, of) {
        const isFw = {}, nbrs = {}, addr = {};
        nodesData.forEach(n => {
            isFw[n.id] = n.device_type === 'firewall';
            nbrs[n.id] = new Set();
            addr[n.id] = ip4n(n.display_ip || n.id);
        });
        linksData.forEach(l => {
            if (!nbrs[l.source] || !nbrs[l.target] || l.source === l.target) return;
            nbrs[l.source].add(l.target);
            nbrs[l.target].add(l.source);
        });
        const seen = new Set(), parts = [];
        nodesData.forEach(n => {
            if (isFw[n.id] || seen.has(n.id)) return;
            const part = [n.id];
            seen.add(n.id);
            for (let i = 0; i < part.length; i++) nbrs[part[i]].forEach(nb => {
                if (!isFw[nb] && !seen.has(nb)) { seen.add(nb); part.push(nb); }
            });
            parts.push(part);
        });
        const coreList = cores || [];
        const main = coreList.length ? parts.find(p => p.some(id => coreList.includes(id)))
                                     : parts.reduce((m, p) => (p.length > m.length ? p : m), []);
        const taken = new Set(Object.keys(of || {}));
        const out = [];
        parts.forEach(p => {
            const free = p.filter(id => !taken.has(id));
            if (p === main || free.length < 2) return;
            const fws = [...new Set(free.flatMap(id => [...nbrs[id]].filter(nb => isFw[nb] && !taken.has(nb))))].sort();
            fws.forEach(id => taken.add(id));
            const subnets = [...new Set(free.map(id => addr[id]).filter(a => a !== null)
                .map(a => `${a >>> 24}.${(a >>> 16) & 255}.${(a >>> 8) & 255}.0/24`))].sort();
            out.push({ members: [...free, ...fws].sort(), firewalls: fws, subnets });
        });
        return out;
    }

    // Segments of the tenant on the map; 'all' has none (they are per tenant).
    let mapOtFindings = { conduit_violations: [], traffic_violations: [], rogue_ot_devices: [], dual_homed_hosts: [], multi_mac_ports: [], wan_exposures: [], wan_firewalls_checked: 0 };
    async function loadMapSegments(org, force) {
        if (org === mapSegmentsOrg && !force) return;
        if (org !== mapSegmentsOrg) closeSegEditor(false);   // a draft belongs to its tenant
        mapSegments = { segments: [], links: [] };
        mapOtFindings = { conduit_violations: [], traffic_violations: [], rogue_ot_devices: [], dual_homed_hosts: [], multi_mac_ports: [], wan_exposures: [], wan_firewalls_checked: 0 };
        mapSegmentsOrg = org;
        if (!org || org === 'all') return;
        const res = await apiFetch('/api/segments?org=' + encodeURIComponent(org));
        if (res && res.ok) mapSegments = await res.json();
        try {
            const otRes = await apiFetch('/api/segments/ot-findings?org=' + encodeURIComponent(org));
            if (otRes && otRes.ok) mapOtFindings = await otRes.json();
        } catch (_) {}
    }

    // --- Segment editor (Segments menu in the map toolbar) -------------------
    // While it is open the map draws the draft instead of its saved copy:
    // dashed area, the rest faded, the ladder columns as they will be.
    let segDraft = null;   // { id, name, color, purdue_level, ot_vlans, subnets, members: Set, excluded: Set }
    let segInput = null;   // nodes, links and cores of the map drawn now
    let segSuggestions = [];
    const SEG_DRAFT_ID = '__draft';
    const SEG_COLOR_KEYS = { amber: 'mapSegColor_amber', teal: 'mapSegColor_teal', violet: 'mapSegColor_violet',
                             rose: 'mapSegColor_rose', lime: 'mapSegColor_lime', sky: 'mapSegColor_sky' };
    const segEl = id => /** @type {any} */ (document.getElementById(id));
    // Saved segments with the draft in place of its saved copy, first: as
    // after saving, its explicit members leave the other segments.
    function segEffective() {
        if (!segDraft) return mapSegments;
        const d = { id: segDraft.id || SEG_DRAFT_ID, name: segDraft.name || tr('mapSegNewTitle'), color: segDraft.color,
                    purdue_level: segDraft.purdue_level || '', ot_vlans: segDraft.ot_vlans || [],
                    subnets: segDraft.subnets, members: [...segDraft.members], excluded: [...segDraft.excluded],
                    cores: segDraft.cores.filter(Boolean) };
        return { segments: [d, ...(mapSegments.segments || []).filter(s => s.id !== segDraft.id)], links: mapSegments.links };
    }
    function segModelFor(nodes, links, cores) {
        segInput = { nodes, links, cores: cores || [] };
        return segmentModel(nodes, links, segEffective(), cores);
    }
    // An undecided finding (possible firewall bypass) on this cable: drawn orange dashed.
    function segFindingOpen(a, b) {
        const fs = mapSegmentModel && mapSegmentModel.findings;
        if (!fs || !fs.length) return false;
        const [x, y] = [String(a), String(b)].sort();
        return fs.some(f => !f.decision && f.a === x && f.b === y);
    }
    const segNode = id => (segInput && segInput.nodes.find(n => n.id === id)) || null;
    const segLabel = id => { const n = segNode(id); return (n && n.label) || id; };

    // Areas of each segment on the map drawn now. Ladder: one frame round its
    // column. Rows and hierarchy: members sit among other devices, so a frame
    // round them would take those in too; each member gets its own halo.
    function segAreas() {
        const m = mapSegmentModel;
        if (!m || !networkInstance) return [];
        const lad = schemaLadderActive(), idsOf = {};
        if (lad && lad.segCols) lad.segCols.forEach(c => { idsOf[c.id] = segColIds(c); });
        else {
            Object.entries(m.of).forEach(([id, s]) => (idsOf[s] || (idsOf[s] = [])).push(id));
            Object.entries(m.cores || {}).forEach(([s, ids]) => (idsOf[s] || (idsOf[s] = [])).push(...ids));
        }
        const ds = networkInstance.body.data.nodes;
        const pad = lad && lad.segCols ? 24 : 8;
        // A core shared by two side-by-side zones: each frame takes its half.
        const half = {};
        if (lad && lad.segCols && schemaLayout() === 'ladder') lad.segCols.forEach((c, i) => {
            const next = lad.segCols[i + 1];
            if (c.joinCore) (half[c.id] || (half[c.id] = {}))[c.joinCore] = 'right';
            if (next && next.joinCore) (half[c.id] || (half[c.id] = {}))[next.joinCore] = 'left';
        });
        return segEffective().segments.map(s => {
            const bbs = (idsOf[s.id] || []).filter(id => ds.get(id)).map(id => {
                const bb = networkInstance.getBoundingBox(id), h = (half[s.id] || {})[id];
                if (!bb || !h) return bb;
                const mid = (bb.left + bb.right) / 2;
                return h === 'right' ? { ...bb, left: mid + pad } : { ...bb, right: mid - pad };
            }).filter(Boolean);
            const rect = b => ({ x0: b.left - pad, y0: b.top - pad, x1: b.right + pad, y1: b.bottom + pad });
            const rects = !bbs.length ? [] : lad && lad.segCols
                ? [{ x0: Math.min(...bbs.map(b => b.left)) - pad, y0: Math.min(...bbs.map(b => b.top)) - pad,
                     x1: Math.max(...bbs.map(b => b.right)) + pad, y1: Math.max(...bbs.map(b => b.bottom)) + pad }]
                : bbs.map(rect);
            // Name over the top-left one.
            const head = rects.slice().sort((p, q) => (p.y0 - q.y0) || (p.x0 - q.x0))[0] || null;
            return { s, bbs, rects, head };
        });
    }
    const segRect = (ctx, r) => ctx.rect(r.x0, r.y0, r.x1 - r.x0, r.y1 - r.y0);
    function segPaint(ctx, a, col, fill, dash, text) {
        ctx.globalAlpha = fill; ctx.fillStyle = col;
        ctx.beginPath(); a.rects.forEach(r => segRect(ctx, r)); ctx.fill();
        ctx.globalAlpha = 1; ctx.strokeStyle = col; ctx.lineWidth = dash ? 2 : 1.5; ctx.setLineDash(dash || []);
        ctx.beginPath(); a.rects.forEach(r => segRect(ctx, r)); ctx.stroke();
        ctx.setLineDash([]);
        ctx.font = 'bold 12px Arial, Helvetica, sans-serif';
        ctx.textAlign = 'left'; ctx.textBaseline = 'bottom'; ctx.fillStyle = col;
        ctx.fillText(text, a.head.x0 + 4, a.head.y0 - 4);
    }
    // Under nodes and cables, both views: a tinted area per segment, name top-left.
    function drawSegmentAreas(ctx) {
        if (visioConnectorSink) return;
        const draftId = segDraft ? (segDraft.id || SEG_DRAFT_ID) : null;
        ctx.save();
        segAreas().forEach(a => {
            if (!a.head || a.s.id === draftId) return;
            const title = a.s.purdue_level ? `${a.s.name} [${a.s.purdue_level}]` : a.s.name;
            segPaint(ctx, a, SEGMENT_COLORS[a.s.color] || SEGMENT_COLORS.amber, 0.1, null, title);
        });
        ctx.restore();
    }
    // Over everything, editor open: the rest of the map faded, the draft dashed.
    function drawSegmentDraft(ctx) {
        if (!segDraft || visioConnectorSink) return;
        const a = segAreas().find(x => x.s.id === (segDraft.id || SEG_DRAFT_ID));
        ctx.save();
        ctx.fillStyle = hexToRgba(cssVar('--bg', '#ffffff'), 0.6);
        ctx.beginPath();
        ctx.rect(-1e6, -1e6, 2e6, 2e6);
        (a ? a.rects : []).forEach(r => segRect(ctx, r));
        ctx.fill('evenodd');
        if (a && a.head) segPaint(ctx, a, SEGMENT_COLORS[segDraft.color] || SEGMENT_COLORS.amber, 0.12, [8, 5],
                                  `${segDraft.name.trim() || tr('mapSegNewTitle')} · ${tr('mapSegPreview')}`);
        ctx.restore();
    }

    function renderSegPanel() {
        const org = mapSegmentsOrg, ok = !!org && org !== 'all';
        const need = segEl('mapSegNeedTenant'), list = segEl('mapSegList'), btn = segEl('mapSegNewBtn');
        if (!list) return;
        need.hidden = ok;
        btn.hidden = !ok || !!segDraft;
        const segs = ok ? (mapSegments.segments || []) : [];
        const m = mapSegmentModel || { of: {}, gateways: {} };
        list.innerHTML = !ok ? '' : !segs.length ? `<p class="map-view-hint">${escapeHtml(tr('mapSegNone'))}</p>` : segs.map(s => {
            const n = Object.values(m.of).filter(x => x === s.id).length;
            const gw = [...(m.gateways[s.id] || [])].map(segLabel).join(' + ') || '—';
            const purdueTag = s.purdue_level ? ` <small style="color:var(--primary); font-weight:700;">[${escapeHtml(s.purdue_level)}]</small>` : '';
            const vlanTag = (s.ot_vlans && s.ot_vlans.length) ? ` · OT VLAN ${escapeHtml(s.ot_vlans.join(','))}` : '';
            return `<div class="map-seg-item"><span class="map-seg-dot" style="background:${SEGMENT_COLORS[s.color] || ''}"></span>
                <span class="map-seg-name">${escapeHtml(s.name)}${purdueTag}</span>
                <span class="map-seg-acts"><button type="button" class="map-tb-btn" data-seg-action="edit" data-id="${attrEsc(s.id)}"${segDraft ? ' disabled' : ''}>${escapeHtml(tr('btnMapSegEdit'))}</button><button type="button" class="map-tb-btn" data-seg-action="delete" data-id="${attrEsc(s.id)}"${segDraft ? ' disabled' : ''}>${escapeHtml(tr('btnMapSegDelete'))}</button></span>
                <span class="map-seg-meta">${escapeHtml(tr('mapSegMeta', { n, gw }))}${vlanTag}</span></div>`;
        }).join('');
        renderSegFindings(ok ? m : null);
        renderSegOtFindings(ok);
        if (segDraft) renderSegMembers();
    }

    function renderSegOtFindings(ok) {
        const sec = segEl('mapSegOtSection'), list = segEl('mapSegOtList'), title = segEl('mapSegOtTitle');
        if (!sec || !list) return;
        if (!ok || segDraft) { sec.hidden = true; list.innerHTML = ''; return; }
        const conduits = mapOtFindings.conduit_violations || [];
        const traffic = mapOtFindings.traffic_violations || [];
        const rogues = mapOtFindings.rogue_ot_devices || [];
        const dual = mapOtFindings.dual_homed_hosts || [];
        const multi = mapOtFindings.multi_mac_ports || [];
        const wan = mapOtFindings.wan_exposures || [];
        const total = conduits.length + traffic.length + rogues.length + dual.length + multi.length + wan.length;
        sec.hidden = !total;
        if (!total) { list.innerHTML = ''; return; }
        if (title) title.textContent = tr('mapSegOtTitle', { n: total });
        const rows = [];
        conduits.forEach(f => {
            const p = f.params || {};
            rows.push(`<div class="map-seg-item" style="border-left:2px solid #ef4444; padding-left:6px;"><span class="map-seg-meta" style="color:#ef4444;">${escapeHtml(tr('mapSegOtConduit', { a: p.segment_a || p.a || '', la: p.level_a || '', b: p.segment_b || p.b || '', lb: p.level_b || '' }))}</span></div>`);
        });
        traffic.slice(0, 10).forEach(v => {
            rows.push(`<div class="map-seg-item" style="border-left:2px solid #f97316; padding-left:6px;"><span class="map-seg-meta" style="color:#f97316;">${escapeHtml(tr('mapSegOtTraffic', { src: v.src_ip || '', ls: v.src_level || '', dst: v.dst_ip || '', ld: v.dst_level || '' }))}</span></div>`);
        });
        rogues.slice(0, 10).forEach(r => {
            rows.push(`<div class="map-seg-item" style="border-left:2px solid #ef4444; padding-left:6px;"><span class="map-seg-meta" style="color:#ef4444;">${escapeHtml(tr('mapSegOtRogueMac', { mac: r.mac || '', sw: r.switch_name || r.switch_ip || '', iface: r.interface || '', vlan: r.vlan || '—' }))}</span></div>`);
        });
        wan.slice(0, 10).forEach(w => {
            const c = w.severity === 'critical' ? '#ef4444' : '#f97316';
            rows.push(`<div class="map-seg-item" style="border-left:2px solid ${c}; padding-left:6px;"><span class="map-seg-meta" style="color:${c};">${escapeHtml(tr('mapSegOtWanExposure', { fw: w.device || w.device_ip || '', rule: w.rule_name || w.rule_id || '', ext: w.ext_ip || w.nat_name || '', ip: w.mapped_ip || '', lvl: w.level || '' }))}</span></div>`);
        });
        dual.slice(0, 10).forEach(h => {
            const ips = (h.ips || []).map(i => `${i.ip} (${i.level || '?'})`).join(', ');
            const macs = h.macs || [];
            const possible = h.signal === 'sibling_nic';
            const c = possible ? '#eab308' : '#f97316';
            const text = possible
                ? tr('mapSegOtDualHomedPossible', { mac: macs[0] || '', mac2: macs[1] || '', ips })
                : tr('mapSegOtDualHomed', { mac: macs[0] || '', ips });
            rows.push(`<div class="map-seg-item" style="border-left:2px solid ${c}; padding-left:6px;"><span class="map-seg-meta" style="color:${c};">${escapeHtml(text)}</span></div>`);
        });
        multi.slice(0, 10).forEach(p => {
            rows.push(`<div class="map-seg-item" style="border-left:2px solid #eab308; padding-left:6px;"><span class="map-seg-meta" style="color:#eab308;">${escapeHtml(tr('mapSegOtMultiMac', { n: p.count || 0, sw: p.switch_name || p.switch_ip || '', iface: p.interface || '', vlan: (p.vlans || []).join(', ') || '—' }))}</span></div>`);
        });
        list.innerHTML = rows.join('');
    }

    // One row per finding with its decision. Hidden while a draft is open:
    // the model then holds the preview's findings, not the saved ones.
    function renderSegFindings(m) {
        const sec = segEl('mapSegFindings'), list = segEl('mapSegFindingList'), badge = segEl('mapSegBadge');
        if (!sec) return;
        const fs = m && m.findings ? m.findings : [];
        const open = fs.filter(f => !f.decision).length;
        const otTotal = (mapOtFindings.conduit_violations || []).length
            + (mapOtFindings.traffic_violations || []).length
            + (mapOtFindings.rogue_ot_devices || []).length
            + (mapOtFindings.dual_homed_hosts || []).length
            + (mapOtFindings.multi_mac_ports || []).length
            + (mapOtFindings.wan_exposures || []).length;
        const badgeCount = open + otTotal;
        // On the section and on the button that opens its panel.
        [badge, segEl('mapEditBadge')].forEach(el => {
            el.hidden = !badgeCount || !!segDraft;
            el.textContent = String(badgeCount);
            el.setAttribute('aria-label', tr('mapSegFindingsBadge', { n: badgeCount }));
        });
        sec.hidden = !fs.length || !!segDraft;
        if (sec.hidden) { list.innerHTML = ''; return; }
        segEl('mapSegFindingsTitle').textContent = tr('mapSegFindingsTitle', { n: fs.length });
        const segName = id => { const s = (mapSegments.segments || []).find(x => x.id === id); return s ? s.name : tr('mapSegMain'); };
        const cores = segInput ? segInput.cores : [];
        list.innerHTML = fs.map((f, i) => {
            const cur = f.decision || 'verify';
            // A core never joins a segment, so it cannot become a gateway either.
            const noGw = (!f.segA && cores.includes(f.a)) || (!f.segB && cores.includes(f.b));
            const opt = (v, key, dis) => `<label class="map-opt"><input type="radio" name="mapSegFd${i}" value="${v}" data-a="${attrEsc(f.a)}" data-b="${attrEsc(f.b)}"${cur === v ? ' checked' : ''}${dis ? ' disabled' : ''}> <span>${escapeHtml(tr(key))}</span></label>`;
            return `<fieldset class="map-seg-finding${f.decision ? '' : ' open'}"><legend>${escapeHtml(segLabel(f.a))} ↔ ${escapeHtml(segLabel(f.b))}</legend>
                <p class="map-seg-meta">${escapeHtml(segName(f.segA))} · ${escapeHtml(f.a)} ↔ ${escapeHtml(segName(f.segB))} · ${escapeHtml(f.b)}</p>
                <div class="map-seg-choices">${opt('verify', 'optMapSegVerify')}${opt('allowed', 'optMapSegAllowed')}${opt('gateway', 'optMapSegGateway', noGw)}</div></fieldset>`;
        }).join('');
    }
    async function setSegDecision(a, b, value) {
        const decision = value === 'verify' ? null : value;
        if (!(await segPost('/api/segments/link', { org: mapSegmentsOrg, a, b, decision }))) { renderSegPanel(); return; }
        await loadMapSegments(mapSegmentsOrg, true);
        redrawInteractiveMap();
    }

    function segDraftHas(id) {
        if (segDraft.excluded.has(id)) return false;
        if (segDraft.members.has(id)) return true;
        const n = segNode(id), a = n ? ip4n(n.display_ip || n.id) : null;
        return a !== null && segDraft.subnets.some(c => inCidr(a, c));
    }
    function renderSegMembers() {
        const box = segEl('mapSegMembers');
        if (!box || !segDraft || !segInput) return;
        const term = String(segEl('mapSegSearch').value || '').trim().toLowerCase();
        const nodes = segInput.nodes.filter(n => !n.is_group && !segInput.cores.includes(n.id))
            .sort((a, b) => String(a.label || a.id).localeCompare(String(b.label || b.id), undefined, { numeric: true }));
        const saved = mapSegments.segments || [];
        const inOther = id => saved.find(s => s.id !== segDraft.id && (s.members || []).includes(id));
        const top = box.scrollTop;
        box.innerHTML = nodes.filter(n => !term || `${n.label || ''} ${n.display_ip || n.id}`.toLowerCase().includes(term)).map(n => {
            const other = inOther(n.id);
            return `<label class="map-opt"><input type="checkbox" data-seg-node="${attrEsc(n.id)}"${segDraftHas(n.id) ? ' checked' : ''}>
                <span>${escapeHtml(n.label || n.id)} <small>${escapeHtml(n.display_ip || n.id)}${other ? ' · ' + escapeHtml(other.name) : ''}</small></span></label>`;
        }).join('');
        box.scrollTop = top;
        const inside = nodes.filter(n => segDraftHas(n.id));
        segEl('mapSegCount').textContent = tr('mapSegCount', { n: inside.length });
        // Cores: what "automatic" picked, or why it picked none; zones sharing them.
        const m = mapSegmentModel || {}, did = segDraft.id || SEG_DRAFT_ID;
        const now = (m.cores || {})[did] || [];
        const shared = Object.entries(m.cores || {}).filter(([sid, ids]) => sid !== did && ids.some(id => now.includes(id)))
            .map(([sid]) => (saved.find(s => s.id === sid) || {}).name).filter(Boolean);
        const hint = segDraft.cores.some(Boolean) ? []
            : [(m.ambiguous || {})[did] ? tr('mapSegCoreMany', { n: m.ambiguous[did] })
               : now.length ? tr('mapSegCoreAuto', { list: now.map(segLabel).join(' + ') }) : tr('mapSegCoreAutoNone')];
        if (shared.length) hint.push(tr('mapSegCoreShared', { list: shared.join(', ') }));
        segEl('mapSegCoreHint').textContent = hint.join(' ');
        const moves = inside.filter(n => inOther(n.id)).map(n => `${n.label || n.id} (${inOther(n.id).name})`);
        segEl('mapSegMoves').textContent = moves.length ? tr('mapSegMoves', { list: moves.join(', ') }) : '';
    }
    function segToggle(id) {
        if (!segDraft) return;
        if (segInput && segInput.cores.includes(id)) { segEl('mapSegErr').textContent = tr('mapSegCorePick'); return; }
        segEl('mapSegErr').textContent = '';
        if (segDraftHas(id)) { segDraft.members.delete(id); if (segDraftHas(id)) segDraft.excluded.add(id); }
        else { segDraft.excluded.delete(id); if (!segDraftHas(id)) segDraft.members.add(id); }
        redrawInteractiveMap();
    }
    const segPickOn = () => !!segDraft && !!segEl('mapSegPick')?.checked;

    function openSegEditor(seg) {
        const used = new Set((mapSegments.segments || []).map(s => s.color));
        segDraft = seg
            ? { id: seg.id, name: seg.name, color: seg.color,
                purdue_level: seg.purdue_level || '', ot_vlans: [...(seg.ot_vlans || [])],
                subnets: [...(seg.subnets || [])],
                members: new Set(seg.members || []), excluded: new Set(seg.excluded || []),
                cores: [(seg.cores || [])[0] || '', (seg.cores || [])[1] || ''] }
            : { id: null, name: '', color: Object.keys(SEGMENT_COLORS).find(c => !used.has(c)) || 'amber',
                purdue_level: '', ot_vlans: [],
                subnets: [], members: new Set(), excluded: new Set(), cores: ['', ''] };
        segEl('mapSegEditorTitle').textContent = tr(seg ? 'mapSegEditTitle' : 'mapSegNewTitle');
        segEl('mapSegName').value = segDraft.name;
        segEl('mapSegSubnets').value = segDraft.subnets.join('\n');
        if (segEl('mapSegPurdue')) segEl('mapSegPurdue').value = segDraft.purdue_level;
        if (segEl('mapSegOtVlans')) segEl('mapSegOtVlans').value = segDraft.ot_vlans.join(', ');
        segEl('mapSegSearch').value = '';
        segEl('mapSegErr').textContent = '';
        segEl('mapSegColors').innerHTML = Object.keys(SEGMENT_COLORS).map(c => `<input type="radio" name="mapSegColor" id="mapSegColor-${c}" value="${c}"${c === segDraft.color ? ' checked' : ''}><label for="mapSegColor-${c}" style="background:${SEGMENT_COLORS[c]}" title="${attrEsc(tr(SEG_COLOR_KEYS[c]))}" aria-label="${attrEsc(tr(SEG_COLOR_KEYS[c]))}"></label>`).join('');
        // Detected segments, from the saved ones only (the one edited included).
        segSuggestions = [];
        if (segInput) {
            const nodes = segInput.nodes.filter(n => !n.is_group);
            const saved = segmentModel(nodes, segInput.links, { segments: (mapSegments.segments || []).filter(s => s.id !== segDraft.id), links: [] }, segInput.cores);
            segSuggestions = proposeSegments(nodes, segInput.links, segInput.cores, saved.of);
        }
        segEl('mapSegSuggest').innerHTML = `<option value="">${escapeHtml(tr('optMapSegSuggestNone'))}</option>` + segSuggestions.map((p, i) =>
            `<option value="${i}">${escapeHtml(tr('mapSegSuggestOpt', { n: p.members.length, fw: p.firewalls.map(segLabel).join(' + ') || tr('mapSegNoFirewall') }))}</option>`).join('');
        // Any device of the map but the site cores; empty = automatic.
        const cands = segInput ? segInput.nodes.filter(n => !n.is_group && !segInput.cores.includes(n.id))
            .sort((a, b) => String(a.label || a.id).localeCompare(String(b.label || b.id), undefined, { numeric: true })) : [];
        ['mapSegCoreL', 'mapSegCoreR'].forEach((id, i) => {
            segEl(id).innerHTML = `<option value="">${escapeHtml(tr('optMapSegCoreAuto'))}</option>` + cands.map(n =>
                `<option value="${attrEsc(n.id)}">${escapeHtml(n.label || n.id)} · ${escapeHtml(n.display_ip || n.id)}</option>`).join('');
            segEl(id).value = segDraft.cores[i];
        });
        segEl('mapSegEditor').hidden = false;
        redrawInteractiveMap();
    }
    function closeSegEditor(redraw) {
        if (!segDraft) return;
        segDraft = null;
        const ed = segEl('mapSegEditor');
        if (ed) ed.hidden = true;
        renderSegPanel();
        if (redraw) redrawInteractiveMap();
    }
    async function segPost(url, body) {
        const res = await apiFetch(url, { method: 'POST', body: JSON.stringify(body) });
        if (!res) return false;
        if (res.ok) return true;
        const d = await res.json().catch(() => ({}));
        segEl('mapSegErr').textContent = typeof d.detail === 'string' ? d.detail : String(res.status);
        return false;
    }
    async function saveSegDraft() {
        const name = segDraft.name.trim();
        if (!name) { segEl('mapSegErr').textContent = tr('mapSegErrName'); return; }
        const ok = await segPost('/api/segments', { org: mapSegmentsOrg, id: segDraft.id, name, color: segDraft.color,
            purdue_level: segDraft.purdue_level || '', ot_vlans: segDraft.ot_vlans || [],
            subnets: segDraft.subnets, members: [...segDraft.members], excluded: [...segDraft.excluded],
            cores: segDraft.cores.filter(Boolean) });
        if (!ok) return;
        closeSegEditor(false);
        await loadMapSegments(mapSegmentsOrg, true);
        redrawInteractiveMap();
    }
    async function deleteSegment(id) {
        const s = (mapSegments.segments || []).find(x => x.id === id);
        if (!s || !await uiConfirm(tr('mapSegDeleteConfirm', { name: s.name }))) return;
        if (!(await segPost('/api/segments/delete', { org: mapSegmentsOrg, id }))) return;
        await loadMapSegments(mapSegmentsOrg, true);
        redrawInteractiveMap();
    }
    function bindSegEditor() {
        segEl('mapSegNewBtn')?.addEventListener('click', () => openSegEditor(null));
        segEl('mapSegList')?.addEventListener('click', e => {
            const b = /** @type {HTMLElement|null} */ (/** @type {Element} */ (e.target).closest('[data-seg-action]'));
            if (!b) return;
            if (b.dataset.segAction === 'edit') openSegEditor((mapSegments.segments || []).find(s => s.id === b.dataset.id));
            else deleteSegment(b.dataset.id || '');
        });
        segEl('mapSegName')?.addEventListener('input', e => {
            if (!segDraft) return;
            segDraft.name = e.target.value;
            if (networkInstance) networkInstance.redraw();
        });
        segEl('mapSegColors')?.addEventListener('change', e => {
            if (!segDraft) return;
            segDraft.color = e.target.value;
            redrawInteractiveMap();
        });
        segEl('mapSegPurdue')?.addEventListener('change', e => {
            if (!segDraft) return;
            segDraft.purdue_level = e.target.value || '';
            redrawInteractiveMap();
        });
        segEl('mapSegOtVlans')?.addEventListener('change', e => {
            if (!segDraft) return;
            segDraft.ot_vlans = String(e.target.value || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
        });
        segEl('mapSegSubnets')?.addEventListener('change', e => {
            if (!segDraft) return;
            segDraft.subnets = String(e.target.value).split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
            redrawInteractiveMap();
        });
        segEl('mapSegSuggest')?.addEventListener('change', e => {
            const p = segSuggestions[Number(e.target.value)];
            if (!segDraft || !p) return;
            segDraft.members = new Set(p.members);
            segDraft.excluded = new Set();
            segDraft.subnets = [...p.subnets];
            segEl('mapSegSubnets').value = segDraft.subnets.join('\n');
            redrawInteractiveMap();
        });
        ['mapSegCoreL', 'mapSegCoreR'].forEach((id, i) => segEl(id)?.addEventListener('change', e => {
            if (!segDraft) return;
            segDraft.cores[i] = e.target.value;
            // One device, one side.
            if (e.target.value && segDraft.cores[1 - i] === e.target.value) {
                segDraft.cores[1 - i] = '';
                segEl(i ? 'mapSegCoreL' : 'mapSegCoreR').value = '';
            }
            redrawInteractiveMap();
        }));
        segEl('mapSegSearch')?.addEventListener('input', renderSegMembers);
        segEl('mapSegMembers')?.addEventListener('change', e => {
            const id = e.target.dataset && e.target.dataset.segNode;
            if (id) segToggle(id);
        });
        segEl('mapSegFindingList')?.addEventListener('change', e => {
            const t = e.target;
            if (t && t.dataset && t.dataset.a) setSegDecision(t.dataset.a, t.dataset.b, t.value);
        });
        segEl('mapSegSaveBtn')?.addEventListener('click', saveSegDraft);
        segEl('mapSegCancelBtn')?.addEventListener('click', () => closeSegEditor(true));
    }
    function topoZone(n) {
        if (n.is_group && (n.members || []).length) return topoZone(n.members[0]);
        return mapZones[n.id] || { key: 'org|' + (n.group || ''), label: n.group || '' };
    }
    const zoneKeyOf = id => (mapZones[id] || {}).key;

    // Site panel header: name on the left, device count and offline count on
    // the right. A collapsed group counts as its members.
    function drawZoneHeader(ctx, name, nds, x0, x1, y0) {
        let total = 0, off = 0, on = 0;
        nds.forEach(nd => {
            const n = nd.nodeDataVal || {};
            const ms = n.is_group ? (n.members || []) : n.is_ref ? [] : [n];   // a connector is not a device here
            total += ms.length;
            off += ms.filter(m => m.status === 'offline').length;
            on += ms.filter(m => m.status === 'online').length;
        });
        ctx.textBaseline = 'middle';
        ctx.textAlign = 'left';
        ctx.fillStyle = cssVar('--text-muted', '#94a3b8');
        ctx.font = `700 18px ${cssVar('--font-legend', 'sans-serif')}`;
        ctx.fillText(String(name).toUpperCase(), x0 + 16, y0 + 26);
        const txt = off ? tr('topoZoneSummary', { n: total, k: off }) : tr('topoZoneCount', { n: total });
        ctx.font = `12px ${cssVar('--font-data', 'monospace')}`;
        ctx.textAlign = 'right';
        ctx.fillText(txt, x1 - 16, y0 + 26);
        ctx.fillStyle = cssVar(off ? '--lamp-fault' : total && on === total ? '--lamp-up' : '--lamp-idle', '#64748b');
        ctx.beginPath();
        ctx.arc(x1 - 26 - ctx.measureText(txt).width, y0 + 26, 4, 0, Math.PI * 2);
        ctx.fill();
    }

    // Hierarchy view, under the map: one panel per site, a dashed rule
    // between levels, and the level's name only where the user wrote one.
    function drawLayeredColumns(ctx) {
        if (!networkInstance) return;
        drawDotGrid(ctx);
        const pos = networkInstance.getPositions();
        const tenants = {}, rows = {};
        let top = Infinity, bottom = -Infinity;
        networkInstance.body.data.nodes.forEach(nd => {
            const bb = networkInstance.getBoundingBox(nd.id);
            if (!bb || !pos[nd.id]) return;
            const z = topoZone(nd.nodeDataVal || {});
            const s = tenants[z.key] || (tenants[z.key] = { label: z.label, x0: Infinity, x1: -Infinity, nodes: [] });
            s.x0 = Math.min(s.x0, bb.left); s.x1 = Math.max(s.x1, bb.right); s.nodes.push(nd);
            top = Math.min(top, bb.top); bottom = Math.max(bottom, bb.bottom);
            if (layeredDrop && layeredDrop.id === nd.id) return;   // the dragged card is in no row yet
            const lv = layeredAssigned[nd.id] || 0;
            const r = rows[lv] || (rows[lv] = { top: Infinity, bottom: -Infinity });
            r.top = Math.min(r.top, bb.top); r.bottom = Math.max(r.bottom, bb.bottom);
        });
        const levels = Object.keys(rows).map(Number).sort((a, b) => a - b);
        if (!levels.length) return;
        // A rule halfway between a row's lowest card and the next row's highest.
        const rules = levels.slice(1).map((lv, i) => (rows[levels[i]].bottom + rows[lv].top) / 2);
        const nameOf = layeredLevelNamer();
        const y0 = top - 64, y1 = bottom + 30;
        const border = cssVar('--border', '#233245');
        ctx.save();
        Object.keys(tenants).forEach(g => {
            const s = tenants[g], x0 = s.x0 - 30, x1 = s.x1 + 30;
            roundRectPath(ctx, x0, y0, x1 - x0, y1 - y0, 14);
            ctx.globalAlpha = 0.4;
            ctx.fillStyle = cssVar('--surface-3', '#1d2a3b');
            ctx.fill();
            ctx.globalAlpha = 1;
            ctx.strokeStyle = border;
            ctx.lineWidth = 1;
            ctx.stroke();
            drawZoneHeader(ctx, s.label, s.nodes, x0, x1, y0);
            ctx.strokeStyle = border;
            ctx.setLineDash([2, 5]);
            ctx.beginPath();
            rules.forEach(y => { ctx.moveTo(x0 + 12, y); ctx.lineTo(x1 - 12, y); });
            ctx.stroke();
            ctx.setLineDash([]);
            levels.forEach((lv, i) => {
                // While a card is dragged every row says which level it is.
                const name = nameOf(lv);
                if (!name) return;
                const y = i ? rules[i - 1] : y0 + 50;
                const t = name.toUpperCase();
                ctx.font = `700 13px ${cssVar('--font-legend', 'sans-serif')}`;
                roundRectPath(ctx, x0 + 12, y - 9, ctx.measureText(t).width + 14, 18, 4);
                ctx.fillStyle = cssVar('--surface', '#121a24');
                ctx.fill();
                ctx.stroke();
                ctx.fillStyle = cssVar('--text-muted', '#94a3b8');
                ctx.textAlign = 'left';
                ctx.textBaseline = 'middle';
                ctx.fillText(t, x0 + 19, y + 0.5);
            });
        });
        // The row the dragged card will land in (a new one below the last too).
        if (layeredDrop) {
            const xs = Object.values(tenants), x0 = Math.min(...xs.map(s => s.x0)) - 30, x1 = Math.max(...xs.map(s => s.x1)) + 30;
            const h = LAYERED_SEPARATION * (0.8 + (layeredWraps.extra[layeredDrop.lv] || 0)), y = layeredDrop.y - LAYERED_SEPARATION * 0.4;
            const accent = cssVar('--primary', '#0ea5e9');
            roundRectPath(ctx, x0 + 6, y, x1 - x0 - 12, h, 10);
            ctx.globalAlpha = 0.12;
            ctx.fillStyle = accent;
            ctx.fill();
            ctx.globalAlpha = 1;
            ctx.setLineDash([6, 4]);
            ctx.strokeStyle = accent;
            ctx.lineWidth = 2;
            ctx.stroke();
            ctx.setLineDash([]);
            const t = '→ ' + nameOf(layeredDrop.lv).toUpperCase();
            ctx.font = `700 14px ${cssVar('--font-legend', 'sans-serif')}`;
            ctx.fillStyle = accent;
            ctx.textAlign = 'right';
            ctx.textBaseline = 'top';
            ctx.fillText(t, x1 - 20, y + 8);
        }
        ctx.restore();
    }

    // Copper for Port-Channel members: reads on both the light and dark map.
    const PC_COPPER = '#c2773a';

    // A cable end's label: a Po shows its name filled in copper with its
    // member ports beside it; a plain link shows the port alone.
    function endTagWidths(ctx, t) {
        const mono = cssVar('--font-data', 'monospace');
        ctx.font = `600 10px ${mono}`;
        const w2 = t.ports ? ctx.measureText(t.ports).width + 14 : 0;
        ctx.font = `700 10px ${mono}`;
        const w1 = t.po ? ctx.measureText(t.po).width + 14 : 0;
        return { w1, w2, w: w1 + w2 };
    }
    // The tag's box for an anchor point: y is its vertical centre.
    function endTagRect(w, x, y, anchor) {
        return { x: anchor === 'start' ? x : anchor === 'end' ? x - w : x - w / 2, y: y - 9, w, h: 18 };
    }

    // Plain text on a borderless backing: the copper pill and its outline
    // competed with the cables for attention.
    function drawEndTag(ctx, t, x, y, anchor) {
        if (!t.ports && !t.po) return;
        const mono = cssVar('--font-data', 'monospace'), h = 16;
        const { w1, w2, w } = endTagWidths(ctx, t);
        const X = endTagRect(w, x, y, anchor).x;
        roundRectPath(ctx, X + 3, y - h / 2, w - 6, h, 4);
        ctx.fillStyle = cssVar('--surface-2', '#16202d');
        ctx.fill();
        ctx.textBaseline = 'middle';
        ctx.textAlign = 'center';
        if (t.po) {
            ctx.font = `700 10px ${mono}`;
            ctx.fillStyle = PC_COPPER;
            ctx.fillText(t.po, X + w1 / 2, y + 0.5);
        }
        if (t.ports) {
            ctx.font = `600 10px ${mono}`;
            ctx.fillStyle = t.po ? cssVar('--text', '#f1f5f9') : cssVar('--text-muted', '#94a3b8');
            ctx.fillText(t.ports, X + w1 + w2 / 2, y + 0.5);
        }
    }

    // Radius of the hierarchy map's cable corners.
    const LINK_R = 8;
    // Orthogonal polyline with rounded corners; a corner never takes more
    // than half of either segment beside it.
    function roundedRun(ctx, pts) {
        ctx.moveTo(pts[0][0], pts[0][1]);
        for (let i = 1; i < pts.length - 1; i++) {
            const [px, py] = pts[i - 1], [x, y] = pts[i], [nx, ny] = pts[i + 1];
            const r = Math.min(LINK_R, Math.hypot(x - px, y - py) / 2, Math.hypot(nx - x, ny - y) / 2);
            ctx.arcTo(x, y, nx, ny, r);
        }
        const last = pts[pts.length - 1];
        ctx.lineTo(last[0], last[1]);
    }

    // Hierarchy view cables: an elbow from the upper card's bottom edge to the
    // lower card's top with rounded corners, one copper line per Port-Channel
    // (its size in the tag), a straight run between cards on the same level.
    // Dashed when it leaves the site.
    // Focus overlay of the hierarchy view: fades the cards that are neither
    // selected nor linked to a selected one, rings the linked ones (pulsing),
    // and draws the selected cards' cables on top: orange dashes running from
    // the selected card to its neighbour, solid red between two selected cards.
    function drawLayeredFocus(ctx, routes, ids, bb) {
        const HI = '#f97316', BOTH = '#dc2626';
        const peers = new Set();
        routes.forEach(({ e }) => [e.from, e.to].forEach(id => { if (!layeredFocus.has(id)) peers.add(id); }));
        const t = performance.now();
        ctx.save();
        ctx.fillStyle = cssVar('--surface', '#ffffff');
        ctx.globalAlpha = 0.72;
        ids.forEach(id => {
            if (layeredFocus.has(id) || peers.has(id)) return;
            const o = bb(id);
            ctx.fillRect(o.left - 2, o.top - 2, o.right - o.left + 4, o.bottom - o.top + 4);
        });
        const ring = (id, color, grow, alpha, width) => {
            const o = bb(id);
            ctx.globalAlpha = alpha; ctx.strokeStyle = color; ctx.lineWidth = width;
            roundRectPath(ctx, o.left - 4 - grow, o.top - 4 - grow, o.right - o.left + 8 + 2 * grow, o.bottom - o.top + 8 + 2 * grow, 10 + grow);
            ctx.stroke();
        };
        layeredFocus.forEach(id => { if (ids.includes(id)) ring(id, cssVar('--primary', '#0ea5e9'), 0, 1, 2.5); });
        const k = (t % 1400) / 1400;
        peers.forEach(id => { ring(id, HI, 0, 1, 2.5); ring(id, HI, 10 * k, 0.8 * (1 - k), 2); });
        ctx.globalAlpha = 1;
        ctx.lineJoin = 'round';
        routes.forEach(({ e, pts }) => {
            const both = layeredFocus.has(e.from) && layeredFocus.has(e.to);
            const run = !both && layeredFocus.has(e.to) ? pts.slice().reverse() : pts;
            ctx.strokeStyle = both ? BOTH : HI;
            ctx.lineWidth = both ? 3.5 : 3;
            ctx.setLineDash(both ? [] : [9, 6]);
            ctx.lineDashOffset = -((t / 45) % 15);
            ctx.beginPath(); roundedRun(ctx, run); ctx.stroke();
        });
        ctx.restore();
    }

    function drawLayeredLinks(ctx) {
        if (!networkInstance) return;
        const pos = networkInstance.getPositions();
        const bb = id => networkInstance.getBoundingBox(id);
        const nodesDs = networkInstance.body.data.nodes;
        const tenantOf = id => { const nd = nodesDs.get(id); return (nd && nd.nodeDataVal && nd.nodeDataVal.group) || ''; };
        const edges = networkInstance.body.data.edges.get().filter(e => e.lnk && pos[e.from] && pos[e.to]);
        const muted = hexToRgba(cssVar('--text-muted', '#94a3b8'), 0.55);
        // Focus (selected cards): everything is drawn faded, then the cables
        // of the selected cards again on top, animated towards the neighbour.
        const focusOn = layeredFocus.size > 0;
        const FADE = 0.18;
        const lit = e => focusOn && (layeredFocus.has(e.from) || layeredFocus.has(e.to));
        const litLinks = new Set(edges.filter(lit).map(e => `${e.from}~${e.to}`));
        const routes = [];   // { e, pts } of every lit cable, in draw order
        // Org-chart wiring: each parent drops ONE trunk to a bus that spans its
        // children, and every child hangs off that bus. One cable per child
        // with its own horizontal run piled a dozen lines on the same y and
        // nobody could follow them on a large site.
        // A child with several parents (two firewalls, a core and a side
        // device) gets one drop per parent, side by side, ordered like the
        // parents: on one shared drop their cables and tags overlapped.
        const upper = e => (pos[e.from].y < pos[e.to].y ? e.from : e.to);
        const lower = e => (pos[e.from].y < pos[e.to].y ? e.to : e.from);
        const vert = edges.filter(e => Math.abs(pos[e.from].y - pos[e.to].y) >= 1);
        const drops = {}, dropX = {}, dropIdx = {};
        vert.forEach(e => (drops[lower(e)] || (drops[lower(e)] = [])).push(e));
        Object.entries(drops).forEach(([d, es]) => {
            es.sort((a, b) => pos[upper(a)].x - pos[upper(b)].x);
            const w = bb(d).right - bb(d).left, step = es.length > 1 ? Math.min(70, (w - 40) / (es.length - 1)) : 0;
            es.forEach((e, i) => { dropX[e.id] = pos[d].x + (i - (es.length - 1) / 2) * step; dropIdx[e.id] = i; });
        });
        // A drop that skips a level would run through the cards of the row in
        // between: it comes down the nearest free gap beside them instead and
        // steps across to its child just above the tags.
        const ids = Object.keys(pos);
        const hits = (x, y0, y1, skip) => ids.some(id => {
            if (skip.includes(id)) return false;
            const o = bb(id);
            return x > o.left - 8 && x < o.right + 8 && o.bottom > y0 && o.top < y1;
        });
        // A card on a wrapped row hangs off a line of its own above that row,
        // reached by a rail down the left of the block. A card moved off its
        // place (free move, a drag) is cabled like any other.
        const wrapped = {};
        vert.forEach(e => {
            const id = lower(e), w = layeredWraps.at[id];
            if (w && w.row && Math.abs(pos[id].x - w.x) < 1 && Math.abs(pos[id].y - w.y) < 1 && pos[upper(e)].y < w.block.top - 1) wrapped[e.id] = w;
        });
        // x itself when nothing stands in the way between y0 and y1, else the
        // nearest free gap; undefined when there is none.
        const freeX = (x, y0, y1, skip) => {
            if (!hits(x, y0, y1, skip)) return x;
            const cands = [];
            ids.forEach(id => {
                if (skip.includes(id)) return;
                const o = bb(id);
                if (o.bottom > y0 && o.top < y1) cands.push(o.left - 16, o.right + 16);
            });
            return cands.filter(c => !hits(c, y0, y1, skip)).sort((a, b) => Math.abs(a - x) - Math.abs(b - x))[0];
        };
        const corridor = {};
        vert.forEach(e => {
            if (wrapped[e.id]) return;
            const U = upper(e), D = lower(e), x = freeX(dropX[e.id], bb(U).bottom + 24, bb(D).top - 60, [U, D]);
            if (x !== undefined && x !== dropX[e.id]) corridor[e.id] = x;
        });
        // One rail per parent and block, or two where the parent's Po cables
        // have a lane of their own: {up, pc, block, x, from, rows: {row: [edge]}}.
        const kinds = {};
        vert.forEach(e => { (kinds[upper(e)] || (kinds[upper(e)] = new Set())).add(!!e.lnk.is_portchannel); });
        const rails = [], railOf = {};
        vert.filter(e => wrapped[e.id]).sort((a, b) => pos[upper(a)].x - pos[upper(b)].x).forEach(e => {
            const w = wrapped[e.id], up = upper(e), pc = layeredTagCfg.lane && kinds[up].size > 1 && !!e.lnk.is_portchannel;
            let r = rails.find(k => k.up === up && k.block === w.block && k.pc === pc);
            if (!r) {
                const x = w.block.left - 14 - 10 * rails.filter(k => k.block === w.block).length;
                r = { up, pc, block: w.block, x, from: freeX(x, bb(up).bottom + 24, w.block.top - 90, [up]) ?? x, rows: {}, y: {} };
                rails.push(r);
            }
            (r.rows[w.row] || (r.rows[w.row] = [])).push(e);
            railOf[e.id] = r;
        });
        const buses = {};
        vert.forEach(e => {
            const up = upper(e);
            const b = buses[up] || (buses[up] = { up, xs: [pos[up].x], pcXs: [], plainXs: [] });
            const x = railOf[e.id] ? railOf[e.id].from : corridor[e.id] ?? dropX[e.id];
            b.xs.push(x);
            (e.lnk.is_portchannel ? b.pcXs : b.plainXs).push(x);
        });
        // A parent with both kinds of child drew one grey bus and copper drops
        // off it: the Po cable changed colour halfway. With the option on, its
        // Po cables get their own copper lane just below, end to end.
        Object.values(buses).forEach(b => {
            b.pc = !b.plainXs.length;
            b.split = layeredTagCfg.lane && b.pcXs.length > 0 && b.plainXs.length > 0;
        });
        const PC_LANE = 5;
        // Buses below the same row get their own lane only where they overlap.
        const busY = {}, laneEnds = {};
        const laneFor = (row, lo, hi) => {
            const ends = laneEnds[row] || (laneEnds[row] = []);
            let lane = ends.findIndex(x => x < lo - 12);
            if (lane === -1) lane = ends.length;
            ends[lane] = hi;
            return lane;
        };
        Object.values(buses).sort((a, b) => Math.min(...a.xs) - Math.min(...b.xs)).forEach(b => {
            const lo = Math.min(...b.xs), hi = Math.max(...b.xs);
            busY[b.up] = bb(b.up).bottom + 16 + laneFor(Math.round(pos[b.up].y), lo, hi) * 10;
            b.lo = lo; b.hi = hi;
        });
        // The line above each wrapped row runs just under the row before it.
        rails.forEach(r => Object.keys(r.rows).map(Number).forEach(row => {
            const above = r.block.ids.filter(id => layeredWraps.at[id].row === row - 1 && pos[id]).map(id => bb(id).bottom);
            const line = Math.round(r.block.top + (row - 1) * LAYERED_SEPARATION);
            r.y[row] = Math.max(...above) + 16 + laneFor(line, r.x, Math.max(...r.rows[row].map(e => dropX[e.id]))) * 10;
        }));
        // Where tags must not land (auto placement): cards, buses, cables.
        const obstacles = ids.map(id => { const o = bb(id); return { x: o.left, y: o.top, w: o.right - o.left, h: o.bottom - o.top }; });
        // Rounded corners where the bus turns: at its two ends, into the
        // trunk or into the outermost drop. A drop that starts on a rounded
        // corner is recorded in 'hooked' and starts below it.
        const hooked = new Map();   // drop start -> corner radius
        const hookKey = (x, y) => `${Math.round(x)}|${Math.round(y)}`;
        const busRun = (up, xs, y, color, dx = 0) => {
            const tx = pos[up].x + dx, lo = Math.min(tx, ...xs), hi = Math.max(tx, ...xs);
            const r = Math.min(LINK_R, (hi - lo) / 2, (y - bb(up).bottom) / 2);
            ctx.strokeStyle = color;
            ctx.beginPath();
            if (hi - lo < 1) { ctx.moveTo(tx, bb(up).bottom); ctx.lineTo(tx, y); ctx.stroke(); return; }
            const trunkDown = xs.some(x => Math.abs(x - tx) < 0.5);   // a drop continues the trunk
            const end = x => (Math.abs(x - tx) < 0.5 ? (trunkDown ? 't' : 'trunk') : 'drop');
            const left = end(lo), right = end(hi);
            // Trunk: rounded into the bus when it sits at one end with nothing below it.
            ctx.moveTo(tx, bb(up).bottom);
            if (left === 'trunk') { ctx.arcTo(tx, y, tx + r, y, r); }
            else if (right === 'trunk') { ctx.arcTo(tx, y, tx - r, y, r); }
            else ctx.lineTo(tx, y);
            // Bus, with a hook down into an outermost drop.
            if (left === 'drop') { ctx.moveTo(lo, y + r); ctx.arcTo(lo, y, lo + r, y, r); hooked.set(hookKey(lo, y), r); }
            else ctx.moveTo(left === 'trunk' ? lo + r : lo, y);
            if (right === 'drop') { ctx.lineTo(hi - r, y); ctx.arcTo(hi, y, hi, y + r, r); hooked.set(hookKey(hi, y), r); }
            else ctx.lineTo(right === 'trunk' ? hi - r : hi, y);
            ctx.stroke();
            obstacles.push({ x: lo - 2, y: y - 3, w: hi - lo + 4, h: 6 });
        };
        ctx.save();
        ctx.lineWidth = 1.5;
        if (focusOn) ctx.globalAlpha = FADE;
        Object.values(buses).forEach(b => {
            if (!b.split) { busRun(b.up, b.xs, busY[b.up], b.pc ? PC_COPPER : muted); return; }
            // Two trunks side by side: on one x the copper one hid the grey.
            busRun(b.up, b.plainXs, busY[b.up], muted, -PC_LANE);
            busRun(b.up, b.pcXs, busY[b.up] + PC_LANE, PC_COPPER, PC_LANE);
        });
        // The way from the parent's bus to the line above a wrapped row.
        const railRun = (r, row) => {
            const top = busY[r.up] + (r.pc ? PC_LANE : 0), jog = r.block.top - 60 - Math.min(20, (r.block.left - 14 - r.x) / 2);
            return (r.from === r.x ? [[r.x, top]] : [[r.from, top], [r.from, jog], [r.x, jog]]).concat([[r.x, r.y[row]]]);
        };
        rails.forEach(r => {
            ctx.strokeStyle = r.pc || buses[r.up].pc ? PC_COPPER : muted;
            const rows = Object.keys(r.rows).map(Number).sort((a, b) => a - b), last = rows[rows.length - 1];
            rows.forEach(row => {
                const y = r.y[row], hi = Math.max(...r.rows[row].map(e => dropX[e.id]));
                // The last line is the rail itself, turning; the others leave it.
                const run = (row === last ? railRun(r, row) : [[r.x, y]]).concat([[hi, y], [hi, y + LINK_R]]);
                run[0] = [run[0][0], run[0][1] + (row === last ? hooked.get(hookKey(...run[0])) || 0 : 0)];
                ctx.beginPath(); roundedRun(ctx, run); ctx.stroke();
                hooked.set(hookKey(hi, y), LINK_R);
                obstacles.push({ x: r.x - 2, y: y - 3, w: hi - r.x + 4, h: 6 });
            });
            obstacles.push({ x: r.x - 3, y: r.block.top - 40, w: 6, h: r.y[last] - r.block.top + 40 });
        });
        ctx.restore();
        // Top of a drop: its own copper lane when the parent's bus is split.
        const dropTop = e => railOf[e.id] ? railOf[e.id].y[wrapped[e.id].row] : busY[upper(e)] + (buses[upper(e)].split && e.lnk.is_portchannel ? PC_LANE : 0);

        // Label text. Small labels drop the prefix every device of the view
        // shares ("abbr"), or the name ("ports"), or become one per link ("one").
        const labels = nodesDs.get().map(n => (n.nodeDataVal && n.nodeDataVal.label) || '').filter(Boolean);
        const preCount = {};
        labels.forEach(lb => {
            const seen = new Set();
            for (let i = 0; i < lb.length; i++) if ('-_.'.includes(lb[i])) seen.add(lb.slice(0, i + 1).toLowerCase());
            seen.forEach(p => { preCount[p] = (preCount[p] || 0) + 1; });
        });
        // ponytail: the longest prefix half the view shares; one prefix per tenant if names mix tenants.
        const namePrefix = Object.keys(preCount).filter(p => preCount[p] >= 2 && preCount[p] * 2 >= labels.length)
            .sort((a, b) => b.length - a.length)[0] || '';
        const shortName = n => (namePrefix && n.length > namePrefix.length && n.toLowerCase().startsWith(namePrefix)) ? n.slice(namePrefix.length) : n;
        const plain = p => (p && p !== 'Vicino' && p !== 'Neighbor') ? shortIface(p) : '';
        const tags = [];   // painted after every cable: no cable runs over a tag
        const overLanes = {};   // row y -> last lane used above it
        ctx.save();
        ctx.lineJoin = 'round';
        if (focusOn) ctx.globalAlpha = FADE;
        edges.forEach(e => {
            const l = e.lnk, isPC = !!l.is_portchannel;
            const kind = l.kind === 'group' ? 'group' : (l.kind === 'redundancy_heartbeat' ? 'ha' : (isPC ? 'pc' : 'link'));
            const lp = ((l.local_ports && l.local_ports.length) ? l.local_ports : [l.local_port]).map(shortIface).filter(Boolean);
            const rp = ((l.remote_ports && l.remote_ports.length) ? l.remote_ports : [l.remote_port]).map(shortIface).filter(Boolean);
            // Members actually configured: a Po is one copper line, its size
            // goes in the tag (×m).
            const m = kind === 'pc' ? Math.max(1, lp.length, rp.length) : 1;
            const ends = kind === 'pc' ? pcEnds(l) : null;
            // fromSide: the end on the link's source device (local_*).
            // Each tag names its own device: two stacked tags with only ports
            // did not say which switch each one belonged to. A bundle shows
            // its member count; the full list is in the link tooltip.
            // A click on a tag flips its link from the global size.
            const linkKey = `${e.from}~${e.to}`;
            const small = (layeredTagCfg.size === 'small') !== !!layeredTagFlip[linkKey];
            const form = small ? layeredTagCfg.form : 'big';
            const endTag = fromSide => {
                const nd = nodesDs.get(fromSide ? e.from : e.to);
                const full = (nd && nd.nodeDataVal && nd.nodeDataVal.label) || '';
                const who = form === 'big' ? full : form === 'abbr' ? shortName(full) : '';
                const sep = form === 'big' ? ' · ' : ' ';
                if (kind === 'pc') {
                    const ps = fromSide ? lp : rp;
                    return { po: fromSide ? ends.local : ends.remote,
                             ports: [who, ps.length > 1 ? `×${ps.length}` : ps[0]].filter(Boolean).join(sep) };
                }
                if (kind !== 'link') return null;
                const port = plain(fromSide ? l.local_port : l.remote_port);
                return { ports: port ? [who, port].filter(Boolean).join(sep) : '' };
            };
            // "One per link": a Po shows both ids and its size, a cable a dot.
            const oneTag = () => kind === 'pc'
                ? { po: ends.same ? ends.local : `${ends.local}⇄${ends.remote}`, ports: `×${m}` }
                : kind === 'link' ? { ports: '•' } : null;
            const one = form === 'one';
            const push = (part, t, x, y, anchor, extra) => tags.push(Object.assign(
                { key: `${linkKey}~${part}`, link: linkKey, t, ax: x, ay: y, cands: [{ x, y, anchor }] }, extra || {}));
            ctx.strokeStyle = kind === 'pc' ? PC_COPPER : (kind === 'ha' ? '#f9a825' : muted);
            ctx.lineWidth = kind === 'pc' ? 2 : 1.25;
            ctx.setLineDash(kind === 'group' || kind === 'ha' ? [4, 4] : (tenantOf(e.from) !== tenantOf(e.to) ? [7, 4] : []));
            if (segFindingOpen(e.from, e.to)) { ctx.strokeStyle = SEGMENT_FINDING_COLOR; ctx.lineWidth = 2; ctx.setLineDash([6, 4]); }
            const a = pos[e.from], b = pos[e.to];
            ctx.beginPath();
            if (Math.abs(a.y - b.y) < 1) {
                const fromLeft = a.x <= b.x;
                const L = fromLeft ? e.from : e.to, R = fromLeft ? e.to : e.from;
                const x1 = bb(L).right, x2 = bb(R).left;
                // Other cards in between: up from both tops, across above the
                // row, down again; a straight run crossed every card between.
                if (hits((x1 + x2) / 2, a.y - 1, a.y + 1, [L, R]) || ids.some(id => id !== L && id !== R
                        && Math.abs(pos[id].y - a.y) < 1 && pos[id].x > pos[L].x && pos[id].x < pos[R].x)) {
                    const top = Math.min(bb(L).top, bb(R).top), row = Math.round(a.y);
                    const lane = overLanes[row] = (overLanes[row] ?? -1) + 1;
                    const ly = top - 58 - lane * 10;
                    const lx = bb(L).right - 24, rx = bb(R).left + 24;
                    const run = [[lx, bb(L).top], [lx, ly], [rx, ly], [rx, bb(R).top]];
                    roundedRun(ctx, run);
                    ctx.stroke();
                    if (lit(e)) routes.push({ e, pts: L === e.from ? run : run.slice().reverse() });
                    obstacles.push({ x: lx, y: ly - 4, w: rx - lx, h: 8 });
                    if (one) { push('o', oneTag(), (lx + rx) / 2, ly - 12, 'middle'); return; }
                    push('u', endTag(fromLeft), lx + 10, ly - 12, 'start');
                    push('d', endTag(!fromLeft), rx - 10, ly - 12, 'end');
                    return;
                }
                ctx.moveTo(x1, a.y); ctx.lineTo(x2, a.y);
                ctx.stroke();
                if (lit(e)) routes.push({ e, pts: L === e.from ? [[x1, a.y], [x2, a.y]] : [[x2, a.y], [x1, a.y]] });
                obstacles.push({ x: x1, y: a.y - 5, w: x2 - x1, h: 10 });
                if (one) { push('o', oneTag(), (x1 + x2) / 2, a.y - 20, 'middle'); return; }
                push('u', endTag(fromLeft), x1 + 6, a.y - 20, 'start');
                push('d', endTag(!fromLeft), x2 - 6, a.y + 20, 'end');
                return;
            }
            const fromUp = a.y < b.y, U = fromUp ? e.from : e.to, D = fromUp ? e.to : e.from;
            const cx = dropX[e.id], cy = bb(D).top, lift = (drops[D].length - 1 - dropIdx[e.id]) * 46;
            // The child's drop from its parent's bus; it starts below the
            // bus corner when the bus turns into it.
            const cor = corridor[e.id], jy = cy - 56 - lift, top = dropTop(e);
            const y0 = top + (hooked.get(hookKey(cor ?? cx, top)) || 0);
            roundedRun(ctx, cor === undefined ? [[cx, y0], [cx, cy]] : [[cor, y0], [cor, jy], [cx, jy], [cx, cy]]);
            ctx.stroke();
            if (lit(e)) {
                // The whole way: parent's trunk, its stretch of bus, the drop.
                const tx = pos[U].x + (buses[U].split ? (isPC ? PC_LANE : -PC_LANE) : 0);
                const run = railOf[e.id]
                    ? [[tx, bb(U).bottom], [tx, railRun(railOf[e.id], wrapped[e.id].row)[0][1]], ...railRun(railOf[e.id], wrapped[e.id].row), [cx, top], [cx, cy]]
                    : [[tx, bb(U).bottom], [tx, top], ...(cor === undefined ? [[cx, top], [cx, cy]] : [[cor, top], [cor, jy], [cx, jy], [cx, cy]])];
                routes.push({ e, pts: U === e.from ? run : run.slice().reverse() });
            }
            const half = 4;
            if (cor === undefined) obstacles.push({ x: cx - half, y: top, w: 2 * half, h: cy - top });
            else obstacles.push({ x: cor - half, y: top, w: 2 * half, h: jy - top },
                                { x: Math.min(cor, cx) - half, y: jy - half, w: Math.abs(cx - cor) + 2 * half, h: 2 * half },
                                { x: cx - half, y: jy, w: 2 * half, h: cy - jy });
            if (layeredTagCfg.place === 'stack') {
                // Both ends sit on the lower card's own drop, upper device first:
                // siblings' tags can never land on each other.
                // With several parents the pairs stack, the leftmost parent's on top.
                if (one) { push('o', oneTag(), cx, cy - 15 - lift, 'middle'); return; }
                push('u', endTag(fromUp), cx, cy - 38 - lift, 'middle');
                push('d', endTag(!fromUp), cx, cy - 15 - lift, 'middle');
                return;
            }
            // Beside the cable, each device's tag at its own end: the upper one
            // where the drop leaves the bus, the lower one where it reaches the
            // card, so the cable reads from one device to the other. Auto mode
            // tries right, left and a few heights for the first free spot.
            const beside = (x, y, dys) => dys.flatMap(dy => [
                { x: x + half + 6, y: y + dy, anchor: 'start' }, { x: x - half - 6, y: y + dy, anchor: 'end' }]);
            const ux = cor ?? cx, uy = top + 16, dy = cy - 14;
            if (one) {
                const my = ((cor === undefined ? top : jy) + cy) / 2;
                push('o', oneTag(), cx, my, 'start', { cands: beside(cx, my, [0, -20, 20, -40, 40]) });
                return;
            }
            push('u', endTag(fromUp), ux, uy, 'start', { cands: beside(ux, uy, [0, 12, 24, 36]) });
            push('d', endTag(!fromUp), cx, dy, 'start', { cands: beside(cx, dy, [0, -12, -24, -36]) });
        });
        ctx.setLineDash([]);
        ctx.globalAlpha = 1;
        if (focusOn) drawLayeredFocus(ctx, routes, ids, bb);
        // Placement: auto takes the first candidate clear of cards, cables and
        // tags already placed; a hand drag is added on top in every mode.
        const free = r => !obstacles.some(o => r.x - 3 < o.x + o.w && o.x < r.x + r.w + 3 && r.y - 3 < o.y + o.h && o.y < r.y + r.h + 3);
        layeredTagHits = [];
        const placed = tags.filter(g => g.t && (g.t.ports || g.t.po)).map(g => {
            const w = endTagWidths(ctx, g.t).w;
            let c = g.cands[0];
            if (layeredTagCfg.place === 'auto') c = g.cands.find(k => free(endTagRect(w, k.x, k.y, k.anchor))) || c;
            const adj = layeredTagAdjust[g.key] || { dx: 0, dy: 0 };
            const at = { x: c.x + adj.dx, y: c.y + adj.dy, anchor: c.anchor };
            const r = endTagRect(w, at.x, at.y, at.anchor);
            obstacles.push(r);
            return { g, at, r };
        });
        // A tag moved off its cable keeps a dotted leader back to it.
        placed.forEach(({ g, r }) => {
            const ex = Math.max(r.x, Math.min(g.ax, r.x + r.w)), ey = Math.max(r.y, Math.min(g.ay, r.y + r.h));
            if (Math.hypot(ex - g.ax, ey - g.ay) <= 3) return;
            ctx.save();
            ctx.strokeStyle = g.t.po ? PC_COPPER : muted;
            ctx.fillStyle = ctx.strokeStyle;
            ctx.lineWidth = 1;
            ctx.setLineDash([2, 2]);
            ctx.beginPath(); ctx.moveTo(g.ax, g.ay); ctx.lineTo(ex, ey); ctx.stroke();
            ctx.setLineDash([]);
            ctx.beginPath(); ctx.arc(g.ax, g.ay, 2, 0, 2 * Math.PI); ctx.fill();
            ctx.restore();
        });
        placed.forEach(({ g, at, r }) => {
            ctx.globalAlpha = focusOn && !litLinks.has(g.link) ? FADE : 1;
            drawEndTag(ctx, g.t, at.x, at.y, at.anchor);
            layeredTagHits.push(Object.assign({ key: g.key, link: g.link }, r));
        });
        ctx.restore();
        initLayeredTagInteraction();
    }

    // Hierarchy-map tags: a click flips that link between large and small, a
    // drag moves the tag. Same capture trick as the minimal map's pills: the
    // container sees the pointer first, so vis.js does not pan the view.
    let layeredTagDrag = null, layeredTagUiReady = false;
    function initLayeredTagInteraction() {
        if (layeredTagUiReady) return;
        const container = document.getElementById('networkGraphContainer');
        if (!container) return;
        layeredTagUiReady = true;
        const toNet = ev => {
            const cv = container.querySelector('canvas');
            const rect = (cv || container).getBoundingClientRect();
            return networkInstance.DOMtoCanvas({ x: ev.clientX - rect.left, y: ev.clientY - rect.top });
        };
        const hitAt = m => {
            for (let i = layeredTagHits.length - 1; i >= 0; i--) {
                const h = layeredTagHits[i];
                if (m.x >= h.x && m.x <= h.x + h.w && m.y >= h.y && m.y <= h.y + h.h) return h;
            }
            return null;
        };
        const begin = ev => {
            if (getMapView() !== 'layered' || !networkInstance || (ev.button !== undefined && ev.button !== 0)) return;
            const h = hitAt(toNet(ev));
            if (!h) return;
            ev.preventDefault(); ev.stopPropagation();
            if (layeredTagDrag) return; // started by the other event type
            const a = layeredTagAdjust[h.key] || { dx: 0, dy: 0 };
            layeredTagDrag = { h, start: toNet(ev), orig: { dx: a.dx, dy: a.dy }, moved: false };
        };
        container.addEventListener('pointerdown', begin, true);
        container.addEventListener('mousedown', begin, true);
        const move = ev => {
            const d = layeredTagDrag;
            if (!d || !networkInstance) return;
            const m = toNet(ev), dx = m.x - d.start.x, dy = m.y - d.start.y;
            if (!d.moved && Math.hypot(dx, dy) < 3) return;
            d.moved = true;
            layeredTagAdjust[d.h.key] = { dx: d.orig.dx + dx, dy: d.orig.dy + dy };
            networkInstance.redraw();
        };
        window.addEventListener('pointermove', move);
        window.addEventListener('mousemove', move);
        const end = () => {
            const d = layeredTagDrag;
            if (!d) return;
            layeredTagDrag = null;
            if (!d.moved) {
                if (layeredTagFlip[d.h.link]) delete layeredTagFlip[d.h.link];
                else layeredTagFlip[d.h.link] = 1;
            }
            saveLayeredTags();
            if (networkInstance) networkInstance.redraw();
        };
        window.addEventListener('pointerup', end);
        window.addEventListener('mouseup', end);
        container.addEventListener('mousemove', ev => {
            if (layeredTagDrag || getMapView() !== 'layered' || !networkInstance) return;
            container.style.cursor = hitAt(toNet(ev)) ? 'pointer' : '';
        });
    }

    // "visto dal WLC 3 h fa": età dell'ultimo censimento del controller, con la
    // provenienza scritta nell'etichetta — non è un uptime dell'apparato.
    function wlcSeenLabel(iso) {
        if (!iso) return '';
        const ts = Date.parse(iso);
        if (isNaN(ts)) return '';
        const age = relativeAge((Date.now() - ts) / 3600000);
        return tr('topoSeenByWlcAgo', {age: age});
    }

    function openTopologyNodeDrawer(nodeId) {
        if (!nodeId) return;
        currentSelectedNodeId = nodeId;
        const drawer = document.getElementById('topologyNodeDrawer');
        if (!drawer) return;

        const dev = (globalDevices || []).find(d => d.IP === nodeId || d.Hostname === nodeId || d.ID === nodeId) || {};
        const topNode = (cachedTopologyNodes || []).find(n => n.id === nodeId || n.label === nodeId) || {};

        const hostname = dev.Hostname || topNode.label || nodeId;
        // Un nodo scoperto ha per id "discovered_<hostname>": l'indirizzo vero è
        // quello annunciato via CDP/LLDP (o quello che il WLC conosce per l'AP).
        const ip = dev.IP || topNode.display_ip
            || (nodeId.includes('.') ? nodeId : '—');
        const vendor = (dev.Vendor || topNode.vendor || 'Discovered').toUpperCase();
        // Il modello vero viene dal backup/CDP; "device_type" è una categoria,
        // non un modello: mostrarlo come tale ("CISCO ap") diceva meno di nulla.
        const model = dev.Model || topNode.model || topNode.platform || dev.Type || '—';
        const status = (dev.Status || topNode.status || 'unknown').toLowerCase();
        // Un AP non ha backup: quello che si sa è quando il controller l'ha
        // visto l'ultima volta, e va detto che viene da lì.
        const uptime = dev.Uptime || (dev.LastBackup ? backupAgeLabel(dev.LastBackup) : '')
            || wlcSeenLabel(topNode.wlc_seen_at) || '—';
        const tenant = dev.Group || topNode.group || '—';
        // Il seriale di un AP lo sa solo il controller che l'ha adottato: arriva
        // dal backend insieme al MAC, che per un apparato senza IP è l'unico
        // identificativo stabile.
        const serial = [dev.Serial || topNode.serial, topNode.mac].filter(Boolean).join(' · ') || '—';
        const software = (globalVersions[scanKey(nodeId, topNode.group)] || {}).version || topNode.version || '—';
        const mgmtVlan = topNode.mgmt_vlan ? `VLAN ${topNode.mgmt_vlan}` : '';
        const vtp = [topNode.vtp_domain, topNode.vtp_mode].filter(Boolean).join(' · ');
        // Un AP non ha né VLAN di management né VTP: al loro posto vale sapere a
        // quale controller si è agganciato.
        const joinedWlc = topNode.wlc_ip
            ? `${tr('topoJoinedWlc')} ${topNode.wlc_ip}`
            : '';

        const hostEl = document.getElementById('drawerNodeHostname');
        if (hostEl) hostEl.textContent = hostname;
        const twinEl = document.getElementById('drawerTwinWarn');
        if (twinEl) {
            const twins = nameTwins(nodeId);
            twinEl.hidden = !twins.length;
            twinEl.innerHTML = twins.length ? `<i class="fa-solid fa-clone" aria-hidden="true"></i> ${
                escapeHtml(tr('twinBadgeTitle', { list: twins.map(t => `${t.IP} (${locationLabel(t.Location)})`).join(', ') }))}
                <button type="button" class="btn btn-secondary btn-small" data-action="open-name-twins" data-ip="${attrEsc(nodeId)}">${
                escapeHtml(tr('twinOpen'))}</button>` : '';
        }
        const ipEl = document.getElementById('drawerNodeIp');
        if (ipEl) ipEl.textContent = ip;
        const modelEl = document.getElementById('drawerNodeModel');
        if (modelEl) modelEl.textContent = `${vendor} ${model !== '—' ? model : ''}`.trim();
        const statusEl = document.getElementById('drawerNodeStatus');
        if (statusEl) {
            statusEl.className = `badge badge-${{ online: 'success', offline: 'danger', auth_failed: 'warning' }[status] || 'idle'}`;
            statusEl.textContent = nodeStatusMeta(status).text;
        }
        const uptimeEl = document.getElementById('drawerNodeUptime');
        // backupAgeLabel() restituisce markup (già con contenuto escapato): con
        // textContent il riquadro mostrava i tag invece dell'età del backup.
        if (uptimeEl) uptimeEl.innerHTML = uptime.startsWith('<') ? uptime : escapeHtml(uptime);
        const tenantEl = document.getElementById('drawerNodeTenant');
        if (tenantEl) tenantEl.textContent = `${tenant} · ${deviceTypeLabel(topNode.device_type)}`;
        const serialEl = document.getElementById('drawerNodeSerial');
        if (serialEl) serialEl.textContent = serial;
        const swEl = document.getElementById('drawerNodeSoftware');
        if (swEl) swEl.textContent = software;
        const vlanMgmtEl = document.getElementById('drawerNodeMgmtVlan');
        if (vlanMgmtEl) vlanMgmtEl.textContent = [mgmtVlan, vtp].filter(Boolean).join(' · ') || joinedWlc || '—';

        // Stack: presente solo sugli switch impilati, quindi la riga compare solo
        // quando c'è davvero qualcosa da dire (ruolo e seriale per membro).
        const stackEl = document.getElementById('drawerStackInfo');
        if (stackEl) {
            const stack = nodeStack(topNode);
            if (stack) {
                const members = (stack.members || [])
                    .map(m => `${escapeHtml(m.role || '?')} · ${escapeHtml(m.serial || '—')}`)
                    .join('<br>');
                stackEl.style.display = '';
                stackEl.innerHTML = `<div class="drawer-list-item">
                    <strong style="color:${STACK_COLOR}; font-size:12.5px;">${escapeHtml(stackLine(stack, '', model))}</strong>
                    ${stack.health === 'degraded' ? ' <i class="fa-solid fa-triangle-exclamation" style="color:var(--warning);"></i>' : ''}
                    ${members ? `<div style="font-size:11.5px; color:var(--text-muted); margin-top:4px;">${members}</div>` : ''}
                </div>`;
            } else {
                stackEl.style.display = 'none';
                stackEl.innerHTML = '';
            }
        }

        // Vicini: chi c'è dall'altra parte del cavo e su quali porte. Fino a ora
        // il pannello non lo diceva, ed è la domanda per cui si apre una mappa.
        const neighEl = document.getElementById('drawerNeighborList');
        if (neighEl) {
            const rows = (cachedTopologyLinks || [])
                .filter(l => l.source === nodeId || l.target === nodeId)
                .map(l => {
                    const mine = l.source === nodeId;
                    const otherId = mine ? l.target : l.source;
                    const other = (cachedTopologyNodes || []).find(n => n.id === otherId);
                    const localPorts = (mine ? l.local_ports : l.remote_ports) || [mine ? l.local_port : l.remote_port];
                    const remotePorts = (mine ? l.remote_ports : l.local_ports) || [mine ? l.remote_port : l.local_port];
                    const fmt = p => (p || []).map(shortIface).filter(Boolean).join('+') || '—';
                    // Same order as the ports below: this device's Po first.
                    const ends = pcEnds(l);
                    const ownPc = mine ? ends.local : ends.remote, peerPc = mine ? ends.remote : ends.local;
                    const pcTag = l.is_portchannel
                        ? `<span class="badge badge-warning" style="font-size:10px;">${escapeHtml(ends.same ? ownPc : `${ownPc} ⇄ ${peerPc}`)}</span>`
                        : (l.kind === 'redundancy_heartbeat'
                            ? '<span class="badge badge-warning" style="font-size:10px;">HA</span>' : '');
                    return `<div class="drawer-list-item" data-node="${attrEsc(otherId)}" role="button" tabindex="0" style="cursor:pointer;">
                        <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:4px;">
                            <strong style="font-size:12.5px;">${escapeHtml((other && other.label) || otherId)}</strong>
                            ${pcTag}
                        </div>
                        <div style="font-size:11.5px; color:var(--text-muted);">
                            <code style="font-size:11px;">${escapeHtml(fmt(localPorts))}</code> ⇄ <code style="font-size:11px;">${escapeHtml(fmt(remotePorts))}</code>
                            ${other && other.id !== other.label ? ` · <span>${escapeHtml(other.id)}</span>` : ''}
                        </div>
                    </div>`;
                });
            const neighCountEl = document.getElementById('drawerNeighborCount');
            if (neighCountEl) neighCountEl.textContent = rows.length ? `(${rows.length})` : '';
            neighEl.innerHTML = rows.length
                ? rows.join('')
                : `<div style="font-size:12px; color:var(--text-muted);">${escapeHtml(tr('topoNoAdjacencyDiscoveredFor'))}</div>`;
        }

        renderDrawerPortChannels(ip, hostname, topNode);
        renderDrawerVlans(ip, topNode, dev);
        // Port-Channel e VLAN non viaggiano con la mappa: si leggono dal report
        // aggregati e dalla configurazione. Finché non arrivano le due sezioni
        // dicevano "nessuno" per apparati che invece ne hanno.
        fillDrawerFromBackend(nodeId, ip, hostname, topNode, dev);

        // Action buttons
        const btnAnalyzer = document.getElementById('drawerBtnAnalyzer');
        if (btnAnalyzer) {
            btnAnalyzer.onclick = () => {
                openPortInAnalyzer(ip, '');
            };
        }
        const btnTriage = document.getElementById('drawerBtnTriage');
        if (btnTriage) {
            btnTriage.onclick = () => {
                switchTab('tab-triage');
            };
        }

        // Richiudi il gruppo: unica via praticabile su touch, dove il doppio
        // click su un membro non è un gesto.
        const btnCollapseGrp = document.getElementById('drawerBtnCollapseGroup');
        if (btnCollapseGrp) {
            const key = layeredGroupOfChild[nodeId];
            btnCollapseGrp.style.display = key ? '' : 'none';
            btnCollapseGrp.onclick = key ? () => { closeTopologyNodeDrawer(); toggleLayeredGroup(layeredGroup, key); } : null;
        }

        // Core by hand, in both views: a third pick replaces the second core.
        const btnCore = document.getElementById('drawerBtnSetCore');
        if (btnCore) {
            const zone = zoneKeyOf(nodeId) || '';
            const cores = rootsOf(layeredGroup)[zone] || [];
            const isCore = cores.includes(nodeId);
            btnCore.querySelector('span').textContent = isCore
                ? (tr('topoClearCore'))
                : (tr('topoSetAsCore'));
            btnCore.onclick = () => {
                closeTopologyNodeDrawer();
                setLayeredRoots(layeredGroup, zone, isCore ? cores.filter(id => id !== nodeId)
                    : cores.length < 2 ? [...cores, nodeId] : [cores[0], nodeId]);
            };
        }

        renderDrawerLevel(nodeId);
        drawer.classList.add('open');
        // Il pannello è un dialogo: il fuoco ci entra, così chi naviga da
        // tastiera legge quello che è appena comparso invece di restare sulla
        // mappa. Alla chiusura il fuoco torna da dove è arrivato.
        const titleEl = document.getElementById('drawerNodeHostname');
        if (titleEl && document.activeElement !== titleEl) titleEl.focus({ preventScroll: true });
    }

    // A neighbour in the panel: go to it (select, light its cables, open its
    // panel); Ctrl+click adds it to the selection instead.
    function goToNeighbor(ev) {
        const row = /** @type {HTMLElement} */ (ev.target).closest('[data-node]');
        if (!row || !networkInstance) return;
        const id = row.getAttribute('data-node');
        if (!networkInstance.body.data.nodes.get(id)) return;   // hidden by a filter
        const ids = (ev.ctrlKey || ev.metaKey) ? [...new Set([...networkInstance.getSelectedNodes(), id])] : [id];
        networkInstance.selectNodes(ids);
        if (getMapView() === 'layered') setLayeredFocus(ids);
        networkInstance.focus(id, { scale: networkInstance.getScale(), animation: { duration: 250 } });
        if (!(ev.ctrlKey || ev.metaKey)) openTopologyNodeDrawer(id);
    }
    document.getElementById('drawerNeighborList')?.addEventListener('click', goToNeighbor);
    document.getElementById('drawerNeighborList')?.addEventListener('keydown', ev => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); goToNeighbor(ev); }
    });

    // Hierarchy view: the open card's level, by name or one step up/down,
    // and back to the automatic one when it was set by hand.
    function renderDrawerLevel(nodeId) {
        const box = document.getElementById('drawerLevelBox');
        if (!box) return;
        const on = getMapView() === 'layered' && !!networkInstance && !!networkInstance.body.data.nodes.get(nodeId);
        box.hidden = !on;
        if (!on) return;
        const nameOf = layeredLevelNamer(), cur = layeredAssigned[nodeId] || 0;
        const last = Math.max(0, ...Object.values(layeredAssigned)) + 1;   // one empty level below the last
        const sel = /** @type {HTMLSelectElement} */ (document.getElementById('drawerLevelSelect'));
        sel.innerHTML = Array.from({ length: last + 1 }, (_, lv) =>
            `<option value="${lv}"${lv === cur ? ' selected' : ''}>${escapeHtml(nameOf(lv))}</option>`).join('');
        /** @type {HTMLButtonElement} */ (document.getElementById('drawerLevelUp')).disabled = cur === 0;
        const manual = nodeId in (layeredLevels[layeredGroup] || {});
        document.getElementById('drawerLevelState').textContent = tr(manual ? 'topoLevelManual' : 'topoLevelAutomatic');
        const auto = document.getElementById('drawerLevelAuto');
        auto.hidden = !manual;
        auto.textContent = '↺ ' + tr('topoLevelAuto');
    }
    function moveDrawerLevel(to) {
        const id = currentSelectedNodeId;
        if (!id) return;
        moveLayeredLevels([id], to).then(() => renderDrawerLevel(id));
    }
    document.getElementById('drawerLevelUp')?.addEventListener('click', () => moveDrawerLevel(id => (layeredAssigned[id] || 0) - 1));
    document.getElementById('drawerLevelDown')?.addEventListener('click', () => moveDrawerLevel(id => (layeredAssigned[id] || 0) + 1));
    document.getElementById('drawerLevelAuto')?.addEventListener('click', () => moveDrawerLevel(() => null));
    document.getElementById('drawerLevelSelect')?.addEventListener('change', ev => {
        const lv = +(/** @type {HTMLSelectElement} */ (ev.target)).value;
        moveDrawerLevel(() => lv);
    });

    function closeTopologyNodeDrawer() {
        const drawer = document.getElementById('topologyNodeDrawer');
        if (drawer) drawer.classList.remove('open');
        currentSelectedNodeId = null;
    }

    document.getElementById('btnCloseNodeDrawer')?.addEventListener('click', closeTopologyNodeDrawer);

    // ===== Tastiera sulla mappa =====
    // Vis.js disegna su canvas: senza questi tasti un apparato si può scegliere
    // solo col mouse, e il pannello resta irraggiungibile. Frecce = nodo
    // precedente/successivo, Invio = apri, Esc = chiudi.
    function focusMapNode(step) {
        if (!networkInstance) return;
        const ids = lastRenderedNodeIds;
        if (!ids.length) return;
        const cur = ids.indexOf(currentSelectedNodeId);
        const next = ids[(cur + step + ids.length) % ids.length];
        networkInstance.selectNodes([next]);
        networkInstance.focus(next, { scale: networkInstance.getScale(), animation: false });
        openTopologyNodeDrawer(next);
    }
    document.getElementById('networkGraphContainer')?.addEventListener('keydown', ev => {
        if (ev.key === 'Escape' && layeredFocus.size && networkInstance) {
            networkInstance.unselectAll();
            setLayeredFocus([]);
            return;
        }
        // Hierarchy view: Alt+Up/Down moves the selected cards one level.
        if (ev.altKey && (ev.key === 'ArrowUp' || ev.key === 'ArrowDown')) {
            const ids = getMapView() === 'layered' && networkInstance ? networkInstance.getSelectedNodes() : [];
            if (!ids.length) return;
            ev.preventDefault();
            const d = ev.key === 'ArrowUp' ? -1 : 1;
            moveLayeredLevels(ids, id => (layeredAssigned[id] || 0) + d);
            return;
        }
        if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') { ev.preventDefault(); focusMapNode(1); }
        else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') { ev.preventDefault(); focusMapNode(-1); }
        else if (ev.key === 'Enter' && currentSelectedNodeId) { ev.preventDefault(); openTopologyNodeDrawer(currentSelectedNodeId); }
    });
    document.getElementById('topologyNodeDrawer')?.addEventListener('keydown', ev => {
        if (ev.key !== 'Escape') return;
        closeTopologyNodeDrawer();
        document.getElementById('networkGraphContainer')?.focus({ preventScroll: true });
    });

    // Separazione AABB dei riquadri dopo un trascinamento: il nodo mosso viene
    // spinto fuori da ogni riquadro intersecato lungo l'asse di minima
    // penetrazione, iterando finché non restano sovrapposizioni.
    function resolveNodeOverlaps(movedIds) {
        if (!networkInstance) return;
        const margin = 14;
        const allIds = networkInstance.body.data.nodes.getIds();
        for (let iter = 0; iter < 15; iter++) {
            let pushed = false;
            movedIds.forEach(id => {
                let bb; try { bb = networkInstance.getBoundingBox(id); } catch (e) { return; }
                let pos = networkInstance.getPosition(id);
                allIds.forEach(oid => {
                    if (oid === id || movedIds.includes(oid) && oid < id) return;
                    let ob; try { ob = networkInstance.getBoundingBox(oid); } catch (e) { return; }
                    const overlapX = Math.min(bb.right, ob.right) - Math.max(bb.left, ob.left) + margin;
                    const overlapY = Math.min(bb.bottom, ob.bottom) - Math.max(bb.top, ob.top) + margin;
                    if (overlapX <= 0 || overlapY <= 0) return;
                    const op = networkInstance.getPosition(oid);
                    if (overlapX < overlapY) {
                        const dir = pos.x >= op.x ? 1 : -1;
                        networkInstance.moveNode(id, pos.x + dir * overlapX, pos.y);
                    } else {
                        const dir = pos.y >= op.y ? 1 : -1;
                        networkInstance.moveNode(id, pos.x, pos.y + dir * overlapY);
                    }
                    pushed = true;
                    bb = networkInstance.getBoundingBox(id);
                    pos = networkInstance.getPosition(id);
                });
            });
            if (!pushed) break;
        }
        // moveNode() qui è un salto diretto (nessuna fisica coinvolta): ribadiamo
        // comunque physics disattivata per difesa, nel caso una regressione futura
        // la riattivasse durante il drag (Fix A: la mappa non deve mai tornare ad
        // animarsi da sola dopo la stabilizzazione iniziale).
        networkInstance.setOptions({ physics: { enabled: false } });
        networkInstance.redraw();
    }

    // Schema view layout, run once the boxes have their real size: one row
    // per level, each box under the mean x of its neighbours in the rows
    // above, never closer than SCHEMA_GAP to the next one. The space between
    // two rows grows with the cables crossing it, so their runs get tracks.
    // ponytail: one top-down barycentre pass, like the hierarchy view's.
    const SCHEMA_GAP = 70;
    // "Column" AP mode. COL_SIDE: switch edge to spine; BRANCH: spine to AP,
    // room for the port name; COL_GAP: between two APs.
    const COL_GAP = 6, COL_SIDE = 10, BRANCH = 50;
    function schemaColumnsNow() {
        const ds = networkInstance.body.data.nodes;
        return schemaLeafColumns(minimalOverlayData.bundles || [], id => ((ds.get(id) || {}).nodeDataVal || {}).device_type, GROUPABLE_TYPES);
    }
    // Set when "Column" is chosen: after the redraw each switch's APs move
    // beside it, where it is now. Nothing else moves.
    let schemaPlaceColumns = false;
    function placeSchemaColumns() {
        if (!networkInstance || !minimalOverlayData || schemaLadderActive()) return;
        const bb = id => { try { return networkInstance.getBoundingBox(id); } catch (e) { return null; } };
        Object.entries(schemaColumnsNow()).forEach(([p, ls]) => {
            const pb = bb(p);
            if (!pb) return;
            let y = pb.top;
            ls.forEach(id => {
                const b = bb(id);
                if (!b) return;
                networkInstance.moveNode(id, pb.right + COL_SIDE + BRANCH + (b.right - b.left) / 2, y + (b.bottom - b.top) / 2);
                y += b.bottom - b.top + COL_GAP;
            });
        });
        saveSchemaPositions();
        networkInstance.redraw();
    }
    const SCHEMA_WRAP_MIN = 8;   // rows longer than this wrap when "Wrap rows" is on
    // view: the zoom and position to keep; without it the new layout is fitted.
    function packSchemaRows(view = null) {
        if (!networkInstance) return;
        const wrap = schemaWraps();
        const ds = networkInstance.body.data.nodes;
        // One block of rows per location, blocks side by side: packed as one
        // set of rows, two sites' boxes interleaved and their zones overlapped.
        const zoneOf = nd => topoZone(nd.nodeDataVal || { id: nd.id }).key;
        const box = {}, zones = {};
        ds.forEach(nd => {
            const b = networkInstance.getBoundingBox(nd.id);
            box[nd.id] = { w: b.right - b.left, h: b.bottom - b.top };
            const rows = zones[zoneOf(nd)] || (zones[zoneOf(nd)] = {});
            (rows[nd.schemaLevel] || (rows[nd.schemaLevel] = [])).push(nd);
        });
        const adj = {}, wires = {}, same = {};
        (minimalOverlayData ? minimalOverlayData.bundles : []).forEach(b => {
            const la = ds.get(b.from), lb = ds.get(b.to);
            if (!la || !lb || zoneOf(la) !== zoneOf(lb)) return;
            (adj[b.from] || (adj[b.from] = [])).push(b.to);
            (adj[b.to] || (adj[b.to] = [])).push(b.from);
            const top = Math.min(la.schemaLevel, lb.schemaLevel);
            if (la.schemaLevel !== lb.schemaLevel) wires[top] = (wires[top] || 0) + b.members.length;
            else same[top] = (same[top] || 0) + b.members.length;
        });
        // "Column" AP mode: a switch's single-homed APs leave the rows and
        // stand in a column beside it, on its right. Under it they sat where
        // the switch's own cables leave and were cut through. The switch grows
        // as tall as its column and counts as wide as switch + column, so
        // nothing hangs below it and its row keeps the rest clear.
        const cols = schemaApMode() === 'column' && minimalOverlayData && !schemaLadderActive() ? schemaColumnsNow() : {};
        const col = {};
        Object.entries(cols).forEach(([parent, leaves]) => {
            if (!box[parent] || leaves.some(id => !box[id])) return;
            leaves.forEach(id => {
                const nd = ds.get(id), rows = zones[zoneOf(nd)];
                rows[nd.schemaLevel] = rows[nd.schemaLevel].filter(x => x.id !== id);
            });
            col[parent] = { leaves, w: COL_SIDE + BRANCH + Math.max(...leaves.map(id => box[id].w)),
                            h: leaves.reduce((t, id) => t + box[id].h, 0) + COL_GAP * (leaves.length - 1) };
        });
        // Ladder: its devices leave the rows; placed after the other sites.
        const lad = schemaLadderActive();
        const ladIds = new Set();
        if (lad && [lad.A, lad.B].every(id => box[id])) {
            [lad.A, lad.B, ...lad.upstream, ...lad.members.map(m => m.id), ...[].concat(...Object.values(lad.leaves)),
             ...(lad.segCols || []).flatMap(segColIds)]
                .forEach(id => { if (box[id]) ladIds.add(id); });
            Object.values(zones).forEach(rows => Object.keys(rows).forEach(lv => {
                rows[lv] = rows[lv].filter(nd => !ladIds.has(nd.id));
            }));
        }
        // Room a box takes in its row: switch + its AP column; the unit's
        // centre sits unitOff(id) right of the switch centre.
        const ew = id => box[id].w + (col[id] ? col[id].w : 0);
        const eh = id => col[id] ? Math.max(box[id].h, col[id].h) : box[id].h;
        const unitOff = id => col[id] ? col[id].w / 2 : 0;
        const pos = {};
        let base = 0;
        Object.keys(zones).sort().forEach(zk => {
        const rows = zones[zk];
        let top = 0;
        Object.keys(rows).map(Number).sort((a, b) => a - b).forEach(lv => {
            if (!rows[lv].length) return;   // a row of APs all moved into columns
            // Room above the row for cables between its own boxes that run over it.
            if (same[lv]) top += 20 + 8 * same[lv];
            const want = nd => {
                const xs = (adj[nd.id] || []).filter(id => pos[id]).map(id => pos[id].x);
                return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null;
            };
            // An AI layout fixes the order inside the row; packing keeps it.
            const row = rows[lv].map(nd => ({ nd, w: want(nd) }))
                .sort(schemaAiOrder
                    ? (a, b) => (schemaAiOrder[a.nd.id] ?? 1e9) - (schemaAiOrder[b.nd.id] ?? 1e9)
                    : (a, b) => ((a.w ?? Infinity) - (b.w ?? Infinity)) || String(a.nd.id).localeCompare(String(b.nd.id)));
            // "Wrap rows": a long row splits into two staggered sub-rows,
            // centred under the mean of what it hangs from.
            // Small leaf boxes (APs) are never zigzagged: they stay packed under their switch.
            if (wrap && row.length > SCHEMA_WRAP_MIN && !row.some(r => r.nd._compact)) {
                const z = zigzagRow(row.map(r => ew(r.nd.id)), SCHEMA_GAP);
                const maxW = Math.max(...row.map(r => ew(r.nd.id)));
                const maxH = Math.max(...row.map(r => eh(r.nd.id)));
                const blockW = z[z.length - 1].x + maxW / 2;
                const ws = row.filter(r => r.w !== null).map(r => r.w);
                const left = ws.length ? ws.reduce((a, b) => a + b, 0) / ws.length - blockW / 2 : base;
                row.forEach((r, i) => {
                    pos[r.nd.id] = { x: left + z[i].x - unitOff(r.nd.id), y: top + z[i].sub * (maxH + 60) + eh(r.nd.id) / 2 };
                });
                top += 2 * maxH + 60 + 120 + 8 * (wires[lv] || 0);
                return;
            }
            let right = -Infinity, prevCompact = false;
            row.forEach(r => {
                const bw = ew(r.nd.id);
                // Two small leaf boxes side by side (APs of one switch) sit close.
                const gap = prevCompact && r.nd._compact ? 16 : SCHEMA_GAP;
                const want = r.w === null ? null : r.w + unitOff(r.nd.id);
                const x = Math.max(want ?? (right === -Infinity ? base + bw / 2 : right + gap + bw / 2), right + gap + bw / 2);
                pos[r.nd.id] = { x: x - unitOff(r.nd.id), y: top + eh(r.nd.id) / 2 };
                right = x + bw / 2;
                prevCompact = !!r.nd._compact;
            });
            // Pushed right by the packing: slide the row back so it stays
            // centred under what it hangs from.
            const off = row.filter(r => r.w !== null).map(r => pos[r.nd.id].x - r.w);
            const shift = off.length ? off.reduce((a, b) => a + b, 0) / off.length : 0;
            row.forEach(r => { pos[r.nd.id].x -= shift; });
            top += Math.max(...row.map(r => eh(r.nd.id))) + 120 + 8 * (wires[lv] || 0);
        });
        // Rows were centred under their parents: shift the block so its left
        // edge starts where the previous site ended, then leave a gap.
        const ids = [].concat(...Object.values(rows)).map(nd => nd.id);
        if (!ids.length) return;   // every box of the site went into the ladder
        const left = Math.min(...ids.map(id => pos[id].x - box[id].w / 2));
        ids.forEach(id => { pos[id].x += base - left; });
        base = Math.max(...ids.map(id => pos[id].x - box[id].w / 2 + ew(id))) + SCHEMA_GAP * 4;
        });
        // Unpack the columns beside their switch, the first AP level with its top.
        const grow = [];
        Object.entries(col).forEach(([parent, c]) => {
            const p = pos[parent];
            if (!p) return;
            const x0 = p.x + box[parent].w / 2 + COL_SIDE + BRANCH;
            let y = p.y - eh(parent) / 2;
            c.leaves.forEach(id => {
                pos[id] = { x: x0 + box[id].w / 2, y: y + box[id].h / 2 };
                y += box[id].h + COL_GAP;
            });
            if (c.h > box[parent].h) grow.push({ id: parent, heightConstraint: { minimum: Math.ceil(c.h) } });
        });
        if (grow.length) ds.update(grow);
        if (ladIds.size) Object.assign(pos, hLadderMode() ? hLadderPositions(lad, box, base, schemaLayout() === 'hladder-below')
                                                          : ladderPositions(lad, box, base));
        Object.entries(pos).forEach(([id, p]) => networkInstance.moveNode(id, p.x, p.y));
        saveSchemaPositions();
        if (view) networkInstance.moveTo({ ...view, animation: false });
        else setTimeout(() => networkInstance && fitMap(1), 50);
    }

    // Draws the ladder's own cables (see drawMinimalOverlay) and returns the
    // bundles it did not draw.
    function drawLadderCables(ctx, lad, bundles, box, styleFor, labelMode) {
        const member = {}, leafParent = {}, kidsOf = {};
        lad.members.forEach(m => {
            member[m.id] = m;
            if (m.parent) (kidsOf[m.parent] || (kidsOf[m.parent] = [])).push(m.id);
        });
        Object.entries(lad.leaves).forEach(([p, ls]) => ls.forEach(l => { leafParent[l] = p; }));
        const core = id => id === lad.A || id === lad.B;
        const pairOf = (b, test) => test(b.from, b.to) ? [b.from, b.to] : test(b.to, b.from) ? [b.to, b.from] : null;
        const isCore = (p, q) => core(p) && !!member[q];
        const isTree = (p, q) => !!member[q] && member[q].parent === p;
        const isLeaf = (p, q) => leafParent[q] === p;
        const mine = bundles.filter(b => b.type !== 'keepalive' && (pairOf(b, isCore) || pairOf(b, isTree) || pairOf(b, isLeaf))
            && box(b.from) && box(b.to));
        const port = (b, id, mm) => (b.from === id ? mm.local : mm.remote) || '';
        const showLbl = b => visioConnectorSink || schemaPortLabelVisible(labelMode, b, schemaFocusId);
        const coreNear = schemaPref('schemaCorePortNear', '0') === '1';
        const verts = [];   // [x, y1, y2] trunks and buses: horizontal runs hop over them
        const paths = [];   // { pts, b, thin }
        const labels = [];  // { t, x, y, align, rot }
        const conns = [];   // Visio: each cable whole, box to box, glued at both ends
        const pcs = [];     // Port-channels to a core: their lanes and ends, for the brackets
        const coreCps = {}; // core -> its vertical port names

        // Core lanes, assigned top to bottom so they never cross each other.
        [lad.A, lad.B].filter(Boolean).forEach(c => {
            const cb = box(c), left = c === lad.A, ends = [];
            coreCps[c] = [];
            mine.forEach(b => {
                const pq = pairOf(b, isCore);
                if (!pq || pq[0] !== c) return;
                const id = pq[1], m = member[id], bb = box(id), n = b.members.length;
                b.members.forEach((mm, k) => {
                    // Under a parent, A comes in above the trunk's branch.
                    const y = m.depth && left ? bb.top + 11 + k * LADDER_PAR : (bb.top + bb.bottom) / 2 + (k - (n - 1) / 2) * LADDER_PAR;
                    ends.push({ b, id, bb, y, cp: port(b, c, mm), mp: port(b, id, mm) });
                });
            });
            ends.sort((p, q) => p.y - q.y);
            const step = ends.length > 1 ? Math.min(LADDER_LANE, (cb.right - cb.left - 28) / (ends.length - 1)) : 0;
            ends.forEach((e, i) => {
                const x = left ? cb.right - 14 - i * step : cb.left + 14 + i * step;
                const ex = left ? e.bb.left : e.bb.right;
                paths.push({ b: e.b, pts: [[x, cb.bottom], [x, e.y], [ex, e.y]] });
                conns.push({ b: e.b, from: c, to: e.id, pts: [[x, cb.bottom], [x, e.y], [ex, e.y]] });
                if (!showLbl(e.b)) return;
                // Inside the core, reading upward along its lane.
                if (e.cp) { labels.push({ t: e.cp, x: x + 2, y: cb.bottom - 4, rot: true, blk: accessPort(c, e.cp) }); coreCps[c].push(e.cp); }
                const tags = pcEndTags(e.b);
                if (tags.from || tags.to) {
                    let g = pcs.find(p => p.b === e.b && p.core === c);
                    if (!g) pcs.push(g = { core: c, cb, left, b: e.b, ex, xs: [], ys: [], mps: [],
                                           cname: e.b.from === c ? tags.from : tags.to, mname: e.b.from === c ? tags.to : tags.from });
                    g.xs.push(x); g.ys.push(e.y); g.mps.push(e.mp);
                }
                // Under the cable: parallel cables stack their names, none sits on a cable.
                if (e.mp) labels.push({ t: e.mp, x: left ? ex + 5 : ex - 5, y: e.y + 2, align: left ? 'left' : 'right', under: true, blk: accessPort(e.id, e.mp) });
                // Optional: the core port again on the cable, just outside the switch.
                if (e.cp && coreNear) labels.push({ t: e.cp, x: left ? ex - 8 : ex + 8, y: e.y + 2, align: left ? 'right' : 'left', under: true });
            });
        });
        const ownEnd = ladderOwnEnd;
        // Devices under a column device: a trunk down the parent's left edge.
        // Each port inside its own box: the parent's where the trunk leaves
        // it, the child's under the branch that enters it.
        Object.entries(kidsOf).forEach(([p, ks]) => {
            const pb = box(p);
            if (!pb) return;
            const tx = pb.left + 16;
            // An only child in line under its parent (a zone's chain): one
            // drop from box to box, each port inside its own box by the cable.
            const k0 = ks.length === 1 && member[ks[0]].depth === (member[p] ? member[p].depth : -1) ? ks[0] : null;
            if (k0 && box(k0)) {
                const kb = box(k0), b = mine.find(x => { const pq = pairOf(x, isTree); return pq && pq[0] === p && pq[1] === k0; });
                paths.push({ b, pts: [[tx, pb.bottom], [tx, kb.top]] });
                conns.push({ b, from: p, to: k0, pts: [[tx, pb.bottom], [tx, kb.top]] });
                if (!b || !showLbl(b)) return;
                const pt = ownEnd(b, p), kt = ownEnd(b, k0);
                if (pt) labels.push({ t: pt, x: tx + 4, y: pb.bottom - 3, align: 'left', blk: endAccess(b, p) });
                if (kt) labels.push({ t: kt, x: tx + 4, y: kb.top + 3, align: 'left', under: true, blk: endAccess(b, k0) });
                return;
            }
            // One cable per child, each on its own lane out of the parent's
            // bottom: the top child on the lane nearest the children, so
            // none cross. The parent's port reads upward along its lane.
            // Lanes clear of the children's left edge (40 in), so a cable
            // into a child hops them visibly.
            const step = ks.length > 1 ? Math.min(12, 28 / (ks.length - 1)) : 0;
            ks.forEach((k, j) => {
                const kb = box(k), b = mine.find(x => { const pq = pairOf(x, isTree); return pq && pq[0] === p && pq[1] === k; });
                if (!kb) return;
                const x = ks.length === 1 ? pb.left + 16 : pb.left + 30 - j * step, y = (kb.top + kb.bottom) / 2;
                verts.push([x, pb.bottom, y]);
                paths.push({ b, pts: [[x, pb.bottom], [x, y], [kb.left, y]] });
                conns.push({ b, from: p, to: k, pts: [[x, pb.bottom], [x, y], [kb.left, y]] });
                if (!b || !showLbl(b)) return;
                const kt = ownEnd(b, k), pt = ownEnd(b, p);
                if (kt) labels.push({ t: kt, x: kb.left + 5, y: y + 2, align: 'left', under: true, blk: endAccess(b, k) });
                if (pt) labels.push({ t: pt, x: x + 2, y: pb.bottom - 4, rot: true, blk: endAccess(b, p) });
            });
        });
        // Leaves (APs...), each on its own cable, as in the row view.
        // 'rows': under the switch, straight down from its bottom edge, the
        //   switch port inside the switch above the cable.
        // 'col' (too many to fit): one column, each cable on its own lane from
        //   the switch's bottom edge into the leaf's left side, nearest lane for
        //   the top leaf so none cross; the port under the cable, before the leaf.
        // Drawn from where the boxes are, never recomputed: two computations
        // that disagreed put the trunk on the leaves' edge.
        Object.entries(lad.leaves).forEach(([p, ls]) => {
            const pb = box(p), lbs = ls.map(id => Object.assign({ id }, box(id))).filter(lb => lb.right !== undefined);
            if (!pb || !lbs.length) return;
            const col = (lad.leafMode || {})[p] === 'col';
            lbs.sort((a, c) => a.top - c.top).forEach((lb, k) => {
                const b = mine.find(x => { const pq = pairOf(x, isLeaf); return pq && pq[0] === p && pq[1] === lb.id; }) || null;
                const t = b && showLbl(b) ? port(b, p, b.members[0] || {}) : '';
                const cx = (lb.left + lb.right) / 2, cy = (lb.top + lb.bottom) / 2;
                const pts = col ? [[lb.left - LADDER_BRANCH - 12 - k * LADDER_LEAF_LANE, pb.bottom], [lb.left - LADDER_BRANCH - 12 - k * LADDER_LEAF_LANE, cy], [lb.left, cy]]
                                : [[cx, pb.bottom], [cx, lb.top]];
                paths.push({ b, pts });
                conns.push({ b, from: p, to: lb.id, pts });
                const blk = accessPort(p, t);
                if (t) labels.push(col ? { t, x: lb.left - 4, y: cy + 2, align: 'right', under: true, blk }
                                       : { t, x: cx, y: pb.bottom - 3, align: 'center', blk });
            });
        });

        ctx.save();
        ctx.lineCap = 'butt';
        if (visioConnectorSink) conns.forEach(c => {
            const st = c.b ? styleFor(c.b) : { color: linkColor('link'), lw: c.thin ? 1 : 1.4, dash: null };
            visioConnectorSink.push({ from: c.from, to: c.to, points: c.pts, color: visioColor(st.color).hex, width: st.lw, dash: !!st.dash });
        });
        (visioConnectorSink ? [] : paths).forEach(pth => {
            const st = pth.b ? styleFor(pth.b) : { color: linkColor('link'), lw: 1.4, dash: null };
            ctx.strokeStyle = st.color;
            ctx.lineWidth = pth.thin ? 1 : st.lw;
            ctx.setLineDash(st.dash || []);
            ctx.globalAlpha = pth.b && !visioConnectorSink && schemaDimmed(pth.b, pillKey(pth.b), hoverBundleKey, schemaFocusId) ? 0.18 : 1;
            ctx.beginPath();
            ctx.moveTo(pth.pts[0][0], pth.pts[0][1]);
            for (let k = 1; k < pth.pts.length; k++) {
                const [x1, y1] = pth.pts[k - 1], [x2, y2] = pth.pts[k];
                if (y1 === y2) {
                    const dir = Math.sign(x2 - x1) || 1, lo = Math.min(x1, x2), hi = Math.max(x1, x2);
                    verts.filter(v => v[0] > lo + 6 && v[0] < hi - 6 && y1 > v[1] + 1 && y1 < v[2] - 1)
                        .map(v => v[0]).sort((a, c) => dir * (a - c))
                        .forEach(hx => { ctx.lineTo(hx - dir * 5, y1); ctx.arc(hx, y1, 5, dir > 0 ? Math.PI : 0, dir > 0 ? 0 : Math.PI, dir < 0); });
                }
                ctx.lineTo(x2, y2);
            }
            ctx.stroke();
            if (pth.b) edgeHitSegs.push({ key: pillKey(pth.b), segs: pth.pts.slice(0, -1).map((p, k) => [p[0], p[1], pth.pts[k + 1][0], pth.pts[k + 1][1]]) });
        });
        ctx.setLineDash([]);
        ctx.globalAlpha = 1;
        ctx.font = '9px Arial, Helvetica, sans-serif';
        ctx.fillStyle = '#334155';
        labels.forEach(l => {
            if (l.rot) {
                ctx.save();
                ctx.translate(l.x, l.y);
                ctx.rotate(-Math.PI / 2);
                ctx.textAlign = 'left'; ctx.textBaseline = 'top';
                fillPortText(ctx, l.t, 0, 0, l.blk);
                ctx.restore();
                return;
            }
            ctx.textAlign = l.align; ctx.textBaseline = l.under ? 'top' : 'bottom';
            fillPortText(ctx, l.t, l.x, l.y, l.blk);
        });
        // Port-channel name at both ends, as in the row view. In the core: a
        // bracket over its lanes, above every vertical port name, the name on
        // it; names that would touch go one step higher. On the switch: a
        // bracket closing its stacked port names, the name beside it.
        ctx.lineWidth = 1;
        [lad.A, lad.B].filter(Boolean).forEach(c => {
            const gs = pcs.filter(g => g.core === c).sort((p, q) => Math.min(...p.xs) - Math.min(...q.xs));
            if (!gs.length) return;
            const cb = gs[0].cb;
            ctx.font = '9px Arial, Helvetica, sans-serif';
            const yb = cb.bottom - 4 - Math.max(0, ...coreCps[c].map(t => ctx.measureText(t).width)) - 4;
            ctx.font = 'bold 10px Arial, Helvetica, sans-serif';
            ctx.textAlign = 'center'; ctx.textBaseline = 'bottom';
            const placed = [];   // [level, x0, x1]
            gs.forEach(g => {
                const xa = Math.min(...g.xs) + 1, xb = Math.max(...g.xs) + 12, w = ctx.measureText(g.cname).width;
                const cx = Math.min(Math.max((xa + xb) / 2, cb.left + 2 + w / 2), cb.right - 2 - w / 2);
                const x0 = cx - w / 2 - 3, x1 = cx + w / 2 + 3;
                let lv = 0;
                while (placed.some(p => p[0] === lv && p[1] < x1 && x0 < p[2])) lv++;
                placed.push([lv, x0, x1]);
                ctx.strokeStyle = ctx.fillStyle = styleFor(g.b).color;
                ctx.beginPath();
                ctx.moveTo(xa, yb + 4); ctx.lineTo(xa, yb); ctx.lineTo(xb, yb); ctx.lineTo(xb, yb + 4);
                ctx.stroke();
                ctx.fillText(g.cname, cx, yb - 2 - lv * LADDER_PO_STEP);
            });
        });
        pcs.forEach(g => {
            ctx.font = '9px Arial, Helvetica, sans-serif';
            const d = g.left ? 1 : -1, mw = Math.max(0, ...g.mps.map(t => ctx.measureText(t || '').width));
            const bx = g.ex + d * (5 + mw + 4), y0 = Math.min(...g.ys) + 1, y1 = Math.max(...g.ys) + 12;
            ctx.strokeStyle = ctx.fillStyle = styleFor(g.b).color;
            ctx.beginPath();
            ctx.moveTo(bx - d * 4, y0); ctx.lineTo(bx, y0); ctx.lineTo(bx, y1); ctx.lineTo(bx - d * 4, y1);
            ctx.stroke();
            ctx.font = 'bold 10px Arial, Helvetica, sans-serif';
            ctx.textAlign = g.left ? 'left' : 'right'; ctx.textBaseline = 'middle';
            ctx.fillText(g.mname, bx + d * 4, (y0 + y1) / 2);
        });
        ctx.restore();
        return bundles.filter(b => !mine.includes(b));
    }

    /** Orthogonal route from box a to box b that crosses no other box:
     *  out of a's side, along a free vertical lane (one bend pair), or two
     *  lanes joined by a free horizontal run. Lanes already taken by other
     *  routes (taken.v / taken.h: [pos, from, to]) are not shared. Cheapest
     *  route wins: length plus a cost per bend. ya / yb: where it leaves and
     *  enters (the box centre, nudged for a second cable on the same box).
     *  sa / sb: how far out of a / b the route runs before its first bend
     *  (room for the port name). Returns the points, or null when every
     *  candidate is blocked. */
    function segRoute(a, b, ya, yb, others, taken, sa = 0, sb = 0) {
        const pad = 4;
        const hitH = (y, x1, x2) => others.some(o => y > o.top - pad && y < o.bottom + pad && Math.max(x1, x2) > o.left - pad && Math.min(x1, x2) < o.right + pad)
            || taken.h.some(([ty, t1, t2]) => Math.abs(ty - y) < 6 && Math.max(x1, x2) > Math.min(t1, t2) && Math.min(x1, x2) < Math.max(t1, t2));
        const hitV = (x, y1, y2) => others.some(o => x > o.left - pad && x < o.right + pad && Math.max(y1, y2) > o.top - pad && Math.min(y1, y2) < o.bottom + pad)
            || taken.v.some(([tx, t1, t2]) => Math.abs(tx - x) < 6 && Math.max(y1, y2) > Math.min(t1, t2) && Math.min(y1, y2) < Math.max(t1, t2));
        // The edge a route leaves box q from, towards lane x (null: x is over the box).
        const edge = (q, x, s = 0) => x >= q.right + Math.max(10, s) ? q.right : x <= q.left - Math.max(10, s) ? q.left : null;
        const all = [a, b, ...others];
        const xs = new Set([(a.right + b.left) / 2, (b.right + a.left) / 2]);
        all.forEach(o => { for (let k = 0; k < 4; k++) { xs.add(o.left - 16 - 10 * k); xs.add(o.right + 16 + 10 * k); } });
        [[a, sa], [b, sb]].forEach(([o, s]) => { for (let k = 0; k < 4; k++) { xs.add(o.left - s - 6 - 10 * k); xs.add(o.right + s + 6 + 10 * k); } });
        const ys = new Set();
        all.forEach(o => { for (let k = 0; k < 4; k++) { ys.add(o.top - 16 - 10 * k); ys.add(o.bottom + 16 + 10 * k); } });
        let best = null, cost = Infinity;
        const consider = (pts, bends) => {
            let len = 0;
            for (let i = 1; i < pts.length; i++) len += Math.abs(pts[i][0] - pts[i - 1][0]) + Math.abs(pts[i][1] - pts[i - 1][1]);
            if (len + bends * 40 < cost) { cost = len + bends * 40; best = pts; }
        };
        // One lane: a -> x -> b.
        xs.forEach(x => {
            const ea = edge(a, x, sa), eb = edge(b, x, sb);
            if (ea === null || eb === null || hitH(ya, ea, x) || hitV(x, ya, yb) || hitH(yb, x, eb)) return;
            consider(ya === yb ? [[ea, ya], [eb, yb]] : [[ea, ya], [x, ya], [x, yb], [eb, yb]], ya === yb ? 0 : 2);
        });
        // Two lanes and a run between: a -> x1, down/up to y, across to x2, to b.
        const near = (q, y0, s) => [...xs].filter(x => edge(q, x, s) !== null && Math.abs(x - (x > q.right ? q.right : q.left)) <= 60 + s && !hitH(y0, edge(q, x, s), x));
        const xa = near(a, ya, sa), xb = near(b, yb, sb);
        ys.forEach(y => xa.forEach(x1 => {
            if (hitV(x1, ya, y)) return;
            xb.forEach(x2 => {
                if (hitH(y, x1, x2) || hitV(x2, y, yb)) return;
                consider([[edge(a, x1), ya], [x1, ya], [x1, y], [x2, y], [x2, yb], [edge(b, x2), yb]], 4);
            });
        }));
        return best;
    }

    // Ladder with segments: every cable touching a segment column (core to
    // gateway, the ring inside, a finding) is routed round the boxes with
    // segRoute; the general router cut straight through the column's boxes.
    // Returns the bundles it did not draw.
    const segRouteMemo = new Map();
    function drawSegmentCables(ctx, lad, bundles, box, styleFor, labelMode, extra) {
        const inCol = new Set([...(lad.segCols || []).flatMap(segColIds), ...(extra || [])]);
        const mine = bundles.filter(b => b.type !== 'keepalive' && (inCol.has(b.from) || inCol.has(b.to)) && box(b.from) && box(b.to));
        if (!mine.length) return bundles;
        const ids = networkInstance.body.data.nodes.getIds();
        const boxes = {};
        ids.forEach(id => { const r = box(id); if (r) boxes[id] = r; });
        const showLbl = b => visioConnectorSink || schemaPortLabelVisible(labelMode, b, schemaFocusId);
        // Room out of each box before a cable may turn: its longest port
        // name, so no other cable's lane runs over a name.
        const stub = {};
        ctx.save();
        ctx.font = '9px Arial, Helvetica, sans-serif';
        mine.forEach(b => [b.from, b.to].forEach(id => {
            const t = showLbl(b) ? ladderOwnEnd(b, id) : '';
            stub[id] = Math.max(stub[id] || 0, t ? Math.ceil(ctx.measureText(t).width) + 10 : 0);
        }));
        ctx.restore();
        // Routes depend only on where the boxes are: computed again when one moves.
        const sig = ids.map(id => boxes[id] ? `${id}:${Math.round(boxes[id].left)},${Math.round(boxes[id].top)},${Math.round(boxes[id].right)},${Math.round(boxes[id].bottom)}` : '').join('|')
            + '#' + mine.map(pillKey).join('|') + '#' + JSON.stringify(stub);
        let routes = segRouteMemo.get('r');
        if (segRouteMemo.get('sig') !== sig) {
            const taken = { v: [], h: [] }, used = {};
            // On a site core the middle of each side belongs to the link
            // between the cores (it enters mid-side): start past its cables.
            const peer = bundles.filter(x => x.type !== 'keepalive' && [lad.A, lad.B].includes(x.from) && [lad.A, lad.B].includes(x.to))
                .reduce((t, x) => t + x.members.length, 0);
            const band = peer ? (peer - 1) * 5.5 + 18 : 0;
            // On a box of a ladder column the middle of each side belongs to
            // the ladder's own cables (core lanes, the branch from its parent).
            const own = new Set(), coreN = {};
            const networkBundlesOf = (id, L) => (minimalOverlayData && minimalOverlayData.bundles || [])
                .filter(x => (x.from === id && [L.A, L.B].includes(x.to)) || (x.to === id && [L.A, L.B].includes(x.from)))
                .map(x => x.members.length);
            [lad, ...(lad.segCols || []).map(c => (hLadderMode() ? hZone(c) : c.ladder)).filter(Boolean)].forEach(L => {
                (hLadderMode() ? hRow(L) : L.members).forEach(m => {
                    own.add(m.id);
                    coreN[m.id] = Math.max(0, ...networkBundlesOf(m.id, L));
                });
            });
            const slot = id => {
                const k = used[id] = (used[id] || 0) + 1;
                const base = (id === lad.A || id === lad.B) ? band
                    : own.has(id) ? Math.max(0, (coreN[id] || 1) - 1) * LADDER_PAR / 2 + 16 : 0;
                if (!base) return (k % 2 ? 1 : -1) * Math.floor(k / 2) * 12;
                return (k % 2 ? 1 : -1) * (base + Math.floor((k - 1) / 2) * 12);
            };
            // Shortest first: they get the lanes nearest the boxes.
            const order = mine.slice().sort((p, q) => {
                const d = b => { const s = boxes[b.from], t = boxes[b.to]; return Math.abs((s.left + s.right) - (t.left + t.right)) + Math.abs((s.top + s.bottom) - (t.top + t.bottom)); };
                return d(p) - d(q);
            });
            routes = new Map();
            order.forEach(b => {
                const a = boxes[b.from], c = boxes[b.to];
                const ya = (a.top + a.bottom) / 2 + slot(b.from), yb = (c.top + c.bottom) / 2 + slot(b.to);
                const others = ids.filter(id => id !== b.from && id !== b.to && boxes[id]).map(id => boxes[id]);
                // Room for the port names when there is any; boxes a row's
                // gap apart have none, and a route without it still beats
                // the general router's straight line through the row.
                const pts = segRoute(a, c, ya, yb, others, taken, stub[b.from] || 0, stub[b.to] || 0)
                    || segRoute(a, c, ya, yb, others, taken);
                if (!pts) return;   // boxed in: left to the general router
                for (let i = 1; i < pts.length; i++) {
                    const [x1, y1] = pts[i - 1], [x2, y2] = pts[i];
                    if (x1 === x2) taken.v.push([x1, y1, y2]); else taken.h.push([y1, x1, x2]);
                }
                routes.set(pillKey(b), pts);
            });
            segRouteMemo.set('sig', sig);
            segRouteMemo.set('r', routes);
        }
        ctx.save();
        ctx.lineCap = 'butt';
        mine.forEach(b => {
            const pts = routes.get(pillKey(b));
            if (!pts) return;
            const st = styleFor(b);
            // Export: the cable as a connector, its port names as text, like every other cable.
            if (visioConnectorSink) {
                visioConnectorSink.push({ from: b.from, to: b.to, points: pts, color: visioColor(st.color).hex, width: st.lw, dash: !!st.dash });
            } else {
                ctx.strokeStyle = st.color;
                ctx.lineWidth = st.lw;
                ctx.setLineDash(st.dash || []);
                ctx.globalAlpha = schemaDimmed(b, pillKey(b), hoverBundleKey, schemaFocusId) ? 0.18 : 1;
                ctx.beginPath();
                ctx.moveTo(pts[0][0], pts[0][1]);
                pts.slice(1).forEach(p => ctx.lineTo(p[0], p[1]));
                ctx.stroke();
                edgeHitSegs.push({ key: pillKey(b), segs: pts.slice(0, -1).map((p, k) => [p[0], p[1], pts[k + 1][0], pts[k + 1][1]]) });
            }
            if (!showLbl(b)) return;
            ctx.globalAlpha = 1;
            // Each end's ports above the cable, just outside its box: the
            // routes keep their first bend past the longest name (stub).
            ctx.setLineDash([]);
            ctx.font = '9px Arial, Helvetica, sans-serif';
            ctx.fillStyle = '#334155';
            ctx.textBaseline = 'bottom';
            [[b.from, pts[0], pts[1]], [b.to, pts[pts.length - 1], pts[pts.length - 2]]].forEach(([id, p, q]) => {
                const t = ladderOwnEnd(b, id);
                if (!t) return;
                const out = q[0] >= p[0] ? 1 : -1;
                ctx.textAlign = out > 0 ? 'left' : 'right';
                fillPortText(ctx, t, p[0] + out * 5, p[1] - 2, endAccess(b, id));
            });
        });
        ctx.restore();
        return bundles.filter(b => !(mine.includes(b) && routes.has(pillKey(b))));
    }

    // Ladder geometry, x0 = left edge of the block. Upstream devices in a row
    // above, centred between the cores; then the cores; then the column, each
    // device one step in per level and its leaves in rows under it. A zone's
    // ladder may lack A or B (one core): the column starts at x0 or ends it.
    function ladderPositions(lad, box, x0) {
        const pos = {};
        const wA = lad.A ? box[lad.A].w : 0, wB = lad.B ? box[lad.B].w : 0;
        const colLeft = x0 + (lad.A ? wA + LADDER_GAP : 0);
        const W = lad.W || Math.max(...lad.members.map(m => (box[m.id] ? box[m.id].w : 0) + m.depth * LADDER_IN));
        const cxA = x0 + wA / 2, cxB = colLeft + W + LADDER_GAP + wB / 2;
        let top = 0;
        const up = lad.upstream.filter(id => box[id]);
        if (up.length) {
            const hUp = Math.max(...up.map(id => box[id].h));
            const total = up.reduce((t, id) => t + box[id].w, 0) + SCHEMA_GAP * (up.length - 1);
            let x = (cxA + cxB) / 2 - total / 2;
            up.forEach(id => { pos[id] = { x: x + box[id].w / 2, y: hUp / 2 }; x += box[id].w + SCHEMA_GAP; });
            top = hUp + 140;
        }
        const hC = Math.max(...[lad.A, lad.B].filter(Boolean).map(id => box[id].h));
        if (lad.A) pos[lad.A] = { x: cxA, y: top + hC / 2 };
        if (lad.B) pos[lad.B] = { x: cxB, y: top + hC / 2 };
        // Under the cores: room for the core-side port names along each lane.
        let cur = top + hC + 90;
        lad.members.forEach((m, i) => {
            const b = box[m.id];
            if (!b) return;
            const left = colLeft + m.depth * LADDER_IN;
            pos[m.id] = { x: left + b.w / 2, y: cur + b.h / 2 };
            cur += b.h;
            const ls = (lad.leaves[m.id] || []).filter(id => box[id]);
            if (ls.length) {
                const lw = Math.max(...ls.map(id => box[id].w)), lh = Math.max(...ls.map(id => box[id].h));
                // Side by side, the first leaf's port starts after the children's ports.
                const aLeft = left + ladderLeafOffset(lad.kidPortW[m.id] || 0, lad.leafPortW[m.id] || 0, lw);
                const plan = ladderLeafRows(aLeft, colLeft + W, ls.length, lw);
                (lad.leafMode || (lad.leafMode = {}))[m.id] = plan ? 'rows' : 'col';
                if (plan) {
                    // Side by side; a second row half a step over, its cables down the first row's gaps.
                    const pitch = lw + LADDER_AP_GAP;
                    ls.forEach((id, k) => {
                        const r = k < plan.c1 ? 0 : 1, i = r ? k - plan.c1 : k;
                        pos[id] = { x: aLeft + r * pitch / 2 + i * pitch + lw / 2,
                                    y: cur + 18 + r * (lh + LADDER_ROW_GAP) + box[id].h / 2 };
                    });
                    cur += 18 + plan.rows * lh + (plan.rows - 1) * LADDER_ROW_GAP;
                } else {
                    // One column, right of one lane per leaf plus room for the port name.
                    const x0 = left + LADDER_IN + ls.length * LADDER_LEAF_LANE + LADDER_BRANCH;
                    ls.forEach((id, k) => {
                        pos[id] = { x: x0 + box[id].w / 2, y: cur + 18 + k * (lh + LADDER_LEAF_GAP) + box[id].h / 2 };
                    });
                    cur += 18 + ls.length * (lh + LADDER_LEAF_GAP) - LADDER_LEAF_GAP;
                }
            }
            const next = lad.members[i + 1];
            cur += next && next.depth > 0 ? 18 : 30;
        });
        // Segment columns right of B: a zone's own ladder, its cores level
        // with the site cores; else gateways in a row level with them, so the
        // core cables reach them straight across, and the rest below. A zone
        // sharing its left core with the previous one starts on that core.
        let sx = cxB + wB / 2 + LADDER_SEG_GAP;
        (lad.segCols || []).forEach(c => {
            if (c.ladder) {
                if (c.joinCore && pos[c.joinCore]) sx = pos[c.joinCore].x - box[c.joinCore].w / 2;
                const sub = ladderPositions(c.ladder, box, sx);
                const hZ = Math.max(...[c.ladder.A, c.ladder.B].filter(Boolean).map(id => box[id].h));
                const dy = top + hC / 2 - hZ / 2;
                Object.entries(sub).forEach(([id, p]) => { pos[id] = { x: p.x, y: p.y + dy }; });
                sx = Math.max(...Object.keys(sub).map(id => sub[id].x + box[id].w / 2)) + LADDER_SEG_GAP;
                return;
            }
            const gw = c.gateways.filter(id => box[id]);
            let x = sx, y = top;
            gw.forEach(id => { pos[id] = { x: x + box[id].w / 2, y: top + hC / 2 }; x += box[id].w + SCHEMA_GAP; });
            let right = gw.length ? x - SCHEMA_GAP : sx;
            if (gw.length) y = top + hC / 2 + Math.max(...gw.map(id => box[id].h)) / 2 + 60;
            c.members.forEach(m => {
                const b = box[m.id];
                if (!b) return;
                const left = sx + m.depth * LADDER_IN;
                pos[m.id] = { x: left + b.w / 2, y: y + b.h / 2 };
                right = Math.max(right, left + b.w);
                y += b.h + 30;
            });
            sx = right + LADDER_SEG_GAP;
        });
        return pos;
    }

    // --- Horizontal ladder ('hladder', 'hladder-below') ---------------------
    // The dual-core ladder turned on its side: core A above core B, the
    // devices in a row between them, A's cables along the top into the top
    // of each box, B's along the bottom into the bottom. 'hladder': the site
    // row to the left of the cores, the zones to the right with their cores
    // level with the site's. 'hladder-below': the row to the right, each
    // zone a band under the site. Same plan as the ladder; only the geometry
    // and the cables' drawing are its own.
    const HL_GAP = 60;      // core edge to the row, and core to row band
    const HL_ROW_GAP = 30;  // between two boxes of a row
    const HL_IN = 48;       // a child with siblings sits this much lower: room for four lanes over it
    const HL_LINE = 11;     // stacked port names inside a box
    const hLadderMode = () => schemaLayout() === 'hladder' || schemaLayout() === 'hladder-below';
    /** A row of the horizontal ladder: the members with their leaves right
     *  after them, as children. An only child stays in line with its parent
     *  (a chain runs straight), siblings go one step down. */
    function hRow(L) {
        const raw = [];
        L.members.forEach(m => {
            raw.push({ id: m.id, parent: m.parent });
            ((L.leaves || {})[m.id] || []).forEach(id => raw.push({ id, parent: m.id }));
        });
        const kids = {}, depth = {};
        raw.forEach(m => { if (m.parent) kids[m.parent] = (kids[m.parent] || 0) + 1; });
        return raw.map(m => {
            const up = m.parent && depth[m.parent] !== undefined;
            const d = up ? Math.min(depth[m.parent] + (kids[m.parent] > 1 ? 1 : 0), LADDER_MAX_DEPTH) : 0;
            depth[m.id] = d;
            return { id: m.id, parent: up ? m.parent : null, depth: d };
        });
    }
    /** A zone's own ladder, horizontal: A on top. A core it shares with the
     *  zone before stays there (ponytail: no border seat sideways; the
     *  second zone reaches it by cable). */
    function hZone(c) {
        if (!c.ladder) return null;
        const own = [c.ladder.A, c.ladder.B].filter(id => id && id !== c.joinCore);
        return own.length ? { A: own[0], B: own[1] || null, members: c.members, leaves: {} } : null;
    }
    /** A zone without cores of its own, cabled to the site's: its devices
     *  are the site row (left of the cores), each gateway followed by what
     *  hangs from it. Left as a zone, its gateways were stacked in a column. */
    function hMergeCorelessZones(plan, bundles) {
        const onCore = id => bundles.some(b => b.type !== 'keepalive'
            && ((b.from === id && (b.to === plan.A || b.to === plan.B)) || (b.to === id && (b.from === plan.A || b.from === plan.B))));
        (plan.segCols || []).forEach(c => {
            if (c.ladder || !c.gateways.some(onCore)) return;
            const kids = {};
            c.members.forEach(m => (kids[m.parent || ''] || (kids[m.parent || ''] = [])).push(m));
            const put = (id, parent) => {
                plan.members.push({ id, parent, depth: 0 });   // hRow works the depth out
                (kids[id] || []).forEach(k => put(k.id, id));
            };
            c.gateways.forEach(g => put(g, null));
            (kids[''] || []).forEach(m => put(m.id, null));
            c.merged = true;
        });
    }
    // Box sizes: every box of a row as tall as the tallest, wide enough for
    // its name and the port names stacked by its cables; cores tall enough
    // for one lane per cable on each side.
    function sizeHLadderBoxes(nodes, bundles, plan) {
        const byId = {};
        nodes.forEach(nd => { byId[nd.id] = nd; });
        const meas = document.createElement('canvas').getContext('2d');
        const PORT = '9px Arial, Helvetica, sans-serif';
        const textW = t => { meas.font = PORT; return meas.measureText(t || '').width; };
        const between = (x, y) => bundles.filter(b => b.type !== 'keepalive' && ((b.from === x && b.to === y) || (b.from === y && b.to === x)));
        const ends = (id, c) => c ? between(id, c).flatMap(b => b.members.map(mm => (b.from === id ? mm.local : mm.remote) || '')) : [];
        const ladders = [plan, ...(plan.segCols || []).map(hZone).filter(Boolean)];
        ladders.forEach(L => {
            const row = hRow(L);
            let H = 70;
            row.forEach(m => {
                const nd = byId[m.id];
                if (!nd) return;
                const a = ends(m.id, L.A), b = ends(m.id, L.B), n = Math.max(a.length, b.length);
                const pw = Math.max(0, ...a.concat(b).map(t => textW(t + ' Po00')));
                const w = Math.max((nd._textW || 60) + 2 * 48, 16 + Math.max(0, n - 1) * LADDER_PAR + pw + 10, 100);
                nd.widthConstraint = { minimum: Math.ceil(w) };
                H = Math.max(H, ((nd._nameTexts || []).filter(Boolean).length || 1) * 14 + 30 + HL_LINE * (Math.max(0, a.length - 1) + Math.max(0, b.length - 1)));
            });
            row.forEach(m => { if (byId[m.id]) byId[m.id].heightConstraint = { minimum: H }; });
            [L.A, L.B].filter(Boolean).forEach(c => {
                const nd = byId[c];
                if (!nd) return;
                const lanes = row.flatMap(m => ends(m.id, c));
                const pw = Math.max(0, ...lanes.map(textW));
                nd.heightConstraint = { minimum: Math.max((nd.heightConstraint && nd.heightConstraint.minimum) || 0, 30 + lanes.length * LADDER_LANE) };
                nd.widthConstraint = { minimum: Math.ceil(Math.max((nd.widthConstraint && nd.widthConstraint.minimum) || 0, (nd._textW || 60) + 2 * (pw + 10))) };
            });
        });
        // Upstream cabled to B only: under B, the rest above A.
        const touches = (id, c) => between(id, c).length > 0;
        plan.upBelow = plan.upstream.filter(id => !touches(id, plan.A) && touches(id, plan.B));
    }
    /** Side of each zone (-1 left of the central cores, 1 right). 'hladder'
     *  with no site row of its own (the cores feed only zones, e.g. two
     *  firewalls): the zones alternate, the first on the left. */
    function hZoneDirs(lad) {
        const zs = (lad.segCols || []).filter(c => !c.merged);
        const split = schemaLayout() === 'hladder' && !hRow(lad).length;
        return new Map(zs.map((c, i) => [c, split && i % 2 === 0 ? -1 : 1]));
    }
    /** Positions of the horizontal ladder, x0 = left edge of the block. */
    function hLadderPositions(lad, box, x0, below) {
        const pos = {};
        const dirs = hZoneDirs(lad);
        const zones = [...dirs.keys()].map(c => ({ c, L: hZone(c) }));
        const coreW = L => Math.max(...[L.A, L.B].filter(id => id && box[id]).map(id => box[id].w));
        const rowH = rows => Math.max(0, ...rows.flatMap(r => r.filter(m => box[m.id]).map(m => box[m.id].h + m.depth * HL_IN)));
        const span = row => row.filter(m => box[m.id]).reduce((t, m) => t + box[m.id].w + HL_ROW_GAP, row.length ? HL_GAP - HL_ROW_GAP : 0);
        // A row from the core column outwards (dir -1: leftwards); returns its far end.
        const placeRow = (row, cx, cw, rowTop, dir) => {
            let cur = cx + dir * (cw / 2 + HL_GAP);
            row.forEach(m => {
                const b = box[m.id];
                if (!b) return;
                pos[m.id] = { x: cur + dir * b.w / 2, y: rowTop + m.depth * HL_IN + b.h / 2 };
                cur += dir * (b.w + HL_ROW_GAP);
            });
            return cur - dir * HL_ROW_GAP;
        };
        const mainRow = hRow(lad), cw = coreW(lad);
        const up = lad.upstream.filter(id => box[id]), upB = (lad.upBelow || []).filter(id => box[id]), upA = up.filter(id => !upB.includes(id));
        const zoneRows = zones.map(z => (z.L ? hRow(z.L) : hRow({ members: z.c.members })));
        // Side by side, the site's band and the zones' share one height: cores level.
        const level = below ? [] : zones.map(z => z.L).filter(Boolean);
        const hA = Math.max(...[lad, ...level].map(L => (L.A && box[L.A] ? box[L.A].h : 0)));
        const hB = Math.max(...[lad, ...level].map(L => (L.B && box[L.B] ? box[L.B].h : 0)));
        const H = rowH(below ? [mainRow] : [mainRow, ...zoneRows]);
        const top = upA.length ? Math.max(...upA.map(id => box[id].h)) + 80 : 0;
        const cx = x0 + (below ? cw / 2 : span(mainRow) + cw / 2);
        const yA = top + hA / 2, rowTop = top + hA + HL_GAP, yB = rowTop + H + HL_GAP + hB / 2;
        pos[lad.A] = { x: cx, y: yA };
        pos[lad.B] = { x: cx, y: yB };
        const strip = (ids, y) => {
            const total = ids.reduce((t, id) => t + box[id].w, 0) + SCHEMA_GAP * (ids.length - 1);
            let x = cx - total / 2;
            ids.forEach(id => { pos[id] = { x: x + box[id].w / 2, y }; x += box[id].w + SCHEMA_GAP; });
        };
        if (upA.length) strip(upA, Math.max(...upA.map(id => box[id].h)) / 2);
        let bottom = yB + hB / 2;
        if (upB.length) { strip(upB, bottom + 80 + Math.max(...upB.map(id => box[id].h)) / 2); bottom += 80 + Math.max(...upB.map(id => box[id].h)); }
        placeRow(mainRow, cx, cw, rowTop, below ? 1 : -1);
        // Zones: right of the cores (level with them) or each a band below.
        let zx = cx + cw / 2 + LADDER_SEG_GAP, zxL = cx - cw / 2 - LADDER_SEG_GAP, zy = bottom + LADDER_SEG_GAP;
        zones.forEach(({ c, L }, i) => {
            const row = zoneRows[i], dir = dirs.get(c);
            // Without its own ladder (no cores): its gateways stand in the core column.
            const heads = L ? [L.A, L.B].filter(Boolean) : (c.cores.length ? c.cores : c.gateways).filter(id => box[id] && !pos[id]);
            if (!heads.length && !row.length) return;
            const zw = Math.max(0, ...heads.filter(id => box[id]).map(id => box[id].w));
            const zcx = below ? cx : dir < 0 ? zxL - zw / 2 : zx + zw / 2;
            let zTop = rowTop, zEnd;
            if (below) {
                const a = heads[0] && box[heads[0]] ? box[heads[0]].h : 0;
                if (heads[0]) pos[heads[0]] = { x: zcx, y: zy + a / 2 };
                zTop = zy + a + HL_GAP;
                const zH = rowH([row]);
                let y = zTop + zH + HL_GAP;
                heads.slice(1).forEach(id => { pos[id] = { x: zcx, y: y + box[id].h / 2 }; y += box[id].h + 30; });
                zEnd = placeRow(row, zcx, zw, zTop, 1);
                zy = Math.max(y, zTop + zH) + LADDER_SEG_GAP;
            } else {
                heads.forEach((id, k) => {
                    if (!box[id]) return;
                    pos[id] = { x: zcx, y: k === 0 ? yA : k === 1 ? yB : yB + hB / 2 + 30 + (k - 2) * (box[id].h + 30) + box[id].h / 2 };
                });
                zEnd = placeRow(row, zcx, zw, zTop, dir);
                if (dir < 0) zxL = Math.min(zEnd, zcx - zw / 2) - LADDER_SEG_GAP;
                else zx = Math.max(zEnd, zcx + zw / 2) + LADDER_SEG_GAP;
            }
        });
        // Zones on the left may reach past x0 (the site before): slide the block right.
        const minL = Math.min(...Object.entries(pos).filter(([id]) => box[id]).map(([id, p]) => p.x - box[id].w / 2));
        if (minL < x0) Object.values(pos).forEach(p => { p.x += x0 - minL; });
        return pos;
    }
    // Draws the horizontal ladder's own cables (core lanes, chains, trunks)
    // for one ladder, dir = side its row is on (-1 left). Port names are
    // horizontal and inside the boxes: the core's along its lane, the row
    // box's by the cable, stacked when several enter. Returns the rest.
    function drawHLadderCables(ctx, L, dir, bundles, box, styleFor, labelMode) {
        const row = hRow(L), member = {}, kidsOf = {};
        row.forEach(m => {
            member[m.id] = m;
            if (m.parent) (kidsOf[m.parent] || (kidsOf[m.parent] = [])).push(m.id);
        });
        const core = id => !!id && (id === L.A || id === L.B);
        const pairOf = (b, test) => test(b.from, b.to) ? [b.from, b.to] : test(b.to, b.from) ? [b.to, b.from] : null;
        const isCore = (p, q) => core(p) && !!member[q];
        const isTree = (p, q) => !!member[q] && member[q].parent === p;
        // Upstream over A cabled to A, under B cabled to B: straight into that
        // core's top (bottom), not round its side through the row's lanes.
        const below = new Set(L.upBelow || []), up = new Set(L.upstream || []);
        const isUp = (p, q) => up.has(q) && (p === L.A ? !below.has(q) : p === L.B && below.has(q));
        const mine = bundles.filter(b => b.type !== 'keepalive' && (pairOf(b, isCore) || pairOf(b, isTree) || pairOf(b, isUp)) && box(b.from) && box(b.to));
        const port = (b, id, mm) => (b.from === id ? mm.local : mm.remote) || '';
        const po = (b, id) => { const t = pcEndTags(b); return b.from === id ? t.from : t.to; };
        const showLbl = b => visioConnectorSink || schemaPortLabelVisible(labelMode, b, schemaFocusId);
        const paths = [], labels = [];
        const lbl = (t, x, y, align, base, blk) => { if (t) labels.push({ t, x, y, align, base, blk }); };
        // Core lanes: A's from its lower edge up, B's from its upper edge
        // down, the nearest box on the lane nearest the row: none cross.
        [L.A, L.B].filter(Boolean).forEach(c => {
            const cb = box(c), isA = c === L.A, ends = [];
            if (!cb) return;
            mine.forEach(b => {
                const pq = pairOf(b, isCore);
                if (!pq || pq[0] !== c) return;
                b.members.forEach((mm, k) => ends.push({ b, id: pq[1], bb: box(pq[1]), mm, k }));
            });
            ends.sort((p, q) => dir * ((p.bb.left + p.bb.right) - (q.bb.left + q.bb.right)) || p.k - q.k);
            const step = ends.length > 1 ? Math.min(LADDER_LANE, (cb.bottom - cb.top - 20) / (ends.length - 1)) : 0;
            const x0 = dir > 0 ? cb.right : cb.left, seen = {};
            ends.forEach((e, i) => {
                const y = isA ? cb.bottom - 10 - i * step : cb.top + 10 + i * step;
                const j = seen[e.id] = (seen[e.id] || 0) + 1;
                const ex = dir > 0 ? e.bb.left + 16 + (j - 1) * LADDER_PAR : e.bb.right - 16 - (j - 1) * LADDER_PAR;
                const ey = isA ? e.bb.top : e.bb.bottom;
                paths.push({ b: e.b, from: c, to: e.id, pts: [[x0, y], [ex, y], [ex, ey]] });
                if (!showLbl(e.b)) return;
                lbl(port(e.b, c, e.mm), x0 - dir * 4, y, dir > 0 ? 'right' : 'left', 'middle', accessPort(c, port(e.b, c, e.mm)));
                const t = [port(e.b, e.id, e.mm), j === 1 ? po(e.b, e.id) : ''].filter(Boolean).join(' ');
                lbl(t, ex - dir * 3, isA ? ey + 3 + (j - 1) * HL_LINE : ey - 3 - (j - 1) * HL_LINE,
                    dir > 0 ? 'left' : 'right', isA ? 'top' : 'bottom', accessPort(e.id, port(e.b, e.id, e.mm)));
            });
        });
        // Upstream: one entry per cable along the core's edge, ordered by
        // where each box stands; straight down when the box is above it.
        [L.A, L.B].filter(Boolean).forEach(c => {
            const cb = box(c), isA = c === L.A, ends = [];
            if (!cb) return;
            mine.forEach(b => {
                const pq = pairOf(b, isUp);
                if (pq && pq[0] === c) b.members.forEach((mm, k) => ends.push({ b, id: pq[1], bb: box(pq[1]), mm, k }));
            });
            ends.sort((p, q) => (p.bb.left + p.bb.right) - (q.bb.left + q.bb.right) || p.k - q.k);
            const ce = isA ? cb.top : cb.bottom;
            ends.forEach((e, i) => {
                const x = cb.left + (i + 1) * (cb.right - cb.left) / (ends.length + 1);
                const ue = isA ? e.bb.bottom : e.bb.top, mid = (ue + ce) / 2;
                const ux = x >= e.bb.left + 8 && x <= e.bb.right - 8 ? x : (e.bb.left + e.bb.right) / 2 + (e.k * LADDER_PAR);
                paths.push({ b: e.b, from: c, to: e.id, pts: ux === x ? [[x, ce], [x, ue]] : [[x, ce], [x, mid], [ux, mid], [ux, ue]] });
                if (!showLbl(e.b)) return;
                const s = isA ? -1 : 1;   // outwards from the core
                lbl(port(e.b, c, e.mm), x + 3, ce + s * 3, 'left', isA ? 'bottom' : 'top', accessPort(c, port(e.b, c, e.mm)));
                lbl(port(e.b, e.id, e.mm), ux + 3, ue - s * 3, 'left', isA ? 'top' : 'bottom', accessPort(e.id, port(e.b, e.id, e.mm)));
            });
        });
        // Children. An only child in line: one cable across the gap, low in
        // both boxes, clear of the names. Siblings: a trunk out of the
        // parent's far side near its top, over their tops, a drop into each.
        Object.entries(kidsOf).forEach(([p, ks]) => {
            const pb = box(p);
            if (!pb) return;
            const out = dir > 0 ? pb.right : pb.left;
            const link = k => mine.find(x => { const pq = pairOf(x, isTree); return pq && pq[0] === p && pq[1] === k; }) || null;
            if (ks.length === 1 && member[ks[0]].depth === member[p].depth) {
                const k = ks[0], kb = box(k), b = link(k);
                if (!kb) return;
                const y = Math.min(pb.bottom, kb.bottom) - 14, kin = dir > 0 ? kb.left : kb.right;
                paths.push({ b, from: p, to: k, pts: [[out, y], [kin, y]] });
                if (!b || !showLbl(b)) return;
                lbl(ladderOwnEnd(b, p), out - dir * 4, y - 2, dir > 0 ? 'right' : 'left', 'bottom', endAccess(b, p));
                lbl(ladderOwnEnd(b, k), kin + dir * 4, y - 2, dir > 0 ? 'left' : 'right', 'bottom', endAccess(b, k));
                return;
            }
            // One cable per child, each on its own lane out of the parent's
            // far side: the nearest child on the lowest lane, so none cross.
            ks.forEach((k, j) => {
                const kb = box(k), b = link(k);
                if (!kb) return;
                const ty = pb.top + 10 + (ks.length - 1 - j) * HL_LINE, x = dir > 0 ? kb.left + 16 : kb.right - 16;
                paths.push({ b, from: p, to: k, pts: [[out, ty], [x, ty], [x, kb.top]] });
                if (!b || !showLbl(b)) return;
                lbl(ladderOwnEnd(b, k), x - dir * 3, kb.top + 3, dir > 0 ? 'left' : 'right', 'top', endAccess(b, k));
                lbl(ladderOwnEnd(b, p), out - dir * 4, ty - 1, dir > 0 ? 'right' : 'left', 'bottom', endAccess(b, p));
            });
        });
        ctx.save();
        ctx.lineCap = 'butt';
        paths.forEach(pth => {
            const st = pth.b ? styleFor(pth.b) : { color: linkColor('link'), lw: 1.4, dash: null };
            if (visioConnectorSink) {
                if (pth.b) visioConnectorSink.push({ from: pth.from, to: pth.to, points: pth.visio || pth.pts, color: visioColor(st.color).hex, width: st.lw, dash: !!st.dash });
                return;
            }
            ctx.strokeStyle = st.color;
            ctx.lineWidth = st.lw;
            ctx.setLineDash(st.dash || []);
            ctx.globalAlpha = pth.b && schemaDimmed(pth.b, pillKey(pth.b), hoverBundleKey, schemaFocusId) ? 0.18 : 1;
            ctx.beginPath();
            ctx.moveTo(pth.pts[0][0], pth.pts[0][1]);
            pth.pts.slice(1).forEach(q => ctx.lineTo(q[0], q[1]));
            ctx.stroke();
            if (pth.b) edgeHitSegs.push({ key: pillKey(pth.b), segs: pth.pts.slice(0, -1).map((q, k) => [q[0], q[1], pth.pts[k + 1][0], pth.pts[k + 1][1]]) });
        });
        ctx.setLineDash([]);
        ctx.globalAlpha = 1;
        ctx.font = '9px Arial, Helvetica, sans-serif';
        ctx.fillStyle = '#334155';
        labels.forEach(l => { ctx.textAlign = l.align; ctx.textBaseline = l.base; fillPortText(ctx, l.t, l.x, l.y, l.blk); });
        ctx.restore();
        return bundles.filter(b => !mine.includes(b));
    }

    // AI layout, both views. The browser sends the drawn boxes (id, type,
    // row, site) and the cables between them to our server only;
    // ai/map_layout.py swaps all of it for tokens and types before anything
    // reaches the provider. The answer is rows of ids:
    // - Schema: rows and order, packed like "Riordina mappa";
    // - Hierarchy: rows become the site's level overrides (same as moving a
    //   card by hand); with free move on, the order inside a row too.
    // Undo puts back what the answer replaced.
    // Sites drawn on the map, in drawing order: key -> label.
    const mapAiZoneOf = nd => topoZone(nd.nodeDataVal || { id: nd.id }).key || '';
    function mapAiZonesDrawn() {
        const zones = new Map();
        networkInstance.body.data.nodes.get().forEach(nd => {
            const z = topoZone(nd.nodeDataVal || { id: nd.id });
            if (!zones.has(z.key || '')) zones.set(z.key || '', z.label || z.key || '—');
        });
        return zones;
    }
    // Site picker of the AI section: shown when the map holds more than one
    // site. An unticked site is remembered by key until the page reloads.
    const mapAiZoneOff = new Set();
    function renderMapAiZones() {
        const wrap = document.getElementById('mapAiZonesWrap'), box = document.getElementById('mapAiZones');
        if (!wrap || !box) return;
        const zones = networkInstance ? mapAiZonesDrawn() : new Map();
        wrap.hidden = zones.size < 2;
        box.innerHTML = [...zones.entries()].map(([key, label]) => `
            <label class="map-opt"><input type="checkbox" name="mapAiZone" value="${attrEsc(key)}"${mapAiZoneOff.has(key) ? '' : ' checked'}> <span>${escapeHtml(label)}</span></label>`).join('');
    }
    // Every name drawn on the map (card labels, addresses, sites): the server
    // refuses a free-text direction that contains one. Checked there, never
    // forwarded.
    function mapAiDenyList() {
        const out = new Set();
        const add = v => String(v || '').split(/[\n\r]+/).forEach(t => { t = t.trim(); if (t.length >= 3) out.add(t); });
        networkInstance.body.data.nodes.get().forEach(nd => {
            const d = nd.nodeDataVal || {};
            add(nd.id); add(nd.label); add(d.label); add(d.hostname); add(d.display_ip);
        });
        mapAiZonesDrawn().forEach(label => add(label));
        add(lastMapGroup);
        return [...out].map(t => t.slice(0, 256)).slice(0, 1600);
    }
    function mapAiGraph(zones) {
        const ds = networkInstance.body.data.nodes, layered = getMapView() === 'layered';
        const nodes = ds.get().filter(nd => zones.has(mapAiZoneOf(nd))).map(nd => ({
            id: String(nd.id), type: (nd.nodeDataVal || {}).device_type || 'other',
            level: (layered ? layeredAssigned[nd.id] : nd.schemaLevel) || 0,
            zone: mapAiZoneOf(nd)
        }));
        if (!layered) {
            const links = (minimalOverlayData ? minimalOverlayData.bundles : []).map(b => ({
                a: String(b.from), b: String(b.to), kind: b.type || 'link', count: Math.min(64, (b.members || []).length || 1)
            }));
            return { nodes, links };
        }
        // Hierarchy: one vis.js edge per cable; folded into one link per pair.
        const pairs = new Map();
        networkInstance.body.data.edges.get().forEach(e => {
            const a = String(e.from), b = String(e.to), k = a < b ? a + '|' + b : b + '|' + a;
            const l = pairs.get(k) || { a, b, kind: 'link', count: 0 };
            l.count = Math.min(64, l.count + 1);
            pairs.set(k, l);
        });
        return { nodes, links: [...pairs.values()] };
    }
    function applyLayeredAiRows(rows) {
        const ds = networkInstance.body.data.nodes, g = layeredGroup;
        const levels = layeredLevels[g] || (layeredLevels[g] = {});
        const free = layeredFree ? (layeredFreePos[mapPosKey()] || (layeredFreePos[mapPosKey()] = {})) : null;
        // Free move: each site's rows are laid out where that site is now
        // (centre of its cards, its top row), so sites never end up mixed.
        const anchor = {};
        if (free) {
            const pos = networkInstance.getPositions();
            ds.get().forEach(nd => {
                const p = pos[nd.id], z = mapAiZoneOf(nd);
                if (!p) return;
                const a = anchor[z] || (anchor[z] = { x0: p.x, x1: p.x, top: p.y });
                a.x0 = Math.min(a.x0, p.x); a.x1 = Math.max(a.x1, p.x); a.top = Math.min(a.top, p.y);
            });
        }
        rows.forEach((row, lv) => {
            const byZone = {};
            row.forEach(id => {
                const nd = ds.get(id);
                if (!nd) return;
                // A folded group has no level of its own: its members carry it.
                ((nd.nodeDataVal || {}).members || [{ id }]).forEach(m => { levels[m.id] = lv; });
                (byZone[mapAiZoneOf(nd)] || (byZone[mapAiZoneOf(nd)] = [])).push(id);
            });
            if (free) Object.entries(byZone).forEach(([z, ids]) => {
                const a = anchor[z] || { x0: 0, x1: 0, top: 0 }, cx = (a.x0 + a.x1) / 2;
                ids.forEach((id, i) => { free[id] = { x: cx + (i - (ids.length - 1) / 2) * LAYERED_PITCH, y: a.top + lv * LAYERED_SEPARATION }; });
            });
        });
        saveLayeredLevels();
        if (free) saveLayeredFreePos();
        redrawInteractiveMap();
    }
    async function runMapAiLayout() {
        if (!networkInstance) return;
        const view = getMapView();
        const status = document.getElementById('mapAiStatus');
        const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('mapAiRunBtn'));
        const say = t => { if (status) status.textContent = t; };
        const zones = new Set([...mapAiZonesDrawn().keys()].filter(k => !mapAiZoneOff.has(k)));
        if (!zones.size) { say(tr('mapAiNoZone')); return; }
        const { nodes, links } = mapAiGraph(zones);
        const note = /** @type {HTMLTextAreaElement|null} */ (document.getElementById('mapAiNote'));
        const instruction = note ? note.value.trim() : '';
        const goals = [...document.querySelectorAll('#mapAiSec input[name="mapAiGoal"]:checked')]
            .map(i => /** @type {HTMLInputElement} */ (i).value);
        if (btn) btn.disabled = true;
        say(tr('mapAiWorking'));
        try {
            const res = await apiFetch('/api/map/ai-layout', {
                method: 'POST',
                body: JSON.stringify({ group: lastMapGroup || 'all', nodes, links, goals,
                                       selected: networkInstance.getSelectedNodes().map(String),
                                       instruction, deny: mapAiDenyList() })
            });
            if (!res) { say(tr('mapAiFailed', { detail: tr('errServerUnreachable') })); return; }
            const data = await res.json().catch(() => ({}));
            if (!res.ok) { say(tr('mapAiFailed', { detail: data.detail || res.status })); return; }
            if (getMapView() !== view) return;   // view switched while waiting
            const ds = networkInstance.body.data.nodes;
            if (view === 'layered') {
                const g = layeredGroup;
                mapAiUndo = { view, group: g,
                              levels: JSON.stringify(layeredLevels[g] || null),
                              free: JSON.stringify(layeredFreePos[mapPosKey()] || null) };
                applyLayeredAiRows(data.rows);
            } else {
                mapAiUndo = { view, pos: networkInstance.getPositions(),
                              levels: ds.get().map(nd => ({ id: nd.id, schemaLevel: nd.schemaLevel })) };
                const order = {}, update = [];
                data.rows.forEach((row, lv) => row.forEach((id, i) => {
                    if (ds.get(id)) { order[id] = i; update.push({ id, schemaLevel: lv }); }
                }));
                ds.update(update);
                schemaAiOrder = order;
                try { packSchemaRows(); } finally { schemaAiOrder = null; }
                keepUnchosenSchemaZones(mapAiUndo.pos, zones);
            }
            const undo = document.getElementById('mapAiUndoBtn');
            if (undo) undo.hidden = false;
            say(data.note ? tr('mapAiDone', { note: data.note }) : tr('mapAiDoneNoNote'));
        } finally {
            if (btn) btn.disabled = false;
        }
    }
    // packSchemaRows lays out every site: put back the ones not chosen, and
    // slide each chosen one so its block starts where it started before.
    function keepUnchosenSchemaZones(before, zones) {
        const ds = networkInstance.body.data.nodes, now = networkInstance.getPositions();
        const box = {};
        ds.get().forEach(nd => {
            const z = mapAiZoneOf(nd), b = before[nd.id], n = now[nd.id];
            if (!b || !n) return;
            if (!zones.has(z)) { networkInstance.moveNode(nd.id, b.x, b.y); return; }
            const k = box[z] || (box[z] = { bx: b.x, by: b.y, nx: n.x, ny: n.y, ids: [] });
            k.bx = Math.min(k.bx, b.x); k.by = Math.min(k.by, b.y);
            k.nx = Math.min(k.nx, n.x); k.ny = Math.min(k.ny, n.y);
            k.ids.push(nd.id);
        });
        Object.values(box).forEach(k => k.ids.forEach(id =>
            networkInstance.moveNode(id, now[id].x + k.bx - k.nx, now[id].y + k.by - k.ny)));
        saveSchemaPositions();
        networkInstance.redraw();
    }
    function undoMapAiLayout() {
        const u = mapAiUndo;
        if (!networkInstance || !u) return;
        mapAiUndo = null;
        if (u.view === 'layered') {
            const restore = (store, json, key) => { const v = JSON.parse(json); if (v) store[key] = v; else delete store[key]; };
            restore(layeredLevels, u.levels, u.group);
            restore(layeredFreePos, u.free, mapPosKey());
            saveLayeredLevels();
            saveLayeredFreePos();
            redrawInteractiveMap();
        } else {
            networkInstance.body.data.nodes.update(u.levels);
            Object.entries(u.pos).forEach(([id, p]) => networkInstance.moveNode(id, p.x, p.y));
            saveSchemaPositions();
            networkInstance.redraw();
        }
        const undo = document.getElementById('mapAiUndoBtn');
        if (undo) undo.hidden = true;
        const status = document.getElementById('mapAiStatus');
        if (status) status.textContent = tr('mapAiUndone');
    }

    // Schema positions per site, in the browser: {"<site>": {"<id>": [x, y]}}.
    // Same persistence as the hierarchy levels; "Riordina mappa" rewrites them.
    // ponytail: O(n²) over the boxes, fine for a site; a sweep if maps reach thousands.
    // Ids of the boxes overlapping another one.
    function schemaBoxesOverlap() {
        const ids = networkInstance.body.nodeIndices, bb = ids.map(id => networkInstance.getBoundingBox(id));
        const hit = (a, b) => a && b && a.left < b.right - 2 && b.left < a.right - 2 && a.top < b.bottom - 2 && b.top < a.bottom - 2;
        return ids.filter((id, i) => bb.some((b, k) => k !== i && hit(bb[i], b)));
    }
    // Purdue keeps its drags the same way, under 'purduePositions'.
    function loadSchemaPositions(group, key = 'schemaPositions') {
        try {
            const m = (JSON.parse(localStorage.getItem(key) || '{}') || {})[group];
            if (!m) return null;
            const out = {};
            Object.entries(m).forEach(([id, p]) => { out[id] = { x: p[0], y: p[1] }; });
            return out;
        } catch (e) { return null; }
    }
    function saveSchemaPositions() {
        // The ladder is laid out from its plan on every render: its positions
        // are not the user's, and reused without it they pile the boxes up.
        if (!networkInstance || getMapView() !== 'minimal' || schemaLadderActive()) return;
        storeViewPositions('schemaPositions');
    }
    function savePurduePositions() {
        if (networkInstance && getMapView() === 'purdue') storeViewPositions('purduePositions');
    }
    function storeViewPositions(key) {
        try {
            const all = JSON.parse(localStorage.getItem(key) || '{}') || {};
            const m = {};
            Object.entries(networkInstance.getPositions()).forEach(([id, p]) => { m[id] = [Math.round(p.x), Math.round(p.y)]; });
            all[mapPosKey()] = m;
            localStorage.setItem(key, JSON.stringify(all));
        } catch (e) { /* storage full or blocked: the layout just is not remembered */ }
    }

    // Devices new since the saved layout: each goes at the right end of its
    // level's row (the row of an already placed device of the same level),
    // so nothing the user arranged moves. A level with no saved row goes
    // below the drawing.
    function placeNewSchemaNodes(knownIds) {
        const ds = networkInstance.body.data.nodes, known = new Set(knownIds);
        const rowTop = {}, rowRight = {};
        let bottom = -Infinity;
        // A row is a level: boxes of one row share their top edge, not their centre.
        ds.forEach(nd => {
            if (!known.has(nd.id)) return;
            const b = networkInstance.getBoundingBox(nd.id), lv = nd.schemaLevel;
            bottom = Math.max(bottom, b.bottom);
            rowTop[lv] = Math.min(rowTop[lv] ?? Infinity, b.top);
            rowRight[lv] = Math.max(rowRight[lv] ?? -Infinity, b.right);
        });
        ds.forEach(nd => {
            if (known.has(nd.id)) return;
            const b = networkInstance.getBoundingBox(nd.id), w = b.right - b.left, h = b.bottom - b.top;
            const lv = nd.schemaLevel;
            if (rowTop[lv] === undefined) { rowTop[lv] = bottom + 160; bottom += 160 + h; }
            const x = (rowRight[lv] ?? -SCHEMA_GAP) + SCHEMA_GAP + w / 2;
            rowRight[lv] = x + w / 2;
            networkInstance.moveNode(nd.id, x, rowTop[lv] + h / 2);
        });
        saveSchemaPositions();
    }
    // Purdue, same idea: a device new since the saved layout keeps its band
    // (its automatic y) and goes right of the band's restored devices. A
    // band with none of them keeps the layout's spot.
    function placeNewPurdueNodes(prevPos) {
        const ds = networkInstance.body.data.nodes, right = {};
        ds.forEach(nd => {
            if (prevPos[nd.id]) right[nd.level] = Math.max(right[nd.level] ?? -Infinity, networkInstance.getBoundingBox(nd.id).right);
        });
        ds.forEach(nd => {
            if (prevPos[nd.id] || right[nd.level] === undefined) return;
            const b = networkInstance.getBoundingBox(nd.id), w = b.right - b.left;
            const x = right[nd.level] + SCHEMA_GAP + w / 2;
            right[nd.level] = x + w / 2;
            networkInstance.moveNode(nd.id, x, networkInstance.getPosition(nd.id).y);
        });
        savePurduePositions();
    }

    // ===== Nuova mappa minimalista (stile diagramma Visio) =====
    // Stili centralizzati: modificare QUI per ritoccare la resa (nodi, colori,
    // spessori, font). Ispirata all'immagine di esempio fornita dall'utente.
    const MINIMAL_MAP_STYLE = {
        background: '#ffffff',                     // sfondo bianco/neutro, alta leggibilità
        node: {
            shape: 'box',                          // riquadri rettangolari a spigoli vivi
            borderRadius: 0,
            borderWidth: 1,
            borderColor: '#37474f',                // bordo scuro sottile
            margin: { top: 8, right: 12, bottom: 8, left: 12 },
            font: { multi: 'html', color: '#1a2430', size: 12, face: 'Arial, Helvetica, sans-serif', strokeWidth: 0,
                    // <i> = riga di management attenuata e più piccola; <b> = nome host.
                    ital: { color: '#6b7a8a', size: 10, face: 'Arial, Helvetica, sans-serif' },
                    bold: { color: '#1a2430', size: 12, face: 'Arial, Helvetica, sans-serif' } },
            offlineOpacity: 0.45,
            // Riempimenti pastello per categoria di apparato (varianti ciano/giallo pallido)
            fill: {
                switch:   '#d8f0f7',
                router:   '#def0dc',
                firewall: '#fbe4e2',
                wlc:      '#ebe2f7',
                ap:       '#e0ecfb',
                server:   '#fdf3d5',
                phone:    '#dcf5ef',
                camera:   '#fbecd6',
                pc:       '#ededed',
                other:    '#f4f4f4'
            }
        },
        edge: {
            color:   '#78909c',                    // link semplice: pieno, tonalità sobria
            width:   1.5,
            pcColor: '#8B4513',                    // aggregato Port-Channel/vPC: rame/marrone (stile Cisco)
            pcWidth: 2,
            peerColor: '#2e7d32',                  // peer-link / peer-keepalive vPC: verde
            font: { multi: 'html', color: '#455a64', size: 10, face: 'Arial, Helvetica, sans-serif', strokeWidth: 0, background: '#ffffff' },
            pcFontColor: '#8B4513',
            // Contenitore tratteggiato di raggruppamento per Sede/Gruppo
            group: { stroke: '#90a4ae', fill: 'rgba(120,144,156,0.05)', font: '#607d8b' }
        }
    };

    // ponytail: unica fonte tipo→colore per render + legenda + color-picker.
    // I default ricalcano i colori di MINIMAL_MAP_STYLE; l'utente li può cambiare
    // e la scelta è ricordata in localStorage e applicata a ogni ridisegno.
    const MINIMAL_LINK_TYPES = [
        { key: 'pc',        it: 'Port-Channel',      en: 'Port-Channel',      def: MINIMAL_MAP_STYLE.edge.pcColor },
        { key: 'peer',      it: 'Peer-link / vPC',   en: 'Peer-link / vPC',   def: MINIMAL_MAP_STYLE.edge.peerColor },
        { key: 'keepalive', it: 'Peer-keepalive',    en: 'Peer-keepalive',    def: MINIMAL_MAP_STYLE.edge.peerColor },
        { key: 'link',      it: 'Link semplice',     en: 'Simple link',       def: MINIMAL_MAP_STYLE.edge.color }
    ];
    let minimalLinkColors = {};
    readMapState(() => { try { minimalLinkColors = JSON.parse(localStorage.getItem('minimalLinkColors') || '{}'); } catch (e) { minimalLinkColors = {}; } });
    function linkColor(key) {
        if (minimalLinkColors[key]) return minimalLinkColors[key];
        const t = MINIMAL_LINK_TYPES.find(x => x.key === key);
        return t ? t.def : MINIMAL_MAP_STYLE.edge.color;
    }
    // Converte un colore #rrggbb nel corrispondente rgba() con alpha (per i
    // riempimenti traslucidi della pillola aggregata).
    function hexToRgba(hex, a) {
        const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex || '');
        if (!m) return hex;
        return `rgba(${parseInt(m[1],16)},${parseInt(m[2],16)},${parseInt(m[3],16)},${a})`;
    }
    // Color-picker + legenda della nuova mappa: righe generate dalla stessa
    // tabella tipo→colore usata dal renderer (fonte unica).
    function renderMinimalLegend() {
        const box = document.getElementById('minimalLegendWrap');
        if (!box) return;
        box.innerHTML = MINIMAL_LINK_TYPES.map(t => `
            <label style="display:inline-flex; align-items:center; gap:5px; font-size:11px; font-weight:700; color:var(--text-muted); cursor:pointer; user-select:none;" title="${currentLang==='en'?t.en:t.it}">
                <input type="color" value="${linkColor(t.key)}" data-action="set-minimal-link-color" data-key="${attrEsc(t.key)}" style="width:22px; height:18px; padding:0; border:1px solid var(--border); border-radius:0; background:none; cursor:pointer;">
                <span>${currentLang==='en'?t.en:t.it}</span>
            </label>`).join('')
            // Categorie personalizzate (sola visualizzazione: gestione nel pannello
            // dedicato "Categorie link"), stessa tabella tipo→colore mostrata come
            // fonte unica di legenda.
            + Object.keys(minimalCustomCats.categories).map(nm => {
                const c = minimalCustomCats.categories[nm];
                return `<span style="display:inline-flex; align-items:center; gap:5px; font-size:11px; font-weight:700; color:var(--text-muted);" title="${escapeHtml(nm)}">
                    <span style="width:18px; height:0; border-top:2px ${c.dash==='dashed'?'dashed':(c.dash==='dotted'?'dotted':'solid')} ${c.color}; display:inline-block;"></span>
                    <span>${escapeHtml(nm)}</span>
                </span>`;
            }).join('')
            + projectLegendHtml();
        const sl = document.getElementById('legendSchema');
        if (sl) sl.innerHTML = legendHtml(schemaLegendItems());
        document.querySelectorAll('#legendCableMode [data-cable-colors]').forEach(b => {
            b.setAttribute('aria-pressed', String(b.getAttribute('data-cable-colors') === cableColorMode()));
        });
    }
    document.getElementById('legendCableMode')?.addEventListener('click', e => {
        const b = /** @type {HTMLElement} */ (e.target).closest('[data-cable-colors]');
        if (!b) return;
        setSchemaPref('cableColors', b.getAttribute('data-cable-colors') || 'type');
        syncSchemaReadControls();   // the View menu's select shows the same setting
        renderMinimalLegend();
        networkInstance?.redraw();
    });
    /** The floating legend in the Schema view: box fills of the device types
     *  on the map, faded = offline, the zone frames, then the cables (as in
     *  the export). The hierarchy's status LEDs mean nothing here. */
    function schemaLegendItems() {
        const S = MINIMAL_MAP_STYLE.node, nodes = (minimalOverlayData && minimalOverlayData.nodes) || [];
        const types = new Set(nodes.map(nd => (S.fill[nd._type] ? nd._type : 'other')));
        /** @type {Array<{text: string, color?: string, w?: number, dash?: boolean, box?: string, border?: string, faded?: boolean}>} */
        const out = Object.keys(S.fill).filter(t => types.has(t)).map(t => ({ box: S.fill[t], border: S.borderColor, text: deviceTypeLabel(t) }));
        if (nodes.some(nd => nd._offline)) out.push({ box: S.fill.switch, border: S.borderColor, faded: true, text: tr('legSchemaOffline') });
        const m = mapSegmentModel, onMap = new Set(m ? [...Object.values(m.of), ...Object.keys(m.cores || {}).filter(s => m.cores[s].length)] : []);
        (segEffective().segments || []).filter(s => onMap.has(s.id)).forEach(s => {
            const c = SEGMENT_COLORS[s.color] || SEGMENT_COLORS.amber;
            out.push({ box: c + '22', border: c, text: tr('legSchemaZone', { name: s.name }) });
        });
        return out.concat(exportLegendItems(true));
    }
    // Legend of the project palette: only what the map drawn now has.
    // Entries: { color, w, text } a cable, { box, border, text } a device.
    // counts: each medium/speed entry with its number of cables (the floating legend).
    function projectLegendItems(counts) {
        const bs = (minimalOverlayData && minimalOverlayData.bundles) || [];
        const mediumName = m => tr({ copper: 'legCopper', fiber: 'legFiber', mm: 'legFiberMM', sm: 'legFiberSM', dac: 'legDAC' }[m]);
        /** @type {Array<{text: string, color?: string, w?: number, dash?: boolean, box?: string, border?: string}>} */
        const out = [];
        if (bs.some(b => segFindingOpen(b.from, b.to))) out.push({ color: SEGMENT_FINDING_COLOR, w: 2, dash: true, text: tr('legBypass') });
        if (cableColorMode() === 'media') {
            const n = {};
            bs.filter(b => b.type !== 'keepalive').map(b => cableKey(b, portFact)).filter(Boolean).forEach(k => { n[k] = (n[k] || 0) + 1; });
            Object.keys(CABLE_PALETTE).filter(k => n[k]).forEach(k => {
                const [m, sp] = k.split('-');
                out.push({ color: CABLE_PALETTE[k], w: m === 'dac' ? 3 : 2, text: `${mediumName(m)} ${sp}` + (counts ? ` (${n[k]})` : '') });
            });
        }
        const bbs = new Set(bs.filter(b => mapBackbones.has(pillKey(b))).map(b => (cableKey(b, portFact) || '').split('-')[0]));
        ['mm', 'sm', 'copper'].filter(m => bbs.has(m) || (m === 'copper' && bbs.has('dac')))
            .forEach(m => out.push({ color: BACKBONE_PALETTE[m], w: 5, text: `${tr('topoBackbone')} ${mediumName(m)}` }));
        if (mapAccessUplink.nodes.size) out.push({ box: '#FF8080', border: '#7F1D1D', text: tr('legAccessUplink') });
        if (mapRenewShown) out.push({ box: '#FFFF00', border: '#806600', text: tr('legRenew') });
        return out;
    }
    function projectLegendHtml() { return legendHtml(projectLegendItems()); }
    function legendHtml(items) {
        return items.map(it => `<span style="display:inline-flex; align-items:center; gap:5px; font-size:11px; font-weight:700; color:var(--text-muted);">`
            + (it.box ? `<span style="width:16px; height:10px; background:${it.box}; border:1px solid ${it.border}; display:inline-block;${it.faded ? ` opacity:${MINIMAL_MAP_STYLE.node.offlineOpacity};` : ''}"></span>`
                : `<span style="width:18px; height:0; border-top:${it.w}px ${it.dash ? 'dashed' : 'solid'} ${it.color}; display:inline-block;"></span>`)
            + `<span>${escapeHtml(it.text)}</span></span>`).join('');
    }
    /** Legend of an exported schema: the link types drawn (under the type
     *  colours), the custom categories in use, then the project palette.
     *  Same entries as the legend under the map, restricted to this map. */
    function exportLegendItems(counts) {
        const bs = (minimalOverlayData && minimalOverlayData.bundles) || [];
        const out = [];
        if (cableColorMode() !== 'media') {
            const types = new Set(bs.map(b => b.type));
            MINIMAL_LINK_TYPES.filter(t => types.has(t.key))
                .forEach(t => out.push({ color: linkColor(t.key), w: 2, dash: t.key === 'keepalive', text: currentLang === 'en' ? t.en : t.it }));
        }
        const cats = new Set(bs.map(b => minimalCustomCats.assignments[pillKey(b)]).filter(Boolean));
        Object.keys(minimalCustomCats.categories).filter(nm => cats.has(nm))
            .forEach(nm => out.push({ color: minimalCustomCats.categories[nm].color, w: 2, dash: (minimalCustomCats.categories[nm].dash || 'solid') !== 'solid', text: nm }));
        return out.concat(projectLegendItems(counts));
    }
    const LEGEND_ROW = 22;
    const legendHeight = n => 40 + n * LEGEND_ROW;
    // Wide enough for the longest entry, never under 240.
    function legendWidth(items) {
        const m = document.createElement('canvas').getContext('2d');
        m.font = '12px Arial';
        return Math.max(240, 68 + Math.max(0, ...items.map(it => m.measureText(it.text).width)));
    }
    // The legend drawn on a canvas context, (ox, oy) its top-left corner.
    function drawExportLegend(ctx, items, ox, oy) {
        const h = legendHeight(items.length), LEGEND_W = legendWidth(items);
        ctx.fillStyle = '#ffffff'; ctx.fillRect(ox, oy, LEGEND_W, h);
        ctx.strokeStyle = '#334155'; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.rect(ox, oy, LEGEND_W, h); ctx.stroke();
        ctx.fillStyle = '#0F172A'; ctx.font = 'bold 13px Arial'; ctx.textAlign = 'left'; ctx.textBaseline = 'middle';
        ctx.fillText(tr('legTitle'), ox + 12, oy + 18);
        items.forEach((it, i) => {
            const y = oy + 40 + i * LEGEND_ROW + LEGEND_ROW / 2 - 4;
            if (it.box) {
                ctx.fillStyle = it.box; ctx.fillRect(ox + 12, y - 6, 34, 12);
                ctx.strokeStyle = it.border; ctx.lineWidth = 1;
                ctx.beginPath(); ctx.rect(ox + 12, y - 6, 34, 12); ctx.stroke();
            } else {
                ctx.strokeStyle = it.color; ctx.lineWidth = it.w;
                ctx.setLineDash(it.dash ? [6, 4] : []);
                ctx.beginPath(); ctx.moveTo(ox + 12, y); ctx.lineTo(ox + 46, y); ctx.stroke();
                ctx.setLineDash([]);
            }
            ctx.fillStyle = '#0F172A'; ctx.font = '12px Arial';
            ctx.fillText(it.text, ox + 56, y);
        });
    }

    document.getElementById('minimalLegendWrap')?.addEventListener('change', (e) => {
        const inp = e.target.closest('input[data-action="set-minimal-link-color"]');
        if (inp && inp.dataset.key) {
            setMinimalLinkColor(inp.dataset.key, inp.value);
        }
    });

    function setMinimalLinkColor(key, val) {
        minimalLinkColors[key] = val;
        localStorage.setItem('minimalLinkColors', JSON.stringify(minimalLinkColors));
        renderMinimalLegend();
        loadInteractiveMap();
    }

    // ===== Categorie personalizzate per i link (assegnazione manuale) =====
    // ponytail: stessa idea della tabella tipo→colore sopra, ma per categorie
    // create dall'utente e assegnate a SINGOLI collegamenti (non per tipo).
    // Storage minimale in localStorage: { categories: {nome:{color,dash}},
    // assignments: {edgeKey:nome} }. edgeKey = stessa chiave stabile from~to~pcTag
    // già usata per le pillole Port-Channel spostabili (pillKey), così un solo
    // formato di chiave copre entrambe le feature.
    let minimalCustomCats = { categories: {}, assignments: {} };
    readMapState(() => {
        try {
            const parsed = JSON.parse(localStorage.getItem('minimalCustomCats') || '{}');
            minimalCustomCats.categories = parsed.categories || {};
            minimalCustomCats.assignments = parsed.assignments || {};
        } catch (e) { /* mantiene i default vuoti */ }
    });
    function saveMinimalCustomCats() { localStorage.setItem('minimalCustomCats', JSON.stringify(minimalCustomCats)); }
    function dashArrFor(style) { return style === 'dashed' ? [6, 4] : style === 'dotted' ? [2, 3] : null; }
    // Stile di una categoria personalizzata assegnata a un arco (se presente):
    // vince sempre sullo stile per-tipo standard in styleFor().
    function customStyleForEdge(edgeKey) {
        const nm = minimalCustomCats.assignments[edgeKey];
        const c = nm && minimalCustomCats.categories[nm];
        return c ? { color: c.color, dash: dashArrFor(c.dash) } : null;
    }
    function addMinimalCustomCat() {
        const nameInput = document.getElementById('minimalCatNameInput');
        const colorInput = document.getElementById('minimalCatColorInput');
        const dashInput = document.getElementById('minimalCatDashInput');
        const name = (nameInput?.value || '').trim();
        if (!name) return;
        minimalCustomCats.categories[name] = { color: colorInput?.value || '#607d8b', dash: dashInput?.value || 'solid' };
        saveMinimalCustomCats();
        if (nameInput) nameInput.value = '';
        renderMinimalCustomCatPanel();
        loadInteractiveMap();
    }
    function deleteMinimalCustomCat(name) {
        delete minimalCustomCats.categories[name];
        Object.keys(minimalCustomCats.assignments).forEach(k => {
            if (minimalCustomCats.assignments[k] === name) delete minimalCustomCats.assignments[k];
        });
        saveMinimalCustomCats();
        renderMinimalCustomCatPanel();
        loadInteractiveMap();
    }
    // Piccola UI di gestione accanto a legenda/color-picker: elenco categorie
    // (pallino colore + stile tratteggio + elimina) e form nativo per crearne una.
    function renderMinimalCustomCatPanel() {
        const box = document.getElementById('minimalCustomCatList');
        if (!box) return;
        const names = Object.keys(minimalCustomCats.categories);
        const dashLabel = d => d === 'dashed' ? (tr('topoDashed'))
                              : d === 'dotted' ? (tr('topoDotted'))
                              : (tr('topoSolid'));
        const rows = names.map(nm => {
            const c = minimalCustomCats.categories[nm];
            return `<div style="display:flex; align-items:center; gap:6px; padding:3px 0;">
                <span style="width:14px; height:14px; border-radius:0; background:${c.color}; border:1px solid var(--border); display:inline-block;"></span>
                <span style="flex:1; font-size:12px; color:var(--text);">${escapeHtml(nm)}</span>
                <span style="font-size:10px; color:var(--text-muted);">${dashLabel(c.dash)}</span>
                <button data-action="delete-minimal-custom-cat" data-name="${attrEsc(nm)}" title="${tr('uiDelete')}" style="background:none; border:none; color:var(--lamp-fault-ink); cursor:pointer; font-size:12px; padding:2px;"><i class="fa-solid fa-trash-can"></i></button>
            </div>`;
        }).join('') || `<div style="font-size:12px; color:var(--text-muted); padding:4px 0;">${tr('topoNoCategoriesYet')}</div>`;
        box.innerHTML = rows + `
            <div style="display:flex; align-items:center; gap:6px; margin-top:8px; padding-top:8px; border-top:1px solid var(--border);">
                <input id="minimalCatNameInput" type="text" aria-label="${escapeHtml(tr('topoName'))}" placeholder="${tr('topoName')}" style="flex:1; min-width:0;">
                <input id="minimalCatColorInput" type="color" aria-label="${escapeHtml(tr('lblMapSegColor'))}" value="#607d8b" style="width:24px; height:24px; padding:0; border:1px solid var(--border); border-radius:0; background:none; cursor:pointer;">
                <select id="minimalCatDashInput" aria-label="${escapeHtml(tr('topoLineStyle'))}">
                    <option value="solid">${tr('topoSolid')}</option>
                    <option value="dashed">${tr('topoDashed')}</option>
                    <option value="dotted">${tr('topoDotted')}</option>
                </select>
                <button data-action="add-minimal-custom-cat" title="${tr('topoAddCategory')}" style="background:var(--cta); color:var(--cta-text); border:none; border-radius:0; padding:4px 8px; cursor:pointer; font-size:12px;"><i class="fa-solid fa-plus"></i></button>
            </div>`;
    }

    document.getElementById('minimalCustomCatList')?.addEventListener('click', (e) => {
        const delBtn = e.target.closest('[data-action="delete-minimal-custom-cat"]');
        if (delBtn && delBtn.dataset.name) {
            deleteMinimalCustomCat(delBtn.dataset.name);
            return;
        }
        const addBtn = e.target.closest('[data-action="add-minimal-custom-cat"]');
        if (addBtn) {
            addMinimalCustomCat();
        }
    });
    // Menu contestuale (click destro su un cavo nella mappa minimalista) per
    // assegnare/rimuovere la categoria personalizzata di un singolo collegamento.
    function closeEdgeCatMenu() {
        const m = document.getElementById('edgeCatMenu');
        if (m) m.remove();
        document.removeEventListener('mousedown', closeEdgeCatMenuOutside, true);
    }
    function closeEdgeCatMenuOutside(ev) {
        const m = document.getElementById('edgeCatMenu');
        if (m && !m.contains(ev.target)) closeEdgeCatMenu();
    }
    function showEdgeCatMenu(x, y, edgeKey) {
        closeEdgeCatMenu();
        const names = Object.keys(minimalCustomCats.categories);
        const cur = minimalCustomCats.assignments[edgeKey];
        const div = document.createElement('div');
        div.id = 'edgeCatMenu';
        div.style.cssText = `position:fixed; left:${x}px; top:${y}px; z-index:9999; background:var(--surface-2); border:1px solid var(--border); border-radius:0; padding:6px; box-shadow:0 10px 30px rgba(0,0,0,0.5); font-family:inherit; font-size:12px; min-width:170px;`;
        const rowsHtml = names.length ? names.map(nm => `
            <div class="edgeCatRow" data-nm="${attrEsc(nm)}" style="display:flex; align-items:center; gap:6px; padding:4px 6px; border-radius:0; cursor:pointer; color:var(--text); ${nm===cur?'background:rgba(120,144,156,0.25);':''}">
                <span style="width:10px; height:10px; border-radius:50%; background:${minimalCustomCats.categories[nm].color}; display:inline-block;"></span>
                <span>${escapeHtml(nm)}</span>
            </div>`).join('')
            : `<div style="padding:4px 6px; color:var(--text-muted);">${tr('topoNoCustomCategoriesYet')}</div>`;
        const noneRow = `<div class="edgeCatRow" data-nm="" style="display:flex; align-items:center; gap:6px; padding:4px 6px; border-radius:0; cursor:pointer; color:var(--text-muted);">${tr('topoNoneDefaultStyle')}</div>`;
        // Backbone (between racks): marked by hand, drawn as a wide band in its medium's colour.
        const bbRow = `<div class="edgeCatRow" data-bb="1" style="display:flex; align-items:center; gap:6px; padding:4px 6px; border-radius:0; cursor:pointer; color:var(--text);">
            <span style="width:14px; display:inline-block;">${mapBackbones.has(edgeKey) ? '✓' : ''}</span><span>${escapeHtml(tr('topoBackbone'))}</span></div>`;
        // An uplink in access (flagged, or accepted before): accept it as intended, or flag it again.
        const bun = ((minimalOverlayData && minimalOverlayData.bundles) || []).find(b => pillKey(b) === edgeKey);
        const accRow = bun && (mapAccessOk.has(edgeKey) || endAccess(bun, bun.from) || endAccess(bun, bun.to))
            ? `<div class="edgeCatRow" data-acc="1" style="display:flex; align-items:center; gap:6px; padding:4px 6px; border-radius:0; cursor:pointer; color:var(--text);">
                <span style="width:14px; display:inline-block;">${mapAccessOk.has(edgeKey) ? '✓' : ''}</span><span>${escapeHtml(tr('topoAccessOk'))}</span></div>` : '';
        div.innerHTML = rowsHtml + `<div style="border-top:1px solid var(--border); margin:4px 0;"></div>` + noneRow
            + `<div style="border-top:1px solid var(--border); margin:4px 0;"></div>` + bbRow + accRow;
        document.body.appendChild(div);
        div.querySelectorAll('.edgeCatRow').forEach(row => {
            row.addEventListener('click', () => {
                if (row.hasAttribute('data-acc')) {
                    if (mapAccessOk.has(edgeKey)) mapAccessOk.delete(edgeKey); else mapAccessOk.add(edgeKey);
                    try { localStorage.setItem('mapAccessOk', JSON.stringify([...mapAccessOk])); } catch (e) { /* private window: this session only */ }
                    closeEdgeCatMenu();
                    loadInteractiveMap();
                    return;
                }
                if (row.hasAttribute('data-bb')) {
                    if (mapBackbones.has(edgeKey)) mapBackbones.delete(edgeKey); else mapBackbones.add(edgeKey);
                    try { localStorage.setItem('mapBackbones', JSON.stringify([...mapBackbones])); } catch (e) { /* private window: this session only */ }
                    closeEdgeCatMenu();
                    renderMinimalLegend();
                    if (networkInstance) networkInstance.redraw();
                    return;
                }
                const nm = row.getAttribute('data-nm');
                if (nm) minimalCustomCats.assignments[edgeKey] = nm;
                else delete minimalCustomCats.assignments[edgeKey];
                saveMinimalCustomCats();
                closeEdgeCatMenu();
                if (networkInstance) networkInstance.redraw();
            });
        });
        setTimeout(() => document.addEventListener('mousedown', closeEdgeCatMenuOutside, true), 0);
    }

    // Right click on a device in the schema: mark it (or the selection) "to be replaced".
    function showRenewMenu(x, y, ids) {
        closeEdgeCatMenu();
        const on = ids.every(id => mapRenew.has(id));
        const div = document.createElement('div');
        div.id = 'edgeCatMenu';
        div.setAttribute('role', 'menu');
        div.style.cssText = `position:fixed; left:${Math.min(x, innerWidth - 190)}px; top:${y}px; z-index:9999; background:var(--surface-2); border:1px solid var(--border); padding:6px; box-shadow:0 10px 30px rgba(0,0,0,0.5); font-size:12px; min-width:170px;`;
        div.innerHTML = `<button type="button" role="menuitem" style="display:flex; gap:6px; width:100%; text-align:left; padding:4px 6px; border:0; background:transparent; color:var(--text); font:inherit; cursor:pointer;"><span style="width:14px;">${on ? '✓' : ''}</span><span>${escapeHtml(tr('legRenew'))}</span></button>`;
        document.body.appendChild(div);
        div.querySelector('button')?.addEventListener('click', () => {
            ids.forEach(id => { if (on) mapRenew.delete(id); else mapRenew.add(id); });
            try { localStorage.setItem('mapRenew', JSON.stringify([...mapRenew])); } catch (e) { /* private window: this session only */ }
            closeEdgeCatMenu();
            loadInteractiveMap();
        });
        div.querySelector('button')?.focus();
        setTimeout(() => document.addEventListener('mousedown', closeEdgeCatMenuOutside, true), 0);
    }

    // Hierarchy view: right click on a card (or on a selection) moves it to a
    // level by name, one level up or down, or back to the automatic level.
    function closeLevelMenu() {
        const m = document.getElementById('layeredLevelMenu');
        if (m) m.remove();
        document.removeEventListener('mousedown', closeLevelMenuOutside, true);
    }
    function closeLevelMenuOutside(ev) {
        const m = document.getElementById('layeredLevelMenu');
        if (m && !m.contains(ev.target)) closeLevelMenu();
    }
    function showLevelMenu(x, y, ids) {
        closeLevelMenu();
        const nameOf = layeredLevelNamer();
        const cur = new Set(ids.map(id => layeredAssigned[id] || 0));
        const last = Math.max(0, ...Object.values(layeredAssigned)) + 1;   // one empty level below the last
        const manual = layeredLevels[layeredGroup] || {};
        const head = ids.length > 1 ? tr('topoNDevices', { n: ids.length })
            : String(((networkInstance.body.data.nodes.get(ids[0]) || {}).labelVal) || ids[0]);
        const item = (to, text, on) => `<button type="button" role="menuitem" data-to="${to}" class="layered-level-item" style="display:block; width:100%; text-align:left; padding:5px 8px; border:0; background:${on ? 'rgba(120,144,156,0.25)' : 'transparent'}; color:var(--text); font:inherit; cursor:pointer;">${text}</button>`;
        const sep = '<div style="border-top:1px solid var(--border); margin:4px 0;"></div>';
        const levels = Array.from({ length: last + 1 }, (_, lv) => {
            const on = cur.size === 1 && cur.has(lv);
            return item(lv, `${on ? '● ' : ''}${escapeHtml(nameOf(lv))}`, on);
        }).join('');
        const div = document.createElement('div');
        div.id = 'layeredLevelMenu';
        div.setAttribute('role', 'menu');
        div.setAttribute('aria-label', tr('topoMoveToLevel'));
        div.style.cssText = `position:fixed; left:${Math.min(x, innerWidth - 230)}px; top:${Math.min(y, innerHeight - 40 - 30 * (last + 5))}px; z-index:9999; background:var(--surface-2); border:1px solid var(--border); padding:6px; box-shadow:0 10px 30px rgba(0,0,0,0.5); font-size:12px; min-width:210px;`;
        div.innerHTML = `<div style="padding:4px 8px; color:var(--text-muted); font-size:11px;">${escapeHtml(head)} · ${escapeHtml(tr('topoMoveToLevel'))}</div>`
            + levels + sep
            + item('up', `↑ ${escapeHtml(tr('topoLevelUp'))} <span style="color:var(--text-muted);">Alt+↑</span>`)
            + item('down', `↓ ${escapeHtml(tr('topoLevelDown'))} <span style="color:var(--text-muted);">Alt+↓</span>`)
            + (ids.some(id => id in manual) ? sep + item('auto', `↺ ${escapeHtml(tr('topoLevelAuto'))}`) : '');
        document.body.appendChild(div);
        // The card's hover tooltip would sit on top of the menu.
        document.querySelectorAll('#networkGraphContainer .vis-tooltip').forEach(t => { /** @type {HTMLElement} */ (t).style.visibility = 'hidden'; });
        div.addEventListener('click', ev => {
            const b = /** @type {HTMLElement} */ (ev.target).closest('[data-to]');
            if (!b) return;
            const to = b.getAttribute('data-to');
            closeLevelMenu();
            moveLayeredLevels(ids, id => to === 'auto' ? null
                : to === 'up' ? (layeredAssigned[id] || 0) - 1
                : to === 'down' ? (layeredAssigned[id] || 0) + 1 : +to);
        });
        div.addEventListener('keydown', ev => {
            if (ev.key === 'Escape') { closeLevelMenu(); document.getElementById('networkGraphContainer')?.focus({ preventScroll: true }); }
        });
        /** @type {HTMLElement|null} */ (div.querySelector('[data-to]'))?.focus();
        setTimeout(() => document.addEventListener('mousedown', closeLevelMenuOutside, true), 0);
    }
    document.getElementById('networkGraphContainer')?.addEventListener('contextmenu', ev => {
        if (getMapView() !== 'layered' || !networkInstance) return;
        const r = /** @type {HTMLElement} */ (ev.currentTarget).getBoundingClientRect();
        const id = networkInstance.getNodeAt({ x: ev.clientX - r.left, y: ev.clientY - r.top });
        if (id === undefined) return;
        ev.preventDefault();
        let ids = networkInstance.getSelectedNodes();
        if (!ids.includes(id)) { ids = [id]; networkInstance.selectNodes(ids); }
        showLevelMenu(ev.clientX, ev.clientY, ids);
    });

    // Costruisce nodi/archi/opzioni per la vista minimalista dai medesimi dati già
    // filtrati della mappa classica. Nodi = riquadri con nome in grassetto e
    // vendor/modello sulla seconda riga; i Port-Channel sono SEMPRE visibili come
    // un arco aggregato con etichetta "Po1" + coppie di interfacce membro sotto.
    // Port-channel name shown at each end of a bundle, beside the bracket that
    // groups its member ports. Empty for plain links and keepalives.
    function pcEndTags(b) {
        if (b.type !== 'pc' && b.type !== 'peer') return { from: '', to: '' };
        return b.asymmetricPc ? { from: b.localLabel, to: b.remoteLabel } : { from: b.label, to: b.label };
    }

    function buildMinimalGraph(nodeData, linkData, opts) {
        const S = MINIMAL_MAP_STYLE;
        const showVtpDomain = !!(opts && opts.showVtpDomain);
        // Tooltip al passaggio del mouse: opt-in tramite l'interruttore dedicato.
        // Le informazioni Port-Channel restano comunque SEMPRE visibili come
        // etichette permanenti sul disegno.
        const hoverInfo     = !!(opts && opts.hoverInfo);

        // Raggruppamento spaziale per Sede: ogni gruppo riceve un "centro" su una
        // circonferenza e i suoi nodi partono da lì (la fisica mantiene i cluster).
        // vis.js non supporta i riquadri tratteggiati di raggruppamento: si
        // approssima con la sola vicinanza spaziale.
        const zoneOf = {};
        nodeData.forEach(n => { zoneOf[n.id] = topoZone(n); });
        const groups = [...new Set(nodeData.map(n => zoneOf[n.id].key))];
        const groupCenter = {};
        groups.forEach((g, i) => {
            const angle = (2 * Math.PI * i) / groups.length;
            const radius = groups.length > 1 ? 600 : 0;
            groupCenter[g] = { x: Math.cos(angle) * radius, y: Math.sin(angle) * radius };
        });

        const compact = schemaCompactLeaves(nodeData, linkData, GROUPABLE_TYPES);
        const nodes = nodeData.map((n, idx) => {
            const scan = globalVersions[scanKey(n.id, n.group)] || { version: tr('topoNotDetected'), status: n.status };
            const effectiveStatus = mapNodeStatus(n);
            n.status = effectiveStatus;
            const matchedDev = globalDevices.find(d => d.IP === n.id);
            const resolvedVendor = (n.vendor && n.vendor !== 'discovered')
                ? n.vendor : (matchedDev && matchedDev.Vendor ? matchedDev.Vendor : 'discovered');

            // Seconda riga del riquadro: vendor + modello (es. "Cisco N9K-C93180YC-EX")
            const vendorTxt = (resolvedVendor && resolvedVendor !== 'discovered')
                ? resolvedVendor.charAt(0).toUpperCase() + resolvedVendor.slice(1) : '';
            // Se il nodo è uno stack la riga diventa "N × <vendor> <modello> in STACK".
            const stack = nodeStack(n);
            const modelLine = stack
                ? stackLine(stack, vendorTxt, n.model || n.platform)
                : [vendorTxt, n.model || n.platform || ''].filter(Boolean).join(' ').trim();
            // Riga di management (piccola, in corsivo/attenuata): VLAN + IP di
            // gestione mostrati DENTRO il riquadro. La VLAN arriva dal backend
            // (SVI con l'IP di management); se assente si mostra solo l'IP.
            const mgmtIp = n.is_group ? '' : (n.mgmt_ip || (n.status === 'discovered' ? n.reported_ip : n.id) || '');
            const mgmtBits = [];
            if (n.mgmt_vlan) mgmtBits.push((tr('topoVlan')) + n.mgmt_vlan);
            if (mgmtIp) mgmtBits.push(mgmtIp);
            const mgmtLine = mgmtBits.join('  ·  ');
            let label = `<b>${n.label}</b>`;
            // Small leaf box: name and address only.
            if (compact.has(n.id)) { if (mgmtIp) label += `\n<i>${mgmtIp}</i>`; }
            else {
                if (modelLine) label += `\n${modelLine}`;
                if (mgmtLine)  label += `\n<i>${mgmtLine}</i>`;
            }
            if (n.is_ref) label = `<b>${n.label}</b>\n<i>→ ${n.ref_name}</i>`;
            else if (showVtpDomain && n.vtp_domain) {
                const vtpModeTxt = n.vtp_mode ? String(n.vtp_mode).toLowerCase() : '';
                label += `\nVTP: ${vtpModeTxt ? `${n.vtp_domain} · ${vtpModeTxt}` : n.vtp_domain}`;
            }

            // Riempimento pastello per categoria; col toggle VTP il bordo assume il
            // colore del dominio VTP (il riempimento resta neutro e leggibile).
            const fill = S.node.fill[n.device_type] || S.node.fill.other;
            const border = showVtpDomain && n.vtp_domain ? vtpDomainColor(n.vtp_domain) : S.node.borderColor;

            // Posizione iniziale: attorno al centro del proprio gruppo/Sede.
            const c = groupCenter[zoneOf[n.id].key] || { x: 0, y: 0 };
            const jitter = 180;

            return {
                id: n.id,
                shape: S.node.shape,
                shapeProperties: { borderRadius: S.node.borderRadius, borderDashes: n.is_ref ? [5, 4] : false },
                margin: compact.has(n.id) ? { top: 5, right: 10, bottom: 5, left: 10 } : S.node.margin,
                _compact: compact.has(n.id),
                label,
                title: n.is_ref ? mapRefTooltip(n) : hoverInfo ? (n.is_group ? groupTooltip(n) : createNodeTooltip(n, scan, resolvedVendor)) : undefined,
                borderWidth: (stack && stack.health === 'degraded') ? S.node.borderWidth + 1
                           : (showVtpDomain && n.vtp_domain ? 2 : S.node.borderWidth),
                borderWidthSelected: S.node.borderWidth + 1,
                // vis.js bolds a selected node's label by default: the box,
                // sized by its label, grew on every click.
                chosen: { label: false, node: true },
                color: {
                    background: fill, border,
                    highlight: { background: fill, border: '#1a2430' },
                    hover: { background: fill, border: '#1a2430' }
                },
                opacity: (effectiveStatus === 'offline') ? S.node.offlineOpacity : 1,
                _type: n.device_type, _offline: effectiveStatus === 'offline',   // read by the map legend
                font: S.node.font,
                x: c.x + ((idx * 137) % (2 * jitter)) - jitter,
                y: c.y + ((idx * 89)  % (2 * jitter)) - jitter,
                nodeDataVal: n,
                // Testi della targhetta (nome + vendor/modello) usati dal
                // dimensionamento per garantire che le etichette di porta
                // disegnate ai bordi non collidano mai col nome centrale.
                _nameTexts: [n.label || '', modelLine, mgmtLine]
            };
        });

        // Fasci Port-Channel/vPC con ≥2 interfacce membro: disegnati come linee
        // parallele separate (una per cavo fisico) con etichette di porta a ciascun
        // estremo e un'ellisse "Po/vPC" che attraversa il gruppo (stile Cisco Visio).
        // Questi non producono un arco vis.js visibile: sono resi nell'overlay
        // afterDrawing. Un arco invisibile viene comunque creato per mantenere la
        // fisica (attrazione tra i due nodi) e il tooltip.
        // Mappa id→label per riconoscere coppie di peer vPC (es. EX_1/EX_2, Nexus-A/
        // Nexus-B) dagli hostname, e info di raggruppamento per i contenitori Sede.
        const labelById = {};
        nodeData.forEach(n => { labelById[n.id] = n.label || n.id; });
        // vPC esiste solo su NX-OS: la coppia peer va confermata dalla
        // piattaforma (modello/platform Nexus), altrimenti un normale
        // Port-channel tra "SW1"/"SW2" verrebbe etichettato a torto "poX/vpc"
        // (fix §9.7 del piano). Heuristica hostname mantenuta SOLO come
        // condizione aggiuntiva, mai da sola.
        const isNxos = {};
        nodeData.forEach(n => {
            isNxos[n.id] = /nexus|nx-?os|\bn[359]k\b/i.test(
                [n.model, n.platform, n.version].filter(Boolean).join(' '));
        });
        const isMgmtPort = p => /mgmt|ma\d|management/i.test(p || '');
        // Due nodi formano una coppia peer se gli hostname condividono lo stesso
        // prefisso e differiscono solo per il suffisso finale (1/2, A/B, _1/_2…).
        const looksLikePeerPair = (a, b) => {
            const na = String(a || '').split('.')[0], nb = String(b || '').split('.')[0];
            if (!na || !nb || na.toLowerCase() === nb.toLowerCase()) return false;
            const strip = s => s.replace(/[ _-]?([12]|[ab])$/i, '');
            const ra = strip(na), rb = strip(nb);
            return ra && ra.toLowerCase() === rb.toLowerCase() && ra !== na && rb !== nb;
        };

        // Info raggruppamento per Sede/Gruppo (contenitore tratteggiato nell'overlay).
        const groupsInfo = groups.map(g => {
            const ids = nodeData.filter(n => zoneOf[n.id].key === g).map(n => n.id);
            return { group: ids.length ? zoneOf[ids[0]].label : '', ids };
        }).filter(gi => gi.ids.length > 0);

        const bundles = [];
        // Requisiti di dimensione per nodo: per far stare TUTTE le etichette di porta
        // disegnate dentro il riquadro (Fix dimensionamento dinamico). Per ciascun
        // nodo si tiene lo "spread" massimo (n. membri × spaziatura) e la larghezza
        // massima del testo di porta, misurata con lo stesso font dell'overlay.
        const _measCanvas = document.createElement('canvas');
        const _measCtx = _measCanvas.getContext('2d');
        _measCtx.font = '9px Arial, Helvetica, sans-serif';
        const measurePort = t => t ? _measCtx.measureText(t).width : 0;
        // Bracket (4 gap + 4 tick + 4 gap) + Port-channel name in bold 10px.
        const measureTag = t => {
            if (!t) return 0;
            _measCtx.font = 'bold 10px Arial, Helvetica, sans-serif';
            const w = _measCtx.measureText(t).width;
            _measCtx.font = '9px Arial, Helvetica, sans-serif';
            return w + 12;
        };
        // Rows by level, as in the hierarchy view: the core on top, its
        // children below. A physics layout scattered the boxes at random and
        // every cable crossed half the drawing to reach its peer. The level
        // also tells which side of the box each cable uses (sizing below).
        const levels = computeLayeredLevels(nodeData, linkData, (opts && opts.group) || '');
        const nodeReq = {};   // id -> { spread, labelW, N, S, E }: port slots per side
        const bumpReq = (id, peer, spread, labelW, slots, portW) => {
            const r = nodeReq[id] || (nodeReq[id] = { spread: 0, labelW: 0, portW: 0, N: 0, S: 0, E: 0 });
            r.spread = Math.max(r.spread, spread);
            r.labelW = Math.max(r.labelW, labelW);
            r.portW = Math.max(r.portW, portW);
            const lv = levels[id] || 0, pl = levels[peer] || 0;
            // Same row: E/W beside a neighbour, over the top (N) otherwise.
            if (pl < lv) r.N += slots; else if (pl > lv) r.S += slots; else { r.N += slots; r.E += slots; }
        };
        const edges = linkData.map(l => {
            const isPC      = !!l.is_portchannel;
            // Peer vPC: mgmt0↔mgmt0 = peer-keepalive; PortChannel tra una coppia di
            // peer (hostname appaiati) = peer-link. Entrambi resi in verde.
            // Entrambi gli estremi devono essere NX-OS (o il backend deve
            // marcare esplicitamente l.is_vpc): mai vPC su piattaforme IOS.
            const bothNxos = !!(isNxos[l.source] && isNxos[l.target]);
            const isKeepalive = bothNxos && isMgmtPort(l.local_port) && isMgmtPort(l.remote_port);
            const isPeerLink  = isPC && (l.is_vpc === true ||
                (bothNxos && looksLikePeerPair(labelById[l.source], labelById[l.target])));

            const localPorts  = (Array.isArray(l.local_ports)  && l.local_ports.length)  ? l.local_ports  : [l.local_port];
            const remotePorts = (Array.isArray(l.remote_ports) && l.remote_ports.length) ? l.remote_ports : [l.remote_port];
            const members       = localPorts.map(shortIface).filter(Boolean).join(', ');
            const remoteMembers = remotePorts.map(shortIface).filter(Boolean).join(', ');
            // Nome aggregato per-lato: il Port-channel può avere id diverso sui due
            // estremi (es. Po1 su A, Po4 su B). Se differiscono si etichetta ciascun
            // estremo col proprio id; se coincidono si tiene la pillola centrale.
            const ends = pcEnds(l);
            // pcTag also keys the saved pill positions (pillKey): it keeps
            // its old value, the per-end names are only for display.
            const pcTag = l.pc_name ? shortIface(l.pc_name) : (l.member_count > 1 ? `LAG ×${l.member_count}` : 'LAG');
            const localPcTag  = ends.local;
            const remotePcTag = ends.remote;
            const asymmetricPc = !ends.same;

            // OGNI collegamento è reso dall'overlay ortogonale con stile
            // UNIFORME (Fix rappresentazione standardizzata): i Port-Channel
            // come fascio di cavi paralleli attraversati dalla pillola ovale
            // (anche quando è nota una sola interfaccia membro), i link
            // semplici come cavo singolo ortogonale con le etichette di porta
            // sul bordo interno del riquadro (Fix porte non aggregate).
            // L'arco vis.js resta sempre invisibile: mantiene solo fisica,
            // selezione e tooltip.
            const clean = s => (s && s !== 'Vicino' && s !== 'Neighbor') ? s : '';
            const memberPairs = [];
            const maxMembers = Math.max(localPorts.length, remotePorts.length);
            if (isPC && maxMembers > 1) {
                for (let i = 0; i < maxMembers; i++) {
                    memberPairs.push({
                        local:  shortIface(localPorts[i]  || localPorts[localPorts.length - 1]   || ''),
                        remote: shortIface(remotePorts[i] || remotePorts[remotePorts.length - 1] || '')
                    });
                }
            } else {
                memberPairs.push({ local: clean(shortIface(l.local_port)),
                                   remote: clean(shortIface(l.remote_port)) });
            }
            const type = (isKeepalive && !isPC) ? 'keepalive'
                       : (isPeerLink ? 'peer' : (isPC ? 'pc' : 'link'));
            // ponytail: formato etichetta "poX/vpc" quando vPC, "poX" altrimenti,
            // con 'po' minuscolo (richiesta utente). lc() abbassa il prefisso Po→po.
            const lc = t => (t || '').replace(/^Po/i, 'po');
            bundles.push({
                from: l.source, to: l.target,
                pcTag, members: memberPairs,
                // 'peer' = peer-link vPC (verde), 'pc' = aggregato dati (rame),
                // 'keepalive' = mgmt0↔mgmt0 (verde tratteggiato), 'link' = semplice.
                type,
                label: type === 'peer' ? `${lc(pcTag)}/vpc`
                     : (type === 'pc' ? lc(pcTag)
                     : (type === 'keepalive' ? 'peer-keepalive' : '')),
                localPcTag, remotePcTag, asymmetricPc: isPC && asymmetricPc,
                // Etichette per-estremo quando i nomi differiscono tra i due lati.
                localLabel:  isPeerLink ? `${lc(localPcTag)}/vpc`  : lc(localPcTag),
                remoteLabel: isPeerLink ? `${lc(remotePcTag)}/vpc` : lc(remotePcTag)
            });

            // Requisiti di spazio per i due nodi: lo spread dei cavi, la
            // larghezza del testo di porta più lungo su ciascun lato e il
            // numero di slot occupati sul perimetro del riquadro.
            // The Port-channel bracket and its name sit beside the port labels,
            // so they count toward the same width.
            const spread = (memberPairs.length - 1) * 11;
            const tags = pcEndTags(bundles[bundles.length - 1]);
            const locP = Math.max(...memberPairs.map(m => measurePort(m.local)), 0);
            const remP = Math.max(...memberPairs.map(m => measurePort(m.remote)), 0);
            bumpReq(l.source, l.target, spread, locP + measureTag(tags.from), memberPairs.length, locP);
            bumpReq(l.target, l.source, spread, remP + measureTag(tags.to), memberPairs.length, remP);

            const tip = document.createElement('div');
            tip.innerHTML = `<div style="font-family:var(--font-main); min-width:180px; color:var(--text); font-size:11px;">
                <strong style="color:var(--primary);">${escapeHtml(l.source)} ⇄ ${escapeHtml(l.target)}</strong>
                ${isPC ? `<div style="margin-top:4px; color:var(--text-muted);">${tr('topoAggregate')}: <span style="color:var(--warning);">${escapeHtml(ends.text)}</span>${l.member_count > 1 ? ` · ${l.member_count} ${tr('topoMembers')}` : ''}</div>
                <div style="font-family:var(--font-code); font-size:10px; margin-top:2px;">${escapeHtml(members||'—')} ⇄ ${escapeHtml(remoteMembers||'—')}</div>`
                : `<div style="font-family:var(--font-code); font-size:10px; margin-top:4px;">${escapeHtml(shortIface(l.local_port)||'—')} ⇄ ${escapeHtml(shortIface(l.remote_port)||'—')}</div>`}
            </div>`;

            // Tutto il disegno visibile avviene nell'overlay: l'arco vis.js è
            // sempre trasparente e serve solo per fisica, selezione e tooltip.
            return {
                from: l.source, to: l.target,
                srcLink: l,   // for the draw.io export
                label: '',
                title: hoverInfo ? tip : undefined,
                color: { color: 'rgba(0,0,0,0)', highlight: 'rgba(0,0,0,0)', hover: 'rgba(0,0,0,0)' },
                width: 0.0001,
                arrows: { to: { enabled: false } },
                smooth: { type: 'continuous', roundness: 0.2 }
            };
        });

        // Dimensionamento dinamico dei riquadri (Fix auto-expanding + Fix
        // leggibilità etichette): larghezza e altezza minime tali che il blocco
        // di testo centrale (nome + vendor/modello + riga management) e TUTTE le
        // etichette di porta disegnate ai bordi dall'overlay convivano con un
        // buffer costante, senza mai sovrapporsi né toccare il bordo.
        //
        // Causa radice risolta QUI (layout condiviso, non toppe per-lato): sui
        // lati N/S l'overlay impila le etichette di porta a partire dal bordo
        // VERSO il centro (una per riga, LINE_H px); con molte porte finivano
        // sopra il nome. Riserviamo al centro una "fascia nome" e cresciamo il
        // riquadro così che la pila peggiore (tutti gli slot su un solo lato)
        // resti separata dalla fascia nome di almeno BUF px. Sui lati E/W le
        // etichette stanno sul bordo, già separate dal nome dalla larghezza.
        const INSET = 13;       // distanza etichetta↔bordo (buffer ampio, ≥ richiesto)
        const LINE_H = 11;      // passo di impilamento/etichetta (= 'spacing' overlay)
        const BUF = 6;          // buffer costante etichetta↔fascia-nome / ↔bordo
        const EDGE_INSET = 14;  // margine ancoraggi dagli angoli (= overlay)
        nodes.forEach(nd => {
            const r = nodeReq[nd.id];
            // Leaf box: its own port name is not printed inside it, so no room is reserved.
            if (nd._compact) { nd.widthConstraint = { minimum: 90 }; return; }
            if (!r) return;
            _measCtx.font = 'bold 12px Arial, Helvetica, sans-serif';
            const nameW = _measCtx.measureText(nd._nameTexts[0] || '').width;
            _measCtx.font = '12px Arial, Helvetica, sans-serif';
            const modelW = _measCtx.measureText(nd._nameTexts[1] || '').width;
            _measCtx.font = 'italic 10px Arial, Helvetica, sans-serif';
            const mgmtW = _measCtx.measureText(nd._nameTexts[2] || '').width;
            const textW = Math.max(nameW, modelW, mgmtW);
            nd._textW = textW;
            // Fascia verticale occupata dal blocco nome (righe non vuote × ~14px).
            const nameLines = nd._nameTexts.filter(Boolean).length || 1;
            const nameH = nameLines * 14;
            // Sized for the sides the row layout really uses: the labels of the
            // top and bottom stacks stay clear of the centred name, and E/W
            // labels only widen a box that has a neighbour on its own row.
            // Sizing for every slot on one side drew the core as a tall empty
            // column.
            // Top/bottom: vertical labels, then the bracket, then the Po name
            // at one of two depths (9 + label + 4 + 2 x 11).
            const depth = (r.N || r.S) ? r.portW + 35 : INSET;
            const minH = Math.max(2 * (depth + BUF) + nameH, r.E * LINE_H + 2 * EDGE_INSET, 46);
            const minW = Math.max(textW + (r.E ? 2 * (r.labelW + INSET + BUF) : 2 * INSET),
                                  Math.max(r.N, r.S) * LINE_H + 2 * EDGE_INSET, 100);
            nd.widthConstraint  = { minimum: Math.round(minW) };
            nd.heightConstraint = { minimum: Math.round(minH) };
            // Width the box needs if the overlay ends up drawing E/W labels
            // anyway (boxes of side-by-side sites, a dragged box): the overlay
            // grows the box to it, see drawMinimalOverlay.
            nd._ewMinW = Math.round(textW + 2 * (r.labelW + INSET + BUF));
        });

        // Ladder: looked for even when not chosen, so the toolbar can offer it.
        const info = {};
        nodeData.forEach(n => { info[n.id] = n; });
        const forcedPair = corePairOf((opts && opts.group) || '');
        const labelOf = id => (info[id] || {}).label || id;
        const ladder = schemaLadderPlan(bundles, id => levels[id] || 0, id => (info[id] || {}).device_type,
                                        labelOf, GROUPABLE_TYPES, forcedPair,
                                        schemaLayout() !== 'rows');
        // The pair found without the Core menu: suggested there.
        const auto = forcedPair ? schemaLadderPlan(bundles, id => levels[id] || 0, id => (info[id] || {}).device_type,
                                                   labelOf, GROUPABLE_TYPES, null, true) : ladder;
        const suggested = auto ? [auto.A, auto.B] : null;
        mapPortInfo = {};
        // Cable members carry short names (Te1/1/4), the backend the backup's (TenGigabitEthernet1/1/4).
        nodeData.forEach(n => {
            if (n.port_info) mapPortInfo[n.id] = Object.fromEntries(Object.entries(n.port_info).map(([k, v]) => [shortIface(k), v]));
        });
        mapAccessUplink = accessUplinks(bundles.filter(b => !mapAccessOk.has(pillKey(b))), id => (info[id] || {}).device_type, id => levels[id] || 0, portFact);
        // A switch behind an uplink that is not a trunk: red, as in the legend.
        mapRenewShown = nodes.some(nd => mapRenew.has(nd.id));
        nodes.forEach(nd => {
            if (mapAccessUplink.nodes.has(nd.id)) nd.color = Object.assign({}, nd.color, { background: '#FF8080', border: '#7F1D1D' });
            // The hand mark wins: it is a decision, the red is only a reading.
            if (mapRenew.has(nd.id)) nd.color = Object.assign({}, nd.color, { background: '#FFFF00', border: '#806600' });
        });
        const segModel = segModelFor(nodeData, linkData, ladder ? [ladder.A, ladder.B] : forcedPair);
        if (ladder) ladder.segCols = ladderSegmentColumns(ladder, segModel, segEffective().segments, bundles, labelOf);
        if (ladder && hLadderMode()) { hMergeCorelessZones(ladder, bundles); sizeHLadderBoxes(nodes, bundles, ladder); }
        else if (ladder && schemaLayout() === 'ladder') {
            sizeLadderBoxes(nodes, bundles, ladder);
            ladder.segCols.forEach(c => { if (c.ladder) sizeLadderBoxes(nodes, bundles, c.ladder); });
        }

        // Final x/y come from packSchemaRows() once vis.js has sized the boxes.
        nodes.forEach((nd, i) => { nd.schemaLevel = levels[nd.id] || 0; nd.x = i * 400; nd.y = nd.schemaLevel * 400; });
        const options = {
            layout: { improvedLayout: false, randomSeed: 42 },
            physics: { enabled: false },
            interaction: { hover: hoverInfo, hoverConnectedEdges: hoverInfo, selectConnectedEdges: true, tooltipDelay: 150, dragNodes: true, dragView: true, zoomView: true, multiselect: true },
            nodes: { shadow: { enabled: false } },
            edges: { smooth: { type: 'continuous', roundness: 0.2 }, shadow: { enabled: false } }
        };

        return { nodes, edges, options, bundles, groupsInfo, ladder, segModel, suggested };
    }

    // Bundle key (from~to~tag): keys label offsets, hover and link categories.
    let pillDrag = null;       // label being dragged: {key, startM, orig}
    let hoverBundleKey = null; // pillKey of the bundle under the mouse
    const pillKey = b => `${b.from}~${b.to}~${b.pcTag || ''}`;

    // ===== Schema readability: focus, port labels, wrapped rows, grouped uplinks =====
    // Hover beats focus: while the mouse is on a cable only that one stays lit.
    function schemaDimmed(b, key, hoverKey, focusId) {
        if (hoverKey) return key !== hoverKey;
        if (focusId) return !(b.ends || [b.from, b.to]).includes(focusId);
        return false;
    }
    function schemaNeighbors(bundles, focusId) {
        const out = new Set([focusId]);
        bundles.forEach(b => {
            const ends = b.ends || [b.from, b.to];
            if (ends.includes(focusId)) ends.forEach(id => out.add(id));
        });
        return out;
    }
    // Unknown stored value: every label, as before the setting existed.
    function schemaPortLabelVisible(mode, b, focusId) {
        if (mode === 'none') return false;
        if (mode === 'focus') return !!focusId && (b.ends || [b.from, b.to]).includes(focusId);
        return true;
    }
    // Two staggered sub-rows: each lower box sits centred in the gap of the
    // upper row, so its straight drop passes between the upper boxes. A
    // third sub-row would not narrow it: the drop clearance fixes the step.
    // ponytail: clearance is gap/2 each side of the box centre, so a box with
    // more than ~6 cables on its top side can still graze its upper neighbours.
    function zigzagRow(widths, gap) {
        const maxW = Math.max(...widths), step = maxW / 2 + gap / 2;
        return widths.map((w, i) => ({ x: maxW / 2 + i * step, sub: i % 2 }));
    }
    // Core pairs whose shared uplinks can be drawn as one cable each. A pair:
    // same level, boxes overlapping in height, nothing of that level between
    // them, a bundle joining them (or both named in the Core menu: `forced`)
    // and at least two targets cabled to both.
    function schemaUplinkGroups(bundles, ids, levelOf, boxOf, forced) {
        const pk = (a, c) => a < c ? a + '|' + c : c + '|' + a;
        const between = {}, nbrs = {};
        bundles.forEach(b => {
            (between[pk(b.from, b.to)] || (between[pk(b.from, b.to)] = [])).push(b);
            (nbrs[b.from] || (nbrs[b.from] = new Set())).add(b.to);
            (nbrs[b.to] || (nbrs[b.to] = new Set())).add(b.from);
        });
        const forcedSet = new Set((forced || []).map(p => pk(p[0], p[1])));
        const used = new Set(), consumed = new Set(), out = [];
        const tryPair = (p, q) => {
            if (used.has(p) || used.has(q)) return;
            if (!boxOf(p) || !boxOf(q) || levelOf(p) !== levelOf(q)) return;
            if (boxOf(p).left > boxOf(q).left) [p, q] = [q, p];
            const L = boxOf(p), R = boxOf(q);
            if (Math.min(L.bottom, R.bottom) <= Math.max(L.top, R.top)) return;
            const lv = levelOf(p);
            if (ids.some(o => o !== p && o !== q && levelOf(o) === lv
                && (bo => bo && bo.right > L.right && bo.left < R.left)(boxOf(o)))) return;
            if (!between[pk(p, q)] && !forcedSet.has(pk(p, q))) return;
            // A cable already merged into another pair's group is not shared again.
            const shared = [...(nbrs[p] || [])].filter(t => t !== q && nbrs[q] && nbrs[q].has(t)
                && ![...between[pk(p, t)], ...between[pk(q, t)]].some(x => consumed.has(x)));
            if (shared.length < 2) return;
            used.add(p); used.add(q);
            const id = '__pair:' + p + '|' + q;
            shared.forEach(t => {
                const parts = [...between[pk(p, t)], ...between[pk(q, t)]];
                parts.forEach(x => consumed.add(x));
                out.push({ id, pair: [p, q], target: t, parts });
            });
        };
        (forced || []).forEach(pq => { if (ids.includes(pq[0]) && ids.includes(pq[1])) tryPair(pq[0], pq[1]); });
        const byLevel = {};
        ids.forEach(id => { if (boxOf(id)) (byLevel[levelOf(id)] || (byLevel[levelOf(id)] = [])).push(id); });
        Object.values(byLevel).forEach(row => {
            row.sort((a, c) => boxOf(a).left - boxOf(c).left);
            for (let i = 0; i + 1 < row.length; i++) tryPair(row[i], row[i + 1]);
        });
        return out.sort((a, c) => a.target.localeCompare(c.target) || a.id.localeCompare(c.id));
    }
    // Access points in a column: single-homed leaves of the given types, per
    // parent, sorted by id. {"<parent>": ["<leaf>", ...]}
    function schemaLeafColumns(bundles, typeOf, types) {
        const peers = {};
        bundles.forEach(b => {
            (peers[b.from] || (peers[b.from] = new Set())).add(b.to);
            (peers[b.to] || (peers[b.to] = new Set())).add(b.from);
        });
        const out = {};
        Object.keys(peers).sort().forEach(id => {
            if (peers[id].size !== 1 || !types.includes(typeOf(id))) return;
            const parent = [...peers[id]][0];
            if (types.includes(typeOf(parent))) return;
            (out[parent] || (out[parent] = [])).push(id);
        });
        return out;
    }
    // "Ladder" layout of the Schema view, for a site where most devices hang
    // from both cores of a pair: core A on the left, core B on the right,
    // everything they serve stacked in one column between them. Cables to A
    // enter each box on its left edge, cables to B on its right. Devices
    // below a column device stand under it, one step in; its single-homed
    // leaves (APs...) in rows under it. Returns null when the site does not
    // look like that: fewer than 2 dual-homed devices or under 60%.
    // forced: a pair named in the Core menu. labelOf orders the column.
    const LADDER_MIN_SHARE = 0.6;
    const LADDER_MAX_DEPTH = 4;
    function schemaLadderPlan(bundles, levelOf, typeOf, labelOf, leafTypes, forced, chosen) {
        const nbrs = {};
        bundles.forEach(b => {
            if (b.type === 'keepalive') return;
            (nbrs[b.from] || (nbrs[b.from] = new Set())).add(b.to);
            (nbrs[b.to] || (nbrs[b.to] = new Set())).add(b.from);
        });
        const below = (id, lv) => (levelOf(id) || 0) > lv;
        const shared = (p, q) => [...(nbrs[p] || [])].filter(t => t !== q && nbrs[q] && nbrs[q].has(t) && below(t, levelOf(p) || 0)).length;
        // The pair: the one named in the Core menu, else the two linked boxes
        // of one level sharing the most devices below them.
        let pair = forced && nbrs[forced[0]] && nbrs[forced[1]] ? forced : null;
        if (!pair) {
            let best = 0;
            bundles.forEach(b => {
                if (b.from === b.to || (levelOf(b.from) || 0) !== (levelOf(b.to) || 0)) return;
                if (leafTypes.includes(typeOf(b.from)) || leafTypes.includes(typeOf(b.to))) return;
                const s = shared(b.from, b.to);
                if (s > best) { best = s; pair = [b.from, b.to]; }
            });
        }
        if (!pair) return null;
        const byLabel = (x, y) => String(labelOf(x)).localeCompare(String(labelOf(y)), undefined, { numeric: true });
        const [A, B] = [...pair].sort(byLabel);
        const lv = Math.max(levelOf(A) || 0, levelOf(B) || 0);
        const near = [...new Set([...(nbrs[A] || []), ...(nbrs[B] || [])])].filter(id => id !== A && id !== B);
        const roots = near.filter(id => below(id, lv)).sort(byLabel);
        // A device on one core that also hangs from a dual-homed one stands
        // under it (its core cable still gets a lane), not as a column row,
        // and does not count against the share.
        // Same for one hanging from a single-homed column device already kept:
        // left as its own row it sorted to the bottom, its cable crossing the column.
        const isDual = id => nbrs[A].has(id) && nbrs[B].has(id);
        const top = [];
        roots.forEach(id => {
            if (isDual(id) || !roots.some(d => d !== id && (isDual(d) || top.includes(d)) && nbrs[d].has(id))) top.push(id);
        });
        const dual = top.filter(isDual).length;
        // The share only decides whether to offer it: once chosen, devices added
        // later (discovered neighbours) must not switch the map back to rows.
        // A pair named in the Core menu is the user's call (two firewalls feeding
        // a core switch each have no device cabled to both): always a ladder.
        if (pair !== forced && (dual < 2 || (!chosen && dual / top.length < LADDER_MIN_SHARE))) return null;
        // Upstream left to right by the core it is cabled to (A only, both,
        // B only), then by name: a firewall on B alone drawn over A crossed the other's cables.
        const side = id => (!nbrs[id].has(B) ? 0 : nbrs[id].has(A) ? 1 : 2);
        const upstream = near.filter(id => !below(id, lv)).sort((x, y) => side(x) - side(y) || byLabel(x, y));
        // Each device is placed once, under the first column device reaching it.
        const placed = new Set([A, B, ...upstream, ...top]);
        const members = [], leaves = {};
        const visit = (id, depth, parent) => {
            members.push({ id, depth: Math.min(depth, LADDER_MAX_DEPTH), parent });
            const kids = [...(nbrs[id] || [])].filter(k => !placed.has(k)).sort(byLabel);
            kids.forEach(k => placed.add(k));
            const lf = kids.filter(k => leafTypes.includes(typeOf(k)) && nbrs[k].size === 1);
            if (lf.length) leaves[id] = lf;
            kids.filter(k => !lf.includes(k)).forEach(k => visit(k, depth + 1, id));
        };
        top.forEach(r => visit(r, 0, null));
        return { A, B, upstream, members, leaves, dual, total: top.length };
    }
    /** One ladder column per network segment, right of the cores. A zone
     *  with cores and members is a ladder of its own (c.ladder: A and/or B,
     *  its devices in a column between them); otherwise its gateways stand
     *  in a row on top and the rest hangs from them. Each device once, one
     *  step in per level; a single-homed device outside every segment goes
     *  with the segment device it hangs from. Zones sharing a core sit side
     *  by side, the core on their border (c.joinCore: the left core the zone
     *  shares with the one before). The column devices leave the main
     *  column; a main device whose parent left becomes a top row. */
    function ladderSegmentColumns(plan, model, segs, bundles, labelOf) {
        const of = model.of;
        const nbrs = {};
        bundles.forEach(b => {
            if (b.type === 'keepalive') return;
            (nbrs[b.from] || (nbrs[b.from] = new Set())).add(b.to);
            (nbrs[b.to] || (nbrs[b.to] = new Set())).add(b.from);
        });
        const byLabel = (x, y) => String(labelOf(x)).localeCompare(String(labelOf(y)), undefined, { numeric: true });
        const core = id => id === plan.A || id === plan.B;
        const placed = new Set();
        let cols = segs.map(s => {
            const zc = ((model.cores || {})[s.id] || []).filter(id => nbrs[id]);
            const mine = Object.keys(of).filter(id => of[id] === s.id && nbrs[id]).sort(byLabel);
            const gateways = zc.length ? zc.slice() : mine.filter(id => model.gateways[s.id].has(id));
            gateways.forEach(id => placed.add(id));
            const members = [];
            const visit = (id, depth, parent) => {
                if (parent !== null || !gateways.includes(id)) members.push({ id, depth: Math.min(depth, LADDER_MAX_DEPTH), parent });
                const kids = [...nbrs[id]].filter(k => !placed.has(k) && !core(k)
                    && (of[k] === s.id || (!of[k] && nbrs[k].size === 1))).sort(byLabel);
                kids.forEach(k => placed.add(k));
                kids.forEach(k => visit(k, parent === null && gateways.includes(id) ? 0 : depth + 1, id));
            };
            if (zc.length) {
                // As in the main ladder: whoever has a cable to a core is a top row.
                const top = mine.filter(id => !placed.has(id) && zc.some(c => nbrs[c].has(id)));
                top.forEach(id => placed.add(id));
                // Each device under the top row nearest to it (breadth first):
                // a ring between the two cores splits in two halves instead of
                // hanging whole from the first switch.
                const below = {}, queue = top.slice();
                for (let i = 0; i < queue.length; i++) {
                    const ks = [...nbrs[queue[i]]].filter(k => !placed.has(k) && !core(k)
                        && (of[k] === s.id || (!of[k] && nbrs[k].size === 1))).sort(byLabel);
                    ks.forEach(k => placed.add(k));
                    below[queue[i]] = ks;
                    queue.push(...ks);
                }
                // An only child stays in line: a chain is a straight stack, not a staircase.
                const put = (id, depth, parent) => {
                    members.push({ id, depth: Math.min(depth, LADDER_MAX_DEPTH), parent });
                    below[id].forEach(k => put(k, below[id].length > 1 ? depth + 1 : depth, id));
                };
                top.forEach(id => put(id, 0, null));
            } else gateways.forEach(id => visit(id, 0, null));
            mine.forEach(id => { if (!placed.has(id)) { placed.add(id); visit(id, 0, null); } });
            return { id: s.id, name: s.name, color: s.color, gateways, cores: zc, members };
        }).filter(c => c.gateways.length || c.members.length);
        if (!placed.size) return [];
        // Zones sharing a core in a row: the shared one right in the first, left in the next.
        // ponytail: a core shared by 3+ zones borders two of them; the others reach it by cable.
        const rest = cols.slice(), order = [];
        while (rest.length) {
            let c = rest.shift();
            order.push(c);
            for (;;) {
                const i = rest.findIndex(d => d.cores.some(id => id !== c.joinCore && c.cores.includes(id)));
                if (i < 0) break;
                const next = rest.splice(i, 1)[0], sh = next.cores.find(id => id !== c.joinCore && c.cores.includes(id));
                c.cores = [...c.cores.filter(id => id !== sh), sh];
                next.cores = [sh, ...next.cores.filter(id => id !== sh)];
                next.joinCore = sh;
                order.push(next);
                c = next;
            }
        }
        cols = order;
        const drawn = new Set();
        cols.forEach((c, i) => {
            const own = c.cores.filter(id => !drawn.has(id) || id === c.joinCore);
            own.forEach(id => drawn.add(id));
            if (!own.length || !c.members.length) { delete c.joinCore; return; }
            const right = cols[i + 1] && cols[i + 1].joinCore;
            // One core: on the left, unless the next zone shares it.
            const [A, B] = own.length === 2 ? own : own[0] === right && own[0] !== c.joinCore ? [null, own[0]] : [own[0], null];
            c.ladder = { A, B, upstream: [], members: c.members, leaves: {} };
        });
        plan.upstream = plan.upstream.filter(id => !placed.has(id));
        const depth = {};
        plan.members = plan.members.filter(m => !placed.has(m.id));
        plan.members.forEach(m => {
            if (m.parent && depth[m.parent] === undefined) m.parent = null;
            m.depth = m.parent ? Math.min(depth[m.parent] + 1, LADDER_MAX_DEPTH) : 0;
            depth[m.id] = m.depth;
        });
        Object.keys(plan.leaves).forEach(p => {
            const ls = placed.has(p) ? [] : plan.leaves[p].filter(id => !placed.has(id));
            if (ls.length) plan.leaves[p] = ls; else delete plan.leaves[p];
        });
        return cols;
    }
    // Every device of a segment column: its cores, gateways and members.
    const segColIds = c => [...new Set([...(c.cores || []), ...c.gateways, ...c.members.map(m => m.id)])];
    // Schema arrangement: 'rows' (one row per level), 'ladder' (above) or
    // the horizontal ladder, 'hladder' / 'hladder-below'.
    function schemaLayout() {
        const v = schemaPref('schemaLayout', 'rows');
        return ['ladder', 'hladder', 'hladder-below'].includes(v) ? v : 'rows';
    }
    // The ladder of the map drawn now, when the user chose it and the site fits.
    function schemaLadderActive() {
        return getMapView() === 'minimal' && schemaLayout() !== 'rows' && minimalOverlayData && minimalOverlayData.ladder || null;
    }
    // Toolbar hint: a dual-core site drawn in rows is offered the ladder.
    function updateLadderHint(plan) {
        const btn = document.getElementById('mapLadderHint');
        if (!btn) return;
        btn.hidden = !plan || getMapView() !== 'minimal' || schemaLayout() !== 'rows';
        if (!btn.hidden) btn.querySelector('span').textContent = tr('mapLadderHint', { n: plan.dual, t: plan.total });
    }
    function setSchemaLayout(v) {
        setSchemaPref('schemaLayout', v);
        const sel = /** @type {HTMLSelectElement|null} */ (document.getElementById('schemaLayout'));
        if (sel) sel.value = schemaLayout();
        schemaRetidy = true;
        redrawInteractiveMap();
    }
    const LADDER_IN = 40;        // step in per level under a column device
    const LADDER_GAP = 80;       // core edge to column: room for the lanes' turn
    const LADDER_SEG_GAP = 140;  // between the cores and a segment column, and between columns
    const LADDER_PORT_W = 70;    // room inside a column box for a port name on each side
    const LADDER_LANE = 18;      // core lane spacing: one vertical port name between two lanes
    const LADDER_PAR = 20;       // parallel cables of one bundle: a port name fits under each
    const LADDER_BRANCH = 44;    // trunk to leaf: room for the switch port name
    const LADDER_LEAF_GAP = 8;   // between two rows of leaves
    const LADDER_LEAF_W = 110;   // a leaf box's width, with margin over the _compact minimum of 90
    const LADDER_PO_STEP = 12;   // a Po name in the core moves up by this when it would touch its neighbour
    const LADDER_AP_GAP = 16;    // between two leaves of a row: a cable of the second row runs down it
    const LADDER_ROW_GAP = 18;   // between the two rows of leaves
    const LADDER_LEAF_LANE = 8;  // 'col' leaves: one lane each
    const LADDER_PORT_BAND = 20; // bottom of a switch with leaves or children: their ports
    // Ports as written on a ladder cable end: a range when they run on
    // (Gi1/0/23–24), else a list.
    function compressPorts(ports) {
        const sp = ports.map(p => /^(.*?)(\d+)$/.exec(p));
        if (sp.length < 2 || sp.some(m => !m || m[1] !== sp[0][1])) return ports.join(', ');
        const n = sp.map(m => Number(m[2]));
        return n.every((v, i) => !i || v === n[i - 1] + 1) ? `${sp[0][1]}${n[0]}–${n[n.length - 1]}` : ports.join(', ');
    }
    // A device's own end of a ladder cable: its ports and its Po name.
    function ladderOwnEnd(b, id) {
        const tags = pcEndTags(b), po = b.from === id ? tags.from : tags.to;
        return [compressPorts(b.members.map(mm => (b.from === id ? mm.local : mm.remote) || '').filter(Boolean)), po].filter(Boolean).join(' ');
    }
    // Left offset of a column device's leaves: past the step in, and far
    // enough that the first leaf's port (centred on its cable) starts 8px
    // after the children's ports, written from the trunk at left + 20.
    function ladderLeafOffset(kidW, leafPortW, lw) {
        return Math.max(LADDER_IN, kidW ? 20 + kidW + 8 - lw / 2 + leafPortW / 2 : 0);
    }
    // Leaves of a column device side by side in [aLeft, colRight]: one row, or
    // two with the second half a step over. null: they do not fit (one column).
    function ladderLeafRows(aLeft, colRight, n, lw) {
        const pitch = lw + LADDER_AP_GAP, room = colRight - aLeft;
        if (n * pitch - LADDER_AP_GAP <= room) return { rows: 1, c1: n };
        const c1 = Math.ceil(n / 2), c2 = n - c1;
        return c1 * pitch - LADDER_AP_GAP <= room && pitch / 2 + c2 * pitch - LADDER_AP_GAP <= room ? { rows: 2, c1 } : null;
    }
    // Column boxes share one width per level, so every cable from B ends on the
    // same right edge; the cores are wide enough for one lane per cable.
    function sizeLadderBoxes(nodes, bundles, plan) {
        const byId = {};
        nodes.forEach(nd => { byId[nd.id] = nd; });
        const inCol = new Set(plan.members.map(m => m.id));
        const core = id => id === plan.A || id === plan.B;
        const isPo = b => !!(pcEndTags(b).from || pcEndTags(b).to);
        const meas = document.createElement('canvas').getContext('2d');
        const textW = (t, font) => { meas.font = font; return meas.measureText(t || '').width; };
        // Side of a column box: its port names, and for a Po the bracket and name beside them.
        let sideW = LADDER_PORT_W;
        bundles.forEach(b => {
            const id = core(b.from) && inCol.has(b.to) ? b.to : core(b.to) && inCol.has(b.from) ? b.from : null;
            if (!id || !isPo(b)) return;
            const mine = b.from === id;
            const portW = Math.max(0, ...b.members.map(mm => textW(mine ? mm.local : mm.remote, '9px Arial, Helvetica, sans-serif')));
            const nameW = textW(mine ? pcEndTags(b).from : pcEndTags(b).to, 'bold 10px Arial, Helvetica, sans-serif');
            sideW = Math.max(sideW, 5 + portW + 8 + nameW + 10);
        });
        // Widths of the ports written along a column device's bottom edge: its
        // children's (one line from the trunk) and its leaves' (one per cable).
        const PORT_FONT = '9px Arial, Helvetica, sans-serif';
        const link = (p, q) => bundles.find(b => b.type !== 'keepalive' && ((b.from === p && b.to === q) || (b.from === q && b.to === p)));
        plan.kidPortW = {};
        plan.leafPortW = {};
        plan.members.forEach(m => {
            const kids = plan.members.filter(x => x.parent === m.id).map(x => link(m.id, x.id)).filter(Boolean);
            if (kids.length) plan.kidPortW[m.id] = textW(kids.map(b => ladderOwnEnd(b, m.id)).filter(Boolean).join(' · '), PORT_FONT);
            const ls = (plan.leaves[m.id] || []).map(l => link(m.id, l)).filter(Boolean);
            if (ls.length) plan.leafPortW[m.id] = Math.max(...ls.map(b => textW((b.from === m.id ? b.members[0].local : b.members[0].remote) || '', PORT_FONT)));
        });
        let W = 240;
        plan.members.forEach(m => {
            const nd = byId[m.id];
            if (nd) W = Math.max(W, (nd._textW || 60) + 2 * sideW + m.depth * LADDER_IN);
            // Room for up to 6 leaves in two staggered rows; more go in one column.
            const n = (plan.leaves[m.id] || []).length;
            if (n > 1 && n <= 6) {
                const pitch = LADDER_LEAF_W + LADDER_AP_GAP, c1 = Math.ceil(n / 2);
                const off = ladderLeafOffset(plan.kidPortW[m.id] || 0, plan.leafPortW[m.id] || 0, LADDER_LEAF_W);
                W = Math.max(W, m.depth * LADDER_IN + off + (n > 2 ? pitch / 2 : 0) + c1 * pitch - LADDER_AP_GAP);
            }
        });
        plan.W = Math.ceil(W);
        // Cables per core side: parallel ones need height for a name under each.
        const cables = (id, core) => bundles.filter(b => (b.from === core && b.to === id) || (b.to === core && b.from === id))
            .reduce((t, b) => t + b.members.length, 0);
        plan.members.forEach(m => {
            const nd = byId[m.id];
            if (!nd) return;
            const w = plan.W - m.depth * LADDER_IN;
            nd.widthConstraint = { minimum: w, maximum: w };
            const nA = cables(m.id, plan.A), nB = cables(m.id, plan.B);
            let h = Math.max(46, (Math.max(nA, nB) - 1) * LADDER_PAR + 32);
            // Under a parent, A's cables come in from the top, above the trunk's branch.
            if (m.depth && nA) h = Math.max(h, 2 * ((nA - 1) * LADDER_PAR + 22));
            // Ports of its leaves' and children's cables, inside along the bottom edge.
            if ((plan.leaves[m.id] || []).length || plan.members.some(x => x.parent === m.id)) h += LADDER_PORT_BAND;
            nd.heightConstraint = { minimum: h };
        });
        [plan.A, plan.B].forEach(c => {
            const nd = byId[c];
            if (!nd) return;
            const mine = bundles.filter(b => (b.from === c && inCol.has(b.to)) || (b.to === c && inCol.has(b.from)));
            const lanes = mine.reduce((t, b) => t + b.members.length, 0);
            const min = Math.max((nd.widthConstraint && nd.widthConstraint.minimum) || 0, 40 + lanes * LADDER_LANE);
            nd.widthConstraint = { minimum: min };
            // Port names stand inside the core, upward from its bottom edge,
            // Po brackets and names above them (at most `levels` steps up, see
            // drawLadderCables): all of it below the centred name and below
            // the cables of the link between the cores, which enter mid-side.
            const longest = Math.max(0, ...mine.flatMap(b => b.members.map(mm => String((b.from === c ? mm.local : mm.remote) || '').length)));
            const nameH = ((nd._nameTexts || []).filter(Boolean).length || 1) * 14;
            const pos = mine.filter(isPo);
            const nameW = Math.max(0, ...pos.map(b => textW(b.from === c ? pcEndTags(b).from : pcEndTags(b).to, 'bold 10px Arial, Helvetica, sans-serif')));
            const levels = Math.min(pos.length, Math.ceil((nameW + 6) / LADDER_LANE));
            const band = pos.length ? 4 + levels * LADDER_PO_STEP : 0;
            const peer = bundles.filter(b => b.type !== 'keepalive' && core(b.from) && core(b.to)).reduce((t, b) => t + b.members.length, 0);
            const half = Math.max(nameH / 2, peer ? (peer - 1) * 5.5 + 6 : 0) + longest * 5.2 + 12 + band;
            const h = Math.max((nd.heightConstraint && nd.heightConstraint.minimum) || 0, 2 * half);
            nd.heightConstraint = { minimum: Math.ceil(h) };
        });
    }
    // Leaves drawn as small boxes in the Schema view: single-homed devices of
    // the given types (APs, phones, cameras...), never a group box. Sized like
    // a switch, with room reserved for port stacks, an AP box was ~190px tall.
    function schemaCompactLeaves(nodes, links, types) {
        const deg = {};
        links.forEach(l => { deg[l.source] = (deg[l.source] || 0) + 1; deg[l.target] = (deg[l.target] || 0) + 1; });
        return new Set(nodes.filter(n => !n.is_group && types.includes(n.device_type) && deg[n.id] === 1).map(n => n.id));
    }
    // "Column" mode: a switch is as tall as the AP column beside it. The
    // tidy sets it, but every render rebuilds the boxes, so it is set again.
    function growSchemaColumnParents() {
        // Not in the ladder: its leaves stand under the switch, not beside it.
        if (schemaApMode() !== 'column' || !networkInstance || !minimalOverlayData || schemaLadderActive()) return;
        const ds = networkInstance.body.data.nodes;
        const bb = id => { try { return networkInstance.getBoundingBox(id); } catch (e) { return null; } };
        const cols = schemaLeafColumns(minimalOverlayData.bundles || [], id => ((ds.get(id) || {}).nodeDataVal || {}).device_type, GROUPABLE_TYPES);
        const grow = [];
        Object.entries(cols).forEach(([p, ls]) => {
            const pb = bb(p), lb = ls.map(bb);
            if (!pb || lb.some(x => !x)) return;
            const h = lb.reduce((t, x) => t + x.bottom - x.top, 0) + 6 * (ls.length - 1);   // 6 = COL_GAP
            if (h > pb.bottom - pb.top + 0.5) grow.push({ id: p, heightConstraint: { minimum: Math.ceil(h) } });
        });
        if (grow.length) ds.update(grow);
    }
    // Schema access-point mode: 'each' (one box per AP, as before), 'group'
    // (the hierarchy's collapsed group) or 'column' (stacked under the switch).
    function schemaApMode() {
        const v = schemaPref('schemaApMode', 'each');
        return v === 'group' || v === 'column' ? v : 'each';
    }
    // Set before a redraw whose new boxes need the full tidy (AP mode, a group
    // opened or closed): placed at the end of their row they land far away.
    // 'group' keeps the zoom, true fits the new layout.
    /** @type {boolean|'group'} */
    let schemaRetidy = false;
    // Preferences: storage can throw (private window, blocked site data).
    function schemaPref(key, fallback) {
        try { const v = localStorage.getItem(key); return v === null ? fallback : v; } catch (e) { return fallback; }
    }
    // Long rows wrap by default on the pages of the map; the whole network keeps one row per level.
    const schemaWraps = () => schemaPref('schemaWrap', mapPageKey() ? '1' : '0') === '1';
    function setSchemaPref(key, value) {
        try { localStorage.setItem(key, value); } catch (e) { /* still applies to this page */ }
    }
    let schemaFocusId = null;
    // base: the node's own opacity (offline is already dimmed).
    function schemaNodeOpacity(base, kept) { return kept ? base : Math.min(base, 0.35); }
    // Focused node and its neighbours stay as they are, the rest fades; null clears.
    function applySchemaFocus(id) {
        schemaFocusId = id || null;
        if (!networkInstance) return;
        const ds = networkInstance.body.data.nodes;
        const keep = schemaFocusId && minimalOverlayData ? schemaNeighbors(minimalOverlayData.bundles || [], schemaFocusId) : null;
        ds.update(ds.getIds().map(nid => {
            const nd = ds.get(nid);
            if (nd._baseOpacity === undefined) nd._baseOpacity = nd.opacity ?? 1;
            return { id: nid, opacity: schemaNodeOpacity(nd._baseOpacity, !keep || keep.has(nid)) };
        }));
        networkInstance.redraw();
    }
    const routeMemo = {};      // pillKey -> { h, over }: last route shape, for hysteresis
    // Scostamento delle ETICHETTE di testo (es. "po1"), indipendente dalla
    // pillola: ogni cartiglio è trascinabile per conto suo e viene persistito.
    let labelAdjust = {};
    readMapState(() => { try { labelAdjust = JSON.parse(localStorage.getItem('minimalLabelAdjust') || '{}'); } catch (e) { labelAdjust = {}; } });
    let labelHitboxes = [];    // ricostruiti a ogni disegno: {key, x,y,w,h}
    const labelAdj = key => labelAdjust[key] || { dx: 0, dy: 0 };
    // ponytail: hit-test per l'assegnazione categoria via click destro sul cavo.
    // Stessa chiave stabile di pillKey; segmenti ricostruiti a ogni disegno.
    let edgeHitSegs = [];      // [{key, segs:[[x1,y1,x2,y2], ...]}]
    function distToSegment(px, py, x1, y1, x2, y2) {
        const dx = x2 - x1, dy = y2 - y1;
        const len2 = dx * dx + dy * dy;
        let t = len2 ? ((px - x1) * dx + (py - y1) * dy) / len2 : 0;
        t = Math.max(0, Math.min(1, t));
        return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
    }
    function hitEdgeAt(m, threshold) {
        threshold = threshold || 6;
        let best = null, bestD = threshold;
        edgeHitSegs.forEach(e => e.segs.forEach(s => {
            const d = distToSegment(m.x, m.y, s[0], s[1], s[2], s[3]);
            if (d < bestD) { bestD = d; best = e.key; }
        }));
        return best;
    }
    let pillInteractionReady = false;
    function initPillInteraction() {
        if (pillInteractionReady) return;
        const container = document.getElementById('networkGraphContainer');
        if (!container) return;
        pillInteractionReady = true;
        // Suggerimento d'uso (tooltip nativo del contenitore).
        container.title = tr('topoPortChannelPillDrag');
        // Punto del mouse in coordinate RETE (le stesse dell'overlay).
        const toNet = ev => {
            const cv = container.querySelector('canvas');
            const rect = (cv || container).getBoundingClientRect();
            return networkInstance.DOMtoCanvas({ x: ev.clientX - rect.left, y: ev.clientY - rect.top });
        };
        const hitAt = m => {
            // Last drawn sits on top: scan in reverse.
            for (let i = labelHitboxes.length - 1; i >= 0; i--) {
                const p = labelHitboxes[i];
                if (m.x >= p.x && m.x <= p.x + p.w && m.y >= p.y && m.y <= p.y + p.h) return { p };
            }
            return null;
        };
        // Capture sul contenitore: intercetta PRIMA di vis.js così il trascinamento
        // della pillola non fa panning/selezione della vista. Vis.js (Hammer)
        // ascolta i POINTER event, non solo mousedown: vanno bloccati entrambi,
        // altrimenti trascinando la pillola si muove anche tutta la mappa.
        const beginPillDrag = ev => {
            if (getMapView() !== 'minimal' || !networkInstance) return;
            const hit = hitAt(toNet(ev));
            if (!hit) return;
            ev.preventDefault(); ev.stopPropagation();
            if (pillDrag) return; // già iniziato dall'altro tipo di evento
            const a = labelAdj(hit.p.key);
            pillDrag = { key: hit.p.key, startM: toNet(ev), orig: { dx: a.dx, dy: a.dy } };
            container.style.cursor = 'move';
        };
        container.addEventListener('pointerdown', beginPillDrag, true);
        container.addEventListener('mousedown', beginPillDrag, true);
        container.addEventListener('touchstart', ev => {
            // Blocca anche il touch: Hammer altrimenti avvia il pan della mappa.
            if (pillDrag) { ev.preventDefault(); ev.stopPropagation(); }
        }, true);
        window.addEventListener('mousemove', ev => {
            if (!pillDrag || !networkInstance) return;
            const m = toNet(ev);
            const la = labelAdjust[pillDrag.key] || (labelAdjust[pillDrag.key] = {});
            la.dx = pillDrag.orig.dx + (m.x - pillDrag.startM.x);
            la.dy = pillDrag.orig.dy + (m.y - pillDrag.startM.y);
            networkInstance.redraw();
        });
        const endDrag = () => {
            if (!pillDrag) return;
            pillDrag = null;
            localStorage.setItem('minimalLabelAdjust', JSON.stringify(labelAdjust));
            if (pillInteractionReady) document.getElementById('networkGraphContainer').style.cursor = '';
        };
        window.addEventListener('mouseup', endDrag);
        window.addEventListener('pointerup', endDrag);
        // Hovering a cable or pill dims every other bundle, so its members
        // can be followed through a crowded stretch.
        const setHover = key => {
            if (key === hoverBundleKey) return;
            hoverBundleKey = key;
            networkInstance.redraw();
        };
        container.addEventListener('mousemove', ev => {
            if (pillDrag || getMapView() !== 'minimal' || !networkInstance) return;
            const m = toNet(ev);
            setHover(hitEdgeAt(m));
        });
        container.addEventListener('mouseleave', () => { if (networkInstance) setHover(null); });
        // Click destro su un cavo: menu per assegnare/rimuovere una categoria
        // personalizzata al collegamento (Task categorie link).
        container.addEventListener('contextmenu', ev => {
            if (getMapView() !== 'minimal' || !networkInstance) return;
            const key = hitEdgeAt(toNet(ev));
            if (key) { ev.preventDefault(); showEdgeCatMenu(ev.clientX, ev.clientY, key); return; }
            const r = container.getBoundingClientRect();
            const id = networkInstance.getNodeAt({ x: ev.clientX - r.left, y: ev.clientY - r.top });
            if (id === undefined) return;
            ev.preventDefault();
            let ids = networkInstance.getSelectedNodes();
            if (!ids.includes(id)) { ids = [id]; networkInstance.selectNodes(ids); }
            showRenewMenu(ev.clientX, ev.clientY, ids);
        });
    }

    // ===== Overlay Visio (contenitori Sede + fasci Port-Channel / vPC / peer) =====
    // Contesto già trasformato da vis.js nelle coordinate della rete. Disegna:
    //  1) contenitori tratteggiati per Sede/Gruppo con etichetta;
    //  2) per ogni fascio, un cavo ORTOGONALE (a gradino, no diagonali) per ogni
    //     interfaccia membro, spaziati così da non sovrapporsi nelle pieghe;
    //  3) le etichette di porta sul bordo INTERNO del riquadro, nel punto d'aggancio;
    //  4) una "pillola" traslucida verticale che attraversa i cavi paralleli con il
    //     nome dell'aggregato (es. "Po2 / vPC2"). Rame per i dati, verde per i peer.
    function drawMinimalOverlay(ctx, bundles, groupsInfo) {
        if (!networkInstance) return;
        const S = MINIMAL_MAP_STYLE;
        initPillInteraction();
        labelHitboxes = [];  // ricostruiti sotto per il drag delle etichette
        edgeHitSegs = [];    // ricostruiti sotto per l'hit-test del menu categorie
        const deferredTags = [];

        // --- 1) Contenitori di raggruppamento per Sede/Gruppo ------------------
        // Not in the Visio export: there every site has its own page, named after it.
        if (Array.isArray(groupsInfo) && groupsInfo.length > 1 && !visioConnectorSink) {
            ctx.save();
            ctx.setLineDash([8, 5]);
            ctx.lineWidth = 1.2;
            groupsInfo.forEach(gi => {
                let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity, found = 0;
                gi.ids.forEach(id => {
                    let bb; try { bb = networkInstance.getBoundingBox(id); } catch (e) { bb = null; }
                    if (!bb) return;
                    found++;
                    minX = Math.min(minX, bb.left);  minY = Math.min(minY, bb.top);
                    maxX = Math.max(maxX, bb.right); maxY = Math.max(maxY, bb.bottom);
                });
                if (!found) return;
                const pad = 28;
                minX -= pad; minY -= pad; maxX += pad; maxY += pad;
                ctx.strokeStyle = S.edge.group.stroke;
                ctx.fillStyle = S.edge.group.fill;
                ctx.beginPath();
                ctx.rect(minX, minY, maxX - minX, maxY - minY);
                ctx.fill();
                ctx.stroke();
                // Etichetta Sede in alto a sinistra del contenitore.
                ctx.setLineDash([]);
                ctx.font = 'bold 11px Arial, Helvetica, sans-serif';
                ctx.textAlign = 'left';
                ctx.textBaseline = 'bottom';
                ctx.fillStyle = S.edge.group.font;
                ctx.fillText(gi.group, minX + 4, minY - 3);
                ctx.setLineDash([8, 5]);
            });
            ctx.restore();
        }
        if (!Array.isArray(bundles) || !bundles.length) return;

        const spacing = 11;         // distanza tra cavi paralleli / slot di porta
        const EDGE_INSET = 14;      // margine degli ancoraggi dagli angoli del riquadro
        const labelMode = schemaPortLabelMode();

        const realBox = id => { try { return networkInstance.getBoundingBox(id); } catch (e) { return null; } };
        // Grouped uplinks: one cable per target from a virtual '__pair:p|q'
        // box, the union of the two cores. A drawing change only: the vis
        // nodes stay as they are and the drawer still lists every port.
        // ponytail: recomputed every frame, O(boxes²); cache per render if big sites stutter.
        const pairBox = {};
        // Not on the export: Visio glues connectors to real boxes and wants every port name.
        if (!visioConnectorSink && schemaPref('schemaGroupUplinks', '0') === '1') {
            const ds0 = networkInstance.body.data.nodes;
            const roots = rootsOf(layeredGroup);
            const forced = Object.values(roots).filter(l => l.length === 2);
            const groups = schemaUplinkGroups(bundles, ds0.getIds().map(String),
                id => (ds0.get(id) || {}).schemaLevel, realBox, forced);
            if (groups.length) {
                const grouped = new Set(groups.flatMap(gr => gr.parts));
                const merged = groups.map(gr => {
                    const a = realBox(gr.pair[0]), c = realBox(gr.pair[1]);
                    pairBox[gr.id] = { left: Math.min(a.left, c.left), right: Math.max(a.right, c.right),
                                       top: Math.min(a.top, c.top), bottom: Math.max(a.bottom, c.bottom) };
                    return { from: gr.id, to: gr.target, ends: [...gr.pair, gr.target],
                             members: [{ local: '', remote: '' }],
                             type: gr.parts.some(p => p.type === 'pc' || p.type === 'peer') ? 'pc' : 'link',
                             pcTag: '', label: '', grouped: '×' + gr.parts.length };
                });
                bundles = bundles.filter(b => !grouped.has(b)).concat(merged);
                // One bar under each pair, from core to core: the grouped
                // cables hang from it instead of from the empty gap.
                ctx.save();
                ctx.strokeStyle = linkColor('link');
                ctx.lineWidth = 4;
                ctx.lineCap = 'butt';
                [...new Set(groups.map(gr => gr.id))].forEach(id => {
                    const [p, q] = groups.find(gr => gr.id === id).pair.map(realBox);
                    const y = pairBox[id].bottom, xa = (p.left + p.right) / 2, xb = (q.left + q.right) / 2;
                    ctx.beginPath();
                    ctx.moveTo(xa, y);
                    ctx.lineTo(xb, y);
                    // A shorter core reaches down to the bar.
                    [[xa, p], [xb, q]].forEach(([x, bx]) => { if (bx.bottom < y) { ctx.moveTo(x, bx.bottom); ctx.lineTo(x, y); } });
                    ctx.stroke();
                });
                ctx.restore();
            }
        }
        // "Column" AP mode: the APs stand beside their switch (see
        // packSchemaRows). One stub leaves the switch's right edge into a
        // vertical spine, a branch runs from it into each AP with the switch
        // port written above it. The normal route would cross the boxes.
        if (schemaApMode() === 'column' && !schemaLadderActive()) {
            const dsc = networkInstance.body.data.nodes;
            const cols = schemaLeafColumns(bundles, id => ((dsc.get(id) || {}).nodeDataVal || {}).device_type, GROUPABLE_TYPES);
            const leafOf = {};
            Object.entries(cols).forEach(([p, ls]) => ls.forEach(l => { leafOf[l] = p; }));
            const spineB = bundles.filter(b => leafOf[b.from] === b.to || leafOf[b.to] === b.from);
            if (spineB.length) {
                bundles = bundles.filter(b => !spineB.includes(b));
                ctx.save();
                ctx.font = '9px Arial, Helvetica, sans-serif';
                ctx.textBaseline = 'bottom';
                ctx.textAlign = 'left';
                Object.entries(cols).forEach(([p, ls]) => {
                    const pb = realBox(p), lb = ls.map(realBox);
                    if (!pb || lb.some(x => !x)) return;
                    // Each AP has its own cable from the switch's right edge, at
                    // its own height: the switch is as tall as the column.
                    const cy = lb.map(x => (x.top + x.bottom) / 2);
                    ls.forEach((l, k) => {
                        const b = spineB.find(x => x.from === l || x.to === l);
                        // Medium colours as every other cable: the legend counts these too.
                        const cs = cableStyle(b, 1.4) || { color: linkColor('link'), lw: 1.4 };
                        ctx.strokeStyle = cs.color; ctx.fillStyle = cs.color; ctx.lineWidth = cs.lw;
                        const y = Math.min(Math.max(cy[k], pb.top + 6), pb.bottom - 6);
                        ctx.globalAlpha = !visioConnectorSink && schemaDimmed(b, pillKey(b), hoverBundleKey, schemaFocusId) ? 0.18 : 1;
                        ctx.beginPath(); ctx.moveTo(pb.right, y); ctx.lineTo(lb[k].left, cy[k]); ctx.stroke();
                        ctx.fillRect(pb.right - 6, y - 2.5, 5, 5);
                        ctx.fillRect(lb[k].left + 1, cy[k] - 2.5, 5, 5);
                        const m = b.members[0] || {}, port = b.from === p ? m.local : m.remote;
                        if (port && (visioConnectorSink || schemaPortLabelVisible(labelMode, b, schemaFocusId))) {
                            ctx.textAlign = 'right';
                            ctx.fillStyle = linkColor('link');
                            fillPortText(ctx, port, pb.right - 9, y + 4, accessPort(p, port));
                        }
                    });
                    ctx.textAlign = 'left';
                    ctx.globalAlpha = 1;
                });
                ctx.restore();
            }
        }
        const bbox = id => pairBox[id] || realBox(id);
        const dsAll = networkInstance.body.data.nodes;
        const compactIds = new Set(dsAll.getIds().filter(id => (dsAll.get(id) || {})._compact));
        const posOf = id => {
            const pb = pairBox[id];
            return pb ? { x: (pb.left + pb.right) / 2, y: (pb.top + pb.bottom) / 2 } : networkInstance.getPosition(id);
        };
        // Stile UNIFORME per tipo di collegamento (Fix rappresentazione
        // standardizzata): stesso colore/spessore per ogni Port-Channel, verde
        // per peer-link/keepalive, tinta sobria per i link semplici.
        // ponytail: colore preso dalla tabella tipo→colore (fonte unica), così il
        // color-picker/legenda e il disegno restano sempre allineati.
        // ponytail: una categoria personalizzata assegnata manualmente (click
        // destro sul cavo) vince sempre sullo stile standard per-tipo.
        const styleFor = b => {
            if (segFindingOpen(b.from, b.to)) return { color: SEGMENT_FINDING_COLOR, lw: 2, dash: [6, 4] };
            const custom = customStyleForEdge(pillKey(b));
            if (custom) return { color: custom.color, lw: 1.8, dash: custom.dash };
            const cs = b.type === 'keepalive' ? null : cableStyle(b, b.type === 'link' ? 1.4 : 1.8);
            if (cs) return cs;
            return b.type === 'peer'      ? { color: linkColor('peer'),      lw: 1.8, dash: null }
                 : b.type === 'keepalive' ? { color: linkColor('keepalive'), lw: 1.2, dash: [4, 3] }
                 : b.type === 'pc'        ? { color: linkColor('pc'),        lw: 1.8, dash: null }
                                          : { color: linkColor('link'),      lw: 1.4, dash: null };
        };

        // Ladder: cables to the cores run down their own lane and enter the
        // column box from its side; a device under another hangs from a trunk
        // on its parent's left edge; leaves from a bus. These bundles leave the
        // general router; the rest (peer link, upstream, second parents) stay.
        const lad = schemaLadderActive();
        if (lad && hLadderMode()) {
            // Horizontal: the site row, then each zone's own ladder; whatever
            // is left that touches the ladder (upstream, zone links, second
            // parents) goes round the boxes.
            if ([lad.A, lad.B].every(realBox)) bundles = drawHLadderCables(ctx, lad, schemaLayout() === 'hladder-below' ? 1 : -1, bundles, realBox, styleFor, labelMode);
            hZoneDirs(lad).forEach((dir, c) => {
                const L = hZone(c);
                if (L && [L.A, L.B].filter(Boolean).every(realBox)) bundles = drawHLadderCables(ctx, L, dir, bundles, realBox, styleFor, labelMode);
            });
            bundles = drawSegmentCables(ctx, lad, bundles, realBox, styleFor, labelMode,
                                        [...lad.upstream, ...hRow(lad).map(m => m.id)]);
        } else {
            if (lad && [lad.A, lad.B].every(realBox)) bundles = drawLadderCables(ctx, lad, bundles, realBox, styleFor, labelMode);
            (lad && lad.segCols || []).forEach(c => {
                if (c.ladder && [c.ladder.A, c.ladder.B].filter(Boolean).every(realBox)) bundles = drawLadderCables(ctx, c.ladder, bundles, realBox, styleFor, labelMode);
            });
            if (lad && lad.segCols && lad.segCols.length) bundles = drawSegmentCables(ctx, lad, bundles, realBox, styleFor, labelMode);
        }

        // --- PASSO 1: ancoraggi per lato -----------------------------------
        // Ogni collegamento occupa 'members.length' slot sul lato del riquadro
        // rivolto verso il peer; gli slot di TUTTI i collegamenti (fasci e
        // porte singole) sono distribuiti lungo il lato ordinati per la
        // coordinata del peer, così nessun cavo o etichetta si sovrappone.
        const sideRegistry = {};   // nodeId -> { E|W|N|S: [entry] }
        const pre = bundles.map((b, bi) => {
            let p1, p2;
            try { p1 = posOf(b.from); p2 = posOf(b.to); }
            catch (e) { return null; }
            if (!p1 || !p2) return null;
            const dx = p2.x - p1.x, dy = p2.y - p1.y;
            // Side by side (boxes overlapping in height): E/W; otherwise the
            // cable leaves from the bottom/top, which on the row layout keeps
            // it out of the boxes of the same row.
            const ba = bbox(b.from), bb2 = bbox(b.to);
            // Hysteresis: a route changes shape only once the boxes moved
            // HYST px past the threshold, so nudging a box no longer flips
            // its cables between side, top and over-the-row routes.
            const HYST = 30, memo = routeMemo[pillKey(b)] || {};
            const ov = ba && bb2 ? Math.min(ba.bottom, bb2.bottom) - Math.max(ba.top, bb2.top) : null;
            let horizontal = ov === null ? Math.abs(dx) >= Math.abs(dy)
                : ov > (memo.h === undefined ? 0 : memo.h ? -HYST : HYST);
            // Same row with other boxes in between: a straight run would cross
            // them, so the cable leaves both tops and runs above the row.
            const m = memo.over ? HYST : memo.over === undefined ? 0 : -HYST;
            const over = !!(horizontal && ba && bb2) && networkInstance.body.data.nodes.getIds().some(id => {
                if (id === b.from || id === b.to) return false;
                const o = bbox(id);
                return o && o.right > Math.min(ba.right, bb2.right) - m && o.left < Math.max(ba.left, bb2.left) + m
                    && o.top < Math.max(ba.bottom, bb2.bottom) + m && o.bottom > Math.min(ba.top, bb2.top) - m;
            });
            routeMemo[pillKey(b)] = { h: horizontal, over };
            if (over) horizontal = false;
            const fromSide = over ? 'N' : horizontal ? (dx >= 0 ? 'E' : 'W') : (dy >= 0 ? 'S' : 'N');
            const toSide   = over ? 'N' : horizontal ? (dx >= 0 ? 'W' : 'E') : (dy >= 0 ? 'N' : 'S');
            const reg = (id, side, key) => {
                const sides = sideRegistry[id] || (sideRegistry[id] = {});
                const arr = sides[side] || (sides[side] = []);
                const entry = { count: b.members.length, key, slot: 0, step: 0, total: 1 };
                arr.push(entry);
                return entry;
            };
            return { b, bi, horizontal, over, fromSide, toSide,
                     fromEntry: reg(b.from, fromSide, horizontal ? p2.y : p2.x),
                     toEntry:   reg(b.to,   toSide,   horizontal ? p1.y : p1.x) };
        }).filter(Boolean);

        Object.keys(sideRegistry).forEach(id => {
            const bb = bbox(id); if (!bb) return;
            Object.keys(sideRegistry[id]).forEach(side => {
                const entries = sideRegistry[id][side].sort((a, c) => a.key - c.key);
                const total = entries.reduce((s, e) => s + e.count, 0);
                const sideLen = (side === 'E' || side === 'W') ? (bb.bottom - bb.top) : (bb.right - bb.left);
                const usable = Math.max(sideLen - 2 * EDGE_INSET, 0);
                const step = total > 1 ? Math.min(spacing, usable / (total - 1)) : 0;
                let slot = 0;
                entries.forEach((e, j) => { e.slot = slot; e.step = step; e.total = total; e.idx = j; slot += e.count; });
            });
        });
        // Sizing guessed the sides from the levels; the geometry decides. A box
        // drawing E/W labels it was not sized for would print them over its
        // own name, so it grows now and the next frame draws it clear.
        const ds = networkInstance.body.data.nodes;
        const grow = Object.keys(sideRegistry).map(id => {
            const s = sideRegistry[id], nd = ds.get(id), bb = bbox(id);
            if (!(s.E || s.W) || !nd || !nd._ewMinW || !bb || bb.right - bb.left >= nd._ewMinW - 1) return null;
            return { id: nd.id, widthConstraint: { minimum: nd._ewMinW } };
        }).filter(Boolean);
        if (grow.length && !visioConnectorSink) setTimeout(() => ds.update(grow), 0);

        // Punto di aggancio dello slot i-esimo di una entry sul lato del nodo.
        const anchorPoint = (id, side, entry, i) => {
            const bb = bbox(id);
            const p = posOf(id);
            const off = ((entry.slot + i) - (entry.total - 1) / 2) * entry.step;
            if (side === 'E') return { x: bb ? bb.right : p.x, y: p.y + off };
            if (side === 'W') return { x: bb ? bb.left : p.x,  y: p.y + off };
            if (side === 'S') return { x: p.x + off, y: bb ? bb.bottom : p.y };
            return { x: p.x + off, y: bb ? bb.top : p.y };
        };

        // --- PASSO 2: geometria delle polilinee ortogonali ------------------
        // Calcolata PRIMA di disegnare, così da poter rilevare gli incroci tra
        // percorsi indipendenti e scavalcarli con un ponticello (Fix bridges).
        const geoms = pre.map(g => {
            const b = g.b;
            const n = b.members.length, half = (n - 1) / 2;
            const members = b.members.map((m, i) => {
                const A = anchorPoint(b.from, g.fromSide, g.fromEntry, i);
                const B = anchorPoint(b.to,   g.toSide,   g.toEntry,   i);
                let pts;
                if (g.horizontal) {
                    const mid = (A.x + B.x) / 2 + (i - half) * spacing;
                    pts = [A, { x: mid, y: A.y }, { x: mid, y: B.y }, B];
                } else if (g.over) {
                    const top = Math.min(A.y, B.y) - 24 - i * spacing;
                    pts = [A, { x: A.x, y: top }, { x: B.x, y: top }, B];
                } else {
                    const mid = (A.y + B.y) / 2 + (i - half) * spacing;
                    pts = [A, { x: A.x, y: mid }, { x: B.x, y: mid }, B];
                }
                return { m, A, B, pts };
            });
            return Object.assign({}, g, { members, style: styleFor(b) });
        });

        // Vertical cables leaving the same box side fan out like a ribbon:
        // the wire heading furthest out turns first, so no two of them
        // cross. Without this every run sat on the halfway line and each
        // cable bridged over all the others.
        const fans = {};
        geoms.forEach(g => {
            if (g.horizontal || g.over) return;
            g.members.forEach(mm => {
                const up = mm.A.y <= mm.B.y ? mm.A : mm.B, dn = up === mm.A ? mm.B : mm.A;
                const key = `${up === mm.A ? g.b.from : g.b.to}|${dn.x >= up.x ? 'R' : 'L'}`;
                (fans[key] || (fans[key] = [])).push({ mm, up, dn });
            });
        });
        Object.entries(fans).forEach(([key, ws]) => {
            const right = key.endsWith('R');
            ws.sort((a, c) => right ? c.up.x - a.up.x : a.up.x - c.up.x);
            ws.forEach((w, k) => {
                const y = Math.min(w.up.y + 22 + k * 8, w.dn.y - 20);
                w.mm.pts[1].y = y; w.mm.pts[2].y = y;
            });
        });

        // Middle runs of different bundles all sat on the same halfway line
        // and merged into one unreadable band. Slide each bundle's middle
        // run to the nearest free track, staying between its two ends.
        // ponytail: greedy, first come first served; crossings stay (bridged).
        const placedRuns = [];
        geoms.forEach(g => {
            const ax = g.horizontal ? 'x' : 'y', bx = g.horizontal ? 'y' : 'x';
            const runs = d => g.members.map(mm => {
                const c = mm.pts[1][ax] + d;
                return { c, lo: Math.min(mm.pts[1][bx], mm.pts[2][bx]), hi: Math.max(mm.pts[1][bx], mm.pts[2][bx]),
                         ok: g.over ? c < Math.min(mm.A.y, mm.B.y) - 12
                             : c > Math.min(mm.A[ax], mm.B[ax]) + 6 && c < Math.max(mm.A[ax], mm.B[ax]) - 6 };
            });
            const clash = rs => rs.some(r => !r.ok || placedRuns.some(p => p.h === g.horizontal
                && Math.abs(p.c - r.c) < 7 && p.lo < r.hi && r.lo < p.hi));
            let d = 0;
            for (let k = 1; k < 40 && clash(runs(d)); k++) d = (k % 2 ? 1 : -1) * Math.ceil(k / 2) * 8;
            if (clash(runs(d))) d = 0;
            g.members.forEach(mm => { mm.pts[1][ax] += d; mm.pts[2][ax] += d; });
            runs(0).forEach(r => placedRuns.push(Object.assign(r, { h: g.horizontal })));
        });

        // Raccolta dei segmenti verticali (per membro) da tutti i fasci: sono gli
        // ostacoli che i tratti orizzontali dovranno scavalcare.
        const verticals = [];
        geoms.forEach(g => {
            if (!g) return;
            g.members.forEach(mm => {
                for (let k = 0; k < mm.pts.length - 1; k++) {
                    const p = mm.pts[k], q = mm.pts[k + 1];
                    if (Math.abs(p.x - q.x) < 0.5 && Math.abs(p.y - q.y) > 0.5) {
                        verticals.push({ x: p.x, ymin: Math.min(p.y, q.y), ymax: Math.max(p.y, q.y), bundle: g.bi });
                    }
                }
            });
        });

        const BR = 5;   // raggio del ponticello (semi-arco)
        // Disegna un tratto orizzontale scavalcando con un arco i segmenti verticali
        // di ALTRI fasci che lo attraversano (i membri dello stesso fascio, paralleli,
        // sono esclusi e non generano ponti).
        const drawHSeg = (x1, y, x2, bundleIdx) => {
            const dir = Math.sign(x2 - x1) || 1;
            const lo = Math.min(x1, x2), hi = Math.max(x1, x2);
            let hops = verticals
                .filter(v => v.bundle !== bundleIdx && v.x > lo + BR && v.x < hi - BR && y > v.ymin + 0.5 && y < v.ymax - 0.5)
                .map(v => v.x);
            hops = [...new Set(hops.map(x => Math.round(x)))].sort((a, b) => dir > 0 ? a - b : b - a);
            ctx.beginPath();
            ctx.moveTo(x1, y);
            hops.forEach(hx => {
                ctx.lineTo(hx - dir * BR, y);
                if (dir > 0) ctx.arc(hx, y, BR, Math.PI, 0, false);
                else         ctx.arc(hx, y, BR, 0, Math.PI, true);
            });
            ctx.lineTo(x2, y);
            ctx.stroke();
        };
        const drawVSeg = (x, y1, y2) => {
            ctx.beginPath(); ctx.moveTo(x, y1); ctx.lineTo(x, y2); ctx.stroke();
        };

        // --- PASSO 3: disegno cavi + etichette ------------------------------
        geoms.forEach(g => {
            const b = g.b, horizontal = g.horizontal, color = g.style.color;

            ctx.save();
            // Not on the export context: only the live map follows the mouse.
            if (!visioConnectorSink && schemaDimmed(b, pillKey(b), hoverBundleKey, schemaFocusId)) ctx.globalAlpha = 0.18;
            ctx.strokeStyle = color;
            ctx.lineWidth = g.style.lw;
            ctx.setLineDash(g.style.dash || []);
            ctx.lineJoin = 'round';
            ctx.lineCap = 'butt';
            ctx.font = '9px Arial, Helvetica, sans-serif';
            ctx.textBaseline = 'middle';

            // Etichetta di porta sul bordo INTERNO del riquadro, nel punto d'aggancio.
            // ponytail: sui lati alti/bassi (N/S) gli ancoraggi sono ravvicinati in
            // orizzontale, quindi le etichette centrate si accavallavano in un
            // groviglio illeggibile ("Te1/1d1t21/1"). Le impiliamo verticalmente una
            // per riga (slotIdx), allineate a sinistra, come già avviene sui lati E/W.
            // Top and bottom sides: the label turns vertical and runs inward
            // along its own cable, as on a Visio rack drawing. Stacked one row
            // per port, a core with twenty uplinks became a tall empty column.
            const drawPortLabel = (text, pt, side, entry, id) => {
                if (!text) return;
                const blk = accessPort(id, text);
                // The export (visioConnectorSink) always gets every port name.
                if (!visioConnectorSink && !schemaPortLabelVisible(labelMode, b, schemaFocusId)) return;
                ctx.fillStyle = color;
                if (side === 'E')      { ctx.textAlign = 'right';  fillPortText(ctx, text, pt.x - 13, pt.y - 5, blk); }
                else if (side === 'W') { ctx.textAlign = 'left';   fillPortText(ctx, text, pt.x + 13, pt.y - 5, blk); }
                // Alone on its side: written level beside the cable, clear of the name.
                else if (entry.total === 1) {
                    ctx.textAlign = 'left';
                    ctx.textBaseline = side === 'S' ? 'bottom' : 'top';
                    fillPortText(ctx, text, pt.x + 6, side === 'S' ? pt.y - 3 : pt.y + 3, blk);
                    ctx.textBaseline = 'middle';
                }
                else {
                    ctx.save();
                    ctx.translate(pt.x, side === 'S' ? pt.y - 9 : pt.y + 9);
                    ctx.rotate(side === 'S' ? -Math.PI / 2 : Math.PI / 2);
                    ctx.textAlign = 'left';
                    ctx.textBaseline = 'middle';
                    fillPortText(ctx, text, 0, 0, blk);
                    ctx.restore();
                }
            };

            // ponytail: quadratino di terminazione appena DENTRO il bordo, colore del
            // cavo (stile drawio). ~5px a zoom base: non copre il testo di porta.
            const drawTermSquare = (pt, side) => {
                const s = 5, h = s / 2;
                let x = pt.x, y = pt.y;
                if (side === 'E')      x -= h + 1;
                else if (side === 'W') x += h + 1;
                else if (side === 'S') y -= h + 1;
                else                   y += h + 1;
                ctx.fillStyle = color;
                ctx.fillRect(x - h, y - h, s, s);
            };

            g.members.forEach((mm, i) => {
                // Export Visio attivo: il cavo NON viene rasterizzato come
                // segmenti sciolti ma consegnato come connettore STRUTTURATO
                // (polilinea continua + nodi di aggancio), che il backend
                // trasforma in una forma 1-D incollata ai connection point.
                if (visioConnectorSink) {
                    visioConnectorSink.push({
                        from: b.from, to: b.to,
                        points: mm.pts.map(p => [p.x, p.y]),
                        color: visioColor(color).hex,
                        width: g.style.lw,
                        dash: !!g.style.dash
                    });
                } else {
                    // Disegna i segmenti della polilinea: gli orizzontali scavalcano
                    // con un ponticello i segmenti verticali degli ALTRI percorsi.
                    for (let k = 0; k < mm.pts.length - 1; k++) {
                        const p = mm.pts[k], q = mm.pts[k + 1];
                        if (Math.abs(p.y - q.y) < 0.5) drawHSeg(p.x, p.y, q.x, g.bi);
                        else                           drawVSeg(p.x, p.y, q.y);
                    }
                    drawTermSquare(mm.A, g.fromSide);
                    drawTermSquare(mm.B, g.toSide);
                }
                // Indice di slot globale sul lato (entry.slot + i): garantisce che le
                // etichette N/S di fasci diversi si impilino su righe distinte.
                // A small leaf box has no room for its own port name.
                if (!compactIds.has(b.from)) drawPortLabel(mm.m.local,  mm.A, g.fromSide, g.fromEntry, b.from);
                if (!compactIds.has(b.to))   drawPortLabel(mm.m.remote, mm.B, g.toSide, g.toEntry, b.to);
            });
            // Segmenti del fascio per l'hit-test del menu categorie (click destro).
            edgeHitSegs.push({ key: pillKey(b), segs: g.members.flatMap(mm =>
                mm.pts.slice(0, -1).map((p, k) => [p.x, p.y, mm.pts[k + 1].x, mm.pts[k + 1].y])) });
            ctx.setLineDash([]);

            // On the cable itself: the first (E/W) or the last (N/S) leg, both
            // straight runs of the whole bundle. The midpoint of the two ends
            // floated in empty space once the runs fanned out.
            const leg = horizontal ? 0 : 2;
            const mid = k => g.members.reduce((t, mm) => t + (mm.pts[leg][k] + mm.pts[leg + 1][k]) / 2, 0) / g.members.length;
            const cx = mid('x'), cy = mid('y');

            // Cartiglio bianco riutilizzabile per i nomi aggregato. Se 'key' è
            // fornita, il cartiglio è trascinabile: applica lo scostamento
            // dell'utente e registra la propria hitbox per il drag.
            const drawTag = (text, lx, ly, key) => {
                const la = key ? labelAdj(key) : {};
                lx += la.dx || 0; ly += la.dy || 0;
                ctx.font = 'bold 10px Arial, Helvetica, sans-serif';
                ctx.textAlign = 'center';
                ctx.textBaseline = 'middle';
                const tw = ctx.measureText(text).width;
                if (key) labelHitboxes.push({ key, x: lx - tw / 2 - 3, y: ly - 7, w: tw + 6, h: 14 });
                // Painted after every cable: drawn inline, the next bundle's
                // cables ran over the tags of the previous ones.
                deferredTags.push(() => {
                    ctx.font = 'bold 10px Arial, Helvetica, sans-serif';
                    ctx.textAlign = 'center';
                    ctx.textBaseline = 'middle';
                    ctx.fillStyle = '#ffffff';
                    ctx.fillRect(lx - tw / 2 - 3, ly - 7, tw + 6, 14);
                    ctx.fillStyle = color;
                    ctx.fillText(text, lx, ly);
                });
            };

            // Grouped uplink: how many real cables it stands for, on the cable
            // just before the target.
            if (b.grouped) {
                const B = g.members[0].B;
                drawTag(b.grouped, B.x, B.y + (g.toSide === 'N' ? -16 : 16));
            }
            if (b.type === 'keepalive') {
                drawTag(b.label || 'peer-keepalive', cx, cy - 10, pillKey(b) + '~ka');
                ctx.restore();
                return;
            }
            if (b.type === 'link') { ctx.restore(); return; }

            // No pill across the cables: the bracket at each end already names
            // the port-channel.
            // Port-channel name at each end, inside the device box: a bracket
            // groups the member port labels and carries that side's name
            // (po1 on one end, po2 on the other when they differ). A tag on
            // the cable covered the cables of the bundles it crossed.
            const drawBracket = (text, ends, ports, side, entry) => {
                if (!text) return;
                ctx.font = '9px Arial, Helvetica, sans-serif';
                const ws = ports.map(p => p ? ctx.measureText(p).width : 0);
                let x, y0, y1, tick;
                if (side === 'E' || side === 'W') {
                    // Port labels: aligned 13px in from the anchor, 5px above it.
                    const inward = side === 'E' ? -1 : 1;
                    tick = -inward * 4;
                    x = ends[0].x + inward * (13 + Math.max(...ws) + 4);
                    y0 = Math.min(...ends.map(p => p.y)) - 10;
                    y1 = Math.max(...ends.map(p => p.y));
                } else {
                    // Vertical port labels: a horizontal bracket closes them
                    // and the name sits past it. Neighbouring bundles take
                    // turns at two depths so their names never touch.
                    const inward = side === 'S' ? -1 : 1;
                    const y = ends[0].y + inward * (9 + Math.max(...ws) + 4);
                    const xa = Math.min(...ends.map(p => p.x)) - 3, xb = Math.max(...ends.map(p => p.x)) + 3;
                    ctx.strokeStyle = color;
                    ctx.lineWidth = 1;
                    ctx.beginPath();
                    ctx.moveTo(xa, y - inward * 4); ctx.lineTo(xa, y); ctx.lineTo(xb, y); ctx.lineTo(xb, y - inward * 4);
                    ctx.stroke();
                    ctx.font = 'bold 10px Arial, Helvetica, sans-serif';
                    ctx.textAlign = 'center';
                    ctx.textBaseline = 'middle';
                    ctx.fillStyle = color;
                    ctx.fillText(text, (xa + xb) / 2, y + inward * (8 + (entry.idx % 2) * 11));
                    return;
                }
                ctx.strokeStyle = color;
                ctx.lineWidth = 1;
                ctx.beginPath();
                ctx.moveTo(x + tick, y0); ctx.lineTo(x, y0); ctx.lineTo(x, y1); ctx.lineTo(x + tick, y1);
                ctx.stroke();
                ctx.font = 'bold 10px Arial, Helvetica, sans-serif';
                ctx.textAlign = side === 'E' ? 'right' : 'left';
                ctx.textBaseline = 'middle';
                ctx.fillStyle = color;
                ctx.fillText(text, x - tick, (y0 + y1) / 2);
            };
            const tags = pcEndTags(b);
            drawBracket(tags.from, g.members.map(mm => mm.A), g.members.map(mm => mm.m.local),  g.fromSide, g.fromEntry);
            drawBracket(tags.to,   g.members.map(mm => mm.B), g.members.map(mm => mm.m.remote), g.toSide,   g.toEntry);
            ctx.restore();
        });
        ctx.save();
        deferredTags.forEach(paint => paint());
        ctx.restore();
    }

    // ===== Pannello Dispositivi & Categorie (KPI + Tabella Triage + Slide-over Drawer) =====
    let categoriesData = { categories: {}, nodes: [], counts_by_category: {}, counts_by_group: {}, vendors: [], models: {} };

    function attrEsc(s) { return escapeHtml(String(s == null ? '' : s)).replace(/"/g, '&quot;'); }

    // clsScope: 'todo' | 'manage' | 'problems' | 'discovered' | 'all'
    let clsScope = 'all';
    // clsCatFilter: 'all' | '<cat>' | '<cat>/<sub>'
    let clsCatFilter = 'all';
    let clsSelected = null;
    let clsDrawerOpen = false;
    let clsDirty = false;
    let clsScopeChosen = false;
    let clsAiAvailable = false;
    let clsAi = { suggestions: {}, conventions: {} };
    let clsMerges = [];
    const clsPicked = new Set();
    const CLS_INFRA_TYPES = new Set(['switch', 'router', 'firewall', 'ap']);

    function clsToClassify(n) { return n.discovered && !n.is_manual; }
    function clsHasConflict(n) { return (n.name_options || []).length > 1; }
    function clsHasTwins(n) { return (n.name_twins || []).length > 0; }
    function clsHasProblem(n) { return clsHasConflict(n) || clsHasTwins(n); }
    // When AI is active, use AI's manage recommendation; without AI, fall back to
    // local deterministic heuristics (discovered infrastructure with a reachable IP).
    function clsToManage(n) {
        if (!n.discovered || !n.display_ip) return false;
        if (clsAiAvailable) return !!(clsAi.suggestions[n.id] || {}).manage;
        return CLS_INFRA_TYPES.has(n.device_type);
    }
    function clsCanPromote(n) { return n.discovered && !!n.display_ip; }
    function clsCanWrite() { return isAdminRole(currentRole) || currentRole === 'operator'; }
    function clsHighAiCandidates() {
        if (!clsAiAvailable) return [];
        return clsScopedNodes().filter(n => {
            const s = clsAi.suggestions[n.id];
            return clsToClassify(n) && s && Number(s.confidence || 0) >= 90 && !clsHasProblem(n);
        });
    }

    function clsScopedNodes() {
        const g = /** @type {HTMLSelectElement|null} */ (document.getElementById('categoriesGroupSelect'))?.value || 'all';
        return categoriesData.nodes.filter(n => g === 'all' || n.group === g);
    }

    function clsInScope(n) {
        if (clsScope === 'all') return true;
        if (clsScope === 'todo') return clsToClassify(n);
        if (clsScope === 'manage') return clsToManage(n);
        if (clsScope === 'problems') return clsHasProblem(n);
        if (clsScope === 'discovered') return !!n.discovered;
        return true;
    }

    function clsInCategory(n) {
        if (clsCatFilter === 'all') return true;
        const [cat, sub] = clsCatFilter.split('/');
        return n.device_type === cat && (sub === undefined || (n.subcategory || '') === sub);
    }

    function clsVisibleNodes() {
        const q = (/** @type {HTMLInputElement|null} */ (document.getElementById('clsSearch'))?.value || '').trim().toLowerCase();
        return clsScopedNodes()
            .filter(clsInScope)
            .filter(clsInCategory)
            .filter(n => !q || [n.label, n.display_ip, n.vendor, n.model,
                ...(n.seen_on || []).map(s => `${s.switch_label || ''} ${s.port || ''}`)]
                .some(v => String(v || '').toLowerCase().includes(q)))
            .sort((a, b) => (a.group || '').localeCompare(b.group || '')
                || (a.label || '').localeCompare(b.label || ''));
    }

    async function loadCategoriesData() {
        const devList = document.getElementById("categoriesDeviceList");
        if (!categoriesData.nodes.length && devList) {
            devList.innerHTML = `<p class="cls-empty"><i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i> ${escapeHtml(tr('topoScanningBackupsAndClassifying'))}</p>`;
        }
        const res = await apiFetch("/api/device-classification");
        if (!res || !res.ok) {
            if (devList && !categoriesData.nodes.length) devList.innerHTML = '';
            return;
        }
        categoriesData = await res.json();
        // The server names the built-in categories in Italian: show them in the
        // interface language, like the map does. A custom name stays as typed.
        for (const [k, c] of Object.entries(categoriesData.categories)) {
            if (c.builtin && DEVICE_TYPE_META[k]) c.label = deviceTypeLabel(k);
        }
        await loadClsAiSuggestions();
        categoriesData.vendors = categoriesData.vendors || [];
        categoriesData.models = categoriesData.models || {};

        const gsel = /** @type {HTMLSelectElement|null} */ (document.getElementById("categoriesGroupSelect"));
        if (gsel) {
            const cur = gsel.value;
            const groups = Object.keys(categoriesData.counts_by_group).sort();
            gsel.innerHTML = `<option value="all">${tr('topoFilterByTenantAll')}</option>` +
                groups.map(g => `<option value="${escapeHtml(g)}">${escapeHtml(orgLabel(g))}</option>`).join("");
            gsel.value = tenantSelectSeed(cur, groups, "all");
        }
        const dl = document.getElementById("catKeyList");
        if (dl) dl.innerHTML = Object.keys(categoriesData.categories)
            .map(k => `<option value="${escapeHtml(k)}">`).join("");

        if (!clsScopeChosen) clsScope = clsScopedNodes().some(clsToClassify) ? 'todo' : 'all';
        const twin = window.clsPendingTwin;
        window.clsPendingTwin = null;
        if (twin && categoriesData.nodes.some(n => n.id === twin)) {
            clsScope = 'problems';
            clsCatFilter = 'all';
            clsScopeChosen = true;
            clsSelected = twin;
            clsDrawerOpen = true;
        }
        clsDirty = false;
        renderCategoriesPanel();
    }

    function syncClsAiChrome() {
        const canWrite = clsCanWrite();
        const pill = document.getElementById('clsAiModePill');
        const btnSuggest = document.getElementById('btnClsAiSuggest');
        const btnModels = document.getElementById('btnClsAiModels');
        const btnHigh = document.getElementById('btnClsAiAcceptHigh');
        const btnHighLabel = document.getElementById('btnClsAiAcceptHighLabel');

        if (pill) pill.hidden = clsAiAvailable;
        if (btnSuggest) btnSuggest.hidden = !clsAiAvailable || !canWrite;
        if (btnModels) btnModels.hidden = !clsAiAvailable || !canWrite;
        const high = canWrite ? clsHighAiCandidates() : [];
        if (btnHigh) btnHigh.hidden = !(clsAiAvailable && canWrite && high.length > 0);
        if (btnHighLabel) btnHighLabel.textContent = tr('clsAiAcceptHigh', { n: high.length });
    }

    function renderCategoriesPanel() {
        syncClsAiChrome();
        const visible = clsVisibleNodes();
        if (!visible.some(n => n.id === clsSelected)) {
            clsSelected = visible.length ? visible[0].id : null;
            if (!clsSelected) clsDrawerOpen = false;
        }
        const shown = new Set(visible.map(n => n.id));
        [...clsPicked].forEach(id => { if (!shown.has(id)) clsPicked.delete(id); });
        renderClsKpis();
        renderClsRail();
        renderClsList(visible);
        renderClsBulk();
        renderClsInspector();
    }

    function renderClsKpis() {
        const box = document.getElementById('clsKpiBar');
        if (!box) return;
        const nodes = clsScopedNodes();
        const total = nodes.length;
        const todo = nodes.filter(clsToClassify).length;
        const manage = nodes.filter(clsToManage).length;
        const problems = nodes.filter(clsHasProblem).length;
        const discovered = nodes.filter(n => n.discovered).length;
        const managed = total - discovered;
        const donePct = total ? Math.round(((total - todo) / total) * 100) : 100;

        // A lamp only where the number is a state: lit when there is work, idle at 0.
        const card = (scope, label, val, sub, dotCls) =>
            `<button type="button" class="cls-kpi" data-action="cls-scope" data-scope="${scope}" aria-pressed="${clsScope === scope}">
               <span class="cls-kpi-top"><span>${escapeHtml(label)}</span>${dotCls ? `<span class="cls-kpi-dot ${dotCls}" aria-hidden="true"></span>` : ''}</span>
               <span class="cls-kpi-main"><span class="cls-kpi-val">${val}</span><span class="cls-kpi-sub">${escapeHtml(sub)}</span></span>
             </button>`;

        box.innerHTML =
            card('todo', tr('clsKpiTodo'), todo, tr('clsKpiDonePct', { n: donePct }), todo ? 'warn' : 'idle')
            + card('manage', tr(clsAiAvailable ? 'clsKpiManageAi' : 'clsKpiManageLocal'), manage,
                   tr(clsAiAvailable ? 'clsKpiAiSub' : 'clsKpiLocalSub'))
            + card('problems', tr('clsKpiProblems'), problems, tr('clsKpiConflictSub'), problems ? 'fault' : 'idle')
            + card('discovered', tr('clsKpiDiscovered'), discovered, tr('clsKpiOutInv'))
            + card('all', tr('clsKpiCatalog'), total, tr('clsKpiManagedSub', { n: managed }));
    }

    function renderClsBulk() {
        const bar = document.getElementById('clsBulkBar');
        if (!bar) return;
        bar.hidden = !clsPicked.size;
        if (!clsPicked.size) return;
        const ready = clsPickedPromotable();
        const info = document.getElementById('clsBulkInfo');
        if (info) info.textContent = tr('clsBulkInfo', { n: clsPicked.size });
        const catSel = /** @type {HTMLSelectElement|null} */ (document.getElementById('clsBulkCatSelect'));
        if (catSel) {
            catSel.innerHTML = `<option value="">${escapeHtml(tr('clsBulkCatPlaceholder'))}</option>`
                + Object.entries(categoriesData.categories).map(([k, c]) =>
                    `<option value="${attrEsc(k)}">${escapeHtml(c.label)}</option>`).join('');
        }
        const btnConfirm = /** @type {HTMLButtonElement|null} */ (document.getElementById('btnClsBulkConfirm'));
        if (btnConfirm) btnConfirm.disabled = !clsCanWrite();
        const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('btnClsBulkPromote'));
        if (btn) {
            btn.disabled = !ready.length || !clsCanWrite();
            btn.textContent = tr('clsBulkPromote', { n: ready.length });
        }
    }

    function clsPickedPromotable() {
        return categoriesData.nodes.filter(n => clsPicked.has(n.id) && clsCanPromote(n));
    }

    function clsSwatch(type) {
        return `<span class="cls-sq" style="background:${deviceTypeMeta(type).color}" aria-hidden="true"></span>`;
    }

    function clsCatLabel(k) {
        const c = categoriesData.categories[k];
        return c ? c.label : deviceTypeLabel(k);
    }

    function renderClsRail() {
        const box = document.getElementById('clsRail');
        if (!box) return;
        const nodes = clsScopedNodes().filter(clsInScope);
        const canWrite = clsCanWrite();
        const count = f => nodes.filter(f).length;
        const item = (key, label, n, lead, cls = '', del = '') =>
            `<div class="cls-rail-row ${cls}">
               <button type="button" class="cls-rail-item" data-action="cls-view" data-view="${attrEsc(key)}"
                       aria-current="${clsCatFilter === key}">${lead}<span class="cls-rail-label">${escapeHtml(label)}</span><span class="cls-rail-n">${n}</span></button>${del}
             </div>`;
        const delBtn = (action, k, s, aria) => canWrite
            ? `<button type="button" class="cls-rail-del" data-action="${action}" data-k="${attrEsc(k)}"${s !== undefined ? ` data-s="${attrEsc(s)}"` : ''}
                       aria-label="${attrEsc(aria)}" title="${attrEsc(aria)}"><i class="fa-solid fa-xmark" aria-hidden="true"></i></button>` : '';
        let html = item('all', tr('clsAll'), nodes.length, '<span class="cls-sq all" aria-hidden="true"></span>');
        const activeCat = clsCatFilter === 'all' ? '' : clsCatFilter.split('/')[0];
        for (const [k, c] of Object.entries(categoriesData.categories)) {
            const catCount = count(x => x.device_type === k);
            html += item(k, c.label, catCount, clsSwatch(k), '',
                         c.builtin ? '' : delBtn('delete-category', k, undefined, tr('clsDeleteCategory', { label: c.label })));
            if (activeCat === k) {
                for (const s of (c.subcategories || [])) {
                    html += item(`${k}/${s}`, s, count(x => x.device_type === k && (x.subcategory || '') === s), '', 'sub',
                                 delBtn('delete-subcategory', k, s, tr('clsDeleteSub', { sub: s })));
                }
            }
        }
        box.innerHTML = html;
    }

    function clsScopeTitle() {
        if (clsScope === 'todo') return tr('clsKpiTodo');
        if (clsScope === 'manage') return tr(clsAiAvailable ? 'clsKpiManageAi' : 'clsKpiManageLocal');
        if (clsScope === 'problems') return tr('clsKpiProblems');
        if (clsScope === 'discovered') return tr('clsKpiDiscovered');
        return tr('clsAll');
    }

    function renderClsList(visible) {
        const title = document.getElementById('clsListTitle');
        const countEl = document.getElementById('clsListCount');
        const hint = document.getElementById('clsHint');
        const box = document.getElementById('categoriesDeviceList');
        if (!box) return;
        const [cat, sub] = clsCatFilter.split('/');
        if (title) {
            const catPart = clsCatFilter !== 'all' ? ` · ${clsCatLabel(cat)}${sub !== undefined ? ` / ${sub}` : ''}` : '';
            title.textContent = clsScopeTitle() + catPart;
        }
        if (countEl) countEl.textContent = tr('clsCountN', { n: visible.length });
        if (hint) {
            hint.hidden = !visible.length;
            hint.textContent = tr(clsScope === 'todo' ? 'clsHintQueue' : clsScope === 'manage' ? 'clsHintManage'
                : clsScope === 'problems' ? 'clsHintTwins' : 'clsHintPick');
        }
        if (!visible.length) {
            box.innerHTML = `<p class="cls-empty">${escapeHtml(tr(clsScope === 'todo' ? 'clsEmptyQueue'
                : clsScope === 'manage' ? 'clsEmptyManage' : 'clsEmptyList'))}</p>`;
            return;
        }

        const canWrite = clsCanWrite();
        const cats = categoriesData.categories;
        const catKeys = Object.keys(cats);
        const allChecked = visible.length > 0 && visible.every(n => clsPicked.has(n.id));
        const byGroup = {};
        visible.forEach(n => { (byGroup[n.group] ||= []).push(n); });
        const multiGroup = Object.keys(byGroup).length > 1;

        const rowHtml = (n) => {
            const vm = [n.vendor && n.vendor !== 'discovered' ? n.vendor : '', n.model].filter(Boolean).join(' · ');
            const seen = n.seen_on || [];
            const seenHtml = seen.length
                ? `<div>${escapeHtml(seen[0].switch_label || seen[0].switch)}</div>`
                  + `<div class="cls-seen-port">${escapeHtml(seen[0].port || '—')}${seen.length > 1 ? ` · ${escapeHtml(tr('clsMorePorts', { n: seen.length - 1 }))}` : ''}</div>`
                : `<span class="cls-vm">${escapeHtml(n.discovered ? '—' : tr('clsLocalInv'))}</span>`;
            const flags = (n.stack ? `<span class="cls-flag" title="${attrEsc(tr('topoShowStackUnits'))}">×${n.stack.member_count}</span>` : '')
                + (n.stack && n.stack.health === 'degraded' ? `<span class="cls-flag cls-flag-fault" title="${attrEsc(tr('topoDegradedStack'))}">!</span>` : '')
                + (n.ha_group ? '<span class="cls-flag">HA</span>' : '')
                + (clsHasConflict(n) ? `<span class="cls-flag cls-flag-fault" title="${attrEsc(tr('topoCdpLldpNameConflict'))}">${escapeHtml(tr('clsConflicts'))}</span>` : '')
                + (clsHasTwins(n) ? `<span class="cls-flag cls-flag-warn" title="${attrEsc(tr('twinBadge'))}">${escapeHtml(tr('twinBadge'))}</span>` : '');
            const ai = clsAiAvailable ? clsAi.suggestions[n.id] : null;
            const aiPill = (canWrite && ai && clsToClassify(n))
                ? `<button type="button" class="cls-ai-pill" data-action="cls-quick-ai" data-node-id="${attrEsc(n.id)}" title="${attrEsc(tr('clsQuickAiTitle', { n: ai.confidence || 0 }))}">
                     <i class="fa-solid fa-wand-magic-sparkles" aria-hidden="true"></i> ${escapeHtml(clsCatLabel(ai.category || n.device_type))} (${ai.confidence || 0}%) ✓
                   </button>` : '';
            const catControl = canWrite
                ? `<select class="ui-input cls-inline-cat" data-action="cls-inline-cat" data-node-id="${attrEsc(n.id)}" aria-label="${attrEsc(tr('clsInlineCatAria', { name: n.label }))}">
                     ${cats[n.device_type] ? '' : `<option value="" selected disabled>${escapeHtml(tr('clsUncategorized'))}</option>`}${catKeys.map(k => `<option value="${attrEsc(k)}"${k === n.device_type ? ' selected' : ''}>${escapeHtml(cats[k].label)}</option>`).join('')}
                   </select>`
                : `<span>${escapeHtml(clsCatLabel(n.device_type))}${n.subcategory ? ` / ${escapeHtml(n.subcategory)}` : ''}</span>`;
            const statusCls = !n.discovered ? 'managed' : (n.is_manual ? 'confirmed' : 'disc');
            const statusLabel = !n.discovered ? tr('clsManaged') : tr(n.is_manual ? 'clsConfirmed' : 'clsToReview');

            return `<tr class="cls-row${clsPicked.has(n.id) ? ' cls-picked' : ''}" data-node-id="${attrEsc(n.id)}" aria-current="${clsDrawerOpen && n.id === clsSelected}">
                <td class="cls-td-chk"><input type="checkbox" class="cls-row-chk" data-action="cls-pick" data-node-id="${attrEsc(n.id)}" ${clsPicked.has(n.id) ? 'checked' : ''} aria-label="${attrEsc(tr('clsPickRowAria', { name: n.label }))}"></td>
                <td>
                  <div class="cls-id">
                    <div class="cls-id-top">${clsSwatch(n.device_type)}<span class="cls-name">${escapeHtml(n.label)}</span>${flags}</div>
                    <span class="cls-vm">${escapeHtml([vm || '—', orgLabel(n.group)].join(' · '))}</span>
                  </div>
                </td>
                <td class="cls-ip-cell">
                  <div>${escapeHtml(n.display_ip || tr('clsNoIp'))}</div>
                  <span class="cls-src ${statusCls}">${escapeHtml(statusLabel)}</span>
                </td>
                <td class="cls-seen-cell">${seenHtml}</td>
                <td><div class="cls-cat-cell">${catControl}${aiPill}</div></td>
                <td>
                  <div class="cls-row-actions">
                    ${canWrite && clsToClassify(n) ? `<button type="button" class="btn btn-secondary btn-small" data-action="cls-confirm-one" data-node-id="${attrEsc(n.id)}">${escapeHtml(tr('clsConfirm'))}</button>` : ''}
                    ${canWrite && clsCanPromote(n) ? `<button type="button" class="btn btn-primary btn-small" data-action="cls-promote-one" data-node-id="${attrEsc(n.id)}">${escapeHtml(tr('clsPromote'))}</button>` : ''}
                    <button type="button" class="btn btn-secondary btn-small" data-action="cls-open-drawer" data-node-id="${attrEsc(n.id)}">${escapeHtml(tr('clsDetails'))}</button>
                  </div>
                </td>
              </tr>`;
        };

        const tbody = Object.keys(byGroup).map(g =>
            (multiGroup ? `<tr class="cls-grp-row"><td colspan="6">${escapeHtml(orgLabel(g))} <span>${byGroup[g].length}</span></td></tr>` : '')
            + byGroup[g].map(rowHtml).join('')).join('');

        box.innerHTML = `<table class="cls-table" data-no-colpicker>
            <thead><tr>
              <th class="cls-th-chk" data-no-sort="1"><input type="checkbox" id="clsCheckAll" ${allChecked ? 'checked' : ''} aria-label="${attrEsc(tr('clsCheckAllAria'))}"></th>
              <th data-no-sort="1">${escapeHtml(tr('clsColDevice'))}</th>
              <th data-no-sort="1">${escapeHtml(tr('clsColIp'))}</th>
              <th data-no-sort="1">${escapeHtml(tr('clsColSeenOn'))}</th>
              <th data-no-sort="1">${escapeHtml(tr('clsColCategory'))}</th>
              <th class="cls-th-act" data-no-sort="1">${escapeHtml(tr('clsColActions'))}</th>
            </tr></thead>
            <tbody>${tbody}</tbody>
          </table>`;
    }

    function clsField(id, label, control) {
        return `<div class="cls-field"><label for="${id}">${escapeHtml(label)}</label>${control}</div>`;
    }

    function clsSubSelect(subs, cur) {
        return clsField('clsFSub', tr('clsFieldSub'), `<select id="clsFSub" data-field="subcategory">
            <option value="">—</option>${subs.map(s => `<option value="${attrEsc(s)}"${s === cur ? ' selected' : ''}>${escapeHtml(s)}</option>`).join('')}
          </select>`);
    }

    async function openClsDrawer(id) {
        if (id && id !== clsSelected && !await clsMayLeave()) return;
        if (id) clsSelected = id;
        clsDrawerOpen = true;
        renderClsInspector();
        document.querySelectorAll('#categoriesDeviceList .cls-row').forEach(r =>
            r.setAttribute('aria-current', String(r.getAttribute('data-node-id') === clsSelected)));
    }

    async function closeClsDrawer() {
        if (!clsDrawerOpen) return;
        if (!await clsMayLeave()) return;
        clsDirty = false;
        clsDrawerOpen = false;
        renderClsInspector();
        document.querySelectorAll('#categoriesDeviceList .cls-row').forEach(r =>
            r.setAttribute('aria-current', 'false'));
    }

    function renderClsInspector() {
        const box = document.getElementById('clsInspector');
        const scrim = document.getElementById('clsDrawerScrim');
        if (!box) return;
        const n = categoriesData.nodes.find(x => x.id === clsSelected);
        clsDirty = false;
        if (!clsDrawerOpen || !n) {
            box.classList.remove('open');
            if (scrim) scrim.hidden = true;
            if (!n) box.innerHTML = `<p class="cls-empty">${escapeHtml(tr('clsPickDevice'))}</p>`;
            return;
        }
        box.classList.add('open');
        if (scrim) scrim.hidden = false;
        const canWrite = clsCanWrite();
        const canAdmin = isAdminRole(currentRole);
        const cats = categoriesData.categories;
        const subs = (cats[n.device_type] && cats[n.device_type].subcategories) || [];
        const vendor = n.vendor && n.vendor !== 'discovered' ? n.vendor : '';

        const seenBox = (n.seen_on || []).length ? `<div class="cls-seen-box">
              <div class="cls-sec-h">${escapeHtml(tr('clsSeenOnTitle'))}</div>
              <ul>${n.seen_on.map(s => `<li>${escapeHtml(tr('clsSeenOnSummary', { sw: s.switch_label || s.switch, port: s.port || '—' }))}</li>`).join('')}</ul>
            </div>` : '';

        const conflict = clsHasConflict(n) ? `<div class="cls-conflict">
              <p>${escapeHtml(tr('clsConflictMsg', { ip: n.display_ip || n.id }))}</p>
              <div class="cls-conflict-opts">${n.name_options.map(o =>
                  `<button type="button" class="chip-choice chip-name" data-action="cls-pick-name" data-name="${attrEsc(o.name)}"
                           data-ver="${attrEsc(o.version || '')}" aria-pressed="${o.name === n.label}"${canWrite ? '' : ' disabled'}>${
                      escapeHtml(o.name)}${o.version ? `<span class="cls-ver">${escapeHtml(o.version)}</span>` : ''}</button>`).join('')}</div>
            </div>` : '';

        let fields;
        if (canWrite) {
            fields = clsField('clsFName', tr('clsFieldName'),
                        `<input id="clsFName" class="ui-input" data-field="name" value="${attrEsc(n.label)}">`)
                + `<div class="cls-two">${clsField('clsFCat', tr('clsFieldCategory'),
                        `<select id="clsFCat" data-field="category">${cats[n.device_type] ? '' : `<option value="" selected disabled>${escapeHtml(tr('clsUncategorized'))}</option>`}${Object.keys(cats).map(k =>
                            `<option value="${attrEsc(k)}"${k === n.device_type ? ' selected' : ''}>${escapeHtml(cats[k].label)}</option>`).join('')}</select>`)}${
                    subs.length ? clsSubSelect(subs, n.subcategory || '') : ''}</div>`
                + `<div class="cls-two">${clsField('clsFVendor', tr('clsFieldVendor'),
                        `<input id="clsFVendor" class="ui-input" data-field="vendor" list="catVendorDL" value="${attrEsc(vendor)}" placeholder="—">`)}${
                    clsField('clsFModel', tr('clsFieldModel'),
                        `<input id="clsFModel" class="ui-input" data-field="model" list="catModelDL" value="${attrEsc(n.model || '')}" placeholder="—">`)}</div>`
                + clsField('clsFHa', tr('clsFieldHa'),
                        `<input id="clsFHa" class="ui-input" data-field="ha_group" value="${attrEsc(n.ha_group || '')}" placeholder="${attrEsc(tr('clsHaNone'))}">`)
                + `<datalist id="catVendorDL">${categoriesData.vendors.map(v => `<option value="${attrEsc(v)}">`).join('')}</datalist>`
                + `<datalist id="catModelDL">${(categoriesData.models[vendor.toLowerCase()] || []).map(m => `<option value="${attrEsc(m)}">`).join('')}</datalist>`;
        } else {
            fields = `<dl class="cls-facts">
                <dt>${escapeHtml(tr('clsFieldCategory'))}</dt><dd>${escapeHtml(clsCatLabel(n.device_type))}${n.subcategory ? ' / ' + escapeHtml(n.subcategory) : ''}</dd>
                <dt>${escapeHtml(tr('clsFieldVendor'))}</dt><dd>${escapeHtml(vendor || '—')}</dd>
                <dt>${escapeHtml(tr('clsFieldModel'))}</dt><dd>${escapeHtml(n.model || '—')}</dd>
                <dt>${escapeHtml(tr('clsFieldHa'))}</dt><dd>${escapeHtml(n.ha_group || '—')}</dd>
              </dl>`;
        }

        let stack = '';
        if (n.stack) {
            const members = n.stack.members || [];
            const cell = (i, f, v, label) => canAdmin
                ? `<input class="ui-input" data-stack-field="${f}" data-stack-idx="${i}" value="${attrEsc(v || '')}" aria-label="${attrEsc(label + ' ' + (i + 1))}">`
                : escapeHtml(v || '—');
            stack = `<div class="cls-stack">
                <div class="cls-sec-h">${escapeHtml(tr('clsStackUnits', { n: members.length }))}${n.stack.health === 'degraded'
                    ? ` <span class="cls-bad">${escapeHtml(tr('topoDegradedStack'))}</span>` : ''}</div>
                <table class="cls-stack-t" data-no-colpicker><thead><tr>
                  <th data-no-sort="1">#</th><th data-no-sort="1">${escapeHtml(tr('topoRole'))}</th>
                  <th data-no-sort="1">${escapeHtml(tr('topoModel'))}</th><th data-no-sort="1">${escapeHtml(tr('topoSerial'))}</th>
                  <th data-no-sort="1">${escapeHtml(tr('topoState'))}</th></tr></thead><tbody>${members.map((m, i) => `<tr>
                    <td>${escapeHtml(String(m.index != null ? m.index : i + 1))}</td>
                    <td>${cell(i, 'role', m.role, tr('topoRole'))}</td>
                    <td>${cell(i, 'model', m.model, tr('topoModel'))}</td>
                    <td>${cell(i, 'serial', m.serial, tr('topoSerial'))}</td>
                    <td class="${m.state && m.state !== 'ready' ? 'cls-bad' : ''}">${escapeHtml(m.state || '—')}</td></tr>`).join('')}</tbody></table>
                ${canAdmin ? `<div class="cls-actions">
                    <button type="button" class="btn btn-secondary btn-small" data-action="save-stack-members">${escapeHtml(tr('topoSaveStack'))}</button>
                    <button type="button" class="btn btn-danger btn-small cls-isolate" data-action="remove-stack">${escapeHtml(tr('topoRemoveStack'))}</button>
                  </div>` : ''}
              </div>`;
        }

        const canMark = canAdmin && !n.stack && !n.discovered && ['switch', 'router'].includes(n.device_type);
        const vtp = [n.vtp_domain, n.vtp_mode].filter(Boolean).join(' · ');
        const facts = `<dl class="cls-facts">
            <dt>${escapeHtml(tr('clsVersion'))}</dt><dd>${escapeHtml(n.version || '—')}</dd>
            ${n.serial ? `<dt>${escapeHtml(tr('topoSerial'))}</dt><dd>${escapeHtml(n.serial)}</dd>` : ''}
            ${vtp ? `<dt>VTP</dt><dd>${escapeHtml(vtp)}</dd>` : ''}
            <dt>${escapeHtml(tr('clsOrigin'))}</dt><dd>${escapeHtml(tr(n.is_manual ? 'clsOriginManual' : 'clsOriginAuto'))}</dd>
          </dl>`;
        const actions = [
            (n.discovered && canWrite && n.display_ip)
                ? `<button type="button" class="btn btn-secondary btn-small" data-action="promote-device" title="${attrEsc(tr('topoAddToManagedTriage'))}">
                     <i class="fa-solid fa-arrow-up-from-bracket" aria-hidden="true"></i> ${escapeHtml(tr('clsPromote'))}</button>` : '',
            canMark ? `<button type="button" class="btn btn-secondary btn-small" data-action="mark-as-stack" title="${attrEsc(tr('topoDeclareThisDeviceAs'))}">
                     <i class="fa-solid fa-layer-group" aria-hidden="true"></i> ${escapeHtml(tr('clsMarkStack'))}</button>` : '',
        ].filter(Boolean).join('');

        const foot = canWrite ? `<div class="cls-foot">
              <button type="button" class="btn btn-primary btn-small" id="btnSaveCatEdits" data-action="cls-save">${
                  escapeHtml(tr(clsToClassify(n) ? 'clsConfirm' : 'clsSave'))}</button>
              <button type="button" class="btn btn-secondary btn-small" id="btnDiscardCatEdits" data-action="cls-undo">${escapeHtml(tr('clsUndo'))}</button>
              <span class="cls-dirty">${escapeHtml(tr('clsUnsaved'))}</span>
              <span class="cls-kbd" aria-hidden="true">Esc</span>
            </div>` : '';

        box.innerHTML = `<div class="cls-insp-head">
              <div class="cls-insp-head-main">
                <div class="cls-insp-title">${clsSwatch(n.device_type)}<span>${escapeHtml(n.label)}</span></div>
                <div class="cls-insp-sub">${escapeHtml([n.display_ip || '—', orgLabel(n.group), tr(n.discovered ? 'clsDiscoveredVia' : 'clsManaged')].join(' · '))}</div>
              </div>
              <button type="button" class="btn btn-secondary btn-small" data-action="cls-close" aria-label="${attrEsc(tr('clsCloseDrawer'))}">
                <i class="fa-solid fa-xmark" aria-hidden="true"></i>
              </button>
            </div>
            <div class="cls-insp-body">${seenBox}${clsTwinBox(n)}${canWrite && clsAiAvailable ? clsAiBox(n) : ''}${conflict}${fields}${stack}${facts}${actions ? `<div class="cls-actions">${actions}</div>` : ''}</div>
            ${foot}`;
    }

    function clsTwinBox(n) {
        if (!clsHasTwins(n)) return '';
        const loc = id => {
            const d = globalDevices.find(x => x.IP === id);
            return d ? locationLabel(d.Location) : '—';
        };
        const ids = [n.id].concat(n.name_twins);
        const nodeOf = id => categoriesData.nodes.find(x => x.id === id) || { id, label: id, group: '', macs: [], seen_on: [] };
        const row = id => {
            const t = nodeOf(id), seen = t.seen_on || [];
            const where = globalDevices.some(x => x.IP === id) ? loc(id) : (seen.length ? loc(seen[0].switch) : '—');
            return `<li${id === n.id ? ' class="cls-twin-me"' : ''}><b>${escapeHtml(t.label)}</b> · ${escapeHtml(t.group)} · ${escapeHtml(where)}
                <span class="cls-mono">${escapeHtml(t.display_ip || id)}</span>
                ${(t.macs || []).length ? `<span class="cls-mono cls-twin-mac">MAC ${escapeHtml(t.macs.slice(0, 3).join(', '))}</span>` : ''}
                ${seen.map(s => `<span class="cls-twin-mac">${escapeHtml(tr('clsTwinSeen', { sw: s.switch_label, port: s.port }))}
                    <span class="cls-mono">${escapeHtml(s.macs.length ? s.macs.slice(0, 3).join(', ') : tr('clsTwinNoMac'))}</span></span>`).join('')}</li>`;
        };
        const switches = [...new Set(ids.flatMap(id => (nodeOf(id).seen_on || []).map(s => s.switch)))];
        const scan = switches.length && clsCanWrite()
            ? `<button type="button" class="btn btn-secondary btn-small" data-action="cls-twin-scan" data-ips="${attrEsc(switches.join(','))}">
                 <i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i> ${escapeHtml(tr('clsTwinScan', { n: switches.length }))}</button>` : '';
        return `<div class="cls-twins">
              <div class="cls-ai-h"><i class="fa-solid fa-clone" aria-hidden="true"></i> ${escapeHtml(tr('clsTwinsTitle'))}</div>
              <ul class="cls-twin-list">${ids.map(row).join('')}</ul>
              <p class="cls-ai-why">${escapeHtml(tr('clsTwinsHow'))}</p>${scan}
            </div>`;
    }

    async function scanTwinPorts(btn) {
        const ips = (btn.dataset.ips || '').split(',').filter(Boolean);
        if (!ips.length) return;
        /** @type {HTMLButtonElement} */ (btn).disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i> ${escapeHtml(tr('clsAiRunning'))}`;
        const res = await apiFetch('/api/mac/scan', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ips })
        });
        const data = res ? await res.json().catch(() => ({})) : {};
        if (!(res && res.ok)) { showToast(data.detail || tr('clsTwinScanFailed'), 'error'); }
        else showToast(tr('clsTwinScanDone'), 'info');
        await loadCategoriesData();
    }

    async function loadClsAiSuggestions() {
        const r = await apiFetch('/api/device-classification/ai-suggestions');
        if (r && r.ok) {
            const d = await r.json();
            clsAi = { suggestions: d.suggestions || {}, conventions: d.conventions || {} };
            clsAiAvailable = d.ai_available !== false;
        } else {
            clsAi = { suggestions: {}, conventions: {} };
            clsAiAvailable = false;
        }
    }

    function clsAiBox(n) {
        const s = clsAi.suggestions[n.id];
        if (!s) return '';
        const cat = s.category ? clsCatLabel(s.category) + (s.subcategory ? ` / ${s.subcategory}` : '') : '';
        const row = (k, v) => v ? `<dt>${escapeHtml(tr(k))}</dt><dd>${escapeHtml(v)}</dd>` : '';
        const conv = clsAi.conventions[n.group];
        return `<div class="cls-ai">
              <div class="cls-ai-h"><i class="fa-solid fa-wand-magic-sparkles" aria-hidden="true"></i> ${escapeHtml(tr('clsAiBoxTitle'))}
                <span class="cls-ai-conf">${escapeHtml(tr('clsAiConfidence', { n: s.confidence }))}</span></div>
              <dl>${row('clsFieldName', s.name)}${row('clsFieldCategory', cat)}${row('clsFieldVendor', s.vendor)}${row('clsFieldModel', s.model)}${row('clsFieldHa', s.ha_group)}</dl>
              ${s.reason ? `<p class="cls-ai-why">${escapeHtml(s.reason)}</p>` : ''}
              ${conv ? `<p class="cls-ai-why">${escapeHtml(tr('clsAiConv', { text: conv }))}</p>` : ''}
              ${s.manage && clsCanPromote(n) ? `<p class="cls-ai-manage"><i class="fa-solid fa-arrow-up-from-bracket" aria-hidden="true"></i> ${
                  escapeHtml(tr('clsAiManage'))}${s.manage_reason ? ` <span class="cls-ai-why">${escapeHtml(s.manage_reason)}</span>` : ''}</p>` : ''}
              ${(s.category || s.vendor || s.model || s.name || s.ha_group)
                  ? `<button type="button" class="btn btn-secondary btn-small" data-action="cls-ai-apply">${escapeHtml(tr('clsAiApply'))}</button>` : ''}
            </div>`;
    }

    function clsApplyAi() {
        const s = clsAi.suggestions[clsSelected];
        const box = document.getElementById('clsInspector');
        if (!s || !box) return;
        const field = f => /** @type {HTMLInputElement|HTMLSelectElement|null} */ (box.querySelector(`[data-field="${f}"]`));
        const cat = field('category');
        if (s.category && cat) {
            cat.value = s.category;
            cat.dispatchEvent(new Event('change', { bubbles: true }));
        }
        for (const f of ['subcategory', 'name', 'vendor', 'model', 'ha_group']) {
            const el = field(f);
            if (el && s[f]) el.value = s[f];
        }
        clsSetDirty(true);
    }

    async function clsQuickAssign(nodeId, fields) {
        const n = categoriesData.nodes.find(x => x.id === nodeId);
        if (!n) return false;
        const body = Object.assign({ node_id: n.id, category: n.device_type }, fields || {});
        const res = await apiFetch("/api/device-categories/assign", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body)
        });
        return !!(res && res.ok);
    }

    async function clsQuickAcceptAi(nodeId) {
        const n = categoriesData.nodes.find(x => x.id === nodeId);
        const s = clsAi.suggestions[nodeId];
        if (!n || !s) return;
        const body = { category: s.category || n.device_type };
        if (s.subcategory) body.subcategory = s.subcategory;
        if (s.vendor) body.vendor = s.vendor;
        if (s.model) body.model = s.model;
        if (s.name) body.name = s.name;
        if (s.ha_group) body.ha_group = s.ha_group;
        if (!(await clsQuickAssign(nodeId, body))) {
            showToast(tr('clsSaveFailed'), 'error');
            return;
        }
        await loadCategoriesData();
        showToast(tr('clsSaved', { name: body.name || n.label }));
    }

    async function acceptAllHighAi() {
        const list = clsHighAiCandidates();
        if (!list.length) { showToast(tr('clsAiAcceptedNone'), 'info'); return; }
        let ok = 0;
        for (const n of list) {
            const s = clsAi.suggestions[n.id];
            const body = { category: s.category || n.device_type };
            if (s.subcategory) body.subcategory = s.subcategory;
            if (s.vendor) body.vendor = s.vendor;
            if (s.model) body.model = s.model;
            if (s.name) body.name = s.name;
            if (s.ha_group) body.ha_group = s.ha_group;
            if (await clsQuickAssign(n.id, body)) ok++;
        }
        await loadCategoriesData();
        showToast(tr('clsAiAcceptedHigh', { n: ok }));
    }

    async function runClsAiSuggest() {
        if (!await clsMayLeave()) return;
        const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('btnClsAiSuggest'));
        const label = btn ? btn.innerHTML : '';
        if (btn) { btn.disabled = true; btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i> ${escapeHtml(tr('clsAiRunning'))}`; }
        try {
            const group = /** @type {HTMLSelectElement|null} */ (document.getElementById('categoriesGroupSelect'))?.value || 'all';
            const res = await apiFetch('/api/device-classification/ai-suggest', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ group, lang: currentLang })
            });
            const data = res ? await res.json().catch(() => ({})) : {};
            if (!(res && res.ok)) { showToast(data.detail || tr('clsAiFailed'), 'error'); return; }
            const manage = Object.values(data.suggestions || {}).filter(s => s.manage).length;
            showToast(tr('clsAiDone', { n: Object.keys(data.suggestions || {}).length,
                                        req: data.requested, rem: data.remaining, m: manage }), 'info');
            await loadClsAiSuggestions();
            clsScope = clsScopedNodes().some(clsToClassify) || !clsScopedNodes().some(clsToManage) ? 'todo' : 'manage';
            clsScopeChosen = true;
            renderCategoriesPanel();
        } finally {
            if (btn) { btn.disabled = false; btn.innerHTML = label; }
        }
    }

    function renderClsMerges() {
        const body = document.getElementById('clsModelsBody');
        if (!body) return;
        if (!clsMerges.some(Boolean)) { body.innerHTML = `<p class="cls-ai-note">${escapeHtml(tr('clsAiModelsNone'))}</p>`; return; }
        body.innerHTML = clsMerges.map((m, i) => m ? `<div class="cls-merge">
              <div class="cls-merge-main"><span class="cls-merge-vendor">${escapeHtml(m.vendor)}</span>
                <b>${escapeHtml(m.canonical)}</b> ← ${m.duplicates.map(d => `<s>${escapeHtml(d)}</s>`).join(', ')}</div>
              ${m.reason ? `<p class="cls-ai-why">${escapeHtml(m.reason)}</p>` : ''}
              <div class="cls-merge-act">
                <button type="button" class="btn btn-primary btn-small" data-action="cls-merge-apply" data-i="${i}">${escapeHtml(tr('clsAiMerge'))}</button>
                <button type="button" class="btn btn-secondary btn-small" data-action="cls-merge-skip" data-i="${i}">${escapeHtml(tr('clsAiSkip'))}</button>
              </div>
            </div>` : '').join('');
    }

    async function openClsModels() {
        const body = document.getElementById('clsModelsBody');
        if (!body) return;
        openModal('clsModelsModal');
        body.innerHTML = `<p class="cls-ai-note"><i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i> ${escapeHtml(tr('clsAiRunning'))}</p>`;
        const res = await apiFetch('/api/device-models/ai-normalize', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lang: currentLang })
        });
        const data = res ? await res.json().catch(() => ({})) : {};
        if (!(res && res.ok)) {
            body.innerHTML = `<p class="cls-ai-note cls-bad">${escapeHtml(data.detail || tr('clsAiFailed'))}</p>`;
            return;
        }
        clsMerges = data.merges || [];
        renderClsMerges();
    }

    async function applyClsMerge(i) {
        const m = clsMerges[i];
        if (!m) return;
        const res = await apiFetch('/api/device-models/merge', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ vendor: m.vendor, canonical: m.canonical, duplicates: m.duplicates })
        });
        const data = res ? await res.json().catch(() => ({})) : {};
        if (!(res && res.ok)) { showToast(data.detail || tr('clsAiMergeFailed'), 'error'); return; }
        showToast(tr('clsAiMerged', { n: data.devices_updated || 0 }), 'info');
        clsMerges[i] = null;
        renderClsMerges();
        loadCategoriesData();
    }

    document.getElementById('drawerTwinWarn')?.addEventListener('click', (e) => {
        const el = /** @type {HTMLElement} */ (e.target).closest('[data-action="open-name-twins"]');
        if (el instanceof HTMLElement && el.dataset.ip) openNameTwins(el.dataset.ip);
    });
    document.getElementById('btnClsAiSuggest')?.addEventListener('click', runClsAiSuggest);
    document.getElementById('btnClsAiAcceptHigh')?.addEventListener('click', acceptAllHighAi);
    document.getElementById('btnClsAiModels')?.addEventListener('click', openClsModels);
    document.getElementById('btnCloseClsModels')?.addEventListener('click', () => closeModal('clsModelsModal'));
    document.getElementById('clsModelsBody')?.addEventListener('click', (e) => {
        const el = /** @type {HTMLElement} */ (e.target).closest('[data-action]');
        if (!(el instanceof HTMLElement)) return;
        const i = Number(el.dataset.i);
        if (el.dataset.action === 'cls-merge-apply') applyClsMerge(i);
        else if (el.dataset.action === 'cls-merge-skip') { clsMerges[i] = null; renderClsMerges(); }
    });

    function clsSetDirty(on) {
        clsDirty = on;
        document.querySelector('#clsInspector .cls-foot')?.classList.toggle('is-dirty', on);
    }

    async function clsMayLeave() {
        if (!clsDirty) return true;
        const n = categoriesData.nodes.find(x => x.id === clsSelected);
        return uiConfirm(tr('clsDiscardConfirm', { name: n ? n.label : '' }));
    }

    async function saveCategoryEdits() {
        const n = categoriesData.nodes.find(x => x.id === clsSelected);
        if (!n) return;
        const box = document.getElementById('clsInspector');
        const val = f => /** @type {HTMLInputElement|null} */ (box?.querySelector(`[data-field="${f}"]`))?.value.trim();
        const was = { name: n.label, category: n.device_type, subcategory: n.subcategory || '',
                      vendor: n.vendor && n.vendor !== 'discovered' ? n.vendor : '',
                      model: n.model || '', ha_group: n.ha_group || '' };
        const body = { node_id: n.id };
        for (const f of Object.keys(was)) {
            const v = val(f);
            if (v !== undefined && v !== was[f]) body[f] = v;
        }
        if (body.category && val('subcategory') === undefined) body.subcategory = '';
        if (clsToClassify(n)) body.category = val('category') || n.device_type;
        if (body.model && !body.vendor && was.vendor) body.vendor = was.vendor;
        if (Object.keys(body).length === 1) { clsSetDirty(false); clsDrawerOpen = false; renderClsInspector(); return; }

        const res = await apiFetch("/api/device-categories/assign", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body)
        });
        if (!(res && res.ok)) { uiAlert(tr('clsSaveFailed')); return; }
        clsDirty = false;
        clsDrawerOpen = false;
        await loadCategoriesData();
        showToast(tr('clsSaved', { name: body.name || n.label }));
    }

    function discardCategoryEdits() {
        clsDirty = false;
        clsDrawerOpen = false;
        renderClsInspector();
    }

    async function clsPickName(btn) {
        const n = categoriesData.nodes.find(x => x.id === clsSelected);
        if (!n) return;
        const res = await apiFetch("/api/device-categories/assign", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ node_id: n.id, name: btn.dataset.name, version: btn.dataset.ver || '' })
        });
        if (res && res.ok) loadCategoriesData();
        else uiAlert(tr('topoFailedToResolveConflict'));
    }

    document.getElementById('clsKpiBar')?.addEventListener('click', async (e) => {
        const btn = /** @type {HTMLElement} */ (e.target).closest('[data-action="cls-scope"]');
        if (!(btn instanceof HTMLElement)) return;
        if (!await clsMayLeave()) return;
        clsDirty = false;
        clsDrawerOpen = false;
        clsScope = btn.dataset.scope || 'all';
        clsScopeChosen = true;
        clsPicked.clear();
        renderCategoriesPanel();
    });

    document.getElementById('clsRail')?.addEventListener('click', async (e) => {
        const el = /** @type {HTMLElement} */ (e.target).closest('[data-action]');
        if (!(el instanceof HTMLElement)) return;
        const act = el.dataset.action;
        if (act === 'cls-view') {
            if (!await clsMayLeave()) return;
            clsDirty = false;
            clsCatFilter = el.dataset.view || 'all';
            clsPicked.clear();
            renderCategoriesPanel();
        } else if (act === 'delete-category' && el.dataset.k) {
            deleteCategory(el.dataset.k);
        } else if (act === 'delete-subcategory' && el.dataset.k && el.dataset.s) {
            deleteSubcategory(el.dataset.k, el.dataset.s);
        }
    });

    document.getElementById('categoriesDeviceList')?.addEventListener('change', async (e) => {
        const t = e.target;
        if (t instanceof HTMLInputElement && t.id === 'clsCheckAll') {
            const visible = clsVisibleNodes();
            if (t.checked) visible.forEach(n => clsPicked.add(n.id));
            else visible.forEach(n => clsPicked.delete(n.id));
            renderClsList(visible);
            renderClsBulk();
            return;
        }
        if (t instanceof HTMLInputElement && t.dataset.action === 'cls-pick' && t.dataset.nodeId) {
            if (t.checked) clsPicked.add(t.dataset.nodeId);
            else clsPicked.delete(t.dataset.nodeId);
            const row = t.closest('.cls-row');
            row?.classList.toggle('cls-picked', t.checked);
            const allBox = /** @type {HTMLInputElement|null} */ (document.getElementById('clsCheckAll'));
            const visible = clsVisibleNodes();
            if (allBox) allBox.checked = visible.length > 0 && visible.every(n => clsPicked.has(n.id));
            renderClsBulk();
            return;
        }
        if (t instanceof HTMLSelectElement && t.dataset.action === 'cls-inline-cat' && t.dataset.nodeId) {
            const nodeId = t.dataset.nodeId;
            const n = categoriesData.nodes.find(x => x.id === nodeId);
            t.disabled = true;
            const ok = await clsQuickAssign(nodeId, { category: t.value, subcategory: '' });
            t.disabled = false;
            if (!ok) {
                showToast(tr('clsSaveFailed'), 'error');
                renderCategoriesPanel();
                return;
            }
            await loadCategoriesData();
            showToast(tr('clsSaved', { name: n ? n.label : nodeId }));
        }
    });

    document.getElementById('categoriesDeviceList')?.addEventListener('click', async (e) => {
        const target = /** @type {HTMLElement} */ (e.target);
        if (target.closest('input, select, label')) return;
        const btn = target.closest('[data-action]');
        if (btn instanceof HTMLElement && btn.dataset.nodeId) {
            const act = btn.dataset.action;
            const id = btn.dataset.nodeId;
            if (act === 'cls-quick-ai') { await clsQuickAcceptAi(id); return; }
            if (act === 'cls-confirm-one') {
                const n = categoriesData.nodes.find(x => x.id === id);
                if (await clsQuickAssign(id, {})) {
                    await loadCategoriesData();
                    showToast(tr('clsSaved', { name: n ? n.label : id }));
                } else showToast(tr('clsSaveFailed'), 'error');
                return;
            }
            if (act === 'cls-promote-one') { await promoteDevice(id); return; }
            if (act === 'cls-open-drawer') { openClsDrawer(id); return; }
        }
        const row = target.closest('.cls-row');
        if (row instanceof HTMLElement && row.dataset.nodeId) {
            openClsDrawer(row.dataset.nodeId);
        }
    });

    document.getElementById('btnClsBulkConfirm')?.addEventListener('click', async () => {
        const ids = [...clsPicked];
        if (!ids.length) return;
        let ok = 0;
        for (const id of ids) {
            if (await clsQuickAssign(id, {})) ok++;
        }
        clsPicked.clear();
        await loadCategoriesData();
        showToast(tr('clsBulkConfirmed', { n: ok }));
    });

    document.getElementById('clsBulkCatSelect')?.addEventListener('change', async (e) => {
        const sel = /** @type {HTMLSelectElement} */ (e.target);
        const cat = sel.value;
        if (!cat) return;
        const ids = [...clsPicked];
        let ok = 0;
        for (const id of ids) {
            if (await clsQuickAssign(id, { category: cat, subcategory: '' })) ok++;
        }
        clsPicked.clear();
        await loadCategoriesData();
        showToast(tr('clsBulkCatApplied', { n: ok }));
    });

    document.getElementById('btnClsBulkPromote')?.addEventListener('click', promotePicked);
    document.getElementById('btnClsBulkClear')?.addEventListener('click', () => {
        clsPicked.clear();
        renderCategoriesPanel();
    });
    document.getElementById('clsDrawerScrim')?.addEventListener('click', closeClsDrawer);

    document.getElementById('clsInspector')?.addEventListener('click', (e) => {
        const el = /** @type {HTMLElement} */ (e.target).closest('[data-action]');
        if (!(el instanceof HTMLElement)) return;
        const act = el.dataset.action;
        if (act === 'cls-close') { closeClsDrawer(); return; }
        if (!clsSelected) return;
        if (act === 'cls-save') saveCategoryEdits();
        else if (act === 'cls-undo') discardCategoryEdits();
        else if (act === 'cls-pick-name') clsPickName(el);
        else if (act === 'cls-ai-apply') clsApplyAi();
        else if (act === 'cls-twin-scan') scanTwinPorts(el);
        else if (act === 'promote-device') promoteDevice(clsSelected);
        else if (act === 'mark-as-stack') markAsStack(clsSelected);
        else if (act === 'save-stack-members') saveStackMembers(clsSelected);
        else if (act === 'remove-stack') removeStack(clsSelected);
    });

    document.getElementById('clsInspector')?.addEventListener('input', (e) => {
        if (/** @type {HTMLElement} */ (e.target).closest('[data-field]')) clsSetDirty(true);
    });
    document.getElementById('clsInspector')?.addEventListener('change', (e) => {
        const t = e.target;
        if (!(t instanceof HTMLSelectElement) || t.dataset.field !== 'category') return;
        clsSetDirty(true);
        const subs = (categoriesData.categories[t.value] && categoriesData.categories[t.value].subcategories) || [];
        const html = subs.length ? clsSubSelect(subs, '') : '';
        const holder = document.getElementById('clsFSub')?.closest('.cls-field');
        if (holder) holder.outerHTML = html;
        else if (html) t.closest('.cls-two')?.insertAdjacentHTML('beforeend', html);
    });

    document.getElementById('clsSearch')?.addEventListener('input', () => {
        const visible = clsVisibleNodes();
        if (!visible.some(n => n.id === clsSelected) && !clsDirty) {
            clsSelected = visible.length ? visible[0].id : null;
        }
        renderClsList(visible);
        renderClsBulk();
    });

    document.addEventListener('keydown', (e) => {
        // defaultPrevented: this Esc has just closed a dialog on top of the panel.
        if (e.key !== 'Escape' || e.defaultPrevented || !clsDrawerOpen) return;
        const tab = document.getElementById('tab-categories');
        if (!tab || !tab.classList.contains('active')) return;
        if (document.querySelector('.modal-overlay[style*="flex"], .modal-backdrop[style*="flex"]')) return;
        closeClsDrawer();
    });

    // ===== Gestione stack (tab Dispositivi) =====
    async function saveStackGroup(n, members, groupId) {
        const res = await apiFetch(groupId ? `/api/redundancy/groups/${groupId}` : '/api/redundancy/groups', {
            method: groupId ? 'PUT' : 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                group_name: n.group, group_type: 'stack', name: n.label,
                logical_device_ip: n.id, members
            })
        });
        if (!(res && res.ok)) {
            uiAlert(tr('topoStackSaveFailed'));
            return false;
        }
        await loadCategoriesData();
        return true;
    }

    async function saveStackMembers(nodeId) {
        const n = categoriesData.nodes.find(x => x.id === nodeId);
        const box = document.getElementById('clsInspector');
        if (!n || !n.stack || !box) return;
        const members = (n.stack.members || []).map((m, i) => {
            const get = (f) => /** @type {HTMLInputElement|null} */ (
                box.querySelector(`[data-stack-field="${f}"][data-stack-idx="${i}"]`))?.value.trim();
            return {
                role: get('role') || m.role || 'member',
                model: get('model') || null,
                serial: get('serial') || null,
                state: m.state || 'ready',
                device_ip: n.id, mgmt_ip: n.id,
            };
        });
        await saveStackGroup(n, members, n.stack.group_id);
    }

    async function removeStack(nodeId) {
        const n = categoriesData.nodes.find(x => x.id === nodeId);
        if (!n || !n.stack) return;
        if (!await uiConfirm(tr('topoRemoveTheStackGroup', {label: n.label}))) return;
        const res = await apiFetch(`/api/redundancy/groups/${n.stack.group_id}`, { method: 'DELETE' });
        if (!(res && res.ok)) { uiAlert(tr('topoDeleteFailed')); return; }
        await loadCategoriesData();
    }

    async function markAsStack(nodeId) {
        const n = categoriesData.nodes.find(x => x.id === nodeId);
        if (!n) return;
        const count = parseInt((await uiPrompt(tr('topoNumberOfUnitsIn'), '2')) || '', 10);
        if (!(count >= 2)) return;
        const model = ((await uiPrompt(tr('topoUnitModel'), n.model || '')) || '').trim();
        const members = Array.from({ length: count }, (_, i) => ({
            role: i === 0 ? 'master' : 'member',
            model: model || null, state: 'ready', device_ip: n.id, mgmt_ip: n.id,
        }));
        await saveStackGroup(n, members, null);
    }

    async function promoteDevice(nodeId) {
        const n = categoriesData.nodes.find(x => x.id === nodeId);
        if (!n || !n.display_ip) { uiAlert(tr('topoNoAnnouncedIpAvailable')); return; }
        const msg = tr('topoPromoteToManagedIn', {label: n.label, display_ip: n.display_ip, group: n.group});
        if (!await uiConfirm(msg)) return;
        const failed = await promoteNodes([n]);
        if (failed && failed.length) uiAlert(failed[0]);
    }

    async function promotePicked() {
        const nodes = clsPickedPromotable();
        if (!nodes.length || !await uiConfirm(tr('clsBulkPromoteConfirm', { n: nodes.length }))) return;
        const failed = await promoteNodes(nodes);
        if (!failed) return;
        clsPicked.clear();
        renderCategoriesPanel();
        showToast(tr('clsBulkPromoted', { n: nodes.length - failed.length }), failed.length ? 'error' : 'info');
        if (failed.length) uiAlert(failed.join('\n'));
    }

    async function promoteNodes(nodes) {
        const locs = new Map();
        for (const g of new Set(nodes.map(n => n.group))) {
            const loc = await pickLocation(g);
            if (!loc) return null;
            locs.set(g, loc);
        }
        const failed = [];
        for (const n of nodes) {
            const vendor = (n.vendor && n.vendor !== 'discovered') ? n.vendor : 'cisco';
            const res = await apiFetch("/api/promote-device", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    node_id: n.id, ip: n.display_ip, vendor, group: n.group, location: locs.get(n.group),
                    model: n.model || '',
                    version: n.version || '',
                    device_type: n.device_type || '',
                    hostname: n.label || ''
                })
            });
            if (!(res && res.ok)) {
                const e = res ? await res.json().catch(()=>({})) : {};
                failed.push(`${n.label}: ${e.detail || tr('topoPromotionFailed')}`);
            }
        }
        await loadCategoriesData();
        try {
            const dres = await apiFetch('/api/local-devices');
            if (dres && dres.ok) {
                const d = await dres.json();
                globalDevices = d.devices; globalGroups = d.groups; globalVersions = d.detected_versions;
            }
        } catch (e) {}
        return failed;
    }

    async function createCategory() {
        const key = document.getElementById("newCatKey").value.trim();
        const label = document.getElementById("newCatLabel").value.trim();
        const sub = document.getElementById("newSubcat").value.trim();
        if (!key) { uiAlert(tr('topoCategoryKeyRequired')); return; }
        const res = await apiFetch("/api/device-categories", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ key, label, subcategory: sub })
        });
        if (res && res.ok) {
            document.getElementById("newCatKey").value = "";
            document.getElementById("newCatLabel").value = "";
            document.getElementById("newSubcat").value = "";
            loadCategoriesData();
        } else {
            uiAlert(tr('topoFailedToCreateCategory'));
        }
    }

    async function deleteCategory(key) {
        if (!await uiConfirm(tr('topoDeleteCategoryConfirm', {key: key}))) return;
        const res = await apiFetch("/api/device-categories/delete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ key })
        });
        if (res && res.ok) loadCategoriesData();
        else uiAlert(tr('topoCannotDeleteThisCategory'));
    }

    async function deleteSubcategory(key, sub) {
        if (!await uiConfirm(tr('topoRemoveSubcategoryConfirm', {sub: sub}))) return;
        const res = await apiFetch("/api/device-categories/delete-subcategory", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ key, subcategory: sub })
        });
        if (res && res.ok) loadCategoriesData();
        else uiAlert(tr('topoCannotRemoveSubcategory'));
    }

    function updateTopologyMapNodeStatus(ip, newStatus) {
        if (!globalVersions[ip]) globalVersions[ip] = {};
        globalVersions[ip].status = newStatus;
        mapPagesStatusChanged();

        if (networkInstance && networkInstance.body && networkInstance.body.data && networkInstance.body.data.nodes) {
            const nodesDataSet = networkInstance.body.data.nodes;
            const node = nodesDataSet.get(ip);
            if (node) {
                if (node.nodeDataVal) node.nodeDataVal.status = newStatus;
                else node.nodeDataVal = { id: ip, label: node.labelVal || ip, status: newStatus };

                const scan = globalVersions[ip] || { version: tr('topoNotDetected'), status: newStatus };
                const vtp = node.vtpVal || {};
                const stack = nodeStack(node.nodeDataVal);

                if (node.shape === 'image') {
                    Object.assign(node, nodeVisual(node.nodeDataVal, newStatus, node.vendorVal, vtp, stack));
                }
                node.title = createNodeTooltip(node.nodeDataVal, scan, node.vendorVal);
                if (node.opacity !== undefined) {
                    node._baseOpacity = (newStatus === 'offline') ? 0.45 : 1;
                    // Schema focus: a node outside it stays faded.
                    const keep = schemaFocusId && minimalOverlayData ? schemaNeighbors(minimalOverlayData.bundles || [], schemaFocusId) : null;
                    node.opacity = schemaNodeOpacity(node._baseOpacity, !keep || keep.has(node.id));
                }

                nodesDataSet.update(node);
            }
        }
    }
    window.updateTopologyMapNodeStatus = updateTopologyMapNodeStatus;
    window.loadInteractiveMap = loadInteractiveMap;

    // ponytail: 50 Mpx cap keeps Chrome/Edge/Firefox inside their canvas
    // limits; Safari tops out at 16.7 Mpx, tile the export if it matters.
    function mapExportScale(w, h) {
        const MAX_SIDE = 16384, MAX_AREA = 50e6;
        return Math.min(1, MAX_SIDE / w, MAX_SIDE / h, Math.sqrt(MAX_AREA / (w * h)));
    }
    // What an exported image is drawn on: white under the Schema, whose colours are fixed.
    const mapBackground = () => getMapView() === 'minimal' && !mapOverviewOn() ? '#ffffff' : cssVar('--surface-2', '#181e23');

    // Cattura la mappa corrente su un canvas ad alta risoluzione (fit su tutta
    // la topologia, sfondo opaco) e lo passa a cb; poi ripristina la vista.
    // Usata sia dall'export PNG che da quello PDF.
    function captureMapCanvas(cb) {
        const overview = mapOverviewOn() && mapOverviewCanvas();
        if (overview) { cb(overview); return; }
        if (!networkInstance) {
            uiAlert(tr('alertNoTopology'));
            return;
        }

        const container = document.getElementById("networkGraphContainer");
        // Salva dimensioni e vista correnti per ripristinarle dopo l'export
        const prevW     = container.style.width;
        const prevH     = container.style.height;
        const prevPos   = networkInstance.getViewPosition();
        const prevScale = networkInstance.getScale();

        // Size the canvas from the topology itself, at EXPORT_SCALE px per
        // map unit, so a large map gets more pixels instead of smaller nodes.
        const EXPORT_SCALE = 2;
        const dpr = window.devicePixelRatio || 1;
        let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
        networkInstance.body.data.nodes.getIds().forEach(id => {
            const b = networkInstance.getBoundingBox(id);
            if (!b) return;
            x0 = Math.min(x0, b.left); y0 = Math.min(y0, b.top);
            x1 = Math.max(x1, b.right); y1 = Math.max(y1, b.bottom);
        });
        let EXPORT_W = Math.max(3200, (x1 - x0) * 1.1 * EXPORT_SCALE || 0);
        let EXPORT_H = Math.max(2000, (y1 - y0) * 1.1 * EXPORT_SCALE || 0);
        const k = mapExportScale(EXPORT_W * dpr, EXPORT_H * dpr);
        EXPORT_W = Math.floor(EXPORT_W * k);
        EXPORT_H = Math.floor(EXPORT_H * k);
        container.style.width  = EXPORT_W + "px";
        container.style.height = EXPORT_H + "px";
        networkInstance.setSize(EXPORT_W + "px", EXPORT_H + "px");
        // fit() caps zoom at 1 by default: allow EXPORT_SCALE.
        networkInstance.fit({ animation: false, maxZoomLevel: EXPORT_SCALE });
        networkInstance.redraw();

        const restore = () => {
            container.style.width  = prevW;
            container.style.height = prevH;
            networkInstance.setSize(prevW || "100%", prevH || "600px");
            networkInstance.redraw();
            networkInstance.moveTo({ position: prevPos, scale: prevScale, animation: false });
        };

        // Due frame per essere certi che il ridisegno alla nuova dimensione sia completo
        requestAnimationFrame(() => requestAnimationFrame(() => {
            try {
                const src = networkInstance.canvas.frame.canvas;
                // Componi su uno sfondo opaco così il PNG non risulta trasparente
                const out = document.createElement("canvas");
                out.width  = src.width;
                out.height = src.height;
                const ctx = out.getContext("2d");
                ctx.fillStyle = mapBackground();
                ctx.fillRect(0, 0, out.width, out.height);
                ctx.drawImage(src, 0, 0);
                cb(out);
            } catch (e) {
                console.error("Export mappa fallito:", e);
            } finally {
                restore();
            }
        }));
    }

    // Every map export is named after the tenant shown, as the user reads it
    // in the selector, plus the view and the day:
    // sentinelnet-<tenant>-<schema|hierarchy|purdue|overview>-YYYY-MM-DD.<ext>.
    function mapExportName(ext) {
        const sel = /** @type {HTMLSelectElement|null} */ (document.getElementById('interactiveGroupSelect'));
        const opt = sel && sel.selectedOptions[0];
        const tenant = [(opt && opt.value && opt.text) || lastMapGroup || 'map', mapPageTitle()].join(' ').trim()
            .normalize('NFKD').replace(/[̀-ͯ]/g, '')
            .replace(/[^\w.-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '').toLowerCase() || 'map';
        const mView = getMapView();
        const view = mapOverviewOn() ? 'overview' : mView === 'purdue' ? 'purdue' : (mView === 'layered' ? 'hierarchy' : 'schema');
        return `sentinelnet-${tenant}-${view}-${new Date().toISOString().slice(0, 10)}.${ext}`;
    }

    function downloadTopology() {
        captureMapCanvas(map => {
            const out = withTitleBlock(map);
            const link = document.createElement("a");
            link.download = mapExportName("png");
            // toBlob, not toDataURL: a 50 Mpx PNG as a base64 string is huge.
            out.toBlob(blob => {
                if (!blob) return;
                link.href = URL.createObjectURL(blob);
                link.click();
                URL.revokeObjectURL(link.href);
            }, "image/png");
        });
    }

    // Esporta la mappa come PDF a pagina singola, tutto lato client: il canvas
    // viene compresso in JPEG e incapsulato a mano in un PDF minimale (XObject
    // /DCTDecode). Nessuna libreria, nessuna chiamata al backend.
    function jpegToPdf(jpeg, w, h) {
        // PDF caps a page at 14400 units: shrink the page, never the image.
        const pt = Math.min(72 / 96, 14400 / Math.max(w, h));
        const pw = (w * pt).toFixed(2), ph = (h * pt).toFixed(2);
        const enc = new TextEncoder();
        const chunks = [], offsets = [];
        let len = 0;
        const push = b => { chunks.push(b); len += b.length; };
        const pushStr = s => push(enc.encode(s));
        const obj = (n, body) => { offsets[n] = len; pushStr(`${n} 0 obj\n${body}\nendobj\n`); };
        pushStr('%PDF-1.4\n');
        obj(1, '<< /Type /Catalog /Pages 2 0 R >>');
        obj(2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
        obj(3, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pw} ${ph}] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>`);
        offsets[4] = len;
        pushStr(`4 0 obj\n<< /Type /XObject /Subtype /Image /Width ${w} /Height ${h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.length} >>\nstream\n`);
        push(jpeg);
        pushStr('\nendstream\nendobj\n');
        const content = `q ${pw} 0 0 ${ph} 0 0 cm /Im0 Do Q`;
        obj(5, `<< /Length ${content.length} >>\nstream\n${content}\nendstream`);
        const xrefPos = len;
        let xref = 'xref\n0 6\n0000000000 65535 f \n';
        for (let i = 1; i <= 5; i++) xref += String(offsets[i]).padStart(10, '0') + ' 00000 n \n';
        pushStr(xref + `trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF`);
        const bytes = new Uint8Array(len);
        let o = 0;
        chunks.forEach(c => { bytes.set(c, o); o += c.length; });
        return bytes;
    }

    function exportPdfMap() {
        captureMapCanvas(map => {
            const out = withTitleBlock(map);
            const w = out.width, h = out.height;
            out.toBlob(async blob => {
                if (!blob) return;
                const pdf = jpegToPdf(new Uint8Array(await blob.arrayBuffer()), w, h);
                const link = document.createElement("a");
                link.download = mapExportName("pdf");
                link.href = URL.createObjectURL(new Blob([pdf], { type: "application/pdf" }));
                link.click();
                URL.revokeObjectURL(link.href);
            }, "image/jpeg", 0.92);
        });
    }

    // ===== Title block for PNG/PDF exports =====
    // A box in the bottom-right corner: customer, project, who drew it, date,
    // revision and the company logo. It sits on a strip added under the map,
    // so it never covers a device. Settings and the logo (a small PNG data
    // URL) stay in this browser.
    const TB_SIZE = { classic: [480, 150], modern: [460, 132], minimal: [440, 92] };
    let tbCfg = { style: 'classic', customer: '', title: '', author: '', company: '', rev: '', accent: '#1f4e79', logo: '', byTenant: {} };
    // Customer, title and revision belong to the tenant's drawing; style,
    // author, company, colour and logo to whoever draws, for every tenant.
    const TB_PER_TENANT = ['customer', 'title', 'rev'];
    const tbTenant = () => /** @type {HTMLSelectElement|null} */ (document.getElementById('interactiveGroupSelect'))?.value || '';
    readMapState(() => { try { Object.assign(tbCfg, JSON.parse(localStorage.getItem('mapTitleBlock') || '{}')); } catch (e) { /* defaults */ } });
    let tbLogoImg = null;   // tbCfg.logo, decoded
    let tbFormat = 'png';

    function tbLoadLogo() {
        if (!tbCfg.logo) { tbLogoImg = null; return Promise.resolve(); }
        const img = new Image();
        img.src = tbCfg.logo;
        return img.decode().then(() => { tbLogoImg = img; }, () => { tbLogoImg = null; });
    }

    // What the block prints: empty fields fall back to the tenant shown and a
    // generic title, so a first export is never blank.
    function tbInfo() {
        const sel = /** @type {HTMLSelectElement|null} */ (document.getElementById('interactiveGroupSelect'));
        const opt = sel && sel.selectedOptions[0];
        const tenant = (opt && opt.value && opt.value !== 'all' && opt.text) || '';
        return {
            customer: tbCfg.customer || tenant,
            title: tbCfg.title || tr('tbDefaultTitle'),
            author: tbCfg.author, company: tbCfg.company, rev: tbCfg.rev,
            date: new Date().toISOString().slice(0, 10),
        };
    }

    // Draws the block at the origin, in base units (TB_SIZE).
    function drawTitleBlock(ctx, style, info, logo, accent) {
        const [W, H] = TB_SIZE[style];
        const FONT = 'Arial, Helvetica, sans-serif';
        const fit = (text, maxW) => {
            text = String(text || '');
            if (ctx.measureText(text).width <= maxW) return text;
            while (text && ctx.measureText(text + '…').width > maxW) text = text.slice(0, -1);
            return text + '…';
        };
        const put = (text, x, y, maxW, font, color, align) => {
            ctx.font = font; ctx.fillStyle = color;
            ctx.textAlign = align || 'left'; ctx.textBaseline = 'middle';
            ctx.fillText(fit(text, maxW), x, y);
        };
        const drawLogo = (x, y, w, h) => {
            const k = Math.min(w / logo.width, h / logo.height);
            ctx.drawImage(logo, x + (w - logo.width * k) / 2, y + (h - logo.height * k) / 2, logo.width * k, logo.height * k);
        };
        ctx.save();
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, W, H);
        if (style === 'classic') {
            // Engineering title block: logo cell on the left, a grid of
            // labelled cells on the right.
            const lw = 150, rh = 50, cw = (W - lw) / 3;
            ctx.strokeStyle = '#1f2937'; ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(lw, 0); ctx.lineTo(lw, H);
            ctx.moveTo(lw, rh); ctx.lineTo(W, rh);
            ctx.moveTo(lw, rh * 2); ctx.lineTo(W, rh * 2);
            if (logo) { ctx.moveTo(0, H - 34); ctx.lineTo(lw, H - 34); }
            ctx.moveTo(lw + cw * 1.4, rh * 2); ctx.lineTo(lw + cw * 1.4, H);
            ctx.moveTo(lw + cw * 2.3, rh * 2); ctx.lineTo(lw + cw * 2.3, H);
            ctx.stroke();
            ctx.lineWidth = 2;
            ctx.strokeRect(1, 1, W - 2, H - 2);
            ctx.fillStyle = accent; ctx.fillRect(lw, 0, 4, rh * 2);
            if (logo) {
                drawLogo(12, 10, lw - 24, H - 54);
                put(info.company, lw / 2, H - 17, lw - 16, `11px ${FONT}`, '#374151', 'center');
            } else put(info.company, lw / 2, H / 2, lw - 20, `bold 15px ${FONT}`, '#111827', 'center');
            const cell = (label, value, x, y, w, big) => {
                put(label.toUpperCase(), x + 10, y + 13, w - 20, `bold 8.5px ${FONT}`, '#6b7280');
                put(value || '—', x + 10, y + 33, w - 20, big ? `bold 17px ${FONT}` : `bold 12px ${FONT}`, '#111827');
            };
            cell(tr('tbCustomer'), info.customer, lw + 4, 0, W - lw - 4, true);
            cell(tr('tbProject'), info.title, lw + 4, rh, W - lw - 4, false);
            cell(tr('tbAuthor'), info.author, lw, rh * 2, cw * 1.4, false);
            cell(tr('tbDate'), info.date, lw + cw * 1.4, rh * 2, cw * 0.9, false);
            cell(tr('tbRev'), info.rev, lw + cw * 2.3, rh * 2, cw * 0.7, false);
        } else if (style === 'modern') {
            // Card: accent bar, logo and customer on top, credits underneath.
            ctx.strokeStyle = '#d1d5db'; ctx.lineWidth = 1;
            ctx.strokeRect(0.5, 0.5, W - 1, H - 1);
            ctx.fillStyle = accent; ctx.fillRect(0, 0, 6, H);
            let tx = 22;
            if (logo) { drawLogo(20, 14, 110, 62); tx = 146; }
            put(info.customer || '—', tx, 34, W - tx - 16, `bold 21px ${FONT}`, '#111827');
            put(info.title, tx, 60, W - tx - 16, `13px ${FONT}`, '#4b5563');
            ctx.fillStyle = '#e5e7eb'; ctx.fillRect(20, 90, W - 36, 1);
            const by = [info.author && `${tr('tbAuthor')}: ${info.author}`, info.company].filter(Boolean).join(' · ');
            const when = [info.date, info.rev && `${tr('tbRev')} ${info.rev}`].filter(Boolean).join(' · ');
            ctx.font = `11px ${FONT}`;
            const ww = ctx.measureText(when).width;
            put(by, 20, 111, W - 56 - ww, `11px ${FONT}`, '#374151');
            put(when, W - 16, 111, ww + 1, `11px ${FONT}`, '#6b7280', 'right');
        } else {
            // Minimal: a rule in the accent colour, text right-aligned beside
            // the logo.
            ctx.fillStyle = accent; ctx.fillRect(0, 0, W, 3);
            let rx = W - 6;
            if (logo) { drawLogo(W - 106, 14, 100, 66); rx = W - 122; }
            put(info.customer || '—', rx, 26, rx - 6, `bold 17px ${FONT}`, '#111827', 'right');
            put(info.title, rx, 48, rx - 6, `12px ${FONT}`, '#4b5563', 'right');
            const meta = [info.author, info.company, info.date, info.rev && `${tr('tbRev')} ${info.rev}`].filter(Boolean).join(' · ');
            put(meta, rx, 70, rx - 6, `10.5px ${FONT}`, '#6b7280', 'right');
        }
        ctx.restore();
    }

    // The recording context does not move paths (translate is for text only):
    // this one shifts every coordinate, so the block lands at (ox, oy).
    function shiftedCtx(ctx, ox, oy) {
        return {
            set fillStyle(v) { ctx.fillStyle = v; }, set strokeStyle(v) { ctx.strokeStyle = v; },
            set lineWidth(v) { ctx.lineWidth = v; }, set textAlign(v) { ctx.textAlign = v; },
            set textBaseline(v) { ctx.textBaseline = v; }, set font(v) { ctx.font = v; },
            save() { ctx.save(); }, restore() { ctx.restore(); },
            beginPath() { ctx.beginPath(); }, stroke() { ctx.stroke(); },
            moveTo(x, y) { ctx.moveTo(ox + x, oy + y); }, lineTo(x, y) { ctx.lineTo(ox + x, oy + y); },
            fillRect(x, y, w, h) { ctx.fillRect(ox + x, oy + y, w, h); },
            strokeRect(x, y, w, h) { ctx.beginPath(); ctx.rect(ox + x, oy + y, w, h); ctx.stroke(); },
            measureText(t) { return ctx.measureText(t); },
            fillText(t, x, y) { ctx.fillText(t, ox + x, oy + y); },
            drawImage(img, x, y, w, h) { ctx.drawImage(img, ox + x, oy + y, w, h); },
        };
    }
    // Title block for draw.io: one group under the map, right edge on the
    // map's (right, bottom); moved as one piece, every text still editable.
    function drawioTitleBlock(right, bottom, esc) {
        const [W, H] = TB_SIZE[tbCfg.style], gid = 'sn-title-block';
        const p = titleBlockPrims(0, 0, true);
        const out = [`<mxCell id="${gid}" value="" style="group;" vertex="1" connectable="0" parent="1"><mxGeometry x="${right - W}" y="${bottom + 60}" width="${W}" height="${H}" as="geometry"/></mxCell>`];
        let n = 0;
        const id = () => `${gid}-${n++}`;
        const geo = (x, y, w, h) => `<mxGeometry x="${x}" y="${y}" width="${w}" height="${h}" as="geometry"/>`;
        p.rects.forEach(r => out.push(`<mxCell id="${id()}" value="" style="rounded=0;fillColor=${r.fill};strokeColor=none;" vertex="1" parent="${gid}">${geo(r.x, r.y, r.w, r.h)}</mxCell>`));
        // draw.io reads data:image/png,<base64>: a ';' would end the style entry.
        p.images.forEach(im => out.push(`<mxCell id="${id()}" value="" style="shape=image;aspect=fixed;imageAspect=1;image=${esc(im.src.replace(';base64', ''))};" vertex="1" parent="${gid}">${geo(im.x, im.y, im.w, im.h)}</mxCell>`));
        p.lines.forEach(l => {
            const pts = l.points, a = pts[0], b = pts[pts.length - 1], mid = pts.slice(1, -1);
            out.push(`<mxCell id="${id()}" style="endArrow=none;html=1;rounded=0;strokeColor=${l.color};strokeWidth=${l.width};" edge="1" parent="${gid}"><mxGeometry relative="1" as="geometry">`
                + `<mxPoint x="${a[0]}" y="${a[1]}" as="sourcePoint"/><mxPoint x="${b[0]}" y="${b[1]}" as="targetPoint"/>`
                + (mid.length ? `<Array as="points">${mid.map(q => `<mxPoint x="${q[0]}" y="${q[1]}"/>`).join('')}</Array>` : '')
                + `</mxGeometry></mxCell>`);
        });
        p.texts.forEach(t => out.push(`<mxCell id="${id()}" value="${esc(t.text)}" style="text;html=0;align=center;verticalAlign=middle;spacing=0;fontFamily=Arial;fontSize=${t.size};fontStyle=${t.bold ? 1 : 0};fontColor=${t.color};" vertex="1" parent="${gid}">${geo(t.x - t.w / 2 - 2, t.y - t.size * 0.7, t.w + 4, t.size * 1.4)}</mxCell>`));
        return out;
    }
    // Title block as Visio/draw.io primitives, (ox, oy) its top-left corner in map units.
    function titleBlockPrims(ox, oy, withLogo) {
        const prims = { lines: [], polys: [], rects: [], texts: [] };
        if (withLogo) prims.images = [];
        drawTitleBlock(shiftedCtx(makeRecordingCtx(prims), ox, oy), tbCfg.style, tbInfo(), withLogo ? tbLogoImg : null, tbCfg.accent);
        return prims;
    }

    function withTitleBlock(map) {
        if (!TB_SIZE[tbCfg.style]) return map;
        const s = map.width / 3200;   // the same share of the width at any export size
        const [bw, bh] = TB_SIZE[tbCfg.style];
        const m = 32 * s;
        const out = document.createElement('canvas');
        out.width = map.width;
        out.height = Math.ceil(map.height + bh * s + m);
        const ctx = out.getContext('2d');
        ctx.fillStyle = mapBackground();
        ctx.fillRect(0, 0, out.width, out.height);
        ctx.drawImage(map, 0, 0);
        ctx.translate(out.width - m - bw * s, map.height);
        ctx.scale(s, s);
        drawTitleBlock(ctx, tbCfg.style, tbInfo(), tbLogoImg, tbCfg.accent);
        return out;
    }

    const TB_FIELDS = ['customer', 'title', 'author', 'company', 'rev', 'accent'];
    const tbInput = f => /** @type {HTMLInputElement} */ (document.getElementById('tb_' + f));

    function tbRenderPreviews() {
        const info = tbInfo();
        document.querySelectorAll('#mapTitleBlockModal canvas[data-tb-preview]').forEach(c => {
            const cv = /** @type {HTMLCanvasElement} */ (c);
            const style = cv.dataset.tbPreview || '';
            const dpr = window.devicePixelRatio || 1;
            const cw = cv.clientWidth || 220, ch = cv.clientHeight || 110;
            cv.width = cw * dpr; cv.height = ch * dpr;
            const ctx = cv.getContext('2d');
            ctx.scale(dpr, dpr);
            // The corner of a page, with the block where the export puts it.
            ctx.fillStyle = '#f1f5f9'; ctx.fillRect(0, 0, cw, ch);
            ctx.strokeStyle = '#cbd5e1'; ctx.lineWidth = 1;
            [[16, 12], [64, 26], [120, 8]].forEach(([x, y]) => ctx.strokeRect(x, y, 34, 14));
            if (!TB_SIZE[style]) return;
            const [bw, bh] = TB_SIZE[style];
            const k = Math.min((cw - 16) / bw, (ch - 30) / bh);
            ctx.translate(cw - 8 - bw * k, ch - 8 - bh * k);
            ctx.scale(k, k);
            drawTitleBlock(ctx, style, info, tbLogoImg, tbCfg.accent);
        });
    }

    function tbReadFields() {
        TB_FIELDS.forEach(f => { tbCfg[f] = tbInput(f).value.trim(); });
        const r = /** @type {HTMLInputElement|null} */ (document.querySelector('input[name="tbStyle"]:checked'));
        tbCfg.style = r ? r.value : 'none';
    }

    async function openTitleBlock(format) {
        tbFormat = format;
        const mine = (tbCfg.byTenant || {})[tbTenant()] || {};
        TB_PER_TENANT.forEach(f => { tbCfg[f] = mine[f] || ''; });
        TB_FIELDS.forEach(f => { tbInput(f).value = tbCfg[f] || ''; });
        tbInput('customer').placeholder = tbInfo().customer;
        tbInput('title').placeholder = tr('tbDefaultTitle');
        document.querySelectorAll('input[name="tbStyle"]').forEach(r => {
            const radio = /** @type {HTMLInputElement} */ (r);
            radio.checked = radio.value === (TB_SIZE[tbCfg.style] ? tbCfg.style : 'none');
        });
        const fmt = document.getElementById('tbExportFormat');
        if (fmt) fmt.textContent = { png: 'PNG', pdf: 'PDF', vsdx: 'Visio', drawio: 'draw.io' }[format];
        openModal('mapTitleBlockModal');
        await tbLoadLogo();
        tbRenderPreviews();
    }

    document.getElementById('mapTitleBlockModal')?.addEventListener('input', e => {
        if (/** @type {HTMLInputElement} */ (e.target).type === 'file') return;
        tbReadFields();
        tbRenderPreviews();
    });
    document.getElementById('tb_logo')?.addEventListener('change', e => {
        const input = /** @type {HTMLInputElement} */ (e.target);
        const file = input.files && input.files[0];
        if (!file) return;
        const img = new Image();
        const url = URL.createObjectURL(file);
        img.onload = () => {
            // Shrunk to at most 600x300 so it fits in browser storage.
            const w0 = img.naturalWidth || 600, h0 = img.naturalHeight || 300;
            const k = Math.min(1, 600 / w0, 300 / h0);
            const c = document.createElement('canvas');
            c.width = Math.max(1, Math.round(w0 * k));
            c.height = Math.max(1, Math.round(h0 * k));
            c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
            URL.revokeObjectURL(url);
            tbCfg.logo = c.toDataURL('image/png');
            input.value = '';
            tbLoadLogo().then(tbRenderPreviews);
        };
        img.onerror = () => { URL.revokeObjectURL(url); uiAlert(tr('tbLogoInvalid')); };
        img.src = url;
    });
    document.getElementById('btnTbRemoveLogo')?.addEventListener('click', () => {
        tbCfg.logo = '';
        tbLoadLogo().then(tbRenderPreviews);
    });
    document.getElementById('btnTbExport')?.addEventListener('click', () => {
        tbReadFields();
        tbCfg.byTenant = Object.assign({}, tbCfg.byTenant, { [tbTenant()]: Object.fromEntries(TB_PER_TENANT.map(f => [f, tbCfg[f]])) });
        try { localStorage.setItem('mapTitleBlock', JSON.stringify(tbCfg)); }
        catch (e) { console.warn('title block not saved:', e); }
        closeModal('mapTitleBlockModal');
        ({ pdf: exportPdfMap, vsdx: exportVisioMap, drawio: exportDrawioMap }[tbFormat] || downloadTopology)();
    });

    // Esporta la mappa interattiva corrente come file Visio (.vsdx) nativo ed
    // editabile. Riusa posizioni/dati già presenti nell'istanza vis.js: nessuna
    // nuova chiamata all'API della topologia, solo un POST al backend che
    // costruisce il pacchetto OPC.
    // Dati dell'ultima mappa minimalista renderizzata (bundles + gruppi):
    // servono all'export Visio per riprodurre fedelmente l'overlay canvas.
    let minimalOverlayData = null;
    // Quando valorizzato (solo durante l'export Visio), drawMinimalOverlay vi
    // deposita i cavi come connettori strutturati invece di rasterizzarli.
    let visioConnectorSink = null;

    // Normalizza un colore canvas ('#rrggbb' o 'rgba(r,g,b,a)') in {hex, alpha}.
    function visioColor(c) {
        c = String(c || '#000000');
        let m = /^rgba?\((\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([\d.]+))?\)$/.exec(c);
        if (m) {
            const hex = '#' + [m[1], m[2], m[3]].map(v => (+v).toString(16).padStart(2, '0')).join('');
            return { hex: hex.toUpperCase(), alpha: m[4] !== undefined ? +m[4] : 1 };
        }
        m = /^#([0-9a-f]{6})$/i.exec(c);
        return { hex: m ? ('#' + m[1]).toUpperCase() : '#000000', alpha: 1 };
    }

    // Contesto canvas "registratore": espone la stessa API 2D usata da
    // drawMinimalOverlay ma, invece di disegnare, accumula primitive
    // (polilinee, poligoni, rettangoli, testi) in coordinate rete. L'export
    // Visio riesegue l'overlay su questo contesto e spedisce le primitive al
    // backend: il .vsdx contiene ESATTAMENTE ciò che si vede sulla mappa.
    function makeRecordingCtx(prims) {
        const meas = document.createElement('canvas').getContext('2d');
        const stack = [];
        let subpaths = [], cur = null;
        const ctx = {
            strokeStyle: '#000', fillStyle: '#000', lineWidth: 1,
            font: '10px Arial', textAlign: 'left', textBaseline: 'alphabetic',
            lineJoin: 'round', lineCap: 'butt', _dash: [],
            // Translate/rotate are only used around vertical port labels:
            // tracked for fillText, never applied to paths.
            _t: { x: 0, y: 0, a: 0 },
            save() { stack.push({ s: this.strokeStyle, f: this.fillStyle, w: this.lineWidth, fo: this.font, a: this.textAlign, b: this.textBaseline, d: this._dash, t: Object.assign({}, this._t) }); },
            restore() { const p = stack.pop(); if (p) { this.strokeStyle = p.s; this.fillStyle = p.f; this.lineWidth = p.w; this.font = p.fo; this.textAlign = p.a; this.textBaseline = p.b; this._dash = p.d; this._t = p.t; } },
            translate(x, y) { const t = this._t; t.x += x * Math.cos(t.a) - y * Math.sin(t.a); t.y += x * Math.sin(t.a) + y * Math.cos(t.a); },
            rotate(r) { this._t.a += r; },
            setLineDash(d) { this._dash = d || []; },
            beginPath() { subpaths = []; cur = null; },
            moveTo(x, y) { cur = [[x, y]]; subpaths.push(cur); },
            lineTo(x, y) { if (!cur) this.moveTo(x, y); else cur.push([x, y]); },
            arc(x, y, r, a0, a1, ccw) {
                // Approssimazione poligonale (8 segmenti): sufficiente per i
                // ponticelli di scavalcamento e gli angoli arrotondati.
                const steps = 8;
                let d = a1 - a0;
                if (ccw && d > 0) d -= 2 * Math.PI;
                if (!ccw && d < 0) d += 2 * Math.PI;
                for (let i = 0; i <= steps; i++) {
                    const a = a0 + d * i / steps;
                    this.lineTo(x + r * Math.cos(a), y + r * Math.sin(a));
                }
            },
            arcTo(x1, y1) { this.lineTo(x1, y1); },  // angolo vivo: fedeltà sufficiente
            rect(x, y, w, h) { subpaths.push([[x, y], [x + w, y], [x + w, y + h], [x, y + h], [x, y]]); cur = null; },
            closePath() { if (cur && cur.length > 1) cur.push([...cur[0]]); },
            stroke() {
                const c = visioColor(this.strokeStyle);
                subpaths.forEach(sp => { if (sp.length > 1) prims.lines.push({ points: sp.map(p => [p[0], p[1]]), color: c.hex, alpha: c.alpha, width: this.lineWidth, dash: this._dash && this._dash.length ? true : false }); });
            },
            fill() {
                const c = visioColor(this.fillStyle);
                subpaths.forEach(sp => { if (sp.length > 2) prims.polys.push({ points: sp.map(p => [p[0], p[1]]), fill: c.hex, alpha: c.alpha }); });
            },
            fillRect(x, y, w, h) {
                const c = visioColor(this.fillStyle);
                prims.rects.push({ x, y, w, h, fill: c.hex, alpha: c.alpha });
            },
            measureText(t) { meas.font = this.font; return meas.measureText(t || ''); },
            // The title block's logo: kept only by exports that can embed it (draw.io).
            drawImage(img, x, y, w, h) { if (prims.images) prims.images.push({ x, y, w, h, src: img.src }); },
            fillText(text, x, y) {
                if (!text) return;
                meas.font = this.font;
                const w = meas.measureText(text).width;
                const size = parseFloat(/(\d+(?:\.\d+)?)px/.exec(this.font)?.[1] || '10');
                const bold = /bold/.test(this.font);
                // Converte allineamento/baseline in un punto CENTRALE del testo.
                let cx = x, cy = y;
                if (this.textAlign === 'left') cx = x + w / 2;
                else if (this.textAlign === 'right') cx = x - w / 2;
                if (this.textBaseline === 'bottom') cy = y - size / 2;
                else if (this.textBaseline === 'top') cy = y + size / 2;
                const t = this._t, cos = Math.cos(t.a), sin = Math.sin(t.a);
                const c = visioColor(this.fillStyle);
                prims.texts.push({ x: t.x + cx * cos - cy * sin, y: t.y + cx * sin + cy * cos, text, color: c.hex, size, bold, w, angle: t.a });
            }
        };
        return ctx;
    }

    async function exportVisioMap() {
        const overview = mapOverviewOn() && mapOverviewObjects();
        if (overview) {
            const page = mapOverviewVisio(overview), bs = overview.blocks;
            if (TB_SIZE[tbCfg.style]) {
                const tb = titleBlockPrims(Math.max(...bs.map(b => b.x + b.w)) - TB_SIZE[tbCfg.style][0], Math.max(...bs.map(b => b.y + b.h)) + 60, false);
                Object.keys(tb).forEach(k => page.primitives[k].push(...tb[k]));
            }
            await saveVisioPages([page]);
            return;
        }
        if (!networkInstance) {
            uiAlert(tr('alertNoTopology'));
            return;
        }
        const positions = networkInstance.getPositions();
        const nodesDs = networkInstance.body.data.nodes;
        const edgesDs = networkInstance.body.data.edges;

        const stripTags = s => String(s || '').replace(/<\/?[bi]>/g, '');
        const nodes = nodesDs.get().map(n => {
            const p = positions[n.id] || { x: 0, y: 0 };
            const raw = n.nodeDataVal || {};
            let bb = null;
            try { bb = networkInstance.getBoundingBox(n.id); } catch (e) { bb = null; }
            const out = {
                id:    n.id,
                label: stripTags(n.labelVal || raw.label || String(n.id)),
                model: raw.model || raw.platform || '',
                ip:    n.id,
                x: p.x, y: p.y
            };
            if (bb) { out.w = bb.right - bb.left; out.h = bb.bottom - bb.top; }
            if (n.color && typeof n.color === 'object') {
                if (typeof n.color.background === 'string') out.fill = visioColor(n.color.background).hex;
                if (typeof n.color.border === 'string') out.border = visioColor(n.color.border).hex;
            }
            // Nella mappa minimalista la label multiriga (nome/modello/mgmt) è
            // già dentro n.label: si esporta così com'è, senza tag HTML.
            if (getMapView() === 'minimal' && typeof n.label === 'string') {
                out.label = stripTags(n.label);
                out.model = ''; out.ip = '';
            }
            return out;
        });

        let edges = [];
        let primitives = null;
        let connectors = null;
        if (getMapView() === 'minimal' && minimalOverlayData) {
            // Riesegue l'overlay sul contesto registratore: etichette di porta,
            // pillole Po/vPC e contenitori Sede finiscono nelle primitive; i
            // cavi vengono invece raccolti come connettori strutturati, che il
            // backend incolla ai connection point dei riquadri dispositivo.
            primitives = { lines: [], polys: [], rects: [], texts: [] };
            connectors = [];
            visioConnectorSink = connectors;
            try {
                drawMinimalOverlay(makeRecordingCtx(primitives), minimalOverlayData.bundles, minimalOverlayData.groupsInfo);
            } finally {
                visioConnectorSink = null;
            }
        } else {
            const pos = networkInstance.getPositions();
            edges = edgesDs.get().map(e => {
                const ex = e.exportVal || {};
                const pe = ex.pcEnds;
                return {
                    source: e.from, target: e.to, bends: layeredBends(e.from, e.to, pos),
                    // Same orientation as on screen: the left device's Po first.
                    label: ex.isPortChannel && pe
                        ? sideLabel({ prefix: '', a: pe.local, b: pe.remote, same: pe.same }, aIsLeft(pos, e.from, e.to))
                        : '',
                    color: ex.color || cssVar('--text-soft', '#8d9bb0')
                };
            });
        }

        // One page per site, named after it. Title block under each page's
        // map, right-aligned. Visio gets no logo (no embedded images): the
        // classic style prints the company name instead.
        const pages = visioPages(nodes, edges, primitives, connectors,
            id => topoZone((nodesDs.get(id) || {}).nodeDataVal || { id }));
        if (TB_SIZE[tbCfg.style]) pages.forEach(pg => {
            const right = Math.max(...pg.nodes.map(n => n.x + (n.w || 0) / 2));
            const bottom = Math.max(...pg.nodes.map(n => n.y + (n.h || 0) / 2));
            const tb = titleBlockPrims(right - TB_SIZE[tbCfg.style][0], bottom + 60, false);
            pg.primitives = pg.primitives || { lines: [], polys: [], rects: [], texts: [] };
            Object.keys(tb).forEach(k => { pg.primitives[k] = (pg.primitives[k] || []).concat(tb[k]); });
        });
        // Legend under each page's map, left-aligned; below the title block
        // when the map is too narrow for both side by side.
        const legend = primitives ? exportLegendItems() : [];
        if (legend.length) pages.forEach(pg => {
            const left = Math.min(...pg.nodes.map(n => n.x - (n.w || 0) / 2));
            const right = Math.max(...pg.nodes.map(n => n.x + (n.w || 0) / 2));
            const bottom = Math.max(...pg.nodes.map(n => n.y + (n.h || 0) / 2));
            const tb = TB_SIZE[tbCfg.style];
            const top = tb && left + legendWidth(legend) + 40 > right - tb[0] ? bottom + 60 + tb[1] + 40 : bottom + 60;
            pg.primitives = pg.primitives || { lines: [], polys: [], rects: [], texts: [] };
            drawExportLegend(makeRecordingCtx(pg.primitives), legend, left, top);
        });
        await saveVisioPages(pages);
    }

    async function saveVisioPages(pages) {
        const res = await apiFetch('/api/map/export/vsdx', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ pages })
        });
        if (!res || !res.ok) {
            uiAlert(tr('alertVisioExportError'));
            return;
        }
        const blob = await res.blob();
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = mapExportName('vsdx');
        link.click();
        URL.revokeObjectURL(link.href);
    }

    // Visio export split by site: boxes by their site, cables by the site of
    // the box they leave from (a cable to another site stays loose at that
    // end), drawings (site frame, labels) by the site whose area holds them.
    // zoneOf(id) -> { key, label }.
    function visioPages(nodes, edges, primitives, connectors, zoneOf) {
        const keyOf = {}, names = {};
        nodes.forEach(n => { const z = zoneOf(n.id) || {}; keyOf[n.id] = z.key || ''; names[z.key || ''] = z.label || z.key || 'SentinelNet'; });
        const keys = [...new Set(nodes.map(n => keyOf[n.id]))];
        const area = {};
        keys.forEach(k => {
            const ns = nodes.filter(n => keyOf[n.id] === k);
            area[k] = { x0: Math.min(...ns.map(n => n.x - (n.w || 0) / 2)), x1: Math.max(...ns.map(n => n.x + (n.w || 0) / 2)),
                        y0: Math.min(...ns.map(n => n.y - (n.h || 0) / 2)), y1: Math.max(...ns.map(n => n.y + (n.h || 0) / 2)) };
        });
        const dist = (a, x, y) => Math.hypot(Math.max(a.x0 - x, 0, x - a.x1), Math.max(a.y0 - y, 0, y - a.y1));
        const near = (x, y) => keys.reduce((best, k) => dist(area[k], x, y) < dist(area[best], x, y) ? k : best, keys[0]);
        const mid = pts => [pts.reduce((t, p) => t + p[0], 0) / pts.length, pts.reduce((t, p) => t + p[1], 0) / pts.length];
        const pages = keys.map(k => ({
            name: names[k], nodes: nodes.filter(n => keyOf[n.id] === k),
            edges: (edges || []).filter(e => keyOf[e.source] === k),
            connectors: (connectors || []).filter(c => keyOf[c.from] === k),
            primitives: primitives ? { lines: [], polys: [], rects: [], texts: [] } : null,
        }));
        const page = Object.fromEntries(keys.map((k, i) => [k, pages[i]]));
        if (primitives) {
            ['lines', 'polys'].forEach(t => (primitives[t] || []).forEach(p => page[near(...mid(p.points))].primitives[t].push(p)));
            (primitives.rects || []).forEach(r => page[near(r.x + r.w / 2, r.y + r.h / 2)].primitives.rects.push(r));
            (primitives.texts || []).forEach(t => page[near(t.x, t.y)].primitives.texts.push(t));
        }
        return pages;
    }

    // Side of box `a` a cable to box `b` leaves from: left/right when the two
    // share some height (same row), otherwise top/bottom.
    function drawioSide(a, b) {
        const besides = a.top < b.bottom && b.top < a.bottom;
        return besides ? ((b.left + b.right) > (a.left + a.right) ? 'R' : 'L')
                       : ((b.top + b.bottom) > (a.top + a.bottom) ? 'B' : 'T');
    }

    // Where each cable meets its two cards, as draw.io fractions of the side.
    // ends: [{ key, meId, me, other, side? }] with me/other bounding boxes; a
    // given side wins over the guess. Each result carries its rank on the side (k).
    // Cables on one side are spread out in the order of the card they reach, so
    // they never leave from the same point; one whose two cards face each other
    // (overlap along that side) goes straight, at the middle of the overlap.
    // If two points end up closer than a port name, the side falls back to spread.
    function drawioAnchors(ends) {
        const slots = {}, out = {};
        ends.forEach(e => { const side = e.side || drawioSide(e.me, e.other); (slots[e.meId + '|' + side] || (slots[e.meId + '|' + side] = [])).push({ ...e, side }); });
        Object.values(slots).forEach(list => {
            const horiz = list[0].side === 'L' || list[0].side === 'R';
            const lo = b => horiz ? b.top : b.left, hi = b => horiz ? b.bottom : b.right;
            const mid = b => (lo(b) + hi(b)) / 2;
            list.sort((p, q) => mid(p.other) - mid(q.other));
            const me = list[0].me, len = hi(me) - lo(me);
            const fs = list.map((s, k) => {
                const a = Math.max(lo(me), lo(s.other)), b = Math.min(hi(me), hi(s.other));
                return b - a > 12 ? ((a + b) / 2 - lo(me)) / len : (k + 1) / (list.length + 1);
            });
            const tooClose = fs.some((f, k) => k && (f - fs[k - 1]) * len < (horiz ? 22 : 55));
            list.forEach((s, k) => {
                const f = +(tooClose ? (k + 1) / (list.length + 1) : fs[k]).toFixed(3);
                const x = s.side === 'R' ? 1 : s.side === 'L' ? 0 : f, y = s.side === 'B' ? 1 : s.side === 'T' ? 0 : f;
                out[s.key] = { x, y, side: s.side, k };
            });
        });
        return out;
    }

    // Current map (Schema or Hierarchy) as a native draw.io file: one card per
    // device inside its site container, real connectors glued to the cards
    // (draw.io re-routes them when a card moves), Port-channel name in the
    // middle and each end's ports beside the card. Built in the browser:
    // draw.io reads plain uncompressed XML.
    function exportDrawioMap() {
        const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        const overview = mapOverviewOn() && mapOverviewObjects();
        if (overview) {
            const bs = overview.blocks, cells = mapOverviewDrawio(overview, esc);
            if (TB_SIZE[tbCfg.style]) cells.push(...drawioTitleBlock(Math.max(...bs.map(b => b.x + b.w)), Math.max(...bs.map(b => b.y + b.h)), esc));
            saveDrawio(cells, esc);
            return;
        }
        if (!networkInstance) { uiAlert(tr('alertNoTopology')); return; }
        const pos = networkInstance.getPositions();
        const ds = networkInstance.body.data.nodes;
        const ACCENT = { switch: '#0EA5E9', router: '#22C55E', firewall: '#EF4444', wlc: '#8B5CF6', ap: '#3B82F6',
                         server: '#EAB308', phone: '#14B8A6', camera: '#F97316', pc: '#64748B' };
        const HI = '#F97316';
        const BASE = { link: ['#94A3B8', '1.5'], group: ['#94A3B8', '1.5'], ha: ['#F9A825', '1.5'], pc: [PC_COPPER, '2.5'] };
        const cells = [];
        const cellId = {}, box = {}, zones = {};
        ds.forEach(nd => {
            if (!pos[nd.id]) return;
            const b = networkInstance.getBoundingBox(nd.id);
            box[nd.id] = b;
            const z = topoZone(nd.nodeDataVal || { id: nd.id });
            const s = zones[z.key] || (zones[z.key] = { label: z.label, ids: [], x0: Infinity, y0: Infinity, x1: -Infinity, y1: -Infinity });
            s.ids.push(nd.id);
            s.x0 = Math.min(s.x0, b.left); s.y0 = Math.min(s.y0, b.top);
            s.x1 = Math.max(s.x1, b.right); s.y1 = Math.max(s.y1, b.bottom);
        });
        const tenantOf = id => ((ds.get(id) || {}).nodeDataVal || {}).group || '';
        const labelOf = id => ((ds.get(id) || {}).nodeDataVal || {}).label || id;
        const plain = p => (p && p !== 'Vicino' && p !== 'Neighbor') ? shortIface(p) : '';
        const cables = networkInstance.body.data.edges.get().filter(e => (e.lnk || e.srcLink) && box[e.from] && box[e.to]).map((e, i) => {
            const l = e.lnk || e.srcLink;
            const kind = l.kind === 'group' ? 'group' : l.kind === 'redundancy_heartbeat' ? 'ha' : l.is_portchannel ? 'pc' : 'link';
            const lp = ((l.local_ports && l.local_ports.length) ? l.local_ports : [l.local_port]).map(plain).filter(Boolean);
            const rp = ((l.remote_ports && l.remote_ports.length) ? l.remote_ports : [l.remote_port]).map(plain).filter(Boolean);
            return { i, from: e.from, to: e.to, l, kind, lp, rp };
        });
        // Same row with another card in between: side to side would draw the
        // cable straight across that card, so both ends leave from the bottom.
        const blocked = (a, b) => {
            const A = box[a], B = box[b];
            if (!(A.top < B.bottom && B.top < A.bottom)) return false;
            const x0 = Math.min(A.right, B.right), x1 = Math.max(A.left, B.left);
            const y0 = Math.max(A.top, B.top), y1 = Math.min(A.bottom, B.bottom);
            return Object.keys(box).some(o => o !== a && o !== b && box[o].left < x1 && box[o].right > x0 && box[o].top < y1 && box[o].bottom > y0);
        };
        const anchor = drawioAnchors(cables.flatMap(c => {
            const side = blocked(c.from, c.to) ? 'B' : undefined;
            return [{ key: c.i + 's', meId: c.from, me: box[c.from], other: box[c.to], side },
                    { key: c.i + 't', meId: c.to, me: box[c.to], other: box[c.from], side }];
        }));
        let seq = 0;
        // Click actions (draw.io viewer, lightbox, HTML export): a card or a
        // cable lights its cables up (colour, width, moving dashes) and makes
        // the cards at the other end flash; the same click turns them off
        // again. Selections add up, so two switches show the cables between
        // them. The site container and the "show all" button reset everything.
        // Each cable is tagged 'sn-cable', its own id, its two cards' ids, its
        // kind, and id+kind (the colour to go back to depends on the kind).
        const action = acts => esc('data:action/json,' + JSON.stringify({ actions: acts }));
        const toggle = (tag, kinds) => [{ show: { tags: [tag] } },
            ...kinds.flatMap(k => [
                { toggleStyle: { tags: [`${tag}-${k}`], key: 'strokeColor', value: HI, defaultValue: BASE[k][0] } },
                { toggleStyle: { tags: [`${tag}-${k}`], key: 'strokeWidth', value: '3', defaultValue: BASE[k][1] } }]),
            { toggleStyle: { tags: [tag], key: 'flowAnimation', value: '1', defaultValue: '0' } }];
        const kindsUsed = [...new Set(cables.map(c => c.kind))];
        const reset = [{ show: { tags: ['sn-cable'] } },
            ...kindsUsed.flatMap(k => [
                { style: { tags: [`sn-k-${k}`], key: 'strokeColor', value: BASE[k][0] } },
                { style: { tags: [`sn-k-${k}`], key: 'strokeWidth', value: BASE[k][1] } }]),
            { style: { tags: ['sn-cable'], key: 'flowAnimation', value: '0' } }];
        const kindsOf = {}, peersOf = {};
        cables.forEach(c => [[c.from, c.to], [c.to, c.from]].forEach(([a, b]) => {
            (kindsOf[a] || (kindsOf[a] = new Set())).add(c.kind);
            (peersOf[a] || (peersOf[a] = new Set())).add(b);
        }));
        Object.values(zones).forEach(s => s.ids.forEach(id => { cellId[id] = 'n' + (seq++); }));
        let top = Infinity, left = Infinity;
        Object.values(zones).forEach(s => {
            const zid = 'z' + (seq++), PAD = 30, HEAD = 40;
            s.x0 -= PAD; s.y0 -= PAD + HEAD; s.x1 += PAD; s.y1 += PAD;
            top = Math.min(top, s.y0); left = Math.min(left, s.x0);
            cells.push(`<UserObject id="${zid}" label="${esc(String(s.label || '').toUpperCase())}" link="${action(reset)}"><mxCell style="rounded=1;arcSize=2;whiteSpace=wrap;html=1;container=1;collapsible=0;fillColor=#F8FAFC;strokeColor=#CBD5E1;verticalAlign=top;align=left;spacingLeft=16;spacingTop=10;fontStyle=1;fontSize=14;fontColor=#64748B;" vertex="1" parent="1"><mxGeometry x="${s.x0}" y="${s.y0}" width="${s.x1 - s.x0}" height="${s.y1 - s.y0}" as="geometry"/></mxCell></UserObject>`);
            s.ids.forEach(id => {
                const nd = ds.get(id), n = nd.nodeDataVal || {}, b = box[id], cid = cellId[id];
                const off = n.status === 'offline';
                const accent = off ? '#94A3B8' : (ACCENT[n.device_type] || '#64748B');
                const dot = n.is_group ? '' : `<font color="${off ? '#EF4444' : '#10B981'}">●</font> `;
                const model = n.is_group ? '' : (n.model || n.platform || '');
                const ip = n.is_group ? '' : (n.mgmt_ip || n.display_ip || (n.status === 'discovered' ? n.reported_ip : n.id) || '');
                const html = `${dot}<b>${esc(n.label || id)}</b>`
                    + (model ? `<br><span style="font-size:10px;color:#64748B">${esc(model)}</span>` : '')
                    + (ip ? `<br><span style="font-size:9px;color:#94A3B8">${esc(ip)}</span>` : '');
                const style = `rounded=1;arcSize=10;whiteSpace=wrap;html=1;fillColor=#FFFFFF;strokeColor=${accent};strokeWidth=1.5;fontSize=12;fontColor=#0F172A;shadow=1;`
                    + (n.is_group ? 'dashed=1;' : '') + (off ? 'opacity=60;' : '');
                const acts = kindsOf[id] ? [...toggle(cid, [...kindsOf[id]]),
                    { highlight: { cells: [...peersOf[id]].map(p => cellId[p]), color: HI, duration: 1500 } }] : null;
                cells.push(`<UserObject id="${cid}" label="${esc(html)}"${acts ? ` link="${action(acts)}"` : ''}><mxCell style="${style}" vertex="1" parent="${zid}"><mxGeometry x="${b.left - s.x0}" y="${b.top - s.y0}" width="${b.right - b.left}" height="${b.bottom - b.top}" as="geometry"/></mxCell></UserObject>`);
            });
        });
        cables.forEach(c => {
            const { l, kind, lp, rp } = c, A = cellId[c.from], B = cellId[c.to];
            const sa = anchor[c.i + 's'], ta = anchor[c.i + 't'];
            const glue = `exitX=${sa.x};exitY=${sa.y};exitPerimeter=0;entryX=${ta.x};entryY=${ta.y};entryPerimeter=0;`;
            const color = BASE[kind][0];
            const dashed = kind === 'group' || kind === 'ha' || tenantOf(c.from) !== tenantOf(c.to);
            const style = `edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=1;endArrow=none;startArrow=none;${glue}`
                + `strokeColor=${color};strokeWidth=${BASE[kind][1]};${dashed ? 'dashed=1;' : ''}`
                + `fontSize=10;fontStyle=1;fontColor=${color};labelBackgroundColor=#FFFFFF;`;
            let mid = kind === 'ha' ? 'HA' : '';
            if (kind === 'pc') {
                const ends = pcEnds(l), m = Math.max(1, lp.length, rp.length);
                mid = (ends.same ? ends.local : `${ends.local} ⇄ ${ends.remote}`) + (m > 1 ? ` ×${m}` : '');
            }
            const eid = 'e' + (seq++);
            // Hover names both ends: tells cables apart where they run together.
            const tip = `${labelOf(c.from)} ${lp.join(', ')} ⇄ ${labelOf(c.to)} ${rp.join(', ')}`.replace(/\s+/g, ' ').trim();
            const tags = ['sn-cable', eid, `${eid}-${kind}`, A, `${A}-${kind}`, B, `${B}-${kind}`, `sn-k-${kind}`].join(' ');
            const acts = [...toggle(eid, [kind]), { highlight: { cells: [A, B], color: HI, duration: 1500 } }];
            const bends = layeredBends(c.from, c.to, pos).map(p => `<mxPoint x="${p[0]}" y="${p[1]}"/>`).join('');
            cells.push(`<UserObject id="${eid}" label="${esc(mid)}" tooltip="${esc(tip)}" tags="${tags}" link="${action(acts)}"><mxCell style="${style}" edge="1" parent="1" source="${A}" target="${B}"><mxGeometry relative="1" as="geometry">${bends && `<Array as="points">${bends}</Array>`}</mxGeometry></mxCell></UserObject>`);
            if (kind !== 'pc' && kind !== 'link') return;
            // Port names beside the card, just outside the point the cable
            // leaves from: the near end's above (or left of) the cable, the far
            // end's below (or right of) it, so on a short cable they never meet.
            // On a top/bottom side every other name steps out further, so
            // neighbours on a crowded side do not run into each other.
            // Plain text with explicit centring: HTML labels shift in the viewer.
            [[lp, -1, sa, -8], [rp, 1, ta, 8]].forEach(([ps, x, an, dy]) => {
                if (!ps.length) return;
                const txt = ps.join(', '), w = txt.length * 5.2 + 6;
                const dx = dy < 0 ? -(w / 2 + 4) : w / 2 + 4, out = 18 + (an.k % 2) * 13;
                const off = { R: [w / 2 + 6, dy], L: [-(w / 2 + 6), dy], B: [dx, out], T: [dx, -out] }[an.side];
                cells.push(`<mxCell id="${'e' + (seq++)}" value="${esc(txt)}" style="edgeLabel;html=0;resizable=0;points=[];align=center;verticalAlign=middle;fontSize=9;fontColor=#475569;labelBackgroundColor=#FFFFFF;" vertex="1" connectable="0" parent="${eid}"><mxGeometry x="${x}" relative="1" as="geometry"><mxPoint x="${off[0]}" y="${off[1]}" as="offset"/></mxGeometry></mxCell>`);
            });
        });
        if (cables.length) {
            const btn = (x, label, acts) => cells.push(`<UserObject id="${'b' + (seq++)}" label="${esc(label)}" link="${action(acts)}"><mxCell style="rounded=1;html=1;fillColor=#F1F5F9;strokeColor=#94A3B8;fontSize=11;fontStyle=1;fontColor=#0F172A;" vertex="1" parent="1"><mxGeometry x="${left + x}" y="${top - 50}" width="160" height="30" as="geometry"/></mxCell></UserObject>`);
            btn(0, tr('drawioShowAll'), reset);
            btn(170, tr('drawioHideAll'), [...reset, { hide: { tags: ['sn-cable'] } }]);
            cells.push(`<mxCell id="${'b' + (seq++)}" value="${esc(tr('drawioClickHint'))}" style="text;html=0;align=left;verticalAlign=middle;fontSize=11;fontColor=#64748B;" vertex="1" parent="1"><mxGeometry x="${left + 345}" y="${top - 50}" width="520" height="30" as="geometry"/></mxCell>`);
        }
        if (TB_SIZE[tbCfg.style] && Object.keys(box).length) {
            const bs = Object.values(box);
            cells.push(...drawioTitleBlock(Math.max(...bs.map(b => b.right)), Math.max(...bs.map(b => b.bottom)), esc));
        }
        saveDrawio(cells, esc);
    }

    function saveDrawio(cells, esc) {
        const xml = `<mxfile host="SentinelNet"><diagram id="sentinelnet" name="${esc(lastMapGroup || 'SentinelNet')}"><mxGraphModel grid="1" gridSize="10" guides="1" page="0" math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>${cells.join('')}</root></mxGraphModel></diagram></mxfile>`;
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([xml], { type: 'application/xml' }));
        link.download = mapExportName('drawio');
        link.click();
        URL.revokeObjectURL(link.href);
    }

    async function resetTopology() {
        if (!await uiConfirm(tr('confirmReset'))) return;

        const res = await apiFetch('/api/topology/reset', { method: 'POST' });
        if (!res || !res.ok) {
            uiAlert(tr('alertTopologyResetError'));
            return;
        }

        // 1. Distruggi istanza vis.js e pulisci il container
        if (networkInstance) {
            networkInstance.destroy();
            networkInstance = null;
        }
        const graphContainer = document.getElementById('networkGraphContainer');
        if (graphContainer) graphContainer.innerHTML = '';

        // 2. Ricarica inventario (aggiorna stati LED nella tabella)
        await refreshInventory();

        // 3. Forza reload di ENTRAMBE le viste indipendentemente dalla tab attiva
        await loadTopology();
        await loadInteractiveMap();

        const data = await res.json();
        console.info(`[Reset] Eliminati ${data.deleted} file cache.`);
    }

    // Static event listeners for Topology and Categories tabs
    document.getElementById('topologyGroupSelect')?.addEventListener('change', loadTopology);
    document.getElementById('btnResetPortchannels')?.addEventListener('click', resetTopology);
    document.getElementById('interactiveGroupSelect')?.addEventListener('change', loadInteractiveMap);
    document.getElementById('toggleDiscovered')?.addEventListener('change', redrawInteractiveMap);
    document.getElementById('toggleVtpDomain')?.addEventListener('change', redrawInteractiveMap);
    document.getElementById('mapViewMinimalBtn')?.addEventListener('click', () => setMapView('minimal'));
    document.getElementById('mapViewLayeredBtn')?.addEventListener('click', () => setMapView('layered'));
    document.getElementById('mapViewPurdueBtn')?.addEventListener('click', () => setMapView('purdue'));
    document.getElementById('mapAiRunBtn')?.addEventListener('click', runMapAiLayout);
    document.getElementById('mapLayoutSaveBtn')?.addEventListener('click', saveMapLayout);
    document.getElementById('mapAiMenu')?.addEventListener('toggle', e => {
        if (/** @type {HTMLDetailsElement} */ (e.target).open) renderMapAiZones();
    });
    document.getElementById('mapAiZones')?.addEventListener('change', e => {
        const cb = /** @type {HTMLInputElement} */ (e.target);
        if (cb.name !== 'mapAiZone') return;
        if (cb.checked) mapAiZoneOff.delete(cb.value); else mapAiZoneOff.add(cb.value);
    });
    document.getElementById('mapAiUndoBtn')?.addEventListener('click', undoMapAiLayout);
    // Toolbar popovers: one open at a time. A click outside closes them, and
    // so does picking an item from the export or ⋯ menu. Esc closes the
    // focused one and gives focus back to its button.
    document.addEventListener('click', e => {
        const t = /** @type {Element} */ (e.target);
        const picked = t.closest?.('.map-menu-item');
        document.querySelectorAll('#mapToolbar details.map-pop[open]').forEach(d => {
            // The segment editor stays open: devices are picked on the map.
            if (d.id === 'mapSegMenu' && segDraft) return;
            if (picked || !d.contains(t)) /** @type {HTMLDetailsElement} */ (d).open = false;
        });
    });
    bindSegEditor();
    document.getElementById('mapToolbar')?.addEventListener('keydown', e => {
        if (e.key !== 'Escape') return;
        const d = /** @type {HTMLDetailsElement|null} */ (/** @type {Element} */ (e.target).closest('details.map-pop[open]'));
        if (!d) return;
        d.open = false;
        d.querySelector('summary')?.focus();
    });
    // Schema: positions survive refreshes and drags, so after a few changes
    // the boxes drift; this lays them out again in rows, on demand.
    document.getElementById('schemaTidyBtn')?.addEventListener('click', () => {
        if (getMapView() === 'minimal') packSchemaRows();
    });
    document.getElementById('layeredResetBtn')?.addEventListener('click', () => {
        const g = document.getElementById('interactiveGroupSelect');
        resetLayeredLevels(g ? g.value : 'all');
    });
    document.getElementById('mapCoreList')?.addEventListener('change', ev => {
        const sel = /** @type {HTMLSelectElement} */ (ev.target);
        if (!sel.matches('select.map-core')) return;
        const g = document.getElementById('interactiveGroupSelect');
        const group = g ? g.value : 'all', zone = sel.dataset.zone || '';
        const cores = (rootsOf(group)[zone] || []).slice();
        if (sel.dataset.slot === '1') cores[1] = sel.value;
        else if (sel.value) cores[0] = sel.value;
        else cores.length = 0;   // first core back to automatic: the second goes too
        setLayeredRoots(group, zone, cores);
    });
    // Level names: one field per row of the map, labelled with a few of its
    // devices so it is clear which row is which. Empty fields stay empty.
    document.getElementById('layeredNamesBtn')?.addEventListener('click', () => {
        if (!networkInstance) return;
        const rows = {};
        networkInstance.body.data.nodes.forEach(nd => {
            const lv = layeredAssigned[nd.id] || 0;
            (rows[lv] || (rows[lv] = [])).push(nd.labelVal || nd.id);
        });
        const names = layeredLevelNames[layeredGroup] || [];
        const auto = layeredLevelNamer();   // an empty field shows the preset it falls back to
        document.getElementById('layeredNamesList').innerHTML = Object.keys(rows).map(Number).sort((a, b) => a - b).map(lv => {
            const who = rows[lv].slice(0, 3).join(', ') + (rows[lv].length > 3 ? ` +${rows[lv].length - 3}` : '');
            return `<div class="form-group">
                <label for="layeredName${lv}">${escapeHtml(tr('topoLevelN', { n: lv + 1 }))} · <span style="font-weight:400;">${escapeHtml(who)}</span></label>
                <input id="layeredName${lv}" data-level="${lv}" type="text" maxlength="40" value="${attrEsc(names[lv] || '')}" placeholder="${attrEsc(auto(lv))}">
            </div>`;
        }).join('');
        openModal('layeredNamesModal');
    });
    document.getElementById('btnSaveLayeredNames')?.addEventListener('click', () => {
        const names = [];
        document.querySelectorAll('#layeredNamesList input[data-level]').forEach(inp => {
            names[+inp.dataset.level] = inp.value.trim();
        });
        layeredLevelNames[layeredGroup] = names;
        localStorage.setItem('layeredLevelNames', JSON.stringify(layeredLevelNames));
        closeModal('layeredNamesModal');
        if (networkInstance) networkInstance.redraw();
    });
    [['layeredTagSize', 'size'], ['layeredTagForm', 'form'], ['layeredTagPlace', 'place']].forEach(([id, field]) => {
        const sel = document.getElementById(id);
        if (!sel) return;
        sel.value = layeredTagCfg[field];
        sel.addEventListener('change', () => {
            layeredTagCfg[field] = sel.value;
            // A new global size or form starts every link from it again.
            if (field !== 'place') layeredTagFlip = {};
            else layeredTagAdjust = {};
            saveLayeredTags();
            if (networkInstance) networkInstance.redraw();
        });
    });
    const pcLaneBox = document.getElementById('toggleLayeredPcLane');
    if (pcLaneBox) {
        pcLaneBox.checked = !!layeredTagCfg.lane;
        pcLaneBox.addEventListener('change', () => {
            layeredTagCfg.lane = pcLaneBox.checked;
            saveLayeredTags();
            if (networkInstance) networkInstance.redraw();
        });
    }
    document.getElementById('layeredTagResetBtn')?.addEventListener('click', () => {
        layeredTagFlip = {};
        layeredTagAdjust = {};
        saveLayeredTags();
        if (networkInstance) networkInstance.redraw();
    });
    document.getElementById('toggleLayeredFree')?.addEventListener('change', e => {
        layeredFree = e.target.checked;
        localStorage.setItem('layeredFree', layeredFree ? '1' : '0');
        updateMapViewButtons();
        redrawInteractiveMap();
    });
    document.getElementById('layeredTidyBtn')?.addEventListener('click', () => {
        delete layeredFreePos[mapPosKey()];
        saveLayeredFreePos();
        delete layeredRowOrder[layeredGroup];
        saveLayeredRowOrder();
        redrawInteractiveMap();
    });
    document.getElementById('layeredCollapseBtn')?.addEventListener('click', () => {
        const g = document.getElementById('interactiveGroupSelect');
        collapseAllLayeredGroups(g ? g.value : 'all');
    });
    document.getElementById('toggleMinimalHover')?.addEventListener('change', (e) => {
        localStorage.setItem('minimalHoverInfo', e.target.checked ? '1' : '0');
        loadInteractiveMap();
    });
    // Schema readability controls: drawing changes only, no data reload.
    document.getElementById('schemaReadWrap')?.addEventListener('change', ev => {
        const el = /** @type {HTMLInputElement} */ (ev.target);
        if (el.id === 'toggleSchemaFocus') {
            setSchemaPref('schemaFocus', el.checked ? '1' : '0');
            if (!el.checked) applySchemaFocus(null);
        } else if (el.id === 'schemaPortLabels') {
            setSchemaPref('schemaPortLabels', el.value);
            networkInstance?.redraw();
        } else if (el.id === 'toggleSchemaWrap') {
            setSchemaPref('schemaWrap', el.checked ? '1' : '0');
            packSchemaRows();
        } else if (el.id === 'toggleSchemaGroupUplinks') {
            setSchemaPref('schemaGroupUplinks', el.checked ? '1' : '0');
            networkInstance?.redraw();
        } else if (el.id === 'toggleSchemaCorePortNear') {
            setSchemaPref('schemaCorePortNear', el.checked ? '1' : '0');
            networkInstance?.redraw();
        } else if (el.id === 'schemaLayout') {
            setSchemaLayout(el.value);
        } else if (el.id === 'schemaCableColors') {
            setSchemaPref('cableColors', el.value);
            renderMinimalLegend();
            networkInstance?.redraw();
        } else if (el.id === 'schemaApMode') {
            // Group: new boxes, rebuild and re-tidy. Column: only the APs move,
            // beside their switch where it stands now; the rest stays put.
            setSchemaPref('schemaApMode', el.value);
            // Groups left open (state shared with the hierarchy) would hide the change.
            if (el.value === 'group') { delete layeredExpanded[layeredGroup]; saveLayeredExpanded(); }
            if (el.value === 'group') schemaRetidy = true;
            if (el.value === 'column') schemaPlaceColumns = true;
            redrawInteractiveMap();
        }
    });
    document.getElementById('mapLadderHint')?.addEventListener('click', () => setSchemaLayout('ladder'));
    document.getElementById('schemaPresetRecommended')?.addEventListener('click', () => applySchemaPreset('recommended'));
    document.getElementById('schemaPresetOverview')?.addEventListener('click', () => applySchemaPreset('overview'));
    document.getElementById('btnResetInteractiveTopology')?.addEventListener('click', resetTopology);
    document.getElementById('btnRefreshInteractiveMap')?.addEventListener('click', loadInteractiveMap);
    document.getElementById('btnDownloadTopology')?.addEventListener('click', () => openTitleBlock('png'));
    document.getElementById('btnExportVisioMap')?.addEventListener('click', () => openTitleBlock('vsdx'));
    document.getElementById('btnExportDrawioMap')?.addEventListener('click', () => openTitleBlock('drawio'));
    // Floating zoom bar: steps of 20% around the view centre, and fit.
    const zoomBy = f => networkInstance && networkInstance.moveTo({ scale: networkInstance.getScale() * f, animation: { duration: 150 } });
    document.getElementById('mapZoomIn')?.addEventListener('click', () => zoomBy(1.2));
    document.getElementById('mapZoomOut')?.addEventListener('click', () => zoomBy(1 / 1.2));
    document.getElementById('mapZoomFit')?.addEventListener('click', () => networkInstance && networkInstance.fit({ animation: { duration: 200 } }));
    document.getElementById('btnExportPdfMap')?.addEventListener('click', () => openTitleBlock('pdf'));
    document.getElementById('legendToggleBtn')?.addEventListener('click', toggleLegend);
    document.getElementById('categoriesGroupSelect')?.addEventListener('change', renderCategoriesPanel);
    document.getElementById('btnRefreshCategories')?.addEventListener('click', loadCategoriesData);
    document.getElementById('btnCreateCategory')?.addEventListener('click', createCategory);

    // The column registry lives in the backend, like the inventory export: a
    // second copy here is what lets the two drift apart.
    const CLS_EXPORT_PREFS_KEY = 'sentinelnet.classificationExportPrefs';
    const CLS_NEIGHBOUR_DEFAULT_COLS = ['neighbour_device', 'neighbour_port', 'neighbour_category'];
    // A scenario fills the sentence and the columns in one click. columns:
    // null = the backend default, 'all' = every column except the per-unit ones
    // (neighbours x stack members would multiply the rows).
    const CLS_SCENARIOS = {
        'sw-ap': { category: 'switch', neighbour: 'ap', only: true,
                   columns: ['hostname', 'ip', 'tenant', 'model', 'serial', 'neighbour_device',
                             'neighbour_port', 'neighbour_model', 'neighbour_serial'] },
        'ap-sw': { category: 'ap', neighbour: 'switch', only: true,
                   columns: ['hostname', 'ip', 'tenant', 'model', 'serial', 'neighbour_device',
                             'neighbour_ip', 'neighbour_port'] },
        'serials': { category: '', neighbour: '', only: false,
                     columns: ['hostname', 'ip', 'tenant', 'category', 'model', 'serial',
                               'member_index', 'member_role', 'member_serial', 'member_model'] },
        'simple': { category: '', neighbour: '', only: false, columns: null },
        'full': { category: '', neighbour: '*', only: false, columns: 'all' },
        'full-ap': { category: '', neighbour: '*', source: 'ap', only: false, columns: 'all' },
    };
    let clsExportColumns = [];
    let clsDefaultColumns = [];
    let clsExportPreviewTimer = null;
    // Each preview request gets a number: a slow answer arriving after a newer
    // one must not overwrite it, or the preview shows a stale selection.
    let clsPreviewSeq = 0;

    function readClsPrefs() {
        try { return JSON.parse(localStorage.getItem(CLS_EXPORT_PREFS_KEY)) || {}; }
        catch (e) { return {}; }
    }

    function clsChecked(containerId) {
        return Array.from(document.querySelectorAll(`#${containerId} input:checked`))
            .map(el => el.value);
    }

    function clsExportSelect(id) {
        return /** @type {HTMLSelectElement|null} */ (document.getElementById(id));
    }

    function clsOnlyBox() {
        return /** @type {HTMLInputElement|null} */ (document.getElementById('clsOnlyMatchingNeighbours'));
    }

    function clsSetSelect(id, value) {
        const sel = clsExportSelect(id);
        if (!sel) return;
        if (value && !Array.from(sel.options).some(o => o.value === value)) {
            sel.add(new Option(value, value));
        }
        sel.value = value || '';
    }

    function clsIsNeighbourCol(key) { return key.startsWith('neighbour_'); }

    function clsSetColumns(keys) {
        const want = new Set(keys);
        document.querySelectorAll('#clsColumnList input').forEach(b => {
            /** @type {HTMLInputElement} */ (b).checked = want.has(/** @type {HTMLInputElement} */ (b).value);
        });
    }

    function clsMarkScenario(name) {
        document.querySelectorAll('#clsScenarioList [data-scenario]').forEach(b =>
            b.setAttribute('aria-pressed', String(/** @type {HTMLElement} */ (b).dataset.scenario === name)));
    }

    function clsCurrentScenario() {
        const on = document.querySelector('#clsScenarioList [aria-pressed="true"]');
        return on ? /** @type {HTMLElement} */ (on).dataset.scenario : '';
    }

    function clsQuery() {
        const qs = new URLSearchParams();
        const cat = clsExportSelect('clsCategorySelect')?.value || '';
        const nb = clsExportSelect('clsNeighbourSelect')?.value || '';
        const tenant = clsExportSelect('clsTenantSelect')?.value || '';
        if (cat) qs.set('categories', cat);
        if (tenant) qs.set('groups', tenant);
        // "only for": every device gets a row, only these ones get neighbours.
        const source = clsExportSelect('clsNeighbourSourceSelect')?.value || '';
        if (nb && !cat && source) qs.set('neighbour_source_categories', source);
        if (nb && nb !== '*') {
            qs.set('neighbour_categories', nb);
            if (clsOnlyBox()?.checked) qs.set('only_matching_neighbours', 'true');
        }
        qs.set('columns', clsChecked('clsColumnList').join(','));
        return qs;
    }

    function clsSyncSummary() {
        const nb = clsExportSelect('clsNeighbourSelect')?.value || '';
        const only = clsOnlyBox();
        if (only) only.disabled = !nb || nb === '*';
        // With a single category picked, "only for" would repeat it.
        const sourceWrap = document.getElementById('clsNeighbourSourceWrap');
        if (sourceWrap) sourceWrap.hidden = !nb || !!(clsExportSelect('clsCategorySelect')?.value);
        const cols = clsChecked('clsColumnList');
        const headerOf = new Map(clsExportColumns.map(c => [c.key, c.header]));
        const count = document.getElementById('clsColumnCount');
        if (count) count.textContent = String(cols.length);
        const summary = document.getElementById('clsColumnSummary');
        if (summary) {
            summary.textContent = cols.slice(0, 5).map(k => headerOf.get(k) || k).join(', ')
                + (cols.length > 5 ? ', …' : '');
        }
    }

    function applyClsScenario(name) {
        const s = CLS_SCENARIOS[name];
        if (!s) return;
        clsSetSelect('clsCategorySelect', s.category);
        clsSetSelect('clsNeighbourSelect', s.neighbour);
        clsSetSelect('clsNeighbourSourceSelect', s.source || '');
        const only = clsOnlyBox();
        if (only) only.checked = s.only;
        clsSetColumns(s.columns === null ? clsDefaultColumns
            : s.columns === 'all' ? clsExportColumns.map(c => c.key).filter(k => !k.startsWith('member_'))
            : s.columns);
        clsMarkScenario(name);
        updateClsExportPreview();
    }

    function updateClsExportPreview() {
        clsSyncSummary();
        if (clsExportPreviewTimer) clearTimeout(clsExportPreviewTimer);
        clsExportPreviewTimer = setTimeout(async () => {
            const seq = ++clsPreviewSeq;
            const container = document.getElementById('clsExportPreviewContainer');
            const badge = document.getElementById('clsExportPreviewBadge');
            const status = document.getElementById('clsExportPreviewStatus');
            const runBtn = document.getElementById('btnRunClassificationExport');

            if (!clsChecked('clsColumnList').length) {
                if (badge) badge.textContent = `0 ${tr('lblExportRowsCount')}`;
                if (status) status.textContent = '';
                if (runBtn) runBtn.textContent = tr('btnExportClassification');
                if (container) {
                    container.innerHTML = `<div style="color:var(--warning); padding:10px; font-size:12px;">${escapeHtml(tr('alertExportNoColumns'))}</div>`;
                }
                return;
            }
            if (status) status.textContent = tr('lblExportLoading');
            const qs = clsQuery();
            qs.set('limit', '15');
            const res = await apiFetch('/api/export/classification/preview?' + qs.toString());
            if (seq !== clsPreviewSeq) return;
            if (!res || !res.ok) {
                if (status) status.textContent = '';
                return;
            }
            const data = await res.json();
            if (seq !== clsPreviewSeq) return;
            const total = data.total_rows || 0;
            if (badge) {
                badge.textContent = `${total} ${tr('lblExportRowsCount')} · `
                    + `${data.total_devices || 0} ${tr('lblExportDevicesCount')}`;
            }
            if (runBtn) runBtn.textContent = tr('btnClsExportRows', { n: total });
            if (status) {
                status.textContent = (total > (data.rows || []).length)
                    ? `(${tr('lblExportShowingFirst').replace('{n}', (data.rows || []).length)})`
                    : '';
            }
            if (!container) return;
            if (!data.rows || !data.rows.length) {
                container.innerHTML = `<div style="color:var(--text-muted); padding:10px; font-size:12px;">${escapeHtml(tr('lblExportNoData'))}</div>`;
                return;
            }
            container.innerHTML = `
                <table data-no-colpicker style="width:100%; border-collapse:collapse; white-space:nowrap; font-size:11px;">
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
        }, 150);
    }

    async function openClassificationExportModal() {
        if (!clsExportColumns.length) {
            const res = await apiFetch('/api/export/classification/columns');
            if (!res || !res.ok) { uiAlert(tr('alertExportError')); return; }
            const data = await res.json();
            clsExportColumns = data.columns;
            clsDefaultColumns = data.default;
        }
        const prefs = readClsPrefs();
        const nodes = (categoriesData && categoriesData.nodes) || [];
        const uniq = key => Array.from(new Set(nodes.map(n => n[key]).filter(Boolean))).sort();
        // switch and ap are always offered: the scenarios rely on them.
        const cats = Array.from(new Set(['switch', 'ap', ...uniq('device_type')])).sort();
        const tenants = uniq('group');
        const opt = (v, label) => `<option value="${escapeHtml(v)}">${escapeHtml(label)}</option>`;
        const catSel = clsExportSelect('clsCategorySelect');
        const nbSel = clsExportSelect('clsNeighbourSelect');
        const tenantSel = clsExportSelect('clsTenantSelect');
        const sourceSel = clsExportSelect('clsNeighbourSourceSelect');
        if (sourceSel) sourceSel.innerHTML = opt('', tr('optClsAllDevices')) + cats.map(c => opt(c, c)).join('');
        if (catSel) catSel.innerHTML = opt('', tr('optClsAllDevices')) + cats.map(c => opt(c, c)).join('');
        if (nbSel) {
            nbSel.innerHTML = opt('', tr('optClsNoNeighbour')) + opt('*', tr('optClsAnyNeighbour'))
                + cats.map(c => opt(c, c)).join('');
        }
        if (tenantSel) {
            tenantSel.innerHTML = opt('', tr('invTabAll'))
                + tenants.map(g => opt(g, orgLabel(g))).join('');
        }
        renderCheckList('clsColumnList',
            clsExportColumns.map(c => ({ value: c.key, label: c.header })), []);

        if (prefs.columns) {
            clsSetSelect('clsCategorySelect', prefs.category || '');
            clsSetSelect('clsNeighbourSelect', prefs.neighbour || '');
            clsSetSelect('clsNeighbourSourceSelect', prefs.source || '');
            const only = clsOnlyBox();
            if (only) only.checked = !!prefs.only;
            clsSetColumns(prefs.columns);
            clsMarkScenario(prefs.scenario || '');
        } else {
            clsSetColumns(clsDefaultColumns);
            clsMarkScenario('simple');
        }
        // The tenant picked top-left wins over the one remembered here.
        if (tenantSel) {
            tenantSel.value = tenantSelectSeed('', tenants,
                tenants.includes(prefs.tenant) ? prefs.tenant : '');
        }

        openModal('classificationExportModal');
        updateClsExportPreview();
    }

    async function runClassificationExport() {
        const qs = clsQuery();
        if (!clsChecked('clsColumnList').length) { uiAlert(tr('alertExportNoColumns')); return; }
        try {
            localStorage.setItem(CLS_EXPORT_PREFS_KEY, JSON.stringify({
                scenario: clsCurrentScenario(),
                category: clsExportSelect('clsCategorySelect')?.value || '',
                neighbour: clsExportSelect('clsNeighbourSelect')?.value || '',
                source: clsExportSelect('clsNeighbourSourceSelect')?.value || '',
                tenant: clsExportSelect('clsTenantSelect')?.value || '',
                only: !!clsOnlyBox()?.checked,
                columns: clsChecked('clsColumnList'),
            }));
        } catch (e) { /* private window: the export still works */ }
        const res = await apiFetch('/api/export/classification?' + qs.toString());
        if (!res || !res.ok) { uiAlert(tr('alertExportError')); return; }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'sentinelnet-classification-' + new Date().toISOString().slice(0, 10) + '.csv';
        a.click();
        URL.revokeObjectURL(url);
        closeModal('classificationExportModal');
    }

    document.getElementById('btnExportClassification')
        ?.addEventListener('click', openClassificationExportModal);
    document.getElementById('btnRunClassificationExport')
        ?.addEventListener('click', runClassificationExport);
    document.getElementById('btnCloseClassificationExport')
        ?.addEventListener('click', () => {
            closeModal('classificationExportModal');
        });

    document.getElementById('clsScenarioList')?.addEventListener('click', ev => {
        const btn = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest('[data-scenario]'));
        if (btn) applyClsScenario(btn.dataset.scenario);
    });
    // Any hand edit turns the export into a custom one.
    const clsManualEdit = () => { clsMarkScenario(''); updateClsExportPreview(); };
    document.getElementById('clsCategorySelect')?.addEventListener('change', clsManualEdit);
    document.getElementById('clsTenantSelect')?.addEventListener('change', clsManualEdit);
    document.getElementById('clsNeighbourSourceSelect')?.addEventListener('change', clsManualEdit);
    document.getElementById('clsOnlyMatchingNeighbours')?.addEventListener('change', clsManualEdit);
    // The sentence and the neighbour columns say the same thing: keep them in step.
    document.getElementById('clsNeighbourSelect')?.addEventListener('change', () => {
        const nb = clsExportSelect('clsNeighbourSelect')?.value || '';
        const cols = clsChecked('clsColumnList');
        if (!nb) {
            clsSetColumns(cols.filter(k => !clsIsNeighbourCol(k)));
        } else if (!cols.some(clsIsNeighbourCol)) {
            clsSetColumns([...cols, ...CLS_NEIGHBOUR_DEFAULT_COLS]);
        }
        clsManualEdit();
    });
    document.getElementById('clsColumnList')?.addEventListener('change', () => {
        const hasNb = clsChecked('clsColumnList').some(clsIsNeighbourCol);
        const nbSel = clsExportSelect('clsNeighbourSelect');
        if (nbSel && hasNb && !nbSel.value) nbSel.value = '*';
        if (nbSel && !hasNb && nbSel.value) nbSel.value = '';
        clsManualEdit();
    });
    document.getElementById('btnClsColsToggle')?.addEventListener('click', () => {
        const boxes = Array.from(document.querySelectorAll('#clsColumnList input'));
        const turnOn = boxes.some(b => !/** @type {HTMLInputElement} */ (b).checked);
        boxes.forEach(b => { /** @type {HTMLInputElement} */ (b).checked = turnOn; });
        document.getElementById('clsColumnList')?.dispatchEvent(new Event('change'));
    });
