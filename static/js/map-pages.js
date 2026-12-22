// Copyright 2026 Claudio Vidhi
// SPDX-License-Identifier: AGPL-3.0-only
// static/js/map-pages.js
// The 2D map split in pages: organization, location, then its areas (building,
// floor, department, office, rack). A page with areas below is an overview
// drawn here as SVG; a page with devices is the vis.js map of topology.js,
// which asks this module what belongs to the page (mapPageGraph).
//
// Page id: "o:<org>", "l:<location>", "a:<area>" or "all". A trailing "!"
// means only the devices directly there, "*" every device below.

let mpStruct = { locations: [], areas: [], links: [] };
let mpStructGroup = null;
let mpTree = {};          // node id -> {id, kind, name, parent, kids, own}
let mpRoot = 'all';
let mpPlace = {};         // device id -> node id
let mpAdj = new Map();    // device id -> [[neighbour id, cables], ...]
let mpNodes = new Map();  // device id -> node of the map payload
let mpPage = new URLSearchParams(location.search).get('page') || '';
let mpFocusId = null;     // device searched for: drawn even if its category is off
let mpOnlyDown = false;
let mpShown = null;       // inventoried devices drawn on a device page, null on an overview
let mpNavOpen = null;     // null: open when there is something to navigate
let mpSide = '';          // '', 'filter' or 'edit'
let mpCopyPreview = null; // {source, targets, rows} waiting for confirmation
let mpLinks = [];         // links drawn on the overview, for the export: {a, b, kind, down, text, pts}
const mpOpen = new Set();

const MP_KINDS = ['building', 'floor', 'department', 'office', 'rack'];
const MP_BLOCK_W = 176, MP_BLOCK_H = 66, MP_GAP = 18;
// Above this many remote devices a device page links to pages, not to devices.
const MP_MAX_REFS = 12;
// Above this many linked sites a location page shows one block for all of them.
const MP_MAX_LOCATION_REFS = 4;

const mpEl = id => document.getElementById(id);
// A key built from a value the server sends (kind of area, link, role).
const mpEnum = (prefix, value) => tr(prefix + value);
const mpBase = page => page.replace(/[!*]$/, '');
const mpCount = (key, n) => tr(key + (n === 1 ? 'One' : 'Many'), { n });
const mpShort = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;

// --- Tree ---------------------------------------------------------------

async function mapPagesFetch(group) {
    const res = await apiFetch('/api/map/structure?group=' + encodeURIComponent(group));
    if (res && res.ok) mpStruct = await res.json();
    else {
        mpStruct = { locations: [], areas: [], links: [] };
        showToast(tr('mpStructError'), 'error');
    }
    if (mpStructGroup !== null && mpStructGroup !== group) { mpPage = ''; mpFocusId = null; }
    mpStructGroup = group;
}

// The pages of the map and the page of every device.
function mpBuild(struct, nodes, links, group) {
    const tree = {};
    const add = (id, kind, name, parent) => {
        tree[id] = { id, kind, name, parent, kids: [], own: [] };
        if (parent) tree[parent].kids.push(id);
    };
    const found = n => n.status === 'discovered';
    if (group === 'all') add('all', 'all', tr('mpAllOrgs'), null);
    const orgs = group === 'all'
        ? [...new Set(struct.locations.map(l => l.org).concat(nodes.filter(n => !found(n)).map(n => n.group || '')))].sort()
        : [group];
    orgs.forEach(o => add('o:' + o, 'org', orgLabel(o), group === 'all' ? 'all' : null));
    struct.locations.forEach(l => {
        if (!tree['o:' + l.org]) return;
        add('l:' + l.id, 'location', l.name, 'o:' + l.org);
        tree['l:' + l.id].role = l.role;
    });
    const areas = struct.areas.filter(a => tree['l:' + a.location]);
    areas.forEach(a => { tree['a:' + a.id] = { id: 'a:' + a.id, kind: a.kind, name: a.name, parent: a.parent ? 'a:' + a.parent : 'l:' + a.location, kids: [], own: [] }; });
    areas.forEach(a => tree[tree['a:' + a.id].parent].kids.push('a:' + a.id));

    const adj = new Map();
    const wire = (a, b, n) => { if (!adj.has(a)) adj.set(a, []); adj.get(a).push([b, n]); };
    links.forEach(l => { const n = l.member_count || 1; wire(l.source, l.target, n); wire(l.target, l.source, n); });

    const place = {}, byId = new Map(nodes.map(n => [n.id, n]));
    const site = id => { while (id && tree[id].kind !== 'location') id = tree[id].parent; return id; };
    const bySubnet = n => { const z = topoZoneOwn(n); return z && tree['l:' + z.key] ? 'l:' + z.key : null; };
    nodes.forEach(n => {
        if (n.location && tree['l:' + n.location]) place[n.id] = n.area && tree['a:' + n.area] ? 'a:' + n.area : 'l:' + n.location;
        else if (!found(n)) { const l = bySubnet(n); if (l) place[n.id] = l; }
    });
    // A neighbour nobody placed hangs off the device it is cabled to. Only a
    // discovered one also takes its area: an inventoried device is moved there
    // by hand, or it would look assigned when it is not.
    let frontier = Object.keys(place);
    while (frontier.length) {
        const next = [];
        frontier.forEach(id => (adj.get(id) || []).forEach(([nb]) => {
            const n = byId.get(nb);
            if (!n || place[nb]) return;
            const at = found(n) ? place[id] : site(place[id]);
            if (at) { place[nb] = at; next.push(nb); }
        }));
        frontier = next;
    }
    const root = group === 'all' ? 'all' : 'o:' + group;
    nodes.forEach(n => {
        if (place[n.id]) return;
        const org = tree['o:' + n.group] ? 'o:' + n.group : root;
        const kids = tree[org].kids;
        place[n.id] = bySubnet(n) || (org !== 'all' && kids.length === 1 ? kids[0] : org);
    });
    nodes.forEach(n => tree[place[n.id]].own.push(n.id));
    // Headquarters first, then by name with numbers in order (Rack 2, Rack 10).
    const hq = id => tree[id].role === 'hq' ? 0 : 1;
    Object.values(tree).forEach(n => n.kids.sort((a, b) => hq(a) - hq(b) || tree[a].name.localeCompare(tree[b].name, undefined, { numeric: true })));

    // An organization with one location is that location: no page with one block.
    let top = root;
    orgs.forEach(o => {
        const org = tree['o:' + o];
        if (org.kids.length !== 1 || org.own.length) return;
        const only = tree[org.kids[0]];
        only.parent = org.parent;
        if (org.parent) {
            const kids = tree[org.parent].kids;
            kids[kids.indexOf(org.id)] = only.id;
            if (only.name !== org.name) only.name = org.name + ' · ' + only.name;
        } else top = only.id;
        delete tree[org.id];
    });
    return { tree, root: top, place, adj, byId };
}

function mpPath(id) {
    const out = [];
    for (let n = mpTree[id]; n; n = mpTree[n.parent]) out.unshift(n.id);
    return out;
}

function mpBelow(id) {
    const n = mpTree[id];
    return n ? n.own.concat(...n.kids.map(mpBelow)) : [];
}

function mpStatusOf(id) {
    const n = mpNodes.get(id), scan = globalVersions[scanKey(id, n.group)];
    return (scan && scan.status && scan.status !== 'unknown') ? scan.status : (n.status || 'unknown');
}

// Inventoried devices of a page: total, unreachable, never checked.
function mpStat(page) {
    const ids = page.endsWith('!') ? mpTree[mpBase(page)].own : mpBelow(mpBase(page));
    const s = { n: 0, down: 0, unknown: 0 };
    ids.forEach(id => {
        const st = mpStatusOf(id);
        if (st === 'discovered') return;
        s.n++;
        if (st === 'offline') s.down++;
        else if (st === 'unknown') s.unknown++;
    });
    return s;
}

// A known page, in its canonical form; anything else is the first page.
function mpNormal(page) {
    const n = mpTree[mpBase(page || '')];
    if (!n) return mpRoot;
    if (!n.kids.length) return n.id;
    return page.endsWith('!') && !n.own.length ? n.id : page;
}

const mpIsOverview = page => !/[!*]$/.test(page) && mpTree[page].kids.length > 0;

function mpOwnLabel(id) {
    const kind = mpTree[id].kind;
    return tr(kind === 'location' ? 'mpUnassigned' : kind === 'org' || kind === 'all' ? 'mpNoLocation' : 'mpDirect');
}
function mpTitle(page) {
    if (page.endsWith('!')) return mpOwnLabel(mpBase(page));
    if (page.endsWith('*')) return tr('mpAllDevices');
    return mpTree[page].name;
}

// The same page named from another one: "directly here" means nothing there.
const mpFarTitle = page => page.endsWith('!') && MP_KINDS.includes(mpTree[mpBase(page)].kind) ? mpTree[mpBase(page)].name : mpTitle(page);

// The block of page `pid` that holds a device: a child, its own devices
// ("pid!"), or ">page" for the first page that leads away from here.
function mpItemOf(dev, pid) {
    const path = mpPath(mpPlace[dev]), i = path.indexOf(pid);
    if (i >= 0) return path[i + 1] || pid + '!';
    const mine = new Set(mpPath(pid));
    return '>' + (path.find(x => !mine.has(x)) || path[path.length - 1] + '!');
}

// --- What topology.js asks ----------------------------------------------

// Rebuilds the tree on the current payload. True when the page is an overview.
function mapPagesPlace(data, group) {
    const b = mpBuild(mpStruct, data.nodes || [], data.links || [], group);
    mpTree = b.tree; mpRoot = b.root; mpPlace = b.place; mpAdj = b.adj; mpNodes = b.byId;
    mpPage = mpNormal(mpPage);
    mpShown = null;
    mpPath(mpBase(mpPage)).forEach(id => mpOpen.add(id));
    const overview = mpIsOverview(mpPage);
    mpEl('mapShell').classList.toggle('is-overview', overview);
    mpEl('mapToolbar').classList.toggle('is-overview', overview);
    mpRenderChrome();
    return overview;
}

// Positions on the drawing are kept per page; the first page, or the whole
// network, keeps the key it had before the map had pages.
function mapPageKey() {
    return !mpPage || mpBase(mpPage) === mpRoot && !mpPage.endsWith('!') ? '' : '|' + mpPage;
}

// The page's name for an exported file, empty on the whole network.
const mapPageTitle = () => mapPageKey() ? mpPath(mpBase(mpPage)).slice(1).map(id => mpTree[id].name).join(' ') : '';

function mapPageDevices() {
    return new Set(mpPage.endsWith('*') ? mpBelow(mpBase(mpPage)) : mpTree[mpBase(mpPage)].own);
}

const mapPageKeeps = n => n.id === mpFocusId || !mpOnlyDown || mpStatusOf(n.id) === 'offline';

// The page's part of the map: its devices, and what they are cabled to on
// another page. A few remote devices show one by one; many become one
// connector per page.
function mapPageGraph(nodes, links) {
    const on = mapPageDevices(), byId = new Map(nodes.map(n => [n.id, n]));
    const kept = nodes.filter(n => on.has(n.id) && mapPageKeeps(n));
    const keptIds = new Set(kept.map(n => n.id));
    mpShown = kept.filter(n => n.status !== 'discovered').length;
    mpRenderSummary();
    const inside = [], cross = [];
    links.forEach(l => {
        const a = keptIds.has(l.source), b = keptIds.has(l.target);
        if (a && b) inside.push(l);
        else if (a !== b && byId.has(l.source) && byId.has(l.target)) {
            const far = a ? l.target : l.source;
            if (!on.has(far)) cross.push([l, far]);
        }
    });
    const base = mpBase(mpPage), page = id => mpItemOf(id, base).replace('>', '');
    const remote = new Set(cross.map(c => c[1]));
    const site = mpPath(base).find(id => mpTree[id].kind === 'location'), depth = site && remote.size ? mpDepths(mpBelow(site)) : {};
    const nearest = Math.min(...kept.map(n => depth[n.id] ?? Infinity));
    // Nearer to the border than anything here, or in another site: an uplink.
    const isUp = id => !(depth[id] >= nearest);
    if (remote.size <= MP_MAX_REFS) {
        const refs = [...remote].map(id => ({ ...byId.get(id), is_ref: true, is_up: isUp(id), ref_page: page(id), ref_name: mpFarTitle(page(id)) }));
        return { nodes: kept.concat(refs), links: inside.concat(cross.map(c => c[0])) };
    }
    const refs = new Map(), merged = new Map();
    cross.forEach(([l, far]) => {
        const to = page(far), id = 'ref:' + to, near = l.source === far ? l.target : l.source;
        if (!refs.has(id)) {
            refs.set(id, { id, label: mpFarTitle(to), group: byId.get(near).group, status: 'online', device_type: 'other',
                           is_ref: true, ref_page: to, far: new Set() });
        }
        refs.get(id).far.add(far);
        if (isUp(far)) refs.get(id).is_up = true;
        const key = near + '|' + id, seen = merged.get(key);
        // Several cables to one page: the port names of one would mislead.
        if (seen) Object.assign(seen, { local_port: '', local_ports: [] });
        else {
            merged.set(key, { ...l, source: near, target: id, remote_port: '', remote_ports: [], is_portchannel: false, pc_name: '',
                              local_port: near === l.source ? l.local_port : l.remote_port,
                              local_ports: near === l.source ? l.local_ports : l.remote_ports });
        }
    });
    refs.forEach(r => { r.ref_name = mpCount('mpDevices', r.far.size); });
    return { nodes: kept.concat([...refs.values()]), links: inside.concat([...merged.values()]) };
}

// Card of a connector on the hierarchy and Purdue views: an arrow, so it
// never reads as a device of this page.
function mapRefVisual(n) {
    const W = 200, H = 54, ink = cssVar('--text', '#f1f5f9'), soft = cssVar('--text-muted', '#94a3b8');
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">
      <path d="M1 1H${W - 20}L${W - 1} ${H / 2}L${W - 20} ${H - 1}H1Z" fill="${cssVar('--surface-3', '#1d2a3b')}" stroke="${cssVar('--border-strong', '#3d5573')}" stroke-dasharray="5 4"/>
      <text x="12" y="23" font-family="${SVG_FONT}" font-size="13" font-weight="700" fill="${ink}">${escapeHtml(mpShort(n.label || String(n.id), 23))}</text>
      <text x="12" y="41" font-family="${SVG_FONT}" font-size="11" fill="${soft}">${escapeHtml(mpShort(n.ref_name, 28))}</text></svg>`;
    return { image: 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg), size: H / 2 };
}

function mapRefTooltip(n) {
    const div = document.createElement('div');
    div.textContent = tr('mpGoTo', { name: mpFarTitle(n.ref_page) });
    return div;
}

// A click on a connector follows the cable. True when `id` was one.
function mapFollowRef(node) {
    if (!node || !node.is_ref) return false;
    // One device: the page it is drawn on. Many: the first page that holds them.
    if (String(node.id).startsWith('ref:')) mpGo(node.ref_page); else mpGoDevice(node.id);
    return true;
}

// The live status of a device changed (ping monitor, a scan).
let mpStatusTimer = null;
function mapPagesStatusChanged() {
    clearTimeout(mpStatusTimer);
    mpStatusTimer = setTimeout(() => { if (mpTree[mpRoot] && mpEl('tab-map-interactive').classList.contains('active')) mpRenderChrome(); }, 400);
}

// --- Moving between pages -----------------------------------------------

async function mpGo(page, focus = null) {
    const target = mpNormal(page), moved = target !== mpPage;
    const keyboard = document.activeElement && mpEl('mapShell').contains(document.activeElement) && !mpEl('mapNav').contains(document.activeElement);
    mpPage = target;
    mpFocusId = focus;
    mpCopyPreview = null;
    if (moved) {
        const url = new URL(location.href);
        if (target === mpRoot) url.searchParams.delete('page'); else url.searchParams.set('page', target);
        history.pushState(history.state, '', url);
        mapAiUndo = null;   // it holds the positions of the page left
    }
    if (innerWidth <= 1000) mpNavOpen = false;
    mpEl('mapSearch').value = '';
    await redrawInteractiveMap();
    mpEl('mapOverview').scrollTo(0, 0);
    // The block that had the focus is gone with its page.
    if (keyboard) mpEl('mapSummary').focus();
    if (focus) {
        setTimeout(() => {
            if (networkInstance && networkInstance.body.nodes[focus]) {
                networkInstance.selectNodes([focus]);
                networkInstance.focus(focus, { scale: Math.max(0.8, networkInstance.getScale()) });
            }
            openTopologyNodeDrawer(focus);
        }, 250);
    }
}

// Where a device is drawn: its area, or the direct devices of a page that
// also has areas below.
function mpGoDevice(id) {
    const at = mpPlace[id];
    return mpGo(mpTree[at].kids.length ? at + '!' : at, id);
}

window.addEventListener('popstate', () => { mpPage = new URLSearchParams(location.search).get('page') || ''; mpFocusId = null; });

// --- Path, summary, navigator -------------------------------------------

function mpRenderChrome() {
    mpRenderCrumbs();
    mpRenderSummary();
    mpRenderNav();
    mpRenderSide();
    if (mpIsOverview(mpPage)) mpRenderOverview();
}

function mpRenderCrumbs() {
    const pages = mpPath(mpBase(mpPage));
    if (mpPage !== mpBase(mpPage)) pages.push(mpPage);
    mpEl('mapCrumbs').innerHTML = pages.map((p, i) => (i ? '<i class="fa-solid fa-chevron-right" aria-hidden="true"></i>' : '')
        + `<button type="button" data-mp-go="${escapeHtml(p)}"${p === mpPage ? ' aria-current="page"' : ''}>${escapeHtml(mpTitle(p))}</button>`).join('');
}

function mpRenderSummary() {
    const n = mpTree[mpBase(mpPage)], s = mpStat(mpPage), over = mpIsOverview(mpPage);
    const parts = [];
    if (over) parts.push(mpCount(n.kind === 'all' ? 'mpOrgs' : n.kind === 'org' ? 'mpLocations' : 'mpAreas', n.kids.length));
    parts.push(mpCount('mpDevices', s.n));
    let html = parts.map(t => `<span>${escapeHtml(t)}</span>`).join('');
    if (s.down) html += `<span class="map-sum-down">${escapeHtml(mpCount('mpDown', s.down))}</span>`;
    if (s.unknown) html += `<span>${escapeHtml(mpCount('mpUnknown', s.unknown))}</span>`;
    if (s.n && !s.down && !s.unknown) html += `<span>${escapeHtml(tr('mpAllUp'))}</span>`;
    // A filter that hides something says so, and opens where it is set.
    if (mpOnlyDown) html += `<button type="button" class="map-tb-btn" data-mp-side="filter">${escapeHtml(tr('mpOnlyDown'))}</button>`;
    else if (mpShown !== null && mpShown < s.n) html += `<button type="button" class="map-tb-btn" data-mp-side="filter">${escapeHtml(tr('mpShown', { n: mpShown, tot: s.n }))}</button>`;
    if (over && s.n) html += `<button type="button" class="map-tb-btn" data-mp-go="${escapeHtml(mpPage)}*">${escapeHtml(tr('mpAllDevices'))}</button>`;
    mpEl('mapSummary').innerHTML = html;
}

function mpRenderNav() {
    const root = mpTree[mpRoot], open = mpNavOpen === null ? root.kids.length > 0 && innerWidth > 1000 : mpNavOpen;
    mpEl('mapNav').hidden = !open;
    mpEl('mapNavToggle').setAttribute('aria-expanded', String(open));
    if (!open) return;
    const q = mpEl('mapSearch').value.trim().toLowerCase();
    mpEl('mapTree').innerHTML = q ? mpSearchHtml(q) : '<ul>' + mpTreeHtml(mpRoot) + '</ul>';
}

function mpRow(page, name, s) {
    return `<button type="button" class="map-nav-name" data-mp-go="${escapeHtml(page)}"${page === mpPage ? ' aria-current="page"' : ''} title="${escapeHtml(name)}"><span>${escapeHtml(name)}</span>`
        + (s.down ? `<span class="map-nav-down">${escapeHtml(tr('mpDownShort', { n: s.down }))}</span>` : '') + `<span class="map-nav-n">${s.n}</span></button>`;
}

function mpTreeHtml(id) {
    const n = mpTree[id], open = mpOpen.has(id);
    const twist = n.kids.length
        ? `<button type="button" class="map-nav-twist" data-mp-twist="${escapeHtml(id)}" aria-expanded="${open}" aria-label="${escapeHtml(tr(open ? 'mpCollapse' : 'mpExpand', { name: n.name }))}"><i class="fa-solid fa-chevron-right" aria-hidden="true"></i></button>`
        : '<span class="map-nav-twist"></span>';
    let below = '';
    if (n.kids.length && open) {
        below = '<ul>' + n.kids.map(mpTreeHtml).join('')
            + (n.own.length ? `<li><div class="map-nav-row"><span class="map-nav-twist"></span>${mpRow(id + '!', mpOwnLabel(id), mpStat(id + '!'))}</div></li>` : '') + '</ul>';
    }
    return `<li><div class="map-nav-row">${twist}${mpRow(id, n.name, mpStat(id))}</div>${below}</li>`;
}

function mpSearchHtml(q) {
    const areas = Object.values(mpTree).filter(n => n.id !== mpRoot && n.name.toLowerCase().includes(q)).slice(0, 20);
    const devs = [...mpNodes.values()].filter(n => ((n.label || '') + ' ' + n.id + ' ' + (n.display_ip || '')).toLowerCase().includes(q)).slice(0, 40);
    const row = (attr, name, where) => `<li><div class="map-nav-row"><button type="button" class="map-nav-name" ${attr} title="${escapeHtml(name)}"><span>${escapeHtml(name)}</span><span class="map-nav-where">${escapeHtml(mpShort(where, 16))}</span></button></div></li>`;
    const list = (key, rows) => rows.length ? `<h3 class="map-view-h">${escapeHtml(tr(key))}</h3><ul>${rows.join('')}</ul>` : '';
    return list('mpFoundPages', areas.map(n => row(`data-mp-go="${escapeHtml(n.id)}"`, n.name, n.parent ? mpTree[n.parent].name : '')))
        + list('mpFoundDevices', devs.map(n => row(`data-mp-dev="${escapeHtml(n.id)}"`, n.label || n.id, mpTree[mpPlace[n.id]].name)))
        || `<p class="map-view-hint" role="status">${escapeHtml(tr('mpNotFound'))}</p>`;
}

// --- Overview -----------------------------------------------------------

// State of a location, from the ping of its gateway; null on the other pages.
const mpGateway = page => page.startsWith('l:') && mpStruct.locations.find(l => 'l:' + l.id === page && l.state) || null;
const MP_LAMP = { up: '●', down: '✕', unknown: '○' };

function mpRenderOverview() {
    const box = mpEl('mapOverview'), n = mpTree[mpPage];
    const width = Math.max(300, box.clientWidth - 32);
    const org = n.kind === 'org' || n.kind === 'all';
    const d = org ? mpDrawOrg(width) : mpDrawLocation(width);
    const held = document.activeElement && box.contains(document.activeElement) ? document.activeElement.getAttribute('data-mp-go') : null;
    mpLinks = d ? d.links : [];
    if (!d) { box.innerHTML = `<p class="map-empty">${escapeHtml(tr('mpNoneDown'))}</p>`; return; }
    box.innerHTML = `<svg width="${d.w}" height="${d.h}" viewBox="0 0 ${d.w} ${d.h}" role="group" aria-label="${escapeHtml(tr('mpMapOf', { name: n.name }))}">${d.svg}</svg>`
        + (d.hint ? `<p class="map-view-hint">${escapeHtml(d.hint)}</p>` : '');
    // A status refresh redraws the page: the keyboard stays where it was.
    if (held) [...box.querySelectorAll('[data-mp-go]')].find(g => g.getAttribute('data-mp-go') === held)?.focus();
}

function mpBlock(page, x, y, extra) {
    const s = mpStat(page), name = mpTitle(page), out = s.n > 0 && s.down === s.n;
    const down = !s.down ? '' : out ? tr('mpIsolated') : tr('mpDownShort', { n: s.down });
    const h = MP_BLOCK_H + (extra ? 18 : 0), site = mpGateway(page), state = site ? mpEnum('mpReach_', site.state) : '';
    return `<g tabindex="0" role="button" data-mp-go="${escapeHtml(page)}" aria-label="${escapeHtml([name, state, mpCount('mpDevices', s.n), s.down ? mpCount('mpDown', s.down) : '', extra || ''].filter(Boolean).join(', '))}">
        <title>${escapeHtml(name + (state ? ': ' + state + mpWhen(site.at) : '') + (extra ? '\n' + extra : ''))}</title>
        <rect class="mp-box${out ? ' is-out' : ''}" x="${x}" y="${y}" width="${MP_BLOCK_W}" height="${h}" rx="6"/>
        <text class="mp-name" x="${x + 12}" y="${y + 26}">${escapeHtml(mpShort(name, site ? 19 : 21))}</text>
        ${site ? `<text class="mp-sub mp-lamp is-${site.state}" data-text="${escapeHtml(state)}" x="${x + MP_BLOCK_W - 12}" y="${y + 25}" text-anchor="end">${MP_LAMP[site.state]}</text>` : ''}
        <text class="mp-sub" x="${x + 12}" y="${y + 49}">${escapeHtml(tr('mpDevShort', { n: s.n }))}</text>
        ${down ? `<text class="mp-sub mp-down" x="${x + MP_BLOCK_W - 12}" y="${y + 49}" text-anchor="end">${escapeHtml(down)}</text>` : ''}
        ${extra ? `<text class="mp-sub" x="${x + 12}" y="${y + 68}">${escapeHtml(mpShort(extra, 20))}</text>` : ''}</g>`;
}

const mpWhen = at => at ? ' (' + new Date(at).toLocaleString(currentLang) + ')' : '';
const mpLinkText = l => l.kind === 'cable' ? mpCount('mpCables', l.n) : mpEnum('bpKind_', l.kind) + (l.state === 'down' ? ' ' + tr('mpLinkDown') : '');
function mpLinkTitle(l, other) {
    if (l.kind === 'cable') return mpLinkText(l) + ' · ' + other;
    const state = tr(l.state === 'down' ? 'mpStateDown' : l.state === 'up' ? 'mpStateUp' : 'mpStateUnknown');
    return `${mpEnum('bpKind_', l.kind)} · ${other}: ${state}${mpWhen(l.at)}`;
}

// Links between two locations: declared in the Blueprint, plus the cables
// seen between their devices when none is declared.
function mpLocationLinks(ids) {
    const on = new Set(ids), out = [], pairs = new Set();
    mpStruct.links.forEach(l => {
        const a = 'l:' + l.a, b = 'l:' + l.b;
        if (!on.has(a) || !on.has(b)) return;
        out.push({ ...l, a, b });
        pairs.add([a, b].sort().join('|'));
    });
    const site = new Map(), cables = new Map();
    mpNodes.forEach((n, id) => site.set(id, mpPath(mpPlace[id]).find(p => on.has(p))));
    mpAdj.forEach((near, id) => near.forEach(([nb, n]) => {
        const a = site.get(id), b = site.get(nb), k = a + '|' + b;
        if (a && b && a < b && !pairs.has(k)) cables.set(k, { a, b, kind: 'cable', n: n + (cables.get(k) || { n: 0 }).n });
    }));
    return out.concat([...cables.values()]);
}

// Organizations, or the locations of one: headquarters on top, the others
// grouped by role under a trunk, each with its links as stubs.
function mpDrawOrg(width) {
    const n = mpTree[mpPage], links = mpLocationLinks(n.kids);
    const pages = n.kids.concat(n.own.length ? [n.id + '!'] : []).filter(p => !mpOnlyDown || mpStat(p).down);
    if (!pages.length) return null;
    const role = p => n.kind === 'org' && (mpTree[p] || {}).role || '';
    const hubs = n.kids.filter(p => role(p) === 'hq');
    const margin = 44, step = MP_BLOCK_W + MP_GAP;
    const cols = Math.max(1, Math.min(7, Math.floor((width - margin + MP_GAP) / step)));
    const trunk = hubs.length > 0 && links.some(l => hubs.includes(l.a) !== hubs.includes(l.b));
    const drawn = [], hubAt = {};
    let wires = '', body = '', y = 8, last = 0;
    const peers = p => links.filter(l => (l.a === p || l.b === p) && !(hubs.includes(l.a) !== hubs.includes(l.b)))
        .map(l => mpLinkText(l) + ' ' + mpTree[l.a === p ? l.b : l.a].name).join(', ');
    const w = margin + cols * step - MP_GAP + 2;
    if (hubs.length) {
        const row = Math.min(cols, hubs.length);
        hubs.forEach((p, i) => {
            const x = margin + (cols * step - row * step) / 2 + (i % row) * step, hy = y + Math.floor(i / row) * (MP_BLOCK_H + 40);
            body += mpBlock(p, x, hy, peers(p));
            hubAt[p] = { x: x + MP_BLOCK_W / 2, y: hy + MP_BLOCK_H + (peers(p) ? 18 : 0), bus: hy + MP_BLOCK_H + 30 };
            if (trunk) wires += `<path class="mp-wire" d="M${x + MP_BLOCK_W / 2} ${hy + MP_BLOCK_H}V${hy + MP_BLOCK_H + 30}H${margin / 2}"/>`;
        });
        y += Math.ceil(hubs.length / row) * (MP_BLOCK_H + 40) + 26;
    }
    const top = y - 36;
    const groups = {};
    pages.filter(p => !hubs.includes(p)).forEach(p => { const k = p.endsWith('!') ? '~' : role(p); (groups[k] ||= []).push(p); });
    ['datacenter', 'warehouse', 'branch', 'other', '', '~'].forEach(k => {
        const list = groups[k];
        if (!list) return;
        const title = k === '~' ? '' : k ? mpEnum('mpRole_', k) : '';
        if (title) { body += `<text class="mp-group" x="${margin}" y="${y + 12}">${escapeHtml(title)} (${list.length})</text>`; y += 24; }
        // The third line exists on the whole row or on none of it.
        const tall = list.some(peers) ? 18 : 0, stub = trunk ? 34 : 0;
        list.forEach((p, i) => {
            const x = margin + (i % cols) * step, by = y + stub + Math.floor(i / cols) * (MP_BLOCK_H + tall + stub + 24);
            const up = links.filter(l => (l.a === p && hubs.includes(l.b)) || (l.b === p && hubs.includes(l.a)));
            up.forEach((l, j) => {
                const cx = x + MP_BLOCK_W / 2 + (j - (up.length - 1) / 2) * 54, cls = l.state === 'down' ? 'is-down' : 'mp-' + l.kind;
                const hub = mpTree[l.a === p ? l.b : l.a].name, from = hubAt[l.a === p ? l.b : l.a];
                drawn.push({ a: l.a === p ? l.b : l.a, b: p, kind: l.kind, down: l.state === 'down', text: mpLinkText(l),
                             pts: [[from.x, from.y], [from.x, from.bus], [margin / 2, from.bus], [margin / 2, by - 26], [cx, by - 26], [cx, by]] });
                wires += `<path class="mp-wire ${cls}" d="M${cx} ${by - 26}V${by}"/>`;
                body += `<text class="mp-sub ${cls}" x="${cx + 5}" y="${by - 9}"><title>${escapeHtml(mpLinkTitle(l, hub))}</title>${escapeHtml(l.state ? mpEnum('bpKind_', l.kind) + ' ' + MP_LAMP[l.state] : mpLinkText(l))}</text>`;
            });
            if (up.length) {
                wires += `<path class="mp-wire" d="M${margin / 2} ${by - 26}H${x + MP_BLOCK_W / 2 + (up.length - 1) * 27}"/>`;
                last = Math.max(last, by - 26);
            }
            body += mpBlock(p, x, by, peers(p));
        });
        y += Math.ceil(list.length / cols) * (MP_BLOCK_H + tall + stub + 24) + 12;
    });
    if (trunk && last) wires = `<path class="mp-wire" d="M${margin / 2} ${top}V${last}"/>` + wires;
    const blind = links.some(l => l.state === 'unknown') || n.kids.some(p => (mpGateway(p) || {}).state === 'unknown');
    return { w, h: y, svg: wires + body, links: drawn,
             hint: n.kind !== 'org' ? '' : !links.length && n.kids.length > 1 ? tr('mpHintNoLinks') : blind ? tr('mpHintBlind') : '' };
}

// Distance of every device of a location from its border: what is nearer is
// drawn above. The border is the core chosen by hand, else the firewall, else
// the router; with none of them, the middle of the longest cable path.
function mpDepths(ids) {
    const on = new Set(ids), depth = {};
    const picked = new Set(Object.values(layeredRoots[mpStructGroup] || {}).flat());
    const sweep = start => {
        const dist = new Map(start.map(id => [id, 0])), from = new Map(), queue = [...start];
        for (const id of queue) {
            (mpAdj.get(id) || []).forEach(([nb]) => {
                if (on.has(nb) && !dist.has(nb)) { dist.set(nb, dist.get(id) + 1); from.set(nb, id); queue.push(nb); }
            });
        }
        return { dist, from, last: queue[queue.length - 1] };
    };
    ids.forEach(id => {
        if (id in depth) return;
        const part = [...sweep([id]).dist.keys()], type = t => part.filter(x => mpNodes.get(x).device_type === t);
        let start = part.filter(x => picked.has(x));
        if (!start.length) start = type('firewall');
        if (!start.length) start = type('router');
        if (!start.length) {
            const path = sweep([sweep([id]).last]);
            let mid = path.last;
            for (let i = Math.floor(path.dist.get(mid) / 2); i > 0; i--) mid = path.from.get(mid);
            start = [mid];
        }
        sweep(start).dist.forEach((d, x) => { depth[x] = d; });
    });
    return depth;
}

// A location or an area with areas below: one block each, cabled as their
// devices are, plus the pages and the sites the cables leave for.
function mpDrawLocation(width) {
    const pid = mpPage, n = mpTree[pid];
    const site = mpPath(pid).find(id => mpTree[id].kind === 'location');
    const all = mpBelow(site), depth = mpDepths(all);
    const items = new Map();   // page or ">page" -> {id, d}
    n.kids.concat(n.own.length ? [pid + '!'] : []).forEach(p => { if (!mpOnlyDown || mpStat(p).down) items.set(p, { id: p, d: Infinity }); });
    if (!items.size) return null;
    const itemOf = new Map(all.map(id => [id, mpItemOf(id, pid)]));
    itemOf.forEach((it, id) => { if (items.has(it) && depth[id] < items.get(it).d) items.get(it).d = depth[id]; });
    const edges = new Map();
    const join = (a, b, cables, extra) => {
        const k = a < b ? a + '|' + b : b + '|' + a, e = edges.get(k);
        if (e) e.n += cables; else edges.set(k, { a, b, n: cables, ...extra });
    };
    all.forEach(id => (mpAdj.get(id) || []).forEach(([nb, cables]) => {
        if (!mpNodes.has(nb)) return;
        const a = itemOf.get(id), b = itemOf.has(nb) ? itemOf.get(nb) : '>' + (mpPath(mpPlace[nb]).find(p => mpTree[p].kind === 'location') || mpRoot);
        // Each cable is listed from both ends; one to another site only from here.
        if (a === b || (itemOf.has(nb) && id > nb) || (a[0] === '>' && b[0] === '>')) return;
        for (const [it, dev] of [[a, id], [b, nb]]) {
            if (it[0] !== '>') { if (!items.has(it)) return; continue; }
            if (!items.has(it)) items.set(it, { id: it, d: Infinity });
            items.get(it).d = Math.min(items.get(it).d, depth[dev] ?? -1);
        }
        join(a, b, cables);
    }));
    if (n.kind === 'location') {
        const out = mpStruct.links.filter(l => ['l:' + l.a, 'l:' + l.b].includes(site)).map(l => ({ ...l, to: 'l:' + l.a === site ? 'l:' + l.b : 'l:' + l.a })).filter(l => mpTree[l.to]);
        const first = [...items.values()].filter(i => i.id[0] !== '>').sort((a, b) => a.d - b.d)[0];
        const far = new Set(out.map(l => l.to));
        if (far.size > MP_MAX_LOCATION_REFS) {
            const up = '>' + n.parent;
            items.set(up, { id: up, d: -2, text: mpCount('mpLocations', far.size), name: tr('mpOtherLocations') });
            join(first.id, up, 0, { kind: 'mixed' });
        } else out.forEach(l => {
            const id = '>' + l.to, was = items.get(id);
            items.set(id, { id, d: -2, text: (was && was.text ? was.text + ' + ' : '') + mpLinkText(l), title: mpLinkTitle(l, mpTree[l.to].name) });
            join(first.id, id, 0, { kind: l.kind, down: l.state === 'down' });
        });
    }
    // Rows: each block under the neighbour nearest to the border.
    const parent = {};
    edges.forEach(e => [[e.a, e.b], [e.b, e.a]].forEach(([x, up]) => {
        const du = items.get(up).d;
        if (du < items.get(x).d && (!parent[x] || du < items.get(parent[x]).d)) parent[x] = up;
    }));
    const row = x => parent[x] ? 1 + row(parent[x]) : 0;
    const wired = new Set([].concat(...[...edges.values()].map(e => [e.a, e.b])));
    const rows = [];
    items.forEach(it => { if (wired.has(it.id)) { const r = row(it.id); (rows[r] ||= []).push(it); } });
    const loose = [...items.values()].filter(it => !wired.has(it.id));
    if (loose.length) rows.push(loose);

    const margin = 40, step = MP_BLOCK_W + MP_GAP, pitch = MP_BLOCK_H + 52;
    const cols = Math.max(1, Math.min(7, Math.floor((width - margin * 2 + MP_GAP) / step)));
    const widest = Math.max(...rows.map(r => Math.min(cols, r.length)));
    const w = margin * 2 + widest * step - MP_GAP, at = {};
    let y = 8;
    rows.forEach(r => {
        r.sort((a, b) => ((at[parent[a.id]] || {}).x || 0) - ((at[parent[b.id]] || {}).x || 0));
        for (let i = 0; i < r.length; i += cols) {
            const part = r.slice(i, i + cols), x0 = (w - part.length * step + MP_GAP) / 2;
            part.forEach((it, j) => { at[it.id] = { x: x0 + j * step, y }; });
            y += pitch;
        }
    });
    const drawn = [];
    let wires = '', body = '';
    edges.forEach(e => {
        const a = at[e.a], b = at[e.b], lo = a.y > b.y ? a : b, hi = lo === a ? b : a, mid = MP_BLOCK_W / 2;
        const cls = e.down ? 'is-down' : e.kind && e.kind !== 'mixed' ? 'mp-' + e.kind : '';
        const x0 = hi.x + mid, x1 = lo.x + mid, top = hi.y + MP_BLOCK_H, under = lo.y - 18;
        const pts = lo.y === hi.y ? [[x0, top], [x0, top + 12], [x1, top + 12], [x1, top]]
            : lo.y - hi.y > pitch ? [[x0, top], [x0, top + 14], [14, top + 14], [14, under], [x1, under], [x1, lo.y]]
            : [[x0, top], [x0, under], [x1, under], [x1, lo.y]];
        wires += `<path class="mp-wire ${cls}" d="M${pts.map(p => p.join(' ')).join('L')}"/>`;
        drawn.push({ a: hi === a ? e.a : e.b, b: hi === a ? e.b : e.a, kind: e.kind || 'cable', down: !!e.down,
                     text: e.n && lo.y !== hi.y ? mpCount('mpCables', e.n) : '', pts });
        if (e.n && lo.y !== hi.y) body += `<text class="mp-sub" x="${lo.x + mid + 6}" y="${lo.y - 5}">${escapeHtml(mpCount('mpCables', e.n))}</text>`;
    });
    items.forEach(it => {
        const p = at[it.id];
        if (it.id[0] !== '>') { body += mpBlock(it.id, p.x, p.y); return; }
        const to = it.id.slice(1), name = it.name || mpFarTitle(to), W = MP_BLOCK_W, H = MP_BLOCK_H;
        body += `<g tabindex="0" role="button" data-mp-go="${escapeHtml(to)}" aria-label="${escapeHtml([tr('mpGoTo', { name }), it.text].filter(Boolean).join(', '))}"><title>${escapeHtml(it.title || name)}</title>
            <path class="mp-box mp-ref" d="M${p.x} ${p.y}H${p.x + W - 20}L${p.x + W} ${p.y + H / 2}L${p.x + W - 20} ${p.y + H}H${p.x}Z"/>
            <text class="mp-name" x="${p.x + 12}" y="${p.y + 26}">${escapeHtml(mpShort(name, 18))}</text>
            <text class="mp-sub" x="${p.x + 12}" y="${p.y + 49}">${escapeHtml(mpShort(it.text || tr('mpOtherPage'), 18))}</text></g>`;
    });
    return { w, h: y - 40, svg: wires + body, links: drawn, hint: '' };
}

// --- Exporting an overview ----------------------------------------------
// topology.js owns the four formats and asks here when the page is an overview.

const mapOverviewOn = () => mpEl('mapShell').classList.contains('is-overview');
const mpSvg = () => /** @type {SVGSVGElement|null} */ (document.querySelector('#mapOverview > svg'));
// The text drawn, without the <title> inside it; a lamp in words.
const mpDrawnText = t => t.getAttribute('data-text') || mpGlyphs(t);
const mpGlyphs = t => t.lastChild ? t.lastChild.textContent : '';

// The overview replayed on a canvas, as it looks on screen: colours and fonts
// come from the page's own style. Null when nothing is drawn.
function mapOverviewCanvas() {
    const svg = mpSvg();
    if (!svg) return null;
    const w = svg.width.baseVal.value, h = svg.height.baseVal.value, pad = 30;
    const W = Math.max(3200, (w + 2 * pad) * 2), H = (h + 2 * pad) * 2, k = mapExportScale(W, H);
    const out = document.createElement('canvas');
    out.width = Math.floor(W * k); out.height = Math.floor(H * k);
    const ctx = out.getContext('2d');
    ctx.fillStyle = mapBackground();
    ctx.fillRect(0, 0, out.width, out.height);
    ctx.translate((out.width - w * 2 * k) / 2, pad * 2 * k);
    ctx.scale(2 * k, 2 * k);
    svg.querySelectorAll('path, rect, text').forEach(e => {
        const st = getComputedStyle(e), num = a => Number(e.getAttribute(a));
        ctx.fillStyle = st.fill;
        if (e.tagName === 'text') {
            ctx.font = `${st.fontWeight} ${st.fontSize} ${st.fontFamily}`;
            ctx.textAlign = st.textAnchor === 'end' ? 'right' : 'left';
            ctx.fillText(mpGlyphs(e), num('x'), num('y'));
            return;
        }
        const shape = new Path2D(e.tagName === 'path' ? e.getAttribute('d') : undefined);
        if (e.tagName === 'rect') shape.roundRect(num('x'), num('y'), num('width'), num('height'), num('rx'));
        if (st.fill !== 'none') ctx.fill(shape);
        ctx.strokeStyle = st.stroke;
        ctx.lineWidth = parseFloat(st.strokeWidth);
        ctx.setLineDash(st.strokeDasharray === 'none' ? [] : st.strokeDasharray.split(/[ ,]+/).map(parseFloat));
        ctx.stroke(shape);
    });
    return out;
}

// The overview as objects, for the editable formats: one box per block, the
// links between them, the headings. Light colours in both themes, like the
// other editable exports: they are opened on a white page.
function mapOverviewObjects() {
    const svg = mpSvg();
    if (!svg) return null;
    const blocks = [...svg.querySelectorAll('g[data-mp-go]')].map(g => {
        const box = /** @type {SVGGraphicsElement} */ (g.querySelector('.mp-box')), b = box.getBBox();
        const out = box.classList.contains('is-out'), ref = box.classList.contains('mp-ref');
        const [name, ...lines] = [...g.querySelectorAll('text')].map(mpDrawnText);
        return { id: (ref ? '>' : '') + g.getAttribute('data-mp-go'), x: b.x, y: b.y, w: b.width, h: b.height, name, lines, ref,
                 fill: out ? '#FEE2E2' : ref ? '#F1F5F9' : '#FFFFFF', border: out ? '#EF4444' : '#64748B' };
    });
    const known = new Set(blocks.map(b => b.id));
    const links = mpLinks.filter(l => known.has(l.a) && known.has(l.b)).map(l => ({ ...l,
        color: l.down ? '#EF4444' : '#64748B', width: l.kind === 'mpls' ? 3 : l.kind === 'cable' ? 1.5 : 2, dash: l.kind === 'vpn' }));
    const heads = [...svg.querySelectorAll('.mp-group')].map(t => ({ text: mpDrawnText(t), x: Number(t.getAttribute('x')), y: Number(t.getAttribute('y')) }));
    return { blocks, links, heads };
}

// One Visio page: glued connectors, the texts beside them as free text.
function mapOverviewVisio(o) {
    const text = (t, x, y, size, color, bold) => { const w = t.length * size * 0.6; return { x: x + w / 2, y, text: t, color, size, bold, w }; };
    return {
        name: mpTitle(mpPage),
        nodes: o.blocks.map(b => ({ id: b.id, label: b.name, model: b.lines.join(' · '), ip: '', x: b.x + b.w / 2, y: b.y + b.h / 2, w: b.w, h: b.h, fill: b.fill, border: b.border })),
        edges: [],
        connectors: o.links.map(l => ({ from: l.a, to: l.b, points: l.pts, color: l.color, width: l.width, dash: l.dash })),
        primitives: { lines: [], polys: [], rects: [],
            texts: o.heads.map(t => text(t.text, t.x, t.y - 5, 14, '#475569', true)).concat(o.links.filter(l => l.text).map(l => {
                const [x, y] = l.pts[l.pts.length - 1];
                return text(l.text, x + 5, y - 13, 10, l.color, false);
            })) },
    };
}

// The same as draw.io cells. A link keeps its bends and its text follows it.
function mapOverviewDrawio(o, esc) {
    const cell = new Map(o.blocks.map((b, i) => [b.id, 'b' + i])), at = new Map(o.blocks.map(b => [b.id, b]));
    const geo = (x, y, w, h) => `<mxGeometry x="${x}" y="${y}" width="${w}" height="${h}" as="geometry"/>`;
    const pin = (id, [x, y], end) => { const b = at.get(id); return `${end}X=${+((x - b.x) / b.w).toFixed(3)};${end}Y=${+((y - b.y) / b.h).toFixed(3)};${end}Perimeter=0;`; };
    return o.blocks.map(b => {
        const label = `<b>${esc(b.name)}</b>` + b.lines.map(t => `<br><font style="font-size:11px" color="#475569">${esc(t)}</font>`).join('');
        return `<mxCell id="${cell.get(b.id)}" value="${esc(label)}" style="rounded=1;arcSize=8;whiteSpace=wrap;html=1;align=left;spacingLeft=10;fontSize=13;fontColor=#0F172A;fillColor=${b.fill};strokeColor=${b.border};${b.ref ? 'dashed=1;' : ''}" vertex="1" parent="1">${geo(b.x, b.y, b.w, b.h)}</mxCell>`;
    }).concat(o.heads.map((t, i) => `<mxCell id="h${i}" value="${esc(t.text)}" style="text;html=0;align=left;verticalAlign=middle;fontSize=14;fontStyle=1;fontColor=#475569;" vertex="1" parent="1">${geo(t.x, t.y - 16, 260, 22)}</mxCell>`),
        o.links.flatMap((l, i) => {
            const end = l.pts.length - 1, bends = l.pts.slice(1, -1);
            const len = l.pts.slice(1).reduce((n, p, j) => n + Math.abs(p[0] - l.pts[j][0]) + Math.abs(p[1] - l.pts[j][1]), 0);
            const edge = `<mxCell id="l${i}" value="" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;endArrow=none;${pin(l.a, l.pts[0], 'exit')}${pin(l.b, l.pts[end], 'entry')}strokeColor=${l.color};strokeWidth=${l.width};${l.dash ? 'dashed=1;' : ''}" edge="1" parent="1" source="${cell.get(l.a)}" target="${cell.get(l.b)}"><mxGeometry relative="1" as="geometry"><Array as="points">${bends.map(p => `<mxPoint x="${p[0]}" y="${p[1]}"/>`).join('')}</Array></mxGeometry></mxCell>`;
            if (!l.text) return [edge];
            return [edge, `<mxCell id="l${i}t" value="${esc(l.text)}" style="edgeLabel;html=0;resizable=0;points=[];align=left;verticalAlign=middle;fontSize=11;fontColor=${l.color};labelBackgroundColor=none;" vertex="1" connectable="0" parent="l${i}"><mxGeometry x="${+(1 - 26 / len).toFixed(4)}" relative="1" as="geometry"><mxPoint x="5" as="offset"/></mxGeometry></mxCell>`];
        }));
}

// --- Side panel: filters and editing ------------------------------------

function mpRenderSide() {
    mpEl('mapSide').hidden = !mpSide;
    mpEl('mapSideFilter').hidden = mpSide !== 'filter';
    mpEl('mapSideEdit').hidden = mpSide !== 'edit';
    ['filter', 'edit'].forEach(k => mpEl(k === 'filter' ? 'mapFilterBtn' : 'mapEditBtn').setAttribute('aria-expanded', String(mpSide === k)));
    /** @type {HTMLInputElement} */ (mpEl('mapOnlyDown')).checked = mpOnlyDown;
    if (mpSide === 'edit') mpRenderStructure();
}

function mpSetSide(name) {
    mpSide = mpSide === name ? '' : name;
    mpRenderSide();
    if (mpIsOverview(mpPage)) mpRenderOverview();
    else networkInstance?.redraw();
}

const mpKindOptions = sel => MP_KINDS.map(k => `<option value="${k}"${k === sel ? ' selected' : ''}>${escapeHtml(mpEnum('mpKind_', k))}</option>`).join('');
// Pages of a location where a device or an area can go, with their path.
function mpTargets(site, skip) {
    const out = [];
    const walk = (id, trail) => {
        if (id === skip) return;
        if (id !== site) out.push([id, trail]);
        mpTree[id].kids.forEach(k => walk(k, (trail ? trail + ' › ' : '') + mpTree[k].name));
    };
    walk(site, '');
    return out;
}

function mpRenderStructure() {
    const box = mpEl('mapStructBody'), id = mpBase(mpPage), n = mpTree[id];
    const admin = isAdminRole(currentRole), esc = escapeHtml;
    const btn = (act, key, cls = '') => `<button type="button" class="map-tb-btn ${cls}" data-mp-act="${act}">${esc(tr(key))}</button>`;
    if (n.kind === 'all') { box.innerHTML = `<p class="map-view-hint">${esc(tr('mpPickOrg'))}</p>`; return; }
    if (n.kind === 'org') {
        box.innerHTML = (admin ? mpCopyHtml(n.kids, null) : '') + `<h3 class="map-view-h">${esc(tr('mpLinksTitle'))}</h3><p class="map-view-hint">${esc(tr('mpLinksHint'))}</p>`
            + (admin ? `<button type="button" class="map-tb-btn" data-switch-tab="tab-blueprint">${esc(tr('mpOpenBlueprint'))}</button>` : '');
        return;
    }
    const site = mpPath(id).find(x => mpTree[x].kind === 'location');
    let html = '';
    if (admin && id !== site) {
        const up = mpTargets(site, id);
        html += `<form class="map-form" data-mp-form="update"><h3 class="map-view-h">${esc(tr('mpThisArea'))}</h3>
            <label for="mpName">${esc(tr('mpName'))}</label><input type="text" id="mpName" maxlength="60" required value="${esc(n.name)}">
            <label for="mpKind">${esc(tr('mpKind'))}</label><select id="mpKind">${mpKindOptions(n.kind)}</select>
            <label for="mpParent">${esc(tr('mpInside'))}</label><select id="mpParent"><option value="">${esc(mpTree[site].name)}</option>${up.map(([a, t]) => `<option value="${esc(a)}"${a === n.parent ? ' selected' : ''}>${esc(t)}</option>`).join('')}</select>
            <div class="map-view-actions"><button type="submit" class="map-tb-btn">${esc(tr('mpSave'))}</button>${btn('delete', 'mpDelete', 'map-menu-danger')}</div></form>`;
    }
    if (admin) {
        html += `<form class="map-form" data-mp-form="create"><h3 class="map-view-h">${esc(tr('mpNewArea', { name: n.name }))}</h3>
            <label for="mpNewName">${esc(tr('mpName'))}</label><input type="text" id="mpNewName" maxlength="60" required placeholder="${esc(tr('mpNewPh'))}">
            <label for="mpNewKind">${esc(tr('mpKind'))}</label><select id="mpNewKind">${mpKindOptions('department')}</select>
            <div class="map-view-actions"><button type="submit" class="map-tb-btn">${esc(tr('mpCreate'))}</button></div></form>`;
    }
    if (admin || currentRole === 'operator') {
        const own = n.own.filter(d => mpNodes.get(d).status !== 'discovered').map(d => mpNodes.get(d)).sort((a, b) => String(a.label).localeCompare(String(b.label), undefined, { numeric: true }));
        const to = mpTargets(site, null).filter(([a]) => a !== id);
        html += `<h3 class="map-view-h">${esc(tr('mpMove'))}</h3>`;
        if (!own.length) html += `<p class="map-view-hint">${esc(tr('mpMoveNone'))}</p>`;
        else if (!to.length && id === site) html += `<p class="map-view-hint">${esc(tr('mpMoveNoArea'))}</p>`;
        else {
            html += `<input type="search" id="mpMoveSearch" class="map-pop-search" placeholder="${esc(tr('phMapDeviceSearch'))}" aria-label="${esc(tr('phMapDeviceSearch'))}">
                <label class="map-opt"><input type="checkbox" id="mpMoveAll"> <span>${esc(tr('mpMoveAll'))}</span></label>
                <div class="map-pop-scroll map-move-list" id="mpMoveList">${own.map(d => `<label class="map-opt"><input type="checkbox" data-mp-move="${esc(d.id)}"> <span>${esc(d.label || d.id)}</span></label>`).join('')}</div>
                <label for="mpMoveTo">${esc(tr('mpMoveTo'))}</label><select id="mpMoveTo">${to.map(([a, t]) => `<option value="${esc(a)}">${esc(t)}</option>`).join('')}${id !== site ? `<option value="">${esc(tr('mpUnassigned'))}</option>` : ''}</select>
                <div class="map-view-actions">${btn('move', 'mpMoveBtn')}</div>`;
        }
    }
    if (admin && id === site) {
        const org = (mpStruct.locations.find(l => 'l:' + l.id === site) || {}).org;
        html += mpCopyHtml(mpStruct.locations.filter(l => l.org === org).map(l => 'l:' + l.id), site);
    }
    box.innerHTML = html || `<p class="map-view-hint">${esc(tr('mpReadOnly'))}</p>`;
}

// "Copy the areas of a location": to the location shown, or to several from
// the organization page. The server previews before it writes.
function mpCopyHtml(sites, target) {
    const esc = escapeHtml, name = id => (mpStruct.locations.find(l => 'l:' + l.id === id) || {}).name || '';
    const has = id => mpStruct.areas.some(a => 'l:' + a.location === id);
    const from = sites.filter(s => s !== target && has(s));
    if (!from.length) return target ? '' : `<h3 class="map-view-h">${esc(tr('mpCopy'))}</h3><p class="map-view-hint">${esc(tr('mpCopyNone'))}</p>`;
    const p = mpCopyPreview;
    if (p) {
        return `<h3 class="map-view-h">${esc(tr('mpCopyPreview', { name: name('l:' + p.source) }))}</h3><ul class="map-copy-list">${p.rows.map(r => `<li><b>${esc(name('l:' + r.location))}</b> ${esc(tr('mpCopyRow', { a: r.areas, d: r.devices, u: r.unassigned }))}</li>`).join('')}</ul>
            <div class="map-view-actions"><button type="button" class="map-tb-btn" data-mp-act="copy-apply">${esc(tr('mpCopyApply'))}</button><button type="button" class="map-tb-btn" data-mp-act="copy-cancel">${esc(tr('btnMapSegCancel'))}</button></div>`;
    }
    const source = from[0];
    return `<h3 class="map-view-h">${esc(tr('mpCopy'))}</h3><p class="map-view-hint">${esc(tr('mpCopyHint'))}</p>
        <label for="mpCopyFrom">${esc(tr('mpCopyFrom'))}</label><select id="mpCopyFrom">${from.map(s => `<option value="${esc(s)}">${esc(name(s))}</option>`).join('')}</select>`
        + (target ? '' : `<div class="map-pop-scroll map-move-list" role="group" aria-label="${esc(tr('mpCopyTo'))}">${sites.map(s => `<label class="map-opt"${s === source ? ' hidden' : ''}><input type="checkbox" data-mp-copy="${esc(s)}"${has(s) ? '' : ' checked'}> <span>${esc(name(s))}</span></label>`).join('')}</div>`)
        + `<div class="map-view-actions"><button type="button" class="map-tb-btn" data-mp-act="copy">${esc(tr('mpCopyBtn'))}</button></div>`;
}

async function mpPost(path, body) {
    const res = await apiFetch('/api/areas' + path, { method: 'POST', body: JSON.stringify(body) });
    if (!res) { showToast(tr('errServerUnreachable'), 'error'); return null; }
    const data = await res.json().catch(() => ({}));
    if (res.ok) return data;
    showToast(typeof data.detail === 'string' ? data.detail : tr('mpStructError'), 'error');
    return null;
}

// Only the structure changed: no need to rebuild the map on the server.
async function mpReload() {
    await mapPagesFetch(mpStructGroup);
    await redrawInteractiveMap();
}

async function mpSubmit(kind) {
    const id = mpBase(mpPage), n = mpTree[id], site = mpPath(id).find(x => mpTree[x].kind === 'location').slice(2);
    const val = i => /** @type {HTMLInputElement} */ (mpEl(i)).value.trim();
    if (kind === 'create') {
        const out = await mpPost('', { location: site, name: val('mpNewName'), kind: val('mpNewKind'), parent: id[0] === 'a' ? id.slice(2) : '' });
        if (!out) return;
        mpOpen.add(id);
        showToast(tr('mpCreated', { name: out.area.name }), 'success');
        await mpReload();
        mpEl('mpNewName')?.focus();
    } else {
        const parent = val('mpParent');
        if (!await mpPost('/update', { id: id.slice(2), name: val('mpName'), kind: val('mpKind'), parent: parent ? parent.slice(2) : '' })) return;
        showToast(tr('mpSaved', { name: n.name }), 'success');
        await mpReload();
    }
}

async function mpAct(act) {
    const id = mpBase(mpPage), n = mpTree[id];
    if (act === 'delete') {
        if (!confirm(tr('mpDeleteAsk', { name: n.name }))) return;
        const up = n.parent;
        if (!await mpPost('/delete', { id: id.slice(2) })) return;
        mpPage = up;
        await loadInteractiveMap();
    } else if (act === 'move') {
        const ids = [...document.querySelectorAll('[data-mp-move]:checked')].map(c => c.getAttribute('data-mp-move'));
        if (!ids.length) { showToast(tr('mpPickDevices'), 'warning'); return; }
        const to = /** @type {HTMLSelectElement} */ (mpEl('mpMoveTo')).value, area = to.slice(2);
        const devices = ids.map(d => ({ tenant: mpNodes.get(d).group, ip: mpNodes.get(d).display_ip || d }));
        if (!await mpPost('/assign', { devices, area })) return;
        ids.forEach(d => { mpNodes.get(d).area = area; });
        showToast(tr('mpMoved', { n: ids.length, name: to ? mpTree[to].name : tr('mpUnassigned') }), 'success');
        await redrawInteractiveMap();
    } else if (act === 'copy') {
        const source = /** @type {HTMLSelectElement} */ (mpEl('mpCopyFrom')).value;
        const targets = n.kind === 'org' ? [...document.querySelectorAll('[data-mp-copy]:checked')].map(c => c.getAttribute('data-mp-copy')).filter(t => t !== source) : [id];
        if (!targets.length) { showToast(tr('mpPickLocations'), 'warning'); return; }
        const body = { source: source.slice(2), targets: targets.map(t => t.slice(2)) };
        const out = await mpPost('/copy', { ...body, apply: false });
        if (!out) return;
        mpCopyPreview = { ...body, rows: out.targets };
        mpRenderStructure();
    } else if (act === 'copy-cancel') {
        mpCopyPreview = null;
        mpRenderStructure();
    } else if (act === 'copy-apply') {
        const { source, targets } = mpCopyPreview;
        if (!await mpPost('/copy', { source, targets, apply: true })) return;
        mpCopyPreview = null;
        showToast(tr('mpCopied', { n: targets.length }), 'success');
        await loadInteractiveMap();
    }
}

// --- Events -------------------------------------------------------------

mpEl('tab-map-interactive')?.addEventListener('click', e => {
    const t = /** @type {Element} */ (e.target).closest('[data-mp-go], [data-mp-dev], [data-mp-twist], [data-mp-side], [data-mp-act]');
    if (!t) return;
    if (t.hasAttribute('data-mp-go')) mpGo(t.getAttribute('data-mp-go'));
    else if (t.hasAttribute('data-mp-dev')) mpGoDevice(t.getAttribute('data-mp-dev'));
    else if (t.hasAttribute('data-mp-side')) mpSetSide(t.getAttribute('data-mp-side'));
    else if (t.hasAttribute('data-mp-act')) mpAct(t.getAttribute('data-mp-act'));
    else {
        const id = t.getAttribute('data-mp-twist');
        if (!mpOpen.delete(id)) mpOpen.add(id);
        mpRenderNav();
        [...document.querySelectorAll('[data-mp-twist]')].find(b => b.getAttribute('data-mp-twist') === id)?.focus();
    }
});
mpEl('mapOverview')?.addEventListener('keydown', e => {
    const g = /** @type {Element} */ (e.target).closest('g[data-mp-go]');
    if (!g || (e.key !== 'Enter' && e.key !== ' ')) return;
    e.preventDefault();
    mpGo(g.getAttribute('data-mp-go'));
});
mpEl('mapStructBody')?.addEventListener('submit', e => {
    e.preventDefault();
    mpSubmit(/** @type {Element} */ (e.target).getAttribute('data-mp-form'));
});
mpEl('mapStructBody')?.addEventListener('input', e => {
    const t = /** @type {HTMLInputElement} */ (e.target);
    const rows = [...document.querySelectorAll('#mpMoveList label')];
    if (t.id === 'mpMoveSearch') {
        const q = t.value.trim().toLowerCase();
        rows.forEach(r => { /** @type {HTMLElement} */ (r).hidden = !r.textContent.toLowerCase().includes(q); });
    } else if (t.id === 'mpMoveAll') {
        // Only what the search leaves on screen: nothing moves unseen.
        rows.forEach(r => { if (!(/** @type {HTMLElement} */ (r).hidden)) r.querySelector('input').checked = t.checked; });
    } else if (t.id === 'mpCopyFrom') {
        document.querySelectorAll('[data-mp-copy]').forEach(c => { c.closest('label').hidden = c.getAttribute('data-mp-copy') === t.value; });
    }
});
mpEl('mapSearch')?.addEventListener('input', () => { if (mpTree[mpRoot]) mpRenderNav(); });
mpEl('mapNavToggle')?.addEventListener('click', () => {
    if (!mpTree[mpRoot]) return;
    mpNavOpen = mpEl('mapNav').hidden;
    mpRenderNav();
    if (mpIsOverview(mpPage)) mpRenderOverview();
});
mpEl('mapOnlyDown')?.addEventListener('change', e => {
    mpOnlyDown = /** @type {HTMLInputElement} */ (e.target).checked;
    redrawInteractiveMap();
});
let mpResizeTimer = null;
window.addEventListener('resize', () => {
    clearTimeout(mpResizeTimer);
    mpResizeTimer = setTimeout(() => {
        if (mpTree[mpRoot] && mpTree[mpPage] && mpEl('mapOverview').offsetParent && mpIsOverview(mpPage)) mpRenderOverview();
    }, 150);
});
