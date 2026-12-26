// static/js/map-pages.js: which page a device belongs to, and what a page
// shows of the cables that leave it. Run on a small synthetic network.
//
//   node tests/js/test_map_pages.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const src = readFileSync(join(root, 'static/js/map-pages.js'), 'utf8');

const el = () => ({ classList: { toggle() {}, contains: () => true }, addEventListener() {}, setAttribute() {}, innerHTML: '', value: '', hidden: false, clientWidth: 1200 });
const app = new Function('els', `
    const document = { getElementById: id => (els[id] ||= els.make()), querySelectorAll: () => [], activeElement: null };
    const window = { addEventListener() {} }, location = { search: '', href: 'http://x/' }, innerWidth = 1400;
    const tr = (k, v) => v ? k + JSON.stringify(v) : k, orgLabel = o => o, escapeHtml = String;
    const globalVersions = {}, scanKey = id => id, mapNodeStatus = n => n.status || 'unknown', currentLang = 'en', isAdminRole = () => true, currentRole = 'admin';
    const topoZoneOwn = () => null, layeredRoots = {}, networkInstance = null;
    ${src}
    return {
        place(struct, data, group, page) { mpStruct = struct; mpPage = page || ''; return mapPagesPlace(data, group); },
        go(page) { mpPage = mpNormal(page); }, graph: mapPageGraph, key: mapPageKey, stat: mpStat, devices: mapPageDevices,
        onlyDown(v) { mpOnlyDown = v; }, get page() { return mpPage; }, get tree() { return mpTree; }, get at() { return mpPlace; }, get root() { return mpRoot; },
        links: () => mpLinks, visio: o => mapOverviewVisio(o), drawio: o => mapOverviewDrawio(o, String),
        overview: () => { mpRenderOverview(); return els.mapOverview.innerHTML; },
    };
`)(Object.assign(Object.create({ make: el }), {}));

const node = (id, extra = {}) => ({ id, label: id, group: 'acme', status: 'online', device_type: 'switch', location: 'hq', ...extra });
const link = (source, target, port = 'Gi1/0/1') => ({ source, target, local_port: port, local_ports: [port], remote_port: 'Gi1/0/48', remote_ports: ['Gi1/0/48'], member_count: 1 });
const struct = {
    locations: [{ id: 'hq', org: 'acme', name: 'HQ', role: 'hq' }, { id: 's1', org: 'acme', name: 'Store 1', role: 'branch' }],
    // A child listed before its parent: the server sorts by name, not by depth.
    areas: [{ id: 'r1', location: 'hq', parent: 'dc', name: 'Rack 1', kind: 'rack' }, { id: 'dc', location: 'hq', parent: '', name: 'Data room', kind: 'department' },
            { id: 'f1', location: 'hq', parent: '', name: 'Floor 1', kind: 'floor' }],
    links: [{ id: 'k', a: 'hq', b: 's1', kind: 'vpn', state: 'down', at: null }],
};
const access = Array.from({ length: 20 }, (_, i) => `acc-${i}`);
const data = {
    nodes: [node('core', { area: 'r1' }), node('fw', { area: 'r1', device_type: 'firewall' }), node('loose'),
            ...access.map((id, i) => node(id, { area: 'f1', status: i ? 'online' : 'offline' })),
            node('store', { location: 's1' }), node('phone', { location: '', status: 'discovered' }),
            node('stray', { location: '', status: 'online' })],
    links: [link('fw', 'core'), ...access.map((id, i) => link('core', id, `Gi1/0/${i + 1}`)), link('acc-1', 'phone'), link('acc-1', 'stray')],
};

// Organization with two locations: its first page is an overview.
assert.equal(app.place(struct, data, 'acme'), true);
assert.equal(app.page, 'o:acme');
assert.equal(app.key(), '', 'the first page keeps the old position key');
assert.equal(app.tree['a:r1'].parent, 'a:dc');
assert.equal(app.at.core, 'a:r1');
assert.equal(app.at.loose, 'l:hq', 'no area: directly in the location');
assert.equal(app.at.phone, 'a:f1', 'a discovered device follows its switch, area included');
assert.equal(app.at.stray, 'l:hq', 'an inventoried one follows it only to the location');
assert.deepEqual(app.stat('l:hq'), { n: 24, down: 1, unknown: 0 }, 'discovered devices are not counted');
const org = app.overview();
assert.match(org, /data-mp-go="l:hq"/);
assert.match(org, /mp-wire is-down/, 'a VPN read as down is drawn as down');
// The state of a location: the ping of its gateway, in a lamp with its words.
assert.ok(!org.includes('mp-lamp'), 'a server that says nothing draws nothing');
struct.locations[0].state = 'up'; struct.locations[1].state = 'unknown';
struct.links.push({ id: 'm', a: 'hq', b: 's1', kind: 'mpls', state: 'up', at: null });
app.place(struct, data, 'acme');
const lamps = app.overview();
assert.match(lamps, /mp-lamp is-up" data-text="mpReach_up"/);
assert.match(lamps, /mp-lamp is-unknown" data-text="mpReach_unknown"/);
assert.match(lamps, /bpKind_vpn ✕</);
assert.match(lamps, /bpKind_mpls ●</);
assert.match(lamps, /mpHintBlind/, 'something is not measured: the page says how to');
struct.links.pop();
app.place(struct, data, 'acme');

// Location page: one block per area, plus the devices with no area.
app.go('l:hq');
const hq = app.overview();
['a:dc', 'a:f1', 'l:hq!', 'l:s1'].forEach(p => assert.match(hq, new RegExp(`data-mp-go="${p}"`), p));
assert.match(hq, /mpCablesMany\{"n":20\}/, 'the cables between two areas are counted once');

// Editable exports: a link ends on its two blocks and keeps its bends.
for (const page of ['o:acme', 'l:hq']) {
    app.go(page);
    const svg = app.overview(), links = app.links();
    assert.ok(links.length, page);
    const ids = [...new Set(links.flatMap(l => [l.a, l.b]))];
    ids.forEach(id => assert.ok(svg.includes(`data-mp-go="${id.replace(/^>/, '')}"`), `${page}: ${id} is a block`));
    const blocks = ids.map(id => {
        const l = links.find(k => k.a === id || k.b === id), [x, y] = l.a === id ? l.pts[0] : l.pts.at(-1);
        return { id, x: x - 50, y: l.a === id ? y - 60 : y, w: 100, h: 60, name: id, lines: [] };
    });
    const o = { blocks, heads: [], links: links.map(l => ({ ...l, color: '#64748B', width: 2 })) };
    const xml = app.drawio(o).join('');
    const cells = new Set([...xml.matchAll(/<mxCell id="([^"]+)"/g)].map(m => m[1]));
    const ends = [...xml.matchAll(/source="([^"]*)" target="([^"]*)"/g)];
    assert.equal(ends.length, links.length);
    ends.forEach(m => assert.ok(cells.has(m[1]) && cells.has(m[2]), `${page}: a link hangs in the air`));
    const v = app.visio(o);
    assert.deepEqual(v.connectors.map(c => c.points), links.map(l => l.pts));
}

// Device page with few remote devices: they show one by one, cables intact.
app.go('a:f1');
assert.equal(app.key(), '|a:f1');
let g = app.graph(data.nodes, data.links);
const ref = g.nodes.find(n => n.is_ref && n.id === 'core');
assert.equal(ref.ref_page, 'a:dc', 'the connector leads to the first page that is not this one');
assert.equal(g.links.filter(l => l.source === 'core').length, 20);
assert.equal(ref.label, 'core');
assert.equal(ref.is_up, true, 'the core is nearer to the firewall: it is the uplink');

// Many remote devices become one connector per page.
app.go('a:r1');
g = app.graph(data.nodes, data.links);
assert.deepEqual(g.nodes.map(n => n.id), ['core', 'fw', 'ref:a:f1']);
assert.equal(g.links.length, 2);
assert.ok(!g.nodes[2].is_up, 'the floor hangs below the rack');
assert.deepEqual(g.links[1].local_ports, [], 'twenty cables: no port name stands for all');
assert.deepEqual(data.links[1].local_ports, ['Gi1/0/1'], 'the payload is not modified');

// Everything below a page, and only what does not answer.
app.go('l:hq*');
assert.equal(app.devices().size, 25);
app.onlyDown(true);
assert.deepEqual(app.graph(data.nodes, data.links).nodes.filter(n => !n.is_ref).map(n => n.id), ['acc-0']);
app.onlyDown(false);

// Unknown page, or one that no longer exists: the first page.
app.go('a:gone');
assert.equal(app.page, 'o:acme');

// One location, no areas: the map of before, one page of devices.
const one = { locations: [struct.locations[0]], areas: [], links: [] };
assert.equal(app.place(one, { nodes: [node('core'), node('lost', { location: '' })], links: [] }, 'acme'), false);
assert.equal(app.root, 'l:hq');
assert.equal(app.key(), '');
assert.equal(app.devices().size, 2, 'with one location, a device without it belongs there');
// No location at all.
assert.equal(app.place({ locations: [], areas: [], links: [] }, { nodes: [node('core', { location: '' })], links: [] }, 'acme'), false);
assert.equal(app.devices().size, 1);
// All organizations: one with a single location shows as that location.
assert.equal(app.place(struct, data, 'all'), true);
assert.deepEqual(app.tree.all.kids, ['o:acme']);
console.log('map pages: ok');
