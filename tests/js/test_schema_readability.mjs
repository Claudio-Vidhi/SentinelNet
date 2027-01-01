// Schema view readability helpers in static/js/topology.js: focus dimming,
// port-label mode, zigzag rows and grouped core-pair uplinks.
//
//   node tests/js/test_schema_readability.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const src = readFileSync(join(root, 'static/js/topology.js'), 'utf8');

function extract(marker) {
    const start = src.indexOf(marker);
    assert.ok(start > 0, `${marker} not found in topology.js`);
    let depth = 0;
    for (let j = src.indexOf('{', start); j < src.length; j++) {
        if (src[j] === '{') depth++;
        else if (src[j] === '}' && --depth === 0) return src.slice(start, j + 1);
    }
    throw new Error(`unbalanced braces after ${marker}`);
}

const { schemaDimmed, schemaNeighbors, schemaPortLabelVisible, zigzagRow, schemaUplinkGroups } = new Function(
    [extract('function schemaDimmed('), extract('function schemaNeighbors('),
     extract('function schemaPortLabelVisible('), extract('function zigzagRow('),
     extract('function schemaUplinkGroups(')].join('\n')
    + '\nreturn { schemaDimmed, schemaNeighbors, schemaPortLabelVisible, zigzagRow, schemaUplinkGroups };')();

const b = (from, to, extra = {}) => ({ from, to, members: [{ local: 'Gi1/0/49', remote: 'Gi1/0/1' }], type: 'link', ...extra });

// --- Task 1: focus -------------------------------------------------------
// no focus, no hover: nothing dims
assert.equal(schemaDimmed(b('core-01', 'access-01'), 'k1', null, null), false);
// focus dims cables not touching it
assert.equal(schemaDimmed(b('core-01', 'access-01'), 'k1', null, 'access-02'), true);
assert.equal(schemaDimmed(b('core-01', 'access-02'), 'k2', null, 'access-02'), false);
// hover beats focus
assert.equal(schemaDimmed(b('core-01', 'access-02'), 'k2', 'k1', 'access-02'), true);
assert.equal(schemaDimmed(b('core-01', 'access-01'), 'k1', 'k1', 'access-02'), false);
// grouped bundle: ends decide
assert.equal(schemaDimmed(b('__pair:core-01|core-02', 'access-01', { ends: ['core-01', 'core-02', 'access-01'] }), 'k3', null, 'core-02'), false);
// isolated node
assert.deepEqual([...schemaNeighbors([b('core-01', 'access-01')], 'switch-09')], ['switch-09']);
assert.deepEqual([...schemaNeighbors([b('core-01', 'access-01'), b('core-02', 'access-01')], 'access-01')].sort(),
                 ['access-01', 'core-01', 'core-02']);

// --- Task 2: port labels -------------------------------------------------
const L = b('core-01', 'access-01');
assert.equal(schemaPortLabelVisible('all', L, null), true);
assert.equal(schemaPortLabelVisible('none', L, 'core-01'), false);
assert.equal(schemaPortLabelVisible('focus', L, null), false);
assert.equal(schemaPortLabelVisible('focus', L, 'access-01'), true);
assert.equal(schemaPortLabelVisible('focus', L, 'access-02'), false);
assert.equal(schemaPortLabelVisible('bogus', L, null), true);   // unknown stored value = today's look

// --- Task 3: zigzag ------------------------------------------------------
const r = zigzagRow([100, 100, 100, 100], 70);
assert.deepEqual(r.map(p => p.sub), [0, 1, 0, 1]);
// same sub-row neighbours never closer than width + gap
assert.ok(r[2].x - r[0].x >= 100 + 70);
// wide box keeps drops in gaps: every lower centre is >= maxW/2 + gap/2 from every upper centre
{
    const w = [80, 260, 80, 80, 80], z = zigzagRow(w, 70);
    for (const lo of z.filter(p => p.sub === 1)) for (const up of z.filter(p => p.sub === 0))
        assert.ok(Math.abs(lo.x - up.x) >= 260 / 2 + 70 / 2 - 0.001);
    assert.ok(z[0].x - w[0] / 2 >= 0, 'starts at the row left edge');
}

// --- Task 4: grouped uplinks ----------------------------------------------
const boxes = {
    'core-01': [0, 180, 0], 'core-02': [220, 400, 0],
    'access-01': [0, 100, 1], 'access-02': [150, 250, 1], 'access-03': [300, 400, 1], 'access-04': [450, 550, 1],
};
const mkBox = extra => id => { const v = { ...boxes, ...extra }[id]; return v ? { left: v[0], right: v[1], top: v[2] * 200, bottom: v[2] * 200 + 60 } : null; };
const levelOf = id => ({ ...boxes, 'switch-09': [0, 0, 0] })[id][2];
const ids = Object.keys(boxes);
const bundles = [
    b('core-01', 'core-02', { type: 'pc' }),
    b('core-01', 'access-01'), b('core-02', 'access-01', { type: 'pc' }),
    b('core-01', 'access-02'), b('access-02', 'core-02'),
    b('core-01', 'access-03'), b('core-02', 'access-03'),
    b('core-01', 'access-04'),
];
const g = schemaUplinkGroups(bundles, ids, levelOf, mkBox({}), []);
assert.deepEqual(g.map(x => x.target), ['access-01', 'access-02', 'access-03']);
assert.deepEqual(g[0].pair, ['core-01', 'core-02']);
assert.equal(g[0].id, '__pair:core-01|core-02');
assert.equal(g[0].parts.length, 2);
// no link, no pair
const unlinked = bundles.filter(x => !(x.from === 'core-01' && x.to === 'core-02'));
assert.deepEqual(schemaUplinkGroups(unlinked, ids, levelOf, mkBox({}), []), []);
// ...unless the user named the two cores in the Core menu
assert.equal(schemaUplinkGroups(unlinked, ids, levelOf, mkBox({}), [['core-02', 'core-01']]).length, 3);
// one shared child, no pair
const onlyAccess01 = bundles.filter(x => ![x.from, x.to].some(e => e === 'access-02' || e === 'access-03'));
assert.deepEqual(schemaUplinkGroups(onlyAccess01, ids, levelOf, mkBox({}), []), []);
// a box between them, no pair
assert.deepEqual(schemaUplinkGroups(bundles, [...ids, 'switch-09'], levelOf, mkBox({ 'switch-09': [170, 230, 0] }), []), []);
// not on the same row height, no pair
assert.deepEqual(schemaUplinkGroups(bundles, ids, levelOf, id => {
    const bx = mkBox({})(id); return id === 'core-02' ? { ...bx, top: 100, bottom: 160 } : bx;
}, []), []);

// a cable is grouped once: dual core over a dual distribution pair, full mesh
{
    const bx = { c1: [0, 180, 0], c2: [220, 400, 0], d1: [0, 180, 1], d2: [220, 400, 1] };
    const box = id => ({ left: bx[id][0], right: bx[id][1], top: bx[id][2] * 200, bottom: bx[id][2] * 200 + 60 });
    const lvl = id => bx[id][2];
    const mesh = [b('c1', 'c2', { type: 'pc' }), b('d1', 'd2', { type: 'peer' }),
                  b('c1', 'd1'), b('c1', 'd2'), b('c2', 'd1'), b('c2', 'd2')];
    const gs = schemaUplinkGroups(mesh, Object.keys(bx), lvl, box, []);
    const parts = gs.flatMap(x => x.parts);
    assert.equal(parts.length, new Set(parts).size, 'no bundle in two groups');
    assert.equal(gs.length, 2);
}
// applySchemaFocus keeps the offline dimming
{
    const nodes = [{ id: 'core-01', opacity: 1 }, { id: 'access-01', opacity: 0.45 }, { id: 'access-02', opacity: 0.45 }];
    const ds = { getIds: () => nodes.map(n => n.id), get: id => nodes.find(n => n.id === id),
                 update: list => list.forEach(u => Object.assign(nodes.find(n => n.id === u.id), u)) };
    const focus = new Function('networkInstance', 'minimalOverlayData', `
        ${extract('function schemaNeighbors(')}
        ${extract('function schemaNodeOpacity(')}
        let schemaFocusId = null;
        ${extract('function applySchemaFocus(')}
        return applySchemaFocus;`)({ body: { data: { nodes: ds } }, redraw() {} }, { bundles: [b('core-01', 'access-01')] });
    focus('core-01');
    assert.deepEqual(nodes.map(n => n.opacity), [1, 0.45, 0.35]);
    focus(null);
    assert.deepEqual(nodes.map(n => n.opacity), [1, 0.45, 0.45], 'offline stays dim after focus clears');
}

// --- Overlay smoke run: grouping + label mode + focus, through the real
// drawMinimalOverlay with vis.js and the canvas stubbed out.
{
    const pos = { 'core-01': [90, 30], 'core-02': [310, 30], 'access-01': [50, 230], 'access-02': [200, 230], 'access-03': [350, 230] };
    const W = { 'core-01': 180, 'core-02': 180 };
    const lv = id => id.startsWith('core') ? 0 : 1;
    const net = {
        getPosition: id => ({ x: pos[id][0], y: pos[id][1] }),
        getBoundingBox: id => { const [x, y] = pos[id], w = W[id] || 100; return { left: x - w / 2, right: x + w / 2, top: y - 30, bottom: y + 30 }; },
        body: { data: { nodes: { getIds: () => Object.keys(pos), get: id => pos[id] ? { id, schemaLevel: lv(id), nodeDataVal: { device_type: id.startsWith('ap-') ? 'ap' : 'switch' } } : null, update() {} } } },
    };
    const mk = (from, to, type = 'link') => ({ from, to, type, members: [{ local: 'Gi1/0/49', remote: 'Gi1/0/1' }], label: type === 'pc' ? 'Po1' : '' });
    const bundles0 = [mk('core-01', 'core-02', 'pc'), ...['access-01', 'access-02', 'access-03'].flatMap(a => [mk('core-01', a), mk('core-02', a)])];
    const run = (prefs, focus, sink) => {
        const texts = [], strokes = [], tagBoxes = [], lines = [];   // strokes: one 5px terminal square per cable end
        const ctx = new Proxy({}, { get: (t, k) => k in t ? t[k]
            : k === 'measureText' ? s => ({ width: String(s).length * 5 })
            : k === 'fillText' ? s => texts.push({ s, a: t.globalAlpha ?? 1 })
            : k === 'fillRect' ? (x, y, w) => (w === 5 ? strokes : tagBoxes).push(t.globalAlpha ?? 1)
            : k === 'moveTo' ? (x, y) => lines.push({ x, y, w: t.lineWidth })
            : k === 'save' ? () => stack.push(t.globalAlpha) : k === 'restore' ? () => { t.globalAlpha = stack.pop(); }
            : () => {} });
        const stack = [];
        const body = [extract('function drawMinimalOverlay('), extract('function schemaDimmed('), extract('function schemaNeighbors('),
            extract('function schemaPortLabelVisible('), extract('function schemaUplinkGroups('), extract('function schemaPortLabelMode('),
            extract('function pcEndTags('), extract('function schemaApMode('), extract('function schemaLeafColumns(')].join('\n');
        new Function('networkInstance', 'prefs', 'schemaFocusId', 'ctx', 'bundles', 'sink', `
            const MINIMAL_MAP_STYLE = { edge: { group: {} } }, GROUPABLE_TYPES = ['ap'];
            const initPillInteraction = () => {}, customStyleForEdge = () => null, linkColor = () => '#888888', hexToRgba = () => 'rgba(0,0,0,.1)'; const cableStyle = () => null, accessPort = () => false, fillPortText = (c, t, x, y) => c.fillText(t, x, y);
            const visioColor = c => ({ hex: c }), routeMemo = {}, pillKey = b => b.from + '~' + b.to + '~' + (b.pcTag || '');
            const pillAdj = () => ({ dx: 0, dy: 0, scale: 1 }), labelAdj = () => ({ dx: 0, dy: 0 });
            const schemaPref = (k, f) => k in prefs ? prefs[k] : f, rootsOf = () => ({}), schemaLadderActive = () => null;
            let visioConnectorSink = sink, hoverBundleKey = null, layeredGroup = 'all';
            const segFindingOpen = () => false;
            let pillHitboxes = [], labelHitboxes = [], edgeHitSegs = [];
            ${body}
            drawMinimalOverlay(ctx, bundles, []);`)(net, prefs, focus, ctx, bundles0, sink || null);
        return { texts, strokes, tagBoxes, lines };
    };
    const plain = run({}, null);
    assert.equal(plain.strokes.length / 2, 7, 'one cable per bundle');
    assert.ok(plain.texts.some(t => t.s === 'Gi1/0/49'), 'labels drawn by default');
    const grouped = run({ schemaGroupUplinks: '1', schemaPortLabels: 'none' }, null);
    assert.equal(grouped.strokes.length / 2, 4, 'core link + one grouped cable per access');
    assert.equal(grouped.texts.filter(t => t.s === '×2').length, 3);
    assert.equal(grouped.tagBoxes.length, 3, '×2 sits on a white tag');
    // the two cores are joined by a bar at their bottom: the grouped cables hang from it
    assert.ok(grouped.lines.some(l => l.w === 4 && l.y === 60), 'pair bar under the cores');
    assert.ok(!plain.lines.some(l => l.w === 4), 'no bar without grouping');
    assert.ok(!grouped.texts.some(t => t.s === 'Gi1/0/49'), 'no port labels');
    // Column mode: each AP of access-03 has its own cable from the switch edge, not a routed one.
    Object.assign(pos, { 'ap-03-01': [380, 330], 'ap-03-02': [380, 380] });
    const keep = bundles0.slice();
    bundles0.push(mk('access-03', 'ap-03-01'), mk('access-03', 'ap-03-02'));
    const routed = run({}, null), spined = run({ schemaApMode: 'column' }, null);
    bundles0.splice(0, bundles0.length, ...keep);
    delete pos['ap-03-01']; delete pos['ap-03-02'];
    assert.equal(routed.strokes.length / 2, 9);
    assert.equal(spined.strokes.length, 7 * 2 + 2 * 2, '7 routed cables + a square at both ends of each AP cable');
    assert.equal(spined.texts.filter(t => t.s === 'Gi1/0/49').length, 9, 'AP port names on the switch');
    const focused = run({ schemaPortLabels: 'focus' }, 'access-02');
    assert.equal(focused.strokes.filter(a => a === 1).length / 2, 2, 'only the focus cables stay full');
    assert.equal(focused.texts.filter(t => t.s === 'Gi1/0/49').length, 2, 'labels only on the focus cables');
    // The Visio export keeps full detail: every real cable, glued to real boxes, every port name.
    const sink = [];
    const exp = run({ schemaGroupUplinks: '1', schemaPortLabels: 'none' }, 'access-02', sink);
    assert.equal(sink.length, 7);
    assert.ok(sink.every(c => !String(c.from).startsWith('__pair:')));
    assert.equal(exp.texts.filter(t => t.s === 'Gi1/0/49').length, 7);
}

// --- Tidy smoke run: ten access switches under one core wrap in two sub-rows.
{
    const ids = ['core-01', ...Array.from({ length: 10 }, (_, i) => `access-${String(i + 1).padStart(2, '0')}`)];
    const tidy = wrap => {
        const moved = {};
        const nodes = ids.map(id => ({ id, schemaLevel: id === 'core-01' ? 0 : 1 }));
        const ds = { forEach: f => nodes.forEach(f), get: id => nodes.find(n => n.id === id) };
        const net = { body: { data: { nodes: ds } }, getBoundingBox: () => ({ left: 0, right: 100, top: 0, bottom: 60 }),
                      moveNode: (id, x, y) => { moved[id] = { x, y }; }, fit() {} };
        const bundles = ids.slice(1).map(a => ({ from: 'core-01', to: a, members: [{}] }));
        new Function('networkInstance', 'minimalOverlayData', 'prefs', `
            const topoZone = () => ({ key: 'z' }), saveSchemaPositions = () => {}, setTimeout = () => {};
            const schemaPref = (k, f) => k in prefs ? prefs[k] : f, schemaWraps = () => prefs.schemaWrap === '1', schemaLadderActive = () => null;
            const SCHEMA_GAP = 70, SCHEMA_WRAP_MIN = 8;
            const GROUPABLE_TYPES = ['ap'];
            ${extract('function zigzagRow(')}
            ${extract('function schemaLeafColumns(')}
            ${extract('function schemaApMode(')}
            ${extract('function packSchemaRows(')}
            packSchemaRows();`)(net, { bundles }, { schemaWrap: wrap ? '1' : '0' });
        const acc = ids.slice(1).map(id => moved[id]);
        return { ys: new Set(acc.map(p => p.y)).size, width: Math.max(...acc.map(p => p.x)) - Math.min(...acc.map(p => p.x)), core: moved['core-01'], acc };
    };
    // packSchemaRows reads the AI order from the module scope; null = no AI layout.
    globalThis.schemaAiOrder = null;
    const flat = tidy(false), wrapped = tidy(true);
    assert.equal(flat.ys, 1);
    assert.equal(wrapped.ys, 2, 'two sub-rows');
    assert.ok(wrapped.width < flat.width * 0.6, `about half as wide: ${wrapped.width} vs ${flat.width}`);
    const mid = wrapped.acc.reduce((t, p) => t + p.x, 0) / wrapped.acc.length;
    assert.ok(Math.abs(mid - wrapped.core.x) < 1, 'block centred under the core');
    // An AI layout fixes the order inside the row: reversed in, reversed out.
    globalThis.schemaAiOrder = Object.fromEntries(ids.slice(1).reverse().map((id, i) => [id, i]));
    const ai = tidy(false);
    globalThis.schemaAiOrder = null;
    const xs = ai.acc.map(p => p.x);
    assert.ok(xs.every((x, i) => i === 0 || x < xs[i - 1]), 'AI order kept, right to left');
    // ...but a row of small leaf boxes (APs) is not wrapped
    const leafRow = (() => {
        const moved = {};
        const nodes = ids.map(id => ({ id, schemaLevel: id === 'core-01' ? 0 : 1, _compact: id !== 'core-01' }));
        const ds = { forEach: f => nodes.forEach(f), get: id => nodes.find(n => n.id === id) };
        const net = { body: { data: { nodes: ds } }, getBoundingBox: () => ({ left: 0, right: 100, top: 0, bottom: 60 }),
                      moveNode: (id, x, y) => { moved[id] = { x, y }; }, fit() {} };
        new Function('networkInstance', 'minimalOverlayData', 'prefs', `
            const topoZone = () => ({ key: 'z' }), saveSchemaPositions = () => {}, setTimeout = () => {};
            const schemaPref = (k, f) => k in prefs ? prefs[k] : f, schemaWraps = () => prefs.schemaWrap === '1', schemaLadderActive = () => null;
            const SCHEMA_GAP = 70, SCHEMA_WRAP_MIN = 8, GROUPABLE_TYPES = ['ap'];
            ${extract('function zigzagRow(')}
            ${extract('function schemaLeafColumns(')}
            ${extract('function schemaApMode(')}
            ${extract('function packSchemaRows(')}
            packSchemaRows();`)(net, { bundles: ids.slice(1).map(a => ({ from: 'core-01', to: a, members: [{}] })) }, { schemaWrap: '1' });
        return new Set(ids.slice(1).map(id => moved[id].y)).size;
    })();
    assert.equal(leafRow, 1, 'AP row not zigzagged');
}

// --- draw.io export: click a box (or a cable) to light its cables up, click again to turn them off.
{
    const pos = { 'core-01': { x: 0, y: 0 }, 'access-01': { x: -100, y: 200 }, 'access-02': { x: 100, y: 200 } };
    const nodes = Object.keys(pos).map(id => ({ id, nodeDataVal: { id, label: id, device_type: 'switch', status: 'online' } }));
    const lnk = (a, c) => ({ from: a, to: c, lnk: { local_port: 'GigabitEthernet1/0/49', remote_port: 'GigabitEthernet1/0/1' } });
    const net = { getPositions: () => pos, getBoundingBox: id => ({ left: pos[id].x - 50, right: pos[id].x + 50, top: pos[id].y - 30, bottom: pos[id].y + 30 }),
                  body: { data: { nodes: { forEach: f => nodes.forEach(f), get: id => nodes.find(n => n.id === id) },
                                  edges: { get: () => [lnk('core-01', 'access-01'), lnk('core-01', 'access-02')] } } } };
    let xml = '';
    new Function('networkInstance', 'capture', `
        const topoZone = () => ({ key: 'z', label: 'tenant-a' }), shortIface = s => s.replace('GigabitEthernet', 'Gi');
        const pcEnds = () => ({}), PC_COPPER = '#B45309', lastMapGroup = 'tenant-a', mapPageTitle = () => '', uiAlert = () => {}, tr = k => k;
        const Blob = function (parts) { capture(parts.join('')); };
        const URL = { createObjectURL: () => 'blob:x', revokeObjectURL() {} };
        const document = { createElement: () => ({ click() {} }), getElementById: () => null };
        const getMapView = () => 'minimal', mapOverviewOn = () => false, layeredBends = () => [];
        ${extract('function mapExportName(')}
        ${extract('function saveDrawio(')}
        ${extract('function drawioSide(')}
        ${extract('function drawioAnchors(')}
        const TB_SIZE = {}, tbCfg = { style: 'none' };
        ${extract('function exportDrawioMap(')}
        exportDrawioMap();`)(net, x => { xml = x; });
    const attr = (tag, name) => (tag.match(new RegExp(name + '="([^"]*)"')) || [])[1];
    const unesc = v => v.replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    const objs = [...xml.matchAll(/<UserObject [^>]*>/g)].map(m => m[0]);
    const edges = [...xml.matchAll(/<UserObject [^>]*>\s*<mxCell [^>]*edge="1"[^>]*>/g)].map(m => m[0]);
    assert.equal(edges.length, 2, 'every cable is a tagged object');
    const boxOf = id => objs.find(o => unesc(attr(o, 'label') || '').includes(`<b>${id}</b>`));
    const tagOf = id => attr(boxOf(id), 'id');
    for (const e of edges) {
        assert.ok(attr(e, 'tags').split(' ').includes('sn-cable'));
        assert.match(unesc(attr(e, 'tooltip')), /^core-01 Gi1\/0\/49 ⇄ access-0[12] Gi1\/0\/1$/, 'hover names both ends');
    }
    const act = o => JSON.parse(unesc(attr(o, 'link')).replace('data:action/json,', '')).actions;
    // access-01: shows its cable and toggles colour, width and animation, so the same click turns it off
    const a1 = act(boxOf('access-01')), t1 = tagOf('access-01');
    assert.deepEqual(a1[0], { show: { tags: [t1] } });
    assert.deepEqual(a1[1], { toggleStyle: { tags: [`${t1}-link`], key: 'strokeColor', value: '#F97316', defaultValue: '#94A3B8' } });
    assert.ok(a1.some(x => x.toggleStyle && x.toggleStyle.key === 'flowAnimation' && x.toggleStyle.tags[0] === t1));
    assert.deepEqual(a1.at(-1).highlight.cells, [tagOf('core-01')], 'the card at the other end flashes');
    assert.ok(!a1.some(x => x.hide), 'selections add up: nothing else is hidden');
    const own = edges.filter(e => attr(e, 'tags').split(' ').includes(`${t1}-link`));
    assert.equal(own.length, 1);
    assert.equal(edges.filter(e => attr(e, 'tags').split(' ').includes(tagOf('core-01'))).length, 2);
    // a cable toggles itself
    const e0 = act(edges[0]);
    assert.deepEqual(e0[0], { show: { tags: [attr(edges[0], 'id')] } });
    // the site container brings every cable back to its own colour, still
    const site = objs.find(o => attr(o, 'label') === 'TENANT-A');
    const r = act(site);
    assert.deepEqual(r[0], { show: { tags: ['sn-cable'] } });
    assert.deepEqual(r.at(-1), { style: { tags: ['sn-cable'], key: 'flowAnimation', value: '0' } });
    assert.ok(objs.some(o => attr(o, 'label') === 'drawioHideAll'), 'hide-all button');
    // the two cables leave core-01 from two different points on its bottom side
    const exits = edges.map(e => xml.slice(xml.indexOf(e) + e.length - 400, xml.indexOf(e) + e.length).match(/exitX=([\d.]+);exitY=([\d.]+)/).slice(1).join(','));
    assert.equal(new Set(exits).size, 2, 'no shared exit point');
    exits.forEach(x => assert.match(x, /,1$/, 'bottom side'));
    // port names: plain centred text, the far end's above the top of access-0x
    const labels = [...xml.matchAll(/<mxCell [^>]*value="Gi1\/0\/1"[^>]*>.*?<mxPoint x="([-\d.]+)" y="([-\d.]+)"/g)];
    assert.equal(labels.length, 2);
    labels.forEach(m => { assert.match(m[0], /html=0;.*align=center/); assert.ok(+m[2] <= -18, 'above the card, not on it'); });
}

// --- draw.io export: same row with a card in between, the cable goes under it, not across.
{
    const pos = { 'core-01': { x: 0, y: 0 }, 'core-02': { x: 200, y: 0 }, 'wlc-01': { x: 400, y: 0 } };
    const nodes = Object.keys(pos).map(id => ({ id, nodeDataVal: { id, label: id, device_type: 'switch', status: 'online' } }));
    const net = { getPositions: () => pos, getBoundingBox: id => ({ left: pos[id].x - 50, right: pos[id].x + 50, top: pos[id].y - 30, bottom: pos[id].y + 30 }),
                  body: { data: { nodes: { forEach: f => nodes.forEach(f), get: id => nodes.find(n => n.id === id) },
                                  edges: { get: () => [{ from: 'core-01', to: 'wlc-01', lnk: { local_port: 'Te1/0/10', remote_port: 'Te0/0/0' } },
                                                       { from: 'core-01', to: 'core-02', lnk: { local_port: 'Te1/0/9', remote_port: 'Te1/0/9' } }] } } } };
    let xml = '';
    new Function('networkInstance', 'capture', `
        const topoZone = () => ({ key: 'z', label: 'tenant-a' }), shortIface = s => s;
        const pcEnds = () => ({}), PC_COPPER = '#B45309', lastMapGroup = 'tenant-a', mapPageTitle = () => '', uiAlert = () => {}, tr = k => k;
        const Blob = function (parts) { capture(parts.join('')); };
        const URL = { createObjectURL: () => 'blob:x', revokeObjectURL() {} };
        const document = { createElement: () => ({ click() {} }), getElementById: () => null };
        const getMapView = () => 'minimal', mapOverviewOn = () => false, layeredBends = () => [];
        ${extract('function mapExportName(')}
        ${extract('function drawioSide(')}
        ${extract('function drawioAnchors(')}
        const TB_SIZE = {}, tbCfg = { style: 'none' };
        ${extract('function saveDrawio(')}
        ${extract('function exportDrawioMap(')}
        exportDrawioMap();`)(net, x => { xml = x; });
    const glue = [...xml.matchAll(/exitX=([\d.]+);exitY=([\d.]+);exitPerimeter=0;entryX=([\d.]+);entryY=([\d.]+)/g)].map(m => m.slice(1).map(Number));
    assert.equal(glue.length, 2);
    assert.equal(glue[0][1], 1, 'blocked: leaves from the bottom');
    assert.equal(glue[0][3], 1, 'blocked: enters from the bottom');
    assert.deepEqual([glue[1][0], glue[1][2]], [1, 0], 'neighbours: side to side');
}

// --- Export file names follow the tenant shown in the selector.
{
    const name = (text, value, view) => new Function('document', 'getMapView', 'lastMapGroup', `
        const mapPageTitle = () => '', mapOverviewOn = () => false;
        ${extract('function mapExportName(')}
        return mapExportName('drawio');`)(
        { getElementById: () => ({ selectedOptions: [{ text, value }] }) }, () => view, 'fallback');
    const day = new Date().toISOString().slice(0, 10);
    assert.equal(name('Sede Città / Nord', 'grp-1', 'layered'), `sentinelnet-sede-citta-nord-hierarchy-${day}.drawio`);
    assert.equal(name('tenant-a', 'tenant-a', 'minimal'), `sentinelnet-tenant-a-schema-${day}.drawio`);
    // the placeholder (no value) does not name the file
    assert.equal(name('-- Seleziona --', '', 'minimal'), `sentinelnet-fallback-schema-${day}.drawio`);
}

// --- draw.io anchors: facing cards get a straight cable, crowded sides spread.
{
    const { drawioAnchors } = new Function(extract('function drawioSide(') + extract('function drawioAnchors(') + '\nreturn { drawioAnchors };')();
    const bx = (x, y, w, h) => ({ left: x, right: x + w, top: y, bottom: y + h });
    const sw = bx(0, 0, 240, 260), aps = [0, 1, 2, 3].map(k => bx(330, 10 + k * 50, 138, 42));
    const out = drawioAnchors(aps.flatMap((a, k) => [{ key: k + 's', meId: 'sw', me: sw, other: a }, { key: k + 't', meId: 'ap' + k, me: a, other: sw }]));
    aps.forEach((a, k) => {
        assert.equal(out[k + 's'].side, 'R'); assert.equal(out[k + 't'].side, 'L');
        // same height on both cards: straight
        assert.equal(Math.round(out[k + 's'].y * 260), Math.round(out[k + 't'].y * 42 + a.top));
    });
    // three cables to cards far below the same narrow side: spread, in order, distinct
    const far = [0, 1, 2].map(k => bx(-600 + k * 600, 600, 100, 60));
    const o2 = drawioAnchors(far.map((f, k) => ({ key: 'f' + k, meId: 'sw', me: sw, other: f })));
    assert.deepEqual([0, 1, 2].map(k => o2['f' + k].side), ['B', 'B', 'B']);
    assert.ok(o2.f0.x < o2.f1.x && o2.f1.x < o2.f2.x);
}

// --- Access points in a column: leaves stacked under their switch.
{
    const { schemaLeafColumns } = new Function(extract('function schemaLeafColumns(') + '\nreturn { schemaLeafColumns };')();
    const type = id => id.startsWith('ap-') ? 'ap' : 'switch';
    const L = [b('core-01', 'access-01'), b('core-01', 'access-02'),
               b('access-01', 'ap-01-02'), b('ap-01-01', 'access-01'), b('access-02', 'ap-02-01'),
               b('access-02', 'switch-09'), b('ap-09-01', 'access-01'), b('ap-09-01', 'access-02')];
    const cols = schemaLeafColumns(L, type, ['ap']);
    // only single-homed APs; a switch below is not a leaf; sorted by id
    assert.deepEqual(cols, { 'access-01': ['ap-01-01', 'ap-01-02'], 'access-02': ['ap-02-01'] });

    // tidy: the column stands beside its switch (nothing hangs below it, where the
    // switch's own cables leave), the switch grows as tall as the column, and the
    // neighbour switch is pushed clear of it.
    const ids = ['core-01', 'access-01', 'access-02', 'ap-01-01', 'ap-01-02', 'ap-01-03', 'ap-01-04'];
    const lvl = id => id === 'core-01' ? 0 : id.startsWith('access') ? 1 : 2;
    const nodes = ids.map(id => ({ id, schemaLevel: lvl(id), nodeDataVal: { device_type: type(id) } }));
    const moved = {}, updates = [];
    const W = id => id.startsWith('ap-') ? 140 : 100;
    const net = { body: { data: { nodes: { forEach: f => nodes.forEach(f), get: id => nodes.find(n => n.id === id), update: l => updates.push(...l) } } },
                  getBoundingBox: id => ({ left: 0, right: W(id), top: 0, bottom: 40 }),
                  moveNode: (id, x, y) => { moved[id] = { x, y }; }, fit() {} };
    const bundles = [b('core-01', 'access-01'), b('core-01', 'access-02'),
                     ...ids.filter(i => i.startsWith('ap-')).map(a => b('access-01', a))];
    new Function('networkInstance', 'minimalOverlayData', 'prefs', `
        const topoZone = () => ({ key: 'z' }), saveSchemaPositions = () => {}, setTimeout = () => {};
        const schemaPref = (k, f) => k in prefs ? prefs[k] : f, schemaWraps = () => prefs.schemaWrap === '1', schemaLadderActive = () => null;
        const SCHEMA_GAP = 70, SCHEMA_WRAP_MIN = 8, GROUPABLE_TYPES = ['ap', 'phone', 'camera', 'pc', 'server'];
        const COL_GAP = 6, COL_SIDE = 10, BRANCH = 50;
        ${extract('function schemaColumnsNow(')}
        ${extract('function zigzagRow(')}
        ${extract('function schemaLeafColumns(')}
        ${extract('function schemaApMode(')}
        ${extract('function packSchemaRows(')}
        packSchemaRows();`)(net, { bundles }, { schemaApMode: 'column' });
    const aps = ids.filter(i => i.startsWith('ap-')).map(i => moved[i]);
    const sw = moved['access-01'], a2 = moved['access-02'];
    const grown = updates.find(u => u.id === 'access-01');
    assert.ok(grown, 'switch grows to its column');
    const H = grown.heightConstraint.minimum, swTop = sw.y - H / 2;
    assert.equal(new Set(aps.map(p => p.x)).size, 1, 'one column');
    for (let k = 1; k < aps.length; k++) assert.ok(aps[k].y - aps[k - 1].y >= 40 + 6, 'stacked, no overlap');
    assert.ok(aps[0].x - 70 >= sw.x + 50 + 40, 'beside the switch, room for the port names');
    assert.equal(aps[0].y - 20, swTop, 'first AP level with the switch top');
    assert.ok(aps[aps.length - 1].y + 20 <= swTop + H, 'nothing below the switch');
    assert.ok(a2.x - 50 >= aps[0].x + 70 + 16, 'neighbour clear of the column');
    assert.equal(a2.y - 20, swTop, 'neighbour on the same row');
    // "One box each": small AP boxes side by side sit close together, not a full switch gap apart.
    nodes.forEach(n => { if (n.id.startsWith('ap-')) n._compact = true; });
    new Function('networkInstance', 'minimalOverlayData', 'prefs', `
        const topoZone = () => ({ key: 'z' }), saveSchemaPositions = () => {}, setTimeout = () => {};
        const schemaPref = (k, f) => k in prefs ? prefs[k] : f, schemaWraps = () => prefs.schemaWrap === '1', schemaLadderActive = () => null;
        const SCHEMA_GAP = 70, SCHEMA_WRAP_MIN = 8, GROUPABLE_TYPES = ['ap'];
        ${extract('function zigzagRow(')}
        ${extract('function schemaLeafColumns(')}
        ${extract('function schemaApMode(')}
        ${extract('function packSchemaRows(')}
        packSchemaRows();`)(net, { bundles }, { schemaApMode: 'each' });
    const row = ids.filter(i => i.startsWith('ap-')).map(i => moved[i].x).sort((p, q) => p - q);
    for (let k = 1; k < row.length; k++) assert.equal(row[k] - row[k - 1], 140 + 16, 'leaf gap');
}

// --- Compact leaves: single-homed APs (and phones, cameras...) get a small box.
{
    const { schemaCompactLeaves } = new Function(extract('function schemaCompactLeaves(') + '\nreturn { schemaCompactLeaves };')();
    const nodes = [{ id: 'access-01', device_type: 'switch' }, { id: 'ap-01', device_type: 'ap' },
                   { id: 'ap-02', device_type: 'ap' }, { id: 'grp:access-01:ap', device_type: 'ap', is_group: true },
                   { id: 'switch-09', device_type: 'switch' }];
    const links = [{ source: 'access-01', target: 'ap-01' }, { source: 'ap-02', target: 'access-01' },
                   { source: 'ap-02', target: 'switch-09' }, { source: 'access-01', target: 'grp:access-01:ap' },
                   { source: 'access-01', target: 'switch-09' }];
    assert.deepEqual([...schemaCompactLeaves(nodes, links, ['ap'])], ['ap-01'], 'dual-homed AP, group box and switches stay full size');
}

// --- Choosing "Column": only the APs move, beside their switch where it is now.
{
    const moved = {};
    const where = { 'access-01': { left: 500, right: 600, top: 300, bottom: 360 }, 'access-02': { left: 900, right: 1000, top: 300, bottom: 360 },
                    'ap-01': { left: 0, right: 90, top: 0, bottom: 30 }, 'ap-02': { left: 100, right: 190, top: 0, bottom: 30 } };
    const net = { body: { data: { nodes: { get: id => ({ id, nodeDataVal: { device_type: id.startsWith('ap') ? 'ap' : 'switch' } }) } } },
                  getBoundingBox: id => where[id], moveNode: (id, x, y) => { moved[id] = { x, y }; }, redraw() {} };
    const bundles = [b('access-01', 'ap-01'), b('access-01', 'ap-02'), b('core-01', 'access-01'), b('core-01', 'access-02')];
    new Function('networkInstance', 'minimalOverlayData', `
        const saveSchemaPositions = () => {}, schemaLadderActive = () => null;
        const GROUPABLE_TYPES = ['ap'], COL_GAP = 6, COL_SIDE = 10, BRANCH = 50;
        ${extract('function schemaLeafColumns(')}
        ${extract('function schemaColumnsNow(')}
        ${extract('function placeSchemaColumns(')}
        placeSchemaColumns();`)(net, { bundles });
    assert.deepEqual(Object.keys(moved).sort(), ['ap-01', 'ap-02'], 'switches stay where they are');
    assert.deepEqual(moved['ap-01'], { x: 600 + 10 + 50 + 45, y: 315 });
    assert.deepEqual(moved['ap-02'], { x: 705, y: 315 + 30 + 6 });
}

console.log('schema readability: ok');
