// tidyLayeredTree() / drawLayeredLinks() in static/js/topology.js: the
// hierarchy view's layout and cables, checked on a small site without a
// browser. vis.js is replaced by a stub that holds positions and card sizes.
//
//   node tests/js/test_map_layout.mjs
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
const line = marker => { const i = src.indexOf(marker); assert.ok(i > 0, marker); return src.slice(i, src.indexOf('\n', i)); };

// A site: two firewalls on the core, three access switches under it, a WLC
// on a 4-port Po and one access switch on a 1-port Po.
const CARD_W = 220, CARD_H = 62, ROW = 190;
const cards = {
    'fw-a': [0, 0], 'fw-b': [400, 0],
    core: [200, ROW],
    a1: [0, 2 * ROW], a2: [100, 2 * ROW], a3: [900, 2 * ROW], wlc: [600, 2 * ROW], one: [300, 2 * ROW],
};
const po = (from, to, n) => ({
    id: `${from}-${to}`, from, to,
    lnk: { is_portchannel: true, local_pc: 'Port-channel1', remote_pc: 'Port-channel1',
           local_ports: Array.from({ length: n }, (_, i) => `GigabitEthernet1/0/${i + 1}`),
           remote_ports: Array.from({ length: n }, (_, i) => `GigabitEthernet0/${i + 1}`) },
});
const edges = [po('core', 'fw-a', 1), po('core', 'fw-b', 1), po('core', 'a1', 2), po('core', 'a2', 2),
               po('core', 'a3', 2), po('core', 'wlc', 4), po('core', 'one', 1)];

const pos = {};
Object.entries(cards).forEach(([id, [x, y]]) => { pos[id] = { x, y }; });
const networkInstance = {
    getPositions: () => Object.fromEntries(Object.entries(pos).map(([k, p]) => [k, { ...p }])),
    getBoundingBox: id => ({ left: pos[id].x - CARD_W / 2, right: pos[id].x + CARD_W / 2,
                             top: pos[id].y - CARD_H / 2, bottom: pos[id].y + CARD_H / 2 }),
    moveNode: (id, x, y) => { pos[id] = { x, y }; },
    body: { data: {
        nodes: { get: id => id === undefined
            ? Object.keys(cards).map(k => ({ id: k, nodeDataVal: { group: 'tenant-a', label: `lab-a-${k}` } }))
            : { nodeDataVal: { group: 'tenant-a', label: `lab-a-${id}` } } },
        edges: { forEach: f => edges.forEach(f), get: () => edges },
    } },
};
const document = { createElement: () => ({ getContext: () => ({ font: '', measureText: t => ({ width: t.length * 6 }) }) }) };
const cssVar = (_, f) => f;
const hexToRgba = () => 'rgba(0,0,0,0.5)';
const drawn = [];
const drawEndTag = (_, t) => drawn.push(t);
const localStorage = { getItem: () => null, setItem: () => {} };
// Indirect eval runs in the global scope: the stubs have to live there.
Object.assign(globalThis, { networkInstance, document, cssVar, hexToRgba, drawEndTag, localStorage });

const T = (0, eval)(`(function () {
    const topoZone = n => ({ key: n.group || '' });
    const initLayeredTagInteraction = () => {};
    const segFindingOpen = () => false, SEGMENT_FINDING_COLOR = '#f97316';
    const layeredGroup = 'all', layeredGroupOfChild = {}, layeredRowOrder = {}, layeredAssigned = {};
    const saveLayeredRowOrder = () => {};
    ${line('const LAYERED_SEPARATION =')}
    ${line('const LAYERED_WRAP =')}
    ${line('const LAYERED_RAIL =')}
    ${line('let layeredWraps =')}
    ${line('const layeredLine =')}
    ${extract('function layeredLevelAt(')}
    ${extract('function layeredOrderX(')}
    ${extract('function layeredBends(')}
    ${extract('function recordLayeredRowOrder(')}
    let purdueSaved = 0;
    const savePurduePositions = () => { purdueSaved++; };
    ${line('const SCHEMA_GAP =')}
    ${line('const LAYERED_PITCH =')}
    ${line('const LAYERED_TENANT_GAP =')}
    ${line('const PC_COPPER =')}
    ${line('const LINK_R =')}
    ${extract('function roundedRun(')}
    ${line('const loadTagJson =')}
    ${line('const LAYERED_TAG_DEFAULTS =')}
    ${line('let layeredTagCfg =')}
    ${line('let layeredTagHits =')}
    const layeredFocus = new Set();   // selected cards: empty = no focus overlay
    ${extract('function roundRectPath(')}
    ${extract('function drawLayeredFocus(')}
    ${extract('function shortIface(')}
    ${extract('function pcEnds(')}
    ${extract('function endTagWidths(')}
    ${extract('function endTagRect(')}
    ${extract('function tidyLayeredTree(')}
    ${extract('function drawLayeredLinks(')}
    ${extract('function placeNewPurdueNodes(')}
    return { levels: layeredAssigned, levelAt: layeredLevelAt, line: layeredLine, bends: layeredBends, record: recordLayeredRowOrder, wraps: () => layeredWraps,
             tidyLayeredTree, drawLayeredLinks, placeNewPurdueNodes, LAYERED_PITCH, SCHEMA_GAP, cfg: layeredTagCfg,
             hits: () => layeredTagHits, focus: layeredFocus, order: layeredRowOrder, purdueSaved: () => purdueSaved };
})()`);
const { tidyLayeredTree, drawLayeredLinks, LAYERED_PITCH } = T;
Object.entries(cards).forEach(([id, [, y]]) => { T.levels[id] = y / ROW; });

tidyLayeredTree();

// No two cards of a row closer than one pitch: no overlap.
const rows = {};
Object.entries(pos).forEach(([, p]) => (rows[p.y] || (rows[p.y] = [])).push(p.x));
Object.values(rows).forEach(xs => {
    xs.sort((a, b) => a - b);
    xs.slice(1).forEach((x, i) => assert.ok(x - xs[i] >= LAYERED_PITCH - 0.5, `cards ${xs[i]} and ${x} overlap`));
});

// The core sits centred over its children, the firewall pair over the core.
const kids = ['a1', 'a2', 'a3', 'wlc', 'one'].map(id => pos[id].x);
assert.equal(pos.core.x, (Math.min(...kids) + Math.max(...kids)) / 2, 'core centred over its children');
assert.equal((pos['fw-a'].x + pos['fw-b'].x) / 2, pos.core.x, 'firewall pair centred over the core');
assert.equal(Math.abs(pos['fw-a'].x - pos['fw-b'].x), LAYERED_PITCH, 'firewalls side by side');

// One line per link, whatever the Po size: the size is in the tag (×4).
const ends = [];
const ctx = new Proxy({}, { get: (_, k) => k === 'lineTo' ? (x, y) => ends.push([x, y])
    : k === 'measureText' ? t => ({ width: t.length * 6 }) : (() => {}), set: () => true });
drawLayeredLinks(ctx);
const into = id => {
    const b = networkInstance.getBoundingBox(id);
    return ends.filter(([x, y]) => Math.abs(y - b.top) < 0.5 && x > b.left && x < b.right).length;
};
assert.equal(into('wlc'), 1, 'a 4-port Po draws one line');
assert.equal(into('one'), 1, 'a 1-port Po draws one line');
assert.equal(into('a1'), 1);
assert.ok(drawn.some(t => t.ports.endsWith('×4')), 'the Po size is in its tag');

// Automatic placement (the default): two tags per link, none on top of another.
const overlap = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
let hits = T.hits();
assert.equal(hits.length, 2 * edges.length, 'one tag per end');
hits.forEach((a, i) => hits.slice(i + 1).forEach(b => assert.ok(!overlap(a, b), `${a.key} covers ${b.key}`)));
assert.ok(drawn.some(t => t.ports.startsWith('lab-a-core · ')), 'large tags carry the full name');

// Small "short name": the prefix every device shares goes.
drawn.length = 0;
T.cfg.size = 'small';
drawLayeredLinks(ctx);
assert.ok(drawn.some(t => t.ports.startsWith('core ')) && !drawn.some(t => t.ports.includes('lab-a-')), 'prefix dropped');

// Small "one per link": a single tag for each link.
T.cfg.form = 'one';
drawLayeredLinks(ctx);
assert.equal(T.hits().length, edges.length, 'one tag per link');

// Focus: a selected card's cables are drawn again in orange, dashed and
// moving; a cable between two selected cards in solid red; nothing lit
// when nothing is selected.
{
    const strokes = [];
    let st = '', dash = [];
    const fctx = new Proxy({}, { get: (_, k) => k === 'stroke' ? () => strokes.push([st, dash.length])
        : k === 'setLineDash' ? d => { dash = d; } : k === 'measureText' ? t => ({ width: t.length * 6 }) : (() => {}),
        set: (_, k, v) => { if (k === 'strokeStyle') st = v; return true; } });
    T.focus.clear();
    drawLayeredLinks(fctx);
    assert.ok(!strokes.some(([c]) => c === '#f97316'), 'nothing lit without a selection');
    T.focus.add('core');
    strokes.length = 0;
    drawLayeredLinks(fctx);
    const orange = strokes.filter(([c, d]) => c === '#f97316' && d);
    assert.ok(orange.length >= 6, 'every cable of the core lit and dashed');
    T.focus.add('a1');
    strokes.length = 0;
    drawLayeredLinks(fctx);
    assert.ok(strokes.some(([c, d]) => c === '#dc2626' && !d), 'core to a1: solid red');
    T.focus.clear();
}

// Saved row order: a3 dragged before a1 comes out first under the core,
// although its x says it is the rightmost; the unranked siblings follow by
// x, and no card overlaps another.
{
    T.order.all = ['a3', 'a1'];
    tidyLayeredTree();
    const under = ['a1', 'a2', 'a3', 'wlc', 'one'].sort((a, b) => pos[a].x - pos[b].x);
    assert.deepEqual(under, ['a3', 'a1', 'a2', 'one', 'wlc'], 'saved order first, the rest by x');
    const r = {};
    Object.values(pos).forEach(p => (r[p.y] || (r[p.y] = [])).push(p.x));
    Object.values(r).forEach(xs => {
        xs.sort((a, b) => a - b);
        xs.slice(1).forEach((x, i) => assert.ok(x - xs[i] >= LAYERED_PITCH - 0.5, `ordered cards ${xs[i]} and ${x} overlap`));
    });
    delete T.order.all;
}

// Purdue: a device new since the saved layout keeps its band (y) and goes
// right of the band's restored devices; a band with no restored device
// keeps the layout's spot.
{
    const pp = { old1: { x: 0, y: 0 }, old2: { x: 900, y: 0 }, fresh: { x: 450, y: 0 }, fresh2: { x: 450, y: 0 },
                 low: { x: 300, y: 500 } };
    const lv = { old1: 0, old2: 0, fresh: 0, fresh2: 0, low: 3 };
    const saved = globalThis.networkInstance;
    globalThis.networkInstance = {
        getPosition: id => ({ ...pp[id] }),
        getBoundingBox: id => ({ left: pp[id].x - CARD_W / 2, right: pp[id].x + CARD_W / 2, top: pp[id].y - 30, bottom: pp[id].y + 30 }),
        moveNode: (id, x, y) => { pp[id] = { x, y }; },
        body: { data: { nodes: { forEach: f => Object.keys(pp).forEach(id => f({ id, level: lv[id] })) } } },
    };
    T.placeNewPurdueNodes({ old1: pp.old1, old2: pp.old2 });
    globalThis.networkInstance = saved;
    assert.equal(pp.fresh.y, 0, 'band kept');
    assert.equal(pp.fresh.x, 900 + CARD_W + T.SCHEMA_GAP, 'right of the rightmost restored device');
    assert.equal(pp.fresh2.x, pp.fresh.x + CARD_W + T.SCHEMA_GAP, 'new devices stack to the right');
    assert.deepEqual(pp.low, { x: 300, y: 500 }, 'band with nothing restored: layout spot');
    assert.equal(T.purdueSaved(), 1, 'placement saved');
}

// More than six leaves under one parent go on rows of six, on the same level.
{
    const saved = globalThis.networkInstance;
    const site = n => {
        const p = { fw: { x: 0, y: 0 }, fw2: { x: 900, y: 0 }, core: { x: 0, y: ROW } }, links = [['fw', 'core']];
        const add = (id, lv, up) => { p[id] = { x: Object.keys(p).length * 10, y: lv * ROW }; T.levels[id] = lv; links.push([up, id]); };
        Object.assign(T.levels, { fw: 0, fw2: 0, core: 1 });
        for (let i = 0; i < n; i++) add('leaf' + i, 2, 'core');
        add('dist', 2, 'core');     // has devices below: stays on the first row
        add('under', 3, 'dist');
        links.push(['fw2', 'leaf' + (n - 1)]);   // a second parent for the last leaf
        const es = links.map(([from, to]) => ({ id: from + '-' + to, from, to, lnk: { local_port: 'Gi1/0/1', remote_port: 'Gi1/0/2' } }));
        const nd = id => ({ id, nodeDataVal: { group: 'tenant-a', label: id } });
        globalThis.networkInstance = {
            getPositions: () => Object.fromEntries(Object.entries(p).map(([k, q]) => [k, { ...q }])),
            getBoundingBox: id => ({ left: p[id].x - CARD_W / 2, right: p[id].x + CARD_W / 2, top: p[id].y - CARD_H / 2, bottom: p[id].y + CARD_H / 2 }),
            moveNode: (id, x, y) => { p[id] = { x, y }; },
            body: { data: { nodes: { get: id => id === undefined ? Object.keys(p).map(nd) : nd(id) }, edges: { forEach: f => es.forEach(f), get: () => es } } },
        };
        return p;
    };
    const apart = p => Object.keys(p).forEach((a, i, all) => all.slice(i + 1).forEach(b =>
        assert.ok(Math.abs(p[a].x - p[b].x) >= CARD_W || Math.abs(p[a].y - p[b].y) >= CARD_H + 40, `${a} on ${b}`)));
    // Vertical strokes: none may run through a card that is not its own end.
    const strokes = () => {
        const segs = []; let at = null;
        const c = new Proxy({}, { get: (_, k) => k === 'moveTo' ? (x, y) => { at = [x, y]; }
            : k === 'lineTo' ? (x, y) => { segs.push([at, [x, y]]); at = [x, y]; }
            : k === 'arcTo' ? (x, y) => { segs.push([at, [x, y]]); at = [x, y]; }
            : k === 'measureText' ? t => ({ width: t.length * 6 }) : (() => {}), set: () => true });
        drawLayeredLinks(c);
        return segs;
    };
    // The horizontal runs in the gap above a row of cards.
    const runsAbove = y => strokes().filter(([a, b]) => a[1] === b[1] && Math.abs(a[0] - b[0]) > 20
        && a[1] < y - CARD_H / 2 && a[1] > y - ROW + CARD_H / 2);
    const crossings = p => {
        return strokes().filter(([a, b]) => Object.keys(p).some(id => {
            const o = globalThis.networkInstance.getBoundingBox(id), x0 = Math.min(a[0], b[0]), x1 = Math.max(a[0], b[0]), y0 = Math.min(a[1], b[1]), y1 = Math.max(a[1], b[1]);
            return x1 > o.left + 1 && x0 < o.right - 1 && y1 > o.top + 1 && y0 < o.bottom - 1;
        })).length;
    };
    for (const n of [5, 7, 40]) {
        const p = site(n), rows = Math.max(1, Math.ceil(n / 6));
        tidyLayeredTree();
        apart(p);
        const leafRows = [...new Set(Array.from({ length: n }, (_, i) => p['leaf' + i].y))];
        assert.equal(leafRows.length, n > 6 ? rows : 1, `${n} leaves: rows`);
        assert.equal(p.dist.y, 2 * ROW, 'a child with devices below stays on the first row');
        assert.equal(p.under.y, (3 + leafRows.length - 1) * ROW, 'the level below makes room');
        Object.keys(p).forEach(id => assert.equal(T.levelAt(p[id].y), T.levels[id], `${id}: its line is its level`));
        assert.equal(T.levelAt(p.under.y + ROW), 4, 'below the last level: a new one');
        assert.equal(crossings(p), 0, `${n} leaves: no cable across a card`);
        // The last row also takes the cable of the second parent.
        leafRows.slice(0, -1).forEach(y => assert.equal(runsAbove(y).length, 1, `${n} leaves: one line for the row at ${y}`));
        // Laid out again, as after a horizontal drag: same places.
        const was = JSON.stringify(p);
        T.record(); tidyLayeredTree();
        assert.equal(JSON.stringify(p), was, `${n} leaves: a second layout moves nothing`);
        if (n === 40) {
            assert.deepEqual(T.bends('fw', 'core', p), []);
            assert.equal(T.bends('core', 'leaf39', p).length, 4, 'exported cables go round the block');
            // The first leaf dropped on the third row, before its second card.
            const to = p.leaf13;
            p.leaf0 = { x: to.x - 20, y: to.y + 15 };
            assert.equal(T.levelAt(p.leaf0.y), 2, 'dropped on another row of its level: level unchanged');
            T.record(); tidyLayeredTree();
            apart(p);
            const read = Array.from({ length: n }, (_, i) => 'leaf' + i).sort((a, b) => p[a].y - p[b].y || p[a].x - p[b].x);
            assert.equal(read[read.indexOf('leaf0') + 1], 'leaf13', 'it lands where it was dropped');
        }
        delete T.order.all;
        Object.keys(T.levels).forEach(k => delete T.levels[k]);
    }
    globalThis.networkInstance = saved;
}

console.log('ok');
