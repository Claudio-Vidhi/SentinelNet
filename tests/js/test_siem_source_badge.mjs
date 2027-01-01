// The Traffic lamp is green only when a listener is known to run: Pause and
// Resume used to light it with no source, and a viewer always saw it green.
//
//   node tests/js/test_siem_source_badge.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const src = readFileSync(join(root, 'static/js/flow-analytics.js'), 'utf8').replace(/\r\n/g, '\n');
const start = src.indexOf('function renderSiemBadge()');
const end = src.indexOf('\n    }\n', src.indexOf('function toggleSiemStream()')) + 6;
assert.ok(start > 0 && end > start, 'renderSiemBadge/toggleSiemStream not found');

const badge = { className: '', innerHTML: '' };
const document = { getElementById: id => (id === 'flowSiemStreamBadge' ? badge : null) };
const api = (0, eval)(`((document, escapeHtml, tr) => {
    let _isStreaming = true;
    let _siemSource = 'unknown';
    ${src.slice(start, end)}
    return { renderSiemBadge, setSiemSource, toggleSiemStream };
})`)(document, s => s, k => k);

api.renderSiemBadge();
assert.equal(badge.className, 'status idle');
assert.match(badge.innerHTML, /flowBadgeUnknown/);

api.setSiemSource('none');
api.toggleSiemStream();
assert.equal(badge.className, 'status warn');
api.toggleSiemStream();
assert.equal(badge.className, 'status idle', 'Resume must not claim a source');
assert.match(badge.innerHTML, /obsNoSource/);

api.setSiemSource('live');
assert.equal(badge.className, 'status ok');
console.log('siem_source_badge: ok');
