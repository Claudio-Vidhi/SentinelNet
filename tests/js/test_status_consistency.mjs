// The same devices, seen by the inventory, the Situation page and the map.
//   node tests/js/test_status_consistency.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = f => readFileSync(new URL('../../static/js/' + f, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const cut = (src, name) => {
    const start = src.search(new RegExp(`^ *function ${name}\\(`, 'm'));
    assert.ok(start >= 0, name);
    const pad = /^ */.exec(src.slice(start))[0];
    return src.slice(start, src.indexOf(`\n${pad}}\n`, start) + pad.length + 3);
};
const core = read('core.js'), devices = read('devices.js'), home = read('home.js');
const el = {};
const node = id => (el[id] ||= { style: {}, textContent: '', innerHTML: '', className: '' });
const api = new Function('document', 'globalVersions', 'i18n', 'currentLang', 'tr', 'escapeHtml', `
    const scanKey = ip => ip, scanOf = d => globalVersions[d.IP];
    ${cut(core, 'mapNodeStatus')}
    ${cut(devices, 'jumpStatusIsUnmeasurable')}
    ${cut(devices, 'inventoryStatusBucket')}
    ${cut(home, 'setEvidenceCount')}
    ${cut(home, 'verdictBadgeText')}
    ${cut(home, 'renderHomeVerdicts')}
    ${cut(home, 'setRiskVerdict')}
    ${cut(home, 'renderFleetOneline')}
    return { mapNodeStatus, inventoryStatusBucket, renderHomeVerdicts, setRiskVerdict, renderFleetOneline };`)(
    { getElementById: node },
    { m: { status: 'online' }, m2: { status: 'manual' }, up: { status: 'online' }, down: { status: 'offline' } },
    { it: new Proxy({}, { get: (_, k) => k }) }, 'it', (k, p) => k + JSON.stringify(p || {}), s => String(s));

const dev = (IP, extra = {}) => ({ IP, Group: 'sede-a', ...extra });
const manual = dev('m', { manual: true }), imported = dev('m2', { manual: true }), never = dev('new');
const up = dev('up'), down = dev('down');

// Inventory
assert.deepEqual([manual, imported, never, up, down].map(api.inventoryStatusBucket),
    ['unknown', 'unknown', 'unknown', 'online', 'offline']);

// Situation: only the two measured devices count.
api.renderHomeVerdicts([manual, imported, never, up, down]);
assert.equal(el.valueReachability.textContent, '1');
assert.equal(el.ofReachability.textContent, '/ 2');
api.renderHomeVerdicts([manual, never]);
assert.match(el.verdictReachability.className, /state-na/);
assert.equal(el.valueReachability.textContent, '—');
assert.match(el.summaryReachability.textContent, /homeNothingMeasurable/);

// Backup card: an empty inventory is not measurable, not "all backed up".
api.renderHomeVerdicts([]);
assert.match(el.verdictBackup.className, /state-na/);
assert.equal(el.badgeBackup.className, 'status-badge na');
assert.match(el.badgeBackup.textContent, /uiNotAvailable/);
assert.match(el.summaryBackup.textContent, /homeBackupNoDevices/);
assert.equal(el.valueBackup.textContent, '—');
api.renderHomeVerdicts([dev('up', { backup_ts: Date.now() / 1000 })]);
assert.match(el.verdictBackup.className, /state-ok/);
api.renderHomeVerdicts([dev('up')]);
assert.match(el.verdictBackup.className, /state-warn/);
assert.equal(el.evidenceBackupCount.textContent, '1');

// CVE and drift: N/A is grey like the other cards, not a warning.
for (const key of ['Cve', 'Drift']) {
    api.setRiskVerdict(key, 'na', '—', '', []);
    assert.equal(el['verdict' + key].className, 'panel verdict-card state-na');
    assert.equal(el['badge' + key].className, 'status-badge na');
}

// One-line diagram: never "all up" when something was not measured.
for (const fleet of [[manual, up], [never, up], [manual]]) {
    api.renderFleetOneline(fleet);
    assert.doesNotMatch(el.homeOnelineBays.innerHTML, /homeBayAllUp/);
    assert.doesNotMatch(el.homeOnelineBays.innerHTML, /data-state="up"/);
}
api.renderFleetOneline([up]);
assert.match(el.homeOnelineBays.innerHTML, /homeBayAllUp/);

// Map
assert.equal(api.mapNodeStatus({ id: 'm', status: 'manual' }), 'manual');
assert.equal(api.mapNodeStatus({ id: 'new', status: 'unknown' }), 'unknown');
assert.equal(api.mapNodeStatus({ id: 'down', status: 'unknown' }), 'offline');
console.log('status_consistency: ok');
