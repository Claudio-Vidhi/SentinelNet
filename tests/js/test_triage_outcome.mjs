// A single-device triage says how it ended: before, success showed nothing.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../../static/js/devices.js', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const start = src.indexOf('    async function triageSingleDevice(');
assert.ok(start >= 0, 'missing triageSingleDevice');
const body = src.slice(start, src.indexOf('\n    }\n', start) + 6);

async function run(res) {
    const out = { toasts: [], alerts: [], apiErrors: 0, status: null };
    const globalVersions = { k: {} };
    const deps = {
        scanKey: () => 'k', globalVersions,
        apiFetch: async () => res,
        setDeviceStatus: (_k, s) => { out.status = s; },
        findDevice: () => null, renderDeviceTable: () => {},
        confirmDeviceIdentity: async () => false,
        tr: (k, p) => k + (p ? ':' + p.name : ''),
        showToast: m => out.toasts.push(m),
        toastApiError: async () => { out.apiErrors++; },
        alert: m => out.alerts.push(m),
    };
    const fn = new Function(...Object.keys(deps), `${body}; return triageSingleDevice;`)(...Object.values(deps));
    await fn('192.0.2.10', {}, 't1');
    return out;
}
const ok = data => ({ ok: true, json: async () => data });

let r = await run(ok({ status: 'success', hostname: 'switch-01', config_changed: false }));
assert.deepEqual(r.toasts, ['triageOkUnchanged:switch-01']);
r = await run(ok({ status: 'success', hostname: 'switch-01', config_changed: true }));
assert.deepEqual(r.toasts, ['triageOkChanged:switch-01']);
// The history could not be written: the backup still succeeded, claim no more.
r = await run(ok({ status: 'success', config_changed: null }));
assert.deepEqual(r.toasts, ['triageOk:192.0.2.10']);
assert.equal(r.status, 'online');

r = await run(ok({ status: 'error', message: 'timeout' }));
assert.deepEqual([r.toasts, r.alerts], [[], ['alertTriageFailedtimeout']]);

// A refused request (403, 404, 500) used to leave no trace.
r = await run({ ok: false, status: 500 });
assert.deepEqual([r.toasts, r.apiErrors], [[], 1]);

console.log('triage_outcome: ok');
