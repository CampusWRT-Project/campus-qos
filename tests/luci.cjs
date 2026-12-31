// Run with node tests/luci.cjs and ucode on PATH. All UCI writes and
// service actions stay in memory. No router or root privileges are needed.
'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '../openwrt/luci-app-campus-qos');
const ui = readFileSync(path.join(root, 'htdocs/luci-static/resources/view/campusqos/main.js'), 'utf8');
const backend = readFileSync(path.join(root, 'root/usr/share/rpcd/ucode/luci.campusqos'), 'utf8');
const rpc = {
  declare({ params }) {
    return (...values) => JSON.parse(JSON.stringify(
        Object.fromEntries(params.map((name, i) => [name, values[i]]))));
  },
};
const acl = JSON.parse(readFileSync(path.join(root, 'root/usr/share/rpcd/acl.d/luci-app-campus-qos.json')));
for (const role of Object.values(acl)) {
  if (role.read) assert.deepEqual(role.read, {ubus: {'luci.campusqos': ['summary_v2']}});
}
assert.deepEqual(acl['campuswrt-diagnose'].write.ubus['luci.campusqos'], ['speedtest']);
let prompt;
const window = {
  confirm(message) {
    prompt = message;
    return false;
  },
};
const api = new Function('rpc', 'window', '_',
    ui.split('return view.extend(')[0] +
    'return { applyCaps, confirmUpload, canonicalHost, validateReflectors, validatePorts, validateRate, fmtRate, fmtBytes, renderOffloadStatus, svgLinePts, tailLabel };')(rpc, window, s => s);
const delay = {samples: 19, p95_ms: [0, 1], p99_ms: [70, 80]};
assert.equal(api.tailLabel(delay), '');
delay.samples = 20;
assert.match(api.tailLabel(delay), /p95/);
assert.doesNotMatch(api.tailLabel(delay), /p99/);
delay.samples = 100;
assert.match(api.tailLabel(delay), /p99 70–80/);
assert.equal(api.svgLinePts([1, 2, null, 1], 2, 100, 100, 0, [0, 100, 200, 400]),
    'M0.0,50.0 L25.0,0.0 M100.0,50.0');
const pill = {style: {}, lastChild: {}};
const note = {style: {}};
const ppe = {
  backend: 'qca_ppe',
  hw_prio_active: true,
  fastlane: true,
  reason: 'ok',
};
const shaped = {
  qdisc_active: true,
  verified: true,
  reason: 'ok',
  ul_kbit: 12345,
  shaper_dev: 'wan',
};
for (const [snapshot, state, caption, detail] of [
  [{...ppe, ...shaped}, 'ok', '高通 PPE 上行队列已核验', 'wan ↑12.345 Mbps'],
  [ppe, 'info', '高通 PPE 队列映射', '游戏/VIP 0:9，媒体 0:5'],
  [{...ppe, backend: 'mtk_ppe', fastlane: false}, 'info', '联发科 MTK PPE', '媒体 0:5'],
  [{...shaped, ecm_active: true}, 'ok', '高通 NSS/ECM 上行队列已核验', '物理口直连'],
  [{...shaped, reason: 'tags_uncertain'}, 'warn', '未核验', 'TC'],
  [{...ppe, reason: 'foreign_root'}, 'warn', 'foreign_root', '媒体 0:5'],
]) {
  api.renderOffloadStatus({nss_offload: snapshot}, pill, note);
  assert.equal(pill.className, `cq-pill ${state}`);
  assert.ok(pill.lastChild.textContent.includes(caption));
  assert.ok(note.textContent.includes(detail));
  assert.equal(pill.title, note.textContent);
  if (snapshot.fastlane === false) {
    assert.ok(!note.textContent.includes('0:9'));
  }
}
api.renderOffloadStatus({}, pill, note);
assert.equal(pill.style.display, 'none');
assert.equal(note.textContent, '');
console.log('LuCI NSS/PPE shaping, priority, uncertainty and reset PASS');
assert.equal(api.canonicalHost('192.0.2.1'), true);
for (const ip of ['192.0.2.1/32', '192.0.2.1/24', '192.0.2.1/255.255.255.255',
  '192.0.02.1', '::1', '00:11:22:33:44:55', '0.0.0.256', '1.2.3.4\n']) {
  assert.equal(api.canonicalHost(ip), false, ip);
  if (!ip.includes('\n')) assert.notEqual(api.validateReflectors('main', '1.1.1.1,' + ip), true);
}
assert.notEqual(api.validateReflectors('main', '1.1.1.1,'), true);
const hosts = Array.from({ length: 17 }, (_, i) => '192.0.2.' + i);
assert.notEqual(api.validateReflectors('main', hosts.join(',')), true);
assert.equal(api.validateReflectors('main', hosts.slice(0, 16).concat(hosts[0]).join(',')), true);
assert.equal(api.fmtBytes('18446744073709551615'), '16777216.00 TiB');
assert.equal(api.fmtBytes('18446744073709551616'), '—');
assert.equal(api.fmtRate(null), '—');
assert.equal(api.fmtRate(undefined), '—');
assert.equal(api.fmtRate(0), '0 Kbps');
assert.equal(api.fmtRate(1), '1 B/s');
assert.equal(api.validatePorts('main', '1-128'), true);
for (const bad of ['1-129', '5-1', 'tcp:65536', ',']) assert.notEqual(api.validatePorts('main', bad), true);
for (const good of ['0', '12.350', '0.000008']) assert.equal(api.validateRate('main', good), true);
for (const bad of ['0.000001', '1e6', '0.000009', 'NaN']) assert.notEqual(api.validateRate('main', bad), true);
console.log('ACL read-only summary_v2, rates, canonical ports, null vs genuine idle PASS');
for (const lines of [1, 2, 3]) {
  for (const sync of [0, 1]) {
    const state = { lines, sync, ul: '12', autorate: 0 };
    assert.equal(api.confirmUpload(state, 1 - sync, 12), false);
    assert.ok(prompt.includes('12 Mbps 变为 12 Mbps'));
    assert.ok(!prompt.includes('36 Mbps'));
    assert.equal(api.confirmUpload(state, sync, 12), true);
    assert.equal(api.confirmUpload({ ...state, ul: '0' }, 1 - sync, 0), true);
  }
}
const initial = { sync: 0, lines: 1, ul: '12.35', autorate: 0 };
const payloads = [0, 12, 12.3, 12.35].map(value => api.applyCaps(value, value, -1, false, initial));
payloads.push(api.applyCaps(12.3, 12.35, -1, true, initial));
assert.equal(Object.hasOwn(payloads[4], 'ul_mbps_str'), false);
for (const payload of payloads) {
  assert.equal(payload.dl_mbps, 0);
  assert.equal(payload.ul_mbps, 0);
  assert.equal(typeof payload.dl_mbps_str, 'string');
}
console.log('Node IPv4 hosts, reflector bounds, upload confirmation in both directions for 1/2/3 lines PASS');
console.log('LuCI JSON', JSON.stringify(payloads));

// Substitute only the OpenWrt I/O boundary. The actual method argument
// declarations, validators, UCI updates and reload checks execute in ucode.
const fixture = readFileSync(path.join(__dirname, 'rpc.uc'), 'utf8');
const [setup, checks] = fixture.split('// RPC UNDER TEST');
// Milliseconds relative to the first uptime read. Run each case through
// stats, summary_v2 and the weighted two-WAN capacity view.
const clockCases = [
  { lead: 0, sleeps: 0, reason: 'ok' },
  ...Array.from({ length: 9 }, (_, i) => ({ lead: i + 1, sleeps: 1, reason: 'ok' })),
  { lead: 10, sleeps: 0, reason: 'unknown' },
  { lead: 100, sleeps: 0, reason: 'unknown' },
  { lead: 1, sleeps: 1, retry: '120.00 45.70', reason: 'unknown' },
  { lead: 9, sleeps: 1, retry: '', reason: 'unknown' },
  { lead: 0, sleeps: 0, age: 5000, reason: 'stale' },
  { lead: 1, sleeps: 1, age: 4990, reason: 'stale' },
];
const source = backend
    .replace("import { readfile, popen, access, stat, open } from 'fs';", "import { popen } from 'fs';")
    .replace("import { cursor } from 'uci';", setup)
    .replace("return { 'luci.campusqos': methods };",
        `const payloads = ${JSON.stringify(payloads)};\nconst clockCases = ${JSON.stringify(clockCases)};\n` + checks);
const options = { input: source, encoding: 'utf8' };
const result = process.platform === 'win32' && process.env.UCODE_WSL
    ? spawnSync('wsl.exe', ['--exec', process.env.UCODE_WSL, '-'], options)
    : spawnSync('ucode', ['-'], options);
if (result.error) throw result.error;
process.stdout.write(result.stdout);
process.stderr.write(result.stderr);
assert.equal(result.status, 0);
const summary = result.stdout.split('\n').find(line => line.startsWith('summary_v2 {'));
assert.ok(summary, 'expected the live summary_v2 response');
assert.equal(JSON.parse(summary.slice('summary_v2 '.length)).schema_version, 2);
assert.match(result.stdout, /snapshot clock tests PASS/);
assert.match(result.stdout, /rpc tests PASS/);

// Exercise the actual modal's apply button as well as its data helpers.
async function checkSpeedModal(response, enabled) {
  const buttons = new Map();
  const calls = [];
  const element = (tag, attrs, text) => {
    const node = {
      ...attrs, style: {}, addEventListener() {}, appendChild() {}, replaceChildren() {},
      dispatchEvent() { this.change(); },
      get valueAsNumber() { return Number(this.value); },
    };
    if (tag === 'button') buttons.set(text, node);
    return node;
  };
  const service = {
    declare(spec) {
      if (spec.method === 'speedtest') return async () => response;
      return async (...args) => {
        calls.push(rpc.declare(spec)(...args));
        return { ok: true };
      };
    },
  };
  const dialog = { showModal() {}, hideModal() {}, addNotification() {} };
  const dashboard = new Function('rpc', 'view', 'ui', 'E', 'document', 'window', ui)(
      service, { extend: obj => obj }, dialog, element, { createTextNode: s => s }, window);
  dashboard._openSpeedtestModal();
  buttons.get('开始测速').click();
  await new Promise(resolve => setImmediate(resolve));
  const save = buttons.get('保存并重载');
  assert.equal(!save.disabled, enabled);
  save.click();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls.length, enabled ? 1 : 0);
  if (enabled) assert.deepEqual(calls[0], payloads[4]);
}

async function checkResults() {
  const result = { ok: true, complete: true, cap_state: initial, existing_ul_cap: 12.35,
    rec_dl_mbps: 12.3, dl_mbps: 13.37, source: 'fixture' };
  await checkSpeedModal(result, true);
  await checkSpeedModal({ ...result, complete: false, diagnostic_only: true }, false);
  await checkSpeedModal({ ...result, mwan_multi: true, asymmetric: true }, false);
  console.log('LuCI modal applied the decimal payload, blocked incomplete and asymmetric results PASS');
}

checkResults().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
