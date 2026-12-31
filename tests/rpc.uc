// In-memory dependencies for tests/luci.cjs.
let main = { enabled: '1', ul_mbps: '12.35', mwan_sync: '0' };
let rows = [];
let mw = null;
let commits = 0, guards = 0, generation = 0;
let failure = '';
let status = null, leases = '', locked = false;
let receipt = null;
let mw_receipt = null, probe = null;
let managed = false;
function request_id() { return managed ? 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' : 'req' + generation; }
function reload_id() { return sprintf('%032d', generation); }
function open(path, mode, perm) {
	return { lock: (flags) => flags == 'xn' && !locked, close: () => true };
}

function stat(file) { return mw ? { size: 1024, mtime: time() } : null; }
function sleep(ms) {
	assert(ms === 15 && probe.ticks == 1 && !probe.sleeps);
	probe.sleeps++;
}
function readfile(file) {
	if (file == '/tmp/dhcp.leases') return leases;
	if (file == '/proc/uptime') {
		if (!probe) return '120.00 45.70';
		probe.ticks++;
		return probe.sleeps ? probe.retry : '120.00 45.70';
	}
	if (probe && index(file, '_stats.json') >= 0) probe.reads++;
	if (file == '/proc/sys/kernel/random/boot_id') return 'boot';
	if (file == '/tmp/campus-qos/receipt.json') return sprintf('%J', receipt);
	if (file == '/tmp/campus-mwan/receipt.json') return sprintf('%J', mw_receipt);
	if (index(file, 'mwan_stats') >= 0) return sprintf('%J', mw);
	if (index(file, 'policy.conf') >= 0) return 'request_id=' + request_id() + '\n' +
		(managed ? 'operation_id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nreload_id=' + reload_id() + '\n' : '');
	return status ? sprintf('%J', status) : null;
}
function access() { return true; }
function system(command) {
	if (type(command) == 'string') {
		assert(index(command, 'campusguard reload') >= 0 && index(command, '2>&1 &') >= 0);
		guards++;
		return 0;
	}
	assert(command[0] == '/etc/init.d/campusqos' && command[1] == 'reload');
	if (failure == 'exit') return 1;
	generation++;
	if (main.enabled == '0') status = null;
	else if (failure != 'stale') status = {
		accepted_request: request_id(), policy_generation: generation, reload_id: managed ? reload_id() : null,
		degraded: failure == 'degraded', ts: time(), clients: []
	};
	receipt = { request_id: request_id(), ready: failure != 'degraded', phase: 'applied',
		reload_id: managed && failure != 'old_receipt' ? reload_id() : null,
		applied_generation: generation, desired_generation: generation };
	return 0;
}
function cursor() {
	return {
		load: () => true,
		get: (pkg, sid, key) => pkg == 'campusguard' ? '1' : main[key],
		foreach: (pkg, kind, cb) => { for (let row in rows) cb(row); },
		add: () => { push(rows, { '.name': 'new' }); return 'new'; },
		set: (pkg, sid, key, value) => {
			if (sid == 'main') main[key] = value;
			else for (let row in rows) if (row['.name'] == sid) row[key] = value;
			return true;
		},
		delete: (pkg, sid) => { rows = filter(rows, (r) => r['.name'] != sid); return true; },
		commit: () => { commits++; return true; }
	};
}

// RPC UNDER TEST

function dispatch(args) {
	for (let key, value in args) {
		const hint = methods.apply_caps.args[key];
		if (type(hint) == 'string' && type(value) == 'string') continue;
		if (type(hint) == 'int' && type(value) == 'int' && value >= -2147483648 && value <= 2147483647) continue;
		return { ok: false, code: 'invalid_argument' };
	}
	return methods.apply_caps.call({ args });
}

assert(dispatch({ dl_mbps: 12.3 }).code == 'invalid_argument');
assert(dispatch({ ul_mbps: 12.35, preserve_ul: 1 }).code == 'invalid_argument');
assert(dispatch({ dl_mbps_str: 12 }).code == 'invalid_argument');
assert(dispatch({ dl_mbps: 2147483648 }).code == 'invalid_argument');
for (let args in payloads) {
	main.ul_mbps = '12.35';
	const res = dispatch(args);
	assert(res.ok && res.policy_generation === generation);
	assert(main.dl_mbps === args.dl_mbps_str);
	assert(main.ul_mbps === (args.preserve_ul ? '12.35' : args.ul_mbps_str));
	print('rpcd types PASS, UCI DL=', main.dl_mbps, ' UL=', main.ul_mbps, ' preserved=', args.preserve_ul, '\n');
}
for (let bad in ['NaN', '1e2', '-1', '1.', '12.345', '10000.01', '1\n', ' 12', '.5', 'Infinity']) {
	assert(!dispatch({ dl_mbps_str: bad }).ok);
	assert(!dispatch({ ul_mbps_str: bad }).ok);
}
assert(!dispatch({ dl_mbps: 5, dl_mbps_str: '6' }).ok);
assert(dispatch({ dl_mbps: 100, ul_mbps: 20 }).ok && main.ul_mbps === '20');
assert(dispatch({ dl_mbps: 0, ul_mbps: 0 }).ok && main.dl_mbps === '0');
main.ul_mbps = '12.350';
assert(dispatch({ dl_mbps_str: '10000.00', ul_mbps_str: 'bad', ul_mbps: -1, preserve_ul: 1 }).ok);
assert(main.ul_mbps === '12.350');
print('legacy 100/20 and 0/0, malformed decimals, exact preserve 12.350 PASS\n');

main.ul_mbps = '12';
mw = { enabled: true, ts: time(), mode: 'weighted',
	global: { healthy_wans: 3, configured_wans: 3 },
	wans: map(['wan1', 'wan2', 'wan3'], (dev) => ({ dev, enabled: true, up: true })) };
const preview = methods.stats.call({ args: { include_cap_state: 1 } }).cap_state;
assert(preview.lines == 3 && preview.sync == 0 && preview.ul === '12');
const transition = { mwan_sync: 1, preserve_ul: 1, expected_lines: 3,
	expected_mwan_sync: 0, expected_ul_mbps_str: '12', expected_autorate: 0 };
assert(dispatch({ mwan_sync: 1, preserve_ul: 1 }).code == 'unit_conflict');
main.ul_mbps = '13';
assert(dispatch(transition).code == 'unit_conflict');
main.ul_mbps = '12';
mw.wans[2].up = false;
mw.global.healthy_wans = 2;
assert(dispatch(transition).code == 'unit_conflict');
mw.wans[2].up = true;
mw.global.healthy_wans = 3;
assert(dispatch(transition).ok && main.ul_mbps === '12' && main.mwan_sync === '1');
assert(dispatch(transition).code == 'unit_conflict');
transition.mwan_sync = 0;
transition.expected_mwan_sync = 1;
transition.preserve_ul = 0;
transition.ul_mbps_str = '36';
assert(dispatch(transition).ok && main.ul_mbps === '36' && main.mwan_sync === '0');
mw.wans[1].dev = 'wan1';
assert(weighted_paths().eligible == 2 && length(weighted_paths().candidates) == 2);
mw.wans[1].gateway = '192.0.2.1';
assert(weighted_paths().eligible == 2 && length(weighted_paths().candidates) == 2);
mw.wans[0].gateway = '192.0.2.2';
assert(weighted_paths().eligible == 3 && length(weighted_paths().candidates) == 2);
mw.effective_healthy_wans = 2;
assert(weighted_paths().eligible == 2);
mw.effective_healthy_wans = 4;
assert(weighted_paths() === null);
print('unit transitions, changed UL, flap, stale confirmation, alias and producer count PASS\n');

const ip = '192.0.2.1';
for (let enabled in [['1','1'], ['1','0'], ['0','1']]) {
	rows = [{ '.name': 'first', ip, enabled: enabled[0] }, { '.name': 'last', ip, enabled: enabled[1] }];
	const before = commits;
	for (let conflict in [methods.set_client.call({ args: { ip, dl_kbps: 10 } }),
		methods.set_client_priority.call({ args: { ip, priority: 'gaming' } }),
		methods.set_client.call({ args: { ip } })]) {
		assert(!conflict.ok && conflict.code == 'client_conflict' && join(',', conflict.sections) == 'first,last');
	}
	assert(commits == before && length(rows) == 2);
}
rows = [];
assert(methods.set_client.call({ args: { ip, dl_kbps: 50, ul_kbps: 10 } }).ok);
assert(methods.set_client_priority.call({ args: { ip, priority: 'gaming' } }).ok);
assert(rows[0].dl_kbps === '50' && rows[0].priority == 'gaming');
assert(methods.set_client.call({ args: { ip } }).ok && !length(rows));
for (let invalid in ['::1', '1.2.3.4/32', '1.02.3.4', '1.2.3.4,bad', '', '1.2.3.4,']) {
	main.reflectors = invalid;
	assert(policy_error(cursor()) != null);
}
delete main.reflectors;
assert(!policy_error(cursor()));
print('duplicate conflicts and single-row priority/reset, invalid and omitted reflectors PASS\n');

const before = guards;
for (let fault in ['exit', 'stale', 'degraded']) {
	failure = fault;
	assert(!methods.reload.call().ok && guards == before);
}
failure = '';
assert(methods.reload.call().ok && guards == before + 1);
main.enabled = '0';
assert(methods.reload.call().ok && guards == before + 2);
print('Guard blocked on reload failure, stale acceptance and degradation, verified reload and disable PASS\n');
main.enabled = '1';
managed = true;
assert(methods.reload.call().ok && methods.reload.call().ok && guards == before + 4);
for (let fault in ['stale', 'old_receipt']) {
	failure = fault;
	assert(!methods.reload.call().ok && guards == before + 4);
}
failure = '';
managed = false;
main.enabled = '0';
print('managed reload accepts a new acknowledgement for the same request, rejects stale stats and receipts PASS\n');
for (let speeds in [[100,30],[65,65]]) {
	const verdict = speed_verdict(map(speeds, (dl_mbps) => ({ ok: true, dl_mbps, bytes: 100000 })), 2, 2, true);
	assert(verdict.complete && verdict.asymmetric == (speeds[0] == 100));
	assert(verdict.asymmetric ? verdict.rec_dl_mbps === null : verdict.rec_dl_mbps == 60);
	print('speed ', speeds, ' asymmetric=', verdict.asymmetric, ' recommendation=', sprintf('%J', verdict.rec_dl_mbps), '\n');
}
assert(speed_verdict([{ ok: true, dl_mbps: 0.5, bytes: 100000 }], 1, 1, true).rec_dl_mbps == 0.46);
for (let bad in ['NaN', '0.000001', '0.000009', '1e9', '-1']) assert(!exact_rate(bad));
for (let good in ['12.350', '0.000008', '0']) assert(exact_rate(good));
main.game_ports = '1-129'; assert(policy_error(cursor()));
const original_rate = main.dl_mbps;
const original_commits = commits;
assert(!dispatch({dl_mbps: 1234}).ok && main.dl_mbps === original_rate && commits == original_commits);
assert(!methods.set_client.call({args:{ip,dl_kbps:1234}}).ok && length(rows) == 0 && commits == original_commits);
main.game_ports = '1-128'; assert(!policy_error(cursor()));
delete main.game_ports;
status = null;
assert(methods.summary_v2.call({args:{}}).schema_version === 2);
let gap = methods.stats.call();
assert(gap.running === false && gap.ts === null && gap.global.dl_bps === null && gap.global.ul_bps === null);
status = { schema_version: 2, producer: 'campus-qos', role: 'main', instance_start_ms: 1,
	boot_id: 'boot', instance_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', seq: 1,
	monotonic_ms: 115000, published_ms: 115100, valid_for_ms: 5000, ts: 222, clients: [], global: {},
	pressure: 'normal', reason: 'ok', rates_valid: true, validity: { counters: true }, coverage_state: 'complete',
	directions: { up: { valid: true, coverage_state: 'complete', bytes_per_s: 0 },
		down: { valid: true, coverage_state: 'complete', bytes_per_s: 123 } } };
gap = methods.stats.call();
assert(!gap.running && gap.reason == 'stale' && gap.global.ul_bps === null);
status.monotonic_ms = 115001;
assert(methods.stats.call().global.ul_bps === 0 && methods.stats.call().global.dl_bps === 123);
status.observation_id = 12;
status.interval_end_ms = status.monotonic_ms;
status.interval_start_ms = status.interval_end_ms - 1000;
status.export_interval_ms = 10000;
status.history = [[0,0,0,0,0,114001],[null,null,null,null,null,115001]];
assert(methods.stats.call().history[1][5] === 115001);
status.interval_end_ms++;
assert(!methods.stats.call().running);
delete status.observation_id;
status.directions.up.valid = false;
assert(methods.stats.call().global.ul_bps === null);
status.ecn_policy = 'explicit_clear'; assert(methods.stats.call().guard_clear_ecn === true);
status.ecn_policy = 'unknown'; assert(methods.stats.call().guard_clear_ecn === null);
status.reason = 'SECRET_CANARY'; status.clients = [{ ip, token: 'SECRET_CANARY' }];
status.nested = { password: 'SECRET_CANARY' };
const safe = methods.summary_v2.call({args:{}});
assert(safe.schema_version === 2);
print('summary_v2 ' + sprintf('%J', safe) + '\n');
assert(safe.reason == 'unknown' && index(sprintf('%J', safe), 'SECRET_CANARY') < 0);
assert(!methods.summary_v2.call({args:{role:'admin'}}).ok);
locked = true; assert(methods.speedtest.call({args:{}}).code == 'busy'); locked = false;
status.pressure = 'critical'; assert(methods.speedtest.call({args:{}}).code == 'pressure');
leases = (time()+120) + ' aa:bb:cc:dd:ee:ff ' + ip + ' host *';
const old = methods.stats.call().clients[0].lease_epoch;
assert(old && old != 'unknown' && lease_matches(ip,old));
const saved = commits;
leases = replace(leases,'aa:bb','00:11');
assert(methods.set_client.call({args:{ip,lease_epoch:old,dl_kbps:100}}).code == 'lease_changed');
assert(methods.set_client_priority.call({args:{ip,priority:'gaming',lease_epoch:old}}).code == 'lease_changed');
leases = '1 aa:bb:cc:dd:ee:ff ' + ip + ' host *';
assert(!lease_matches(ip,old) && commits == saved);
print('summary_v2 redaction, no arguments, true zero vs null/stale, ECN evidence, job quota, lease replacement PASS\n');

for (let stamps in [[-1, 1, 2], [2, 1, 3], [1, 3, 2], [null, 1, 2], [1, '1', 2], [1, 1, 2.5]])
	assert(observed_ms(stamps) === null);
status.reason = 'ok';
mw = { schema_version: 2, producer: 'campus-mwan', role: 'main', instance_start_ms: 1,
	boot_id: 'boot', instance_id: status.instance_id, seq: 1, valid_for_ms: 5000,
	applied_generation: 1, operation_id: 'op', validity: { topology: true, capacity: true },
	enabled: true, mode: 'weighted', global: { healthy_wans: 2, configured_wans: 2 },
	wans: map(['wan1', 'wan2'], (dev) => ({ dev, enabled: true, up: true,
		accept_new: true, route_ready: true, maturity: 'mature' })) };
mw_receipt = { ready: true, boot_id: mw.boot_id, instance_id: mw.instance_id,
	applied_generation: mw.applied_generation, operation_id: mw.operation_id };
for (let sample in clockCases) {
	for (let view in ['stats', 'summary_v2', 'caps']) {
		const caps = view == 'caps';
		const record = caps ? mw : status;
		record.monotonic_ms = 120000 - (sample.age ?? 0);
		record.published_ms = 120000 + sample.lead;
		probe = { ticks: 0, sleeps: 0, reads: 0, retry: sample.retry ?? '120.01 45.70' };
		const result = caps ? methods.stats.call({ args: { include_cap_state: 1 } }) : methods[view].call();
		const valid = sample.reason == 'ok';
		if (caps) {
			assert(result.cap_state.lines == (valid ? 2 : 1));
		} else {
			assert(result.running === valid && result.reason == sample.reason);
			if (valid) assert(result.age_ms == sample.sleeps * 10);
		}
		// The capacity call reads MWAN first, then the independent QoS record.
		assert(probe.reads == (caps ? 2 : 1) && probe.sleeps == sample.sleeps);
		assert(probe.ticks == probe.reads + sample.sleeps);
		probe = null;
		status.monotonic_ms = status.published_ms = 120000;
	}
	print('snapshot clock ', sprintf('%J', sample), '\n');
}
mw.monotonic_ms = mw.published_ms = 120000;
assert(weighted_paths().verified);
mw_receipt.ready = false;
assert(weighted_paths() === null);
print('snapshot clock tests PASS\n');
print('rpc tests PASS\n');
