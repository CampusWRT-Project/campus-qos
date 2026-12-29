// In-memory dependencies for tests/luci.cjs.
let main = { enabled: '1', ul_mbps: '12.35', mwan_sync: '0' };
let rows = [];
let mw = null;
let commits = 0, guards = 0, generation = 0;
let failure = '';
let status = null;

function stat(file) { return mw ? { size: 1024, mtime: time() } : null; }
function readfile(file) {
	if (index(file, 'mwan_stats') >= 0) return sprintf('%J', mw);
	if (index(file, 'policy.conf') >= 0) return 'request_id=req' + generation + '\n';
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
		accepted_request: 'req' + generation, policy_generation: generation,
		degraded: failure == 'degraded', ts: time(), clients: []
	};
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
for (let speeds in [[100,30],[65,65]]) {
	const verdict = speed_verdict(map(speeds, (dl_mbps) => ({ ok: true, dl_mbps, bytes: 100000 })), 2, 2, true);
	assert(verdict.complete && verdict.asymmetric == (speeds[0] == 100));
	assert(verdict.asymmetric ? verdict.rec_dl_mbps === null : verdict.rec_dl_mbps == 60);
	print('speed ', speeds, ' asymmetric=', verdict.asymmetric, ' recommendation=', sprintf('%J', verdict.rec_dl_mbps), '\n');
}
print('rpc tests PASS\n');
