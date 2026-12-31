'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require poll';

const callSummary = rpc.declare({ object: 'luci.campusqos', method: 'summary_v2', expect: {} });
const callStats = rpc.declare({ object: 'luci.campusqos', method: 'stats', expect: {} });
const callCapState = rpc.declare({
	object: 'luci.campusqos', method: 'stats', params: [ 'include_cap_state' ], expect: {}
});
const callSetClient = rpc.declare({
	object: 'luci.campusqos',
	method: 'set_client',
	params: [ 'ip', 'dl_kbps', 'ul_kbps', 'priority', 'lease_epoch' ],
	expect: {}
});
const callSetPriority = rpc.declare({
	object: 'luci.campusqos',
	method: 'set_client_priority',
	params: [ 'ip', 'priority', 'lease_epoch' ],
	expect: {}
});
const callSpeedtest = rpc.declare({
	object: 'luci.campusqos',
	method: 'speedtest',
	params: [ 'url' ],
	expect: {}
});
const callApplyCaps = rpc.declare({
	object: 'luci.campusqos',
	method: 'apply_caps',
	params: [ 'dl_mbps', 'ul_mbps', 'mwan_sync', 'mwan_flow_cap', 'preserve_ul',
		'dl_mbps_str', 'ul_mbps_str', 'expected_mwan_sync', 'expected_ul_mbps_str',
		'expected_lines', 'expected_autorate' ],
	expect: {}
});

function canonicalHost(ip) {
	if (typeof ip !== 'string' || /[^0-9.]/.test(ip)) return false;
	const parts = ip.split('.');
	return parts.length === 4 && parts.every(part =>
		/^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255);
}

function validateReflectors(section, value) {
	if (value == null || value === '') return true; // Removing the option selects the defaults.
	const hosts = new Set();
	for (const group of value.split(',')) {
		for (const host of group.trim().split(/\s+/)) {
			if (!canonicalHost(host)) return _('探测节点必须是完整的 IPv4 地址');
			hosts.add(host);
		}
	}
	return hosts.size <= 16 || _('最多支持 16 个不同的 IPv4 探测节点');
}

function confirmUpload(state, sync, upload) {
	if (sync === -1 || state.sync === sync || Number(state.ul) === 0) return true;
	const target = Number(upload) === 0 ? '不限速' : Number(upload) + ' Mbps';
	return window.confirm('确认更改 MWAN 联动设置？已配置上行将从 ' + state.ul + ' Mbps 变为 ' + target + '。\n' +
		(sync ? '联动时按已验证的共享瓶颈计算容量。数据不足时使用配置值。' : '关闭联动后按配置总带宽限速。') +
		(state.autorate ? '\nAutoRate 运行期间优先使用动态速率。' : ''));
}

function applyCaps(download, upload, sync, preserve, state) {
	return callApplyCaps(0, 0, sync, sync === 1 ? 1 : -1, preserve ? 1 : 0,
		String(download), preserve ? undefined : String(upload),
		state.sync, state.ul, state.lines, state.autorate);
}

function dropPercent(drops, admitted) {
	return drops + admitted > 0 ? 100 * drops / (drops + admitted) : 0;
}

function validateRate(section, value) {
	const text = String(value ?? '');
	const fraction = (text.split('.')[1] || '').replace(/0+$/, '');
	return (/^[0-9]+(\.[0-9]+)?$/.test(text) && Number(text) <= 10000 &&
		fraction.length <= 6 && Number(fraction.padEnd(6, '0')) % 8 === 0) ||
		_('请输入可精确换算为整数字节每秒的速率，0 表示不限速');
}

function validatePorts(section, value) {
	const keys = new Set();
	if (value && /(^|,)\s*(,|$)/.test(value)) return _('端口不能为空');
	for (const token of (value || '').toLowerCase().split(/[,\s]+/)) {
		if (!token) continue;
		const match = /^(?:(udp|tcp):)?([0-9]+)(?:-([0-9]+))?$/.exec(token);
		const hi = match && Number(match[3] ?? match[2]);
		if (!match || +match[2] < 1 || hi < +match[2] || hi > 65535 || hi - +match[2] >= 256)
			return _('请输入有效的游戏端口范围');
		for (let port = +match[2]; port <= hi; port++) {
			if (match[1] !== 'tcp') keys.add('udp:' + port);
			if (match[1] !== 'udp') keys.add('tcp:' + port);
			if (keys.size > 256) return _('最多支持 256 个协议和端口组合');
		}
	}
	return true;
}

function readRate(input, max, integer = false) {
  const value = input.valueAsNumber;
  if (!Number.isFinite(value) || value < 0 || value > max ||
      (integer && !Number.isInteger(value)) ||
      (!integer && !/^[0-9]{1,5}(\.[0-9]{1,2})?$/.test(input.value))) {
    input.setCustomValidity(integer ? '请输入范围内的非负整数' : '请输入范围内的带宽值，最多两位小数');
    input.reportValidity();
    input.setCustomValidity('');
    return null;
  }
  return value;
}

function showWriteError(error) {
  const message = error && error.error ? error.error : '请检查 RPC 连接';
  ui.addNotification(null, E('p', {}, document.createTextNode('更新失败：' + message)), 'error');
}

function fmtRate(bps) {
	if (typeof bps !== 'number' || !Number.isFinite(bps) || bps < 0) return '—';
	if (bps > 0 && bps < 125) return bps + ' B/s';
	const mbps = (bps * 8) / 1e6;
	if (mbps >= 100) return mbps.toFixed(1) + ' Mbps';
	if (mbps >= 1) return mbps.toFixed(2) + ' Mbps';
	return ((bps * 8) / 1e3).toFixed(0) + ' Kbps';
}

function fmtKbps(kbps) {
	kbps = Number(kbps) || 0;
	if (kbps >= 100000) return (kbps / 1000).toFixed(1) + ' Mbps';
	if (kbps >= 1000) return (kbps / 1000).toFixed(2) + ' Mbps';
	return Math.round(kbps) + ' Kbps';
}

function fmtBytes(b) {
	if (b == null) return '—';
	if (typeof b === 'string') {
		if (!/^(0|[1-9][0-9]{0,19})$/.test(b)) return '—';
		const total = BigInt(b);
		if (total > 18446744073709551615n) return '—';
		if (total >= 1099511627776n) {
			const rounded = (total * 100n + 549755813888n) / 1099511627776n;
			return String(rounded / 100n) + '.' + String(rounded % 100n).padStart(2, '0') + ' TiB';
		}
		b = Number(total);
	}
	if (!Number.isFinite(b)) return '—';
	if (b >= 1099511627776) return (b / 1099511627776).toFixed(2) + ' TB';
	if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
	if (b >= 1048576) return (b / 1048576).toFixed(1) + ' MB';
	if (b >= 1024) return (b / 1024).toFixed(0) + ' KB';
	return Math.round(b) + ' B';
}

function fmtNum(n) {
	n = Number(n) || 0;
	if (n >= 1e9) return (n / 1e9).toFixed(2) + 'B';
	if (n >= 1e6) return (n / 1e6).toFixed(2) + 'M';
	if (n >= 1e4) return (n / 1e3).toFixed(1) + 'K';
	return Math.round(n).toLocaleString();
}

function fmtCap(bps) {
	bps = Number(bps) || 0;
	if (bps <= 0) return '不限速';
	const mb = bps / 1e6;
	return mb >= 1 ? (mb.toFixed(1) + ' MB/s') : (Math.round(bps / 1e3) + ' KB/s');
}

function fmtDuration(sec) {
	sec = Math.max(0, Math.floor(Number(sec) || 0));
	const h = Math.floor(sec / 3600);
	const m = Math.floor((sec % 3600) / 60);
	const s = sec % 60;
	if (h > 0) return h + 'h ' + m + 'm';
	if (m > 0) return m + 'm ' + s + 's';
	return s + 's';
}

function createSvg(tag, attrs) {
	const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
	if (attrs) {
		for (const k of Object.keys(attrs)) el.setAttribute(k, attrs[k]);
	}
	return el;
}

function svgLinePts(arr, maxV, w, h, pad, times) {
	const span = times[times.length - 1] - times[0];
	const path = [];
	let move = true;
	for (let i = 0; i < arr.length; i++) {
		if (!Number.isFinite(arr[i])) {
			move = true;
			continue;
		}
		const x = pad + (span > 0 ? (times[i] - times[0]) / span : 0) * (w - 2 * pad);
		const y = h - pad - Math.min(arr[i] / Math.max(1, maxV), 1) * (h - 2 * pad);
		path.push((move ? 'M' : 'L') + x.toFixed(1) + ',' + y.toFixed(1));
		move = false;
	}
	return path.join(' ');
}

function svgAreaPts(line, h, pad) {
	return line.split('M').filter(Boolean).map(segment => {
		const points = segment.trim().split(' L');
		const left = points[0].split(',')[0];
		const right = points[points.length - 1].split(',')[0];
		return 'M' + segment.trim() + ' L' + right + ',' + (h - pad) + ' L' + left + ',' + (h - pad) + ' Z';
	}).join(' ');
}

function tailLabel(tail) {
	if (!tail) return '';
	const labels = [];
	for (const [p, threshold] of [[95, 20], [99, 100]]) {
		const bounds = tail['p' + p + '_ms'];
		if (tail.samples >= threshold && Array.isArray(bounds) && Number.isFinite(bounds[0])) {
			const label = bounds[1] === null ? '>' + bounds[0] : bounds[0] + '–' + bounds[1];
			labels.push('p' + p + ' ' + label + ' ms');
		}
	}
	return labels.length ? ' · 超额 RTT ' + labels.join(' · ') + '（' + tail.samples + ' 轮）' : '';
}

/**
 * Displays verified upload shaping separately from priority-only mapping.
 * @param {!Object} data Current QoS v2 telemetry.
 * @param {!HTMLElement} pill Hardware status indicator.
 * @param {!HTMLElement} note Coverage and queue details.
 */
function renderOffloadStatus(data, pill, note) {
  const nss = data.nss_offload || {};
  const details = [];
  let label = nss.ecm_active ? '高通 NSS/ECM' : '硬件卸载';
  if (nss.backend === 'qca_ppe') {
    label = '高通 PPE';
  } else if (nss.backend === 'mtk_ppe') {
    label = '联发科 MTK PPE';
  }

  if (data.low_rate_floor_active) {
    details.push('游戏预留生效时，v2 普通流量最低按 125 KB/s 处理');
  }
  if (data.guard_upload_media?.coverage_state === 'unsupported') {
    details.push('当前版本不支持 Guard 上行媒体识别');
  }
  for (const q of nss.queue_pressure?.nodes || []) {
    const backlog = q.backlog_bytes == null ? '未知' : q.backlog_bytes + ' B';
    const estimate = Number.isFinite(q.serialization_ms) ? ' · 发送时间估算 ' + q.serialization_ms.toFixed(2) + ' ms' : '';
    details.push((q.unshaped_lan ? '未整形 LAN ' : '') + q.kind + ' ' + q.handle + ' 积压 ' + backlog + estimate +
        ' · 丢弃 ' + (q.drops ?? '未知') + ' · 超限 ' + (q.overlimits ?? '未知') + ' · 重排队 ' + (q.requeues ?? '未知'));
  }
  const active = nss.ecm_active || nss.hw_flowtable_active ||
      nss.hw_prio_active || nss.qdisc_active;
  if (active) {
    details.push('硬件加速路径下，终端计数仅覆盖经过 TC 的流量');
  }

  const failed = nss.reason && nss.reason !== 'ok';
  let state = 'info';
  let status = nss.hw_prio_active ? '队列映射' : '未启用整形';
  if (nss.qdisc_active && nss.verified && nss.reason === 'ok') {
    state = 'ok';
    status = '上行队列已核验';
    let path = nss.lanes ? 'DSA 分道，LAN 不限速' : '物理口直连';
    if (nss.backend === 'qca_ppe') {
      path = 'PPE 上行端口';
    }
    const lane = nss.fastlane ? '，游戏快车道' : '';
    const rate = nss.ul_kbit / 1000;
    details.push(`${label} · ${nss.shaper_dev} ↑${rate} Mbps（${path}${lane}）`);
  } else if (failed || nss.qdisc_active) {
    state = 'warn';
    status = `未核验 · ${nss.reason || 'unknown'}`;
  }
  if (nss.hw_prio_active) {
    const games = nss.fastlane ? '游戏/VIP 0:9，' : '';
    details.push(`campusqos_hw 入表前队列映射 · ${games}媒体 0:5`);
  }

  pill.style.display = active || failed ? '' : 'none';
  pill.className = `cq-pill ${state}`;
  pill.lastChild.textContent = `${label} ${status}`;
  pill.title = details.join('。');
  note.style.display = details.length ? 'flex' : 'none';
  note.textContent = pill.title;
}

return view.extend({
	_paused: false,
	_interval: 2,
	_filter: '',
	_sortBy: 'rate',
	_pollFn: null,
	_lastData: null,

	load: function() {
		if (!L.hasViewPermission()) return callSummary().then(summary => ({ summary }));
		const t0 = performance.now();
		return callStats().then(function(d) {
			return { data: d || {}, rtt: performance.now() - t0 };
		}).catch(function() {
			return { data: {}, rtt: 0 };
		});
	},

	_injectCss: function() {
		if (document.getElementById('cq-css')) return;
		const s = document.createElement('style');
		s.id = 'cq-css';
		s.textContent = [
			'.cq-wrap{--cq-bd:rgba(128,128,128,.2);--cq-bg:rgba(128,128,128,.045);font-variant-numeric:tabular-nums;}',
			'.cq-hero{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:16px 18px;border:1px solid var(--cq-bd);border-radius:12px;background:var(--cq-bg);margin-bottom:12px;}',
			'.cq-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:10px 14px;border:1px solid var(--cq-bd);border-radius:10px;background:var(--cq-bg);margin-bottom:14px;}',
			'.cq-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:12px;margin-bottom:14px;}',
			'.cq-grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px;margin-bottom:14px;}',
			'.cq-card{padding:14px 16px;border:1px solid var(--cq-bd);border-radius:12px;background:var(--cq-bg);}',
			'.cq-kpi-top{display:flex;justify-content:space-between;align-items:center;font-size:12px;opacity:.76;margin-bottom:4px;gap:6px;}',
			'.cq-kpi-v{font-size:23px;font-weight:700;line-height:1.18;letter-spacing:-.3px;}',
			'.cq-kpi-s{font-size:11.5px;opacity:.72;margin-top:6px;line-height:1.4;}',
			'.cq-pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--cq-bd);white-space:nowrap;}',
			'.cq-pill.ok{color:#10b981;border-color:rgba(16,185,129,.35);background:rgba(16,185,129,.1);}',
			'.cq-pill.warn{color:#f59e0b;border-color:rgba(245,158,11,.35);background:rgba(245,158,11,.1);}',
			'.cq-pill.info{color:#3b82f6;border-color:rgba(59,130,246,.35);background:rgba(59,130,246,.1);}',
			'.cq-pill.game{color:#8b5cf6;border-color:rgba(139,92,246,.35);background:rgba(139,92,246,.12);}',
			'.cq-pill.bulk{color:#ef4444;border-color:rgba(239,68,68,.35);background:rgba(239,68,68,.1);}',
			'.cq-dot{width:7px;height:7px;border-radius:50%;background:currentColor;display:inline-block;}',
			'.cq-svg{width:100%;height:112px;display:block;}',
			'.cq-stack{display:flex;height:13px;border-radius:8px;overflow:hidden;background:rgba(128,128,128,.16);margin:10px 0 8px;}',
			'.cq-seg{height:100%;transition:width .3s ease;}',
			'.cq-leg{display:flex;flex-wrap:wrap;gap:12px;font-size:11.5px;opacity:.88;}',
			'.cq-leg-i{display:inline-flex;align-items:center;gap:5px;}',
			'.cq-sw{width:9px;height:9px;border-radius:3px;display:inline-block;}',
			'.cq-share{height:5px;border-radius:4px;background:rgba(128,128,128,.18);overflow:hidden;margin-top:4px;width:110px;}',
			'.cq-share-f{height:100%;background:linear-gradient(90deg,#10b981,#3b82f6);}',
			'.cq-tbl{width:100%;border-collapse:collapse;font-size:12.5px;}',
			'.cq-tbl th,.cq-tbl td{padding:8px 9px;border-bottom:1px solid var(--cq-bd);text-align:left;vertical-align:middle;}',
			'.cq-tbl th{font-size:11.5px;opacity:.72;font-weight:600;white-space:nowrap;}',
			'.cq-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;}',
			'.cq-btns{display:inline-flex;gap:5px;flex-wrap:wrap;align-items:center;}',
			'.cq-bxs{padding:3px 8px!important;font-size:11.5px!important;height:auto!important;border-radius:6px!important;}',
			'.cq-ctrls{display:flex;flex-wrap:wrap;gap:6px;align-items:center;}',
			'.cq-ctrls select,.cq-ctrls input,.cq-ctrls button{height:30px;font-size:12px;border-radius:6px;}',
			'.cq-nss-note{display:none;align-items:flex-start;gap:8px;padding:9px 12px;border-radius:8px;border:1px solid rgba(16,185,129,.32);background:rgba(16,185,129,.08);font-size:12px;line-height:1.5;margin-bottom:10px;}'
		].join('\n');
		document.head.appendChild(s);
	},

	_openSpeedtestModal: function(onDone) {
		const urlInp = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'style': 'width:100%;box-sizing:border-box;',
			'placeholder': '留空自动使用内置测速源（Cloudflare / 阿里 / 腾讯镜像）'
		});
		const statusBox = E('div', { 'style': 'padding:10px 12px;border-radius:8px;border:1px solid rgba(128,128,128,.25);background:rgba(128,128,128,.05);font-size:12.5px;line-height:1.6;' },
			'点击「开始测速」，自动测量当前带宽（检测到 CampusMWAN 加权多线时自动多口并发实测并汇总聚合总速）。');
		const dlLbl = E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '推荐下行上限 (Mbps)');
		const ulLbl = E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '当前上行上限 (Mbps，未修改则保留)');
		const dlInp = E('input', { 'type': 'number', 'step': '0.01', 'min': '0', 'max': '10000', 'class': 'cbi-input-text', 'placeholder': '下行 Mbps' });
		const ulInp = E('input', { 'type': 'number', 'step': '0.01', 'min': '0', 'max': '10000', 'class': 'cbi-input-text', 'placeholder': '上行 Mbps' });
		let lastStRes = null;
		let uploadEdited = false;
		ulInp.addEventListener('input', () => { uploadEdited = true; });
		const mwanSyncCb = E('input', {
			'type': 'checkbox',
			'change': function() {
				if (!lastStRes || !lastStRes.mwan_multi || !lastStRes.complete) return;
				if (mwanSyncCb.checked) {
					dlLbl.textContent = '下行回退上限 (Mbps)';
					ulLbl.textContent = '上行回退上限 (Mbps)';
					dlInp.value = String(lastStRes.rec_per_wan_dl_mbps);
				} else {
					dlLbl.textContent = '静态聚合总下行上限 (Mbps)';
					ulLbl.textContent = '静态聚合总上行上限 (Mbps)';
					dlInp.value = String(lastStRes.rec_agg_dl_mbps);
				}
			}
		});
		const mwanSyncWrap = E('label', { 'style': 'display:none;align-items:center;gap:8px;font-size:12.5px;cursor:pointer;padding:8px 10px;border-radius:8px;border:1px solid rgba(59,130,246,.32);background:rgba(59,130,246,.08);' }, [
			mwanSyncCb,
			E('span', {}, '启用 CampusMWAN 动态联动（按已验证的瓶颈组计算容量）')
		]);
		const applyBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'disabled': 'disabled',
			'click': function() {
				if (!lastStRes || !lastStRes.cap_state || !lastStRes.complete ||
				    lastStRes.diagnostic_only || lastStRes.asymmetric) return;
				const d = readRate(dlInp, 10000);
				const u = uploadEdited ? readRate(ulInp, 10000) : lastStRes.cap_state.ul;
				if (d === null || u === null) return;
				const ms = lastStRes.mwan_multi ? (mwanSyncCb.checked ? 1 : 0) : -1;
				if (!confirmUpload(lastStRes.cap_state, ms, u)) return;
				applyBtn.disabled = runBtn.disabled = true;
				applyCaps(d, u, ms, !uploadEdited, lastStRes.cap_state).then((r) => {
					if (!r || !r.ok) return showWriteError(r);
					ui.hideModal();
					const extra = r.mwan_sync ? '（已开启 MWAN 动态伸缩 + 单流防爆）' : '';
					ui.addNotification(null, E('p', {}, document.createTextNode(
						'已保存并重载：下行 ' + r.dl_mbps + ' Mbps / 上行 ' + r.ul_mbps + ' Mbps' + extra)), 'info');
					if (onDone) onDone();
				}).catch(showWriteError).finally(() => { applyBtn.disabled = runBtn.disabled = false; });
			}
		}, '保存并重载');

		const runBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-positive',
			'click': function() {
				runBtn.disabled = true;
				mwanSyncWrap.style.display = 'none';
				lastStRes = null;
				dlInp.value = '';
				applyBtn.disabled = true;
				runBtn.textContent = '正在测速...';
				statusBox.textContent = '正在并发下载采样测速，请稍候...';
				callSpeedtest(urlInp.value || '').then(function(res) {
					runBtn.disabled = false;
					runBtn.textContent = '重新测速';
					if (res && res.ok) {
						lastStRes = res;
						statusBox.replaceChildren();
						uploadEdited = false;
						ulInp.value = String(res.existing_ul_cap ?? res.rec_ul_mbps ?? 0);
						if (res.autorate)
							statusBox.appendChild(E('div', {}, 'AutoRate 已启用，运行时优先使用动态限速。'));

						if (!res.cap_state) {
							statusBox.textContent = '请先更新 CampusQoS RPC 服务，再应用测速结果。';
							return;
						}
						if (res.asymmetric || res.diagnostic_only || !res.complete) {
							statusBox.appendChild(E('div', {}, res.asymmetric
								? '线路速率差异超过 2 倍，不建议使用统一单线限速。请按实测结果手动配置。'
								: '测速未覆盖全部线路或传输中断，仅供诊断，不生成推荐值。'));
							for (const w of (res.wans || [])) {
								const details = (w.dev || '默认线路') + ' · ' + Number(w.dl_mbps).toFixed(2) +
									' Mbps · curl ' + w.exit_code + ' · ' + fmtBytes(w.bytes) +
									' / ' + Number(w.elapsed_s).toFixed(2) + ' s';
								statusBox.appendChild(E('div', {}, document.createTextNode(details)));
							}
							return;
						}
						if (res.mwan_multi) {
							statusBox.appendChild(E('div', {}, [
								E('strong', { 'style': 'color:#10b981;' }, document.createTextNode('多线并发测速结果 · ' + res.source)),
								'（', '符合条件 ' + res.eligible + '，已测 ' + res.attempted + '，成功 ' + res.succeeded + '）：成功线路合计 ',
								E('strong', { 'style': 'color:#3b82f6;' }, Number(res.dl_mbps).toFixed(1) + ' Mbps'),
								' · 单线均值 ', E('strong', {}, Number(res.per_wan_dl_mbps).toFixed(1) + ' Mbps')
							]));
							const pills = (res.wans || []).map(function(w) {
								return E('span', {
									'class': 'cq-pill ' + (w.ok ? 'ok' : 'bulk'),
									'style': 'margin-top:6px;font-size:11.5px;'
								}, document.createTextNode(w.name + ' (' + w.dev + '): ' + (w.ok ? (Number(w.dl_mbps).toFixed(1) + ' Mbps') : '超时/无速')));
							});
							statusBox.appendChild(E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;margin-top:4px;' }, pills));
							mwanSyncWrap.style.display = 'flex';
							mwanSyncCb.checked = !!res.existing_mwan_sync;
							mwanSyncCb.dispatchEvent(new Event('change'));
						} else {
							mwanSyncWrap.style.display = 'none';
							dlLbl.textContent = '推荐下行上限 (Mbps)';
							ulLbl.textContent = '当前上行上限 (Mbps，未修改则保留)';
							statusBox.appendChild(E('div', {}, [
								E('strong', { 'style': 'color:#10b981;' }, document.createTextNode('测速完成 · ' + res.source)),
								'：实测下行 ', E('strong', {}, Number(res.dl_mbps).toFixed(1) + ' Mbps'),
								'（建连 ' + Number(res.connect_ms).toFixed(1) + ' ms）→ 推荐 92% 整形值：',
								E('strong', { 'style': 'color:#3b82f6;' }, res.rec_dl_mbps + ' Mbps')
							]));
							dlInp.value = String(res.rec_dl_mbps);
						}
						applyBtn.disabled = false;
					} else {
						statusBox.textContent = '测速失败：' + ((res && res.error) || '请检查外网连接');
					}
				}).catch(function(err) {
					runBtn.disabled = false;
					runBtn.textContent = '重新测速';
					statusBox.textContent = '测速 RPC 失败：' + String(err);
				});
			}
		}, '开始测速');

		ui.showModal('⚡ 一键测速校准 CampusQoS 整形带宽', [
			E('div', { 'style': 'display:grid;gap:10px;margin:8px 0 14px;' }, [
				E('label', {}, [E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '测速下载源（可选，支持校内高速镜像 URL）'), urlInp]),
				statusBox,
				mwanSyncWrap,
				E('div', { 'style': 'display:grid;grid-template-columns:1fr 1fr;gap:10px;' }, [
					E('label', {}, [dlLbl, dlInp]),
					E('label', {}, [ulLbl, ulInp])
				])
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '关闭'),
				' ',
				runBtn,
				' ',
				applyBtn
			])
		]);
	},

	_openCustomCapModal: function(c, onDone) {
		const dlCur = Math.round((Number(c.dl_cap_bps) || 0) / 1000);
		const ulCur = Math.round((Number(c.ul_cap_bps) || 0) / 1000);
		const dlInp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': String(dlCur), 'min': '0', 'max': '10000000', 'placeholder': 'KB/s (0=不限)' });
		const ulInp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': String(ulCur), 'min': '0', 'max': '10000000', 'placeholder': 'KB/s (0=不限)' });
		const prSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'normal', 'selected': c.prio === 'normal' ? 'selected' : null }, '标准优先级'),
			E('option', { 'value': 'gaming', 'selected': c.prio === 'gaming' ? 'selected' : null }, '电竞 VIP（P0 全流量免排队）'),
			E('option', { 'value': 'bulk',   'selected': c.prio === 'bulk'   ? 'selected' : null }, '下载限权（游戏活跃时额外压低）')
		]);
		ui.showModal('精确热控', [
			E('p', {}, document.createTextNode(c.host ? (c.host + ' (' + c.ip + ')') : c.ip)),
			E('div', { 'style': 'display:grid;gap:10px;margin:8px 0 14px;' }, [
				E('label', {}, [E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '下行限速（KB/s，如 12500 = 100 Mbps，0 = 不限）'), dlInp]),
				E('label', {}, [E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '上行限速（KB/s，如 2500 = 20 Mbps，0 = 不限）'), ulInp]),
				E('label', {}, [E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '流控优先级'), prSel])
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '取消'),
				' ',
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function() {
						const dVal = readRate(dlInp, 10000000, true);
						const uVal = readRate(ulInp, 10000000, true);
						if (dVal === null || uVal === null) return;
						callSetClient(c.ip, dVal, uVal, prSel.value, c.lease_epoch || 'unknown').then((r) => {
							if (!r || !r.ok) return showWriteError(r);
							ui.hideModal();
							ui.addNotification(null, E('p', {}, document.createTextNode(
								'已保存 ' + c.ip + ' (下=' + dVal + ' KB/s, 上=' + uVal + ' KB/s, ' + prSel.value + ')')), 'info');
							if (onDone) onDone();
						}).catch(showWriteError);
					}
				}, '立即写入 BPF Map')
			])
		]);
	},

	_makeChart: function(title, leg1, col1, leg2, col2) {
		const svg = createSvg('svg', { 'class': 'cq-svg', 'viewBox': '0 0 400 112', 'preserveAspectRatio': 'none' });
		for (let g = 1; g <= 3; g++) {
			const y = (g * 28).toFixed(1);
			svg.appendChild(createSvg('line', { x1: '0', y1: y, x2: '400', y2: y, stroke: 'rgba(128,128,128,.16)', 'stroke-width': '1', 'stroke-dasharray': '3,3' }));
		}
		const a1 = createSvg('path', { fill: col1, 'fill-opacity': '0.15', d: '' });
		const a2 = createSvg('path', { fill: col2, 'fill-opacity': '0.12', d: '' });
		const l1 = createSvg('path', { fill: 'none', stroke: col1, 'stroke-width': '2', 'stroke-linejoin': 'round', d: '' });
		const l2 = createSvg('path', { fill: 'none', stroke: col2, 'stroke-width': '2', 'stroke-linejoin': 'round', d: '' });
		svg.appendChild(a1); svg.appendChild(a2); svg.appendChild(l1); svg.appendChild(l2);
		const peakEl = E('span', { 'style': 'font-size:11.5px;opacity:.72;' }, '峰值: -');
		return {
			node: E('div', { 'class': 'cq-card' }, [
				E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:13px;font-weight:700;' }, [E('span', {}, title), peakEl]),
				svg,
				E('div', { 'class': 'cq-leg', 'style': 'margin-top:6px;' }, [
					E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:' + col1 }), leg1]),
					E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:' + col2 }), leg2])
				])
			]),
			a1: a1, a2: a2, l1: l1, l2: l2, peak: peakEl
		};
	},

	_schedulePoll(refreshFn, hostEl) {
		if (this._pollFn) poll.remove(this._pollFn);
		const tick = () => {
			if (this._pollFn !== tick) return Promise.resolve();
			if (!hostEl.isConnected) {
				poll.remove(tick);
				this._pollFn = null;
				this._lastData = null;
				return Promise.resolve();
			}
			if (this._paused || document.hidden) return Promise.resolve();
			return refreshFn();
		};
		this._pollFn = tick;
		poll.add(tick, this._interval);
	},

	render: function(initial) {
		if (initial?.summary) {
			const card = E('div', { 'class': 'cbi-section' });
			const show = s => card.replaceChildren(E('h2', {}, 'CampusQoS'), E('p', {},
				'覆盖状态 ' + s.coverage_state + ' · ' + s.reason + ' · 内存 ' + s.pressure +
				' · 策略版本 ' + (s.applied_generation ?? '—') + ' · 终端数 ' + (s.clients ?? '—') +
				' · 样本年龄 ' + (s.age_ms ?? '—') + ' ms'));
			show(initial.summary);
			poll.add(() => callSummary().then(show), 2);
			return card;
		}
		this._injectCss();
		const self = this;

		const statusPill = E('span', { 'class': 'cq-pill ok' }, [E('span', { 'class': 'cq-dot' }), E('span', {}, '加载中...')]);
		const nssPill = E('span', { 'class': 'cq-pill ok', 'style': 'display:none;' }, [E('span', { 'class': 'cq-dot' }), E('span', {}, 'NSS')]);
		const gradePill = E('span', { 'class': 'cq-pill ok' }, '评级 -');
		const latPill = E('span', { 'class': 'cq-pill info' }, 'RTT - ms');
		const gamePill = E('span', { 'class': 'cq-pill info' }, '电竞通道就绪');
		const mwanPill = E('span', { 'class': 'cq-pill ok', 'style': 'display:none;' }, 'MWAN 联动');
		const capPill = E('span', { 'class': 'cq-pill' }, '全局上限: 不限速');
		const rttPill = E('span', { 'class': 'cq-pill info' }, 'RPC - ms');
		const ecnNotice = E('div', { 'class': 'alert-message warning', 'style': 'display:none' },
			'CampusQoS 已启用 ECN，但 CampusGuard 配置会清除 br-lan 入站 ECN。部分连接可能无法协商 ECN，标记计数不代表对端收到拥塞通知。');
		const historyWindow = E('div', { 'class': 'cq-kpi-s' });
		const nssNoteEl = E('div', { 'class': 'cq-nss-note' });

		const pauseBtn = E('button', {
			'class': 'cbi-button cbi-button-neutral',
			'click': function() {
				self._paused = !self._paused;
				pauseBtn.textContent = self._paused ? '继续刷新' : '暂停';
			}
		}, '暂停');

		const intSel = E('select', {
			'change': function(ev) {
				self._interval = Math.max(1, parseInt(ev.target.value, 10) || 2);
				self._schedulePoll(doRefresh, dashboardNode);
			}
		}, [
			E('option', { 'value': '1' }, '1s 刷新'),
			E('option', { 'value': '2', 'selected': 'selected' }, '2s 刷新'),
			E('option', { 'value': '5' }, '5s 刷新')
		]);

		const mkKpi = function(title, color) {
			const v = E('div', { 'class': 'cq-kpi-v', 'style': 'color:' + color }, '0');
			const r = E('span', { 'style': 'font-size:11px;font-weight:600;opacity:.85;' }, '-');
			const s = E('div', { 'class': 'cq-kpi-s' }, '-');
			return {
				node: E('div', { 'class': 'cq-card' }, [
					E('div', { 'class': 'cq-kpi-top' }, [E('span', {}, title), r]),
					v, s
				]),
				v: v, r: r, s: s
			};
		};

		const kDl = mkKpi('实时总下行速率', '#10b981');
		const kUl = mkKpi('实时总上行速率', '#3b82f6');
		const kGm = mkKpi('P0 电竞极速通道', '#8b5cf6');
		const kDr = mkKpi('EDT 整形丢包', '#f59e0b');
		const kPr = mkKpi('协议分布 (TCP / UDP)', '#06b6d4');
		const kCl = mkKpi('活跃 IPv4 主机', '#ec4899');

		const chBw = this._makeChart('实时总带宽趋势 (下行 vs 上行)', '下行 ↓', '#10b981', '上行 ↑', '#3b82f6');
		const chLat = this._makeChart('链路排队延迟趋势 (+ΔRTT ms)', '排队膨胀 +ΔRTT (ms)', '#06b6d4', '拥塞阈值线 (ms)', '#f59e0b');
		const chGm = this._makeChart('电竞高优包 vs EDT 丢包趋势 (pps)', 'P0 游戏/语音 pps', '#8b5cf6', 'EDT 整形丢包 pps', '#ef4444');

		// Priority tier stacked bar (P0 gaming/ACK, P1-Media live stream, P1 normal, P2 bulk)
		const tSeg0 = E('div', { 'class': 'cq-seg', 'style': 'background:#8b5cf6;width:0%' });
		const tSegM = E('div', { 'class': 'cq-seg', 'style': 'background:#14b8a6;width:0%' });
		const tSeg1 = E('div', { 'class': 'cq-seg', 'style': 'background:#3b82f6;width:0%' });
		const tSeg2 = E('div', { 'class': 'cq-seg', 'style': 'background:#f59e0b;width:0%' });
		const tLeg0 = E('span', {}, 'P0 电竞/ACK 0%');
		const tLegM = E('span', {}, 'P1-Media 直播护航 0%');
		const tLeg1 = E('span', {}, 'P1 标准交互 0%');
		const tLeg2 = E('span', {}, 'P2 限权大象流 0%');

		// Packet size histogram bar
		const sSeg0 = E('div', { 'class': 'cq-seg', 'style': 'background:#10b981;width:0%' });
		const sSeg1 = E('div', { 'class': 'cq-seg', 'style': 'background:#8b5cf6;width:0%' });
		const sSeg2 = E('div', { 'class': 'cq-seg', 'style': 'background:#3b82f6;width:0%' });
		const sSeg3 = E('div', { 'class': 'cq-seg', 'style': 'background:#f59e0b;width:0%' });
		const sLeg0 = E('span', {}, '≤128B (ACK/Tick) 0%');
		const sLeg1 = E('span', {}, '129-512B (游戏/语音) 0%');
		const sLeg2 = E('span', {}, '513-1024B (交互) 0%');
		const sLeg3 = E('span', {}, '>1024B (大包下载) 0%');

		// Client table controls
		const searchInp = E('input', {
			'type': 'text',
			'placeholder': '搜索设备名 / IP...',
			'style': 'padding:0 10px;border:1px solid var(--cq-bd);min-width:170px;',
			'input': function(ev) {
				self._filter = (ev.target.value || '').toLowerCase();
				if (self._lastData) renderClients(self._lastData);
			}
		});
		const sortSel = E('select', {
			'change': function(ev) {
				self._sortBy = ev.target.value;
				if (self._lastData) renderClients(self._lastData);
			}
		}, [
			E('option', { 'value': 'rate' }, '按实时网速排序'),
			E('option', { 'value': 'bytes' }, '按累计流量排序'),
			E('option', { 'value': 'game' }, '按游戏高优包排序'),
			E('option', { 'value': 'drop' }, '按限速丢包排序')
		]);
		const tblBody = E('tbody', {});

		const applyQuick = (ip, request, label) => {
			request.then((r) => {
				if (!r || !r.ok) return showWriteError(r);
				ui.addNotification(null, E('p', {}, document.createTextNode('已保存 ' + ip + ' → ' + label + (r.enabled === false && r.priority === 'gaming' ? '，该规则仍已禁用' : ''))), 'info');
				doRefresh();
			}).catch(showWriteError);
		};

		const renderClients = function(d) {
			const g = d.global || {};
			const totalLive = (Number(g.dl_bps) || 0) + (Number(g.ul_bps) || 0);
			let list = (d.clients || []).slice();
			if (self._filter) {
				list = list.filter(function(c) {
					return (((c.host || '') + ' ' + (c.ip || '')).toLowerCase().indexOf(self._filter) !== -1);
				});
			}
			list.sort(function(a, b) {
				if (self._sortBy === 'bytes') return ((b.rx_bytes + b.tx_bytes) - (a.rx_bytes + a.tx_bytes));
				if (self._sortBy === 'game') return ((b.game_pkts || 0) - (a.game_pkts || 0));
				if (self._sortBy === 'drop') return (((b.dl_dropped || 0) + (b.ul_dropped || 0)) - ((a.dl_dropped || 0) + (a.ul_dropped || 0)));
				return (((b.rx_bps || 0) + (b.tx_bps || 0)) - ((a.rx_bps || 0) + (a.tx_bps || 0)));
			});

			const frag = document.createDocumentFragment();
			if (!list.length) {
				frag.appendChild(E('tr', {}, [E('td', { 'colspan': '7', 'style': 'text-align:center;padding:18px;opacity:.65;' }, '暂无匹配终端流量记录')]));
			} else {
				list.forEach(function(c) {
					const cLive = (Number(c.rx_bps) || 0) + (Number(c.tx_bps) || 0);
					const share = d.rates_valid && d.counter_source === 'tc' && totalLive > 0 ? Math.min(100, (cLive * 100) / totalLive) : 0;
					const cPkts = (Number(c.rx_pkts) || 0) + (Number(c.tx_pkts) || 0);
					const cDrop = (Number(c.dl_dropped) || 0) + (Number(c.ul_dropped) || 0);
					const dropPct = dropPercent(cDrop, cPkts);
					const tcpP = Number(c.tcp_pkts) || 0, udpP = Number(c.udp_pkts) || 0;
					const tuTot = tcpP + udpP;
					const udpPct = tuTot > 0 ? Math.round((udpP * 100) / tuTot) : 0;
					const activeTag = (c.ago_s || 0) <= 5
						? E('span', { 'style': 'color:#10b981;font-size:11px;margin-left:5px;' }, '● 活跃')
						: E('span', { 'style': 'opacity:.55;font-size:11px;margin-left:5px;' }, (c.ago_s || 0) + 's前');
					const pPill = c.prio === 'gaming'
						? E('span', { 'class': 'cq-pill game' }, '电竞 VIP')
						: (c.prio === 'bulk' ? E('span', { 'class': 'cq-pill bulk' }, '下载限权') : E('span', { 'class': 'cq-pill' }, '标准'));

					frag.appendChild(E('tr', {}, [
						E('td', {}, [
							E('div', { 'style': 'font-weight:600;' }, [document.createTextNode(c.host || '未命名终端'), activeTag]),
							E('div', { 'class': 'cq-mono', 'style': 'opacity:.72;font-size:11.5px;' }, document.createTextNode(c.ip))
						]),
						E('td', {}, [
							E('div', { 'class': 'cq-mono', 'style': 'font-weight:600;color:#10b981;' }, '↓ ' + fmtRate(c.rx_bps)),
							E('div', { 'class': 'cq-mono', 'style': 'font-size:11.5px;color:#3b82f6;' }, '↑ ' + fmtRate(c.tx_bps) + ' · ' + (d.rates_valid && d.counter_source === 'tc' ? share.toFixed(0) + '%' : '—')),
							E('div', { 'class': 'cq-share' }, E('div', { 'class': 'cq-share-f', 'style': 'width:' + share.toFixed(1) + '%' }))
						]),
						E('td', { 'class': 'cq-mono' }, [
							E('div', {}, '↓ ' + (c.rx_pps ?? '—') + ' / ↑ ' + (c.tx_pps ?? '—') + ' pps'),
							E('div', { 'style': 'font-size:11px;opacity:.72;' }, 'TCP ' + (100 - udpPct) + '% · UDP ' + udpPct + '%')
						]),
						E('td', { 'class': 'cq-mono' }, [
							E('div', {}, '↓ ' + fmtBytes(c.counters_u64?.rx_bytes ?? c.rx_bytes)),
							E('div', { 'style': 'font-size:11.5px;opacity:.76;' }, '↑ ' + fmtBytes(c.counters_u64?.tx_bytes ?? c.tx_bytes))
						]),
						E('td', { 'class': 'cq-mono' }, [
							E('div', { 'style': 'color:#8b5cf6;font-weight:600;' }, (c.game_pps ?? '—') + ' pps'),
							E('div', { 'style': 'font-size:11px;opacity:.72;' }, fmtNum(c.game_pkts) + ' 包 · ' + fmtBytes(c.counters_u64?.game_bytes ?? c.game_bytes))
						]),
						E('td', {}, [
							pPill,
							E('div', { 'class': 'cq-mono', 'style': 'font-size:11px;opacity:.75;margin-top:3px;' },
								'限: ' + fmtCap(c.dl_cap_bps) + ' / ' + fmtCap(c.ul_cap_bps)),
							E('div', { 'class': 'cq-mono', 'style': 'font-size:11px;opacity:.72;' },
								'丢包: ' + fmtNum(cDrop) + ' (' + dropPct.toFixed(2) + '%)')
						]),
						E('td', { 'style': 'text-align:right;' }, E('div', { 'class': 'cq-btns', 'style': 'justify-content:flex-end;' }, [
							E('button', { 'class': 'cbi-button cbi-button-apply cq-bxs', 'click': function() { applyQuick(c.ip, callSetPriority(c.ip, 'gaming', c.lease_epoch || 'unknown'), '电竞 VIP（保留原限速和启用状态）'); } }, '电竞VIP'),
							E('button', { 'class': 'cbi-button cbi-button-action cq-bxs', 'title': '限制为 20 Mbps (2500 KB/s) 下行 + 5 Mbps 上行', 'click': function() { applyQuick(c.ip, callSetClient(c.ip, 2500, 625, 'bulk', c.lease_epoch || 'unknown'), '限速 20 Mbps'); } }, '限20M'),
							E('button', { 'class': 'cbi-button cbi-button-action cq-bxs', 'title': '限制为 50 Mbps (6250 KB/s) 下行 + 10 Mbps 上行', 'click': function() { applyQuick(c.ip, callSetClient(c.ip, 6250, 1250, 'bulk', c.lease_epoch || 'unknown'), '限速 50 Mbps'); } }, '限50M'),
							E('button', { 'class': 'cbi-button cbi-button-neutral cq-bxs', 'click': function() { self._openCustomCapModal(c, doRefresh); } }, '自定义'),
							E('button', { 'class': 'cbi-button cbi-button-reset cq-bxs', 'click': function() { applyQuick(c.ip, callSetClient(c.ip, 0, 0, 'normal', c.lease_epoch || 'unknown'), '恢复默认'); } }, '恢复')
						]))
					]));
				});
			}
			tblBody.replaceChildren(frag);
		};

		const updateUI = function(d, rtt) {
			d = d || {};
			self._lastData = d;
			const cfg = d.config || {};
			const g = d.global || {};
			const pr = d.proto || {};
			const tr = d.tiers || {};
			const sz = d.pkt_sizes || {};
			const lat = d.latency || {};
			const ar = d.autorate || {};
			const mw = d.mwan || {};
			const cls = d.clients || [];
			ecnNotice.style.display = cfg.ecn_enabled && d.guard_clear_ecn !== false ? '' : 'none';
			ecnNotice.textContent = d.guard_clear_ecn === true ? '检测到 ECN 清除策略，请核对入站配置。' : 'ECN 协同状态尚未验证。';

			// Top status strip
			statusPill.className = 'cq-pill ' + (d.running && !d.degraded ? 'ok' : 'warn');
			statusPill.lastChild.textContent = !d.running ? (d.reason === 'stale' ? '样本已过期' : '数据不可用') : d.degraded
				? '测量状态 ' + (d.coverage_state || 'unknown') + ' · ' + (d.reason || 'unknown')
				: 'eBPF clsact/TCX 双向在线 · ' + (d.iface || 'br-lan');
			if (d.running && d.policy_generation) statusPill.lastChild.textContent += ' · 策略版本 ' + d.policy_generation;

			renderOffloadStatus(d, nssPill, nssNoteEl);

			const gr = d.probe_ok === false ? 'N/A' : (lat.grade || 'N/A');
			gradePill.className = 'cq-pill ' + (gr === 'A+' || gr === 'A' ? 'ok' : (gr === 'B' ? 'warn' : (gr === 'N/A' ? 'info' : 'bulk')));
			gradePill.textContent = gr === 'A+' ? 'A+ 电竞零抖动' : (gr === 'A' ? 'A 流畅' : (gr === 'B' ? 'B 轻度排队' : (gr === 'N/A' ? '延迟探测中' : (gr + ' 链路拥塞'))));
			latPill.textContent = (lat.samples > 0 && gr !== 'N/A')
				? ('RTT ' + Number(lat.cur_ms || 0).toFixed(1) + 'ms (基线 ' + Number(lat.base_ms || 0).toFixed(1) + ' · +Δ' + Number(lat.delta_ms || 0).toFixed(1) + 'ms · 抖动 ' + Number(lat.jitter_ms || 0).toFixed(1) + 'ms)')
				: (d.probe_sequence ? '探测丢失 · 近期丢包 ' + lat.loss_pct + '%' : 'RTT 采样中...');
			if (d.reflectors_covered != null) latPill.textContent += ' · 近期响应节点 ' + d.reflectors_covered;

			if (d.low_confidence) latPill.textContent += ' · 仅一个节点响应，可信度低';
			if (cfg.game_active) {
				gamePill.className = 'cq-pill game';
				gamePill.textContent = '电竞护航已激活 · 动态预留 ' + (cfg.game_reserve_pct ?? 15) + '% 余量';
			} else {
				gamePill.className = 'cq-pill info';
				gamePill.textContent = cfg.game_prio ? '电竞 P0 通道待命中（常规满速）' : '电竞优先已关闭';
			}

			const arTag = ar.enabled
				? ('AutoRate(' + (ar.state === 'backing_off' ? '拥塞降速' : (ar.state === 'probing_up' ? '顺畅提速' : '稳态')) + ', 调速 ' + (ar.adjustments || 0) + '次) ')
				: '';
			const dlCap = Number(cfg.eff_dl_bps || cfg.dl_rate_bps) || 0;
			const ulCap = Number(cfg.eff_ul_bps || cfg.ul_rate_bps) || 0;
			const capTxt = (dlCap > 0 || ulCap > 0)
				? (arTag + '上限: ↓' + (dlCap > 0 ? fmtRate(dlCap) : '不限速') + ' / ↑' + (ulCap > 0 ? fmtRate(ulCap) : '不限速'))
				: '全局上限: 监控模式（不限速）';
			capPill.textContent = capTxt;

			const healthy = mw.effective_healthy_wans ?? mw.healthy_wans;
			const configured = mw.effective_configured_wans ?? mw.configured_wans;
			mwanPill.style.display = mw.sync_enabled ? '' : 'none';
			mwanPill.className = 'cq-pill ' + (d.sync_reason === 'ok' ? 'ok' : 'warn');
			mwanPill.textContent = 'MWAN · ' + (healthy ?? '—') + '/' + (configured ?? '—') +
				' · ' + (d.sync_reason || 'unknown');

			rttPill.textContent = 'RPC ' + (rtt > 0 ? rtt.toFixed(1) : '<1') + ' ms · 运行 ' + fmtDuration(d.uptime_s || 0);

			// 6 KPI Cards
			const hwTag = ' · ' + (d.counter_source || 'unknown');
			kDl.v.textContent = fmtRate(g.dl_bps);
			kDl.r.textContent = '峰值 ' + fmtRate(g.peak_dl_bps);
			kDl.s.textContent = '累计 ' + fmtBytes(g.counters_u64?.rx_bytes ?? g.rx_bytes) + ' · ' + (g.rx_pps ?? '—') + ' pps' + hwTag;

			kUl.v.textContent = fmtRate(g.ul_bps);
			kUl.r.textContent = '峰值 ' + fmtRate(g.peak_ul_bps);
			kUl.s.textContent = '累计 ' + fmtBytes(g.counters_u64?.tx_bytes ?? g.tx_bytes) + ' · ' + (g.tx_pps ?? '—') + ' pps' + hwTag;

			kGm.v.textContent = g.game_pps == null ? '—' : g.game_pps + ' pps';
			kGm.r.textContent = '峰值 ' + (g.peak_game_pps || 0) + ' pps';
			kGm.s.textContent = '游戏 ' + fmtBytes(g.counters_u64?.game_bytes ?? g.game_bytes) + ' (' + fmtNum(g.game_pkts) + '包) · ACK加速 ' + fmtNum(g.ack_pkts);

			const totDrop = (Number(g.dl_dropped) || 0) + (Number(g.ul_dropped) || 0);
			const totPkts = (Number(tr.p0_pkts) || 0) + (Number(tr.p1_pkts) || 0) + (Number(tr.p2_pkts) || 0);
			const dropPct = dropPercent(totDrop, totPkts);
			const ecnCnt = Number(g.ecn_marked) || 0;
			kDr.v.textContent = fmtNum(totDrop);
			kDr.r.textContent = dropPct.toFixed(2) + '% 丢包 · ECN ' + fmtNum(ecnCnt);
			kDr.s.textContent = '单设备 ' + fmtNum((g.per_ip_dl_dropped || 0) + (g.per_ip_ul_dropped || 0)) +
				' · 全局防抖 ' + fmtNum((g.global_dl_dropped || 0) + (g.global_ul_dropped || 0));

			const tcpB = Number(pr.tcp_bytes) || 0, udpB = Number(pr.udp_bytes) || 0, v6B = Number(pr.ipv6_bytes) || 0;
			const protoB = tcpB + udpB;
			const tcpPct = protoB > 0 ? (tcpB * 100 / protoB) : 0;
			const udpPct = protoB > 0 ? (udpB * 100 / protoB) : 0;
			kPr.v.textContent = tcpPct.toFixed(0) + '% / ' + udpPct.toFixed(0) + '%';
			kPr.r.textContent = 'IPv6 ' + fmtBytes(v6B) + ' · ICMP ' + fmtNum(pr.icmp_pkts);
			kPr.s.textContent = 'TCP ' + fmtBytes(tcpB) + ' · UDP ' + fmtBytes(udpB);

			let vipCnt = 0, capCnt = 0;
			for (let i = 0; i < cls.length; i++) {
				if (cls[i].prio === 'gaming') vipCnt++;
				if ((cls[i].dl_cap_bps || 0) > 0 || (cls[i].ul_cap_bps || 0) > 0) capCnt++;
			}
			kCl.v.textContent = d.clients_valid === false ? '读取失败' : String(d.observed_clients ?? cls.length);
			kCl.r.textContent = d.clients_valid === false ? '客户端统计暂不可用' : '已返回 ' + (d.returned_clients ?? cls.length) + ' 台 · VIP ' + vipCnt + ' · 限速 ' + capCnt;
			kCl.s.textContent = '内网/本地管理直通绕过 ' + fmtNum(g.bypassed_local) + ' 包';

			// History spans the first and last actual sample.
			const hist = d.rates_valid === true && d.running ? (d.history || []).filter(pt => Array.isArray(pt) && pt.length >= 5) : [];
			const interval = d.collection_interval_ms ?? d.stats_interval_ms ?? 1000;
			const times = hist.map((pt, i) => Number.isFinite(pt[5]) ? pt[5] : i * interval);
			const span = d.history_span_ms ?? Math.max(0, hist.length - 1) * interval;
			historyWindow.textContent = '采样间隔 ' + interval + ' ms · ' + hist.length + ' 个样本，覆盖 ' + (span / 1000).toFixed(2) + ' 秒';
			const dlArr = [], ulArr = [], gmArr = [], drArr = [], latArr = [], thrArr = [];
			const thrMs = Number(ar.rtt_thresh_ms || 15);
			let maxBw = 1000, maxGm = 10, maxLat = Math.max(20, thrMs * 1.4);
			for (let h = 0; h < hist.length; h++) {
				const pt = hist[h];
				if (!pt.slice(0, 5).every(Number.isFinite)) {
					for (const data of [dlArr, ulArr, gmArr, drArr, latArr, thrArr]) data.push(null);
					continue;
				}
				const dv = pt[0] || 0, uv = pt[1] || 0, gv = pt[2] || 0, rv = pt[3] || 0, lv = (pt[4] || 0) / 10.0;
				dlArr.push(dv); ulArr.push(uv); gmArr.push(gv); drArr.push(rv); latArr.push(lv); thrArr.push(thrMs);
				if (dv > maxBw) maxBw = dv;
				if (uv > maxBw) maxBw = uv;
				if (gv > maxGm) maxGm = gv;
				if (rv > maxGm) maxGm = rv;
				if (lv > maxLat) maxLat = lv;
			}
			const pDl = svgLinePts(dlArr, maxBw, 400, 112, 4, times);
			const pUl = svgLinePts(ulArr, maxBw, 400, 112, 4, times);
			chBw.l1.setAttribute('d', pDl); chBw.a1.setAttribute('d', svgAreaPts(pDl, 112, 4));
			chBw.l2.setAttribute('d', pUl); chBw.a2.setAttribute('d', svgAreaPts(pUl, 112, 4));
			chBw.peak.textContent = hist.length ? '窗口峰值 ' + fmtKbps(Math.max(...dlArr, ...ulArr)) : '窗口暂无有效样本';

			const pLat = svgLinePts(latArr, maxLat, 400, 112, 4, times);
			const pThr = svgLinePts(thrArr, maxLat, 400, 112, 4, times);
			chLat.l1.setAttribute('d', pLat); chLat.a1.setAttribute('d', svgAreaPts(pLat, 112, 4));
			chLat.l2.setAttribute('d', pThr); chLat.a2.setAttribute('d', '');
			chLat.peak.textContent = '当前 +Δ' + Number(lat.delta_ms || 0).toFixed(1) + 'ms · 阈值 ' + thrMs.toFixed(0) + 'ms' + tailLabel(d.excess_rtt);

			const pGm = svgLinePts(gmArr, maxGm, 400, 112, 4, times);
			const pDr = svgLinePts(drArr, maxGm, 400, 112, 4, times);
			chGm.l1.setAttribute('d', pGm); chGm.a1.setAttribute('d', svgAreaPts(pGm, 112, 4));
			chGm.l2.setAttribute('d', pDr); chGm.a2.setAttribute('d', svgAreaPts(pDr, 112, 4));
			chGm.peak.textContent = '窗口峰值: ' + fmtNum(maxGm) + ' pps';

			// Priority tier distribution bar (by packets; media_pkts is a protected subset of p1_pkts)
			const p0p = Number(tr.p0_pkts) || 0, mp = Number(tr.media_pkts) || 0;
			const p1Raw = Number(tr.p1_pkts) || 0, p1p = Math.max(0, p1Raw - mp), p2p = Number(tr.p2_pkts) || 0;
			const p1BytesRaw = Number(tr.p1_bytes) || 0, mBytes = Number(tr.media_bytes) || 0;
			const p1Bytes = Math.max(0, p1BytesRaw - mBytes);
			const tDen = (p0p + mp + p1p + p2p) || 1;
			const r0 = p0p * 100 / tDen, rm = mp * 100 / tDen, r1 = p1p * 100 / tDen, r2 = p2p * 100 / tDen;
			tSeg0.style.width = r0.toFixed(1) + '%';
			tSegM.style.width = rm.toFixed(1) + '%';
			tSeg1.style.width = r1.toFixed(1) + '%';
			tSeg2.style.width = r2.toFixed(1) + '%';
			tLeg0.textContent = 'P0 电竞/ACK ' + r0.toFixed(1) + '% (' + fmtBytes(tr.counters_u64?.p0_bytes ?? tr.p0_bytes) + ')';
			tLegM.textContent = 'P1-Media 直播护航 ' + rm.toFixed(1) + '% (' + fmtBytes(mBytes) + ')';
			tLeg1.textContent = 'P1 标准交互 ' + r1.toFixed(1) + '% (' + fmtBytes(p1Bytes) + ')';
			tLeg2.textContent = 'P2 限权大象流 ' + r2.toFixed(1) + '% (' + fmtBytes(tr.counters_u64?.p2_bytes ?? tr.p2_bytes) + ')';

			// Packet size histogram bar
			const z0 = Number(sz.tiny) || 0, z1 = Number(sz.small) || 0, z2 = Number(sz.med) || 0, z3 = Number(sz.large) || 0;
			const zDen = (z0 + z1 + z2 + z3) || 1;
			const zr0 = z0 * 100 / zDen, zr1 = z1 * 100 / zDen, zr2 = z2 * 100 / zDen, zr3 = z3 * 100 / zDen;
			sSeg0.style.width = zr0.toFixed(1) + '%';
			sSeg1.style.width = zr1.toFixed(1) + '%';
			sSeg2.style.width = zr2.toFixed(1) + '%';
			sSeg3.style.width = zr3.toFixed(1) + '%';
			sLeg0.textContent = '≤128B (ACK/Tick) ' + zr0.toFixed(1) + '%';
			sLeg1.textContent = '129-512B (游戏/语音) ' + zr1.toFixed(1) + '%';
			sLeg2.textContent = '513-1024B (交互) ' + zr2.toFixed(1) + '%';
			sLeg3.textContent = '>1024B (大包下载) ' + zr3.toFixed(1) + '%';

			if (!d.running) {
				for (const k of [kDl, kUl, kGm, kDr, kPr, kCl]) {
					k.v.textContent = '—';
					k.r.textContent = k.s.textContent = '';
				}
				capPill.textContent = '上限未知';
			}
			renderClients(d);
		};

		let refreshId = 0, inFlight = null;
		const doRefresh = () => {
			if (inFlight) return inFlight;
			const requestId = ++refreshId;
			const t0 = performance.now();
			return inFlight = callStats().then((data) => {
				if (dashboardNode.isConnected && requestId === refreshId)
					updateUI(data || {}, performance.now() - t0);
			}).catch(() => {
				if (!dashboardNode.isConnected || requestId !== refreshId) return;
				statusPill.className = 'cq-pill warn';
				statusPill.lastChild.textContent = 'RPC 失败，显示上次数据';
				kDl.v.textContent = kUl.v.textContent = '—';
			}).finally(() => { inFlight = null; });
		};

		const dashboardNode = E('div', { 'class': 'cq-wrap' }, [
			E('div', { 'class': 'cq-hero' }, [
				E('div', {}, [
					E('div', { 'style': 'font-size:18px;font-weight:700;margin-bottom:4px;' }, 'CampusQoS · Rust + Aya eBPF 电竞智能流控中心'),
					E('div', { 'style': 'font-size:12.5px;opacity:.75;' }, '双向 br-lan 原生 clsact/TCX 引擎 · 零 IFB 折返 · P0 游戏/语音自动识别与动态余量预留 · BPF Map 热重载。')
				]),
				E('div', { 'class': 'cq-ctrls' }, [
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-apply',
						'click': function() { self._openSpeedtestModal(doRefresh); }
					}, '⚡ 一键测速校准带宽'),
					intSel,
					pauseBtn
				])
			]),
			E('div', { 'class': 'cq-bar' }, [
				E('div', { 'class': 'cq-btns' }, [statusPill, nssPill, gradePill, latPill, gamePill, mwanPill, capPill]),
				rttPill
			]),
			ecnNotice,
			E('div', { 'class': 'cq-grid' }, [kDl.node, kUl.node, kGm.node, kDr.node, kPr.node, kCl.node]),
			historyWindow,
			E('div', { 'class': 'cq-grid-2', 'style': 'grid-template-columns:repeat(auto-fit,minmax(280px,1fr));' }, [chBw.node, chLat.node, chGm.node]),
			E('div', { 'class': 'cq-grid-2' }, [
				E('div', { 'class': 'cq-card' }, [
					E('div', { 'style': 'font-size:13px;font-weight:700;' }, '流量优先级分层占比（实时 eBPF 调度）'),
					E('div', { 'class': 'cq-stack' }, [tSeg0, tSegM, tSeg1, tSeg2]),
					E('div', { 'class': 'cq-leg' }, [
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#8b5cf6' }), tLeg0]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#14b8a6' }), tLegM]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#3b82f6' }), tLeg1]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#f59e0b' }), tLeg2])
					])
				]),
				E('div', { 'class': 'cq-card' }, [
					E('div', { 'style': 'font-size:13px;font-weight:700;' }, '报文大小分布直方图（游戏小包 vs 大包下载）'),
					E('div', { 'class': 'cq-stack' }, [sSeg0, sSeg1, sSeg2, sSeg3]),
					E('div', { 'class': 'cq-leg' }, [
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#10b981' }), sLeg0]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#8b5cf6' }), sLeg1]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#3b82f6' }), sLeg2]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#f59e0b' }), sLeg3])
					])
				])
			]),
			E('div', { 'class': 'cq-card', 'style': 'margin-bottom:14px;' }, [
				E('div', { 'style': 'display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;' }, [
					E('span', { 'style': 'font-size:14px;font-weight:700;' }, 'IPv4 主机流量（搜索和排序限于返回的速率前 64 台）'),
					E('div', { 'class': 'cq-ctrls' }, [searchInp, sortSel])
				]),
				nssNoteEl,
				E('div', { 'style': 'overflow-x:auto;' }, [
					E('table', { 'class': 'cq-tbl' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, '终端 / IP / 状态'),
							E('th', {}, '实时速率与占比'),
							E('th', {}, 'PPS / 协议比'),
							E('th', {}, '累计流量'),
							E('th', {}, '游戏高优通道'),
							E('th', {}, '策略 / 限速 / 丢包'),
							E('th', { 'style': 'text-align:right;' }, '快捷设置')
						])),
						tblBody
					])
				])
			])
		]);

		if (initial && initial.data)
			updateUI(initial.data, initial.rtt || 0);

		const m = new form.Map('campusqos');
		let s = m.section(form.NamedSection, 'main', '_dash');
		s.anonymous = true;
		s.render = function() { return dashboardNode; };

		s = m.section(form.NamedSection, 'main', 'main', _('全局带宽上限与电竞护航参数'));
		let o = s.option(form.Flag, 'enabled', _('启用 CampusQoS eBPF 引擎')); o.rmempty = false;
		o = s.option(form.Value, 'iface', _('挂载网桥接口')); o.default = 'br-lan';
		o.validate = (section, value) =>
			/^[A-Za-z0-9._@][A-Za-z0-9._@-]{0,14}$/.test(value) && value !== '.' && value !== '..'
				? true : _('请输入有效的网络接口名（最多 15 个字符）');
		o = s.option(form.Value, 'dl_mbps', _('下行带宽上限 (Mbps，0=仅监控不限速)'),
			_('联动数据缺失时使用此下行带宽。'));
		o.datatype = 'ufloat'; o.default = '0'; o.validate = validateRate;
		o = s.option(form.Value, 'ul_mbps', _('上行带宽上限 (Mbps，0=不限速)'),
			_('联动数据缺失时使用此上行带宽。'));
		o.datatype = 'ufloat'; o.default = '0'; o.validate = validateRate;
		const upload = o;
		o = s.option(form.Flag, 'mwan_sync', _('启用 CampusMWAN 多线动态联动（按已验证的瓶颈组计算容量）'),
			_('按方向合并成熟线路容量。共享线路受同组上限约束，主备模式仅使用选中线路。'));
		o.rmempty = false; o.default = '1';
		const sync = o;
		// The standard UCI form bypasses apply_caps. Check the current committed
		// values before parsing any of its fields into the local UCI cursor.
		const parseMap = m.parse.bind(m);
		m.parse = async function() {
			const current = Number(sync.cfgvalue('main') ?? '1');
			const next = Number(sync.formvalue('main') ?? current);
			if (next !== current) {
				const state = (await callCapState(1)).cap_state;
				if (!state || state.sync !== current || state.ul !== String(upload.cfgvalue('main') ?? '0'))
					throw new Error(_('上行配置已变化，请刷新页面并重新确认'));
				const value = upload.formvalue('main') || '0';
				if (!confirmUpload(state, next, value)) throw new Error(_('已取消上行单位变更'));
				const latest = (await callCapState(1)).cap_state;
				if (!latest || Object.keys(state).some(key => state[key] !== latest[key]))
					throw new Error(_('线路或上行配置已变化，请重新确认'));
			}
			return parseMap();
		};
		o = s.option(form.Flag, 'mwan_flow_cap', _('多线单流防爆保护（单条大象流封顶单线带宽）'),
			_('2 线及以上叠加时，通过 eBPF FLOW_CAP 将单条 TCP/UDP 下载流限制在单线带宽内，防止单连接把某一条校园网线路塞满拖慢游戏，同时多线程仍可跑满 N 线总速。'));
		o.rmempty = false; o.default = '1'; o.depends('mwan_sync', '1');
		o = s.option(form.Flag, 'nss_qdisc',
		    _('启用 NSS/PPE 上行整形与硬件优先级'),
		    _('高通 NSS/ECM 使用 nssfq_codel 和 64 包游戏快车道。' +
		      '启用选择性硬件卸载时，高通 PPE 使用 TBF 上行整形和可选 RED，' +
		      '高通与联发科 PPE 均支持游戏和媒体队列映射。'));
		o.rmempty = false;
		o.default = '1';
		o = s.option(form.Flag, 'game_prio', _('启用 P0 电竞极速通道（无畏契约 / Deadlock / Steam / Vivox / ACK）')); o.rmempty = false;
		o = s.option(form.Value, 'game_reserve_pct', _('检测到游戏活跃时动态预留带宽余量 (%)'),
			_('游戏活跃期间自动压低大象流上限，游戏结束后 3 秒恢复 100% 满速。'));
		o.datatype = 'range(0,50)'; o.default = '15';
		o = s.option(form.Value, 'burst_ms', _('EDT 最大突发窗口 (毫秒)'));
		o.datatype = 'range(5,200)'; o.default = '30';
		o = s.option(form.Flag, 'ecn', _('启用 ECN 温和拥塞标记（75% 突发水位提前通知降窗）'),
			_('对支持 ECN 的 IPv4/IPv6 大象流在硬丢包前自动写入 CE 标志，让发送端平滑降速、减少 TCP 重传抖动。'));
		o.rmempty = false; o.default = '1';
		o = s.option(form.Value, 'game_ports', _('自定义 P0 游戏加速端口（可选，逗号分隔）'),
			_('已内置无畏契约 / Deadlock / Steam / 王者荣耀常用端口；如需追加可填如 udp:22000,tcp:14000,27015。'));
		o.placeholder = 'udp:22000,tcp:14000';
		o.validate = validatePorts;

		o = s.option(form.Flag, 'autorate', _('启用 AutoRate 校园网波动自适应限速（延迟闭环 AIMD）'),
			_('开启后自动根据多节点 RTT 排队膨胀 (+ΔRTT) 动态调整全局上下行上限：高峰拥塞立即退避压平游戏 Ping，延迟恢复正常且有流量需求时逐步提速。'));
		o.rmempty = false;
		const bounds = {};
		const validateBound = (section, direction) => {
			const min = Number(bounds[direction + '_min'].formvalue(section));
			const max = Number(bounds[direction + '_max'].formvalue(section));
			if (validateRate(section, bounds[direction + '_min'].formvalue(section)) !== true ||
				validateRate(section, bounds[direction + '_max'].formvalue(section)) !== true) return _('速率须精确到整数 B/s');
			return (min >= 0.000008 && min <= max && max <= 10000) || _('AutoRate 需要满足 0 < 最低值 ≤ 最高值 ≤ 10000 Mbps');
		};
		o = s.option(form.Value, 'dl_min_mbps', _('AutoRate 保底最低下行 (Mbps)'));
		o.datatype = 'ufloat'; o.default = '20'; o.depends('autorate', '1');
		bounds.dl_min = o;
		o.rmempty = false;
		o.validate = (section) => validateBound(section, 'dl');
		o = s.option(form.Value, 'dl_max_mbps', _('AutoRate 最高上限下行 (Mbps)'));
		o.datatype = 'ufloat'; o.default = '500'; o.depends('autorate', '1');
		bounds.dl_max = o;
		o.rmempty = false;
		o.validate = (section) => validateBound(section, 'dl');
		o = s.option(form.Value, 'ul_min_mbps', _('AutoRate 保底最低上行 (Mbps)'));
		o.datatype = 'ufloat'; o.default = '10'; o.depends('autorate', '1');
		bounds.ul_min = o;
		o.rmempty = false;
		o.validate = (section) => validateBound(section, 'ul');
		o = s.option(form.Value, 'ul_max_mbps', _('AutoRate 最高上限上行 (Mbps)'));
		o.datatype = 'ufloat'; o.default = '100'; o.depends('autorate', '1');
		bounds.ul_max = o;
		o.rmempty = false;
		o.validate = (section) => validateBound(section, 'ul');
		o = s.option(form.Value, 'rtt_thresh_ms', _('拥塞判定延迟抬升阈值 (+ΔRTT ms，默认 15)'));
		o.datatype = 'range(5,200)'; o.default = '15'; o.depends('autorate', '1');
		o = s.option(form.Value, 'reflectors', _('延迟探测反射节点 IP（逗号分隔）'));
		o.placeholder = '223.5.5.5,119.29.29.29,223.6.6.6';
		o.validate = validateReflectors;

		s = m.section(form.GridSection, 'client', _('IPv4 主机流控规则（不含原生 IPv6 流量）'));
		s.addremove = true;
		s.anonymous = true;
		o = s.option(form.Flag, 'enabled', _('启用')); o.default = '1'; o.rmempty = false;
		o = s.option(form.Value, 'ip', _('内网 IPv4 主机地址'));
		o.rmempty = false;
		const host = o;
		o.validate = (id, value) => {
			if (!canonicalHost(value)) return _('请输入规范的 IPv4 主机地址，不支持掩码或前导零');
			const conflict = clients.cfgsections().find(other => other !== id &&
				(host.formvalue(other) ?? host.cfgvalue(other)) === value);
			return conflict ? _('IPv4 地址与以下配置重复：') + conflict : true;
		};
		o.textvalue = id => {
			const value = host.cfgvalue(id);
			return canonicalHost(value) ? value : _('无效 IPv4 主机地址，请编辑修正');
		};
		o = s.option(form.ListValue, 'priority', _('优先级'));
		o.value('normal', _('标准'));
		o.value('gaming', _('电竞 VIP（全流量 P0 免排队）'));
		o.value('bulk', _('下载限权（游戏活跃时额外压低）'));
		o.default = 'normal';
		o = s.option(form.Value, 'dl_kbps', _('下行限速 (KB/s，0=不限)')); o.datatype = 'uinteger'; o.default = '0';
		o = s.option(form.Value, 'ul_kbps', _('上行限速 (KB/s，0=不限)')); o.datatype = 'uinteger'; o.default = '0';

		const clients = s;
		const parseClients = clients.parse.bind(clients);
		clients.parse = function() {
			const sections = new Map();
			for (const id of clients.cfgsections()) {
				const value = (key) => {
					const option = m.lookupOption(key, id)[0];
					return option.formvalue(id) ?? option.cfgvalue(id) ?? option.default;
				};
				const ip = value('ip');
				if (!canonicalHost(ip)) return Promise.reject(new Error(_('无效 IPv4 主机地址：') + id));
				if (sections.has(ip))
					return Promise.reject(new Error(_('IPv4 地址重复：') + ip + ' (' + sections.get(ip) + ', ' + id + ')'));
				sections.set(ip, id);
			}
			if (sections.size > 256) return Promise.reject(new Error(_('最多支持 256 个配置的终端 IP')));
			return parseClients();
		};

		return m.render().then((node) => {
			this._schedulePoll(doRefresh, dashboardNode);
			return node;
		});
	}
});
