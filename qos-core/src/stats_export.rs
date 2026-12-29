use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use qos_common::{
    ClientPolicy, ClientState, GlobalConfig, GlobalState, GAME_ACTIVE_WINDOW_NS, PRIO_BULK_LOW,
    PRIO_GAMING_VIP,
};

use crate::autorate::{AutoRateStatus, LatencySnapshot};
use crate::mwan_sync::MwanSyncSnapshot;
use crate::nss_qdisc::NssQdiscSnapshot;
use crate::sys_tuner::{GameActivity, TunerSnapshot};

const HISTORY_CAP: usize = 60;

#[derive(Clone, Copy)]
struct HistPoint {
    time_s: f64,
    dl_kbps: u64,
    ul_kbps: u64,
    game_pps: u64,
    drop_pps: u64,
    delta_rtt_x10: u64,
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub type WanTotals = (u64, u64, u64, u64, u64);

pub struct Telemetry<'a> {
    pub iface: &'a str,
    pub ifindex: u32,
    pub policy_generation: u64,
    pub request_id: &'a str,
    pub degraded_reason: &'a str,
    pub uptime_s: u64,
    pub now_mono_s: f64,
    pub cfg: &'a GlobalConfig,
    pub gs: &'a GlobalState,
    pub policies: &'a HashMap<u32, ClientPolicy>,
    pub clients: Option<&'a HashMap<u32, ClientState>>,
    pub interval_ms: u64,
    pub lat: &'a LatencySnapshot,
    pub ar: &'a AutoRateStatus,
    pub mwan: &'a MwanSyncSnapshot,
    pub tuner: Option<&'a TunerSnapshot>,
    pub nss_qdisc: Option<&'a NssQdiscSnapshot>,
    pub wan_totals: Option<WanTotals>,
}

struct Row {
    ip_u32: u32,
    rx_bps: u64,
    tx_bps: u64,
    rx_pps: u64,
    tx_pps: u64,
    game_pps: u64,
    ago_s: u64,
}

pub struct Rates {
    pub dl_bps: u64,
    pub ul_bps: u64,
    rx_pps: u64,
    tx_pps: u64,
    game_pps: u64,
    drop_pps: u64,
    pub activity: GameActivity,
    pub valid: bool,
    wan_valid: bool,
}

impl Rates {
    pub fn pps(&self) -> u64 {
        self.rx_pps.saturating_add(self.tx_pps)
    }
}

#[derive(Default)]
pub struct RateTracker {
    last_game: Option<(u64, f64)>,
    prev_global: Option<(GlobalState, f64)>,
    prev_wan_totals: Option<(WanTotals, f64)>,
    hw_rx_bytes: u64,
    hw_tx_bytes: u64,
    hw_rx_pkts: u64,
    hw_tx_pkts: u64,
    prev_clients: HashMap<u32, (ClientState, f64)>,
    prev_client_time: Option<f64>,
    rows: Vec<Row>,
    output: String,
    peak_dl_bps: u64,
    peak_ul_bps: u64,
    peak_game_pps: u64,
    history: VecDeque<HistPoint>,
}

impl RateTracker {
    pub fn sample(
        &mut self,
        cfg: &GlobalConfig,
        gs: &GlobalState,
        now_mono_s: f64,
        wan_totals: Option<WanTotals>,
    ) -> Rates {
        let valid = self.prev_global.is_some_and(|(prev, _)| {
            gs.total_rx_bytes >= prev.total_rx_bytes && gs.total_tx_bytes >= prev.total_tx_bytes
        });
        let mut wan_valid = false;
        let (dl_bps, ul_bps, rx_pps, tx_pps, game_pps, drop_pps) =
            if let Some((pg, pt)) = self.prev_global {
                let dt = (now_mono_s - pt).max(0.1);
                let drx_b = gs.total_rx_bytes.saturating_sub(pg.total_rx_bytes) as f64;
                let dtx_b = gs.total_tx_bytes.saturating_sub(pg.total_tx_bytes) as f64;
                let drx_p = gs.total_rx_pkts.saturating_sub(pg.total_rx_pkts) as f64;
                let dtx_p = gs.total_tx_pkts.saturating_sub(pg.total_tx_pkts) as f64;
                let dgm = gs.total_game_pkts.saturating_sub(pg.total_game_pkts) as f64;
                let ddr = gs
                    .total_dl_dropped
                    .saturating_add(gs.total_ul_dropped)
                    .saturating_sub(pg.total_dl_dropped.saturating_add(pg.total_ul_dropped))
                    as f64;
                (
                    (drx_b / dt) as u64,
                    (dtx_b / dt) as u64,
                    (drx_p / dt) as u64,
                    (dtx_p / dt) as u64,
                    (dgm / dt) as u64,
                    (ddr / dt) as u64,
                )
            } else {
                (0, 0, 0, 0, 0, 0)
            };
        self.prev_global = Some((*gs, now_mono_s));

        // When Qualcomm NSS/ECM hardware offload is active, 99%+ of forwarded bytes bypass
        // br-lan eBPF after handshake; fuse sysfs WAN leaf counters (which carry ECM pcpu_stats)
        // so live dashboard curves, peak telemetry, and AutoRate stay accurate.
        let (dl_bps, ul_bps, rx_pps, tx_pps) = match wan_totals {
            Some(cur_w) => {
                let fused = if let Some((prev_w, pt)) = self.prev_wan_totals {
                    // Guard against WAN set changes or counter reset when a macvlan restarts
                    if cur_w.0 == prev_w.0 && cur_w.1 >= prev_w.1 && cur_w.2 >= prev_w.2 {
                        wan_valid = true;
                        let wdt = (now_mono_s - pt).max(0.1);
                        let drx_b = cur_w.1 - prev_w.1;
                        let dtx_b = cur_w.2 - prev_w.2;
                        let drx_p = cur_w.3.saturating_sub(prev_w.3);
                        let dtx_p = cur_w.4.saturating_sub(prev_w.4);
                        self.hw_rx_bytes = self.hw_rx_bytes.saturating_add(drx_b);
                        self.hw_tx_bytes = self.hw_tx_bytes.saturating_add(dtx_b);
                        self.hw_rx_pkts = self.hw_rx_pkts.saturating_add(drx_p);
                        self.hw_tx_pkts = self.hw_tx_pkts.saturating_add(dtx_p);
                        let w_dl = (drx_b as f64 / wdt) as u64;
                        let w_ul = (dtx_b as f64 / wdt) as u64;
                        let w_rxp = (drx_p as f64 / wdt) as u64;
                        let w_txp = (dtx_p as f64 / wdt) as u64;
                        (
                            dl_bps.max(w_dl),
                            ul_bps.max(w_ul),
                            rx_pps.max(w_rxp),
                            tx_pps.max(w_txp),
                        )
                    } else {
                        (dl_bps, ul_bps, rx_pps, tx_pps)
                    }
                } else {
                    (dl_bps, ul_bps, rx_pps, tx_pps)
                };
                self.prev_wan_totals = Some((cur_w, now_mono_s));
                fused
            }
            None => (dl_bps, ul_bps, rx_pps, tx_pps),
        };

        if dl_bps > self.peak_dl_bps {
            self.peak_dl_bps = dl_bps;
        }
        if ul_bps > self.peak_ul_bps {
            self.peak_ul_bps = ul_bps;
        }
        if game_pps > self.peak_game_pps {
            self.peak_game_pps = game_pps;
        }

        // Monitor mode can leave last_now_ns frozen indefinitely after the last game packet.
        if self.last_game.map(|(stamp, _)| stamp) != Some(gs.last_game_ns) {
            let age = gs.last_now_ns.saturating_sub(gs.last_game_ns) as f64 / 1e9;
            self.last_game = Some((gs.last_game_ns, now_mono_s - age));
        }
        let game_active = cfg.game_prio_enabled != 0
            && gs.last_game_ns > 0
            && gs.last_now_ns.saturating_sub(gs.last_game_ns) < GAME_ACTIVE_WINDOW_NS
            && self
                .last_game
                .is_some_and(|(_, seen)| now_mono_s - seen < GAME_ACTIVE_WINDOW_NS as f64 / 1e9);

        Rates {
            dl_bps,
            ul_bps,
            rx_pps,
            tx_pps,
            game_pps,
            drop_pps,
            activity: if game_active {
                GameActivity::Active
            } else {
                GameActivity::Idle
            },
            valid,
            wan_valid,
        }
    }

    pub fn render_json(&mut self, telemetry: Telemetry<'_>) -> &str {
        let Telemetry {
            iface,
            ifindex,
            policy_generation,
            request_id,
            degraded_reason,
            uptime_s,
            now_mono_s,
            cfg,
            gs,
            policies,
            clients,
            interval_ms,
            lat,
            ar,
            mwan,
            tuner,
            nss_qdisc,
            wan_totals,
        } = telemetry;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let Rates {
            dl_bps,
            ul_bps,
            rx_pps,
            tx_pps,
            game_pps,
            drop_pps,
            activity,
            valid,
            wan_valid,
        } = self.sample(cfg, gs, now_mono_s, wan_totals);
        let game_active = activity == GameActivity::Active;
        if self.history.len() >= HISTORY_CAP {
            self.history.pop_front();
        }
        self.history.push_back(HistPoint {
            time_s: now_mono_s,
            dl_kbps: (dl_bps.saturating_mul(8)) / 1000,
            ul_kbps: (ul_bps.saturating_mul(8)) / 1000,
            game_pps,
            drop_pps,
            delta_rtt_x10: (lat.delta_ms.max(0.0) * 10.0).round() as u64,
        });

        let eff_dl_cap = if cfg.dl_rate_bps > 0 && game_active {
            let keep = 100u64.saturating_sub(cfg.game_reserve_pct.min(50) as u64);
            (u128::from(cfg.dl_rate_bps) * u128::from(keep) / 100) as u64
        } else {
            cfg.dl_rate_bps
        };
        let eff_ul_cap = if cfg.ul_rate_bps > 0 && game_active {
            let keep = 100u64.saturating_sub(cfg.game_reserve_pct.min(50) as u64);
            (u128::from(cfg.ul_rate_bps) * u128::from(keep) / 100) as u64
        } else {
            cfg.ul_rate_bps
        };

        let rows = &mut self.rows;
        rows.clear();
        let clients_valid = clients.is_some();
        if let Some(clients) = clients {
            self.prev_clients.retain(|ip, _| clients.contains_key(ip));
            let dt = (now_mono_s
                - self
                    .prev_client_time
                    .replace(now_mono_s)
                    .unwrap_or(now_mono_s))
            .max(0.1);
            for (&ip_u32, &st) in clients {
                let (prev, last) = self
                    .prev_clients
                    .get(&ip_u32)
                    .copied()
                    .unwrap_or((st, now_mono_s));
                let changed = st.rx_bytes != prev.rx_bytes
                    || st.tx_bytes != prev.tx_bytes
                    || st.rx_pkts != prev.rx_pkts
                    || st.tx_pkts != prev.tx_pkts;
                let last_s = if changed { now_mono_s } else { last };
                self.prev_clients.insert(ip_u32, (st, last_s));
                let rate = |n: u64, old| (n.saturating_sub(old) as f64 / dt) as u64;
                let rx_bps = rate(st.rx_bytes, prev.rx_bytes);
                let tx_bps = rate(st.tx_bytes, prev.tx_bytes);
                let crx_pps = rate(st.rx_pkts, prev.rx_pkts);
                let ctx_pps = rate(st.tx_pkts, prev.tx_pkts);
                let gpps = rate(st.game_pkts, prev.game_pkts);
                let ago_s = (now_mono_s - last_s).max(0.0) as u64;
                rows.push(Row {
                    ip_u32,
                    rx_bps,
                    tx_bps,
                    rx_pps: crx_pps,
                    tx_pps: ctx_pps,
                    game_pps: gpps,
                    ago_s,
                });
            }
        }
        let observed_clients = rows.len();
        let rank = |r: &Row| {
            (
                std::cmp::Reverse(r.rx_bps.saturating_add(r.tx_bps)),
                r.ip_u32,
            )
        };
        if rows.len() > 64 {
            rows.select_nth_unstable_by_key(64, rank);
            rows.truncate(64);
        }
        rows.sort_unstable_by_key(rank);
        let returned_clients = rows.len();
        let history_span_ms = self.history.front().map_or(0, |first| {
            ((now_mono_s - first.time_s) * 1000.0).round() as u64
        });
        let out = &mut self.output;
        out.clear();
        out.reserve(4096 + HISTORY_CAP * 48 + returned_clients * 384);
        let _ = write!(
            out,
            "{{\"stats_interval_ms\":{interval_ms},\"history_span_ms\":{history_span_ms},\"rates_valid\":{valid},\"wan_valid\":{wan_valid},\"clients_valid\":{clients_valid},\"observed_clients\":{observed_clients},\"returned_clients\":{returned_clients},\"ts\":{ts},\"uptime_s\":{uptime_s},\"pid\":{},\"iface\":\"{}\",\"config\":{{\"enabled\":{},\"dl_rate_bps\":{},\"ul_rate_bps\":{},\"eff_dl_bps\":{eff_dl_cap},\"eff_ul_bps\":{eff_ul_cap},\"game_prio\":{},\"game_reserve_pct\":{},\"game_active\":{},\"ecn_enabled\":{},\"burst_ms\":{}}},\"global\":{{\"dl_bps\":{dl_bps},\"ul_bps\":{ul_bps},\"peak_dl_bps\":{},\"peak_ul_bps\":{},\"rx_pps\":{rx_pps},\"tx_pps\":{tx_pps},\"game_pps\":{game_pps},\"peak_game_pps\":{},\"drop_pps\":{drop_pps},\"rx_bytes\":{},\"tx_bytes\":{},\"rx_pkts\":{},\"tx_pkts\":{},\"game_pkts\":{},\"game_bytes\":{},\"ack_pkts\":{},\"dl_dropped\":{},\"ul_dropped\":{},\"per_ip_dl_dropped\":{},\"per_ip_ul_dropped\":{},\"global_dl_dropped\":{},\"global_ul_dropped\":{},\"ecn_marked\":{},\"bypassed_local\":{}}},\"proto\":{{\"tcp_bytes\":{},\"tcp_pkts\":{},\"udp_bytes\":{},\"udp_pkts\":{},\"icmp_pkts\":{},\"ipv6_bytes\":{},\"ipv6_pkts\":{}}},\"tiers\":{{\"p0_bytes\":{},\"p0_pkts\":{},\"media_bytes\":{},\"media_pkts\":{},\"p1_bytes\":{},\"p1_pkts\":{},\"p2_bytes\":{},\"p2_pkts\":{}}},\"pkt_sizes\":{{\"tiny\":{},\"small\":{},\"med\":{},\"large\":{}}},\"history\":[",
            std::process::id(),
            json_esc(iface),
            cfg.enabled,
            cfg.dl_rate_bps,
            cfg.ul_rate_bps,
            cfg.game_prio_enabled,
            cfg.game_reserve_pct,
            if game_active { "true" } else { "false" },
            cfg.ecn_enabled,
            cfg.burst_horizon_ns / 1_000_000,
            self.peak_dl_bps,
            self.peak_ul_bps,
            self.peak_game_pps,
            gs.total_rx_bytes.max(self.hw_rx_bytes),
            gs.total_tx_bytes.max(self.hw_tx_bytes),
            gs.total_rx_pkts.max(self.hw_rx_pkts),
            gs.total_tx_pkts.max(self.hw_tx_pkts),
            gs.total_game_pkts,
            gs.total_game_bytes,
            gs.total_ack_pkts,
            gs.total_dl_dropped,
            gs.total_ul_dropped,
            gs.per_ip_dl_dropped,
            gs.per_ip_ul_dropped,
            gs.global_dl_dropped,
            gs.global_ul_dropped,
            gs.total_ecn_marked,
            gs.total_bypassed_local,
            gs.tcp_bytes,
            gs.tcp_pkts,
            gs.udp_bytes,
            gs.udp_pkts,
            gs.icmp_pkts,
            gs.ipv6_bytes,
            gs.ipv6_pkts,
            gs.p0_bytes,
            gs.p0_pkts,
            gs.media_bytes,
            gs.media_pkts,
            gs.p1_bytes,
            gs.p1_pkts,
            gs.p2_bytes,
            gs.p2_pkts,
            gs.sz_tiny_pkts,
            gs.sz_small_pkts,
            gs.sz_med_pkts,
            gs.sz_large_pkts,
        );

        for (i, pt) in self.history.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "[{},{},{},{},{}]",
                pt.dl_kbps, pt.ul_kbps, pt.game_pps, pt.drop_pps, pt.delta_rtt_x10
            );
        }
        let _ = write!(
            out,
            "],\"latency\":{{\"cur_ms\":{:.2},\"base_ms\":{:.2},\"delta_ms\":{:.2},\"jitter_ms\":{:.2},\"loss_pct\":{:.1},\"grade\":\"{}\",\"reflector\":\"{}\",\"samples\":{}}},\"autorate\":{{\"enabled\":{},\"state\":\"{}\",\"cur_dl_bps\":{},\"cur_ul_bps\":{},\"dl_min_bps\":{},\"dl_max_bps\":{},\"ul_min_bps\":{},\"ul_max_bps\":{},\"rtt_thresh_ms\":{:.1},\"adjustments\":{}}},\"mwan\":{{\"sync_enabled\":{},\"flow_cap_enabled\":{},\"detected\":{},\"mode\":\"{}\",\"healthy_wans\":{},\"configured_wans\":{},\"effective_healthy_wans\":{},\"effective_configured_wans\":{},\"scale_factor\":{},\"base_dl_bps\":{},\"base_ul_bps\":{},\"flow_dl_bps\":{},\"flow_ul_bps\":{}}},",
            lat.cur_ms,
            lat.base_ms,
            lat.delta_ms,
            lat.jitter_ms,
            lat.loss_pct,
            lat.grade,
            json_esc(&lat.reflector),
            lat.samples,
            if ar.enabled { "true" } else { "false" },
            ar.state,
            ar.cur_dl_bps,
            ar.cur_ul_bps,
            ar.dl_min_bps,
            ar.dl_max_bps,
            ar.ul_min_bps,
            ar.ul_max_bps,
            ar.rtt_thresh_ms,
            ar.adjustments,
            if mwan.sync_enabled { "true" } else { "false" },
            if mwan.flow_cap_enabled { "true" } else { "false" },
            if mwan.detected { "true" } else { "false" },
            mwan.mode,
            mwan.healthy_wans,
            mwan.configured_wans,
            mwan.effective_healthy_wans,
            mwan.effective_configured_wans,
            mwan.scale_factor,
            mwan.base_dl_bps,
            mwan.base_ul_bps,
            mwan.flow_dl_bps,
            mwan.flow_ul_bps,
        );
        let _ = write!(out,
            "\"ifindex\":{ifindex},\"policy_generation\":{policy_generation},\"accepted_request\":\"{}\",\"degraded\":{},\"degraded_reason\":\"{}\",",
            json_esc(request_id), !degraded_reason.is_empty(), json_esc(degraded_reason)
        );
        let _ = write!(out,
            "\"probe_sequence\":{},\"probe_ok\":{},\"reflectors_covered\":{},\"low_confidence\":{},\"reflector_failures\":{{",
            lat.sequence, lat.success_mask & 1 != 0, lat.covered, lat.covered == 1
        );
        for (i, (ip, n)) in lat.failures.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{ip}\":{n}");
        }
        out.push_str("},");
        if let Some(tsnap) = tuner {
            let _ = write!(
                out,
                "\"tuner\":{{\"cpus\":{},\"ram_mb\":{},\"nss\":{},\"eth_nics\":{},\"wifi_nics\":{},\"profile\":\"{}\",\"netdev_budget\":{},\"netdev_budget_usecs\":{},\"rps_active\":{},\"max_cpu_pct\":{:.1},\"max_softirq_pct\":{:.1},\"irq_migrations\":{}}},",
                tsnap.cpus,
                tsnap.ram_mb,
                if tsnap.nss_active { "true" } else { "false" },
                tsnap.eth_nics,
                tsnap.wifi_nics,
                tsnap.profile,
                tsnap.netdev_budget,
                tsnap.netdev_budget_usecs,
                if tsnap.rps_active { "true" } else { "false" },
                tsnap.max_cpu_pct,
                tsnap.max_softirq_pct,
                tsnap.irq_migrations,
            );
        }
        if let Some(nsnap) = nss_qdisc {
            let _ = write!(
                out,
                "\"nss_offload\":{{\"backend\":\"{}\",\"ecm_active\":{},\"qdisc_capable\":{},\"qdisc_active\":{},\"hw_prio_active\":{},\"shaper_dev\":\"{}\",\"lanes\":{},\"ul_kbit\":{},\"fastlane\":{}}},",
                nsnap.backend.as_str(),
                if nsnap.ecm_active { "true" } else { "false" },
                if nsnap.qdisc_capable { "true" } else { "false" },
                if nsnap.qdisc_active { "true" } else { "false" },
                if nsnap.hw_prio_active { "true" } else { "false" },
                json_esc(&nsnap.shaper_dev),
                if nsnap.lanes { "true" } else { "false" },
                nsnap.ul_kbit,
                if nsnap.fastlane { "true" } else { "false" },
            );
        }
        out.push_str("\"clients\":[");

        // Materialize policy and lifetime fields only for the selected clients.
        let selected = rows
            .iter()
            .filter_map(|r| Some((r, clients?.get(&r.ip_u32)?)));
        for (i, (r, st)) in selected.enumerate() {
            let pol = policies.get(&r.ip_u32).copied().unwrap_or_default();
            if i > 0 {
                out.push(',');
            }
            let ip = Ipv4Addr::from(r.ip_u32);
            let prio_str = match pol.priority {
                PRIO_GAMING_VIP => "gaming",
                PRIO_BULK_LOW => "bulk",
                _ => "normal",
            };
            let _ = write!(
                out,
                "{{\"ip\":\"{ip}\",\"prio\":\"{prio_str}\",\"dl_cap_bps\":{},\"ul_cap_bps\":{},\"rx_bps\":{},\"tx_bps\":{},\"rx_pps\":{},\"tx_pps\":{},\"game_pps\":{},\"rx_bytes\":{},\"tx_bytes\":{},\"rx_pkts\":{},\"tx_pkts\":{},\"game_pkts\":{},\"game_bytes\":{},\"tcp_pkts\":{},\"udp_pkts\":{},\"dl_dropped\":{},\"ul_dropped\":{},\"ago_s\":{}}}",
                pol.dl_rate_bps,
                pol.ul_rate_bps,
                r.rx_bps,
                r.tx_bps,
                r.rx_pps,
                r.tx_pps,
                r.game_pps,
                st.rx_bytes,
                st.tx_bytes,
                st.rx_pkts,
                st.tx_pkts,
                st.game_pkts,
                st.game_bytes,
                st.tcp_pkts,
                st.udp_pkts,
                st.dl_dropped,
                st.ul_dropped,
                r.ago_s,
            );
        }
        out.push_str("]}\n");
        out
    }
}

pub fn write_atomic(path: &Path, data: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("qos_stats.json"),
        std::process::id()
    );
    let tmp = path.with_file_name(tmp_name);
    if let Err(e) = fs::remove_file(&tmp) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = f
        .write_all(data.as_bytes())
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        if let Err(e) = fs::remove_file(&tmp) {
            eprintln!("[qos-core] remove incomplete {}: {e}", tmp.display());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_preserves_destination_and_cleans_up_on_rename_error() {
        let dir = std::env::current_dir()
            .expect("working directory")
            .join(format!("qos-stats-test-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("test directory");
        let path = dir.join("stats");
        write_atomic(&path, "first").expect("create stats");
        write_atomic(&path, "next").expect("replace stats");
        assert_eq!(fs::read_to_string(&path).expect("read stats"), "next");
        fs::remove_file(&path).expect("remove fixture");
        fs::create_dir(&path).expect("block rename");
        assert!(write_atomic(&path, "unpublished").is_err());
        assert!(path.is_dir());
        assert_eq!(fs::read_dir(&dir).expect("list directory").count(), 1);
        fs::remove_dir(&path).expect("remove fixture directory");
        fs::remove_dir(&dir).expect("remove test directory");
    }

    #[test]
    fn recovery_spans_missing_read_and_keeps_only_top_64() {
        let mut tracker = RateTracker::default();
        let cfg = GlobalConfig::default();
        let mut gs = GlobalState::default();
        let mut clients = HashMap::new();
        let policies = HashMap::new();
        let lat = LatencySnapshot::default();
        let ar = crate::autorate::AutoRateController::new(Default::default()).status();
        let mwan = MwanSyncSnapshot::default();
        for t in [0, 1, 2] {
            gs.total_rx_bytes = 1_000_000_000 + t * 10_000_000;
            for ip in 1..=512 {
                clients.insert(
                    ip,
                    ClientState {
                        rx_bytes: gs.total_rx_bytes,
                        ..Default::default()
                    },
                );
            }
            let json = tracker.render_json(Telemetry {
                iface: "br-lan",
                ifindex: 1,
                policy_generation: 1,
                request_id: "abc",
                degraded_reason: "",
                uptime_s: t,
                now_mono_s: t as f64,
                cfg: &cfg,
                gs: &gs,
                policies: &policies,
                clients: (t != 1).then_some(&clients),
                interval_ms: 1000,
                lat: &lat,
                ar: &ar,
                mwan: &mwan,
                tuner: None,
                nss_qdisc: None,
                wan_totals: None,
            });
            if t == 1 {
                assert!(json.contains("\"clients_valid\":false"));
            } else {
                assert!(json.contains("\"observed_clients\":512,\"returned_clients\":64"));
                assert!(json.contains("\"ip\":\"0.0.0.64\""));
                assert!(!json.contains("\"ip\":\"0.0.0.65\""));
                if t == 2 {
                    assert_eq!(json.matches("\"rx_bps\":10000000,").count(), 64);
                }
            }
        }
        println!(
            "Q07 512 observed, 64 returned, reusable JSON capacity {} B",
            tracker.output.capacity()
        );
        let mut control = RateTracker::default();
        gs.total_rx_bytes = 1_000_000_000;
        control.sample(&cfg, &gs, 0.0, None);
        gs.total_rx_bytes = 1_020_000_000;
        let recovered = control.sample(&cfg, &gs, 2.0, None);
        assert_eq!(recovered.dl_bps, 10_000_000);
        assert_eq!(
            (
                control.output.capacity(),
                control.rows.capacity(),
                control.history.capacity()
            ),
            (0, 0, 0)
        );
        println!(
            "Q06 1 GB -> missing -> 1.02 GB: {} B/s over two seconds",
            recovered.dl_bps
        );
    }

    #[test]
    fn monitor_mode_ago_s_tracks_counter_activity() {
        let mut tracker = RateTracker::default();
        let cfg = GlobalConfig::default(); // dl_rate_bps == 0, ul_rate_bps == 0
        let policies = HashMap::new();
        let lat = LatencySnapshot::default();
        let ar = AutoRateStatus {
            enabled: false,
            state: "idle",
            cur_dl_bps: 0,
            cur_ul_bps: 0,
            dl_min_bps: 0,
            dl_max_bps: 0,
            ul_min_bps: 0,
            ul_max_bps: 0,
            rtt_thresh_ms: 15.0,
            adjustments: 0,
        };
        let mwan = MwanSyncSnapshot::default();
        let ip = u32::from(Ipv4Addr::new(192, 168, 100, 10));

        let mut gs = GlobalState {
            last_now_ns: 10_000_000_000,
            last_game_ns: 10_000_000_000,
            ..Default::default()
        };
        let mut st = ClientState {
            last_seen_ns: 10_000_000_000,
            rx_bytes: 1000,
            rx_pkts: 1,
            ..Default::default()
        };

        let mut render = |uptime_s, now_mono_s, gs: &GlobalState, st| {
            tracker
                .render_json(Telemetry {
                    iface: "br-lan",
                    ifindex: 1,
                    policy_generation: 1,
                    request_id: "abc",
                    degraded_reason: "",
                    uptime_s,
                    now_mono_s,
                    cfg: &cfg,
                    gs,
                    policies: &policies,
                    clients: Some(&HashMap::from([(ip, st)])),
                    interval_ms: 1000,
                    lat: &lat,
                    ar: &ar,
                    mwan: &mwan,
                    tuner: None,
                    nss_qdisc: None,
                    wan_totals: None,
                })
                .to_owned()
        };
        assert!(render(1, 10.0, &gs, st).contains("\"game_active\":true"));
        assert!(render(4, 13.0, &gs, st).contains("\"game_active\":false"));

        // Advance kernel global clock (e.g. from a game packet on another client) while monitor-mode st.last_seen_ns stays frozen.
        gs.last_now_ns = 100_000_000_000;
        st.rx_bytes = 2500;
        st.rx_pkts = 2;
        let j_active = render(91, 100.0, &gs, st);
        assert!(
            j_active.contains("\"ago_s\":0"),
            "active client must report ago_s=0, got: {j_active}"
        );

        // Idle for 7 seconds with no counter change -> ago_s advances to 7.
        gs.last_now_ns = 107_000_000_000;
        let j_idle = render(98, 107.0, &gs, st);
        assert!(
            j_idle.contains("\"ago_s\":7"),
            "idle client must report ago_s=7, got: {j_idle}"
        );
    }
}
