mod autorate;
mod ebpf_loader;
mod mwan_sync;
mod nss_qdisc;
mod policy;
mod stats_export;
mod sys_tuner;

use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::autorate::{AutoRateController, LatencyProber};
use crate::ebpf_loader::QosEbpfEngine;
use crate::mwan_sync::{poll_mwan_sync, RateSource};
use crate::nss_qdisc::{NssQdiscManager, SyncReason};
use crate::policy::{load_policy_file, LoadedPolicy};
use crate::stats_export::{write_atomic, RateTracker, Telemetry};
use crate::sys_tuner::AdaptiveTuner;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_reload(_sig: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
}

struct CliArgs {
    ebpf_obj: PathBuf,
    iface: String,
    policy_path: PathBuf,
    stats_file: Option<PathBuf>,
    stats_interval_ms: u64,
    enable_tuner: bool,
}

fn parse_args() -> CliArgs {
    let mut cfg = CliArgs {
        ebpf_obj: PathBuf::from("/usr/lib/campus-qos/qos-ebpf"),
        iface: "br-lan".to_string(),
        policy_path: PathBuf::from("/tmp/campus-qos/policy.conf"),
        stats_file: Some(PathBuf::from("/tmp/campus-qos/qos_stats.json")),
        stats_interval_ms: 1000,
        enable_tuner: true,
    };
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ebpf" if i + 1 < args.len() => {
                cfg.ebpf_obj = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--iface" if i + 1 < args.len() => {
                cfg.iface = args[i + 1].clone();
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                cfg.policy_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--stats-file" if i + 1 < args.len() => {
                cfg.stats_file = if args[i + 1].is_empty() || args[i + 1] == "none" {
                    None
                } else {
                    Some(PathBuf::from(&args[i + 1]))
                };
                i += 2;
            }
            "--stats-interval-ms" if i + 1 < args.len() => {
                cfg.stats_interval_ms =
                    args[i + 1].parse::<u64>().unwrap_or(1000).clamp(250, 10000);
                i += 2;
            }
            "--no-tuner" => {
                cfg.enable_tuner = false;
                i += 1;
            }
            "-h" | "--help" => {
                eprintln!(
                    "qos-core: Rust + Aya eBPF QoS and AutoRate\n\
                     Options:\n\
                       --ebpf <PATH>              Path to compiled qos-ebpf ELF\n\
                       --iface <IFACE>            LAN bridge interface (default: br-lan)\n\
                       --policy <PATH>            Policy file path, hot-reloaded on SIGHUP\n\
                       --stats-file <PATH|none>   Atomic JSON telemetry path in tmpfs\n\
                       --stats-interval-ms <MS>   Telemetry interval in ms (default: 1000)\n\
                       --no-tuner                 Skip adaptive kernel tuning"
                );
                std::process::exit(0);
            }
            _ => i += 1,
        }
    }
    cfg
}

fn main() {
    for (sig, handler) in [
        (libc::SIGINT, handle_shutdown as extern "C" fn(libc::c_int)),
        (libc::SIGTERM, handle_shutdown),
        (libc::SIGHUP, handle_reload),
    ] {
        // SAFETY: each handler has the C signal ABI, lives for the entire process,
        // and only performs a lock-free atomic store from signal context.
        if unsafe { libc::signal(sig, handler as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            eprintln!(
                "[qos-core] cannot register signal {sig}: {}",
                std::io::Error::last_os_error()
            );
            std::process::exit(1);
        }
    }

    let cli = parse_args();
    let started = Instant::now();

    let mut cur_policy = load_policy_file(&cli.policy_path).unwrap_or_else(|e| {
        eprintln!("[qos-core] warning: {e}; starting with default monitoring policy");
        LoadedPolicy::default()
    });
    let mut base_dl_bps = cur_policy.global.dl_rate_bps;
    let mut base_ul_bps = cur_policy.global.ul_rate_bps;

    let mut autorate = AutoRateController::new(cur_policy.autorate.clone());
    let mut active_flow_cap = (0u64, 0u64);
    if cur_policy.autorate.enabled {
        let ar_st = autorate.status();
        cur_policy.global.dl_rate_bps = ar_st.cur_dl_bps;
        cur_policy.global.ul_rate_bps = ar_st.cur_ul_bps;
    } else {
        let snap = poll_mwan_sync(
            &cur_policy.mwan_sync,
            base_dl_bps,
            base_ul_bps,
            RateSource::Policy,
        );
        cur_policy.global.dl_rate_bps = snap.scaled_dl_bps;
        cur_policy.global.ul_rate_bps = snap.scaled_ul_bps;
        active_flow_cap = (snap.flow_dl_bps, snap.flow_ul_bps);
    }

    let mut engine = match QosEbpfEngine::load_and_attach(&cli.ebpf_obj, &cli.iface, &cur_policy) {
        Ok(mut eng) => {
            if let Err(e) = eng.update_flow_cap(active_flow_cap.0, active_flow_cap.1) {
                eprintln!("[qos-core] initial FLOW_CAP failed: {e}");
                active_flow_cap = (0, 0);
            }
            eprintln!(
                "[qos-core] attached Aya eBPF TC (ingress+egress) on {} (dl={} B/s, ul={} B/s, flow_cap={}/{}, mwan_sync={}, game_prio={}, ecn={}, autorate={}, clients={}, custom_ports={})",
                eng.iface(),
                cur_policy.global.dl_rate_bps,
                cur_policy.global.ul_rate_bps,
                active_flow_cap.0,
                active_flow_cap.1,
                cur_policy.mwan_sync.enabled,
                cur_policy.global.game_prio_enabled,
                cur_policy.global.ecn_enabled,
                cur_policy.autorate.enabled,
                cur_policy.clients.len(),
                cur_policy.custom_ports.len()
            );
            eng
        }
        Err(e) => {
            eprintln!("[qos-core] fatal: {e}");
            std::process::exit(1);
        }
    };

    let prober = LatencyProber::start(&cur_policy.autorate);
    let mut tracker = RateTracker::new();
    let mut tuner = if cli.enable_tuner {
        Some(AdaptiveTuner::init())
    } else {
        None
    };
    let mut nss_qdisc = NssQdiscManager::new();
    nss_qdisc.sync(&cur_policy, SyncReason::PolicyChanged);
    let interval = Duration::from_millis(cli.stats_interval_ms);
    let mut last_export = Instant::now() - interval;

    while !SHUTDOWN.load(Ordering::Relaxed) {
        if RELOAD.swap(false, Ordering::SeqCst) {
            match load_policy_file(&cli.policy_path) {
                Ok(mut new_pol) => {
                    let new_base_dl = new_pol.global.dl_rate_bps;
                    let new_base_ul = new_pol.global.ul_rate_bps;
                    let mut next_controller = autorate.clone();
                    next_controller.reconfigure(new_pol.autorate.clone());
                    let new_flow_cap = if new_pol.autorate.enabled {
                        let ar_st = next_controller.status();
                        new_pol.global.dl_rate_bps = ar_st.cur_dl_bps;
                        new_pol.global.ul_rate_bps = ar_st.cur_ul_bps;
                        (0u64, 0u64)
                    } else {
                        let snap = poll_mwan_sync(
                            &new_pol.mwan_sync,
                            new_base_dl,
                            new_base_ul,
                            RateSource::Policy,
                        );
                        new_pol.global.dl_rate_bps = snap.scaled_dl_bps;
                        new_pol.global.ul_rate_bps = snap.scaled_ul_bps;
                        (snap.flow_dl_bps, snap.flow_ul_bps)
                    };
                    match engine
                        .apply_policy(&new_pol)
                        .and_then(|()| engine.update_flow_cap(new_flow_cap.0, new_flow_cap.1))
                    {
                        Ok(()) => {
                            autorate = next_controller;
                            prober.reconfigure(&new_pol.autorate);
                            active_flow_cap = new_flow_cap;
                            base_dl_bps = new_base_dl;
                            base_ul_bps = new_base_ul;
                            eprintln!(
                                "[qos-core] hot-reloaded BPF maps (dl={} B/s, ul={} B/s, flow_cap={}/{}, mwan_sync={}, game_prio={}, ecn={}, autorate={}, clients={}, custom_ports={})",
                                new_pol.global.dl_rate_bps,
                                new_pol.global.ul_rate_bps,
                                active_flow_cap.0,
                                active_flow_cap.1,
                                new_pol.mwan_sync.enabled,
                                new_pol.global.game_prio_enabled,
                                new_pol.global.ecn_enabled,
                                new_pol.autorate.enabled,
                                new_pol.clients.len(),
                                new_pol.custom_ports.len()
                            );
                            cur_policy = new_pol;
                            nss_qdisc.sync(&cur_policy, SyncReason::PolicyChanged);
                        }
                        Err(e) => {
                            eprintln!("[qos-core] hot-reload BPF apply failed: {e}");
                            if let Err(e) = engine.apply_policy(&cur_policy).and_then(|()| {
                                engine.update_flow_cap(active_flow_cap.0, active_flow_cap.1)
                            }) {
                                eprintln!("[qos-core] BPF rollback failed: {e}");
                            }
                        }
                    }
                }
                Err(e) => eprintln!("[qos-core] hot-reload policy read failed: {e}"),
            }
        }

        if last_export.elapsed() >= interval {
            let mwan_snap = poll_mwan_sync(
                &cur_policy.mwan_sync,
                base_dl_bps,
                base_ul_bps,
                if cur_policy.autorate.enabled {
                    RateSource::AutoRate
                } else {
                    RateSource::Policy
                },
            );
            if !cur_policy.autorate.enabled {
                let mut changed = false;
                if cur_policy.global.dl_rate_bps != mwan_snap.scaled_dl_bps
                    || cur_policy.global.ul_rate_bps != mwan_snap.scaled_ul_bps
                {
                    let mut next = cur_policy.global;
                    next.dl_rate_bps = mwan_snap.scaled_dl_bps;
                    next.ul_rate_bps = mwan_snap.scaled_ul_bps;
                    if let Err(e) = engine.update_global_cfg(next) {
                        eprintln!("[qos-core] mwan-sync GLOBAL_CFG update failed: {e}");
                    } else {
                        cur_policy.global = next;
                        changed = true;
                    }
                }
                let want_flow = (mwan_snap.flow_dl_bps, mwan_snap.flow_ul_bps);
                if active_flow_cap != want_flow {
                    if let Err(e) = engine.update_flow_cap(want_flow.0, want_flow.1) {
                        eprintln!("[qos-core] mwan-sync FLOW_CAP update failed: {e}");
                    } else {
                        active_flow_cap = want_flow;
                        changed = true;
                    }
                }
                if changed {
                    eprintln!(
                        "[qos-core] mwan-sync: mode={} healthy={}/{} scale=x{} -> global dl={} B/s ul={} B/s, per-flow cap={}/{} B/s",
                        mwan_snap.mode,
                        mwan_snap.healthy_wans,
                        mwan_snap.configured_wans,
                        mwan_snap.scale_factor,
                        cur_policy.global.dl_rate_bps,
                        cur_policy.global.ul_rate_bps,
                        active_flow_cap.0,
                        active_flow_cap.1
                    );
                    nss_qdisc.sync(&cur_policy, SyncReason::PolicyChanged);
                }
            }
            nss_qdisc.sync(&cur_policy, SyncReason::Periodic);

            let gs = engine.read_global_state();
            let cs = engine.read_client_states();
            let lat = prober.snapshot();
            let ar_before = autorate.status();
            let tuner_snap = tuner.as_ref().map(|t| t.snapshot());
            let elapsed = started.elapsed();
            let (json, dl_bps, ul_bps, total_pps, activity) = tracker.render_json(Telemetry {
                iface: engine.iface(),
                uptime_s: elapsed.as_secs(),
                now_mono_s: elapsed.as_secs_f64(),
                cfg: &cur_policy.global,
                gs: &gs,
                policies: &cur_policy.clients,
                clients: &cs,
                lat: &lat,
                ar: &ar_before,
                mwan: &mwan_snap,
                tuner: tuner_snap.as_ref(),
                nss_qdisc: Some(&nss_qdisc.snapshot()),
                wan_totals: nss_qdisc.read_wan_traffic_totals(),
            });
            if let Some(ref mut t) = tuner {
                t.tick(total_pps, activity);
            }
            if let Some(ref stats_path) = cli.stats_file {
                if let Err(e) = write_atomic(stats_path, &json) {
                    eprintln!("[qos-core] write {}: {e}", stats_path.display());
                }
            }
            if cur_policy.autorate.enabled {
                autorate.step(dl_bps, ul_bps, &lat);
                let desired = autorate.status();
                let mut next = cur_policy.global;
                next.dl_rate_bps = desired.cur_dl_bps;
                next.ul_rate_bps = desired.cur_ul_bps;
                // Compare against acknowledged rates so a failed map write is retried.
                if next.dl_rate_bps != cur_policy.global.dl_rate_bps
                    || next.ul_rate_bps != cur_policy.global.ul_rate_bps
                {
                    match engine.update_global_cfg(next) {
                        Ok(()) => {
                            cur_policy.global = next;
                            nss_qdisc.sync(&cur_policy, SyncReason::PolicyChanged);
                        }
                        Err(e) => eprintln!("[qos-core] AutoRate GLOBAL_CFG failed: {e}"),
                    }
                }
            }
            last_export = Instant::now();
        }

        thread::sleep(Duration::from_millis(250));
    }

    nss_qdisc.teardown();
    drop(prober);
    if let Some(ref stats_path) = cli.stats_file {
        if let Err(e) = std::fs::remove_file(stats_path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("[qos-core] remove {}: {e}", stats_path.display());
            }
        }
    }
    let gs = engine.read_global_state();
    eprintln!(
        "[qos-core] shutdown: rx={} B ({} pkts), tx={} B ({} pkts), game_pkts={}, dl_dropped={}, ul_dropped={}",
        gs.total_rx_bytes,
        gs.total_rx_pkts,
        gs.total_tx_bytes,
        gs.total_tx_pkts,
        gs.total_game_pkts,
        gs.total_dl_dropped,
        gs.total_ul_dropped
    );
}
