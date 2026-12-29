mod autorate;
mod ebpf_loader;
mod mwan_snapshot;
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
use crate::mwan_snapshot::MwanSnapshot;
use crate::mwan_sync::{compute_mwan_sync, RateSource};
use crate::nss_qdisc::{NssQdiscManager, SyncReason};
use crate::policy::load_policy_file;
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

fn due(now: Duration, next: &mut Duration, period: Duration) -> bool {
    if now < *next {
        return false;
    }
    *next += period;
    if *next <= now {
        *next = now + period;
    }
    true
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
        eprintln!("[qos-core] startup policy rejected: {e}");
        std::process::exit(1)
    });
    let mut base_dl_bps = cur_policy.global.dl_rate_bps;
    let mut base_ul_bps = cur_policy.global.ul_rate_bps;

    let mut autorate = AutoRateController::new(cur_policy.autorate.clone());
    let mut publication = MwanSnapshot::read(&cur_policy.mwan_sync.stats_path);
    let mut active_flow_cap = (0u64, 0u64);
    if cur_policy.autorate.enabled {
        let ar_st = autorate.status();
        cur_policy.global.dl_rate_bps = ar_st.cur_dl_bps;
        cur_policy.global.ul_rate_bps = ar_st.cur_ul_bps;
    } else {
        let snap = compute_mwan_sync(
            &cur_policy.mwan_sync,
            publication.as_ref(),
            base_dl_bps,
            base_ul_bps,
            RateSource::Policy,
        );
        cur_policy.global.dl_rate_bps = snap.scaled_dl_bps;
        cur_policy.global.ul_rate_bps = snap.scaled_ul_bps;
        active_flow_cap = (snap.flow_dl_bps, snap.flow_ul_bps);
    }

    let mut engine = match QosEbpfEngine::load_and_attach(
        &cli.ebpf_obj,
        &cli.iface,
        &cur_policy,
        active_flow_cap,
    ) {
        Ok(eng) => {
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
    let mut control = RateTracker::default();
    let mut exporter = cli.stats_file.as_ref().map(|path| {
        (
            path,
            RateTracker::default(),
            std::collections::HashMap::new(),
        )
    });

    let mut tuner = if cli.enable_tuner {
        Some(AdaptiveTuner::init())
    } else {
        None
    };
    let mut nss_qdisc = NssQdiscManager::new();
    let interval = Duration::from_millis(cli.stats_interval_ms);
    let mut next_export = Duration::ZERO;
    let mut next_control = Duration::ZERO;
    let mut initial = true;
    let mut policy_generation = 1_u64;
    let mut link_error = None;

    while !SHUTDOWN.load(Ordering::Relaxed) {
        let now = started.elapsed();
        let control_due = due(now, &mut next_control, Duration::from_secs(1));
        let requested = RELOAD.swap(false, Ordering::SeqCst);
        let export_due = exporter.is_some() && (due(now, &mut next_export, interval) || requested);
        if control_due || requested {
            link_error = engine.reconcile_links().err();
            if let Some(err) = &link_error {
                eprintln!("[qos-core] LAN attachment degraded: {err}");
            }
            if engine.needs_full_resync {
                if let Err(e) = engine.apply_policy(&cur_policy, active_flow_cap) {
                    eprintln!("[qos-core] policy map recovery failed: {e}");
                }
            }
        }
        let mut reason = if initial {
            SyncReason::PolicyChanged
        } else {
            SyncReason::Periodic
        };
        let reload = if requested && link_error.is_none() && !engine.needs_full_resync {
            match load_policy_file(&cli.policy_path) {
                Ok(policy) => Some(policy),
                Err(e) => {
                    eprintln!("[qos-core] hot-reload policy rejected: {e}");
                    None
                }
            }
        } else {
            None
        };

        if ((control_due || export_due) && !initial) || reload.is_some() {
            let path = &reload.as_ref().unwrap_or(&cur_policy).mwan_sync.stats_path;
            publication = MwanSnapshot::read(path);
        }
        initial = false;
        if let Some(mut new_pol) = reload {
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
                let snap = compute_mwan_sync(
                    &new_pol.mwan_sync,
                    publication.as_ref(),
                    new_base_dl,
                    new_base_ul,
                    RateSource::Policy,
                );
                new_pol.global.dl_rate_bps = snap.scaled_dl_bps;
                new_pol.global.ul_rate_bps = snap.scaled_ul_bps;
                (snap.flow_dl_bps, snap.flow_ul_bps)
            };
            match engine.apply_policy(&new_pol, new_flow_cap) {
                Ok(()) => {
                    policy_generation = policy_generation.saturating_add(1);
                    autorate = next_controller;
                    if cur_policy.autorate != new_pol.autorate {
                        prober.reconfigure(&new_pol.autorate);
                    }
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
                    reason = SyncReason::PolicyChanged;
                }
                Err(e) => {
                    publication = MwanSnapshot::read(&cur_policy.mwan_sync.stats_path);
                    eprintln!("[qos-core] hot-reload BPF apply failed: {e}");
                    if let Err(e) = engine.apply_policy(&cur_policy, active_flow_cap) {
                        eprintln!("[qos-core] BPF rollback failed: {e}");
                    }
                }
            }
        }

        if control_due || export_due || reason == SyncReason::PolicyChanged {
            let mwan_snap = compute_mwan_sync(
                &cur_policy.mwan_sync,
                publication.as_ref(),
                base_dl_bps,
                base_ul_bps,
                if cur_policy.autorate.enabled {
                    RateSource::AutoRate
                } else {
                    RateSource::Policy
                },
            );
            if control_due && !cur_policy.autorate.enabled && !engine.needs_full_resync {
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
                        if next.ul_rate_bps != cur_policy.global.ul_rate_bps
                            && reason == SyncReason::Periodic
                        {
                            reason = SyncReason::UploadChanged;
                        }
                        cur_policy.global = next;
                        changed = true;
                    }
                }
                let want_flow = (mwan_snap.flow_dl_bps, mwan_snap.flow_ul_bps);
                // A partial write can leave one direction pending even if the
                // desired tuple has since reverted. Diff each acknowledged slot.
                if let Err(e) = engine.update_flow_cap(want_flow.0, want_flow.1) {
                    eprintln!("[qos-core] mwan-sync FLOW_CAP update failed: {e}");
                } else if active_flow_cap != want_flow {
                    active_flow_cap = want_flow;
                    changed = true;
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
                }
            }

            let gs = engine.read_global_state();
            let lat = prober.snapshot();
            let totals = nss_qdisc.read_wan_traffic_totals();
            let elapsed = started.elapsed();
            if let Ok(gs) = &gs {
                if control_due {
                    let rates =
                        control.sample(&cur_policy.global, gs, elapsed.as_secs_f64(), totals);
                    if rates.valid && !engine.needs_full_resync && link_error.is_none() {
                        prober.set_load(autorate.load(rates.dl_bps, rates.ul_bps));
                        if let Some((dl, ul)) = autorate.step(rates.dl_bps, rates.ul_bps, &lat) {
                            let mut next = cur_policy.global;
                            next.dl_rate_bps = dl;
                            next.ul_rate_bps = ul;
                            match engine.update_global_cfg(next) {
                                Ok(()) => {
                                    if ul != cur_policy.global.ul_rate_bps
                                        && reason == SyncReason::Periodic
                                    {
                                        reason = SyncReason::UploadChanged;
                                    }
                                    cur_policy.global = next;
                                }
                                Err(e) => {
                                    autorate.restore_rates(
                                        cur_policy.global.dl_rate_bps,
                                        cur_policy.global.ul_rate_bps,
                                    );
                                    eprintln!("[qos-core] AutoRate GLOBAL_CFG failed: {e}");
                                }
                            }
                        }
                    } else {
                        prober.set_load(autorate::Load::Unknown);
                        autorate.missing_load(lat.sequence);
                    }
                    if let Some(t) = &mut tuner {
                        t.tick(rates.pps(), rates.activity);
                    }
                }
            } else if let Err(e) = &gs {
                eprintln!("[qos-core] GLOBAL_STATS unavailable: {e}");
                if control_due {
                    prober.set_load(autorate::Load::Unknown);
                    autorate.missing_load(lat.sequence);
                }
            }

            if control_due || reason != SyncReason::Periodic {
                nss_qdisc.sync(&cur_policy, reason, started.elapsed(), publication.as_ref());
            }

            if export_due {
                if let (Ok(gs), Some((path, tracker, clients))) = (&gs, &mut exporter) {
                    let states = match engine.read_client_states(clients) {
                        Ok(()) => Some(&*clients),
                        Err(e) => {
                            eprintln!("[qos-core] CLIENT_STATE unavailable: {e}");
                            None
                        }
                    };
                    let json = tracker.render_json(Telemetry {
                        iface: engine.iface(),
                        ifindex: engine.ifindex(),
                        policy_generation,
                        request_id: &cur_policy.request_id,
                        degraded_reason: link_error.as_deref().unwrap_or(
                            if engine.needs_full_resync {
                                "policy map resync pending"
                            } else {
                                ""
                            },
                        ),
                        uptime_s: elapsed.as_secs(),
                        now_mono_s: elapsed.as_secs_f64(),
                        interval_ms: cli.stats_interval_ms,
                        cfg: &cur_policy.global,
                        gs,
                        policies: &cur_policy.clients,
                        clients: states,
                        lat: &lat,
                        ar: &autorate.status(),
                        mwan: &mwan_snap,
                        tuner: tuner.as_ref().map(|t| t.snapshot()).as_ref(),
                        nss_qdisc: Some(&nss_qdisc.snapshot()),
                        wan_totals: totals,
                    });
                    if let Err(e) = write_atomic(path, json) {
                        eprintln!("[qos-core] write {}: {e}", path.display());
                    }
                }
            }
        }
        let next = if exporter.is_some() {
            next_control.min(next_export)
        } else {
            next_control
        };
        thread::sleep(
            next.saturating_sub(started.elapsed())
                .min(Duration::from_millis(250)),
        );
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
    let Ok(gs) = engine.read_global_state() else {
        return;
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_control_vote_needs_its_own_round_regardless_of_export_rate() {
        for ms in [250, 1000, 10000] {
            let mut control = Duration::ZERO;
            let mut export = Duration::ZERO;
            let mut ctrl = AutoRateController::new(autorate::AutoRateConfig {
                enabled: true,
                ..Default::default()
            });
            let mut lat = autorate::LatencySnapshot {
                success_mask: 1,
                sequence: 1,
                delta_ms: 40.0,
                samples: 5,
                ..Default::default()
            };
            let mut ticks = 0;
            let mut renders = 0;
            let mut first = None;
            for i in 0..40 {
                let now = Duration::from_millis(i * 250);
                if due(now, &mut control, Duration::from_secs(1)) {
                    ticks += 1;
                    if i >= 8 {
                        lat.sequence = i / 2;
                    }
                    if ctrl.step(32_500_000, 0, &lat).is_some() {
                        first.get_or_insert(now);
                    }
                }
                if due(now, &mut export, Duration::from_millis(ms)) {
                    renders += 1;
                }
            }
            assert_eq!(ticks, 10);
            assert_eq!(first, Some(Duration::from_secs(2)));
            println!("B09 export {ms}ms: {renders} renders, {ticks} control ticks, frozen round held, first cut {first:?}");
        }
    }
}
