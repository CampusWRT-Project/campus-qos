mod runtime;
use runtime::{pressure, records};
use stats_export::{apply, measurement};
mod autorate;
mod ebpf_loader;
use ebpf_loader::media;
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

use crate::apply::{Operation, Outcome};
use crate::autorate::{AutoRateController, LatencyProber};
use crate::ebpf_loader::QosEbpfEngine;
use crate::measurement::{Input, Meter, Sample};
use crate::mwan_snapshot::Reader;
use crate::mwan_sync::{compute_mwan_sync, RateSource};
use crate::nss_qdisc::{NssQdiscManager, SyncReason};
use crate::policy::load_policy_file;
use crate::stats_export::{Publication, RateTracker, Telemetry};
use crate::sys_tuner::AdaptiveTuner;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_reload(_sig: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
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

// A runtime change is a new actuator revision of the current operation.
// A failed proof publication is retried without advancing the generation.
fn renew(
    operation: &mut Operation,
    engine: &mut QosEbpfEngine,
    policy: &policy::LoadedPolicy,
    flow: (u64, u64),
    shaper: &nss_qdisc::NssQdiscSnapshot,
    linked: Option<u32>,
) -> bool {
    let ready = operation.confirm(shaper.shaper(policy));
    let revision = operation.revisions();
    let outcome = if linked != Some(engine.ifindex()) {
        Outcome::Failed("links")
    } else if !engine.verify_revision(revision.committed, revision.desired) {
        Outcome::Failed("maps")
    } else if !ready {
        Outcome::Failed("qdisc")
    } else if let Err(err) = operation.obligations(policy, flow, engine.ifindex()) {
        eprintln!("[qos-core] obligations: {err}");
        Outcome::Failed("obligations")
    } else {
        Outcome::Applied
    };
    if let Err(e) = operation.receipt(outcome, policy, flow) {
        eprintln!("[qos-core] receipt: {e}");
        return false;
    }
    matches!(outcome, Outcome::Applied)
}

fn main() {
    let action = env::args().nth(1);
    if action.as_deref() == Some("--policy-identity") {
        match apply::policy_identity() {
            Ok(identity) => println!("{identity}"),
            Err(e) => {
                eprintln!("[qos-core] operation identity: {e}");
                std::process::exit(1)
            }
        }
        return;
    }
    if let Some(check @ ("--check-policy" | "--check-receipt")) = action.as_deref() {
        let path = env::args_os().nth(2).unwrap_or_default();
        let policy = load_policy_file(PathBuf::from(path).as_path()).unwrap_or_else(|e| {
            eprintln!("[qos-core] rejected: {e}");
            std::process::exit(1);
        });
        if check == "--check-receipt"
            && !apply::acknowledged(&policy, &env::args().nth(3).unwrap_or_default())
        {
            std::process::exit(1);
        }
        return;
    }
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

    let cli = runtime::cli::parse_args();
    let started = Instant::now();

    let mut cur_policy = load_policy_file(&cli.policy_path).unwrap_or_else(|e| {
        eprintln!("[qos-core] startup policy rejected: {e}");
        std::process::exit(1)
    });
    let mut base_dl_bps = cur_policy.global.dl_rate_bps;
    let mut base_ul_bps = cur_policy.global.ul_rate_bps;

    let mut autorate = AutoRateController::new(cur_policy.autorate.clone());
    let mut operation = Operation::start(&cur_policy).unwrap_or_else(|e| {
        eprintln!("[qos-core] operation identity: {e}");
        std::process::exit(1)
    });
    let mut pressure = pressure::Pressure::default();
    let mut reader = Reader::default();
    let mut guard = media::Reader::default();
    let mut mirror = media::Mirror::default();
    let mut publication = reader.read(
        &cur_policy.mwan_sync.stats_path,
        &operation.boot,
        records::now_ms(),
    );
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

    let index = ebpf_loader::lan_index(&cli.iface).unwrap_or_else(|e| {
        eprintln!("[qos-core] LAN: {e}");
        std::process::exit(1)
    });
    if let Err(e) = operation
        .obligations(&cur_policy, active_flow_cap, index)
        .and_then(|()| operation.receipt(Outcome::Preparing, &cur_policy, active_flow_cap))
    {
        eprintln!("[qos-core] prepare failed: {e}");
        std::process::exit(1)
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
            if let Err(err) =
                operation.receipt(Outcome::Failed("maps"), &cur_policy, active_flow_cap)
            {
                eprintln!("[qos-core] receipt: {err}");
            }
            eprintln!("[qos-core] fatal: {e}");
            std::process::exit(1);
        }
    };

    let prober = LatencyProber::start(&cur_policy.autorate);
    prober.set_load(autorate::Load::Unknown);
    let mut tracker = RateTracker::default();
    let mut meter = Meter::default();
    let mut sample = Sample::default();
    let mut seq = 0u32;
    let mut errors = 0u64;
    operation.commit_revision();
    let mut observation_id = 0u64;
    let mut reasons = None;
    let mut lane_key = None;
    let mut lane_until = 0;
    let mut pending = false;
    let mut latest = operation.desired;
    let mut marker = 0;
    let mut receipt_due = true;
    let mut last_verify = Duration::ZERO;
    let mut exporter = cli
        .stats_file
        .as_ref()
        .map(|path| (path, std::collections::HashMap::new()));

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
    let mut lan_generation = 1u64;
    let mut link_error = None;

    while !SHUTDOWN.load(Ordering::Relaxed) {
        let now = started.elapsed();
        let control_due = due(now, &mut next_control, Duration::from_secs(1));
        pending |= RELOAD.swap(false, Ordering::SeqCst);
        if control_due {
            pressure.sample(&operation.boot);
        }
        let requested = pending && control_due;
        let old_index = engine.ifindex();
        let export_due = exporter.is_some() && (due(now, &mut next_export, interval) || requested);
        if control_due || requested {
            link_error = match engine.reconcile_links() {
                Ok(repaired) => {
                    if repaired {
                        lan_generation = lan_generation.saturating_add(1);
                        meter = Meter::default();
                        receipt_due = true;
                        prober.set_load(autorate::Load::Unknown);
                    }
                    None
                }
                Err(e) => Some(e),
            };
            if let Some(err) = &link_error {
                eprintln!("[qos-core] LAN attachment degraded: {err}");
            }
            if engine.needs_full_resync {
                if let Err(e) = engine.apply_policy(&cur_policy, active_flow_cap) {
                    eprintln!("[qos-core] policy map recovery failed: {e}");
                } else {
                    operation.request_revision();
                    operation.commit_revision();
                    receipt_due = true;
                }
            }
        }
        if old_index != engine.ifindex() {
            receipt_due = true;
            sample = Sample::default();
        }
        let mut reason = if initial {
            SyncReason::PolicyChanged
        } else {
            SyncReason::Periodic
        };
        let mut candidate = operation.clone();
        let mut reload = None;
        if requested && link_error.is_none() && !engine.needs_full_resync && pressure.optional() {
            pending = false;
            let loaded = load_policy_file(&cli.policy_path);
            match candidate.next(loaded.as_ref().ok(), latest) {
                Ok(()) => {
                    latest = candidate.desired;
                    match loaded {
                        Ok(p) => reload = Some(p),
                        Err(e) => {
                            eprintln!("[qos-core] hot-reload policy rejected: {e}");
                            if let Err(err) = candidate.receipt(
                                Outcome::Failed("invalid_policy"),
                                &cur_policy,
                                active_flow_cap,
                            ) {
                                eprintln!("[qos-core] receipt: {err}");
                            }
                        }
                    }
                }
                Err(e) => eprintln!("[qos-core] operation conflict: {e}"),
            }
        }
        if control_due && !initial {
            let path = &reload.as_ref().unwrap_or(&cur_policy).mwan_sync.stats_path;
            publication = reader.read(path, &operation.boot, records::now_ms());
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
            let staged = candidate
                .obligations(&new_pol, new_flow_cap, engine.ifindex())
                .and_then(|()| candidate.receipt(Outcome::Preparing, &new_pol, new_flow_cap))
                .map_err(|e| e.to_string())
                .and_then(|()| engine.apply_policy(&new_pol, new_flow_cap))
                .and_then(|()| engine.verify_links())
                .and_then(|()| {
                    nss_qdisc.sync(
                        &new_pol,
                        SyncReason::PolicyChanged,
                        now,
                        publication.as_ref(),
                    );
                    let ns = nss_qdisc.snapshot();
                    candidate.commit_revision();
                    if !candidate.confirm(ns.shaper(&new_pol)) {
                        return Err("qdisc".into());
                    }
                    candidate
                        .obligations(&new_pol, new_flow_cap, engine.ifindex())
                        .map_err(|e| e.to_string())?;
                    candidate
                        .receipt(Outcome::Applied, &new_pol, new_flow_cap)
                        .map_err(|e| e.to_string())
                });
            match staged {
                Ok(()) => {
                    operation = candidate;
                    receipt_due = false;
                    last_verify = now;
                    policy_generation = policy_generation.saturating_add(1);
                    lan_generation = lan_generation.saturating_add(1);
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
                    let failed = if e == "qdisc" { "qdisc" } else { "maps" };
                    if let Err(err) =
                        candidate.receipt(Outcome::Failed(failed), &new_pol, new_flow_cap)
                    {
                        eprintln!("[qos-core] receipt: {err}");
                    }
                    if let Err(err) =
                        operation.obligations(&cur_policy, active_flow_cap, engine.ifindex())
                    {
                        eprintln!("[qos-core] rollback obligations: {err}");
                    }
                    nss_qdisc.sync(
                        &cur_policy,
                        SyncReason::PolicyChanged,
                        now,
                        publication.as_ref(),
                    );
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
            let mut changed = false;
            if control_due {
                let at = records::now_ms();
                mirror = if pressure.optional()
                    && link_error.is_none()
                    && !engine.needs_full_resync
                    && operation.applied == Some(operation.desired)
                {
                    guard.read(&operation, engine.ifindex(), at)
                } else {
                    media::Mirror::default()
                };
                let (key, until) = mirror.lane(at);
                changed = key != lane_key || (lane_key.is_some() && at >= lane_until);
                nss_qdisc.bind_media(key.clone(), until, at);
                lane_key = key;
                lane_until = until;
            }
            if control_due
                && pressure.optional()
                && link_error.is_none()
                && !cur_policy.autorate.enabled
                && !engine.needs_full_resync
            {
                let mut next = cur_policy.global;
                next.dl_rate_bps = mwan_snap.scaled_dl_bps;
                next.ul_rate_bps = mwan_snap.scaled_ul_bps;
                let want_flow = (mwan_snap.flow_dl_bps, mwan_snap.flow_ul_bps);
                if next != cur_policy.global || want_flow != active_flow_cap {
                    changed = true;
                    if next.ul_rate_bps != cur_policy.global.ul_rate_bps
                        && reason == SyncReason::Periodic
                    {
                        reason = SyncReason::UploadChanged;
                    }
                    if let Err(e) = engine.update_runtime(next, want_flow, &mirror) {
                        eprintln!("[qos-core] MWAN bank update failed: {e}");
                    } else {
                        cur_policy.global = next;
                        active_flow_cap = want_flow;
                    }
                }
            }
            if changed {
                operation.request_revision();
                receipt_due = true;
                if !engine.needs_full_resync {
                    match engine.update_runtime(cur_policy.global, active_flow_cap, &mirror) {
                        Ok(()) => operation.commit_revision(),
                        Err(e) => eprintln!("[qos-core] runtime bank update failed: {e}"),
                    }
                }
            }
            if (control_due || reason != SyncReason::Periodic) && pressure.optional() {
                nss_qdisc.sync(&cur_policy, reason, now, publication.as_ref());
            }
            let ns = nss_qdisc.snapshot();
            if control_due {
                receipt_due |= !operation.confirm(ns.shaper(&cur_policy));
            }
            if marker != engine.ifindex() && link_error.is_none() {
                match operation.publish_marker(engine.iface(), engine.ifindex()) {
                    Ok(()) => marker = engine.ifindex(),
                    Err(e) => eprintln!("[qos-core] marker: {e}"),
                }
            }
            if latest == operation.desired
                && control_due
                && (receipt_due
                    || now.saturating_sub(last_verify) >= Duration::from_secs(5)
                    || link_error.is_some()
                    || engine.needs_full_resync)
            {
                receipt_due = !renew(
                    &mut operation,
                    &mut engine,
                    &cur_policy,
                    active_flow_cap,
                    &ns,
                    link_error.is_none().then_some(marker),
                );
                last_verify = now;
            }
            let at = records::now_ms();
            let proof = measurement::proof(&operation, engine.ifindex(), &ns, at);
            if control_due {
                let gs = engine.read_global_state();
                let mut runtime_write = false;
                if let Some(path) = measurement::probe_path(
                    engine.ifindex(),
                    lan_generation,
                    &cur_policy.mwan_sync,
                    publication.as_ref(),
                ) {
                    if prober.bind(path) {
                        autorate.missing_load(0);
                    }
                }
                let lat = prober.snapshot();
                observation_id = observation_id.saturating_add(1);
                sample = meter.sample(Input {
                    op: &operation,
                    at,
                    index: engine.ifindex(),
                    active: latest == operation.desired
                        && !receipt_due
                        && !engine.needs_full_resync
                        && link_error.is_none()
                        && pressure.optional(),
                    managed: cur_policy.mwan_sync.enabled,
                    snapshot: publication.as_ref(),
                    gs: gs.as_ref().ok(),
                    proof,
                    leaves: nss_qdisc.leaves(),
                });
                sample.id = observation_id;
                let elapsed = started.elapsed();
                if let Ok(gs) = &gs {
                    let rates = tracker.collect(&cur_policy.global, gs, sample, &lat);
                    if rates.valid && !engine.needs_full_resync && link_error.is_none() {
                        prober.set_load(autorate.load(rates.dl_bps, rates.ul_bps));
                        if let Some((dl, ul)) = autorate.step(rates.dl_bps, rates.ul_bps, &lat) {
                            let mut next = cur_policy.global;
                            next.dl_rate_bps = dl;
                            next.ul_rate_bps = ul;
                            runtime_write = true;
                            operation.request_revision();
                            receipt_due = true;
                            match engine.update_runtime(next, active_flow_cap, &mirror) {
                                Ok(()) => {
                                    if ul != cur_policy.global.ul_rate_bps
                                        && reason == SyncReason::Periodic
                                    {
                                        reason = SyncReason::UploadChanged;
                                    }
                                    cur_policy.global = next;
                                    operation.commit_revision();
                                    if reason == SyncReason::UploadChanged {
                                        nss_qdisc.sync(
                                            &cur_policy,
                                            reason,
                                            now,
                                            publication.as_ref(),
                                        );
                                    }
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
                    if let Some(t) = tuner.as_mut() {
                        if pressure.optional() {
                            let coverage = if rates.valid {
                                sys_tuner::Coverage::Complete
                            } else {
                                sys_tuner::Coverage::Partial
                            };
                            t.tick(at, gs, coverage, rates.activity);
                        } else {
                            t.pause();
                        }
                    }
                } else if let Err(e) = &gs {
                    eprintln!("[qos-core] GLOBAL_STATS unavailable: {e}");
                    tracker.collect(&cur_policy.global, &Default::default(), sample, &lat);
                    prober.set_load(autorate::Load::Unknown);
                    autorate.missing_load(lat.sequence);
                    if let Some(t) = tuner.as_mut() {
                        t.pause();
                    }
                }

                if !changed && !runtime_write && !engine.needs_full_resync {
                    // An unchanged mirror's lease can be refreshed in the same bank
                    // transaction as an AutoRate update, with no extra selector flip.
                    if let Err(e) =
                        engine.update_runtime(cur_policy.global, active_flow_cap, &mirror)
                    {
                        eprintln!("[qos-core] media lease refresh: {e}");
                        runtime_write = true;
                        operation.request_revision();
                        receipt_due = true;
                    }
                }
                if engine.needs_full_resync {
                    mirror = media::Mirror::default();
                    if let Err(e) = engine.apply_policy(&cur_policy, active_flow_cap) {
                        eprintln!("[qos-core] runtime withdrawal: {e}");
                    }
                    // The failed target cannot be credited to this rollback.
                    engine.needs_full_resync = true;
                    receipt_due = true;
                }
                if runtime_write && latest == operation.desired {
                    receipt_due = !renew(
                        &mut operation,
                        &mut engine,
                        &cur_policy,
                        active_flow_cap,
                        &nss_qdisc.snapshot(),
                        link_error.is_none().then_some(marker),
                    );
                    last_verify = now;
                    prober.set_load(autorate::Load::Unknown);
                    autorate.missing_load(lat.sequence);
                }

                if let Some((path, clients)) = &mut exporter {
                    reasons = engine.read_reasons().ok();
                    let empty = qos_common::GlobalState::default();
                    let gs = gs.as_ref().unwrap_or(&empty);
                    let states = if !pressure.detail(path) {
                        clients.clear();
                        None
                    } else {
                        match engine.read_client_states(clients) {
                            Ok(()) => Some(&*clients),
                            Err(e) => {
                                eprintln!("[qos-core] CLIENT_STATE unavailable: {e}");
                                None
                            }
                        }
                    };
                    tracker.render_json(Telemetry {
                        iface: engine.iface(),
                        ifindex: engine.ifindex(),
                        policy_generation,
                        request_id: &cur_policy.request_id,
                        degraded_reason: if link_error.is_some() {
                            "links"
                        } else if engine.needs_full_resync {
                            "maps"
                        } else {
                            ""
                        },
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
                        sample,
                    });
                }
            }
            if export_due {
                if let Some((path, _)) = &exporter {
                    let Some(next_seq) = seq.checked_add(1) else {
                        eprintln!("sequence exhausted");
                        break;
                    };
                    let sync = if cur_policy.mwan_sync.enabled {
                        publication.as_ref().map_or("missing", |s| s.reason)
                    } else {
                        "standalone"
                    };
                    let report = Publication {
                        media: mirror.status(at),
                        reasons,
                        op: &operation,
                        seq: next_seq,
                        errors,
                        revision: operation.revisions().desired,
                        pending: receipt_due || latest != operation.desired,
                        pressure: pressure.name(),
                        ecn: proof.ecn,
                        at,
                        sample,
                        snapshot: publication.as_ref(),
                        sync,
                    };
                    if let Err(e) = report.write(path, tracker.rendered()) {
                        errors = errors.saturating_add(1);
                        eprintln!("[qos-core] write {}: {e}", path.display());
                    } else {
                        seq = next_seq;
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
    if latest == operation.desired {
        if let Err(e) = operation.receipt(Outcome::Failed("stopped"), &cur_policy, active_flow_cap)
        {
            eprintln!("[qos-core] stop receipt: {e}");
        }
    }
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
#[path = "runtime/control_tests.rs"]
mod control_tests;
