use super::*;

#[test]
fn replay_probe_phases() {
    for phase in 0..7 {
        let mut state = ProbeState::default();
        let mut ctrl = AutoRateController::new(AutoRateConfig {
            enabled: true,
            reflectors: vec![Ipv4Addr::LOCALHOST],
            ..Default::default()
        });
        for index in 0..160 {
            let hit = match phase {
                4 => None,
                6 if index >= 20 => Some(50.0),
                _ if index % 4 == phase => None,
                _ => Some(10.0),
            };
            state.record_sample(hit, Ipv4Addr::LOCALHOST);
            if index % 2 == 1 {
                let dl = match phase {
                    5 => 0,
                    6 => 30 * 125000,
                    _ => ctrl.status().cur_dl_bps,
                };
                state.set_load(ctrl.load(dl, 0));
                ctrl.step(dl, 0, &state.snapshot());
            }
        }
        let status = ctrl.status();
        let snap = state.snapshot();
        let rate = status.cur_dl_bps / 125000;
        println!(
            "phase={phase} final={rate} Mbps adjustments={} loss={:.1}% delta={:.3}ms covered={}",
            status.adjustments, snap.loss_pct, snap.delta_ms, snap.covered
        );
        match phase {
            0..=3 => assert_eq!((rate, status.adjustments), (20, 16)),
            4 | 5 => assert_eq!((rate, status.adjustments), (260, 0)),
            _ => assert!(rate < 260 && snap.delta_ms == 40.0),
        }
    }
}

#[test]
fn failed_interval_holds_even_after_unusable_load_with_recent_successes() {
    let mut state = ProbeState::default();
    let mut controller = AutoRateController::new(AutoRateConfig {
        enabled: true,
        ..Default::default()
    });
    for _ in 0..5 {
        state.record_sample(Some(10.0), Ipv4Addr::LOCALHOST);
    }
    controller.missing_load(state.snapshot().sequence);
    for _ in 0..2 {
        state.record_sample(None, Ipv4Addr::LOCALHOST);
    }
    let recent = state.snapshot();
    assert_eq!(recent.samples, 5);
    assert!(controller.step(32_500_000, 0, &recent).is_none());
    assert_eq!(controller.status().state, "blackout");
}

#[test]
fn sparse_successes_expire_while_other_reflectors_stay_up() {
    let mut state = ProbeState::default();
    let [a, b] = [Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 1)];
    let start = Instant::now();
    state.record_at(Some(5.0), a, start);
    let later = start + Duration::from_secs(61);
    state.record_at(Some(15.0), b, later);
    let snap = state.snapshot_at(later);
    assert_eq!((snap.samples, snap.covered), (1, 1));
    state.record_at(Some(100.0), a, later);
    assert_eq!(state.snapshot_at(later).delta_ms, 0.0);
    assert_eq!(
        state.snapshot_at(later + Duration::from_secs(11)).samples,
        0
    );
}

#[test]
fn aimd_backs_off_on_bufferbloat_and_recovers_when_clean() {
    let cfg = AutoRateConfig {
        enabled: true,
        dl_min_bps: 2_500_000,  // 20 Mbps
        dl_max_bps: 50_000_000, // 400 Mbps
        ul_min_bps: 1_250_000,
        ul_max_bps: 12_500_000,
        rtt_thresh_ms: 15.0,
        reflectors: vec![],
    };
    let mut ctrl = AutoRateController::new(cfg);
    let init_dl = ctrl.status().cur_dl_bps;

    let mut bloat = LatencySnapshot {
        cur_ms: 45.0,
        base_ms: 12.0,
        delta_ms: 33.0,
        jitter_ms: 8.0,
        loss_pct: 0.0,
        grade: "C",
        reflector: "223.5.5.5".to_string(),
        samples: 10,
        sequence: 1,
        success_mask: 1,
        ..Default::default()
    };
    // Tick 1: streak=1 (single spike filter)
    assert!(ctrl.step(init_dl, 0, &bloat).is_none());
    // Tick 2: streak=2 -> multiplicative decrease!
    assert!(ctrl.step(init_dl, 0, &bloat).is_none());
    bloat.sequence += 1;
    let dec = ctrl.step(init_dl, 0, &bloat).expect("should back off");
    assert!(dec.0 < init_dl);
    assert_eq!(ctrl.status().state, "backing_off");

    let clean = LatencySnapshot {
        cur_ms: 13.0,
        base_ms: 12.0,
        delta_ms: 1.0,
        jitter_ms: 0.5,
        loss_pct: 0.0,
        grade: "A+",
        reflector: "223.5.5.5".to_string(),
        samples: 12,
        sequence: 3,
        success_mask: 1,
        ..Default::default()
    };
    // Clean + high load -> additive increase!
    let inc = ctrl.step(dec.0, 0, &clean).expect("should probe up");
    assert!(inc.0 > dec.0);
    assert_eq!(ctrl.status().state, "probing_up");
}

#[test]
fn reconfigure_changes_cadence_and_discards_only_obsolete_samples() {
    let mut cfg = AutoRateConfig::default();
    let mut session = ProbeSession::new(&cfg);
    assert_eq!(session.interval, Duration::from_secs(3));
    session.state.record_sample(Some(15.0), cfg.reflectors[0]);
    cfg.enabled = true;
    session.reconfigure(&cfg);
    assert_eq!(session.interval, Duration::from_millis(500));
    assert_eq!(session.state.snapshot().samples, 0);
    cfg.reflectors = vec![Ipv4Addr::LOCALHOST];
    session.reconfigure(&cfg);
    assert_eq!(session.state.snapshot().samples, 0);
    assert_eq!(&*session.reflectors, &cfg.reflectors);
}

#[test]
fn rotating_reflectors_do_not_manufacture_congestion() {
    let mut state = ProbeState::default();
    for (ip, ms) in [(1, 85.0), (2, 80.0), (3, 5.0)] {
        state.record_sample(Some(ms), Ipv4Addr::new(192, 0, 2, ip));
    }
    assert_eq!(state.snapshot().delta_ms, 0.0);
    assert_eq!(state.snapshot().jitter_ms, 0.0);
    state.record_sample(Some(93.0), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(state.snapshot().jitter_ms, 1.0);
}

#[test]
fn idle_rtt_never_collapses_rates_or_penalizes_the_other_direction() {
    let mut controller = AutoRateController::new(AutoRateConfig {
        enabled: true,
        ..Default::default()
    });
    let init = controller.status();
    let mut lat = LatencySnapshot {
        samples: 5,
        success_mask: 1,
        delta_ms: 40.0,
        ..Default::default()
    };
    for seq in 1..=60 {
        lat.sequence = seq;
        assert!(controller.step(0, 0, &lat).is_none());
    }
    let mbps = controller.status().cur_dl_bps / 125000;
    assert_eq!(mbps, 260);
    println!("B10 sixty idle congested samples: 260 -> {mbps} Mbps");
    for seq in 61..=62 {
        lat.sequence = seq;
        controller.step(0, init.cur_ul_bps / 4, &lat);
    }
    assert_eq!(controller.status().cur_dl_bps, init.cur_dl_bps);
    assert_eq!(controller.status().cur_ul_bps, init.cur_ul_bps * 85 / 100);
}

#[test]
fn sustained_load_does_not_teach_a_queue_as_baseline() {
    let mut state = ProbeState::default();
    state.set_load(Load::Busy);
    let ips = AutoRateConfig::default().reflectors;
    for &ip in &ips {
        state.record_sample(Some(10.0), ip);
    }
    let mut before = 10.0;
    for _ in 0..200 {
        before += (50.0 - before) * 0.005;
        for &ip in &ips {
            state.record_sample(Some(50.0), ip);
        }
    }
    let after = state.snapshot().delta_ms;
    assert!(50.0 - before < 15.0 && after == 40.0);
    assert_eq!(state.snapshot().covered, 3);
    println!(
        "B11 +40ms after 300s, 3 rotating reflectors: {:.3} -> {after} ms",
        50.0 - before
    );
}

#[test]
fn bounded_round_reports_individual_failures_even_with_failover() {
    let ips = AutoRateConfig::default().reflectors;
    let mut attempts = 0;
    let (ip, rtt, miss) = probe_round(&ips, 0, |_| {
        attempts += 1;
        Round::Timeout
    });
    assert_eq!((ip, rtt, miss), (ips[1], Round::Timeout, Some(ips[0])));
    assert_eq!(attempts, 2);
    assert_eq!(ATTEMPT_TIMEOUT * attempts, ROUND_BUDGET);
    let mut ok = 0;
    probe_round(&ips, 0, |_| {
        ok += 1;
        Round::Reply(12.0)
    });
    assert_eq!(ok, 1);
    let (_, reply, failed) = probe_round(&ips, 0, |ip| (ip == ips[1]).then_some(12.0).into());
    assert_eq!((reply, failed), (Round::Reply(12.0), Some(ips[0])));
    println!(
        "B12 silent round attempts {} -> {attempts}, timeout budget {} -> {} ms",
        ips.len(),
        250 * ips.len(),
        ROUND_BUDGET.as_millis()
    );
}

#[test]
fn grades_map_cleanly() {
    assert_eq!(bufferbloat_grade(2.1, 5), "A+");
    assert_eq!(bufferbloat_grade(10.0, 5), "A");
    assert_eq!(bufferbloat_grade(22.0, 5), "B");
    assert_eq!(bufferbloat_grade(45.0, 5), "C");
    assert_eq!(bufferbloat_grade(90.0, 5), "D");
}

#[test]
fn total_recent_loss_reports_na_instead_of_stale_rtt() {
    let mut st = ProbeState::default();
    let ip = Ipv4Addr::new(223, 5, 5, 5);
    st.record_sample(Some(7.17), ip);
    assert_eq!(st.snapshot().grade, "A+");
    // 20 consecutive failures roll the single old success out of the loss window
    for _ in 0..20 {
        st.record_sample(None, ip);
    }
    let snap = st.snapshot();
    assert_eq!(snap.loss_pct, 100.0);
    assert_eq!(snap.cur_ms, 0.0);
    assert_eq!(snap.delta_ms, 0.0);
    assert_eq!(snap.grade, "N/A");
    // Recovery immediately restores valid RTT & grade
    st.record_sample(Some(8.0), ip);
    let rec = st.snapshot();
    assert!(rec.loss_pct < 100.0);
    assert!(rec.cur_ms > 0.0);
    assert_eq!(rec.cur_ms, 8.0);
    assert_ne!(rec.grade, "N/A");
}

#[test]
fn p1_unknown_load_freezes_baseline_and_votes() {
    let mut p = ProbeState::default();
    let ip = Ipv4Addr::LOCALHOST;
    p.set_load(Load::Idle);
    p.record_sample(Some(20.), ip);
    p.set_load(Load::Unknown);
    for rtt in [1., 40., 1., 100.] {
        p.record_sample(Some(rtt), ip);
    }
    assert_eq!(p.baseline_and_previous[&ip].0, 20.);
    assert_eq!(p.idle_since, None);
    let mut c = AutoRateController::new(AutoRateConfig {
        enabled: true,
        ..Default::default()
    });
    let baseline = c.status();
    for t in 1..=60 {
        c.missing_load(t);
        let lat = LatencySnapshot {
            sequence: t,
            samples: 5,
            success_mask: 1,
            delta_ms: if t % 2 == 0 { 40. } else { 1. },
            ..Default::default()
        };
        assert!(c
            .step(baseline.cur_dl_bps, baseline.cur_ul_bps, &lat)
            .is_none());
    }
    assert_eq!(c.status().adjustments, 0);
    println!("B frozen load suppresses 60/60 latency rounds and holds 20 ms idle baseline");
}

#[test]
fn blackout_recovery_replay() {
    let mut ctrl = AutoRateController::new(AutoRateConfig {
        enabled: true,
        ..Default::default()
    });
    let mut state = ProbeState::default();
    let mut cuts = 0;
    for i in 0..40 {
        state.record_sample((!(20..24).contains(&i)).then_some(5.), Ipv4Addr::LOCALHOST);
        if i % 2 == 1 {
            let snap = state.snapshot();
            let before = ctrl.status().cur_dl_bps;
            ctrl.step(before * 2 / 5, 0, &snap);
            if i >= 24 && before > ctrl.status().cur_dl_bps {
                cuts += 1;
            }
        }
    }
    println!(
        "20 good, 4 misses, 16 good: {cuts} recovery cuts, final {} B/s",
        ctrl.status().cur_dl_bps
    );
    assert_eq!(cuts, 0);
}

#[test]
fn selected_path_and_late_reply_fence() {
    let mut s = ProbeSession::new(&AutoRateConfig::default());
    let ip = Ipv4Addr::LOCALHOST;
    let mut c = AutoRateController::new(AutoRateConfig {
        enabled: true,
        ..Default::default()
    });
    for (path, rtt) in [
        ("instance/0/7/wan/1", 5.),
        ("instance/1/8/wan2/1", 45.),
        ("instance/0/9/wan/1", 5.),
    ] {
        let old = s.fence;
        assert!(s.bind(path.into()));
        c.missing_load(0);
        s.set_load(Load::Busy);
        s.finish(old, ip, Round::Reply(99.), None);
        assert_eq!(s.snapshot().sequence, 0);
        assert_eq!(s.snapshot().tail.count, 0);
        for i in 0..6 {
            s.finish(s.fence, ip, Round::Reply(rtt), None);
            if i % 2 == 1 {
                assert!(c.step(13_000_000, 0, &s.snapshot()).is_none());
            }
        }
        let lat = s.snapshot();
        assert_eq!((lat.base_ms, lat.jitter_ms, lat.delta_ms), (rtt, 0., 0.));
        assert!(!s.bind(path.into()));
    }
    s.set_load(Load::Unknown);
    for _ in 0..4 {
        s.finish(s.fence, ip, Round::Reply(1.), None);
    }
    assert_eq!(s.snapshot().samples, 0);
    c.missing_load(s.snapshot().sequence);
    s.set_load(Load::Busy);
    for _ in 0..3 {
        for _ in 0..2 {
            s.finish(s.fence, ip, Round::Reply(45.), None);
        }
        c.step(13_000_000, 0, &s.snapshot());
    }
    assert_eq!(s.snapshot().delta_ms, 40.);
    assert_eq!(c.status().adjustments, 1);
    println!("5→45→5 ms, late replies discarded, two unknown ticks preserved base, true +40 ms caused one cut");
}

#[test]
fn local_uncertainty_and_fallback_are_not_remote_loss() {
    let cfg = AutoRateConfig {
        enabled: true,
        ..Default::default()
    };
    let mut ctrl = AutoRateController::new(cfg.clone());
    let mut s = ProbeSession::new(&cfg);
    let ips = &cfg.reflectors;
    for _ in 0..10 {
        let (ip, r, miss) = probe_round(ips, 0, |ip| {
            if ip == ips[0] {
                Round::Timeout
            } else {
                Round::Reply(5.)
            }
        });
        s.finish(s.fence, ip, r, miss);
    }
    assert_eq!(s.snapshot().tail.count, 10);
    assert_eq!(s.snapshot().sequence, 10);
    assert_eq!(s.snapshot().loss_pct, 0.);
    ctrl.missing_load(10);
    for _ in 0..10 {
        s.finish(s.fence, ips[0], Round::Local, None);
        s.finish(s.fence, ips[0], Round::Reply(4.), None);
        assert!(ctrl.step(32_500_000, 0, &s.snapshot()).is_none());
    }
    assert_eq!(s.snapshot().loss_pct, 0.);
    assert_eq!(s.snapshot().tail.excluded[1], 10);
    assert_eq!(probe_round(ips, 0, |_| Round::Local).1, Round::Local);
    for cap in 1..=3 {
        let small = AutoRateConfig {
            dl_min_bps: 1,
            dl_max_bps: cap,
            ul_min_bps: 1,
            ul_max_bps: cap,
            ..cfg.clone()
        };
        let mut c = AutoRateController::new(small);
        assert!(c.load(0, 0) == Load::Idle);
        for sequence in 1..=8 {
            assert!(c
                .step(
                    0,
                    0,
                    &LatencySnapshot {
                        samples: 5,
                        sequence,
                        success_mask: 1,
                        delta_ms: 40.,
                        ..Default::default()
                    }
                )
                .is_none());
        }
    }
}
