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

#[test]
fn mixed_revisions_are_not_controller_input() {
    use nss_qdisc::NssQdiscSnapshot;
    use qos_common::GlobalState;
    let mut op = Operation::fixture();
    let mut meter = Meter::default();
    let mut policy = policy::LoadedPolicy::default();
    policy.global.enabled = 1;
    policy.global.ul_rate_bps = 1_250_099;
    let mut ns = NssQdiscSnapshot {
        qdisc_active: true,
        verified: true,
        ul_kbit: 10000,
        reason: "ok",
        ..Default::default()
    };
    let mut collect = |t: u64, op: &Operation| {
        meter.sample(Input {
            op,
            at: t * 1000,
            index: 2,
            active: true,
            managed: false,
            snapshot: None,
            gs: Some(&GlobalState {
                total_tx_bytes: t * 1000000,
                ..Default::default()
            }),
            proof: measurement::Proof {
                cpu: true,
                actuator: true,
                ecn: None,
            },
            leaves: None,
        })
    };
    assert!(op.confirm(ns.shaper(&policy)));
    for i in 0..=2 {
        assert_eq!(collect(i, &op).rates.is_some(), i == 2);
    }
    op.request_revision();
    assert!(!op.confirm(ns.shaper(&policy)));
    assert!(collect(3, &op).rates.is_none());
    op.commit_revision();
    for reason in ["coalescing", "rate_restored", "uncertain", "foreign_root"] {
        ns.reason = reason;
        assert!(!op.confirm(ns.shaper(&policy)));
        assert!(op.revisions().confirmed.is_none());
    }
    ns.reason = "ok";
    ns.ul_kbit += 1;
    assert!(!op.confirm(ns.shaper(&policy)));
    ns.ul_kbit -= 1;
    assert!(op.confirm(ns.shaper(&policy)));
    let mixed = collect(4, &op);
    assert_eq!(mixed.reason, "mixed_revision");
    assert!(mixed.rates.is_none() && !mixed.actuator);
    assert!(collect(5, &op).rates.is_none());
    assert_eq!(collect(6, &op).rates, Some((0, 1000000)));
    assert_eq!(op.id, "c".repeat(32));
    println!("failed map, pending/restored/uncertain/foreign and mixed held, recovered after two full intervals");
}
