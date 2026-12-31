use super::*;
use serde_json::Value;

fn replay(ms: u64) -> Value {
    let mut tracker = RateTracker::default();
    let cfg = GlobalConfig::default();
    let lat = LatencySnapshot::default();
    let ar = crate::autorate::AutoRateController::new(Default::default()).status();
    let mwan = MwanSyncSnapshot::default();
    let op = apply::Operation::fixture();
    let mut meter = measurement::Meter::default();
    let mut g = GlobalState::default();
    let mut total = 0;
    let mut last = Value::Null;
    for id in 1..=63 {
        let at = 1000 * id;
        let burst = if id % 3 == 0 { 125000 } else { 0 };
        g.total_rx_bytes += burst;
        g.total_rx_pkts += burst / 1000;
        let mut s = meter.sample(measurement::Input {
            op: &op,
            at,
            index: 2,
            active: true,
            managed: false,
            snapshot: None,
            gs: Some(&g),
            proof: measurement::Proof {
                cpu: true,
                actuator: true,
                ecn: None,
            },
            leaves: None,
        });
        s.id = id;
        let r = tracker.collect(&cfg, &g, s, &lat);
        if id >= 3 {
            assert_eq!(r.rx_pps, burst / 1000);
            total += r.dl_bps;
        }
        // Duplicate point and an unsuccessful export cannot advance the ring.
        tracker.collect(&cfg, &GlobalState::default(), s, &lat);
        for offset in (0..1000).step_by(250) {
            if (at + offset) % ms != 0 && !(id == 63 && offset == 0) {
                continue;
            }
            let json = tracker.render_json(Telemetry {
                iface: "br-test",
                ifindex: 2,
                policy_generation: 1,
                request_id: "abc",
                degraded_reason: "",
                uptime_s: id,
                now_mono_s: (at + offset) as f64 / 1000.,
                cfg: &cfg,
                gs: &g,
                policies: &HashMap::new(),
                clients: None,
                interval_ms: ms,
                lat: &lat,
                ar: &ar,
                mwan: &mwan,
                tuner: None,
                nss_qdisc: None,
                sample: s,
            });
            let decoded: Value = serde_json::from_str(json).unwrap();
            assert_eq!(decoded["global"]["rx_pps"], r.rx_pps);
            assert_eq!(decoded["global"]["dl_bps"], r.dl_bps);
            last = decoded["history"].clone();
        }
    }
    assert_eq!(total, g.total_rx_bytes);
    assert_eq!(last.as_array().unwrap().len(), 60);
    for (i, pt) in last.as_array().unwrap().iter().enumerate() {
        assert_eq!(pt[5], (i + 4) * 1000);
    }
    println!("{ms} ms: 60 points, byte integral={total}");
    last
}
#[test]
fn distinct_collection_survives_render_schedules() {
    let reference = replay(1000);
    assert_eq!(reference, replay(250));
    assert_eq!(reference, replay(10000));
}
