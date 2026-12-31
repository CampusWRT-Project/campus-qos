use super::*;
use crate::{apply::Outcome, policy::LoadedPolicy};
use serde_json::json;

#[test]
#[ignore = "requires root, isolated /tmp, nft and Guard's ucode serializers"]
fn actual_guard_roundtrip() {
    assert_ne!(
        std::fs::read_link("/proc/1/ns/mnt").unwrap(),
        std::fs::read_link("/proc/self/ns/mnt").unwrap()
    );
    let mut op = Operation::fixture();
    op.boot = records::boot().unwrap();
    let mut policy = LoadedPolicy::default();
    policy.global.ecn_enabled = 1;
    op.obligations(&policy, (0, 0), 2).unwrap();
    op.receipt(Outcome::Applied, &policy, (0, 0)).unwrap();
    let run = || {
        let out = std::process::Command::new("ucode")
            .args(["-L", ".", "guard-fixture.uc"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let v = run();
    let now = records::now_ms();
    assert_eq!(v["offload_state"], "cpu_required", "{v}");
    assert_eq!(v["installed"], false);
    assert_eq!(v["scopes"].as_array().unwrap().len(), 4);
    let root = Path::new("/tmp/campuswrt");
    records::write_atomic(
        &root.join("budget.json"),
        &json!({"boot_id":op.boot,"operation_id":op.id,"instance_id":v["instance_id"],"ifindex":2})
            .to_string(),
        4096,
    )
    .unwrap();
    records::write_atomic(
        Path::new("/tmp/campusguard/admission.json"),
        &v.to_string(),
        32768,
    )
    .unwrap();
    let ns = NssQdiscSnapshot {
        reason: "ok",
        ..Default::default()
    };
    let actual = proof(&op, 2, &ns, now);
    assert!(actual.cpu && actual.actuator);
    let mut meter = Meter::default();
    for t in 0..=2 {
        let at = now + t * 1000;
        let proof = proof(&op, 2, &ns, at);
        assert!(proof.cpu && proof.actuator);
        let gs = GlobalState {
            total_rx_bytes: t * 4000,
            total_tx_bytes: t * 1000,
            ..Default::default()
        };
        let sample = meter.sample(Input {
            op: &op,
            at,
            index: 2,
            active: true,
            managed: false,
            snapshot: None,
            gs: Some(&gs),
            proof,
            leaves: None,
        });
        assert_eq!(sample.rates, (t == 2).then_some((4000, 1000)));
    }
    for (key, value) in [
        ("offload_state", json!("withdrawing")),
        ("offload_state", json!("uncertain")),
        ("offload_state", json!("drained")),
        ("removal_failed", json!(true)),
        ("gate_empty", json!(false)),
        ("qos_instance_id", json!("0".repeat(32))),
        ("state", json!("cpu_required")),
        ("role", json!("pc")),
        ("conflict", json!(true)),
    ] {
        let mut bad = v.clone();
        bad[key] = value;
        assert!(admission(&bad, &op, 2, now).is_none(), "{key}");
    }
    for (key, value) in [
        ("path_epoch", json!(8)),
        ("direction", Value::Null),
        ("effective_ecn_owner", json!("none")),
        ("state", json!("uncertain")),
    ] {
        let mut bad = v.clone();
        bad["scopes"][1][key] = value;
        assert!(admission(&bad, &op, 2, now).is_none(), "{key}");
    }
    assert!(std::process::Command::new("nft")
        .args(["add", "table", "inet", "cg_accel"])
        .status()
        .unwrap()
        .success());
    let failed = run();
    assert_eq!(failed["state"], "uncertain");
    assert!(admission(&failed, &op, 2, records::now_ms()).is_none());
    let mut receipt = records::json_file("/tmp/campus-qos/receipt.json", 4096).unwrap();
    receipt.as_object_mut().unwrap().remove("role");
    records::publish("receipt.json", &receipt, 4096).unwrap();
    let missing = std::process::Command::new("ucode")
        .args(["-L", ".", "guard-fixture.uc"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("QoS serializer rejected"));
    println!("actual qos_evidence → reconcile → Meter 4/4 verified, 0 grants, 4000/1000 B/s, foreign removal rejected");
}
