//! A single counter layer, shared by the one-second controller and UI.
use crate::{apply::Operation, mwan_snapshot::MwanSnapshot, nss_qdisc::NssQdiscSnapshot, records};
use qos_common::GlobalState;
use serde_json::Value;
use std::path::Path;

use crate::nss_qdisc::Leaf;
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub index: u32,
    pub generation: u32,
    pub topology: u32,
    pub member: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ecn {
    pub policy: &'static str,
    pub owner: &'static str,
    pub clear: bool,
}

impl Ecn {
    fn read(v: &Value) -> Option<Self> {
        if v["conflict"] != false {
            return None;
        }
        [
            ("qos_managed", "campus-qos", false),
            ("preserve", "none", false),
            ("explicit_clear", "ua2f-rs", true),
        ]
        .into_iter()
        .find(|&(policy, owner, clear)| {
            v["ecn_policy"] == policy
                && v["effective_ecn_owner"] == owner
                && v["clear_ecn_effective"] == clear
        })
        .map(|(policy, owner, clear)| Self {
            policy,
            owner,
            clear,
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Proof {
    pub cpu: bool,
    pub actuator: bool,
    pub ecn: Option<Ecn>,
}

fn admission(v: &Value, op: &Operation, index: u32, now: u64) -> Option<Proof> {
    let start = v["monotonic_ms"].as_u64()?;
    let end = v["expires_ms"].as_u64()?;
    if v["schema_version"] != 1
        || v["boot_id"] != op.boot
        || v["operation_id"] != op.id
        || v["desired_generation"] != op.desired
        || v["owner_generation"] != op.owner
        || v.get("request_id").is_some_and(|r| r != &op.request)
        || v.get("topology_generation")
            .is_some_and(|g| g != op.topology)
        || v.get("qos_instance_id")
            .is_some_and(|id| id != &op.instance)
        || start > now
        || now >= end
        || end - start > 10000
        || v.get("decision").is_some_and(|d| d != "cpu_required")
        || v.get("state").is_some_and(|s| s != "verified")
        || v.get("conflict").is_some_and(|c| c != false)
    {
        return None;
    }

    // A missing legacy tuple may be supplied by the LAN scopes. Never
    // replace a present null, a partial tuple, or a contradictory readback.
    let has_ecn = |row: &Value| {
        ["ecn_policy", "effective_ecn_owner", "clear_ecn_effective"]
            .iter()
            .any(|k| row.get(k).is_some())
    };
    let top = has_ecn(v);
    let mut ecn = if top { Some(Ecn::read(v)?) } else { None };
    let mut covered = 0u8;
    if let Some(scopes) = v.get("scopes") {
        for scope in scopes.as_array()?.iter().filter(|s| s["ifindex"] == index) {
            let bit = match (scope["family"].as_u64()?, scope["direction"].as_str()?) {
                (4, "up") => 1,
                (4, "down") => 2,
                (6, "up") => 4,
                (6, "down") => 8,
                _ => return None,
            };
            if covered & bit != 0
                || scope["state"] != "verified"
                || scope["decision"] != "cpu_required"
                || scope["backend"] != "cpu"
                || scope.get("conflict").is_some_and(|c| c != false)
            {
                return None;
            }
            covered |= bit;
            if !top || has_ecn(scope) {
                let local = Ecn::read(scope)?;
                if ecn.is_some_and(|value| value != local) {
                    return None;
                }
                ecn = Some(local);
            }
        }
        if covered == 0 {
            return None;
        }
    } else if v["decision"] != "cpu_required" || v["state"] != "verified" {
        return None;
    }
    Some(Proof {
        cpu: covered == 15,
        ecn,
        ..Default::default()
    })
}

pub fn proof(op: &Operation, index: u32, nss: &NssQdiscSnapshot, now: u64) -> Proof {
    let mut proof = Proof::default();
    let path = "/tmp/campusguard/admission.json";
    if let Some(v) = records::json_file(path, 32768) {
        proof = admission(&v, op, index, now).unwrap_or_default();
    } else if !Path::new("/etc/init.d/campusguard").exists() && !Path::new(path).exists() {
        // Standalone CPU path only where flowtables and hardware bypass are absent.
        proof.cpu = !nss.ecm_active
            && !nss.hw_flowtable_active
            && ![
                "nf_flow_table",
                "mtk_ppe",
                "qca_nss_ppe",
                "fast_classifier",
                "shortcut_fe",
            ]
            .iter()
            .any(|m| Path::new(&format!("/sys/module/{m}")).exists());
    }
    proof.actuator = proof.cpu && nss.reason == "ok" && (!nss.qdisc_active || nss.verified);
    proof
}

#[derive(Clone, Copy, Default)]
pub struct Sample {
    pub source: &'static str,
    pub coverage: &'static str,
    pub reason: &'static str,
    pub totals: Option<(u64, u64)>,
    pub rates: Option<(u64, u64)>,
    pub interval: u64,
    pub actuator: bool,
    pub path_epoch: u32,
}
#[derive(Default)]
pub struct Meter {
    previous: Option<(Identity, u64, Vec<Leaf>, &'static str)>,
    streak: u8,
}
pub struct Input<'a> {
    pub op: &'a Operation,
    pub at: u64,
    pub index: u32,
    pub active: bool,
    pub managed: bool,
    pub snapshot: Option<&'a MwanSnapshot>,
    pub gs: Option<&'a GlobalState>,
    pub proof: Proof,
    pub leaves: Option<Vec<Leaf>>,
}
impl Meter {
    pub fn sample(&mut self, input: Input<'_>) -> Sample {
        let Input {
            op,
            at,
            index,
            active,
            managed,
            snapshot,
            gs,
            proof,
            leaves,
        } = input;
        let epoch = snapshot.and_then(|s| s.epoch.as_ref());
        let mut identity = Identity {
            index,
            generation: op.desired,
            ..Default::default()
        };
        if let Some(e) = epoch.filter(|_| managed) {
            identity.topology = e.topology;
            identity.member = format!("{}:{}:{}", e.instance, e.generation, e.membership);
        }
        let source = if proof.cpu {
            "tc"
        } else if leaves.is_some() {
            "wan_leaf"
        } else {
            "none"
        };
        let error = if gs.is_none() {
            "missing_counters"
        } else if !active || op.applied != Some(op.desired) {
            "unverified_policy"
        } else if managed
            && (!snapshot.is_some_and(|s| s.reason == "ok")
                || epoch.is_none_or(|e| e.deadline <= at || e.gap))
        {
            "stale_topology"
        } else if !proof.cpu && leaves.is_none() {
            "missing_wan"
        }
        // No qualified hardware profile on Track A. Sysfs includes local traffic.
        else if !proof.cpu {
            "unqualified_scope"
        } else if !proof.actuator {
            "unverified_actuator"
        } else {
            ""
        };
        let points = if proof.cpu {
            gs.map(|g| {
                vec![Leaf {
                    index,
                    rx: g.total_rx_bytes,
                    tx: g.total_tx_bytes,
                }]
            })
        } else {
            leaves
        };
        self.observe(identity, at, source, points, error)
    }

    fn observe(
        &mut self,
        id: Identity,
        at: u64,
        source: &'static str,
        points: Option<Vec<Leaf>>,
        error: &'static str,
    ) -> Sample {
        let mut sample = Sample {
            source,
            coverage: "unknown",
            reason: error,
            path_epoch: id.topology,
            actuator: error.is_empty(),
            ..Default::default()
        };
        let Some(points) = points.filter(|v| !v.is_empty()) else {
            self.previous = None;
            self.streak = 0;
            return sample;
        };
        sample.totals = points.iter().try_fold((0u64, 0u64), |(rx, tx), v| {
            Some((rx.checked_add(v.rx)?, tx.checked_add(v.tx)?))
        });
        if !error.is_empty() || sample.totals.is_none() {
            self.previous = None;
            self.streak = 0;
            sample.coverage = if error == "stale_topology" {
                "stale"
            } else {
                "partial"
            };
            return sample;
        }
        sample.coverage = "warming";
        sample.reason = "baseline";
        let old = self.previous.take();
        if let Some((prev, then, leaves, old_source)) = old {
            let dt = at.saturating_sub(then);
            sample.interval = dt;
            if prev != id
                || source != old_source
                || !(500..=2000).contains(&dt)
                || points.len() != leaves.len()
            {
                self.streak = 0;
            } else {
                let deltas =
                    points
                        .iter()
                        .zip(leaves)
                        .try_fold((0u64, 0u64), |(rx, tx), (a, b)| {
                            if a.index != b.index {
                                return None;
                            }
                            Some((
                                rx.checked_add(a.rx.checked_sub(b.rx)?)?,
                                tx.checked_add(a.tx.checked_sub(b.tx)?)?,
                            ))
                        });
                if let Some((rx, tx)) = deltas {
                    self.streak = self.streak.saturating_add(1);
                    let rate = |n: u64| u64::try_from(u128::from(n) * 1000 / u128::from(dt)).ok();
                    if self.streak >= 2 {
                        sample.rates = rate(rx).zip(rate(tx));
                        if sample.rates.is_some() {
                            sample.coverage = "complete";
                            sample.reason = "ok";
                        } else {
                            self.streak = 0;
                            sample.reason = "overflow";
                        }
                    }
                } else {
                    self.streak = 0;
                    sample.reason = "counter_reset";
                }
            }
        }
        self.previous = Some((id, at, points, source));
        sample
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn admission_requires_verified_consistent_lan_evidence() {
        let op = Operation::fixture();
        let mut v = json!({"schema_version":1, "boot_id":op.boot, "operation_id":op.id,
            "desired_generation":op.desired, "owner_generation":op.owner,
            "monotonic_ms":1000,"expires_ms":11000,"scopes":[]});
        let claim = json!({"state":"verified","decision":"cpu_required","conflict":false,
            "ecn_policy":"qos_managed","effective_ecn_owner":"campus-qos","clear_ecn_effective":false});
        for family in [4, 6] {
            for dir in ["up", "down"] {
                let mut scope =
                    json!({"family":family,"direction":dir,"ifindex":2,"backend":"cpu"});
                scope
                    .as_object_mut()
                    .unwrap()
                    .extend(claim.as_object().unwrap().clone());
                v["scopes"].as_array_mut().unwrap().push(scope);
            }
        }
        let read = |record: &Value| admission(record, &op, 2, 2000).unwrap_or_default();
        let scoped = read(&v);
        assert!(scoped.cpu);
        assert_eq!(scoped.ecn.unwrap().owner, "campus-qos");
        assert!(admission(&v, &op, 3, 2000).is_none());
        let mut partial = v.clone();
        partial["scopes"].as_array_mut().unwrap().pop();
        assert!(!read(&partial).cpu);
        v.as_object_mut()
            .unwrap()
            .extend(claim.as_object().unwrap().clone());
        assert_eq!(read(&v).ecn, scoped.ecn);
        for (key, value) in [
            ("state", json!("uncertain")),
            ("conflict", json!(true)),
            ("decision", json!("bypass")),
            ("effective_ecn_owner", Value::Null),
            ("effective_ecn_owner", json!("none")),
            ("clear_ecn_effective", Value::Null),
            ("clear_ecn_effective", json!("false")),
            ("ecn_policy", json!("explicit_clear")),
        ] {
            let mut bad = v.clone();
            bad[key] = value.clone();
            assert!(read(&bad).ecn.is_none(), "{key}");
            let mut bad = v.clone();
            bad["scopes"][2][key] = value;
            assert!(read(&bad).ecn.is_none(), "{key}");
        }
        for (key, value) in [
            ("boot_id", json!("prev")),
            ("operation_id", json!("a".repeat(32))),
            ("desired_generation", json!(41)),
            ("owner_generation", json!(18)),
            ("topology_generation", json!(10)),
            ("qos_instance_id", json!("b".repeat(32))),
            ("monotonic_ms", json!(2001)),
            ("expires_ms", json!(2000)),
            ("expires_ms", json!(11001)),
        ] {
            let mut bad = v.clone();
            bad[key] = value;
            assert!(read(&bad).ecn.is_none(), "{key}");
        }
        v.as_object_mut().unwrap().remove("scopes");
        for (policy, owner, clear) in [
            ("preserve", "none", false),
            ("explicit_clear", "ua2f-rs", true),
        ] {
            v["ecn_policy"] = json!(policy);
            v["effective_ecn_owner"] = json!(owner);
            v["clear_ecn_effective"] = json!(clear);
            let proof = read(&v);
            assert!(!proof.cpu);
            assert_eq!(
                proof.ecn,
                Some(Ecn {
                    policy,
                    owner,
                    clear
                })
            );
        }
    }

    #[test]
    fn p1_controller_input_no_tc_fallback() {
        let mut meter = Meter::default();
        let op = Operation::fixture();
        let gs = GlobalState {
            total_rx_bytes: u64::MAX,
            total_tx_bytes: 42,
            ..Default::default()
        };
        let mut run = |t, proof| {
            meter.sample(Input {
                op: &op,
                at: t * 1000,
                index: 4,
                active: true,
                managed: false,
                snapshot: None,
                gs: Some(&gs),
                proof,
                leaves: None,
            })
        };
        let cpu = Proof {
            cpu: true,
            actuator: true,
            ecn: None,
        };
        for t in 0u64..3 {
            assert_eq!(run(t, cpu).rates.is_some(), t == 2);
        }
        for t in 3u64..63 {
            let s = run(
                t,
                Proof {
                    cpu: false,
                    actuator: false,
                    ecn: None,
                },
            );
            assert_eq!((s.rates, s.reason, s.source), (None, "missing_wan", "none"));
        }
        for t in 63u64..66 {
            assert_eq!(run(t, cpu).rates.is_some(), t == 65);
        }
        assert_eq!(
            run(
                66u64,
                Proof {
                    actuator: false,
                    ..cpu
                }
            )
            .reason,
            "unverified_actuator"
        );
        println!("B production input flat TC, WAN absent: 0/60 valid votes, recovered on second interval");
    }
    #[test]
    fn p1_offload_gap_reset_and_recovery() {
        let mut meter = Meter::default();
        let leaves = |n| {
            Some(vec![
                Leaf {
                    index: 2,
                    rx: n,
                    tx: n,
                },
                Leaf {
                    index: 3,
                    rx: 0,
                    tx: 0,
                },
            ])
        };
        for t in 0..3 {
            let s = meter.observe(
                Identity::default(),
                t * 1000,
                "wan_leaf",
                leaves(t * 1000),
                "",
            );
            assert_eq!(s.rates.is_some(), t == 2);
        }
        let mut votes = 0;
        for t in 3..63 {
            let s = meter.observe(Identity::default(), t * 1000, "none", None, "missing_wan");
            votes += usize::from(s.rates.is_some());
        }
        assert_eq!(votes, 0);
        for t in 63..66 {
            let s = meter.observe(Identity::default(), t * 1000, "wan_leaf", leaves(1000), "");
            assert_eq!(s.rates, if t == 65 { Some((0, 0)) } else { None });
        }
        let mut points = leaves(999).unwrap();
        points[1].rx = 9000;
        let s = meter.observe(Identity::default(), 66000, "wan_leaf", Some(points), "");
        assert_eq!(s.reason, "counter_reset");
        assert!(s.rates.is_none());
        for (t, why) in [
            (67, ""),
            (68, "stale_topology"),
            (69, "unverified_actuator"),
            (70, ""),
            (71, ""),
        ] {
            assert!(meter
                .observe(Identity::default(), t * 1000, "tc", leaves(9000), why)
                .rates
                .is_none());
        }
        println!("B eligible missing-WAN votes={votes}/60, recovered baseline+2 intervals, verified idle=0, masked per-leaf reset rejected");
    }
}
