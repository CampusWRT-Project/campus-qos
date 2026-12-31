use super::*;
use std::cell::RefCell;

fn id() -> Identity {
    Identity {
        boot: "boot-a".into(),
        index: 7,
        mtu: 1500,
    }
}
fn direct() -> AppliedTree {
    AppliedTree {
        phys_dev: "wan".into(),
        lanes: false,
        identity: id(),
        game_prio: false,
        base_mtu: 1500,
        ul_kbit: 20_000,
        burst_ms: 30,
    }
}
const DIRECT: &str = "qdisc nsstbl 1: root refcnt 2 rate 20Mbit burst 74578b mtu 1522 accel_mode 0
 Sent 33000 bytes 23 pkt (dropped 1, overlimits 0 requeues 0)
qdisc nssfq_codel 10: parent 1: limit 200p flows 1024 quantum 305 target 5ms interval 100ms set_default accel_mode 0
 backlog 0b 0p requeues 0
qdisc clsact ffff: parent ffff:fff1";
const DSA: &str = "qdisc nssprio 1: root refcnt 2 bands 2 accel_mode 0
qdisc nsspfifo 20: parent 1:2 limit 2048p set_default accel_mode 0
qdisc nsstbl 3: parent 1:1 rate 20000kbit burst 74578 mtu 1522b accel_mode 0
qdisc nssprio 2: parent 3: bands 2 accel_mode 0
qdisc nssfq_codel 10: parent 2:2 limit 200p quantum 305b flows 1024 target 5000us interval 100ms accel_mode 0
qdisc nsspfifo 100: parent 2:1 limit 64p accel_mode 0";

fn snapshot(tree: &AppliedTree) -> Observed {
    let Some(observed) = Observed::from_plan(&tree.identity, &plan(tree)) else {
        panic!("invalid fixture plan for {tree:?}")
    };
    observed
}

#[test]
fn structured_direct_dsa_full_fingerprints() {
    let direct = direct();
    let dsa = AppliedTree {
        lanes: true,
        game_prio: true,
        ..direct.clone()
    };
    for (text, tree) in [(DIRECT, &direct), (DSA, &dsa)] {
        let want = snapshot(tree);
        assert_eq!(Observed::parse(id(), text), Some(want.clone()));
        for (key, value) in [
            ("quantum 305", "quantum 1522"),
            ("set_default", ""),
            ("limit 200", "limit 201"),
            ("mtu 1522", "mtu 1500"),
            ("burst 74578", "burst 1"),
            ("rate 20", "rate 21"),
            ("accel_mode 0", "accel_mode 1"),
        ] {
            assert_ne!(
                Observed::parse(id(), &text.replace(key, value)),
                Some(want.clone()),
                "{key}"
            );
        }
        for identity in [
            Identity {
                boot: "boot-b".into(),
                ..id()
            },
            Identity { index: 9, ..id() },
            Identity { mtu: 1492, ..id() },
        ] {
            assert_ne!(Observed::parse(identity, text), Some(want.clone()));
        }
    }
    for changed in [
        DSA.replace("parent 1:1", "parent 1:2"),
        DSA.replace("limit 64", "limit 65"),
        DSA.replace("limit 2048", "limit 2047"),
        DSA.replace("set_default", "")
            .replace("limit 64p", "limit 64p set_default"),
    ] {
        assert_ne!(Observed::parse(id(), &changed), Some(snapshot(&dsa)));
    }
    assert!(Observed::parse(id(), &format!("{DIRECT}\n{DIRECT}")).is_none());
}

#[test]
fn foreign_or_unowned_gets_no_mutations() {
    let old = direct();
    let next = AppliedTree {
        ul_kbit: 21_000,
        ..old.clone()
    };
    for current in [
        None,
        Observed::parse(id(), DSA),
        Observed::parse(Identity { index: 8, ..id() }, DIRECT),
        Observed::parse(id(), &DIRECT.replace("74578", "74577")),
    ] {
        assert_eq!(
            transaction(
                &old,
                &next,
                || current.clone(),
                |_| panic!("foreign root mutation")
            ),
            Update::Foreign
        );
    }
    for other in [
        AppliedTree {
            lanes: true,
            ..next.clone()
        },
        AppliedTree {
            base_mtu: 1492,
            ..next.clone()
        },
        AppliedTree {
            ul_kbit: 500,
            ..next
        },
    ] {
        assert_eq!(
            transaction(
                &old,
                &other,
                || Some(snapshot(&old)),
                |_| panic!("incompatible change")
            ),
            Update::Foreign
        );
    }
}

#[test]
fn rate_only_change_and_verified_compensation() {
    for lanes in [true, false] {
        let old = AppliedTree {
            lanes,
            game_prio: lanes,
            ..direct()
        };
        let next = AppliedTree {
            ul_kbit: 101_000,
            ..old.clone()
        };
        for (fail, expect) in [
            (&[][..], Update::Applied),
            (&[1], Update::Restored),
            (&[2], Update::Restored),
            (&[2, 3], Update::Uncertain),
        ] {
            let current = RefCell::new(snapshot(&old));
            let mut calls = 0;
            let result = transaction(
                &old,
                &next,
                || Some(current.borrow().clone()),
                |cmd| {
                    calls += 1;
                    assert_eq!(cmd[1], "change");
                    if fail.contains(&calls) {
                        return false;
                    }
                    current
                        .borrow_mut()
                        .nodes
                        .insert(cmd[5].clone(), Node::command(cmd).unwrap());
                    true
                },
            );
            assert_eq!(result, expect);
            match result {
                Update::Applied => {
                    assert_eq!(calls, 2);
                    assert_eq!(current.into_inner(), snapshot(&next));
                }
                Update::Restored => assert_eq!(current.into_inner(), snapshot(&old)),
                Update::Uncertain => assert_ne!(current.into_inner(), snapshot(&old)),
                Update::Foreign => panic!(),
            }
        }
    }
}

#[test]
fn takeover_during_change_aborts_rollback() {
    let old = direct();
    let next = AppliedTree {
        ul_kbit: 101_000,
        ..old.clone()
    };
    let current = RefCell::new(Some(snapshot(&old)));
    let mut calls = 0;
    assert_eq!(
        transaction(
            &old,
            &next,
            || current.borrow().clone(),
            |_| {
                calls += 1;
                current.replace(Observed::parse(id(), DSA));
                false
            }
        ),
        Update::Uncertain
    );
    assert_eq!(calls, 1);
}

#[test]
fn preserves_external_roots_even_after_device_switch() {
    assert!(root_available(
        "qdisc noqueue 0: root refcnt 2\nqdisc clsact ffff: parent ffff:fff1"
    ));
    for root in [
        "qdisc cake 8001: root",
        "qdisc nsstbl 2: root",
        "qdisc nssprio 1: root",
        "qdisc nsstbl 1: root",
        "",
        "qdisc mq 0: root\nqdisc cake 2: parent :1",
    ] {
        assert!(!root_available(root));
    }
}

#[test]
fn calculates_safe_nss_shaper_parameters() {
    let p30 = calc_nss_params(30_000, 1500, 20);
    assert_eq!(p30.mtu, 1522);
    assert!(p30.burst >= p30.mtu * 2);
    assert_eq!(p30.burst % p30.mtu, 0);
    assert_eq!(p30.limit, 246); // 30000*125*100/1000/1522 = 246
    assert_eq!(p30.quantum, (1522 / 5) + 1);

    let p200 = calc_nss_params(200_000, 1500, 20);
    assert_eq!(p200.quantum, 1522);
    assert!(p200.limit >= NSS_LIMIT_MIN && p200.limit <= NSS_LIMIT_CAP);
}

#[test]
fn builds_dsa_lanes_plan_with_default_leaf_before_shaper() {
    let p = calc_nss_params(30_000, 1500, 20);
    let tree = AppliedTree {
        phys_dev: "eth0".into(),
        identity: id(),
        base_mtu: 1500,
        lanes: true,
        game_prio: true,
        ul_kbit: 30_000,
        burst_ms: 20,
    };
    let plan = build_tc_plan(&tree, &p);
    assert_eq!(plan.len(), 6);
    assert!(plan[0].contains(&"nssprio".to_string()));
    // Critical invariant: default unshaped LAN band (20: set_default) is installed BEFORE nsstbl
    assert!(plan[1].contains(&"20:".to_string()));
    assert!(plan[1].contains(&"set_default".to_string()));
    assert!(plan[2].contains(&"nsstbl".to_string()));
    assert!(plan[4].contains(&"nssfq_codel".to_string()));
    assert!(plan[5].contains(&"100:".to_string()));

    let direct = build_tc_plan(
        &AppliedTree {
            phys_dev: "wan".into(),
            lanes: false,
            game_prio: false,
            ..tree
        },
        &p,
    );
    assert_eq!(direct.len(), 2);
    assert!(direct[0].contains(&"nsstbl".to_string()));
    assert!(direct[1].contains(&"set_default".to_string()));
}

#[test]
fn queue_sizes_are_not_ownership_or_sojourn() {
    let mut p = Pressure::default();
    p.update("wan", 7, DIRECT);
    let q = p.json(2_500_000);
    let root = &q["nodes"][0];
    assert_eq!(root["sent_bytes"], 33000);
    assert_eq!(root["sent_packets"], 23);
    assert_eq!(root["drops"], 1);
    assert!(root["backlog_bytes"].is_null() && root["serialization_ms"].is_null());
    assert_eq!(q["nodes"][1]["backlog_bytes"], 0);
    p.update("wan", 7, &DIRECT.replace("33000", "42"));
    assert_eq!(p.json(2_500_000)["nodes"][0]["reset"], true);
    p.update(
        "wan",
        7,
        &DSA.replace(
            "qdisc nsstbl",
            " backlog 12500b 3p requeues 5\nqdisc nsstbl",
        )
        .replace(
            "qdisc nssprio 2:",
            " backlog 12500b 3p requeues 5\nqdisc nssprio 2:",
        ),
    );
    let d = p.json(2_500_000);
    assert!(d["nodes"][1]["serialization_ms"].is_null());
    assert_eq!(d["nodes"][1]["unshaped_lan"], true);
    assert_eq!(d["nodes"][2]["serialization_ms"], 5.);
    assert_eq!(d["nodes"][2]["requeues"], 5);
    p.update("wan", 7, &DIRECT.replace("0b", "bad"));
    assert!(p.json(0)["nodes"][1]["backlog_bytes"].is_null());
}
