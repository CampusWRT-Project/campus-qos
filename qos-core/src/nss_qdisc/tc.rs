use super::AppliedTree;
use std::process::Command;
const NSS_LIMIT_MIN: u32 = 200;
const NSS_LIMIT_CAP: u32 = 2048;
const FASTLANE_LIMIT: u32 = 64;
const MAX_BURST_BYTES: u32 = 131_072;
const PPE_MIN_BURST_BYTES: u32 = 16_000;
const PPE_LIMIT_MIN_BYTES: u64 = 65_536;
const PPE_LIMIT_MAX_BYTES: u64 = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PpeTreeParams {
    pub(super) rate_kbit: u64,
    pub(super) burst: u32,
    pub(super) limit: u32,
}

/// Computes `qca_ppe_scheduler` root `tbf` parameters within hardware bucket limits.
pub(super) fn calc_ppe_params(rate_kbit: u64, base_mtu: u32, burst_ms: u64) -> PpeTreeParams {
    let min_burst = (base_mtu.max(1500).saturating_mul(2)).max(PPE_MIN_BURST_BYTES) as u64;
    let raw_burst = rate_kbit
        .saturating_mul(burst_ms.clamp(5, 200))
        .saturating_div(8);
    let burst = raw_burst.clamp(min_burst, MAX_BURST_BYTES as u64) as u32;
    let limit = rate_kbit
        .saturating_mul(125)
        .saturating_mul(100)
        .saturating_div(1000)
        .clamp(PPE_LIMIT_MIN_BYTES, PPE_LIMIT_MAX_BYTES) as u32;
    PpeTreeParams {
        rate_kbit,
        burst,
        limit,
    }
}

pub(super) fn build_ppe_root_cmd(phys_dev: &str, p: &PpeTreeParams) -> Vec<String> {
    vec![
        "qdisc".into(),
        "add".into(),
        "dev".into(),
        phys_dev.into(),
        "root".into(),
        "handle".into(),
        "1:".into(),
        "tbf".into(),
        "rate".into(),
        format!("{}kbit", p.rate_kbit),
        "burst".into(),
        p.burst.to_string(),
        "limit".into(),
        p.limit.to_string(),
    ]
}

/// Hardware WRED child under `tbf 1:1` (no `ecn` / `nodrop`; within PPE 524KB ceiling).
pub(super) fn build_ppe_red_cmd(phys_dev: &str) -> Vec<String> {
    vec![
        "qdisc".into(),
        "add".into(),
        "dev".into(),
        phys_dev.into(),
        "parent".into(),
        "1:1".into(),
        "handle".into(),
        "10:".into(),
        "red".into(),
        "limit".into(),
        "196608".into(),
        "min".into(),
        "32768".into(),
        "max".into(),
        "98304".into(),
        "avpkt".into(),
        "1000".into(),
        "burst".into(),
        "64".into(),
        "probability".into(),
        "0.02".into(),
    ]
}

pub(super) fn matches_ppe_root(output: &str) -> bool {
    output.lines().any(|line| {
        line.split_whitespace()
            .take(4)
            .eq(["qdisc", "tbf", "1:", "root"])
    })
}

pub(super) fn remove_ppe_tree(phys_dev: &str) -> bool {
    if tc_show_qdisc(phys_dev).is_some_and(|out| matches_ppe_root(&out))
        && run_tc(&["qdisc", "del", "dev", phys_dev, "root", "handle", "1:"])
    {
        return true;
    }
    eprintln!("[qos-core] cannot verify or remove PPE tbf root on {phys_dev}");
    false
}

pub(super) fn apply_and_verify_ppe_tc(phys_dev: &str, p: &PpeTreeParams) -> bool {
    let root_cmd = build_ppe_root_cmd(phys_dev, p);
    let root_refs: Vec<_> = root_cmd.iter().map(String::as_str).collect();
    if !run_tc(&root_refs) {
        return false;
    }
    if !tc_show_qdisc(phys_dev).is_some_and(|out| matches_ppe_root(&out)) {
        remove_ppe_tree(phys_dev);
        return false;
    }
    // Best-effort WRED child: keep the verified root TBF even if RED is unsupported.
    let red_cmd = build_ppe_red_cmd(phys_dev);
    let red_refs: Vec<_> = red_cmd.iter().map(String::as_str).collect();
    if !run_tc(&red_refs) {
        eprintln!(
            "[qos-core] ppe-qdisc: optional WRED child not attached on {phys_dev}; keeping root tbf"
        );
    }
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct NssTreeParams {
    rate_kbit: u64,
    mtu: u32,
    pub(super) burst: u32,
    pub(super) limit: u32,
    quantum: u32,
}

/// Computes firmware-safe `nsstbl` + `nssfq_codel` parameters matching `nss-edma.qos` invariants.
pub(super) fn calc_nss_params(rate_kbit: u64, base_mtu: u32, burst_ms: u64) -> NssTreeParams {
    let eff_mtu = base_mtu.saturating_add(22).clamp(600, 9022);
    // Whole-MTU burst covering `burst_ms` (min 2 MTUs, capped at 128 KB).
    let raw_burst = rate_kbit
        .saturating_mul(burst_ms.clamp(5, 200))
        .saturating_div(8);
    let min_burst = (eff_mtu as u64).saturating_mul(2);
    let clamped = raw_burst.clamp(min_burst, MAX_BURST_BYTES as u64);
    let mtu64 = eff_mtu as u64;
    let packets = ((clamped + mtu64 / 2) / mtu64).clamp(2, MAX_BURST_BYTES as u64 / mtu64);
    let burst = (packets * mtu64) as u32;

    // 100ms flight-window packet limit clamped to [200, 2048] to protect NSS pbuf pool.
    let limit = (rate_kbit
        .saturating_mul(125)
        .saturating_mul(100)
        .saturating_div(1000)
        .saturating_div(mtu64))
    .clamp(NSS_LIMIT_MIN as u64, NSS_LIMIT_CAP as u64) as u32;

    // Fifth-MTU quantum below 100 Mbps keeps DRR rounds short and fair.
    let quantum = if rate_kbit < 100_000 {
        (eff_mtu / 5) + 1
    } else {
        eff_mtu
    };

    NssTreeParams {
        rate_kbit,
        mtu: eff_mtu,
        burst,
        limit,
        quantum,
    }
}

/// DSA needs a default unshaped LAN leaf before the WAN shaper.
/// Direct ports use the shaped FQ-CoDel leaf as the default instead.
pub(super) fn build_tc_plan(tree: &AppliedTree, p: &NssTreeParams) -> Vec<Vec<String>> {
    let mut cmds = Vec::with_capacity(6);
    let mut add = |handle: &str, parent: Option<&str>, options: &[&str]| {
        let mut args = vec!["qdisc", "add", "dev", &tree.phys_dev, "handle", handle];
        match parent {
            Some(id) => args.extend(["parent", id]),
            None => args.push("root"),
        }
        args.extend_from_slice(options);
        args.extend(["accel_mode", "0"]);
        cmds.push(args.into_iter().map(String::from).collect());
    };
    let prio = ["nssprio", "bands", "2"];
    let (shaper, parent) = if tree.lanes {
        add("1:", None, &prio);
        add(
            "20:",
            Some("1:2"),
            &[
                "nsspfifo",
                "limit",
                &NSS_LIMIT_CAP.to_string(),
                "set_default",
            ],
        );
        ("3:", Some("1:1"))
    } else {
        ("1:", None)
    };
    add(
        shaper,
        parent,
        &[
            "nsstbl",
            "rate",
            &format!("{}kbit", p.rate_kbit),
            "burst",
            &p.burst.to_string(),
            "mtu",
            &p.mtu.to_string(),
        ],
    );
    let leaf = if tree.game_prio {
        add("2:", Some(shaper), &prio);
        "2:2"
    } else {
        shaper
    };
    let limit = p.limit.to_string();
    let quantum = p.quantum.to_string();
    let mut options = vec![
        "nssfq_codel",
        "limit",
        &limit,
        "target",
        "5ms",
        "interval",
        "100ms",
        "quantum",
        &quantum,
        "flows",
        "1024",
    ];
    if !tree.lanes {
        options.push("set_default");
    }
    add("10:", Some(leaf), &options);
    if tree.game_prio {
        add(
            "100:",
            Some("2:1"),
            &["nsspfifo", "limit", &FASTLANE_LIMIT.to_string()],
        );
    }
    cmds
}

fn run_tc(args: &[&str]) -> bool {
    Command::new("tc")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub(super) fn tc_show_qdisc(dev: &str) -> Option<String> {
    Command::new("tc")
        .args(["qdisc", "show", "dev", dev])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

pub(super) fn root_available(output: &str) -> bool {
    // Linux-created default roots have a zero handle. Preserve explicit SQM roots.
    output
        .lines()
        .filter(|line| line.split_whitespace().nth(3) == Some("root"))
        .all(|line| line.split_whitespace().nth(2) == Some("0:") && !line.starts_with("qdisc nss"))
}

fn matches_root(output: &str, tree: &AppliedTree) -> bool {
    let kind = if tree.lanes { "nssprio" } else { "nsstbl" };
    output.lines().any(|line| {
        line.split_whitespace()
            .take(4)
            .eq(["qdisc", kind, "1:", "root"])
    })
}

pub(super) fn remove_tree(tree: &AppliedTree) -> bool {
    // Another service may have taken over since installation.
    if tc_show_qdisc(&tree.phys_dev).is_some_and(|out| matches_root(&out, tree))
        && run_tc(&[
            "qdisc",
            "del",
            "dev",
            &tree.phys_dev,
            "root",
            "handle",
            "1:",
        ])
    {
        return true;
    }
    eprintln!(
        "[qos-core] cannot verify or remove NSS root on {}",
        tree.phys_dev
    );
    false
}

pub(super) fn apply_and_verify_tc_plan(tree: &AppliedTree, plan: &[Vec<String>]) -> bool {
    // Never delete a root before the first add. A competing owner must make add fail.
    for (i, cmd) in plan.iter().enumerate() {
        let refs: Vec<_> = cmd.iter().map(String::as_str).collect();
        if !run_tc(&refs) {
            if i != 0 {
                remove_tree(tree);
            }
            return false;
        }
    }
    if tc_show_qdisc(&tree.phys_dev).is_some_and(|out| {
        matches_root(&out, tree) && out.contains("nssfq_codel 10:") && out.contains("set_default")
    }) {
        return true;
    }
    remove_tree(tree);
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_external_roots_even_after_device_switch() {
        let tree = AppliedTree {
            phys_dev: "wan".into(),
            lanes: false,
            game_prio: false,
            ul_kbit: 10_000,
            burst_ms: 30,
        };
        assert!(root_available(
            "qdisc noqueue 0: root refcnt 2\nqdisc clsact ffff: parent ffff:fff1"
        ));
        for root in [
            "qdisc cake 8001: root",
            "qdisc nsstbl 2: root",
            "qdisc nssprio 1: root",
        ] {
            assert!(!root_available(root));
            assert!(!matches_root(root, &tree));
        }
        assert!(matches_root("qdisc nsstbl 1: root refcnt 2", &tree));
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
    fn calculates_safe_ppe_tbf_and_red_commands() {
        let p = calc_ppe_params(50_000, 1500, 20);
        assert_eq!(p.rate_kbit, 50_000);
        assert_eq!(p.burst, 125_000);
        assert!(p.limit >= PPE_LIMIT_MIN_BYTES as u32 && p.limit <= PPE_LIMIT_MAX_BYTES as u32);

        let root_cmd = build_ppe_root_cmd("wan", &p);
        assert!(root_cmd.contains(&"tbf".to_string()));
        assert!(root_cmd.contains(&"50000kbit".to_string()));

        let red_cmd = build_ppe_red_cmd("wan");
        assert!(red_cmd.contains(&"red".to_string()));
        assert!(!red_cmd.contains(&"ecn".to_string()));
        assert!(!red_cmd.contains(&"nodrop".to_string()));

        assert!(matches_ppe_root("qdisc tbf 1: root refcnt 2 rate 50Mbit"));
        assert!(!matches_ppe_root("qdisc cake 8001: root"));
        assert!(!matches_ppe_root("qdisc tbf 2: root"));
    }
}
