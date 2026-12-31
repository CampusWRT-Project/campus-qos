pub(super) mod ppe;
use super::AppliedTree;
use std::process::Command;
const NSS_LIMIT_MIN: u32 = 200;
const NSS_LIMIT_CAP: u32 = 2048;
const FASTLANE_LIMIT: u32 = 64;
const MAX_BURST_BYTES: u32 = 131_072;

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

mod pressure;
mod readback;
pub(super) use pressure::Pressure;
pub(super) use readback::Identity;
use readback::{Node, Observed};
use std::io::Read;
use std::process::Stdio;

fn run_tc(args: &[String]) -> bool {
    Command::new("tc")
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

pub(super) fn tc_show_qdisc(dev: &str) -> Option<String> {
    let mut child = Command::new("tc")
        .args(["-s", "-d", "qdisc", "show", "dev", dev])
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut text = String::new();
    let read = child.stdout.take()?.take(32769).read_to_string(&mut text);
    let status = child.wait().ok()?;
    (status.success() && read.ok()? <= 32768).then_some(text)
}

pub(super) fn root_available(output: &str) -> bool {
    let mut default = false;
    for line in output
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("qdisc "))
    {
        let words: Vec<_> = line.split_whitespace().collect();
        match words.as_slice() {
            ["qdisc", "clsact" | "ingress", "ffff:", "parent", ..] => {}
            ["qdisc", "noqueue" | "pfifo_fast" | "fq_codel" | "mq" | "fq", "0:", "root", ..]
                if !default =>
            {
                default = true
            }
            _ => return false,
        }
    }
    default
}

fn observe(dev: &str) -> Option<Observed> {
    let id = Identity::read(dev)?;
    let text = tc_show_qdisc(dev)?;
    if id != Identity::read(dev)? {
        return None;
    }
    Observed::parse(id, &text)
}

fn plan(tree: &AppliedTree) -> Vec<Vec<String>> {
    build_tc_plan(
        tree,
        &calc_nss_params(tree.ul_kbit, tree.base_mtu, tree.burst_ms),
    )
}

pub(super) fn verify_pressure(tree: &AppliedTree, pressure: &mut Pressure) -> bool {
    let Some(expected) = Observed::from_plan(&tree.identity, &plan(tree)) else {
        return false;
    };
    let dev = &tree.phys_dev;
    if Identity::read(dev).as_ref() != Some(&tree.identity) {
        return false;
    }
    let Some(text) = tc_show_qdisc(dev) else {
        return false;
    };
    if Identity::read(dev).as_ref() != Some(&tree.identity)
        || Observed::parse(tree.identity.clone(), &text).as_ref() != Some(&expected)
    {
        return false;
    }
    pressure.update(dev, tree.identity.index, &text);
    true
}

pub(super) fn verify_tree(tree: &AppliedTree) -> bool {
    let Some(expected) = Observed::from_plan(&tree.identity, &plan(tree)) else {
        return false;
    };
    observe(&tree.phys_dev).as_ref() == Some(&expected)
}

// Never infer ownership from a matching root handle. Only the manager that
// successfully added this exact, same-boot hierarchy holds its AppliedTree.
fn remove_owned(tree: &AppliedTree, owned: &[Vec<String>]) -> bool {
    let dev = &tree.phys_dev;
    let Some(expected) = Observed::from_plan(&tree.identity, owned) else {
        return false;
    };
    if owned.is_empty() || observe(dev).as_ref() != Some(&expected) {
        return false;
    }
    run_tc(&["qdisc", "del", "dev", dev, "root", "handle", "1:"].map(String::from))
        && tc_show_qdisc(dev).is_some_and(|s| root_available(&s))
        && Identity::read(dev).as_ref() == Some(&tree.identity)
}

pub(super) fn remove_tree(tree: &AppliedTree) -> bool {
    remove_owned(tree, &plan(tree))
}

pub(super) fn install(tree: &AppliedTree) -> bool {
    if !tc_show_qdisc(&tree.phys_dev).is_some_and(|s| root_available(&s)) {
        return false;
    }
    let cmds = plan(tree);
    for (i, cmd) in cmds.iter().enumerate() {
        if Identity::read(&tree.phys_dev).as_ref() != Some(&tree.identity) {
            return false;
        }
        if i > 0
            && !Observed::from_plan(&tree.identity, &cmds[..i])
                .is_some_and(|prior| observe(&tree.phys_dev) == Some(prior))
        {
            return false;
        }
        if !run_tc(cmd) {
            if i > 0 && !remove_owned(tree, &cmds[..i]) {
                eprintln!("[qos-core] NSS partial install uncertain, manual inspection required");
            }
            return false;
        }
    }
    verify_tree(tree)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Update {
    Applied,
    Restored,
    Foreign,
    Uncertain,
}

struct Change {
    before: Vec<String>,
    after: Vec<String>,
    snapshot: Observed,
}

// Compare every command, including derived burst, DRR quantum and queue
// limits. Rollback uses the full original command, never guessed defaults.
fn changes(old: &AppliedTree, next: &AppliedTree, mut current: Observed) -> Option<Vec<Change>> {
    if old.phys_dev != next.phys_dev
        || old.identity != next.identity
        || old.lanes != next.lanes
        || old.game_prio != next.game_prio
        || old.base_mtu != next.base_mtu
        || old.burst_ms != next.burst_ms
        || old.ul_kbit == next.ul_kbit
        || next.ul_kbit < 1000
    {
        return None;
    }
    let mut steps = Vec::new();
    for (mut before, mut after) in plan(old).into_iter().zip(plan(next)) {
        if before == after {
            continue;
        }
        let node = Node::command(&after)?;
        if !matches!(node.kind.as_str(), "nsstbl" | "nssfq_codel") {
            return None;
        }
        current.nodes.insert(after[5].clone(), node);
        before[1] = "change".into();
        after[1] = "change".into();
        steps.push(Change {
            before,
            after,
            snapshot: current.clone(),
        });
    }
    (Observed::from_plan(&next.identity, &plan(next))? == current).then_some(steps)
}

fn transaction(
    old: &AppliedTree,
    next: &AppliedTree,
    mut read: impl FnMut() -> Option<Observed>,
    mut run: impl FnMut(&[String]) -> bool,
) -> Update {
    let Some(saved) = Observed::from_plan(&old.identity, &plan(old)) else {
        return Update::Uncertain;
    };
    if read().as_ref() != Some(&saved) {
        return Update::Foreign;
    }
    let Some(steps) = changes(old, next, saved.clone()) else {
        return Update::Foreign;
    };
    let expected = |done: usize| {
        if done == 0 {
            &saved
        } else {
            &steps[done - 1].snapshot
        }
    };
    for (i, step) in steps.iter().enumerate() {
        if read().as_ref() != Some(expected(i)) {
            return Update::Uncertain;
        }
        let success = run(&step.after);
        let actual = read();
        let done = if actual.as_ref() == Some(&step.snapshot) {
            if success {
                continue;
            }
            i + 1
        } else if actual.as_ref() == Some(expected(i)) {
            i
        } else {
            // Neither an old nor a newly written fingerprint is ours.
            return Update::Uncertain;
        };
        for j in (0..done).rev() {
            if read().as_ref() != Some(expected(j + 1))
                || !run(&steps[j].before)
                || read().as_ref() != Some(expected(j))
            {
                return Update::Uncertain;
            }
        }
        return Update::Restored;
    }
    Update::Applied
}

pub(super) fn change_rate(old: &AppliedTree, next: &AppliedTree) -> Update {
    transaction(old, next, || observe(&old.phys_dev), run_tc)
}

#[cfg(test)]
mod tests;
