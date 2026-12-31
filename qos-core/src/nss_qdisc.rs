//! Hardware upload shaping and priority lanes for NSS/ECM and PPE.
//!
//! When Qualcomm NSS/ECM (`ecm.ko`) is actively accelerating forwarded flows, packets bypass
//! Linux's `br-lan` eBPF TCX hook after the initial handshake. This backend bridges the gap:
//! - Prefer ECM when loaded. With selective hardware flowtables, QCA PPE gets
//!   a TBF with optional RED and both QCA and MTK get per-flow priority lanes.
//! - Discovers active WAN devices (from `mwan_stats.json` or `/proc/net/route`) and walks
//!   sysfs `lower_*` links to detect DSA `tag_8021q` conduits (e.g. `eth0` on IPQ5018) vs
//!   direct EDMA physical WAN ports (e.g. IPQ807x/IPQ60xx).
//! - Builds a verified `nssprio` + `nsstbl` + `nssfq_codel` (+ 64-pkt `nsspfifo` gaming fast
//!   lane) firmware tree (`accel_mode 0`), always installing `set_default` first and rolling
//!   back a failed rate change only while its full fingerprint is still owned.
//! - Installs atomic nftables `table inet campusqos_nss` (`priority mangle - 1`) rules to
//!   steer WAN egress flows via `meta priority set 10:0` (shaped) and `100:0` (gaming/VIP
//!   fast lane), which ECM copies into NSS `flow_qos_tag` (low nibble `0` for `ath11k` TID safety).
//! - Respects external SQM (yields cleanly if a foreign `nss*` qdisc already exists on `phys_dev`).

mod backend;
mod marks;
mod ppe;
mod tc;
mod wan;

use backend::HwOffloadBackend;

#[derive(Clone, Debug)]
pub struct Leaf {
    pub index: u32,
    pub rx: u64,
    pub tx: u64,
}

use crate::mwan_snapshot::MwanSnapshot;
use marks::{
    apply_nft_ruleset, drop_nft_table, extract_fastlane_selectors, render_nft_ruleset, AppliedMarks,
};
use std::fs;
use std::path::Path;
use std::time::Duration;
use tc::{remove_tree, root_available, tc_show_qdisc, Identity, Update};
use wan::{discover_wan_devs, Graph};

use crate::policy::LoadedPolicy;

const SYNC_POLL_INTERVAL: Duration = Duration::from_secs(5);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NssQdiscSnapshot {
    pub backend: HwOffloadBackend,
    pub hw_prio_active: bool,
    pub queue_pressure: serde_json::Value,
    pub lane_epoch: u64,
    pub lane_until: u64,
    pub hw_flowtable_active: bool,
    pub ecm_active: bool,
    pub qdisc_capable: bool,
    pub qdisc_active: bool,
    pub shaper_dev: String,
    pub lanes: bool,
    pub ul_kbit: u64,
    pub fastlane: bool,
    pub reason: &'static str,
    pub verified: bool,
}

impl NssQdiscSnapshot {
    pub fn shaper(&self, policy: &LoadedPolicy) -> (bool, bool) {
        let rate = policy.global.ul_rate_bps;
        let required = policy.nss_qdisc_enabled
            && policy.global.enabled != 0
            && rate > 0
            && (self.qdisc_active
                || (self.backend == HwOffloadBackend::NssEcm && self.qdisc_capable)
                || (self.backend == HwOffloadBackend::QcaPpe && self.hw_flowtable_active));
        let ready = self.reason == "ok"
            && if required {
                self.qdisc_active && self.verified && bps_to_kbit(rate) == Some(self.ul_kbit)
            } else {
                !self.qdisc_active
            };
        (required, ready)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AppliedTree {
    phys_dev: String,
    identity: Identity,
    base_mtu: u32,
    lanes: bool,
    ul_kbit: u64,
    game_prio: bool,
    burst_ms: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SyncReason {
    Periodic,
    PolicyChanged,
    UploadChanged,
}

#[derive(Default)]
struct SyncSchedule {
    last_check: Option<Duration>,
    failure: std::collections::BTreeMap<String, Duration>,
    last_commit: Option<Duration>,
}

impl SyncSchedule {
    fn invalidate(&mut self) {
        self.last_check = None;
    }
    fn due(&mut self, now: Duration, reason: SyncReason) -> bool {
        let periodic = self
            .last_check
            .is_none_or(|last| now.saturating_sub(last) >= SYNC_POLL_INTERVAL);
        let retry = self.failure.values().any(|until| now >= *until);
        if periodic
            || retry
            || reason == SyncReason::PolicyChanged
            || (reason == SyncReason::UploadChanged && self.failure.is_empty())
        {
            self.last_check = Some(now);
            return true;
        }
        false
    }

    fn ready(&mut self, now: Duration, dev: &str) -> bool {
        self.failure.retain(|_, until| now < *until);
        !self.failure.contains_key(dev)
    }
    fn failed(&mut self, now: Duration, dev: String) {
        if self.failure.len() < 24 || self.failure.contains_key(&dev) {
            self.failure.insert(dev, now + FAILURE_BACKOFF);
        }
    }
    fn reserve_commit(&mut self, now: Duration, old: u64, new: u64) -> bool {
        if new > old
            && self
                .last_commit
                .is_some_and(|t| now.saturating_sub(t) < SYNC_POLL_INTERVAL)
        {
            return false;
        }
        self.last_commit = Some(now);
        true
    }
}

pub struct NssQdiscManager {
    schedule: SyncSchedule,
    writer: Option<fs::File>,
    uncertain: bool,
    applied_tree: Option<AppliedTree>,
    applied_marks: Option<AppliedMarks>,
    yielded_external_dev: Option<String>,
    wan_leaf_devs: Vec<String>,
    backend: HwOffloadBackend,
    hw_flowtable_active: bool,
    ppe: ppe::Ppe,
    queues: tc::Pressure,
    graph: Option<Graph>,
    lane_epoch: u64,
    media_until: u64,
    media_key: Option<String>,
    qdisc_capable: bool,
    reason: &'static str,
    verified: bool,
}

impl NssQdiscManager {
    pub fn new() -> Self {
        Self {
            schedule: SyncSchedule::default(),
            writer: None,
            uncertain: false,
            applied_tree: None,
            applied_marks: None,
            yielded_external_dev: None,
            wan_leaf_devs: Vec::new(),
            backend: HwOffloadBackend::None,
            hw_flowtable_active: false,
            ppe: ppe::Ppe::default(),
            queues: tc::Pressure::default(),
            graph: None,
            lane_epoch: 0,
            media_until: 0,
            media_key: None,
            qdisc_capable: false,
            reason: "ok",
            verified: false,
        }
    }

    pub fn bind_media(&mut self, key: Option<String>, until: u64, at: u64) {
        if key != self.media_key || self.media_key.is_some() && at >= self.media_until {
            self.lane_epoch = self.lane_epoch.saturating_add(1);
        }
        self.media_key = key;
        self.media_until = until;
    }
    fn withdraw(&mut self, reason: &'static str) {
        self.reason = reason;
        self.verified = false;
        self.schedule.invalidate();
        if self.writer.is_some() {
            if let Err(e) = backend::clear_marker() {
                eprintln!("[qos-core] marker: {e}");
            }
        }
    }
    pub fn snapshot(&self) -> NssQdiscSnapshot {
        let mut snapshot = NssQdiscSnapshot {
            backend: self.backend,
            lane_epoch: self.lane_epoch,
            lane_until: self.media_until,
            hw_flowtable_active: self.hw_flowtable_active,
            ecm_active: self.backend == HwOffloadBackend::NssEcm,
            qdisc_capable: self.qdisc_capable,
            reason: self.reason,
            verified: self.verified,
            ..Default::default()
        };
        if let Some(tree) = &self.applied_tree {
            snapshot.qdisc_active = true;
            if self.verified {
                snapshot.queue_pressure = self.queues.json(tree.ul_kbit.saturating_mul(125));
            }
            snapshot.shaper_dev.clone_from(&tree.phys_dev);
            snapshot.lanes = tree.lanes;
            snapshot.ul_kbit = tree.ul_kbit;
            snapshot.fastlane = tree.game_prio;
        } else {
            self.ppe.describe(&mut snapshot);
        }
        if self.reason != "ok"
            || (snapshot.hw_prio_active && crate::records::now_ms() >= self.media_until)
        {
            snapshot.hw_prio_active = false;
            snapshot.fastlane = false;
            snapshot.verified = false;
            if self.reason == "ok" {
                snapshot.reason = "media_unknown";
            }
        }
        snapshot
    }

    pub fn leaves(&self) -> Option<Vec<Leaf>> {
        if self.wan_leaf_devs.is_empty() {
            return None;
        }
        let mut leaves = Vec::new();
        for dev in &self.wan_leaf_devs {
            let base = format!("/sys/class/net/{dev}");
            let index = u32::try_from(read_sysfs_u64(&format!("{base}/ifindex"))?).ok()?;
            if leaves.iter().any(|v: &Leaf| v.index == index) {
                continue;
            }
            if self
                .wan_leaf_devs
                .iter()
                .any(|peer| peer != dev && Path::new(&format!("{base}/lower_{peer}")).exists())
            {
                return None;
            }
            let rx = read_sysfs_u64(&format!("{base}/statistics/rx_bytes"))?;
            let tx = read_sysfs_u64(&format!("{base}/statistics/tx_bytes"))?;
            if read_sysfs_u64(&format!("{base}/ifindex"))? != u64::from(index) {
                return None;
            }
            leaves.push(Leaf { index, rx, tx });
        }
        Some(leaves)
    }

    /// Poll every five seconds or immediately after a policy change.
    pub fn sync(
        &mut self,
        policy: &LoadedPolicy,
        reason: SyncReason,
        now: Duration,
        mwan: Option<&MwanSnapshot>,
    ) {
        if self.uncertain {
            self.reason = "uncertain";
            self.verified = false;
            return;
        }
        let managed = policy.mwan_sync.enabled;
        let known = mwan.filter(|m| managed && matches!(m.reason, "ok" | "all_down"));
        let hw_ft = backend::is_hw_flowtable_active();
        let ecm = is_ecm_loaded();
        self.wan_leaf_devs = if !ecm && !hw_ft {
            Vec::new()
        } else if managed {
            known.map(|s| s.healthy_devices.clone()).unwrap_or_default()
        } else {
            discover_wan_devs(None)
        };
        let roots = known.map_or(self.wan_leaf_devs.as_slice(), |s| s.devices.as_slice());
        if self
            .graph
            .as_ref()
            .is_some_and(|g| managed && known.is_none() || !g.covers(roots) || !g.unchanged())
        {
            self.graph = None;
            self.lane_epoch = self.lane_epoch.saturating_add(1);
            self.withdraw("attachment_changed");
            return;
        }
        if !self.schedule.due(now, reason)
            && self.reason != "coalescing"
            && self.hw_flowtable_active == hw_ft
            && (self.backend == HwOffloadBackend::NssEcm) == ecm
        {
            if !self.ppe.check_marks()
                || self
                    .applied_marks
                    .as_ref()
                    .is_some_and(|m| !marks::verified(&render_nft_ruleset(m)))
            {
                self.withdraw("marks_uncertain");
            } else if self.snapshot().reason == "media_unknown" {
                self.withdraw("media_unknown");
            }
            return;
        }
        self.reason = "ok";
        self.verified = false;
        self.hw_flowtable_active = hw_ft;
        let next = backend::detect_hw_backend();
        // CPU-only operation needs no qdisc lease unless a stale marker remains.
        if next == HwOffloadBackend::None && self.backend == next && !backend::marker_exists() {
            return;
        }
        // Both backends and the CampusGuard marker have a single writer.
        // Keep the lease across device switches and rate changes.
        if self.writer.is_none() {
            let lock = fs::File::open(crate::records::DIR)
                .ok()
                .filter(|f| f.try_lock().is_ok());
            if lock.is_none() {
                self.reason = "writer_conflict";
                return;
            }
            self.writer = lock;
        }
        if next != self.backend {
            self.teardown();
            if self.reason != "ok" {
                return;
            }
            self.backend = next;
        }
        self.qdisc_capable = match next {
            HwOffloadBackend::NssEcm => is_nss_qdisc_loaded(),
            HwOffloadBackend::QcaPpe => true,
            _ => false,
        };
        let enabled = policy.nss_qdisc_enabled && policy.global.enabled != 0;
        let active = match next {
            HwOffloadBackend::NssEcm => self.qdisc_capable && policy.global.ul_rate_bps > 0,
            HwOffloadBackend::QcaPpe | HwOffloadBackend::MtkPpe => hw_ft,
            HwOffloadBackend::None => false,
        };
        if !enabled || !active {
            self.teardown();
            if self.reason == "ok" {
                self.writer = None;
            }
            return;
        }
        if managed && known.is_none() {
            self.reason = "topology_unknown";
        } else {
            // Managed shaping must cover failover links, while counters use only healthy leaves.
            let wan_devs = known.map_or_else(
                || self.wan_leaf_devs.clone(),
                |s| discover_wan_devs(Some(s)),
            );
            let Some(graph) = Graph::read(&wan_devs) else {
                self.withdraw("attachment_unknown");
                return;
            };
            if self.graph.as_ref() != Some(&graph) || reason == SyncReason::PolicyChanged {
                self.lane_epoch = self.lane_epoch.saturating_add(1);
            }
            if next == HwOffloadBackend::NssEcm {
                self.sync_nss_ecm(policy, now, &graph);
            } else {
                match self.ppe.sync(policy, next, &graph, now, &mut self.schedule) {
                    Ok(shaped) => self.verified = shaped,
                    Err(reason) => self.reason = reason,
                }
            }
            if !graph.unchanged() {
                self.withdraw("attachment_changed");
                return;
            }
            self.graph = Some(graph);
        }
        if let Err(e) = backend::publish_marker(&self.snapshot()) {
            eprintln!("[qos-core] hw shaper marker: {e}");
            self.reason = "marker_uncertain";
            self.verified = false;
            if let Err(e) = backend::clear_marker() {
                eprintln!("[qos-core] clear stale hw shaper marker: {e}");
            }
        }
    }

    fn sync_nss_ecm(&mut self, policy: &LoadedPolicy, now: Duration, graph: &Graph) {
        let ul_bps = policy.global.ul_rate_bps;
        let Some(ul_kbit) = bps_to_kbit(ul_bps) else {
            self.reason = "unsupported_rate";
            if self.applied_tree.is_some() {
                self.teardown();
            }
            return;
        };
        let Some((phys_dev, lanes)) = graph.shaping(HwOffloadBackend::NssEcm) else {
            self.reason = "unsupported_topology";
            return;
        };

        if !self.schedule.ready(now, &phys_dev) {
            self.reason = "backoff";
            return;
        }

        let Some(identity) = Identity::read(&phys_dev) else {
            self.reason = "identity_unknown";
            return;
        };
        let Some(base_mtu) = graph.mtu() else {
            self.reason = "mtu_conflict";
            return;
        };
        // Release the old device before checking ownership on the new one.
        if self
            .applied_tree
            .as_ref()
            .is_some_and(|tree| tree.phys_dev != phys_dev)
        {
            self.teardown();
            if self.applied_tree.is_some() {
                return;
            }
        }
        if self.applied_tree.is_none()
            && !tc_show_qdisc(&phys_dev).is_some_and(|q| root_available(&q))
        {
            self.reason = "foreign_root";
            if self.yielded_external_dev.as_deref() != Some(phys_dev.as_str()) {
                eprintln!(
                    "[qos-core] nss-qdisc: unavailable or externally managed root qdisc on {phys_dev}; yielding"
                );
                self.yielded_external_dev = Some(phys_dev);
            }
            return;
        }
        self.yielded_external_dev = None;

        let game_prio = policy.global.game_prio_enabled != 0;
        let burst_ms = (policy.global.burst_horizon_ns / 1_000_000).clamp(5, 200);

        let want_tree = AppliedTree {
            phys_dev: phys_dev.clone(),
            identity,
            base_mtu,
            lanes,
            ul_kbit,
            game_prio,
            burst_ms,
        };

        if self.applied_tree.as_ref() != Some(&want_tree) {
            let old = self.applied_tree.as_ref().map_or(0, |tree| tree.ul_kbit);
            if !self.schedule.reserve_commit(now, old, ul_kbit) {
                self.reason = "coalescing";
                return;
            }
            if let Some(previous) = &self.applied_tree {
                // Do not replace the root for a rate update. Topology changes
                // require a controlled teardown with proven tag withdrawal.
                match tc::change_rate(previous, &want_tree) {
                    Update::Applied => {}
                    Update::Restored => {
                        self.reason = "rate_restored";
                        self.schedule.failed(now, phys_dev);
                        return;
                    }
                    Update::Foreign => {
                        self.reason = "ownership_or_topology_changed";
                        self.schedule.failed(now, phys_dev);
                        return;
                    }
                    Update::Uncertain => {
                        self.uncertain = true;
                        self.reason = "uncertain";
                        return;
                    }
                }
            } else if !tc::install(&want_tree) {
                self.reason = "install_uncertain";
                self.schedule.failed(now, phys_dev);
                return;
            }
            self.applied_tree = Some(want_tree.clone());
        }

        if !tc::verify_pressure(&want_tree, &mut self.queues) {
            self.reason = "qdisc_uncertain";
            self.schedule.failed(now, phys_dev);
            return;
        }
        self.verified = true;
        if !lanes && !game_prio {
            if self.applied_marks.is_some() {
                self.verified = false;
                self.reason = "tags_uncertain";
            }
            return;
        }
        let (vip_ips, custom_udp_ports, custom_tcp_ports) =
            extract_fastlane_selectors(&policy.clients, &policy.custom_ports);
        let want_marks = AppliedMarks {
            lanes,
            wan_devs: graph.marks(),
            game_prio,
            vip_ips,
            custom_udp_ports,
            custom_tcp_ports,
        };

        if self.applied_marks.as_ref() == Some(&want_marks) {
            // A local qdisc readback cannot confirm retirement of old ECM tags.
            self.reason = if marks::verified(&render_nft_ruleset(&want_marks)) {
                "tags_uncertain"
            } else {
                "marks_uncertain"
            };
            self.verified = false;
            return;
        }
        if apply_nft_ruleset(&render_nft_ruleset(&want_marks)) {
            // Existing ECM tags can only be retired by the admission owner.
            self.reason = "tags_uncertain";
            self.verified = false;
            self.applied_marks = Some(want_marks);
        } else {
            eprintln!("[qos-core] nss-qdisc: failed to apply nft lane marks on {phys_dev}");
            self.reason = "marks_failed";
            self.verified = false;
        }
    }

    pub fn teardown(&mut self) {
        self.graph = None;
        self.verified = false;
        if self.writer.is_some() {
            if let Err(e) = backend::clear_marker() {
                eprintln!("[qos-core] clear hw shaper marker: {e}");
                self.reason = "marker_uncertain";
            }
        }
        if let Err(reason) = self.ppe.teardown() {
            self.reason = reason;
            return;
        }
        if self.uncertain {
            self.reason = "uncertain";
            return;
        }
        if self.applied_marks.is_some() {
            if !drop_nft_table() {
                self.reason = "marks_uncertain";
                return;
            }
            self.applied_marks = None;
        }
        if let Some(prev) = &self.applied_tree {
            // Without scoped retirement evidence do not recycle live tags.
            if is_ecm_loaded() && (prev.lanes || prev.game_prio) {
                self.reason = "tags_uncertain";
                return;
            }
            if !remove_tree(prev) {
                self.reason = "cleanup_uncertain";
                return;
            }
            self.applied_tree = None;
        }
    }
}

impl Drop for NssQdiscManager {
    fn drop(&mut self) {
        self.teardown();
    }
}

fn is_ecm_loaded() -> bool {
    Path::new("/sys/module/ecm").exists()
}

fn is_nss_qdisc_loaded() -> bool {
    Path::new("/sys/module/qca_nss_qdisc").exists()
}

fn bps_to_kbit(bps: u64) -> Option<u64> {
    (bps >= 125_000).then_some(bps / 125)
}

fn shared_mtu(mut mtus: impl Iterator<Item = Option<u32>>) -> Option<u32> {
    let first = mtus.next()??;
    mtus.all(|m| m == Some(first)).then_some(first)
}

fn read_iface_mtu(dev: &str) -> Option<u32> {
    fs::read_to_string(format!("/sys/class/net/{dev}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&m| (576..=9000).contains(&m))
}

fn read_sysfs_u64(path: &str) -> Option<u64> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failing_installs_respect_backoff_across_changing_rates() {
        let replay = |reason| {
            let mut schedule = SyncSchedule::default();
            let mut attempts = Vec::new();
            let mut discovery = 0;
            for tick in 0..=60 {
                let now = Duration::from_secs(tick);
                if schedule.due(now, reason) {
                    discovery += 1;
                    if schedule.ready(now, "wan") {
                        attempts.push(1000 + tick);
                        schedule.failed(now, "wan".into());
                    }
                }
            }
            (attempts, discovery)
        };
        let (forced, _) = replay(SyncReason::PolicyChanged);
        let (rates, walks) = replay(SyncReason::UploadChanged);
        assert_eq!(forced, [1000, 1060]);
        assert_eq!(rates, [1000, 1060]);
        assert_eq!(walks, replay(SyncReason::Periodic).1);
        println!("Q02 t=0..59 failed installs {} -> {}, newest rate {} at t=60, {walks} periodic discoveries through t=60",forced.len()-1,rates.len()-1,rates[1]);
        let mut cooldown = SyncSchedule::default();
        cooldown.failed(Duration::ZERO, "wan".into());
        assert!(cooldown.ready(Duration::from_secs(1), "wan2"));
        cooldown.failed(Duration::ZERO, "wan2".into());
        assert!(cooldown.due(Duration::from_secs(2), SyncReason::PolicyChanged));
        assert!(!cooldown.ready(Duration::from_secs(2), "wan2"));
        assert!(!cooldown.ready(Duration::from_secs(2), "wan"));
    }

    #[test]
    fn p1_minimum_churn_and_cleanup() {
        assert_eq!(shared_mtu([Some(1500), Some(1492)].into_iter()), None);
        assert_eq!(shared_mtu([Some(1500), None].into_iter()), None);
        assert_eq!(shared_mtu([Some(1500), Some(1500)].into_iter()), Some(1500));
        assert_eq!(bps_to_kbit(62500), None);
        assert_eq!(bps_to_kbit(124999), None);
        assert_eq!(bps_to_kbit(125000), Some(1000));
        let mut schedule = SyncSchedule::default();
        let mut commits = 0;
        for t in 0..60 {
            let now = Duration::from_secs(t);
            if schedule.reserve_commit(now, 1000, 1001 + t) {
                commits += 1;
            }
        }
        assert_eq!(commits, 12);
        assert!(schedule.reserve_commit(Duration::from_secs(56), 1001, 999));
        let mut manager = NssQdiscManager::new();
        manager.applied_tree = Some(AppliedTree {
            phys_dev: "qos-absent".into(),
            identity: Identity::default(),
            base_mtu: 1500,
            lanes: false,
            game_prio: false,
            ul_kbit: 1200,
            burst_ms: 30,
        });
        manager.teardown();
        assert!(manager.applied_tree.is_some());
        assert_eq!(manager.reason, "cleanup_uncertain");
        println!(
            "B 500 kbit/s unsupported, {commits} upward commits/60 s, failed cleanup retains tree"
        );
    }
}
