//! Qualcomm NSS hardware QoS (`qca-nss-qdisc`) egress shaper + gaming fast-lane backend.
//!
//! When Qualcomm NSS/ECM (`ecm.ko`) is actively accelerating forwarded flows, packets bypass
//! Linux's `br-lan` eBPF TCX hook after the initial handshake. This backend bridges the gap:
//! - Automatically detects live `/sys/module/ecm` + `/sys/module/qca_nss_qdisc` (pure no-op on
//!   x86, MediaTek, Rockchip, or when CampusGuard strict mode stops ECM).
//! - Discovers active WAN devices (from `mwan_stats.json` or `/proc/net/route`) and walks
//!   sysfs `lower_*` links to detect DSA `tag_8021q` conduits (e.g. `eth0` on IPQ5018) vs
//!   direct EDMA physical WAN ports (e.g. IPQ807x/IPQ60xx).
//! - Builds a verified `nssprio` + `nsstbl` + `nssfq_codel` (+ 64-pkt `nsspfifo` gaming fast
//!   lane) firmware tree (`accel_mode 0`), always installing `set_default` first and rolling
//!   back to unshaped immediately if tc readback disagrees (never black-holes a port).
//! - Installs atomic nftables `table inet campusqos_nss` (`priority mangle - 1`) rules to
//!   steer WAN egress flows via `meta priority set 10:0` (shaped) and `100:0` (gaming/VIP
//!   fast lane), which ECM copies into NSS `flow_qos_tag` (low nibble `0` for `ath11k` TID safety).
//! - Respects external SQM (yields cleanly if a foreign `nss*` qdisc already exists on `phys_dev`).

mod marks;
mod tc;
mod wan;

use crate::mwan_snapshot::MwanSnapshot;
use marks::{
    apply_nft_ruleset, drop_nft_table, extract_fastlane_selectors, render_nft_ruleset, AppliedMarks,
};
use std::fs;
use std::path::Path;
use std::time::Duration;
use tc::{
    apply_and_verify_tc_plan, build_tc_plan, calc_nss_params, remove_tree, root_available,
    tc_show_qdisc,
};
use wan::{discover_wan_devs, expand_wan_dev_hierarchy, resolve_shaping_point};

use crate::policy::LoadedPolicy;

const SYNC_POLL_INTERVAL: Duration = Duration::from_secs(5);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NssQdiscSnapshot {
    pub ecm_active: bool,
    pub qdisc_capable: bool,
    pub qdisc_active: bool,
    pub shaper_dev: String,
    pub lanes: bool,
    pub ul_kbit: u64,
    pub fastlane: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AppliedTree {
    phys_dev: String,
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
    failure: Option<(String, Duration)>,
}

impl SyncSchedule {
    fn due(&mut self, now: Duration, reason: SyncReason) -> bool {
        if reason == SyncReason::PolicyChanged {
            self.failure = None;
        }
        let periodic = self
            .last_check
            .is_none_or(|last| now.saturating_sub(last) >= SYNC_POLL_INTERVAL);
        let retry = self
            .failure
            .as_ref()
            .is_some_and(|(_, until)| now >= *until);
        if periodic || retry || (reason != SyncReason::Periodic && self.failure.is_none()) {
            self.last_check = Some(now);
            return true;
        }
        false
    }

    fn ready(&mut self, now: Duration, dev: &str) -> bool {
        if self
            .failure
            .as_ref()
            .is_some_and(|(old, until)| old == dev && now < *until)
        {
            return false;
        }
        self.failure = None;
        true
    }

    fn failed(&mut self, now: Duration, dev: String) {
        self.failure = Some((dev, now + FAILURE_BACKOFF));
    }
}

pub struct NssQdiscManager {
    schedule: SyncSchedule,
    applied_tree: Option<AppliedTree>,
    applied_marks: Option<AppliedMarks>,
    yielded_external_dev: Option<String>,
    wan_leaf_devs: Vec<String>,
    ecm_active: bool,
    qdisc_capable: bool,
}

impl NssQdiscManager {
    pub fn new() -> Self {
        Self {
            schedule: SyncSchedule::default(),
            applied_tree: None,
            applied_marks: None,
            yielded_external_dev: None,
            wan_leaf_devs: Vec::new(),
            ecm_active: false,
            qdisc_capable: false,
        }
    }

    pub fn snapshot(&self) -> NssQdiscSnapshot {
        let mut snapshot = NssQdiscSnapshot {
            ecm_active: self.ecm_active,
            qdisc_capable: self.qdisc_capable,
            ..Default::default()
        };
        if let Some(tree) = &self.applied_tree {
            snapshot.qdisc_active = true;
            snapshot.shaper_dev.clone_from(&tree.phys_dev);
            snapshot.lanes = tree.lanes;
            snapshot.ul_kbit = tree.ul_kbit;
            snapshot.fastlane = tree.game_prio;
        }
        snapshot
    }

    /// Reads aggregate `(dev_sig, rx_bytes, tx_bytes, rx_pkts, tx_pkts)` across the active leaf
    /// WAN devices (e.g. `mdw1`, `mdm2`) from kernel sysfs counters, which include NSS/ECM
    /// hardware-accelerated bytes pushed back via `pcpu_stats`. `dev_sig` fingerprints the
    /// active device set so adding/removing a line resets delta tracking without a false spike.
    pub fn read_wan_traffic_totals(&self) -> Option<(u64, u64, u64, u64, u64)> {
        if !self.ecm_active || self.wan_leaf_devs.is_empty() {
            return None;
        }
        let mut dev_sig: u64 = 0xcbf29ce484222325;
        let mut rx_b = 0u64;
        let mut tx_b = 0u64;
        let mut rx_p = 0u64;
        let mut tx_p = 0u64;
        for dev in &self.wan_leaf_devs {
            for b in dev.as_bytes() {
                dev_sig ^= *b as u64;
                dev_sig = dev_sig.wrapping_mul(0x100000001b3);
            }
            dev_sig ^= 0xff;
            dev_sig = dev_sig.wrapping_mul(0x100000001b3);

            let base = format!("/sys/class/net/{dev}/statistics");
            // A partial read would make the next sample include lifetime counters.
            rx_b = rx_b.saturating_add(read_sysfs_u64(&format!("{base}/rx_bytes"))?);
            tx_b = tx_b.saturating_add(read_sysfs_u64(&format!("{base}/tx_bytes"))?);
            rx_p = rx_p.saturating_add(read_sysfs_u64(&format!("{base}/rx_packets"))?);
            tx_p = tx_p.saturating_add(read_sysfs_u64(&format!("{base}/tx_packets"))?);
        }
        Some((dev_sig, rx_b, tx_b, rx_p, tx_p))
    }

    /// Poll every five seconds or immediately after a policy change.
    pub fn sync(
        &mut self,
        policy: &LoadedPolicy,
        reason: SyncReason,
        now: Duration,
        mwan: Option<&MwanSnapshot>,
    ) {
        if !self.schedule.due(now, reason) {
            return;
        }
        let ecm_active = is_ecm_loaded();
        let qdisc_capable = ecm_active && is_nss_qdisc_loaded();
        self.ecm_active = ecm_active;
        self.qdisc_capable = qdisc_capable;

        let wan_devs = if ecm_active {
            discover_wan_devs(mwan)
        } else {
            Vec::new()
        };
        self.wan_leaf_devs = if wan_devs.is_empty() {
            Vec::new()
        } else {
            mwan.map_or_else(|| wan_devs.clone(), |s| s.healthy_devices.clone())
        };

        let ul_bps = policy.global.ul_rate_bps;
        let want_active =
            policy.nss_qdisc_enabled && policy.global.enabled != 0 && qdisc_capable && ul_bps > 0;

        if !want_active {
            if self.applied_tree.is_some() || self.applied_marks.is_some() {
                self.teardown();
            }
            return;
        }

        let Some((phys_dev, lanes)) = resolve_shaping_point(&wan_devs) else {
            // Multiple independent non-DSA physical WANs without a shared conduit:
            // leave unshaped rather than shaping only one port asymmetrically.
            if self.applied_tree.is_some() || self.applied_marks.is_some() {
                self.teardown();
            }
            return;
        };

        if !self.schedule.ready(now, &phys_dev) {
            return;
        }

        // Release the old device before checking ownership on the new one.
        if self
            .applied_tree
            .as_ref()
            .is_some_and(|tree| tree.phys_dev != phys_dev)
        {
            self.teardown();
        }
        if self.applied_tree.is_none()
            && !tc_show_qdisc(&phys_dev).is_some_and(|q| root_available(&q))
        {
            if self.yielded_external_dev.as_deref() != Some(phys_dev.as_str()) {
                eprintln!(
                    "[qos-core] nss-qdisc: unavailable or externally managed root qdisc on {phys_dev}; yielding"
                );
                self.yielded_external_dev = Some(phys_dev);
            }
            return;
        }
        self.yielded_external_dev = None;

        let ul_kbit = bps_to_kbit(ul_bps);
        let game_prio = policy.global.game_prio_enabled != 0;
        let burst_ms = (policy.global.burst_horizon_ns / 1_000_000).clamp(5, 200);

        let want_tree = AppliedTree {
            phys_dev: phys_dev.clone(),
            lanes,
            ul_kbit,
            game_prio,
            burst_ms,
        };

        if self.applied_tree.as_ref() != Some(&want_tree) {
            // If switching devices or rebuilding an active tree, clear marks & ECM tags first
            // so no active hardware flow points at a deleted qdisc node.
            if self.applied_marks.is_some() {
                drop_nft_table();
                defunct_ecm_all();
                self.applied_marks = None;
            }
            if let Some(prev) = self.applied_tree.take() {
                if !remove_tree(&prev) {
                    return;
                }
            }

            let base_mtu =
                read_iface_mtu(wan_devs.first().map(|s| s.as_str()).unwrap_or(&phys_dev));
            let params = calc_nss_params(ul_kbit, base_mtu, burst_ms);
            let plan = build_tc_plan(&want_tree, &params);

            if !apply_and_verify_tc_plan(&want_tree, &plan) {
                eprintln!(
                    "[qos-core] nss-qdisc: failed to install verified NSS qdisc tree on {phys_dev} (retrying in {}s)",
                    FAILURE_BACKOFF.as_secs()
                );
                self.applied_tree = None;
                self.applied_marks = None;
                self.schedule.failed(now, phys_dev);
                return;
            }

            eprintln!(
                "[qos-core] nss-qdisc: installed hardware shaper on {phys_dev} (lanes={lanes}, ul={ul_kbit}kbit, burst={}B, limit={}p, fastlane={game_prio})",
                params.burst, params.limit
            );
            self.applied_tree = Some(want_tree);
        }

        if !lanes && !game_prio {
            return;
        }
        let (vip_ips, custom_udp_ports, custom_tcp_ports) =
            extract_fastlane_selectors(&policy.clients, &policy.custom_ports);
        let want_marks = AppliedMarks {
            lanes,
            wan_devs: expand_wan_dev_hierarchy(&wan_devs),
            game_prio,
            vip_ips,
            custom_udp_ports,
            custom_tcp_ports,
        };

        if self.applied_marks.as_ref() == Some(&want_marks) {
            return;
        }
        if apply_nft_ruleset(&render_nft_ruleset(&want_marks)) {
            // Existing flows must also pick up changes to VIPs and custom ports.
            defunct_ecm_all();
            self.applied_marks = Some(want_marks);
        } else {
            eprintln!("[qos-core] nss-qdisc: failed to apply nft lane marks, rolling back shaper on {phys_dev}");
            self.teardown();
            self.schedule.failed(now, phys_dev);
        }
    }

    /// Safe teardown order: drop nft lane marks -> evict ECM qos_tag flows -> delete root qdisc.
    pub fn teardown(&mut self) {
        if self.applied_marks.is_some() {
            drop_nft_table();
            self.applied_marks = None;
        }
        if let Some(prev) = self.applied_tree.take() {
            defunct_ecm_all();
            if remove_tree(&prev) {
                eprintln!(
                    "[qos-core] nss-qdisc: removed hardware shaper on {}",
                    prev.phys_dev
                );
            }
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

fn defunct_ecm_all() {
    let p = Path::new("/sys/kernel/debug/ecm/ecm_db/defunct_all");
    if p.exists() {
        if let Err(e) = fs::write(p, b"1\n") {
            eprintln!("[qos-core] ECM flow invalidation failed: {e}");
        }
    }
}

fn bps_to_kbit(bps: u64) -> u64 {
    bps.saturating_mul(8).saturating_div(1000).max(1000)
}

fn read_iface_mtu(dev: &str) -> u32 {
    fs::read_to_string(format!("/sys/class/net/{dev}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&m| (576..=9000).contains(&m))
        .unwrap_or(1500)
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
        assert_eq!(forced.len(), 61);
        assert_eq!(rates, [1000, 1060]);
        assert_eq!(walks, replay(SyncReason::Periodic).1);
        println!("Q02 t=0..59 failed installs {} -> {}, newest rate {} at t=60, {walks} periodic discoveries through t=60",forced.len()-1,rates.len()-1,rates[1]);
        let mut cooldown = SyncSchedule::default();
        cooldown.failed(Duration::ZERO, "wan".into());
        assert!(cooldown.ready(Duration::from_secs(1), "wan2"));
        cooldown.failed(Duration::ZERO, "wan2".into());
        assert!(cooldown.due(Duration::from_secs(2), SyncReason::PolicyChanged));
        assert!(cooldown.ready(Duration::from_secs(2), "wan2"));
    }
}
