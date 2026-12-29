//! PPE priority mapping is independent of the optional QCA upload shaper.
//! Both PPE families use the same forward hook before hardware admission.
use super::{
    backend::HwOffloadBackend,
    bps_to_kbit,
    marks::{
        apply_nft_ruleset, drop_hw_nft_table, extract_fastlane_selectors, render_hw_prio_ruleset,
        HwPriorityMarks,
    },
    read_iface_mtu, shared_mtu,
    tc::{
        ppe::{calc_ppe_params, Tree},
        root_available, tc_show_qdisc,
    },
    wan::{expand_wan_dev_hierarchy, resolve_ppe_shaping_port},
    NssQdiscSnapshot, SyncSchedule,
};
use crate::policy::LoadedPolicy;
use std::time::Duration;

#[derive(Default)]
pub(super) struct Ppe {
    tree: Option<Tree>,
    marks: Option<HwPriorityMarks>,
}

impl Ppe {
    pub(super) fn describe(&self, snapshot: &mut NssQdiscSnapshot) {
        snapshot.hw_prio_active = self.marks.is_some();
        snapshot.fastlane = self.marks.as_ref().is_some_and(|m| m.game_prio);
        if let Some(tree) = &self.tree {
            snapshot.qdisc_active = true;
            snapshot.shaper_dev.clone_from(&tree.dev);
            snapshot.ul_kbit = tree.params.rate_kbit;
        }
    }

    fn remove_tree(&mut self) -> Result<(), &'static str> {
        if self.tree.as_ref().is_some_and(|t| !t.remove()) {
            return Err("cleanup_uncertain");
        }
        self.tree = None;
        Ok(())
    }

    pub(super) fn teardown(&mut self) -> Result<(), &'static str> {
        if self.marks.is_some() && !drop_hw_nft_table() {
            return Err("marks_uncertain");
        }
        self.marks = None;
        self.remove_tree()
    }

    pub(super) fn sync(
        &mut self,
        policy: &LoadedPolicy,
        backend: HwOffloadBackend,
        wan_devs: &[String],
        now: Duration,
        schedule: &mut SyncSchedule,
    ) -> Result<bool, &'static str> {
        if wan_devs.is_empty() {
            self.teardown()?;
            return Err("unsupported_topology");
        }
        let (vip_ips, custom_udp_ports, custom_tcp_ports) =
            extract_fastlane_selectors(&policy.clients, &policy.custom_ports);
        let marks = HwPriorityMarks {
            wan_devs: expand_wan_dev_hierarchy(wan_devs),
            game_prio: policy.global.game_prio_enabled != 0,
            live_media: true,
            vip_ips,
            custom_udp_ports,
            custom_tcp_ports,
        };
        if self.marks.as_ref() != Some(&marks) {
            if marks.wan_devs.is_empty() || !apply_nft_ruleset(&render_hw_prio_ruleset(&marks)) {
                return Err("marks_failed");
            }
            self.marks = Some(marks);
        }
        if backend != HwOffloadBackend::QcaPpe || policy.global.ul_rate_bps == 0 {
            self.remove_tree()?;
            return Ok(false);
        }
        let Some(rate) = bps_to_kbit(policy.global.ul_rate_bps) else {
            self.remove_tree()?;
            return Err("unsupported_rate");
        };
        let Some(dev) = resolve_ppe_shaping_port(wan_devs) else {
            self.remove_tree()?;
            return Err("unsupported_topology");
        };
        if !schedule.ready(now, &dev) {
            return Err("backoff");
        }
        let mtu =
            shared_mtu(wan_devs.iter().map(|dev| read_iface_mtu(dev))).ok_or("mtu_conflict")?;
        let params = calc_ppe_params(rate, mtu, policy.global.burst_horizon_ns / 1_000_000);
        let previous = self.tree.as_ref();
        if previous.is_some_and(|t| t.dev == dev && t.params == params) {
            if previous.is_some_and(Tree::verified) {
                return Ok(true);
            }
            schedule.failed(now, dev);
            return Err("qdisc_uncertain");
        }
        if !schedule.reserve_commit(now, previous.map_or(0, |t| t.params.rate_kbit), rate) {
            return Err("coalescing");
        }
        self.remove_tree()?;
        if !tc_show_qdisc(&dev).is_some_and(|s| root_available(&s)) {
            return Err("foreign_root");
        }
        let Some(tree) = Tree::install(&dev, params) else {
            schedule.failed(now, dev);
            return Err("install_uncertain");
        };
        self.tree = Some(tree);
        Ok(true)
    }
}
