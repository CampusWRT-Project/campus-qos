mod banks;
pub(crate) mod media;
use banks::{Banks, Plan};
use media::Mirror;
use qos_common::{Reasons, QOS_EBPF_ABI_VERSION};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use aya::maps::{Array, HashMap as BpfHashMap, PerCpuArray};
use aya::{Ebpf, EbpfLoader};
pub(crate) use links::lan_index;
use links::LanLinks;
use qos_common::{ClientState, GlobalClock, GlobalConfig, GlobalState};

use crate::policy::LoadedPolicy;

const EXPECTED_SHA256: &str = "05f7fa54f42a40a623c9b072092ffd901210cce04175e10e583cee3d058bc8c2";

pub struct QosEbpfEngine {
    bpf: Ebpf,
    iface: String,
    banks: Banks,
    links: LanLinks,
    pub needs_full_resync: bool,
}

impl QosEbpfEngine {
    pub fn load_and_attach(
        obj_path: &Path,
        iface: &str,
        policy: &LoadedPolicy,
        flow: (u64, u64),
    ) -> Result<Self, String> {
        // Aya selects TCX on recent kernels and netlink clsact on older kernels.
        let bytes = fs::read(obj_path)
            .map_err(|e| format!("failed to read eBPF object {}: {e}", obj_path.display()))?;
        if format!("{:x}", Sha256::digest(&bytes)) != EXPECTED_SHA256 {
            return Err(format!(
                "incompatible qos-ebpf object: ABI v{QOS_EBPF_ABI_VERSION} SHA-256 mismatch"
            ));
        }
        let mut loader = EbpfLoader::new();
        loader.btf(None);
        let bpf = loader
            .load(&bytes)
            .map_err(|e| format!("failed to load qos-ebpf ELF: {e}"))?;
        drop(loader);
        drop(bytes);

        let links = LanLinks::default();
        let mut engine = Self {
            bpf,
            iface: iface.to_string(),
            banks: Banks::default(),
            links,
            needs_full_resync: false,
        };
        engine.apply_policy(policy, flow)?;
        engine.reconcile_links()?;
        Ok(engine)
    }

    pub fn ifindex(&self) -> u32 {
        self.links.ifindex
    }

    pub fn reconcile_links(&mut self) -> Result<bool, String> {
        let index = lan_index(&self.iface)?;
        self.links.reconcile(&mut self.bpf, &self.iface, index)
    }

    pub fn verify_links(&self) -> Result<(), String> {
        self.links.verify(&self.iface)
    }

    pub fn apply_policy(&mut self, policy: &LoadedPolicy, flow: (u64, u64)) -> Result<(), String> {
        // A full reload also withdraws media until the new owner and scope
        // have been validated against the accepted operation.
        let plan = Plan::new(policy, flow);
        if !self.needs_full_resync && self.banks.active == plan {
            self.needs_full_resync = true;
            self.verify_policy()?;
            self.needs_full_resync = false;
            return Ok(());
        }
        self.commit(plan)
    }

    fn commit(&mut self, plan: Plan) -> Result<(), String> {
        self.needs_full_resync = true;
        self.banks.commit(&mut self.bpf, plan)?;
        self.needs_full_resync = false;
        Ok(())
    }

    pub fn verify_revision(&mut self, committed: Option<u64>, desired: u64) -> bool {
        self.needs_full_resync =
            self.needs_full_resync || committed != Some(desired) || self.verify_policy().is_err();
        !self.needs_full_resync
    }

    pub fn verify_policy(&self) -> Result<(), String> {
        self.banks.verify(&self.bpf)
    }

    // Stage both parts against one selector. If a rate write fails the
    // resync path withdraws media rather than extending any prior TTL.
    pub fn update_runtime(
        &mut self,
        cfg: GlobalConfig,
        flow: (u64, u64),
        mirror: &Mirror,
    ) -> Result<(), String> {
        let plan = self.banks.runtime(cfg, flow, mirror);
        if plan == self.banks.active {
            return Ok(());
        }
        self.commit(plan)
    }

    pub fn read_reasons(&self) -> Result<[Reasons; 2], String> {
        let raw = self.bpf.map("REASONS").ok_or("missing REASONS")?;
        let map = PerCpuArray::<_, Reasons>::try_from(raw).map_err(|e| e.to_string())?;
        let mut totals = [Reasons::default(); 2];
        for (i, sum) in totals.iter_mut().enumerate() {
            let rows = map.get(&(i as u32), 0).map_err(|e| e.to_string())?;
            for row in rows.iter() {
                sum.cas_retries = sum.cas_retries.saturating_add(row.cas_retries);
                sum.cas_exhausted = sum.cas_exhausted.saturating_add(row.cas_exhausted);
                sum.horizon_drop = sum.horizon_drop.saturating_add(row.horizon_drop);
                sum.conservative_charge = sum
                    .conservative_charge
                    .saturating_add(row.conservative_charge);
                sum.ce_marked = sum.ce_marked.saturating_add(row.ce_marked);
                sum.ce_non_ect = sum.ce_non_ect.saturating_add(row.ce_non_ect);
                sum.ce_helper_err = sum.ce_helper_err.saturating_add(row.ce_helper_err);
                sum.csum_repair_drop = sum.csum_repair_drop.saturating_add(row.csum_repair_drop);
                sum.missing_limit_clock = sum
                    .missing_limit_clock
                    .saturating_add(row.missing_limit_clock);
                sum.flow_missing = sum.flow_missing.saturating_add(row.flow_missing);
                sum.policy_mismatch = sum.policy_mismatch.saturating_add(row.policy_mismatch);
                sum.media_mirror_hits = sum.media_mirror_hits.saturating_add(row.media_mirror_hits);
                sum.media_mirror_expired = sum
                    .media_mirror_expired
                    .saturating_add(row.media_mirror_expired);
                sum.media_flag_hits = sum.media_flag_hits.saturating_add(row.media_flag_hits);
                sum.media_admitted_bytes = sum
                    .media_admitted_bytes
                    .saturating_add(row.media_admitted_bytes);
                sum.media_rejected = sum.media_rejected.saturating_add(row.media_rejected);
            }
        }
        Ok(totals)
    }

    pub fn read_global_state(&self) -> Result<GlobalState, String> {
        let mut agg = GlobalState::default();
        if let Some(map) = self.bpf.map("GLOBAL_CLOCK") {
            if let Ok(arr) = Array::<_, GlobalClock>::try_from(map) {
                if let Ok(clk) = arr.get(&0, 0) {
                    agg.dl_last_ns = clk.dl_last_ns;
                    agg.ul_last_ns = clk.ul_last_ns;
                    agg.last_game_ns = clk.last_game_ns;
                    agg.last_now_ns = clk.last_now_ns;
                }
            }
        }
        let map = self.bpf.map("GLOBAL_STATS").ok_or("GLOBAL_STATS missing")?;
        let arr = PerCpuArray::<_, GlobalState>::try_from(map).map_err(|e| e.to_string())?;
        let per_cpu = arr.get(&0, 0).map_err(|e| e.to_string())?;
        for s in per_cpu.iter() {
            agg.total_rx_bytes = agg.total_rx_bytes.saturating_add(s.total_rx_bytes);
            agg.total_tx_bytes = agg.total_tx_bytes.saturating_add(s.total_tx_bytes);
            agg.total_rx_pkts = agg.total_rx_pkts.saturating_add(s.total_rx_pkts);
            agg.total_tx_pkts = agg.total_tx_pkts.saturating_add(s.total_tx_pkts);
            agg.total_game_pkts = agg.total_game_pkts.saturating_add(s.total_game_pkts);
            agg.total_game_bytes = agg.total_game_bytes.saturating_add(s.total_game_bytes);
            agg.total_ack_pkts = agg.total_ack_pkts.saturating_add(s.total_ack_pkts);
            agg.total_dl_dropped = agg.total_dl_dropped.saturating_add(s.total_dl_dropped);
            agg.total_ul_dropped = agg.total_ul_dropped.saturating_add(s.total_ul_dropped);
            agg.per_ip_dl_dropped = agg.per_ip_dl_dropped.saturating_add(s.per_ip_dl_dropped);
            agg.per_ip_ul_dropped = agg.per_ip_ul_dropped.saturating_add(s.per_ip_ul_dropped);
            agg.global_dl_dropped = agg.global_dl_dropped.saturating_add(s.global_dl_dropped);
            agg.global_ul_dropped = agg.global_ul_dropped.saturating_add(s.global_ul_dropped);
            agg.total_ecn_marked = agg.total_ecn_marked.saturating_add(s.total_ecn_marked);
            agg.total_bypassed_local = agg
                .total_bypassed_local
                .saturating_add(s.total_bypassed_local);
            agg.tcp_bytes = agg.tcp_bytes.saturating_add(s.tcp_bytes);
            agg.tcp_pkts = agg.tcp_pkts.saturating_add(s.tcp_pkts);
            agg.udp_bytes = agg.udp_bytes.saturating_add(s.udp_bytes);
            agg.udp_pkts = agg.udp_pkts.saturating_add(s.udp_pkts);
            agg.icmp_pkts = agg.icmp_pkts.saturating_add(s.icmp_pkts);
            agg.ipv6_bytes = agg.ipv6_bytes.saturating_add(s.ipv6_bytes);
            agg.ipv6_pkts = agg.ipv6_pkts.saturating_add(s.ipv6_pkts);
            agg.p0_bytes = agg.p0_bytes.saturating_add(s.p0_bytes);
            agg.p0_pkts = agg.p0_pkts.saturating_add(s.p0_pkts);
            agg.media_bytes = agg.media_bytes.saturating_add(s.media_bytes);
            agg.media_pkts = agg.media_pkts.saturating_add(s.media_pkts);
            agg.p1_bytes = agg.p1_bytes.saturating_add(s.p1_bytes);
            agg.p1_pkts = agg.p1_pkts.saturating_add(s.p1_pkts);
            agg.p2_bytes = agg.p2_bytes.saturating_add(s.p2_bytes);
            agg.p2_pkts = agg.p2_pkts.saturating_add(s.p2_pkts);
            agg.sz_tiny_pkts = agg.sz_tiny_pkts.saturating_add(s.sz_tiny_pkts);
            agg.sz_small_pkts = agg.sz_small_pkts.saturating_add(s.sz_small_pkts);
            agg.sz_med_pkts = agg.sz_med_pkts.saturating_add(s.sz_med_pkts);
            agg.sz_large_pkts = agg.sz_large_pkts.saturating_add(s.sz_large_pkts);
        }
        Ok(agg)
    }

    pub fn read_client_states(&self, out: &mut HashMap<u32, ClientState>) -> Result<(), String> {
        let map = self.bpf.map("CLIENT_STATE").ok_or("CLIENT_STATE missing")?;
        let hm = BpfHashMap::<_, u32, ClientState>::try_from(map).map_err(|e| e.to_string())?;
        out.clear();
        // An LRU eviction can restart get_next_key. Never publish a partial walk.
        // Aya MapIter hides KeyNotFound and retries internally. Bound keys directly.
        for (i, entry) in hm.keys().enumerate() {
            if i >= 512 {
                return Err("CLIENT_STATE changed during iteration".into());
            }
            let ip = entry.map_err(|e| e.to_string())?;
            let state = hm.get(&ip, 0).map_err(|e| e.to_string())?;
            if out.insert(ip, state).is_some() {
                return Err("CLIENT_STATE repeated a key".into());
            }
        }
        Ok(())
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }
}

mod links {
    use aya::programs::{tc, SchedClassifier, TcAttachType};
    use aya::Ebpf;
    use std::{fs, process::Command};

    pub(crate) fn lan_index(iface: &str) -> Result<u32, String> {
        if !crate::mwan_snapshot::valid_dev(iface) {
            return Err("invalid LAN device".into());
        }
        fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
            .map_err(|e| e.to_string())?
            .trim()
            .parse()
            .map_err(|_| "invalid ifindex".into())
    }

    // BPF_PROG_QUERY with link_ids. Aya 0.13's query_tcx returns only program IDs.
    #[repr(C)]
    #[derive(Default)]
    struct Query {
        ifindex: u32,
        attach_type: u32,
        flags: u32,
        attach_flags: u32,
        prog_ids: u64,
        count: u32,
        pad: u32,
        prog_flags: u64,
        link_ids: u64,
        link_flags: u64,
        revision: u64,
    }
    fn tcx(index: u32, dir: TcAttachType, program: u32) -> Result<Option<u32>, String> {
        let mut programs = [0u32; 64];
        let mut ids = [0u32; 64];
        let mut query = Query {
            ifindex: index,
            attach_type: if dir == TcAttachType::Ingress { 46 } else { 47 },
            prog_ids: programs.as_mut_ptr() as u64,
            link_ids: ids.as_mut_ptr() as u64,
            count: ids.len() as u32,
            ..Default::default()
        };
        let size = std::mem::size_of::<Query>();
        // SAFETY: query matches bpf_attr.query and both writable arrays live through the call.
        let ret = unsafe { libc::syscall(libc::SYS_bpf, 16, &mut query, size) };
        if ret != 0 || query.count as usize > ids.len() {
            return Err(format!("TCX query: {}", std::io::Error::last_os_error()));
        }
        let mut matches = programs
            .iter()
            .zip(ids)
            .take(query.count as usize)
            .filter(|(p, _)| **p == program);
        let id = matches.next().map(|(_, id)| id);
        if id == Some(0) || matches.next().is_some() {
            return Err("ambiguous TCX owner".into());
        }
        Ok(id)
    }

    fn classic_owned(text: &str, priority: u16, handle: u32, program: u32) -> Result<bool, String> {
        for line in text.lines().filter(|line| line.contains(" bpf ")) {
            let field = |key: &str| line.split_whitespace().skip_while(|w| *w != key).nth(1);
            if field("pref").and_then(|s| s.parse().ok()) != Some(priority) {
                continue;
            }
            let Some(h) = field("handle") else {
                continue;
            };
            if u32::from_str_radix(h.trim_start_matches("0x"), 16).ok() != Some(handle) {
                continue;
            }
            if field("id").and_then(|s| s.parse().ok()) != Some(program) {
                return Err("classic filter replaced or unreadable".into());
            }
            return Ok(true);
        }
        Ok(false)
    }

    struct Hook {
        link: tc::SchedClassifierLink,
        program: u32,
        direction: TcAttachType,
        tcx_id: Option<u32>,
    }
    impl Hook {
        fn live(&self, iface: &str, index: u32) -> Result<bool, String> {
            if let Some(expected) = self.tcx_id {
                return match tcx(index, self.direction, self.program)? {
                    None => Ok(false),
                    Some(id) if id == expected => Ok(true),
                    Some(_) => Err("TCX link identity changed".into()),
                };
            }
            let dir = if self.direction == TcAttachType::Ingress {
                "ingress"
            } else {
                "egress"
            };
            let out = Command::new("tc")
                .args(["filter", "show", "dev", iface, dir])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() || out.stdout.len() > 16384 {
                return Err("classic TC query failed".into());
            }
            classic_owned(
                &String::from_utf8_lossy(&out.stdout),
                self.link.priority().map_err(|e| e.to_string())?,
                self.link.handle().map_err(|e| e.to_string())?,
                self.program,
            )
        }

        fn attach(
            bpf: &mut Ebpf,
            iface: &str,
            index: u32,
            name: &str,
            direction: TcAttachType,
        ) -> Result<Self, String> {
            let prog: &mut SchedClassifier = bpf
                .program_mut(name)
                .ok_or("missing classifier")?
                .try_into()
                .map_err(|e| format!("{e}"))?;
            if prog.fd().is_err() {
                prog.load().map_err(|e| format!("load {name}: {e}"))?;
            }
            let program = prog.info().map_err(|e| e.to_string())?.id();
            let link_id = prog
                .attach(iface, direction)
                .map_err(|e| format!("attach {name}: {e}"))?;
            let link = prog.take_link(link_id).map_err(|e| e.to_string())?;
            let tcx_id = if link.priority().is_ok() {
                None
            } else {
                Some(tcx(index, direction, program)?.ok_or("missing new TCX link")?)
            };
            Ok(Self {
                link,
                program,
                direction,
                tcx_id,
            })
        }
    }

    #[derive(Default)]
    pub(super) struct LanLinks {
        pub(super) ifindex: u32,
        hooks: [Option<Hook>; 2],
        iface: String,
    }
    impl LanLinks {
        pub(super) fn verify(&self, iface: &str) -> Result<(), String> {
            if self.ifindex != lan_index(iface)? {
                return Err("changed LAN ifindex".into());
            }
            for slot in &self.hooks {
                if !slot
                    .as_ref()
                    .ok_or("missing hook")?
                    .live(iface, self.ifindex)?
                {
                    return Err("hook detached".into());
                }
            }
            Ok(())
        }

        pub(super) fn reconcile(
            &mut self,
            bpf: &mut Ebpf,
            iface: &str,
            index: u32,
        ) -> Result<bool, String> {
            if self.ifindex != index {
                *self = Self {
                    ifindex: index,
                    iface: iface.to_owned(),
                    hooks: [None, None],
                };
            }
            let mut changed = false;
            for (slot, (name, dir)) in self.hooks.iter_mut().zip([
                ("qos_lan_egress", TcAttachType::Egress),
                ("qos_lan_ingress", TcAttachType::Ingress),
            ]) {
                if let Some(h) = slot {
                    if h.live(iface, index)? {
                        continue;
                    }
                    // Release the old handle before tc can recycle its priority.
                    *slot = None;
                }
                if let Err(e) = tc::qdisc_add_clsact(iface) {
                    if e.kind() != std::io::ErrorKind::AlreadyExists {
                        eprintln!("[qos-core] clsact: {e}");
                    }
                }
                *slot = Some(Hook::attach(bpf, iface, index, name, dir)?);
                changed = true;
            }
            if changed {
                self.verify(iface)?;
                eprintln!("[qos-core] verified ingress and egress on {iface} ifindex={index}");
            }
            Ok(changed)
        }
    }
    impl Drop for LanLinks {
        fn drop(&mut self) {
            // Aya removes classic links by priority/handle. Never let its destructor
            // remove a replacement filter when ownership has been lost.
            for hook in self.hooks.iter_mut().filter_map(Option::take) {
                if hook.tcx_id.is_none()
                    && (lan_index(&self.iface).ok() != Some(self.ifindex)
                        || hook.live(&self.iface, self.ifindex) != Ok(true))
                {
                    std::mem::forget(hook.link);
                }
            }
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn p1_classic_owner() {
            let s = "filter protocol all pref 55 bpf chain 0 handle 0xa id 12 tag 9911";
            assert_eq!(classic_owned(s, 55, 10, 12), Ok(true));
            assert!(classic_owned(s, 55, 10, 11).is_err());
            assert_eq!(classic_owned(s, 56, 10, 12), Ok(false));
            assert_eq!(classic_owned("", 55, 10, 12), Ok(false));
        }
    }
}
