use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use aya::maps::{Array, HashMap as BpfHashMap, MapError, PerCpuArray};
use aya::{Ebpf, EbpfLoader};
pub(crate) use links::lan_index;
use links::LanLinks;
use qos_common::{ClientPolicy, ClientState, GlobalClock, GlobalConfig, GlobalState};

use crate::policy::LoadedPolicy;

pub struct QosEbpfEngine {
    bpf: Ebpf,
    iface: String,
    applied: AppliedPolicy,
    links: LanLinks,
    pub needs_full_resync: bool,
}

#[derive(Default)]
struct PolicyMaps {
    clients: HashMap<u32, ClientPolicy>,
    ports: HashMap<u32, u8>,
}

fn removed(result: Result<(), MapError>) -> Result<(), MapError> {
    match result {
        Err(MapError::KeyNotFound) => Ok(()),
        Err(MapError::SyscallError(e)) if e.io_error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        other => other,
    }
}

// Each entry represents the last successful syscall, even after a partial apply.
// Rolling back runs the very same diff against the previously accepted policy.
#[derive(Default)]
struct AppliedPolicy {
    clients: HashMap<u32, ClientPolicy>,
    ports: HashSet<u32>,
    flags: Option<u32>,
    global: Option<GlobalConfig>,
    flow: [Option<u64>; 2],
}

fn update<T: Copy + Eq>(
    slot: &mut Option<T>,
    value: T,
    write: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if *slot != Some(value) {
        write()?;
        *slot = Some(value);
    }
    Ok(())
}

impl AppliedPolicy {
    fn global(
        &mut self,
        cfg: GlobalConfig,
        write: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        update(&mut self.global, cfg, write)
    }
    fn clients(
        &mut self,
        wanted: &HashMap<u32, ClientPolicy>,
        mut write: impl FnMut(u32, Option<ClientPolicy>) -> Result<(), String>,
    ) -> Result<(), String> {
        let stale: Vec<_> = self
            .clients
            .keys()
            .filter(|ip| !wanted.contains_key(ip))
            .copied()
            .collect();
        for ip in stale {
            write(ip, None)?;
            self.clients.remove(&ip);
        }
        for (&ip, &pol) in wanted {
            if self.clients.get(&ip) != Some(&pol) {
                write(ip, Some(pol))?;
                self.clients.insert(ip, pol);
            }
        }
        Ok(())
    }

    fn ports(
        &mut self,
        wanted: &HashSet<u32>,
        mut write: impl FnMut(u32, Option<u8>) -> Result<(), String>,
    ) -> Result<(), String> {
        let stale: Vec<_> = self.ports.difference(wanted).copied().collect();
        for key in stale {
            write(key, None)?;
            self.ports.remove(&key);
        }
        for &key in wanted {
            if !self.ports.contains(&key) {
                write(key, Some(1))?;
                self.ports.insert(key);
            }
        }
        Ok(())
    }

    fn flags(&mut self, write: impl FnOnce(u32) -> Result<(), String>) -> Result<(), String> {
        let value = u32::from(self.clients.is_empty()) | (u32::from(self.ports.is_empty()) << 1);
        update(&mut self.flags, value, || write(value))
    }

    fn flow(
        &mut self,
        rates: [u64; 2],
        mut write: impl FnMut(u32, u64) -> Result<(), String>,
    ) -> Result<(), String> {
        for (i, rate) in rates.into_iter().enumerate() {
            update(&mut self.flow[i], rate, || write(i as u32, rate))?;
        }
        Ok(())
    }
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
            applied: AppliedPolicy::default(),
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

    /// On uncertainty, discover even keys introduced by a rejected policy,
    /// force all desired writes, and verify the resulting maps before trusting
    /// the diff cache again. Steady-state control does no policy walks.
    pub fn apply_policy(&mut self, policy: &LoadedPolicy, flow: (u64, u64)) -> Result<(), String> {
        let recovering = self.needs_full_resync;
        self.needs_full_resync = true;
        if recovering {
            let mut actual = self.read_policy_maps()?;
            actual
                .clients
                .retain(|ip, _| !policy.clients.contains_key(ip));
            self.applied = AppliedPolicy {
                clients: actual.clients,
                ports: actual
                    .ports
                    .into_keys()
                    .filter(|key| !policy.custom_ports.contains(key))
                    .collect(),
                ..AppliedPolicy::default()
            };
        }
        self.write_policy(policy)?;
        self.update_flow_cap(flow.0, flow.1)?;
        self.verify_policy()?;
        self.needs_full_resync = false;
        Ok(())
    }

    fn read_policy_maps(&self) -> Result<PolicyMaps, String> {
        let clients = BpfHashMap::<_, u32, ClientPolicy>::try_from(
            self.bpf
                .map("CLIENT_POLICY")
                .ok_or("missing CLIENT_POLICY")?,
        )
        .map_err(|e| e.to_string())?;
        let mut current = PolicyMaps::default();
        for key in clients.keys() {
            let ip = key.map_err(|e| e.to_string())?;
            if current.clients.len() >= 256 || current.clients.contains_key(&ip) {
                return Err("unstable client map".into());
            }
            let value = clients.get(&ip, 0).map_err(|e| e.to_string())?;
            current.clients.insert(ip, value);
        }
        {
            let raw = self.bpf.map("CUSTOM_PORTS").ok_or("missing CUSTOM_PORTS")?;
            let ports = BpfHashMap::<_, u32, u8>::try_from(raw).map_err(|e| e.to_string())?;
            for entry in ports.keys() {
                let key = entry.map_err(|e| e.to_string())?;
                if current.ports.len() >= 256 || current.ports.contains_key(&key) {
                    return Err("unstable port map".into());
                }
                let value = ports.get(&key, 0).map_err(|e| e.to_string())?;
                current.ports.insert(key, value);
            }
        }
        Ok(current)
    }

    pub fn verify_policy(&self) -> Result<(), String> {
        let actual = self.read_policy_maps()?;
        if actual.clients != self.applied.clients
            || actual.ports.len() != self.applied.ports.len()
            || self
                .applied
                .ports
                .iter()
                .any(|k| actual.ports.get(k) != Some(&1))
        {
            return Err("policy hash map readback mismatch".into());
        }
        let global = Array::<_, GlobalConfig>::try_from(
            self.bpf.map("GLOBAL_CFG").ok_or("missing GLOBAL_CFG")?,
        )
        .map_err(|e| e.to_string())?;
        if global.get(&0, 0).ok() != self.applied.global {
            return Err("GLOBAL_CFG readback mismatch".into());
        }
        {
            let raw = self.bpf.map("OPT_FLAGS").ok_or("missing OPT_FLAGS")?;
            let flags = Array::<_, u32>::try_from(raw).map_err(|e| e.to_string())?;
            if flags.get(&0, 0).ok() != self.applied.flags {
                return Err("OPT_FLAGS readback mismatch".into());
            }
        }
        {
            let raw = self.bpf.map("FLOW_CAP").ok_or("missing FLOW_CAP")?;
            let flow = Array::<_, u64>::try_from(raw).map_err(|e| e.to_string())?;
            if [flow.get(&0, 0).ok(), flow.get(&1, 0).ok()] != self.applied.flow {
                return Err("FLOW_CAP readback mismatch".into());
            }
        }
        Ok(())
    }

    fn write_policy(&mut self, policy: &LoadedPolicy) -> Result<(), String> {
        {
            let mut cmap: BpfHashMap<_, u32, ClientPolicy> = self
                .bpf
                .map_mut("CLIENT_POLICY")
                .ok_or_else(|| "CLIENT_POLICY map missing".to_string())?
                .try_into()
                .map_err(|e| format!("CLIENT_POLICY cast failed: {e}"))?;

            self.applied.clients(&policy.clients, |ip, pol| {
                match pol {
                    Some(value) => cmap.insert(ip, value, 0),
                    None => removed(cmap.remove(&ip)),
                }
                .map_err(|e| format!("CLIENT_POLICY update failed: {e}"))
            })?;
        }

        {
            let raw = self
                .bpf
                .map_mut("CUSTOM_PORTS")
                .ok_or("missing CUSTOM_PORTS")?;
            let mut ports = BpfHashMap::<_, u32, u8>::try_from(raw)
                .map_err(|e| format!("CUSTOM_PORTS cast failed: {e}"))?;
            self.applied.ports(&policy.custom_ports, |key, value| {
                match value {
                    Some(v) => ports.insert(key, v, 0),
                    None => removed(ports.remove(&key)),
                }
                .map_err(|e| format!("CUSTOM_PORTS update failed: {e}"))
            })?;
        }

        {
            let raw = self.bpf.map_mut("OPT_FLAGS").ok_or("missing OPT_FLAGS")?;
            let mut flags = Array::<_, u32>::try_from(raw)
                .map_err(|e| format!("OPT_FLAGS cast failed: {e}"))?;
            self.applied.flags(|v| {
                flags
                    .set(0, v, 0)
                    .map_err(|e| format!("OPT_FLAGS set failed: {e}"))
            })?;
        }
        self.update_global_cfg(policy.global)
    }

    pub fn update_global_cfg(&mut self, cfg: GlobalConfig) -> Result<(), String> {
        let result = self.write_global_cfg(cfg);
        self.needs_full_resync |= result.is_err();
        result
    }

    fn write_global_cfg(&mut self, cfg: GlobalConfig) -> Result<(), String> {
        let mut gmap: Array<_, GlobalConfig> = self
            .bpf
            .map_mut("GLOBAL_CFG")
            .ok_or_else(|| "GLOBAL_CFG map missing".to_string())?
            .try_into()
            .map_err(|e| format!("GLOBAL_CFG cast failed: {e}"))?;
        self.applied.global(cfg, || {
            gmap.set(0, cfg, 0)
                .map_err(|e| format!("GLOBAL_CFG set failed: {e}"))?;
            if gmap.get(&0, 0).ok() != Some(cfg) {
                return Err("GLOBAL_CFG scalar readback mismatch".into());
            }
            Ok(())
        })
    }

    /// Updates required `FLOW_CAP` BPF map (`[0]=dl_bps, [1]=ul_bps`) for multi-WAN per-flow protection.
    pub fn update_flow_cap(&mut self, flow_dl_bps: u64, flow_ul_bps: u64) -> Result<(), String> {
        let result = self.write_flow_cap(flow_dl_bps, flow_ul_bps);
        self.needs_full_resync |= result.is_err();
        result
    }

    fn write_flow_cap(&mut self, flow_dl_bps: u64, flow_ul_bps: u64) -> Result<(), String> {
        {
            let raw = self.bpf.map_mut("FLOW_CAP").ok_or("missing FLOW_CAP")?;
            let mut fmap: Array<_, u64> = raw
                .try_into()
                .map_err(|e| format!("FLOW_CAP cast failed: {e}"))?;
            self.applied.flow([flow_dl_bps, flow_ul_bps], |i, v| {
                fmap.set(i, v, 0)
                    .map_err(|e| format!("FLOW_CAP[{i}] set failed: {e}"))?;
                if fmap.get(&i, 0).ok() != Some(v) {
                    return Err(format!("FLOW_CAP[{i}] scalar readback mismatch"));
                }
                Ok(())
            })?;
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn writes(cache: &mut AppliedPolicy, p: &LoadedPolicy) -> usize {
        let mut n = 0;
        cache
            .clients(&p.clients, |_, _| {
                n += 1;
                Ok(())
            })
            .unwrap();
        cache
            .ports(&p.custom_ports, |_, _| {
                n += 1;
                Ok(())
            })
            .unwrap();
        cache
            .flags(|_| {
                n += 1;
                Ok(())
            })
            .unwrap();
        cache
            .global(p.global, || {
                n += 1;
                Ok(())
            })
            .unwrap();
        cache
            .flow([100, 20], |_, _| {
                n += 1;
                Ok(())
            })
            .unwrap();
        n
    }

    #[test]
    fn reload_writes_only_changes_and_rolls_back_partial_success() {
        let mut p = LoadedPolicy::default();
        for i in 0..256 {
            p.clients.insert(
                i,
                ClientPolicy {
                    priority: 1,
                    ..Default::default()
                },
            );
            p.custom_ports.insert(65537 + i);
        }
        let mut cache = AppliedPolicy::default();
        let initial = writes(&mut cache, &p);
        let unchanged = writes(&mut cache, &p);
        assert_eq!((initial, unchanged), (516, 0));
        println!("Q12 full replay {initial}, unchanged HUP {unchanged}");
        p.clients.get_mut(&42).unwrap().priority = 2;
        assert_eq!(writes(&mut cache, &p), 1);
        p.custom_ports.remove(&65537);
        assert_eq!(writes(&mut cache, &p), 1);
        assert!(cache
            .flow([200, 40], |i, _| if i == 1 {
                Err("failure".into())
            } else {
                Ok(())
            })
            .is_err());
        assert_eq!(cache.flow, [Some(200), Some(20)]);
        assert_eq!(writes(&mut cache, &p), 1);
        let mut replacement = p.clients.clone();
        replacement.remove(&1);
        replacement.insert(999, ClientPolicy::default());
        assert!(cache
            .clients(&replacement, |_, v| if v.is_some() {
                Err("failure".into())
            } else {
                Ok(())
            })
            .is_err());
        assert_eq!(writes(&mut cache, &p), 1);
        assert_eq!(cache.clients, p.clients);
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
