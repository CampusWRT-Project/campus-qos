use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use aya::maps::{Array, HashMap as BpfHashMap, MapError, PerCpuArray};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::{Ebpf, EbpfLoader};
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

struct LanLinks {
    ifindex: u32,
    // Owning both handles makes a partial attach failure and replacement
    // drop precisely our links. Never remove a shared clsact qdisc.
    _hooks: [tc::SchedClassifierLink; 2],
}

fn lan_index(iface: &str) -> Result<u32, String> {
    let raw = fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .map_err(|e| format!("read {iface} ifindex: {e}"))?;
    raw.trim()
        .parse()
        .map_err(|e| format!("invalid {iface} ifindex: {e}"))
}

enum Attachment {
    Initial,
    Replacement,
}

impl LanLinks {
    fn attach(bpf: &mut Ebpf, iface: &str, ifindex: u32, mode: Attachment) -> Result<Self, String> {
        if let Err(e) = tc::qdisc_add_clsact(iface) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                eprintln!("[qos-core] clsact setup on {iface}: {e}, trying TC attachment");
            }
        }
        let mut attach = |name: &str, direction| {
            let prog: &mut SchedClassifier = bpf
                .program_mut(name)
                .ok_or_else(|| format!("missing program {name}"))?
                .try_into()
                .map_err(|e| format!("cast {name}: {e}"))?;
            if matches!(mode, Attachment::Initial) {
                prog.load().map_err(|e| format!("load {name}: {e}"))?;
            }
            let id = prog
                .attach(iface, direction)
                .map_err(|e| format!("attach {name} on {iface}: {e}"))?;
            prog.take_link(id)
                .map_err(|e| format!("take {name} link: {e}"))
        };
        let hooks = [
            attach("qos_lan_egress", TcAttachType::Egress)?,
            attach("qos_lan_ingress", TcAttachType::Ingress)?,
        ];
        if lan_index(iface)? != ifindex {
            return Err(format!("{iface} changed while attaching"));
        }
        Ok(Self {
            ifindex,
            _hooks: hooks,
        })
    }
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
        let mut bpf = loader
            .load(&bytes)
            .map_err(|e| format!("failed to load qos-ebpf ELF: {e}"))?;
        drop(loader);
        drop(bytes);

        let links = LanLinks::attach(&mut bpf, iface, lan_index(iface)?, Attachment::Initial)?;
        let mut engine = Self {
            bpf,
            iface: iface.to_string(),
            applied: AppliedPolicy::default(),
            links,
            needs_full_resync: false,
        };
        engine.apply_policy(policy, flow)?;
        Ok(engine)
    }

    pub fn ifindex(&self) -> u32 {
        self.links.ifindex
    }

    pub fn reconcile_links(&mut self) -> Result<(), String> {
        let index = lan_index(&self.iface)?;
        if index != self.links.ifindex {
            self.links =
                LanLinks::attach(&mut self.bpf, &self.iface, index, Attachment::Replacement)?;
            eprintln!(
                "[qos-core] reattached both TC hooks on {} ifindex={index}",
                self.iface
            );
        }
        Ok(())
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
        if recovering {
            self.verify_policy()?;
        }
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
        for entry in clients.iter() {
            let (ip, value) = entry.map_err(|e| e.to_string())?;
            current.clients.insert(ip, value);
        }
        if let Some(raw) = self.bpf.map("CUSTOM_PORTS") {
            let ports = BpfHashMap::<_, u32, u8>::try_from(raw).map_err(|e| e.to_string())?;
            for entry in ports.iter() {
                let (key, value) = entry.map_err(|e| e.to_string())?;
                current.ports.insert(key, value);
            }
        }
        Ok(current)
    }

    fn verify_policy(&self) -> Result<(), String> {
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
        if let Some(raw) = self.bpf.map("OPT_FLAGS") {
            let flags = Array::<_, u32>::try_from(raw).map_err(|e| e.to_string())?;
            if flags.get(&0, 0).ok() != self.applied.flags {
                return Err("OPT_FLAGS readback mismatch".into());
            }
        }
        if let Some(raw) = self.bpf.map("FLOW_CAP") {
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

        if let Some(raw) = self.bpf.map_mut("CUSTOM_PORTS") {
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

        // Older objects lack these optional lookup hints.
        if let Some(raw) = self.bpf.map_mut("OPT_FLAGS") {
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
                .map_err(|e| format!("GLOBAL_CFG set failed: {e}"))
        })
    }

    /// Updates optional `FLOW_CAP` BPF map (`[0]=dl_bps, [1]=ul_bps`) for multi-WAN per-flow protection.
    /// Gracefully no-ops if an older eBPF ELF without `FLOW_CAP` is loaded.
    pub fn update_flow_cap(&mut self, flow_dl_bps: u64, flow_ul_bps: u64) -> Result<(), String> {
        let result = self.write_flow_cap(flow_dl_bps, flow_ul_bps);
        self.needs_full_resync |= result.is_err();
        result
    }

    fn write_flow_cap(&mut self, flow_dl_bps: u64, flow_ul_bps: u64) -> Result<(), String> {
        if let Some(raw) = self.bpf.map_mut("FLOW_CAP") {
            let mut fmap: Array<_, u64> = raw
                .try_into()
                .map_err(|e| format!("FLOW_CAP cast failed: {e}"))?;
            self.applied.flow([flow_dl_bps, flow_ul_bps], |i, v| {
                fmap.set(i, v, 0)
                    .map_err(|e| format!("FLOW_CAP[{i}] set failed: {e}"))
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
