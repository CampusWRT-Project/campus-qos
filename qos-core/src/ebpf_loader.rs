use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use aya::maps::{Array, HashMap as BpfHashMap, PerCpuArray};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::{Ebpf, EbpfLoader};
use qos_common::{ClientPolicy, ClientState, GlobalClock, GlobalConfig, GlobalState};

use crate::policy::LoadedPolicy;

pub struct QosEbpfEngine {
    bpf: Ebpf,
    iface: String,
    applied: AppliedPolicy,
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

        // Ensure clsact qdisc exists on br-lan (idempotent; coexists cleanly with uarf-ebpf).
        if let Err(e) = tc::qdisc_add_clsact(iface) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                eprintln!("[qos-core] clsact setup on {iface}: {e}, trying TC attachment");
            }
        }

        // Attach egress (router -> LAN download shaping + stats)
        {
            let prog: &mut SchedClassifier = bpf
                .program_mut("qos_lan_egress")
                .ok_or_else(|| "program qos_lan_egress not found".to_string())?
                .try_into()
                .map_err(|e| format!("cast qos_lan_egress failed: {e}"))?;
            prog.load()
                .map_err(|e| format!("verifier rejected qos_lan_egress: {e}"))?;
            prog.attach(iface, TcAttachType::Egress)
                .map_err(|e| format!("attach TC egress on {iface} failed: {e}"))?;
        }

        // Attach ingress (LAN -> router upload shaping + gaming fast-lane + stats)
        {
            let prog: &mut SchedClassifier = bpf
                .program_mut("qos_lan_ingress")
                .ok_or_else(|| "program qos_lan_ingress not found".to_string())?
                .try_into()
                .map_err(|e| format!("cast qos_lan_ingress failed: {e}"))?;
            prog.load()
                .map_err(|e| format!("verifier rejected qos_lan_ingress: {e}"))?;
            prog.attach(iface, TcAttachType::Ingress)
                .map_err(|e| format!("attach TC ingress on {iface} failed: {e}"))?;
        }

        let mut engine = Self {
            bpf,
            iface: iface.to_string(),
            applied: AppliedPolicy::default(),
        };
        engine.apply_policy(policy)?;
        Ok(engine)
    }

    /// Track each successful key change so a failed reload can be rolled back.
    pub fn apply_policy(&mut self, policy: &LoadedPolicy) -> Result<(), String> {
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
                    None => cmap.remove(&ip),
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
                    None => ports.remove(&key),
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
