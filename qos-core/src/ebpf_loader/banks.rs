//! A single writer owns the unpinned maps. The selector is one RCU hash
//! replacement. Neither inactive staging nor a retry resets a live clock.
use super::media::Mirror;
use crate::policy::LoadedPolicy;
use aya::{
    maps::{Array, HashMap as BpfHashMap, MapData, MapError},
    Ebpf, Pod,
};
use qos_common::{
    BankConfig, ClientPolicy, LimitClock, MediaEntry, PolicySelector, QOS_EBPF_ABI_VERSION,
};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Plan {
    config: BankConfig,
    clients: HashMap<u32, ClientPolicy>,
    ports: HashMap<u32, u8>,
    media: HashMap<u32, MediaEntry>,
}

impl Plan {
    pub fn new(policy: &LoadedPolicy, flow: (u64, u64)) -> Self {
        Self {
            config: BankConfig {
                global: policy.global,
                flow_dl: flow.0,
                flow_ul: flow.1,
                abi_version: QOS_EBPF_ABI_VERSION,
                media_generation: 0,
            },
            clients: policy.clients.clone(),
            ports: policy.custom_ports.iter().map(|&k| (k, 1)).collect(),
            media: HashMap::new(),
        }
    }
    pub fn rates(&mut self, global: qos_common::GlobalConfig, flow: (u64, u64)) {
        self.config.global = global;
        self.config.flow_dl = flow.0;
        self.config.flow_ul = flow.1;
    }
    pub fn mirror(&mut self, m: &Mirror) {
        self.config.media_generation = m.generation;
        self.media.clone_from(&m.entries);
    }
    fn limits(&self) -> HashSet<u32> {
        self.clients
            .iter()
            .filter_map(|(&k, c)| (c.dl_rate_bps != 0 || c.ul_rate_bps != 0).then_some(k))
            .collect()
    }

    fn read(bpf: &Ebpf, bank: u32) -> Result<Self, String> {
        let name = format!("GLOBAL_CFG_{bank}");
        let scalar = Array::<_, BankConfig>::try_from(bpf.map(&name).ok_or("missing config")?)
            .map_err(err)?;
        Ok(Self {
            config: scalar.get(&0, 0).map_err(err)?,
            clients: read_hash(bpf, &format!("CLIENT_POLICY_{bank}"))?,
            ports: read_hash(bpf, &format!("PORT_POLICY_{bank}"))?,
            media: read_hash(bpf, &format!("MEDIA_MIRROR_{bank}"))?,
        })
    }

    fn stage(&self, bpf: &mut Ebpf, bank: u32) -> Result<(), String> {
        let prev = Self::read(bpf, bank)?;
        sync_hash(
            bpf,
            &format!("CLIENT_POLICY_{bank}"),
            &prev.clients,
            &self.clients,
        )?;
        sync_hash(
            bpf,
            &format!("PORT_POLICY_{bank}"),
            &prev.ports,
            &self.ports,
        )?;
        sync_hash(
            bpf,
            &format!("MEDIA_MIRROR_{bank}"),
            &prev.media,
            &self.media,
        )?;
        if self.config != prev.config {
            let name = format!("GLOBAL_CFG_{bank}");
            let mut scalar =
                Array::<_, BankConfig>::try_from(bpf.map_mut(&name).ok_or("missing config")?)
                    .map_err(err)?;
            scalar.set(0, self.config, 0).map_err(err)?;
        }
        if Self::read(bpf, bank)? != *self {
            return Err("inactive bank readback mismatch".into());
        }
        Ok(())
    }
}

fn err(e: MapError) -> String {
    e.to_string()
}
fn hash<'a, V: Pod>(bpf: &'a Ebpf, name: &str) -> Result<BpfHashMap<&'a MapData, u32, V>, String> {
    BpfHashMap::try_from(bpf.map(name).ok_or_else(|| format!("missing {name}"))?).map_err(err)
}
fn hash_mut<'a, V: Pod>(
    bpf: &'a mut Ebpf,
    name: &str,
) -> Result<BpfHashMap<&'a mut MapData, u32, V>, String> {
    BpfHashMap::try_from(bpf.map_mut(name).ok_or_else(|| format!("missing {name}"))?).map_err(err)
}
fn read_hash<V: Pod>(bpf: &Ebpf, name: &str) -> Result<HashMap<u32, V>, String> {
    let map = hash(bpf, name)?;
    let mut out = HashMap::new();
    for k in map.keys() {
        let k = k.map_err(err)?;
        if out.len() >= 256 || out.insert(k, map.get(&k, 0).map_err(err)?).is_some() {
            return Err(format!("unstable {name}"));
        }
    }
    Ok(out)
}

fn sync_hash<V: Pod + Eq>(
    bpf: &mut Ebpf,
    name: &str,
    prev: &HashMap<u32, V>,
    want: &HashMap<u32, V>,
) -> Result<(), String> {
    let mut map = hash_mut::<V>(bpf, name)?;
    for k in prev.keys().filter(|k| !want.contains_key(*k)) {
        map.remove(k).map_err(err)?;
    }
    for (&k, &v) in want {
        if prev.get(&k) != Some(&v) {
            map.insert(k, v, 0).map_err(err)?;
        }
    }
    Ok(())
}

const SELECTOR: &str = "POLICY_SELECTOR";
const CLOCKS: &str = "LIMIT_CLOCK";

fn selector(bpf: &Ebpf) -> Result<PolicySelector, String> {
    match hash(bpf, SELECTOR)?.get(&0, 0) {
        Ok(s) => Ok(s),
        Err(MapError::KeyNotFound) => Ok(PolicySelector::default()),
        Err(e) => Err(err(e)),
    }
}

fn required_clocks(previous: &Plan, next: &Plan) -> Result<HashSet<u32>, String> {
    let need = previous
        .limits()
        .union(&next.limits())
        .copied()
        .collect::<HashSet<_>>();
    if need.len() > 256 {
        return Err("LIMIT_CLOCK overlap exceeds 256".into());
    }
    Ok(need)
}
fn prepare_clocks(bpf: &mut Ebpf, previous: &Plan, next: &Plan) -> Result<(), String> {
    let need = required_clocks(previous, next)?;
    let existing = read_hash::<LimitClock>(bpf, CLOCKS)?;
    let mut clocks = hash_mut::<LimitClock>(bpf, CLOCKS)?;
    // Keys outside the active plan are retired only after its selector flip.
    // NO_PREALLOC keeps removed nodes alive for already validated readers.
    for k in existing.keys().filter(|k| !need.contains(*k)) {
        clocks.remove(k).map_err(err)?;
    }
    for k in need {
        if !existing.contains_key(&k) {
            clocks.insert(k, LimitClock::default(), 1).map_err(err)?;
        }
        clocks.get(&k, 0).map_err(err)?;
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Banks {
    current: PolicySelector,
    pub active: Plan,
}

fn publish<T>(
    maps: &mut T,
    current: PolicySelector,
    stage: impl FnOnce(&mut T, u32) -> Result<(), String>,
    flip: impl FnOnce(&mut T, PolicySelector) -> Result<(), String>,
) -> Result<PolicySelector, String> {
    let next = PolicySelector {
        generation: current
            .generation
            .checked_add(1)
            .ok_or("policy generation exhausted")?,
        active_bank: current.active_bank ^ 1,
    };
    stage(maps, next.active_bank)?;
    flip(maps, next)?;
    Ok(next)
}

impl Banks {
    pub fn runtime(
        &self,
        cfg: qos_common::GlobalConfig,
        flow: (u64, u64),
        mirror: &Mirror,
    ) -> Plan {
        let mut plan = self.active.clone();
        plan.rates(cfg, flow);
        plan.mirror(mirror);
        plan
    }
    pub fn verify(&self, bpf: &Ebpf) -> Result<(), String> {
        if selector(bpf)? != self.current
            || Plan::read(bpf, self.current.active_bank)? != self.active
        {
            return Err("active policy readback mismatch".into());
        }
        let clocks = hash::<LimitClock>(bpf, CLOCKS)?;
        for k in self.active.limits() {
            clocks.get(&k, 0).map_err(err)?;
        }
        Ok(())
    }

    pub fn commit(&mut self, bpf: &mut Ebpf, plan: Plan) -> Result<(), String> {
        let current = self.current;
        if selector(bpf)? != current {
            return Err("policy selector changed".into());
        }
        prepare_clocks(bpf, &self.active, &plan)?;
        self.current = publish(
            bpf,
            current,
            |maps, bank| plan.stage(maps, bank),
            |maps, next| {
                if selector(maps)? != current {
                    return Err("policy writer conflict".into());
                }
                hash_mut(maps, SELECTOR)?
                    .insert(0, next, if current.generation == 0 { 1 } else { 2 })
                    .map_err(err)
            },
        )?;
        self.active = plan;
        if selector(bpf)? != self.current {
            return Err("selector readback mismatch".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finite_clients_must_fit_during_overlap() {
        let mut old = Plan::default();
        let cap = ClientPolicy {
            ul_rate_bps: 1,
            ..Default::default()
        };
        for k in 1..=256 {
            old.clients.insert(k, cap);
        }
        let mut next = old.clone();
        next.clients.remove(&1);
        next.clients.insert(257, ClientPolicy::default());
        assert_eq!(required_clocks(&old, &next).unwrap().len(), 256);
        next.clients.insert(257, cap);
        assert!(required_clocks(&old, &next).is_err());
        assert_eq!(required_clocks(&Plan::default(), &next).unwrap().len(), 256);
    }

    #[test]
    fn generation_rejects_failed_staging_wrap_and_aba() {
        let old = PolicySelector {
            generation: 5,
            active_bank: 1,
        };
        let mut seen = old;
        let failed = publish(
            &mut (),
            old,
            |_, bank| {
                assert_eq!(bank, 0);
                Err("readback".into())
            },
            |_, s| {
                seen = s;
                Ok(())
            },
        );
        assert!(failed.is_err());
        assert_eq!(seen, old);
        let flip = |s| publish(&mut (), s, |_, _| Ok(()), |_, _| Ok(())).unwrap();
        let new = flip(flip(old));
        assert_eq!(new.active_bank, old.active_bank);
        assert_ne!(new.generation, old.generation);
        assert!(publish(
            &mut (),
            PolicySelector {
                generation: u32::MAX,
                ..old
            },
            |_, _| panic!(),
            |_, _| panic!()
        )
        .is_err());
        assert!(publish(&mut (), old, |_, _| Ok(()), |_, _| Err("flip".into())).is_err());
    }
}
