//! A receipt acknowledges a read-back policy, independently of optional stats.
use crate::{
    policy::{LoadedPolicy, Managed},
    records::{self, now_ms, number, valid_id},
};
use serde_json::{json, Value};
use std::{io, net::Ipv4Addr, path::Path};

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Revisions {
    pub desired: u64,
    pub committed: Option<u64>,
    pub confirmed: Option<u64>,
    pub required: bool,
    blocked: bool,
}
impl Revisions {
    pub fn request(&mut self) {
        self.desired = self.desired.saturating_add(1);
        self.confirmed = None;
    }
    pub fn commit(&mut self) {
        self.committed = Some(self.desired);
    }
    pub fn converged(self) -> bool {
        !self.blocked
            && self.committed == Some(self.desired)
            && (!self.required || self.confirmed == self.committed)
    }
    pub fn fields(self) -> Value {
        json!({"requested":self.desired,"map_committed":self.committed,
            "shaper_required":self.required,"shaper_confirmed":self.confirmed})
    }
}
#[derive(Clone)]
pub struct Operation {
    revisions: Revisions,
    pub boot: String,
    pub instance: String,
    pub started: u64,
    pub id: String,
    pub(super) request: String,
    pub(super) reload_id: Option<String>,
    base: u32,
    pub desired: u32,
    pub applied: Option<u32>,
    pub owner: u32,
    pub topology: u32,
}
#[derive(Clone, Copy)]
pub enum Outcome {
    Preparing,
    Applied,
    Failed(&'static str),
}

const PLAN: &str = "/tmp/campuswrt/operation.json";
const RECEIPT: &str = "/tmp/campus-qos/receipt.json";

struct Plan {
    request: String,
    base: Option<u32>,
    managed: Managed,
}

impl Plan {
    fn read(boot: &str) -> io::Result<Option<Self>> {
        let path = Path::new(PLAN);
        if !path.try_exists()? {
            return Ok(None);
        }
        let (raw, _) = records::read(path, 16384)?;
        let v: Value = serde_json::from_str(&raw)?;
        let plan_boot = v["boot_id"].as_str().ok_or(io::ErrorKind::InvalidData)?;
        if plan_boot != boot {
            return Ok(None);
        }
        Self::parse(&v)
            .map(Some)
            .ok_or(io::ErrorKind::InvalidData.into())
    }

    fn parse(v: &Value) -> Option<Self> {
        let id = v["operation_id"].as_str()?;
        let request = v["request_id"].as_str()?;
        let desired = number(&v["desired_generation"])?;
        if v["schema_version"] != 1 || !valid_id(id) || !valid_id(request) || desired == 0 {
            return None;
        }
        Some(Self {
            request: request.into(),
            base: match v.get("base_generation") {
                Some(value) => Some(number(value)?),
                None => None,
            },
            managed: Managed {
                id: id.into(),
                desired,
                owner: number(&v["owner_generation"])?,
                topology: number(&v["topology_generation"])?,
            },
        })
    }
}

// Read a single bounded, private JSON snapshot for init. A fresh reload ID
// distinguishes two local HUPs under the same coordinator operation.
pub fn policy_identity() -> io::Result<String> {
    let Some(plan) = Plan::read(&records::boot()?)? else {
        return Ok(format!("request_id={}", records::nonce()?));
    };
    let m = plan.managed;
    Ok(format!(
        "request_id={}\noperation_id={}\ndesired_generation={}\nowner_generation={}\ntopology_generation={}\nreload_id={}",
        plan.request, m.id, m.desired, m.owner, m.topology, records::nonce()?
    ))
}

pub fn acknowledged(policy: &LoadedPolicy, expected: &str) -> bool {
    let Some(r) = records::json_file(RECEIPT, 4096) else {
        return false;
    };
    let Ok(boot) = records::boot() else {
        return false;
    };
    let token = policy.reload_id.as_ref().unwrap_or(&policy.request_id);
    token == expected
        && valid_id(token)
        && r["schema_version"] == 1
        && r["owner"] == "campus-qos"
        && r["role"] == "main"
        && r["boot_id"] == boot
        && r["instance_id"].as_str().is_some_and(valid_id)
        && r["request_id"] == policy.request_id
        && r["accepted"] == true
        && r["ready"] == true
        && r["phase"] == "applied"
        && r["degraded"] == false
        && ["links", "maps", "limits", "qdisc"].iter().all(|key| r["checks"][key] == true)
        && number(&r["desired_generation"]).is_some_and(|g| g > 0 && r["applied_generation"] == g)
        && policy.managed.as_ref().is_none_or(|m| {
            r["reload_id"] == expected
                && r["operation_id"] == m.id
                && r["desired_generation"] == m.desired
                && r["owner_generation"] == m.owner
                && r["topology_generation"] == m.topology
                && matches!(Plan::read(&boot), Ok(Some(p)) if p.request == policy.request_id && p.managed == *m)
        })
}

impl Operation {
    pub fn revisions(&self) -> Revisions {
        self.revisions
    }
    pub fn request_revision(&mut self) {
        self.revisions.request();
    }
    pub fn commit_revision(&mut self) {
        self.revisions.commit();
    }
    pub fn confirm(&mut self, (required, ready): (bool, bool)) -> bool {
        self.revisions.required = required;
        self.revisions.blocked = !ready;
        self.revisions.confirmed = if required && ready {
            self.revisions.committed
        } else {
            None
        };
        ready && self.revisions.converged()
    }

    #[cfg(test)]
    pub fn fixture() -> Self {
        Self {
            revisions: Revisions {
                committed: Some(0),
                ..Default::default()
            },
            boot: "boot".into(),
            started: 1,
            instance: "a".repeat(32),
            request: "b".repeat(32),
            reload_id: None,
            id: "c".repeat(32),
            desired: 42,
            applied: Some(42),
            base: 41,
            owner: 17,
            topology: 9,
        }
    }
    pub fn start(policy: &LoadedPolicy) -> io::Result<Self> {
        let boot = records::boot()?;
        let last = records::json_file(RECEIPT, 4096)
            .filter(|r| r["boot_id"] == boot && r["owner"] == "campus-qos")
            .unwrap_or_default();
        let mut op = Self {
            revisions: Revisions::default(),
            boot,
            instance: records::nonce()?,
            started: now_ms(),
            id: String::new(),
            request: String::new(),
            reload_id: None,
            base: 0,
            desired: number(&last["desired_generation"]).unwrap_or(0),
            applied: number(&last["applied_generation"]),
            owner: 0,
            topology: 0,
        };
        op.next(Some(policy), op.desired)?;
        Ok(op)
    }
    pub fn next(&mut self, policy: Option<&LoadedPolicy>, latest: u32) -> io::Result<()> {
        let request = policy.map_or("", |p| p.request_id.as_str());
        self.reload_id = policy.and_then(|p| p.reload_id.clone());
        self.request = if valid_id(request) {
            request.into()
        } else {
            records::nonce()?
        };
        self.revisions.request();
        self.base = self.applied.unwrap_or(0);
        let plan = Plan::read(&self.boot)?.filter(|p| p.request == self.request);
        if let Some(expected) = policy.and_then(|p| p.managed.as_ref()) {
            if plan.as_ref().map(|p| &p.managed) != Some(expected) {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        if let Some(plan) = plan {
            // The coordinator's generation is independent of standalone reloads.
            self.owner = plan.managed.owner;
            self.topology = plan.managed.topology;
            self.base = plan.base.unwrap_or(self.base);
            self.id = plan.managed.id;
            self.desired = plan.managed.desired;
        } else {
            self.owner = 0;
            self.topology = 0;
            self.desired = latest.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
            self.id = records::nonce()?;
        }
        Ok(())
    }
    pub fn obligations(&self, p: &LoadedPolicy, flow: (u64, u64), index: u32) -> io::Result<()> {
        records::publish(
            "obligations.json",
            &self.requirements(p, flow, index),
            32768,
        )
    }
    fn requirements(&self, p: &LoadedPolicy, flow: (u64, u64), index: u32) -> Value {
        let now = now_ms();
        let mut ips: Vec<_> = p.clients.keys().copied().collect();
        ips.sort_unstable();
        let subjects: Vec<_> = ips
            .iter()
            .map(|ip| json!([4, Ipv4Addr::from(*ip).to_string()]))
            .collect();
        let mut sets = Vec::new();
        if !subjects.is_empty() {
            sets.push(subjects);
        }
        let mut scopes = Vec::new();
        for (dir, rate, cap) in [
            ("up", p.global.ul_rate_bps, flow.1),
            ("down", p.global.dl_rate_bps, flow.0),
        ] {
            for family in [4, 6] {
                let mut requires = vec!["accounting"];
                if rate > 0 || p.autorate.enabled {
                    requires.push("global");
                }
                let host = family == 4 && !sets.is_empty();
                if host {
                    requires.push("host");
                }
                if cap > 0 || p.mwan_sync.enabled && p.mwan_sync.flow_cap_enabled {
                    requires.push("flow");
                }
                if p.global.game_prio_enabled != 0 || host || !p.custom_ports.is_empty() {
                    requires.push("priority");
                }
                requires.push("media");
                if p.global.ecn_enabled != 0 {
                    requires.push("ecn");
                }
                scopes.push(json!({"ifindex":index,"family":family,"direction":dir,"line_id":null,"path_epoch":self.topology,"backend":"cpu",
                    "requires":requires,"excluded_clients":host.then_some(0),"rules_generation":self.desired,"decision":"pending","state":"prepared","reason":"cpu_required"}));
            }
        }
        json!({"schema_version":1,"boot_id":self.boot,"instance_id":self.instance,"operation_id":self.id,"desired_generation":self.desired,
            "request_id":self.request,"topology_generation":self.topology,"actuator_revisions":self.revisions.fields(),
            "owner_generation":self.owner,"monotonic_ms":now,"expires_ms":now+10000,"client_sets":sets,"scopes":scopes})
    }
    pub fn receipt(
        &mut self,
        outcome: Outcome,
        p: &LoadedPolicy,
        flow: (u64, u64),
    ) -> io::Result<()> {
        if matches!(outcome, Outcome::Applied) && !self.revisions.converged() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let receipt = self.build(outcome, p, flow);
        records::publish("receipt.json", &receipt, 4096)?;
        if matches!(outcome, Outcome::Applied) {
            self.applied = Some(self.desired);
        }
        Ok(())
    }
    fn build(&self, outcome: Outcome, p: &LoadedPolicy, flow: (u64, u64)) -> Value {
        let now = now_ms();
        let (phase, code, ready) = match outcome {
            Outcome::Applied => ("applied", "ok", true),
            Outcome::Preparing => ("verifying", "pending_readback", false),
            Outcome::Failed(code) => ("failed", code, false),
        };
        let failed = matches!(outcome, Outcome::Failed(_));
        let checked = |name: &str| {
            if ready {
                Some(true)
            } else if name == code {
                Some(false)
            } else {
                None
            }
        };
        let applied = if ready {
            Some(self.desired)
        } else {
            self.applied
        };
        let mut receipt = json!({"schema_version":1,"owner":"campus-qos","role":"main","boot_id":self.boot,"instance_id":self.instance,
            "operation_id":self.id,"request_id":self.request,"base_generation":self.base,"desired_generation":self.desired,
            "applied_generation":applied,"owner_generation":self.owner,"topology_generation":self.topology,
            "phase":phase,"accepted":code!="invalid_policy","ready":ready,"degraded":failed,
            "effective_digest":ready.then(||effective_digest(p,flow)),"monotonic_ms":now,"verified_ms":ready.then_some(now),
            "checks":{"links":checked("links"),"maps":checked("maps"),"limits":checked("limits"),"qdisc":checked("qdisc")},
            "actuator_revisions":self.revisions.fields(),"traffic_verified":false,"traffic_evidence_id":null,"code":code,"field":failed.then_some(code),
            "retryable":!ready&&code!="invalid_policy","retry_after_s":if ready{0}else{1}});
        if let Some(id) = &self.reload_id {
            receipt["reload_id"] = json!(id);
        }
        receipt
    }
    pub fn publish_marker(&self, iface: &str, index: u32) -> io::Result<()> {
        for (name, value) in [
            ("active_iface", iface.to_owned()),
            ("active_ifindex", index.to_string()),
        ] {
            records::write_atomic(&Path::new(records::DIR).join(name), &value, 32)?;
        }
        Ok(())
    }
}

fn effective_digest(p: &LoadedPolicy, flow: (u64, u64)) -> String {
    let mut clients: Vec<_> = p
        .clients
        .iter()
        .map(|(&ip, v)| (ip, v.dl_rate_bps, v.ul_rate_bps, v.priority, v.flags))
        .collect();
    clients.sort_unstable();
    let mut ports: Vec<_> = p.custom_ports.iter().collect();
    ports.sort_unstable();
    let c = p.global;
    let plan = json!({"clients":clients,"ports":ports,"flow":flow,
        "enabled":c.enabled,"lan_ip":c.lan_ip_be,"lan_mask":c.lan_mask_be,"priority":c.game_prio_enabled,
        "reserve":c.game_reserve_pct,"ecn":c.ecn_enabled,"dl_Bps":c.dl_rate_bps,"ul_Bps":c.ul_rate_bps,
        "burst_ns":c.burst_horizon_ns,"nss_qdisc":p.nss_qdisc_enabled,"mwan_sync":p.mwan_sync.enabled});
    records::digest(&plan.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guard_plan_and_rendered_policy_use_strict_generation_types() {
        let plan = json!({"schema_version":1, "operation_id":"c".repeat(32),
            "request_id":"a".repeat(32), "desired_generation":1, "base_generation":0,
            "owner_generation":0, "topology_generation":0});
        let valid = Plan::parse(&plan).unwrap();
        let header = format!(
            "request_id={}\noperation_id={}\ndesired_generation=1\nowner_generation=0\ntopology_generation=0\n",
            valid.request, valid.managed.id
        );
        let parse = crate::policy::parse_policy_str;
        assert_eq!(parse(&header).unwrap().managed, Some(valid.managed));
        for (key, value) in [
            ("operation_id", json!("g".repeat(32))),
            ("request_id", json!("abc")),
            ("desired_generation", json!(0)),
            ("owner_generation", json!(-1)),
            ("topology_generation", json!(4294967296u64)),
            ("base_generation", json!(false)),
        ] {
            let mut bad = plan.clone();
            bad[key] = value;
            assert!(Plan::parse(&bad).is_none(), "{bad}");
        }
        for key in [
            "desired_generation",
            "owner_generation",
            "topology_generation",
        ] {
            for value in [json!("1"), json!(1.0), json!(true), Value::Null] {
                let mut bad = plan.clone();
                bad[key] = value;
                assert!(Plan::parse(&bad).is_none(), "{bad}");
            }
        }
        for bad in [
            header.replace("desired_generation=1", "desired_generation=0"),
            header.replace("owner_generation=0", "owner_generation=-1"),
            header.replace("topology_generation=0", ""),
            header.replace(&"c".repeat(32), "invalid"),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn p1_receipt_and_full_obligations() {
        let mut p = LoadedPolicy::default();
        for ip in 0..256 {
            p.clients.insert(0xc0000200 + ip, Default::default());
        }
        let mut op = Operation::fixture();
        op.applied = Some(41);
        let f = (1234, 123);
        let failed = op.build(Outcome::Failed("maps"), &p, f);
        assert_eq!(failed["applied_generation"], 41);
        assert_eq!(failed["ready"], false);
        assert!(failed["effective_digest"].is_null());
        let good = op.build(Outcome::Applied, &p, f);
        assert_eq!(good["applied_generation"], 42);
        assert_eq!(good["effective_digest"].as_str().unwrap().len(), 64);
        assert!(good.to_string().len() <= 4096);
        let o = op.requirements(&p, f, 2);
        assert_eq!(o["client_sets"].as_array().unwrap().len(), 1);
        assert_eq!(o["client_sets"][0].as_array().unwrap().len(), 256);
        assert_eq!(o["scopes"].as_array().unwrap().len(), 4);
        assert!(o.to_string().len() <= 32768);
        println!(
            "B receipt {} B, 256-subject obligations {} B, failed gen 41, verified gen 42",
            good.to_string().len(),
            o.to_string().len()
        );
    }
}
