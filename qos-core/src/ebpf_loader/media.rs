//! Guard publishes absolute CLOCK_BOOTTIME deadlines. Reading a lease, even
//! after a daemon restart, must never turn remaining lifetime into a new TTL.
use crate::{
    apply::Operation,
    records::{self, number},
};
use qos_common::MediaEntry;
use serde_json::Value;
use std::{collections::HashMap, net::Ipv4Addr, path::PathBuf};

#[derive(Default)]
pub struct Mirror {
    pub generation: u32,
    pub entries: HashMap<u32, MediaEntry>,
    deadline: u64,
}
impl Mirror {
    // Renewal of the same live membership is not a change of lane meaning.
    pub fn lane(&self, now: u64) -> (Option<String>, u64) {
        if self.generation == 0 || now >= self.deadline {
            return (None, 0);
        }
        let mut keys = Vec::new();
        let mut until = self.deadline;
        for (&ip, e) in &self.entries {
            let end = e.expires_boot_ns / 1_000_000;
            // The cached selector no longer describes a complete live set
            // once any member expires. Wait for a fresh mirror projection.
            if end <= now {
                return (None, 0);
            }
            keys.push(ip);
            until = until.min(end);
        }
        keys.sort_unstable();
        (Some(records::digest(&format!("{keys:?}"))), until)
    }
    pub fn status(&self, now: u64) -> (Option<u32>, &'static str) {
        if self.generation == 0 {
            return (None, "unknown");
        }
        if now >= self.deadline {
            return (None, "stale");
        }
        // The mirror covers IPv4 destinations on this TC ingress only.
        (
            Some(self.generation),
            if self.entries.is_empty() {
                "empty"
            } else if self
                .entries
                .values()
                .any(|e| now < e.expires_boot_ns / 1_000_000)
            {
                "partial"
            } else {
                "stale"
            },
        )
    }
}

#[derive(Default)]
pub struct Reader {
    seen: Option<Seen>,
}
struct Seen {
    instance: String,
    seq: u64,
    owner: u32,
    applied: u32,
    issued: u64,
    generation: u32,
    digest: String,
    deadlines: HashMap<u32, u64>,
}
impl Reader {
    pub fn read(&mut self, op: &Operation, index: u32, now: u64) -> Mirror {
        let path = std::env::var_os("CAMPUSGUARD_MEDIA_FILE").map_or_else(
            || PathBuf::from("/tmp/campusguard/media-v1.json"),
            PathBuf::from,
        );
        records::read(&path, 32 * 1024)
            .ok()
            .and_then(|(raw, _)| self.parse(&raw, op, index, now))
            .unwrap_or_default()
    }
    fn parse(&mut self, raw: &str, op: &Operation, index: u32, now: u64) -> Option<Mirror> {
        let v: Value = serde_json::from_str(raw).ok()?;
        let issued = v["monotonic_ms"].as_u64()?;
        let deadline = v["expires_ms"].as_u64()?.min(issued.checked_add(6000)?);
        let generation = number(&v["media_generation"])?;
        let owner = number(&v["owner_generation"])?;
        let applied = number(&v["applied_generation"])?;
        let instance = v["instance_id"].as_str()?;
        let seq = v["seq"].as_u64()?;
        let entries = v["entries"].as_array()?;
        if v["schema_version"] != 1
            || v["complete"] != true
            || v["boot_id"] != op.boot
            || !records::valid_id(instance)
            || seq == 0
            || seq > records::SAFE_MS
            || owner != op.owner
            || op.applied != Some(applied)
            || applied != op.desired
            || generation == 0
            || index == 0
            || v["lan_ifindex"] != index
            || issued > now
            || now >= deadline
            || entries.len() > 256
        {
            return None;
        }
        let digest = records::digest(raw);
        let prior = self
            .seen
            .as_ref()
            .filter(|s| s.owner == owner && s.applied == applied);
        if let Some(last) = prior {
            if issued < last.issued
                || generation < last.generation
                || (instance == last.instance
                    && (seq < last.seq || (seq == last.seq && last.digest != digest)))
                || (instance != last.instance && issued <= last.issued)
            {
                return None;
            }
        }
        let mut next = Mirror {
            generation,
            deadline,
            ..Default::default()
        };
        let mut deadlines = HashMap::new();
        for entry in entries {
            let ip: Ipv4Addr = entry["address"].as_str()?.parse().ok()?;
            if entry["family"] != 4
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 224
                || ip.is_loopback()
            {
                return None;
            }
            let key = u32::from_ne_bytes(ip.octets());
            let mut expiry = entry["expires_ms"].as_u64()?;
            if let Some(limit) = prior
                .filter(|s| s.generation == generation)
                .and_then(|s| s.deadlines.get(&key))
            {
                expiry = expiry.min(*limit);
            }
            if expiry <= issued
                || expiry > records::SAFE_MS
                || deadlines.insert(key, expiry).is_some()
            {
                return None;
            }
            let expires_boot_ns = expiry.min(deadline).checked_mul(1_000_000)?;
            next.entries.insert(
                key,
                MediaEntry {
                    expires_boot_ns,
                    media_generation: generation,
                    lan_ifindex: index,
                },
            );
        }
        self.seen = Some(Seen {
            instance: instance.into(),
            seq,
            owner,
            applied,
            issued,
            generation,
            digest,
            deadlines,
        });
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Value {
        json!({"schema_version":1,"boot_id":"boot","instance_id":"c".repeat(32),"seq":1,
            "owner_generation":17,"applied_generation":42,"media_generation":4,"lan_ifindex":2,
            "monotonic_ms":1000,"expires_ms":9000,"complete":true,
            "entries":[{"address":"203.0.113.10","family":4,"expires_ms":4600}]})
    }
    #[test]
    fn reread_is_absolute_expiry_and_empty_revokes() {
        let mut reader = Reader::default();
        let op = Operation::fixture();
        let mut v = fixture();
        for now in [1000, 4500, 4600] {
            let m = reader.parse(&v.to_string(), &op, 2, now).unwrap();
            let k = u32::from_ne_bytes([203, 0, 113, 10]);
            assert_eq!(m.entries[&k].expires_boot_ns, 4_600_000_000);
            assert_eq!(m.lane(now).0.is_some(), now < 4600);
            assert_eq!(m.lane(now).1, if now < 4600 { 4600 } else { 0 });
            assert_eq!(
                m.status(now).1,
                if now < 4600 { "partial" } else { "stale" }
            );
        }
        assert!(reader.parse(&v.to_string(), &op, 2, 7000).is_none());
        v["entries"] = json!([]);
        assert!(reader.parse(&v.to_string(), &op, 2, 4500).is_none());
        v["seq"] = json!(2);
        v["media_generation"] = json!(5);
        let next = reader.parse(&v.to_string(), &op, 2, 4500).unwrap();
        assert_eq!(next.status(4500), (Some(5), "empty"));
        assert!(next.entries.is_empty());
        assert!(reader.parse(&fixture().to_string(), &op, 2, 4500).is_none());
    }
    #[test]
    fn invalid_evidence_never_partially_imports() {
        let mut reader = Reader::default();
        let op = Operation::fixture();
        for (k, x) in [
            ("complete", json!(false)),
            ("lan_ifindex", json!(4)),
            ("boot_id", json!("old")),
            ("owner_generation", json!(18)),
            ("applied_generation", json!(43)),
            ("monotonic_ms", json!(1001)),
        ] {
            let mut v = fixture();
            v[k] = x;
            assert!(reader.parse(&v.to_string(), &op, 2, 1000).is_none());
        }
        for n in [2, 257] {
            let mut v = fixture();
            v["entries"] = json!(vec![v["entries"][0].clone(); n]);
            assert!(reader.parse(&v.to_string(), &op, 2, 1000).is_none());
        }
    }
}
