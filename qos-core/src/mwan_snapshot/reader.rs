use super::{Epoch, Json, MwanSnapshot, LIMIT};
use crate::records::{self, number, valid_id};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
pub struct Reader {
    seen: Option<Seen>,
    last: Option<MwanSnapshot>,
    misses: u8,
}
struct Seen {
    epoch: Epoch,
    boot: String,
    operation: String,
    owner: u32,
    start: u64,
    published: u64,
    interval: u64,
    seq: u32,
    hash: String,
}

impl Seen {
    fn gap_from(&self, old: &Self) -> Option<bool> {
        let (previous, current) = (&old.epoch, &self.epoch);
        if self.boot != old.boot || current.sampled < previous.sampled {
            return None;
        }
        if previous.instance != current.instance {
            return (self.start > old.start).then_some(true);
        }
        let steps = self.seq.checked_sub(old.seq)?;
        if self.start != old.start
            || self.published < old.published
            || current.generation < previous.generation
            || (steps == 0 && self.hash != old.hash)
        {
            return None;
        }
        // Several publications can fit in one controller tick. Bound total
        // jitter to half a producer tick so a missing tick stays visible.
        let elapsed = current.sampled - previous.sampled;
        let expected = u64::from(steps) * self.interval;
        Some(
            self.interval != old.interval
                || self.operation != old.operation
                || self.owner != old.owner
                || current.generation != previous.generation
                || current.topology != previous.topology
                || current.membership != previous.membership
                || current.selected != previous.selected
                || elapsed.abs_diff(expected) > self.interval / 2,
        )
    }
}

impl Reader {
    pub fn read(&mut self, path: &Path, boot: &str, now: u64) -> Option<MwanSnapshot> {
        let snapshot = self.load(path, boot, now);
        self.update(snapshot, now)
    }
    fn update(&mut self, snapshot: Option<MwanSnapshot>, now: u64) -> Option<MwanSnapshot> {
        if let Some(mut current) = snapshot {
            if current.reason == "ok" || current.reason == "all_down" {
                self.misses = 0;
                self.last = Some(current.clone());
            } else {
                self.last = None;
                current.capacity = None;
            }
            return Some(current);
        }
        self.misses = self.misses.saturating_add(1);
        let last = self.last.as_ref()?;
        if self.misses > 2 || now >= last.epoch.as_ref()?.deadline {
            return None;
        }
        let mut held = last.clone();
        held.reason = "holding";
        Some(held)
    }
    fn load(&mut self, path: &Path, boot: &str, now: u64) -> Option<MwanSnapshot> {
        let (raw, meta) = records::read(path, LIMIT).ok()?;
        let mut j = Json(&raw);
        j.skip(0)?;
        if !j.ws().is_empty() {
            return None;
        }
        let v: Value = serde_json::from_str(&raw).ok()?;
        if v.get("schema_version").is_none() {
            let wall = SystemTime::now();
            let age = wall.duration_since(meta.modified().ok()?).ok()?;
            return MwanSnapshot::parse(&raw, wall.duration_since(UNIX_EPOCH).ok()?.as_secs(), age);
        }
        let receipt_path = path.with_file_name("receipt.json");
        let r = records::json_file(receipt_path.to_str()?, 4096)?;
        if r["schema_version"] != 1
            || r["owner"] != "campus-mwan"
            || r["role"] != "main"
            || r["ready"] != true
            || r["phase"] != "applied"
            || [
                "boot_id",
                "instance_id",
                "operation_id",
                "applied_generation",
                "owner_generation",
                "topology_generation",
            ]
            .iter()
            .any(|k| r[*k] != v[*k])
        {
            return None;
        }
        self.v2(&v, &raw, boot, now)
    }
    fn v2(&mut self, v: &Value, raw: &str, boot: &str, now: u64) -> Option<MwanSnapshot> {
        let id = v["instance_id"].as_str()?;
        let operation = v["operation_id"].as_str()?;
        let seq = number(&v["seq"])?;
        let generation = number(&v["applied_generation"])?;
        let topology = number(&v["topology_generation"])?;
        let owner = number(&v["owner_generation"])?;
        let start = v["instance_start_ms"].as_u64()?;
        let sample = v["monotonic_ms"].as_u64()?;
        let published = v["published_ms"].as_u64()?;
        let interval = number(&v["interval_ms"])? as u64;
        let valid = (number(&v["valid_for_ms"])? as u64).min(10000);
        let age = now.checked_sub(sample)?;
        if v["schema_version"] != 2
            || v["producer"] != "campus-mwan"
            || v["role"] != "main"
            || v["boot_id"] != boot
            || !valid_id(id)
            || !valid_id(operation)
            || seq == 0
            || valid == 0
            || interval == 0
            || start > sample
            || sample > published
            || published > now
            || now > records::SAFE_MS
            || age > 15000
            || v["validity"]["topology"] != true
            || !valid_totals(v)
        {
            return None;
        }
        // Apply existing row/count/device checks without consulting wall time for v2.
        let mut projection = v.clone();
        projection["ts"] = 0.into();
        let mut s = MwanSnapshot::parse(&projection.to_string(), 0, Duration::ZERO)?;
        let cap = capacity(v, s.mode)?;
        s.healthy_devices = cap.leaves;
        let epoch = Epoch {
            instance: id.into(),
            generation,
            topology,
            membership: cap.membership,
            selected: cap.selected,
            sampled: sample,
            deadline: sample + valid,
            // An unchanged file can stall well before its absolute expiry.
            gap: age > interval + interval / 2,
        };
        let mut current = Seen {
            epoch,
            boot: boot.into(),
            operation: operation.into(),
            owner,
            start,
            published,
            interval,
            seq,
            hash: records::digest(raw),
        };
        if let Some(old) = &self.seen {
            current.epoch.gap |= current.gap_from(old)?;
        }
        s.epoch = Some(current.epoch.clone());
        s.reason = if age >= valid {
            "stale"
        } else if s.healthy_wans == 0 {
            "all_down"
        } else if v["validity"]["capacity"] != true || cap.rates.is_none() {
            "capacity_unknown"
        } else {
            "ok"
        };
        if s.reason == "ok" {
            s.capacity = cap.rates;
        }
        self.seen = Some(current);
        Some(s)
    }
}
fn valid_totals(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.iter().all(|(k, t)| {
            if k == "counters_u64" {
                t.as_object().is_some_and(|m| {
                    m.values().all(|n| {
                        n.is_null()
                            || n.as_str()
                                .is_some_and(|s| s.parse::<u64>().is_ok_and(|u| u.to_string() == s))
                    })
                })
            } else {
                valid_totals(t)
            }
        }),
        Value::Array(a) => a.iter().all(valid_totals),
        _ => true,
    }
}
fn identity(v: &Value) -> Option<String> {
    if let Some(n) = number(v) {
        return Some(n.to_string());
    }
    let s = v.as_str()?;
    (!s.is_empty() && s.len() <= 64).then(|| s.to_owned())
}
struct Capacity {
    selected: Option<(u32, u32, String, u32)>,
    membership: String,
    rates: Option<(u64, u64)>,
    leaves: Vec<String>,
}
fn capacity(v: &Value, mode: &str) -> Option<Capacity> {
    let groups = v["groups"].as_array()?;
    if groups.len() > 24 {
        return None;
    }
    let mut ceilings = HashMap::new();
    for group in groups {
        let key = identity(&group["group_id"])?;
        if ceilings.insert(key, group).is_some() {
            return None;
        }
    }
    let local = &v["local_out"];
    let selected = if v.get("local_out").is_some() {
        number(&local["slot"])
    } else {
        number(&v["selected_slot"])
    };
    let mut path = None;
    let mut slots = HashSet::new();
    let mut lines = HashSet::new();
    let mut counters = HashMap::new();
    let mut totals: HashMap<String, [u64; 2]> = HashMap::new();
    let mut leaves = Vec::new();
    let mut members = Vec::new();
    let mut complete = true;
    for row in v["wans"].as_array()? {
        let slot = number(&row["slot"])?;
        if slot >= 24 || !slots.insert(slot) || !lines.insert(identity(&row["line_id"])?) {
            return None;
        }
        if row["enabled"] != true {
            continue;
        }
        let admitted = row["accept_new"].as_bool()?;
        if !admitted && !row["retain_existing"].as_bool()? {
            continue;
        }
        let dev = row["dev"].as_str()?;
        if number(&row["ifindex"])? == 0 {
            return None;
        }
        let epoch = number(&row["path_epoch"])?;
        members.push((
            slot,
            dev,
            number(&row["ifindex"])?,
            epoch,
            admitted,
            identity(&row["counter_id"])?,
        ));
        leaves.push(dev.to_owned());
        if !admitted
            || row["up"] != true
            || row["route_ready"] != true
            || (mode != "weighted" && Some(slot) != selected)
        {
            continue;
        }
        if row["maturity"] != "mature" && row["maturity"] != true && row["maturity"] != "ready" {
            continue;
        }
        if Some(slot) == selected
            && local["ifindex"] == row["ifindex"]
            && local["path_epoch"] == epoch
            && local.get("dev").is_none_or(|v| v == dev)
            && super::valid_dev(dev)
            && v.get("selected_slot").is_none_or(|v| v == slot)
        {
            path = Some((slot, epoch, dev.to_owned(), number(&row["ifindex"])?));
        }
        let Some(group) = identity(&row["group_id"]) else {
            complete = false;
            continue;
        };
        let Some(ceiling) = ceilings.get(&group) else {
            complete = false;
            continue;
        };
        let key = identity(&row["counter_id"])?;
        let pair = (&group, &row["dl_Bps"], &row["ul_Bps"]);
        if let Some(old) = counters.insert(key, (group.clone(), pair.1, pair.2)) {
            if (&old.0, old.1, old.2) != pair {
                return None;
            }
            continue;
        }
        let sum = totals.entry(group).or_default();
        for (i, k) in ["dl_Bps", "ul_Bps"].into_iter().enumerate() {
            match (row[k].as_u64(), ceiling[k].as_u64()) {
                (Some(rate), Some(max)) if rate > 0 && max > 0 => {
                    sum[i] = sum[i].checked_add(rate)?.min(max)
                }
                _ => complete = false,
            }
        }
    }
    leaves.sort_unstable();
    leaves.dedup();
    let (dl, ul) = totals.values().try_fold((0u64, 0u64), |(d, u), r| {
        Some((d.checked_add(r[0])?, u.checked_add(r[1])?))
    })?;
    members.sort_unstable();
    Some(Capacity {
        selected: path,
        membership: records::digest(&serde_json::to_string(&members).ok()?),
        rates: (complete && dl != 0 && ul != 0).then_some((dl, ul)),
        leaves,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> Value {
        let wans:Vec<_>=(0..3).map(|i|{
            let (d,u)=if i==2{(30,5)}else{(100,10)};
            json!({"slot":i,"line_id":format!("w{i}"),"ifindex":i+1,"path_epoch":1,"dev":format!("dev{i}"),
            "enabled":true,"up":true,"accept_new":true,"retain_existing":true,"route_ready":true,
            "maturity":"mature","group_id":i/2,"counter_id":i,"dl_Bps":d*125000,"ul_Bps":u*125000,
            "counters_u64":{"rx_bytes":"18446744073709551615"}})
        }).collect();
        json!({"schema_version":2,"producer":"campus-mwan","role":"main","boot_id":"boot",
        "instance_id":"c".repeat(32),"operation_id":"a".repeat(32),"instance_start_ms":10,
        "monotonic_ms":2000,"published_ms":2020,"seq":2,"interval_ms":1000,"valid_for_ms":10000,
        "applied_generation":20,"owner_generation":7,"topology_generation":8,"enabled":true,"mode":"weighted",
        "global":{"healthy_wans":3,"configured_wans":3},"validity":{"topology":true,"capacity":true},
        "wans":wans,"groups":[{"group_id":0,"dl_Bps":12500000,"ul_Bps":1250000},{"group_id":1,"dl_Bps":3750000,"ul_Bps":625000}]})
    }
    fn parse(reader: &mut Reader, v: &Value, now: u64) -> Option<MwanSnapshot> {
        reader.v2(v, &v.to_string(), "boot", now)
    }

    fn advance(v: &mut Value, steps: u32, elapsed: u64) {
        let sample = v["monotonic_ms"].as_u64().unwrap() + elapsed;
        v["seq"] = json!(number(&v["seq"]).unwrap() + steps);
        v["monotonic_ms"] = json!(sample);
        v["published_ms"] = json!(sample + 20);
    }

    fn gap(reader: &mut Reader, v: &Value) -> bool {
        let s = parse(reader, v, v["published_ms"].as_u64().unwrap()).unwrap();
        assert_eq!(s.reason, "ok");
        s.epoch.unwrap().gap
    }

    #[test]
    fn controller_accepts_matching_producer_ticks() {
        for interval in [200, 1000] {
            let mut reader = Reader::default();
            let mut v = fixture();
            v["interval_ms"] = json!(interval);
            v["valid_for_ms"] = json!(1000);
            v["local_out"] = json!({"slot":0,"ifindex":1,"path_epoch":1});
            assert!(!gap(&mut reader, &v));
            for _ in 0..10 {
                advance(&mut v, 1000 / interval, 1000);
                assert!(!gap(&mut reader, &v));
            }
            println!("{interval} ms: 10/10 continuous controller reads");
        }
    }

    #[test]
    fn jitter_is_bounded_across_the_whole_read() {
        let mut reader = Reader::default();
        let mut v = fixture();
        v["interval_ms"] = json!(200);
        assert!(!gap(&mut reader, &v));
        assert!(!gap(&mut reader, &v));
        assert!(parse(&mut reader, &v, 2301).unwrap().epoch.unwrap().gap);
        for (steps, elapsed, expected) in [
            (4, 805, false),
            (6, 1190, false),
            (5, 1100, false),
            (5, 1101, true),
            (4, 1000, true),
            (6, 1000, true),
            (1, 1000, true),
            (5, 1000, false),
        ] {
            advance(&mut v, steps, elapsed);
            assert_eq!(gap(&mut reader, &v), expected, "{steps} in {elapsed} ms");
        }
    }

    #[test]
    fn matching_ticks_cannot_bridge_identity_or_path_changes() {
        let mut v = fixture();
        v["interval_ms"] = json!(200);
        v["local_out"] = json!({"slot":0,"ifindex":1,"path_epoch":1});
        for key in [
            "instance_id",
            "operation_id",
            "owner_generation",
            "applied_generation",
            "topology_generation",
            "selected_slot",
            "path_epoch",
        ] {
            let mut reader = Reader::default();
            assert!(!gap(&mut reader, &v));
            let mut next = v.clone();
            advance(&mut next, 5, 1000);
            match key {
                "instance_id" => {
                    next[key] = json!("d".repeat(32));
                    next["instance_start_ms"] = json!(2500);
                }
                "operation_id" => next[key] = json!("b".repeat(32)),
                "selected_slot" => {
                    next[key] = json!(1);
                    next["local_out"] = json!({"slot":1,"ifindex":2,"path_epoch":1});
                }
                "path_epoch" => {
                    next["local_out"][key] = json!(2);
                    next["wans"][0][key] = json!(2);
                }
                _ => next[key] = json!(21),
            }
            assert!(gap(&mut reader, &next), "{key}");
            advance(&mut next, 5, 1000);
            assert!(!gap(&mut reader, &next), "{key} recovery");
        }
    }

    #[test]
    fn selected_path_is_independent_of_weighted_membership() {
        let mut v = fixture();
        assert!(capacity(&v, "weighted").unwrap().selected.is_none());
        v["local_out"] = json!({"slot":0,"ifindex":1,"path_epoch":1});
        let a = capacity(&v, "weighted").unwrap();
        v["local_out"] = json!({"slot":1,"ifindex":2,"path_epoch":1});
        let b = capacity(&v, "weighted").unwrap();
        assert_eq!(a.membership, b.membership);
        assert_ne!(a.selected, b.selected);
        v["local_out"]["path_epoch"] = json!(2);
        assert!(capacity(&v, "weighted").unwrap().selected.is_none());
    }
    #[test]
    fn p1_capacity_groups_and_fallback() {
        let mut r = Reader::default();
        let v = fixture();
        let weighted = parse(&mut r, &v, 2020).unwrap();
        assert_eq!(weighted.capacity, Some((16250000, 1875000)));
        r.update(Some(weighted), 2020);
        for t in [3020, 4020] {
            assert_eq!(r.update(None, t).unwrap().reason, "holding");
        }
        assert!(r.update(None, 5020).is_none());
        let mut single = v.clone();
        single["mode"] = json!("failover");
        single["local_out"] = json!({"slot":2});
        assert_eq!(
            parse(&mut Reader::default(), &single, 2020)
                .unwrap()
                .capacity,
            Some((3750000, 625000))
        );
        for key in ["draining", "recovering"] {
            let mut changed = v.clone();
            changed["wans"][2]["maturity"] = json!(key);
            assert_eq!(
                parse(&mut Reader::default(), &changed, 2020)
                    .unwrap()
                    .capacity,
                Some((12500000, 1250000))
            );
        }
        let mut alias = v.clone();
        alias["wans"][1]["counter_id"] = json!(0);
        alias["groups"][0]["dl_Bps"] = json!(25000000);
        assert_eq!(
            parse(&mut Reader::default(), &alias, 2020)
                .unwrap()
                .capacity,
            Some((16250000, 1875000))
        );
        println!("B weighted 130/15 Mbps, failover 30/5, recovering excluded, alias counted once, held 2 ticks");
    }
    #[test]
    fn p1_monotonic_reader() {
        let mut r = Reader::default();
        let v = fixture();
        assert!(parse(&mut r, &v, 2019).is_none());
        assert!(parse(&mut r, &v, 2020).is_some());
        for (key, value) in [
            ("seq", json!(1)),
            ("monotonic_ms", json!(1999)),
            ("boot_id", json!("foreign")),
            ("extra", json!(1)),
            ("schema_version", json!(3)),
        ] {
            let mut bad = v.clone();
            bad[key] = value;
            assert!(parse(&mut r, &bad, 2020).is_none(), "{key}");
        }
        assert_eq!(parse(&mut r, &v, 11999).unwrap().reason, "ok");
        for t in [12000, 17000] {
            let stale = parse(&mut r, &v, t).unwrap();
            assert_eq!(stale.reason, "stale");
            assert!(stale.capacity.is_none());
        }
        assert!(parse(&mut r, &v, 17001).is_none());
        let mut new = v.clone();
        new["instance_id"] = json!("b".repeat(32));
        new["instance_start_ms"] = json!(15);
        assert!(parse(&mut r, &new, 3000).is_some());
        assert!(parse(&mut r, &v, 3000).is_none());
        let mut bad = v.clone();
        bad["wans"][2]["counters_u64"]["rx_bytes"] = json!("00");
        assert!(parse(&mut Reader::default(), &bad, 2020).is_none());
        println!("B future, regression, wrong boot, same-seq mutation, superseded instance rejected; control 9999, stale 10000..15000, unavailable 15001 ms");
    }
}
