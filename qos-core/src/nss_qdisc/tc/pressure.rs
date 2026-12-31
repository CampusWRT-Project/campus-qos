//! Diagnostics from the already verified dump, independent of tree ownership.
//! Do not sum nested nodes or equate queue serialization time to sojourn.
use serde_json::{json, Value};

#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct Counters {
    bytes: Option<u64>,
    packets: Option<u64>,
    dropped: Option<u64>,
    overlimits: Option<u64>,
    requeues: Option<u64>,
    backlog: Option<u64>,
    queued: Option<u64>,
}

impl Counters {
    fn line(&mut self, line: &str) {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("Sent") => {
                let bytes = fields.next().and_then(|v| v.parse().ok());
                if fields.next() != Some("bytes") {
                    return;
                }
                let packets = fields.next().and_then(|v| v.parse().ok());
                if !matches!(fields.next(), Some("pkt" | "packets")) {
                    return;
                }
                self.bytes = bytes;
                self.packets = packets;
                for key in fields.by_ref().collect::<Vec<_>>().windows(2) {
                    let v = key[1].trim_end_matches([',', ')']).parse().ok();
                    match key[0].trim_start_matches('(') {
                        "dropped" => self.dropped = v,
                        "overlimits" => self.overlimits = v,
                        "requeues" => self.requeues = v,
                        _ => {}
                    }
                }
            }
            Some("backlog") => {
                self.backlog = fields
                    .next()
                    .and_then(|v| v.strip_suffix('b')?.parse().ok());
                self.queued = fields
                    .next()
                    .and_then(|v| v.strip_suffix('p')?.parse().ok());
                if fields.next() == Some("requeues") {
                    self.requeues = fields.next().and_then(|v| v.parse().ok());
                }
            }
            _ => {}
        }
    }
    fn reset(&self, prev: &Self) -> bool {
        let values = |v: &Self| [v.bytes, v.packets, v.dropped, v.overlimits, v.requeues];
        values(self)
            .into_iter()
            .zip(values(prev))
            .any(|(a, b)| a.zip(b).is_some_and(|(n, p)| n < p))
    }
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(in crate::nss_qdisc) struct Pressure {
    dev: String,
    index: u32,
    nodes: Vec<(String, Counters, bool)>,
}

impl Pressure {
    pub(in crate::nss_qdisc) fn update(&mut self, dev: &str, index: u32, text: &str) {
        let old = std::mem::take(self);
        if text.len() > 32768 {
            return;
        }
        self.dev = dev.to_owned();
        self.index = index;
        let mut active = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with("qdisc ") {
                let mut f = line.split_whitespace().skip(1);
                let (Some(kind), Some(handle), Some(at)) = (f.next(), f.next(), f.next()) else {
                    self.nodes.clear();
                    return;
                };
                active = !matches!(kind, "clsact" | "ingress");
                if !active {
                    continue;
                }
                let parent = if at == "parent" {
                    f.next().unwrap_or("?")
                } else {
                    at
                };
                if self.nodes.len() == 6 || kind.len() + parent.len() + handle.len() > 64 {
                    self.nodes.clear();
                    return;
                }
                self.nodes.push((
                    format!("{kind} {handle} {parent}"),
                    Counters::default(),
                    false,
                ));
            } else if active {
                if let Some((_, stats, _)) = self.nodes.last_mut() {
                    stats.line(line);
                }
            }
        }
        if old.index == index && old.dev == dev {
            for (key, c, reset) in &mut self.nodes {
                *reset = old.nodes.iter().any(|(k, b, _)| k == key && c.reset(b));
            }
        }
    }
    pub(in crate::nss_qdisc) fn json(&self, rate: u64) -> Value {
        let nodes:Vec<_>=self.nodes.iter().filter_map(|(key,c,reset)|{
            let mut fields=key.split_whitespace();
            let (kind,handle,parent)=(fields.next()?,fields.next()?,fields.next()?);
            let lan=handle=="20:" && parent=="1:2";
            let shaped=!lan && kind!="nssprio" && rate>0;
            let serialization=c.backlog.filter(|_|shaped).map(|b|b as f64*1000./rate as f64);
            Some(json!({"kind":kind,"handle":handle,"parent":parent,"unshaped_lan":lan,
                "sent_bytes":c.bytes,"sent_packets":c.packets,"drops":c.dropped,"overlimits":c.overlimits,
                "requeues":c.requeues,"backlog_bytes":c.backlog,"backlog_packets":c.queued,
                "serialization_ms":serialization,"reset":reset}))
        }).collect();
        json!({"dev":self.dev,"ifindex":self.index,"nodes":nodes})
    }
}
