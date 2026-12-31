use crate::{
    apply::Operation,
    measurement::{Ecn, Sample},
    mwan_snapshot::MwanSnapshot,
    records,
};
use serde_json::{json, Value};
use std::{io, path::Path};

pub struct Publication<'a> {
    pub op: &'a Operation,
    pub seq: u32,
    pub media: (Option<u32>, &'static str),
    pub reasons: Option<[qos_common::Reasons; 2]>,
    pub revision: u64,
    pub pending: bool,
    pub errors: u64,
    pub pressure: &'static str,
    pub ecn: Option<Ecn>,
    pub at: u64,
    pub sample: Sample,
    pub snapshot: Option<&'a MwanSnapshot>,
    pub sync: &'static str,
}

fn counters(section: &mut Value, skip: &[&str]) {
    let Some(map) = section.as_object_mut() else {
        return;
    };
    let values = map
        .iter()
        .filter(|(k, _)| {
            !skip.contains(&k.as_str()) && !k.ends_with("_bps") && !k.ends_with("_pps")
        })
        .filter_map(|(k, v)| Some((k.clone(), Value::String(v.as_u64()?.to_string()))))
        .collect();
    map.insert("counters_u64".into(), Value::Object(values));
}

impl Publication<'_> {
    fn render(&self, legacy: &str) -> io::Result<String> {
        let mut v: Value = serde_json::from_str(legacy)?;
        let op = self.op;
        let s = self.sample;
        let e = self.snapshot.and_then(|x| x.epoch.as_ref());
        let now = records::now_ms();
        let lane_expired = v["nss_offload"]["hw_prio_active"] == true
            && v["nss_offload"]["lane_valid_until_ms"]
                .as_u64()
                .is_none_or(|end| now >= end);
        let current = !self.pending
            && !lane_expired
            && op.revisions().converged()
            && s.revision == op.revisions().committed
            && s.start_revision == s.revision;
        let sample_valid = s.rates.is_some() && self.at.saturating_sub(s.end) < 5000;
        let observation_end = if s.id == 0 { self.at } else { s.end };
        v["rates_valid"] = json!(sample_valid);
        let applied = !self.pending && op.applied == Some(op.desired);
        for (dir, key) in [("down", "dl"), ("up", "ul")] {
            let cap = v["config"][format!("{key}_rate_bps")].as_u64().unwrap_or(0);
            let eff = v["config"][format!("eff_{key}_bps")].as_u64().unwrap_or(0);
            let bytes = s
                .totals
                .map(|pair| if dir == "up" { pair.1 } else { pair.0 });
            let rate =
                s.rates
                    .filter(|_| sample_valid)
                    .map(|pair| if dir == "up" { pair.1 } else { pair.0 });
            let cap_known = cap > 0 && applied && (current || s.id == 0);
            let source = s.source;
            let trusted = s.actuator && current && sample_valid;
            let media = if dir == "up" { self.media.1 } else { "unknown" };
            v["directions"][dir] = json!({"counter_source":source,"coverage_state":s.coverage,"valid":sample_valid,"reason":s.reason,
                "scope":if source=="tc"{"lan_tc"}else{"wan_device"},"counter_id":if source=="none"{None}else{Some(source)},
                "ifindex":if source=="tc"{v["ifindex"].clone()}else{Value::Null},"path_epoch":s.path_epoch,
                "monotonic_ms":observation_end,"interval_ms":s.interval,"bytes_total":bytes,"bytes_per_s":rate,
                "counters_u64":{"bytes_total":bytes.map(|n|n.to_string())},
                "actuator":if cap>0{"tc"}else{"monitor"},"actuator_verified":trusted,
                "requested_Bps":cap,"applied_Bps":(applied&&current).then_some(cap),"ordinary_Bps":cap_known.then_some(eff),
                "backend":"cpu","guarantee":if cap==0{"monitor"}else if trusted{"police"}else{"unknown"},
                "low_rate_floor_active":false,"media":{"coverage_state":media},"native_ipv6_host":{"coverage_state":"unsupported"}});
            if let Some(rows) = self.reasons {
                let r = rows[usize::from(dir == "up")];
                let mut detail = json!({
                    "cas_retries":r.cas_retries,
                    "cas_exhausted":r.cas_exhausted,
                    "horizon_drop":r.horizon_drop,
                    "conservative_charge":r.conservative_charge,
                    "ce_marked":r.ce_marked,
                    "ce_non_ect":r.ce_non_ect,
                    "ce_helper_err":r.ce_helper_err,
                    "csum_repair_drop":r.csum_repair_drop,
                    "missing_limit_clock":r.missing_limit_clock,
                    "flow_missing":r.flow_missing,
                    "policy_mismatch":r.policy_mismatch,
                    "media_mirror_hits":r.media_mirror_hits,
                    "media_mirror_expired":r.media_mirror_expired,
                    "media_flag_hits":r.media_flag_hits,
                    "media_admitted_bytes":r.media_admitted_bytes,
                    "media_rejected":r.media_rejected,
                });
                counters(&mut detail, &[]);
                v["directions"][dir]["reasons"] = detail;
            }
            v["global"][format!("{key}_bps")] = json!(rate);
        }
        let ul = v["config"]["ul_rate_bps"].as_u64().unwrap_or(0);
        if v["nss_offload"].is_object() {
            if lane_expired {
                v["nss_offload"]["hw_prio_active"] = false.into();
                v["nss_offload"]["fastlane"] = false.into();
                v["nss_offload"]["verified"] = false.into();
                v["nss_offload"]["reason"] = "media_unknown".into();
            }
            v["nss_offload"]["rate_supported"] = json!(ul == 0 || ul >= 125_000);
            v["nss_offload"]["requested_Bps"] = json!(ul);
            // A software readback cannot certify accelerated board traffic.
            v["nss_offload"]["board_qualified"] = json!(false);
            v["nss_offload"]["repair_required"] = json!(matches!(
                v["nss_offload"]["reason"].as_str(),
                Some(
                    "uncertain"
                        | "install_uncertain"
                        | "cleanup_uncertain"
                        | "qdisc_uncertain"
                        | "marks_uncertain"
                        | "marker_uncertain"
                )
            ));
        }
        if !sample_valid {
            for k in ["rx_pps", "tx_pps", "game_pps", "drop_pps"] {
                v["global"][k] = Value::Null;
            }
            v["history"] = json!([]);
        }
        for k in ["global", "tiers", "proto", "pkt_sizes"] {
            counters(&mut v[k], &[]);
        }
        if let Some(rows) = v["clients"].as_array_mut() {
            for row in rows {
                counters(row, &["ago_s"]);
                if row["rates_valid"] != true || !sample_valid {
                    row["rates_valid"] = false.into();
                    for k in ["rx_bps", "tx_bps", "rx_pps", "tx_pps", "game_pps"] {
                        row[k] = Value::Null;
                    }
                }
            }
        }
        if s.reason == "missing_counters" {
            for name in ["global", "proto", "tiers", "pkt_sizes"] {
                if let Some(fields) = v[name].as_object_mut() {
                    for value in fields.values_mut() {
                        if let Some(nested) = value.as_object_mut() {
                            for total in nested.values_mut() {
                                *total = Value::Null;
                            }
                        } else {
                            *value = Value::Null;
                        }
                    }
                }
            }
        }
        for (parent, key) in [("autorate", "adjustments"), ("tuner", "irq_migrations")] {
            if let Some(n) = v[parent][key].as_u64() {
                v[parent]["counters_u64"][key] = json!(n.to_string());
            }
        }
        let degraded =
            v["degraded"] == true || !current || !sample_valid || self.pressure != "normal";
        let reason = if !applied {
            "unverified_policy"
        } else if !current && s.rates.is_some() {
            "mixed_revision"
        } else if self.pressure != "normal" {
            "pressure"
        } else {
            s.reason
        };
        let ecn = self.ecn.filter(|_| applied);
        v["observation_id"] = json!(s.id);
        v["interval_start_ms"] = json!(s.start);
        v["interval_end_ms"] = json!(observation_end);
        v["start_revision"] = json!(s.start_revision);
        v["observation_revision"] = json!(s.revision);
        v["actuator_revisions"] = op.revisions().fields();
        v["converged"] = json!(current && sample_valid && s.actuator);
        v["collection_interval_ms"] = json!(1000);
        v["observation_gap"] = json!(!sample_valid);
        let header = json!({"schema_version":2,"producer":"campus-qos","role":"main","boot_id":op.boot,"instance_id":op.instance,
            "instance_start_ms":op.started,"seq":self.seq,"monotonic_ms":observation_end,"published_ms":now,"interval_ms":s.interval,"export_interval_ms":v["stats_interval_ms"],
            "valid_for_ms":5000,"operation_id":applied.then_some(&op.id),"applied_generation":if applied{op.applied}else{None},
            "owner_generation":op.owner,"topology_generation":op.topology,"degraded":degraded,"reason":reason,
            "coverage_state":s.coverage,"counter_source":s.source,"validity":{"topology":self.sync=="ok"||self.sync=="standalone",
                "capacity":self.sync=="ok","counters":sample_valid,"links":v["degraded"]==false,"clients":v["clients_valid"]},
            "rate_revision":self.revision,"mwan_instance_id":e.map(|x|&x.instance),"mwan_applied_generation":e.map(|x|x.generation),
            "mwan_age_ms":e.and_then(|x|self.at.checked_sub(x.sampled)),"sync_reason":self.sync,"media_generation":self.media.0,
            "ecn_policy":ecn.map_or("unknown", |e| e.policy),"effective_ecn_owner":ecn.map_or("unknown", |e| e.owner),
            "clear_ecn_effective":ecn.map(|e| e.clear),"pressure":self.pressure,"low_rate_floor_active":false,"abi_version":qos_common::QOS_EBPF_ABI_VERSION,"cas_guarantee":"bounded_reject",
            "guard_upload_media":{"coverage_state":self.media.1},"client_scope":"tc_only","export_errors":self.errors,
            "counters_u64":{"export_errors":self.errors.to_string(),"probe_sequence":v["probe_sequence"].as_u64().map(|n|n.to_string())}});
        if let (Some(object), Value::Object(fields)) = (v.as_object_mut(), header) {
            object.extend(fields);
        }
        if let Some(id) = op.reload_id.as_ref().filter(|_| applied) {
            v["reload_id"] = json!(id);
        }
        if let Some(failures) = v["reflector_failures"].as_object() {
            let strings = failures
                .iter()
                .filter_map(|(ip, n)| Some((ip.clone(), json!(n.as_u64()?.to_string()))))
                .collect();
            v["counters_u64"]["reflector_failures"] = Value::Object(strings);
        }
        if self.snapshot.is_none() {
            for key in [
                "healthy_wans",
                "configured_wans",
                "effective_healthy_wans",
                "effective_configured_wans",
            ] {
                v["mwan"][key] = Value::Null;
            }
        }
        if v["clients_valid"] != true {
            v["observed_clients"] = Value::Null;
        }
        let mut returned = v["returned_clients"].as_u64().unwrap_or(0);
        loop {
            v["returned_clients"] = json!(returned);
            v["omitted"] = json!(v["observed_clients"]
                .as_u64()
                .unwrap_or(0)
                .saturating_sub(returned));
            let data = v.to_string();
            if data.len() <= 65536 {
                return Ok(data);
            }
            if returned == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            returned = returned.saturating_sub(8);
            if let Some(rows) = v["clients"].as_array_mut() {
                rows.truncate(returned as usize);
            }
        }
    }
    pub fn write(&self, path: &Path, legacy: &str) -> io::Result<()> {
        let mut raw = self.render(legacy)?;
        let directory = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let shed = !records::detail_space(directory)
            || !records::detail_space(Path::new(records::DIR))
            || self.pressure != "normal";
        if !shed {
            match records::write_atomic(path, &raw, 65536) {
                Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {}
                result => return result,
            }
        }
        let mut v: Value = serde_json::from_str(&raw)?;
        v["omitted"] = v["observed_clients"].clone();
        v["returned_clients"] = json!(0);
        v["clients"] = json!([]);
        v["clients_valid"] = json!(false);
        v["validity"]["clients"] = json!(false);
        v["history"] = json!([]);
        v["history_span_ms"] = json!(0);
        v["detail_shed"] = json!(true);
        if let Some(map) = v.as_object_mut() {
            map.remove("excess_rtt");
            if let Some(nss) = map.get_mut("nss_offload").and_then(Value::as_object_mut) {
                nss.remove("queue_pressure");
            }
        }
        raw = v.to_string();
        records::write_atomic(path, &raw, 65536)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn abi_v3_no_floor_and_exact_totals() {
        let op = Operation::fixture();
        let sample = Sample {
            coverage: "partial",
            source: "wan_leaf",
            reason: "unqualified_scope",
            totals: Some((u64::MAX, 1)),
            ..Default::default()
        };
        let report = Publication {
            op: &op,
            seq: 1,
            reasons: None,
            media: (None, "unknown"),
            revision: 7,
            pending: false,
            errors: 0,
            pressure: "normal",
            ecn: None,
            at: 2000,
            sample,
            snapshot: None,
            sync: "standalone",
        };
        let legacy = json!({"config":{"dl_rate_bps":62500,"ul_rate_bps":0,"game_active":true,"game_reserve_pct":15,"eff_dl_bps":53125,"ecn_enabled":1},
            "global":{"rx_bytes":u64::MAX,"dl_bps":0},"history":[[0,0,0,0,0]],"ifindex":4,"accepted_request":"a","policy_generation":2,
            "clients":[],"stats_interval_ms":1000,"nss_offload":{},"mwan":{}});
        let raw = report.render(&legacy.to_string()).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["schema_version"], 2);
        assert_eq!(v["ecn_policy"], "unknown");
        assert_eq!(v["effective_ecn_owner"], "unknown");
        assert!(v["clear_ecn_effective"].is_null());
        assert_eq!(v["directions"]["down"]["low_rate_floor_active"], false);
        assert_eq!(v["directions"]["up"]["media"]["coverage_state"], "unknown");
        assert_eq!(v["abi_version"], 3);
        assert_eq!(v["directions"]["down"]["ordinary_Bps"], 53125);
        assert_eq!(
            v["global"]["counters_u64"]["rx_bytes"],
            "18446744073709551615"
        );
        assert_eq!(
            v["directions"]["down"]["counters_u64"]["bytes_total"],
            "18446744073709551615"
        );
        for dir in ["up", "down"] {
            let d = &v["directions"][dir];
            for k in [
                "counter_source",
                "coverage_state",
                "valid",
                "reason",
                "scope",
                "counter_id",
                "ifindex",
                "path_epoch",
                "monotonic_ms",
                "interval_ms",
                "bytes_total",
                "bytes_per_s",
                "actuator",
                "actuator_verified",
                "requested_Bps",
                "applied_Bps",
                "backend",
                "guarantee",
            ] {
                assert!(d.get(k).is_some(), "{k}");
            }
            assert!(d["bytes_per_s"].is_null());
        }
        assert!(v["global"]["dl_bps"].is_null());
        assert_eq!(v["history"], json!([]));
        println!("B U64_MAX preserved, invalid rate=null, empty history, ABI v3 ordinary cap and media status visible");
    }
}
