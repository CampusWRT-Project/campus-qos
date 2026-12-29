use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use qos_common::{
    custom_port_key, ClientPolicy, GlobalConfig, PRIO_BULK_LOW, PRIO_GAMING_VIP, PRIO_NORMAL,
};

use crate::autorate::AutoRateConfig;
use crate::mwan_sync::MwanSyncConfig;
use crate::records::valid_id;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Managed {
    pub id: String,
    pub desired: u32,
    pub owner: u32,
    pub topology: u32,
}

#[derive(Clone, Debug)]
pub struct LoadedPolicy {
    pub request_id: String,
    pub managed: Option<Managed>,
    pub reload_id: Option<String>,
    pub global: GlobalConfig,
    pub autorate: AutoRateConfig,
    pub mwan_sync: MwanSyncConfig,
    pub nss_qdisc_enabled: bool,
    pub clients: HashMap<u32, ClientPolicy>,
    /// Custom P0 gaming/voice ports keyed by `(proto << 16) | port`.
    pub custom_ports: HashSet<u32>,
}

impl Default for LoadedPolicy {
    fn default() -> Self {
        Self {
            request_id: String::new(),
            managed: None,
            reload_id: None,
            global: GlobalConfig::default(),
            autorate: AutoRateConfig::default(),
            mwan_sync: MwanSyncConfig::default(),
            nss_qdisc_enabled: true,
            clients: HashMap::new(),
            custom_ports: HashSet::new(),
        }
    }
}

// One Mbit/s = 125,000 B/s. Reject fractional bytes rather than losing
// precision, including positive values that would become the unlimited sentinel.
fn rate(input: &str) -> Result<u64, String> {
    let (whole, frac) = match input.split_once('.') {
        Some((w, f)) if !f.is_empty() => (w, f.trim_end_matches('0')),
        Some(_) => return Err("empty decimal fraction".into()),
        None => (input, ""),
    };
    if whole.is_empty()
        || frac.len() > 6
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|c| c.is_ascii_digit())
    {
        return Err("invalid decimal Mbit/s".into());
    }
    let micros = if frac.is_empty() {
        0
    } else {
        frac.parse::<u64>().map_err(|_| "invalid fraction")? * 10u64.pow(6 - frac.len() as u32)
    };
    if !micros.is_multiple_of(8) {
        return Err("rate must be an exact number of B/s".into());
    }
    whole
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(125_000))
        .and_then(|n| n.checked_add(micros / 8))
        .ok_or_else(|| "Mbit/s overflow".into())
}

fn integer(val: &str) -> Result<u64, String> {
    if !val.bytes().all(|c| c.is_ascii_digit()) {
        return Err("expected unsigned integer".into());
    }
    val.parse().map_err(|_| "invalid integer".into())
}

fn toggle(val: &str) -> Result<bool, String> {
    match val {
        "1" | "true" | "on" | "yes" => Ok(true),
        "0" | "false" | "off" | "no" => Ok(false),
        _ => Err("invalid boolean".into()),
    }
}

fn ports(val: &str, keys: &mut HashSet<u32>) -> Result<(), String> {
    if val.is_empty() {
        return Ok(());
    }
    for group in val.split(',') {
        if group.trim().is_empty() {
            return Err("empty port group".into());
        }
        for item in group.split_whitespace() {
            let (protos, num): (&[u8], _) = match item.split_once(':') {
                Some((p, n)) if p.eq_ignore_ascii_case("tcp") => (&[6], n),
                Some((p, n)) if p.eq_ignore_ascii_case("udp") => (&[17], n),
                Some(_) => return Err("unknown port protocol".into()),
                None => (&[6, 17], item),
            };
            let (lo, hi) = num.split_once('-').unwrap_or((num, num));
            let (lo, hi) = (integer(lo)?, integer(hi)?);
            if lo == 0 || lo > hi || hi > 65535 || hi - lo >= 256 {
                return Err("invalid port range".into());
            }
            for port in lo..=hi {
                for &proto in protos {
                    keys.insert(custom_port_key(proto, port as u16));
                }
                if keys.len() > 256 {
                    return Err("game_ports exceeds 256 protocol/port keys".into());
                }
            }
        }
    }
    Ok(())
}

fn client(rest: &str, out: &mut LoadedPolicy, seen: &mut HashSet<u32>) -> Result<(), String> {
    let mut parts = rest.split_whitespace();
    let ip = u32::from(
        parts
            .next()
            .ok_or("missing client")?
            .parse::<Ipv4Addr>()
            .map_err(|_| "invalid client IPv4")?,
    );
    if !seen.insert(ip) || seen.len() > 256 {
        return Err("duplicate client or more than 256 configured clients".into());
    }
    let mut cap = || -> Result<u64, String> {
        integer(parts.next().ok_or("missing client cap")?)?
            .checked_mul(1000)
            .ok_or_else(|| "client cap overflow".into())
    };
    let dl_rate_bps = cap()?;
    let ul_rate_bps = cap()?;
    let priority = match parts.next().unwrap_or("normal") {
        "normal" | "0" => PRIO_NORMAL,
        "gaming" | "vip" | "high" | "1" => PRIO_GAMING_VIP,
        "bulk" | "low" | "2" => PRIO_BULK_LOW,
        _ => return Err("invalid priority".into()),
    };
    if parts.next().is_some() {
        return Err("extra client fields".into());
    }
    if dl_rate_bps != 0 || ul_rate_bps != 0 || priority != PRIO_NORMAL {
        out.clients.insert(
            ip,
            ClientPolicy {
                dl_rate_bps,
                ul_rate_bps,
                priority,
                flags: 0,
            },
        );
    }
    Ok(())
}

/// Parses a simple line-oriented policy file (`/tmp/campus-qos/policy.conf`):
///
/// ```text
/// enabled=1
/// lan_ip=192.168.100.1
/// lan_mask=255.255.255.0
/// dl_mbps=500
/// ul_mbps=100
/// game_prio=1
/// game_reserve_pct=15
/// burst_ms=30
/// client 192.168.100.203 0 0 gaming
/// client 192.168.100.208 20000 5000 bulk
/// ```
/// (client download/upload caps are in KB/s; 0 = unlimited)
pub fn parse_policy_str(raw: &str) -> Result<LoadedPolicy, String> {
    if raw.len() > 65536 || raw.contains('\0') {
        return Err("invalid policy size or content".into());
    }
    let mut out = LoadedPolicy::default();
    let (mut id, mut desired, mut owner, mut topology) = (None, None, None, None);
    let mut keys = HashSet::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("client ") {
            client(rest, &mut out, &mut seen)?;
            continue;
        }
        let (key, val) = line.split_once('=').ok_or("expected key=value")?;
        let (key, val) = (key.trim(), val.trim());
        if !keys.insert(key) {
            return Err(format!("duplicate key {key}"));
        }
        let cfg = &mut out.global;
        let ar = &mut out.autorate;
        let generation =
            || u32::try_from(integer(val)?).map_err(|_| "generation overflow".to_owned());
        match key {
            "request_id"
                if !val.is_empty()
                    && val.len() <= 64
                    && val.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                out.request_id = val.to_owned()
            }
            "operation_id" if valid_id(val) => id = Some(val.to_owned()),
            "reload_id" if valid_id(val) => out.reload_id = Some(val.to_owned()),
            "desired_generation" => desired = Some(generation()?),
            "owner_generation" => owner = Some(generation()?),
            "topology_generation" => topology = Some(generation()?),
            "enabled" => cfg.enabled = toggle(val)?.into(),
            "lan_ip" => {
                cfg.lan_ip_be = u32::from(val.parse::<Ipv4Addr>().map_err(|_| "invalid LAN IP")?)
            }
            "lan_mask" => {
                let mask = u32::from(val.parse::<Ipv4Addr>().map_err(|_| "invalid mask")?);
                if mask == 0 || mask.leading_ones() != mask.count_ones() {
                    return Err("noncontiguous LAN mask".into());
                }
                cfg.lan_mask_be = mask;
            }
            "dl_mbps" => cfg.dl_rate_bps = rate(val)?,
            "ul_mbps" => cfg.ul_rate_bps = rate(val)?,
            "game_prio" => cfg.game_prio_enabled = toggle(val)?.into(),
            "game_reserve_pct" if integer(val)? <= 50 => {
                cfg.game_reserve_pct = integer(val)? as u32
            }
            "burst_ms" if (5..=200).contains(&integer(val)?) => {
                cfg.burst_horizon_ns = integer(val)? * 1_000_000
            }
            "ecn" => cfg.ecn_enabled = toggle(val)?.into(),
            "game_ports" => ports(val, &mut out.custom_ports)?,
            "mwan_sync" => out.mwan_sync.enabled = toggle(val)?,
            "mwan_flow_cap" => out.mwan_sync.flow_cap_enabled = toggle(val)?,
            "nss_qdisc" => out.nss_qdisc_enabled = toggle(val)?,
            "mwan_stats_file" if Path::new(val).is_absolute() => {
                out.mwan_sync.stats_path = PathBuf::from(val)
            }
            "autorate" => ar.enabled = toggle(val)?,
            "dl_min_mbps" => ar.dl_min_bps = rate(val)?,
            "dl_max_mbps" => ar.dl_max_bps = rate(val)?,
            "ul_min_mbps" => ar.ul_min_bps = rate(val)?,
            "ul_max_mbps" => ar.ul_max_bps = rate(val)?,
            "rtt_thresh_ms" => {
                ar.rtt_thresh_ms = val.parse().map_err(|_| "invalid RTT")?;
                if !(5.0..=200.0).contains(&ar.rtt_thresh_ms) {
                    return Err("RTT out of bounds".into());
                }
            }
            "reflectors" => ar.reflectors = AutoRateConfig::parse_reflectors(val)?,
            _ => return Err(format!("invalid policy field {key}")),
        }
    }
    out.managed = match (id, desired, owner, topology) {
        (None, None, None, None) if out.reload_id.is_none() => None,
        (Some(id), Some(desired), Some(owner), Some(topology))
            if desired > 0 && valid_id(&out.request_id) =>
        {
            Some(Managed {
                id,
                desired,
                owner,
                topology,
            })
        }
        _ => return Err("invalid operation identity".into()),
    };
    out.autorate.validate()?;
    Ok(out)
}

pub fn load_policy_file(path: &Path) -> Result<LoadedPolicy, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("invalid policy file".into());
    }
    let mut raw = String::new();
    file.take(65537)
        .read_to_string(&mut raw)
        .map_err(|e| e.to_string())?;
    parse_policy_str(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_reflectors_must_be_bounded_ipv4_hosts() {
        assert_eq!(
            parse_policy_str("").unwrap().autorate,
            AutoRateConfig::default()
        );
        for invalid in [
            "",
            "::1",
            "1.1.1.1,bad",
            "01.2.3.4",
            "1.1.1.1,",
            "1.1.1.1,,2.2.2.2",
        ] {
            assert!(parse_policy_str(&format!("reflectors={invalid}")).is_err());
        }
        let policy = parse_policy_str("reflectors=127.0.0.1, 127.0.0.1").unwrap();
        assert_eq!(policy.autorate.reflectors, [Ipv4Addr::LOCALHOST]);
        let ips = (1..=17).map(|n| format!("192.0.2.{n}")).collect::<Vec<_>>();
        assert!(parse_policy_str(&format!("reflectors={}", ips.join(","))).is_err());
        assert!(parse_policy_str(&format!("reflectors={}", ips[..16].join(","))).is_ok());
    }

    #[test]
    fn dual_protocol_rule_must_fit_the_map_and_json_requires_finite_thresholds() {
        let ports = (1..=255)
            .map(|p| format!("udp:{p}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_policy_str(&format!("game_ports={ports},300,tcp:400")).is_err());
        let policy = parse_policy_str(&format!(
            "game_ports={ports},tcp:400,tcp:400\nrtt_thresh_ms=15"
        ))
        .unwrap();
        assert_eq!(policy.custom_ports.len(), 256);
        assert!(!policy.custom_ports.contains(&custom_port_key(17, 300)));
        assert!(policy.custom_ports.contains(&custom_port_key(6, 400)));
        assert_eq!(policy.autorate.rtt_thresh_ms, 15.0);
    }

    #[test]
    fn rejects_invalid_bounds_and_counts_configured_clients() {
        for direction in ["dl", "ul"] {
            for (min, max, ok) in [
                (80, 20, false),
                (0, 20, false),
                (20, 0, false),
                (20, 20, true),
                (20, 80, true),
            ] {
                let cfg = format!("{direction}_min_mbps={min}\n{direction}_max_mbps={max}\n");
                assert_eq!(parse_policy_str(&(cfg.clone() + "autorate=1")).is_ok(), ok);
                assert!(parse_policy_str(&cfg).is_ok());
            }
        }
        let mut cfg = (0..256)
            .map(|i| format!("client 10.0.0.{i} 10 0 normal\n"))
            .collect::<String>();
        assert_eq!(parse_policy_str(&cfg).unwrap().clients.len(), 256);
        assert!(parse_policy_str(&format!("{cfg}client 10.0.0.1 2500 625 gaming")).is_err());
        cfg.push_str("client 10.0.1.0 0 0 normal\n");
        assert!(parse_policy_str(&cfg).is_err());
    }

    #[test]
    fn p1_exact_rates_clients_and_ports() {
        for v in [
            "bad",
            "-1",
            "NaN",
            "inf",
            "0.000001",
            "0.000009",
            "1e6",
            "1.",
            "18446744073709551616",
        ] {
            for key in ["dl_mbps", "ul_mbps", "dl_min_mbps", "ul_max_mbps"] {
                assert!(parse_policy_str(&format!("{key}={v}")).is_err());
            }
        }
        for bad in [
            "client 1.1.1.1 0 0\nclient 1.1.1.1 1 1",
            "client 1.01.1.1 0 0",
            "client 1.1.1.1 bad 1",
            "client 1.1.1.1 18446744073709552 0",
            "game_ports=0",
            "game_ports=1-129",
            "game_ports=udp:3-1",
            "game_ports=tcp:65536",
            "game_ports=3,,4",
            "rtt_thresh_ms=NaN",
            "enabled=2",
            "lan_mask=255.0.255.0",
            "dl_mbps=0\ndl_mbps=1",
        ] {
            assert!(parse_policy_str(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_policy_str("game_ports=1-128")
                .unwrap()
                .custom_ports
                .len(),
            256
        );
        let rates = ["0", "0.000008", "12.350"].map(|s| rate(s).unwrap());
        assert_eq!(rates, [0, 1, 1543750]);
        println!("B invalid rates silently accepted=0, explicit rates={rates:?}, duplicate clients rejected");
    }

    #[test]
    fn parses_global_and_per_client_policy() {
        let txt = "
# CampusQoS policy
enabled=1
lan_ip=192.168.100.1
lan_mask=255.255.255.0
dl_mbps=500
ul_mbps=100
game_prio=1
game_reserve_pct=20
burst_ms=25
ecn=1
game_ports=udp:22000,tcp:14000,27015
client 192.168.100.203 0 0 gaming
client 192.168.100.208 20000 5000 bulk
";
        let pol = parse_policy_str(txt).unwrap();
        assert_eq!(pol.global.enabled, 1);
        assert_eq!(
            pol.global.lan_ip_be,
            u32::from(Ipv4Addr::new(192, 168, 100, 1))
        );
        assert_eq!(pol.global.dl_rate_bps, 62_500_000);
        assert_eq!(pol.global.ul_rate_bps, 12_500_000);
        assert_eq!(pol.global.game_reserve_pct, 20);
        assert_eq!(pol.global.burst_horizon_ns, 25_000_000);
        assert_eq!(pol.global.ecn_enabled, 1);
        assert!(pol.custom_ports.contains(&custom_port_key(17, 22000)));
        assert!(pol.custom_ports.contains(&custom_port_key(6, 14000)));
        assert!(pol.custom_ports.contains(&custom_port_key(17, 27015)));
        assert!(pol.custom_ports.contains(&custom_port_key(6, 27015)));
        assert_eq!(pol.clients.len(), 2);

        let pc = pol.clients[&u32::from(Ipv4Addr::new(192, 168, 100, 203))];
        assert_eq!(pc.priority, PRIO_GAMING_VIP);
        assert_eq!(pc.dl_rate_bps, 0);

        let mb = pol.clients[&u32::from(Ipv4Addr::new(192, 168, 100, 208))];
        assert_eq!(mb.priority, PRIO_BULK_LOW);
        assert_eq!(mb.dl_rate_bps, 20_000_000);
        assert_eq!(mb.ul_rate_bps, 5_000_000);
    }
}
