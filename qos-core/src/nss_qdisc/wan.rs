use crate::mwan_snapshot::{valid_dev as is_valid_dev_token, MwanSnapshot};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn parse_default_route_devs(proc_route: &str) -> Vec<String> {
    let mut devs = BTreeSet::new();
    for line in proc_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8
            || cols[1] != "00000000"
            || cols[7] != "00000000"
            || !u16::from_str_radix(cols[3], 16).is_ok_and(|flags| flags & 0x201 == 1)
        {
            continue;
        }
        let dev = cols[0];
        if !is_valid_dev_token(dev)
            || dev == "lo"
            || dev.starts_with("br-")
            || dev.starts_with("wg")
            || dev.starts_with("tun")
            || dev.starts_with("tap")
        {
            continue;
        }
        devs.insert(dev.to_string());
    }
    devs.into_iter().collect()
}

pub(super) fn discover_wan_devs(snapshot: Option<&MwanSnapshot>) -> Vec<String> {
    if let Some(s) = snapshot {
        if s.devices
            .iter()
            .all(|d| Path::new(&format!("/sys/class/net/{d}")).exists())
        {
            return s.devices.clone();
        }
        // Do not silently shape a subset when one configured interface is missing.
        return Vec::new();
    }
    if let Ok(route) = fs::read_to_string("/proc/net/route") {
        return parse_default_route_devs(&route);
    }
    Vec::new()
}

fn sysfs_lowers(dev: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(format!("/sys/class/net/{dev}")) {
        for e in entries.flatten() {
            if let Some(name) = e.file_name().to_str() {
                if let Some(lower) = name.strip_prefix("lower_") {
                    if is_valid_dev_token(lower) {
                        out.push(lower.to_string());
                    }
                }
            }
        }
    }
    if out.is_empty() && dev.starts_with("pppoe-") {
        if let Ok(pppoe) = fs::read_to_string("/proc/net/pppoe") {
            // Best-effort match: /proc/net/pppoe lists Id Address Device
            for line in pppoe.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if let Some(&under) = cols.get(2) {
                    if is_valid_dev_token(under) && !out.iter().any(|x| x == under) {
                        out.push(under.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Expands WAN devices with any non-bridge, non-conduit lower devices (e.g. `mdw1` -> `wan`,
/// `mdw3` -> `lan4`) so both virtual multi-dial interfaces and parent WAN ports match `oifname`.
pub(super) fn expand_wan_dev_hierarchy(wan_devs: &[String]) -> Vec<String> {
    let mut all = BTreeSet::new();
    let mut queue: Vec<String> = wan_devs.to_vec();
    let mut depth = 0;
    while !queue.is_empty() && depth < 4 {
        let mut next = Vec::new();
        for d in queue {
            if !is_valid_dev_token(&d) {
                continue;
            }
            if Path::new(&format!("/sys/class/net/{d}/dsa/tagging")).exists()
                || Path::new(&format!("/sys/class/net/{d}/bridge")).exists()
            {
                continue;
            }
            if all.insert(d.clone()) {
                for l in sysfs_lowers(&d) {
                    if !Path::new(&format!("/sys/class/net/{l}/dsa/tagging")).exists()
                        && !Path::new(&format!("/sys/class/net/{l}/bridge")).exists()
                    {
                        next.push(l);
                    }
                }
            }
        }
        queue = next;
        depth += 1;
    }
    all.into_iter().collect()
}

fn netdev_driver_name(dev: &str) -> Option<String> {
    if !is_valid_dev_token(dev) {
        return None;
    }
    let link = fs::read_link(format!("/sys/class/net/{dev}/device/driver")).ok()?;
    link.file_name()?.to_str().map(String::from)
}

fn resolve_ppe_shaping_port_with(
    wan_devs: &[String],
    mut get_driver: impl FnMut(&str) -> Option<String>,
    mut get_lowers: impl FnMut(&str) -> Vec<String>,
) -> Option<String> {
    if wan_devs.is_empty() {
        return None;
    }
    let mut ppe_ports = BTreeSet::new();
    let mut current: BTreeSet<_> = wan_devs.iter().cloned().collect();
    for _ in 0..4 {
        let mut next = BTreeSet::new();
        for dev in current {
            if !is_valid_dev_token(&dev) {
                return None;
            }
            if get_driver(&dev).as_deref() == Some("qca-ppe") {
                ppe_ports.insert(dev);
                continue;
            }
            let lowers = get_lowers(&dev);
            if lowers.is_empty() || (dev.starts_with("pppoe-") && lowers.len() != 1) {
                return None;
            }
            next.extend(lowers);
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    if !current.is_empty() || ppe_ports.len() != 1 {
        return None;
    }
    ppe_ports.into_iter().next()
}

/// Resolves the single Qualcomm `qca-ppe` DSA user port shared by all active WANs
/// (e.g. `mdw1`/`mdm2` -> `wan`, stopping above the `eth0` EDMA conduit).
pub(super) fn resolve_ppe_shaping_port(wan_devs: &[String]) -> Option<String> {
    resolve_ppe_shaping_port_with(wan_devs, netdev_driver_name, sysfs_lowers)
}

/// Resolves the NSS physical shaping device and whether DSA conduit lanes (`eth0`) are needed.
pub(super) fn resolve_shaping_point(wan_devs: &[String]) -> Option<(String, bool)> {
    let mut dsa_conduits = BTreeSet::new();
    let mut leaf_devs = BTreeSet::new();

    let mut current = wan_devs.to_vec();
    for _ in 0..4 {
        let mut next = BTreeSet::new();
        for dev in current {
            if Path::new(&format!("/sys/class/net/{dev}/dsa/tagging")).exists() {
                dsa_conduits.insert(dev);
                continue;
            }
            let lowers = sysfs_lowers(&dev);
            if dev.starts_with("pppoe-") && lowers.len() != 1 {
                return None;
            }
            if lowers.is_empty() {
                leaf_devs.insert(dev);
            } else {
                next.extend(lowers);
            }
        }
        current = next.into_iter().collect();
        if current.is_empty() {
            break;
        }
    }
    // An incomplete walk cannot prove all WANs share one shaping point.
    if !current.is_empty() {
        return None;
    }
    if dsa_conduits.len() == 1 && leaf_devs.is_empty() {
        return Some((dsa_conduits.into_iter().next()?, true));
    }
    if dsa_conduits.is_empty() && leaf_devs.len() == 1 {
        return Some((leaf_devs.into_iter().next()?, false));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_interface_names_and_non_default_routes() {
        for name in [
            ".",
            "..",
            "eth 1",
            "wan/1",
            "-i",
            "wan\n",
            "0123456789abcdef",
        ] {
            assert!(!is_valid_dev_token(name));
        }
        let routes = "header\nwan 00000000 00000000 0000 0 0 0 00000000\neth1 00000000 00000000 0001 0 0 0 00000080\n";
        assert!(parse_default_route_devs(routes).is_empty());
    }

    #[test]
    fn parses_wan_devs_from_mwan_stats_and_proc_route() {
        let json = r#"{"ts":1,"mode":"weighted","enabled":true,"global":{"healthy_wans":2,"configured_wans":3},"wans":[{"dev":"mdw1","enabled":true,"up":true},{"dev":"mdm2","enabled":true,"up":false},{"dev":"mdm3","enabled":true,"up":true}]}"#;
        let view = MwanSnapshot::parse(json, 1, std::time::Duration::ZERO).unwrap();
        assert_eq!(view.devices, ["mdm2", "mdm3", "mdw1"]);
        assert_eq!(view.healthy_devices, ["mdm3", "mdw1"]);

        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask
wan\t00000000\tFED4090A\t0003\t0\t0\t10\t00000000
wg_admin\t00000000\t00000000\t0001\t0\t0\t20\t00000000
br-lan\t0003A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF
";
        assert_eq!(parse_default_route_devs(route), vec!["wan".to_string()]);
    }

    #[test]
    fn resolves_shared_qca_ppe_user_port_above_dsa_conduit() {
        let drv = |d: &str| match d {
            "wan" | "lan1" => Some("qca-ppe".to_string()),
            "eth0" => Some("qca-edma".to_string()),
            _ => None,
        };
        let low = |d: &str| match d {
            "mdw1" | "mdm2" => vec!["wan".to_string()],
            "wan" | "lan1" => vec!["eth0".to_string()],
            _ => Vec::new(),
        };
        assert_eq!(
            resolve_ppe_shaping_port_with(&["mdw1".into(), "mdm2".into()], drv, low),
            Some("wan".to_string())
        );
        // Two independent PPE ports must not be shaped asymmetrically.
        assert_eq!(
            resolve_ppe_shaping_port_with(&["mdw1".into(), "lan1".into()], drv, low),
            None
        );
        // A PPPoE session with no unique lower device is ambiguous even
        // when both paths would eventually lead to the same PPE port.
        assert_eq!(
            resolve_ppe_shaping_port_with(&["pppoe-wan".into()], drv, |d| {
                if d == "pppoe-wan" {
                    vec!["mdw1".into(), "mdm2".into()]
                } else {
                    low(d)
                }
            }),
            None
        );
        // Non-PPE WAN returns None.
        assert_eq!(
            resolve_ppe_shaping_port_with(&["eth1".into()], |_| None, |_| Vec::new()),
            None
        );
        assert_eq!(resolve_ppe_shaping_port_with(&[], drv, low), None);
    }
}
