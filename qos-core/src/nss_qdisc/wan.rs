use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

fn is_valid_dev_token(dev: &str) -> bool {
    !dev.is_empty()
        && dev.len() <= 15
        && dev != "."
        && !dev.starts_with('-')
        && !dev.contains("..")
        && dev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

fn parse_mwan_wan_devs(raw_json: &str) -> Vec<String> {
    let head = raw_json.split("\"wans\":").next().unwrap_or(raw_json);
    if !head.contains("\"enabled\":true") {
        return Vec::new();
    }
    let Some(wans_part) = raw_json.split("\"wans\":").nth(1) else {
        return Vec::new();
    };
    let mut devs = BTreeSet::new();
    for obj in wans_part.split('{').skip(1) {
        let entry = obj.split('}').next().unwrap_or(obj);
        if entry.contains("\"enabled\":false") {
            continue;
        }
        if let Some(idx) = entry.find("\"dev\":\"") {
            let after = &entry[idx + 7..];
            if let Some(end) = after.find('"') {
                let dev = &after[..end];
                if is_valid_dev_token(dev) {
                    devs.insert(dev.to_string());
                }
            }
        }
    }
    devs.into_iter().collect()
}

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

pub(super) fn discover_wan_devs(mwan_stats_path: &Path) -> Vec<String> {
    let fresh = fs::metadata(mwan_stats_path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|mt| mt.elapsed().ok())
        .is_some_and(|age| age <= Duration::from_secs(15));
    if fresh {
        if let Ok(raw) = fs::read_to_string(mwan_stats_path) {
            let devs: Vec<String> = parse_mwan_wan_devs(&raw)
                .into_iter()
                .filter(|d| Path::new(&format!("/sys/class/net/{d}")).exists())
                .collect();
            if !devs.is_empty() {
                return devs;
            }
        }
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
        let json = r#"{"ts":1,"enabled":true,"wans":[{"slot":0,"dev":"mdw1"},{"slot":1,"dev":"mdm2"},{"slot":2,"dev":"mdm3"}]}"#;
        assert_eq!(
            parse_mwan_wan_devs(json),
            vec!["mdm2".to_string(), "mdm3".to_string(), "mdw1".to_string()]
        );

        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask
wan\t00000000\tFED4090A\t0003\t0\t0\t10\t00000000
wg_admin\t00000000\t00000000\t0001\t0\t0\t20\t00000000
br-lan\t0003A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF
";
        assert_eq!(parse_default_route_devs(route), vec!["wan".to_string()]);
    }
}
