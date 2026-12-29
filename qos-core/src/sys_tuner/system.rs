use super::topology::{parse_cpu_list, NicInfo, NicKind};
use std::fs;
use std::path::Path;

pub(super) fn read_to_string_opt(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

pub(super) fn write_sysctl(key_path: &str, val: &str) -> bool {
    let full = format!("/proc/sys/{key_path}");
    if key_path.ends_with("rps_default_mask") {
        return write_sysfs(&full, val);
    }
    if let Ok(cur) = fs::read_to_string(&full) {
        if cur.trim() == val.trim() {
            return true;
        }
    }
    fs::write(&full, format!("{val}\n")).is_ok()
}

pub(super) fn write_sysctl_min_u32(key_path: &str, min_val: u32) -> bool {
    let full = format!("/proc/sys/{key_path}");
    if let Ok(cur) = fs::read_to_string(&full) {
        if let Ok(cur_val) = cur.trim().parse::<u32>() {
            if cur_val >= min_val {
                return true;
            }
        }
    }
    fs::write(&full, format!("{min_val}\n")).is_ok()
}

pub(super) fn sysfs_matches(path: &str, current: &str, wanted: &str) -> bool {
    if path.ends_with("rps_flow_cnt") {
        return current.trim() == wanted;
    }
    // Linux prints comma-separated 32-bit words with leading zero padding.
    fn words(mask: &str) -> Option<Vec<u32>> {
        let mut v = mask
            .trim()
            .split(',')
            .map(|s| u32::from_str_radix(s, 16).ok())
            .collect::<Option<Vec<_>>>()?;
        v.reverse();
        while v.last() == Some(&0) {
            v.pop();
        }
        Some(v)
    }
    words(current).is_some_and(|v| Some(v) == words(wanted))
}

pub(super) fn write_sysfs(path: &str, val: &str) -> bool {
    if let Ok(cur) = fs::read_to_string(path) {
        if sysfs_matches(path, &cur, val) {
            return true;
        }
    }
    fs::write(path, format!("{val}\n")).is_ok()
}

pub(super) fn detect_online_cpus() -> Vec<usize> {
    if let Some(spec) = read_to_string_opt("/sys/devices/system/cpu/online") {
        return parse_cpu_list(&spec);
    }
    let cnt = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    (0..cnt).collect()
}

pub(super) fn detect_ram_mb() -> u64 {
    let Some(content) = read_to_string_opt("/proc/meminfo") else {
        return 512;
    };
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            {
                return (kb / 1024).max(64);
            }
        }
    }
    512
}

fn count_queues(iface: &str, prefix: &str) -> usize {
    let dir = format!("/sys/class/net/{iface}/queues");
    let Ok(entries) = fs::read_dir(&dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|n| n.starts_with(prefix))
                .unwrap_or(false)
        })
        .count()
}

pub(super) fn discover_nics() -> Vec<NicInfo> {
    let mut nics = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return nics;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        if name == "lo"
            || name.starts_with("tun")
            || name.starts_with("wg")
            || name.starts_with("veth")
            || name.starts_with("br-")
            || name.starts_with("docker")
            || name.starts_with("sit")
            || name.starts_with("ip6tnl")
            || name.starts_with("gre")
        {
            continue;
        }
        let base = format!("/sys/class/net/{name}");
        let is_wifi = Path::new(&format!("{base}/wireless")).exists()
            || Path::new(&format!("{base}/phy80211")).exists();
        let has_hw_dev = Path::new(&format!("{base}/device")).exists();
        let kind = if is_wifi {
            NicKind::Wifi
        } else if has_hw_dev
            || name.starts_with("eth")
            || name.starts_with("lan")
            || name.starts_with("wan")
        {
            NicKind::Ethernet
        } else {
            NicKind::Virtual
        };
        let rx_queues = count_queues(&name, "rx-");
        let tx_queues = count_queues(&name, "tx-");
        if rx_queues == 0 && tx_queues == 0 {
            continue;
        }
        nics.push(NicInfo {
            name,
            kind,
            rx_queues,
            tx_queues,
        });
    }
    nics.sort_by(|a, b| a.name.cmp(&b.name));
    nics
}

pub(super) fn detect_nss_offload() -> bool {
    Path::new("/proc/sys/dev/nss").exists()
        || Path::new("/sys/kernel/debug/ecm").exists()
        || Path::new("/sys/module/qca_nss_drv").exists()
}

/// Clears stale software RPS/RFS masks on stacked virtual interfaces (`br-*`, `md*` macvlan,
/// `pppoe-*`, etc.) so OpenWrt `packet-steering` never causes multi-layer cross-CPU IPI bounce.
pub(super) fn clear_virtual_iface_rps() {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        if name == "lo" {
            continue;
        }
        let base = format!("/sys/class/net/{name}");
        let is_wifi = Path::new(&format!("{base}/wireless")).exists()
            || Path::new(&format!("{base}/phy80211")).exists();
        let has_hw_dev = Path::new(&format!("{base}/device")).exists();
        let is_phys_eth = has_hw_dev
            || name.starts_with("eth")
            || name.starts_with("lan")
            || name.starts_with("wan");
        let is_stacked_virtual = name.starts_with("br-")
            || name.starts_with("md")
            || name.starts_with("pppoe-")
            || (!is_wifi && !is_phys_eth);
        if !is_stacked_virtual {
            continue;
        }
        let rx_q = count_queues(&name, "rx-");
        for q in 0..rx_q {
            write_sysfs(&format!("{base}/queues/rx-{q}/rps_cpus"), "0");
            write_sysfs(&format!("{base}/queues/rx-{q}/rps_flow_cnt"), "0");
        }
    }
}
