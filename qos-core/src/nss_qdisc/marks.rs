mod readback;
use qos_common::{is_gaming_port, ClientPolicy, PRIO_GAMING_VIP};
use readback::{ownership, Ownership};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

const NFT_TABLE: &str = "campusqos_nss";
const HW_NFT_TABLE: &str = "campusqos_hw";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct HwPriorityMarks {
    pub(super) wan_devs: Vec<String>,
    pub(super) game_prio: bool,
    pub(super) live_media: bool,
    pub(super) vip_ips: Vec<Ipv4Addr>,
    pub(super) custom_udp_ports: Vec<u16>,
    pub(super) custom_tcp_ports: Vec<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AppliedMarks {
    pub(super) lanes: bool,
    pub(super) wan_devs: Vec<String>,
    pub(super) game_prio: bool,
    pub(super) vip_ips: Vec<Ipv4Addr>,
    pub(super) custom_udp_ports: Vec<u16>,
    pub(super) custom_tcp_ports: Vec<u16>,
}

pub(super) fn extract_fastlane_selectors(
    clients: &HashMap<u32, ClientPolicy>,
    custom_ports: &HashSet<u32>,
) -> (Vec<Ipv4Addr>, Vec<u16>, Vec<u16>) {
    let mut vip_ips: Vec<Ipv4Addr> = clients
        .iter()
        .filter(|(_, pol)| pol.priority == PRIO_GAMING_VIP)
        .map(|(&ip_u32, _)| Ipv4Addr::from(ip_u32))
        .collect();
    vip_ips.sort();

    let mut udp_ports = BTreeSet::new();
    let mut tcp_ports = BTreeSet::new();
    for &packed in custom_ports {
        let proto = (packed >> 16) as u8;
        let port = (packed & 0xFFFF) as u16;
        if port == 0 {
            continue;
        }
        if proto == 17 {
            udp_ports.insert(port);
        } else if proto == 6 {
            tcp_ports.insert(port);
        }
    }
    (
        vip_ips,
        udp_ports.into_iter().collect(),
        tcp_ports.into_iter().collect(),
    )
}

fn port_set(defaults: &str, protocol: u8, custom: &[u16]) -> String {
    let mut ports = defaults.to_owned();
    for &port in custom {
        if !is_gaming_port(protocol, port) {
            ports.push_str(", ");
            ports.push_str(&port.to_string());
        }
    }
    ports
}

// Match the same flow-invariant selectors on both backends. ECM latches
// the handshake priority, so a pure TCP ACK must never select a fast lane.
fn gaming_rules(
    rules: &mut String,
    oif: &str,
    priority: &str,
    vip_ips: &[Ipv4Addr],
    custom_udp_ports: &[u16],
    custom_tcp_ports: &[u16],
) {
    let mut add = |selector: &str| {
        rules.push_str(&format!(
            "        {oif} {selector} meta priority set {priority}\n"
        ));
    };
    add("ip protocol icmp");
    add("ip dscp { ef, cs5, cs6 }");
    let udp = port_set(
        "53, 3478-3479, 5000-5500, 7000-9000, 10000-10100, 17000-18000, 20000-22100, 27000-27200",
        17,
        custom_udp_ports,
    );
    let tcp = port_set(
        "2099, 5222, 5223, 8393-8400, 10012, 14000",
        6,
        custom_tcp_ports,
    );
    add(&format!("udp dport {{ {udp} }}"));
    add(&format!("tcp dport {{ {tcp} }}"));
    if !vip_ips.is_empty() {
        let ips = vip_ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        add(&format!("ip saddr {{ {ips} }}"));
    }
}

fn render_table(
    table: &str,
    chain: &str,
    priority: &str,
    devices: &[String],
    emit: impl FnOnce(&mut String, &str),
) -> String {
    let mut rules = format!(
        "table inet {table}\ndelete table inet {table}\ntable inet {table} {{\n    comment \"campus-qos/v1\"\n    chain {chain} {{\n        type filter hook forward priority {priority}; policy accept;\n"
    );
    if !devices.is_empty() {
        let names = devices
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(", ");
        emit(&mut rules, &format!("oifname {{ {names} }}"));
    }
    rules.push_str("    }\n}\n");
    rules
}

pub(super) fn render_nft_ruleset(m: &AppliedMarks) -> String {
    render_table(
        NFT_TABLE,
        "egress_lanes",
        "mangle - 1",
        &m.wan_devs,
        |rules, oif| {
            if m.lanes {
                rules.push_str(&format!("        {oif} meta priority set 10:0\n"));
            }
            if m.game_prio {
                gaming_rules(
                    rules,
                    oif,
                    "100:0",
                    &m.vip_ips,
                    &m.custom_udp_ports,
                    &m.custom_tcp_ports,
                );
            }
        },
    )
}

/// Run after Guard (-5) and before flowtable admission (+5). Only read
/// packet mark bit 24. Priority lives in skb->priority, never in skb/ct marks.
/// The game rule runs last so it wins over live media for overlapping flows.
pub(super) fn render_hw_prio_ruleset(m: &HwPriorityMarks) -> String {
    render_table(
        HW_NFT_TABLE,
        "forward_prio",
        "filter + 2",
        &m.wan_devs,
        |rules, oif| {
            if m.live_media {
                rules.push_str(&format!(
                    "        {oif} meta mark & 0x01000000 != 0 meta priority set 0:5\n"
                ));
            }
            if m.game_prio {
                gaming_rules(
                    rules,
                    oif,
                    "0:9",
                    &m.vip_ips,
                    &m.custom_udp_ports,
                    &m.custom_tcp_ports,
                );
            }
        },
    )
}

pub(super) fn verified(rules: &str) -> bool {
    readback::verified(rules)
}

pub(super) fn apply_nft_ruleset(ruleset: &str) -> bool {
    let Some(table) = readback::table_name(ruleset) else {
        return false;
    };
    let script;
    let input = match ownership(table) {
        Ownership::Unknown => return false,
        Ownership::Ours => ruleset,
        Ownership::Absent => {
            // Exclusive create also refuses a foreign writer racing our lookup.
            let Some(body) = ruleset.splitn(3, '\n').nth(2) else {
                return false;
            };
            script = format!("create {body}");
            &script
        }
    };
    let Ok(mut child) = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let written = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(input.as_bytes()).is_ok());
    // Always reap the child, including on EPIPE. Dropping stdin delivers EOF.
    child.wait().is_ok_and(|st| st.success()) && written && verified(ruleset)
}

pub(super) fn drop_nft_table() -> bool {
    drop_table(NFT_TABLE)
}

pub(super) fn drop_hw_nft_table() -> bool {
    drop_table(HW_NFT_TABLE)
}

fn drop_table(table: &str) -> bool {
    match ownership(table) {
        Ownership::Absent => return true,
        Ownership::Unknown => return false,
        Ownership::Ours => {}
    }
    if !Command::new("nft")
        .args(["delete", "table", "inet", table])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|st| st.success())
    {
        eprintln!("[qos-core] failed to remove nft table {table}");
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_atomic_nft_lane_ruleset_with_gaming_fastlane() {
        let marks = AppliedMarks {
            lanes: true,
            wan_devs: vec!["mdm2".into(), "mdw1".into(), "wan".into()],
            game_prio: true,
            vip_ips: vec![Ipv4Addr::new(192, 168, 3, 134)],
            custom_udp_ports: vec![22000, 29999],
            custom_tcp_ports: vec![14000, 14001],
        };
        let nft = render_nft_ruleset(&marks);
        assert!(nft.contains("delete table inet campusqos_nss"));
        assert!(nft.contains("oifname { \"mdm2\", \"mdw1\", \"wan\" } meta priority set 10:0"));
        assert!(!nft.contains("tcp flags & (ack"));
        assert!(nft.contains("ip dscp { ef, cs5, cs6 } meta priority set 100:0"));
        // 22000 overlaps 20000-22100 and 14000 is already built-in; both must be deduplicated
        assert!(!nft.contains(", 22000"));
        assert!(nft.contains(", 29999"));
        assert_eq!(nft.matches("14000").count(), 1);
        assert!(nft.contains(", 14001"));
        assert!(nft.contains("ip saddr { 192.168.3.134 } meta priority set 100:0"));
    }

    #[test]
    fn renders_hw_ppe_priority_ruleset_before_flowtable_admission() {
        let marks = HwPriorityMarks {
            wan_devs: vec!["mdw1".into(), "wan".into()],
            game_prio: true,
            live_media: true,
            vip_ips: vec![Ipv4Addr::new(192, 168, 100, 50)],
            custom_udp_ports: vec![22000, 31000],
            custom_tcp_ports: vec![14000, 14002],
        };
        let nft = render_hw_prio_ruleset(&marks);
        assert!(nft.contains("table inet campusqos_hw"));
        assert!(nft.contains("priority filter + 2;"));
        let pos_media = nft
            .find("meta mark & 0x01000000 != 0 meta priority set 0:5")
            .unwrap();
        let pos_game = nft.find("meta priority set 0:9").unwrap();
        assert!(pos_media < pos_game);
        assert!(!nft.contains("mark set"));
        assert!(!nft.contains("ct mark"));
        assert!(!nft.contains("tcp flags & (ack"));
        assert!(!nft.contains(", 22000"));
        assert!(nft.contains(", 31000"));
        assert_eq!(nft.matches("14000").count(), 1);
        assert!(nft.contains(", 14002"));
    }
}

#[cfg(test)]
mod kernel {
    use super::*;

    fn command(cmd: &str, args: &[&str]) -> String {
        let out = Command::new(cmd).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    #[ignore = "requires disposable network and mount namespaces"]
    fn live_lane_drift() {
        assert_ne!(
            std::fs::read_link("/proc/1/ns/net").unwrap(),
            std::fs::read_link("/proc/self/ns/net").unwrap()
        );
        command("ip", &["link", "add", "wan", "type", "dummy"]);
        command(
            "tc",
            &[
                "qdisc", "add", "dev", "wan", "root", "handle", "1:", "tbf", "rate", "20mbit",
                "burst", "32kb", "limit", "64kb",
            ],
        );
        let tbf = || command("tc", &["-d", "qdisc", "show", "dev", "wan"]);
        let before = tbf();
        let marks = HwPriorityMarks {
            wan_devs: vec!["wan".into(), "mdw1".into()],
            game_prio: true,
            live_media: true,
            vip_ips: vec![Ipv4Addr::new(192, 0, 2, 1)],
            custom_udp_ports: vec![3001],
            custom_tcp_ports: vec![3002],
        };
        let rules = render_hw_prio_ruleset(&marks);
        assert!(apply_nft_ruleset(&rules));
        assert!(verified(&rules));
        command("nft", &["delete", "table", "inet", HW_NFT_TABLE]);
        assert!(!verified(&rules));
        assert_eq!(before, tbf());
        assert!(apply_nft_ruleset(&rules));
        let mut lines: Vec<_> = rules.lines().collect();
        lines.swap(6, 7);
        let reordered = lines.join("\n") + "\n";
        assert!(apply_nft_ruleset(&reordered));
        assert!(!verified(&rules));
        assert_eq!(before, tbf());
        assert!(drop_hw_nft_table());
        use crate::nss_qdisc::{Graph, HwOffloadBackend, NssQdiscManager};
        let mut manager = NssQdiscManager::new();
        let graph = Graph::read(&["wan".to_string()]).unwrap();
        let policy = crate::policy::LoadedPolicy::default();
        let install = |m: &mut NssQdiscManager| {
            m.ppe.sync(
                &policy,
                HwOffloadBackend::MtkPpe,
                &graph,
                std::time::Duration::ZERO,
                &mut m.schedule,
            )
        };
        manager.bind_media(Some("members-a".into()), u64::MAX, 1);
        assert_eq!(install(&mut manager), Ok(false));
        let initial = manager.snapshot();
        assert!(initial.hw_prio_active);
        manager.bind_media(Some("members-a".into()), u64::MAX, 2);
        assert_eq!(install(&mut manager), Ok(false));
        assert_eq!(manager.snapshot().lane_epoch, initial.lane_epoch);
        manager.bind_media(Some("members-b".into()), u64::MAX, 3);
        assert!(manager.snapshot().lane_epoch > initial.lane_epoch);
        manager.bind_media(None, 0, 4);
        assert!(!manager.snapshot().hw_prio_active);
        manager.bind_media(Some("members-b".into()), u64::MAX, 5);
        command("nft", &["delete", "table", "inet", HW_NFT_TABLE]);
        assert!(!manager.ppe.check_marks() && !manager.snapshot().hw_prio_active);
        assert_eq!(install(&mut manager), Ok(false));
        assert!(manager.snapshot().hw_prio_active);
        manager.ppe.teardown().unwrap();
        assert_eq!(before, tbf());
        command("nft", &["add", "table", "inet", HW_NFT_TABLE]);
        assert!(!apply_nft_ruleset(&rules));
        assert!(!drop_hw_nft_table());
        command("nft", &["list", "table", "inet", HW_NFT_TABLE]);
        let nss = render_nft_ruleset(&AppliedMarks {
            lanes: true,
            wan_devs: vec!["wan".into()],
            game_prio: true,
            vip_ips: vec![],
            custom_udp_ports: vec![],
            custom_tcp_ports: vec![],
        });
        assert!(apply_nft_ruleset(&nss));
        assert!(verified(&nss));
        assert_eq!(before, tbf());
        println!("one read detects deletion and priority reorder, foreign name preserved, NSS verified, unchanged {before}");
    }
}
