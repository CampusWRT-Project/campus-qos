use qos_common::{is_gaming_port, ClientPolicy, PRIO_GAMING_VIP};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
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

pub(super) fn render_nft_ruleset(m: &AppliedMarks) -> String {
    let mut s = String::with_capacity(1024);
    let _ = writeln!(s, "table inet {NFT_TABLE}");
    let _ = writeln!(s, "delete table inet {NFT_TABLE}");
    let _ = writeln!(s, "table inet {NFT_TABLE} {{");
    let _ = writeln!(s, "    chain egress_lanes {{");
    let _ = writeln!(
        s,
        "        type filter hook forward priority mangle - 1; policy accept;"
    );

    let oif_set: String = m
        .wan_devs
        .iter()
        .map(|d| format!("\"{d}\""))
        .collect::<Vec<_>>()
        .join(", ");

    if !oif_set.is_empty() {
        if m.lanes {
            let _ = writeln!(s, "        oifname {{ {oif_set} }} meta priority set 10:0");
        }
        if m.game_prio {
            // Fast-lane (100:0, low nibble 0 for ath11k TID safety): strictly flow-invariant
            // selectors (ICMP, DSCP EF/CS5/CS6, real-time game/DNS/VoIP ports, VIP clients).
            // NOTE: Never match pure TCP ACKs here — ECM latches skb->priority on the 3-way
            // handshake ACK into flow_qos_tag, which would misclassify bulk TCP uploads into
            // the 100:0 gaming fast lane. nssfq_codel's sparse-flow DRR already prioritizes
            // download ACK streams ahead of bulk upload flows safely.
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} ip protocol icmp meta priority set 100:0"
            );
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} ip dscp {{ ef, cs5, cs6 }} meta priority set 100:0"
            );
            let mut udp_expr = String::from(
                "53, 3478-3479, 5000-5500, 7000-9000, 10000-10100, 17000-18000, 20000-22100, 27000-27200",
            );
            for &p in &m.custom_udp_ports {
                if !is_gaming_port(17, p) {
                    let _ = write!(udp_expr, ", {p}");
                }
            }
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} udp dport {{ {udp_expr} }} meta priority set 100:0"
            );
            let mut tcp_expr = String::from("2099, 5222, 5223, 8393-8400, 10012, 14000");
            for &p in &m.custom_tcp_ports {
                if !is_gaming_port(6, p) {
                    let _ = write!(tcp_expr, ", {p}");
                }
            }
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} tcp dport {{ {tcp_expr} }} meta priority set 100:0"
            );
            if !m.vip_ips.is_empty() {
                let ip_set: String = m
                    .vip_ips
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(
                    s,
                    "        oifname {{ {oif_set} }} ip saddr {{ {ip_set} }} meta priority set 100:0"
                );
            }
        }
    }

    let _ = writeln!(s, "    }}");
    let _ = writeln!(s, "}}");
    s
}

/// Renders `table inet campusqos_hw` at `forward priority filter + 2` (after CampusGuard
/// `forward_guard` at `filter - 5` and before `forward_offload` at `filter + 5`) so
/// `qca_ppe_flow_offload` and `mtk_ppe_offload` carry `FLOW_ACTION_PRIORITY` into HW queues.
pub(super) fn render_hw_prio_ruleset(m: &HwPriorityMarks) -> String {
    let mut s = String::with_capacity(1024);
    let _ = writeln!(s, "table inet {HW_NFT_TABLE}");
    let _ = writeln!(s, "delete table inet {HW_NFT_TABLE}");
    let _ = writeln!(s, "table inet {HW_NFT_TABLE} {{");
    let _ = writeln!(s, "    chain forward_prio {{");
    let _ = writeln!(
        s,
        "        type filter hook forward priority filter + 2; policy accept;"
    );

    let oif_set: String = m
        .wan_devs
        .iter()
        .map(|d| format!("\"{d}\""))
        .collect::<Vec<_>>()
        .join(", ");

    if !oif_set.is_empty() {
        // Middle strict band (0:5) for CampusGuard-marked live/media CDN flows.
        if m.live_media {
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} meta mark & 0x01000000 != 0 meta priority set 0:5"
            );
        }
        // Top strict band (0:9, <= PPE_QOS_MAX_PRI=11) for flow-invariant gaming/VIP selectors.
        if m.game_prio {
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} ip protocol icmp meta priority set 0:9"
            );
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} ip dscp {{ ef, cs5, cs6 }} meta priority set 0:9"
            );
            let mut udp_expr = String::from(
                "53, 3478-3479, 5000-5500, 7000-9000, 10000-10100, 17000-18000, 20000-22100, 27000-27200",
            );
            for &p in &m.custom_udp_ports {
                if !is_gaming_port(17, p) {
                    let _ = write!(udp_expr, ", {p}");
                }
            }
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} udp dport {{ {udp_expr} }} meta priority set 0:9"
            );
            let mut tcp_expr = String::from("2099, 5222, 5223, 8393-8400, 10012, 14000");
            for &p in &m.custom_tcp_ports {
                if !is_gaming_port(6, p) {
                    let _ = write!(tcp_expr, ", {p}");
                }
            }
            let _ = writeln!(
                s,
                "        oifname {{ {oif_set} }} tcp dport {{ {tcp_expr} }} meta priority set 0:9"
            );
            if !m.vip_ips.is_empty() {
                let ip_set: String = m
                    .vip_ips
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(
                    s,
                    "        oifname {{ {oif_set} }} ip saddr {{ {ip_set} }} meta priority set 0:9"
                );
            }
        }
    }

    let _ = writeln!(s, "    }}");
    let _ = writeln!(s, "}}");
    s
}

pub(super) fn apply_nft_ruleset(ruleset: &str) -> bool {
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
        .is_some_and(|mut stdin| stdin.write_all(ruleset.as_bytes()).is_ok());
    // Always reap the child, including on EPIPE. Dropping stdin delivers EOF.
    child.wait().is_ok_and(|st| st.success()) && written
}

pub(super) fn drop_nft_table() -> bool {
    drop_table(NFT_TABLE)
}

pub(super) fn drop_hw_nft_table() -> bool {
    drop_table(HW_NFT_TABLE)
}

fn drop_table(table: &str) -> bool {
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
