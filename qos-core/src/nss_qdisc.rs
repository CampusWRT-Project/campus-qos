use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use qos_common::{is_gaming_port, ClientPolicy, PRIO_GAMING_VIP};

use crate::policy::LoadedPolicy;

/// Qualcomm NSS hardware QoS (`qca-nss-qdisc`) egress shaper + gaming fast-lane backend.
///
/// When Qualcomm NSS/ECM (`ecm.ko`) is actively accelerating forwarded flows, packets bypass
/// Linux's `br-lan` eBPF TCX hook after the initial handshake. This backend bridges the gap:
/// - Automatically detects live `/sys/module/ecm` + `/sys/module/qca_nss_qdisc` (pure no-op on
///   x86, MediaTek, Rockchip, or when CampusGuard strict mode stops ECM).
/// - Discovers active WAN devices (from `mwan_stats.json` or `/proc/net/route`) and walks
///   sysfs `lower_*` links to detect DSA `tag_8021q` conduits (e.g. `eth0` on IPQ5018) vs
///   direct EDMA physical WAN ports (e.g. IPQ807x/IPQ60xx).
/// - Builds a verified `nssprio` + `nsstbl` + `nssfq_codel` (+ 64-pkt `nsspfifo` gaming fast
///   lane) firmware tree (`accel_mode 0`), always installing `set_default` first and rolling
///   back to unshaped immediately if tc readback disagrees (never black-holes a port).
/// - Installs atomic nftables `table inet campusqos_nss` (`priority mangle - 1`) rules to
///   steer WAN egress flows via `meta priority set 10:0` (shaped) and `100:0` (gaming/VIP
///   fast lane), which ECM copies into NSS `flow_qos_tag` (low nibble `0` for `ath11k` TID safety).
/// - Respects external SQM (yields cleanly if a foreign `nss*` qdisc already exists on `phys_dev`).

const SYNC_POLL_INTERVAL: Duration = Duration::from_secs(5);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);
const NFT_TABLE: &str = "campusqos_nss";
const NSS_LIMIT_MIN: u32 = 200;
const NSS_LIMIT_CAP: u32 = 2048;
const FASTLANE_LIMIT: u32 = 64;
const MAX_BURST_BYTES: u32 = 131_072;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NssQdiscSnapshot {
    pub ecm_active: bool,
    pub qdisc_capable: bool,
    pub qdisc_active: bool,
    pub shaper_dev: String,
    pub lanes: bool,
    pub ul_kbit: u64,
    pub fastlane: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NssTreeParams {
    rate_kbit: u64,
    mtu: u32,
    burst: u32,
    limit: u32,
    quantum: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AppliedTree {
    phys_dev: String,
    lanes: bool,
    ul_kbit: u64,
    game_prio: bool,
    burst_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AppliedMarks {
    lanes: bool,
    wan_devs: Vec<String>,
    game_prio: bool,
    vip_ips: Vec<Ipv4Addr>,
    custom_udp_ports: Vec<u16>,
    custom_tcp_ports: Vec<u16>,
}

pub struct NssQdiscManager {
    last_check: Option<Instant>,
    backoff_until: Option<Instant>,
    applied_tree: Option<AppliedTree>,
    applied_marks: Option<AppliedMarks>,
    yielded_external_dev: Option<String>,
    wan_leaf_devs: Vec<String>,
    snapshot: NssQdiscSnapshot,
}

impl NssQdiscManager {
    pub fn new() -> Self {
        Self {
            last_check: None,
            backoff_until: None,
            applied_tree: None,
            applied_marks: None,
            yielded_external_dev: None,
            wan_leaf_devs: Vec::new(),
            snapshot: NssQdiscSnapshot::default(),
        }
    }

    pub fn snapshot(&self) -> &NssQdiscSnapshot {
        &self.snapshot
    }

    /// Reads aggregate `(dev_sig, rx_bytes, tx_bytes, rx_pkts, tx_pkts)` across the active leaf
    /// WAN devices (e.g. `mdw1`, `mdm2`) from kernel sysfs counters, which include NSS/ECM
    /// hardware-accelerated bytes pushed back via `pcpu_stats`. `dev_sig` fingerprints the
    /// active device set so adding/removing a line resets delta tracking without a false spike.
    pub fn read_wan_traffic_totals(&self) -> Option<(u64, u64, u64, u64, u64)> {
        if !self.snapshot.ecm_active || self.wan_leaf_devs.is_empty() {
            return None;
        }
        let mut dev_sig: u64 = 0xcbf29ce484222325;
        let mut rx_b = 0u64;
        let mut tx_b = 0u64;
        let mut rx_p = 0u64;
        let mut tx_p = 0u64;
        let mut any = false;
        for dev in &self.wan_leaf_devs {
            for b in dev.as_bytes() {
                dev_sig ^= *b as u64;
                dev_sig = dev_sig.wrapping_mul(0x100000001b3);
            }
            dev_sig ^= 0xff;
            dev_sig = dev_sig.wrapping_mul(0x100000001b3);

            let base = format!("/sys/class/net/{dev}/statistics");
            let rb = read_sysfs_u64(&format!("{base}/rx_bytes"));
            let tb = read_sysfs_u64(&format!("{base}/tx_bytes"));
            let rp = read_sysfs_u64(&format!("{base}/rx_packets"));
            let tp = read_sysfs_u64(&format!("{base}/tx_packets"));
            if rb.is_some() || tb.is_some() {
                any = true;
                rx_b = rx_b.saturating_add(rb.unwrap_or(0));
                tx_b = tx_b.saturating_add(tb.unwrap_or(0));
                rx_p = rx_p.saturating_add(rp.unwrap_or(0));
                tx_p = tx_p.saturating_add(tp.unwrap_or(0));
            }
        }
        if any {
            Some((dev_sig, rx_b, tx_b, rx_p, tx_p))
        } else {
            None
        }
    }

    /// Periodic non-blocking convergence hook (rate-limited to once every 5s unless `force`).
    pub fn sync(&mut self, policy: &LoadedPolicy, force: bool) {
        let now = Instant::now();
        if !force {
            if let Some(last) = self.last_check {
                if now.saturating_duration_since(last) < SYNC_POLL_INTERVAL {
                    return;
                }
            }
        }
        self.last_check = Some(now);

        let ecm_active = is_ecm_loaded();
        let qdisc_capable = ecm_active && is_nss_qdisc_loaded();
        self.snapshot.ecm_active = ecm_active;
        self.snapshot.qdisc_capable = qdisc_capable;

        let wan_devs = if ecm_active {
            discover_wan_devs(&policy.mwan_sync.stats_path)
        } else {
            Vec::new()
        };
        self.wan_leaf_devs = wan_devs.clone();

        let ul_bps = policy.global.ul_rate_bps;
        let want_active = policy.nss_qdisc_enabled
            && policy.global.enabled != 0
            && qdisc_capable
            && ul_bps > 0;

        if !want_active {
            if self.applied_tree.is_some() || self.applied_marks.is_some() {
                self.teardown();
            }
            self.snapshot.qdisc_active = false;
            self.snapshot.shaper_dev.clear();
            self.snapshot.lanes = false;
            self.snapshot.ul_kbit = 0;
            self.snapshot.fastlane = false;
            return;
        }

        if let Some(until) = self.backoff_until {
            if now < until && !force {
                return;
            }
            self.backoff_until = None;
        }

        if wan_devs.is_empty() {
            return;
        }
        let Some((phys_dev, lanes)) = resolve_shaping_point(&wan_devs) else {
            // Multiple independent non-DSA physical WANs without a shared conduit:
            // leave unshaped rather than shaping only one port asymmetrically.
            if self.applied_tree.is_some() || self.applied_marks.is_some() {
                self.teardown();
            }
            return;
        };

        // Never clobber an external sqm-scripts-nss qdisc installed by the user.
        if self.applied_tree.is_none() && has_foreign_nss_qdisc(&phys_dev) {
            if self.yielded_external_dev.as_deref() != Some(phys_dev.as_str()) {
                eprintln!(
                    "[qos-core] nss-qdisc: detected existing external NSS qdisc on {phys_dev}; yielding"
                );
                self.yielded_external_dev = Some(phys_dev);
            }
            self.snapshot.qdisc_active = false;
            return;
        }
        self.yielded_external_dev = None;

        let ul_kbit = bps_to_kbit(ul_bps);
        let game_prio = policy.global.game_prio_enabled != 0;
        let burst_ms = (policy.global.burst_horizon_ns / 1_000_000).clamp(5, 200);

        let want_tree = AppliedTree {
            phys_dev: phys_dev.clone(),
            lanes,
            ul_kbit,
            game_prio,
            burst_ms,
        };

        let mut tree_rebuilt = false;
        if self.applied_tree.as_ref() != Some(&want_tree) {
            // If switching devices or rebuilding an active tree, clear marks & ECM tags first
            // so no active hardware flow points at a deleted qdisc node.
            if self.applied_marks.is_some() {
                drop_nft_table();
                defunct_ecm_all();
                self.applied_marks = None;
            }
            if let Some(ref prev) = self.applied_tree {
                if prev.phys_dev != phys_dev {
                    let _ = run_tc(&["qdisc", "del", "dev", &prev.phys_dev, "root"]);
                }
            }

            let base_mtu = read_iface_mtu(wan_devs.first().map(|s| s.as_str()).unwrap_or(&phys_dev));
            let params = calc_nss_params(ul_kbit, base_mtu, burst_ms);
            let plan = build_tc_plan(&phys_dev, lanes, game_prio, &params);

            if !apply_and_verify_tc_plan(&phys_dev, &plan) {
                eprintln!(
                    "[qos-core] nss-qdisc: failed to install verified NSS qdisc tree on {phys_dev} (rolled back cleanly; retrying in {}s)",
                    FAILURE_BACKOFF.as_secs()
                );
                self.applied_tree = None;
                self.applied_marks = None;
                self.backoff_until = Some(now + FAILURE_BACKOFF);
                self.snapshot.qdisc_active = false;
                return;
            }

            eprintln!(
                "[qos-core] nss-qdisc: installed hardware shaper on {phys_dev} (lanes={lanes}, ul={ul_kbit}kbit, burst={}B, limit={}p, fastlane={game_prio})",
                params.burst, params.limit
            );
            self.applied_tree = Some(want_tree);
            tree_rebuilt = true;
        }

        let (vip_ips, custom_udp_ports, custom_tcp_ports) =
            extract_fastlane_selectors(&policy.clients, &policy.custom_ports);
        let want_marks = AppliedMarks {
            lanes,
            wan_devs: expand_wan_dev_hierarchy(&wan_devs),
            game_prio,
            vip_ips,
            custom_udp_ports,
            custom_tcp_ports,
        };

        if tree_rebuilt || self.applied_marks.as_ref() != Some(&want_marks) {
            let need_nft = want_marks.lanes || want_marks.game_prio;
            if need_nft {
                let ruleset = render_nft_ruleset(&want_marks);
                if apply_nft_ruleset(&ruleset) {
                    if tree_rebuilt {
                        // Evict pre-existing un-tagged ECM flows so ongoing uploads pick up
                        // the new 10:0 / 100:0 hardware qos_tag immediately.
                        defunct_ecm_all();
                    }
                    self.applied_marks = Some(want_marks);
                } else {
                    eprintln!(
                        "[qos-core] nss-qdisc: failed to apply nft lane marks; rolling back shaper on {phys_dev}"
                    );
                    self.teardown();
                    self.backoff_until = Some(now + FAILURE_BACKOFF);
                    return;
                }
            } else {
                drop_nft_table();
                self.applied_marks = Some(want_marks);
            }
        }

        self.snapshot = NssQdiscSnapshot {
            ecm_active: true,
            qdisc_capable: true,
            qdisc_active: true,
            shaper_dev: phys_dev,
            lanes,
            ul_kbit,
            fastlane: game_prio,
        };
    }

    /// Safe teardown order: drop nft lane marks -> evict ECM qos_tag flows -> delete root qdisc.
    pub fn teardown(&mut self) {
        if self.applied_marks.is_some() {
            drop_nft_table();
            self.applied_marks = None;
        }
        if let Some(prev) = self.applied_tree.take() {
            defunct_ecm_all();
            let _ = run_tc(&["qdisc", "del", "dev", &prev.phys_dev, "root"]);
            eprintln!(
                "[qos-core] nss-qdisc: removed hardware shaper on {} and restored default qdisc",
                prev.phys_dev
            );
        }
        self.snapshot.qdisc_active = false;
        self.snapshot.shaper_dev.clear();
        self.snapshot.lanes = false;
        self.snapshot.ul_kbit = 0;
        self.snapshot.fastlane = false;
    }
}

impl Drop for NssQdiscManager {
    fn drop(&mut self) {
        self.teardown();
    }
}

fn is_ecm_loaded() -> bool {
    Path::new("/sys/module/ecm").exists()
}

fn is_nss_qdisc_loaded() -> bool {
    Path::new("/sys/module/qca_nss_qdisc").exists()
}

fn defunct_ecm_all() {
    let p = Path::new("/sys/kernel/debug/ecm/ecm_db/defunct_all");
    if p.exists() {
        let _ = fs::write(p, b"1\n");
    }
}

fn bps_to_kbit(bps: u64) -> u64 {
    bps.saturating_mul(8).saturating_div(1000).max(1000)
}

fn read_iface_mtu(dev: &str) -> u32 {
    fs::read_to_string(format!("/sys/class/net/{dev}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&m| (576..=9000).contains(&m))
        .unwrap_or(1500)
}

fn read_sysfs_u64(path: &str) -> Option<u64> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// Computes firmware-safe `nsstbl` + `nssfq_codel` parameters matching `nss-edma.qos` invariants.
fn calc_nss_params(rate_kbit: u64, base_mtu: u32, burst_ms: u64) -> NssTreeParams {
    let eff_mtu = base_mtu.saturating_add(22).clamp(600, 9022);
    // Whole-MTU burst covering `burst_ms` (min 2 MTUs, capped at 128 KB).
    let raw_burst = rate_kbit
        .saturating_mul(burst_ms.clamp(5, 200))
        .saturating_div(8);
    let min_burst = (eff_mtu as u64).saturating_mul(2);
    let clamped = raw_burst.clamp(min_burst, MAX_BURST_BYTES as u64);
    let mtu64 = eff_mtu as u64;
    let burst = (((clamped + mtu64 / 2) / mtu64).max(2) * mtu64).min(MAX_BURST_BYTES as u64) as u32;

    // 100ms flight-window packet limit clamped to [200, 2048] to protect NSS pbuf pool.
    let limit = (rate_kbit
        .saturating_mul(125)
        .saturating_mul(100)
        .saturating_div(1000)
        .saturating_div(mtu64))
    .clamp(NSS_LIMIT_MIN as u64, NSS_LIMIT_CAP as u64) as u32;

    // Fifth-MTU quantum below 100 Mbps keeps DRR rounds short and fair.
    let quantum = if rate_kbit < 100_000 {
        (eff_mtu / 5) + 1
    } else {
        eff_mtu
    };

    NssTreeParams {
        rate_kbit,
        mtu: eff_mtu,
        burst,
        limit,
        quantum,
    }
}

/// Builds the ordered `tc qdisc add` command list.
/// Invariant: the `set_default` leaf is ALWAYS added immediately after root so no traffic is
/// ever dropped during tree construction.
fn build_tc_plan(
    phys_dev: &str,
    lanes: bool,
    game_prio: bool,
    p: &NssTreeParams,
) -> Vec<Vec<String>> {
    let rate_arg = format!("{}kbit", p.rate_kbit);
    let burst_arg = p.burst.to_string();
    let mtu_arg = p.mtu.to_string();
    let limit_arg = p.limit.to_string();
    let quantum_arg = p.quantum.to_string();
    let cap_arg = NSS_LIMIT_CAP.to_string();
    let fast_arg = FASTLANE_LIMIT.to_string();

    let mut cmds: Vec<Vec<String>> = Vec::with_capacity(6);
    if lanes {
        cmds.push(vec![
            "qdisc", "add", "dev", phys_dev, "handle", "1:", "root", "nssprio", "bands", "2",
            "accel_mode", "0",
        ]
        .into_iter()
        .map(String::from)
        .collect());
        cmds.push(vec![
            "qdisc", "add", "dev", phys_dev, "handle", "20:", "parent", "1:2", "nsspfifo",
            "limit", &cap_arg, "set_default", "accel_mode", "0",
        ]
        .into_iter()
        .map(String::from)
        .collect());
        cmds.push(vec![
            "qdisc", "add", "dev", phys_dev, "handle", "3:", "parent", "1:1", "nsstbl", "rate",
            &rate_arg, "burst", &burst_arg, "mtu", &mtu_arg, "accel_mode", "0",
        ]
        .into_iter()
        .map(String::from)
        .collect());
        let leaf_parent = if game_prio {
            cmds.push(vec![
                "qdisc", "add", "dev", phys_dev, "handle", "2:", "parent", "3:", "nssprio",
                "bands", "2", "accel_mode", "0",
            ]
            .into_iter()
            .map(String::from)
            .collect());
            "2:2"
        } else {
            "3:"
        };
        cmds.push(vec![
            "qdisc", "add", "dev", phys_dev, "handle", "10:", "parent", leaf_parent,
            "nssfq_codel", "limit", &limit_arg, "target", "5ms", "interval", "100ms", "quantum",
            &quantum_arg, "flows", "1024", "accel_mode", "0",
        ]
        .into_iter()
        .map(String::from)
        .collect());
        if game_prio {
            cmds.push(vec![
                "qdisc", "add", "dev", phys_dev, "handle", "100:", "parent", "2:1", "nsspfifo",
                "limit", &fast_arg, "accel_mode", "0",
            ]
            .into_iter()
            .map(String::from)
            .collect());
        }
    } else {
        cmds.push(vec![
            "qdisc", "add", "dev", phys_dev, "handle", "1:", "root", "nsstbl", "rate", &rate_arg,
            "burst", &burst_arg, "mtu", &mtu_arg, "accel_mode", "0",
        ]
        .into_iter()
        .map(String::from)
        .collect());
        let leaf_parent = if game_prio {
            cmds.push(vec![
                "qdisc", "add", "dev", phys_dev, "handle", "2:", "parent", "1:", "nssprio",
                "bands", "2", "accel_mode", "0",
            ]
            .into_iter()
            .map(String::from)
            .collect());
            "2:2"
        } else {
            "1:"
        };
        cmds.push(vec![
            "qdisc", "add", "dev", phys_dev, "handle", "10:", "parent", leaf_parent,
            "nssfq_codel", "limit", &limit_arg, "target", "5ms", "interval", "100ms", "quantum",
            &quantum_arg, "flows", "1024", "set_default", "accel_mode", "0",
        ]
        .into_iter()
        .map(String::from)
        .collect());
        if game_prio {
            cmds.push(vec![
                "qdisc", "add", "dev", phys_dev, "handle", "100:", "parent", "2:1", "nsspfifo",
                "limit", &fast_arg, "accel_mode", "0",
            ]
            .into_iter()
            .map(String::from)
            .collect());
        }
    }
    cmds
}

fn run_tc(args: &[&str]) -> bool {
    Command::new("tc")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn tc_show_qdisc(dev: &str) -> String {
    Command::new("tc")
        .args(["qdisc", "show", "dev", dev])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn has_foreign_nss_qdisc(dev: &str) -> bool {
    let out = tc_show_qdisc(dev);
    out.contains("qdisc nss")
}

fn apply_and_verify_tc_plan(phys_dev: &str, plan: &[Vec<String>]) -> bool {
    let _ = run_tc(&["qdisc", "del", "dev", phys_dev, "root"]);
    for cmd in plan {
        let refs: Vec<&str> = cmd.iter().map(|s| s.as_str()).collect();
        if !run_tc(&refs) {
            let _ = run_tc(&["qdisc", "del", "dev", phys_dev, "root"]);
            return false;
        }
    }
    let readback = tc_show_qdisc(phys_dev);
    if !readback.contains("nssfq_codel") || !readback.contains("set_default") {
        let _ = run_tc(&["qdisc", "del", "dev", phys_dev, "root"]);
        return false;
    }
    true
}

fn extract_fastlane_selectors(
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

fn render_nft_ruleset(m: &AppliedMarks) -> String {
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

fn apply_nft_ruleset(ruleset: &str) -> bool {
    let Ok(mut child) = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(ruleset.as_bytes()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
    }
    child.wait().map(|st| st.success()).unwrap_or(false)
}

fn drop_nft_table() {
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", NFT_TABLE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn is_valid_dev_token(dev: &str) -> bool {
    !dev.is_empty()
        && dev.len() <= 15
        && !dev.contains('/')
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
        if cols.len() < 4 || cols[1] != "00000000" {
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

fn discover_wan_devs(mwan_stats_path: &Path) -> Vec<String> {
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
fn expand_wan_dev_hierarchy(wan_devs: &[String]) -> Vec<String> {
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
fn resolve_shaping_point(wan_devs: &[String]) -> Option<(String, bool)> {
    let mut dsa_conduits = BTreeSet::new();
    let mut leaf_devs = BTreeSet::new();

    for wan in wan_devs {
        let mut cur = vec![wan.clone()];
        let mut found_conduit = false;
        let mut lowest = wan.clone();
        for _ in 0..4 {
            let mut next = Vec::new();
            for d in cur {
                let lowers = sysfs_lowers(&d);
                if lowers.is_empty() {
                    lowest = d;
                    continue;
                }
                for l in lowers {
                    if Path::new(&format!("/sys/class/net/{l}/dsa/tagging")).exists() {
                        dsa_conduits.insert(l);
                        found_conduit = true;
                    } else {
                        next.push(l);
                    }
                }
            }
            if found_conduit || next.is_empty() {
                break;
            }
            cur = next;
        }
        if !found_conduit {
            leaf_devs.insert(lowest);
        }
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
    fn calculates_safe_nss_shaper_parameters() {
        let p30 = calc_nss_params(30_000, 1500, 20);
        assert_eq!(p30.mtu, 1522);
        assert!(p30.burst >= p30.mtu * 2);
        assert_eq!(p30.burst % p30.mtu, 0);
        assert_eq!(p30.limit, 246); // 30000*125*100/1000/1522 = 246
        assert_eq!(p30.quantum, (1522 / 5) + 1);

        let p200 = calc_nss_params(200_000, 1500, 20);
        assert_eq!(p200.quantum, 1522);
        assert!(p200.limit >= NSS_LIMIT_MIN && p200.limit <= NSS_LIMIT_CAP);
    }

    #[test]
    fn builds_dsa_lanes_plan_with_default_leaf_before_shaper() {
        let p = calc_nss_params(30_000, 1500, 20);
        let plan = build_tc_plan("eth0", true, true, &p);
        assert_eq!(plan.len(), 6);
        assert!(plan[0].contains(&"nssprio".to_string()));
        // Critical invariant: default unshaped LAN band (20: set_default) is installed BEFORE nsstbl
        assert!(plan[1].contains(&"20:".to_string()));
        assert!(plan[1].contains(&"set_default".to_string()));
        assert!(plan[2].contains(&"nsstbl".to_string()));
        assert!(plan[4].contains(&"nssfq_codel".to_string()));
        assert!(plan[5].contains(&"100:".to_string()));

        let direct = build_tc_plan("wan", false, false, &p);
        assert_eq!(direct.len(), 2);
        assert!(direct[0].contains(&"nsstbl".to_string()));
        assert!(direct[1].contains(&"set_default".to_string()));
    }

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
