//! Closed-loop adaptive kernel dataplane tuner.
//!
//! Dynamically discovers online CPU topology, total RAM, physical NIC queue counts,
//! and live `/proc/interrupts` + `/proc/stat` telemetry, then adapts:
//! - RAM-scaled TCP/socket/conntrack sysctls + BBR + fq_codel
//! - Topology- and load-aware network IRQ affinity balancing across arbitrary N cores
//! - Hardware-queue- and PPS-aware RPS/RFS/XPS steering (skips RPS when HW RSS >= N)
//! - Load- and gaming-aware NAPI polling budget (`low_latency` <-> `high_throughput`)
//!
//! All `/proc` and `/sys` writes are best-effort so non-root/container/test runs stay clean.

mod system;
mod topology;
mod window;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    Complete,
    Partial,
}

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use system::{
    clear_virtual_iface_rps, detect_nss_offload, detect_online_cpus, detect_ram_mb, discover_nics,
    read_to_string_opt, write_sysctl, write_sysctl_min_u32, write_sysfs,
};
use topology::{
    choose_irq_migration, compute_cpu_loads, format_cpumask, interrupt_cpus, parse_proc_interrupts,
    parse_proc_stat, plan_initial_irqs, CpuTimes, NicInfo, NicKind,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GameActivity {
    Active,
    Idle,
}

const POLL_INTERVAL: Duration = Duration::from_secs(5);
const TOPO_RESCAN_INTERVAL: Duration = Duration::from_secs(30);
const IRQ_MIGRATE_COOLDOWN: Duration = Duration::from_secs(15);
const BUDGET_DOWNGRADE_DWELL: Duration = Duration::from_secs(10);
const RPS_IDLE_DWELL: Duration = Duration::from_secs(30);

const HIGH_TP_ENTER_PPS: u64 = 12_000;
const HIGH_TP_EXIT_PPS: u64 = 4_000;
const HIGH_TP_ENTER_SI_PCT: f64 = 50.0;
const HIGH_TP_EXIT_SI_PCT: f64 = 25.0;

const RPS_ENTER_PPS: u64 = 2_000;
const RPS_EXIT_PPS: u64 = 400;
const RPS_ENTER_SI_PCT: f64 = 35.0;
const RPS_EXIT_SI_PCT: f64 = 15.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetProfile {
    LowLatency,
    HighThroughput,
}

impl BudgetProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetProfile::LowLatency => "low_latency",
            BudgetProfile::HighThroughput => "high_throughput",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysctlProfile {
    pub tcp_wmem: &'static str,
    pub netdev_max_backlog: u32,
    pub somaxconn: u32,
    pub rps_sock_flow_entries: u32,
}

#[derive(Clone, Debug)]
pub struct TunerSnapshot {
    pub cpus: usize,
    pub ram_mb: u64,
    pub nss_active: bool,
    pub eth_nics: usize,
    pub wifi_nics: usize,
    pub profile: &'static str,
    pub netdev_budget: u32,
    pub netdev_budget_usecs: u32,
    pub rps_active: bool,
    pub cpu_valid: bool,
    pub packets: Option<[u64; 3]>,
    pub max_cpu_pct: f64,
    pub max_softirq_pct: f64,
    pub irq_migrations: u64,
}

pub struct AdaptiveTuner {
    cpus: Vec<usize>,
    ram_mb: u64,
    nss_active: bool,
    sysctl_profile: SysctlProfile,
    nics: Vec<NicInfo>,
    irq_cpu_map: HashMap<u32, usize>,
    irq_kind_cpu: HashMap<NicKind, usize>,
    unmovable_irqs: HashSet<u32>,
    locked_irqs: HashSet<u32>,
    prev_cpu_times: HashMap<usize, CpuTimes>,
    prev_irq_counts: HashMap<u32, Vec<u64>>,
    prev_poll_at: Option<Instant>,
    window: window::Window,
    cpu_valid: bool,
    packets: Option<[u64; 3]>,
    last_topo_scan: Instant,
    last_irq_migrate: Option<Instant>,
    budget_profile: BudgetProfile,
    applied_budget: u32,
    applied_budget_usecs: u32,
    budget_low_since: Option<Instant>,
    rps_active: bool,
    rps_idle_since: Option<Instant>,
    max_cpu_pct: f64,
    max_softirq_pct: f64,
    irq_migrations: u64,
}

/// Chooses RAM- and core-scaled kernel socket/backlog defaults.
pub fn select_sysctl_profile(ram_mb: u64, cpu_count: usize) -> SysctlProfile {
    let cores = cpu_count.max(1) as u32;
    if ram_mb <= 300 {
        SysctlProfile {
            tcp_wmem: "4096 16384 2097152",
            netdev_max_backlog: 2048,
            somaxconn: 1024,
            rps_sock_flow_entries: (1024 * cores).clamp(2048, 4096),
        }
    } else if ram_mb <= 1024 {
        SysctlProfile {
            tcp_wmem: "4096 16384 4194304",
            netdev_max_backlog: 4096,
            somaxconn: 2048,
            rps_sock_flow_entries: (2048 * cores).clamp(4096, 8192),
        }
    } else {
        SysctlProfile {
            tcp_wmem: "4096 32768 8388608",
            netdev_max_backlog: 8192,
            somaxconn: 4096,
            rps_sock_flow_entries: (4096 * cores).clamp(8192, 32768),
        }
    }
}

/// Returns `(netdev_budget, netdev_budget_usecs)` for a given profile and CPU count.
pub fn napi_budget_values(profile: BudgetProfile, cpu_count: usize) -> (u32, u32) {
    match profile {
        BudgetProfile::LowLatency => (300, 2000),
        BudgetProfile::HighThroughput => {
            if cpu_count >= 4 {
                (900, 6000)
            } else {
                (600, 4000)
            }
        }
    }
}

fn xps_mask(cpus: &[usize], queue: usize, queues: usize) -> String {
    let n = cpus.len();
    if queues >= n {
        return format_cpumask(&[cpus[queue % n]]);
    }
    // Adjacent queues share a boundary even when n is not divisible by queues.
    format_cpumask(&cpus[queue * n / queues..(queue + 1) * n / queues])
}

fn queue_flows(entries: usize, queues: usize) -> usize {
    (entries / queues.max(1))
        .clamp(512, 4096)
        .next_power_of_two()
}

impl AdaptiveTuner {
    pub fn init() -> Self {
        let cpus = read_to_string_opt("/proc/interrupts")
            .as_deref()
            .and_then(interrupt_cpus)
            .unwrap_or_else(detect_online_cpus);
        let ram_mb = detect_ram_mb();
        let nss_active = detect_nss_offload();
        let sysctl_profile = select_sysctl_profile(ram_mb, cpus.len());
        let nics = discover_nics();
        let now = Instant::now();

        let mut tuner = Self {
            cpus,
            ram_mb,
            nss_active,
            sysctl_profile,
            nics,
            irq_cpu_map: HashMap::new(),
            irq_kind_cpu: HashMap::new(),
            unmovable_irqs: HashSet::new(),
            locked_irqs: HashSet::new(),
            prev_cpu_times: HashMap::new(),
            prev_irq_counts: HashMap::new(),
            prev_poll_at: None,
            window: window::Window::default(),
            cpu_valid: false,
            packets: None,
            last_topo_scan: now,
            last_irq_migrate: None,
            budget_profile: BudgetProfile::LowLatency,
            applied_budget: 300,
            applied_budget_usecs: 2000,
            budget_low_since: None,
            rps_active: false,
            rps_idle_since: None,
            max_cpu_pct: 0.0,
            max_softirq_pct: 0.0,
            irq_migrations: 0,
        };

        tuner.apply_baseline_sysctls();
        tuner.apply_budget_profile(BudgetProfile::LowLatency);
        tuner.apply_initial_irq_spread();
        tuner.apply_xps_steering();
        clear_virtual_iface_rps();
        // On Qualcomm NSS hardware, NSS already provides multi-queue hardware RPS across CPUs:
        // keep software RPS disabled across all interfaces to prevent multi-layer IPI ping-pong.
        if tuner.nss_active {
            tuner.rps_active = false;
            tuner.apply_rps_rfs();
        } else if tuner.cpus.len() >= 2 {
            tuner.rps_active = true;
            tuner.apply_rps_rfs();
        }

        // Seed baseline /proc/stat & /proc/interrupts snapshots
        tuner.seed_telemetry();

        let eth_cnt = tuner
            .nics
            .iter()
            .filter(|n| n.kind == NicKind::Ethernet)
            .count();
        let wifi_cnt = tuner
            .nics
            .iter()
            .filter(|n| n.kind == NicKind::Wifi)
            .count();
        eprintln!(
            "[qos-core] adaptive-tuner ready: cpus={} ram={}MB nss={} nics(eth={},wifi={}) flow_entries={} profile={}",
            tuner.cpus.len(),
            tuner.ram_mb,
            tuner.nss_active,
            eth_cnt,
            wifi_cnt,
            tuner.sysctl_profile.rps_sock_flow_entries,
            tuner.budget_profile.as_str()
        );
        tuner
    }

    fn apply_baseline_sysctls(&self) {
        let p = self.sysctl_profile;
        write_sysctl("net/ipv4/tcp_wmem", p.tcp_wmem);
        write_sysctl("net/ipv4/tcp_orphan_retries", "5");
        write_sysctl("net/ipv4/tcp_tw_reuse", "1");
        let target_backlog = if self.nss_active {
            p.netdev_max_backlog.max(4096)
        } else {
            p.netdev_max_backlog
        };
        write_sysctl_min_u32("net/core/netdev_max_backlog", target_backlog);
        write_sysctl("net/core/somaxconn", &p.somaxconn.to_string());
        write_sysctl("net/core/default_qdisc", "fq_codel");
        write_sysctl("net/core/dev_weight", "64");
        write_sysctl("net/netfilter/nf_conntrack_tcp_timeout_established", "3600");
        write_sysctl("net/netfilter/nf_conntrack_udp_timeout", "60");
        write_sysctl("net/netfilter/nf_conntrack_udp_timeout_stream", "300");

        if let Some(avail) =
            read_to_string_opt("/proc/sys/net/ipv4/tcp_available_congestion_control")
        {
            if avail.split_whitespace().any(|c| c == "bbr") {
                write_sysctl("net/ipv4/tcp_congestion_control", "bbr");
            }
        }
        if self.cpus.len() >= 2 {
            write_sysctl(
                "net/core/rps_sock_flow_entries",
                &p.rps_sock_flow_entries.to_string(),
            );
        }
        // Upstream QCA NSS sysctl ships net.core.rps_default_mask=e (cores 1-3 for quad-core
        // IPQ807x). On dual-core IPQ5018 (online mask 0x3), 0xe truncates to 0x2 (CPU1 only),
        // pinning every newly created br-lan/macvlan/VAP queue onto CPU1. Clear it on <=2 core NSS.
        if self.nss_active && self.cpus.len() <= 2 {
            write_sysctl("net/core/rps_default_mask", "0");
        }
    }

    fn apply_budget_profile(&mut self, profile: BudgetProfile) {
        let (budget, target_usecs) = napi_budget_values(profile, self.cpus.len());
        write_sysctl("net/core/netdev_budget", &budget.to_string());
        // OpenWrt kernels compiled with CONFIG_HZ=100 enforce netdev_budget_usecs >= 10000 (1 jiffy);
        // walk an HZ-safe fallback ladder and read back the real kernel value.
        let candidates: [u32; 4] = match profile {
            BudgetProfile::LowLatency => [target_usecs, 4000, 10000, 20000],
            BudgetProfile::HighThroughput => [target_usecs, 10000, 20000, 20000],
        };
        for &cand in &candidates {
            if write_sysctl("net/core/netdev_budget_usecs", &cand.to_string()) {
                break;
            }
        }
        self.applied_budget = read_to_string_opt("/proc/sys/net/core/netdev_budget")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(budget);
        self.applied_budget_usecs = read_to_string_opt("/proc/sys/net/core/netdev_budget_usecs")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(target_usecs);
        self.budget_profile = profile;
    }

    fn nic_name_pairs(&self) -> Vec<(&str, NicKind)> {
        self.nics
            .iter()
            .map(|n| (n.name.as_str(), n.kind))
            .collect()
    }

    fn set_irq_cpu(&mut self, irq: u32, cpu_id: usize) -> bool {
        if self.unmovable_irqs.contains(&irq) {
            return false;
        }
        let mask = format_cpumask(&[cpu_id]);
        let path = format!("/proc/irq/{irq}/smp_affinity");
        if write_sysfs(&path, &mask) {
            self.irq_cpu_map.insert(irq, cpu_id);
            true
        } else {
            self.unmovable_irqs.insert(irq);
            false
        }
    }

    fn apply_initial_irq_spread(&mut self) {
        if self.cpus.len() < 2 {
            return;
        }
        let Some(content) = read_to_string_opt("/proc/interrupts") else {
            return;
        };
        let irqs = {
            let pairs = self.nic_name_pairs();
            parse_proc_interrupts(&content, &self.cpus, &pairs)
        };
        let nss_q_irqs: HashSet<u32> = irqs
            .iter()
            .filter(|i| i.is_nss_queue)
            .map(|i| i.irq)
            .collect();
        if nss_q_irqs.len() >= self.cpus.len() {
            self.nss_active = true;
            if self.cpus.len() <= 2 {
                write_sysctl("net/core/rps_default_mask", "0");
            }
        }
        let kind_by_irq: HashMap<u32, NicKind> = irqs.iter().map(|i| (i.irq, i.kind)).collect();
        let plan = plan_initial_irqs(&self.cpus, &irqs);
        for (irq, cpu_id) in plan {
            if self.set_irq_cpu(irq, cpu_id) {
                if nss_q_irqs.contains(&irq) {
                    self.locked_irqs.insert(irq);
                }
                if let Some(&k) = kind_by_irq.get(&irq) {
                    self.irq_kind_cpu.entry(k).or_insert(cpu_id);
                }
            }
        }
    }

    fn apply_xps_steering(&self) {
        if self.cpus.is_empty() {
            return;
        }
        for nic in &self.nics {
            if nic.kind == NicKind::Virtual || nic.tx_queues == 0 {
                continue;
            }
            let qcnt = nic.tx_queues;
            for q in 0..qcnt {
                let path = format!("/sys/class/net/{}/queues/tx-{q}/xps_cpus", nic.name);
                let mask = xps_mask(&self.cpus, q, qcnt);
                write_sysfs(&path, &mask);
            }
        }
    }

    fn apply_rps_rfs(&self) {
        let n = self.cpus.len();
        if n == 0 {
            return;
        }
        let steer_nics: Vec<&NicInfo> = self
            .nics
            .iter()
            .filter(|nic| nic.kind != NicKind::Virtual && nic.rx_queues > 0)
            .collect();
        let total_soft_rx_queues: usize = steer_nics
            .iter()
            .filter(|nic| nic.rx_queues < n)
            .map(|nic| nic.rx_queues)
            .sum::<usize>()
            .max(1);
        let per_q_flows = queue_flows(
            self.sysctl_profile.rps_sock_flow_entries as usize,
            total_soft_rx_queues,
        );

        let all_mask = format_cpumask(&self.cpus);
        for nic in steer_nics {
            let need_sw_rps = self.rps_active && nic.rx_queues < n;
            // On >=4-core single-queue NICs, steer RPS onto worker cores excluding the primary IRQ core
            let rps_mask = if !need_sw_rps {
                "0".to_string()
            } else if n >= 4 && nic.rx_queues == 1 {
                let excluded = self
                    .irq_kind_cpu
                    .get(&nic.kind)
                    .copied()
                    .unwrap_or(self.cpus[0]);
                let workers: Vec<usize> = self
                    .cpus
                    .iter()
                    .copied()
                    .filter(|&c| c != excluded)
                    .collect();
                format_cpumask(&workers)
            } else {
                all_mask.clone()
            };
            let flow_str = if need_sw_rps {
                per_q_flows.to_string()
            } else {
                "0".to_string()
            };
            for q in 0..nic.rx_queues {
                let rps_path = format!("/sys/class/net/{}/queues/rx-{q}/rps_cpus", nic.name);
                let rfs_path = format!("/sys/class/net/{}/queues/rx-{q}/rps_flow_cnt", nic.name);
                write_sysfs(&rps_path, &rps_mask);
                write_sysfs(&rfs_path, &flow_str);
            }
        }
    }

    fn seed_telemetry(&mut self) {
        if let Some(stat) = read_to_string_opt("/proc/stat") {
            self.prev_cpu_times.clear();
            for ct in parse_proc_stat(&stat) {
                self.prev_cpu_times.insert(ct.cpu_id, ct);
            }
        }
        if let Some(intr) = read_to_string_opt("/proc/interrupts") {
            let samples = {
                let pairs = self.nic_name_pairs();
                parse_proc_interrupts(&intr, &self.cpus, &pairs)
            };
            self.prev_irq_counts.clear();
            for s in samples {
                self.prev_irq_counts.insert(s.irq, s.counts);
            }
        }
        self.prev_poll_at = Some(Instant::now());
    }

    pub fn pause(&mut self) {
        self.budget_low_since = None;
        self.rps_idle_since = None;
        self.window = window::Window::default();
        self.prev_cpu_times.clear();
        self.prev_irq_counts.clear();
        self.prev_poll_at = None;
        self.cpu_valid = false;
        self.packets = None;
    }

    /// Periodic closed-loop step called from the qos-core main loop (self-throttled to 5s).
    pub fn tick(
        &mut self,
        at: u64,
        gs: &qos_common::GlobalState,
        coverage: Coverage,
        activity: GameActivity,
    ) {
        self.window.push(at, gs, coverage);
        if coverage == Coverage::Partial {
            self.budget_low_since = None;
            self.rps_idle_since = None;
        }
        let game_active = activity == GameActivity::Active;
        let now = Instant::now();
        if let Some(prev) = self.prev_poll_at {
            if now.duration_since(prev) < POLL_INTERVAL {
                return;
            }
        }
        let dt_secs = self
            .prev_poll_at
            .map(|p| now.duration_since(p).as_secs_f64().max(1.0))
            .unwrap_or(5.0);
        self.prev_poll_at = Some(now);
        let (packets, complete) = self.window.close(dt_secs);
        self.packets = packets;
        let total_pps = packets.map_or(0, |[a, r, _]| a.saturating_add(r));

        let interrupts = read_to_string_opt("/proc/interrupts");
        let online = interrupts
            .as_deref()
            .and_then(interrupt_cpus)
            .unwrap_or_else(detect_online_cpus);
        let topology_changed = online != self.cpus;
        if topology_changed {
            self.cpus = online;
            self.prev_cpu_times.clear();
            self.prev_irq_counts.clear();
            self.irq_kind_cpu.clear();
            self.irq_cpu_map.clear();
            self.locked_irqs.clear();
            self.unmovable_irqs.clear();
            self.sysctl_profile = select_sysctl_profile(self.ram_mb, self.cpus.len());
            write_sysctl(
                "net/core/rps_sock_flow_entries",
                &self.sysctl_profile.rps_sock_flow_entries.to_string(),
            );
            self.apply_initial_irq_spread();
        }

        // 1. Periodic NIC topology rescan + self-healing RPS/XPS/NSS-IRQ reconciliation
        //    (picks up late-loaded NSS/ECM dataplanes, new macvlan/Wi-Fi interfaces, and heals packet-steering resets)
        if topology_changed || now.duration_since(self.last_topo_scan) >= TOPO_RESCAN_INTERVAL {
            self.last_topo_scan = now;
            self.nics = discover_nics();
            if !self.nss_active && detect_nss_offload() {
                self.nss_active = true;
                if self.cpus.len() <= 2 {
                    write_sysctl("net/core/rps_default_mask", "0");
                }
                write_sysctl_min_u32("net/core/netdev_max_backlog", 4096);
                eprintln!(
                    "[qos-core] adaptive-tuner: late NSS/ECM dataplane detected; switching to NSS mode (rps=off, nss_queue IRQs locked)"
                );
            }
            self.apply_xps_steering();
            clear_virtual_iface_rps();
            if self.nss_active {
                if self.cpus.len() <= 2 {
                    write_sysctl("net/core/rps_default_mask", "0");
                }
                self.rps_active = false;
                self.apply_rps_rfs();
                // Re-enforce 1-to-1 NSS queue IRQ pinning in case another tool disturbed affinity
                self.apply_initial_irq_spread();
            } else {
                self.apply_rps_rfs();
            }
        }

        // 2. Sample per-CPU busy% and softirq%
        let loads = if let Some(stat) = read_to_string_opt("/proc/stat") {
            let curr = parse_proc_stat(&stat);
            let mut loads = compute_cpu_loads(&self.prev_cpu_times, &curr);
            loads.retain(|cpu| self.cpus.contains(&cpu.cpu_id));
            self.prev_cpu_times.clear();
            for ct in curr {
                self.prev_cpu_times.insert(ct.cpu_id, ct);
            }
            loads
        } else {
            self.prev_cpu_times.clear();
            Vec::new()
        };
        let peaks = window::peaks(&self.cpus, &loads);
        self.cpu_valid = peaks.is_some();
        let can_relax = complete && self.cpu_valid && !topology_changed;
        if !can_relax {
            self.budget_low_since = None;
            self.rps_idle_since = None;
            self.prev_irq_counts.clear();
        }
        if let Some((busy, si)) = peaks {
            self.max_cpu_pct = busy;
            self.max_softirq_pct = si;
        }
        let high_si = loads.iter().any(|l| l.softirq_pct >= HIGH_TP_ENTER_SI_PCT);
        // 3. Adaptive NAPI budget (LowLatency <-> HighThroughput with hysteresis)
        let want_high_tp = high_si || (!game_active && total_pps >= HIGH_TP_ENTER_PPS);
        let below_exit =
            can_relax && total_pps < HIGH_TP_EXIT_PPS && self.max_softirq_pct < HIGH_TP_EXIT_SI_PCT;

        match self.budget_profile {
            BudgetProfile::LowLatency => {
                if want_high_tp {
                    self.budget_low_since = None;
                    self.apply_budget_profile(BudgetProfile::HighThroughput);
                    eprintln!(
                        "[qos-core] adaptive-tuner: budget -> high_throughput (pps={total_pps}, max_si={:.1}%)",
                        self.max_softirq_pct
                    );
                }
            }
            BudgetProfile::HighThroughput => {
                if below_exit
                    || (can_relax && game_active && self.max_softirq_pct < HIGH_TP_ENTER_SI_PCT)
                {
                    let since = *self.budget_low_since.get_or_insert(now);
                    if now.duration_since(since) >= BUDGET_DOWNGRADE_DWELL {
                        self.budget_low_since = None;
                        self.apply_budget_profile(BudgetProfile::LowLatency);
                        eprintln!(
                            "[qos-core] adaptive-tuner: budget -> low_latency (pps={total_pps}, max_si={:.1}%, game={game_active})",
                            self.max_softirq_pct
                        );
                    }
                } else {
                    self.budget_low_since = None;
                }
            }
        }

        // 4. Adaptive RPS steering (skip completely on Qualcomm NSS hardware where NSS hardware
        //    queues already spread traffic across CPUs; on non-NSS, relax to 0 after 30s idle)
        if self.cpus.len() >= 2 && !self.nss_active {
            if !self.rps_active {
                if total_pps >= RPS_ENTER_PPS
                    || loads.iter().any(|l| l.softirq_pct >= RPS_ENTER_SI_PCT)
                {
                    self.rps_idle_since = None;
                    self.rps_active = true;
                    clear_virtual_iface_rps();
                    self.apply_rps_rfs();
                }
            } else if can_relax
                && total_pps < RPS_EXIT_PPS
                && self.max_softirq_pct < RPS_EXIT_SI_PCT
            {
                let since = *self.rps_idle_since.get_or_insert(now);
                if now.duration_since(since) >= RPS_IDLE_DWELL {
                    self.rps_idle_since = None;
                    self.rps_active = false;
                    clear_virtual_iface_rps();
                    self.apply_rps_rfs();
                }
            } else {
                self.rps_idle_since = None;
            }
        }

        // 5. Load-driven live IRQ rebalancing across CPUs (with cooldown)
        if self.cpu_valid && self.cpus.len() >= 2 {
            if let Some(intr) = interrupts {
                let samples = {
                    let pairs = self.nic_name_pairs();
                    parse_proc_interrupts(&intr, &self.cpus, &pairs)
                };
                let mut irq_rates = Vec::with_capacity(samples.len());
                for s in &samples {
                    if let Some(prev) = self.prev_irq_counts.get(&s.irq) {
                        if prev.len() == s.counts.len() {
                            let mut best_cpu_idx = 0usize;
                            let mut best_delta = 0u64;
                            let mut total_delta = 0u64;
                            for (idx, (&c, &p)) in s.counts.iter().zip(prev.iter()).enumerate() {
                                let d = c.saturating_sub(p);
                                total_delta = total_delta.saturating_add(d);
                                if d > best_delta {
                                    best_delta = d;
                                    best_cpu_idx = idx;
                                }
                            }
                            if total_delta > 0 && best_cpu_idx < self.cpus.len() {
                                irq_rates.push((
                                    s.irq,
                                    self.cpus[best_cpu_idx],
                                    total_delta as f64 / dt_secs,
                                ));
                            }
                        }
                    }
                }
                self.prev_irq_counts.clear();
                for s in samples {
                    self.prev_irq_counts.insert(s.irq, s.counts);
                }

                let cooldown_ok = self
                    .last_irq_migrate
                    .map(|t| now.duration_since(t) >= IRQ_MIGRATE_COOLDOWN)
                    .unwrap_or(true);
                if cooldown_ok {
                    let mut skip_irqs = self.unmovable_irqs.clone();
                    skip_irqs.extend(self.locked_irqs.iter().copied());
                    if let Some((irq, from_cpu, to_cpu)) =
                        choose_irq_migration(&loads, &irq_rates, &skip_irqs)
                    {
                        if self.set_irq_cpu(irq, to_cpu) {
                            self.last_irq_migrate = Some(now);
                            self.irq_migrations += 1;
                            eprintln!(
                                "[qos-core] adaptive-tuner: migrated IRQ {irq} CPU{from_cpu} -> CPU{to_cpu} (max_busy={:.1}%, max_si={:.1}%)",
                                self.max_cpu_pct, self.max_softirq_pct
                            );
                        }
                    }
                }
            }
        }
    }

    pub fn snapshot(&self) -> TunerSnapshot {
        TunerSnapshot {
            cpus: self.cpus.len(),
            ram_mb: self.ram_mb,
            nss_active: self.nss_active,
            eth_nics: self
                .nics
                .iter()
                .filter(|n| n.kind == NicKind::Ethernet)
                .count(),
            wifi_nics: self.nics.iter().filter(|n| n.kind == NicKind::Wifi).count(),
            profile: self.budget_profile.as_str(),
            netdev_budget: self.applied_budget,
            netdev_budget_usecs: self.applied_budget_usecs,
            rps_active: self.rps_active,
            cpu_valid: self.cpu_valid,
            packets: self.packets,
            max_cpu_pct: self.max_cpu_pct,
            max_softirq_pct: self.max_softirq_pct,
            irq_migrations: self.irq_migrations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sysctl_profile_scales_with_ram_and_cpus() {
        let low = select_sysctl_profile(256, 2);
        let mid = select_sysctl_profile(512, 4);
        let high = select_sysctl_profile(4096, 8);
        assert_eq!(low.netdev_max_backlog, 2048);
        assert_eq!(low.rps_sock_flow_entries, 2048);
        assert_eq!(mid.netdev_max_backlog, 4096);
        assert_eq!(mid.rps_sock_flow_entries, 8192);
        assert_eq!(high.netdev_max_backlog, 8192);
        assert_eq!(high.rps_sock_flow_entries, 32768);
    }

    #[test]
    fn rounded_rfs_and_padded_masks_survive_rescans() {
        let replay = |wanted: usize| {
            let mut queues = [4096usize; 3];
            let mut writes = 0;
            for _ in 0..10 {
                for q in &mut queues {
                    if !system::sysfs_matches("rps_flow_cnt", &q.to_string(), &wanted.to_string()) {
                        *q = wanted.next_power_of_two();
                        writes += 1;
                    }
                }
            }
            writes
        };
        let before = replay(8192 / 3);
        let after = replay(queue_flows(8192, 3));
        assert_eq!((before, after), (30, 0));
        println!("Q05 ten fake-sysfs rescans {before} -> {after} redundant RFS writes");
        assert!(system::sysfs_matches(
            "rps_cpus",
            "00000000,00000002,00000005",
            &format_cpumask(&[0, 2, 33])
        ));
        assert!(!system::sysfs_matches(
            "smp_affinity",
            "2,00000000,00000005",
            "2,5"
        ));
    }

    #[test]
    fn uneven_tx_queues_partition_all_cpus_once() {
        let cpus = [0, 2, 4, 6];
        let masks: Vec<_> = (0..3).map(|q| xps_mask(&cpus, q, 3)).collect();
        assert_eq!(masks, ["1", "4", "50"]);
    }
}
