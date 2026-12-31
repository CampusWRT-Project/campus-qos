use std::collections::{HashMap, HashSet};

const HOT_CPU_BUSY_PCT: f64 = 75.0;
const HOT_CPU_SOFTIRQ_PCT: f64 = 55.0;
const IMBALANCE_GAP_PCT: f64 = 25.0;
const MIN_MIGRATE_IRQ_RATE: f64 = 200.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NicKind {
    Ethernet,
    Wifi,
    Virtual,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NicInfo {
    pub name: String,
    pub kind: NicKind,
    pub rx_queues: usize,
    pub tx_queues: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrqSample {
    pub irq: u32,
    pub kind: NicKind,
    pub is_nss_queue: bool,
    pub counts: Vec<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTimes {
    pub cpu_id: usize,
    pub total: u64,
    pub busy: u64,
    pub softirq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CpuLoad {
    pub cpu_id: usize,
    pub busy_pct: f64,
    pub softirq_pct: f64,
}

/// Parses Linux CPU list syntax (e.g. `"0-3"`, `"0,2-3"`, `"0"`).
pub fn parse_cpu_list(spec: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in spec.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                if start <= end && end < 1024 {
                    for id in start..=end {
                        if !out.contains(&id) {
                            out.push(id);
                        }
                    }
                }
            }
        } else if let Ok(id) = part.parse::<usize>() {
            if id < 1024 && !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out.sort_unstable();
    if out.is_empty() {
        out.push(0);
    }
    out
}

/// Formats a list of CPU IDs into Linux's comma-separated 32-bit hex bitmask.
pub fn format_cpumask(cpu_ids: &[usize]) -> String {
    if cpu_ids.is_empty() {
        return "0".to_string();
    }
    let max_cpu = *cpu_ids.iter().max().unwrap_or(&0);
    let words = (max_cpu / 32) + 1;
    let mut mask = vec![0u32; words];
    for &id in cpu_ids {
        mask[id / 32] |= 1u32 << (id % 32);
    }
    let mut parts = Vec::with_capacity(words);
    for (idx, w) in mask.iter().rev().enumerate() {
        if idx == 0 {
            parts.push(format!("{w:x}"));
        } else {
            parts.push(format!("{w:08x}"));
        }
    }
    parts.join(",")
}

/// Parses `/proc/stat` lines into per-CPU cumulative tick counters.
pub fn parse_proc_stat(content: &str) -> Vec<CpuTimes> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut it = line.split_whitespace();
        let label = match it.next() {
            Some(l) => l,
            None => continue,
        };
        if !label.starts_with("cpu") || label == "cpu" {
            continue;
        }
        let cpu_id = match label[3..].parse::<usize>() {
            Ok(id) => id,
            Err(_) => continue,
        };
        // Linux includes guest and guest_nice in user and nice already.
        let Ok(vals) = it
            .take(8)
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
        else {
            continue;
        };
        if vals.len() < 7 {
            continue;
        }
        // user(0) nice(1) system(2) idle(3) iowait(4) irq(5) softirq(6) [steal(7)...]
        let idle = vals[3].saturating_add(vals[4]);
        let total = vals.iter().copied().fold(0u64, u64::saturating_add);
        let busy = total.saturating_sub(idle);
        let softirq = vals[6];
        out.push(CpuTimes {
            cpu_id,
            total,
            busy,
            softirq,
        });
    }
    out
}

/// Computes per-CPU busy & softirq percentages from consecutive `/proc/stat` snapshots.
pub fn compute_cpu_loads(prev: &HashMap<usize, CpuTimes>, curr: &[CpuTimes]) -> Vec<CpuLoad> {
    let mut loads = Vec::with_capacity(curr.len());
    for c in curr {
        if let Some(p) = prev.get(&c.cpu_id) {
            let dt = c.total.saturating_sub(p.total);
            if dt > 0 {
                let (Some(db), Some(ds)) =
                    (c.busy.checked_sub(p.busy), c.softirq.checked_sub(p.softirq))
                else {
                    continue;
                };
                if db > dt || ds > db {
                    continue;
                }
                loads.push(CpuLoad {
                    cpu_id: c.cpu_id,
                    busy_pct: (db as f64 * 100.0) / (dt as f64),
                    softirq_pct: (ds as f64 * 100.0) / (dt as f64),
                });
            }
        }
    }
    loads
}

/// Classifies an interrupt line description as Ethernet, Wi-Fi, or non-network.
pub fn classify_irq_desc(desc: &str, nic_names: &[(&str, NicKind)]) -> Option<NicKind> {
    let lower = desc.to_ascii_lowercase();
    for &(name, kind) in nic_names {
        if kind == NicKind::Virtual || name.len() < 3 {
            continue;
        }
        if lower.contains(&name.to_ascii_lowercase()) {
            return Some(kind);
        }
    }
    for kw in [
        "ath11k",
        "ath10k",
        "ath9k",
        "mt79",
        "mt76",
        "wlan",
        "wifi",
        "iwlwifi",
        "rtw88",
        "rtw89",
        "brcmfmac",
        "qca_wifi",
        "dp_rx",
        "wbm",
        "rxdma2host",
        "ppdu-end",
        "reo2host",
    ] {
        if lower.contains(kw) {
            return Some(NicKind::Wifi);
        }
    }
    for kw in [
        "edma",
        "gmac",
        "stmmac",
        "mtk_soc_eth",
        "fe_tx",
        "fe_rx",
        "eth0",
        "eth1",
        "eth2",
        "eth3",
        "igc",
        "igb",
        "ixgbe",
        "e1000",
        "r8169",
        "r8125",
        "virtio",
        "mvneta",
        "mvpp2",
        "nss",
        "ppe",
        "lan",
        "wan",
    ] {
        if lower.contains(kw) {
            // Avoid matching virtio-blk / virtio-console / virtio-scsi
            if kw == "virtio"
                && !(lower.contains("input") || lower.contains("output") || lower.contains("net"))
            {
                continue;
            }
            return Some(NicKind::Ethernet);
        }
    }
    None
}

pub(super) fn interrupt_cpus(content: &str) -> Option<Vec<usize>> {
    let ids = content
        .lines()
        .next()?
        .split_whitespace()
        .map(|token| token.strip_prefix("CPU")?.parse().ok())
        .collect::<Option<Vec<_>>>()?;
    (!ids.is_empty() && ids.windows(2).all(|p| p[0] < p[1])).then_some(ids)
}

/// Discard the sample if a hotplug raced topology discovery.
pub fn parse_proc_interrupts(
    content: &str,
    cpus: &[usize],
    nic_names: &[(&str, NicKind)],
) -> Vec<IrqSample> {
    let mut out = Vec::new();
    if interrupt_cpus(content).as_deref() != Some(cpus) {
        return out;
    }
    let header_cpus = cpus.len();
    for line in content.lines().skip(1) {
        let trimmed = line.trim();
        let Some((irq_part, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let Ok(irq) = irq_part.trim().parse::<u32>() else {
            continue;
        };
        let mut tokens = rest.split_whitespace();
        let mut counts = Vec::with_capacity(header_cpus);
        for _ in 0..header_cpus {
            match tokens.next().and_then(|t| t.parse::<u64>().ok()) {
                Some(v) => counts.push(v),
                None => break,
            }
        }
        if counts.len() != header_cpus {
            continue;
        }
        let desc: String = tokens.collect::<Vec<_>>().join(" ");
        if let Some(kind) = classify_irq_desc(&desc, nic_names) {
            let lower_desc = desc.to_ascii_lowercase();
            let is_nss_queue = lower_desc.contains("nss_queue");
            out.push(IrqSample {
                irq,
                kind,
                is_nss_queue,
                counts,
            });
        }
    }
    out
}

/// Topology-aware initial IRQ -> CPU assignment across arbitrary N online CPUs.
///
/// - Qualcomm NSS data queues (`nss_queue0`, `nss_queue1`, ...) are ALWAYS spread 1-to-1
///   round-robin across ALL online CPUs so hardware NSS RPS distributes work evenly.
/// - For non-NSS IRQs, when both Ethernet and Wi-Fi IRQs exist and N >= 2, partitions CPUs
///   into distinct wired vs wireless pools to avoid L1/L2 cache thrashing.
/// - When only one class exists (e.g. wired-only router or x86 VM), spreads across ALL N CPUs.
pub fn plan_initial_irqs(cpus: &[usize], irqs: &[IrqSample]) -> HashMap<u32, usize> {
    let mut plan = HashMap::new();
    if cpus.len() < 2 || irqs.is_empty() {
        return plan;
    }

    let nss_queues: Vec<u32> = irqs
        .iter()
        .filter(|i| i.is_nss_queue)
        .map(|i| i.irq)
        .collect();
    for (idx, irq) in nss_queues.iter().enumerate() {
        plan.insert(*irq, cpus[idx % cpus.len()]);
    }

    let rest: Vec<&IrqSample> = irqs.iter().filter(|i| !i.is_nss_queue).collect();
    let eth_irqs: Vec<u32> = rest
        .iter()
        .filter(|i| i.kind == NicKind::Ethernet)
        .map(|i| i.irq)
        .collect();
    let wifi_irqs: Vec<u32> = rest
        .iter()
        .filter(|i| i.kind == NicKind::Wifi)
        .map(|i| i.irq)
        .collect();

    if !wifi_irqs.is_empty() && (!eth_irqs.is_empty() || !nss_queues.is_empty()) {
        let eth_cores = (cpus.len() / 2).max(1);
        let eth_pool = &cpus[..eth_cores];
        let wifi_pool = &cpus[eth_cores..];
        for (idx, irq) in eth_irqs.iter().enumerate() {
            plan.insert(*irq, eth_pool[idx % eth_pool.len()]);
        }
        for (idx, irq) in wifi_irqs.iter().enumerate() {
            plan.insert(*irq, wifi_pool[idx % wifi_pool.len()]);
        }
    } else {
        for (idx, sample) in rest.iter().enumerate() {
            plan.insert(sample.irq, cpus[idx % cpus.len()]);
        }
    }
    plan
}

/// Evaluates whether a hot CPU should shed a movable network IRQ onto the coolest CPU,
/// while refusing migrations that would collapse all active network IRQs onto one core.
pub fn choose_irq_migration(
    loads: &[CpuLoad],
    irq_rates: &[(u32, usize, f64)], // (irq, dominant_cpu, irqs_per_sec)
    unmovable: &HashSet<u32>,
) -> Option<(u32, usize, usize)> {
    if loads.len() < 2 {
        return None;
    }
    let hot = loads
        .iter()
        .max_by(|a, b| a.busy_pct.total_cmp(&b.busy_pct))?;
    let cool = loads
        .iter()
        .min_by(|a, b| a.busy_pct.total_cmp(&b.busy_pct))?;

    if hot.cpu_id == cool.cpu_id {
        return None;
    }
    if hot.busy_pct < HOT_CPU_BUSY_PCT && hot.softirq_pct < HOT_CPU_SOFTIRQ_PCT {
        return None;
    }
    if (hot.busy_pct - cool.busy_pct) < IMBALANCE_GAP_PCT {
        return None;
    }

    // Track per-CPU active network IRQ count & aggregate rate to prevent collapsing
    // separate hardware queues (e.g. nss_queue0 + nss_queue1) onto a single core.
    let mut hot_active_cnt = 0usize;
    let mut cool_active_cnt = 0usize;
    let mut hot_total_rate = 0.0f64;
    let mut cool_total_rate = 0.0f64;
    for &(_, dom_cpu, rate) in irq_rates {
        if rate < MIN_MIGRATE_IRQ_RATE * 0.5 {
            continue;
        }
        if dom_cpu == hot.cpu_id {
            hot_active_cnt += 1;
            hot_total_rate += rate;
        } else if dom_cpu == cool.cpu_id {
            cool_active_cnt += 1;
            cool_total_rate += rate;
        }
    }
    // Never evacuate the ONLY active network IRQ off hot_cpu onto a cool_cpu that already
    // handles an active network IRQ (would stack 100% of network IRQs on cool_cpu).
    if hot_active_cnt <= 1 && cool_active_cnt >= 1 {
        return None;
    }

    let candidate = irq_rates
        .iter()
        .filter(|(irq, dom_cpu, rate)| {
            *dom_cpu == hot.cpu_id
                && *rate >= MIN_MIGRATE_IRQ_RATE
                && !unmovable.contains(irq)
                && (cool_total_rate + *rate) <= hot_total_rate
        })
        .max_by(|a, b| a.2.total_cmp(&b.2))?;

    Some((candidate.0, hot.cpu_id, cool.cpu_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_ticks_are_already_in_user_time_and_bad_columns_do_not_shift() {
        let cpu = parse_proc_stat(
            "cpu1 10 2 3 30 4 1 1 0 5 1
cpu2 1 2 x 3 4 5 6 7 8
",
        );
        assert_eq!(
            cpu,
            [CpuTimes {
                cpu_id: 1,
                total: 51,
                busy: 17,
                softirq: 1
            }]
        );
    }

    #[test]
    fn interrupt_header_tracks_hotplug_and_sparse_ids() {
        for header in [
            "CPU0 CPU1 CPU2 CPU3",
            "CPU0 CPU2 CPU3",
            "CPU0 CPU1 CPU2 CPU3",
        ] {
            let cpus = interrupt_cpus(header).unwrap();
            let counts = if cpus.len() == 3 {
                "0 90 0"
            } else {
                "0 0 90 0"
            };
            let intr = format!("{header}\n15: {counts} eth0");
            let rows = parse_proc_interrupts(&intr, &cpus, &[]);
            let busy = rows[0].counts.iter().position(|&n| n == 90).unwrap();
            assert_eq!(cpus[busy], 2);
            if cpus.len() == 3 {
                assert!(parse_proc_interrupts(&intr, &[0, 1, 2], &[]).is_empty());
                println!(
                    "Q11 sparse header column {busy}: CPU{busy} -> CPU{}",
                    cpus[busy]
                );
            }
        }
    }

    #[test]
    fn test_parse_cpu_list_and_mask() {
        assert_eq!(parse_cpu_list("0-1\n"), vec![0, 1]);
        assert_eq!(parse_cpu_list("0-3"), vec![0, 1, 2, 3]);
        assert_eq!(parse_cpu_list("0,2-3,5"), vec![0, 2, 3, 5]);
        assert_eq!(parse_cpu_list("0"), vec![0]);

        assert_eq!(format_cpumask(&[0]), "1");
        assert_eq!(format_cpumask(&[1]), "2");
        assert_eq!(format_cpumask(&[0, 1]), "3");
        assert_eq!(format_cpumask(&[1, 2, 3]), "e");
        assert_eq!(format_cpumask(&[0, 32]), "1,00000001");
    }

    #[test]
    fn test_parse_proc_stat_and_loads() {
        let s1 = "\
cpu  100 0 100 800 0 0 0 0 0 0
cpu0 50 0 50 400 0 0 0 0 0 0
cpu1 50 0 50 400 0 0 0 0 0 0
";
        let s2 = "\
cpu  200 0 150 900 0 0 100 0 0 0
cpu0 60 0 70 420 0 0 80 0 0 0
cpu1 60 0 60 480 0 0 0 0 0 0
";
        let prev: HashMap<usize, CpuTimes> = parse_proc_stat(s1)
            .into_iter()
            .map(|c| (c.cpu_id, c))
            .collect();
        let curr = parse_proc_stat(s2);
        let loads = compute_cpu_loads(&prev, &curr);
        assert_eq!(loads.len(), 2);
        // cpu0: dt = 10+20+20+80 = 130, busy = 110 (84.6%), si = 80 (61.5%)
        assert!(loads[0].busy_pct > 80.0 && loads[0].softirq_pct > 60.0);
        // cpu1: dt = 10+10+80 = 100, busy = 20 (20.0%), si = 0
        assert!((loads[1].busy_pct - 20.0).abs() < 0.1);
    }

    #[test]
    fn test_plan_initial_irqs_adapts_to_topology() {
        let irqs_mixed = vec![
            IrqSample {
                irq: 30,
                kind: NicKind::Ethernet,
                is_nss_queue: false,
                counts: vec![0, 0],
            },
            IrqSample {
                irq: 31,
                kind: NicKind::Ethernet,
                is_nss_queue: false,
                counts: vec![0, 0],
            },
            IrqSample {
                irq: 40,
                kind: NicKind::Wifi,
                is_nss_queue: false,
                counts: vec![0, 0],
            },
            IrqSample {
                irq: 41,
                kind: NicKind::Wifi,
                is_nss_queue: false,
                counts: vec![0, 0],
            },
        ];
        // Dual-core with eth+wifi: eth -> CPU0, wifi -> CPU1
        let p2 = plan_initial_irqs(&[0, 1], &irqs_mixed);
        assert_eq!(p2[&30], 0);
        assert_eq!(p2[&31], 0);
        assert_eq!(p2[&40], 1);
        assert_eq!(p2[&41], 1);

        // Quad-core with eth+wifi: eth -> {0,1}, wifi -> {2,3}
        let p4 = plan_initial_irqs(&[0, 1, 2, 3], &irqs_mixed);
        assert_eq!(p4[&30], 0);
        assert_eq!(p4[&31], 1);
        assert_eq!(p4[&40], 2);
        assert_eq!(p4[&41], 3);

        // Dual-core wired-only: spreads eth queues across BOTH CPU0 and CPU1!
        let irqs_wired = vec![
            IrqSample {
                irq: 30,
                kind: NicKind::Ethernet,
                is_nss_queue: false,
                counts: vec![0, 0],
            },
            IrqSample {
                irq: 31,
                kind: NicKind::Ethernet,
                is_nss_queue: false,
                counts: vec![0, 0],
            },
        ];
        let p2_wired = plan_initial_irqs(&[0, 1], &irqs_wired);
        assert_eq!(p2_wired[&30], 0);
        assert_eq!(p2_wired[&31], 1);

        // Dual-core IPQ5018 NSS + Wi-Fi: nss_queue0 -> CPU0, nss_queue1 -> CPU1 (NEVER collapsed!)
        let irqs_nss = vec![
            IrqSample {
                irq: 35,
                kind: NicKind::Ethernet,
                is_nss_queue: true,
                counts: vec![0, 0],
            },
            IrqSample {
                irq: 36,
                kind: NicKind::Ethernet,
                is_nss_queue: true,
                counts: vec![0, 0],
            },
            IrqSample {
                irq: 50,
                kind: NicKind::Wifi,
                is_nss_queue: false,
                counts: vec![0, 0],
            },
        ];
        let p2_nss = plan_initial_irqs(&[0, 1], &irqs_nss);
        assert_eq!(p2_nss[&35], 0);
        assert_eq!(p2_nss[&36], 1);
        assert_eq!(p2_nss[&50], 1);

        // Single-core: no affinity changes planned
        assert!(plan_initial_irqs(&[0], &irqs_mixed).is_empty());
    }

    #[test]
    fn test_choose_irq_migration_hysteresis() {
        let unmovable = HashSet::new();
        let balanced = vec![
            CpuLoad {
                cpu_id: 0,
                busy_pct: 45.0,
                softirq_pct: 20.0,
            },
            CpuLoad {
                cpu_id: 1,
                busy_pct: 35.0,
                softirq_pct: 15.0,
            },
        ];
        let rates = vec![(30, 0, 5000.0), (31, 0, 1200.0)];
        assert_eq!(choose_irq_migration(&balanced, &rates, &unmovable), None);

        let skewed = vec![
            CpuLoad {
                cpu_id: 0,
                busy_pct: 82.0,
                softirq_pct: 62.0,
            },
            CpuLoad {
                cpu_id: 1,
                busy_pct: 22.0,
                softirq_pct: 8.0,
            },
        ];
        // Both IRQs are on CPU0 while CPU1 has 0: migrates hottest IRQ (30) -> CPU1
        assert_eq!(
            choose_irq_migration(&skewed, &rates, &unmovable),
            Some((30, 0, 1))
        );

        // Respects unmovable/locked IRQs and falls back to next hottest IRQ (31)
        let mut skip = HashSet::new();
        skip.insert(30);
        assert_eq!(
            choose_irq_migration(&skewed, &rates, &skip),
            Some((31, 0, 1))
        );

        // Anti-stacking guard: CPU0 already owns irq35 (5000/s) and CPU1 owns irq36 (4000/s);
        // a brief CPU1 spike MUST NOT collapse irq36 onto CPU0!
        let cpu1_spike = vec![
            CpuLoad {
                cpu_id: 0,
                busy_pct: 20.0,
                softirq_pct: 10.0,
            },
            CpuLoad {
                cpu_id: 1,
                busy_pct: 85.0,
                softirq_pct: 60.0,
            },
        ];
        let split_nss = vec![(35, 0, 5000.0), (36, 1, 4000.0)];
        assert_eq!(
            choose_irq_migration(&cpu1_spike, &split_nss, &unmovable),
            None
        );
    }

    #[test]
    fn test_parse_proc_interrupts_filters_network_irqs() {
        let sample = "\
           CPU0       CPU1
  12:      1000        200   GICv2  12 Level     arch_timer
  35:     45000        100   GICv2  35 Level     nss_queue0
  36:       500      38000   GICv2  36 Level     nss_queue1
  50:      9000       1000   GICv2  50 Level     rxdma2host-destination-ring-mac1
  52:      9000       1000   GICv2  52 Level     ppdu-end-interrupts-mac1
  42:      9000       1000   PCI-MSI 42 Edge     virtio1-input.0
  43:      9000       1000   PCI-MSI 43 Edge     virtio2-req.0
";
        let nics = vec![("eth0", NicKind::Ethernet), ("phy0-ap0", NicKind::Wifi)];
        let parsed = parse_proc_interrupts(sample, &[0, 1], &nics);
        assert_eq!(parsed.len(), 5);
        assert_eq!(parsed[0].irq, 35);
        assert!(parsed[0].is_nss_queue);
        assert_eq!(parsed[1].irq, 36);
        assert!(parsed[1].is_nss_queue);
        assert_eq!(parsed[2].irq, 50);
        assert_eq!(parsed[2].kind, NicKind::Wifi);
        assert_eq!(parsed[3].irq, 52);
        assert_eq!(parsed[3].kind, NicKind::Wifi);
        assert_eq!(parsed[4].irq, 42);
        assert_eq!(parsed[4].kind, NicKind::Ethernet);
    }
}
