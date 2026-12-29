mod icmp;

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq)]
pub struct AutoRateConfig {
    pub enabled: bool,
    pub dl_min_bps: u64,
    pub dl_max_bps: u64,
    pub ul_min_bps: u64,
    pub ul_max_bps: u64,
    pub rtt_thresh_ms: f64,
    pub reflectors: Vec<Ipv4Addr>,
}

impl AutoRateConfig {
    pub fn parse_reflectors(value: &str) -> Result<Vec<Ipv4Addr>, String> {
        let mut ips = Vec::new();
        for group in value.split(',') {
            if group.trim().is_empty() {
                return Err("empty reflector entry".into());
            }
            for host in group.split_whitespace() {
                let ip = host.parse().map_err(|_| "reflectors must be IPv4 hosts")?;
                if !ips.contains(&ip) {
                    if ips.len() == 16 {
                        return Err("more than 16 distinct reflectors".into());
                    }
                    ips.push(ip);
                }
            }
        }
        Ok(ips)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.enabled
            && (self.dl_min_bps == 0
                || self.ul_min_bps == 0
                || self.dl_min_bps > self.dl_max_bps
                || self.ul_min_bps > self.ul_max_bps)
        {
            return Err("AutoRate requires 0 < min <= max in both directions".into());
        }
        Ok(())
    }
}

impl Default for AutoRateConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dl_min_bps: 2_500_000,  // 20 Mbps
            dl_max_bps: 62_500_000, // 500 Mbps
            ul_min_bps: 1_250_000,  // 10 Mbps
            ul_max_bps: 12_500_000, // 100 Mbps
            rtt_thresh_ms: 15.0,
            reflectors: vec![
                Ipv4Addr::new(223, 5, 5, 5),
                Ipv4Addr::new(119, 29, 29, 29),
                Ipv4Addr::new(223, 6, 6, 6),
            ],
        }
    }
}

#[derive(Clone, Debug)]
pub struct LatencySnapshot {
    pub sequence: u64,
    // Bit 0 is the newest round. Exporting never consumes control evidence.
    pub success_mask: u32,
    pub covered: usize,
    pub failures: Vec<(Ipv4Addr, u64)>,
    pub cur_ms: f64,
    pub base_ms: f64,
    pub delta_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub grade: &'static str,
    pub reflector: String,
    pub samples: u64,
}

impl Default for LatencySnapshot {
    fn default() -> Self {
        Self {
            sequence: 0,
            success_mask: 0,
            covered: 0,
            failures: Vec::new(),
            cur_ms: 0.0,
            base_ms: 0.0,
            delta_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            grade: "N/A",
            reflector: String::new(),
            samples: 0,
        }
    }
}

pub fn bufferbloat_grade(delta_ms: f64, samples: u64) -> &'static str {
    if samples == 0 {
        return "N/A";
    }
    if delta_ms < 5.0 {
        "A+"
    } else if delta_ms < 15.0 {
        "A"
    } else if delta_ms < 30.0 {
        "B"
    } else if delta_ms < 60.0 {
        "C"
    } else {
        "D"
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Load {
    #[default]
    Unknown,
    Idle,
    Busy,
}

const RTT_AGE: Duration = Duration::from_secs(10);
const BASELINE_AGE: Duration = Duration::from_secs(60);
const WINDOW: u64 = 20;

#[derive(Default)]
struct ProbeState {
    idle_since: Option<u64>,
    load_unknown: bool,
    sequence: u64,
    failures: HashMap<Ipv4Addr, u64>,
    last_success: HashMap<Ipv4Addr, (u64, Instant)>,
    recent_rtts: VecDeque<(f64, f64, Ipv4Addr, Instant)>,
    recent_ok: VecDeque<bool>,
    baseline_and_previous: HashMap<Ipv4Addr, (f64, f64)>,
    jitter_ms: f64,
    last_reflector: String,
}

impl ProbeState {
    fn set_load(&mut self, load: Load) {
        self.load_unknown = matches!(load, Load::Unknown);
        if load == Load::Idle {
            self.idle_since.get_or_insert(self.sequence);
        } else {
            self.idle_since = None;
        }
    }
    fn record_sample(&mut self, rtt_ms: Option<f64>, reflector: Ipv4Addr) {
        self.record_at(rtt_ms, reflector, Instant::now());
    }

    fn record_at(&mut self, rtt_ms: Option<f64>, reflector: Ipv4Addr, now: Instant) {
        self.sequence = self.sequence.wrapping_add(1);
        self.recent_rtts
            .retain(|entry| now.duration_since(entry.3) <= RTT_AGE);
        self.baseline_and_previous.retain(|ip, _| {
            self.last_success
                .get(ip)
                .is_some_and(|(_, at)| now.duration_since(*at) <= BASELINE_AGE)
        });
        self.last_reflector = reflector.to_string();
        if rtt_ms.is_some() {
            self.last_success.insert(reflector, (self.sequence, now));
        } else {
            *self.failures.entry(reflector).or_default() += 1;
        }
        if self.recent_ok.len() >= WINDOW as usize {
            self.recent_ok.pop_front();
        }
        if let Some(rtt) = rtt_ms {
            self.recent_ok.push_back(true);
            if self.recent_rtts.len() >= 5 {
                self.recent_rtts.pop_front();
            }

            // Track baseline RTT per reflector so failing over to a farther reflector
            // never triggers a false bufferbloat backoff.
            if self.load_unknown {
                if let Some((base, _)) = self.baseline_and_previous.get(&reflector) {
                    self.recent_rtts.push_back((rtt, *base, reflector, now));
                }
                return;
            }
            let (base, prev) = self
                .baseline_and_previous
                .entry(reflector)
                .or_insert((rtt, rtt));
            // Only learn a higher propagation delay from an unloaded link.
            let weight = if rtt < *base {
                0.25
            } else if self
                .idle_since
                .is_some_and(|seq| self.sequence.saturating_sub(seq) > 2)
            {
                0.005
            } else {
                0.0
            };
            *base += (rtt - *base) * weight;
            self.recent_rtts.push_back((rtt, *base, reflector, now));
            self.jitter_ms = self.jitter_ms * 0.875 + (rtt - *prev).abs() * 0.125;
            *prev = rtt;
        } else {
            self.recent_ok.push_back(false);
            if !self.recent_ok.contains(&true) {
                self.recent_rtts.clear();
                self.baseline_and_previous.clear();
                self.jitter_ms = 0.0;
            }
        }
    }

    fn snapshot(&self) -> LatencySnapshot {
        self.snapshot_at(Instant::now())
    }

    fn snapshot_at(&self, now: Instant) -> LatencySnapshot {
        let total_ok = self.recent_ok.len();
        let failed = self.recent_ok.iter().filter(|&&ok| !ok).count();
        let loss_pct = if total_ok > 0 {
            (failed as f64 * 100.0) / total_ok as f64
        } else {
            0.0
        };
        let mut sorted: Vec<_> = self
            .recent_rtts
            .iter()
            .copied()
            .filter(|entry| now.duration_since(entry.3) <= RTT_AGE)
            .collect();
        let samples = sorted.len() as u64;
        // Compare each probe with its own baseline before taking the median.
        // Mixing absolute RTTs would penalize a healthy low-latency reflector.
        let (cur_ms, base_ms, reflector) = if sorted.is_empty() {
            (0.0, 0.0, self.last_reflector.clone())
        } else {
            sorted.sort_by(|a, b| (a.0 - a.1).total_cmp(&(b.0 - b.1)));
            let (rtt, base, ip, _) = sorted[sorted.len() / 2];
            (rtt, base, ip.to_string())
        };
        let delta_ms = (cur_ms - base_ms).max(0.0);
        let grade = bufferbloat_grade(delta_ms, samples);
        let mut failures: Vec<_> = self.failures.iter().map(|(&ip, &n)| (ip, n)).collect();
        failures.sort_unstable();
        LatencySnapshot {
            sequence: self.sequence,
            success_mask: self
                .recent_ok
                .iter()
                .fold(0, |bits, &ok| (bits << 1) | u32::from(ok)),
            covered: self
                .last_success
                .values()
                .filter(|&&(seq, at)| {
                    self.sequence.saturating_sub(seq) < WINDOW
                        && now.duration_since(at) <= BASELINE_AGE
                })
                .count(),
            failures,
            cur_ms,
            base_ms,
            delta_ms,
            jitter_ms: self.jitter_ms,
            loss_pct,
            grade,
            reflector,
            samples,
        }
    }
}

const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(200);
const ROUND_BUDGET: Duration = Duration::from_millis(400);

fn probe_round(
    list: &[Ipv4Addr],
    start: usize,
    mut probe: impl FnMut(Ipv4Addr) -> Option<f64>,
) -> (Ipv4Addr, Option<f64>, Option<Ipv4Addr>) {
    let first = list[start % list.len()];
    let sample = probe(first);
    if sample.is_some() || list.len() == 1 {
        return (first, sample, None);
    }
    let second = list[(start + 1) % list.len()];
    (second, probe(second), Some(first))
}

struct ProbeSession {
    reflectors: Arc<[Ipv4Addr]>,
    interval: Duration,
    state: ProbeState,
    stopping: bool,
}

impl ProbeSession {
    fn new(cfg: &AutoRateConfig) -> Self {
        Self {
            reflectors: Arc::from(cfg.reflectors.as_slice()),
            interval: Self::interval(cfg),
            state: ProbeState::default(),
            stopping: false,
        }
    }

    fn interval(cfg: &AutoRateConfig) -> Duration {
        Duration::from_millis(if cfg.enabled { 500 } else { 3000 })
    }

    fn reconfigure(&mut self, cfg: &AutoRateConfig) {
        let interval = Self::interval(cfg);
        if self.interval != interval || self.reflectors.as_ref() != cfg.reflectors {
            self.interval = interval;
            self.reflectors = Arc::from(cfg.reflectors.as_slice());
            self.state = ProbeState::default();
        }
    }
}

pub struct LatencyProber {
    session: Arc<Mutex<ProbeSession>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LatencyProber {
    pub fn start(cfg: &AutoRateConfig) -> Self {
        let session = Arc::new(Mutex::new(ProbeSession::new(cfg)));
        let worker = Arc::clone(&session);
        let handle = thread::Builder::new()
            .name("qos-probe".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                // SAFETY: socket takes only integer arguments. Check the returned descriptor before use.
                let fd = unsafe {
                    libc::socket(
                        libc::AF_INET,
                        libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                        libc::IPPROTO_ICMP,
                    )
                };
                if fd < 0 {
                    eprintln!(
                        "[qos-core] warning: ICMP raw socket unavailable; latency probe disabled"
                    );
                    return;
                }
                // SAFETY: socket returned a new nonnegative descriptor owned only by this thread.
                let socket = unsafe { OwnedFd::from_raw_fd(fd) };
                let fd = socket.as_raw_fd();
                // Filter kernel raw socket to deliver ONLY ICMP Echo Reply (type 0) packets,
                // preventing unrelated ICMP Unreachable/TimeExceeded traffic from flooding the buffer.
                #[cfg(target_os = "linux")]
                {
                    const ICMP_FILTER: libc::c_int = 1;
                    let filter_mask: u32 = !(1u32 << 0);
                    // SAFETY: filter_mask is a live u32 and the kernel copies exactly that many bytes.
                    if unsafe {
                        libc::setsockopt(
                            fd,
                            libc::SOL_RAW,
                            ICMP_FILTER,
                            &filter_mask as *const u32 as *const libc::c_void,
                            std::mem::size_of::<u32>() as libc::socklen_t,
                        )
                    } != 0
                    {
                        eprintln!(
                            "[qos-core] ICMP filter unavailable: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                }
                let ident = (std::process::id() & 0xffff) as u16;
                let mut seq: u16 = 1;
                let mut idx: usize = 0;

                loop {
                    let started = Instant::now();
                    let list = {
                        let session = worker.lock().unwrap_or_else(|p| p.into_inner());
                        if session.stopping {
                            break;
                        }
                        Arc::clone(&session.reflectors)
                    };
                    if !list.is_empty() {
                        let start = idx % list.len();
                        idx = idx.wrapping_add(1);
                        let end = started + ROUND_BUDGET;
                        let (ip, hit, miss) = probe_round(&list, start, |ip| {
                            if Instant::now() >= end {
                                return None;
                            }
                            let rtt = icmp::probe_icmp_once(fd, ip, ident, seq, end);
                            seq = seq.wrapping_add(1);
                            rtt
                        });
                        let mut session = worker.lock().unwrap_or_else(|p| p.into_inner());
                        if Arc::ptr_eq(&list, &session.reflectors) {
                            if let Some(failed) = miss {
                                *session.state.failures.entry(failed).or_default() += 1;
                            }
                            session.state.record_sample(hit, ip);
                        }
                    }
                    let delay = worker.lock().unwrap_or_else(|p| p.into_inner()).interval;
                    thread::park_timeout(delay.saturating_sub(started.elapsed()));
                }
            })
            .map_err(|e| eprintln!("[qos-core] cannot start latency probe: {e}"))
            .ok();
        Self { session, handle }
    }

    pub fn reconfigure(&self, cfg: &AutoRateConfig) {
        self.session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reconfigure(cfg);
        if let Some(handle) = &self.handle {
            handle.thread().unpark();
        }
    }

    pub fn set_load(&self, load: Load) {
        self.session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .state
            .set_load(load);
    }

    pub fn snapshot(&self) -> LatencySnapshot {
        self.session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .state
            .snapshot()
    }
}

impl Drop for LatencyProber {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.session
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .stopping = true;
            handle.thread().unpark();
            if handle.join().is_err() {
                eprintln!("[qos-core] latency probe thread panicked");
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct AutoRateStatus {
    pub enabled: bool,
    pub state: &'static str,
    pub cur_dl_bps: u64,
    pub cur_ul_bps: u64,
    pub dl_min_bps: u64,
    pub dl_max_bps: u64,
    pub ul_min_bps: u64,
    pub ul_max_bps: u64,
    pub rtt_thresh_ms: f64,
    pub adjustments: u64,
}

#[derive(Clone)]
pub struct AutoRateController {
    cfg: AutoRateConfig,
    cur_dl_bps: u64,
    cur_ul_bps: u64,
    congest_streak: [u8; 2],
    last_sequence: Option<u64>,
    state: &'static str,
    adjustments: u64,
}

impl AutoRateController {
    pub fn new(cfg: AutoRateConfig) -> Self {
        let cur_dl = cfg.dl_min_bps.midpoint(cfg.dl_max_bps).max(cfg.dl_min_bps);
        let cur_ul = cfg.ul_min_bps.midpoint(cfg.ul_max_bps).max(cfg.ul_min_bps);
        Self {
            cur_dl_bps: cur_dl,
            cur_ul_bps: cur_ul,
            congest_streak: [0; 2],
            last_sequence: None,
            state: if cfg.enabled { "steady" } else { "monitor" },
            adjustments: 0,
            cfg,
        }
    }

    pub fn reconfigure(&mut self, cfg: AutoRateConfig) {
        if cfg == self.cfg {
            return;
        }
        self.congest_streak = [0; 2];
        if cfg.enabled != self.cfg.enabled || cfg.reflectors != self.cfg.reflectors {
            self.last_sequence = None;
        }
        self.cfg = cfg;
        if !self.cfg.enabled {
            self.state = "monitor";
            return;
        }
        self.cur_dl_bps = self.cur_dl_bps.clamp(
            self.cfg.dl_min_bps,
            self.cfg.dl_max_bps.max(self.cfg.dl_min_bps),
        );
        self.cur_ul_bps = self.cur_ul_bps.clamp(
            self.cfg.ul_min_bps,
            self.cfg.ul_max_bps.max(self.cfg.ul_min_bps),
        );
        self.state = "steady";
    }

    pub fn load(&self, dl: u64, ul: u64) -> Load {
        // A collapsed path can be saturated far below the configured ceiling.
        // Learn a higher idle baseline only below 1 Mbps in both directions.
        if dl >= (self.cur_dl_bps / 4).min(125_000) || ul >= (self.cur_ul_bps / 4).min(125_000) {
            Load::Busy
        } else {
            Load::Idle
        }
    }

    pub fn restore_rates(&mut self, dl: u64, ul: u64) {
        self.cur_dl_bps = dl;
        self.cur_ul_bps = ul;
        self.adjustments = self.adjustments.saturating_sub(1);
        self.state = "write_failed";
    }

    pub fn missing_load(&mut self, sequence: u64) {
        // A missing traffic interval cannot donate its replies to a later vote.
        self.last_sequence = Some(sequence);
        self.congest_streak = [0; 2];
        if self.cfg.enabled {
            self.state = "warming_up";
        }
    }

    /// Runs one 1s AIMD tick. Returns `Some((new_dl_bps, new_ul_bps))` when BPF map needs updating.
    pub fn step(&mut self, dl_bps: u64, ul_bps: u64, lat: &LatencySnapshot) -> Option<(u64, u64)> {
        if self.last_sequence == Some(lat.sequence) {
            return None;
        }
        let rounds = lat
            .sequence
            .saturating_sub(self.last_sequence.unwrap_or(0))
            .min(WINDOW);
        self.last_sequence = Some(lat.sequence);
        let successes = (lat.success_mask & ((1 << rounds) - 1)).count_ones();
        let failures = rounds - u64::from(successes);
        // A whole interval without a reply cannot distinguish a dead reflector
        // from congestion. Hold the cap even when the rolling loss is high.
        if self.cfg.enabled && failures == rounds {
            self.congest_streak = [0; 2];
            self.state = "blackout";
            return None;
        }
        if !self.cfg.enabled || lat.samples < 3 {
            self.congest_streak = [0; 2];
            self.state = if self.cfg.enabled {
                "warming_up"
            } else {
                "monitor"
            };
            return None;
        }

        let prev_dl = self.cur_dl_bps;
        let prev_ul = self.cur_ul_bps;
        let dl_high =
            self.cur_dl_bps > 0 && dl_bps.saturating_mul(100) >= self.cur_dl_bps.saturating_mul(60);
        let ul_high =
            self.cur_ul_bps > 0 && ul_bps.saturating_mul(100) >= self.cur_ul_bps.saturating_mul(60);
        // With sustained RTT inflation, 10 Mbps of real demand is evidence
        // even when an abrupt bottleneck change defeats the relative gate.
        let loaded = |traffic: u64, cap: u64| {
            traffic >= cap / 4 || (lat.delta_ms > self.cfg.rtt_thresh_ms && traffic >= 1_250_000)
        };
        let dl_loaded = loaded(dl_bps, self.cur_dl_bps);
        let ul_loaded = loaded(ul_bps, self.cur_ul_bps);

        if lat.delta_ms > self.cfg.rtt_thresh_ms || lat.loss_pct >= 15.0 {
            // A latency spike is not proof of demand. Require two loaded
            // observations per direction and bound each decrease to 15%.
            let [down, up] = &mut self.congest_streak;
            for (streak, loaded, rate, min) in [
                (down, dl_loaded, &mut self.cur_dl_bps, self.cfg.dl_min_bps),
                (up, ul_loaded, &mut self.cur_ul_bps, self.cfg.ul_min_bps),
            ] {
                *streak = if loaded { streak.saturating_add(1) } else { 0 };
                if *streak >= 2 {
                    *rate = ((u128::from(*rate) * 85 / 100) as u64).max(min);
                    *streak = 0;
                }
            }
            self.state = if prev_dl != self.cur_dl_bps || prev_ul != self.cur_ul_bps {
                "backing_off"
            } else {
                "steady"
            };
        } else {
            self.congest_streak = [0; 2];
            if lat.delta_ms < self.cfg.rtt_thresh_ms * 0.5 && (dl_high || ul_high) {
                // Additive Increase when latency is clean under load
                if dl_high && self.cur_dl_bps < self.cfg.dl_max_bps {
                    let inc = (self.cur_dl_bps / 20).max(250_000); // +5% or +2 Mbps
                    self.cur_dl_bps = self.cur_dl_bps.saturating_add(inc).min(self.cfg.dl_max_bps);
                }
                if ul_high && self.cur_ul_bps < self.cfg.ul_max_bps {
                    let inc = (self.cur_ul_bps / 20).max(125_000); // +5% or +1 Mbps
                    self.cur_ul_bps = self.cur_ul_bps.saturating_add(inc).min(self.cfg.ul_max_bps);
                }
                self.state = "probing_up";
            } else {
                self.state = "steady";
            }
        }

        if self.cur_dl_bps != prev_dl || self.cur_ul_bps != prev_ul {
            self.adjustments = self.adjustments.saturating_add(1);
            Some((self.cur_dl_bps, self.cur_ul_bps))
        } else {
            None
        }
    }

    pub fn status(&self) -> AutoRateStatus {
        AutoRateStatus {
            enabled: self.cfg.enabled,
            state: self.state,
            cur_dl_bps: self.cur_dl_bps,
            cur_ul_bps: self.cur_ul_bps,
            dl_min_bps: self.cfg.dl_min_bps,
            dl_max_bps: self.cfg.dl_max_bps,
            ul_min_bps: self.cfg.ul_min_bps,
            ul_max_bps: self.cfg.ul_max_bps,
            rtt_thresh_ms: self.cfg.rtt_thresh_ms,
            adjustments: self.adjustments,
        }
    }
}

#[cfg(test)]
mod tests;
