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
    pub last_ok: bool,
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
            last_ok: false,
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

#[derive(Default)]
struct ProbeState {
    idle_since: Option<u64>,
    sequence: u64,
    failures: HashMap<Ipv4Addr, u64>,
    last_success: HashMap<Ipv4Addr, u64>,
    recent_rtts: VecDeque<(f64, f64, Ipv4Addr)>,
    recent_ok: VecDeque<bool>,
    baseline_and_previous: HashMap<Ipv4Addr, (f64, f64)>,
    jitter_ms: f64,
    last_reflector: String,
    samples: u64,
}

impl ProbeState {
    fn set_load(&mut self, load: Load) {
        if load == Load::Idle {
            self.idle_since.get_or_insert(self.sequence);
        } else {
            self.idle_since = None;
        }
    }
    fn record_sample(&mut self, rtt_ms: Option<f64>, reflector: Ipv4Addr) {
        self.sequence = self.sequence.wrapping_add(1);
        self.last_reflector = reflector.to_string();
        if rtt_ms.is_some() {
            self.last_success.insert(reflector, self.sequence);
        } else {
            *self.failures.entry(reflector).or_default() += 1;
        }
        if self.recent_ok.len() >= 20 {
            self.recent_ok.pop_front();
        }
        if let Some(rtt) = rtt_ms {
            self.recent_ok.push_back(true);
            self.samples = self.samples.saturating_add(1);
            if self.recent_rtts.len() >= 5 {
                self.recent_rtts.pop_front();
            }

            // Track baseline RTT per reflector so failing over to a farther reflector
            // never triggers a false bufferbloat backoff.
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
            self.recent_rtts.push_back((rtt, *base, reflector));
            self.jitter_ms = self.jitter_ms * 0.875 + (rtt - *prev).abs() * 0.125;
            *prev = rtt;
        } else {
            self.recent_ok.push_back(false);
            if !self.recent_ok.contains(&true) {
                self.samples = 0;
                self.recent_rtts.clear();
                self.baseline_and_previous.clear();
                self.jitter_ms = 0.0;
            }
        }
    }

    fn snapshot(&self) -> LatencySnapshot {
        let total_ok = self.recent_ok.len();
        let failed = self.recent_ok.iter().filter(|&&ok| !ok).count();
        let loss_pct = if total_ok > 0 {
            (failed as f64 * 100.0) / total_ok as f64
        } else {
            0.0
        };
        let all_recent_failed = total_ok > 0 && failed == total_ok;
        // Compare each probe with its own baseline before taking the median.
        // Mixing absolute RTTs would penalize a healthy low-latency reflector.
        let (cur_ms, base_ms, reflector) = if self.recent_rtts.is_empty() {
            (0.0, 0.0, self.last_reflector.clone())
        } else {
            let mut sorted: Vec<_> = self.recent_rtts.iter().copied().collect();
            sorted.sort_by(|a, b| (a.0 - a.1).total_cmp(&(b.0 - b.1)));
            let (rtt, base, ip) = sorted[sorted.len() / 2];
            (rtt, base, ip.to_string())
        };
        let delta_ms = (cur_ms - base_ms).max(0.0);
        let grade = if all_recent_failed {
            "N/A"
        } else {
            bufferbloat_grade(delta_ms, self.samples)
        };
        let mut failures: Vec<_> = self.failures.iter().map(|(&ip, &n)| (ip, n)).collect();
        failures.sort_unstable();
        LatencySnapshot {
            sequence: self.sequence,
            last_ok: self.recent_ok.back() == Some(&true),
            covered: self
                .last_success
                .values()
                .filter(|&&seq| self.sequence.saturating_sub(seq) < 20)
                .count(),
            failures,
            cur_ms,
            base_ms,
            delta_ms,
            jitter_ms: self.jitter_ms,
            loss_pct,
            grade,
            reflector,
            samples: self.samples,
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
        if dl >= self.cur_dl_bps / 4 || ul >= self.cur_ul_bps / 4 {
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

    pub fn missing_load(&mut self) {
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
        self.last_sequence = Some(lat.sequence);
        if !self.cfg.enabled || lat.samples < 3 || !lat.last_ok {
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
        let dl_loaded =
            self.cur_dl_bps > 0 && dl_bps.saturating_mul(100) >= self.cur_dl_bps.saturating_mul(25);
        let ul_loaded =
            self.cur_ul_bps > 0 && ul_bps.saturating_mul(100) >= self.cur_ul_bps.saturating_mul(25);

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
mod tests {
    use super::*;

    #[test]
    fn aimd_backs_off_on_bufferbloat_and_recovers_when_clean() {
        let cfg = AutoRateConfig {
            enabled: true,
            dl_min_bps: 2_500_000,  // 20 Mbps
            dl_max_bps: 50_000_000, // 400 Mbps
            ul_min_bps: 1_250_000,
            ul_max_bps: 12_500_000,
            rtt_thresh_ms: 15.0,
            reflectors: vec![],
        };
        let mut ctrl = AutoRateController::new(cfg);
        let init_dl = ctrl.status().cur_dl_bps;

        let mut bloat = LatencySnapshot {
            cur_ms: 45.0,
            base_ms: 12.0,
            delta_ms: 33.0,
            jitter_ms: 8.0,
            loss_pct: 0.0,
            grade: "C",
            reflector: "223.5.5.5".to_string(),
            samples: 10,
            sequence: 1,
            last_ok: true,
            ..Default::default()
        };
        // Tick 1: streak=1 (single spike filter)
        assert!(ctrl.step(init_dl, 0, &bloat).is_none());
        // Tick 2: streak=2 -> multiplicative decrease!
        assert!(ctrl.step(init_dl, 0, &bloat).is_none());
        bloat.sequence += 1;
        let dec = ctrl.step(init_dl, 0, &bloat).expect("should back off");
        assert!(dec.0 < init_dl);
        assert_eq!(ctrl.status().state, "backing_off");

        let clean = LatencySnapshot {
            cur_ms: 13.0,
            base_ms: 12.0,
            delta_ms: 1.0,
            jitter_ms: 0.5,
            loss_pct: 0.0,
            grade: "A+",
            reflector: "223.5.5.5".to_string(),
            samples: 12,
            sequence: 3,
            last_ok: true,
            ..Default::default()
        };
        // Clean + high load -> additive increase!
        let inc = ctrl.step(dec.0, 0, &clean).expect("should probe up");
        assert!(inc.0 > dec.0);
        assert_eq!(ctrl.status().state, "probing_up");
    }

    #[test]
    fn reconfigure_changes_cadence_and_discards_only_obsolete_samples() {
        let mut cfg = AutoRateConfig::default();
        let mut session = ProbeSession::new(&cfg);
        assert_eq!(session.interval, Duration::from_secs(3));
        session.state.record_sample(Some(15.0), cfg.reflectors[0]);
        cfg.enabled = true;
        session.reconfigure(&cfg);
        assert_eq!(session.interval, Duration::from_millis(500));
        assert_eq!(session.state.samples, 0);
        cfg.reflectors = vec![Ipv4Addr::LOCALHOST];
        session.reconfigure(&cfg);
        assert_eq!(session.state.samples, 0);
        assert_eq!(&*session.reflectors, &cfg.reflectors);
    }

    #[test]
    fn rotating_reflectors_do_not_manufacture_congestion() {
        let mut state = ProbeState::default();
        for (ip, ms) in [(1, 85.0), (2, 80.0), (3, 5.0)] {
            state.record_sample(Some(ms), Ipv4Addr::new(192, 0, 2, ip));
        }
        assert_eq!(state.snapshot().delta_ms, 0.0);
        assert_eq!(state.snapshot().jitter_ms, 0.0);
        state.record_sample(Some(93.0), Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(state.snapshot().jitter_ms, 1.0);
    }

    #[test]
    fn idle_rtt_never_collapses_rates_or_penalizes_the_other_direction() {
        let mut controller = AutoRateController::new(AutoRateConfig {
            enabled: true,
            ..Default::default()
        });
        let init = controller.status();
        let mut lat = LatencySnapshot {
            samples: 5,
            last_ok: true,
            delta_ms: 40.0,
            ..Default::default()
        };
        for seq in 1..=60 {
            lat.sequence = seq;
            assert!(controller.step(0, 0, &lat).is_none());
        }
        let mbps = controller.status().cur_dl_bps / 125000;
        assert_eq!(mbps, 260);
        println!("B10 sixty idle congested samples: 260 -> {mbps} Mbps");
        for seq in 61..=62 {
            lat.sequence = seq;
            controller.step(0, init.cur_ul_bps / 4, &lat);
        }
        assert_eq!(controller.status().cur_dl_bps, init.cur_dl_bps);
        assert_eq!(controller.status().cur_ul_bps, init.cur_ul_bps * 85 / 100);
    }

    #[test]
    fn sustained_load_does_not_teach_a_queue_as_baseline() {
        let mut state = ProbeState::default();
        state.set_load(Load::Busy);
        let ips = AutoRateConfig::default().reflectors;
        for &ip in &ips {
            state.record_sample(Some(10.0), ip);
        }
        let mut before = 10.0;
        for _ in 0..200 {
            before += (50.0 - before) * 0.005;
            for &ip in &ips {
                state.record_sample(Some(50.0), ip);
            }
        }
        let after = state.snapshot().delta_ms;
        assert!(50.0 - before < 15.0 && after == 40.0);
        assert_eq!(state.snapshot().covered, 3);
        println!(
            "B11 +40ms after 300s, 3 rotating reflectors: {:.3} -> {after} ms",
            50.0 - before
        );
    }

    #[test]
    fn bounded_round_reports_individual_failures_even_with_failover() {
        let ips = AutoRateConfig::default().reflectors;
        let mut attempts = 0;
        let (ip, rtt, miss) = probe_round(&ips, 0, |_| {
            attempts += 1;
            None
        });
        assert_eq!((ip, rtt, miss), (ips[1], None, Some(ips[0])));
        assert_eq!(attempts, 2);
        assert_eq!(ATTEMPT_TIMEOUT * attempts, ROUND_BUDGET);
        let mut ok = 0;
        probe_round(&ips, 0, |_| {
            ok += 1;
            Some(12.0)
        });
        assert_eq!(ok, 1);
        let (_, reply, failed) = probe_round(&ips, 0, |ip| (ip == ips[1]).then_some(12.0));
        assert_eq!((reply, failed), (Some(12.0), Some(ips[0])));
        println!(
            "B12 silent round attempts {} -> {attempts}, timeout budget {} -> {} ms",
            ips.len(),
            250 * ips.len(),
            ROUND_BUDGET.as_millis()
        );
    }

    #[test]
    fn grades_map_cleanly() {
        assert_eq!(bufferbloat_grade(2.1, 5), "A+");
        assert_eq!(bufferbloat_grade(10.0, 5), "A");
        assert_eq!(bufferbloat_grade(22.0, 5), "B");
        assert_eq!(bufferbloat_grade(45.0, 5), "C");
        assert_eq!(bufferbloat_grade(90.0, 5), "D");
    }

    #[test]
    fn total_recent_loss_reports_na_instead_of_stale_rtt() {
        let mut st = ProbeState::default();
        let ip = Ipv4Addr::new(223, 5, 5, 5);
        st.record_sample(Some(7.17), ip);
        assert_eq!(st.snapshot().grade, "A+");
        // 20 consecutive failures roll the single old success out of the loss window
        for _ in 0..20 {
            st.record_sample(None, ip);
        }
        let snap = st.snapshot();
        assert_eq!(snap.loss_pct, 100.0);
        assert_eq!(snap.cur_ms, 0.0);
        assert_eq!(snap.delta_ms, 0.0);
        assert_eq!(snap.grade, "N/A");
        // Recovery immediately restores valid RTT & grade
        st.record_sample(Some(8.0), ip);
        let rec = st.snapshot();
        assert!(rec.loss_pct < 100.0);
        assert!(rec.cur_ms > 0.0);
        assert_eq!(rec.cur_ms, 8.0);
        assert_ne!(rec.grade, "N/A");
    }
}
