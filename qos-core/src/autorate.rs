use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct AutoRateConfig {
    pub enabled: bool,
    pub dl_min_bps: u64,
    pub dl_max_bps: u64,
    pub ul_min_bps: u64,
    pub ul_max_bps: u64,
    pub rtt_thresh_ms: f64,
    pub reflectors: Vec<Ipv4Addr>,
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

#[derive(Default)]
struct ProbeState {
    recent_rtts: VecDeque<(f64, f64, Ipv4Addr)>,
    recent_ok: VecDeque<bool>,
    baseline_and_previous: HashMap<Ipv4Addr, (f64, f64)>,
    jitter_ms: f64,
    last_reflector: String,
    samples: u64,
}

impl ProbeState {
    fn record_sample(&mut self, rtt_ms: Option<f64>, reflector: Ipv4Addr) {
        self.last_reflector = reflector.to_string();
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
            let weight = if rtt < *base { 0.25 } else { 0.005 };
            *base += (rtt - *base) * weight;
            self.recent_rtts.push_back((rtt, *base, reflector));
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
        LatencySnapshot {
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

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Sends a single lightweight ICMP Echo Request over raw socket and returns RTT in ms.
fn probe_icmp_once(fd: libc::c_int, dst: Ipv4Addr, ident: u16, seq: u16) -> Option<f64> {
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // ICMP_ECHO
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(dst.octets()),
        },
        sin_zero: [0; 8],
    };

    let mut rbuf = [0u8; 256];
    // Drain any stale ICMP replies queued during sleep so unrelated packets never cause false loss.
    for _ in 0..64 {
        // SAFETY: recv can write at most the full length of this exclusive byte buffer.
        let drained = unsafe {
            libc::recv(
                fd,
                rbuf.as_mut_ptr() as *mut libc::c_void,
                rbuf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if drained <= 0 {
            break;
        }
    }

    let t0 = Instant::now();
    // SAFETY: pkt and the initialized IPv4 sockaddr remain live for the supplied lengths.
    let sent = unsafe {
        libc::sendto(
            fd,
            pkt.as_ptr() as *const libc::c_void,
            pkt.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return None;
    }

    let deadline = Instant::now() + Duration::from_millis(250);
    let mut recv_iters = 0u32;
    while Instant::now() < deadline && recv_iters < 64 {
        recv_iters += 1;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(250) as libc::c_int;
        // SAFETY: poll receives exactly one writable pollfd and retains no pointer.
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
        if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            break;
        }
        let mut from = addr;
        let mut from_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: rbuf and from are disjoint writable buffers with matching capacities.
        // from_len is initialized to the size of the IPv4 address storage.
        let n = unsafe {
            libc::recvfrom(
                fd,
                rbuf.as_mut_ptr() as *mut libc::c_void,
                rbuf.len(),
                libc::MSG_DONTWAIT,
                &mut from as *mut libc::sockaddr_in as *mut libc::sockaddr,
                &mut from_len,
            )
        };
        if n <= 0 {
            break;
        }
        if n < 28 {
            continue;
        }
        let src_ip = Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr));
        if src_ip != dst {
            continue;
        }
        let n = n as usize;
        let ihl = ((rbuf[0] & 0x0f) as usize) * 4;
        if ihl < 20 || n < ihl + 8 {
            continue;
        }
        // ICMP Echo Reply (type=0, code=0) matching our ident & seq
        if rbuf[ihl] == 0 && rbuf[ihl + 1] == 0 {
            let rid = u16::from_be_bytes([rbuf[ihl + 4], rbuf[ihl + 5]]);
            let rseq = u16::from_be_bytes([rbuf[ihl + 6], rbuf[ihl + 7]]);
            if rid == ident && rseq == seq {
                return Some(t0.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    None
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
        self.interval = Self::interval(cfg);
        if !cfg.reflectors.is_empty() && self.reflectors.as_ref() != cfg.reflectors {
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
                        let mut hit: Option<(f64, Ipv4Addr)> = None;
                        let mut last_ip = list[start];
                        // Fail over across reflectors within a single tick so one ICMP-rate-limited
                        // or dead reflector (e.g. legacy 114.114.114.114) never produces false loss.
                        for offset in 0..list.len() {
                            let ip = list[(start + offset) % list.len()];
                            last_ip = ip;
                            let rtt = probe_icmp_once(fd, ip, ident, seq);
                            seq = seq.wrapping_add(1);
                            if let Some(ms) = rtt {
                                hit = Some((ms, ip));
                                break;
                            }
                            if worker.lock().unwrap_or_else(|p| p.into_inner()).stopping {
                                break;
                            }
                        }
                        let mut session = worker.lock().unwrap_or_else(|p| p.into_inner());
                        // Ignore replies from reflectors removed during a probe.
                        if Arc::ptr_eq(&list, &session.reflectors) {
                            let st = &mut session.state;
                            match hit {
                                Some((ms, ip)) => st.record_sample(Some(ms), ip),
                                None => st.record_sample(None, last_ip),
                            }
                        }
                    }
                    let delay = worker.lock().unwrap_or_else(|p| p.into_inner()).interval;
                    thread::park_timeout(delay);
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
    congest_streak: u32,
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
            congest_streak: 0,
            state: if cfg.enabled { "steady" } else { "monitor" },
            adjustments: 0,
            cfg,
        }
    }

    pub fn reconfigure(&mut self, cfg: AutoRateConfig) {
        self.cfg = cfg;
        if !self.cfg.enabled {
            self.state = "monitor";
            self.congest_streak = 0;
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

    /// Runs one 1s AIMD tick. Returns `Some((new_dl_bps, new_ul_bps))` when BPF map needs updating.
    pub fn step(&mut self, dl_bps: u64, ul_bps: u64, lat: &LatencySnapshot) -> Option<(u64, u64)> {
        if !self.cfg.enabled || lat.samples < 3 {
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
            self.congest_streak = self.congest_streak.saturating_add(1);
            if self.congest_streak >= 2 {
                // Multiplicative Decrease on congested direction(s)
                if dl_loaded || (!dl_loaded && !ul_loaded) {
                    let load = dl_bps.min(self.cur_dl_bps);
                    let target = ((u128::from(load) * 85 / 100) as u64).max(self.cfg.dl_min_bps);
                    self.cur_dl_bps = target;
                }
                if ul_loaded {
                    let load = ul_bps.min(self.cur_ul_bps);
                    let target = ((u128::from(load) * 85 / 100) as u64).max(self.cfg.ul_min_bps);
                    self.cur_ul_bps = target;
                }
                self.state = "backing_off";
            }
        } else {
            self.congest_streak = 0;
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

        let bloat = LatencySnapshot {
            cur_ms: 45.0,
            base_ms: 12.0,
            delta_ms: 33.0,
            jitter_ms: 8.0,
            loss_pct: 0.0,
            grade: "C",
            reflector: "223.5.5.5".to_string(),
            samples: 10,
        };
        // Tick 1: streak=1 (single spike filter)
        assert!(ctrl.step(init_dl, 0, &bloat).is_none());
        // Tick 2: streak=2 -> multiplicative decrease!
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
        assert_eq!(session.state.samples, 1);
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
