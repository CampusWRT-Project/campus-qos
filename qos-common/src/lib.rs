#![no_std]

pub const PRIO_NORMAL: u32 = 0;
pub const PRIO_GAMING_VIP: u32 = 1;
pub const PRIO_BULK_LOW: u32 = 2;

/// Orthogonal skb->mark bit set by CampusGuard nftables (`@live_cdn_ips`) for live-streaming CDN protection.
/// Bit 24 never overlaps dual-WAN policy routing (`0xf0000000`) or UARF fast-path marks (`0x000fffff`).
pub const SKB_MARK_MEDIA_LIVE: u32 = 0x0100_0000;

pub const DEFAULT_BURST_HORIZON_NS: u64 = 30_000_000; // 30 ms max EDT horizon
pub const DEFAULT_GAME_RESERVE_PCT: u32 = 15; // 15% bulk headroom when gaming active
pub const GAME_ACTIVE_WINDOW_NS: u64 = 3_000_000_000; // 3 s hold window after last game pkt
pub const GAME_ACTIVE_MIN_PPS: u32 = 20;
pub const QOS_EBPF_ABI_VERSION: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlobalConfig {
    pub enabled: u32,
    pub lan_ip_be: u32,
    pub lan_mask_be: u32,
    pub game_prio_enabled: u32,
    pub game_reserve_pct: u32,
    /// 1 = mark ECN CE at 75% EDT burst horizon before hard drop.
    pub ecn_enabled: u32,
    /// Global download cap in bytes/sec (0 = unlimited).
    pub dl_rate_bps: u64,
    /// Global upload cap in bytes/sec (0 = unlimited).
    pub ul_rate_bps: u64,
    /// Max virtual-clock horizon in nanoseconds before dropping excess bulk packets.
    pub burst_horizon_ns: u64,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            enabled: 1,
            lan_ip_be: 0,
            lan_mask_be: 0,
            game_prio_enabled: 1,
            game_reserve_pct: DEFAULT_GAME_RESERVE_PCT,
            ecn_enabled: 1,
            dl_rate_bps: 0,
            ul_rate_bps: 0,
            burst_horizon_ns: DEFAULT_BURST_HORIZON_NS,
        }
    }
}

/// All scalar controls, including both FLOW_CAP rates, switch together.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BankConfig {
    pub global: GlobalConfig,
    pub flow_dl: u64,
    pub flow_ul: u64,
    pub media_generation: u32,
    pub abi_version: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PolicySelector {
    pub generation: u32,
    pub active_bank: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MediaEntry {
    pub expires_boot_ns: u64,
    pub media_generation: u32,
    pub lan_ifindex: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LimitClock {
    pub dl_last_ns: u64,
    pub ul_last_ns: u64,
}

/// Per-CPU, indexed by direction (0 down, 1 up).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Reasons {
    pub cas_retries: u64,
    pub cas_exhausted: u64,
    pub horizon_drop: u64,
    pub conservative_charge: u64,
    pub ce_marked: u64,
    pub ce_non_ect: u64,
    pub ce_helper_err: u64,
    pub csum_repair_drop: u64,
    pub missing_limit_clock: u64,
    pub flow_missing: u64,
    pub policy_mismatch: u64,
    pub media_mirror_hits: u64,
    pub media_mirror_expired: u64,
    pub media_flag_hits: u64,
    pub media_admitted_bytes: u64,
    pub media_rejected: u64,
}

#[cfg(feature = "user")]
// SAFETY: repr(C) of padding-free GlobalConfig, two u64s and two u32s.
unsafe impl aya::Pod for BankConfig {}
#[cfg(feature = "user")]
// SAFETY: repr(C) of two contiguous u32s with no invalid bit patterns.
unsafe impl aya::Pod for PolicySelector {}
#[cfg(feature = "user")]
// SAFETY: repr(C) of a u64 followed by two u32s with no padding.
unsafe impl aya::Pod for MediaEntry {}
#[cfg(feature = "user")]
// SAFETY: repr(C) of two contiguous u64 timestamps with no padding.
unsafe impl aya::Pod for LimitClock {}
#[cfg(feature = "user")]
// SAFETY: repr(C) of contiguous u64 counters with no invalid bit patterns.
unsafe impl aya::Pod for Reasons {}

/// Shared EDT virtual-clock timestamps (kept minimal to avoid cross-CPU counter contention).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GlobalClock {
    pub dl_last_ns: u64,
    pub ul_last_ns: u64,
    pub last_game_ns: u64,
    pub last_now_ns: u64,
}

/// Per-flow EDT virtual clock for isolating heavy bulk flows before global ceiling enforcement.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowClock {
    pub last_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientPolicy {
    /// Per-IP download cap in bytes/sec (0 = unlimited).
    pub dl_rate_bps: u64,
    /// Per-IP upload cap in bytes/sec (0 = unlimited).
    pub ul_rate_bps: u64,
    /// 0 = normal, 1 = gaming VIP (P0 fast-lane), 2 = bulk low priority.
    pub priority: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientState {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_pkts: u64,
    pub tx_pkts: u64,
    pub dl_dropped: u64,
    pub ul_dropped: u64,
    pub game_pkts: u64,
    pub game_bytes: u64,
    pub tcp_pkts: u64,
    pub udp_pkts: u64,
    pub last_seen_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GlobalState {
    pub dl_last_ns: u64,
    pub ul_last_ns: u64,
    pub last_game_ns: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_rx_pkts: u64,
    pub total_tx_pkts: u64,
    pub total_game_pkts: u64,
    pub total_game_bytes: u64,
    pub total_ack_pkts: u64,
    pub total_dl_dropped: u64,
    pub total_ul_dropped: u64,
    pub per_ip_dl_dropped: u64,
    pub per_ip_ul_dropped: u64,
    pub global_dl_dropped: u64,
    pub global_ul_dropped: u64,
    pub total_ecn_marked: u64,
    pub total_bypassed_local: u64,
    // Protocol breakdown
    pub tcp_bytes: u64,
    pub tcp_pkts: u64,
    pub udp_bytes: u64,
    pub udp_pkts: u64,
    pub icmp_pkts: u64,
    pub ipv6_bytes: u64,
    pub ipv6_pkts: u64,
    // Priority tier breakdown (P0 gaming/voice/ack, P1-media live stream, P1 normal, P2 low-prio bulk)
    pub p0_bytes: u64,
    pub p0_pkts: u64,
    pub media_bytes: u64,
    pub media_pkts: u64,
    pub p1_bytes: u64,
    pub p1_pkts: u64,
    pub p2_bytes: u64,
    pub p2_pkts: u64,
    // Packet size histogram (<=128B, 129-512B, 513-1024B, >1024B)
    pub sz_tiny_pkts: u64,
    pub sz_small_pkts: u64,
    pub sz_med_pkts: u64,
    pub sz_large_pkts: u64,
    // Latest monotonic clock seen in eBPF (for game_active calculation in userspace)
    pub last_now_ns: u64,
}

#[cfg(feature = "user")]
// SAFETY: repr(C) with six u32 fields followed by three aligned u64 fields.
// No padding or invalid integer bit patterns can cross the map boundary.
unsafe impl aya::Pod for GlobalConfig {}
#[cfg(feature = "user")]
// SAFETY: repr(C) with four contiguous u64 timestamps.
// No padding or invalid integer bit patterns can cross the map boundary.
unsafe impl aya::Pod for GlobalClock {}
#[cfg(feature = "user")]
// SAFETY: repr(C) with one u64 timestamp.
// No padding or invalid integer bit patterns can cross the map boundary.
unsafe impl aya::Pod for FlowClock {}
#[cfg(feature = "user")]
// SAFETY: repr(C) with two u64 rates followed by two u32 fields.
// No padding or invalid integer bit patterns can cross the map boundary.
unsafe impl aya::Pod for ClientPolicy {}
#[cfg(feature = "user")]
// SAFETY: repr(C) with eleven contiguous u64 counters and timestamps.
// No padding or invalid integer bit patterns can cross the map boundary.
unsafe impl aya::Pod for ClientState {}
#[cfg(feature = "user")]
// SAFETY: repr(C) with only contiguous u64 counters and timestamps.
// No padding or invalid integer bit patterns can cross the map boundary.
unsafe impl aya::Pod for GlobalState {}

/// Packs `(proto, port)` into a BPF `PORT_POLICY` map key.
#[inline(always)]
pub fn custom_port_key(proto: u8, port: u16) -> u32 {
    ((proto as u32) << 16) | (port as u32)
}

/// Zero alone denotes unlimited. Splitting the quotient keeps even u64::MAX safe.
#[inline(always)]
pub fn scaled_limit(base: u64, keep_pct: u64) -> u64 {
    if base == 0 {
        return 0;
    }
    let keep = keep_pct.min(100);
    ((base / 100) * keep + (base % 100) * keep / 100)
        .max(1)
        .min(base)
}

/// Computes virtual serialization time in nanoseconds for `pkt_len` bytes at `rate_bps` bytes/sec.
#[inline(always)]
pub fn pkt_time_ns(pkt_len: u64, rate_bps: u64) -> u64 {
    if rate_bps == 0 {
        return 0;
    }
    // __sk_buff.len includes the full GSO payload. Charge up to its u32 width,
    // even for BIG TCP. Round up so a finite clock always advances.
    let ns = pkt_len.min(u32::MAX as u64) * 1_000_000_000;
    if ns == 0 {
        0
    } else {
        1 + (ns - 1) / rate_bps
    }
}

/// The BPF caller supplies the atomic operation. Host tests can inject
/// competing writers at each attempt without approximating the datapath.
pub mod edt {
    use super::{pkt_time_ns, DEFAULT_BURST_HORIZON_NS};
    pub const PASS: u32 = 0;
    pub const SIGNAL: u32 = 1;
    pub const HORIZON: u32 = 2;
    pub const EXHAUSTED: u32 = 3;

    /// Low two bits are the disposition, higher bits count failed CAS attempts.
    /// The callback returns the previous clock from compare-exchange.
    #[inline(always)]
    pub fn reserve(
        mut prev: u64,
        now: u64,
        len: u64,
        rate: u64,
        horizon: u64,
        mut exchange: impl FnMut(u64, u64) -> u64,
    ) -> u32 {
        let delta = pkt_time_ns(len, rate);
        let window = if horizon == 0 || horizon > 10_000_000_000 {
            DEFAULT_BURST_HORIZON_NS
        } else {
            horizon
        };
        let ahead = delta.max(window);
        for attempt in 0..4 {
            let base = prev.max(now);
            if base - now > ahead - delta || base > u64::MAX - delta {
                return attempt * 4 + HORIZON;
            }
            let next = base + delta;
            let actual = exchange(prev, next);
            if actual == prev {
                return attempt * 4
                    + if next - now > (ahead / 4) * 3 + ((ahead % 4) * 3) / 4 {
                        SIGNAL
                    } else {
                        PASS
                    };
            }
            prev = actual;
        }
        4 * 4 + EXHAUSTED
    }
}

/// Checks if a UDP or TCP port belongs to real-time competitive gaming traffic
/// (excludes generic DNS/STUN/background services so idle routers do not stick `game_active=true`).
#[inline(always)]
pub fn is_realtime_game_port(proto: u8, port: u16) -> bool {
    if proto == 17 {
        (5000..=5500).contains(&port)
            || (7000..=9000).contains(&port)
            || (10000..=10100).contains(&port)
            || (17000..=18000).contains(&port)
            || (20000..=22100).contains(&port)
            || (27000..=27200).contains(&port)
    } else if proto == 6 {
        port == 2099
            || port == 5222
            || port == 5223
            || (8393..=8400).contains(&port)
            || port == 10012
            || port == 14000
    } else {
        false
    }
}

/// Checks if a UDP or TCP port belongs to common competitive gaming / voice / DNS fast-lane traffic.
#[inline(always)]
pub fn is_gaming_port(proto: u8, port: u16) -> bool {
    if proto == 17 && (port == 53 || (3478..=3479).contains(&port)) {
        return true;
    }
    is_realtime_game_port(proto, port)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum CustomPort {
    Miss,
    Hit,
}

/// Pure P0 fast-lane classifier shared between eBPF and host unit tests.
#[inline(always)]
pub fn classify_p0_packet(
    proto: u8,
    payload_hint: u16,
    sport: u16,
    dport: u16,
    client_prio: u32,
    custom_port: CustomPort,
) -> bool {
    if client_prio == PRIO_GAMING_VIP {
        return true;
    }
    if proto == 1 || proto == 58 {
        return true;
    }
    if proto == 17 {
        if is_gaming_port(17, sport) || is_gaming_port(17, dport) || custom_port == CustomPort::Hit
        {
            return true;
        }
        if payload_hint <= 320 && sport != 443 && dport != 443 {
            return true;
        }
        return false;
    }
    if proto == 6 {
        if payload_hint == 0 {
            return true;
        }
        if is_gaming_port(6, sport) || is_gaming_port(6, dport) || custom_port == CustomPort::Hit {
            return true;
        }
    }
    false
}

/// Updates a per-CPU 1-second real-game PPS window and returns `true` only once the
/// packet rate in the current second reaches `GAME_ACTIVE_MIN_PPS`.
#[inline(always)]
pub fn record_game_pps_window(win_sec: &mut u64, pps: &mut u32, now_ns: u64) -> bool {
    let cur_sec = now_ns / 1_000_000_000;
    if *win_sec != cur_sec {
        *win_sec = cur_sec;
        *pps = 1;
    } else {
        *pps = pps.saturating_add(1);
    }
    *pps >= GAME_ACTIVE_MIN_PPS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_value_sizes_match_abi_v3() {
        use core::mem::size_of;
        assert_eq!(QOS_EBPF_ABI_VERSION, 3);
        assert_eq!(size_of::<MediaEntry>(), 16);
        assert_eq!(size_of::<BankConfig>(), 72);
        assert_eq!(size_of::<PolicySelector>(), 8);
        assert_eq!(size_of::<LimitClock>(), 16);
        assert_eq!(size_of::<Reasons>(), 128);
        assert_eq!(size_of::<GlobalConfig>(), 48);
        assert_eq!(size_of::<GlobalClock>(), 32);
        assert_eq!(size_of::<FlowClock>(), 8);
        assert_eq!(size_of::<ClientPolicy>(), 24);
        assert_eq!(size_of::<ClientState>(), 88);
        assert_eq!(size_of::<GlobalState>(), 304);
    }

    #[test]
    fn scaled_limit_is_finite_and_monotone() {
        assert_eq!(scaled_limit(62_500, 85), 53_125);
        assert_eq!(scaled_limit(1, 80), 1);
        for base in [
            0,
            1,
            62_500,
            124_999,
            125_000,
            125_001,
            1_250_000_000,
            30_000_000_000,
            u64::MAX,
        ] {
            for keep in (0..=101).chain([u64::MAX]) {
                let exact = u128::from(base) * u128::from(keep.min(100)) / 100;
                assert_eq!(scaled_limit(base, keep), (exact as u64).max(1).min(base));
            }
        }
    }

    #[test]
    fn bounded_cas_refreshes_without_a_blind_store() {
        for losses in 0..=4 {
            let mut calls = 0;
            let mut clock = 100;
            let code = edt::reserve(clock, 100, 1, 1_000_000_000, 10, |prev, next| {
                assert_eq!(prev, clock);
                assert_eq!(next, prev + 1);
                if calls < losses {
                    clock += 2;
                }
                calls += 1;
                let actual = clock;
                if actual == prev {
                    clock = next;
                }
                actual
            });
            assert_eq!(code >> 2, losses);
            assert_eq!(calls, (losses + 1).min(4));
            if losses == 4 {
                assert_eq!((code & 3, clock), (edt::EXHAUSTED, 108));
            } else {
                assert_eq!(clock, 101 + u64::from(losses) * 2);
                assert_eq!(code & 3, edt::PASS);
            }
        }
        assert_eq!(edt::reserve(0, 0, 3, 1_000_000_000, 4, |p, _| p), edt::PASS);
        assert_eq!(
            edt::reserve(0, 0, 4, 1_000_000_000, 4, |p, _| p),
            edt::SIGNAL
        );
        assert_eq!(
            edt::reserve(1, 0, 4, 1_000_000_000, 4, |_, _| panic!()),
            edt::HORIZON
        );
        assert_eq!(edt::reserve(0, 0, 1500, 1, 4, |p, _| p), edt::SIGNAL);
    }

    #[test]
    fn pkt_time_ns_math_is_accurate() {
        assert_eq!(pkt_time_ns(1500, 10_000_000), 150_000);
        assert_eq!(pkt_time_ns(1500, 0), 0);
        assert_eq!(pkt_time_ns(1, u64::MAX), 1);
        assert_eq!(pkt_time_ns(131_072, 1), 131_072_000_000_000);
        assert_eq!(pkt_time_ns(u64::MAX, 1), u32::MAX as u64 * 1_000_000_000);
    }

    #[test]
    fn gaming_port_classifier_matches_valorant_deadlock_and_dns() {
        assert!(is_gaming_port(17, 27032));
        assert!(is_gaming_port(17, 7500));
        assert!(is_gaming_port(17, 53));
        assert!(is_realtime_game_port(17, 27032));
        assert!(!is_realtime_game_port(17, 53));
        assert!(!is_realtime_game_port(17, 3478));
        assert!(is_gaming_port(6, 5223));
        assert!(is_gaming_port(6, 10012));
        assert!(!is_gaming_port(6, 443));
        assert!(!is_gaming_port(6, 80));
    }

    #[test]
    fn classify_p0_udp_7500_requires_min_pps_for_game_active() {
        let mut win_sec = 0u64;
        let mut pps = 0u32;
        let mut last_game_ns = 0u64;
        let base_ns = 10_000_000_000u64;

        // Single UDP dport 7500 packet: classified as P0, but must NOT trigger game_active.
        assert!(classify_p0_packet(
            17,
            120,
            50000,
            7500,
            PRIO_NORMAL,
            CustomPort::Miss
        ));
        assert!(is_realtime_game_port(17, 7500));
        if record_game_pps_window(&mut win_sec, &mut pps, base_ns) {
            last_game_ns = base_ns;
        }
        assert_eq!(
            last_game_ns, 0,
            "single UDP 7500 packet must not set game_active"
        );

        // 25 consecutive UDP dport 7500 packets within 1 second: must set game_active.
        win_sec = 0;
        pps = 0;
        last_game_ns = 0;
        for i in 0..25u64 {
            let ts = base_ns + i * 20_000_000; // 50 pps within the same 1s window
            assert!(classify_p0_packet(
                17,
                120,
                50000,
                7500,
                PRIO_NORMAL,
                CustomPort::Miss
            ));
            if record_game_pps_window(&mut win_sec, &mut pps, ts) {
                last_game_ns = ts;
            }
        }
        assert!(
            last_game_ns > 0
                && (base_ns + 500_000_000).saturating_sub(last_game_ns) < GAME_ACTIVE_WINDOW_NS,
            "25 consecutive UDP 7500 packets must set game_active"
        );
    }

    #[test]
    fn tcp_small_payload_is_not_p0_fastlane() {
        assert!(classify_p0_packet(
            6,
            0,
            50000,
            443,
            PRIO_NORMAL,
            CustomPort::Miss
        ));
        assert!(!classify_p0_packet(
            6,
            60,
            50000,
            443,
            PRIO_NORMAL,
            CustomPort::Miss
        ));
    }
}
