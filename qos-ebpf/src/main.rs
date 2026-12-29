#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features, reason = "EDT clock updates use the nightly atomic_cxchg intrinsic")]

use core::intrinsics::{atomic_cxchg, AtomicOrdering};

use aya_ebpf::{
    bindings::TC_ACT_SHOT,
    helpers::{bpf_ktime_get_ns, bpf_l3_csum_replace, bpf_skb_load_bytes, bpf_skb_store_bytes},
    macros::{classifier, map},
    maps::{Array, HashMap, LruHashMap, PerCpuArray},
    programs::TcContext,
};
use qos_common::{
    classify_p0_packet, custom_port_key, is_realtime_game_port, pkt_time_ns,
    record_game_pps_window, ClientPolicy, ClientState, FlowClock, GlobalClock, GlobalConfig,
    GlobalState, DEFAULT_BURST_HORIZON_NS, GAME_ACTIVE_WINDOW_NS, PRIO_BULK_LOW, PRIO_GAMING_VIP,
    SKB_MARK_MEDIA_LIVE,
};

// Return TCX_NEXT (-1 == TC_ACT_UNSPEC) so co-resident TCX programs on br-lan
// (e.g. uarf-ebpf) always execute regardless of attachment order.
const TC_ACT_OK: i32 = -1;

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct QosScratch {
    pub flow_buf: [u8; 16],
    pub game_sec: u64,
}

#[map]
static GLOBAL_CFG: Array<GlobalConfig> = Array::with_max_entries(1, 0);

#[map]
static GLOBAL_CLOCK: Array<GlobalClock> = Array::with_max_entries(1, 0);

#[map]
static GAME_PPS: PerCpuArray<u32> = PerCpuArray::with_max_entries(1, 0);

#[map]
static SCRATCH: PerCpuArray<QosScratch> = PerCpuArray::with_max_entries(1, 0);

#[map]
static FLOW_CLOCK: LruHashMap<u32, FlowClock> = LruHashMap::with_max_entries(4096, 0);

/// Optional per-flow rate ceiling (`[0]` = download bytes/sec, `[1]` = upload bytes/sec).
/// Populated by `qos-core` when CampusMWAN multi-WAN synergy is active (`>= 2` healthy lines)
/// so a single elephant TCP/UDP flow cannot saturate one WAN link while aggregate multi-flow
/// traffic still reaches the full `N * per_wan_rate` global ceiling. `0` = use `global_rate`.
#[map]
static FLOW_CAP: Array<u64> = Array::with_max_entries(2, 0);

#[map]
static GLOBAL_STATS: PerCpuArray<GlobalState> = PerCpuArray::with_max_entries(1, 0);

#[map]
static CLIENT_POLICY: HashMap<u32, ClientPolicy> = HashMap::with_max_entries(256, 0);

#[map]
static CLIENT_STATE: LruHashMap<u32, ClientState> = LruHashMap::with_max_entries(512, 0);

#[map]
static CUSTOM_PORTS: HashMap<u32, u8> = HashMap::with_max_entries(256, 0);

/// Optional fast-path skip flags populated by `qos-core` (0 = full backward-compatible lookups):
/// bit 0 = skip `CLIENT_POLICY` HashMap lookup when no per-client rules exist;
/// bit 1 = skip `CUSTOM_PORTS` HashMap lookups when no custom ports exist.
#[map]
static OPT_FLAGS: Array<u32> = Array::with_max_entries(1, 0);

const OPT_SKIP_CLIENT_POLICY: u32 = 1 << 0;
const OPT_SKIP_CUSTOM_PORTS: u32 = 1 << 1;

const LAST_NOW_THROTTLE_NS: u64 = 250_000_000;
const LAST_SEEN_THROTTLE_NS: u64 = 1_000_000_000;

const EDT_PASS: u32 = 0;
const EDT_MARK_ECN: u32 = 1;
const EDT_DROP: u32 = 2;

#[inline(always)]
fn read_be16(buf: &[u8], off: usize) -> u16 {
    ((buf[off] as u16) << 8) | (buf[off + 1] as u16)
}

#[inline(always)]
fn read_be32(buf: &[u8], off: usize) -> u32 {
    ((buf[off] as u32) << 24)
        | ((buf[off + 1] as u32) << 16)
        | ((buf[off + 2] as u32) << 8)
        | (buf[off + 3] as u32)
}

#[inline(always)]
fn is_local_or_multicast(ip_be: u32) -> bool {
    let b0 = (ip_be >> 24) as u8;
    b0 == 0 || b0 == 127 || b0 >= 224
}

#[inline(always)]
fn matches_custom_port(opt_flags: u32, proto: u8, sport: u16, dport: u16) -> bool {
    if (opt_flags & OPT_SKIP_CUSTOM_PORTS) != 0 || (proto != IPPROTO_UDP && proto != IPPROTO_TCP) {
        return false;
    }
    let ks = custom_port_key(proto, sport);
    // SAFETY: Only presence is tested. No reference to the source-port value survives this lookup.
    if unsafe { CUSTOM_PORTS.get(&ks) }.is_some() {
        return true;
    }
    let kd = custom_port_key(proto, dport);
    // SAFETY: Only the Option discriminant is used, even if userspace replaces this port.
    unsafe { CUSTOM_PORTS.get(&kd) }.is_some()
}

#[inline(always)]
fn atomic_load_u64(ptr: *mut u64) -> u64 {
    // SAFETY: Callers pass an aligned, initialized u64 in a live map value.
    // Volatile access alone does not synchronize concurrent writers.
    unsafe { core::ptr::read_volatile(ptr) }
}

#[inline(always)]
fn atomic_store_u64(ptr: *mut u64, val: u64) {
    // SAFETY: The destination is a writable, aligned map clock field. This store
    // requires serialized writers to avoid losing concurrent updates.
    unsafe {
        core::ptr::write_volatile(ptr, val);
    }
}

#[inline(always)]
fn maybe_update_last_now(clk_ptr: *mut GlobalClock, now: u64) {
    // Throttle shared cache-line writes to 4 Hz instead of per-packet so dual-core
    // ingress/egress never bounce GLOBAL_CLOCK across cores on every packet.
    // SAFETY: GLOBAL_CLOCK[0] was checked by the caller and its u64 fields are aligned.
    let prev = unsafe { atomic_load_u64(&mut (*clk_ptr).last_now_ns) };
    if now.saturating_sub(prev) >= LAST_NOW_THROTTLE_NS {
        // SAFETY: The same fixed array slot remains writable for the duration of this hook.
        unsafe { atomic_store_u64(&mut (*clk_ptr).last_now_ns, now) };
    }
}

#[inline(always)]
fn is_real_game_traffic(
    proto: u8,
    sport: u16,
    dport: u16,
    client_prio: u32,
    custom_hit: bool,
) -> bool {
    if client_prio == PRIO_GAMING_VIP || custom_hit {
        return true;
    }
    if proto == IPPROTO_UDP || proto == IPPROTO_TCP {
        return is_realtime_game_port(proto, sport) || is_realtime_game_port(proto, dport);
    }
    false
}

/// Applies lock-free multi-CPU virtual-clock EDT token bucket with 75% ECN early-marking threshold.
#[inline(never)]
fn edt_check_and_advance(
    last_ns_ptr: *mut u64,
    now: u64,
    pkt_len: u64,
    rate_bps: u64,
    horizon_ns: u64,
) -> u32 {
    if rate_bps == 0 {
        return EDT_PASS;
    }
    let now = now & 0x3fff_ffff_ffff_ffff;
    let delta = pkt_time_ns(pkt_len, rate_bps);
    let raw_ahead = if horizon_ns > 0 && horizon_ns <= 10_000_000_000 {
        horizon_ns
    } else {
        DEFAULT_BURST_HORIZON_NS
    };
    // Always allow at least one packet's serialization time so low rates (e.g. 40 KB/s)
    // never permanently drop 100% of full-MTU packets.
    let max_ahead = if delta > raw_ahead { delta } else { raw_ahead };
    let limit = now.wrapping_add(max_ahead);
    let ecn_limit = now.wrapping_add((max_ahead * 3) >> 2);
    let mut prev = atomic_load_u64(last_ns_ptr) & 0x3fff_ffff_ffff_ffff;
    let mut attempt = 0u32;
    while attempt < 2 {
        let base = if prev > now { prev } else { now };
        let next = base.wrapping_add(delta);
        if next > limit {
            return EDT_DROP;
        }
        // SAFETY: The caller supplies an aligned u64 clock in writable map storage.
        // All competing accesses to this field must also be atomic.
        let (actual, ok) = unsafe {
            atomic_cxchg::<u64, { AtomicOrdering::Relaxed }, { AtomicOrdering::Relaxed }>(
                last_ns_ptr,
                prev,
                next,
            )
        };
        if ok {
            return if next > ecn_limit {
                EDT_MARK_ECN
            } else {
                EDT_PASS
            };
        }
        prev = actual & 0x3fff_ffff_ffff_ffff;
        attempt += 1;
    }
    let base = if prev > now { prev } else { now };
    let next = base.wrapping_add(delta);
    if next > limit {
        return EDT_DROP;
    }
    atomic_store_u64(last_ns_ptr, next);
    if next > ecn_limit {
        EDT_MARK_ECN
    } else {
        EDT_PASS
    }
}

/// Inserts a zero-initialized `ClientState` entry in a separate leaf frame so its 104-byte
/// stack initializer never adds to the combined stack depth of IPv4/IPv6 shaping paths.
#[inline(never)]
fn insert_client_state(client_ip: u32, now: u64) {
    let init = ClientState {
        last_seen_ns: now,
        ..Default::default()
    };
    let _ = CLIENT_STATE.insert(&client_ip, &init, 0);
}

/// Records one real-game packet into the per-CPU 1-second PPS window and updates
/// `GLOBAL_CLOCK.last_game_ns` only once sustained game traffic reaches `GAME_ACTIVE_MIN_PPS`.
#[inline(never)]
fn record_real_game_pkt(now: u64) {
    let Some(sc_ptr) = SCRATCH.get_ptr_mut(0) else {
        return;
    };
    let Some(pps_ptr) = GAME_PPS.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: Both successful lookups are CPU-local and the two maps cannot alias.
    let active = unsafe { record_game_pps_window(&mut (*sc_ptr).game_sec, &mut *pps_ptr, now) };
    if active {
        if let Some(clk_ptr) = GLOBAL_CLOCK.get_ptr_mut(0) {
            // SAFETY: The lookup returned the fixed, writable GLOBAL_CLOCK[0] timestamp slot.
            unsafe {
                atomic_store_u64(&mut (*clk_ptr).last_game_ns, now);
            }
        }
    }
}

#[inline(always)]
fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

/// Pure-register Murmur3 fmix32 IPv4 5-tuple hash (zero SCRATCH lookups, zero memory ops).
#[inline(always)]
fn hash_ipv4_flow(proto: u8, src_ip: u32, dst_ip: u32, sport: u16, dport: u16) -> u32 {
    let ports = ((sport as u32) << 16) | (dport as u32);
    let h = fmix32(src_ip ^ 0x9e37_79b9) ^ dst_ip;
    let out = fmix32(fmix32(h ^ (proto as u32)) ^ ports);
    if out == 0 {
        1
    } else {
        out
    }
}

/// Computes effective per-flow EDT rate from optional `FLOW_CAP` (used under multi-WAN so a
/// single elephant flow stays within one WAN link's capacity) and active game/bulk scaling.
#[inline(never)]
fn effective_flow_rate(is_download: bool, global_rate: u64, scale_pct: u64) -> u64 {
    let idx = if is_download { 0u32 } else { 1u32 };
    let Some(p) = FLOW_CAP.get_ptr(idx) else {
        return global_rate;
    };
    // SAFETY: The direction selects slot 0 or 1 and get_ptr returned an aligned u64.
    let mut cap = unsafe { core::ptr::read_volatile(p) };
    if cap == 0 {
        return global_rate;
    }
    if scale_pct < 100 {
        cap = (cap * scale_pct) / 100;
        if cap < 125_000 {
            cap = 125_000;
        }
    }
    if cap < global_rate {
        cap
    } else {
        global_rate
    }
}

/// Runs per-flow EDT virtual-clock check against `FLOW_CLOCK` before global cap enforcement.
#[inline(never)]
fn check_flow_edt(
    fhash: u32,
    now: u64,
    pkt_len: u64,
    rate_bps: u64,
    horizon_ns: u64,
) -> u32 {
    let fc_ptr = match FLOW_CLOCK.get_ptr_mut(&fhash) {
        Some(p) => p,
        None => {
            let init = FlowClock { last_ns: 0 };
            let _ = FLOW_CLOCK.insert(&fhash, &init, 0);
            match FLOW_CLOCK.get_ptr_mut(&fhash) {
                Some(p) => p,
                None => return EDT_PASS,
            }
        }
    };
    // SAFETY: The successful LRU lookup provides an aligned clock field. No local
    // FLOW_CLOCK mutation intervenes before the EDT operation.
    unsafe {
        edt_check_and_advance(
            &mut (*fc_ptr).last_ns as *mut u64,
            now,
            pkt_len,
            rate_bps,
            horizon_ns,
        )
    }
}

/// Marks IPv4 ECN CE (0x03) on ECT(0)/ECT(1) packets with incremental L3 checksum update.
#[inline(always)]
fn try_mark_ipv4_ecn(ctx: &TcContext, ver_ihl: u8, tos: u8) -> bool {
    let ecn = tos & 0x03;
    if ecn != 0x01 && ecn != 0x02 {
        return false;
    }
    let new_tos = tos | 0x03;
    let old_word = u16::from_ne_bytes([ver_ihl, tos]);
    let new_word = u16::from_ne_bytes([ver_ihl, new_tos]);
    // SAFETY: new_tos is one initialized byte and the skb helper checks the destination range.
    let stored = unsafe {
        bpf_skb_store_bytes(
            ctx.skb.skb as *mut _,
            (ETH_HDR_LEN + 1) as u32,
            &new_tos as *const u8 as *const _,
            1,
            0,
        )
    };
    if stored != 0 {
        return false;
    }
    // SAFETY: The TC context still owns the skb. The helper checks the checksum offset
    // and the replacement arguments represent two-byte header words.
    unsafe {
        bpf_l3_csum_replace(
            ctx.skb.skb as *mut _,
            (ETH_HDR_LEN + 10) as u32,
            old_word as u64,
            new_word as u64,
            2,
        ) == 0
    }
}

/// Marks IPv6 ECN CE (bits 4..5 of byte 1 in IPv6 header) on ECT(0)/ECT(1) packets.
#[inline(always)]
fn try_mark_ipv6_ecn(ctx: &TcContext, b1: u8) -> bool {
    let ecn = b1 & 0x30;
    if ecn != 0x10 && ecn != 0x20 {
        return false;
    }
    let new_b1 = b1 | 0x30;
    // SAFETY: new_b1 is one initialized byte. The helper checks the skb write range.
    unsafe {
        bpf_skb_store_bytes(
            ctx.skb.skb as *mut _,
            (ETH_HDR_LEN + 1) as u32,
            &new_b1 as *const u8 as *const _,
            1,
            0,
        ) == 0
    }
}

#[inline(never)]
fn handle_ipv6(ctx: &TcContext, is_download: bool) -> i32 {
    let cfg_ptr = match GLOBAL_CFG.get_ptr(0) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };
    let mut hdr = [0u8; 56];
    // SAFETY: hdr holds 56 bytes. The helper checks the skb before copying 54 bytes.
    if unsafe {
        bpf_skb_load_bytes(
            ctx.skb.skb as *const _,
            0,
            hdr.as_mut_ptr() as *mut _,
            54,
        )
    } < 0
    {
        return TC_ACT_OK;
    }
    if (hdr[ETH_HDR_LEN] >> 4) != 6 {
        return TC_ACT_OK;
    }
    let gs_ptr = match GLOBAL_STATS.get_ptr_mut(0) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };
    let clk_ptr = match GLOBAL_CLOCK.get_ptr_mut(0) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };

    // Bypass multicast (ff00::/8), link-local (fe80::/10), and LAN-to-LAN ULA (fc00::/7).
    let src0 = hdr[ETH_HDR_LEN + 8];
    let src1 = hdr[ETH_HDR_LEN + 9];
    let dst0 = hdr[ETH_HDR_LEN + 24];
    let dst1 = hdr[ETH_HDR_LEN + 25];
    if dst0 == 0xff
        || (dst0 == 0xfe && (dst1 & 0xc0) == 0x80)
        || (src0 == 0xfe && (src1 & 0xc0) == 0x80)
        || ((src0 & 0xfe) == 0xfc && (dst0 & 0xfe) == 0xfc)
    {
        // SAFETY: gs_ptr is the checked CPU-local GLOBAL_STATS slot for this packet.
        unsafe { (*gs_ptr).total_bypassed_local += 1 };
        return TC_ACT_OK;
    }

    let payload_len = read_be16(&hdr, ETH_HDR_LEN + 4);
    let mut proto = hdr[ETH_HDR_LEN + 6];
    let b1 = hdr[ETH_HDR_LEN + 1];
    let pkt_len = (ctx.len() as u64).max((payload_len as u64) + 40);
    let ip_equiv_len = payload_len.saturating_add(40);
    // SAFETY: TC programs may call the monotonic clock helper without pointer arguments.
    let now = unsafe { bpf_ktime_get_ns() };

    // Walk up to 4 IPv6 extension headers (Hop-by-Hop, Routing, Fragment, Destination Options).
    let mut l4_off: u32 = (ETH_HDR_LEN + 40) as u32;
    let mut is_non_initial_frag = false;
    let mut ext_steps = 0u32;
    while ext_steps < 4 {
        if proto == 0 || proto == 43 || proto == 60 {
            let mut ext = [0u8; 2];
            // SAFETY: ext has two writable bytes and the skb helper bounds-checks l4_off.
            if unsafe { bpf_skb_load_bytes(ctx.skb.skb as *const _, l4_off, ext.as_mut_ptr() as *mut _, 2) } < 0 {
                break;
            }
            proto = ext[0];
            l4_off = l4_off.saturating_add(((ext[1] as u32) + 1) * 8);
            ext_steps += 1;
        } else if proto == 44 {
            let mut frag = [0u8; 4];
            // SAFETY: frag has four writable bytes and a failed skb read exits the walk.
            if unsafe { bpf_skb_load_bytes(ctx.skb.skb as *const _, l4_off, frag.as_mut_ptr() as *mut _, 4) } < 0 {
                break;
            }
            let frag_off = read_be16(&frag, 2) & 0xfff8;
            if frag_off != 0 {
                is_non_initial_frag = true;
                break;
            }
            proto = frag[0];
            l4_off = l4_off.saturating_add(8);
            ext_steps += 1;
        } else {
            break;
        }
    }

    let mut ports = [0u8; 4];
    let mut tcp_doff_flags = [0u8; 2];
    let mut have_tcp_meta = false;
    let (sport, dport) = if !is_non_initial_frag && (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        // SAFETY: ports holds both 16-bit ports. The helper validates the packet range.
        let got_ports = unsafe {
            bpf_skb_load_bytes(
                ctx.skb.skb as *const _,
                l4_off,
                ports.as_mut_ptr() as *mut _,
                4,
            ) == 0
        };
        if proto == IPPROTO_TCP && got_ports {
            // SAFETY: tcp_doff_flags holds two bytes and is used only on successful copy.
            have_tcp_meta = unsafe {
                bpf_skb_load_bytes(
                    ctx.skb.skb as *const _,
                    l4_off.saturating_add(12),
                    tcp_doff_flags.as_mut_ptr() as *mut _,
                    2,
                ) == 0
            };
        }
        if got_ports {
            (read_be16(&ports, 0), read_be16(&ports, 2))
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };

    let opt_flags = match OPT_FLAGS.get_ptr(0) {
        // SAFETY: A successful OPT_FLAGS[0] lookup returns an initialized u32.
        Some(p) => unsafe { *p },
        None => 0,
    };
    // Only map IPv4 CLIENT_POLICY / CLIENT_STATE for IPv4-mapped IPv6 addresses (::ffff:0:0/96).
    let client_off = if is_download { ETH_HDR_LEN + 24 } else { ETH_HDR_LEN + 8 };
    let is_v4_mapped = (read_be32(&hdr, client_off) | read_be32(&hdr, client_off + 4)) == 0
        && read_be32(&hdr, client_off + 8) == 0x0000_ffff;
    let client_ip = if is_v4_mapped {
        read_be32(&hdr, client_off + 12)
    } else {
        0
    };
    let (client_prio, client_rate) = if is_v4_mapped && (opt_flags & OPT_SKIP_CLIENT_POLICY) == 0 {
        match CLIENT_POLICY.get_ptr(&client_ip) {
            // SAFETY: Copy only fields of the checked CLIENT_POLICY entry before any further helper call.
            Some(p) => unsafe {
                (
                    (*p).priority,
                    if is_download {
                        (*p).dl_rate_bps
                    } else {
                        (*p).ul_rate_bps
                    },
                )
            },
            None => (0, 0),
        }
    } else {
        (0, 0)
    };

    let ext_len = l4_off.saturating_sub((ETH_HDR_LEN + 40) as u32) as usize;
    let tcp_doff = if have_tcp_meta {
        ((tcp_doff_flags[0] >> 4) as usize) * 4
    } else {
        0
    };
    let is_pure_tcp_ack = !is_non_initial_frag
        && proto == IPPROTO_TCP
        && have_tcp_meta
        && tcp_doff >= 20
        && (payload_len as usize) == ext_len + tcp_doff
        && (tcp_doff_flags[1] & 0x17) == 0x10;
    // SAFETY: The checked GLOBAL_CFG array value contains this u32 priority switch.
    let game_prio_enabled = unsafe { (*cfg_ptr).game_prio_enabled };
    let custom_hit = matches_custom_port(opt_flags, proto, sport, dport);
    let p0_hint = if proto == IPPROTO_TCP {
        if is_pure_tcp_ack { 0 } else { ip_equiv_len.max(1) }
    } else {
        ip_equiv_len
    };
    let is_p0 = !is_non_initial_frag
        && game_prio_enabled != 0
        && classify_p0_packet(proto, p0_hint, sport, dport, client_prio, custom_hit);
    // SAFETY: TcContext wraps the live classifier skb and mark is readable metadata.
    let is_media = !is_p0 && ((unsafe { (*ctx.skb.skb).mark } & SKB_MARK_MEDIA_LIVE) != 0);
    let is_real_game = !is_non_initial_frag
        && !is_pure_tcp_ack
        && is_real_game_traffic(proto, sport, dport, client_prio, custom_hit);

    maybe_update_last_now(clk_ptr, now);

    // 1. IPv4-mapped IPv6 per-client explicit bandwidth cap.
    let mut ecn_marked = false;
    // SAFETY: The fixed GLOBAL_CFG slot contains an aligned u64 horizon.
    let burst_horizon_ns = unsafe { (*cfg_ptr).burst_horizon_ns };
    if is_v4_mapped && client_rate > 0 && !is_pure_tcp_ack {
        let cs_ptr = match CLIENT_STATE.get_ptr_mut(&client_ip) {
            Some(p) => Some(p),
            None => {
                insert_client_state(client_ip, now);
                CLIENT_STATE.get_ptr_mut(&client_ip)
            }
        };
        if let Some(cs_ptr) = cs_ptr {
            // SAFETY: The checked client entry contains aligned, writable directional clocks.
            // EDT requires atomic access when multiple CPUs share the same client.
            let verdict = unsafe {
                if is_download {
                    edt_check_and_advance(
                        &mut (*cs_ptr).dl_last_ns as *mut u64,
                        now,
                        pkt_len,
                        client_rate,
                        burst_horizon_ns,
                    )
                } else {
                    edt_check_and_advance(
                        &mut (*cs_ptr).ul_last_ns as *mut u64,
                        now,
                        pkt_len,
                        client_rate,
                        burst_horizon_ns,
                    )
                }
            };
            if verdict == EDT_DROP {
                // SAFETY: Both map pointers were checked. GLOBAL_STATS is CPU-local, while
                // CLIENT_STATE increments require synchronization between CPUs.
                unsafe {
                    if is_download {
                        (*cs_ptr).dl_dropped += 1;
                        (*gs_ptr).total_dl_dropped += 1;
                        (*gs_ptr).per_ip_dl_dropped += 1;
                    } else {
                        (*cs_ptr).ul_dropped += 1;
                        (*gs_ptr).total_ul_dropped += 1;
                        (*gs_ptr).per_ip_ul_dropped += 1;
                    }
                }
                return TC_ACT_SHOT;
            } else if verdict == EDT_MARK_ECN {
                // SAFETY: The checked GLOBAL_CFG slot remains valid across skb and clock helpers.
                if unsafe { (*cfg_ptr).ecn_enabled } != 0 && try_mark_ipv6_ecn(ctx, b1) {
                    ecn_marked = true;
                    // SAFETY: The skb rewrite leaves the checked per-CPU GLOBAL_STATS pointer valid.
                    unsafe { (*gs_ptr).total_ecn_marked += 1 };
                }
            }
        }
    }

    if is_p0 {
        // SAFETY: gs_ptr came from GLOBAL_STATS[0] on this CPU. Only its counter fields are changed.
        unsafe {
            (*gs_ptr).ipv6_pkts += 1;
            (*gs_ptr).ipv6_bytes += pkt_len;
            if is_download {
                (*gs_ptr).total_rx_bytes += pkt_len;
                (*gs_ptr).total_rx_pkts += 1;
            } else {
                (*gs_ptr).total_tx_bytes += pkt_len;
                (*gs_ptr).total_tx_pkts += 1;
            }
            if proto == IPPROTO_TCP {
                (*gs_ptr).tcp_pkts += 1;
                (*gs_ptr).tcp_bytes += pkt_len;
            } else if proto == IPPROTO_UDP {
                (*gs_ptr).udp_pkts += 1;
                (*gs_ptr).udp_bytes += pkt_len;
            } else if proto == IPPROTO_ICMPV6 {
                (*gs_ptr).icmp_pkts += 1;
            }
            if pkt_len <= 128 {
                (*gs_ptr).sz_tiny_pkts += 1;
            } else if pkt_len <= 512 {
                (*gs_ptr).sz_small_pkts += 1;
            } else if pkt_len <= 1024 {
                (*gs_ptr).sz_med_pkts += 1;
            } else {
                (*gs_ptr).sz_large_pkts += 1;
            }
            (*gs_ptr).p0_pkts += 1;
            (*gs_ptr).p0_bytes += pkt_len;
            if is_pure_tcp_ack {
                (*gs_ptr).total_ack_pkts += 1;
            } else if is_real_game {
                (*gs_ptr).total_game_pkts += 1;
                (*gs_ptr).total_game_bytes += pkt_len;
                record_real_game_pkt(now);
            }
        }
        return TC_ACT_OK;
    }

    // SAFETY: The checked GLOBAL_CFG array element includes both aligned direction rates.
    let mut global_rate = unsafe {
        if is_download {
            (*cfg_ptr).dl_rate_bps
        } else {
            (*cfg_ptr).ul_rate_bps
        }
    };
    if global_rate > 0 {
        // SAFETY: The fixed GLOBAL_CLOCK slot contains the aligned last-game timestamp.
        let last_game = unsafe { atomic_load_u64(&mut (*clk_ptr).last_game_ns) };
        let game_active = game_prio_enabled != 0
            && last_game > 0
            && now.saturating_sub(last_game) < GAME_ACTIVE_WINDOW_NS;
        let mut scale_pct: u64 = 100;
        if game_active && !is_media {
            // SAFETY: The checked GLOBAL_CFG slot contains the reserve percentage field.
            let reserve_cfg = unsafe { (*cfg_ptr).game_reserve_pct };
            let reserve = if reserve_cfg > 50 { 50 } else { reserve_cfg } as u64;
            let extra_low = if client_prio == PRIO_BULK_LOW {
                15u64
            } else {
                0u64
            };
            scale_pct = 100u64.saturating_sub((reserve + extra_low).min(70));
            global_rate = (global_rate * scale_pct) / 100;
            if global_rate < 125_000 {
                global_rate = 125_000;
            }
        } else if !is_media && client_prio == PRIO_BULK_LOW {
            scale_pct = 80;
            global_rate = (global_rate * 80) / 100;
        }
        let eff_horizon = if is_media {
            burst_horizon_ns.saturating_mul(2)
        } else {
            burst_horizon_ns
        };
        let flow_rate = effective_flow_rate(is_download, global_rate, scale_pct);
        let src_fold = read_be32(&hdr, ETH_HDR_LEN + 8)
            ^ read_be32(&hdr, ETH_HDR_LEN + 12).rotate_left(7)
            ^ read_be32(&hdr, ETH_HDR_LEN + 16).rotate_left(13)
            ^ read_be32(&hdr, ETH_HDR_LEN + 20).rotate_left(19);
        let dst_fold = read_be32(&hdr, ETH_HDR_LEN + 24)
            ^ read_be32(&hdr, ETH_HDR_LEN + 28).rotate_left(7)
            ^ read_be32(&hdr, ETH_HDR_LEN + 32).rotate_left(13)
            ^ read_be32(&hdr, ETH_HDR_LEN + 36).rotate_left(19);
        let fhash = hash_ipv4_flow(proto, src_fold, dst_fold, sport, dport);
        let flow_verdict = check_flow_edt(fhash, now, pkt_len, flow_rate, eff_horizon);
        if flow_verdict == EDT_DROP {
            // SAFETY: The checked per-CPU GLOBAL_STATS slot contains both direction counters.
            unsafe {
                if is_download {
                    (*gs_ptr).total_dl_dropped += 1;
                    (*gs_ptr).global_dl_dropped += 1;
                } else {
                    (*gs_ptr).total_ul_dropped += 1;
                    (*gs_ptr).global_ul_dropped += 1;
                }
            }
            return TC_ACT_SHOT;
        } else if flow_verdict == EDT_MARK_ECN {
            // SAFETY: The checked GLOBAL_CFG slot remains valid across skb and clock helpers.
            if !ecn_marked && unsafe { (*cfg_ptr).ecn_enabled } != 0 && try_mark_ipv6_ecn(ctx, b1) {
                ecn_marked = true;
                // SAFETY: The skb rewrite leaves the checked per-CPU GLOBAL_STATS pointer valid.
                unsafe { (*gs_ptr).total_ecn_marked += 1 };
            }
        }
        // SAFETY: GLOBAL_CLOCK[0] provides aligned writable u64 clocks for both directions.
        // EDT requires atomic access by all CPUs sharing the selected clock.
        let verdict = unsafe {
            if is_download {
                edt_check_and_advance(
                    &mut (*clk_ptr).dl_last_ns as *mut u64,
                    now,
                    pkt_len,
                    global_rate,
                    eff_horizon,
                )
            } else {
                edt_check_and_advance(
                    &mut (*clk_ptr).ul_last_ns as *mut u64,
                    now,
                    pkt_len,
                    global_rate,
                    eff_horizon,
                )
            }
        };
        if verdict == EDT_DROP {
            // SAFETY: The checked per-CPU GLOBAL_STATS slot contains both global drop counters.
            unsafe {
                if is_download {
                    (*gs_ptr).total_dl_dropped += 1;
                    (*gs_ptr).global_dl_dropped += 1;
                } else {
                    (*gs_ptr).total_ul_dropped += 1;
                    (*gs_ptr).global_ul_dropped += 1;
                }
            }
            return TC_ACT_SHOT;
        } else if verdict == EDT_MARK_ECN {
            // SAFETY: The checked GLOBAL_CFG slot remains valid across skb and clock helpers.
            if !ecn_marked && unsafe { (*cfg_ptr).ecn_enabled } != 0 && try_mark_ipv6_ecn(ctx, b1) {
                // SAFETY: The skb rewrite leaves the checked per-CPU GLOBAL_STATS pointer valid.
                unsafe { (*gs_ptr).total_ecn_marked += 1 };
            }
        }
    }

    // SAFETY: The per-CPU stats lookup succeeded and its slot outlives all skb helper calls.
    unsafe {
        (*gs_ptr).ipv6_pkts += 1;
        (*gs_ptr).ipv6_bytes += pkt_len;
        if is_download {
            (*gs_ptr).total_rx_bytes += pkt_len;
            (*gs_ptr).total_rx_pkts += 1;
        } else {
            (*gs_ptr).total_tx_bytes += pkt_len;
            (*gs_ptr).total_tx_pkts += 1;
        }
        if proto == IPPROTO_TCP {
            (*gs_ptr).tcp_pkts += 1;
            (*gs_ptr).tcp_bytes += pkt_len;
        } else if proto == IPPROTO_UDP {
            (*gs_ptr).udp_pkts += 1;
            (*gs_ptr).udp_bytes += pkt_len;
        } else if proto == IPPROTO_ICMPV6 {
            (*gs_ptr).icmp_pkts += 1;
        }
        if pkt_len <= 128 {
            (*gs_ptr).sz_tiny_pkts += 1;
        } else if pkt_len <= 512 {
            (*gs_ptr).sz_small_pkts += 1;
        } else if pkt_len <= 1024 {
            (*gs_ptr).sz_med_pkts += 1;
        } else {
            (*gs_ptr).sz_large_pkts += 1;
        }
        if is_media {
            (*gs_ptr).media_pkts += 1;
            (*gs_ptr).media_bytes += pkt_len;
            (*gs_ptr).p1_pkts += 1;
            (*gs_ptr).p1_bytes += pkt_len;
        } else if client_prio == PRIO_BULK_LOW {
            (*gs_ptr).p2_pkts += 1;
            (*gs_ptr).p2_bytes += pkt_len;
        } else {
            (*gs_ptr).p1_pkts += 1;
            (*gs_ptr).p1_bytes += pkt_len;
        }
    }
    TC_ACT_OK
}

#[inline(never)]
fn handle_ipv4(ctx: &TcContext, is_download: bool) -> i32 {
    let cfg_ptr = match GLOBAL_CFG.get_ptr(0) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };

    let skb_len = ctx.len() as u64;
    let data = ctx.data();
    let data_end = ctx.data_end();

    let (ver_ihl, tos, ip_len, frag_flags, proto, src_ip, dst_ip, fast_sport, fast_dport, have_fast_ports) =
        if data + 38 <= data_end {
            // Zero-copy direct packet access (99.9% of linear skbs): zero helper calls, zero memcpy
            let p = data as *const u8;
            // SAFETY: data_end covers offsets 0..38 and all reads are single bytes through offset 37.
            unsafe {
                (
                    *p.add(ETH_HDR_LEN),
                    *p.add(ETH_HDR_LEN + 1),
                    u16::from_be_bytes([*p.add(ETH_HDR_LEN + 2), *p.add(ETH_HDR_LEN + 3)]),
                    u16::from_be_bytes([*p.add(ETH_HDR_LEN + 6), *p.add(ETH_HDR_LEN + 7)]),
                    *p.add(ETH_HDR_LEN + 9),
                    u32::from_be_bytes([
                        *p.add(ETH_HDR_LEN + 12),
                        *p.add(ETH_HDR_LEN + 13),
                        *p.add(ETH_HDR_LEN + 14),
                        *p.add(ETH_HDR_LEN + 15),
                    ]),
                    u32::from_be_bytes([
                        *p.add(ETH_HDR_LEN + 16),
                        *p.add(ETH_HDR_LEN + 17),
                        *p.add(ETH_HDR_LEN + 18),
                        *p.add(ETH_HDR_LEN + 19),
                    ]),
                    u16::from_be_bytes([*p.add(34), *p.add(35)]),
                    u16::from_be_bytes([*p.add(36), *p.add(37)]),
                    true,
                )
            }
        } else {
            let mut hdr = [0u8; 38];
            let loaded_l4 = if skb_len >= 38 {
                // SAFETY: hdr holds 38 bytes and the helper validates the skb source range.
                if unsafe {
                    bpf_skb_load_bytes(ctx.skb.skb as *const _, 0, hdr.as_mut_ptr() as *mut _, 38)
                } < 0
                {
                    return TC_ACT_OK;
                }
                true
            } else {
                // SAFETY: The 34-byte copy fits hdr. Port bytes are ignored on this short path.
                if unsafe {
                    bpf_skb_load_bytes(ctx.skb.skb as *const _, 0, hdr.as_mut_ptr() as *mut _, 34)
                } < 0
                {
                    return TC_ACT_OK;
                }
                false
            };
            (
                hdr[ETH_HDR_LEN],
                hdr[ETH_HDR_LEN + 1],
                read_be16(&hdr, ETH_HDR_LEN + 2),
                read_be16(&hdr, ETH_HDR_LEN + 6),
                hdr[ETH_HDR_LEN + 9],
                read_be32(&hdr, ETH_HDR_LEN + 12),
                read_be32(&hdr, ETH_HDR_LEN + 16),
                if loaded_l4 { read_be16(&hdr, 34) } else { 0 },
                if loaded_l4 { read_be16(&hdr, 36) } else { 0 },
                loaded_l4,
            )
        };

    if (ver_ihl >> 4) != 4 {
        return TC_ACT_OK;
    }
    let ihl = ((ver_ihl & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > 60 {
        return TC_ACT_OK;
    }

    let is_non_initial_frag = (frag_flags & 0x1fff) != 0;

    let gs_ptr = match GLOBAL_STATS.get_ptr_mut(0) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };
    let clk_ptr = match GLOBAL_CLOCK.get_ptr_mut(0) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };
    if is_local_or_multicast(src_ip) || is_local_or_multicast(dst_ip) {
        // SAFETY: gs_ptr is the checked CPU-local GLOBAL_STATS slot for this packet.
        unsafe { (*gs_ptr).total_bypassed_local += 1 };
        return TC_ACT_OK;
    }
    // SAFETY: The successful GLOBAL_CFG[0] lookup covers the aligned LAN address field.
    let lan_ip_be = unsafe { (*cfg_ptr).lan_ip_be };
    // SAFETY: The fixed GLOBAL_CFG slot also contains the initialized IPv4 mask.
    let lan_mask_be = unsafe { (*cfg_ptr).lan_mask_be };
    if lan_ip_be != 0 && (src_ip == lan_ip_be || dst_ip == lan_ip_be) {
        // SAFETY: gs_ptr is the checked CPU-local GLOBAL_STATS slot for this packet.
        unsafe { (*gs_ptr).total_bypassed_local += 1 };
        return TC_ACT_OK;
    }
    if lan_mask_be != 0 && (src_ip & lan_mask_be) == (dst_ip & lan_mask_be) {
        // SAFETY: gs_ptr is the checked CPU-local GLOBAL_STATS slot for this packet.
        unsafe { (*gs_ptr).total_bypassed_local += 1 };
        return TC_ACT_OK;
    }

    let client_ip = if is_download { dst_ip } else { src_ip };
    // Never insert remote WAN / campus IPs into the 512-slot LAN CLIENT_STATE LRU map.
    if lan_mask_be != 0 && (client_ip & lan_mask_be) != (lan_ip_be & lan_mask_be) {
        // SAFETY: gs_ptr is the checked CPU-local GLOBAL_STATS slot for this packet.
        unsafe { (*gs_ptr).total_bypassed_local += 1 };
        return TC_ACT_OK;
    }

    let (sport, dport) = if !is_non_initial_frag && (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        if have_fast_ports && ihl == 20 {
            (fast_sport, fast_dport)
        } else {
            let mut ports = [0u8; 4];
            let l4_off = (ETH_HDR_LEN + ihl) as u32;
            // SAFETY: The helper checks the computed IPv4 header offset and writes at most four bytes to ports.
            if unsafe {
                bpf_skb_load_bytes(
                    ctx.skb.skb as *const _,
                    l4_off,
                    ports.as_mut_ptr() as *mut _,
                    4,
                )
            } == 0
            {
                (read_be16(&ports, 0), read_be16(&ports, 2))
            } else {
                (0, 0)
            }
        }
    } else {
        (0, 0)
    };

    let pkt_len = skb_len.max(ip_len as u64);

    let opt_flags = match OPT_FLAGS.get_ptr(0) {
        // SAFETY: A successful OPT_FLAGS[0] lookup returns an initialized u32.
        Some(p) => unsafe { *p },
        None => 0,
    };
    let (client_prio, client_rate) = if (opt_flags & OPT_SKIP_CLIENT_POLICY) == 0 {
        match CLIENT_POLICY.get_ptr(&client_ip) {
            // SAFETY: Copy only fields of the checked CLIENT_POLICY entry before any further helper call.
            Some(p) => unsafe {
                (
                    (*p).priority,
                    if is_download {
                        (*p).dl_rate_bps
                    } else {
                        (*p).ul_rate_bps
                    },
                )
            },
            None => (0, 0),
        }
    } else {
        (0, 0)
    };
    // SAFETY: The checked GLOBAL_CFG array element includes both aligned direction rates.
    let mut global_rate = unsafe {
        if is_download {
            (*cfg_ptr).dl_rate_bps
        } else {
            (*cfg_ptr).ul_rate_bps
        }
    };
    let (tcp_doff, tcp_flags, have_tcp_meta) = if !is_non_initial_frag && proto == IPPROTO_TCP {
        if data + 48 <= data_end && ihl == 20 {
            let p = data as *const u8;
            // SAFETY: The linear range check includes bytes 46 and 47 and no skb write invalidated data.
            unsafe { (((*p.add(46) >> 4) as usize) * 4, *p.add(47), true) }
        } else {
            let mut tf = [0u8; 2];
            let off = (ETH_HDR_LEN + ihl + 12) as u32;
            // SAFETY: tf holds two bytes and the helper validates the TCP offset before copying.
            if unsafe { bpf_skb_load_bytes(ctx.skb.skb as *const _, off, tf.as_mut_ptr() as *mut _, 2) } == 0 {
                (((tf[0] >> 4) as usize) * 4, tf[1], true)
            } else {
                (0, 0, false)
            }
        }
    } else {
        (0, 0, false)
    };
    let is_pure_tcp_ack = !is_non_initial_frag
        && (frag_flags & 0x2000) == 0
        && proto == IPPROTO_TCP
        && have_tcp_meta
        && tcp_doff >= 20
        && (ip_len as usize) == ihl + tcp_doff
        && (tcp_flags & 0x17) == 0x10;
    // SAFETY: The checked GLOBAL_CFG array value contains this u32 priority switch.
    let game_prio_enabled = unsafe { (*cfg_ptr).game_prio_enabled };
    let custom_hit = matches_custom_port(opt_flags, proto, sport, dport);
    let p0_hint = if proto == IPPROTO_TCP {
        if is_pure_tcp_ack { 0 } else { ip_len.max(1) }
    } else {
        ip_len
    };
    let is_p0 = !is_non_initial_frag
        && game_prio_enabled != 0
        && classify_p0_packet(proto, p0_hint, sport, dport, client_prio, custom_hit);
    // SAFETY: TcContext wraps the live classifier skb and mark is readable metadata.
    let is_media = !is_p0 && ((unsafe { (*ctx.skb.skb).mark } & SKB_MARK_MEDIA_LIVE) != 0);
    let is_real_game = !is_non_initial_frag
        && !is_pure_tcp_ack
        && is_real_game_traffic(proto, sport, dport, client_prio, custom_hit);

    let need_clock = global_rate > 0 || client_rate > 0 || (is_p0 && is_real_game);
    let mut now: u64 = if need_clock {
        // SAFETY: TC programs may call the monotonic clock helper without pointer arguments.
        unsafe { bpf_ktime_get_ns() }
    } else {
        0
    };

    let cs_ptr = match CLIENT_STATE.get_ptr_mut(&client_ip) {
        Some(p) => p,
        None => {
            if now == 0 {
                // SAFETY: TC programs may call the monotonic clock helper without pointer arguments.
                now = unsafe { bpf_ktime_get_ns() };
            }
            insert_client_state(client_ip, now);
            match CLIENT_STATE.get_ptr_mut(&client_ip) {
                Some(p) => p,
                None => return TC_ACT_OK,
            }
        }
    };

    if now != 0 {
        maybe_update_last_now(clk_ptr, now);
    }
    // SAFETY: The LRU lookup succeeded and no CLIENT_STATE update intervenes.
    // Concurrent packets can still race on the timestamp.
    unsafe {
        if now != 0 && now.saturating_sub((*cs_ptr).last_seen_ns) >= LAST_SEEN_THROTTLE_NS {
            (*cs_ptr).last_seen_ns = now;
        }
    }

    // 1. Per-IP explicit bandwidth cap (spares pure TCP ACKs; marks ECN at 75% horizon).
    let mut ecn_marked = false;
    // SAFETY: The fixed GLOBAL_CFG slot contains an aligned u64 horizon.
    let burst_horizon_ns = unsafe { (*cfg_ptr).burst_horizon_ns };
    if client_rate > 0 && !is_pure_tcp_ack {
        // SAFETY: The checked client entry contains aligned, writable directional clocks.
        // EDT requires atomic access when multiple CPUs share the same client.
        let verdict = unsafe {
            if is_download {
                edt_check_and_advance(
                    &mut (*cs_ptr).dl_last_ns as *mut u64,
                    now,
                    pkt_len,
                    client_rate,
                    burst_horizon_ns,
                )
            } else {
                edt_check_and_advance(
                    &mut (*cs_ptr).ul_last_ns as *mut u64,
                    now,
                    pkt_len,
                    client_rate,
                    burst_horizon_ns,
                )
            }
        };
        if verdict == EDT_DROP {
            // SAFETY: Both map pointers were checked. GLOBAL_STATS is CPU-local, while
            // CLIENT_STATE increments require synchronization between CPUs.
            unsafe {
                if is_download {
                    (*cs_ptr).dl_dropped += 1;
                    (*gs_ptr).total_dl_dropped += 1;
                    (*gs_ptr).per_ip_dl_dropped += 1;
                } else {
                    (*cs_ptr).ul_dropped += 1;
                    (*gs_ptr).total_ul_dropped += 1;
                    (*gs_ptr).per_ip_ul_dropped += 1;
                }
            }
            return TC_ACT_SHOT;
        } else if verdict == EDT_MARK_ECN {
            // SAFETY: The checked GLOBAL_CFG slot remains valid across skb and clock helpers.
            if unsafe { (*cfg_ptr).ecn_enabled } != 0 && try_mark_ipv4_ecn(ctx, ver_ihl, tos) {
                ecn_marked = true;
                // SAFETY: The skb rewrite leaves the checked per-CPU GLOBAL_STATS pointer valid.
                unsafe { (*gs_ptr).total_ecn_marked += 1 };
            }
        }
    }

    // 2. P0 Gaming / Voice / DNS / Pure-ACK fast-lane always bypasses global bulk throttling!
    if is_p0 {
        // SAFETY: Both CLIENT_STATE and the per-CPU GLOBAL_STATS pointers were checked.
        // Client counter updates require synchronization across CPUs.
        unsafe {
            if is_download {
                (*cs_ptr).rx_bytes += pkt_len;
                (*cs_ptr).rx_pkts += 1;
                (*gs_ptr).total_rx_bytes += pkt_len;
                (*gs_ptr).total_rx_pkts += 1;
            } else {
                (*cs_ptr).tx_bytes += pkt_len;
                (*cs_ptr).tx_pkts += 1;
                (*gs_ptr).total_tx_bytes += pkt_len;
                (*gs_ptr).total_tx_pkts += 1;
            }
            if proto == IPPROTO_TCP {
                (*cs_ptr).tcp_pkts += 1;
                (*gs_ptr).tcp_pkts += 1;
                (*gs_ptr).tcp_bytes += pkt_len;
            } else if proto == IPPROTO_UDP {
                (*cs_ptr).udp_pkts += 1;
                (*gs_ptr).udp_pkts += 1;
                (*gs_ptr).udp_bytes += pkt_len;
            } else if proto == IPPROTO_ICMP {
                (*gs_ptr).icmp_pkts += 1;
            }
            if pkt_len <= 128 {
                (*gs_ptr).sz_tiny_pkts += 1;
            } else if pkt_len <= 512 {
                (*gs_ptr).sz_small_pkts += 1;
            } else if pkt_len <= 1024 {
                (*gs_ptr).sz_med_pkts += 1;
            } else {
                (*gs_ptr).sz_large_pkts += 1;
            }
            (*gs_ptr).p0_pkts += 1;
            (*gs_ptr).p0_bytes += pkt_len;
            if is_pure_tcp_ack {
                (*gs_ptr).total_ack_pkts += 1;
            } else if is_real_game {
                (*cs_ptr).game_pkts += 1;
                (*cs_ptr).game_bytes += pkt_len;
                (*gs_ptr).total_game_pkts += 1;
                (*gs_ptr).total_game_bytes += pkt_len;
                record_real_game_pkt(now);
            }
        }
        return TC_ACT_OK;
    }

    // 3. Global anti-Bufferbloat ceiling (non-P0 traffic only).
    if global_rate > 0 {
        // SAFETY: The fixed GLOBAL_CLOCK slot contains the aligned last-game timestamp.
        let last_game = unsafe { atomic_load_u64(&mut (*clk_ptr).last_game_ns) };
        let game_active = game_prio_enabled != 0
            && last_game > 0
            && now.saturating_sub(last_game) < GAME_ACTIVE_WINDOW_NS;
        let mut scale_pct: u64 = 100;
        if is_media {
            // Live-streaming flows stay outside P0 (zero game micro-jitter) while avoiding
            // bulk rate-squeezes and enjoying 2x EDT horizon so elephant downloads absorb drops first.
        } else if game_active {
            // SAFETY: The checked GLOBAL_CFG slot contains the reserve percentage field.
            let reserve_cfg = unsafe { (*cfg_ptr).game_reserve_pct };
            let reserve = if reserve_cfg > 50 { 50 } else { reserve_cfg } as u64;
            let extra_low = if client_prio == PRIO_BULK_LOW {
                15u64
            } else {
                0u64
            };
            scale_pct = 100u64.saturating_sub((reserve + extra_low).min(70));
            global_rate = (global_rate * scale_pct) / 100;
            if global_rate < 125_000 {
                global_rate = 125_000;
            }
        } else if client_prio == PRIO_BULK_LOW {
            scale_pct = 80;
            global_rate = (global_rate * 80) / 100;
        }

        let eff_horizon = if is_media {
            burst_horizon_ns.saturating_mul(2)
        } else {
            burst_horizon_ns
        };

        let flow_rate = effective_flow_rate(is_download, global_rate, scale_pct);
        let fhash = hash_ipv4_flow(proto, src_ip, dst_ip, sport, dport);
        let flow_verdict = check_flow_edt(fhash, now, pkt_len, flow_rate, eff_horizon);
        if flow_verdict == EDT_DROP {
            // SAFETY: Both map pointers were checked. GLOBAL_STATS is CPU-local, while
            // CLIENT_STATE increments require synchronization between CPUs.
            unsafe {
                if is_download {
                    (*cs_ptr).dl_dropped += 1;
                    (*gs_ptr).total_dl_dropped += 1;
                    (*gs_ptr).global_dl_dropped += 1;
                } else {
                    (*cs_ptr).ul_dropped += 1;
                    (*gs_ptr).total_ul_dropped += 1;
                    (*gs_ptr).global_ul_dropped += 1;
                }
            }
            return TC_ACT_SHOT;
        } else if flow_verdict == EDT_MARK_ECN {
            // SAFETY: The checked GLOBAL_CFG slot remains valid across skb and clock helpers.
            if !ecn_marked && unsafe { (*cfg_ptr).ecn_enabled } != 0 && try_mark_ipv4_ecn(ctx, ver_ihl, tos) {
                ecn_marked = true;
                // SAFETY: The skb rewrite leaves the checked per-CPU GLOBAL_STATS pointer valid.
                unsafe { (*gs_ptr).total_ecn_marked += 1 };
            }
        }

        // SAFETY: GLOBAL_CLOCK[0] provides aligned writable u64 clocks for both directions.
        // EDT requires atomic access by all CPUs sharing the selected clock.
        let verdict = unsafe {
            if is_download {
                edt_check_and_advance(
                    &mut (*clk_ptr).dl_last_ns as *mut u64,
                    now,
                    pkt_len,
                    global_rate,
                    eff_horizon,
                )
            } else {
                edt_check_and_advance(
                    &mut (*clk_ptr).ul_last_ns as *mut u64,
                    now,
                    pkt_len,
                    global_rate,
                    eff_horizon,
                )
            }
        };
        if verdict == EDT_DROP {
            // SAFETY: Both map pointers were checked. GLOBAL_STATS is CPU-local, while
            // CLIENT_STATE increments require synchronization between CPUs.
            unsafe {
                if is_download {
                    (*cs_ptr).dl_dropped += 1;
                    (*gs_ptr).total_dl_dropped += 1;
                    (*gs_ptr).global_dl_dropped += 1;
                } else {
                    (*cs_ptr).ul_dropped += 1;
                    (*gs_ptr).total_ul_dropped += 1;
                    (*gs_ptr).global_ul_dropped += 1;
                }
            }
            return TC_ACT_SHOT;
        } else if verdict == EDT_MARK_ECN {
            // SAFETY: The checked GLOBAL_CFG slot remains valid across skb and clock helpers.
            if !ecn_marked && unsafe { (*cfg_ptr).ecn_enabled } != 0 && try_mark_ipv4_ecn(ctx, ver_ihl, tos) {
                // SAFETY: The skb rewrite leaves the checked per-CPU GLOBAL_STATS pointer valid.
                unsafe { (*gs_ptr).total_ecn_marked += 1 };
            }
        }
    }

    // Account forwarded traffic strictly after EDT drop checks.
    // SAFETY: Both map lookups succeeded. skb writes do not invalidate map storage.
    // Shared client counters require cross-CPU synchronization.
    unsafe {
        if is_download {
            (*cs_ptr).rx_bytes += pkt_len;
            (*cs_ptr).rx_pkts += 1;
            (*gs_ptr).total_rx_bytes += pkt_len;
            (*gs_ptr).total_rx_pkts += 1;
        } else {
            (*cs_ptr).tx_bytes += pkt_len;
            (*cs_ptr).tx_pkts += 1;
            (*gs_ptr).total_tx_bytes += pkt_len;
            (*gs_ptr).total_tx_pkts += 1;
        }

        if proto == IPPROTO_TCP {
            (*cs_ptr).tcp_pkts += 1;
            (*gs_ptr).tcp_pkts += 1;
            (*gs_ptr).tcp_bytes += pkt_len;
        } else if proto == IPPROTO_UDP {
            (*cs_ptr).udp_pkts += 1;
            (*gs_ptr).udp_pkts += 1;
            (*gs_ptr).udp_bytes += pkt_len;
        } else if proto == IPPROTO_ICMP {
            (*gs_ptr).icmp_pkts += 1;
        }

        if pkt_len <= 128 {
            (*gs_ptr).sz_tiny_pkts += 1;
        } else if pkt_len <= 512 {
            (*gs_ptr).sz_small_pkts += 1;
        } else if pkt_len <= 1024 {
            (*gs_ptr).sz_med_pkts += 1;
        } else {
            (*gs_ptr).sz_large_pkts += 1;
        }

        if is_media {
            (*gs_ptr).media_pkts += 1;
            (*gs_ptr).media_bytes += pkt_len;
            (*gs_ptr).p1_pkts += 1;
            (*gs_ptr).p1_bytes += pkt_len;
        } else if client_prio == PRIO_BULK_LOW {
            (*gs_ptr).p2_pkts += 1;
            (*gs_ptr).p2_bytes += pkt_len;
        } else {
            (*gs_ptr).p1_pkts += 1;
            (*gs_ptr).p1_bytes += pkt_len;
        }
    }

    TC_ACT_OK
}

#[inline(always)]
fn handle_packet(ctx: &TcContext, is_download: bool) -> i32 {
    let cfg_ptr = match GLOBAL_CFG.get_ptr(0) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };
    // SAFETY: The non-null GLOBAL_CFG array entry includes the enabled field.
    if unsafe { (*cfg_ptr).enabled } == 0 {
        return TC_ACT_OK;
    }

    let data = ctx.data();
    let data_end = ctx.data_end();
    let eth_proto = if data + 14 <= data_end {
        let p = data as *const u8;
        // SAFETY: The checked linear Ethernet header includes offsets 12 and 13.
        unsafe { u16::from_be_bytes([*p.add(12), *p.add(13)]) }
    } else {
        let mut eth_type = [0u8; 2];
        // SAFETY: eth_type is a two-byte destination and the helper checks the skb offset.
        if unsafe {
            bpf_skb_load_bytes(
                ctx.skb.skb as *const _,
                12,
                eth_type.as_mut_ptr() as *mut _,
                2,
            )
        } < 0
        {
            return TC_ACT_OK;
        }
        read_be16(&eth_type, 0)
    };
    if eth_proto == ETH_P_IPV6 {
        return handle_ipv6(ctx, is_download);
    }
    if eth_proto != ETH_P_IP {
        return TC_ACT_OK;
    }
    handle_ipv4(ctx, is_download)
}

/// Attached to `br-lan` EGRESS: shapes & meters router->LAN downloads by exact client IP.
#[classifier]
pub fn qos_lan_egress(ctx: TcContext) -> i32 {
    handle_packet(&ctx, true)
}

/// Attached to `br-lan` INGRESS: shapes & meters LAN->router uploads by exact client IP (pre-NAT).
#[classifier]
pub fn qos_lan_ingress(ctx: TcContext) -> i32 {
    handle_packet(&ctx, false)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
