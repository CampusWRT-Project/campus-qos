use crate::{
    maps::FLOW_CLOCK,
    packet::{Packet, ETH_HDR_LEN},
    policy::Decision,
    stats::Gate,
};
use aya_ebpf::{
    helpers::{bpf_l3_csum_replace, bpf_skb_store_bytes},
    programs::TcContext,
};

use qos_common::{
    edt::{self, EXHAUSTED, HORIZON, SIGNAL},
    scaled_limit, FlowClock, GlobalClock, Reasons, GAME_ACTIVE_WINDOW_NS, PRIO_BULK_LOW,
};

#[inline(always)]
fn load(ptr: *mut u64) -> u64 {
    // SAFETY: callers supply an aligned, initialized u64 in a live map node.
    unsafe { core::ptr::read_volatile(ptr) }
}

#[inline(always)]
fn cas(ptr: *mut u64, prev: u64, next: u64) -> u64 {
    let actual: u64;
    // SAFETY: BPF v3 CMPXCHG uses r0 as expected value and returns the old
    // value there. The caller supplies a writable, aligned u64 map clock.
    unsafe {
        core::arch::asm!("r0 = cmpxchg_64({ptr} + 0, r0, {new})",
            ptr=in(reg) ptr,new=in(reg) next,inout("r0") prev=>actual, options(nostack));
    }
    actual
}

#[inline(always)]
pub fn record_time(ptr: *mut u64, now: u64, interval: u64) {
    let prev = load(ptr);
    if now > prev && now - prev >= interval {
        cas(ptr, prev, now);
    }
}

// Low two bits encode disposition. The remaining bits count lost races.
// Keeping this leaf to five arguments avoids spilling across a BPF call.
// SAFETY: unique private BPF subprogram name, stable across build paths.
#[unsafe(export_name = "qos_reserve")]
#[inline(never)]
fn reserve(ptr: *mut u64, now: u64, len: u64, rate: u64, horizon: u64) -> u32 {
    edt::reserve(load(ptr), now, len, rate, horizon, |prev, next| {
        cas(ptr, prev, next)
    })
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

#[derive(Default)]
struct Reservation {
    signal: bool,
    charged: bool,
}
impl Reservation {
    #[inline(always)]
    fn accept(&mut self, outcome: u32, r: &mut Reasons) -> bool {
        r.cas_retries += (outcome >> 2) as u64;
        match outcome & 3 {
            HORIZON => r.horizon_drop += 1,
            EXHAUSTED => r.cas_exhausted += 1,
            code => {
                self.signal |= code == SIGNAL;
                self.charged = true;
                return true;
            }
        }
        false
    }
}

#[inline(always)]
fn police(
    p: &Packet,
    d: &Decision,
    clock: *mut GlobalClock,
    now: u64,
    r: &mut Reasons,
    booking: &mut Reservation,
) -> Gate {
    let cfg = d.config.global;
    let horizon = cfg.burst_horizon_ns;
    if d.rate > 0 {
        let Some(c) = d.limit else {
            r.missing_limit_clock += 1;
            return Gate::Client;
        };
        if !p.ack {
            // SAFETY: this protected, aligned node stays live under RCU.
            let ptr = unsafe {
                if p.down() {
                    &raw mut (*c).dl_last_ns
                } else {
                    &raw mut (*c).ul_last_ns
                }
            };
            if !booking.accept(reserve(ptr, now, p.len, d.rate, horizon), r) {
                return Gate::Client;
            }
        }
    }
    if d.p0 {
        return Gate::Admit;
    }
    // SAFETY: GLOBAL_CLOCK[0] was checked at entry and contains aligned timestamps.
    let last = unsafe { load(&raw mut (*clock).last_game_ns) };
    let active =
        cfg.game_prio_enabled != 0 && last != 0 && now.saturating_sub(last) < GAME_ACTIVE_WINDOW_NS;
    let bulk = d.priority == PRIO_BULK_LOW;
    let keep = if d.media() {
        100
    } else if active {
        100 - cfg.game_reserve_pct.min(50) as u64 - if bulk { 15 } else { 0 }
    } else if bulk {
        80
    } else {
        100
    };
    let horizon = if d.media() {
        horizon.saturating_mul(2)
    } else {
        horizon
    };
    let global = scaled_limit(
        if p.down() {
            cfg.dl_rate_bps
        } else {
            cfg.ul_rate_bps
        },
        keep,
    );
    let cap = scaled_limit(
        if p.down() {
            d.config.flow_dl
        } else {
            d.config.flow_ul
        },
        keep,
    );
    let flow = if cap == 0 {
        global
    } else if global == 0 {
        cap
    } else {
        global.min(cap)
    };
    if flow > 0 {
        let key = hash_ipv4_flow(p.proto, p.src, p.dst, p.sport, p.dport);
        let fc = FLOW_CLOCK.get_ptr_mut(&key).or_else(|| {
            let _ = FLOW_CLOCK.insert(&key, &FlowClock::default(), 1);
            FLOW_CLOCK.get_ptr_mut(&key)
        });
        if let Some(fc) = fc {
            // SAFETY: the checked LRU pointer contains an aligned u64 clock.
            let ptr = unsafe { &raw mut (*fc).last_ns };
            if !booking.accept(reserve(ptr, now, p.len, flow, horizon), r) {
                return Gate::Aggregate;
            }
        } else {
            r.flow_missing += 1;
            if cap > 0 {
                return Gate::Aggregate;
            }
        }
    }
    if global > 0 {
        // SAFETY: both direction fields are in the fixed GLOBAL_CLOCK slot.
        let ptr = unsafe {
            if p.down() {
                &raw mut (*clock).dl_last_ns
            } else {
                &raw mut (*clock).ul_last_ns
            }
        };
        if !booking.accept(reserve(ptr, now, p.len, global, horizon), r) {
            return Gate::Aggregate;
        }
    }
    Gate::Admit
}

#[inline(always)]
pub fn admit(
    ctx: &TcContext,
    p: &Packet,
    d: &Decision,
    clock: *mut GlobalClock,
    now: u64,
    r: &mut Reasons,
) -> Gate {
    // SAFETY: the caller checked the fixed, aligned GLOBAL_CLOCK slot.
    unsafe {
        record_time(&raw mut (*clock).last_now_ns, now, 250_000_000);
    }
    r.media_mirror_hits += d.mirror as u64;
    r.media_mirror_expired += d.expired as u64;
    r.media_flag_hits += d.flag as u64;
    let mut booking = Reservation::default();
    let mut gate = police(p, d, clock, now, r, &mut booking);
    if gate == Gate::Admit && booking.signal && d.config.global.ecn_enabled != 0 {
        gate = mark(ctx, p, r);
    }
    if matches!(gate, Gate::Admit | Gate::Marked) {
        if d.media() {
            r.media_admitted_bytes += p.len;
        }
    } else {
        r.conservative_charge += booking.charged as u64;
        r.media_rejected += d.media() as u64;
    }
    gate
}

#[inline(always)]
fn mark(ctx: &TcContext, p: &Packet, r: &mut Reasons) -> Gate {
    let bits = if p.v6() { 0x30 } else { 3 };
    if p.tos & bits == 0 {
        r.ce_non_ect += 1;
        return Gate::Admit;
    }
    if p.tos & bits == bits {
        return Gate::Admit;
    }
    let byte = p.tos | bits;
    // SAFETY: the checked header has a second byte. The helper validates
    // the writable range. No subsequent code uses direct packet pointers.
    if unsafe {
        bpf_skb_store_bytes(
            ctx.skb.skb as *mut _,
            (ETH_HDR_LEN + 1) as u32,
            &byte as *const u8 as *const _,
            1,
            0,
        )
    } != 0
    {
        r.ce_helper_err += 1;
        return Gate::Admit;
    }
    if !p.v6() {
        let old = u16::from_ne_bytes([p.ver_ihl, p.tos]);
        let new = u16::from_ne_bytes([p.ver_ihl, byte]);
        // SAFETY: helper validates the checksum location in the same live skb.
        if unsafe {
            bpf_l3_csum_replace(
                ctx.skb.skb as *mut _,
                (ETH_HDR_LEN + 10) as u32,
                old as u64,
                new as u64,
                2,
            )
        } != 0
        {
            r.csum_repair_drop += 1;
            return Gate::Checksum;
        }
    }
    r.ce_marked += 1;
    Gate::Marked
}
