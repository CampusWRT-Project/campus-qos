//! Continue the TCX chain (-1, TC_ACT_UNSPEC) after successful admission.
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

mod edt;
mod maps;
mod packet;
mod policy;
mod stats;

use aya_ebpf::{bindings::TC_ACT_SHOT, macros::classifier, programs::TcContext};
use packet::Direction;
use qos_common::QOS_EBPF_ABI_VERSION;

const NEXT: i32 = -1;

#[inline(always)]
fn handle(ctx: &TcContext, direction: Direction) -> i32 {
    let Some(buf) = maps::PACKET.get_ptr_mut(0) else {
        return TC_ACT_SHOT;
    };
    // SAFETY: the checked slot is private to this CPU and not reused by other stages.
    let out = unsafe { &mut *buf };
    if !packet::parse(ctx, direction, out) {
        return NEXT;
    }
    // SAFETY: both parsers initialize all fields before returning true.
    let pkt = unsafe { out.assume_init_ref() };
    let Some(r) = maps::REASONS.get_ptr_mut(direction as u32) else {
        return TC_ACT_SHOT;
    };
    // SAFETY: the selected per-CPU slot is local to this classifier invocation.
    let reasons = unsafe { &mut *r };
    let Some(s) = maps::GLOBAL_STATS.get_ptr_mut(0) else {
        return TC_ACT_SHOT;
    };
    // SAFETY: this is a separate per-CPU map with fixed lifetime.
    let stats = unsafe { &mut *s };
    let Some(policy) = policy::snapshot(ctx, pkt, reasons) else {
        stats::drop_packet(stats, pkt, stats::Gate::Policy);
        return TC_ACT_SHOT;
    };
    if policy.config.abi_version != QOS_EBPF_ABI_VERSION {
        stats::drop_packet(stats, pkt, stats::Gate::Policy);
        return TC_ACT_SHOT;
    }
    if policy.config.global.enabled == 0 {
        return NEXT;
    }
    if pkt.local(&policy.config.global) {
        stats.total_bypassed_local += 1;
        return NEXT;
    }
    let Some(clock) = maps::GLOBAL_CLOCK.get_ptr_mut(0) else {
        return TC_ACT_SHOT;
    };
    // SAFETY: ktime helper has no pointer arguments.
    let now = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
    let result = edt::admit(ctx, pkt, &policy, clock, now, reasons);
    stats::observe(pkt, &policy, now, result);
    match result {
        stats::Gate::Admit | stats::Gate::Marked => {
            stats::admitted(stats, pkt, &policy, now, result);
            NEXT
        }
        gate => {
            stats::drop_packet(stats, pkt, gate);
            TC_ACT_SHOT
        }
    }
}

#[classifier]
pub fn qos_lan_egress(ctx: TcContext) -> i32 {
    handle(&ctx, Direction::Egress)
}
#[classifier]
pub fn qos_lan_ingress(ctx: TcContext) -> i32 {
    handle(&ctx, Direction::Ingress)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
