use crate::{maps::*, packet::*};
use aya_ebpf::{helpers::bpf_ktime_get_boot_ns, programs::TcContext};
use qos_common::{
    classify_p0_packet, custom_port_key, is_realtime_game_port, BankConfig, CustomPort, LimitClock,
    PolicySelector, Reasons, PRIO_GAMING_VIP, SKB_MARK_MEDIA_LIVE,
};

pub struct Decision<'a> {
    pub config: &'a BankConfig,
    pub rate: u64,
    pub limit: Option<*mut LimitClock>,
    pub priority: u32,
    pub p0: bool,
    pub real_game: bool,
    pub flag: bool,
    pub mirror: bool,
    pub expired: bool,
}
impl Decision<'_> {
    #[inline(always)]
    pub fn media(&self) -> bool {
        self.flag || self.mirror
    }
}

#[inline(always)]
fn selector() -> Option<PolicySelector> {
    let p = POLICY_SELECTOR.get_ptr(&0)?;
    // SAFETY: immutable hash nodes are RCU-protected throughout the invocation.
    Some(unsafe { core::ptr::read_volatile(p) })
}

#[inline(always)]
fn read_bank<'a>(ctx: &TcContext, p: &'a Packet, bank: u32) -> Option<Decision<'a>> {
    let raw = if bank == 0 {
        GLOBAL_CFG_0.get_ptr(0)
    } else {
        GLOBAL_CFG_1.get_ptr(0)
    }?;
    // Copy all scalar fields before rechecking the selector, including
    // both flow limits. No configuration pointer crosses the validation fence.
    let copy = CONFIG_COPY.get_ptr_mut(0)?;
    // SAFETY: the per-CPU copy is overwritten only on retry, after the old
    // decision was discarded. It contains only integer data, no pointers.
    let config = unsafe {
        core::ptr::copy_nonoverlapping(raw, copy, 1);
        &*copy
    };
    let client = if p.client == 0 {
        None
    } else if bank == 0 {
        CLIENT_POLICY_0.get_ptr(&p.client)
    } else {
        CLIENT_POLICY_1.get_ptr(&p.client)
    };
    let mut priority = 0;
    let mut rate = 0;
    if let Some(c) = client {
        // SAFETY: the checked non-preallocated hash node is immutable under RCU.
        let policy = unsafe { core::ptr::read_volatile(c) };
        priority = policy.priority;
        rate = if p.down() {
            policy.dl_rate_bps
        } else {
            policy.ul_rate_bps
        };
    }
    // Retain only a hot clock pointer, never a bank reference. Removing a key
    // after a flip cannot reassign this RCU node to another subject.
    let limit = if rate > 0 {
        LIMIT_CLOCK.get_ptr_mut(&p.client)
    } else {
        None
    };
    let matches = |port| {
        let k = custom_port_key(p.proto, port);
        if bank == 0 {
            PORT_POLICY_0.get_ptr(&k).is_some()
        } else {
            PORT_POLICY_1.get_ptr(&k).is_some()
        }
    };
    let hit = if (p.proto == IPPROTO_TCP || p.proto == IPPROTO_UDP)
        && (matches(p.sport) || matches(p.dport))
    {
        CustomPort::Hit
    } else {
        CustomPort::Miss
    };
    let hint = if p.ack { 0 } else { p.hint.max(1) };
    let p0 = !p.fragment
        && config.global.game_prio_enabled != 0
        && classify_p0_packet(p.proto, hint, p.sport, p.dport, priority, hit);
    let real_game = p0
        && !p.ack
        && (priority == PRIO_GAMING_VIP
            || hit == CustomPort::Hit
            || is_realtime_game_port(p.proto, p.sport)
            || is_realtime_game_port(p.proto, p.dport));
    // SAFETY: TcContext owns a live skb. Both metadata fields are read-only.
    let (mark, index) = unsafe { ((*ctx.skb.skb).mark, (*ctx.skb.skb).ifindex) };
    let flag = !p0 && mark & SKB_MARK_MEDIA_LIVE != 0;
    let mut mirror = false;
    let mut expired = false;
    if !p0 && !p.down() && !p.v6() && config.media_generation != 0 {
        let key = p.dst.to_be();
        let entry = if bank == 0 {
            MEDIA_MIRROR_0.get_ptr(&key)
        } else {
            MEDIA_MIRROR_1.get_ptr(&key)
        };
        if let Some(ptr) = entry {
            // SAFETY: copy the immutable RCU node while it is live.
            let item = unsafe { core::ptr::read_volatile(ptr) };
            if item.lan_ifindex == index && item.media_generation == config.media_generation {
                // SAFETY: the boot clock helper has no arguments.
                mirror = unsafe { bpf_ktime_get_boot_ns() } < item.expires_boot_ns;
                expired = !mirror;
            }
        }
    }
    Some(Decision {
        config,
        limit,
        rate,
        priority,
        p0,
        real_game,
        flag,
        mirror,
        expired,
    })
}

// One retry. A monotonically increasing, non-wrapping generation detects
// A -> B -> A even if the writer has already reused the first bank.
#[inline(always)]
pub fn snapshot<'a>(ctx: &TcContext, p: &'a Packet, r: &mut Reasons) -> Option<Decision<'a>> {
    for _ in 0..2 {
        let before = selector()?;
        if before.active_bank > 1 || before.generation == 0 {
            return None;
        }
        let policy = read_bank(ctx, p, before.active_bank)?;
        if selector()? == before {
            return Some(policy);
        }
        r.policy_mismatch += 1;
    }
    None
}
