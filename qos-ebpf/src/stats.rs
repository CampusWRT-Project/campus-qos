use crate::{maps::*, packet::*, policy::Decision};
use qos_common::{record_game_pps_window, ClientState, GlobalState, PRIO_BULK_LOW};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Admit,
    Marked,
    Client,
    Aggregate,
    Policy,
    Checksum,
}

#[inline(always)]
pub fn drop_packet(s: &mut GlobalState, p: &Packet, gate: Gate) {
    if p.down() {
        s.total_dl_dropped += 1;
        if gate == Gate::Client {
            s.per_ip_dl_dropped += 1;
        } else if gate == Gate::Aggregate {
            s.global_dl_dropped += 1;
        }
    } else {
        s.total_ul_dropped += 1;
        if gate == Gate::Client {
            s.per_ip_ul_dropped += 1;
        } else if gate == Gate::Aggregate {
            s.global_ul_dropped += 1;
        }
    }
}

// Telemetry comes last and has no influence on the verdict.
// SAFETY: unique private BPF subprogram name, stable across build paths.
#[unsafe(export_name = "qos_observe")]
#[inline(never)]
pub fn observe(p: &Packet, policy: &Decision, now: u64, result: Gate) {
    if p.v6() {
        return;
    }
    let ptr = CLIENT_STATE.get_ptr_mut(&p.client).or_else(|| {
        let init = ClientState {
            last_seen_ns: now,
            ..Default::default()
        };
        // BPF_NOEXIST: a concurrent winner owns its counters.
        let _ = CLIENT_STATE.insert(&p.client, &init, 1);
        CLIENT_STATE.get_ptr_mut(&p.client)
    });
    let Some(c) = ptr else {
        return;
    };
    // SAFETY: the map pointer was checked and no intervening helper mutates
    // the LRU. Per-client telemetry remains approximate across CPUs.
    unsafe {
        if now.saturating_sub((*c).last_seen_ns) >= 1_000_000_000 {
            (*c).last_seen_ns = now;
        }
        if !matches!(result, Gate::Admit | Gate::Marked) {
            if p.down() {
                (*c).dl_dropped += 1;
            } else {
                (*c).ul_dropped += 1;
            }
            return;
        }
        if p.down() {
            (*c).rx_pkts += 1;
            (*c).rx_bytes += p.len;
        } else {
            (*c).tx_pkts += 1;
            (*c).tx_bytes += p.len;
        }
        if p.proto == IPPROTO_TCP {
            (*c).tcp_pkts += 1;
        } else if p.proto == IPPROTO_UDP {
            (*c).udp_pkts += 1;
        }
        if policy.real_game {
            (*c).game_pkts += 1;
            (*c).game_bytes += p.len;
        }
    }
}

#[inline(always)]
pub fn admitted(s: &mut GlobalState, p: &Packet, policy: &Decision, now: u64, result: Gate) {
    if result == Gate::Marked {
        s.total_ecn_marked += 1;
    }
    if p.down() {
        s.total_rx_bytes += p.len;
        s.total_rx_pkts += 1;
    } else {
        s.total_tx_bytes += p.len;
        s.total_tx_pkts += 1;
    }
    if p.v6() {
        s.ipv6_bytes += p.len;
        s.ipv6_pkts += 1;
    }
    match p.proto {
        IPPROTO_TCP => {
            s.tcp_bytes += p.len;
            s.tcp_pkts += 1;
        }
        IPPROTO_UDP => {
            s.udp_bytes += p.len;
            s.udp_pkts += 1;
        }
        IPPROTO_ICMP | IPPROTO_ICMPV6 => s.icmp_pkts += 1,
        _ => {}
    }
    match p.len {
        ..=128 => s.sz_tiny_pkts += 1,
        ..=512 => s.sz_small_pkts += 1,
        ..=1024 => s.sz_med_pkts += 1,
        _ => s.sz_large_pkts += 1,
    }
    if policy.p0 {
        s.p0_bytes += p.len;
        s.p0_pkts += 1;
        if p.ack {
            s.total_ack_pkts += 1;
        }
        if policy.real_game {
            s.total_game_pkts += 1;
            s.total_game_bytes += p.len;
            if let (Some(sec), Some(pps), Some(clock)) = (
                GAME_SEC.get_ptr_mut(0),
                GAME_PPS.get_ptr_mut(0),
                GLOBAL_CLOCK.get_ptr_mut(0),
            ) {
                // SAFETY: distinct checked per-CPU slots and a live shared clock.
                unsafe {
                    if record_game_pps_window(&mut *sec, &mut *pps, now) {
                        crate::edt::record_time(&raw mut (*clock).last_game_ns, now, 0);
                    }
                }
            }
        }
    } else if !policy.media() && policy.priority == PRIO_BULK_LOW {
        s.p2_bytes += p.len;
        s.p2_pkts += 1;
    } else {
        s.p1_bytes += p.len;
        s.p1_pkts += 1;
        if policy.media() {
            s.media_pkts += 1;
            s.media_bytes += p.len;
        }
    }
}
