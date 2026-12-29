use aya_ebpf::{helpers::bpf_skb_load_bytes, programs::TcContext};
use qos_common::GlobalConfig;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Egress,
    Ingress,
}

#[repr(C)]
pub struct Packet {
    pub direction: Direction,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    pub hint: u16,
    pub len: u64,
    pub src: u32,
    pub dst: u32,
    pub client: u32,
    pub ver_ihl: u8,
    pub tos: u8,
    pub fragment: bool,
    pub ack: bool,
    pub bypass: bool,
}
impl Packet {
    #[inline(always)]
    pub fn down(&self) -> bool {
        self.direction == Direction::Egress
    }
    #[inline(always)]
    pub fn v6(&self) -> bool {
        self.ver_ihl >> 4 == 6
    }
    #[inline(always)]
    pub fn local(&self, cfg: &GlobalConfig) -> bool {
        if self.v6() {
            return self.bypass;
        }
        let mask = cfg.lan_mask_be;
        let lan = cfg.lan_ip_be;
        is_local_or_multicast(self.src)
            || is_local_or_multicast(self.dst)
            || (lan != 0 && (self.src == lan || self.dst == lan))
            || (mask != 0
                && ((self.src & mask) == (self.dst & mask) || (self.client & mask) != (lan & mask)))
    }
}

pub const ETH_HDR_LEN: usize = 14;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;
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
pub fn parse(
    ctx: &TcContext,
    direction: Direction,
    out: &mut core::mem::MaybeUninit<Packet>,
) -> bool {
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
            return false;
        }
        read_be16(&eth_type, 0)
    };

    match eth_proto {
        ETH_P_IPV6 => ipv6(ctx, direction, out),
        ETH_P_IP => ipv4(ctx, direction, out),
        _ => false,
    }
}

// SAFETY: unique private BPF subprogram name, stable across build paths.
#[unsafe(export_name = "qos_ipv4")]
#[inline(never)]
fn ipv4(ctx: &TcContext, direction: Direction, out: &mut core::mem::MaybeUninit<Packet>) -> bool {
    let is_download = direction == Direction::Egress;
    let skb_len = ctx.len() as u64;
    let data = ctx.data();
    let data_end = ctx.data_end();

    let (
        ver_ihl,
        tos,
        ip_len,
        frag_flags,
        proto,
        src_ip,
        dst_ip,
        fast_sport,
        fast_dport,
        have_fast_ports,
    ) = if data + 38 <= data_end {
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
                return false;
            }
            true
        } else {
            // SAFETY: The 34-byte copy fits hdr. Port bytes are ignored on this short path.
            if unsafe {
                bpf_skb_load_bytes(ctx.skb.skb as *const _, 0, hdr.as_mut_ptr() as *mut _, 34)
            } < 0
            {
                return false;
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
        return false;
    }
    let ihl = ((ver_ihl & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > 60 {
        return false;
    }

    let is_non_initial_frag = (frag_flags & 0x1fff) != 0;

    let client_ip = if is_download { dst_ip } else { src_ip };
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

    let (tcp_doff, tcp_flags, have_tcp_meta) = if !is_non_initial_frag && proto == IPPROTO_TCP {
        if data + 48 <= data_end && ihl == 20 {
            let p = data as *const u8;
            // SAFETY: The linear range check includes bytes 46 and 47 and no skb write invalidated data.
            unsafe { (((*p.add(46) >> 4) as usize) * 4, *p.add(47), true) }
        } else {
            let mut tf = [0u8; 2];
            let off = (ETH_HDR_LEN + ihl + 12) as u32;
            // SAFETY: tf holds two bytes and the helper validates the TCP offset before copying.
            if unsafe {
                bpf_skb_load_bytes(ctx.skb.skb as *const _, off, tf.as_mut_ptr() as *mut _, 2)
            } == 0
            {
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

    out.write(Packet {
        direction,
        proto,
        sport,
        dport,
        src: src_ip,
        dst: dst_ip,
        client: client_ip,
        bypass: false,
        ver_ihl,
        tos,
        len: pkt_len,
        hint: ip_len,
        fragment: is_non_initial_frag,
        ack: is_pure_tcp_ack,
    });
    true
}

// SAFETY: unique private BPF subprogram name, stable across build paths.
#[unsafe(export_name = "qos_ipv6")]
#[inline(never)]
fn ipv6(ctx: &TcContext, direction: Direction, out: &mut core::mem::MaybeUninit<Packet>) -> bool {
    let is_download = direction == Direction::Egress;
    let mut hdr = [0u8; 56];
    // SAFETY: hdr holds 56 bytes. The helper checks the skb before copying 54 bytes.
    if unsafe { bpf_skb_load_bytes(ctx.skb.skb as *const _, 0, hdr.as_mut_ptr() as *mut _, 54) } < 0
    {
        return false;
    }
    if (hdr[ETH_HDR_LEN] >> 4) != 6 {
        return false;
    }

    // Bypass multicast (ff00::/8), link-local (fe80::/10), and LAN-to-LAN ULA (fc00::/7).
    let src0 = hdr[ETH_HDR_LEN + 8];
    let src1 = hdr[ETH_HDR_LEN + 9];
    let dst0 = hdr[ETH_HDR_LEN + 24];
    let dst1 = hdr[ETH_HDR_LEN + 25];
    let bypass = dst0 == 0xff
        || (dst0 == 0xfe && (dst1 & 0xc0) == 0x80)
        || (src0 == 0xfe && (src1 & 0xc0) == 0x80)
        || ((src0 & 0xfe) == 0xfc && (dst0 & 0xfe) == 0xfc);

    let payload_len = read_be16(&hdr, ETH_HDR_LEN + 4);
    let mut proto = hdr[ETH_HDR_LEN + 6];
    let b1 = hdr[ETH_HDR_LEN + 1];
    let pkt_len = (ctx.len() as u64).max((payload_len as u64) + 40);
    let ip_equiv_len = payload_len.saturating_add(40);

    // Walk up to 4 IPv6 extension headers (Hop-by-Hop, Routing, Fragment, Destination Options).
    let mut l4_off: u32 = (ETH_HDR_LEN + 40) as u32;
    let mut is_non_initial_frag = false;
    let mut ext_steps = 0u32;
    while ext_steps < 4 {
        if proto == 0 || proto == 43 || proto == 60 {
            let mut ext = [0u8; 2];
            // SAFETY: ext has two writable bytes and the skb helper bounds-checks l4_off.
            if unsafe {
                bpf_skb_load_bytes(
                    ctx.skb.skb as *const _,
                    l4_off,
                    ext.as_mut_ptr() as *mut _,
                    2,
                )
            } < 0
            {
                break;
            }
            proto = ext[0];
            l4_off = l4_off.saturating_add(((ext[1] as u32) + 1) * 8);
            ext_steps += 1;
        } else if proto == 44 {
            let mut frag = [0u8; 4];
            // SAFETY: frag has four writable bytes and a failed skb read exits the walk.
            if unsafe {
                bpf_skb_load_bytes(
                    ctx.skb.skb as *const _,
                    l4_off,
                    frag.as_mut_ptr() as *mut _,
                    4,
                )
            } < 0
            {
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

    // Only map IPv4 CLIENT_POLICY / CLIENT_STATE for IPv4-mapped IPv6 addresses (::ffff:0:0/96).
    let client_off = if is_download {
        ETH_HDR_LEN + 24
    } else {
        ETH_HDR_LEN + 8
    };
    let is_v4_mapped = (read_be32(&hdr, client_off) | read_be32(&hdr, client_off + 4)) == 0
        && read_be32(&hdr, client_off + 8) == 0x0000_ffff;
    let client_ip = if is_v4_mapped {
        read_be32(&hdr, client_off + 12)
    } else {
        0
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
    let src_fold = read_be32(&hdr, ETH_HDR_LEN + 8)
        ^ read_be32(&hdr, ETH_HDR_LEN + 12).rotate_left(7)
        ^ read_be32(&hdr, ETH_HDR_LEN + 16).rotate_left(13)
        ^ read_be32(&hdr, ETH_HDR_LEN + 20).rotate_left(19);
    let dst_fold = read_be32(&hdr, ETH_HDR_LEN + 24)
        ^ read_be32(&hdr, ETH_HDR_LEN + 28).rotate_left(7)
        ^ read_be32(&hdr, ETH_HDR_LEN + 32).rotate_left(13)
        ^ read_be32(&hdr, ETH_HDR_LEN + 36).rotate_left(19);

    out.write(Packet {
        direction,
        proto,
        sport,
        dport,
        src: src_fold,
        dst: dst_fold,
        client: client_ip,
        ver_ihl: hdr[ETH_HDR_LEN],
        tos: b1,
        len: pkt_len,
        hint: ip_equiv_len,
        fragment: is_non_initial_frag,
        ack: is_pure_tcp_ack,
        bypass,
    });
    true
}
