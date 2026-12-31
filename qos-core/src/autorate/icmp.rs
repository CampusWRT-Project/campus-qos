use super::{Round, ATTEMPT_TIMEOUT};
use std::net::Ipv4Addr;
use std::time::Instant;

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
pub(super) fn probe_icmp_once(
    fd: libc::c_int,
    dst: Ipv4Addr,
    ident: u16,
    seq: u16,
    round_end: Instant,
) -> Round {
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
            libc::MSG_DONTWAIT,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent != pkt.len() as isize || t0 >= round_end {
        return Round::Local;
    }

    let deadline = (t0 + ATTEMPT_TIMEOUT).min(round_end);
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
        if rc == 0 {
            continue;
        }
        if rc < 0 || pfd.revents != libc::POLLIN {
            return Round::Local;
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
            return Round::Local;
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
                let now = Instant::now();
                return if now <= deadline {
                    Round::Reply(now.duration_since(t0).as_secs_f64() * 1000.)
                } else {
                    Round::Local
                };
            }
        }
    }
    if recv_iters >= 64 {
        Round::Local
    } else {
        Round::Timeout
    }
}
