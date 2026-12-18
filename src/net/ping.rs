//! Different ways to find out if a host is alive.

use std::io;
use std::mem::{self, MaybeUninit};
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

use nix::poll::PollFlags;
use socket2::{Protocol, Socket, Type};

use super::{Cancel, Connect, connect, is_unreachable, new_socket, recv, socket_addr, wait};
use crate::config::{PingerKind, ScannerConfig};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PingResult {
    pub ttl: Option<u8>,
    pub packets: u32,
    pub replies: u32,
    total_time: Duration,
    longest_time: Duration,
    adaptation_allowed: bool,
    /// The host didn't answer, but it is present in the ARP table
    pub arp_only: bool,
}

impl PingResult {
    pub fn new(packets: u32) -> Self {
        PingResult { packets, ..Default::default() }
    }

    pub fn add_reply(&mut self, time: Duration) {
        self.replies += 1;
        self.total_time += time;
        self.longest_time = self.longest_time.max(time);
        self.adaptation_allowed |= self.replies > 2;
    }

    pub fn is_alive(&self) -> bool {
        self.replies > 0
    }

    /// A host that is known to be alive only from the ARP table
    pub fn arp_only(packets: u32) -> Self {
        PingResult { replies: packets, arp_only: true, ..PingResult::new(packets) }
    }

    pub fn average_ms(&self) -> u32 {
        self.total_time.checked_div(self.replies).unwrap_or_default().as_millis() as u32
    }

    pub fn lost(&self) -> u32 {
        self.packets.saturating_sub(self.replies)
    }

    pub fn loss_percent(&self) -> u32 {
        if self.replies == 0 { 100 } else { self.lost() * 100 / self.packets.max(1) }
    }

    /// The longest roundtrip, if there were enough replies to rely on it
    pub fn reliable_time(&self) -> Option<Duration> {
        self.adaptation_allowed.then_some(self.longest_time)
    }

    pub fn merge(mut self, other: PingResult) -> Self {
        self.packets += other.packets;
        self.replies += other.replies;
        self.total_time += other.total_time;
        self.longest_time = self.longest_time.max(other.longest_time);
        self.ttl = self.ttl.or(other.ttl);
        self.adaptation_allowed |= other.adaptation_allowed || self.replies > 2;
        self
    }
}

pub struct Target<'a> {
    pub address: IpAddr,
    pub interface_index: u32,
    pub requested_port: Option<u16>,
    pub cancel: &'a Cancel,
}

/// Pings the host. An error means that pinging was not possible at all, so nothing is known about the host.
pub fn ping(target: &Target, config: &ScannerConfig) -> io::Result<PingResult> {
    let count = config.ping_count;
    match config.pinger {
        // ARP needs something to be sent first, so that the kernel would look for the MAC address
        PingerKind::Icmp | PingerKind::Arp => match icmp(target, count, config) {
            // the system may be configured not to allow ICMP for normal users
            Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => Ok(tcp(target, count, config)),
            result => result,
        },
        PingerKind::Udp => udp(target, count, config),
        PingerKind::Tcp => Ok(tcp(target, count, config)),
        PingerKind::Combined => {
            let first = (count / 2).max(1);
            let result = udp(target, first, config)?;
            if result.is_alive() {
                return Ok(result.merge(udp(target, count.saturating_sub(first), config)?));
            }
            // TCP may detect some hosts that UDP cannot
            Ok(tcp(target, count, config))
        }
    }
}

fn icmp(target: &Target, count: u32, config: &ScannerConfig) -> io::Result<PingResult> {
    let v4 = target.address.is_ipv4();
    let protocol = if v4 { Protocol::ICMPV4 } else { Protocol::ICMPV6 };
    // unprivileged ICMP sockets are preferred, but may be disabled even for root
    let (socket, raw) = match new_socket(target.address, Type::DGRAM, Some(protocol), target.cancel) {
        Ok(socket) => (socket, false),
        Err(e) => match new_socket(target.address, Type::RAW, Some(protocol), target.cancel) {
            Ok(socket) => (socket, true),
            Err(_) => return Err(e),
        },
    };
    let mut result = PingResult::new(count);
    enable_ttl(&socket, v4);
    if let Err(e) = socket.connect(&socket_addr(target.address, 0, target.interface_index).into()) {
        return if is_unreachable(&e) { Ok(result) } else { Err(e) };
    }

    let mut id = [0; 2];
    getrandom::fill(&mut id).map_err(io::Error::other)?;
    let timeout = Duration::from_millis(config.ping_timeout);
    'packets: for sequence in 0..count {
        if target.cancel.is_cancelled() {
            break;
        }
        let packet = echo_request(v4, id, sequence as u16);
        let start = Instant::now();
        if let Err(e) = socket.send(&packet) {
            // errors of the previous packets can be reported here as well
            if is_unreachable(&e) {
                break;
            }
            continue;
        }
        while wait(socket.as_fd(), PollFlags::POLLIN, start + timeout, target.cancel)? {
            let mut buffer = [0; 512];
            match recv_with_ttl(&socket, &mut buffer) {
                Ok((size, ttl)) => {
                    let data = &buffer[..size];
                    if is_echo_reply(data, v4, raw, raw.then_some(id), sequence as u16) {
                        result.add_reply(start.elapsed());
                        result.ttl = result.ttl.or(ttl);
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                Err(e) if is_unreachable(&e) => break 'packets,
                Err(_) => break,
            }
        }
    }
    Ok(result)
}

fn echo_request(v4: bool, id: [u8; 2], sequence: u16) -> Vec<u8> {
    let mut packet = vec![if v4 { 8 } else { 128 }, 0, 0, 0, id[0], id[1]];
    packet.extend(sequence.to_be_bytes());
    packet.extend(b"aetherscan");
    if v4 {
        // for IPv6 it is always computed by the kernel
        let checksum = checksum(&packet);
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    packet
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 =
        data.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)]))).sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn is_echo_reply(data: &[u8], v4: bool, raw: bool, id: Option<[u8; 2]>, sequence: u16) -> bool {
    // raw IPv4 sockets receive the IP header as well
    let header = if raw && v4 { data.first().map_or(0, |b| usize::from(b & 0xF) * 4) } else { 0 };
    let Some(data) = data.get(header..).filter(|d| d.len() >= 8) else { return false };
    data[0] == if v4 { 0 } else { 129 }
        && id.is_none_or(|id| data[4..6] == id)
        && data[6..8] == sequence.to_be_bytes()
}

fn enable_ttl(socket: &Socket, v4: bool) {
    let (level, option) =
        if v4 { (libc::IPPROTO_IP, libc::IP_RECVTTL) } else { (libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT) };
    let enable: libc::c_int = 1;
    // SAFETY: the pointer and the size describe a live c_int. A failure only means that TTL will be unknown.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&raw const enable).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

fn recv_with_ttl(socket: &Socket, buffer: &mut [u8]) -> io::Result<(usize, Option<u8>)> {
    // u64 ensures the alignment required for cmsghdr
    let mut control = [0u64; 16];
    let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
    // SAFETY: msghdr is a plain C struct, for which all zeroes is a valid value
    let mut message: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = mem::size_of_val(&control) as _;
    // SAFETY: all pointers in the message are valid for the given lengths during the call
    let size = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
    if size < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut ttl = None;
    // SAFETY: the kernel has filled in the control buffer, and CMSG_* only walk within msg_controllen
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let h = &*header;
            if (h.cmsg_level, h.cmsg_type) == (libc::IPPROTO_IP, libc::IP_TTL)
                || (h.cmsg_level, h.cmsg_type) == (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT)
            {
                ttl = Some(libc::CMSG_DATA(header).cast::<libc::c_int>().read_unaligned() as u8);
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    Ok((size as usize, ttl))
}

/// Sends packets to a port that is most likely closed, so alive hosts reply that it's unreachable
fn udp(target: &Target, count: u32, config: &ScannerConfig) -> io::Result<PingResult> {
    const PROBE_PORT: u16 = 33435;
    let mut result = PingResult::new(count);
    let socket = new_socket(target.address, Type::DGRAM, Some(Protocol::UDP), target.cancel)?;
    if let Err(e) = socket.connect(&socket_addr(target.address, PROBE_PORT, target.interface_index).into()) {
        return if is_unreachable(&e) { Ok(result) } else { Err(e) };
    }
    for _ in 0..count {
        if target.cancel.is_cancelled() {
            break;
        }
        let start = Instant::now();
        let deadline = start + Duration::from_millis(config.ping_timeout);
        let reply = socket
            .send(&[0; 8])
            .and_then(|_| recv(&socket, &mut [0; 64], deadline, target.cancel))
            .map(|received| received.is_some());
        match reply {
            Ok(true) => result.add_reply(start.elapsed()),
            Ok(false) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => result.add_reply(start.elapsed()),
            Err(e) if is_unreachable(&e) => break,
            Err(_) => {}
        }
    }
    Ok(result)
}

/// Tries different ports until one of them responds, either positively or negatively
fn tcp(target: &Target, count: u32, config: &ScannerConfig) -> PingResult {
    const PROBE_PORTS: [u16; 5] = [80, 7, 443, 139, 22];
    let mut result = PingResult::new(count);
    let max_timeout = Duration::from_millis(config.ping_timeout);
    let min_timeout = Duration::from_millis(config.min_port_timeout.max(1));
    let mut working_port = None;
    for i in 0..count as usize {
        let port = working_port
            .or(target.requested_port.filter(|_| i == 0))
            .unwrap_or(PROBE_PORTS[i % PROBE_PORTS.len()]);
        let timeout =
            result.reliable_time().map_or(max_timeout, |time| (time * 2).max(min_timeout).min(max_timeout));
        let start = Instant::now();
        match connect(socket_addr(target.address, port, target.interface_index), timeout, target.cancel) {
            Connect::Open(_) | Connect::Refused => {
                result.add_reply(start.elapsed());
                // one positive result is enough for TCP
                result.adaptation_allowed = true;
                working_port = Some(port);
            }
            Connect::Unreachable | Connect::Cancelled => break,
            Connect::Timeout | Connect::Failed(_) => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ping_with(pinger: PingerKind, address: &str) -> PingResult {
        let config = ScannerConfig { pinger, ping_timeout: 1000, ..Default::default() };
        let target = Target {
            address: address.parse().unwrap(),
            interface_index: 0,
            requested_port: None,
            cancel: &Cancel::default(),
        };
        ping(&target, &config).unwrap()
    }

    #[test]
    fn all_pingers_find_localhost() {
        for pinger in PingerKind::ALL {
            let result = ping_with(pinger, "127.0.0.1");
            assert_eq!(result.replies, 3, "{pinger:?}");
            assert_eq!(result.lost(), 0);
            assert!(result.reliable_time().is_some());
        }
    }

    #[test]
    fn icmp_provides_ttl() {
        let socket = new_socket("127.0.0.1".parse().unwrap(), Type::DGRAM, Some(Protocol::ICMPV4), &Cancel::default());
        if socket.is_err() {
            eprintln!("skipped: unprivileged ICMP is not permitted here");
            return;
        }
        assert!(ping_with(PingerKind::Icmp, "127.0.0.1").ttl.is_some_and(|ttl| ttl >= 64));
    }

    #[test]
    fn statistics() {
        let mut result = PingResult::new(5);
        assert_eq!((result.lost(), result.loss_percent(), result.average_ms()), (5, 100, 0));
        result.add_reply(Duration::from_millis(10));
        result.add_reply(Duration::from_millis(30));
        assert_eq!((result.lost(), result.loss_percent(), result.average_ms()), (3, 60, 20));
        assert!(result.reliable_time().is_none());
        let mut other = PingResult::new(1);
        other.add_reply(Duration::from_millis(50));
        let merged = result.merge(other);
        assert_eq!((merged.packets, merged.replies), (6, 3));
        assert_eq!(merged.reliable_time(), Some(Duration::from_millis(50)));
    }

    #[test]
    fn echo_packets() {
        let request = echo_request(true, [1, 2], 3);
        // the checksum of a packet that includes its own checksum is zero
        assert_eq!(checksum(&request), 0);
        let mut reply = request.clone();
        reply[0] = 0;
        assert!(is_echo_reply(&reply, true, false, None, 3));
        assert!(!is_echo_reply(&reply, true, false, None, 4));
        assert!(!is_echo_reply(&request, true, false, None, 3));
        assert!(!is_echo_reply(&reply[..7], true, false, None, 3));
        let mut raw = vec![0x45; 20];
        raw.extend(&reply);
        assert!(is_echo_reply(&raw, true, true, Some([1, 2]), 3));
        assert!(!is_echo_reply(&raw, true, true, Some([9, 2]), 3));
    }
}
