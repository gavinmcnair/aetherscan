//! Finding names of hosts: DNS, multicast DNS and NetBIOS.

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use socket2::{SockAddr, Type};

use super::inet::Interface;
use super::{Cancel, new_socket, recv, socket_addr};

/// Reverse DNS lookup, verified by a forward one, because anybody can claim any name for their addresses
pub fn reverse_dns(address: IpAddr) -> Option<String> {
    let name = unescape_dns(&name_info(address)?);
    let addresses = std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), 0)).ok()?;
    addresses.into_iter().any(|a| a.ip() == address).then_some(name)
}

fn name_info(address: IpAddr) -> Option<String> {
    let address = SockAddr::from(SocketAddr::new(address, 0));
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: both buffers are valid for the lengths given
    let result = unsafe {
        libc::getnameinfo(
            address.as_ptr().cast(),
            address.len(),
            host.as_mut_ptr(),
            host.len() as _,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if result != 0 {
        return None;
    }
    // SAFETY: getnameinfo has succeeded, so the buffer contains a null-terminated string
    let name = unsafe { CStr::from_ptr(host.as_ptr()) };
    clean(name.to_bytes())
}

/// Names come from the network, so control characters are removed
pub(super) fn clean(bytes: &[u8]) -> Option<String> {
    let name: String = String::from_utf8_lossy(bytes).chars().filter(|c| !c.is_control()).collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// Resolvers escape special characters as `\DDD`
fn unescape_dns(name: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = name.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        let code = (b == b'\\')
            .then(|| tail.get(..3))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok()?.parse::<u8>().ok())
            .filter(|code| *code >= 32);
        match code {
            Some(code) => {
                bytes.push(code);
                rest = &tail[3..];
            }
            None => {
                bytes.push(b);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn multicast_dns(
    address: IpAddr,
    interface: Option<&Interface>,
    timeout: Duration,
    cancel: &Cancel,
) -> Option<String> {
    const GROUP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353);
    let deadline = Instant::now() + timeout;
    let socket = new_socket(GROUP.ip(), Type::DGRAM, None, cancel).ok()?;
    if let Some(IpAddr::V4(local)) = interface.map(|i| i.address) {
        socket.set_multicast_if_v4(&local).ok()?;
    }
    let mut id = [0; 2];
    getrandom::fill(&mut id).ok()?;
    socket.send_to(&dns_request(id, &reverse_name(address)), &GROUP.into()).ok()?;
    let mut buffer = [0; 1500];
    loop {
        let size = recv(&socket, &mut buffer, deadline, cancel).ok()??;
        if buffer[..size].starts_with(&id) {
            return dns_answer(&buffer[..size]);
        }
    }
}

fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(a) => {
            let nibbles: String = format!("{:032x}", u128::from(a)).chars().rev().flat_map(|c| [c, '.']).collect();
            nibbles + "ip6.arpa"
        }
    }
}

fn dns_request(id: [u8; 2], name: &str) -> Vec<u8> {
    let mut request = vec![id[0], id[1], 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for part in name.split('.') {
        request.push(part.len() as u8);
        request.extend(part.as_bytes());
    }
    // end of the name, PTR, IN
    request.extend([0, 0, 12, 0, 1]);
    request
}

/// The name from the first PTR answer
fn dns_answer(message: &[u8]) -> Option<String> {
    const PTR: u16 = 12;
    let u16_at = |pos: usize| Some(u16::from_be_bytes(message.get(pos..pos + 2)?.try_into().ok()?));
    let (questions, answers) = (u16_at(4)?, u16_at(6)?);
    let mut pos = 12;
    for _ in 0..questions {
        pos = dns_name(message, pos)?.1 + 4;
    }
    for _ in 0..answers {
        pos = dns_name(message, pos)?.1;
        let (kind, length) = (u16_at(pos)?, u16_at(pos + 8)?);
        pos += 10;
        if kind == PTR {
            return clean(&dns_name(message, pos)?.0);
        }
        pos += usize::from(length);
    }
    None
}

/// Decodes a possibly compressed name, returning it along with the position after it
fn dns_name(message: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut pos = start;
    let mut end = None;
    // the number of steps is limited, because pointers can form a loop
    for _ in 0..128 {
        let length = usize::from(*message.get(pos)?);
        match length {
            0 => return Some((name, end.unwrap_or(pos + 1))),
            1..=63 => {
                if !name.is_empty() {
                    name.push(b'.');
                }
                name.extend(message.get(pos + 1..pos + 1 + length)?);
                pos += 1 + length;
            }
            0xC0.. => {
                end = end.or(Some(pos + 2));
                pos = (length & 0x3F) << 8 | usize::from(*message.get(pos + 1)?);
            }
            _ => return None,
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
pub struct NetBiosNames {
    pub computer: Option<String>,
    pub user: Option<String>,
    pub group: Option<String>,
    pub mac: String,
}

pub fn netbios(address: IpAddr, interface_index: u32, timeout: Duration, cancel: &Cancel) -> Option<NetBiosNames> {
    // node status request for the name "*"
    let mut request = vec![0xA2, 0x48, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, b'C', b'K'];
    request.extend([b'A'; 30]);
    request.extend([0, 0, 0x21, 0, 1]);
    let deadline = Instant::now() + timeout;
    let socket = new_socket(address, Type::DGRAM, None, cancel).ok()?;
    socket.connect(&socket_addr(address, 137, interface_index).into()).ok()?;
    socket.send(&request).ok()?;
    let mut buffer = [0; 1024];
    let size = recv(&socket, &mut buffer, deadline, cancel).ok()??;
    netbios_names(&buffer[..size])
}

fn netbios_names(response: &[u8]) -> Option<NetBiosNames> {
    const TYPE_POS: usize = 47;
    const TYPE_NBSTAT: u8 = 33;
    const HEADER: usize = 57;
    const NAME: usize = 15;
    const BLOCK: usize = 18;
    if response.len() < HEADER || response[TYPE_POS] != TYPE_NBSTAT {
        return None;
    }
    let count = usize::from(response[HEADER - 1]);
    // the MAC address follows the names
    let mac = response.get(HEADER + BLOCK * count..)?.get(..6)?;
    let blocks: Vec<&[u8]> = response[HEADER..].chunks_exact(BLOCK).take(count).collect();
    let name = |block: &&[u8]| clean(&block[..NAME]);
    let others = blocks.get(1..).unwrap_or_default();
    Some(NetBiosNames {
        computer: blocks.first().and_then(name),
        group: others.iter().find(|b| b[NAME] == 0 && b[NAME + 1] & 0x80 != 0).and_then(name),
        user: others.iter().rev().find(|b| b[NAME] == 3).and_then(name),
        mac: mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join("-"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(reverse_name("192.168.0.2".parse().unwrap()), "2.0.168.192.in-addr.arpa");
        let v6 = reverse_name("fe80::12".parse().unwrap());
        assert!(v6.starts_with("2.1.0.0.") && v6.ends_with(".0.8.e.f.ip6.arpa"), "{v6}");
    }

    #[test]
    fn dns_escapes() {
        assert_eq!(unescape_dns(r"a\032b"), "a b");
        assert_eq!(unescape_dns(r"a\999b\1"), r"a\999b\1");
        assert_eq!(unescape_dns("plain.local"), "plain.local");
    }

    fn answer(name: &[u8]) -> Vec<u8> {
        let mut message = dns_request([1, 2], "2.0.168.192.in-addr.arpa");
        message[7] = 1;
        // a pointer to the name in the question, PTR, IN, TTL, length
        message.extend([0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 10, 0, name.len() as u8]);
        message.extend(name);
        message
    }

    #[test]
    fn dns_answers() {
        assert_eq!(dns_answer(&answer(b"\x04host\x05local\0")).as_deref(), Some("host.local"));
        // compressed: "host" + the "arpa" part of the question
        assert_eq!(dns_answer(&answer(b"\x04host\xC0\x20")).as_deref(), Some("host.arpa"));
        // control characters are dropped
        assert_eq!(dns_answer(&answer(b"\x04h\x1b\nt\0")).as_deref(), Some("ht"));
    }

    #[test]
    fn malformed_dns_answers() {
        let good = answer(b"\x04host\x05local\0");
        for length in 0..good.len() {
            assert_eq!(dns_answer(&good[..length]), None);
        }
        // a pointer to itself
        let mut looped = answer(b"\xC0\x00");
        let pos = looped.len() - 2;
        looped[pos + 1] = pos as u8;
        assert_eq!(dns_answer(&looped), None);
    }

    fn netbios_response(blocks: &[&[u8]], mac: &[u8]) -> Vec<u8> {
        let mut response = vec![0; 56];
        response[47] = 33;
        response.push(blocks.len() as u8);
        response.extend(blocks.concat());
        response.extend(mac);
        response
    }

    #[test]
    fn netbios_responses() {
        let mac = [0xDE, 0xAD, 0xBE, 0xEF, 0, 0];
        let names = netbios_names(&netbios_response(&[b"ComputerName   XYY"], &mac)).unwrap();
        assert_eq!((names.computer.as_deref(), names.user, names.group), (Some("ComputerName"), None, None));
        assert_eq!(names.mac, "DE-AD-BE-EF-00-00");

        let response = netbios_response(
            &[
                b"ComputerName   XYY",
                b"SomeName       X\x7f\0",
                b"GroupName      \0\x85\0",
                b"WrongUserName  \x03YY",
                b"UserName       \x03YY",
                b"SomeName       XYY",
            ],
            &mac,
        );
        let names = netbios_names(&response).unwrap();
        assert_eq!(names.user.as_deref(), Some("UserName"));
        assert_eq!(names.group.as_deref(), Some("GroupName"));
        for length in 0..response.len() {
            assert_eq!(netbios_names(&response[..length]), None);
        }
    }
}
