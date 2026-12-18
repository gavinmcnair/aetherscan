//! IP address arithmetic and local network interfaces.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};

pub fn same_family(a: IpAddr, b: IpAddr) -> bool {
    a.is_ipv4() == b.is_ipv4()
}

pub fn to_bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(a) => u32::from(a).into(),
        IpAddr::V6(a) => a.into(),
    }
}

/// The opposite of [`to_bits`], `like` determines the address family
pub fn from_bits(bits: u128, like: IpAddr) -> IpAddr {
    match like {
        IpAddr::V4(_) => Ipv4Addr::from(bits as u32).into(),
        IpAddr::V6(_) => Ipv6Addr::from(bits).into(),
    }
}

pub fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(a) => a.octets().into(),
        IpAddr::V6(a) => a.octets().into(),
    }
}

pub fn from_octets(octets: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(octets)
        .map(IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(octets).map(IpAddr::from))
        .ok()
}

/// The next address, wrapping around at the end of the address space
pub fn increment(address: IpAddr) -> IpAddr {
    from_bits(to_bits(address).wrapping_add(1), address)
}

/// Parses `/24`, `255.255.255.0` or the shortcut `255...0`
pub fn parse_netmask(text: &str) -> Option<IpAddr> {
    if let Some(bits) = text.strip_prefix('/') {
        return prefix_to_netmask(bits.parse().ok().filter(|b| *b <= 128)?);
    }
    text.replace("..", ".255.").replace("..", ".255.").parse().ok()
}

fn prefix_to_netmask(bits: u32) -> Option<IpAddr> {
    if bits > 32 {
        Some(Ipv6Addr::from(u128::MAX.checked_shl(128 - bits).unwrap_or(0)).into())
    } else {
        Some(Ipv4Addr::from(u32::MAX.checked_shl(32 - bits).unwrap_or(0)).into())
    }
}

/// The first and the last addresses of the network. A shorter netmask applies to the leading octets.
pub fn network_range(address: IpAddr, netmask: IpAddr) -> (IpAddr, IpAddr) {
    let mask = octets(netmask);
    let mut start = octets(address);
    let mut end = start.clone();
    for i in 0..start.len() {
        let m = mask.get(i).copied().unwrap_or(0);
        start[i] &= m;
        end[i] |= !m;
    }
    (from_octets(&start).unwrap_or(address), from_octets(&end).unwrap_or(address))
}

/// Parses an IP address or resolves a hostname
pub fn resolve(host: &str) -> Option<IpAddr> {
    // the zone of link-local addresses is determined from the matching interface
    let host = host.split('%').next().unwrap_or_default();
    if let Ok(address) = host.parse() {
        return Some(address);
    }
    if host.is_empty() {
        return None;
    }
    let addresses: Vec<_> = (host, 0).to_socket_addrs().ok()?.map(|a| a.ip()).collect();
    addresses.iter().find(|a| a.is_ipv4()).or(addresses.first()).copied()
}

/// An address of a local network interface
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub address: IpAddr,
    pub prefix: u32,
    pub broadcast: Option<IpAddr>,
    pub mac: Option<String>,
}

impl Interface {
    pub fn contains(&self, address: IpAddr) -> bool {
        if !same_family(self.address, address) {
            return false;
        }
        let total = if address.is_ipv4() { 32 } else { 128 };
        let shift = total - self.prefix.min(total);
        to_bits(address).checked_shr(shift).unwrap_or(0) == to_bits(self.address).checked_shr(shift).unwrap_or(0)
    }

    pub fn is_loopback(&self) -> bool {
        self.address.is_loopback()
    }
}

/// Addresses of all the interfaces that are up
pub fn interfaces() -> Vec<Interface> {
    let Ok(all) = nix::ifaddrs::getifaddrs() else { return Vec::new() };
    let all: Vec<_> = all.collect();
    let macs: HashMap<&str, String> = all
        .iter()
        .filter_map(|i| Some((i.interface_name.as_str(), i.address.as_ref()?.as_link_addr()?.addr()?)))
        .filter(|(_, mac)| mac.iter().any(|b| *b != 0))
        .map(|(name, mac)| (name, format_mac(&mac)))
        .collect();
    let ip = |s: &Option<nix::sys::socket::SockaddrStorage>| -> Option<IpAddr> {
        let s = s.as_ref()?;
        s.as_sockaddr_in().map(|a| a.ip().into()).or_else(|| s.as_sockaddr_in6().map(|a| a.ip().into()))
    };
    all.iter()
        .filter(|i| i.flags.contains(nix::net::if_::InterfaceFlags::IFF_UP))
        .filter_map(|i| {
            let address = ip(&i.address)?;
            Some(Interface {
                name: i.interface_name.clone(),
                index: nix::net::if_::if_nametoindex(i.interface_name.as_str()).unwrap_or(0),
                address,
                prefix: ip(&i.netmask).map_or(0, |mask| to_bits(mask).count_ones()),
                // point-to-point interfaces have a destination address in place of the broadcast one
                broadcast: ip(&i.broadcast)
                    .filter(|_| i.flags.contains(nix::net::if_::InterfaceFlags::IFF_BROADCAST)),
                mac: macs.get(i.interface_name.as_str()).cloned(),
            })
        })
        .collect()
}

pub fn format_mac(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// The interface that is directly connected to the network of this address
pub fn interface_for(address: IpAddr, interfaces: &[Interface]) -> Option<&Interface> {
    interfaces.iter().filter(|i| i.contains(address)).max_by_key(|i| i.prefix)
}

/// The interface most likely used for talking to the local network
pub fn main_interface(interfaces: &[Interface]) -> Option<&Interface> {
    // connecting a UDP socket doesn't send anything, but makes the kernel choose the default route
    let routed = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect(SocketAddr::from(([192, 0, 2, 1], 9))).and_then(|()| s.local_addr()))
        .map(|a| a.ip());
    let lan = |i: &&Interface| !i.is_loopback() && i.address.is_ipv4();
    routed
        .ok()
        .and_then(|ip| interfaces.iter().find(|i| i.address == ip && !i.is_loopback()))
        .or_else(|| interfaces.iter().find(|i| lan(i) && i.mac.is_some()))
        .or_else(|| interfaces.iter().find(lan))
        .or(interfaces.first())
}

pub fn local_hostname() -> String {
    nix::unistd::gethostname().ok().and_then(|n| n.into_string().ok()).unwrap_or_else(|| "localhost".into())
}

/// Network (.0) and broadcast addresses, which normally aren't assigned to hosts
pub fn is_likely_broadcast(address: IpAddr, interface: Option<&Interface>) -> bool {
    let bytes = octets(address);
    let (last, head) = bytes.split_last().expect("addresses are never empty");
    match interface {
        Some(i) => {
            Some(address) == i.broadcast
                || *last == 0 && i.prefix < 8 * bytes.len() as u32 - 1 && octets(i.address).starts_with(head)
        }
        None => *last == 0 || *last == 0xFF,
    }
}

/// Finds a MAC address in the kernel's ARP table
pub fn arp_lookup(address: IpAddr) -> Option<String> {
    if !address.is_ipv4() {
        return None;
    }
    find_in_arp_table(&std::fs::read_to_string("/proc/net/arp").ok()?, address)
}

pub(crate) fn find_in_arp_table(table: &str, address: IpAddr) -> Option<String> {
    // IP address  HW type  Flags  HW address  Mask  Device
    let ip = address.to_string();
    table.lines().skip(1).find_map(|line| {
        let columns: Vec<_> = line.split_whitespace().collect();
        match columns[..] {
            [a, _, flags, mac, ..] if a == ip && flags != "0x0" => Some(mac.to_uppercase()),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn interface(address: &str, prefix: u32, broadcast: Option<&str>) -> Interface {
        Interface {
            name: "eth0".into(),
            index: 1,
            address: ip(address),
            prefix,
            broadcast: broadcast.map(ip),
            mac: None,
        }
    }

    #[test]
    fn netmasks() {
        for (text, expected) in [
            ("255.255.255.255", "255.255.255.255"),
            ("255...255", "255.255.255.255"),
            ("255.0..255", "255.0.255.255"),
            ("255...192", "255.255.255.192"),
            ("255..0.0", "255.255.0.0"),
            ("0.0.0.0", "0.0.0.0"),
            ("/0", "0.0.0.0"),
            ("/1", "128.0.0.0"),
            ("/25", "255.255.255.128"),
            ("/32", "255.255.255.255"),
            ("/64", "ffff:ffff:ffff:ffff::"),
            ("/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ] {
            assert_eq!(parse_netmask(text), Some(ip(expected)), "{text}");
        }
        for bad in ["", "/", "/129", "/-1", "abc", "255.255"] {
            assert_eq!(parse_netmask(bad), None, "{bad}");
        }
    }

    #[test]
    fn ranges() {
        let range = |a, m| network_range(ip(a), ip(m));
        assert_eq!(range("127.0.1.92", "255.255.255.192"), (ip("127.0.1.64"), ip("127.0.1.127")));
        assert_eq!(range("192.10.11.13", "255.255.0.0"), (ip("192.10.0.0"), ip("192.10.255.255")));
        assert_eq!(range("10.0.0.5", "255.255.255.255"), (ip("10.0.0.5"), ip("10.0.0.5")));
        assert_eq!(range("fd00::5", "ffff:ffff:ffff:ffff::").1, ip("fd00::ffff:ffff:ffff:ffff"));
    }

    #[test]
    fn increments() {
        assert_eq!(increment(ip("127.255.255.255")), ip("128.0.0.0"));
        assert_eq!(increment(ip("255.255.255.255")), ip("0.0.0.0"));
        assert_eq!(increment(ip("fe80::ffff")), ip("fe80::1:0"));
    }

    #[test]
    fn broadcasts() {
        assert!(is_likely_broadcast(ip("127.0.2.0"), None));
        assert!(is_likely_broadcast(ip("127.6.32.255"), None));
        assert!(!is_likely_broadcast(ip("127.4.5.6"), None));
        let i = interface("192.168.0.1", 25, Some("192.168.0.127"));
        assert!(is_likely_broadcast(ip("192.168.0.127"), Some(&i)));
        assert!(is_likely_broadcast(ip("192.168.0.0"), Some(&i)));
        assert!(!is_likely_broadcast(ip("192.168.0.126"), Some(&i)));
    }

    #[test]
    fn interface_matching() {
        let list = [interface("10.0.0.1", 8, None), interface("10.1.0.1", 16, None), interface("fd00::1", 64, None)];
        assert_eq!(interface_for(ip("10.1.2.3"), &list), Some(&list[1]));
        assert_eq!(interface_for(ip("10.9.2.3"), &list), Some(&list[0]));
        assert_eq!(interface_for(ip("fd00::99"), &list), Some(&list[2]));
        assert_eq!(interface_for(ip("11.0.0.1"), &list), None);
        assert!(interface("10.0.0.1", 0, None).contains(ip("99.0.0.1")));
    }

    #[test]
    fn loopback_is_found() {
        let all = interfaces();
        assert!(interface_for(ip("127.0.0.2"), &all).is_some_and(Interface::is_loopback));
    }

    #[test]
    fn arp_table() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device\n\
                     192.168.0.1      0x1         0x2         aa:bb:cc:dd:ee:0f     *        wlan0\n\
                     192.168.0.10     0x1         0x0         00:00:00:00:00:00     *        wlan0\n";
        assert_eq!(find_in_arp_table(table, ip("192.168.0.1")).as_deref(), Some("AA:BB:CC:DD:EE:0F"));
        assert_eq!(find_in_arp_table(table, ip("192.168.0.10")), None);
        assert_eq!(find_in_arp_table(table, ip("192.168.0.2")), None);
    }
}
