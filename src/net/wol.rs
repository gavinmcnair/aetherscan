//! Wake-on-LAN: the "magic packet" that wakes a sleeping or switched-off computer.

use std::net::{Ipv4Addr, UdpSocket};

/// Six bytes of 0xFF, then the MAC address sixteen times
pub fn magic_packet(mac: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = mac.split([':', '-', '.']).filter(|p| !p.is_empty()).map(|p| u8::from_str_radix(p, 16).ok()).collect::<Option<_>>()?;
    if bytes.len() != 6 {
        return None;
    }
    let mut packet = vec![0xFF; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&bytes);
    }
    Some(packet)
}

/// Sends the packet to the broadcast address of the network, and to the host's own address in
/// case its switch still knows where it is; ports 9 and 7 are the usual ones
pub fn wake(mac: &str, broadcast: Option<Ipv4Addr>, address: Option<Ipv4Addr>) -> std::io::Result<()> {
    let packet = magic_packet(mac).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a MAC address"))?;
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_broadcast(true)?;
    let mut sent = false;
    for target in [broadcast, Some(Ipv4Addr::BROADCAST), address].into_iter().flatten() {
        for port in [9, 7] {
            sent |= socket.send_to(&packet, (target, port)).is_ok();
        }
    }
    if sent { Ok(()) } else { Err(std::io::Error::other("nothing could be sent")) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn packets() {
        let packet = super::magic_packet("F0:18:98:00:00:01").unwrap();
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], [0xFF; 6]);
        assert_eq!(&packet[6..12], [0xF0, 0x18, 0x98, 0x00, 0x00, 0x01]);
        assert_eq!(&packet[96..], [0xF0, 0x18, 0x98, 0x00, 0x00, 0x01]);
        assert_eq!(super::magic_packet("f0-18-98-00-00-01"), Some(packet));
        assert_eq!(super::magic_packet("nonsense"), None);
        assert_eq!(super::magic_packet("F0:18:98"), None);
    }
}
