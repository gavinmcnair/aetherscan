//! The IPv6 addresses of hosts on the local network: an echo request to all nodes makes them
//! known to the kernel, whose neighbour table then pairs each address with a MAC address.

use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use super::Cancel;
use super::inet::Interface;

/// MAC address (upper case) to its IPv6 addresses, global ones first
pub type Neighbours = HashMap<String, Vec<Ipv6Addr>>;

pub fn neighbours(interface: &Interface, wait: Duration, cancel: &Cancel) -> Neighbours {
    if let Ok(socket) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6)) {
        // an echo request, which the kernel completes
        let request = [128, 0, 0, 0, 0, 0, 0, 1, b'a', b'e', b't', b'h'];
        let all_nodes = SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 0, 0, interface.index);
        let _ = socket.send_to(&request, &all_nodes.into());
        let deadline = std::time::Instant::now() + wait;
        while std::time::Instant::now() < deadline && !cancel.is_cancelled() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let output = std::process::Command::new("ip")
        .args(["-6", "neigh", "show", "dev", &interface.name])
        .stderr(std::process::Stdio::null())
        .output();
    output.map(|o| parse(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default()
}

/// Lines such as "fe80::5eff:fe10:3 lladdr 02:00:5e:10:00:03 REACHABLE"
fn parse(table: &str) -> Neighbours {
    let mut neighbours: Neighbours = HashMap::new();
    for line in table.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (Some(address), Some(at)) = (words.first().and_then(|a| a.parse::<Ipv6Addr>().ok()), words.iter().position(|w| *w == "lladdr")) else {
            continue;
        };
        if words.contains(&"FAILED") || words.contains(&"INCOMPLETE") {
            continue;
        }
        let Some(mac) = words.get(at + 1) else { continue };
        let list = neighbours.entry(mac.to_uppercase()).or_default();
        if !list.contains(&address) {
            list.push(address);
        }
    }
    for list in neighbours.values_mut() {
        // global addresses say more than link-local ones
        list.sort_by_key(|a| (a.is_unicast_link_local(), *a));
    }
    neighbours
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_the_neighbour_table() {
        let table = "fe80::5eff:fe10:3 lladdr 02:00:5e:10:00:03 DELAY \n\
                     2001:db8::5 lladdr 02:00:5e:10:00:03 REACHABLE\n\
                     fe80::1 lladdr 02:00:5e:10:00:01 router STALE\n\
                     fe80::2 FAILED\n";
        let neighbours = super::parse(table);
        assert_eq!(neighbours.len(), 2);
        let pi = &neighbours["02:00:5E:10:00:03"];
        assert_eq!(pi[0].to_string(), "2001:db8::5");
        assert_eq!(pi[1].to_string(), "fe80::5eff:fe10:3");
        assert_eq!(neighbours["02:00:5E:10:00:01"][0].to_string(), "fe80::1");
    }
}
