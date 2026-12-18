//! Finding the next free address on the local network: one that nothing has used recently,
//! confirmed with ARP right before it is offered.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::net::Cancel;
use crate::net::discover;
use crate::net::inet::{self, Interface};

/// How many candidates are asked at once, and how long they have to answer
const BATCH: usize = 4;
const WAIT: Duration = Duration::from_millis(1000);
/// Candidates are tried until this many have turned out to be taken
const MAX_TRIES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Search {
    Checking,
    Found(Ipv4Addr),
    /// Every address in the range is taken, or it is not on a local network
    NoneFree,
}

/// The addresses that may be offered: the range, within the network of the interface,
/// leaving out the network and broadcast addresses and this computer
pub fn candidates(start: Ipv4Addr, end: Ipv4Addr, interface: &Interface) -> Vec<Ipv4Addr> {
    let own = interface.address;
    discover::sweepable(start, end, interface)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| IpAddr::V4(*a) != own)
        .collect()
}

/// Parses "192.168.0.100-192.168.0.199"
pub fn parse_range(text: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (start, end) = text.split_once('-')?;
    Some((start.trim().parse().ok()?, end.trim().parse().ok()?))
}

/// Checks the candidates that are not known to be in use, in order, and returns the first that
/// nothing answers for
pub fn find(candidates: &[Ipv4Addr], in_use: &HashSet<IpAddr>, interface: &Interface, cancel: &Cancel) -> Option<Ipv4Addr> {
    let table = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    let unknown: Vec<Ipv4Addr> = candidates
        .iter()
        .copied()
        .filter(|a| !in_use.contains(&IpAddr::V4(*a)) && inet::find_in_arp_table(&table, IpAddr::V4(*a)).is_none())
        .take(MAX_TRIES)
        .collect();
    for batch in unknown.chunks(BATCH) {
        if cancel.is_cancelled() {
            return None;
        }
        let answered = discover::arp_sweep(batch, interface, WAIT, cancel);
        if let Some(free) = batch.iter().find(|a| !answered.contains_key(&IpAddr::V4(**a))) {
            return Some(*free);
        }
    }
    None
}

/// A search running in the background
pub struct Finder {
    pub result: Arc<Mutex<Search>>,
    cancel: Cancel,
}

impl Finder {
    pub fn start(start: Ipv4Addr, end: Ipv4Addr, in_use: HashSet<IpAddr>, notify: impl Fn() + Send + 'static) -> Self {
        let result = Arc::new(Mutex::new(Search::Checking));
        let cancel = Cancel::default();
        let (shared, stop) = (result.clone(), cancel.clone());
        let _ = std::thread::Builder::new().name("free-ip".into()).spawn(move || {
            let interfaces = inet::interfaces();
            let interface = inet::interface_for(IpAddr::V4(start), &interfaces).filter(|i| !i.is_loopback());
            let found = interface.and_then(|interface| find(&candidates(start, end, interface), &in_use, interface, &stop));
            if !stop.is_cancelled() {
                *shared.lock().unwrap_or_else(PoisonError::into_inner) = found.map_or(Search::NoneFree, Search::Found);
                notify();
            }
        });
        Finder { result, cancel }
    }

    pub fn search(&self) -> Search {
        self.result.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Drop for Finder {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface() -> Interface {
        Interface {
            name: "eth0".into(),
            index: 0,
            address: "192.168.1.10".parse().unwrap(),
            prefix: 24,
            broadcast: None,
            mac: None,
        }
    }

    #[test]
    fn candidates_stay_in_the_network() {
        let all = candidates("192.168.1.0".parse().unwrap(), "192.168.1.255".parse().unwrap(), &interface());
        assert_eq!(all.first(), Some(&"192.168.1.1".parse().unwrap()));
        assert_eq!(all.last(), Some(&"192.168.1.254".parse().unwrap()));
        assert!(!all.contains(&"192.168.1.10".parse().unwrap()));
        assert_eq!(all.len(), 253);
        assert_eq!(
            parse_range(" 192.168.1.100 - 192.168.1.199"),
            Some(("192.168.1.100".parse().unwrap(), "192.168.1.199".parse().unwrap()))
        );
        assert_eq!(parse_range("nonsense"), None);
    }
}

#[cfg(test)]
mod live {
    #[test]
    #[ignore]
    fn finds_on_this_network() {
        let interfaces = crate::net::inet::interfaces();
        let i = crate::net::inet::main_interface(&interfaces).unwrap();
        let std::net::IpAddr::V4(a) = i.address else { panic!() };
        let o = a.octets();
        let start = std::net::Ipv4Addr::new(o[0], o[1], o[2], 1);
        let end = std::net::Ipv4Addr::new(o[0], o[1], o[2], 254);
        let t = std::time::Instant::now();
        let found = super::find(&super::candidates(start, end, i), &Default::default(), i, &Default::default());
        eprintln!("FREE {found:?} in {:?}", t.elapsed());
    }
}
