//! Hosts seen in earlier scans of the same addresses, for showing what has changed.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Forgotten when not seen for this long
const FORGET_AFTER_DAYS: i64 = 90;
/// How many of the latest scans the presence of each host is kept for
pub const TIMELINE: usize = 48;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHost {
    pub address: IpAddr,
    pub mac: Option<String>,
    pub name: Option<String>,
    /// Local time, as "YYYY-MM-DD HH:MM"
    pub last_seen: String,
    /// Whether it was present in the latest complete scan
    pub in_last_scan: bool,
    /// When it was first seen, as last_seen; empty in inventories from before this was kept
    #[serde(default)]
    pub first_seen: String,
    /// In how many complete scans it was present
    #[serde(default)]
    pub times_seen: u32,
    /// The addresses it had before, the latest last
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier_addresses: Vec<IpAddr>,
    /// In which of the latest scans it was present: the lowest bit for the latest
    #[serde(default)]
    pub presence: u64,
    /// Every port it has been seen with open
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<u16>,
    /// In how many scans it was seen with open ports: a device asleep in one scan has none
    #[serde(default, skip_serializing_if = "is_zero")]
    pub port_scans: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl KnownHost {
    /// e.g. "first seen 2026-12-01 10:00, in 12 scans"
    pub fn describe(&self) -> String {
        use crate::labels::label;
        let first = if self.first_seen.is_empty() { &self.last_seen } else { &self.first_seen };
        let mut text = label("history.host").replace("%FIRST", first).replace("%N", &self.times_seen.max(1).to_string());
        if !self.earlier_addresses.is_empty() {
            let list: Vec<String> = self.earlier_addresses.iter().rev().map(IpAddr::to_string).collect();
            text += &label("history.addresses").replace("%A", &list.join(", "));
        }
        text
    }
}

/// Every host that has been seen when scanning these addresses
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Inventory {
    /// The feeder and its parameters, which identify the addresses
    pub key: String,
    /// When the latest complete scan was made
    pub updated: String,
    pub hosts: Vec<KnownHost>,
    /// When the latest scans were made, the latest last; at most TIMELINE
    pub scans: Vec<String>,
    /// Every port that has been scanned, for telling a newly opened port from a newly scanned one
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scanned_ports: Vec<u16>,
}

/// How a host differs from the earlier scans
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Change {
    #[default]
    None,
    /// Never seen before
    New,
    /// The same device, at another address than before
    Moved { from: IpAddr },
    /// Another device than before at this address
    Replaced { mac: String },
    /// Present in the previous scan, but not anymore
    Lost { last_seen: String },
    /// The same device, with ports open that it never had open before
    NewPorts { ports: Vec<u16> },
}

impl Change {
    pub fn is_some(&self) -> bool {
        *self != Change::None
    }

    /// A description, e.g. for exported files
    pub fn describe(&self) -> String {
        use crate::labels::label;
        match self {
            Change::None => String::new(),
            Change::New => label("change.new").into(),
            Change::Lost { last_seen } => format!("{} ({last_seen})", label("change.lost")),
            Change::Moved { from } => format!("{} ({from})", label("change.moved")),
            Change::Replaced { mac } => format!("{} ({mac})", label("change.replaced")),
            Change::NewPorts { ports } => format!("{} ({})", label("change.ports.describe"), join_ports(ports)),
        }
    }
}

/// A host seen in a scan: address, MAC address and name
pub type Seen = (IpAddr, Option<String>, Option<String>);

/// Identifies the addresses that were scanned, for comparing with earlier scans of them
pub fn inventory_key(feeder_name: &str, feeder_info: &str) -> String {
    format!("{feeder_name}: {feeder_info}")
}

/// Records the hosts of a complete scan, and the ports that were scanned (as in the settings)
pub fn save_inventory(store: &crate::config::Store, results: &crate::results::ResultList, ports: &str) {
    let Some(info) = &results.info else { return };
    let mut inventory = store.load_inventory(&inventory_key(&info.feeder_name, &info.feeder_info));
    inventory.update(&results.seen(), &now());
    if let Some(scanned) = crate::value::PortRanges::parse(ports) {
        inventory.record_ports(&results.open_ports(), &scanned.iter().collect::<Vec<_>>());
    }
    store.save_inventory(&inventory);
}

pub fn join_ports(ports: &[u16]) -> String {
    ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

pub fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M").to_string()
}

impl Inventory {
    pub fn new(key: &str) -> Self {
        Inventory { key: key.to_string(), ..Default::default() }
    }

    /// The known host that this one is, and how it has changed
    pub fn find(&self, address: IpAddr, mac: Option<&str>) -> (Option<usize>, Change) {
        self.find_among(address, mac, |_| false)
    }

    /// Like `find`, knowing which MAC addresses are present now at other addresses
    /// (`elsewhere`). A device on two interfaces of one network has two addresses, and Linux
    /// answers ARP for either from either interface: one MAC at two addresses, or the MACs
    /// swapping. While the other address is still there, that is no move and no new device.
    pub fn find_among(&self, address: IpAddr, mac: Option<&str>, elsewhere: impl Fn(&str) -> bool) -> (Option<usize>, Change) {
        let at_address = self.hosts.iter().position(|h| h.address == address);
        let Some(mac) = mac else {
            return match at_address {
                Some(i) => (Some(i), Change::None),
                None => (None, Change::New),
            };
        };
        if let Some(i) = self.hosts.iter().position(|h| h.address == address && h.mac.as_deref() == Some(mac)) {
            return (Some(i), Change::None);
        }
        // a device can have several addresses, so one that is known at its address is preferred
        if let Some(i) = self.hosts.iter().position(|h| h.mac.as_deref() == Some(mac)) {
            if elsewhere(mac) {
                // the same device, still at its other address too
                return match at_address {
                    Some(at) => (Some(at), Change::None),
                    None => (None, Change::New),
                };
            }
            return (Some(i), Change::Moved { from: self.hosts[i].address });
        }
        match at_address.map(|i| (i, &self.hosts[i])) {
            // the device known here answers at another address now, so this is still it
            Some((i, KnownHost { mac: Some(other), .. })) if elsewhere(other) => (Some(i), Change::None),
            Some((_, KnownHost { mac: Some(other), .. })) => (None, Change::Replaced { mac: other.clone() }),
            Some((i, _)) => (Some(i), Change::None),
            None => (None, Change::New),
        }
    }

    /// The hosts present in the previous scan that are not among the found ones
    pub fn lost<'a>(&'a self, found: &'a HashSet<usize>) -> impl Iterator<Item = &'a KnownHost> {
        self.hosts.iter().enumerate().filter(move |(i, h)| h.in_last_scan && !found.contains(i)).map(|(_, h)| h)
    }

    /// Records which ports the hosts of a scan had open, when the ports were scanned: few
    /// enough of them to keep (a scan of every port is not kept)
    pub fn record_ports(&mut self, open: &[(IpAddr, Option<String>, Vec<u16>)], scanned: &[u16]) {
        if scanned.is_empty() || scanned.len() > 1024 {
            return;
        }
        for (address, mac, ports) in open {
            let at = self.hosts.iter().position(|h| h.address == *address && (mac.is_none() || h.mac == *mac));
            if let Some(host) = at.map(|i| &mut self.hosts[i]) {
                host.port_scans += u32::from(!ports.is_empty());
                host.open_ports.extend(ports);
                host.open_ports.sort_unstable();
                host.open_ports.dedup();
            }
        }
        self.scanned_ports.extend(scanned);
        self.scanned_ports.sort_unstable();
        self.scanned_ports.dedup();
    }

    /// Ports open now that the host never had open before, of those that were scanned before,
    /// once what it has open is known from two scans at least
    pub fn new_ports(&self, known: usize, open: &[u16]) -> Vec<u16> {
        let Some(host) = self.hosts.get(known).filter(|h| h.port_scans >= 2) else { return Vec::new() };
        open.iter().copied().filter(|p| self.scanned_ports.binary_search(p).is_ok() && host.open_ports.binary_search(p).is_err()).collect()
    }

    /// Records the hosts found by a complete scan
    pub fn update(&mut self, seen: &[Seen], now: &str) {
        let mask = (1u64 << TIMELINE) - 1;
        for host in &mut self.hosts {
            host.in_last_scan = false;
            host.presence = (host.presence << 1) & mask;
        }
        self.scans.push(now.to_string());
        if self.scans.len() > TIMELINE {
            self.scans.remove(0);
        }
        for (address, mac, name) in seen {
            let host = KnownHost {
                address: *address,
                mac: mac.clone(),
                name: name.clone(),
                last_seen: now.to_string(),
                in_last_scan: true,
                first_seen: now.to_string(),
                times_seen: 1,
                earlier_addresses: Vec::new(),
                presence: 1,
                open_ports: Vec::new(),
                port_scans: 0,
            };
            let elsewhere = |m: &str| seen.iter().any(|(a, other, _)| a != address && other.as_deref() == Some(m));
            match self.find_among(*address, mac.as_deref(), elsewhere) {
                (Some(i), _) if !self.hosts[i].in_last_scan => {
                    let known = &mut self.hosts[i];
                    // a MAC borrowed from the device's other address does not replace its own
                    let borrowed = known.address == host.address && known.mac.is_some() && known.mac != host.mac && host.mac.as_deref().is_some_and(elsewhere);
                    let mac = if borrowed { known.mac.take() } else { host.mac.clone().or(known.mac.take()) };
                    let name = host.name.clone().or(known.name.take());
                    let first_seen = if known.first_seen.is_empty() { known.last_seen.clone() } else { known.first_seen.clone() };
                    let times_seen = known.times_seen.max(1) + 1;
                    let mut earlier_addresses = std::mem::take(&mut known.earlier_addresses);
                    if known.address != host.address {
                        earlier_addresses.retain(|a| *a != known.address && *a != host.address);
                        earlier_addresses.push(known.address);
                        // the last few say enough
                        if earlier_addresses.len() > 5 {
                            earlier_addresses.remove(0);
                        }
                    }
                    let presence = known.presence | 1;
                    let open_ports = std::mem::take(&mut known.open_ports);
                    let port_scans = known.port_scans;
                    *known = KnownHost { name, mac, first_seen, times_seen, earlier_addresses, presence, open_ports, port_scans, ..host };
                }
                // a known host that was already found at another address now has two
                _ => self.hosts.push(host),
            }
        }
        // devices that are gone for good are forgotten, as are older entries for reused addresses
        let cutoff = (chrono::Local::now() - chrono::Duration::days(FORGET_AFTER_DAYS)).format("%Y-%m-%d").to_string();
        let current: HashSet<IpAddr> = self.hosts.iter().filter(|h| h.in_last_scan).map(|h| h.address).collect();
        self.hosts.retain(|h| h.in_last_scan || (h.last_seen >= cutoff && (h.mac.is_some() || !current.contains(&h.address))));
        self.hosts.sort_by_key(|h| h.address);
        self.updated = now.to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 168, 0, last])
    }

    fn seen(last: u8, mac: &str) -> Seen {
        (ip(last), Some(mac.into()).filter(|m: &String| !m.is_empty()), None)
    }

    #[test]
    fn finds_changes() {
        let mut inventory = Inventory::new("range");
        inventory.update(&[seen(1, "AA"), seen(2, "BB"), seen(3, ""), seen(4, "DD"), seen(5, "DD")], "2026-12-01 10:00");
        assert_eq!(inventory.find(ip(1), Some("AA")), (Some(0), Change::None));
        assert_eq!(inventory.find(ip(9), Some("AA")).1, Change::Moved { from: ip(1) });
        assert_eq!(inventory.find(ip(2), Some("XX")).1, Change::Replaced { mac: "BB".into() });
        assert_eq!(inventory.find(ip(3), Some("CC")), (Some(2), Change::None), "the MAC was not known");
        assert_eq!(inventory.find(ip(3), None).1, Change::None);
        assert_eq!(inventory.find(ip(5), Some("DD")), (Some(4), Change::None), "one device, two addresses");
        assert_eq!(inventory.find(ip(7), Some("EE")).1, Change::New);
        assert_eq!(inventory.find(ip(7), None).1, Change::New);
        // a device on two interfaces answers ARP for both addresses from either
        let at_1 = |m: &str| m == "AA";
        assert_eq!(inventory.find_among(ip(2), Some("AA"), at_1), (Some(1), Change::None), "AA is still at .1");
        assert_eq!(inventory.find_among(ip(9), Some("AA"), at_1), (None, Change::New));
        let bb_elsewhere = |m: &str| m == "BB";
        assert_eq!(inventory.find_among(ip(2), Some("XX"), bb_elsewhere), (Some(1), Change::None), "BB answers elsewhere");

        let found = HashSet::from([0, 1, 2, 4]);
        let lost: Vec<IpAddr> = inventory.lost(&found).map(|h| h.address).collect();
        assert_eq!(lost, [ip(4)]);
    }

    #[test]
    fn remembers_hosts_that_are_away() {
        let mut inventory = Inventory::new("range");
        inventory.update(&[seen(1, "AA"), seen(2, "BB")], "2026-12-01 10:00");
        // BB is away, and AA has got another address
        inventory.update(&[seen(3, "AA")], "2026-12-02 10:00");
        assert_eq!(inventory.hosts.len(), 2);
        assert_eq!(inventory.find(ip(3), Some("AA")), (Some(1), Change::None));
        let away = &inventory.hosts[0];
        assert_eq!((away.address, away.in_last_scan, away.last_seen.as_str()), (ip(2), false, "2026-12-01 10:00"));
        assert_eq!(inventory.lost(&HashSet::new()).count(), 1, "only AA was in the last scan");
        // BB comes back, which is not new
        assert_eq!(inventory.find(ip(2), Some("BB")).1, Change::None);
        assert_eq!(inventory.updated, "2026-12-02 10:00");
        let moved = &inventory.hosts[1];
        assert_eq!((moved.first_seen.as_str(), moved.times_seen), ("2026-12-01 10:00", 2));
        assert_eq!(moved.earlier_addresses, [ip(1)], "AA was at .1 before");
        assert!(moved.describe().contains("192.168.0.1"));
        assert_eq!(away.times_seen, 1);
    }

    #[test]
    fn presence_is_kept_for_each_scan() {
        let mut inventory = Inventory::new("range");
        inventory.update(&[seen(1, "aa"), seen(2, "bb")], "2026-12-01 10:00");
        inventory.update(&[seen(1, "aa")], "2026-12-01 11:00");
        inventory.update(&[seen(1, "aa"), seen(2, "bb"), seen(3, "cc")], "2026-12-01 12:00");
        let presence = |inventory: &Inventory, last| inventory.hosts.iter().find(|h| h.address == ip(last)).unwrap().presence;
        assert_eq!(presence(&inventory, 1), 0b111);
        assert_eq!(presence(&inventory, 2), 0b101, "away in the middle scan");
        assert_eq!(presence(&inventory, 3), 0b1);
        assert_eq!(inventory.scans.len(), 3);
        for _ in 0..TIMELINE {
            inventory.update(&[seen(1, "aa")], "2026-12-02 10:00");
        }
        assert_eq!(inventory.scans.len(), TIMELINE);
        assert_eq!(presence(&inventory, 1), (1u64 << TIMELINE) - 1);
        assert_eq!(presence(&inventory, 2), 0, "its scans are older than the timeline");
    }

    #[test]
    fn newly_opened_ports() {
        let mut inventory = Inventory::new("range");
        inventory.update(&[seen(1, "aa")], "2026-12-01 10:00");
        inventory.record_ports(&[(ip(1), Some("aa".into()), vec![80])], &[22, 23, 80]);
        let known = inventory.find(ip(1), Some("aa")).0.unwrap();
        assert!(inventory.new_ports(known, &[23, 80]).is_empty(), "one scan says too little");
        inventory.record_ports(&[(ip(1), Some("aa".into()), vec![80])], &[22, 23, 80]);
        assert!(inventory.new_ports(known, &[80]).is_empty());
        assert_eq!(inventory.new_ports(known, &[23, 80]), [23], "telnet was closed before");
        assert!(inventory.new_ports(known, &[80, 8080]).is_empty(), "8080 was never scanned");
        // once seen open, a port is no longer new, even when it was not seen in between
        inventory.record_ports(&[(ip(1), Some("aa".into()), vec![23])], &[22, 23, 80]);
        assert!(inventory.new_ports(known, &[23, 80]).is_empty());
        // nor is a scan of every port kept
        inventory.record_ports(&[], &(1..=2000).collect::<Vec<_>>());
        assert_eq!(inventory.scanned_ports, [22, 23, 80]);
    }
}
