//! Feeders generate the addresses to scan.

use std::net::IpAddr;
use std::sync::LazyLock;

use crate::fetchers::Subject;
use crate::labels::label;
use crate::net::inet::{self, Interface};

/// What to scan, as entered by the user. The parts are in the same order as on the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeederSpec {
    Range { start: String, end: String },
    Random { prototype: String, mask: String, count: u64 },
    File { path: String },
}

pub struct FeederKind {
    pub id: &'static str,
    pub part_labels: &'static [&'static str],
}

pub const FEEDERS: [FeederKind; 3] = [
    FeederKind { id: "feeder.range", part_labels: &["feeder.range.startIP", "feeder.range.endIP"] },
    FeederKind {
        id: "feeder.random",
        part_labels: &["feeder.random.prototype", "feeder.random.mask", "feeder.random.count"],
    },
    FeederKind { id: "feeder.file", part_labels: &["feeder.file.name"] },
];

impl FeederSpec {
    pub fn from_parts(id: &str, parts: &[String]) -> Option<Self> {
        match (id, parts) {
            ("feeder.range", [start, end]) => Some(Self::Range { start: start.clone(), end: end.clone() }),
            ("feeder.random", [prototype, mask, count]) => Some(Self::Random {
                prototype: prototype.clone(),
                mask: mask.clone(),
                count: count.parse().ok()?,
            }),
            ("feeder.file", [path]) => Some(Self::File { path: path.clone() }),
            _ => None,
        }
    }

    pub fn parts(&self) -> Vec<String> {
        match self {
            Self::Range { start, end } => vec![start.clone(), end.clone()],
            Self::Random { prototype, mask, count } => vec![prototype.clone(), mask.clone(), count.to_string()],
            Self::File { path } => vec![path.clone()],
        }
    }

    pub fn index(&self) -> usize {
        match self {
            Self::Range { .. } => 0,
            Self::Random { .. } => 1,
            Self::File { .. } => 2,
        }
    }

    pub fn id(&self) -> &'static str {
        FEEDERS[self.index()].id
    }

    /// A short description that doesn't need anything to be resolved or read
    pub fn summary(&self) -> String {
        let info = match self {
            Self::Range { start, end } => format!("{start} - {end}"),
            Self::Random { prototype, mask, count } => format!("{count}: {prototype} / {mask}"),
            Self::File { path } => path.clone(),
        };
        format!("{}: {info}", label(self.id()))
    }

    /// Creates the feeder. This may take long, because hostnames may need to be resolved.
    pub fn create(&self) -> Result<Feeder, String> {
        let error = |key: &str| label(&format!("exception.FeederException.{key}")).to_string();
        let interfaces = inet::interfaces();
        let (source, info) = match self {
            Self::Range { start, end } => {
                let start = inet::resolve(start.trim()).ok_or_else(|| error("malformedIP"))?;
                let end = inet::resolve(end.trim()).ok_or_else(|| error("malformedIP"))?;
                if !inet::same_family(start, end) {
                    return Err(error("differentProtocols"));
                }
                (Source::Range { start, end, next: Some(start) }, format!("{start} - {end}"))
            }
            Self::Random { prototype, mask, count } => {
                let prototype = inet::resolve(prototype.trim()).ok_or_else(|| error("malformedIP"))?;
                let mask = inet::parse_netmask(mask.trim())
                    .filter(|mask| inet::same_family(*mask, prototype))
                    .ok_or_else(|| error("invalidNetmask"))?;
                if *count == 0 {
                    return Err(error("random.invalidCount"));
                }
                (Source::Random { prototype, mask, count: *count, current: 0 }, format!("{count}: {prototype} / {mask}"))
            }
            Self::File { path } => {
                let bytes = std::fs::metadata(path)
                    .and_then(|m| {
                        if m.is_file() { std::fs::read(path) } else { Err(std::io::ErrorKind::InvalidInput.into()) }
                    })
                    .map_err(|_| error("file.notExists"))?;
                let hosts = find_hosts(&String::from_utf8_lossy(&bytes), inet::resolve);
                if hosts.is_empty() {
                    return Err(error("file.nothingFound"));
                }
                let info = hosts.len().to_string();
                (Source::List { hosts, current: 0 }, info)
            }
        };
        Ok(Feeder { name: label(self.id()).to_string(), info, interfaces, source })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Host {
    address: IpAddr,
    ports: Vec<u16>,
}

#[derive(Debug)]
enum Source {
    Range { start: IpAddr, end: IpAddr, next: Option<IpAddr> },
    Random { prototype: IpAddr, mask: IpAddr, count: u64, current: u64 },
    List { hosts: Vec<Host>, current: usize },
}

#[derive(Debug)]
pub struct Feeder {
    pub name: String,
    pub info: String,
    interfaces: Vec<Interface>,
    source: Source,
}

impl Feeder {
    /// A feeder for scanning of the same addresses again
    pub fn rescan(original_name: &str, original_info: &str, addresses: Vec<IpAddr>) -> Self {
        let hosts = addresses.into_iter().map(|address| Host { address, ports: Vec::new() }).collect();
        Feeder {
            name: format!("{}{original_name}", label("feeder.rescan.of")),
            info: original_info.to_string(),
            interfaces: inet::interfaces(),
            source: Source::List { hosts, current: 0 },
        }
    }

    /// Adds more addresses to a rescan, except those that are still waiting
    pub fn add(&mut self, addresses: &[IpAddr]) {
        if let Source::List { hosts, current } = &mut self.source {
            for address in addresses {
                if !hosts[*current..].iter().any(|h| h.address == *address) {
                    hosts.push(Host { address: *address, ports: Vec::new() });
                }
            }
        }
    }

    pub fn has_next(&self) -> bool {
        match &self.source {
            Source::Range { next, .. } => next.is_some(),
            Source::Random { count, current, .. } => current < count,
            Source::List { hosts, current } => *current < hosts.len(),
        }
    }

    pub fn percent_complete(&self) -> u8 {
        let (done, total) = match &self.source {
            Source::Range { start, end, next } => {
                let distance = |to: IpAddr| inet::to_bits(*start).abs_diff(inet::to_bits(to)) as f64;
                let total = distance(*end) + 1.0;
                (next.map_or(total, distance), total)
            }
            Source::Random { count, current, .. } => (*current as f64, *count as f64),
            Source::List { hosts, current } => (*current as f64, hosts.len() as f64),
        };
        (done * 100.0 / total).round() as u8
    }
}

impl Iterator for Feeder {
    type Item = Subject;

    fn next(&mut self) -> Option<Subject> {
        let (address, ports) = match &mut self.source {
            Source::Range { start, end, next } => {
                let address = (*next)?;
                *next = (address != *end).then(|| {
                    let bits = inet::to_bits(address);
                    // ranges may be reversed
                    inet::from_bits(if *start <= *end { bits + 1 } else { bits - 1 }, address)
                });
                (address, Vec::new())
            }
            Source::Random { prototype, mask, count, current } => {
                if current >= count {
                    return None;
                }
                *current += 1;
                let mut random = [0; 16];
                getrandom::fill(&mut random).expect("the system must be able to provide random numbers");
                let mask = inet::to_bits(*mask);
                let bits = u128::from_ne_bytes(random) & !mask | inet::to_bits(*prototype) & mask;
                (inet::from_bits(bits, *prototype), Vec::new())
            }
            Source::List { hosts, current } => {
                let host = hosts.get(*current)?.clone();
                *current += 1;
                (host.address, host.ports)
            }
        };
        let interface = inet::interface_for(address, &self.interfaces).cloned();
        Some(Subject::new(address, interface, ports))
    }
}

/// Matches IPv4 and IPv6 addresses as well as hostnames
static HOSTNAME_REGEX: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    const V4_OCTET: &str = r"(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])";
    let pattern = r"(?i)(\b(((?!25?[6-9])[12][0-9]|[1-9])?[0-9]\.?\b){4}\b)|(?<!(\w|:))(([0-9a-f]{1,4}:){7,7}[0-9a-f]{1,4}|([0-9a-f]{1,4}:){1,7}:|([0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|([0-9a-f]{1,4}:){1,5}(:[0-9a-f]{1,4}){1,2}|([0-9a-f]{1,4}:){1,4}(:[0-9a-f]{1,4}){1,3}|([0-9a-f]{1,4}:){1,3}(:[0-9a-f]{1,4}){1,4}|([0-9a-f]{1,4}:){1,2}(:[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:((:[0-9a-f]{1,4}){1,6})|:((:[0-9a-f]{1,4}){1,7}|:)|fe80:(:[0-9a-f]{0,4}){0,4}%[0-9a-z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}(OCTET\.){3,3}OCTET|([0-9a-f]{1,4}:){1,4}:(OCTET\.){3,3}OCTET)(?!(\w|:))|(\b(([a-z]|[a-z0-9][a-z0-9\-]*[a-z0-9])\.)+([a-z0-9]{2,})\.?(?!(\w|\.)))"
        .replace("OCTET", V4_OCTET);
    fancy_regex::Regex::new(&pattern).expect("the pattern is valid")
});

/// Extracts addresses with optional ports from any text
fn find_hosts(text: &str, resolve: impl Fn(&str) -> Option<IpAddr>) -> Vec<Host> {
    let mut hosts: Vec<Host> = Vec::new();
    let mut known = std::collections::HashMap::<String, Option<usize>>::new();
    // no match can contain other characters, so long lines can be safely split for performance
    let is_host_char = |c: char| c.is_alphanumeric() || "_.:%-".contains(c);
    for token in text.split(|c| !is_host_char(c)).filter(|t| !t.is_empty()) {
        for found in HOSTNAME_REGEX.find_iter(token) {
            let Ok(found) = found else { break };
            let name = found.as_str();
            let index = *known.entry(name.to_string()).or_insert_with(|| {
                let address = resolve(name)?;
                hosts.push(Host { address, ports: Vec::new() });
                Some(hosts.len() - 1)
            });
            let port = token[found.end()..].strip_prefix(':').and_then(|rest| {
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                rest[..digits].parse::<u16>().ok().filter(|p| *p > 0)
            });
            if let (Some(index), Some(port)) = (index, port) {
                if !hosts[index].ports.contains(&port) {
                    hosts[index].ports.push(port);
                }
            }
        }
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses(feeder: &mut Feeder) -> Vec<String> {
        feeder.map(|s| s.address.to_string()).collect()
    }

    fn range(start: &str, end: &str) -> Result<Feeder, String> {
        FeederSpec::Range { start: start.into(), end: end.into() }.create()
    }

    #[test]
    fn ranges() {
        let mut feeder = range("10.11.12.13", " 10.11.12.15").unwrap();
        assert_eq!(feeder.info, "10.11.12.13 - 10.11.12.15");
        assert_eq!(addresses(&mut feeder), ["10.11.12.13", "10.11.12.14", "10.11.12.15"]);
        assert_eq!(addresses(&mut range("10.0.1.0", "10.0.0.254").unwrap()), ["10.0.1.0", "10.0.0.255", "10.0.0.254"]);
        assert_eq!(addresses(&mut range("1.1.1.1", "1.1.1.1").unwrap()), ["1.1.1.1"]);
        assert_eq!(addresses(&mut range("fd00::ffff", "fd00::1:0").unwrap()), ["fd00::ffff", "fd00::1:0"]);
    }

    #[test]
    fn ranges_at_the_ends_of_address_space() {
        assert_eq!(addresses(&mut range("255.255.255.254", "255.255.255.255").unwrap()).len(), 2);
        assert_eq!(addresses(&mut range("0.0.0.1", "0.0.0.0").unwrap()), ["0.0.0.1", "0.0.0.0"]);
    }

    #[test]
    fn percentage() {
        let mut feeder = range("100.11.12.13", "100.11.12.15").unwrap();
        let mut seen = vec![feeder.percent_complete()];
        while feeder.next().is_some() {
            seen.push(feeder.percent_complete());
        }
        assert_eq!(seen, [0, 33, 67, 100]);
    }

    #[test]
    fn invalid_input() {
        assert!(range("10.0.0.", "10.0.0.1").is_err());
        assert!(range("10.0.0.1", "::1").unwrap_err().contains("IPv4 or IPv6"));
        let random = |mask: &str, count| {
            FeederSpec::Random { prototype: "1.2.3.4".into(), mask: mask.into(), count }.create().map(|_| ())
        };
        assert!(random("/24", 1).is_ok());
        assert!(random("/24", 0).is_err());
        assert!(random("junk", 1).is_err());
        assert!(random("/64", 1).is_err());
        assert!(FeederSpec::File { path: "/no/such/file".into() }.create().is_err());
        assert!(FeederSpec::File { path: "/".into() }.create().is_err());
    }

    #[test]
    fn random() {
        let spec = FeederSpec::Random { prototype: "1.2.3.4".into(), mask: "255..0.255".into(), count: 50 };
        let mut feeder = spec.create().unwrap();
        let all = addresses(&mut feeder);
        assert_eq!(all.len(), 50);
        assert!(all.iter().all(|a| a.starts_with("1.2.") && a.ends_with(".4")));
        assert!(all.iter().any(|a| *a != all[0]));
        assert_eq!(feeder.percent_complete(), 100);
    }

    #[test]
    fn rescan_accepts_more_addresses() {
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let mut feeder = Feeder::rescan("IP Range", "x", vec![ip(1), ip(2)]);
        feeder.next();
        feeder.add(&[ip(1), ip(2), ip(3)]);
        assert_eq!(addresses(&mut feeder), ["10.0.0.2", "10.0.0.1", "10.0.0.3"]);
        assert!(!feeder.has_next());
        feeder.add(&[ip(2)]);
        assert!(feeder.has_next());
    }

    fn hosts(text: &str) -> Vec<Host> {
        find_hosts(text, |h| h.parse().ok().or(Some(IpAddr::from([9, 9, 9, 9]))))
    }

    #[test]
    fn files() {
        for (text, count) in [
            ("The 127.0.0.1 is the localhost IP,\n but 192.168.255.255 is probably a broadcast IP", 2),
            ("1.2.3.4:125\n2.3.4.255:347", 2),
            ("255.255.255.255\n\n\n\t0.0.0.0", 2),
            ("<xml>66.87.99.128</xml>\n<xml>10.87.99.129</xml>", 2),
            ("no ip addresses here", 0),
            ("example.org, hello.xyz.com www.google.ee", 3),
            ("fe80::1234, 2001:db8:: 2001:db8 :fe80 ::1", 3),
            ("see https://example.com/path and 10.0.0.1 10.0.0.1", 2),
        ] {
            assert_eq!(hosts(text).len(), count, "{text}");
        }
    }

    #[test]
    fn requested_ports() {
        let found = hosts("1.2.3.4:1234\n2.3.4.5:\n 7.6.5.4:789004\n 1.2.3.5:80  1.2.3.5:3128 1.2.3.5:80");
        let ports: Vec<_> = found.iter().map(|h| h.ports.clone()).collect();
        assert_eq!(ports, [vec![1234], vec![], vec![], vec![80, 3128]]);
    }

    #[test]
    fn unresolvable_hosts_are_skipped() {
        assert!(find_hosts("no.such.host:80 no.such.host", |_| None).is_empty());
    }

    #[test]
    fn long_lines_are_fast() {
        let start = std::time::Instant::now();
        let text = "10.0.0.1,".repeat(50_000) + &"a".repeat(50_000) + " " + &"a.".repeat(1000);
        assert_eq!(hosts(&text)[0].address.to_string(), "10.0.0.1");
        assert!(start.elapsed().as_secs() < 20);
    }

    #[test]
    fn specs_round_trip() {
        for kind in &FEEDERS {
            let parts: Vec<String> = kind.part_labels.iter().map(|_| "5".to_string()).collect();
            let spec = FeederSpec::from_parts(kind.id, &parts).unwrap();
            assert_eq!((spec.id(), spec.parts()), (kind.id, parts));
        }
        assert_eq!(FeederSpec::from_parts("feeder.range", &["1".into()]), None);
    }
}
