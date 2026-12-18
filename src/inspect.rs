//! Inspecting a single host in depth: many pings, many ports, and what answers them.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::config::{PingerKind, ScannerConfig};
use crate::fetchers::mac_vendor;
use crate::net::inet::{self, Interface};
use crate::net::ping::{self, PingResult};
use crate::net::{Cancel, Connect, connect, resolve, socket_addr};

/// Which ports to scan
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortSet {
    Common,
    Top1000,
    All,
}

impl PortSet {
    pub const ALL: [PortSet; 3] = [PortSet::Common, PortSet::Top1000, PortSet::All];

    pub fn label(self) -> &'static str {
        crate::labels::label(match self {
            PortSet::Common => "inspect.ports.common",
            PortSet::Top1000 => "inspect.ports.top1000",
            PortSet::All => "inspect.ports.all",
        })
    }

    pub fn ports(self) -> Vec<u16> {
        match self {
            PortSet::Common => SERVICES.iter().map(|(port, _)| *port).collect(),
            // the well-known ports, and the known services above them
            PortSet::Top1000 => {
                let mut ports: Vec<u16> = (1..=1024).chain(SERVICES.iter().map(|(port, _)| *port)).collect();
                ports.sort_unstable();
                ports.dedup();
                ports
            }
            PortSet::All => (1..=u16::MAX).collect(),
        }
    }
}

/// Well-known services, which are also the common ports to scan
const SERVICES: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (81, "HTTP"),
    (88, "Kerberos"),
    (110, "POP3"),
    (111, "RPC"),
    (135, "Windows RPC"),
    (139, "NetBIOS"),
    (143, "IMAP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (465, "SMTPS"),
    (515, "LPD printing"),
    (548, "AFP"),
    (554, "RTSP"),
    (587, "SMTP"),
    (631, "IPP printing"),
    (873, "rsync"),
    (993, "IMAPS"),
    (995, "POP3S"),
    (1080, "SOCKS"),
    (1400, "Sonos"),
    (1433, "SQL Server"),
    (1883, "MQTT"),
    (1900, "UPnP"),
    (2049, "NFS"),
    (3000, "HTTP"),
    (3306, "MySQL"),
    (3389, "Remote Desktop"),
    (3689, "DAAP"),
    (5000, "UPnP / AirPlay"),
    (5001, "HTTPS"),
    (5060, "SIP"),
    (5353, "mDNS"),
    (5357, "WSD"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (6443, "Kubernetes"),
    (6466, "Android TV"),
    (6667, "IRC"),
    (7000, "AirPlay"),
    (7100, "AirPlay"),
    (8000, "HTTP"),
    (8008, "Chromecast"),
    (8009, "Chromecast"),
    (8080, "HTTP"),
    (8081, "HTTP"),
    (8086, "InfluxDB"),
    (8123, "Home Assistant"),
    (8443, "HTTPS"),
    (8883, "MQTT over TLS"),
    (8888, "HTTP"),
    (9000, "HTTP"),
    (9100, "Raw printing"),
    (9200, "Elasticsearch"),
    (9443, "HTTPS"),
    (10000, "Webmin"),
    (27017, "MongoDB"),
    (32400, "Plex"),
    (49152, "UPnP"),
    (62078, "Apple sync"),
];

pub fn service_name(port: u16) -> Option<&'static str> {
    SERVICES.iter().find(|(p, _)| *p == port).map(|(_, name)| *name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PortState {
    Open,
    /// Refused: the host answered that nothing is there
    Closed,
    /// Refused with ICMP "prohibited": a firewall rejects it
    Rejected,
    /// No answer at all: the packets are dropped
    Filtered,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UdpState {
    /// It answered, saying this
    Open(String),
    /// Port unreachable: nothing is there
    Closed,
    /// Either nothing is there, or the service ignored the request, or a firewall dropped it
    NoAnswer,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub mac: Option<String>,
    pub vendor: Option<&'static str>,
    pub hostname: Option<String>,
    pub ping: Option<PingResult>,
    pub ports: BTreeMap<u16, PortState>,
    /// What open ports said about themselves
    pub banners: BTreeMap<u16, String>,
    /// The certificates of TLS ports, or why there is none
    pub certificates: BTreeMap<u16, Result<crate::net::tls::Certificate, String>>,
    /// UDP services that were asked, and what they answered
    pub udp: BTreeMap<u16, UdpState>,
    pub ports_total: usize,
    pub finished: bool,
    /// How its TCP stack set up a connection
    pub tcp: Option<crate::osdetect::TcpTraits>,
    /// What it announces on the local network
    pub announced: Option<crate::net::discover::Announced>,
    pub os: Option<crate::osdetect::Guess>,
    pub ipv6: Vec<std::net::Ipv6Addr>,
}

impl Report {
    pub fn count(&self, state: PortState) -> usize {
        self.ports.values().filter(|s| **s == state).count()
    }

    /// The make and model that it announces
    pub fn model(&self) -> Option<&str> {
        self.announced.as_ref()?.model.as_deref().map(crate::net::discover::model_text)
    }

    /// Guesses the system from everything found so far
    fn guess_os(&mut self) {
        let announced = self.announced.as_ref();
        let evidence = crate::osdetect::Evidence {
            ttl: self.ping.as_ref().filter(|p| !p.arp_only).and_then(|p| p.ttl),
            tcp: self.tcp,
            banners: self.banners.values().cloned().collect(),
            open_ports: self.ports.iter().filter(|(_, s)| **s == PortState::Open).map(|(p, _)| *p).collect(),
            model: self.model().map(str::to_string),
            darwin: announced.and_then(|a| a.darwin),
            hostname: announced.and_then(|a| a.hostname.clone()).or_else(|| self.hostname.clone()),
            vendor: self.vendor.map(str::to_string),
        };
        self.os = crate::osdetect::guess(&evidence);
    }

    /// How it treated what was sent to it
    pub fn treatment(&self) -> crate::firewall::Treatment {
        let ping = self.ping.as_ref();
        crate::firewall::Treatment {
            answers_ping: ping.map(|p| p.is_alive() && !p.arp_only),
            present: self.mac.is_some() || ping.is_some_and(PingResult::is_alive),
            open: self.count(PortState::Open),
            closed: self.count(PortState::Closed),
            rejected: self.count(PortState::Rejected),
            dropped: self.count(PortState::Filtered),
        }
    }

    /// The state of the host, from what the inspection found
    pub fn state(&self) -> Option<crate::fetchers::HostState> {
        use crate::fetchers::HostState;
        let ping = self.ping.as_ref()?;
        Some(if self.count(PortState::Open) > 0 {
            HostState::WithPorts
        } else if ping.is_alive() && !ping.arp_only {
            HostState::Alive
        } else if self.mac.is_some() {
            HostState::Silent
        } else {
            HostState::Dead
        })
    }

    /// Everything found, as text: for the command line, and for copying
    pub fn text(&self, address: IpAddr) -> String {
        use std::fmt::Write as _;
        let report = self;
        let mut out = String::new();
        // what is not known is left out rather than shown as "-"
        let mut fact = |name: &str, value: Option<String>| {
            if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
                let _ = writeln!(out, "  {:<10} {}", format!("{name}:"), value.trim_end());
            }
        };
        fact("Hostname", report.hostname.clone());
        let random = report.mac.as_deref().is_some_and(crate::fetchers::is_random_mac);
        let vendor = report.vendor.unwrap_or(if random { "(randomised)" } else { "" });
        fact("MAC", report.mac.clone().map(|mac| format!("{mac} {vendor}")));
        let mut out = format!("{address}\n") + &out;
        if let Some(ping) = &report.ping {
            if ping.arp_only {
                let _ = writeln!(out, "  Ping:      no replies, but it answers ARP");
            } else {
                let _ = writeln!(out, "  Ping:      {}/{} replies, {} ms, TTL {}", ping.replies, ping.packets, ping.average_ms(), ping.ttl.map_or("-".into(), |t| t.to_string()));
            }
        }
        let identity = crate::fetchers::with_maker(report.announced.as_ref().and_then(|a| a.identity(report.model())), report.vendor);
        // the vendor alone is already on the MAC line
        let identity = identity.filter(|i| Some(i.as_str()) != report.vendor);
        let mut fact = |name: &str, value: Option<String>| {
            if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
                let _ = writeln!(out, "  {:<10} {}", format!("{name}:"), value.trim_end());
            }
        };
        fact("Model", identity);
        fact("Services", report.announced.as_ref().and_then(|a| a.services()));
        fact("OS", report.os.as_ref().map(|g| g.describe()));
        if let Some(tcp) = report.tcp {
            let _ = writeln!(out, "  TCP stack: window scale {}, timestamps {}, SACK {}, MSS {}", tcp.window_scale.map_or("-".into(), |w| w.to_string()), if tcp.timestamps { "yes" } else { "no" }, if tcp.sack { "yes" } else { "no" }, tcp.mss);
        }
        let _ = writeln!(out, "  Behaviour: {}", report.verdict());
        for (port, _) in report.ports.iter().filter(|(_, s)| **s == PortState::Open) {
            let service = crate::inspect::service_name(*port).unwrap_or("");
            let line = format!("  tcp/{port:<6} open  {service:<16} {}", report.banners.get(port).map_or("", String::as_str));
            let _ = writeln!(out, "{}", line.trim_end());
        }
        let counts: Vec<String> = [(PortState::Closed, "closed"), (PortState::Rejected, "rejected"), (PortState::Filtered, "dropped")]
            .into_iter()
            .map(|(state, name)| (report.count(state), name))
            .filter(|(n, _)| *n > 0)
            .map(|(n, name)| format!("{n} {name}"))
            .collect();
        if !counts.is_empty() {
            let _ = writeln!(out, "  tcp: {}", counts.join(", "));
        }
        let _ = writeln!(out, "  Firewall:  {}", report.treatment().explain().replace('\n', "\n             "));
        for (state, name) in [(PortState::Filtered, "Dropped"), (PortState::Rejected, "Rejected")] {
            let ports: Vec<String> = report.ports.iter().filter(|(_, s)| **s == state).map(|(p, _)| p.to_string()).collect();
            if !ports.is_empty() {
                let _ = writeln!(out, "  {:<10} {}", format!("{name}:"), ports.join(","));
            }
        }
        let hints = [report.vendor.map(str::to_string), report.model().map(str::to_string), report.os.as_ref().map(|o| o.system.clone()), report.hostname.clone()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let open: Vec<u16> = report.ports.iter().filter(|(_, s)| **s == crate::inspect::PortState::Open).map(|(p, _)| *p).collect();
        if let Some(likely) = report.treatment().likely(crate::kinds::infer(&hints, &open), &hints, &open) {
            let _ = writeln!(out, "  Likely:    {likely}");
        }
        for concern in report.concerns() {
            let _ = writeln!(out, "  Concern:   {concern}");
        }
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        for (port, certificate) in &report.certificates {
            let text = match certificate {
                Ok(c) => c.describe(&today),
                Err(why) => why.clone(),
            };
            let _ = writeln!(out, "  tls/{port:<6} {text}");
        }
        for (port, state) in &report.udp {
            let service = crate::inspect::udp_service_name(*port).unwrap_or("");
            let state = match state {
                UdpState::Open(said) => format!("open    {said}"),
                UdpState::Closed => "closed".into(),
                UdpState::NoAnswer => "no answer".into(),
            };
            let line = format!("  udp/{port:<6} {service:<20} {state}");
            let _ = writeln!(out, "{}", line.trim_end());
        }
        if !report.ipv6.is_empty() {
            let addresses: Vec<String> = report.ipv6.iter().map(|a| a.to_string()).collect();
            let _ = writeln!(out, "  IPv6:      {}", addresses.join(", "));
        }
        out
    }

    /// What is worth a second look, from the ports, banners and certificates found
    pub fn concerns(&self) -> Vec<String> {
        let open: Vec<u16> = self.ports.iter().filter(|(_, s)| **s == PortState::Open).map(|(p, _)| *p).collect();
        let mut software: Vec<String> = Vec::new();
        for name in self.banners.values().filter_map(|b| crate::fetchers::software_name(b)) {
            if !software.contains(&name) {
                software.push(name);
            }
        }
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let certificates: Vec<(u16, bool, bool)> =
            self.certificates.iter().filter_map(|(port, c)| c.as_ref().ok().map(|c| (*port, c.expired(&today), c.self_signed))).collect();
        crate::concerns::find(&crate::concerns::Exposure { open: &open, software: &software, certificates: &certificates })
    }

    /// How the host behaves, in a few words
    pub fn verdict(&self) -> &'static str {
        let answers_ping = self.ping.as_ref().is_some_and(|p| p.is_alive() && !p.arp_only);
        let answers_tcp = self.count(PortState::Open) + self.count(PortState::Closed) + self.count(PortState::Rejected) > 0
            || self.udp.values().any(|s| *s != UdpState::NoAnswer);
        let drops_ports = self.count(PortState::Filtered) > 0;
        crate::labels::label(match (self.mac.is_some(), answers_ping, answers_tcp, drops_ports) {
            (_, true, _, true) => "inspect.verdict.firewall",
            (_, true, _, false) => "inspect.verdict.open",
            (_, false, true, _) => "inspect.verdict.noPing",
            (true, false, false, _) => "inspect.verdict.silent",
            (false, false, false, _) => "inspect.verdict.nothing",
        })
    }
}

/// An inspection running in the background
pub struct Inspection {
    pub address: IpAddr,
    pub report: Arc<Mutex<Report>>,
    pub scanned: Arc<AtomicUsize>,
    cancel: Cancel,
}

const WORKERS: usize = 64;
const PINGS: u32 = 10;

impl Inspection {
    pub fn start(
        address: IpAddr,
        ports: PortSet,
        protocols: Protocols,
        config: &ScannerConfig,
        notify: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let ports = if protocols.tcp { ports.ports() } else { Vec::new() };
        let total = ports.len() + if protocols.udp { UDP_PROBES.len() } else { 0 };
        let report = Arc::new(Mutex::new(Report { ports_total: total, ..Default::default() }));
        let scanned = Arc::new(AtomicUsize::new(0));
        let cancel = Cancel::default();
        let inspection = Inspection { address, report: report.clone(), scanned: scanned.clone(), cancel: cancel.clone() };
        let config = config.clone();
        let notify = Arc::new(notify);
        let _ = std::thread::Builder::new().name("inspect".into()).spawn(move || {
            std::thread::scope(|scope| {
                // what it announces, at the same time as the ports are scanned
                scope.spawn(|| {
                    let interfaces = inet::interfaces();
                    let interface = inet::interface_for(address, &interfaces).filter(|i| !i.is_loopback());
                    if let Some(interface) = interface {
                        let found = crate::net::discover::services(interface, Duration::from_secs(3), &cancel);
                        let neighbours = crate::net::ipv6::neighbours(interface, Duration::from_millis(1000), &cancel);
                        let mut report = lock(&report);
                        report.announced = found.get(&address).cloned();
                        let mac = report.mac.clone().unwrap_or_default().to_uppercase();
                        report.ipv6 = neighbours.get(&mac).cloned().unwrap_or_default();
                        report.guess_os();
                    }
                    notify();
                });
                run(address, ports, &config, &report, &scanned, &cancel, notify.as_ref());
            });
            certificates(address, &report, &cancel, notify.as_ref());
            if protocols.udp {
                udp(address, &report, &scanned, &cancel, notify.as_ref());
            }
            let mut finished = lock(&report);
            finished.guess_os();
            finished.finished = true;
            drop(finished);
            notify();
        });
        inspection
    }

    pub fn report(&self) -> Report {
        lock(&self.report).clone()
    }
}

impl Drop for Inspection {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn lock(report: &Mutex<Report>) -> std::sync::MutexGuard<'_, Report> {
    report.lock().unwrap_or_else(PoisonError::into_inner)
}

fn run(
    address: IpAddr,
    ports: Vec<u16>,
    config: &ScannerConfig,
    report: &Mutex<Report>,
    scanned: &AtomicUsize,
    cancel: &Cancel,
    notify: &(dyn Fn() + Send + Sync),
) {
    let interfaces = inet::interfaces();
    let interface: Option<Interface> = inet::interface_for(address, &interfaces).cloned();
    let index = interface.as_ref().map_or(0, |i| i.index);
    // pinging makes the kernel find the MAC address as well
    let target = ping::Target { address, interface_index: index, requested_port: None, cancel };
    let pinging = ScannerConfig { ping_count: PINGS, pinger: PingerKind::Icmp, ping_timeout: 1000, ..config.clone() };
    let mut ping = ping::ping(&target, &pinging).ok();
    let own = interface.as_ref().filter(|i| i.address == address).and_then(|i| i.mac.clone());
    let mac = inet::arp_lookup(address).or(own);
    if mac.is_some() && !ping.as_ref().is_some_and(PingResult::is_alive) {
        ping = Some(PingResult::arp_only(PINGS));
    }
    {
        let mut report = lock(report);
        report.vendor = mac.as_deref().and_then(mac_vendor);
        report.mac = mac;
        report.ping = ping.clone();
        report.guess_os();
    }
    notify();
    let hostname = resolve::reverse_dns(address);
    let mut found = lock(report);
    found.hostname = hostname;
    found.guess_os();
    drop(found);
    notify();

    // a host that answers pings is waited for a little longer than its slowest reply
    let present = lock(report).mac.is_some() || ping.as_ref().is_some_and(PingResult::is_alive);
    let timeout = ping
        .as_ref()
        .filter(|p| !p.arp_only)
        .and_then(PingResult::reliable_time)
        .map_or(Duration::from_millis(1000), |t| (t * 4).clamp(Duration::from_millis(200), Duration::from_millis(1500)));
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..WORKERS.min(ports.len()) {
            let _ = std::thread::Builder::new().stack_size(256 * 1024).spawn_scoped(scope, || {
                while !cancel.is_cancelled() {
                    let Some(&port) = ports.get(next.fetch_add(1, Ordering::Relaxed)) else { return };
                    let (state, banner) = match connect(socket_addr(address, port, index), timeout, cancel) {
                        Connect::Open(stream) => {
                            if let Some(traits) = crate::osdetect::tcp_traits(&stream) {
                                lock(report).tcp.get_or_insert(traits);
                            }
                            (Some(PortState::Open), banner(stream, port))
                        }
                        Connect::Refused => (Some(PortState::Closed), None),
                        Connect::Unreachable if present => (Some(PortState::Rejected), None),
                        Connect::Timeout => (Some(PortState::Filtered), None),
                        _ => (None, None),
                    };
                    if let Some(state) = state {
                        let mut report = lock(report);
                        report.ports.insert(port, state);
                        if let Some(banner) = banner {
                            report.banners.insert(port, banner);
                        }
                        if state == PortState::Open {
                            report.guess_os();
                        }
                    }
                    if scanned.fetch_add(1, Ordering::Relaxed) % 64 == 0 || state == Some(PortState::Open) {
                        notify();
                    }
                }
            });
        }
    });
    // a host that refused some ports with a reset but not others may only limit how many
    // resets it sends, as many small devices do: the silent ones are asked again, slowly
    let (refused, dropped): (bool, Vec<u16>) = {
        let report = lock(report);
        let dropped = report.ports.iter().filter(|(_, s)| **s == PortState::Filtered).map(|(p, _)| *p).collect();
        (report.count(PortState::Closed) > 0, dropped)
    };
    if !refused || dropped.is_empty() || dropped.len() > 256 || cancel.is_cancelled() {
        return;
    }
    let again = (timeout * 2).max(Duration::from_millis(1000));
    for chunk in dropped.chunks(4) {
        if cancel.is_cancelled() {
            break;
        }
        let answers = crate::net::connect_all(address, chunk, index, again, cancel);
        for (port, answer) in answers {
            match answer {
                Connect::Open(stream) => {
                    let found = banner(stream, port);
                    let mut report = lock(report);
                    report.ports.insert(port, PortState::Open);
                    if let Some(found) = found {
                        report.banners.insert(port, found);
                    }
                    report.guess_os();
                }
                Connect::Refused => {
                    lock(report).ports.insert(port, PortState::Closed);
                }
                _ => {}
            }
        }
        notify();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protocols {
    pub tcp: bool,
    pub udp: bool,
}

/// UDP services answer only requests they understand, so each gets one
const UDP_PROBES: &[(u16, &str)] = &[
    (7, "Echo"),
    (53, "DNS"),
    (69, "TFTP"),
    (123, "NTP"),
    (137, "NetBIOS"),
    (161, "SNMP"),
    (1434, "SQL Server browser"),
    (1900, "UPnP (SSDP)"),
    (3478, "STUN"),
    (5351, "NAT-PMP"),
    (5353, "mDNS"),
    (5683, "CoAP"),
    (10001, "Ubiquiti discovery"),
];

pub fn udp_service_name(port: u16) -> Option<&'static str> {
    UDP_PROBES.iter().find(|(p, _)| *p == port).map(|(_, name)| *name)
}

fn udp_request(port: u16) -> Vec<u8> {
    match port {
        7 => b"aetherscan".to_vec(),
        // a query for the root name servers
        53 => vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1],
        // a read request for a file that is unlikely to exist, which gets an error back
        69 => b"\x00\x01aetherscan-probe\x00octet\x00".to_vec(),
        // a client request of version 3
        123 => {
            let mut request = vec![0; 48];
            request[0] = 0x1b;
            request
        }
        // node status, for the name "*"
        137 => {
            let mut request = vec![0xA2, 0x48, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, b'C', b'K'];
            request.extend([b'A'; 30]);
            request.extend([0, 0, 0x21, 0, 1]);
            request
        }
        161 => snmp_request(),
        1434 => vec![2],
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".to_vec(),
        // a binding request
        3478 => {
            let mut request = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
            request.extend(b"aetherscan12");
            request
        }
        // the external address
        5351 => vec![0, 0],
        // the list of services, asking for a direct answer
        5353 => {
            let mut request = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for part in ["_services", "_dns-sd", "_udp", "local"] {
                request.push(part.len() as u8);
                request.extend(part.as_bytes());
            }
            request.extend([0, 0, 12, 0x80, 1]);
            request
        }
        // GET /.well-known/core
        5683 => {
            let mut request = vec![0x40, 0x01, 0x12, 0x34, 0xbb];
            request.extend(b".well-known");
            request.push(0x04);
            request.extend(b"core");
            request
        }
        10001 => vec![1, 0, 0, 0],
        _ => vec![0],
    }
}

/// SNMP v1 GetRequest for sysDescr, with the community "public"
fn snmp_request() -> Vec<u8> {
    let tlv = |tag: u8, content: &[u8]| [&[tag, content.len() as u8][..], content].concat();
    let oid = tlv(0x06, &[0x2b, 6, 1, 2, 1, 1, 1, 0]);
    let binding = tlv(0x30, &[oid, vec![5, 0]].concat());
    let bindings = tlv(0x30, &binding);
    let pdu = tlv(0xa0, &[tlv(0x02, &[0x12, 0x34]), tlv(0x02, &[0]), tlv(0x02, &[0]), bindings].concat());
    tlv(0x30, &[tlv(0x02, &[0]), tlv(0x04, b"public"), pdu].concat())
}

/// A short description of an answer
/// The value of an SNMP answer to one question: the octet string that ends the packet
fn snmp_value(answer: &[u8]) -> Option<String> {
    (0..answer.len().saturating_sub(2)).find_map(|i| {
        if answer[i] != 0x04 {
            return None;
        }
        let (length, header) = match *answer.get(i + 1)? {
            short @ 0..=0x7f => (usize::from(short), 2),
            0x81 => (usize::from(*answer.get(i + 2)?), 3),
            0x82 => (usize::from(u16::from_be_bytes([*answer.get(i + 2)?, *answer.get(i + 3)?])), 4),
            _ => return None,
        };
        (i + header + length == answer.len()).then(|| String::from_utf8_lossy(&answer[i + header..]).trim().to_string())
    })
}

fn describe_udp(port: u16, answer: &[u8]) -> String {
    let text = String::from_utf8_lossy(answer);
    let header = |name: &str| {
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
        })
    };
    let detail = match port {
        1900 => header("SERVER"),
        123 => answer.get(1).map(|stratum| format!("stratum {stratum}")),
        // the readable part of the description of the system
        161 => snmp_value(answer),
        _ => None,
    };
    let detail: Option<String> = detail.map(|d| d.chars().filter(|c| !c.is_control()).take(100).collect());
    match detail.filter(|d| !d.is_empty()) {
        Some(detail) => detail,
        None => crate::labels::label("inspect.udp.answered").replace("%N", &answer.len().to_string()),
    }
}

fn udp(address: IpAddr, report: &Mutex<Report>, scanned: &AtomicUsize, cancel: &Cancel, notify: &(dyn Fn() + Send + Sync)) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !cancel.is_cancelled() {
                    let Some(&(port, _)) = UDP_PROBES.get(next.fetch_add(1, Ordering::Relaxed)) else { return };
                    let state = probe_udp(address, port, cancel);
                    lock(report).udp.insert(port, state);
                    scanned.fetch_add(1, Ordering::Relaxed);
                    notify();
                }
            });
        }
    });
}

fn probe_udp(address: IpAddr, port: u16, cancel: &Cancel) -> UdpState {
    let local: std::net::SocketAddr = if address.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let Ok(socket) = std::net::UdpSocket::bind(local) else { return UdpState::NoAnswer };
    if socket.connect((address, port)).is_err() || socket.set_read_timeout(Some(Duration::from_millis(100))).is_err() {
        return UdpState::NoAnswer;
    }
    let request = udp_request(port);
    let mut buffer = [0; 2048];
    // a second try, as either datagram may be lost
    for _ in 0..2 {
        if socket.send(&request).is_err() {
            return UdpState::NoAnswer;
        }
        for _ in 0..10 {
            if cancel.is_cancelled() {
                return UdpState::NoAnswer;
            }
            match socket.recv(&mut buffer) {
                Ok(size) => return UdpState::Open(describe_udp(port, &buffer[..size])),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return UdpState::Closed,
                Err(_) => {}
            }
        }
    }
    UdpState::NoAnswer
}

/// What the service on an open port says about itself: its greeting, or the server of a web site
pub(crate) fn banner(mut stream: TcpStream, port: u16) -> Option<String> {
    let timeout = Some(Duration::from_millis(1500));
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(timeout).ok()?;
    stream.set_write_timeout(timeout).ok()?;
    let web = matches!(service_name(port), Some("HTTP" | "Home Assistant" | "Chromecast")) || port == 80;
    if web {
        stream.write_all(b"HEAD / HTTP/1.0\r\nUser-Agent: aetherscan\r\n\r\n").ok()?;
    }
    let mut buffer = [0; 1024];
    let size = stream.read(&mut buffer).ok()?;
    let text = String::from_utf8_lossy(&buffer[..size]);
    let clean = |s: &str| -> Option<String> {
        let s: String = s.chars().filter(|c| !c.is_control()).take(120).collect();
        Some(s.trim().to_string()).filter(|s| !s.is_empty())
    };
    if text.starts_with("HTTP/") {
        let status = text.lines().next().unwrap_or_default();
        let server = text.lines().find_map(|l| l.strip_prefix("Server:").or_else(|| l.strip_prefix("server:")));
        return clean(&match server {
            Some(server) => format!("{} ({})", server.trim(), status.trim()),
            None => status.to_string(),
        });
    }
    // TLS and other binary protocols say nothing readable
    if buffer[..size].iter().filter(|b| b.is_ascii_graphic() || **b == b' ').count() * 2 < size {
        return None;
    }
    clean(text.lines().next().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn text_leaves_out_what_is_unknown() {
        let mut report = Report { mac: Some("02:00:5E:10:00:04".into()), ..Default::default() };
        report.ports.insert(80, PortState::Open);
        report.ports.insert(23, PortState::Filtered);
        report.ports.insert(22, PortState::Filtered);
        let text = report.text("10.0.0.5".parse().unwrap());
        assert!(text.starts_with("10.0.0.5\n  MAC:"), "{text}");
        assert!(!text.contains("Hostname") && !text.contains(" -\n"), "{text}");
        assert!(text.lines().all(|l| l == l.trim_end()), "{text}");
        assert!(text.contains("Dropped:   22,23") && text.contains("tcp: 2 dropped\n"), "{text}");
    }

    #[test]
    fn port_sets() {
        assert!(PortSet::Common.ports().contains(&22));
        let top = PortSet::Top1000.ports();
        assert!(top.windows(2).all(|w| w[0] < w[1]));
        assert!(top.contains(&1) && top.contains(&1024) && top.contains(&8080) && top.contains(&62078));
        assert_eq!(PortSet::All.ports().len(), 65535);
    }

    #[test]
    fn verdicts() {
        let mut report = Report::default();
        assert_eq!(report.verdict(), crate::labels::label("inspect.verdict.nothing"));
        report.mac = Some("AA".into());
        report.ping = Some(PingResult::arp_only(3));
        report.ports.insert(80, PortState::Filtered);
        assert_eq!(report.verdict(), crate::labels::label("inspect.verdict.silent"));
        report.ports.insert(81, PortState::Closed);
        assert_eq!(report.verdict(), crate::labels::label("inspect.verdict.noPing"));
        let mut answered = PingResult::new(1);
        answered.add_reply(Duration::from_millis(1));
        report.ping = Some(answered);
        assert_eq!(report.verdict(), crate::labels::label("inspect.verdict.firewall"));
        report.ports.remove(&80);
        assert_eq!(report.verdict(), crate::labels::label("inspect.verdict.open"));
    }

    #[test]
    fn inspects_this_computer() {
        // a web server and a service with a greeting, on ports that are scanned
        let web = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = web.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = web.accept() {
                let mut request = [0; 256];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(b"HTTP/1.0 200 OK\r\nServer: test-server/1.0\r\n\r\n");
            }
        });
        let (sender, receiver) = std::sync::mpsc::channel();
        let report = Arc::new(Mutex::new(Report::default()));
        let scanned = AtomicUsize::new(0);
        let config = ScannerConfig::default();
        run("127.0.0.1".parse().unwrap(), vec![port, 1], &config, &report, &scanned, &Cancel::default(), &move || {
            let _ = sender.send(());
        });
        assert!(receiver.try_iter().count() > 0);
        let report = lock(&report).clone();
        assert_eq!(report.ports.get(&port), Some(&PortState::Open));
        assert_eq!(report.ports.get(&1), Some(&PortState::Closed));
        // a port that isn't known as a web one gets no request, so the server says nothing
        assert!(report.ping.as_ref().unwrap().is_alive());
        assert_eq!(report.verdict(), crate::labels::label("inspect.verdict.open"));
    }

    #[test]
    fn snmp_values() {
        // community "public", then the description at the end
        let mut answer = vec![0x30, 0x2a, 0x02, 0x01, 0x00, 0x04, 0x06];
        answer.extend(b"public");
        answer.extend([0xa2, 0x1d, 0x02, 0x01, 0x01, 0x04, 0x0f]);
        answer.extend(b"HP JETDIRECT 3 ");
        assert_eq!(snmp_value(&answer).as_deref(), Some("HP JETDIRECT 3"));
        assert_eq!(snmp_value(&[0x30, 0x00]), None);
        // a description of more than 127 bytes has a long length
        let mut long = vec![0x30, 0x81, 0x93, 0x04, 0x81, 0x90];
        long.extend([b'x'; 0x90]);
        assert_eq!(snmp_value(&long).map(|v| v.len()), Some(0x90));
    }

    #[test]
    fn snmp_request_is_well_formed() {
        let request = snmp_request();
        assert_eq!(request[0], 0x30);
        assert_eq!(usize::from(request[1]), request.len() - 2);
        assert!(request.windows(6).any(|w| w == b"public"));
    }

    #[test]
    fn udp_answers_and_refusals() {
        // a UDP echo service of our own, and a port where nothing is
        let service = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = service.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buffer = [0; 512];
            if let Ok((size, from)) = service.recv_from(&mut buffer) {
                let _ = service.send_to(&buffer[..size], from);
            }
        });
        let cancel = Cancel::default();
        let address: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(matches!(probe_udp(address, port, &cancel), UdpState::Open(_)));
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let unused = closed.local_addr().unwrap().port();
        drop(closed);
        assert_eq!(probe_udp(address, unused, &cancel), UdpState::Closed);
        assert_eq!(describe_udp(1900, b"HTTP/1.1 200 OK\r\nServer: Linux UPnP/1.0 Sonos/80\r\n\r\n"), "Linux UPnP/1.0 Sonos/80");
        assert_eq!(describe_udp(123, &[0x24, 2, 0, 0]), "stratum 2");
    }
}

/// Reads the certificates of the open TLS ports
fn certificates(address: IpAddr, report: &Mutex<Report>, cancel: &Cancel, notify: &(dyn Fn() + Send + Sync)) {
    let (open, name): (Vec<u16>, Option<String>) = {
        let report = lock(report);
        let open = report.ports.iter().filter(|(p, s)| **s == PortState::Open && crate::net::tls::PORTS.contains(p)).map(|(p, _)| *p).collect();
        (open, report.hostname.clone())
    };
    for port in open {
        if cancel.is_cancelled() {
            return;
        }
        let found = crate::net::tls::certificate(std::net::SocketAddr::new(address, port), name.as_deref(), Duration::from_secs(3));
        lock(report).certificates.insert(port, found);
        notify();
    }
}
