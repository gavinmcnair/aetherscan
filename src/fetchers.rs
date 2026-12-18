//! Fetchers gather information about hosts. Each one is a column in the results.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::sync::{Arc, Condvar, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::config::{Comments, Config, PingerKind, ScannerConfig};
use crate::labels::{label, label_opt};
use crate::net::discover::Announced;
use crate::net::inet::{self, Interface};
use crate::net::ping::{self, PingResult};
use crate::net::{Cancel, Connect, connect, resolve, socket_addr};
use crate::value::{PortRanges, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetcherId {
    Ip,
    Ping,
    Ttl,
    Hostname,
    Ports,
    Mac,
    Comment,
    FilteredPorts,
    WebDetect,
    HttpSender,
    NetBios,
    PacketLoss,
    HttpProxy,
    MacVendor,
    Services,
    Model,
    Os,
    SwitchPort,
    Firewall,
    Ipv6,
    Certificate,
    Software,
    Concerns,
}

/// Where the settings of a fetcher are edited
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetcherPrefs {
    Scanning,
    Ports,
    Mac,
    PortText,
}

impl FetcherId {
    pub const ALL: [FetcherId; 23] = {
        use FetcherId::*;
        [
            Ip, Ping, Ttl, Hostname, Services, Model, Os, SwitchPort, Ipv6, Ports, Firewall, Concerns, Software, Certificate, Mac, Comment, FilteredPorts, WebDetect, HttpSender, NetBios,
            PacketLoss, HttpProxy, MacVendor,
        ]
    };

    pub const DEFAULT: [FetcherId; 9] = {
        use FetcherId::*;
        [Ip, Ping, Hostname, Model, Services, Ports, Firewall, Concerns, Mac]
    };

    /// The id used in openers
    pub fn id(self) -> &'static str {
        match self {
            FetcherId::Ip => "fetcher.ip",
            FetcherId::Ping => "fetcher.ping",
            FetcherId::Ttl => "fetcher.ping.ttl",
            FetcherId::Hostname => "fetcher.hostname",
            FetcherId::Ports => "fetcher.ports",
            FetcherId::Mac => "fetcher.mac",
            FetcherId::FilteredPorts => "fetcher.ports.filtered",
            FetcherId::WebDetect => "fetcher.webDetect",
            FetcherId::HttpSender => "fetcher.httpSender",
            FetcherId::NetBios => "fetcher.netbios",
            FetcherId::PacketLoss => "fetcher.packetloss",
            FetcherId::HttpProxy => "fetcher.httpProxy",
            FetcherId::MacVendor => "fetcher.mac.vendor",
            FetcherId::Comment => "fetcher.comment",
            FetcherId::Services => "fetcher.services",
            FetcherId::Model => "fetcher.model",
            FetcherId::Os => "fetcher.os",
            FetcherId::SwitchPort => "fetcher.switchport",
            FetcherId::Firewall => "fetcher.firewall",
            FetcherId::Ipv6 => "fetcher.ipv6",
            FetcherId::Certificate => "fetcher.certificate",
            FetcherId::Software => "fetcher.software",
            FetcherId::Concerns => "fetcher.concerns",
        }
    }

    pub fn name(self) -> &'static str {
        label(self.id())
    }

    /// The name in settings and JSON files, as "mac_vendor"
    pub fn key(self) -> &'static str {
        static KEYS: LazyLock<HashMap<FetcherId, String>> = LazyLock::new(|| {
            FetcherId::ALL
                .iter()
                .map(|id| {
                    let mut key = String::new();
                    for (i, c) in format!("{id:?}").chars().enumerate() {
                        if c.is_uppercase() && i > 0 {
                            key.push('_');
                        }
                        key.push(c.to_ascii_lowercase());
                    }
                    (*id, key)
                })
                .collect()
        });
        KEYS.get(&self).map_or("", String::as_str)
    }

    /// The column title, which includes the number of ports being scanned
    pub fn full_name(self, config: &ScannerConfig) -> String {
        match self {
            FetcherId::Ports | FetcherId::FilteredPorts => {
                let count = PortRanges::parse(&config.ports).unwrap_or_default().count();
                format!("{} [{count}{}]", self.name(), if config.use_requested_ports { "+" } else { "" })
            }
            _ => self.name().to_string(),
        }
    }

    pub fn info(self) -> &'static str {
        label_opt(&format!("{}.info", self.id())).unwrap_or_else(|| label("text.fetchers.info.notAvailable"))
    }

    pub fn prefs(self) -> Option<FetcherPrefs> {
        match self {
            FetcherId::Ping | FetcherId::Ttl | FetcherId::PacketLoss => Some(FetcherPrefs::Scanning),
            FetcherId::Ports | FetcherId::FilteredPorts => Some(FetcherPrefs::Ports),
            FetcherId::Mac => Some(FetcherPrefs::Mac),
            FetcherId::WebDetect | FetcherId::HttpSender | FetcherId::HttpProxy => Some(FetcherPrefs::PortText),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostState {
    #[default]
    Unknown,
    Dead,
    /// Present on the local network, but answering nothing: its packets are being dropped
    Silent,
    Alive,
    WithPorts,
}

impl HostState {
    /// What the state means, as shown by the dot of a host and in CSV files
    pub fn label(self) -> &'static str {
        label(match self {
            HostState::Unknown => "host.state.unknown",
            HostState::Dead => "host.state.dead",
            HostState::Silent => "host.state.silent",
            HostState::Alive => "host.state.alive",
            HostState::WithPorts => "host.state.ports",
        })
    }

    /// What the state means, explained more fully where there is more to say
    pub fn description(self) -> String {
        match self {
            HostState::Silent => format!("{}: {}", self.label(), label("host.state.silent.info")),
            _ => self.label().to_string(),
        }
    }

    /// A name for programs, as in JSON files
    pub fn key(self) -> &'static str {
        match self {
            HostState::Unknown => "unknown",
            HostState::Dead => "dead",
            HostState::Silent => "silent",
            HostState::Alive => "alive",
            HostState::WithPorts => "ports",
        }
    }

    /// Whether the host is there, whether it answers or not
    pub fn is_present(self) -> bool {
        self >= HostState::Silent
    }

    /// Whether a host in the other state is what is being looked for
    pub fn matches(self, other: HostState) -> bool {
        if self <= HostState::Dead { other <= HostState::Dead } else { self <= other }
    }
}

#[derive(Clone, Debug)]
struct ScannedPorts {
    open: BTreeSet<u16>,
    /// Refused, so the host answered
    closed: BTreeSet<u16>,
    /// Refused with ICMP "prohibited" by a host that is there: a firewall rejects them
    rejected: BTreeSet<u16>,
    /// No answer at all, as when a firewall drops the packets
    filtered: BTreeSet<u16>,
}

/// A host being scanned, with everything that is already known about it
#[derive(Clone, Debug)]
pub struct Subject {
    pub address: IpAddr,
    /// Present only if the host is on a directly connected network
    pub interface: Option<Interface>,
    pub requested_ports: Vec<u16>,
    pub state: HostState,
    /// Set for dead hosts, which do not need to be scanned any further
    pub aborted: bool,
    /// The inner value is absent if pinging failed, so nothing is known about the host
    ping: Option<Option<PingResult>>,
    mac: Option<Option<String>>,
    ports: Option<ScannedPorts>,
    /// What the open ports said of their software, once asked
    software: Option<Vec<String>>,
    /// The Server header of its web page, when the page was asked for
    web_server: Option<String>,
    /// The certificates of the open TLS ports, once read
    certificates: Option<Vec<(u16, crate::net::tls::Certificate)>>,
}

impl Subject {
    pub fn new(address: IpAddr, interface: Option<Interface>, requested_ports: Vec<u16>) -> Self {
        Subject {
            address,
            interface,
            requested_ports,
            state: HostState::Unknown,
            aborted: false,
            ping: None,
            mac: None,
            ports: None,
            software: None,
            web_server: None,
            certificates: None,
        }
    }

    /// Whether the host is this computer
    fn is_own_address(&self) -> bool {
        self.interface.as_ref().is_some_and(|i| i.address == self.address) || self.address.is_loopback()
    }

    fn interface_index(&self) -> u32 {
        self.interface.as_ref().map_or(0, |i| i.index)
    }

    /// The MAC address, if it was resolved already
    pub fn known_mac(&self) -> Option<&str> {
        self.mac.as_ref()?.as_deref()
    }

    pub fn mac(&mut self) -> Option<&str> {
        if self.mac.is_none() {
            let own = || self.interface.as_ref().filter(|i| i.address == self.address)?.mac.clone();
            self.mac = Some(inet::arp_lookup(self.address).or_else(own));
        }
        self.known_mac()
    }

    /// Hosts that reply to pings quickly do not need the whole timeout for each port
    fn port_timeout(&self, config: &ScannerConfig) -> Duration {
        let max = Duration::from_millis(config.port_timeout);
        match self.ping.iter().flatten().find_map(PingResult::reliable_time) {
            Some(time) if config.adapt_port_timeout => {
                (time * 3).max(Duration::from_millis(config.min_port_timeout)).min(max)
            }
            // nothing on the local network takes that long to answer
            _ if self.interface.is_some() && config.adapt_port_timeout => max.min(Duration::from_millis(1000)),
            _ => max,
        }
    }
}

struct PortText {
    text: String,
    regexp: Regex,
    group: usize,
}

/// Everything fetchers need, prepared once per scan
pub struct Fetchers {
    pub selected: Vec<FetcherId>,
    pub config: ScannerConfig,
    ports: PortRanges,
    port_text: BTreeMap<FetcherId, PortText>,
    mac_separator: String,
    comments: Comments,
    pub discovery: Discovery,
}

impl Fetchers {
    /// Whether the sweep has shown that nothing will be sent to the host
    pub fn skips(&self, address: IpAddr) -> bool {
        self.discovery.is_absent(address, &self.config) && inet::arp_lookup(address).is_none()
    }
}

/// The results of the network-wide discovery, which the threads scanning hosts may wait for
#[derive(Debug, Default)]
pub struct Discovery {
    announced: Mutex<Option<Arc<HashMap<IpAddr, Announced>>>>,
    ready: Condvar,
    /// The addresses that the ARP sweep covered, and whether each one answered
    swept: Mutex<HashMap<IpAddr, bool>>,
    /// Where each MAC address is plugged into the switches
    pub locations: Slot<HashMap<String, crate::switchports::Location>>,
    /// The IPv6 addresses of each MAC address
    pub ipv6: Slot<crate::net::ipv6::Neighbours>,
}

/// Something found once for the whole scan, which the threads scanning hosts wait for
#[derive(Debug)]
pub struct Slot<T> {
    value: Mutex<Option<Arc<T>>>,
    ready: Condvar,
}

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Slot { value: Mutex::new(None), ready: Condvar::new() }
    }
}

impl<T> Slot<T> {
    pub fn set(&self, value: T) {
        *self.value.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(value));
        self.ready.notify_all();
    }

    pub fn wait(&self, cancel: &Cancel) -> Option<Arc<T>> {
        let mut value = self.value.lock().unwrap_or_else(PoisonError::into_inner);
        while value.is_none() && !cancel.is_cancelled() {
            value = self.ready.wait_timeout(value, Duration::from_millis(50)).unwrap_or_else(PoisonError::into_inner).0;
        }
        value.clone()
    }
}

impl Discovery {
    pub fn set_swept(&self, swept: HashMap<IpAddr, bool>) {
        *self.swept.lock().unwrap_or_else(PoisonError::into_inner) = swept;
    }

    /// Whether the host is known to be absent, so that it needs no scanning
    pub fn is_absent(&self, address: IpAddr, config: &ScannerConfig) -> bool {
        config.trust_arp && self.answered_sweep(address) == Some(false)
    }

    /// Whether the host answered the sweep, if it was swept
    pub fn answered_sweep(&self, address: IpAddr) -> Option<bool> {
        self.swept.lock().unwrap_or_else(PoisonError::into_inner).get(&address).copied()
    }

    pub fn set(&self, announced: HashMap<IpAddr, Announced>) {
        *self.announced.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(announced));
        self.ready.notify_all();
    }

    pub fn wait(&self, cancel: &Cancel) -> Option<Arc<HashMap<IpAddr, Announced>>> {
        let mut announced = self.announced.lock().unwrap_or_else(PoisonError::into_inner);
        while announced.is_none() && !cancel.is_cancelled() {
            announced = self.ready.wait_timeout(announced, Duration::from_millis(50)).unwrap_or_else(PoisonError::into_inner).0;
        }
        announced.clone()
    }
}

impl Fetchers {
    pub fn new(config: &Config, comments: &Comments) -> Result<Self, String> {
        let selected = config.selected_fetchers.clone();
        let mut port_text = BTreeMap::new();
        for id in selected.iter().filter(|id| id.prefs() == Some(FetcherPrefs::PortText)) {
            let prefs = config.port_text(*id);
            let regexp = Regex::new(&prefs.regexp).map_err(|e| format!("{}: {e}", id.name()))?;
            port_text.insert(*id, PortText { text: prefs.text_to_send, regexp, group: prefs.extract_group });
        }
        Ok(Fetchers {
            selected,
            ports: PortRanges::parse(&config.scanner.ports)
                .ok_or_else(|| label("exception.FetcherException.unparseablePortString").to_string())?,
            config: config.scanner.clone(),
            port_text,
            mac_separator: config.mac_separator.clone(),
            comments: comments.clone(),
            discovery: Discovery::default(),
        })
    }

    pub fn fetch(&self, id: FetcherId, subject: &mut Subject, cancel: &Cancel) -> Value {
        let text = |text: Option<String>| text.map(Value::Text);
        let value = match id {
            FetcherId::Ip => Some(Value::Address(subject.address)),
            FetcherId::Ping => {
                let result = self.ping(subject, cancel);
                let is_dead = result.as_ref().is_some_and(|r| !r.is_alive());
                // a host found only by ARP is alive, but there is no time to show
                let value = result.filter(|r| r.is_alive() && !r.arp_only).map(|r| Value::Millis(r.average_ms()));
                subject.aborted |= is_dead && !self.config.scan_dead_hosts;
                value
            }
            FetcherId::Ttl => self.ping(subject, cancel).and_then(|r| r.ttl).map(|ttl| Value::Number(ttl.into())),
            FetcherId::PacketLoss => {
                text(self.ping(subject, cancel).map(|r| format!("{}/{} ({}%)", r.lost(), r.packets, r.loss_percent())))
            }
            FetcherId::Hostname => text(self.hostname(subject, cancel)),
            FetcherId::Ports => match self.scan_ports(subject, cancel) {
                None => Some(Value::NotScanned),
                Some(ports) if ports.open.is_empty() => None,
                Some(ports) => {
                    subject.state = HostState::WithPorts;
                    Some(Value::Ports(ports.open.into_iter().collect()))
                }
            },
            FetcherId::FilteredPorts => match self.scan_ports(subject, cancel) {
                None => Some(Value::NotScanned),
                Some(ports) if ports.filtered.is_empty() => None,
                Some(ports) => Some(Value::Ports(ports.filtered.into_iter().collect())),
            },
            FetcherId::Mac => text(subject.mac().map(|mac| mac.replace(':', &self.mac_separator))),
            FetcherId::MacVendor => text(subject.mac().and_then(mac_vendor).map(str::to_string)),
            FetcherId::NetBios => text(self.netbios(subject, cancel)),
            FetcherId::Comment => {
                let address = subject.address;
                text(self.comments.get(address, subject.mac()).map(str::to_string))
            }
            FetcherId::Services => text(self.announced(subject, cancel).and_then(|a| a.services())),
            FetcherId::Model => text(self.model(subject, cancel)),
            FetcherId::Os => text(self.os(subject, cancel)),
            FetcherId::SwitchPort => text(self.switch_port(subject, cancel)),
            FetcherId::Firewall => text(self.firewall(subject, cancel)),
            FetcherId::Ipv6 => text(self.ipv6(subject, cancel)),
            FetcherId::Certificate => text(self.certificate(subject, cancel)),
            FetcherId::Software => text(Some(self.software(subject, cancel).join(", ")).filter(|s| !s.is_empty())),
            FetcherId::Concerns => text(self.concerns(subject, cancel)),
            FetcherId::WebDetect | FetcherId::HttpSender | FetcherId::HttpProxy => {
                text(self.port_text(id, subject, cancel))
            }
        };
        value.unwrap_or(if cancel.is_cancelled() { Value::NotScanned } else { Value::NotAvailable })
    }

    /// The make and model: what the device announces, or for this computer what it says of itself
    fn model(&self, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        if subject.is_own_address() {
            return own_model();
        }
        let mac = subject.mac().map(str::to_string);
        let vendor = mac.as_deref().and_then(mac_vendor);
        let random = mac.as_deref().is_some_and(is_random_mac);
        with_maker(self.identity(subject, cancel), vendor).or_else(|| random.then(|| label("model.randomMac").to_string()))
    }

    /// The model and name of the device, as it describes itself
    fn identity(&self, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        use crate::net::discover::{identity, model_text};
        let announced = self.announced(subject, cancel).unwrap_or_default();
        let model = announced.model.as_deref().map(model_text).map(str::to_string);
        if model.is_some() {
            return announced.identity(model.as_deref());
        }
        // a device that answers is asked what it is: its UPnP description, or else its web page.
        // All are asked at once, as a device that drops connections would make each one wait
        if !subject.state.is_present() || subject.state == HostState::Silent || cancel.is_cancelled() {
            return identity(None, announced.name());
        }
        use crate::net::discover::{DESCRIPTIONS, describe};
        let address = subject.address;
        let local = subject.interface.is_some();
        let deadline = std::time::Instant::now() + subject.port_timeout(&self.config).min(Duration::from_millis(1000));
        let web_timeout = subject.port_timeout(&self.config).clamp(Duration::from_millis(500), Duration::from_millis(1500));
        let (described, web) = std::thread::scope(|scope| {
            // each in a thread of its own, or in turn when the system has no more threads
            fn run<'s, T: Send + 's>(scope: &'s std::thread::Scope<'s, '_>, f: impl FnOnce() -> T + Send + Clone + 's) -> Box<dyn FnOnce() -> Option<T> + 's> {
                match std::thread::Builder::new().stack_size(256 * 1024).spawn_scoped(scope, f.clone()) {
                    Ok(handle) => Box::new(move || handle.join().ok()),
                    Err(_) => Box::new(move || Some(f())),
                }
            }
            let web = run(scope, move || crate::net::web::page(address, 80, web_timeout));
            let asked: Vec<_> = match address {
                IpAddr::V4(host) if local => DESCRIPTIONS
                    .iter()
                    .map(|(port, path)| run(scope, move || describe(&format!("http://{host}:{port}{path}"), deadline, cancel)))
                    .collect(),
                _ => Vec::new(),
            };
            let described = asked.into_iter().filter_map(|wait| wait().flatten()).next();
            (described, web().flatten())
        });
        let web = web.unwrap_or_default();
        subject.web_server = web.server;
        let described = described.unwrap_or_default();
        let model = described.model.as_deref().map(model_text);
        identity(model, announced.name().or(described.name())).or(web.identity)
    }

    /// What sort of device the host is, from what has been found already: no more is asked of
    /// the network than the columns asked for
    pub fn kind(&self, subject: &mut Subject, values: &[Value], cancel: &Cancel) -> crate::kinds::Kind {
        let mut text: Vec<String> = self
            .selected
            .iter()
            .zip(values)
            .filter(|(id, _)| matches!(id, FetcherId::Model | FetcherId::Services | FetcherId::Hostname | FetcherId::Os | FetcherId::NetBios | FetcherId::MacVendor))
            .filter_map(|(_, value)| match value {
                // a randomised MAC address says nothing of the device ("MAC" is not a Mac)
                Value::Text(text) if text != label("model.randomMac") => Some(text.clone()),
                _ => None,
            })
            .collect();
        if let Some(announced) = self.announced(subject, cancel) {
            text.extend(announced.model.clone());
            text.extend(announced.hostname.clone());
            text.extend(announced.kinds.iter().map(|k| k.to_string()));
            text.extend(announced.names.iter().cloned());
        }
        if subject.is_own_address() {
            text.extend(own_model());
        }
        text.extend(subject.mac().and_then(mac_vendor).map(str::to_string));
        // what was read for other columns says more: "*.myfoscam.org", "OpenWrt"
        for (_, certificate) in subject.certificates.iter().flatten() {
            text.push(certificate.subject.clone());
            text.extend(certificate.names.iter().cloned());
        }
        text.extend(subject.software.iter().flatten().cloned());
        text.extend(subject.web_server.clone());
        let ports: Vec<u16> = subject.ports.as_ref().map(|p| p.open.iter().copied().collect()).unwrap_or_default();
        crate::kinds::infer(&text.join(" \u{1}"), &ports)
    }

    /// Finds whether the host is there, as the ping does
    pub fn find_state(&self, subject: &mut Subject, cancel: &Cancel) {
        if subject.state == HostState::Unknown {
            self.ping(subject, cancel);
        }
    }

    /// The software behind the open ports, as their banners name it
    fn software(&self, subject: &mut Subject, cancel: &Cancel) -> Vec<String> {
        if let Some(known) = &subject.software {
            return known.clone();
        }
        let Some(ports) = self.scan_ports(subject, cancel) else { return Vec::new() };
        let timeout = subject.port_timeout(&self.config).max(Duration::from_millis(1000));
        let mut found: Vec<String> = Vec::new();
        for port in ports.open.iter().take(8) {
            if cancel.is_cancelled() {
                break;
            }
            let ask = |timeout: Duration| {
                let Connect::Open(stream) = connect(socket_addr(subject.address, *port, subject.interface_index()), timeout, cancel) else { return None };
                crate::inspect::banner(stream, *port)
            };
            // a web server always answers, unless it was busy with the other questions of the
            // scan: small devices serve one at a time
            let web = matches!(port, 80 | 8000 | 8008 | 8080 | 8888);
            let banner = match ask(timeout) {
                None if web && !cancel.is_cancelled() => {
                    cancel.sleep(Duration::from_millis(500));
                    ask(timeout * 2)
                }
                banner => banner,
            };
            // the web page asked for the model may have said already
            let banner = banner.or_else(|| subject.web_server.clone().filter(|_| *port == 80));
            if let Some(name) = banner.as_deref().and_then(software_name) {
                if !found.contains(&name) {
                    found.push(name);
                }
            }
        }
        subject.software = Some(found.clone());
        found
    }

    /// The certificates of the open TLS ports
    fn certificates(&self, subject: &mut Subject, cancel: &Cancel) -> Vec<(u16, crate::net::tls::Certificate)> {
        use crate::net::tls;
        if let Some(known) = &subject.certificates {
            return known.clone();
        }
        let Some(ports) = self.scan_ports(subject, cancel) else { return Vec::new() };
        let timeout = subject.port_timeout(&self.config).max(Duration::from_millis(1500));
        let mut found = Vec::new();
        for port in ports.open.iter().filter(|p| tls::PORTS.contains(p)) {
            if cancel.is_cancelled() {
                break;
            }
            let address = std::net::SocketAddr::new(subject.address, *port);
            // an open port that would not talk may have been busy: it gets a second chance
            let read = tls::certificate(address, None, timeout).or_else(|_| {
                cancel.sleep(Duration::from_millis(500));
                if cancel.is_cancelled() { Err(String::new()) } else { tls::certificate(address, None, timeout * 2) }
            });
            if let Ok(c) = read {
                found.push((*port, c));
            }
        }
        subject.certificates = Some(found.clone());
        found
    }

    /// What is worth a second look on the host
    fn concerns(&self, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        let open: Vec<u16> = self.scan_ports(subject, cancel)?.open.into_iter().collect();
        let software = self.software(subject, cancel);
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let certificates: Vec<(u16, bool, bool)> =
            self.certificates(subject, cancel).iter().map(|(port, c)| (*port, c.expired(&today), c.self_signed)).collect();
        let found = crate::concerns::find_short(&crate::concerns::Exposure { open: &open, software: &software, certificates: &certificates });
        (!found.is_empty()).then(|| found.join(", "))
    }

    /// What the certificates of open TLS ports say, the worst first
    fn certificate(&self, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let mut found: Vec<(u8, String)> = Vec::new();
        for (port, c) in self.certificates(subject, cancel) {
            let (rank, text) = if c.expired(&today) {
                (0, label("tls.expired").replace("%D", &c.not_after))
            } else if c.self_signed {
                (1, label("tls.selfSigned").to_string())
            } else {
                (2, c.issuer.clone())
            };
            found.push((rank, format!("{text} ({port})")));
        }
        found.sort();
        let texts: Vec<String> = found.into_iter().map(|(_, t)| t).collect();
        (!texts.is_empty()).then(|| texts.join(", "))
    }

    /// The IPv6 addresses of the host, global ones first
    fn ipv6(&self, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        let mac = subject.mac()?.to_uppercase();
        let neighbours = self.discovery.ipv6.wait(cancel)?;
        let addresses = neighbours.get(&mac)?;
        Some(addresses.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "))
    }

    /// What is filtered on the way to the host
    fn firewall(&self, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        if !subject.state.is_present() {
            return None;
        }
        let ping = self.ping(subject, cancel);
        let ports = self.scan_ports(subject, cancel);
        let treatment = crate::firewall::Treatment {
            answers_ping: ping.map(|p| p.is_alive() && !p.arp_only),
            present: true,
            open: ports.as_ref().map_or(0, |p| p.open.len()),
            closed: ports.as_ref().map_or(0, |p| p.closed.len()),
            rejected: ports.as_ref().map_or(0, |p| p.rejected.len()),
            dropped: ports.as_ref().map_or(0, |p| p.filtered.len()),
        };
        let summary = treatment.summary()?;
        // a few dropped ports are named rather than counted: "drops port 23"
        let dropped: Vec<u16> = ports.map(|p| p.filtered.into_iter().collect()).unwrap_or_default();
        if (1..=3).contains(&dropped.len()) && dropped.len() < treatment.scanned() {
            let drops = label("firewall.drops").replace("%N", &dropped.len().to_string()).replace("%T", &treatment.scanned().to_string());
            let key = if dropped.len() == 1 { "firewall.dropsPort" } else { "firewall.dropsPorts" };
            let named = label(key).replace("%P", &crate::history::join_ports(&dropped));
            return Some(summary.replacen(&drops, &named, 1));
        }
        Some(summary)
    }

    /// The switch port that the host is plugged into
    fn switch_port(&self, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        if subject.is_own_address() {
            let neighbour = crate::switchports::own_neighbours().into_iter().find(|n| subject.interface.as_ref().is_some_and(|i| i.name == n.interface));
            if let Some(n) = neighbour {
                let vlan = n.vlan.filter(|v| *v > 1).map(|v| format!(", VLAN {v}")).unwrap_or_default();
                return Some(format!("{} {}{vlan} (LLDP)", n.switch, n.port));
            }
        }
        let mac = subject.mac()?;
        let locations = self.discovery.locations.wait(cancel)?;
        locations.get(&mac.to_uppercase()).map(|l| l.describe())
    }

    /// A guess at the operating system, from everything that is known about the host
    fn os(&self, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        if !subject.state.is_present() {
            return None;
        }
        if subject.is_own_address() {
            return crate::osdetect::own_system();
        }
        let ping = self.ping(subject, cancel);
        let ports = self.scan_ports(subject, cancel);
        let announced = self.announced(subject, cancel);
        let open = ports.map(|p| p.open).unwrap_or_default();
        let mut evidence = crate::osdetect::Evidence {
            ttl: ping.filter(|p| !p.arp_only).and_then(|p| p.ttl),
            model: announced.as_ref().and_then(|a| a.model.as_deref()).map(|m| crate::net::discover::model_text(m).to_string()),
            darwin: announced.as_ref().and_then(|a| a.darwin),
            hostname: announced.as_ref().and_then(|a| a.hostname.clone()),
            vendor: subject.mac().and_then(|m| mac_vendor(&m)).map(str::to_string),
            ..Default::default()
        };
        if evidence.hostname.is_none() {
            evidence.hostname = self.hostname(subject, cancel);
        }
        // one more connection, to the port whose service says the most about the system
        let port = [22, 80, 8080, 443].into_iter().find(|p| open.contains(p)).or_else(|| open.first().copied());
        if let Some(port) = port {
            let address = socket_addr(subject.address, port, subject.interface_index());
            if let Connect::Open(stream) = connect(address, subject.port_timeout(&self.config), cancel) {
                evidence.tcp = crate::osdetect::tcp_traits(&stream);
                if port != 443 {
                    evidence.banners.extend(crate::inspect::banner(stream, port));
                }
            }
        }
        evidence.open_ports = open;
        crate::osdetect::guess(&evidence).map(|g| g.describe())
    }

    /// Asks a device on the local network for its UPnP description in the usual places
    fn ping(&self, subject: &mut Subject, cancel: &Cancel) -> Option<PingResult> {
        if let Some(known) = &subject.ping {
            return known.clone();
        }
        let target = ping::Target {
            address: subject.address,
            interface_index: subject.interface_index(),
            requested_port: subject.requested_ports.first().copied(),
            cancel,
        };
        // a host on the local network that doesn't answer ARP cannot receive anything at all
        let absent = self.config.trust_arp
            && subject.interface.is_some()
            && self.discovery.answered_sweep(subject.address) == Some(false)
            && subject.mac().is_none();
        let present = self.discovery.answered_sweep(subject.address) == Some(true);
        let mut result = if absent {
            Some(PingResult::new(self.config.ping_count))
        } else if present && self.config.ping_count > 1 {
            // a host that answered ARP but ignores two pings will ignore the rest too; one alone
            // proves little, as Wi-Fi loses packets and sleeping devices wake slowly
            let once = ScannerConfig { ping_count: 1, ..self.config.clone() };
            // the second is sent half a second after the first, while it is still waited for,
            // unless the first has been answered by then
            let answered = std::sync::atomic::AtomicBool::new(false);
            let first = std::thread::scope(|scope| {
                let second = scope.spawn(|| {
                    cancel.sleep(Duration::from_millis(500));
                    if answered.load(std::sync::atomic::Ordering::Relaxed) || cancel.is_cancelled() {
                        return None;
                    }
                    ping::ping(&target, &once).ok().filter(PingResult::is_alive)
                });
                let first = ping::ping(&target, &once).ok();
                if first.as_ref().is_some_and(PingResult::is_alive) {
                    answered.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let second = second.join().ok().flatten();
                match first {
                    Some(first) if first.is_alive() => Some(first),
                    first => second.or(first),
                }
            });
            match first {
                Some(first) if first.is_alive() => {
                    let rest = ScannerConfig { ping_count: self.config.ping_count - 1, ..self.config.clone() };
                    Some(ping::ping(&target, &rest).map_or(first.clone(), |rest| first.merge(rest)))
                }
                other => other,
            }
        } else {
            ping::ping(&target, &self.config).ok()
        };
        let alive = result.as_ref().is_some_and(PingResult::is_alive);
        // many hosts on the local network ignore pings, but none of them can ignore ARP
        if !alive
            && !cancel.is_cancelled()
            && (subject.interface.is_some() || self.config.pinger == PingerKind::Arp)
            && subject.mac().is_some()
        {
            result = Some(PingResult::arp_only(self.config.ping_count));
        }
        if cancel.is_cancelled() && !result.as_ref().is_some_and(PingResult::is_alive) {
            // an interrupted ping says nothing about the host
            result = None;
        }
        if let Some(result) = &result {
            subject.state = match (result.is_alive(), result.arp_only) {
                (true, false) => HostState::Alive,
                (true, true) => HostState::Silent,
                (false, _) => HostState::Dead,
            };
        }
        subject.ping = Some(result.clone());
        result
    }

    /// What the host announced during the discovery of the network
    fn announced(&self, subject: &Subject, cancel: &Cancel) -> Option<Announced> {
        subject.interface.as_ref()?;
        self.discovery.wait(cancel)?.get(&subject.address).cloned()
    }

    fn hostname(&self, subject: &Subject, cancel: &Cancel) -> Option<String> {
        let timeout = subject.port_timeout(&self.config);
        // "192-168-0-119.local" only repeats the address
        let dashed = subject.address.to_string().replace(['.', ':'], "-");
        let says_something = |name: &String| !name.to_lowercase().starts_with(&dashed);
        let name = resolve::reverse_dns(subject.address).filter(says_something).or_else(|| {
            let interface = subject.interface.as_ref()?;
            self.announced(subject, cancel)
                .and_then(|a| a.hostname)
                .or_else(|| resolve::multicast_dns(subject.address, Some(interface), timeout, cancel))
                .filter(says_something)
                .or_else(|| resolve::netbios(subject.address, interface.index, timeout, cancel)?.computer)
        });
        name.filter(says_something)
    }

    fn netbios(&self, subject: &Subject, cancel: &Cancel) -> Option<String> {
        let timeout = subject.port_timeout(&self.config);
        let names = resolve::netbios(subject.address, subject.interface_index(), timeout, cancel)?;
        Some(format!(
            "{}{}{}[{}]",
            names.group.map(|g| g + "\\").unwrap_or_default(),
            names.user.map(|u| u + "@").unwrap_or_default(),
            names.computer.map(|c| c + " ").unwrap_or_default(),
            names.mac
        ))
    }

    /// Returns `None` if there are no ports to scan
    fn scan_ports(&self, subject: &mut Subject, cancel: &Cancel) -> Option<ScannedPorts> {
        if let Some(known) = &subject.ports {
            return Some(known.clone());
        }
        let requested: &[u16] = if self.config.use_requested_ports { &subject.requested_ports } else { &[] };
        if self.ports.count() == 0 && requested.is_empty() {
            return None;
        }
        let timeout = subject.port_timeout(&self.config);
        let mut result = ScannedPorts { open: BTreeSet::new(), closed: BTreeSet::new(), rejected: BTreeSet::new(), filtered: BTreeSet::new() };
        let mut ports: Vec<u16> = self.ports.iter().chain(requested.iter().copied()).collect();
        ports.sort_unstable();
        ports.dedup();
        // a few ports at a time, so that a host that drops them makes the scan wait only once
        // for each few rather than for each port
        const AT_ONCE: usize = 16;
        let (address, index, present) = (subject.address, subject.interface_index(), subject.state.is_present());
        for chunk in ports.chunks(AT_ONCE) {
            if cancel.is_cancelled() {
                break;
            }
            let outcomes = crate::net::connect_all(address, chunk, index, timeout, cancel);
            for (port, outcome) in outcomes {
                match outcome {
                    Connect::Open(_) => result.open.insert(port),
                    Connect::Timeout => result.filtered.insert(port),
                    Connect::Refused => result.closed.insert(port),
                    Connect::Unreachable if present => result.rejected.insert(port),
                    Connect::Unreachable | Connect::Failed(_) | Connect::Cancelled => false,
                };
            }
        }
        // a host that answers on some ports but not on a few may only have lost a packet, as
        // happens on Wi-Fi: those few are tried once more, given longer
        // (a host that answers pings is there to answer too: its silence on every port may be a
        // moment of being busy)
        let pings = subject.ping.as_ref().and_then(Option::as_ref).is_some_and(|p| p.is_alive() && !p.arp_only);
        let answered = pings || !result.open.is_empty() || !result.closed.is_empty() || !result.rejected.is_empty();
        // a host that refused some ports with a reset but not others may only limit how many
        // resets it sends: all of those are asked again, a few at a time
        let limits_resets = !result.closed.is_empty();
        if answered && !result.filtered.is_empty() && (result.filtered.len() <= 8 || limits_resets) && !cancel.is_cancelled() {
            // Wi-Fi and small devices are slow now and then: a second chance gets a second, and
            // a device that is silent on every port gets two, as printers wake up slowly
            let all = result.open.is_empty() && result.closed.is_empty() && result.rejected.is_empty();
            let least = Duration::from_millis(if all { 2000 } else { 1000 });
            let again = (timeout * 2).max(least).min(Duration::from_millis(3000));
            let dropped: Vec<u16> = result.filtered.iter().copied().collect();
            let at_once = if limits_resets { 4 } else { 8 };
            let mut outcomes: Vec<(u16, Connect)> = Vec::new();
            for chunk in dropped.chunks(at_once) {
                if cancel.is_cancelled() {
                    break;
                }
                outcomes.extend(crate::net::connect_all(address, chunk, index, again, cancel));
            }
            for (port, outcome) in outcomes {
                let answered = match outcome {
                    Connect::Open(_) => result.open.insert(port),
                    Connect::Refused => result.closed.insert(port),
                    Connect::Unreachable => result.rejected.insert(port),
                    _ => false,
                };
                if answered {
                    result.filtered.remove(&port);
                }
            }
        }
        // a web page that was served came through port 80, however busy it was afterwards
        if subject.web_server.is_some() && result.filtered.remove(&80) {
            result.open.insert(80);
        }
        // a host that ignores pings but refuses connections does answer
        if subject.state == HostState::Silent && !result.closed.is_empty() {
            subject.state = HostState::Alive;
        }
        subject.ports = Some(result.clone());
        Some(result)
    }

    fn port_text(&self, id: FetcherId, subject: &mut Subject, cancel: &Cancel) -> Option<String> {
        let default_port = if id == FetcherId::HttpProxy { 3128 } else { 80 };
        let ports: Vec<u16> = match &subject.ports {
            Some(known) if id == FetcherId::HttpProxy => {
                let mut ports = known.open.clone();
                ports.insert(default_port);
                ports.into_iter().collect()
            }
            _ if !subject.requested_ports.is_empty() => subject.requested_ports.clone(),
            _ => vec![default_port],
        };
        let found = ports.into_iter().find_map(|port| {
            let found = self.request(self.port_text.get(&id)?, subject, port, cancel)?;
            let found = if found.is_empty() { port.to_string() } else { found };
            Some(if id == FetcherId::HttpProxy { format!("{port}: {found}") } else { found })
        })?;
        subject.state = HostState::WithPorts;
        Some(found)
    }

    /// Sends the text and returns the matching part of the first line of the response that matches
    fn request(&self, prefs: &PortText, subject: &Subject, port: u16, cancel: &Cancel) -> Option<String> {
        const MAX_LINES: usize = 100;
        const MAX_BYTES: u64 = 256 * 1024;
        if cancel.is_cancelled() {
            return None;
        }
        let address = socket_addr(subject.address, port, subject.interface_index());
        let Connect::Open(mut stream) = connect(address, subject.port_timeout(&self.config), cancel) else {
            return None;
        };
        let timeout = Some(Duration::from_millis((self.config.port_timeout * 2).max(1)));
        stream.set_nonblocking(false).ok()?;
        stream.set_read_timeout(timeout).ok()?;
        stream.set_write_timeout(timeout).ok()?;
        stream.write_all(prefs.text.as_bytes()).ok()?;
        let mut reader = BufReader::new(std::io::Read::take(stream, MAX_BYTES));
        for _ in 0..MAX_LINES {
            let mut line = Vec::new();
            // what was received before an error may still match
            let result = reader.read_until(b'\n', &mut line);
            if line.is_empty() || cancel.is_cancelled() {
                return None;
            }
            let line = String::from_utf8_lossy(&line);
            if let Some(captures) = prefs.regexp.captures(line.trim_end_matches(['\r', '\n'])) {
                let found = captures.get(prefs.group).map_or("", |m| m.as_str());
                return Some(found.chars().filter(|c| !c.is_control()).collect());
            }
            result.ok()?;
        }
        None
    }
}

/// The manufacturer, according to the first 3 bytes of the MAC address
pub fn mac_vendor(mac: &str) -> Option<&'static str> {
    static VENDORS: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
        include_str!("../assets/mac-vendors.txt").lines().filter_map(|line| line.split_at_checked(6)).map(|(p, v)| (p, v.trim())).collect()
    });
    let prefix: String = mac.chars().filter(|c| *c != ':').take(6).collect();
    // "Private" is what the registry says of makers that keep their names to themselves
    VENDORS.get(prefix.as_str()).copied().filter(|v| *v != "Private")
}

/// The product and version in a banner: "OpenSSH 9.2p1" from "SSH-2.0-OpenSSH_9.2p1 Debian-2",
/// "nginx/1.22.1" from "nginx/1.22.1 (HTTP/1.1 200 OK)"
pub fn software_name(banner: &str) -> Option<String> {
    let banner = banner.trim();
    if let Some(ssh) = banner.strip_prefix("SSH-2.0-").or_else(|| banner.strip_prefix("SSH-1.99-")) {
        let product = ssh.split_whitespace().next()?;
        return Some(product.replacen('_', " ", 1));
    }
    // a web server: what comes before the status in brackets
    if let Some((server, _)) = banner.rsplit_once(" (HTTP/") {
        return Some(server.trim().to_string()).filter(|s| !s.is_empty());
    }
    if banner.starts_with("HTTP/") {
        return None;
    }
    // greetings such as "220 ProFTPD Server" or "+OK Dovecot ready."
    let text = banner.trim_start_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '+' || c == ' ').trim_start_matches("OK ");
    let words: Vec<&str> = text.split_whitespace().take(4).collect();
    (!words.is_empty()).then(|| words.join(" ")).filter(|s| s.len() >= 3)
}

/// Whether the MAC address was made up by the device, as phones and computers do for privacy
pub fn is_random_mac(mac: &str) -> bool {
    let first = mac.get(..2).and_then(|b| u8::from_str_radix(b, 16).ok());
    first.is_some_and(|b| b & 0x02 != 0 && b & 0x01 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    /// A server that replies the same to every request
    fn server(response: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let _ = stream.read(&mut [0; 1024]);
                let _ = stream.write_all(response.as_bytes());
            }
        });
        port
    }

    fn closed_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    fn localhost(ports: Vec<u16>) -> Subject {
        let address = "127.0.0.1".parse().unwrap();
        Subject::new(address, inet::interface_for(address, &inet::interfaces()).cloned(), ports)
    }

    fn fetchers(change: impl Fn(&mut Config)) -> Fetchers {
        let mut config = Config { selected_fetchers: FetcherId::ALL.into(), ..Default::default() };
        change(&mut config);
        Fetchers::new(&config, &Comments::default()).unwrap()
    }

    #[test]
    fn scans_open_ports() {
        let (open, closed) = (server(""), closed_port());
        let fetchers = fetchers(|c| c.scanner.ports = format!("{closed},{open}"));
        let mut subject = localhost(vec![]);
        let cancel = Cancel::default();
        assert_eq!(fetchers.fetch(FetcherId::Ports, &mut subject, &cancel), Value::Ports(vec![open]));
        assert_eq!(subject.state, HostState::WithPorts);
        assert_eq!(fetchers.fetch(FetcherId::FilteredPorts, &mut subject, &cancel), Value::NotAvailable);
    }

    #[test]
    fn scans_requested_ports_only_if_enabled() {
        let open = server("");
        for (enabled, expected) in [(true, Value::Ports(vec![open])), (false, Value::NotScanned)] {
            let fetchers = fetchers(|c| {
                c.scanner.ports.clear();
                c.scanner.use_requested_ports = enabled;
            });
            assert_eq!(fetchers.fetch(FetcherId::Ports, &mut localhost(vec![open]), &Cancel::default()), expected);
        }
    }

    #[test]
    fn detects_web_server() {
        let port = server("HTTP/1.0 200 OK\r\nServer: Test/1.0\r\n\r\n");
        let fetchers = fetchers(|_| {});
        let cancel = Cancel::default();
        let mut subject = localhost(vec![port]);
        assert_eq!(fetchers.fetch(FetcherId::WebDetect, &mut subject, &cancel), Value::Text("Test/1.0".into()));
        assert_eq!(subject.state, HostState::WithPorts);
        assert_eq!(
            fetchers.fetch(FetcherId::HttpProxy, &mut localhost(vec![port]), &cancel),
            Value::Text(format!("{port}: HTTP/1.0 200 OK"))
        );
        assert_eq!(fetchers.fetch(FetcherId::HttpSender, &mut localhost(vec![port]), &cancel), Value::NotAvailable);
    }

    #[test]
    fn cancelled_fetchers_report_not_scanned() {
        let fetchers = fetchers(|_| {});
        let cancel = Cancel::default();
        cancel.cancel();
        let mut subject = localhost(vec![]);
        assert_eq!(fetchers.fetch(FetcherId::Ping, &mut subject, &cancel), Value::NotScanned);
        assert_eq!(subject.state, HostState::Unknown);
    }

    #[test]
    fn pings_once_for_all_fetchers() {
        let fetchers = fetchers(|_| {});
        let cancel = Cancel::default();
        let mut subject = localhost(vec![]);
        assert!(matches!(fetchers.fetch(FetcherId::Ping, &mut subject, &cancel), Value::Millis(_)));
        assert_eq!(fetchers.fetch(FetcherId::PacketLoss, &mut subject, &cancel), Value::Text("0/3 (0%)".into()));
        assert_eq!(subject.state, HostState::Alive);
        assert!(!subject.aborted);
    }

    #[test]
    fn port_timeout_adapts() {
        let config = ScannerConfig::default();
        let mut subject = localhost(vec![]);
        // nothing on a directly connected network is that slow
        assert_eq!(subject.port_timeout(&config), Duration::from_millis(1000));
        let remote = Subject::new("192.0.2.1".parse().unwrap(), None, vec![]);
        assert_eq!(remote.port_timeout(&config), Duration::from_millis(2000));
        let mut result = PingResult::new(3);
        (0..3).for_each(|_| result.add_reply(Duration::from_millis(50)));
        subject.ping = Some(Some(result));
        assert_eq!(subject.port_timeout(&config), Duration::from_millis(150));
        let disabled = ScannerConfig { adapt_port_timeout: false, ..config };
        assert_eq!(subject.port_timeout(&disabled), Duration::from_millis(2000));
    }

    #[test]
    fn vendors() {
        assert_eq!(mac_vendor("00:00:00:12:34:56"), Some("XEROX"));
        assert_eq!(mac_vendor("00"), None);
    }

    #[test]
    fn states_match_like_in_goto_menu() {
        use HostState::*;
        assert!(Alive.matches(WithPorts) && Alive.matches(Alive) && !Alive.matches(Dead));
        assert!(Dead.matches(Unknown) && Dead.matches(Dead) && !Dead.matches(Alive));
        assert!(WithPorts.matches(WithPorts) && !WithPorts.matches(Alive));
    }

    #[test]
    fn invalid_settings_are_reported() {
        let mut config = Config { selected_fetchers: vec![FetcherId::Ip, FetcherId::HttpSender], ..Default::default() };
        let mut prefs = config.port_text(FetcherId::HttpSender);
        prefs.regexp = "(".into();
        config.port_text.insert(FetcherId::HttpSender, prefs);
        assert!(Fetchers::new(&config, &Comments::default()).is_err());
    }

    #[test]
    fn software_names() {
        assert_eq!(software_name("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"), Some("OpenSSH 9.2p1".into()));
        assert_eq!(software_name("nginx/1.22.1 (HTTP/1.1 200 OK)"), Some("nginx/1.22.1".into()));
        assert_eq!(software_name("HTTP/1.1 401 Unauthorized"), None);
        assert_eq!(software_name("220 ProFTPD Server (Debian)"), Some("ProFTPD Server (Debian)".into()));
    }

    #[test]
    fn random_macs() {
        assert!(is_random_mac("0A:00:00:00:00:01") && is_random_mac("96:00:00:00:00:02") && is_random_mac("3E:00:00:00:00:03"));
        assert!(!is_random_mac("F0:18:98:00:00:01") && !is_random_mac("01:00:5E:00:00:FB"));
    }

    #[test]
    fn models_name_their_makers() {
        let mac = Some("MacBook Pro (MacBookPro18,2) – Alex’s MacBook Pro".to_string());
        assert_eq!(with_maker(mac, Some("Apple, Inc.")).unwrap(), "Apple MacBook Pro (MacBookPro18,2) – Alex’s MacBook Pro");
        assert_eq!(with_maker(Some("Sonos Connect".into()), Some("Sonos, Inc.")).unwrap(), "Sonos Connect");
        assert_eq!(with_maker(Some("HP Color LaserJet M552".into()), Some("Hewlett Packard")).unwrap(), "HP Color LaserJet M552");
        assert_eq!(with_maker(Some("BSB002 – Philips Hue".into()), Some("Philips Lighting BV")).unwrap(), "BSB002 – Philips Hue");
        assert_eq!(with_maker(None, Some("Raspberry Pi Trading Ltd")).unwrap(), "Raspberry Pi Trading");
        assert_eq!(with_maker(Some("Thing".into()), None).unwrap(), "Thing");
    }
}

/// "Apple MacBook Pro", from the maker of the network adapter and the model, unless the model
/// or name already says who made it
pub fn with_maker(identity: Option<String>, vendor: Option<&str>) -> Option<String> {
    let Some(vendor) = vendor else { return identity };
    // what the makers are known as
    let aliases = [("Hewlett Packard", "HP"), ("Hon Hai", "Foxconn"), ("Philips Lighting", "Philips"), ("Signify", "Philips")];
    let maker = aliases.iter().find(|(name, _)| vendor.starts_with(name)).map_or(vendor, |(_, alias)| alias);
    let maker = crate::net::discover::short_maker(maker);
    let Some(identity) = identity else { return Some(maker.to_string()) };
    let first = maker.split_whitespace().next().unwrap_or(maker).to_lowercase();
    if identity.to_lowercase().contains(&first) {
        Some(identity)
    } else {
        Some(format!("{maker} {identity}"))
    }
}

/// The make and model of this computer
fn own_model() -> Option<String> {
    let read = |name: &str| {
        let text = std::fs::read_to_string(format!("/sys/class/dmi/id/{name}")).ok()?;
        let text = text.trim();
        // placeholders that the makers of boards leave in
        let placeholder = ["To Be Filled", "To be filled", "Default string", "System Product Name", "System manufacturer", "O.E.M."];
        (!text.is_empty() && !placeholder.iter().any(|p| text.starts_with(p))).then(|| text.to_string())
    };
    let product = read("product_name");
    // Lenovo puts the readable name in the version
    let product = match (read("sys_vendor").as_deref(), read("product_version")) {
        (Some("LENOVO"), Some(version)) => Some(version),
        _ => product,
    };
    let maker = read("sys_vendor").map(|m| m.replace(" Inc.", "").replace(", Inc", ""));
    if let Some(apple) = product.as_deref().and_then(crate::net::discover::apple_model) {
        return Some(format!("Apple {apple} ({})", product.unwrap_or_default()));
    }
    match (maker, product) {
        (Some(maker), Some(product)) if !product.to_lowercase().starts_with(&maker.to_lowercase()) => Some(format!("{maker} {product}")),
        (_, Some(product)) => Some(product),
        (maker, None) => maker,
    }

}
