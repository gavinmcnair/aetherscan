//! Network-wide discovery, which finds the hosts of the local network all at once, before
//! each of them is scanned: an ARP sweep and DNS service discovery (mDNS).

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

use super::inet::{self, Interface};
use super::resolve::clean;
use super::Cancel;

/// No more than this many addresses are swept, to stay within the kernel's neighbour table
const MAX_SWEEP: usize = 1024;

/// The kernel resolves the address of a host before anything can be sent to it, so sending a
/// datagram to every address fills the ARP table with every host that is present
pub fn arp_sweep(
    addresses: &[Ipv4Addr],
    interface: &Interface,
    wait: Duration,
    cancel: &Cancel,
) -> HashMap<IpAddr, String> {
    let IpAddr::V4(local) = interface.address else { return HashMap::new() };
    let Ok(socket) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else { return HashMap::new() };
    let _ = socket.set_nonblocking(true);
    let _ = socket.bind(&SocketAddr::V4(SocketAddrV4::new(local, 0)).into());
    for (i, address) in addresses.iter().filter(|a| **a != local).enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        // the discard port; the content doesn't matter, as nobody needs to answer it
        let _ = socket.send_to(&[0], &SocketAddr::V4(SocketAddrV4::new(*address, 9)).into());
        if i % 64 == 63 {
            cancel.sleep(Duration::from_millis(5));
        }
    }
    cancel.sleep(wait);
    let table = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    let mut found: HashMap<IpAddr, String> = addresses
        .iter()
        .filter_map(|a| Some((IpAddr::V4(*a), inet::find_in_arp_table(&table, IpAddr::V4(*a))?)))
        .collect();
    if let Some(mac) = interface.mac.clone().filter(|_| addresses.contains(&local)) {
        found.insert(interface.address, mac);
    }
    found
}

/// The addresses of the range that are on the network of the interface, if there aren't too many
pub fn sweepable(start: Ipv4Addr, end: Ipv4Addr, interface: &Interface) -> Option<Vec<Ipv4Addr>> {
    let IpAddr::V4(local) = interface.address else { return None };
    if interface.is_loopback() || interface.prefix < 16 {
        return None;
    }
    let mask = u32::MAX.checked_shl(32 - u32::from(interface.prefix)).unwrap_or(0);
    let network = u32::from(local) & mask;
    let (low, high) = (u32::from(start.min(end)), u32::from(start.max(end)));
    let (first, last) = (low.max(network + 1), high.min((network | !mask).saturating_sub(1)));
    if first > last || (last - first) as usize >= sweep_limit() {
        return None;
    }
    Some((first..=last).map(Ipv4Addr::from).collect())
}

fn sweep_limit() -> usize {
    // incomplete entries count too, and above this limit the kernel refuses new ones
    let limit = std::fs::read_to_string("/proc/sys/net/ipv4/neigh/default/gc_thresh3")
        .ok()
        .and_then(|t| t.trim().parse::<usize>().ok())
        .unwrap_or(1024);
    (limit / 2).min(MAX_SWEEP)
}

/// What a host announces about itself with multicast DNS
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Announced {
    /// The `.local` name
    pub hostname: Option<String>,
    /// Readable names of the services, e.g. "Living Room"
    pub names: BTreeSet<String>,
    /// Kinds of the services, e.g. "Printer"
    pub kinds: BTreeSet<&'static str>,
    /// The make and model, as the device describes itself
    pub model: Option<String>,
    /// The Darwin version that a Mac announces
    pub darwin: Option<u32>,
}

impl Announced {
    fn merge(&mut self, other: Announced) {
        self.hostname = self.hostname.take().or(other.hostname);
        self.names.extend(other.names);
        self.kinds.extend(other.kinds);
        self.model = better_model(self.model.take(), other.model);
        self.darwin = self.darwin.or(other.darwin);
    }
}

impl Announced {
    /// The kinds of services, e.g. "Sonos, Spotify"
    pub fn services(&self) -> Option<String> {
        // "Computer" is what it is, not what it offers: its icon says so
        let offered: Vec<&str> = self.kinds.iter().copied().filter(|k| *k != "Computer").collect();
        (!offered.is_empty()).then(|| offered.join(", "))
    }

    /// The name that the device was given, e.g. "Living Room"
    pub fn name(&self) -> Option<&str> {
        // AirPlay names start with the address of the device: "0A1B2C3D4E5F@Kitchen"
        let names = self.names.iter().map(|n| n.split_once('@').map_or(n.as_str(), |(_, name)| name));
        names.min_by_key(|n| n.len())
    }

    /// The make and model, with the name of the device unless that only repeats the model
    pub fn identity(&self, model: Option<&str>) -> Option<String> {
        identity(model, self.name())
    }
}

/// "Google Nest Hub – Family room display", but just "HP Color LaserJet M552" for a printer
/// called "HP Color LaserJet M552 [1A2B3C]"
pub fn identity(model: Option<&str>, name: Option<&str>) -> Option<String> {
    match (model, name) {
        (Some(model), Some(name)) => {
            let (m, n) = (model.to_lowercase(), name.to_lowercase());
            Some(if n.contains(&m) || m.contains(&n) { model.to_string() } else { format!("{model} – {name}") })
        }
        (model, name) => model.or(name).map(str::to_string),
    }
}

/// Service types worth asking for, with their readable names. Many devices answer only when
/// asked about their own services, not for the list of all services.
const SERVICES: &[(&str, &str)] = &[
    ("_services._dns-sd._udp", ""),
    ("_device-info._tcp", ""),
    ("_workstation._tcp", "Computer"),
    ("_ssh._tcp", "SSH"),
    ("_sftp-ssh._tcp", "SFTP"),
    ("_smb._tcp", "File sharing"),
    ("_afpovertcp._tcp", "File sharing"),
    ("_nfs._tcp", "NFS"),
    ("_adisk._tcp", "Time Machine"),
    ("_rfb._tcp", "Screen sharing"),
    ("_rdp._tcp", "Remote desktop"),
    ("_http._tcp", "Web"),
    ("_https._tcp", "Web"),
    ("_ipp._tcp", "Printer"),
    ("_ipps._tcp", "Printer"),
    ("_printer._tcp", "Printer"),
    ("_pdl-datastream._tcp", "Printer"),
    ("_scanner._tcp", "Scanner"),
    ("_uscan._tcp", "Scanner"),
    ("_airplay._tcp", "AirPlay"),
    ("_raop._tcp", "AirPlay"),
    ("_companion-link._tcp", "Apple device"),
    ("_apple-mobdev2._tcp", "Apple device"),
    ("_sleep-proxy._udp", "Sleep proxy"),
    ("_airport._tcp", "AirPort"),
    ("_googlecast._tcp", "Chromecast"),
    ("_androidtvremote2._tcp", "Android TV"),
    ("_spotify-connect._tcp", "Spotify"),
    ("_sonos._tcp", "Sonos"),
    ("_amzn-wplay._tcp", "Amazon"),
    ("_daap._tcp", "Music sharing"),
    ("_dlna._tcp", "DLNA"),
    ("_webostv._tcp", "LG TV"),
    ("_lg-smart-device._tcp", "LG"),
    ("_hap._tcp", "HomeKit"),
    ("_hap._udp", "HomeKit"),
    ("_matter._tcp", "Matter"),
    ("_matterc._udp", "Matter"),
    ("_meshcop._udp", "Thread"),
    ("_trel._udp", "Thread"),
    ("_hue._tcp", "Hue"),
    ("_home-assistant._tcp", "Home Assistant"),
    ("_esphomelib._tcp", "ESPHome"),
    ("_mqtt._tcp", "MQTT"),
    ("_octoprint._tcp", "OctoPrint"),
    ("_nvstream._tcp", "GameStream"),
    ("_xbox._tcp", "Xbox"),
];

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const PORT: u16 = 5353;

/// Asks about all known services, several times, as multicast is easily lost on wireless networks
pub fn services(interface: &Interface, duration: Duration, cancel: &Cancel) -> HashMap<IpAddr, Announced> {
    let mut found = HashMap::new();
    let IpAddr::V4(local) = interface.address else { return found };
    // Queries from the mDNS port are answered to the group, but responders hold back answers that
    // they have sent there recently. Queries from any other port are answered directly, at once.
    let shared = multicast_socket(local).ok();
    let direct = direct_socket(local).ok();
    let start = Instant::now();
    std::thread::scope(|scope| {
        let upnp = scope.spawn(move || ssdp(local, start, duration, cancel));
        let listeners: Vec<_> = [shared.as_ref(), direct.as_ref()]
            .into_iter()
            .flatten()
            .map(|socket| {
                let direct = direct.as_ref().is_some_and(|d| std::ptr::eq(d, socket));
                scope.spawn(move || listen(socket, local, start, duration, direct, cancel))
            })
            .collect();
        for listener in listeners.into_iter().chain([upnp]) {
            for (address, announced) in listener.join().unwrap_or_default() {
                found.entry(address).or_default().merge(announced);
            }
        }
    });
    found.retain(|_, announced| *announced != Announced::default());
    found
}

fn multicast_socket(local: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    // other mDNS responders on this computer use the same port
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT)).into())?;
    socket.join_multicast_v4(&GROUP, &local)?;
    socket.set_multicast_if_v4(&local)?;
    socket.set_multicast_loop_v4(false)?;
    Ok(socket.into())
}

/// Sends the queries now and then, and gathers the answers
fn listen(socket: &UdpSocket, local: Ipv4Addr, start: Instant, duration: Duration, direct: bool, cancel: &Cancel) -> HashMap<IpAddr, Announced> {
    let mut found = HashMap::new();
    let deadline = start + duration;
    let mut sends = [Duration::ZERO, duration / 4, duration * 5 / 8].into_iter().peekable();
    let mut buffer = vec![0; 9000];
    while !cancel.is_cancelled() {
        if sends.next_if(|at| start.elapsed() >= *at).is_some() {
            // Wi-Fi devices that are asleep miss multicast, so the neighbours that are known
            // (as the sweep finds them) are also asked one by one
            let neighbours = if direct { neighbours(local) } else { Vec::new() };
            for chunk in SERVICES.chunks(12) {
                let query = query(chunk.iter().map(|(name, _)| *name));
                for to in std::iter::once(GROUP).chain(neighbours.iter().copied()) {
                    let _ = socket.send_to(&query, (to, PORT));
                }
            }
        }
        // the last answers may come a moment after the last query
        let next = sends.peek().map_or(deadline, |at| start + *at).min(deadline);
        match recv_from(socket, &mut buffer, next, cancel) {
            Some((size, IpAddr::V4(source))) if source != local => {
                parse_response(&buffer[..size], IpAddr::V4(source), &mut found);
            }
            _ if Instant::now() >= deadline => break,
            _ => {}
        }
    }
    found
}

/// The addresses in the ARP table that have a MAC address
fn neighbours(local: Ipv4Addr) -> Vec<Ipv4Addr> {
    let table = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    neighbours_in(&table, local)
}

fn neighbours_in(table: &str, local: Ipv4Addr) -> Vec<Ipv4Addr> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| match line.split_whitespace().collect::<Vec<_>>()[..] {
            [address, _, flags, ..] if flags != "0x0" => address.parse().ok(),
            _ => None,
        })
        .filter(|address| *address != local)
        .collect()
}

const SSDP_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;
const M_SEARCH: &[u8] =
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n";

/// UPnP devices (TVs, routers, media players, NAS boxes...) answer an SSDP search with the
/// address of a description of themselves, which gives their make, model and name
fn ssdp(local: Ipv4Addr, start: Instant, duration: Duration, cancel: &Cancel) -> HashMap<IpAddr, Announced> {
    let mut found = HashMap::new();
    let Ok(socket) = direct_socket(local) else { return found };
    let deadline = start + duration;
    let mut sends = [Duration::ZERO, duration / 4, duration * 5 / 8].into_iter().peekable();
    let mut asked = BTreeSet::new();
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut buffer = vec![0; 4096];
    std::thread::scope(|scope| {
        while !cancel.is_cancelled() {
            if sends.next_if(|at| start.elapsed() >= *at).is_some() {
                for to in std::iter::once(SSDP_GROUP).chain(neighbours(local)) {
                    let _ = socket.send_to(M_SEARCH, (to, SSDP_PORT));
                }
            }
            let next = sends.peek().map_or(deadline, |at| start + *at).min(deadline);
            match recv_from(&socket, &mut buffer, next, cancel) {
                Some((size, IpAddr::V4(source))) if source != local => {
                    let answer = String::from_utf8_lossy(&buffer[..size]);
                    let Some(location) = header(&answer, "location") else { continue };
                    // only descriptions on the device itself, once for each device
                    if description_target(&location).is_some_and(|(host, _, _)| host == source) && asked.insert(source) {
                        let sender = sender.clone();
                        scope.spawn(move || {
                            if let Some(announced) = describe(&location, deadline, cancel) {
                                let _ = sender.send((IpAddr::V4(source), announced));
                            }
                        });
                    }
                }
                _ if Instant::now() >= deadline => break,
                _ => {}
            }
        }
    });
    drop(sender);
    found.extend(receiver.try_iter());
    found
}

fn header(message: &str, name: &str) -> Option<String> {
    message.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

/// The address, port and path of "http://192.168.0.5:49152/description.xml"
fn description_target(location: &str) -> Option<(Ipv4Addr, u16, String)> {
    let rest = location.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = authority.split_once(':').unwrap_or((authority, "80"));
    Some((host.parse().ok()?, port.parse().ok()?, format!("/{path}")))
}

/// Where devices keep their UPnP descriptions, for networks where SSDP searches go unanswered:
/// Sonos, Roku and Chromecast
pub const DESCRIPTIONS: &[(u16, &str)] = &[(1400, "/xml/device_description.xml"), (8060, "/"), (8008, "/ssdp/device-desc.xml")];

/// Fetches and reads the description of a UPnP device
pub fn describe(location: &str, deadline: Instant, cancel: &Cancel) -> Option<Announced> {
    use std::io::{Read, Write};
    let (host, port, path) = description_target(location)?;
    // a little more time than the search itself, for devices that answered late
    let deadline = deadline + Duration::from_millis(500);
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let super::Connect::Open(mut stream) = super::connect(SocketAddr::from((host, port)), remaining(), cancel) else {
        return None;
    };
    stream.set_nonblocking(false).ok()?;
    stream.set_write_timeout(Some(remaining().max(Duration::from_millis(1)))).ok()?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\nUser-Agent: aetherscan\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut body = Vec::new();
    let mut chunk = [0; 8192];
    while body.len() < 256 * 1024 && !cancel.is_cancelled() {
        stream.set_read_timeout(Some(remaining().max(Duration::from_millis(1)))).ok()?;
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(size) => body.extend_from_slice(&chunk[..size]),
        }
    }
    parse_description(&String::from_utf8_lossy(&http_body(&body)?))
}

/// The body of an HTTP response, put together if it came in chunks
fn http_body(response: &[u8]) -> Option<Vec<u8>> {
    let end = response.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = String::from_utf8_lossy(&response[..end]);
    let body = &response[end + 4..];
    if !header(&headers, "transfer-encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked")) {
        return Some(body.to_vec());
    }
    let mut whole = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        // what arrived of a last chunk that was cut off is kept
        if size == 0 || rest.is_empty() {
            return Some(whole);
        }
        whole.extend_from_slice(&rest[..size.min(rest.len())]);
        rest = rest.get(size + 2..).unwrap_or_default();
    }
}

fn parse_description(xml: &str) -> Option<Announced> {
    let tag = |name: &str| -> Option<String> {
        let start = xml.find(&format!("<{name}>"))? + name.len() + 2;
        let end = start + xml[start..].find('<')?;
        let text = xml[start..end].replace("&amp;", "&").replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">");
        Some(text.trim().to_string()).filter(|t| !t.is_empty())
    };
    let maker = tag("manufacturer");
    let model = tag("modelName").or_else(|| tag("modelDescription"));
    let model = match (maker, model) {
        // "Samsung Electronics" and "Samsung TV" make "Samsung TV"
        (Some(maker), Some(model)) if model.to_lowercase().starts_with(&short_maker(&maker).split_whitespace().next()?.to_lowercase()) => {
            Some(model)
        }
        (Some(maker), Some(model)) => Some(format!("{} {model}", short_maker(&maker))),
        (maker, model) => model.or(maker),
    };
    let mut announced = Announced { model: model.map(|m| format!("4{m}")), ..Default::default() };
    if let Some(name) = tag("friendlyName").filter(|n| is_readable(n)) {
        announced.names.insert(name);
    }
    (announced != Announced::default()).then_some(announced)
}

/// "Sonos, Inc." is called "Sonos"
pub fn short_maker(maker: &str) -> &str {
    let mut short = maker.trim();
    for ending in [", Inc.", " Inc.", ", Inc", " Inc", " Ltd", " Limited", " BV", " B.V.", " LLC", " Trading Ltd", " Corporation", " Corp.", " Co., Ltd.", " Co.,Ltd.", " Ltd.", " GmbH", " Electronics", " AG"] {
        short = short.strip_suffix(ending).unwrap_or(short);
    }
    short.trim_end_matches(',')
}

/// A socket on a port of its own, for queries that are answered directly
fn direct_socket(local: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((local, 0)).into())?;
    socket.set_multicast_if_v4(&local)?;
    socket.set_multicast_loop_v4(false)?;
    Ok(socket.into())
}

fn recv_from(socket: &UdpSocket, buffer: &mut [u8], deadline: Instant, cancel: &Cancel) -> Option<(usize, IpAddr)> {
    use std::os::fd::AsFd;
    if !super::wait(socket.as_fd(), nix::poll::PollFlags::POLLIN, deadline, cancel).ok()? {
        return None;
    }
    let (size, from) = socket.recv_from(buffer).ok()?;
    Some((size, from.ip()))
}

fn query<'a>(names: impl Iterator<Item = &'a str>) -> Vec<u8> {
    let names: Vec<&str> = names.collect();
    let mut message = vec![0, 0, 0, 0, 0, names.len() as u8, 0, 0, 0, 0, 0, 0];
    for name in names {
        for label in name.split('.').chain(["local"]) {
            message.push(label.len() as u8);
            message.extend(label.as_bytes());
        }
        // end of the name, PTR, IN
        message.extend([0, 0, 12, 0, 1]);
    }
    message
}

/// Decodes a possibly compressed name into its labels, along with the position after it
fn labels(message: &[u8], start: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let (mut pos, mut end) = (start, None);
    // the number of steps is limited, because pointers can form a loop
    for _ in 0..128 {
        let length = usize::from(*message.get(pos)?);
        match length {
            0 => return Some((labels, end.unwrap_or(pos + 1))),
            1..=63 => {
                labels.push(message.get(pos + 1..pos + 1 + length)?.to_vec());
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

/// Takes what the responder at the source address says about itself
fn parse_response(message: &[u8], source: IpAddr, found: &mut HashMap<IpAddr, Announced>) -> Option<()> {
    const A: u16 = 1;
    const PTR: u16 = 12;
    const TXT: u16 = 16;
    let u16_at = |pos: usize| Some(u16::from_be_bytes(message.get(pos..pos + 2)?.try_into().ok()?));
    // only responses
    if message.get(2)? & 0x80 == 0 {
        return None;
    }
    let questions = u16_at(4)?;
    let records = u32::from(u16_at(6)?) + u32::from(u16_at(8)?) + u32::from(u16_at(10)?);
    let mut pos = 12;
    for _ in 0..questions {
        pos = labels(message, pos)?.1 + 4;
    }
    let announced = found.entry(source).or_default();
    for _ in 0..records {
        let (name, after) = labels(message, pos)?;
        let (kind, length) = (u16_at(after)?, usize::from(u16_at(after + 8)?));
        let data = after + 10;
        let content = message.get(data..data + length)?;
        match kind {
            // an address of the source itself, so that the name is its own
            A if content == source_octets(source) => {
                let host: Vec<&[u8]> = name.iter().map(Vec::as_slice).collect();
                if host.last() == Some(&&b"local"[..]) {
                    announced.hostname = clean(&host.join(&b'.'));
                }
            }
            PTR => {
                // e.g. "Living Room" . "_sonos" . "_tcp" . "local"
                let (instance, _) = labels(message, data)?;
                if let [first, service, protocol, ..] = &instance[..] {
                    let service = format!("{}.{}", String::from_utf8_lossy(service), String::from_utf8_lossy(protocol));
                    if let Some((_, kind)) = SERVICES.iter().find(|(s, _)| *s == service) {
                        if !kind.is_empty() {
                            announced.kinds.insert(kind);
                        }
                        if let Some(name) = clean(first).filter(|n| is_readable(n)) {
                            announced.names.insert(name);
                        }
                    }
                }
            }
            // Chromecasts name themselves only in the text record, and many devices give their model there
            TXT => {
                let mut at = 0;
                while let Some(&size) = content.get(at) {
                    let Some(entry) = content.get(at + 1..at + 1 + usize::from(size)) else { break };
                    if let Some(name) = entry.strip_prefix(b"fn=").and_then(clean) {
                        announced.names.insert(name);
                    }
                    if let Some(version) = entry.strip_prefix(b"osxvers=").and_then(clean) {
                        announced.darwin = version.parse().ok().or(announced.darwin);
                    }
                    let model = MODEL_KEYS.iter().find_map(|(key, rank)| {
                        let value = entry.strip_prefix(key.as_bytes()).and_then(clean)?;
                        Some((*rank, model_name(key, &value)?))
                    });
                    if let Some((rank, model)) = model {
                        announced.model = better_model(announced.model.take(), Some(format!("{rank}{model}")));
                    }
                    at += 1 + usize::from(size);
                }
            }
            _ => {}
        }
        pos = data + length;
    }
    Some(())
}

/// Keys of text records that give the model, best first. Models carry their rank as a first
/// character while the answers are gathered, so that the best is kept.
const MODEL_KEYS: &[(&str, char)] = &[
    // Chromecast and Google devices: "Google Nest Hub"
    ("md=", '1'),
    // printers: "HP Color LaserJet M552"
    ("ty=", '1'),
    ("usb_MDL=", '2'),
    ("product=", '2'),
    // Apple devices: "MacBookPro18,2", and others that copy them
    ("model=", '3'),
    ("am=", '3'),
    // UPnP, added by the SSDP discovery
    ("upnp=", '4'),
];

fn better_model(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if b < a { b } else { a }),
        (a, b) => a.or(b),
    }
}

/// The model without its rank
pub fn model_text(model: &str) -> &str {
    model.get(1..).unwrap_or_default()
}

fn model_name(key: &str, value: &str) -> Option<String> {
    let value = value.trim().trim_matches(|c| c == '(' || c == ')').trim();
    // AirPlay uses "md=0,1,2" for the kinds of metadata
    if value.is_empty() || value.len() > 80 || value.chars().all(|c| c.is_ascii_digit() || c == ',') {
        return None;
    }
    if key == "model=" || key == "am=" {
        if let Some(apple) = apple_model(value) {
            return Some(format!("{apple} ({value})"));
        }
        // identifiers of only a few characters say little on their own
        if value.len() < 4 {
            return None;
        }
    }
    Some(value.to_string())
}

/// Apple's model identifiers, such as "MacBookPro18,2", as people know them
pub fn apple_model(identifier: &str) -> Option<&'static str> {
    const FAMILIES: &[(&str, &str)] = &[
        ("MacBookPro", "MacBook Pro"),
        ("MacBookAir", "MacBook Air"),
        ("MacBook", "MacBook"),
        ("Macmini", "Mac mini"),
        ("MacPro", "Mac Pro"),
        ("iMacPro", "iMac Pro"),
        ("iMac", "iMac"),
        ("AppleTV", "Apple TV"),
        ("AudioAccessory1", "HomePod"),
        ("AudioAccessory5", "HomePod mini"),
        ("AudioAccessory6", "HomePod"),
        ("AudioAccessory", "HomePod"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("iPod", "iPod touch"),
        ("Watch", "Apple Watch"),
        ("RealityDevice", "Apple Vision Pro"),
        ("AirPort", "AirPort base station"),
        // the newest Macs are called "Mac15,6" and so on
        ("Mac", "Mac"),
    ];
    let (_, name) = FAMILIES.iter().find(|(prefix, _)| {
        identifier
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()) || prefix.ends_with(|c: char| c.is_ascii_digit()))
    })?;
    Some(name)
}

fn source_octets(source: IpAddr) -> Vec<u8> {
    match source {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// Some devices name their services with identifiers, which are of no use to people
fn is_readable(name: &str) -> bool {
    let hex = name.chars().filter(char::is_ascii_hexdigit).count();
    !name.contains(':') && name.len() < 64 && hex * 2 < name.len().max(12)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(parts: &[&str]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for part in parts {
            bytes.push(part.len() as u8);
            bytes.extend(part.as_bytes());
        }
        bytes.push(0);
        bytes
    }

    fn record(owner: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
        let mut bytes = owner.to_vec();
        bytes.extend(kind.to_be_bytes());
        bytes.extend([0x80, 1, 0, 0, 0, 120]);
        bytes.extend((data.len() as u16).to_be_bytes());
        bytes.extend(data);
        bytes
    }

    #[test]
    fn parses_announcements() {
        let source: IpAddr = "192.168.0.140".parse().unwrap();
        let mut message = vec![0, 0, 0x84, 0, 0, 0, 0, 4, 0, 0, 0, 1];
        let service = name(&["_ipp", "_tcp", "local"]);
        message.extend(record(&service, 12, &name(&["Office LaserJet", "_ipp", "_tcp", "local"])));
        message.extend(record(&service, 12, &name(&["Unknown", "_weird", "_tcp", "local"])));
        let cast = name(&["_googlecast", "_tcp", "local"]);
        message.extend(record(&cast, 12, &name(&["Chromecast-2f8a9c1d7e6b5a4c3d2e1f0a", "_googlecast", "_tcp", "local"])));
        message.extend(record(&cast, 16, b"\x05id=12\x0dfn=Kitchen TV"));
        // the name of the printer, through a compression pointer to "_ipp._tcp.local"
        message.extend(record(&name(&["printer", "local"]), 1, &[192, 168, 0, 140]));
        let mut found = HashMap::new();
        parse_response(&message, source, &mut found).unwrap();
        let announced = &found[&source];
        assert_eq!(announced.hostname.as_deref(), Some("printer.local"));
        assert_eq!(announced.names, BTreeSet::from(["Kitchen TV".to_string(), "Office LaserJet".into()]));
        assert_eq!(announced.kinds, BTreeSet::from(["Chromecast", "Printer"]));
        assert_eq!(announced.services().unwrap(), "Chromecast, Printer");
        assert_eq!(announced.identity(None).unwrap(), "Kitchen TV");
        assert_eq!(announced.identity(Some("Chromecast Ultra")).unwrap(), "Chromecast Ultra – Kitchen TV");
        assert_eq!(identity(Some("HP Color LaserJet M552"), Some("HP Color LaserJet M552 [1A2B3C]")).unwrap(), "HP Color LaserJet M552");
        let airplay = Announced { names: ["0A1B2C3D4E5F@Alex’s MacBook".into(), "Alex’s MacBook".into()].into(), ..Default::default() };
        assert_eq!(airplay.name(), Some("Alex’s MacBook"));
        // truncated messages are not trusted
        assert!(parse_response(&message[..message.len() - 3], source, &mut HashMap::new()).is_none());
        assert!(parse_response(&message[..5], source, &mut HashMap::new()).is_none());
    }

    #[test]
    fn readable_names() {
        assert!(is_readable("Living Room"));
        assert!(is_readable("HP Color LaserJet M552 [1A2B3C]"));
        assert!(!is_readable("amzn.dmgr:AAA8DC272AD1B947BA24483C8D5B8A0E:IWtzu2uork:356373"));
        assert!(!is_readable("sonos000E58AB3F24"));
        assert!(!is_readable("Chromecast-2f8a9c1d7e6b5a4c3d2e1f0a"));
    }

    #[test]
    fn sweeps_only_the_local_network() {
        let interface = Interface {
            name: "eth0".into(),
            index: 2,
            address: "192.168.0.173".parse().unwrap(),
            prefix: 24,
            broadcast: None,
            mac: None,
        };
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let all = sweepable(ip("192.168.0.0"), ip("192.168.0.255"), &interface).unwrap();
        assert_eq!((all.len(), all[0], all[253]), (254, ip("192.168.0.1"), ip("192.168.0.254")));
        assert_eq!(sweepable(ip("192.168.0.20"), ip("192.168.0.10"), &interface).unwrap().len(), 11);
        assert_eq!(sweepable(ip("10.0.0.1"), ip("10.0.0.9"), &interface), None);
        assert_eq!(sweepable(ip("192.168.0.250"), ip("192.168.1.9"), &interface).unwrap().len(), 5);
    }
}

#[cfg(test)]
mod neighbour_tests {
    use super::*;
    #[test]
    fn neighbours_are_complete_entries() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device\n\
            192.168.0.1      0x1         0x2         02:00:5e:10:00:01     *        wlp2s0\n\
            192.168.0.9      0x1         0x0         00:00:00:00:00:00     *        wlp2s0\n";
        let local = "192.168.0.5".parse().unwrap();
        assert_eq!(super::neighbours_in(table, local), ["192.168.0.1".parse::<std::net::Ipv4Addr>().unwrap()]);
    }

    #[test]
    fn models() {
        assert_eq!(apple_model("MacBookPro18,2"), Some("MacBook Pro"));
        assert_eq!(apple_model("Mac15,6"), Some("Mac"));
        assert_eq!(apple_model("AudioAccessory5,1"), Some("HomePod mini"));
        assert_eq!(apple_model("AppleTV11,1"), Some("Apple TV"));
        assert_eq!(apple_model("MacintoshHD"), None);
        assert_eq!(model_name("model=", "MacBookPro18,2").as_deref(), Some("MacBook Pro (MacBookPro18,2)"));
        assert_eq!(model_name("ty=", "HP Color LaserJet M552").as_deref(), Some("HP Color LaserJet M552"));
        assert_eq!(model_name("product=", "(HP Color LaserJet M552)").as_deref(), Some("HP Color LaserJet M552"));
        assert_eq!(model_name("model=", "J1"), None);
        assert_eq!(model_name("md=", "0,1,2"), None);
        // the best kind of announcement is kept, whatever comes first
        let mut a = Announced { model: Some("3MacBook Pro".into()), ..Default::default() };
        a.merge(Announced { model: Some("4Apple UPnP".into()), ..Default::default() });
        assert_eq!(a.model.as_deref().map(model_text), Some("MacBook Pro"));
        a.merge(Announced { model: Some("1Google Nest Hub".into()), ..Default::default() });
        assert_eq!(a.model.as_deref().map(model_text), Some("Google Nest Hub"));
    }

    #[test]
    fn upnp_descriptions() {
        let xml = "<root><device><friendlyName>Living Room TV</friendlyName><manufacturer>Samsung Electronics</manufacturer>\
            <modelName>UE55TU8000</modelName></device></root>";
        let announced = parse_description(xml).unwrap();
        assert_eq!(announced.model.as_deref().map(model_text), Some("Samsung UE55TU8000"));
        assert!(announced.names.contains("Living Room TV"));
        let sonos = "<manufacturer>Sonos, Inc.</manufacturer><modelName>Sonos One</modelName>";
        assert_eq!(parse_description(sonos).unwrap().model.as_deref().map(model_text), Some("Sonos One"));
        assert!(parse_description("<root/>").is_none());
        assert_eq!(description_target("http://192.168.0.5:49152/desc.xml"), Some(("192.168.0.5".parse().unwrap(), 49152, "/desc.xml".into())));
        assert_eq!(description_target("http://192.168.0.5"), Some(("192.168.0.5".parse().unwrap(), 80, "/".into())));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nSonos\r\nc\r\n Connect:Amp\r\n0\r\n\r\n";
        assert_eq!(http_body(chunked).unwrap(), b"Sonos Connect:Amp");
        assert_eq!(http_body(b"HTTP/1.0 200 OK\r\n\r\nplain").unwrap(), b"plain");
        assert_eq!(header("HTTP/1.1 200 OK\r\nLOCATION: http://a/b\r\n", "location").as_deref(), Some("http://a/b"));
    }
}
