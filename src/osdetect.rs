//! Guessing the operating system of a host without special privileges: from how its TCP stack
//! behaves, the TTL of its replies, what its services say, what it announces and which ports it has open.

use std::collections::BTreeSet;
use std::net::TcpStream;

use crate::labels::label;

/// What the TCP stack of the host chose for a connection, as the kernel recorded it
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpTraits {
    pub timestamps: bool,
    pub sack: bool,
    /// The window scale, if the host offered one
    pub window_scale: Option<u8>,
    pub mss: u32,
}

/// Reads the traits of an established connection
pub fn tcp_traits(stream: &TcpStream) -> Option<TcpTraits> {
    use std::os::fd::AsRawFd;
    const TIMESTAMPS: u8 = 1;
    const SACK: u8 = 2;
    const WSCALE: u8 = 4;
    // struct tcp_info: u8 state, ca_state, retransmits, probes, backoff, options,
    // snd_wscale:4 | rcv_wscale:4, flags; then u32 rto, ato, snd_mss, ...
    let mut info = [0u8; 104];
    let mut size = info.len() as libc::socklen_t;
    // SAFETY: the buffer is as large as the size given, which the kernel does not write past
    let result = unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, info.as_mut_ptr().cast(), &mut size)
    };
    if result != 0 || size < 24 {
        return None;
    }
    let options = info[5];
    Some(TcpTraits {
        timestamps: options & TIMESTAMPS != 0,
        sack: options & SACK != 0,
        window_scale: (options & WSCALE != 0).then_some(info[6] & 0x0f),
        mss: u32::from_ne_bytes(info[16..20].try_into().ok()?),
    })
}

/// Everything known about a host that says something about its system
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    pub ttl: Option<u8>,
    pub tcp: Option<TcpTraits>,
    /// What services said about themselves: SSH greetings, web servers...
    pub banners: Vec<String>,
    pub open_ports: BTreeSet<u16>,
    /// The Apple model identifier or other model it announces
    pub model: Option<String>,
    /// The Darwin version a Mac announces
    pub darwin: Option<u32>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guess {
    pub system: String,
    /// What the guess is based on
    pub basis: Vec<&'static str>,
}

impl Guess {
    pub fn describe(&self) -> String {
        format!("{} ({})", self.system, self.basis.iter().map(|b| label(b)).collect::<Vec<_>>().join(", "))
    }
}

/// The system, as exactly as the evidence allows
pub fn guess(evidence: &Evidence) -> Option<Guess> {
    let family = family(evidence);
    let specific = from_banners(evidence)
        .map(|s| (s, "os.basis.banner"))
        .or_else(|| from_announcement(evidence).map(|s| (s, "os.basis.announced")))
        .or_else(|| from_ports(&evidence.open_ports).map(|s| (s.to_string(), "os.basis.ports")))
        .or_else(|| from_hostname(evidence).map(|s| (s.to_string(), "os.basis.hostname")))
        .or_else(|| from_vendor(evidence).map(|s| (s.to_string(), "os.basis.vendor")));
    let mut basis = Vec::new();
    let system = match (specific, family) {
        (Some((system, why)), family) => {
            basis.push(why);
            basis.extend(family.map(|(_, why)| why).into_iter().flatten());
            system
        }
        (None, Some((family, why))) => {
            basis.extend(why);
            label(family).to_string()
        }
        (None, None) => return None,
    };
    basis.dedup();
    Some(Guess { system, basis })
}

/// The family of the system, from its TCP stack and TTL
fn family(evidence: &Evidence) -> Option<(&'static str, Vec<&'static str>)> {
    // embedded systems often start at 128 as well
    let from_ttl = evidence.ttl.map(|ttl| match ttl {
        0..=64 => "os.family.unix",
        65..=128 => "os.family.windowsOrEmbedded",
        _ => "os.family.network",
    });
    let apple = evidence.vendor.as_deref().is_some_and(|v| v.starts_with("Apple"));
    let from_tcp = evidence.tcp.and_then(|tcp| match (tcp.timestamps, tcp.window_scale) {
        (false, Some(8)) => Some("os.family.windows"),
        (true, Some(7..=14)) => Some("os.family.linux"),
        // Linux with little memory does the same, so only with other signs of Apple
        (true, Some(5 | 6)) if apple => Some("os.family.apple"),
        (_, None) => Some("os.family.embedded"),
        _ => None,
    });
    match (from_tcp, from_ttl) {
        // the TCP stack says more, unless it contradicts the TTL
        (Some("os.family.windows"), Some("os.family.windowsOrEmbedded")) => {
            Some(("os.family.windows", vec!["os.basis.tcp", "os.basis.ttl"]))
        }
        (Some("os.family.embedded"), Some("os.family.windowsOrEmbedded")) => {
            Some(("os.family.embedded", vec!["os.basis.tcp", "os.basis.ttl"]))
        }
        (Some(tcp), Some("os.family.unix")) if tcp != "os.family.windows" => Some((tcp, vec!["os.basis.tcp", "os.basis.ttl"])),
        (Some(tcp), None) => Some((tcp, vec!["os.basis.tcp"])),
        (_, Some(ttl)) => Some((ttl, vec!["os.basis.ttl"])),
        (None, None) => None,
    }
}

/// Systems that services name, such as "OpenSSH_9.2p1 Debian-2+deb12u3"
fn from_banners(evidence: &Evidence) -> Option<String> {
    for banner in &evidence.banners {
        let lower = banner.to_lowercase();
        if lower.contains("debian") {
            // "+deb12u3" gives the release
            let release = lower.match_indices("deb").find_map(|(at, _)| {
                let digits: String = lower[at + 3..].chars().take_while(char::is_ascii_digit).collect();
                (!digits.is_empty()).then_some(digits)
            });
            return Some(release.map_or("Debian".into(), |r| format!("Debian {r}")));
        }
        let named = [
            ("raspbian", "Raspberry Pi OS"),
            ("ubuntu", "Ubuntu"),
            ("debian", "Debian"),
            ("fedora", "Fedora"),
            ("red hat", "Red Hat Enterprise Linux"),
            ("centos", "CentOS"),
            ("freebsd", "FreeBSD"),
            ("openbsd", "OpenBSD"),
            ("netbsd", "NetBSD"),
            ("synology", "Synology DSM"),
            ("qnap", "QNAP QTS"),
            ("openwrt", "OpenWrt"),
            ("mikrotik", "MikroTik RouterOS"),
            ("routeros", "MikroTik RouterOS"),
            ("microsoft-iis", "Windows Server"),
            ("microsoft-httpapi", "Windows"),
            ("win64", "Windows"),
            ("win32", "Windows"),
            ("dropbear", "Embedded Linux"),
            // web servers of device firmware
            ("emweb", "Embedded system"),
            ("goahead", "Embedded system"),
            ("lwip", "Embedded system"),
            ("boa/", "Embedded system"),
            ("thttpd", "Embedded system"),
            ("mini_httpd", "Embedded system"),
            ("micro_httpd", "Embedded system"),
        ];
        if let Some((_, system)) = named.iter().find(|(word, _)| lower.contains(word)) {
            return Some(system.to_string());
        }
    }
    None
}

/// Systems that devices announce: the models of Apple devices and the Darwin version of Macs
fn from_announcement(evidence: &Evidence) -> Option<String> {
    let model = evidence.model.as_deref().unwrap_or_default();
    let apple = [
        ("Mac", "macOS"),
        ("iMac", "macOS"),
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("iPod", "iOS"),
        ("AppleTV", "tvOS"),
        ("AudioAccessory", "HomePod software"),
        ("Watch", "watchOS"),
        ("RealityDevice", "visionOS"),
    ];
    // the identifier, as in "MacBook Pro (MacBookPro18,2)"
    let identifier = model.rsplit_once('(').map_or(model, |(_, id)| id.trim_end_matches(')'));
    let system = apple.iter().find(|(prefix, _)| identifier.starts_with(prefix)).map(|(_, system)| *system);
    if system == Some("macOS") || (system.is_none() && evidence.darwin.is_some()) {
        return Some(match evidence.darwin.and_then(macos_version) {
            Some(version) => format!("macOS {version}"),
            None => "macOS".into(),
        });
    }
    if let Some(system) = system {
        return Some(system.into());
    }
    if evidence.hostname.as_deref().is_some_and(|h| h.starts_with("fuchsia-")) {
        return Some("Fuchsia".into());
    }
    if model.starts_with("Google") || model.contains("Chromecast") {
        return Some("Google Cast".into());
    }
    if model.starts_with("Sonos") {
        return Some("Sonos (Linux)".into());
    }
    None
}

/// Names that devices are given by their systems, or by their owners after them
fn from_hostname(evidence: &Evidence) -> Option<&'static str> {
    let hostname = evidence.hostname.as_deref()?.to_lowercase();
    const NAMES: &[(&str, &str)] = &[
        ("fuchsia-", "Fuchsia"),
        ("iphone", "iOS"),
        ("ipad", "iPadOS"),
        ("macbook", "macOS"),
        ("imac", "macOS"),
        ("-mbp", "macOS"),
        ("mbp-", "macOS"),
        ("android", "Android"),
        ("galaxy", "Android"),
        ("pixel", "Android"),
        ("oppo", "Android"),
        ("oneplus", "Android"),
        ("xiaomi", "Android"),
        ("redmi", "Android"),
        ("oculus", "Android (Meta Quest)"),
        ("desktop-", "Windows"),
        ("laptop-", "Windows"),
        ("espressif", "ESP32 / ESP8266 firmware"),
        ("esp32", "ESP32 firmware"),
        ("esp-", "ESP32 / ESP8266 firmware"),
        ("raspberrypi", "Raspberry Pi OS"),
        ("ubuntu", "Ubuntu"),
    ];
    NAMES.iter().find(|(word, _)| hostname.contains(word)).map(|(_, system)| *system)
}

/// Makers that use one system for all they make
fn from_vendor(evidence: &Evidence) -> Option<&'static str> {
    let vendor = evidence.vendor.as_deref()?;
    const VENDORS: &[(&str, &str)] = &[
        ("Espressif", "ESP32 / ESP8266 firmware"),
        ("Apple", "macOS / iOS"),
        ("Raspberry Pi", "Linux (Raspberry Pi)"),
        ("Sonos", "Sonos (Linux)"),
        ("Ubiquiti", "Linux (UniFi)"),
        ("Synology", "Synology DSM"),
        ("QNAP", "QNAP QTS"),
        ("Roku", "Roku OS"),
    ];
    VENDORS.iter().find(|(name, _)| vendor.starts_with(name)).map(|(_, system)| *system)
}

/// The system of this computer, as it names itself
pub fn own_system() -> Option<String> {
    let release = std::fs::read_to_string("/etc/os-release").ok()?;
    release.lines().find_map(|line| Some(line.strip_prefix("PRETTY_NAME=")?.trim_matches('"').to_string()))
}

/// "macOS 15", from Darwin 24
pub fn macos_version(darwin: u32) -> Option<String> {
    match darwin {
        // Darwin 25 is macOS 26, as the versions follow the years since
        25.. => Some((darwin + 1).to_string()),
        20..=24 => Some((darwin - 9).to_string()),
        14..=19 => Some(format!("10.{}", darwin - 4)),
        _ => None,
    }
}

/// Systems that only open certain ports
fn from_ports(ports: &BTreeSet<u16>) -> Option<&'static str> {
    let has = |port| ports.contains(&port);
    if has(62078) {
        Some("iOS / iPadOS")
    } else if has(3389) || (has(135) && has(445)) {
        Some("Windows")
    } else if has(5555) {
        Some("Android")
    } else if has(548) {
        Some("macOS")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system(evidence: Evidence) -> Option<String> {
        guess(&evidence).map(|g| g.system)
    }

    #[test]
    fn from_the_stack() {
        let windows = TcpTraits { timestamps: false, sack: true, window_scale: Some(8), mss: 1460 };
        let linux = TcpTraits { timestamps: true, sack: true, window_scale: Some(7), mss: 1448 };
        let apple = TcpTraits { timestamps: true, sack: true, window_scale: Some(6), mss: 1448 };
        let windows_guess = guess(&Evidence { ttl: Some(128), tcp: Some(windows), ..Default::default() }).unwrap();
        assert_eq!(windows_guess.system, label("os.family.windows"));
        assert_eq!(windows_guess.basis, ["os.basis.tcp", "os.basis.ttl"]);
        assert_eq!(system(Evidence { ttl: Some(64), tcp: Some(linux), ..Default::default() }), Some(label("os.family.linux").into()));
        let from_apple = Evidence { ttl: Some(64), tcp: Some(apple), vendor: Some("Apple, Inc.".into()), ..Default::default() };
        assert_eq!(guess(&from_apple).unwrap().basis, ["os.basis.vendor", "os.basis.tcp", "os.basis.ttl"]);
        assert_eq!(system(from_apple).as_deref(), Some("macOS / iOS"));
        // small Linux devices set up connections as Apple's do
        assert_eq!(system(Evidence { ttl: Some(64), tcp: Some(apple), ..Default::default() }), Some(label("os.family.unix").into()));
        // embedded systems start at 128 too
        assert_eq!(system(Evidence { ttl: Some(128), ..Default::default() }), Some(label("os.family.windowsOrEmbedded").into()));
        let hostname = |h: &str| Evidence { hostname: Some(h.into()), ttl: Some(64), ..Default::default() };
        assert_eq!(system(hostname("Sams-iPhone.home")).as_deref(), Some("iOS"));
        assert_eq!(system(hostname("Oculus-Pacific-1234abc.home")).as_deref(), Some("Android (Meta Quest)"));
        let vendor = Evidence { vendor: Some("Espressif Inc.".into()), ..Default::default() };
        assert_eq!(guess(&vendor).unwrap().basis, ["os.basis.vendor"]);
        // TTL alone
        assert_eq!(system(Evidence { ttl: Some(255), ..Default::default() }), Some(label("os.family.network").into()));
        assert_eq!(system(Evidence::default()), None);
    }

    #[test]
    fn from_what_is_said() {
        let banner = |b: &str| Evidence { banners: vec![b.into()], ..Default::default() };
        assert_eq!(system(banner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")).as_deref(), Some("Debian 12"));
        assert_eq!(system(banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")).as_deref(), Some("Ubuntu"));
        assert_eq!(system(banner("Microsoft-IIS/10.0 (HTTP/1.1 200 OK)")).as_deref(), Some("Windows Server"));
        assert_eq!(system(banner("SSH-2.0-dropbear_2022.83")).as_deref(), Some("Embedded Linux"));
        assert_eq!(system(banner("SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4")).as_deref(), Some("Debian 13"));
        assert_eq!(system(banner("Virata-EmWeb/R6_2_1 (HTTP/1.1 301 Moved Permanently)")).as_deref(), Some("Embedded system"));
        let mac = Evidence { model: Some("MacBook Pro (MacBookPro18,2)".into()), darwin: Some(25), ..Default::default() };
        assert_eq!(system(mac).as_deref(), Some("macOS 26"));
        assert_eq!(system(Evidence { model: Some("Apple TV (AppleTV11,1)".into()), ..Default::default() }).as_deref(), Some("tvOS"));
        let nest = Evidence { hostname: Some("fuchsia-1a2b.local".into()), model: Some("Google Nest Hub".into()), ..Default::default() };
        assert_eq!(system(nest).as_deref(), Some("Fuchsia"));
        let iphone = Evidence { open_ports: [62078].into(), ttl: Some(64), ..Default::default() };
        assert_eq!(guess(&iphone).unwrap().basis, ["os.basis.ports", "os.basis.ttl"]);
        assert_eq!(macos_version(24).as_deref(), Some("15"));
        assert_eq!(macos_version(19).as_deref(), Some("10.15"));
    }

    #[test]
    fn reads_its_own_connections() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let traits = tcp_traits(&stream).unwrap();
        // Linux talking to itself
        assert!(traits.timestamps && traits.sack && traits.window_scale.is_some() && traits.mss > 0);
    }
}
