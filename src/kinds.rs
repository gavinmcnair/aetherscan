//! What sort of device a host is, inferred from what is already known of it.

use crate::labels::label;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    #[default]
    Unknown,
    Router,
    Switch,
    AccessPoint,
    Server,
    Storage,
    Computer,
    Laptop,
    Tablet,
    Phone,
    Watch,
    Tv,
    Speaker,
    Console,
    Printer,
    Camera,
    SmartHome,
}

impl Kind {
    pub fn label(self) -> &'static str {
        label(match self {
            Kind::Unknown => "kind.unknown",
            Kind::Router => "kind.router",
            Kind::Switch => "kind.switch",
            Kind::AccessPoint => "kind.accessPoint",
            Kind::Server => "kind.server",
            Kind::Storage => "kind.storage",
            Kind::Computer => "kind.computer",
            Kind::Laptop => "kind.laptop",
            Kind::Tablet => "kind.tablet",
            Kind::Phone => "kind.phone",
            Kind::Watch => "kind.watch",
            Kind::Tv => "kind.tv",
            Kind::Speaker => "kind.speaker",
            Kind::Console => "kind.console",
            Kind::Printer => "kind.printer",
            Kind::Camera => "kind.camera",
            Kind::SmartHome => "kind.smartHome",
        })
    }

    pub const ALL: [Kind; 17] = [
        Kind::Unknown, Kind::Router, Kind::Switch, Kind::AccessPoint, Kind::Server, Kind::Storage, Kind::Computer, Kind::Laptop,
        Kind::Tablet, Kind::Phone, Kind::Watch, Kind::Tv, Kind::Speaker, Kind::Console, Kind::Printer, Kind::Camera, Kind::SmartHome,
    ];

    pub fn from_key(key: &str) -> Kind {
        Kind::ALL.into_iter().find(|k| k.key() == key).unwrap_or_default()
    }

    /// The name in JSON files
    pub fn key(self) -> &'static str {
        match self {
            Kind::Unknown => "unknown",
            Kind::Router => "router",
            Kind::Switch => "switch",
            Kind::AccessPoint => "access_point",
            Kind::Server => "server",
            Kind::Storage => "storage",
            Kind::Computer => "computer",
            Kind::Laptop => "laptop",
            Kind::Tablet => "tablet",
            Kind::Phone => "phone",
            Kind::Watch => "watch",
            Kind::Tv => "tv",
            Kind::Speaker => "speaker",
            Kind::Console => "console",
            Kind::Printer => "printer",
            Kind::Camera => "camera",
            Kind::SmartHome => "smart_home",
        }
    }
}

/// Words that give the kind away, most telling first. A word matches at the start of a word of
/// the text, so "cam" is not found in "came".
const WORDS: &[(&str, Kind)] = &[
    // names that would otherwise match a more general word
    ("nintendo", Kind::Console),
    ("playstation", Kind::Console),
    ("xbox", Kind::Console),
    ("oculus", Kind::Console),
    ("quest", Kind::Console),
    ("steam deck", Kind::Console),
    ("apple tv", Kind::Tv),
    ("appletv", Kind::Tv),
    ("fire tv", Kind::Tv),
    ("nest hub", Kind::SmartHome),
    ("nest cam", Kind::Camera),
    ("homepod", Kind::Speaker),
    ("apple watch", Kind::Watch),
    ("watch", Kind::Watch),
    ("iphone", Kind::Phone),
    ("ipad", Kind::Tablet),
    ("macbook", Kind::Laptop),
    ("imac", Kind::Computer),
    ("mac mini", Kind::Computer),
    ("macmini", Kind::Computer),
    ("mac pro", Kind::Computer),
    ("mac studio", Kind::Computer),
    // Meraki access points run OpenWrt, which is otherwise a router
    ("meraki", Kind::AccessPoint),
    // network
    ("router", Kind::Router),
    ("gateway", Kind::Router),
    ("fritz", Kind::Router),
    ("openwrt", Kind::Router),
    ("edgerouter", Kind::Router),
    ("udm", Kind::Router),
    ("usg", Kind::Router),
    ("zyxel", Kind::Router),
    ("draytek", Kind::Router),
    ("mikrotik", Kind::Router),
    ("pfsense", Kind::Router),
    ("opnsense", Kind::Router),
    ("usw", Kind::Switch),
    ("switch", Kind::Switch),
    ("uap", Kind::AccessPoint),
    ("u6", Kind::AccessPoint),
    ("u7", Kind::AccessPoint),
    ("access point", Kind::AccessPoint),
    ("eero", Kind::AccessPoint),
    ("deco", Kind::AccessPoint),
    ("orbi", Kind::AccessPoint),
    ("velop", Kind::AccessPoint),
    ("extender", Kind::AccessPoint),
    ("repeater", Kind::AccessPoint),
    // storage and servers
    ("synology", Kind::Storage),
    ("diskstation", Kind::Storage),
    ("qnap", Kind::Storage),
    ("truenas", Kind::Storage),
    ("nas", Kind::Storage),
    ("time capsule", Kind::Storage),
    ("server", Kind::Server),
    ("proxmox", Kind::Server),
    ("esxi", Kind::Server),
    ("raspberry", Kind::Server),
    // printers and cameras
    ("printer", Kind::Printer),
    ("laserjet", Kind::Printer),
    ("officejet", Kind::Printer),
    ("deskjet", Kind::Printer),
    ("pixma", Kind::Printer),
    ("ecotank", Kind::Printer),
    ("scanner", Kind::Printer),
    ("camera", Kind::Camera),
    ("cam", Kind::Camera),
    ("doorbell", Kind::Camera),
    ("ring", Kind::Camera),
    ("hikvision", Kind::Camera),
    ("foscam", Kind::Camera),
    ("myfoscam", Kind::Camera),
    ("myfoscam", Kind::Camera),
    ("dahua", Kind::Camera),
    ("reolink", Kind::Camera),
    ("axis", Kind::Camera),
    ("wyze", Kind::Camera),
    ("arlo", Kind::Camera),
    // media
    ("sonos", Kind::Speaker),
    ("speaker", Kind::Speaker),
    ("echo", Kind::Speaker),
    ("bose", Kind::Speaker),
    ("soundbar", Kind::Speaker),
    ("receiver", Kind::Speaker),
    ("denon", Kind::Speaker),
    ("yamaha", Kind::Speaker),
    ("tv", Kind::Tv),
    ("television", Kind::Tv),
    ("roku", Kind::Tv),
    ("chromecast", Kind::Tv),
    ("bravia", Kind::Tv),
    ("shield", Kind::Tv),
    ("webos", Kind::Tv),
    ("tizen", Kind::Tv),
    ("vizio", Kind::Tv),
    // phones and computers
    ("android", Kind::Phone),
    ("pixel", Kind::Phone),
    ("galaxy", Kind::Phone),
    ("phone", Kind::Phone),
    ("tablet", Kind::Tablet),
    ("pad", Kind::Tablet),
    // makers that mostly make phones, by the names they give them
    ("oppo", Kind::Phone),
    ("oneplus", Kind::Phone),
    ("xiaomi", Kind::Phone),
    ("redmi", Kind::Phone),
    ("huawei", Kind::Phone),
    ("realme", Kind::Phone),
    ("motorola", Kind::Phone),
    ("kindle", Kind::Tablet),
    ("laptop", Kind::Laptop),
    ("notebook", Kind::Laptop),
    ("thinkpad", Kind::Laptop),
    ("xps", Kind::Laptop),
    ("surface", Kind::Laptop),
    ("desktop", Kind::Computer),
    ("workstation", Kind::Computer),
    ("windows", Kind::Computer),
    ("pc", Kind::Computer),
    // smart home
    ("hue", Kind::SmartHome),
    ("bsb002", Kind::SmartHome),
    ("homekit", Kind::SmartHome),
    ("thread", Kind::SmartHome),
    ("matter", Kind::SmartHome),
    ("zigbee", Kind::SmartHome),
    ("shelly", Kind::SmartHome),
    ("tasmota", Kind::SmartHome),
    ("esphome", Kind::SmartHome),
    ("espressif", Kind::SmartHome),
    ("tuya", Kind::SmartHome),
    ("thermostat", Kind::SmartHome),
    ("nest", Kind::SmartHome),
    ("resideo", Kind::SmartHome),
    ("honeywell", Kind::SmartHome),
    ("gigaset", Kind::SmartHome),
    ("myenergi", Kind::SmartHome),
    ("tado", Kind::SmartHome),
    ("ecobee", Kind::SmartHome),
    ("plug", Kind::SmartHome),
    ("bulb", Kind::SmartHome),
    ("bridge", Kind::SmartHome),
    ("hub", Kind::SmartHome),
    // what the computer announces of itself; "linux" says nothing, as most devices run it
    ("computer", Kind::Computer),
    // a Mac named after itself ("Mac.home"); the more exact names above come first
    ("mac", Kind::Computer),
];

/// Infers the kind from everything that has been said about the host (model, services,
/// hostname, vendor, operating system), and its open ports
pub fn infer(text: &str, ports: &[u16]) -> Kind {
    let text = text.to_lowercase();
    // the start of each word, where a word can be found
    let starts: Vec<usize> = text
        .char_indices()
        .filter(|(i, c)| c.is_alphanumeric() && (*i == 0 || !text[..*i].chars().next_back().is_some_and(char::is_alphanumeric)))
        .map(|(i, _)| i)
        .collect();
    let found = WORDS.iter().find(|(word, _)| {
        starts.iter().any(|&start| {
            text[start..].starts_with(word)
                // and the word ends there, unless it is a prefix that names a family ("usw-flex")
                && text[start + word.len()..].chars().next().is_none_or(|c| !c.is_alphabetic() || word.len() > 5)
        })
    });
    if let Some((_, kind)) = found {
        return *kind;
    }
    from_ports(ports)
}

fn from_ports(ports: &[u16]) -> Kind {
    let has = |p: u16| ports.contains(&p);
    if has(9100) || has(631) || has(515) {
        Kind::Printer
    } else if has(554) {
        Kind::Camera
    } else if has(8008) || has(8009) {
        // the ports of Google Cast
        Kind::Tv
    } else if has(3389) || (has(445) && has(135)) {
        Kind::Computer
    } else if has(53) && (has(80) || has(443)) {
        Kind::Router
    } else if has(22) || has(2049) {
        Kind::Server
    } else {
        Kind::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_from_what_is_said() {
        assert_eq!(infer("HP Color LaserJet M552 Printer, Web", &[80]), Kind::Printer);
        assert_eq!(infer("Apple MacBook Pro (MacBookPro18,2) AirPlay", &[]), Kind::Laptop);
        assert_eq!(infer("Sonos Connect:Amp", &[]), Kind::Speaker);
        assert_eq!(infer("Google Nest Hub – Family room display Chromecast, Thread", &[]), Kind::SmartHome);
        assert_eq!(infer("BSB002 – Philips Hue HomeKit, Hue", &[80, 443]), Kind::SmartHome);
        assert_eq!(infer("USW_MINI.home Ubiquiti", &[]), Kind::Switch);
        assert_eq!(infer("Sams-iPhone.home Apple", &[]), Kind::Phone);
        assert_eq!(infer("Oculus-Pacific Oculus VR", &[]), Kind::Console);
        assert_eq!(infer("Nintendo Switch", &[]), Kind::Console);
        assert_eq!(infer("Zyxel", &[80, 443]), Kind::Router);
        assert_eq!(infer("Ring", &[]), Kind::Camera);
        assert_eq!(infer("Raspberry Pi", &[]), Kind::Server);
        // certificates and banners
        assert_eq!(infer("\u{1}*.myfoscam.org", &[443]), Kind::Camera);
        assert_eq!(infer("Cisco Meraki\u{1}OpenWrt", &[80, 443]), Kind::AccessPoint);
        assert_eq!(infer("", &[8009]), Kind::Tv);
        assert_eq!(infer("Mac.home", &[]), Kind::Computer);
        assert_eq!(infer("coralina-Oppo-Air.home", &[]), Kind::Phone);
        assert_eq!(infer("OPPO-Pad-Air", &[]), Kind::Tablet);
        assert_eq!(infer("Alexs-MacBook.home Apple", &[]), Kind::Laptop);
        assert_eq!(infer("macOS", &[]), Kind::Unknown, "a word of its own only");
    }

    #[test]
    fn words_are_whole() {
        // "cam" is not in "came", "tv" is not in "atv1"
        assert_eq!(infer("it came from atv1", &[]), Kind::Unknown);
        assert_eq!(infer("Living-Room-TV", &[]), Kind::Tv);
        assert_eq!(infer("Alex’s Apple Watch", &[]), Kind::Watch);
    }

    #[test]
    fn kinds_from_ports() {
        assert_eq!(infer("", &[80, 9100]), Kind::Printer);
        assert_eq!(infer("", &[22]), Kind::Server);
        assert_eq!(infer("", &[80]), Kind::Unknown);
        assert_eq!(infer("Apple", &[]), Kind::Unknown);
        assert_eq!(infer("Linux / Unix (TTL)", &[23, 80, 554, 8000]), Kind::Camera);
    }
}
