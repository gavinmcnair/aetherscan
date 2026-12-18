//! Persistent preferences, stored as TOML in `$XDG_CONFIG_HOME/aetherscan/`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::fetchers::FetcherId;
use crate::labels::label;
use crate::value::PortRanges;

/// Web servers, what is worth knowing about when open: remote logins (SSH, telnet), file
/// sharing (SMB) and remote desktops (RDP, VNC), and printers (IPP, raw printing), which
/// they tell apart from other devices. Tried at the same time, so as quick as one port
pub const DEFAULT_PORTS: &str = "22,23,80,443,445,631,3389,5900,8080,9100";
pub const DEFAULT_MAX_THREADS: usize = 100;
/// Threads are real ones here, so there must be some sane limit
pub const MAX_THREADS: usize = 10_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PingerKind {
    #[default]
    Icmp,
    Udp,
    Tcp,
    Combined,
    Arp,
}

impl PingerKind {
    pub const ALL: [PingerKind; 5] =
        [PingerKind::Icmp, PingerKind::Udp, PingerKind::Tcp, PingerKind::Combined, PingerKind::Arp];

    pub fn label(self) -> &'static str {
        match self {
            PingerKind::Icmp => "ICMP echo",
            PingerKind::Udp => label("pinger.udp"),
            PingerKind::Tcp => label("pinger.tcp"),
            PingerKind::Combined => label("pinger.combined"),
            PingerKind::Arp => label("pinger.arp"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerConfig {
    pub max_threads: usize,
    pub thread_delay: u64,
    pub scan_dead_hosts: bool,
    pub pinger: PingerKind,
    pub ping_timeout: u64,
    pub ping_count: u32,
    pub skip_broadcast: bool,
    /// Hosts on the local network that don't answer the ARP sweep are not pinged
    pub trust_arp: bool,
    pub port_timeout: u64,
    pub adapt_port_timeout: bool,
    pub min_port_timeout: u64,
    pub ports: String,
    pub use_requested_ports: bool,
    pub not_available_text: String,
    pub not_scanned_text: String,
    /// The community with which switches are asked where devices are plugged in
    pub snmp_community: String,
    /// Switches to ask as well as those found on the network being scanned
    pub switches: String,
}

impl ScannerConfig {
    pub fn switch_addresses(&self) -> Vec<std::net::IpAddr> {
        self.switches.split(|c: char| c == ',' || c.is_whitespace()).filter_map(|a| a.parse().ok()).collect()
    }
}

impl Default for ScannerConfig {
    fn default() -> Self {
        ScannerConfig {
            max_threads: DEFAULT_MAX_THREADS,
            thread_delay: 20,
            scan_dead_hosts: false,
            pinger: PingerKind::default(),
            ping_timeout: 2000,
            ping_count: 3,
            skip_broadcast: true,
            trust_arp: true,
            port_timeout: 2000,
            adapt_port_timeout: true,
            min_port_timeout: 100,
            ports: DEFAULT_PORTS.into(),
            use_requested_ports: true,
            not_available_text: String::new(),
            // the state of the host says why: a gone host was not scanned
            not_scanned_text: String::new(),
            snmp_community: "public".into(),
            switches: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DisplayMethod {
    All,
    #[default]
    Alive,
    Ports,
}

impl DisplayMethod {
    pub const ALL: [DisplayMethod; 3] = [DisplayMethod::All, DisplayMethod::Alive, DisplayMethod::Ports];

    pub fn key(self) -> &'static str {
        match self {
            DisplayMethod::All => "ALL",
            DisplayMethod::Alive => "ALIVE",
            DisplayMethod::Ports => "PORTS",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiConfig {
    pub first_run: bool,
    pub active_feeder: usize,
    pub display_method: DisplayMethod,
    pub show_scan_stats: bool,
    pub ask_scan_confirmation: bool,
    pub window_size: [f32; 2],
    pub window_maximized: bool,
    /// Whether changes from earlier scans of the same addresses are shown
    pub compare_scans: bool,
    /// Seconds between the sweeps of live mode
    pub live_interval: u64,
    /// Desktop notifications of hosts joining or leaving in live mode
    pub live_notify: bool,
    /// Where free addresses are looked for: "start-end", or empty for the scanned range
    pub free_ip_range: String,
    /// Addresses seen this many days ago or later are not offered as free
    pub free_ip_avoid_days: u32,
    /// Filters kept for picking again
    pub saved_filters: Vec<String>,
}

impl Default for GuiConfig {
    fn default() -> Self {
        GuiConfig {
            first_run: true,
            active_feeder: 0,
            display_method: DisplayMethod::default(),
            show_scan_stats: false,
            ask_scan_confirmation: true,
            window_size: [900.0, 520.0],
            window_maximized: false,
            compare_scans: true,
            live_interval: 30,
            live_notify: false,
            free_ip_range: String::new(),
            free_ip_avoid_days: 30,
            saved_filters: Vec::new(),
        }
    }
}


#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Favorite {
    pub name: String,
    /// Feeder id, e.g. `feeder.range`
    pub feeder: String,
    pub parts: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Opener {
    pub name: String,
    pub exec: String,
    pub in_terminal: bool,
    pub working_dir: String,
}

fn default_openers() -> Vec<Opener> {
    [
        ("opener.web", "http://${fetcher.hostname}/", false),
        ("opener.ftp", "ftp://${fetcher.hostname}/", false),
        ("opener.telnet", "telnet ${fetcher.ip}", true),
        ("opener.ping", "ping ${fetcher.ip}", true),
        ("opener.traceroute", "tracepath ${fetcher.ip}", true),
        ("opener.ssh", "ssh ${fetcher.ip}", true),
        ("opener.whois", "whois ${fetcher.ip}", true),
        ("opener.email", "mailto:somebody@example.com?subject=${fetcher.ip} (${fetcher.hostname})", false),
    ]
    .map(|(name, exec, in_terminal)| Opener {
        name: label(name).into(),
        exec: exec.into(),
        in_terminal,
        working_dir: String::new(),
    })
    .into()
}

/// Settings of the fetchers that talk to a TCP port and match the response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortTextPrefs {
    pub text_to_send: String,
    pub regexp: String,
    pub extract_group: usize,
}

impl PortTextPrefs {
    pub fn default_for(fetcher: FetcherId) -> Self {
        let (text, regexp) = match fetcher {
            FetcherId::WebDetect => ("HEAD /robots.txt HTTP/1.0\r\n\r\n", r"^[Ss]erver:\s+(.*)$"),
            FetcherId::HttpProxy => ("HEAD http://www.google.com HTTP/1.0\r\n\r\n", r"^(HTTP/[\d\.]+ [23].*)$"),
            _ => ("HEAD / HTTP/1.0\r\n\r\n", "Date: (.*)$"),
        };
        PortTextPrefs { text_to_send: text.into(), regexp: regexp.into(), extract_group: 1 }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub language: String,
    /// Which defaults the settings have been brought up to date with
    #[serde(default)]
    pub defaults_version: u32,
    /// Columns that this version doesn't have are left out
    #[serde(deserialize_with = "known_fetchers")]
    pub selected_fetchers: Vec<FetcherId>,
    pub mac_separator: String,
    pub scanner: ScannerConfig,
    pub gui: GuiConfig,
    pub port_text: BTreeMap<FetcherId, PortTextPrefs>,
    pub openers: Vec<Opener>,
    pub favorites: Vec<Favorite>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            language: "system".into(),
            defaults_version: DEFAULTS_VERSION,
            selected_fetchers: FetcherId::DEFAULT.into(),
            mac_separator: ":".into(),
            scanner: ScannerConfig::default(),
            gui: GuiConfig::default(),
            port_text: BTreeMap::new(),
            openers: default_openers(),
            favorites: Vec::new(),
        }
    }
}

impl Config {
    pub fn port_text(&self, fetcher: FetcherId) -> PortTextPrefs {
        self.port_text.get(&fetcher).cloned().unwrap_or_else(|| PortTextPrefs::default_for(fetcher))
    }

    /// Repairs values that would make scanning impossible, as the file may have been edited by hand.
    pub fn sanitize(&mut self) {
        // the columns that were the defaults before are replaced by the current defaults
        if self.defaults_version < 1 {
            use FetcherId::*;
            if self.selected_fetchers == [Ip, Ping, Hostname, Ports, Mac, MacVendor, Comment] {
                self.selected_fetchers = FetcherId::DEFAULT.into();
            }
        }
        // the model came after the services, and then took in the maker
        if self.defaults_version < 3 {
            use FetcherId::*;
            let earlier: [&[FetcherId]; 2] =
                [&[Ip, Ping, Hostname, Services, Ports, Mac, MacVendor], &[Ip, Ping, Hostname, Services, Model, Ports, Mac, MacVendor]];
            if earlier.contains(&self.selected_fetchers.as_slice()) {
                self.selected_fetchers = FetcherId::DEFAULT.into();
            }
        }
        if self.defaults_version < 4 {
            use FetcherId::*;
            if self.selected_fetchers == [Ip, Ping, Hostname, Services, Model, Ports, Mac] {
                self.selected_fetchers = FetcherId::DEFAULT.into();
            }
            // nothing to say takes no room
            if self.scanner.not_available_text == "[n/a]" {
                self.scanner.not_available_text = String::new();
            }
        }
        // the status bar sums the scan up, so the statistics no longer pop up
        if self.defaults_version < 5 {
            self.gui.show_scan_stats = false;
        }
        // "[n/s]" was as much wasted room as "[n/a]"
        if self.defaults_version < 6 && self.scanner.not_scanned_text == "[n/s]" {
            self.scanner.not_scanned_text = String::new();
        }
        // concerns cost little and say much, so they are shown by default
        // the ports of the earlier default, which could not find telnet or remote desktops
        if self.defaults_version < 9 && ["80,443,8080", "22,23,80,443,445,3389,5900,8080"].contains(&self.scanner.ports.as_str()) {
            self.scanner.ports = DEFAULT_PORTS.into();
        }
        if self.defaults_version < 7 {
            use FetcherId::*;
            if self.selected_fetchers == [Ip, Ping, Hostname, Model, Services, Ports, Firewall, Mac] {
                self.selected_fetchers = FetcherId::DEFAULT.into();
            }
        }
        // notifications were a checkbox in a menu, easy to leave on: the bell beside Live
        // now shows and switches them, starting off
        if self.defaults_version < 10 {
            self.gui.live_notify = false;
        }
        self.defaults_version = DEFAULTS_VERSION;
        let scanner = &mut self.scanner;
        if scanner.max_threads == 0 {
            scanner.max_threads = DEFAULT_MAX_THREADS;
        }
        scanner.max_threads = scanner.max_threads.min(MAX_THREADS);
        scanner.ping_count = scanner.ping_count.clamp(1, 1000);
        if PortRanges::parse(&scanner.ports).is_none() {
            scanner.ports = DEFAULT_PORTS.into();
        }
        // the IP address is mandatory and always comes first
        let mut seen = vec![FetcherId::Ip];
        for fetcher in self.selected_fetchers.drain(..) {
            if !seen.contains(&fetcher) {
                seen.push(fetcher);
            }
        }
        self.selected_fetchers = seen;
        for size in &mut self.gui.window_size {
            *size = if size.is_finite() { size.clamp(300.0, 10_000.0) } else { 600.0 };
        }
    }
}

/// Comments are keyed by MAC address if it is known, otherwise by IP.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Comments(BTreeMap<String, String>);

impl Comments {
    pub fn get(&self, address: std::net::IpAddr, mac: Option<&str>) -> Option<&str> {
        mac.and_then(|mac| self.0.get(mac)).or_else(|| self.0.get(&address.to_string())).map(String::as_str)
    }

    pub fn set(&mut self, address: std::net::IpAddr, mac: Option<&str>, comment: &str) {
        let mut key = address.to_string();
        if let Some(mac) = mac {
            // remove the IP-based comment if a MAC-based one is being set
            self.0.remove(&key);
            key = mac.to_string();
        }
        if comment.is_empty() {
            self.0.remove(&key);
        } else {
            self.0.insert(key, comment.to_string());
        }
    }
}

/// Increased whenever changed defaults should replace the earlier ones in saved settings
const DEFAULTS_VERSION: u32 = 10;

fn known_fetchers<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<FetcherId>, D::Error> {
    use serde::de::IntoDeserializer;
    let names = Vec::<String>::deserialize(deserializer)?;
    Ok(names
        .into_iter()
        .filter_map(|name| {
            let name: serde::de::value::StringDeserializer<serde::de::value::Error> = name.into_deserializer();
            FetcherId::deserialize(name).ok()
        })
        .collect())
}

/// Where the configuration lives. `None` keeps everything in memory only.
#[derive(Clone, Debug, Default)]
pub struct Store {
    dir: Option<PathBuf>,
}

impl Store {
    pub fn user() -> Self {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".config")));
        Store { dir: base.map(|base| base.join("aetherscan")) }
    }

    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Store { dir: Some(dir.into()) }
    }

    /// Only the language, which is needed before the defaults of everything else can be created.
    pub fn load_language(&self) -> String {
        #[derive(Default, Deserialize)]
        struct Language {
            language: Option<String>,
        }
        self.dir
            .as_ref()
            .and_then(|dir| fs::read_to_string(dir.join("config.toml")).ok())
            .and_then(|text| toml::from_str::<Language>(&text).ok())
            .and_then(|l| l.language)
            .unwrap_or_else(|| "system".into())
    }

    pub fn load(&self) -> Config {
        let mut config: Config = self.read("config.toml");
        config.sanitize();
        config
    }

    pub fn save(&self, config: &Config) {
        self.write("config.toml", config);
    }

    pub fn load_comments(&self) -> Comments {
        self.read("comments.toml")
    }

    pub fn save_comments(&self, comments: &Comments) {
        self.write("comments.toml", comments);
    }

    /// The hosts seen in earlier scans of the addresses identified by the key
    pub fn load_inventory(&self, key: &str) -> crate::history::Inventory {
        let inventory: crate::history::Inventory = self.read(&Self::inventory_file(key));
        // in the unlikely case of a collision of hashes
        if inventory.key == key { inventory } else { crate::history::Inventory::new(key) }
    }

    pub fn save_inventory(&self, inventory: &crate::history::Inventory) {
        self.write(&Self::inventory_file(&inventory.key), inventory);
    }

    fn inventory_file(key: &str) -> String {
        // FNV-1a, which is stable, unlike the hashers of the standard library
        let hash = key.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100000001b3));
        format!("history/{hash:016x}.toml")
    }

    fn read<T: DeserializeOwned + Default>(&self, name: &str) -> T {
        let Some(path) = self.dir.as_ref().map(|dir| dir.join(name)) else { return T::default() };
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    eprintln!("Cannot read {}: {e}", path.display());
                }
                return T::default();
            }
        };
        toml::from_str(&text).unwrap_or_else(|e| {
            // keep the broken file, because the next save would overwrite it
            let backup = path.with_extension("toml.broken");
            eprintln!("{} is invalid, moving it to {}: {e}", path.display(), backup.display());
            let _ = fs::rename(&path, &backup);
            T::default()
        })
    }

    fn write<T: Serialize>(&self, name: &str, value: &T) {
        let Some(dir) = &self.dir else { return };
        let path = dir.join(name);
        let result = toml::to_string_pretty(value).map_err(io::Error::other).and_then(|text| {
            fs::create_dir_all(path.parent().unwrap_or(dir))?;
            // write to a temporary file first, so that a crash cannot leave a truncated one
            let temp = path.with_extension("toml.tmp");
            let mut file = fs::File::create(&temp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temp, &path)
        });
        if let Err(e) = result {
            eprintln!("Cannot save {}: {e}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("aetherscan-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Store::at(dir)
    }

    #[test]
    fn round_trip() {
        let store = temp_store("round-trip");
        assert_eq!(store.load(), Config::default());
        let mut config = Config::default();
        config.scanner.ports = "1-5".into();
        config.port_text.insert(FetcherId::WebDetect, PortTextPrefs::default_for(FetcherId::WebDetect));
        config.favorites.push(Favorite { name: "x".into(), feeder: "feeder.file".into(), parts: vec!["/a".into()] });
        store.save(&config);
        assert_eq!(store.load(), config);
        assert_eq!(store.load_language(), "system");
        fs::remove_dir_all(store.dir.unwrap()).unwrap();
    }

    #[test]
    fn broken_file_is_kept_aside() {
        let store = temp_store("broken");
        let dir = store.dir.clone().unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.toml"), "not toml [").unwrap();
        assert_eq!(store.load(), Config::default());
        assert_eq!(fs::read_to_string(dir.join("config.toml.broken")).unwrap(), "not toml [");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_values_are_repaired() {
        let mut config = Config::default();
        config.scanner.ports = "0".into();
        config.scanner.max_threads = 0;
        config.selected_fetchers = vec![FetcherId::Ping, FetcherId::Ip, FetcherId::Ping];
        config.sanitize();
        assert_eq!(config.scanner.ports, DEFAULT_PORTS);
        assert_eq!(config.scanner.max_threads, DEFAULT_MAX_THREADS);
        assert_eq!(config.selected_fetchers, [FetcherId::Ip, FetcherId::Ping]);
    }

    #[test]
    fn comments_prefer_mac() {
        let ip = "10.0.0.1".parse().unwrap();
        let mut comments = Comments::default();
        comments.set(ip, None, "by ip");
        assert_eq!(comments.get(ip, Some("AA")), Some("by ip"));
        comments.set(ip, Some("AA"), "by mac");
        assert_eq!(comments.get(ip, Some("AA")), Some("by mac"));
        assert_eq!(comments.get(ip, None), None);
        comments.set(ip, Some("AA"), "");
        assert_eq!(comments, Comments::default());
        let store = temp_store("comments");
        comments.set(ip, None, "hi");
        store.save_comments(&comments);
        assert_eq!(store.load_comments(), comments);
        fs::remove_dir_all(store.dir.unwrap()).unwrap();
    }

    #[test]
    fn unknown_columns_are_left_out() {
        let config: Config = toml::from_str("selected_fetchers = [\"ip\", \"gone\", \"ping\"]").unwrap();
        assert_eq!(config.selected_fetchers, [FetcherId::Ip, FetcherId::Ping]);
    }

    #[test]
    fn earlier_defaults_are_updated() {
        let old = "selected_fetchers = [\"ip\", \"ping\", \"hostname\", \"ports\", \"mac\", \"mac_vendor\", \"comment\"]";
        let store = temp_store("defaults");
        fs::create_dir_all(store.dir.as_ref().unwrap()).unwrap();
        fs::write(store.dir.as_ref().unwrap().join("config.toml"), old).unwrap();
        assert_eq!(store.load().selected_fetchers, FetcherId::DEFAULT);
        // a choice of one's own is kept, even an old one
        let own = "selected_fetchers = [\"ip\", \"comment\"]";
        fs::write(store.dir.as_ref().unwrap().join("config.toml"), own).unwrap();
        assert_eq!(store.load().selected_fetchers, [FetcherId::Ip, FetcherId::Comment]);
        // and once updated, the defaults are not applied again
        let mut config = store.load();
        config.selected_fetchers = vec![FetcherId::Ip, FetcherId::Ping, FetcherId::Hostname, FetcherId::Ports, FetcherId::Mac, FetcherId::MacVendor, FetcherId::Comment];
        store.save(&config);
        assert_eq!(store.load().selected_fetchers.len(), 7);
        // "[n/s]" goes as "[n/a]" did, but a text of one's own stays
        let labels = "defaults_version = 5\n[scanner]\nnot_scanned_text = \"[n/s]\"";
        fs::write(store.dir.as_ref().unwrap().join("config.toml"), labels).unwrap();
        assert_eq!(store.load().scanner.not_scanned_text, "");
        let own = "defaults_version = 5\n[scanner]\nnot_scanned_text = \"?\"";
        fs::write(store.dir.as_ref().unwrap().join("config.toml"), own).unwrap();
        assert_eq!(store.load().scanner.not_scanned_text, "?");
        fs::remove_dir_all(store.dir.unwrap()).unwrap();
    }
}
