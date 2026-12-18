//! Things found on a host that are worth a second look: services that send passwords in the
//! clear, open remote access, out-of-date certificates.

use crate::labels::label;

/// What is known of a host's services
#[derive(Clone, Debug, Default)]
pub struct Exposure<'a> {
    pub open: &'a [u16],
    /// Software names from banners, e.g. "dropbear 2018.76"
    pub software: &'a [String],
    /// (port, expired, self-signed) of the certificates read
    pub certificates: &'a [(u16, bool, bool)],
}

/// Plain ports that should make one look twice, and why
const PORTS: &[(u16, &str)] = &[
    (21, "concern.ftp"),
    (23, "concern.telnet"),
    (69, "concern.tftp"),
    (110, "concern.pop3"),
    (143, "concern.imap"),
    (445, "concern.smb"),
    (1883, "concern.mqtt"),
    (2375, "concern.docker"),
    (3389, "concern.rdp"),
    (5900, "concern.vnc"),
    (5901, "concern.vnc"),
    (6379, "concern.redis"),
    (9200, "concern.elastic"),
    (11211, "concern.memcached"),
    (27017, "concern.mongo"),
];

/// Notes that say why, the most serious first
pub fn find(exposure: &Exposure) -> Vec<String> {
    found(exposure, false)
}

/// A few words for each, for a column: "Telnet open", "Self-signed cert"
pub fn find_short(exposure: &Exposure) -> Vec<String> {
    found(exposure, true)
}

fn found(exposure: &Exposure, short: bool) -> Vec<String> {
    let text = |key: &str| -> String { if short { label(&format!("{key}.short")).to_string() } else { label(key).to_string() } };
    let mut found: Vec<(u8, String)> = Vec::new();
    for (port, key) in PORTS {
        if exposure.open.contains(port) {
            let severity = if matches!(port, 23 | 2375 | 6379 | 11211 | 27017 | 9200) { 0 } else { 1 };
            found.push((severity, text(key).replace("%P", &port.to_string())));
        }
    }
    for (port, expired, self_signed) in exposure.certificates {
        if *expired {
            found.push((1, text("concern.expired").replace("%P", &port.to_string())));
        } else if *self_signed {
            found.push((2, text("concern.selfSigned").replace("%P", &port.to_string())));
        }
    }
    for name in exposure.software {
        if let Some(year) = old_release(name) {
            // "thttpd/2.25b 29dec2003" is thttpd
            let product = name.split(['/', ' ']).next().unwrap_or(name);
            let name = if short { product } else { name.as_str() };
            found.push((2, text("concern.old").replace("%S", name).replace("%Y", &year.to_string())));
        }
    }
    found.sort();
    found.dedup();
    found.into_iter().map(|(_, text)| text).collect()
}

/// The year of software that names its release date, when that is long ago: "dropbear
/// 2018.76" was released in 2018, "thttpd/2.25b 29dec2003" in 2003
fn old_release(name: &str) -> Option<i32> {
    let now: i32 = chrono::Local::now().format("%Y").to_string().parse().ok()?;
    // four digits that stand apart from other digits
    let digits: Vec<char> = name.chars().collect();
    let year = (0..digits.len().saturating_sub(3)).find_map(|i| {
        let run = &digits[i..i + 4];
        let apart = (i == 0 || !digits[i - 1].is_ascii_digit()) && digits.get(i + 4).is_none_or(|c| !c.is_ascii_digit());
        let year: i32 = run.iter().collect::<String>().parse().ok()?;
        (apart && run.iter().all(char::is_ascii_digit) && (1995..=now).contains(&year)).then_some(year)
    })?;
    (now - year >= 5).then_some(year)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concerns() {
        let software = ["dropbear 2018.76".to_string(), "OpenSSH 10.0p2".to_string()];
        let exposure = Exposure { open: &[22, 23, 80, 443], software: &software, certificates: &[(443, true, false)] };
        let found = find(&exposure);
        assert_eq!(found[0], label("concern.telnet").replace("%P", "23"), "the most serious first");
        assert!(found.contains(&label("concern.expired").replace("%P", "443")));
        assert!(found.iter().any(|f| f.contains("dropbear 2018.76")));
        assert_eq!(found.len(), 3);
        assert!(find(&Exposure { open: &[22, 80], ..Default::default() }).is_empty());
        assert_eq!(old_release("dropbear 2024.86"), None);
        assert_eq!(old_release("thttpd/2.25b 29dec2003"), Some(2003));
        assert_eq!(old_release("OpenSSH 10.0p2"), None);
        assert_eq!(old_release("Virata-EmWeb/R6_2_1"), None);
        assert_eq!(old_release("nginx/1.22.1"), None);
    }

    #[test]
    fn short_forms_are_short() {
        let software = vec!["thttpd/2.25b 29dec2003".to_string()];
        let exposure = Exposure { open: &[23, 443], software: &software, certificates: &[(443, false, true)] };
        let short = find_short(&exposure);
        assert_eq!(short.len(), find(&exposure).len());
        assert!(short.iter().all(|s| s.chars().count() <= 20), "{short:?}");
        assert!(short.contains(&"Old thttpd (2003)".to_string()), "{short:?}");
    }
}
