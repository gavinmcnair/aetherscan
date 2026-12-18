//! What can be told about a firewall in front of a host, from how it treats what is sent to it.

use crate::labels::label;

/// How a host treated the probes
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Treatment {
    /// Whether it answered pings; `None` if it wasn't pinged
    pub answers_ping: Option<bool>,
    /// Present by ARP, so dropped pings mean filtering rather than absence
    pub present: bool,
    pub open: usize,
    /// Refused with a reset: answered, so not filtered
    pub closed: usize,
    /// Refused with ICMP "prohibited": a firewall that rejects
    pub rejected: usize,
    /// No answer at all: a firewall that drops
    pub dropped: usize,
}

impl Treatment {
    pub fn scanned(&self) -> usize {
        self.open + self.closed + self.rejected + self.dropped
    }

    /// Whether anything shows a firewall
    pub fn filtered(&self) -> bool {
        self.rejected + self.dropped > 0 || (self.present && self.answers_ping == Some(false))
    }

    /// A short account, e.g. "drops 48/64 ports, blocks ping"; empty when nothing was filtered
    pub fn summary(&self) -> Option<String> {
        if !self.present && self.answers_ping != Some(true) && self.open + self.closed == 0 {
            return None;
        }
        let mut parts = Vec::new();
        let total = self.scanned();
        if total > 0 && self.dropped + self.rejected == total {
            parts.push(label(if self.rejected == 0 { "firewall.dropsAll" } else { "firewall.blocksAll" }).replace("%N", &total.to_string()));
        } else {
            if self.dropped > 0 {
                parts.push(label("firewall.drops").replace("%N", &self.dropped.to_string()).replace("%T", &total.to_string()));
            }
            if self.rejected > 0 {
                parts.push(label("firewall.rejects").replace("%N", &self.rejected.to_string()).replace("%T", &total.to_string()));
            }
        }
        if self.present && self.answers_ping == Some(false) {
            parts.push(label("firewall.blocksPing").to_string());
        }
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// The whole story, for the Inspect window and tooltips
    pub fn explain(&self) -> String {
        let mut lines = Vec::new();
        match self.answers_ping {
            Some(true) => lines.push(label("firewall.explain.ping").to_string()),
            Some(false) if self.present => lines.push(label("firewall.explain.noPing").to_string()),
            _ => {}
        }
        if self.closed > 0 {
            lines.push(label("firewall.explain.closed").replace("%N", &self.closed.to_string()));
        }
        if self.rejected > 0 {
            lines.push(label("firewall.explain.rejected").replace("%N", &self.rejected.to_string()));
        }
        if self.dropped > 0 {
            lines.push(label("firewall.explain.dropped").replace("%N", &self.dropped.to_string()));
        }
        let verdict = match (self.rejected > 0, self.dropped > 0, self.closed > 0 || self.open > 0) {
            (false, false, _) if !self.filtered() => "firewall.verdict.none",
            (_, true, true) | (true, _, true) => "firewall.verdict.selective",
            (true, false, false) => "firewall.verdict.rejecting",
            (_, true, false) => "firewall.verdict.dropping",
            _ => "firewall.verdict.icmp",
        };
        lines.push(label(verdict).to_string());
        lines.join("\n")
    }
}

impl Treatment {
    /// Which firewall this probably is, from what sort of device it is: `hints` is what is known
    /// of it (vendor, model, operating system), and `ports` its open ports
    pub fn likely(&self, kind: crate::kinds::Kind, hints: &str, ports: &[u16]) -> Option<&'static str> {
        use crate::kinds::Kind;
        if !self.filtered() {
            return None;
        }
        let hints = hints.to_lowercase();
        let apple = hints.contains("apple") || hints.contains("macos") || hints.contains("ios");
        let windows = hints.contains("windows") || ports.contains(&135) || ports.contains(&445) || ports.contains(&3389);
        let everything = self.open + self.closed == 0;
        let key = match kind {
            Kind::Phone | Kind::Tablet | Kind::Watch if apple => "firewall.likely.ios",
            Kind::Phone | Kind::Tablet | Kind::Watch => "firewall.likely.phone",
            Kind::Laptop | Kind::Computer if apple => "firewall.likely.macos",
            _ if windows && self.answers_ping == Some(false) => "firewall.likely.windows",
            Kind::Router | Kind::AccessPoint | Kind::Switch => "firewall.likely.router",
            Kind::SmartHome | Kind::Camera | Kind::Speaker | Kind::Tv | Kind::Printer if !everything => "firewall.likely.embedded",
            _ if self.rejected > 0 && self.dropped == 0 => "firewall.likely.reject",
            _ if apple && everything => "firewall.likely.macos",
            _ if everything && self.answers_ping == Some(false) => "firewall.likely.asleep",
            _ => return None,
        };
        Some(label(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summaries() {
        let open = Treatment { answers_ping: Some(true), present: true, open: 2, closed: 60, ..Default::default() };
        assert_eq!(open.summary(), None);
        assert!(!open.filtered());
        let firewalled = Treatment { answers_ping: Some(true), present: true, open: 2, dropped: 48, closed: 14, ..Default::default() };
        assert_eq!(firewalled.summary().unwrap(), label("firewall.drops").replace("%N", "48").replace("%T", "64"));
        let silent = Treatment { answers_ping: Some(false), present: true, dropped: 3, ..Default::default() };
        let text = silent.summary().unwrap();
        assert!(text.contains(&label("firewall.dropsAll").replace("%N", "3")) && text.contains(label("firewall.blocksPing")));
        assert_eq!(silent.explain().lines().last(), Some(label("firewall.verdict.dropping")));
        let firewalld = Treatment { answers_ping: Some(true), present: true, open: 1, rejected: 5, ..Default::default() };
        assert_eq!(firewalld.explain().lines().last(), Some(label("firewall.verdict.selective")));
        // nothing known of hosts that are not there
        assert_eq!(Treatment::default().summary(), None);
        use crate::kinds::Kind;
        assert_eq!(silent.likely(Kind::Phone, "Apple", &[]), Some(label("firewall.likely.ios")));
        assert_eq!(silent.likely(Kind::Laptop, "Apple MacBook Pro", &[]), Some(label("firewall.likely.macos")));
        assert_eq!(silent.likely(Kind::Unknown, "Microsoft", &[445]), Some(label("firewall.likely.windows")));
        assert_eq!(firewalld.likely(Kind::Unknown, "", &[22]), Some(label("firewall.likely.reject")));
        assert_eq!(open.likely(Kind::Phone, "Apple", &[]), None, "nothing is filtered");
    }
}
