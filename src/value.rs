//! Scanned values: what ends up in the cells of the results table.

use std::cmp::Ordering;
use std::net::IpAddr;

use crate::config::ScannerConfig;
use crate::labels::label;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Nothing is known yet, shown as an empty cell
    Pending,
    /// Scanned, but there is no result
    NotAvailable,
    /// Never scanned, e.g. because the host is dead
    NotScanned,
    Address(IpAddr),
    Millis(u32),
    Number(i64),
    Ports(Vec<u16>),
    Text(String),
}

impl Value {
    pub fn is_empty(&self) -> bool {
        matches!(self, Value::Pending | Value::NotAvailable | Value::NotScanned)
    }

    pub fn display(&self, config: &ScannerConfig) -> String {
        match self {
            Value::Pending => String::new(),
            Value::NotAvailable => config.not_available_text.clone(),
            Value::NotScanned => config.not_scanned_text.clone(),
            other => other.text(),
        }
    }

    fn text(&self) -> String {
        match self {
            Value::Address(address) => address.to_string(),
            Value::Millis(ms) => format!("{ms}{}", label("unit.ms")),
            Value::Number(n) => n.to_string(),
            Value::Ports(ports) => format_ports(ports),
            Value::Text(text) => text.clone(),
            Value::Pending | Value::NotAvailable | Value::NotScanned => String::new(),
        }
    }

    /// Orders values for sorting. Empty ones are always last, in both directions.
    pub fn compare(&self, other: &Value, ascending: bool) -> Ordering {
        let rank = |v: &Value| match v {
            Value::NotScanned => 2,
            Value::NotAvailable | Value::Pending => 1,
            _ => 0,
        };
        let (a, b) = (rank(self), rank(other));
        if a != 0 || b != 0 {
            return a.cmp(&b);
        }
        let order = match (self, other) {
            (Value::Address(a), Value::Address(b)) => a.cmp(b),
            (Value::Millis(a), Value::Millis(b)) => a.cmp(b),
            (Value::Number(a), Value::Number(b)) => a.cmp(b),
            (Value::Ports(a), Value::Ports(b)) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
            _ => self.text().to_lowercase().cmp(&other.text().to_lowercase()),
        };
        if ascending { order } else { order.reverse() }
    }
}

/// Formats sorted ports compactly, e.g. `1-3,5,7,8`.
pub fn format_ports(ports: &[u16]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < ports.len() {
        let start = i;
        while i + 1 < ports.len() && u32::from(ports[i]) + 1 == u32::from(ports[i + 1]) {
            i += 1;
        }
        parts.push(match i - start {
            0 => ports[start].to_string(),
            1 => format!("{},{}", ports[start], ports[i]),
            _ => format!("{}-{}", ports[start], ports[i]),
        });
        i += 1;
    }
    parts.join(",")
}

/// Inclusive port ranges, in the order they were specified.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortRanges(Vec<(u16, u16)>);

impl PortRanges {
    /// Parses e.g. `1-3,5,7 10-15`. Returns `None` if any part is malformed or out of range.
    pub fn parse(text: &str) -> Option<Self> {
        let parse = |s: &str| s.parse::<u16>().ok().filter(|p| *p > 0);
        text.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .filter(|s| !s.is_empty())
            .map(|range| {
                let (start, end) = match range.split_once('-') {
                    Some((start, end)) => (parse(start)?, parse(end)?),
                    None => (parse(range)?, parse(range)?),
                };
                Some((start.min(end), start.max(end)))
            })
            .collect::<Option<Vec<_>>>()
            .map(PortRanges)
    }

    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.0.iter().flat_map(|(start, end)| *start..=*end)
    }

    pub fn count(&self) -> usize {
        self.0.iter().map(|(start, end)| usize::from(end - start) + 1).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports(s: &str) -> Vec<u16> {
        PortRanges::parse(s).unwrap().iter().collect()
    }

    #[test]
    fn port_ranges() {
        assert_eq!(ports("1,2, 3\n4;5"), [1, 2, 3, 4, 5]);
        assert_eq!(ports("27-29, 10"), [27, 28, 29, 10]);
        assert_eq!(ports("5-3"), [3, 4, 5]);
        assert_eq!(ports(""), [] as [u16; 0]);
        assert_eq!(ports("65535"), [65535]);
        assert_eq!(PortRanges::parse("1-65535").unwrap().count(), 65535);
        for bad in ["foo", "0", "65536", "1-", "-5", "1-2-3", "1,x"] {
            assert!(PortRanges::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn port_formatting() {
        assert_eq!(format_ports(&[]), "");
        assert_eq!(format_ports(&[1, 2, 3, 5, 7, 8]), "1-3,5,7,8");
        assert_eq!(format_ports(&[80]), "80");
        assert_eq!(format_ports(&[65533, 65534, 65535]), "65533-65535");
    }

    #[test]
    fn empty_values_sort_last_in_both_directions() {
        let mut values = vec![
            Value::NotScanned,
            Value::NotAvailable,
            Value::Number(15),
            Value::Number(1),
            Value::Text("a".into()),
        ];
        values.sort_by(|a, b| a.compare(b, true));
        assert_eq!(values[0], Value::Number(1));
        assert_eq!(values[3..], [Value::NotAvailable, Value::NotScanned]);
        values.sort_by(|a, b| a.compare(b, false));
        assert_eq!(values[0], Value::Text("a".into()));
        assert_eq!(values[2], Value::Number(1));
        assert_eq!(values[3..], [Value::NotAvailable, Value::NotScanned]);
    }

    #[test]
    fn comparisons() {
        let text = |s: &str| Value::Text(s.into());
        assert_eq!(text("a").compare(&text("A"), true), Ordering::Equal);
        assert_eq!(text("Z").compare(&text("a"), true), Ordering::Greater);
        assert_eq!(text("125").compare(&text("13"), true), Ordering::Less);
        assert_eq!(Value::Number(125).compare(&Value::Number(13), true), Ordering::Greater);
        assert_eq!(Value::Ports(vec![1, 2, 3]).compare(&Value::Ports(vec![5, 6]), true), Ordering::Greater);
        assert_eq!(Value::Number(9090).compare(&Value::Ports(vec![9090]), true), Ordering::Equal);
        let ip = |s: &str| Value::Address(s.parse().unwrap());
        assert_eq!(ip("10.0.0.9").compare(&ip("10.0.0.10"), true), Ordering::Less);
    }
}
