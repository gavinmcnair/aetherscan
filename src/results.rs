//! The list of scanning results, independent of how it's displayed.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::{DisplayMethod, ScannerConfig};
use crate::fetchers::{FetcherId, HostState, mac_vendor};
use crate::history::{Change, Inventory, Seen};
use crate::watch::{Activity, MISSES_TO_LEAVE};
use crate::scanner::HostResult;
use crate::value::Value;

const MAX_RESULTS: usize = 1_000_000;

#[derive(Clone, Debug)]
pub struct Row {
    pub result: HostResult,
    pub selected: bool,
    /// The difference from earlier scans
    pub change: Change,
    /// What this row has contributed to the statistics
    counted_as: HostState,
}

#[derive(Clone, Debug)]
pub struct ScanInfo {
    pub feeder_name: String,
    pub feeder_info: String,
    started: Instant,
    ended: Option<Instant>,
    pub aborted: bool,
    pub scanned: usize,
    pub alive: usize,
    pub with_ports: usize,
}

impl ScanInfo {
    pub fn duration(&self) -> Duration {
        self.ended.unwrap_or_else(Instant::now) - self.started
    }

    pub fn completed_normally(&self) -> bool {
        self.ended.is_some() && !self.aborted
    }
}

#[derive(Debug, Default)]
pub struct ResultList {
    /// The columns, as they were when the scan started
    pub fetchers: Vec<FetcherId>,
    rows: Vec<Row>,
    index: HashMap<IpAddr, usize>,
    pub info: Option<ScanInfo>,
    /// The earlier scans of the same addresses, which the results are compared with
    pub inventory: Option<Inventory>,
    /// Which known host each found one is
    found: HashMap<IpAddr, usize>,
    /// The scan is complete, so absent hosts can be reported as lost when it ends
    lost_pending: bool,
    /// Live mode: how many sweeps in a row each present host has missed
    misses: HashMap<IpAddr, u8>,
    /// Rows marked moved or replaced, looked at again when another row finds their MAC
    suspects: Vec<IpAddr>,
}

impl ResultList {
    pub fn new(fetchers: Vec<FetcherId>) -> Self {
        ResultList { fetchers, ..Default::default() }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn get(&self, index: usize) -> Option<&Row> {
        self.rows.get(index)
    }

    pub fn position(&self, address: IpAddr) -> Option<usize> {
        self.index.get(&address).copied()
    }

    pub fn column(&self, fetcher: FetcherId) -> Option<usize> {
        self.fetchers.iter().position(|f| *f == fetcher)
    }

    pub fn value(&self, row: usize, fetcher: FetcherId) -> Option<&Value> {
        self.rows.get(row)?.result.values.get(self.column(fetcher)?)
    }

    pub fn clear(&mut self) {
        self.rows.clear();
        self.index.clear();
    }

    pub fn start_scan(&mut self, feeder_name: String, feeder_info: String) {
        self.info = Some(ScanInfo {
            feeder_name,
            feeder_info,
            started: Instant::now(),
            ended: None,
            aborted: false,
            scanned: 0,
            alive: 0,
            with_ports: 0,
        });
    }

    pub fn host_dispatched(&mut self) {
        if let Some(info) = &mut self.info {
            info.scanned += 1;
        }
    }

    pub fn finish_scan(&mut self, aborted: bool) {
        if let Some(info) = &mut self.info {
            info.ended = Some(Instant::now());
            info.aborted = aborted;
        }
        if std::mem::take(&mut self.lost_pending) && !aborted {
            self.add_lost();
        }
    }

    /// Starts comparing with earlier scans. Hosts are reported as lost only after a complete scan.
    pub fn compare_with(&mut self, inventory: Option<Inventory>, complete_scan: bool) {
        self.lost_pending = inventory.is_some() && complete_scan;
        self.inventory = inventory;
        self.found.clear();
        for index in 0..self.rows.len() {
            self.update_change(index);
        }
    }

    fn update_change(&mut self, index: usize) {
        self.judge_change(index);
        // a row marked moved or replaced may be a device with several addresses, which this
        // row shows to be present now
        let mac = self.rows[index].result.mac.clone().filter(|_| self.rows[index].result.state.is_present());
        if let Some(mac) = mac {
            let address = self.rows[index].result.address;
            let again: Vec<usize> = self
                .suspects
                .iter()
                .filter_map(|a| self.index.get(a).copied())
                .filter(|&i| i != index && i < self.rows.len())
                .filter(|&i| match &self.rows[i].change {
                    Change::Moved { from } => *from == address,
                    Change::Replaced { mac: other } => *other == mac,
                    _ => false,
                })
                .collect();
            for i in again {
                self.judge_change(i);
            }
        }
    }

    fn judge_change(&mut self, index: usize) {
        let Some(inventory) = &self.inventory else { return };
        let address = self.rows[index].result.address;
        let rows = &self.rows;
        let index_of = &self.index;
        // the MAC is present now at another address (rows found so far, by address)
        let elsewhere = |mac: &str| {
            index_of.iter().any(|(a, &i)| *a != address && rows[i].result.state.is_present() && rows[i].result.mac.as_deref() == Some(mac))
        };
        let found = if rows[index].result.state.is_present() { Some(inventory.find_among(address, rows[index].result.mac.as_deref(), elsewhere)) } else { None };
        let row = &mut self.rows[index];
        if let Some((known, mut change)) = found {
            // the same device as before: are there ports open that it never had?
            if let (Some(known), Change::None, Some(column)) = (known, &change, self.fetchers.iter().position(|f| *f == FetcherId::Ports)) {
                if let Some(Value::Ports(open)) = row.result.values.get(column) {
                    let ports = inventory.new_ports(known, open);
                    if !ports.is_empty() {
                        change = Change::NewPorts { ports };
                    }
                }
            }
            if matches!(change, Change::Moved { .. } | Change::Replaced { .. }) {
                if !self.suspects.contains(&address) {
                    self.suspects.push(address);
                }
            } else {
                self.suspects.retain(|a| *a != address);
            }
            row.change = change;
            match known {
                Some(known) => self.found.insert(address, known),
                None => self.found.remove(&address),
            };
        } else if !matches!(row.change, Change::Lost { .. }) {
            row.change = Change::None;
            self.found.remove(&address);
        }
    }

    fn add_lost(&mut self) {
        let Some(inventory) = &self.inventory else { return };
        let found: HashSet<usize> = self.found.values().copied().collect();
        let lost: Vec<_> = inventory.lost(&found).cloned().collect();
        for host in lost {
            let change = Change::Lost { last_seen: host.last_seen.clone() };
            match self.index.get(&host.address) {
                // another device has taken its address, which its row shows
                Some(&i) if self.rows[i].result.state.is_present() => {}
                Some(&i) => self.rows[i].change = change,
                None => {
                    let values = self
                        .fetchers
                        .iter()
                        .map(|fetcher| {
                            let text = |text: Option<&str>| text.map_or(Value::NotScanned, |t| Value::Text(t.into()));
                            match fetcher {
                                FetcherId::Ip => Value::Address(host.address),
                                FetcherId::Hostname => text(host.name.as_deref()),
                                FetcherId::Mac => text(host.mac.as_deref()),
                                FetcherId::MacVendor => text(host.mac.as_deref().and_then(mac_vendor)),
                                _ => Value::NotScanned,
                            }
                        })
                        .collect();
                    let result = HostResult { address: host.address, mac: host.mac, state: HostState::Dead, values, kind: Default::default() };
                    let index = self.insert(result);
                    self.rows[index].change = change;
                }
            }
        }
    }

    /// The ports the hosts were found with open, for recording in the inventory
    pub fn open_ports(&self) -> Vec<(IpAddr, Option<String>, Vec<u16>)> {
        let Some(column) = self.column(FetcherId::Ports) else { return Vec::new() };
        self.rows
            .iter()
            .filter(|row| row.result.state.is_present())
            .filter_map(|row| match &row.result.values[column] {
                Value::Ports(ports) => Some((row.result.address, row.result.mac.clone(), ports.clone())),
                _ => None,
            })
            .collect()
    }

    /// The hosts that were found, for recording in the inventory
    pub fn seen(&self) -> Vec<Seen> {
        let hostname = self.column(FetcherId::Hostname);
        self.rows
            .iter()
            .filter(|row| row.result.state.is_present())
            .map(|row| {
                let name = hostname.and_then(|c| match &row.result.values[c] {
                    Value::Text(name) => Some(name.clone()),
                    _ => None,
                });
                (row.result.address, row.result.mac.clone(), name)
            })
            .collect()
    }

    /// The numbers of new, lost and otherwise changed hosts
    pub fn change_counts(&self) -> (usize, usize, usize) {
        self.rows.iter().fold((0, 0, 0), |(new, lost, other), row| match row.change {
            Change::None => (new, lost, other),
            Change::New => (new + 1, lost, other),
            Change::Lost { .. } => (new, lost + 1, other),
            _ => (new, lost, other + 1),
        })
    }

    /// Live mode: updates the hosts from a sweep of the swept addresses
    pub fn apply_sweep(&mut self, found: &[(IpAddr, String)], swept: &[IpAddr], separator: &str, now: &str) -> Activity {
        let mut activity = Activity::default();
        let present: HashSet<IpAddr> = found.iter().map(|(a, _)| *a).collect();
        for (address, mac) in found {
            self.misses.remove(address);
            let existing = self.position(*address);
            if existing.is_some_and(|i| self.rows[i].result.state.is_present()) {
                continue;
            }
            let mut values = existing
                .map(|i| self.rows[i].result.values.clone())
                .unwrap_or_else(|| pending_values(*address, self.fetchers.len()));
            for (fetcher, value) in self.fetchers.iter().zip(values.iter_mut()) {
                *value = match fetcher {
                    FetcherId::Mac => Value::Text(mac.replace(':', separator)),
                    FetcherId::MacVendor => mac_vendor(mac).map_or(Value::NotAvailable, |v| Value::Text(v.into())),
                    _ => continue,
                };
            }
            let index = self.upsert(HostResult { address: *address, mac: Some(mac.clone()), state: HostState::Alive, values, kind: Default::default() });
            if let Some(index) = index {
                let row = &mut self.rows[index];
                if matches!(row.change, Change::Lost { .. }) {
                    row.change = Change::None;
                }
                if existing.is_none() && self.inventory.is_none() {
                    row.change = Change::New;
                }
                self.update_change(index);
            }
            activity.joined.push(*address);
        }
        for address in swept.iter().filter(|a| !present.contains(a)) {
            let Some(index) = self.position(*address) else { continue };
            if !self.rows[index].result.state.is_present() {
                continue;
            }
            let misses = self.misses.entry(*address).or_default();
            *misses += 1;
            if *misses >= MISSES_TO_LEAVE {
                self.misses.remove(address);
                let result = HostResult { state: HostState::Dead, ..self.rows[index].result.clone() };
                self.upsert(result);
                self.rows[index].change = Change::Lost { last_seen: now.to_string() };
                self.found.remove(address);
                activity.left.push(*address);
            }
        }
        activity
    }

    /// Hosts that the sweep of the network has found, before they are scanned
    pub fn add_discovered(&mut self, found: &[(IpAddr, String)], separator: &str, method: DisplayMethod) {
        for (address, mac) in found {
            let existing = self.position(*address);
            if existing.is_some_and(|i| self.rows[i].result.state != HostState::Unknown)
                || (existing.is_none() && method == DisplayMethod::Ports)
            {
                continue;
            }
            let mut values = existing
                .map(|i| self.rows[i].result.values.clone())
                .unwrap_or_else(|| pending_values(*address, self.fetchers.len()));
            for (fetcher, value) in self.fetchers.iter().zip(values.iter_mut()) {
                *value = match fetcher {
                    FetcherId::Mac => Value::Text(mac.replace(':', separator)),
                    FetcherId::MacVendor => mac_vendor(mac).map_or(Value::Pending, |v| Value::Text(v.into())),
                    _ => continue,
                };
            }
            self.upsert(HostResult { address: *address, mac: Some(mac.clone()), state: HostState::Alive, values, kind: Default::default() });
        }
    }

    /// Adds a row where its address belongs, unless the order is other than by address
    fn insert(&mut self, result: HostResult) -> usize {
        let address = result.address;
        let position = self.rows.partition_point(|row| row.result.address < address);
        self.rows.insert(position, Row { result, selected: false, change: Change::None, counted_as: HostState::Unknown });
        for (i, row) in self.rows.iter().enumerate().skip(position) {
            self.index.insert(row.result.address, i);
        }
        position
    }

    /// Adds a new row or updates the existing one. Returns its index, if the list isn't full.
    pub fn upsert(&mut self, result: HostResult) -> Option<usize> {
        let index = match self.index.get(&result.address) {
            Some(index) => *index,
            None if self.rows.len() >= MAX_RESULTS => return None,
            None => self.insert(result.clone()),
        };
        let row = &mut self.rows[index];
        let state = result.state;
        row.result = result;
        if state != HostState::Unknown && state != row.counted_as {
            if let Some(info) = &mut self.info {
                let alive = |s: HostState| s.is_present();
                info.alive = info.alive + usize::from(alive(state)) - usize::from(alive(row.counted_as));
                let ports = |s| s == HostState::WithPorts;
                info.with_ports = info.with_ports + usize::from(ports(state)) - usize::from(ports(row.counted_as));
            }
            row.counted_as = state;
        }
        self.update_change(index);
        Some(index)
    }

    /// Clears the values of the selected rows, before they are scanned again
    pub fn reset_selected(&mut self) -> Vec<IpAddr> {
        let width = self.fetchers.len();
        let mut addresses = Vec::new();
        for row in self.rows.iter_mut().filter(|row| row.selected) {
            if let Some(info) = &mut self.info {
                // the row will be counted again once it's scanned
                info.alive -= usize::from(row.counted_as.is_present());
                info.with_ports -= usize::from(row.counted_as == HostState::WithPorts);
            }
            row.result.values = pending_values(row.result.address, width);
            row.result.state = HostState::Unknown;
            row.counted_as = HostState::Unknown;
            addresses.push(row.result.address);
        }
        addresses
    }

    pub fn set_value(&mut self, row: usize, fetcher: FetcherId, value: Value) {
        if let (Some(column), Some(row)) = (self.column(fetcher), self.rows.get_mut(row)) {
            row.result.values[column] = value;
        }
    }

    pub fn remove_selected(&mut self) {
        self.rows.retain(|row| !row.selected);
        self.reindex();
    }

    /// Keeps only the rows that the display method allows
    pub fn retain_displayed(&mut self, method: DisplayMethod) {
        self.rows.retain(|row| is_displayed(method, row.result.state) || matches!(row.change, Change::Lost { .. }));
        self.reindex();
    }

    fn reindex(&mut self) {
        self.index = self.rows.iter().enumerate().map(|(i, row)| (row.result.address, i)).collect();
    }

    pub fn sort(&mut self, column: usize, ascending: bool) {
        let ip = |row: &Row| row.result.address;
        self.rows.sort_by(|a, b| {
            let order = match (a.result.values.get(column), b.result.values.get(column)) {
                (Some(x), Some(y)) => x.compare(y, ascending),
                _ => std::cmp::Ordering::Equal,
            };
            // equal values are ordered by address
            order.then_with(|| if ascending { ip(a).cmp(&ip(b)) } else { ip(b).cmp(&ip(a)) })
        });
        self.reindex();
    }

    /// Changes the columns, keeping the values of the ones that remain. The values of new
    /// columns come from the function if they are known without scanning.
    pub fn set_fetchers(&mut self, fetchers: Vec<FetcherId>, known: impl Fn(FetcherId, &HostResult) -> Option<Value>) {
        let old = std::mem::replace(&mut self.fetchers, fetchers);
        for row in &mut self.rows {
            let values = self
                .fetchers
                .iter()
                .map(|fetcher| match old.iter().position(|f| f == fetcher) {
                    Some(i) => row.result.values[i].clone(),
                    None => known(*fetcher, &row.result).unwrap_or(Value::NotScanned),
                })
                .collect();
            row.result.values = values;
        }
    }

    /// Sorts by the status of the hosts: those with open ports first, then alive, dead and unknown
    pub fn sort_by_state(&mut self, best_first: bool) {
        let rank = |row: &Row| (std::cmp::Reverse(row.result.state), matches!(row.change, Change::Lost { .. }));
        self.rows.sort_by(|a, b| {
            let order = rank(a).cmp(&rank(b));
            let order = if best_first { order } else { order.reverse() };
            order.then_with(|| a.result.address.cmp(&b.result.address))
        });
        self.reindex();
    }

    /// Finds a row containing the text, starting from the given one
    pub fn find(&self, text: &str, start: usize, config: &ScannerConfig) -> Option<usize> {
        let text = text.to_lowercase();
        (start..self.rows.len()).find(|i| {
            self.rows[*i].result.values.iter().any(|v| v.display(config).to_lowercase().contains(&text))
        })
    }

    pub fn select_all(&mut self, selected: bool) {
        self.rows.iter_mut().for_each(|row| row.selected = selected);
    }

    pub fn select_where(&mut self, wanted: impl Fn(HostState) -> bool) {
        self.rows.iter_mut().for_each(|row| row.selected = wanted(row.result.state));
    }

    pub fn select_rows_where(&mut self, wanted: impl Fn(&Row) -> bool) {
        self.rows.iter_mut().for_each(|row| row.selected = wanted(row));
    }

    pub fn select_changed(&mut self) {
        self.rows.iter_mut().for_each(|row| row.selected = row.change.is_some());
    }

    pub fn invert_selection(&mut self) {
        self.rows.iter_mut().for_each(|row| row.selected = !row.selected);
    }

    pub fn set_selected(&mut self, index: usize, selected: bool) {
        if let Some(row) = self.rows.get_mut(index) {
            row.selected = selected;
        }
    }

    pub fn selected(&self) -> impl Iterator<Item = (usize, &Row)> {
        self.rows.iter().enumerate().filter(|(_, row)| row.selected)
    }

    pub fn first_selected(&self) -> Option<usize> {
        self.rows.iter().position(|row| row.selected)
    }

    /// The text of the details window and of "Copy details"
    pub fn details(&self, index: usize, config: &ScannerConfig) -> String {
        let Some(row) = self.rows.get(index) else { return String::new() };
        self.fetchers
            .iter()
            .zip(&row.result.values)
            .map(|(fetcher, value)| format!("{}:\t{}\n", fetcher.name(), value.display(config)))
            .collect()
    }
}

pub fn pending_values(address: IpAddr, width: usize) -> Vec<Value> {
    let mut values = vec![Value::Pending; width];
    if let Some(first) = values.first_mut() {
        *first = Value::Address(address);
    }
    values
}

pub fn is_displayed(method: DisplayMethod, state: HostState) -> bool {
    match method {
        DisplayMethod::All => true,
        DisplayMethod::Alive => state.is_present(),
        DisplayMethod::Ports => state == HostState::WithPorts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watch::Activity;

    pub fn result(last: u8, state: HostState, values: Vec<Value>) -> HostResult {
        HostResult { address: IpAddr::from([10, 0, 0, last]), mac: None, state, values, kind: Default::default() }
    }

    fn list() -> ResultList {
        let mut list = ResultList::new(vec![FetcherId::Ip, FetcherId::Ping]);
        list.start_scan("Range".into(), "x".into());
        for (last, ping) in [(3, Value::Millis(5)), (1, Value::NotAvailable), (2, Value::Millis(1))] {
            let state = if ping == Value::NotAvailable { HostState::Dead } else { HostState::Alive };
            list.upsert(result(last, state, vec![Value::Address(IpAddr::from([10, 0, 0, last])), ping]));
        }
        list
    }

    fn order(list: &ResultList) -> Vec<String> {
        list.rows().iter().map(|r| r.result.address.to_string()).collect()
    }

    #[test]
    fn statistics_follow_changes() {
        let mut list = list();
        let info = |l: &ResultList| {
            let i = l.info.as_ref().unwrap();
            (i.alive, i.with_ports)
        };
        assert_eq!(info(&list), (2, 0));
        list.upsert(result(3, HostState::WithPorts, vec![]));
        assert_eq!(info(&list), (2, 1));
        list.upsert(result(3, HostState::Dead, vec![]));
        assert_eq!(info(&list), (1, 0));
        list.set_selected(list.position(IpAddr::from([10, 0, 0, 2])).unwrap(), true);
        assert_eq!(list.reset_selected().len(), 1);
        list.upsert(result(2, HostState::Alive, vec![]));
        assert_eq!(info(&list), (1, 0));
    }

    #[test]
    fn sorting_keeps_index() {
        let mut list = list();
        list.sort(1, true);
        assert_eq!(order(&list), ["10.0.0.2", "10.0.0.3", "10.0.0.1"]);
        list.sort(1, false);
        assert_eq!(order(&list), ["10.0.0.3", "10.0.0.2", "10.0.0.1"]);
        list.sort(0, true);
        assert_eq!(order(&list), ["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
        assert_eq!(list.position(IpAddr::from([10, 0, 0, 3])), Some(2));
    }

    #[test]
    fn removal_and_selection() {
        let mut list = list();
        list.select_where(|s| s == HostState::Dead);
        assert_eq!(list.first_selected(), Some(0), "rows are ordered by address");
        list.invert_selection();
        assert_eq!(list.selected().count(), 2);
        list.remove_selected();
        assert_eq!(order(&list), ["10.0.0.1"]);
        assert_eq!(list.position(IpAddr::from([10, 0, 0, 1])), Some(0));
        list.upsert(result(9, HostState::Alive, vec![]));
        list.retain_displayed(DisplayMethod::Alive);
        assert_eq!(order(&list), ["10.0.0.9"]);
    }

    #[test]
    fn finds_text() {
        let list = list();
        let config = ScannerConfig { not_available_text: "[n/a]".into(), not_scanned_text: "[n/s]".into(), ..Default::default() };
        assert_eq!(list.find("10.0.0.2", 0, &config), Some(1));
        assert_eq!(list.find("[N/A]", 0, &config), Some(0));
        assert_eq!(list.find("10.0.0.1", 1, &config), None);
        assert_eq!(list.details(0, &config), "IP:\t10.0.0.1\nPing:\t[n/a]\n");
    }

    fn with_mac(last: u8, state: HostState, mac: &str) -> HostResult {
        HostResult { mac: Some(mac.into()), ..result(last, state, vec![Value::Address(IpAddr::from([10, 0, 0, last]))]) }
    }

    #[test]
    fn compares_with_earlier_scans() {
        let mut inventory = Inventory::new("range");
        let seen = |last: u8, mac: &str| (IpAddr::from([10, 0, 0, last]), Some(mac.to_string()), None);
        inventory.update(&[seen(1, "AA"), seen(2, "BB"), seen(3, "CC"), seen(4, "DD")], "2026-12-01 10:00");

        let mut list = ResultList::new(vec![FetcherId::Ip, FetcherId::Mac]);
        list.compare_with(Some(inventory), true);
        list.start_scan("Range".into(), "x".into());
        list.upsert(with_mac(1, HostState::Alive, "AA"));
        list.upsert(with_mac(5, HostState::Alive, "BB"));
        list.upsert(with_mac(3, HostState::Alive, "XX"));
        list.upsert(with_mac(6, HostState::Alive, "EE"));
        list.upsert(result(4, HostState::Dead, vec![Value::Address(IpAddr::from([10, 0, 0, 4])), Value::Pending]));
        list.finish_scan(false);

        let changes: Vec<(String, Change)> =
            list.rows().iter().map(|r| (r.result.address.to_string(), r.change.clone())).collect();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let lost = || Change::Lost { last_seen: "2026-12-01 10:00".into() };
        assert_eq!(
            changes,
            [
                ("10.0.0.1".into(), Change::None),
                // BB moved away from .2, so .2 is not lost
                ("10.0.0.3".into(), Change::Replaced { mac: "CC".into() }),
                ("10.0.0.4".into(), lost()),
                ("10.0.0.5".into(), Change::Moved { from: ip("10.0.0.2") }),
                ("10.0.0.6".into(), Change::New),
            ]
        );
        assert_eq!(list.change_counts(), (1, 1, 2));
        // lost hosts stay visible when the dead ones are hidden
        list.retain_displayed(DisplayMethod::Alive);
        assert_eq!(list.len(), 5);
        list.select_changed();
        assert_eq!(list.selected().count(), 4);
        assert_eq!(list.seen().len(), 4, "lost hosts were not seen");
    }

    #[test]
    fn a_device_with_two_addresses_has_not_moved() {
        // a Pi on Wi-Fi (.159, AA) and Ethernet (.160, BB); Linux answers ARP for either
        // address from either interface, so .160 may come back with AA
        let mut inventory = Inventory::new("range");
        let seen = |last: u8, mac: &str| (IpAddr::from([10, 0, 0, last]), Some(mac.to_string()), None);
        inventory.update(&[seen(159, "AA"), seen(160, "BB")], "2026-12-01 10:00");
        for order in [[160u8, 159], [159, 160]] {
            let mut list = ResultList::new(vec![FetcherId::Ip, FetcherId::Mac]);
            list.compare_with(Some(inventory.clone()), true);
            list.start_scan("Range".into(), "x".into());
            for last in order {
                list.upsert(with_mac(last, HostState::Alive, "AA"));
            }
            list.finish_scan(false);
            let changes: Vec<Change> = list.rows().iter().map(|r| r.change.clone()).collect();
            assert_eq!(changes, [Change::None, Change::None], "found in the order {order:?}");
        }
        // and the history keeps both addresses as they are
        inventory.update(&[seen(159, "AA"), seen(160, "AA")], "2026-12-02 10:00");
        assert_eq!(inventory.find(IpAddr::from([10, 0, 0, 160]), Some("BB")).1, Change::None);
        assert_eq!(inventory.find(IpAddr::from([10, 0, 0, 159]), Some("AA")).1, Change::None);
    }

    #[test]
    fn lost_hosts_get_rows_of_their_own() {
        let mut inventory = Inventory::new("range");
        inventory.update(&[(IpAddr::from([10, 0, 0, 7]), Some("AA:BB".into()), Some("printer".into()))], "2026-12-01 10:00");
        let mut list = ResultList::new(vec![FetcherId::Ip, FetcherId::Hostname, FetcherId::Ping]);
        list.compare_with(Some(inventory.clone()), true);
        list.finish_scan(true);
        assert!(list.is_empty(), "an aborted scan says nothing about lost hosts");
        list.compare_with(Some(inventory), true);
        list.finish_scan(false);
        let values = &list.rows()[0].result.values;
        assert_eq!(values[1], Value::Text("printer".into()));
        assert_eq!(values[2], Value::NotScanned);
    }

    #[test]
    fn discovered_hosts_are_filled_in_later() {
        let mut list = ResultList::new(vec![FetcherId::Ip, FetcherId::Mac, FetcherId::MacVendor, FetcherId::Ping]);
        list.start_scan("Range".into(), "x".into());
        let found = [(IpAddr::from([10, 0, 0, 2]), "B8:27:EB:00:00:01".to_string())];
        list.add_discovered(&found, "-", DisplayMethod::Alive);
        let row = &list.rows()[0].result;
        assert_eq!(row.values[1], Value::Text("B8-27-EB-00-00-01".into()));
        assert_eq!(row.values[2], Value::Text("Raspberry Pi Foundation".into()));
        assert_eq!((row.state, &row.values[3]), (HostState::Alive, &Value::Pending));
        assert_eq!(list.info.as_ref().unwrap().alive, 1);
        // the scan of the host has completed already, which the sweep doesn't override
        list.upsert(with_mac(2, HostState::WithPorts, "B8:27:EB:00:00:01"));
        list.add_discovered(&found, "-", DisplayMethod::Alive);
        assert_eq!(list.rows()[0].result.state, HostState::WithPorts);
        list.add_discovered(&[(IpAddr::from([10, 0, 0, 3]), "X".into())], ":", DisplayMethod::Ports);
        assert_eq!(list.len(), 1, "hosts without ports are not shown");
        assert_eq!(list.info.as_ref().unwrap().alive, 1);
    }

    #[test]
    fn live_sweeps_report_joining_and_leaving() {
        let ip = |last: u8| IpAddr::from([10, 0, 0, last]);
        let swept: Vec<IpAddr> = (1..=5).map(ip).collect();
        let mut list = ResultList::new(vec![FetcherId::Ip, FetcherId::Mac, FetcherId::Ping]);
        list.start_scan("Range".into(), "x".into());
        list.upsert(with_mac(1, HostState::Alive, "AA"));
        list.upsert(with_mac(2, HostState::Alive, "BB"));
        let sweep = |list: &mut ResultList, present: &[(u8, &str)]| {
            let found: Vec<(IpAddr, String)> = present.iter().map(|(l, m)| (ip(*l), m.to_string())).collect();
            list.apply_sweep(&found, &swept, ":", "2026-12-17 22:30")
        };

        let activity = sweep(&mut list, &[(1, "AA"), (3, "CC")]);
        assert_eq!(activity, Activity { joined: vec![ip(3)], left: vec![] }, "one missed sweep is not enough");
        assert_eq!(list.rows()[2].change, Change::New);
        assert_eq!(list.rows()[2].result.values[1], Value::Text("CC".into()));

        let activity = sweep(&mut list, &[(1, "AA"), (3, "CC")]);
        assert_eq!(activity, Activity { joined: vec![], left: vec![ip(2)] });
        assert_eq!(list.rows()[1].change, Change::Lost { last_seen: "2026-12-17 22:30".into() });
        assert_eq!(list.rows()[1].result.state, HostState::Dead);
        assert_eq!(list.info.as_ref().unwrap().alive, 2);

        // it comes back
        let activity = sweep(&mut list, &[(1, "AA"), (2, "BB"), (3, "CC")]);
        assert_eq!(activity, Activity { joined: vec![ip(2)], left: vec![] });
        assert_eq!(list.rows()[1].change, Change::None);
        assert_eq!(list.info.as_ref().unwrap().alive, 3);
        // a host found by a sweep in between keeps counting from the start
        sweep(&mut list, &[(2, "BB"), (3, "CC")]);
        sweep(&mut list, &[(1, "AA"), (2, "BB"), (3, "CC")]);
        assert!(sweep(&mut list, &[(2, "BB"), (3, "CC")]).left.is_empty());
    }
}
