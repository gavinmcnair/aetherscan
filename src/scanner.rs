//! The scanning engine: feeds addresses to a limited number of threads.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Comments, Config};
use crate::feeders::{Feeder, FeederSpec};
use crate::fetchers::{FetcherId, Fetchers, HostState, Subject};
use crate::net::Cancel;
use crate::net::discover;
use crate::net::inet::{self, is_likely_broadcast};
use crate::value::Value;

const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);
/// Some operations (e.g. DNS) cannot be interrupted, so after this time they are left behind
const KILL_GRACE: Duration = Duration::from_millis(1500);
/// How long hosts are given to answer the ARP requests of the sweep
const SWEEP_WAIT: Duration = Duration::from_millis(1000);
/// For fewer addresses, scanning them is just as quick
const MIN_SWEEP: usize = 4;
/// How long the announcements of services are collected
const SERVICES_DISCOVERY: Duration = Duration::from_millis(4000);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScanState {
    #[default]
    Idle,
    Scanning,
    /// No more addresses are being scanned, waiting for the running threads
    Stopping,
    /// The running threads are being interrupted
    Killing,
}

#[derive(Clone, Debug)]
pub struct HostResult {
    pub address: IpAddr,
    pub mac: Option<String>,
    pub state: HostState,
    pub values: Vec<Value>,
    /// What sort of device it is, for its icon
    pub kind: crate::kinds::Kind,
}

#[derive(Clone, Debug)]
pub enum Event {
    Started { feeder_name: String, feeder_info: String },
    /// The scan could not be started. No more events will follow.
    Failed(String),
    Progress { address: Option<IpAddr>, threads: usize, percent: u8 },
    /// The host has been given to a thread
    Dispatched(IpAddr),
    /// Hosts found present on the local network, with their MAC addresses, before they are scanned
    Discovered(Vec<(IpAddr, String)>),
    Result(HostResult),
    Finished { aborted: bool },
}

pub enum Source {
    New(FeederSpec),
    Rescan { feeder_name: String, feeder_info: String, addresses: Vec<IpAddr> },
}

struct Shared {
    state: Mutex<ScanState>,
    /// Always locked after the state
    feeder: Mutex<Option<Feeder>>,
    active: AtomicUsize,
    cancel: Cancel,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, ScanState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn feeder(&self) -> MutexGuard<'_, Option<Feeder>> {
        self.feeder.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Sends events and wakes up whoever is going to receive them
#[derive(Clone)]
struct Events {
    sender: Sender<Event>,
    notify: Arc<dyn Fn() + Send + Sync>,
}

impl Events {
    fn send(&self, event: Event) {
        // nobody is listening anymore if the scan was left behind
        if self.sender.send(event).is_ok() {
            (self.notify)();
        }
    }
}

/// A running scan
pub struct Scan {
    shared: Arc<Shared>,
    pub events: Receiver<Event>,
    is_rescan: bool,
}

impl Scan {
    pub fn start(
        source: Source,
        config: &Config,
        comments: &Comments,
        notify: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let fetchers = Arc::new(Fetchers::new(config, comments)?);
        let (sender, receiver) = channel();
        let shared = Arc::new(Shared {
            state: Mutex::new(ScanState::Scanning),
            feeder: Mutex::new(None),
            active: AtomicUsize::new(0),
            cancel: Cancel::default(),
        });
        let is_rescan = matches!(source, Source::Rescan { .. });
        let dispatcher = Dispatcher {
            shared: shared.clone(),
            fetchers,
            events: Events { sender, notify: Arc::new(notify) },
            max_threads: config.scanner.max_threads.max(1),
            delay: Duration::from_millis(config.scanner.thread_delay),
            skip_broadcast: config.scanner.skip_broadcast,
        };
        thread::Builder::new()
            .name("dispatcher".into())
            .spawn(move || dispatcher.run(source))
            .map_err(|e| e.to_string())?;
        Ok(Scan { shared, events: receiver, is_rescan })
    }

    pub fn state(&self) -> ScanState {
        *self.shared.state()
    }

    /// The first call lets the running threads finish, the second one interrupts them
    pub fn stop(&self) {
        let mut state = self.shared.state();
        *state = match *state {
            ScanState::Scanning => ScanState::Stopping,
            ScanState::Stopping => {
                self.shared.cancel.cancel();
                ScanState::Killing
            }
            other => other,
        };
    }

    /// Adds more addresses to a rescan in progress. Returns false if it's not possible anymore.
    pub fn add(&self, addresses: &[IpAddr]) -> bool {
        let mut state = self.shared.state();
        if !self.is_rescan || !matches!(*state, ScanState::Scanning | ScanState::Stopping) {
            return false;
        }
        let mut feeder = self.shared.feeder();
        let Some(feeder) = feeder.as_mut() else { return false };
        feeder.add(addresses);
        *state = ScanState::Scanning;
        true
    }
}

impl Drop for Scan {
    fn drop(&mut self) {
        *self.shared.state() = ScanState::Killing;
        self.shared.cancel.cancel();
    }
}

struct Dispatcher {
    shared: Arc<Shared>,
    fetchers: Arc<Fetchers>,
    events: Events,
    max_threads: usize,
    delay: Duration,
    skip_broadcast: bool,
}

impl Dispatcher {
    fn run(self, source: Source) {
        let range = match &source {
            Source::New(FeederSpec::Range { start, end }) => start.trim().parse().ok().zip(end.trim().parse().ok()),
            _ => None,
        };
        let first = match &source {
            Source::Rescan { addresses, .. } => addresses.first().copied(),
            _ => range.map(|(start, _)| IpAddr::V4(start)),
        };
        let feeder = match source {
            Source::New(spec) => spec.create(),
            Source::Rescan { feeder_name, feeder_info, addresses } => {
                Ok(Feeder::rescan(&feeder_name, &feeder_info, addresses))
            }
        };
        match feeder {
            Ok(feeder) => {
                self.events
                    .send(Event::Started { feeder_name: feeder.name.clone(), feeder_info: feeder.info.clone() });
                *self.shared.feeder() = Some(feeder);
            }
            Err(message) => {
                *self.shared.state() = ScanState::Idle;
                self.events.send(Event::Failed(message));
                return;
            }
        }
        // the hosts found by the sweep come first, and absent ones need not be pinged
        if let Some(sweep) = self.discover(range, first) {
            let _ = sweep.join();
        }
        loop {
            self.dispatch();
            self.wait_for_threads();
            let state = self.shared.state();
            // more addresses could have been added in the meantime
            if *state != ScanState::Scanning {
                drop(state);
                let mut state = self.shared.state();
                let aborted = *state == ScanState::Killing;
                *state = ScanState::Idle;
                drop(state);
                self.events.send(Event::Finished { aborted });
                return;
            }
        }
    }

    /// Starts the discovery of the local network, which runs alongside the scanning of hosts.
    /// Returns the thread of the ARP sweep, if there is one.
    fn discover(&self, range: Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)>, first: Option<IpAddr>) -> Option<thread::JoinHandle<()>> {
        let interfaces = inet::interfaces();
        let interface = first
            .and_then(|address| inet::interface_for(address, &interfaces))
            .or_else(|| inet::main_interface(&interfaces))
            .filter(|i| i.address.is_ipv4() && !i.is_loopback())
            .cloned();
        // switches are asked only when their answers are shown, once the sweep has found the hosts
        let survey = {
            let (fetchers, cancel) = (self.fetchers.clone(), self.shared.cancel.clone());
            let wanted = fetchers.selected.contains(&FetcherId::SwitchPort);
            move |found: Vec<IpAddr>| {
                if !wanted {
                    return;
                }
                let _ = thread::Builder::new().name("switches".into()).spawn(move || {
                    let mut candidates = fetchers.config.switch_addresses();
                    candidates.extend(crate::switchports::own_neighbours().into_iter().filter_map(|n| n.address));
                    candidates.extend(found);
                    candidates.sort();
                    candidates.dedup();
                    let community = fetchers.config.snmp_community.clone();
                    fetchers.discovery.locations.set(crate::switchports::survey(&candidates, &community, &cancel));
                });
            }
        };
        let Some(interface) = interface else {
            self.fetchers.discovery.set(Default::default());
            self.fetchers.discovery.ipv6.set(Default::default());
            survey(Vec::new());
            return None;
        };
        if self.fetchers.selected.contains(&FetcherId::Ipv6) {
            let (fetchers, cancel, interface) = (self.fetchers.clone(), self.shared.cancel.clone(), interface.clone());
            let _ = thread::Builder::new().name("ipv6".into()).spawn(move || {
                fetchers.discovery.ipv6.set(crate::net::ipv6::neighbours(&interface, Duration::from_millis(1500), &cancel));
            });
        }
        let (fetchers, cancel) = (self.fetchers.clone(), self.shared.cancel.clone());
        let services_interface = interface.clone();
        let _ = thread::Builder::new().name("services".into()).spawn(move || {
            fetchers.discovery.set(discover::services(&services_interface, SERVICES_DISCOVERY, &cancel));
        });
        let addresses = range.and_then(|(start, end)| discover::sweepable(start, end, &interface)).unwrap_or_default();
        if addresses.len() < MIN_SWEEP {
            survey(Vec::new());
            return None;
        }
        let (events, cancel, fetchers) = (self.events.clone(), self.shared.cancel.clone(), self.fetchers.clone());
        thread::Builder::new()
            .name("sweep".into())
            .spawn(move || {
                let found = discover::arp_sweep(&addresses, &interface, SWEEP_WAIT, &cancel);
                if cancel.is_cancelled() {
                    return;
                }
                let swept = addresses.iter().map(|a| (IpAddr::V4(*a), found.contains_key(&IpAddr::V4(*a)))).collect();
                fetchers.discovery.set_swept(swept);
                survey(found.keys().copied().collect());
                let mut found: Vec<(IpAddr, String)> = found.into_iter().collect();
                found.sort();
                if !found.is_empty() {
                    events.send(Event::Discovered(found));
                }
            })
            .ok()
    }

    fn progress(&self, address: Option<IpAddr>) {
        let percent = self.shared.feeder().as_ref().map_or(0, Feeder::percent_complete);
        self.events.send(Event::Progress { address, threads: self.shared.active.load(Ordering::SeqCst), percent });
    }

    /// Scans until there are addresses left
    fn dispatch(&self) {
        let mut last_progress: Option<Instant> = None;
        loop {
            while self.shared.active.load(Ordering::SeqCst) >= self.max_threads
                && *self.shared.state() == ScanState::Scanning
            {
                thread::sleep(Duration::from_millis(1));
                if last_progress.is_some_and(|t| t.elapsed() >= PROGRESS_INTERVAL) {
                    last_progress = Some(Instant::now());
                    self.progress(None);
                }
            }
            let subject = {
                let mut state = self.shared.state();
                if *state != ScanState::Scanning {
                    return;
                }
                let next = self.shared.feeder().as_mut().and_then(Iterator::next);
                if next.is_none() {
                    // done while holding the lock, so that addresses cannot be added unnoticed
                    *state = ScanState::Stopping;
                }
                next
            };
            let Some(subject) = subject else { return };
            if self.skip_broadcast && is_likely_broadcast(subject.address, subject.interface.as_ref()) {
                continue;
            }
            let address = subject.address;
            self.events.send(Event::Dispatched(address));
            // the delay spreads out the traffic, of which absent hosts get none
            let absent = subject.interface.is_some() && self.fetchers.skips(address);
            self.spawn(subject);
            if last_progress.is_none_or(|t| t.elapsed() >= PROGRESS_INTERVAL) {
                last_progress = Some(Instant::now());
                self.progress(Some(address));
            }
            if !absent {
                self.shared.cancel.sleep(self.delay);
            }
        }
    }

    fn spawn(&self, subject: Subject) {
        /// Decrements the counter even if the thread panics
        struct Active(Arc<Shared>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        loop {
            self.shared.active.fetch_add(1, Ordering::SeqCst);
            let active = Active(self.shared.clone());
            let (subject, fetchers, events) = (subject.clone(), self.fetchers.clone(), self.events.clone());
            let spawned = thread::Builder::new().stack_size(512 * 1024).spawn(move || {
                scan_host(subject, &fetchers, &events, &active.0.cancel);
            });
            // the system may be temporarily out of threads
            if spawned.is_ok() || self.shared.cancel.is_cancelled() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn wait_for_threads(&self) {
        let mut killed_at: Option<Instant> = None;
        let mut last_progress = Instant::now();
        self.progress(None);
        while self.shared.active.load(Ordering::SeqCst) > 0 {
            match *self.shared.state() {
                // more addresses have been added
                ScanState::Scanning => return,
                ScanState::Killing if killed_at.get_or_insert_with(Instant::now).elapsed() > KILL_GRACE => return,
                _ => {}
            }
            thread::sleep(Duration::from_millis(10));
            if last_progress.elapsed() >= PROGRESS_INTERVAL {
                last_progress = Instant::now();
                self.progress(None);
            }
        }
    }
}

fn scan_host(mut subject: Subject, fetchers: &Fetchers, events: &Events, cancel: &Cancel) {
    let mut result = HostResult {
        address: subject.address,
        mac: None,
        state: HostState::Unknown,
        values: vec![Value::Pending; fetchers.selected.len()],
        kind: Default::default(),
    };
    // whether the host is there decides what else is done, even if the ping isn't shown
    fetchers.find_state(&mut subject, cancel);
    for (i, id) in fetchers.selected.iter().enumerate() {
        if subject.aborted || cancel.is_cancelled() {
            result.values[i] = Value::NotScanned;
            continue;
        }
        result.values[i] = fetchers.fetch(*id, &mut subject, cancel);
        result.mac = subject.known_mac().map(str::to_string);
        result.state = subject.state;
        if i + 1 < fetchers.selected.len() {
            events.send(Event::Result(result.clone()));
        }
    }
    // the MAC address identifies the host when comparing scans, even if it's not shown
    if result.state.is_present() && !cancel.is_cancelled() {
        result.mac = subject.mac().map(str::to_string);
        result.kind = fetchers.kind(&mut subject, &result.values, cancel);
    }
    events.send(Event::Result(result));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetchers::FetcherId;

    fn config() -> Config {
        let mut config = Config { selected_fetchers: vec![FetcherId::Ip, FetcherId::Ping], ..Default::default() };
        config.scanner.thread_delay = 0;
        config.scanner.ping_timeout = 500;
        config
    }

    fn range(start: &str, end: &str) -> Source {
        Source::New(FeederSpec::Range { start: start.into(), end: end.into() })
    }

    fn start(source: Source, config: &Config) -> Scan {
        Scan::start(source, config, &Comments::default(), || {}).unwrap()
    }

    fn finish(scan: &Scan) -> (Vec<Event>, bool) {
        let mut events = Vec::new();
        loop {
            match scan.events.recv_timeout(Duration::from_secs(20)).expect("the scan must finish") {
                Event::Finished { aborted } => return (events, aborted),
                event => events.push(event),
            }
        }
    }

    fn dispatched(events: &[Event]) -> usize {
        events.iter().filter(|e| matches!(e, Event::Dispatched(_))).count()
    }

    #[test]
    fn scans_everything() {
        for max_threads in [1, 4, 100] {
            let mut config = config();
            config.scanner.max_threads = max_threads;
            let scan = start(range("127.0.0.0", "127.0.0.20"), &config);
            let (events, aborted) = finish(&scan);
            assert!(!aborted);
            assert_eq!(scan.state(), ScanState::Idle);
            // the network address is skipped
            assert_eq!(dispatched(&events), 20);
            let mut complete = std::collections::HashMap::new();
            let mut max_seen = 0;
            for event in events {
                match event {
                    Event::Result(r) => _ = complete.insert(r.address, r),
                    Event::Progress { threads, .. } => max_seen = threads.max(max_seen),
                    _ => {}
                }
            }
            assert_eq!(complete.len(), 20);
            assert!(complete.values().all(|r| r.state == HostState::Alive && matches!(r.values[1], Value::Millis(_))));
            assert!(max_seen <= max_threads);
        }
    }

    #[test]
    fn reports_invalid_feeder() {
        let scan = start(range("nonsense..", "1.1.1.1"), &config());
        let event = scan.events.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(event, Event::Failed(_)), "{event:?}");
        assert_eq!(scan.state(), ScanState::Idle);
    }

    #[test]
    fn can_be_stopped_and_killed() {
        let mut config = config();
        config.scanner.thread_delay = 10;
        let scan = start(range("127.0.0.1", "127.255.255.254"), &config);
        while !matches!(scan.events.recv().unwrap(), Event::Dispatched(_)) {}
        scan.stop();
        assert_ne!(scan.state(), ScanState::Scanning);
        let (events, aborted) = finish(&scan);
        assert!(!aborted);
        assert!(dispatched(&events) < 10_000);

        // nothing replies from this port-less documentation network, so it has to be killed
        config.scanner.ping_timeout = 60_000;
        let scan = start(range("192.0.2.1", "192.0.2.5"), &config);
        while !matches!(scan.events.recv().unwrap(), Event::Dispatched(_)) {}
        let started = Instant::now();
        scan.stop();
        scan.stop();
        finish(&scan);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn rescan_can_be_extended() {
        let ip = |n: u8| IpAddr::from([127, 0, 0, n]);
        let mut config = config();
        config.scanner.thread_delay = 100;
        let source =
            Source::Rescan { feeder_name: "x".into(), feeder_info: "y".into(), addresses: vec![ip(1), ip(2)] };
        let scan = start(source, &config);
        while !matches!(scan.events.recv().unwrap(), Event::Dispatched(_)) {}
        assert!(scan.add(&[ip(3)]));
        let (events, _) = finish(&scan);
        assert_eq!(dispatched(&events), 2);
        assert!(!scan.add(&[ip(4)]), "already finished");

        let scan = start(range("127.0.0.1", "127.0.0.2"), &config);
        assert!(!scan.add(&[ip(4)]), "not a rescan");
    }
}
