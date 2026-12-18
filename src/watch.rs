//! Live mode: sweeping the local network again and again, to notice hosts joining and leaving.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use crate::labels::label;
use crate::net::Cancel;
use crate::net::discover;
use crate::net::inet;

/// How long hosts are given to answer each sweep
const SWEEP_WAIT: Duration = Duration::from_millis(1000);
pub const MIN_INTERVAL: u64 = 5;

pub struct Watch {
    cancel: Cancel,
    /// The hosts present in each sweep, with their MAC addresses
    pub sweeps: Receiver<Vec<(IpAddr, String)>>,
    /// All addresses that are swept
    pub addresses: Vec<IpAddr>,
}

impl Watch {
    /// Watches the addresses of the range that are on a directly connected network
    pub fn start(start: &str, end: &str, interval: Duration, notify: impl Fn() + Send + 'static) -> Result<Self, String> {
        let not_local = || label("text.live.notLocal").to_string();
        let start: Ipv4Addr = start.trim().parse().map_err(|_| not_local())?;
        let end: Ipv4Addr = end.trim().parse().map_err(|_| not_local())?;
        let interfaces = inet::interfaces();
        let interface = inet::interface_for(IpAddr::V4(start), &interfaces)
            .or_else(|| inet::interface_for(IpAddr::V4(end), &interfaces))
            .filter(|i| !i.is_loopback())
            .cloned()
            .ok_or_else(not_local)?;
        let addresses = discover::sweepable(start, end, &interface).ok_or_else(not_local)?;
        let (sender, sweeps) = channel();
        let cancel = Cancel::default();
        let watch = Watch { cancel: cancel.clone(), sweeps, addresses: addresses.iter().map(|a| IpAddr::V4(*a)).collect() };
        let interval = interval.max(Duration::from_secs(MIN_INTERVAL));
        std::thread::Builder::new()
            .name("watch".into())
            .spawn(move || {
                while !cancel.is_cancelled() {
                    let mut found: Vec<(IpAddr, String)> =
                        discover::arp_sweep(&addresses, &interface, SWEEP_WAIT, &cancel).into_iter().collect();
                    found.sort();
                    if cancel.is_cancelled() || sender.send(found).is_err() {
                        return;
                    }
                    notify();
                    cancel.sleep(interval.saturating_sub(SWEEP_WAIT));
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(watch)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Hosts that have joined or left the network in a sweep
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Activity {
    pub joined: Vec<IpAddr>,
    pub left: Vec<IpAddr>,
}

/// A host is considered gone only after missing this many sweeps in a row, because devices
/// in power saving mode don't always answer
pub const MISSES_TO_LEAVE: u8 = 2;
