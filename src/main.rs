use std::process::ExitCode;
use std::time::Duration;

use aetherscan::config::Store;
use aetherscan::results::{ResultList, is_displayed, pending_values};
use aetherscan::scanner::{Event, HostResult, Scan, Source};
use aetherscan::history::{self, Change};
use aetherscan::{cli, exporters, labels, net, openers};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = args.iter().position(|a| a == "--inspect") {
        labels::init("en");
        return inspect(&args[i + 1..]);
    }
    if let Some(i) = args.iter().position(|a| a == "--live") {
        labels::init("en");
        return live(&args[i + 1..]);
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{}", cli::usage());
        return ExitCode::SUCCESS;
    }
    // the interface is Wayland only, so X11 must not be used even where it's available
    if let Some(display) = std::env::var_os("DISPLAY") {
        let _ = openers::CHILD_ENV.set(vec![("DISPLAY".into(), display.to_string_lossy().into_owned())]);
        // SAFETY: no other threads exist yet
        unsafe { std::env::remove_var("DISPLAY") };
    }
    net::raise_file_limit();
    let store = Store::user();
    labels::init(&store.load_language());
    let mut config = store.load();

    let args = match args.is_empty() {
        true => None,
        false => match cli::parse(&args) {
            Ok(args) => Some(args),
            Err(e) => {
                eprintln!("{e}\n\n{}", cli::usage());
                return ExitCode::FAILURE;
            }
        },
    };
    if let Some(profile) = args.as_ref().and_then(|a| a.profile) {
        config.selected_fetchers = profile.fetchers();
        config.scanner.ports = profile.ports().into();
    }
    if let Some(args) = args.as_ref().filter(|a| a.quit && a.output.is_some()) {
        return headless(args, &config, &store);
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_none() && std::env::var_os("WAYLAND_SOCKET").is_none() {
        eprintln!("A Wayland session is required. Use -q with -o to scan without the interface.");
        return ExitCode::FAILURE;
    }
    match aetherscan::gui::run(store, config, args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Scans and exports without showing any window
fn headless(args: &cli::Args, config: &aetherscan::config::Config, store: &Store) -> ExitCode {
    let feeder = args.feeder.clone().expect("checked by the parser");
    let output = args.output.as_ref().expect("checked by the caller");
    let scan = match Scan::start(Source::New(feeder), config, &store.load_comments(), || {}) {
        Ok(scan) => scan,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let method = config.gui.display_method;
    let shows_all = method == aetherscan::config::DisplayMethod::All;
    let mut results = ResultList::new(config.selected_fetchers.clone());
    loop {
        match scan.events.recv_timeout(Duration::from_secs(3600)) {
            Ok(Event::Started { feeder_name, feeder_info }) => {
                if config.gui.compare_scans {
                    let inventory = store.load_inventory(&history::inventory_key(&feeder_name, &feeder_info));
                    results.compare_with(Some(inventory).filter(|i| !i.hosts.is_empty()), true);
                }
                results.start_scan(feeder_name, feeder_info);
            }
            Ok(Event::Discovered(found)) => results.add_discovered(&found, &config.mac_separator, method),
            Ok(Event::Failed(message)) => {
                eprintln!("{message}");
                return ExitCode::FAILURE;
            }
            Ok(Event::Dispatched(address)) => {
                results.host_dispatched();
                if shows_all && results.position(address).is_none() {
                    let values = pending_values(address, results.fetchers.len());
                    results.upsert(HostResult { address, mac: None, state: Default::default(), values, kind: Default::default() });
                }
            }
            Ok(Event::Result(result)) => {
                if shows_all || is_displayed(method, result.state) {
                    results.upsert(result);
                }
            }
            Ok(Event::Progress { percent, .. }) => eprint!("\r{percent}%"),
            Ok(Event::Finished { aborted }) => {
                results.finish_scan(aborted);
                if !aborted && config.gui.compare_scans {
                    history::save_inventory(store, &results, &config.scanner.ports);
                }
                break;
            }
            Err(_) => {
                eprintln!("The scan stopped responding");
                return ExitCode::FAILURE;
            }
        }
    }
    eprintln!();
    report_changes(&results);
    match exporters::export(output, &results, false, args.append, &config.scanner) {
        Ok(()) => {
            eprintln!("Saved results to {}", output.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Lists the hosts that differ from earlier scans of the same addresses
fn report_changes(results: &ResultList) {
    let Some(inventory) = &results.inventory else { return };
    let changed: Vec<String> = results
        .rows()
        .iter()
        .filter_map(|row| {
            let address = row.result.address;
            Some(match &row.change {
                Change::None => return None,
                Change::New => format!("  + {address} {}", labels::label("change.new").to_lowercase()),
                Change::Lost { last_seen } => format!("  - {address} {} ({last_seen})", labels::label("change.lost").to_lowercase()),
                Change::Moved { from } => format!("  ~ {address} {} {from}", labels::label("change.moved.info").trim_end()),
                Change::Replaced { mac } => format!("  ~ {address} {} {mac}", labels::label("change.replaced.info").trim_end()),
                Change::NewPorts { ports } => format!("  ! {address} newly open: {}", aetherscan::history::join_ports(ports)),
            })
        })
        .collect();
    eprintln!("{}{}:", labels::label("text.changes.since"), inventory.updated);
    if changed.is_empty() {
        eprintln!("  {}", labels::label("text.changes.none"));
    }
    for line in changed {
        eprintln!("{line}");
    }
}

/// `--inspect ADDRESS [tcp] [udp] [common|top|all]`: inspects one host, printing what was found
fn inspect(args: &[String]) -> ExitCode {
    use aetherscan::inspect::{Inspection, PortSet, Protocols};
    let Some(address) = args.first().and_then(|a| net::inet::resolve(a)) else {
        eprintln!("Usage: aetherscan --inspect ADDRESS [tcp] [udp] [common|top|all]");
        return ExitCode::FAILURE;
    };
    let has = |word: &str| args.iter().any(|a| a == word);
    let protocols = Protocols { tcp: has("tcp") || !has("udp"), udp: has("udp") };
    let ports = if has("all") { PortSet::All } else if has("top") { PortSet::Top1000 } else { PortSet::Common };
    let (sender, receiver) = std::sync::mpsc::channel();
    let sender = std::sync::Mutex::new(sender);
    let inspection = Inspection::start(address, ports, protocols, &Default::default(), move || {
        let _ = sender.lock().map(|s| s.send(()));
    });
    while !inspection.report().finished {
        let _ = receiver.recv_timeout(Duration::from_millis(200));
    }
    let report = inspection.report();
    print!("{}", report.text(address));
    ExitCode::SUCCESS
}

/// `--live START END [SECONDS] [--json]`: sweeps the range again and again, printing each host
/// that joins or leaves, until interrupted
fn live(args: &[String]) -> ExitCode {
    use aetherscan::fetchers::{FetcherId, mac_vendor};
    let json = args.iter().any(|a| a == "--json");
    let words: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let (Some(start), Some(end)) = (words.first(), words.get(1)) else {
        eprintln!("Usage: aetherscan --live START END [SECONDS] [--json]");
        return ExitCode::FAILURE;
    };
    let seconds = words.get(2).and_then(|s| s.parse().ok()).unwrap_or(30u64);
    let watch = match aetherscan::watch::Watch::start(start, end, Duration::from_secs(seconds), || {}) {
        Ok(watch) => watch,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let mut results = ResultList::new(vec![FetcherId::Ip, FetcherId::Mac]);
    let quote = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    let mut first = true;
    if !json {
        eprintln!("Watching {start} – {end} every {seconds} s; Ctrl+C to stop");
    }
    while let Ok(found) = watch.sweeps.recv() {
        let now = history::now();
        let time = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let macs: std::collections::HashMap<_, _> = found.iter().cloned().collect();
        let activity = results.apply_sweep(&found, &watch.addresses, ":", &now);
        let mut events: Vec<(&str, std::net::IpAddr)> = activity.joined.iter().map(|a| (if first { "present" } else { "joined" }, *a)).collect();
        events.extend(activity.left.iter().map(|a| ("left", *a)));
        for (event, address) in events {
            let mac = macs.get(&address).cloned().or_else(|| results.position(address).and_then(|i| results.rows()[i].result.mac.clone()));
            let vendor = mac.as_deref().and_then(mac_vendor).map(str::trim);
            if json {
                let mut line = format!("{{\"time\": {}, \"event\": {}, \"address\": {}", quote(&time), quote(event), quote(&address.to_string()));
                if let Some(mac) = &mac {
                    line += &format!(", \"mac\": {}", quote(mac));
                }
                if let Some(vendor) = vendor {
                    line += &format!(", \"vendor\": {}", quote(vendor));
                }
                line.push('}');
                if !print(&line) {
                    return ExitCode::SUCCESS;
                }
            } else {
                let line = format!("{time}  {event:<8} {address:<16} {:<18} {}", mac.as_deref().unwrap_or(""), vendor.unwrap_or(""));
                if !print(line.trim_end()) {
                    return ExitCode::SUCCESS;
                }
            }
        }
        if first && !json {
            eprintln!("{} present", activity.joined.len());
        }
        first = false;
    }
    ExitCode::SUCCESS
}

/// Prints a line at once, even into a pipe; false once nothing reads it anymore
fn print(line: &str) -> bool {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").and_then(|()| out.flush()).is_ok()
}
