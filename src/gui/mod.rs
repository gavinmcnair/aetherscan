//! The graphical interface.

mod dialogs;
mod inspector;
mod kinds;
mod main_window;
mod style;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};

use eframe::egui::{self, Key, KeyboardShortcut, Modifiers};

use crate::cli::Args;
use crate::config::{Comments, Config, DisplayMethod, Favorite, Store};
use crate::exporters::{self, NAME};
use crate::history::{inventory_key, save_inventory};
use crate::watch::Watch;

/// A host joining or leaving, in live mode
pub struct ActivityEntry {
    pub time: String,
    pub address: IpAddr,
    pub joined: bool,
    pub description: String,
}
use crate::feeders::{FEEDERS, FeederSpec};
use crate::fetchers::{FetcherId, FetcherPrefs, HostState};
use crate::labels::{label, plain};
use crate::net::inet::{self, Interface};
use crate::openers;
use crate::results::{ResultList, is_displayed, pending_values};
use crate::scanner::{Event, Scan, ScanState, Source};
use dialogs::Dialog;

pub use main_window::FeederInputs;

pub fn run(store: Store, config: Config, args: Option<Args>) -> eframe::Result {
    let size = config.gui.window_size;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("aetherscan")
            .with_title(NAME)
            .with_icon(style::window_icon())
            .with_inner_size(size)
            .with_min_inner_size([560.0, 300.0])
            .with_maximized(config.gui.window_maximized),
        event_loop_builder: Some(Box::new(|builder| {
            use winit::platform::wayland::EventLoopBuilderExtWayland;
            builder.with_wayland();
        })),
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(NAME, options, Box::new(move |cc| Ok(Box::new(App::new(cc, store, config, args)))))
}

/// Everything the user can do. Menus, buttons and shortcuts produce these.
#[derive(Clone, Debug)]
pub enum Action {
    StartStop,
    ToggleLive,
    StartConfirmed,
    ContinueScan,
    Load,
    Export { selection: bool, csv: bool },
    ExportConfirmed { selection: bool, csv: bool },
    Quit,
    Goto { state: HostState, forward: bool },
    GotoChange { forward: bool },
    SelectChanged,
    /// Selects the hosts with a value in this column
    /// Shows only the hosts that match, as the filter box does
    Filter(&'static str),
    SaveFilter(String),
    ForgetFilter(usize),
    FocusFilter,
    Profile(crate::profiles::Profile),
    Wake,
    Find,
    FindText { text: String, from_start: bool },
    Details,
    Inspect,
    Rescan,
    Delete,
    CopyIp,
    CopyMac,
    CopyDetails,
    Open(usize),
    EditOpeners,
    AddFavorite,
    SaveFavorite(String),
    EditFavorites,
    OpenFavorite(usize),
    Preferences(usize),
    SelectFetchers,
    ToggleColumn(FetcherId),
    FetcherPreferences(FetcherId),
    AboutFetcher(FetcherId),
    Statistics,
    Select(fn(HostState) -> bool),
    InvertSelection,
    SelectAll,
    /// Sorting by the status, or by the values of a column
    SortBy(Option<usize>),
    SetDisplay(DisplayMethod),
    SelectFeeder(usize),
    ResolveHostname,
    UseInterface(Interface),
    ApplyNetmask,
    BrowseFeederFile,
    GettingStarted,
    CommandLineUsage,
    About,
    OpenUrl(&'static str),
    Error(String),
}

/// Things that happen in other threads
enum Background {
    LocalInfo { hostname: String, interface: Option<Interface> },
    Resolved { address: IpAddr, name: Option<String> },
    ResolveFailed,
    File { purpose: FilePurpose, path: PathBuf },
    Theme(bool),
}

#[derive(Clone, Copy, Debug)]
enum FilePurpose {
    Export { selection: bool, csv: bool },
    Load,
    Feeder,
}

/// The widths of the columns, measured from their contents
pub struct ColumnCache {
    pub at: std::time::Instant,
    pub len: usize,
    pub fetchers: Vec<FetcherId>,
    pub widths: Vec<f32>,
    /// The width of the table they were fitted into
    pub room: f32,
}

#[derive(Default)]
struct Status {
    text: Option<String>,
    threads: usize,
    percent: u8,
}

pub struct App {
    store: Store,
    config: Config,
    comments: Comments,
    results: ResultList,
    scan: Option<Scan>,
    /// Whether all hosts are shown, decided when the scan started
    scan_shows_all: bool,
    /// The scan covers all addresses of the feeder, so it can be compared with earlier ones
    full_scan: bool,
    /// Live mode is on, though the watching may start only after a scan
    live: bool,
    watch: Option<Watch>,
    /// Hosts that have joined in live mode, waiting to be scanned
    pending_rescan: Vec<IpAddr>,
    /// The running scan was started by live mode, so it shows no statistics
    auto_scan: bool,
    activity: Vec<ActivityEntry>,
    inspectors: Vec<inspector::Inspector>,
    free_ip: Option<crate::freeip::Finder>,
    /// A short message for the status bar, and when it was given
    notice: Option<(String, std::time::Instant)>,
    status: Status,
    feeders: FeederInputs,
    /// The name of the favorite or the feeder, for the window title
    title: String,
    shown_title: String,
    sort: Option<(Option<usize>, bool)>,
    column_cache: Option<ColumnCache>,
    /// The row moved to with the keyboard, also the start of a shift-click selection
    cursor: Option<usize>,
    /// Only rows with this text are shown
    filter: String,
    /// The rows shown, when filtered
    visible: Option<Vec<usize>>,
    scroll_to: Option<usize>,
    dialogs: Vec<Dialog>,
    last_find: String,
    interface_menu: Option<Vec<Interface>>,
    icons: style::Icons,
    sender: Sender<Background>,
    receiver: Receiver<Background>,
    ctx: egui::Context,
    /// Command line: file to export to after the scan
    output: Option<(PathBuf, bool)>,
    start_requested: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext, store: Store, config: Config, args: Option<Args>) -> Self {
        Self::with_context(cc.egui_ctx.clone(), store, config, args)
    }

    fn with_context(ctx: egui::Context, store: Store, mut config: Config, args: Option<Args>) -> Self {
        ctx.set_fonts(style::fonts(crate::labels::language()));
        style::apply(&ctx);
        // AETHERSCAN_THEME=light or dark sets the theme, rather than the desktop's choice
        let pinned = std::env::var("AETHERSCAN_THEME").ok().and_then(|t| match t.as_str() {
            "light" => Some(egui::Theme::Light),
            "dark" => Some(egui::Theme::Dark),
            _ => None,
        });
        ctx.set_theme(pinned.unwrap_or(egui::Theme::Dark));
        ctx.data_mut(|d| d.insert_temp(egui::Id::new("theme.pinned"), pinned.is_some()));
        ctx.options_mut(|o| o.zoom_with_keyboard = true);
        let (sender, receiver) = channel();
        spawn_background(&sender, &ctx, || style::prefers_dark().map(Background::Theme));
        spawn_background(&sender, &ctx, || {
            let interfaces = inet::interfaces();
            let interface = inet::main_interface(&interfaces).cloned();
            Some(Background::LocalInfo { hostname: inet::local_hostname(), interface })
        });

        let mut feeders = FeederInputs::default();
        feeders.active = config.gui.active_feeder.min(FEEDERS.len() - 1);
        let mut dialogs = Vec::new();
        let (mut output, mut start_requested, mut inspect) = (None, false, None);
        if let Some(args) = args {
            if let Some(spec) = &args.feeder {
                feeders.set(spec);
            }
            output = args.output.map(|path| (path, args.append));
            start_requested = args.start;
            inspect = args.inspect;
        } else if config.gui.first_run {
            config.gui.first_run = false;
            dialogs.push(Dialog::getting_started());
        }
        let mut app = App {
            comments: store.load_comments(),
            results: ResultList::new(config.selected_fetchers.clone()),
            store,
            config,
            scan: None,
            scan_shows_all: false,
            full_scan: false,
            live: false,
            watch: None,
            pending_rescan: Vec::new(),
            auto_scan: false,
            activity: Vec::new(),
            inspectors: Vec::new(),
            free_ip: None,
            notice: None,
            status: Status::default(),
            title: String::new(),
            shown_title: String::new(),
            feeders,
            sort: None,
            column_cache: None,
            cursor: None,
            filter: String::new(),
            visible: None,
            scroll_to: None,
            dialogs,
            last_find: String::new(),
            interface_menu: None,
            icons: style::Icons::load(&ctx),
            sender,
            receiver,
            ctx,
            output,
            start_requested,
        };
        app.title = label(FEEDERS[app.feeders.active].id).into();
        app.save_config();
        // debug builds can open a dialog at once, for screenshots of it
        #[cfg(debug_assertions)]
        match std::env::var("AETHERSCAN_DIALOG").as_deref() {
            Ok("prefs") => app.dialogs.push(Dialog::preferences(&app.config, 0)),
            Ok("ports") => app.dialogs.push(Dialog::preferences(&app.config, 1)),
            Ok("display") => app.dialogs.push(Dialog::preferences(&app.config, 2)),
            Ok("stats") => app.dialogs.push(Dialog::Statistics),
            Ok("columns") => app.dialogs.push(Dialog::select_fetchers(&app.config.selected_fetchers)),
            Ok("guide") => app.dialogs.push(Dialog::getting_started()),
            Ok("about") => app.dialogs.push(Dialog::About),
            Ok("favorites") => app.dialogs.push(Dialog::EditFavorites { favorites: Vec::new(), selected: None, renaming: None }),
            Ok("openers") => app.dialogs.push(Dialog::edit_openers(&app.config.openers)),
            _ => {}
        }
        #[cfg(debug_assertions)]
        if let Ok(filter) = std::env::var("AETHERSCAN_FILTER") {
            app.filter = filter;
        }
        if let Some(address) = inspect {
            let known = inspector::Known::default();
            app.inspectors.push(inspector::Inspector::new(address, known, &app.config.scanner, &app.ctx));
        }
        app
    }

    fn save_config(&self) {
        self.store.save(&self.config);
    }

    fn state(&self) -> ScanState {
        self.scan.as_ref().map_or(ScanState::Idle, Scan::state)
    }

    fn is_idle(&self) -> bool {
        self.state() == ScanState::Idle
    }

    fn error(&mut self, message: impl Into<String>) {
        self.dialogs.push(Dialog::message(plain("text.userError"), message.into()));
    }

    fn spawn(&self, work: impl FnOnce() -> Option<Background> + Send + 'static) {
        spawn_background(&self.sender, &self.ctx, work);
    }

    fn process_background(&mut self) {
        while let Ok(message) = self.receiver.try_recv() {
            match message {
                Background::Theme(dark) => {
                    if !self.ctx.data(|d| d.get_temp(egui::Id::new("theme.pinned")).unwrap_or(false)) {
                        self.ctx.set_theme(if dark { egui::Theme::Dark } else { egui::Theme::Light })
                    }
                }
                Background::LocalInfo { hostname, interface } => self.feeders.fill_local(&hostname, interface.as_ref()),
                Background::Resolved { address, name } => self.feeders.resolved(address, name),
                Background::ResolveFailed => self.error(label("exception.FeederException.invalidHostname")),
                Background::File { purpose, path } => match purpose {
                    FilePurpose::Feeder => self.feeders.file = path.to_string_lossy().into_owned(),
                    FilePurpose::Load => self.load(&path),
                    FilePurpose::Export { selection, csv } => {
                        let only_selected = selection;
                        // the format comes from the extension, which may have been left out
                        let path = if csv && path.extension().is_none() { path.with_extension("csv") } else { path };
                        self.status.text = Some(label("state.exporting").into());
                        let result = exporters::export(&path, &self.results, only_selected, false, &self.config.scanner);
                        self.status.text = None;
                        if let Err(e) = result {
                            self.error(e);
                        }
                    }
                },
            }
        }
    }

    fn process_scan_events(&mut self) {
        let Some(scan) = &self.scan else { return };
        let events: Vec<Event> = scan.events.try_iter().take(50_000).collect();
        if events.len() == 50_000 {
            // continue in the next frame to keep the interface responsive
            self.ctx.request_repaint();
        }
        let method = self.config.gui.display_method;
        for event in events {
            match event {
                Event::Started { feeder_name, feeder_info } => {
                    if self.full_scan {
                        let inventory = self.config.gui.compare_scans.then(|| self.store.load_inventory(&inventory_key(&feeder_name, &feeder_info)));
                        // the first scan has nothing to compare with
                        let inventory = inventory.filter(|i| !i.hosts.is_empty());
                        self.results.compare_with(inventory, true);
                    }
                    self.results.start_scan(feeder_name, feeder_info);
                }
                Event::Discovered(found) => self.results.add_discovered(&found, &self.config.mac_separator, method),
                Event::Failed(message) => {
                    self.scan = None;
                    self.error(message);
                    return;
                }
                Event::Dispatched(address) => {
                    self.results.host_dispatched();
                    if self.scan_shows_all && self.results.position(address).is_none() {
                        let values = pending_values(address, self.results.fetchers.len());
                        self.results.upsert(crate::scanner::HostResult {
                            address,
                            mac: None,
                            state: HostState::Unknown,
                            values,
                            kind: Default::default(),
                        });
                    }
                }
                Event::Result(result) => {
                    if self.scan_shows_all || is_displayed(method, result.state) {
                        self.results.upsert(result);
                    }
                }
                Event::Progress { address, threads, percent } => {
                    if let Some(address) = address {
                        self.status.text = Some(format!("{}{address}", label("state.scanning")));
                    }
                    self.status.threads = threads;
                    self.status.percent = percent;
                }
                Event::Finished { aborted } => {
                    self.results.finish_scan(aborted);
                    if self.full_scan && !aborted && self.config.gui.compare_scans {
                        save_inventory(&self.store, &self.results, &self.config.scanner.ports);
                    }
                    self.scan = None;
                    self.status = Status::default();
                    self.scan_finished();
                    return;
                }
            }
        }
        if let Some(scan) = &self.scan {
            self.status.text = match scan.state() {
                ScanState::Stopping => Some(label("state.waitForThreads").into()),
                ScanState::Killing => Some(label("state.killingThreads").into()),
                _ => self.status.text.take(),
            };
        }
    }

    fn scan_finished(&mut self) {
        // the values have changed since the widths were measured
        self.column_cache = None;
        if let Some((path, append)) = self.output.take() {
            let result = exporters::export(&path, &self.results, false, append, &self.config.scanner);
            if let Err(e) = result {
                self.error(e);
            }
        }
        if self.full_scan {
            self.find_free_ip();
        }
        if self.config.gui.show_scan_stats && !std::mem::take(&mut self.auto_scan) {
            self.dialogs.retain(|d| !matches!(d, Dialog::Statistics));
            self.dialogs.push(Dialog::Statistics);
        }
    }

    /// Looks for the next free address, in the range of the preferences or the scanned one
    fn find_free_ip(&mut self) {
        let range = crate::freeip::parse_range(&self.config.gui.free_ip_range)
            .or_else(|| Some((self.feeders.range.start.trim().parse().ok()?, self.feeders.range.end.trim().parse().ok()?)));
        let Some((start, end)) = range else {
            self.free_ip = None;
            return;
        };
        // in use now, or recently enough that it may come back
        let mut in_use: std::collections::HashSet<IpAddr> =
            self.results.rows().iter().filter(|r| r.result.state.is_present()).map(|r| r.result.address).collect();
        if let Some(inventory) = &self.results.inventory {
            let days = i64::from(self.config.gui.free_ip_avoid_days);
            let cutoff = (chrono::Local::now() - chrono::Duration::days(days)).format("%Y-%m-%d %H:%M").to_string();
            in_use.extend(inventory.hosts.iter().filter(|h| h.last_seen >= cutoff).map(|h| h.address));
        }
        let ctx = self.ctx.clone();
        self.free_ip = Some(crate::freeip::Finder::start(start, end, in_use, move || ctx.request_repaint()));
    }

    fn start_scan(&mut self, source: Source, clear: bool, shows_all: bool) {
        self.full_scan = clear;
        self.auto_scan = false;
        if clear {
            self.results = ResultList::new(self.config.selected_fetchers.clone());
            self.sort = None;
            self.cursor = None;
        }
        let ctx = self.ctx.clone();
        match Scan::start(source, &self.config, &self.comments, move || ctx.request_repaint()) {
            Ok(scan) => {
                self.scan = Some(scan);
                self.scan_shows_all = shows_all;
                self.status = Status::default();
            }
            Err(e) => self.error(e),
        }
    }

    fn start_new_scan(&mut self, clear: bool) {
        let spec = self.feeders.spec();
        let shows_all = self.config.gui.display_method == DisplayMethod::All;
        self.start_scan(Source::New(spec), clear, shows_all);
    }

    /// Opens a window on the host of the row, or brings its window to the front
    fn inspect(&mut self, row: usize) {
        let Some(data) = self.results.get(row) else { return };
        let result = &data.result;
        let scanner = &self.config.scanner;
        let known = inspector::Known {
            state: result.state,
            kind: result.kind,
            mac: result.mac.clone(),
            values: self.results.fetchers.iter().zip(&result.values).map(|(f, v)| (f.name().to_string(), v.display(scanner))).collect(),
            comment: self.comments.get(result.address, result.mac.as_deref()).unwrap_or_default().into(),
            history: self.results.inventory.as_ref().and_then(|inventory| {
                let (index, _) = inventory.find(result.address, result.mac.as_deref());
                index.map(|i| inventory.hosts[i].describe())
            }),
            change: Some(data.change.describe()).filter(|c| !c.is_empty()),
            timeline: self
                .results
                .inventory
                .as_ref()
                .and_then(|inventory| {
                    let (index, _) = inventory.find(result.address, result.mac.as_deref());
                    let presence = inventory.hosts[index?].presence;
                    let n = inventory.scans.len();
                    Some(inventory.scans.iter().enumerate().map(|(i, time)| (time.clone(), presence >> (n - 1 - i) & 1 == 1)).collect())
                })
                .unwrap_or_default(),
        };
        let address = result.address;
        self.inspectors.retain(|i| i.address != address);
        self.inspectors.push(inspector::Inspector::new(address, known, scanner, &self.ctx));
    }

    /// Changes the columns, keeping the results
    pub(super) fn set_columns(&mut self, fetchers: Vec<FetcherId>) {
        let (comments, separator) = (&self.comments, self.config.mac_separator.clone());
        self.results.set_fetchers(fetchers.clone(), |fetcher, result| {
            let mac = result.mac.as_deref();
            match fetcher {
                FetcherId::Mac => mac.map(|m| crate::value::Value::Text(m.replace(':', &separator))),
                FetcherId::MacVendor => mac.and_then(crate::fetchers::mac_vendor).map(|v| crate::value::Value::Text(v.into())),
                FetcherId::Comment => comments.get(result.address, mac).map(|c| crate::value::Value::Text(c.into())),
                _ => None,
            }
        });
        self.config.selected_fetchers = fetchers;
        self.sort = None;
        self.column_cache = None;
        self.save_config();
    }

    fn selected_addresses(&self) -> Vec<IpAddr> {
        self.results.selected().map(|(_, row)| row.result.address).collect()
    }

    fn require_selection(&self) -> Result<usize, String> {
        if self.results.is_empty() {
            return Err(label("exception.UserErrorException.commands.noResults").into());
        }
        self.results.first_selected().ok_or_else(|| label("exception.UserErrorException.commands.noSelection").into())
    }

    fn select_only(&mut self, index: usize) {
        self.results.select_all(false);
        self.results.set_selected(index, true);
        self.cursor = Some(index);
        self.scroll_to = Some(index);
    }

    fn load(&mut self, path: &std::path::Path) {
        let loaded = std::fs::read(path)
            .map_err(|_| label("exception.UserErrorException.fileLoad.failed").to_string())
            .and_then(|bytes| {
                let text = String::from_utf8_lossy(&bytes);
                if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("json")) {
                    exporters::load_json(&text, &self.config.selected_fetchers, &self.config.scanner)
                } else {
                    exporters::load_txt(&text, &self.config.selected_fetchers, &self.config.scanner)
                }
            });
        match loaded {
            Ok(loaded) => {
                self.results = ResultList::new(self.config.selected_fetchers.clone());
                let (first, last) = (loaded.results.first().map(|r| r.address), loaded.results.last().map(|r| r.address));
                let info = first.zip(last).map(|(a, b)| format!("{a} - {b}")).unwrap_or_default();
                self.results.start_scan(label("feeder.range").into(), info);
                for result in loaded.results {
                    self.results.host_dispatched();
                    self.results.upsert(result);
                }
                self.results.finish_scan(false);
                self.sort = None;
                if let Some((next, end)) = loaded.resume {
                    self.feeders.active = 0;
                    self.feeders.range.start = next.to_string();
                    self.feeders.range.end = end.to_string();
                    self.feeders.range.end_unedited = false;
                    let last = last.map(|a| a.to_string()).unwrap_or_default();
                    let text = label("text.scan.resume").replace("%LASTIP", &last).replace("%ENDIP", &end.to_string());
                    self.dialogs.push(Dialog::confirm(plain("menu.scan.load"), text, Action::ContinueScan));
                }
            }
            Err(e) => self.error(e),
        }
    }

    fn choose_file(&self, purpose: FilePurpose) {
        let mut dialog = rfd::FileDialog::new();
        dialog = match purpose {
            FilePurpose::Export { selection, csv } => {
                let title = plain(if selection { "title.exportSelection" } else { "title.exportAll" });
                let first = if csv { exporters::Format::Csv } else { exporters::Format::Txt };
                let mut dialog = dialog.set_title(title).set_file_name(format!("scan.{}", first.extension()));
                // the first filter is the one selected
                let others = exporters::Format::ALL.into_iter().filter(|f| *f != first);
                for format in std::iter::once(first).chain(others) {
                    dialog = dialog.add_filter(format.label(), &[format.extension()]);
                }
                dialog
            }
            FilePurpose::Load => dialog
                .set_title(plain("title.load"))
                .add_filter(label("text.load.filter"), &["txt", "json"])
                .add_filter(exporters::Format::Json.label(), &["json"])
                .add_filter(exporters::Format::Txt.label(), &["txt"]),
            FilePurpose::Feeder => dialog.set_title(plain("feeder.file.browse")),
        };
        self.spawn(move || {
            let path = match purpose {
                FilePurpose::Export { .. } => dialog.save_file(),
                _ => dialog.pick_file(),
            }?;
            Some(Background::File { purpose, path })
        });
    }

    fn run(&mut self, action: Action) {
        if let Err(e) = self.try_run(action) {
            self.error(e);
        }
    }

    fn try_run(&mut self, action: Action) -> Result<(), String> {
        let idle = self.is_idle();
        match action {
            Action::StartStop => match &self.scan {
                Some(scan) => scan.stop(),
                None if self.config.gui.ask_scan_confirmation && !self.results.is_empty() => {
                    self.dialogs.push(Dialog::confirm(
                        label("text.scan.new").into(),
                        label("text.scan.confirmation").into(),
                        Action::StartConfirmed,
                    ));
                }
                None => self.start_new_scan(true),
            },
            Action::ToggleLive => {
                self.live = !self.live;
                self.watch = None;
                if self.live && self.results.is_empty() && idle {
                    self.start_new_scan(true);
                }
            }
            Action::StartConfirmed => {
                if idle {
                    self.start_new_scan(true);
                }
            }
            Action::ContinueScan => {
                if idle {
                    self.start_new_scan(false);
                }
            }
            Action::Load => {
                if idle {
                    self.choose_file(FilePurpose::Load);
                }
            }
            Action::Export { selection, csv } => {
                if self.results.is_empty() {
                    return Err(label("exception.UserErrorException.commands.noResults").into());
                }
                if idle {
                    self.choose_file(FilePurpose::Export { selection, csv });
                } else {
                    self.dialogs.push(Dialog::confirm(
                        NAME.into(),
                        label("exception.ExporterException.scanningInProgress").into(),
                        Action::ExportConfirmed { selection, csv },
                    ));
                }
            }
            Action::ExportConfirmed { selection, csv } => self.choose_file(FilePurpose::Export { selection, csv }),
            Action::Quit => self.ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Action::Goto { state, forward } => {
                let count = self.results.len();
                let current = self.results.first_selected();
                let positions: Box<dyn Iterator<Item = usize>> = match (forward, current) {
                    (true, Some(c)) => Box::new((c + 1..count).chain(0..=c)),
                    (true, None) => Box::new(0..count),
                    (false, Some(c)) => Box::new((0..c).rev().chain((c..count).rev())),
                    (false, None) => Box::new((0..count).rev()),
                };
                let rows = self.results.rows();
                if let Some(found) = positions.into_iter().find(|i| state.matches(rows[*i].result.state)) {
                    self.select_only(found);
                }
            }
            Action::GotoChange { forward } => {
                let count = self.results.len();
                let current = self.results.first_selected();
                let positions: Vec<usize> = match (forward, current) {
                    (true, Some(c)) => (c + 1..count).chain(0..=c).collect(),
                    (true, None) => (0..count).collect(),
                    (false, Some(c)) => (0..c).rev().chain((c..count).rev()).collect(),
                    (false, None) => (0..count).rev().collect(),
                };
                let rows = self.results.rows();
                if let Some(found) = positions.into_iter().find(|i| rows[*i].change.is_some()) {
                    self.select_only(found);
                }
            }
            Action::Profile(profile) => {
                if idle {
                    self.config.scanner.ports = profile.ports().to_string();
                    self.set_columns(profile.fetchers());
                }
            }
            Action::FocusFilter => {
                self.ctx.memory_mut(|m| m.request_focus(egui::Id::new("filter")));
            }
            Action::Wake => {
                self.require_selection()?;
                let interfaces = inet::interfaces();
                let mut woken = 0;
                for (_, row) in self.results.selected() {
                    let Some(mac) = &row.result.mac else { continue };
                    let IpAddr::V4(address) = row.result.address else { continue };
                    let broadcast = inet::interface_for(row.result.address, &interfaces).and_then(|i| match i.broadcast {
                        Some(IpAddr::V4(b)) => Some(b),
                        _ => None,
                    });
                    if crate::net::wol::wake(mac, broadcast, Some(address)).is_ok() {
                        woken += 1;
                    }
                }
                let key = if woken == 0 { "text.wake.none" } else { "text.wake.sent" };
                self.notice = Some((label(key).replace("%N", &woken.to_string()), std::time::Instant::now()));
            }
            // a second click on the same shows everything again
            Action::Filter(text) => {
                self.filter = if self.filter.trim() == text { String::new() } else { text.to_string() };
            }
            Action::SaveFilter(text) => {
                self.config.gui.saved_filters.push(text);
                self.save_config();
            }
            Action::ForgetFilter(index) => {
                if index < self.config.gui.saved_filters.len() {
                    self.config.gui.saved_filters.remove(index);
                    self.save_config();
                }
            }
            Action::SelectChanged => {
                self.results.select_changed();
                self.cursor = self.results.first_selected();
                self.scroll_to = self.cursor;
            }
            Action::Find => {
                self.dialogs.push(Dialog::input(dialogs::InputPurpose::Find, self.last_find.clone()));
            }
            Action::FindText { text, from_start } => {
                self.last_find = text.clone();
                let start = if from_start { 0 } else { self.results.first_selected().map_or(0, |i| i + 1) };
                match self.results.find(&text, start, &self.config.scanner) {
                    Some(found) => self.select_only(found),
                    None if start > 0 => self.dialogs.push(Dialog::confirm(
                        plain("title.find"),
                        format!("{}\n{}", label("text.find.notFound"), label("text.find.restart")),
                        Action::FindText { text, from_start: true },
                    )),
                    None => self.dialogs.push(Dialog::message(plain("title.find"), label("text.find.notFound").into())),
                }
            }
            Action::Details => {
                let row = self.require_selection()?;
                self.inspect(row);
            }
            Action::Inspect => {
                self.require_selection()?;
                let rows: Vec<usize> = (0..self.results.len()).filter(|i| self.results.get(*i).is_some_and(|r| r.selected)).take(4).collect();
                for row in rows {
                    self.inspect(row);
                }
            }
            Action::Rescan => {
                self.require_selection()?;
                // addresses can be added to a rescan that is still in progress
                if let Some(scan) = &self.scan {
                    let addresses = self.selected_addresses();
                    if scan.add(&addresses) {
                        self.results.reset_selected();
                    }
                    return Ok(());
                }
                let addresses = self.results.reset_selected();
                let info = self.results.info.clone();
                let source = Source::Rescan {
                    feeder_name: info.as_ref().map_or_else(|| label(FEEDERS[0].id).into(), |i| i.feeder_name.clone()),
                    feeder_info: info.map(|i| i.feeder_info).unwrap_or_default(),
                    addresses,
                };
                self.start_scan(source, false, true);
            }
            Action::Delete => {
                if idle {
                    let first = self.results.first_selected();
                    self.results.remove_selected();
                    if let Some(first) = first.filter(|f| *f < self.results.len()) {
                        self.select_only(first);
                    }
                }
            }
            Action::CopyIp => {
                let row = self.require_selection()?;
                self.ctx.copy_text(self.results.rows()[row].result.address.to_string());
            }
            Action::CopyMac => {
                let row = self.require_selection()?;
                let mac = self.results.value(row, FetcherId::Mac).map(|v| v.display(&self.config.scanner));
                self.ctx.copy_text(mac.unwrap_or_default());
            }
            Action::CopyDetails => {
                let row = self.require_selection()?;
                self.ctx.copy_text(self.results.details(row, &self.config.scanner));
            }
            Action::Open(index) => {
                self.require_selection()?;
                let opener = self.config.openers.get(index).cloned().ok_or("No such opener")?;
                let rows: Vec<usize> = self.results.selected().map(|(i, _)| i).collect();
                for row in rows {
                    let command = openers::prepare(&opener.exec, &self.results, row, &self.config.scanner)?;
                    openers::launch(&opener, &command)?;
                }
            }
            Action::EditOpeners => self.dialogs.push(Dialog::edit_openers(&self.config.openers)),
            Action::AddFavorite => {
                let name = format!("{}: {}", label(FEEDERS[self.feeders.active].id), self.feeders.spec().parts().join(" - "));
                self.dialogs.push(Dialog::input(dialogs::InputPurpose::AddFavorite, name));
            }
            Action::SaveFavorite(name) => {
                if self.config.favorites.iter().any(|f| f.name == name) {
                    return Err(label("exception.UserErrorException.favorite.alreadyExists").into());
                }
                let spec = self.feeders.spec();
                self.title = name.clone();
                self.config.favorites.push(Favorite { name, feeder: spec.id().into(), parts: spec.parts() });
                self.save_config();
            }
            Action::EditFavorites => self.dialogs.push(Dialog::EditFavorites {
                favorites: self.config.favorites.clone(),
                selected: None,
                renaming: None,
            }),
            Action::OpenFavorite(index) => {
                let favorite = self.config.favorites.get(index).cloned().ok_or("No such favorite")?;
                let spec = FeederSpec::from_parts(&favorite.feeder, &favorite.parts).ok_or("Invalid favorite")?;
                self.feeders.set(&spec);
                self.config.gui.active_feeder = self.feeders.active;
                self.title = favorite.name;
                if idle {
                    self.run(Action::StartStop);
                }
            }
            Action::Preferences(tab) => {
                if idle {
                    self.dialogs.push(Dialog::preferences(&self.config, tab));
                }
            }
            Action::SelectFetchers => {
                if idle {
                    self.dialogs.push(Dialog::select_fetchers(&self.config.selected_fetchers));
                }
            }
            Action::ToggleColumn(fetcher) => {
                if idle && fetcher != FetcherId::Ip {
                    let mut fetchers = self.config.selected_fetchers.clone();
                    match fetchers.iter().position(|f| *f == fetcher) {
                        Some(i) => _ = fetchers.remove(i),
                        None => {
                            // after the columns that come before it in the list of all of them
                            let rank = |f: &FetcherId| FetcherId::ALL.iter().position(|a| a == f);
                            let at = fetchers.iter().rposition(|f| rank(f) < rank(&fetcher)).map_or(fetchers.len(), |i| i + 1);
                            fetchers.insert(at, fetcher);
                        }
                    }
                    self.set_columns(fetchers);
                }
            }
            Action::FetcherPreferences(fetcher) => {
                if idle {
                    match fetcher.prefs() {
                        Some(FetcherPrefs::Scanning) => self.run(Action::Preferences(0)),
                        Some(FetcherPrefs::Ports) => self.run(Action::Preferences(1)),
                        Some(FetcherPrefs::Mac) => {
                            self.dialogs.push(Dialog::MacPrefs { separator: self.config.mac_separator.clone() })
                        }
                        Some(FetcherPrefs::PortText) => {
                            self.dialogs.push(Dialog::port_text(fetcher, &self.config.port_text(fetcher)))
                        }
                        None => return Err(label("exception.FetcherException.preferences.notAvailable").into()),
                    }
                }
            }
            Action::AboutFetcher(fetcher) => self.dialogs.push(Dialog::message(
                format!("{}{}", label("text.fetchers.info"), fetcher.name()),
                fetcher.info().into(),
            )),
            Action::Statistics => {
                if self.results.info.is_none() {
                    return Err(label("exception.UserErrorException.commands.noResults").into());
                }
                self.dialogs.retain(|d| !matches!(d, Dialog::Statistics));
                self.dialogs.push(Dialog::Statistics);
            }
            Action::Select(wanted) => {
                if idle {
                    self.results.select_where(wanted);
                }
            }
            Action::InvertSelection => {
                if idle {
                    self.results.invert_selection();
                }
            }
            Action::SelectAll => match &self.visible {
                Some(visible) => {
                    self.results.select_all(false);
                    for i in visible.clone() {
                        self.results.set_selected(i, true);
                    }
                }
                None => self.results.select_all(true),
            },
            Action::SortBy(column) => {
                if idle {
                    let ascending = match self.sort {
                        Some((c, ascending)) if c == column => !ascending,
                        _ => true,
                    };
                    let selected = self.selected_addresses();
                    match column {
                        Some(column) => self.results.sort(column, ascending),
                        None => self.results.sort_by_state(ascending),
                    }
                    self.sort = Some((column, ascending));
                    self.cursor = selected.first().and_then(|a| self.results.position(*a));
                    self.scroll_to = self.cursor;
                }
            }
            Action::SetDisplay(method) => {
                self.config.gui.display_method = method;
                self.save_config();
                if idle && !self.results.is_empty() {
                    self.results.retain_displayed(method);
                    self.cursor = None;
                }
            }
            Action::SelectFeeder(index) => {
                self.feeders.active = index;
                self.config.gui.active_feeder = index;
                self.title = label(FEEDERS[index].id).into();
                self.save_config();
            }
            Action::ResolveHostname => {
                let hostname = self.feeders.hostname().trim().to_string();
                if hostname == inet::local_hostname() {
                    let mut interfaces: Vec<Interface> =
                        inet::interfaces().into_iter().filter(|i| !i.is_loopback()).collect();
                    interfaces.sort_by_key(|i| (i.name.clone(), !i.address.is_ipv4()));
                    match interfaces.len() {
                        0 => {}
                        1 => self.run(Action::UseInterface(interfaces.remove(0))),
                        _ => self.interface_menu = Some(interfaces),
                    }
                } else {
                    self.spawn(move || {
                        let Some(address) = inet::resolve(&hostname) else { return Some(Background::ResolveFailed) };
                        let name = crate::net::resolve::reverse_dns(address);
                        Some(Background::Resolved { address, name })
                    });
                }
            }
            Action::UseInterface(interface) => {
                self.interface_menu = None;
                self.feeders.use_interface(&interface);
            }
            Action::ApplyNetmask => self.feeders.apply_netmask()?,
            Action::BrowseFeederFile => self.choose_file(FilePurpose::Feeder),
            Action::GettingStarted => self.dialogs.push(Dialog::getting_started()),
            Action::CommandLineUsage => {
                self.dialogs.push(Dialog::message(plain("title.commandline"), crate::cli::usage()))
            }
            Action::About => self.dialogs.push(Dialog::About),
            Action::OpenUrl(url) => {
                let opener = crate::config::Opener::default();
                openers::launch(&opener, url)?;
            }
            Action::Error(message) => return Err(message),
        }
        Ok(())
    }

    /// Shortcuts that work everywhere, unless a dialog is open
    fn global_shortcuts(&mut self, ctx: &egui::Context) -> Vec<Action> {
        let shortcuts: Vec<(Modifiers, Key, Action)> = {
            use Action::*;
            let shift = Modifiers::COMMAND | Modifiers::SHIFT;
            let cmd = Modifiers::COMMAND;
            let mut list = vec![
                // the ones with more modifiers first, as shift is otherwise ignored
                (shift, Key::H, Goto { state: HostState::Alive, forward: false }),
                (shift, Key::J, Goto { state: HostState::WithPorts, forward: false }),
                (shift, Key::K, Goto { state: HostState::Dead, forward: false }),
                (shift, Key::P, Preferences(0)),
                (shift, Key::G, GotoChange { forward: false }),
                (cmd, Key::G, GotoChange { forward: true }),
                (shift, Key::O, SelectFetchers),
                (cmd, Key::H, Goto { state: HostState::Alive, forward: true }),
                (cmd, Key::J, Goto { state: HostState::WithPorts, forward: true }),
                (cmd, Key::K, Goto { state: HostState::Dead, forward: true }),
                (cmd, Key::O, Load),
                (cmd, Key::S, Export { selection: false, csv: false }),
                (cmd, Key::Q, Quit),
                (cmd, Key::F, Find),
                (cmd, Key::R, Rescan),
                (cmd, Key::E, Inspect),
                (cmd, Key::D, AddFavorite),
                (cmd, Key::T, Statistics),
                (cmd, Key::I, InvertSelection),
                (Modifiers::NONE, Key::F1, GettingStarted),
                (cmd, Key::L, FocusFilter),
            ];
            let digits = [Key::Num1, Key::Num2, Key::Num3, Key::Num4, Key::Num5, Key::Num6, Key::Num7, Key::Num8, Key::Num9];
            list.extend(digits.into_iter().enumerate().take(self.config.openers.len()).map(|(i, k)| (cmd, k, Open(i))));
            list
        };
        ctx.input_mut(|input| {
            shortcuts
                .into_iter()
                .filter(|(modifiers, key, _)| input.consume_shortcut(&KeyboardShortcut::new(*modifiers, *key)))
                .map(|(_, _, action)| action)
                .collect()
        })
    }

    /// Keys for the results table, which work when no text is being edited
    fn table_keys(&mut self, ctx: &egui::Context) -> Vec<Action> {
        if ctx.wants_keyboard_input() || self.results.is_empty() {
            return Vec::new();
        }
        let mut actions = Vec::new();
        let count = self.results.len();
        let page = 20;
        let (copy, moves) = ctx.input_mut(|input| {
            let copy = input.events.iter().any(|e| matches!(e, egui::Event::Copy));
            if input.consume_key(Modifiers::COMMAND, Key::A) {
                actions.push(Action::SelectAll);
            }
            if input.consume_key(Modifiers::NONE, Key::Delete) {
                actions.push(Action::Delete);
            }
            if input.consume_key(Modifiers::NONE, Key::Enter) {
                actions.push(Action::Details);
            }
            let mut moves = Vec::new();
            // shift first, as matching without modifiers ignores shift
            for shift in [true, false] {
                let modifiers = if shift { Modifiers::SHIFT } else { Modifiers::NONE };
                for (key, delta) in [
                    (Key::ArrowDown, 1),
                    (Key::ArrowUp, -1),
                    (Key::PageDown, page),
                    (Key::PageUp, -page),
                    (Key::End, i64::MAX / 2),
                    (Key::Home, -i64::MAX / 2),
                ] {
                    if input.consume_key(modifiers, key) {
                        moves.push((delta, shift));
                    }
                }
            }
            (copy, moves)
        });
        if copy {
            actions.push(Action::CopyIp);
        }
        for (delta, extend) in moves {
            let from = self.cursor.or(self.results.first_selected());
            let target = match from {
                Some(from) => (from as i64).saturating_add(delta).clamp(0, count as i64 - 1) as usize,
                None if delta > 0 => 0,
                None => count - 1,
            };
            if extend {
                let anchor = self.results.first_selected().unwrap_or(target);
                for i in anchor.min(target)..=anchor.max(target) {
                    self.results.set_selected(i, true);
                }
                self.cursor = Some(target);
                self.scroll_to = Some(target);
            } else {
                self.select_only(target);
            }
        }
        actions
    }

    /// Starts watching once nothing else is being scanned, and handles the sweeps
    fn live_mode(&mut self) {
        if !self.live {
            return;
        }
        if self.watch.is_none() && self.is_idle() {
            let ctx = self.ctx.clone();
            let interval = std::time::Duration::from_secs(self.config.gui.live_interval);
            let range = &self.feeders.range;
            match Watch::start(&range.start, &range.end, interval, move || ctx.request_repaint()) {
                Ok(watch) => self.watch = Some(watch),
                Err(e) => {
                    self.live = false;
                    self.error(e);
                    return;
                }
            }
        }
        let Some(watch) = &self.watch else { return };
        let sweeps: Vec<_> = watch.sweeps.try_iter().collect();
        // a scan of everything gives better information than the sweep
        if self.scan.is_some() && self.full_scan {
            return;
        }
        let addresses = watch.addresses.clone();
        let now = crate::history::now();
        let time = chrono::Local::now().format("%H:%M:%S").to_string();
        let mut joined = Vec::new();
        let mut left = Vec::new();
        for found in sweeps {
            let activity = self.results.apply_sweep(&found, &addresses, &self.config.mac_separator, &now);
            joined.extend(activity.joined);
            left.extend(activity.left);
        }
        let mut messages = Vec::new();
        for (address, joined) in joined.iter().map(|a| (*a, true)).chain(left.iter().map(|a| (*a, false))) {
            let description = self.describe(address);
            // a device never seen before is what most needs noticing
            let first_time = joined
                && self.results.position(address).and_then(|i| self.results.get(i)).is_some_and(|row| row.change == crate::history::Change::New);
            let key = match (joined, first_time) {
                (true, true) => "text.live.new",
                (true, false) => "text.live.joined",
                _ => "text.live.left",
            };
            messages.push(format!("{address} {} {description}", label(key)));
            self.activity.push(ActivityEntry { time: time.clone(), address, joined, description });
        }
        if self.activity.len() > 1000 {
            self.activity.drain(..self.activity.len() - 1000);
        }
        if self.config.gui.live_notify && !messages.is_empty() {
            notify(messages);
        }
        self.pending_rescan.extend(joined);
        if !self.pending_rescan.is_empty() && self.is_idle() {
            let addresses = std::mem::take(&mut self.pending_rescan);
            let info = self.results.info.clone();
            let source = Source::Rescan {
                feeder_name: info.as_ref().map_or_else(|| label(FEEDERS[0].id).into(), |i| i.feeder_name.clone()),
                feeder_info: info.map(|i| i.feeder_info).unwrap_or_default(),
                addresses,
            };
            self.start_scan(source, false, false);
            self.auto_scan = true;
        }
    }

    /// The name, vendor or MAC address of a host, whichever is known
    fn describe(&self, address: IpAddr) -> String {
        let Some(row) = self.results.position(address) else { return String::new() };
        [FetcherId::Hostname, FetcherId::Services, FetcherId::MacVendor, FetcherId::Mac]
            .into_iter()
            .find_map(|f| match self.results.value(row, f) {
                Some(crate::value::Value::Text(text)) => Some(text.clone()),
                _ => None,
            })
            .or_else(|| self.results.get(row)?.result.mac.clone())
            .unwrap_or_default()
    }

    fn update_title(&mut self, ctx: &egui::Context) {
        let base = format!("{} - {NAME}", self.title);
        let base = if self.watch.is_some() { format!("{} · {base}", label("text.live")) } else { base };
        let title = match self.state() {
            ScanState::Idle => base,
            _ => format!("{}% - {base}", self.status.percent),
        };
        if title != self.shown_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.shown_title = title;
        }
    }
}

/// A desktop notification, through the freedesktop notification service. Each one replaces
/// the last rather than piling up.
fn notify(messages: Vec<String>) {
    static SHOWN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    std::thread::spawn(move || {
        let Ok(connection) = zbus::blocking::Connection::session() else { return };
        let hints: std::collections::HashMap<&str, zbus::zvariant::Value> = std::collections::HashMap::new();
        let body = messages.join("\n");
        let replaces = SHOWN.load(std::sync::atomic::Ordering::Relaxed);
        let reply = connection.call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &(NAME, replaces, "aetherscan", label("text.live.watching"), body, Vec::<&str>::new(), hints, 8000i32),
        );
        if let Some(id) = reply.ok().and_then(|r| r.body().deserialize::<u32>().ok()) {
            SHOWN.store(id, std::sync::atomic::Ordering::Relaxed);
        }
    });
}

fn spawn_background(
    sender: &Sender<Background>,
    ctx: &egui::Context,
    work: impl FnOnce() -> Option<Background> + Send + 'static,
) {
    let (sender, ctx) = (sender.clone(), ctx.clone());
    std::thread::spawn(move || {
        if let Some(message) = work() {
            let _ = sender.send(message);
            ctx.request_repaint();
        }
    });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.frame(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save_config();
        self.store.save_comments(&self.comments);
    }
}

impl App {
    fn frame(&mut self, ctx: &egui::Context) {
        self.process_background();
        self.process_scan_events();
        if std::mem::take(&mut self.start_requested) {
            self.start_new_scan(true);
        }
        self.live_mode();
        let mut actions = Vec::new();
        if self.dialogs.is_empty() {
            actions.extend(self.global_shortcuts(ctx));
            actions.extend(self.table_keys(ctx));
        }
        actions.extend(self.main_window(ctx));
        let mut events = Vec::new();
        self.inspectors.retain_mut(|inspector| inspector.show(ctx, &mut events));
        for event in events {
            match event {
                inspector::Event::Comment { address, mac, text, save } => {
                    self.comments.set(address, mac.as_deref(), &text);
                    if let Some(row) = self.results.position(address) {
                        let value = if text.is_empty() { crate::value::Value::NotAvailable } else { crate::value::Value::Text(text) };
                        self.results.set_value(row, FetcherId::Comment, value);
                    }
                    if save {
                        self.store.save_comments(&self.comments);
                    }
                }
            }
        }
        actions.extend(self.show_dialogs(ctx));
        for action in actions {
            self.run(action);
        }
        self.update_title(ctx);
        ctx.input(|input| {
            let viewport = input.viewport();
            self.config.gui.window_maximized = viewport.maximized.unwrap_or(false);
            if let (Some(rect), false) = (viewport.inner_rect, self.config.gui.window_maximized) {
                self.config.gui.window_size = [rect.width(), rect.height()];
            }
        });
        // the progress of threads that are being waited for is not reported by events
        if self.scan.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
    }
}

#[cfg(test)]
mod tests;
