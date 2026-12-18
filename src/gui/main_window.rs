//! The main window: menus, the feeder area, the results table and the status bar.

use std::net::IpAddr;

use eframe::egui::{self, Align, Button, Color32, Image, Layout, RichText, ScrollArea, Sense, Ui, Vec2};
use egui_extras::{Column, TableBuilder};

use super::{Action, App, style};
use crate::config::DisplayMethod;
use crate::feeders::{FEEDERS, FeederSpec};
use crate::fetchers::{FetcherId, HostState};
use crate::labels::{label, plain};
use crate::net::inet::{self, Interface};
use crate::history::Change;
use crate::scanner::ScanState;

const NEW: Color32 = Color32::from_rgb(46, 160, 67);
const LOST: Color32 = Color32::from_rgb(207, 34, 46);
const CHANGED: Color32 = Color32::from_rgb(191, 135, 0);

/// The text, colour and explanation of the marker of a changed host
fn change_badge(change: &Change) -> Option<(&'static str, Color32, String)> {
    Some(match change {
        Change::None => return None,
        Change::New => (label("change.new"), NEW, label("change.new.info").into()),
        Change::Lost { last_seen } => (label("change.lost"), LOST, format!("{}{last_seen}", label("change.lost.info"))),
        Change::Moved { from } => (label("change.moved"), CHANGED, format!("{}{from}", label("change.moved.info"))),
        Change::Replaced { mac } => (label("change.replaced"), CHANGED, format!("{}{mac}", label("change.replaced.info"))),
        Change::NewPorts { ports } => {
            let named: Vec<String> = ports
                .iter()
                .map(|p| match crate::inspect::service_name(*p) {
                    Some(name) => format!("{p} ({name})"),
                    None => p.to_string(),
                })
                .collect();
            (label("change.ports"), CHANGED, format!("{}{}", label("change.ports.info"), named.join(", ")))
        }
    })
}

/// A hostname without the domain the router gives every host ("nas.home" is "nas"): the
/// same on every row, it only takes room. ".local" stays, as it says the name was announced.
pub fn short_hostname(name: &str) -> &str {
    const ROUTER_DOMAINS: [&str; 5] = [".home", ".lan", ".localdomain", ".internal", ".home.arpa"];
    ROUTER_DOMAINS.iter().find_map(|d| name.strip_suffix(d).filter(|n| !n.is_empty())).unwrap_or(name)
}

/// A bell: an outline when off, solid when on
fn paint_bell(painter: &egui::Painter, c: egui::Pos2, colour: Color32, on: bool) {
    use egui::{Shape, Stroke, vec2};
    let stroke = Stroke::new(1.5, colour);
    if on {
        // the dome and sides, then the flared rim
        let mut dome: Vec<egui::Pos2> = vec![c + vec2(-4.5, 3.0)];
        for step in 0..=8 {
            let angle = std::f32::consts::PI * (1.0 + step as f32 / 8.0);
            dome.push(c + vec2(4.5 * angle.cos(), -1.5 + 4.5 * angle.sin()));
        }
        dome.push(c + vec2(4.5, 3.0));
        painter.add(Shape::convex_polygon(dome, colour, Stroke::NONE));
        painter.add(Shape::convex_polygon(vec![c + vec2(-6.5, 4.5), c + vec2(-4.5, 2.0), c + vec2(4.5, 2.0), c + vec2(6.5, 4.5)], colour, Stroke::NONE));
        painter.circle_filled(c + vec2(0.0, 6.0), 1.8, colour);
        return;
    }
    // the dome, the flared sides and the rim
    let mut body: Vec<egui::Pos2> = vec![c + vec2(-6.0, 4.0), c + vec2(-4.5, 2.0), c + vec2(-4.5, -1.5)];
    for step in 0..=8 {
        let angle = std::f32::consts::PI * (1.0 + step as f32 / 8.0);
        body.push(c + vec2(4.5 * angle.cos(), -1.5 + 4.5 * angle.sin()));
    }
    body.extend([c + vec2(4.5, 2.0), c + vec2(6.0, 4.0)]);
    body.push(body[0]);
    painter.add(Shape::line(body, stroke));
    painter.circle_filled(c + vec2(0.0, 6.0), 1.6, colour);
}

fn badge(text: &str, color: Color32) -> RichText {
    RichText::new(format!(" {text} ")).small().strong().color(Color32::WHITE).background_color(color)
}

const ROW_HEIGHT: f32 = 20.0;
const FIELD_WIDTH: f32 = 140.0;

#[derive(Debug)]
pub struct RangeInput {
    pub start: String,
    pub end: String,
    pub hostname: String,
    pub netmask: String,
    /// The end follows the start until the user edits it
    pub end_unedited: bool,
}

impl Default for RangeInput {
    fn default() -> Self {
        RangeInput {
            start: String::new(),
            end: String::new(),
            hostname: String::new(),
            netmask: String::new(),
            end_unedited: true,
        }
    }
}

#[derive(Debug)]
pub struct RandomInput {
    pub prototype: String,
    pub mask: String,
    pub hostname: String,
    pub count: u64,
}

impl Default for RandomInput {
    fn default() -> Self {
        RandomInput { prototype: String::new(), mask: "255.0.0.0".into(), hostname: String::new(), count: 100 }
    }
}

#[derive(Debug, Default)]
pub struct FeederInputs {
    pub active: usize,
    pub range: RangeInput,
    pub random: RandomInput,
    pub file: String,
}

impl FeederInputs {
    pub fn spec(&self) -> FeederSpec {
        match self.active {
            0 => FeederSpec::Range { start: self.range.start.clone(), end: self.range.end.clone() },
            1 => FeederSpec::Random {
                prototype: self.random.prototype.clone(),
                mask: self.random.mask.clone(),
                count: self.random.count,
            },
            _ => FeederSpec::File { path: self.file.clone() },
        }
    }

    pub fn set(&mut self, spec: &FeederSpec) {
        self.active = spec.index();
        match spec.clone() {
            FeederSpec::Range { start, end } => {
                self.range.start = start;
                self.range.end = end;
                self.range.netmask.clear();
                self.range.end_unedited = false;
            }
            FeederSpec::Random { prototype, mask, count } => {
                self.random = RandomInput { prototype, mask, count, hostname: std::mem::take(&mut self.random.hostname) }
            }
            FeederSpec::File { path } => self.file = path,
        }
    }

    pub fn hostname(&self) -> &str {
        if self.active == 1 { &self.random.hostname } else { &self.range.hostname }
    }

    pub fn fill_local(&mut self, hostname: &str, interface: Option<&Interface>) {
        for field in [&mut self.range.hostname, &mut self.random.hostname] {
            if field.is_empty() {
                *field = hostname.to_string();
            }
        }
        let Some(interface) = interface else { return };
        if self.range.start.is_empty() {
            self.set_range_by_interface(interface);
        }
        if self.random.prototype.is_empty() {
            self.random.prototype = interface.address.to_string();
        }
    }

    fn set_range_by_interface(&mut self, interface: &Interface) {
        let netmask = format!("/{}", interface.prefix);
        if let Some(mask) = inet::parse_netmask(&netmask).filter(|_| !interface.is_loopback()) {
            let (start, end) = inet::network_range(interface.address, mask);
            self.range.start = start.to_string();
            self.range.end = end.to_string();
            self.range.netmask = netmask;
        } else {
            self.range.start = interface.address.to_string();
            self.range.end = interface.address.to_string();
        }
        self.range.end_unedited = true;
    }

    pub fn use_interface(&mut self, interface: &Interface) {
        if self.active == 1 {
            self.random.prototype = interface.address.to_string();
            self.random.mask = format!("/{}", interface.prefix);
        } else {
            self.set_range_by_interface(interface);
        }
    }

    pub fn resolved(&mut self, address: IpAddr, name: Option<String>) {
        if self.active == 1 {
            self.random.prototype = address.to_string();
            if let Some(name) = name {
                self.random.hostname = name;
            }
        } else {
            self.range.start = address.to_string();
            self.range.end = address.to_string();
            self.range.netmask.clear();
            self.range.end_unedited = true;
            if let Some(name) = name {
                self.range.hostname = name;
            }
        }
    }

    pub fn apply_netmask(&mut self) -> Result<(), String> {
        let invalid = || label("exception.FeederException.invalidNetmask").to_string();
        let start: IpAddr = self.range.start.trim().parse().map_err(|_| invalid())?;
        let mask = inet::parse_netmask(self.range.netmask.trim()).ok_or_else(invalid)?;
        let (start, end) = inet::network_range(start, mask);
        self.range.start = start.to_string();
        self.range.end = end.to_string();
        self.range.end_unedited = false;
        Ok(())
    }
}

/// A menu item with the shortcut shown on the right
fn item(ui: &mut Ui, key: &str, shortcut: &str, enabled: bool, action: Action, actions: &mut Vec<Action>) {
    let button = Button::new(plain(key)).shortcut_text(shortcut);
    if ui.add_enabled(enabled, button).clicked() {
        actions.push(action);
    }
}

impl App {
    pub(super) fn main_window(&mut self, ctx: &egui::Context) -> Vec<Action> {
        let mut actions = Vec::new();
        let p = style::palette(ctx.style().visuals.dark_mode);
        let bar = egui::Frame::new().fill(p.surface).inner_margin(egui::Margin::symmetric(12, 9)).stroke(egui::Stroke::new(1.0, p.line));
        egui::TopBottomPanel::top("command").frame(bar).show_separator_line(false).show(ctx, |ui| self.command_bar(ui, &mut actions));
        let strip = egui::Frame::new().fill(p.surface).inner_margin(egui::Margin::symmetric(10, 4)).stroke(egui::Stroke::new(1.0, p.line));
        egui::TopBottomPanel::bottom("status").frame(strip).show_separator_line(false).show(ctx, |ui| self.status_bar(ui, &mut actions));
        if !self.activity.is_empty() {
            egui::TopBottomPanel::bottom("activity").resizable(true).default_height(110.0).show(ctx, |ui| {
                self.activity_log(ui, &mut actions);
            });
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.base)).show(ctx, |ui| self.table(ui, &mut actions));
        actions
    }

    fn menus(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let idle = self.is_idle();
        ui.menu_button(plain("menu.scan"), |ui| {
            item(ui, "menu.scan.load", "Ctrl+O", idle, Action::Load, actions);
            item(ui, "menu.scan.exportAll", "Ctrl+S", true, Action::Export { selection: false, csv: false }, actions);
            item(ui, "menu.scan.exportSelection", "", true, Action::Export { selection: true, csv: false }, actions);
            ui.separator();
            item(ui, "menu.scan.quit", "Ctrl+Q", true, Action::Quit, actions);
        });
        ui.menu_button(plain("menu.goto"), |ui| {
            let goto = |state, forward| Action::Goto { state, forward };
            item(ui, "menu.goto.next.aliveHost", "Ctrl+H", true, goto(HostState::Alive, true), actions);
            item(ui, "menu.goto.next.openPort", "Ctrl+J", true, goto(HostState::WithPorts, true), actions);
            item(ui, "menu.goto.next.deadHost", "Ctrl+K", true, goto(HostState::Dead, true), actions);
            ui.separator();
            item(ui, "menu.goto.prev.aliveHost", "Ctrl+Shift+H", true, goto(HostState::Alive, false), actions);
            item(ui, "menu.goto.prev.openPort", "Ctrl+Shift+J", true, goto(HostState::WithPorts, false), actions);
            item(ui, "menu.goto.prev.deadHost", "Ctrl+Shift+K", true, goto(HostState::Dead, false), actions);
            ui.separator();
            let comparing = self.results.inventory.is_some();
            item(ui, "menu.goto.next.change", "Ctrl+G", comparing, Action::GotoChange { forward: true }, actions);
            item(ui, "menu.goto.prev.change", "Ctrl+Shift+G", comparing, Action::GotoChange { forward: false }, actions);
            ui.separator();
            item(ui, "menu.goto.find", "Ctrl+F", true, Action::Find, actions);
        });
        ui.menu_button(plain("menu.commands"), |ui| self.commands_menu(ui, actions));
        ui.menu_button(plain("menu.favorites"), |ui| {
            item(ui, "menu.favorites.add", "Ctrl+D", true, Action::AddFavorite, actions);
            item(ui, "menu.favorites.edit", "", true, Action::EditFavorites, actions);
            if !self.config.favorites.is_empty() {
                ui.separator();
            }
            for (i, favorite) in self.config.favorites.iter().enumerate() {
                if ui.add_enabled(idle, Button::new(&favorite.name)).clicked() {
                    actions.push(Action::OpenFavorite(i));
                }
            }
        });
        ui.menu_button(plain("menu.tools"), |ui| {
            item(ui, "menu.tools.preferences", "Ctrl+Shift+P", idle, Action::Preferences(0), actions);
            item(ui, "menu.tools.fetchers", "Ctrl+Shift+O", idle, Action::SelectFetchers, actions);
            ui.separator();
            ui.add_enabled_ui(idle, |ui| {
                ui.menu_button(plain("menu.tools.select"), |ui| {
                    let select = |f: fn(HostState) -> bool| Action::Select(f);
                    item(ui, "menu.tools.select.alive", "", true, select(|s| s.is_present()), actions);
                    item(ui, "menu.tools.select.dead", "", true, select(|s| s == HostState::Dead), actions);
                    item(ui, "menu.tools.select.withPorts", "", true, select(|s| s == HostState::WithPorts), actions);
                    item(ui, "menu.tools.select.withoutPorts", "", true, select(|s| s == HostState::Alive), actions);
                    item(ui, "menu.tools.select.silent", "", true, select(|s| s == HostState::Silent), actions);
                    let comparing = self.results.inventory.is_some();
                    item(ui, "menu.tools.select.changed", "", comparing, Action::SelectChanged, actions);
                    ui.separator();
                    item(ui, "menu.tools.select.invert", "Ctrl+I", true, Action::InvertSelection, actions);
                });
            });
            item(ui, "menu.tools.scanStatistics", "Ctrl+T", true, Action::Statistics, actions);
        });
        ui.menu_button(plain("menu.help"), |ui| {
            item(ui, "menu.help.gettingStarted", "F1", true, Action::GettingStarted, actions);
            ui.separator();
            item(ui, "menu.help.cmdLine", "", true, Action::CommandLineUsage, actions);
            ui.separator();
            item(ui, "menu.help.about", "", true, Action::About, actions);
        });
    }

    /// The Commands menu, also shown as the context menu of the results
    fn commands_menu(&self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let idle = self.is_idle();
        // Enter opens the selected host; this opens each selected host, up to four
        item(ui, "menu.commands.inspect", "Enter", true, Action::Inspect, actions);
        item(ui, "menu.commands.wake", "", true, Action::Wake, actions);
        ui.separator();
        item(ui, "menu.commands.rescan", "Ctrl+R", true, Action::Rescan, actions);
        item(ui, "menu.commands.delete", "Del", idle, Action::Delete, actions);
        ui.separator();
        item(ui, "menu.commands.copy", "Ctrl+C", true, Action::CopyIp, actions);
        if self.results.column(FetcherId::Mac).is_some() {
            item(ui, "menu.commands.copyMac", "", true, Action::CopyMac, actions);
        }
        item(ui, "menu.commands.copyDetails", "", true, Action::CopyDetails, actions);
        ui.separator();
        ui.menu_button(plain("menu.commands.open"), |ui| {
            item(ui, "menu.commands.open.edit", "", true, Action::EditOpeners, actions);
            ui.separator();
            for (i, opener) in self.config.openers.iter().enumerate() {
                let shortcut = if i < 9 { format!("Ctrl+{}", i + 1) } else { String::new() };
                if ui.add(Button::new(&opener.name).shortcut_text(shortcut)).clicked() {
                    actions.push(Action::Open(i));
                }
            }
        });
    }

    /// The one bar of controls: what to scan, scanning, watching, and everything else
    fn command_bar(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let idle = self.is_idle();
        let p = style::palette(ui.visuals().dark_mode);
        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
        // pressing Enter in a field starts the scan, like the default button of a dialog
        let submit = |r: &egui::Response, actions: &mut Vec<Action>, action: Action| {
            if r.lost_focus() && enter {
                actions.push(action);
            }
        };
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size.y = 30.0;
            let logo = Image::new(&self.icons.app).fit_to_exact_size(Vec2::splat(26.0));
            ui.add(logo);
            ui.label(RichText::new(crate::exporters::NAME).size(17.0).strong().color(p.text));
            ui.add_space(14.0);
            ui.add_enabled_ui(idle, |ui| {
                egui::ComboBox::from_id_salt("feeder-select")
                    .selected_text(label(FEEDERS[self.feeders.active].id))
                    .width(110.0)
                    .show_ui(ui, |ui| {
                        for (i, feeder) in FEEDERS.iter().enumerate() {
                            if ui.selectable_label(i == self.feeders.active, label(feeder.id)).clicked() {
                                actions.push(Action::SelectFeeder(i));
                            }
                        }
                    })
                    .response
                    .on_hover_text(label("combobox.feeder.tooltip"));
                match self.feeders.active {
                    0 => self.range_feeder(ui, actions, &submit),
                    1 => self.random_feeder(ui, actions, &submit),
                    _ => {
                        let hint = label("feeder.file.name");
                        let r = ui.add(egui::TextEdit::singleline(&mut self.feeders.file).hint_text(hint).desired_width(FIELD_WIDTH * 2.0));
                        submit(&r, actions, Action::StartStop);
                        if ui.button(label("feeder.file.browse")).clicked() {
                            actions.push(Action::BrowseFeederFile);
                        }
                    }
                }
            });
            ui.add_space(6.0);
            let state = self.state();
            let (icon, text, fill, ink) = match state {
                ScanState::Idle => (&self.icons.start, label("button.start"), p.accent, p.on_accent),
                ScanState::Scanning => (&self.icons.stop, label("button.stop"), p.bad, Color32::WHITE),
                ScanState::Stopping | ScanState::Killing => (&self.icons.kill, label("button.kill"), p.bad, Color32::WHITE),
            };
            let text = RichText::new(text).color(ink).strong();
            let button = Button::image_and_text(Image::new(icon).fit_to_exact_size(Vec2::splat(14.0)).tint(ink), text)
                .fill(fill)
                .corner_radius(8)
                .min_size(Vec2::new(96.0, 30.0));
            if ui.add_enabled(state != ScanState::Killing, button).clicked() {
                actions.push(Action::StartStop);
            }
            ui.add_space(10.0);
            self.live_controls(ui, actions, &p);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.menu_button(RichText::new("☰").size(18.0), |ui| self.menus(ui, actions)).response.on_hover_text(label("text.menu"));
                let prefs = Image::new(&self.icons.prefs).fit_to_exact_size(Vec2::splat(16.0));
                if ui.add(Button::image(prefs).frame(false)).on_hover_text(plain("title.preferences")).clicked() {
                    actions.push(Action::Preferences(0));
                }
                let export = Button::new(label("button.exportCsv"));
                if ui.add_enabled(!self.results.is_empty(), export).on_hover_text(label("button.exportCsv.tooltip")).clicked() {
                    actions.push(Action::Export { selection: false, csv: true });
                }
                ui.add_enabled_ui(idle, |ui| {
                    let icon = Image::new(&self.icons.fetchers).fit_to_exact_size(Vec2::splat(16.0));
                    let title = egui::Atoms::new((icon, format!("{} ⏷", label("text.columns"))));
                    ui.menu_button(title, |ui| self.columns_menu(ui, actions)).response.on_hover_text(label("text.columns.tooltip"));
                });
            });
        });
    }

    /// Watching the network: the switch, how often, and whether to notify
    fn live_controls(&mut self, ui: &mut Ui, actions: &mut Vec<Action>, p: &style::Palette) {
        let range = self.feeders.active == 0;
        let watching = self.watch.is_some();
        let dot = if watching { p.good } else if self.live { p.warn } else { p.muted };
        let text = egui::Atoms::new((RichText::new("●").color(dot), RichText::new(label("text.live")).strong()));
        let toggle = Button::new(text).selected(self.live).corner_radius(15);
        if ui.add_enabled(range || self.live, toggle).on_hover_text(label("text.live.tooltip")).clicked() {
            actions.push(Action::ToggleLive);
        }
        // the bell: notifications of hosts joining and leaving, for waiting on a device
        let notify = self.config.gui.live_notify;
        let tooltip = label(if notify { "text.live.notify.on" } else { "text.live.notify.off" });
        let bell = Button::new("").selected(notify).corner_radius(15).min_size(Vec2::splat(28.0));
        let response = ui.add(bell).on_hover_text(tooltip);
        response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, notify, label("text.live.notify")));
        paint_bell(ui.painter(), response.rect.center(), if notify { p.accent } else { p.muted }, notify);
        if response.clicked() {
            self.config.gui.live_notify = !notify;
            self.save_config();
        }
        // how often is set in its menu
        ui.menu_button("⏷", |ui| {
            ui.horizontal(|ui| {
                ui.label(label("text.live.every"));
                let interval = egui::DragValue::new(&mut self.config.gui.live_interval)
                    .range(crate::watch::MIN_INTERVAL..=3600)
                    .suffix(label("text.live.seconds"));
                // a new interval applies when watching starts again
                if ui.add_enabled(!self.live, interval).changed() {
                    self.save_config();
                }
            });
        })
        .response
        .on_hover_text(format!("{} {}{}", label("text.live.every"), self.config.gui.live_interval, label("text.live.seconds")));
    }

    fn range_feeder(
        &mut self,
        ui: &mut Ui,
        actions: &mut Vec<Action>,
        submit: &dyn Fn(&egui::Response, &mut Vec<Action>, Action),
    ) {
        let range = &mut self.feeders.range;
        let start = ui.add(egui::TextEdit::singleline(&mut range.start).font(egui::TextStyle::Monospace).desired_width(FIELD_WIDTH)).on_hover_text(label("feeder.range"));
        if start.changed() {
            if range.end_unedited {
                range.end = range.start.clone();
            }
            range.netmask.clear();
        }
        submit(&start, actions, Action::StartStop);
        ui.label("–");
        let end = ui.add(egui::TextEdit::singleline(&mut range.end).font(egui::TextStyle::Monospace).desired_width(FIELD_WIDTH)).on_hover_text(label("feeder.range.to"));
        if end.changed() {
            range.end_unedited = false;
            range.netmask.clear();
        }
        submit(&end, actions, Action::StartStop);
        let netmask = ui
            .add(egui::TextEdit::singleline(&mut range.netmask).hint_text("/24").desired_width(54.0))
            .on_hover_text(label("feeder.range.netmask.tooltip"));
        submit(&netmask, actions, Action::ApplyNetmask);
        let finder = ui.menu_button("⌖", |ui| {
            ui.label(RichText::new(label("feeder.range.hostname")).strong());
            ui.horizontal(|ui| {
                let hostname = ui
                    .add(egui::TextEdit::singleline(&mut range.hostname).desired_width(FIELD_WIDTH))
                    .on_hover_text(label("feeder.range.hostname.tooltip"));
                submit(&hostname, actions, Action::ResolveHostname);
                if ui.button(label("button.ipUp")).clicked() {
                    actions.push(Action::ResolveHostname);
                    ui.close();
                }
            });
            ui.separator();
            ui.label(RichText::new(label("feeder.range.netmask")).strong());
            ui.horizontal_wrapped(|ui| {
                for mask in ["/28", "/26", "/24", "/23", "/22", "/20", "/16"] {
                    if ui.button(mask).clicked() {
                        range.netmask = mask.into();
                        actions.push(Action::ApplyNetmask);
                        ui.close();
                    }
                }
            });
        });
        finder.response.on_hover_text(label("text.range.finder"));
        self.interface_popup(&start, actions);
    }

    fn random_feeder(
        &mut self,
        ui: &mut Ui,
        actions: &mut Vec<Action>,
        submit: &dyn Fn(&egui::Response, &mut Vec<Action>, Action),
    ) {
        let random = &mut self.feeders.random;
        let r = ui
            .add(egui::TextEdit::singleline(&mut random.prototype).font(egui::TextStyle::Monospace).desired_width(FIELD_WIDTH))
            .on_hover_text(label("feeder.random.prototype"));
        submit(&r, actions, Action::StartStop);
        let r = ui
            .add(egui::TextEdit::singleline(&mut random.mask).font(egui::TextStyle::Monospace).desired_width(FIELD_WIDTH - 30.0))
            .on_hover_text(label("feeder.random.mask"));
        submit(&r, actions, Action::StartStop);
        ui.menu_button("⏷", |ui| {
            for mask in ["255...128", "255...0", "255..0.0", "255.0.0.0", "0.0.0.0", "255..0.255", "255.0.0.255"] {
                if ui.button(mask).clicked() {
                    random.mask = mask.into();
                    ui.close();
                }
            }
        });
        ui.add(egui::DragValue::new(&mut random.count).range(1..=100_000_000).prefix("× "))
            .on_hover_text(label("feeder.random.count"));
        let finder = ui.menu_button("⌖", |ui| {
            ui.label(RichText::new(label("feeder.random.hostname")).strong());
            ui.horizontal(|ui| {
                let r = ui.add(egui::TextEdit::singleline(&mut random.hostname).desired_width(FIELD_WIDTH));
                submit(&r, actions, Action::ResolveHostname);
                if ui.button(label("button.ipUp")).clicked() {
                    actions.push(Action::ResolveHostname);
                    ui.close();
                }
            });
        });
        self.interface_popup(&finder.response, actions);
    }

    /// Choosing one of the local addresses, when the local hostname is resolved
    fn interface_popup(&mut self, button: &egui::Response, actions: &mut Vec<Action>) {
        let Some(interfaces) = &self.interface_menu else { return };
        let mut open = true;
        egui::Popup::from_response(button)
            .open_bool(&mut open)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                for interface in interfaces {
                    let text = format!("{}: {}/{}", interface.name, interface.address, interface.prefix);
                    if ui.button(text).clicked() {
                        actions.push(Action::UseInterface(interface.clone()));
                    }
                }
            });
        if !open {
            self.interface_menu = None;
        }
    }

    fn status_bar(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let idle = self.is_idle();
        let p = style::palette(ui.visuals().dark_mode);
        // the right side first, so that the left has what room is left and never runs into it
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            self.filter_menu(ui, actions);
            let field = egui::TextEdit::singleline(&mut self.filter)
                .id(egui::Id::new("filter"))
                .hint_text(label("text.filter.hint"))
                .desired_width(170.0);
            let response = ui.add(field).on_hover_text(label("text.filter.tooltip"));
            if response.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.filter.clear();
                response.surrender_focus();
            }
            if !self.filter.is_empty() {
                if ui.add(Button::new("✕").frame(false)).on_hover_text(label("text.filter.clear")).clicked() {
                    self.filter.clear();
                }
                let shown = self.visible.as_ref().map_or(self.results.len(), Vec::len);
                let text = label("text.filter.shown").replace("%N", &shown.to_string()).replace("%M", &self.results.len().to_string());
                ui.label(RichText::new(text).color(p.accent));
            }
            if !idle {
                let max = self.config.scanner.max_threads;
                let threads = self.status.threads;
                let text = RichText::new(format!("{}{threads}", label("text.threads")));
                ui.label(if threads >= max { text.color(p.warn) } else { text.color(p.muted) });
                ui.add(egui::ProgressBar::new(f32::from(self.status.percent) / 100.0).desired_width(120.0).desired_height(ROW_HEIGHT - 6.0));
            }
            ui.separator();
            self.free_ip_label(ui);
            let room = ui.available_rect_before_wrap();
            ui.scope_builder(egui::UiBuilder::new().max_rect(room).layout(Layout::left_to_right(Align::Center)), |ui| {
                ui.set_clip_rect(room.intersect(ui.clip_rect()));
                self.status_left(ui, actions, idle, &p);
            });
        });
    }

    /// The summary of the scan, the display method and the changes
    fn status_left(&mut self, ui: &mut Ui, actions: &mut Vec<Action>, idle: bool, p: &style::Palette) {
        let selected = self.results.selected().count();
        if let Some((notice, at)) = &self.notice {
            if at.elapsed() < std::time::Duration::from_secs(6) {
                ui.label(RichText::new(notice).color(p.accent));
                ui.separator();
                ui.ctx().request_repaint_after(std::time::Duration::from_secs(1));
            }
        }
        match &self.status.text {
            Some(text) => {
                ui.add(egui::Label::new(text.clone()).truncate());
            }
            None if idle && selected > 1 => {
                ui.label(format!("{selected}{}", label("text.hostsSelected")));
            }
            None if self.results.info.is_none() => {
                ui.label(RichText::new(label("state.ready")).color(p.muted));
            }
            None => self.scan_counts(ui, actions, p),
        }
        ui.separator();
        let method = self.config.gui.display_method;
        ui.add_enabled_ui(idle, |ui| {
            ui.menu_button(label(&format!("text.display.{}", method.key())), |ui| {
                for method in DisplayMethod::ALL {
                    if ui.button(label(&format!("text.display.{}", method.key()))).clicked() {
                        actions.push(Action::SetDisplay(method));
                    }
                }
            });
        });
        if self.changes_summary(ui) {
            actions.push(Action::SelectChanged);
        }
    }

    /// Widths that fit the contents of the columns: the status first, then the values
    fn column_widths(&mut self, ui: &Ui) -> Vec<f32> {
        let scanning = self.scan.is_some();
        let room = ui.available_width();
        if let Some(cache) = &self.column_cache {
            let fresh = cache.len == self.results.len()
                && (cache.room - room).abs() < 1.0
                && cache.fetchers == self.results.fetchers
                && (!scanning || cache.at.elapsed() < std::time::Duration::from_millis(500));
            if fresh {
                return cache.widths.clone();
            }
        }
        const PADDING: f32 = 14.0;
        const SAMPLE: usize = 2000;
        let body = egui::TextStyle::Body.resolve(ui.style());
        let small = egui::TextStyle::Small.resolve(ui.style());
        let measure = |text: String, font: &egui::FontId| {
            ui.fonts(|f| f.layout_no_wrap(text, font.clone(), Color32::WHITE).size().x)
        };
        let rows = &self.results.rows()[..self.results.len().min(SAMPLE)];
        let badges = rows
            .iter()
            .filter_map(|row| change_badge(&row.change))
            .map(|(text, ..)| text)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .map(|text| measure(format!(" {text} "), &small) + 4.0)
            .fold(0.0, f32::max);
        // the dot, the badge and room for the arrow of sorting
        let mut widths = vec![(16.0 + badges).max(30.0) + PADDING];
        let mut least = vec![widths[0]];
        for (column, fetcher) in self.results.fetchers.iter().enumerate() {
            // the arrow of sorting needs room too
            let header = measure(fetcher.full_name(&self.config.scanner), &body) + 16.0 + PADDING;
            // addresses are shown in a fixed-width font
            let mono = egui::TextStyle::Monospace.resolve(ui.style());
            let font = if *fetcher == FetcherId::Ip { &mono } else { &body };
            let content = rows
                .iter()
                .filter_map(|row| row.result.values.get(column))
                .map(|value| {
                    let shown = value.display(&self.config.scanner);
                    measure(if *fetcher == FetcherId::Hostname { short_hostname(&shown).to_string() } else { shown }, font)
                })
                .fold(0.0, f32::max);
            widths.push((header.max(content + PADDING)).clamp(40.0, 480.0));
            // short values of a fixed form are never cut: an address cut short is no address
            let whole = matches!(fetcher, FetcherId::Ip | FetcherId::Mac | FetcherId::Ping | FetcherId::Ttl);
            least.push(if whole { header.max(content + PADDING).clamp(40.0, 200.0) } else { header.clamp(40.0, 160.0) });
        }
        // the space between columns takes room too
        let spacing = ui.spacing().item_spacing.x * widths.len() as f32;
        let room_left = room - spacing - 16.0;
        // with many columns even their titles don't fit: then only the values of a fixed form
        // keep their width, and the others may be narrower than their titles
        if least.iter().sum::<f32>() > room_left {
            let fixed: Vec<bool> = std::iter::once(true)
                .chain(self.results.fetchers.iter().map(|f| matches!(f, FetcherId::Ip | FetcherId::Mac | FetcherId::Ping | FetcherId::Ttl)))
                .collect();
            for (least, fixed) in least.iter_mut().zip(fixed) {
                if !fixed {
                    *least = least.min(48.0);
                }
            }
        }
        fit(&mut widths, &least, room_left);
        self.column_cache = Some(super::ColumnCache {
            at: std::time::Instant::now(),
            len: self.results.len(),
            fetchers: self.results.fetchers.clone(),
            widths: widths.clone(),
            room,
        });
        widths
    }

    /// What is shown before anything has been found
    fn empty_state(&self, ui: &mut Ui) {
        let p = style::palette(ui.visuals().dark_mode);
        let scanning = !self.is_idle();
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() / 2.0 - 110.0).max(20.0));
            ui.add(Image::new(&self.icons.app).fit_to_exact_size(Vec2::splat(88.0)));
            ui.add_space(14.0);
            let (title, hint) = if scanning {
                (label("text.empty.scanning").to_string(), label("text.empty.scanning.hint").to_string())
            } else {
                let target = match self.feeders.active {
                    0 => format!("{} – {}", self.feeders.range.start.trim(), self.feeders.range.end.trim()),
                    _ => label(FEEDERS[self.feeders.active].id).to_string(),
                };
                (label("text.empty.ready").replace("%T", &target), label("text.empty.hint").to_string())
            };
            ui.label(RichText::new(title).size(20.0).strong());
            ui.add_space(4.0);
            ui.label(RichText::new(hint).color(p.muted));
        });
    }

    fn table(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        if self.results.is_empty() {
            self.empty_state(ui);
            return;
        }
        self.visible = self.filtered_rows();
        let visible = self.visible.clone();
        let fetchers = self.results.fetchers.clone();
        let idle = self.is_idle();
        let scanner = self.config.scanner.clone();
        let widths = self.column_widths(ui);
        let p = style::palette(ui.visuals().dark_mode);
        let ip_column = fetchers.iter().position(|f| *f == FetcherId::Ip).unwrap_or(usize::MAX);
        let hostname_column = fetchers.iter().position(|f| *f == FetcherId::Hostname).unwrap_or(usize::MAX);
        let mut table = TableBuilder::new(ui)
            .id_salt(&fetchers)
            .striped(true)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .auto_shrink(false);
        for (i, width) in widths.iter().enumerate() {
            // the last column takes whatever room is left
            let column = if i + 1 == widths.len() { Column::remainder().at_least(*width) } else { Column::exact(*width) };
            table = table.column(column.clip(true));
        }
        if let Some(row) = self.scroll_to.take() {
            table = table.scroll_to_row(row, None);
        }
        let mut clicked: Option<(usize, egui::Modifiers)> = None;
        let arrow = |key: Option<usize>| match self.sort {
            Some((k, true)) if k == key => " ⏶",
            Some((k, false)) if k == key => " ⏷",
            _ => "",
        };
        // the whole cell is the button: click to sort, right-click for the rest
        let header_cell = |ui: &mut Ui, id: usize| {
            let response = ui
                .interact(ui.max_rect(), ui.id().with(("column", id)), egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if response.hovered() {
                ui.painter().rect_filled(ui.max_rect(), 2.0, ui.visuals().widgets.hovered.weak_bg_fill);
            }
            response
        };
        table
            .header(ROW_HEIGHT + 4.0, |mut header| {
                header.col(|ui| {
                    let response = header_cell(ui, usize::MAX).on_hover_text(label("text.status.sort"));
                    ui.add(egui::Label::new(RichText::new(arrow(None).trim()).strong()).selectable(false));
                    if response.clicked() && idle {
                        actions.push(Action::SortBy(None));
                    }
                });
                for (i, fetcher) in fetchers.iter().enumerate() {
                    header.col(|ui| {
                        // what the column is, in a paragraph, and what a click does
                        let about = fetcher.info().split("\n\n").next().unwrap_or_default();
                        let response = header_cell(ui, i).on_hover_ui(|ui| {
                            ui.set_max_width(320.0);
                            ui.label(about);
                            ui.label(RichText::new(label("text.column.hint")).small().weak());
                        });
                        let title = format!("{}{}", fetcher.full_name(&self.config.scanner), arrow(Some(i)));
                        let sorted = matches!(self.sort, Some((Some(k), _)) if k == i);
                        let colour = if sorted { p.accent } else { p.muted };
                        ui.add(egui::Label::new(RichText::new(title).size(12.5).strong().color(colour)).truncate().selectable(false));
                        if response.clicked() && idle {
                            actions.push(Action::SortBy(Some(i)));
                        }
                        response.context_menu(|ui| {
                            ui.menu_button(label("text.columns"), |ui| self.columns_menu(ui, actions));
                            ui.separator();
                            let prefs = format!("{} {}", fetcher.name(), label("menu.columns.preferences"));
                            if ui.add_enabled(idle && fetcher.prefs().is_some(), Button::new(prefs)).clicked() {
                                actions.push(Action::FetcherPreferences(*fetcher));
                            }
                            if ui.button(format!("{} {}", label("menu.columns.about"), fetcher.name())).clicked() {
                                actions.push(Action::AboutFetcher(*fetcher));
                            }
                            ui.separator();
                            if ui.add_enabled(idle, Button::new(plain("title.fetchers.select"))).clicked() {
                                actions.push(Action::SelectFetchers);
                            }
                        });
                    });
                }
            })
            .body(|body| {
                let count = visible.as_ref().map_or(self.results.len(), Vec::len);
                body.rows(ROW_HEIGHT, count, |mut row| {
                    let index = visible.as_ref().map_or(row.index(), |v| v[row.index()]);
                    let Some(data) = self.results.get(index) else { return };
                    row.set_selected(data.selected);
                    row.col(|ui| {
                        let state = data.result.state;
                        let kind = data.result.kind;
                        let (rect, response) = ui.allocate_exact_size(Vec2::splat(16.0), egui::Sense::hover());
                        let colour = match state {
                            HostState::Unknown => p.muted,
                            HostState::Dead => p.bad,
                            HostState::Silent => p.warn,
                            HostState::Alive => p.accent,
                            HostState::WithPorts => p.good,
                        };
                        if !super::kinds::paint(ui.painter(), rect, kind, colour) {
                            ui.painter().circle_filled(rect.center(), 4.5, colour);
                        }
                        let tooltip = match kind {
                            crate::kinds::Kind::Unknown => state.description().to_string(),
                            kind => format!("{}\n{}", kind.label(), state.description()),
                        };
                        // what a screen reader says of the icon
                        let spoken = tooltip.replace('\n', ", ");
                        response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &spoken));
                        response.on_hover_text(tooltip);
                        if let Some((text, color, tooltip)) = change_badge(&data.change) {
                            ui.add(egui::Label::new(badge(text, color)).selectable(false)).on_hover_text(tooltip);
                        }
                    });
                    let lost = matches!(data.change, Change::Lost { .. });
                    for (column, value) in data.result.values.iter().enumerate() {
                        row.col(|ui| {
                            let shown = value.display(&scanner);
                            let shown = if column == hostname_column { short_hostname(&shown).to_string() } else { shown };
                            let mut text = RichText::new(shown);
                            if column == ip_column {
                                text = text.monospace();
                            }
                            if lost {
                                text = text.weak().strikethrough();
                            }
                            let response = ui.add(egui::Label::new(text).truncate().selectable(false));
                            // ports are numbers: their services say what they are
                            if let crate::value::Value::Ports(ports) = value {
                                response.on_hover_ui(|ui| {
                                    for port in ports.iter().take(30) {
                                        let name = crate::inspect::service_name(*port).unwrap_or("");
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(format!("{port:>5}")).monospace());
                                            ui.label(name);
                                        });
                                    }
                                    if ports.len() > 30 {
                                        ui.label(format!("… {}", ports.len() - 30));
                                    }
                                });
                            }
                        });
                    }
                    let response = row.response();
                    if response.clicked() || (response.secondary_clicked() && !data.selected) {
                        clicked = Some((index, response.ctx.input(|i| i.modifiers)));
                    }
                    if response.double_clicked() {
                        actions.push(Action::Details);
                    }
                    response.context_menu(|ui| self.commands_menu(ui, actions));
                });
            });
        if let Some((index, modifiers)) = clicked {
            self.click_row(index, modifiers);
        }
    }

    /// The counts of the last scan, each a way into the hosts it counts
    fn scan_counts(&self, ui: &mut Ui, actions: &mut Vec<Action>, p: &style::Palette) {
        let Some(info) = &self.results.info else { return };
        let count = |ui: &mut Ui, colour: Color32, n: usize, key: &str| {
            let text = egui::Atoms::new((RichText::new("●").color(colour), RichText::new(label(key).replace("%N", &n.to_string())).strong()));
            ui.add(Button::new(text).frame(false))
        };
        if count(ui, p.accent, info.alive, "text.summary.alive").on_hover_text(label("text.display.alive")).clicked() {
            actions.push(Action::SetDisplay(DisplayMethod::Alive));
        }
        if info.with_ports > 0 && count(ui, p.good, info.with_ports, "text.summary.ports").on_hover_text(label("text.summary.ports.tooltip")).clicked() {
            actions.push(Action::Filter("state:ports"));
        }
        let firewalled = self.results.column(FetcherId::Firewall).map_or(0, |column| {
            self.results.rows().iter().filter(|r| r.result.values.get(column).is_some_and(|v| matches!(v, crate::value::Value::Text(_)))).count()
        });
        if firewalled > 0 && count(ui, p.warn, firewalled, "text.summary.firewalled").on_hover_text(label("text.summary.firewalled.tooltip")).clicked() {
            actions.push(Action::Filter("has:firewall"));
        }
        let concerns = self.results.column(FetcherId::Concerns).map_or(0, |column| {
            self.results.rows().iter().filter(|r| r.result.values.get(column).is_some_and(|v| matches!(v, crate::value::Value::Text(_)))).count()
        });
        if concerns > 0 && count(ui, p.bad, concerns, "text.summary.concerns").on_hover_text(label("text.summary.concerns.tooltip")).clicked() {
            actions.push(Action::Filter("has:concerns"));
        }
        // the least needed, so the first to go when the window is narrow: the statistics have it
        if ui.available_width() < 420.0 {
            return;
        }
        let seconds = info.duration().as_secs_f64();
        let mut text = label("text.summary.scanned").replace("%N", &info.scanned.to_string()).replace("%T", &format!("{seconds:.1}"));
        if info.aborted {
            text += &format!(" ({})", label("text.scan.incomplete"));
        }
        if ui.add(Button::new(RichText::new(text).color(p.muted)).frame(false)).on_hover_text(label("text.status.details")).clicked() {
            actions.push(Action::Statistics);
        }
    }

    /// Saved filters, and examples of what a filter can say
    fn filter_menu(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let button = ui.menu_button("⏷", |ui| self.filter_menu_contents(ui, actions));
        button.response.on_hover_text(label("text.filter.menu"));
        // for looking at the menu where nothing can click it
        #[cfg(debug_assertions)]
        if std::env::var("AETHERSCAN_MENU").is_ok_and(|m| m == "filter") {
            egui::Area::new(egui::Id::new("filter-menu-shown")).anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-8.0, -40.0)).show(ui.ctx(), |ui| {
                egui::Frame::menu(ui.style()).show(ui, |ui| self.filter_menu_contents(ui, actions));
            });
        }
    }

    fn filter_menu_contents(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let p = style::palette(ui.visuals().dark_mode);
        {
            ui.set_min_width(240.0);
            let current = self.filter.trim().to_string();
            if !self.config.gui.saved_filters.is_empty() {
                ui.label(RichText::new(label("text.filter.saved")).small().color(p.muted));
                for (i, saved) in self.config.gui.saved_filters.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.add(Button::new("✕").frame(false).small()).on_hover_text(label("text.filter.forget")).clicked() {
                            actions.push(Action::ForgetFilter(i));
                        }
                        if ui.selectable_label(*saved == current, saved).clicked() {
                            self.filter = saved.clone();
                            ui.close();
                        }
                    });
                }
                ui.separator();
            }
            if !current.is_empty() && !self.config.gui.saved_filters.contains(&current) {
                if ui.button(label("text.filter.save").replace("%F", &current)).clicked() {
                    actions.push(Action::SaveFilter(current.clone()));
                    ui.close();
                }
                ui.separator();
            }
            // the sorts of device found, the most common first
            let mut kinds: std::collections::BTreeMap<crate::kinds::Kind, usize> = Default::default();
            for row in self.results.rows().iter().filter(|r| r.result.state.is_present()) {
                *kinds.entry(row.result.kind).or_default() += 1;
            }
            kinds.remove(&crate::kinds::Kind::Unknown);
            let mut kinds: Vec<_> = kinds.into_iter().collect();
            kinds.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            if !kinds.is_empty() {
                ui.label(RichText::new(label("text.filter.kinds")).small().color(p.muted));
                for (kind, n) in kinds {
                    let filter = format!("kind:{}", kind.key());
                    let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 22.0), Sense::click());
                    if response.hovered() {
                        ui.painter().rect_filled(rect, 4.0, ui.visuals().widgets.hovered.weak_bg_fill);
                    }
                    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, format!("{} {n}", kind.label())));
                    let icon = egui::Rect::from_min_size(rect.left_center() + egui::vec2(4.0, -8.0), egui::vec2(16.0, 16.0));
                    super::kinds::paint(ui.painter(), icon, kind, p.accent);
                    let font = egui::TextStyle::Body.resolve(ui.style());
                    let colour = if self.filter.trim() == filter { p.accent } else { ui.visuals().text_color() };
                    ui.painter().text(rect.left_center() + egui::vec2(28.0, 0.0), egui::Align2::LEFT_CENTER, kind.label(), font.clone(), colour);
                    ui.painter().text(rect.right_center() - egui::vec2(6.0, 0.0), egui::Align2::RIGHT_CENTER, n.to_string(), font, p.muted);
                    if response.clicked() {
                        self.filter = filter;
                        ui.close();
                    }
                }
                ui.separator();
            }
            ui.label(RichText::new(label("text.filter.examples")).small().color(p.muted));
            for (example, key) in [
                ("has:concerns", "text.filter.example.concerns"),
                ("has:firewall", "text.filter.example.firewall"),
                ("state:silent", "text.filter.example.silent"),
                ("kind:camera", "text.filter.example.camera"),
                ("port:22", "text.filter.example.port"),
                ("apple", "text.filter.example.word"),
            ] {
                let text = egui::Atoms::new((RichText::new(example).monospace(), RichText::new(format!("  {}", label(key))).color(p.muted)));
                if ui.add(Button::new(text).frame(false)).clicked() {
                    self.filter = example.to_string();
                    ui.close();
                }
            }
        }
    }

    /// The next free address, which a click copies
    fn free_ip_label(&self, ui: &mut Ui) {
        use crate::freeip::Search;
        let Some(finder) = &self.free_ip else { return };
        match finder.search() {
            Search::Checking => {
                ui.label(RichText::new(label("text.freeIp.checking")).weak());
            }
            Search::Found(address) => {
                let text = RichText::new(format!("{} {address}", label("text.freeIp"))).color(NEW);
                let response = ui.add(egui::Button::new(text).frame(false)).on_hover_text(label("text.freeIp.tooltip"));
                if response.clicked() {
                    ui.ctx().copy_text(address.to_string());
                }
            }
            Search::NoneFree => {
                ui.label(RichText::new(label("text.freeIp.none")).weak()).on_hover_text(label("text.freeIp.tooltip"));
            }
        }
        ui.separator();
    }

    /// A checkbox for each column that can be shown
    fn columns_menu(&self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let idle = self.is_idle();
        use crate::profiles::Profile;
        let current = Profile::current(&self.config.selected_fetchers, &self.config.scanner);
        style::section(ui, label("profile.title"));
        ui.horizontal(|ui| {
            for profile in Profile::ALL {
                let button = ui.add_enabled(idle, egui::Button::selectable(current == Some(profile), profile.label()));
                if button.on_hover_text(profile.info()).clicked() {
                    actions.push(Action::Profile(profile));
                }
            }
        });
        ui.separator();
        for fetcher in FetcherId::ALL {
            let mut shown = self.config.selected_fetchers.contains(&fetcher);
            // the address is always there
            let enabled = idle && fetcher != FetcherId::Ip;
            if ui.add_enabled(enabled, egui::Checkbox::new(&mut shown, fetcher.name())).on_hover_text(fetcher.info()).clicked() {
                actions.push(Action::ToggleColumn(fetcher));
            }
        }
        ui.separator();
        if ui.add_enabled(idle, Button::new(plain("title.fetchers.select"))).clicked() {
            actions.push(Action::SelectFetchers);
        }
    }

    /// Hosts that have joined or left in live mode, the latest first
    fn activity_log(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(label("text.activity")).strong());
            if self.watch.is_some() {
                ui.label(RichText::new(label("text.live.watching")).weak());
            }
        });
        let _ = actions;
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            let mut clicked = None;
            for entry in self.activity.iter().rev() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&entry.time).weak().monospace());
                    let (sign, color) = if entry.joined { ("+", NEW) } else { ("−", LOST) };
                    ui.label(RichText::new(sign).color(color).strong().monospace());
                    if ui.link(entry.address.to_string()).clicked() {
                        clicked = Some(entry.address);
                    }
                    ui.label(&entry.description);
                });
            }
            if let Some(index) = clicked.and_then(|a| self.results.position(a)) {
                self.results.select_all(false);
                self.results.set_selected(index, true);
                self.cursor = Some(index);
                self.scroll_to = Some(index);
            }
        });
    }

    /// The numbers of changed hosts. Returns true if clicked.
    fn changes_summary(&self, ui: &mut Ui) -> bool {
        if self.results.inventory.is_none() || self.results.is_empty() {
            return false;
        }
        ui.separator();
        let (new, lost, other) = self.results.change_counts();
        let mut clicked = false;
        let parts = [(new, "text.changes.new", NEW), (lost, "text.changes.lost", LOST), (other, "text.changes.other", CHANGED)];
        let since = self.results.inventory.as_ref().map(|i| format!("{}{}", label("text.changes.since"), i.updated)).unwrap_or_default();
        if parts.iter().all(|(n, ..)| *n == 0) {
            ui.label(RichText::new(label("text.changes.none")).weak()).on_hover_text(since);
        } else {
            for (count, key, color) in parts.into_iter().filter(|(n, ..)| *n > 0) {
                let text = RichText::new(label(key).replace("%N", &count.to_string())).color(color).strong();
                let hint = format!("{since}\n{}", label("text.changes.select"));
                clicked |= ui.add(egui::Label::new(text).sense(Sense::click())).on_hover_text(hint).clicked();
            }
        }
        clicked
    }

    /// The rows that have the text of the filter, in any value, kind, state or MAC address
    fn filtered_rows(&self) -> Option<Vec<usize>> {
        let words: Vec<String> = self.filter.to_lowercase().split_whitespace().map(str::to_string).collect();
        if words.is_empty() {
            return None;
        }
        let scanner = &self.config.scanner;
        let rows = (0..self.results.len()).filter(|&i| {
            let Some(row) = self.results.get(i) else { return false };
            let r = &row.result;
            let mut text = r.values.iter().map(|v| v.display(scanner)).collect::<Vec<_>>().join(" ");
            text += " ";
            text += &r.state.description();
            if r.kind != crate::kinds::Kind::Unknown {
                text += " ";
                text += r.kind.label();
            }
            text += " ";
            text += r.mac.as_deref().unwrap_or_default();
            text += " ";
            text += &row.change.describe();
            let text = text.to_lowercase();
            // every word must be there; "port:443", "kind:camera" and "state:silent" are exact
            words.iter().all(|w| match w.split_once(':') {
                Some(("port", port)) => {
                    let port: Option<u16> = port.parse().ok();
                    r.values.iter().any(|v| matches!(v, crate::value::Value::Ports(ports) if port.is_some_and(|p| ports.contains(&p))))
                }
                Some(("kind", kind)) => r.kind.key().starts_with(kind) || r.kind.label().to_lowercase().starts_with(kind),
                Some(("state", state)) => r.state.key().starts_with(state) || r.state.description().to_lowercase().contains(state),
                // a column that has something to say for the host
                Some(("has", key)) => self.results.fetchers.iter().zip(&r.values).any(|(f, v)| {
                    !key.is_empty() && f.key().starts_with(key) && !v.is_empty()
                }),
                _ => text.contains(w.as_str()),
            })
        });
        Some(rows.collect())
    }

    fn click_row(&mut self, index: usize, modifiers: egui::Modifiers) {
        if modifiers.shift {
            let anchor = self.cursor.unwrap_or(index);
            if !modifiers.command {
                self.results.select_all(false);
            }
            for i in anchor.min(index)..=anchor.max(index) {
                if self.visible.as_ref().is_none_or(|v| v.contains(&i)) {
                    self.results.set_selected(i, true);
                }
            }
        } else if modifiers.command {
            let selected = self.results.get(index).is_some_and(|r| r.selected);
            self.results.set_selected(index, !selected);
            self.cursor = Some(index);
        } else {
            self.results.select_all(false);
            self.results.set_selected(index, true);
            self.cursor = Some(index);
        }
    }
}

/// Narrows the widest columns until all fit in the room, keeping each at least as wide as its
/// least width: the columns with less to show keep all of it
fn fit(widths: &mut [f32], least: &[f32], room: f32) {
    let total: f32 = widths.iter().sum();
    if total <= room {
        return;
    }
    // the widest any column may stay, found by halving
    let (mut low, mut high) = (0.0_f32, widths.iter().copied().fold(0.0, f32::max));
    for _ in 0..30 {
        let cap = (low + high) / 2.0;
        let fitted: f32 = widths.iter().zip(least).map(|(w, l)| w.min(cap.max(*l))).sum();
        if fitted > room { high = cap } else { low = cap }
    }
    for (width, least) in widths.iter_mut().zip(least) {
        *width = width.min(low.max(*least));
    }
}

#[cfg(test)]
mod fit_tests {
    #[test]
    fn the_widest_give_way() {
        let mut widths = [30.0, 100.0, 400.0, 300.0, 60.0];
        let least = [30.0, 50.0, 60.0, 60.0, 60.0];
        super::fit(&mut widths, &least, 600.0);
        assert!((widths.iter().sum::<f32>() - 600.0).abs() < 1.0);
        assert_eq!(widths[0], 30.0);
        assert_eq!(widths[1], 100.0);
        assert!((widths[2] - widths[3]).abs() < 0.5);
        // there is room for everything
        let mut roomy = [10.0, 20.0];
        super::fit(&mut roomy, &[5.0, 5.0], 100.0);
        assert_eq!(roomy, [10.0, 20.0]);
    }
}
