//! Dialogs, shown as modal windows inside the main one.


use eframe::egui::{self, Button, Image, RichText, ScrollArea, TextEdit, Ui, Vec2};

use super::{Action, App};
use crate::config::{Config, DisplayMethod, MAX_THREADS, Opener, PingerKind, PortTextPrefs, ScannerConfig};
use crate::exporters::{NAME, VERSION};
use crate::fetchers::FetcherId;
use crate::labels::{LANGUAGES, label, label_opt, plain};
use crate::results::ResultList;
use crate::value::PortRanges;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputPurpose {
    Find,
    AddFavorite,
}

pub enum Dialog {
    Message { title: String, text: String },
    Confirm { title: String, text: String, yes: Action },
    Input { purpose: InputPurpose, value: String },
    Statistics,
    Preferences(Box<PrefsDraft>),
    SelectFetchers { selected: Vec<FetcherId>, available: Vec<FetcherId>, focus: Option<FetcherId> },
    EditOpeners { openers: Vec<Opener>, current: Option<usize> },
    EditFavorites { favorites: Vec<crate::config::Favorite>, selected: Option<usize>, renaming: Option<String> },
    GettingStarted { page: usize },
    About,
    MacPrefs { separator: String },
    PortText { fetcher: FetcherId, send: String, regexp: String, group: String },
}

pub struct PrefsDraft {
    tab: usize,
    scanner: ScannerConfig,
    max_threads: String,
    thread_delay: String,
    ping_count: String,
    ping_timeout: String,
    port_timeout: String,
    min_port_timeout: String,
    display_method: DisplayMethod,
    show_scan_stats: bool,
    ask_scan_confirmation: bool,
    compare_scans: bool,
    free_ip_range: String,
    free_ip_avoid_days: String,
    language: String,
}

impl Dialog {
    pub fn message(title: String, text: String) -> Self {
        Dialog::Message { title, text }
    }

    pub fn confirm(title: String, text: String, yes: Action) -> Self {
        Dialog::Confirm { title, text, yes }
    }

    pub fn input(purpose: InputPurpose, value: String) -> Self {
        Dialog::Input { purpose, value }
    }

    pub fn getting_started() -> Self {
        Dialog::GettingStarted { page: 0 }
    }

    pub fn preferences(config: &Config, tab: usize) -> Self {
        let s = &config.scanner;
        Dialog::Preferences(Box::new(PrefsDraft {
            tab,
            max_threads: s.max_threads.to_string(),
            thread_delay: s.thread_delay.to_string(),
            ping_count: s.ping_count.to_string(),
            ping_timeout: s.ping_timeout.to_string(),
            port_timeout: s.port_timeout.to_string(),
            min_port_timeout: s.min_port_timeout.to_string(),
            scanner: s.clone(),
            display_method: config.gui.display_method,
            show_scan_stats: config.gui.show_scan_stats,
            ask_scan_confirmation: config.gui.ask_scan_confirmation,
            compare_scans: config.gui.compare_scans,
            free_ip_range: config.gui.free_ip_range.clone(),
            free_ip_avoid_days: config.gui.free_ip_avoid_days.to_string(),
            language: config.language.clone(),
        }))
    }

    pub fn select_fetchers(selected: &[FetcherId]) -> Self {
        let selected: Vec<FetcherId> = selected.iter().copied().filter(|f| *f != FetcherId::Ip).collect();
        let available = FetcherId::ALL.into_iter().filter(|f| *f != FetcherId::Ip && !selected.contains(f)).collect();
        Dialog::SelectFetchers { selected, available, focus: None }
    }

    pub fn edit_openers(openers: &[Opener]) -> Self {
        Dialog::EditOpeners { openers: openers.to_vec(), current: (!openers.is_empty()).then_some(0) }
    }

    pub fn port_text(fetcher: FetcherId, prefs: &PortTextPrefs) -> Self {
        Dialog::PortText {
            fetcher,
            send: to_editable(&prefs.text_to_send),
            regexp: prefs.regexp.clone(),
            group: format!("${}", prefs.extract_group),
        }
    }
}

/// Shows control characters as escapes, so they can be edited in a single line
fn to_editable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' => "\\n".into(),
            '\r' => "\\r".into(),
            '\t' => "\\t".into(),
            c if (c as u32) < 32 => format!("\\x{:02X}", c as u32),
            c => c.to_string(),
        })
        .collect()
}

fn from_editable(text: &str) -> String {
    let mut result = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            result.push(c);
            continue;
        }
        match chars.peek() {
            Some('n') => result.push('\n'),
            Some('r') => result.push('\r'),
            Some('t') => result.push('\t'),
            Some('x') => {
                let hex: String = chars.clone().skip(1).take(2).collect();
                match u8::from_str_radix(&hex, 16) {
                    Ok(code) if hex.len() == 2 => {
                        result.push(char::from(code));
                        chars.nth(2);
                    }
                    _ => result.push('\\'),
                }
                continue;
            }
            _ => {
                result.push('\\');
                continue;
            }
        }
        chars.next();
    }
    result
}

pub fn time_text(millis: f64) -> String {
    let seconds = millis / 1000.0;
    let (value, unit) = if seconds >= 3600.0 {
        (seconds / 3600.0, "unit.hour")
    } else if seconds >= 60.0 {
        (seconds / 60.0, "unit.minute")
    } else {
        (seconds, "unit.second")
    };
    let text = format!("{value:.2}");
    format!("{}{}", text.trim_end_matches('0').trim_end_matches('.'), label(unit))
}

/// The figures of the last scan, large, then where they came from and what changed
fn statistics(ui: &mut Ui, results: &ResultList) {
    let Some(info) = &results.info else { return };
    let p = super::style::palette(ui.visuals().dark_mode);
    let trim = |key: &str| label(key).trim().trim_end_matches(':').to_string();
    let title = label(if info.completed_normally() { "text.scan.completed" } else { "text.scan.incomplete" });
    ui.label(RichText::new(title).color(if info.completed_normally() { p.good } else { p.warn }));
    ui.add_space(6.0);
    let millis = info.duration().as_secs_f64() * 1000.0;
    let tiles = [
        (info.scanned.to_string(), trim("text.scan.hosts.total"), p.text),
        (info.alive.to_string(), trim("text.scan.hosts.alive"), p.accent),
        (info.with_ports.to_string(), trim("text.scan.hosts.ports"), p.good),
        (time_text(millis), trim("text.scan.time.total"), p.text),
    ];
    ui.horizontal(|ui| {
        for (figure, caption, colour) in tiles {
            egui::Frame::new().fill(p.field).corner_radius(8).inner_margin(egui::Margin::symmetric(14, 10)).show(ui, |ui| {
                ui.set_min_width(110.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(figure).size(22.0).strong().color(colour));
                    ui.label(RichText::new(caption).size(12.0).color(p.muted));
                });
            });
        }
    });
    ui.add_space(8.0);
    egui::Grid::new("statistics").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
        let mut row = |key: String, value: String| {
            ui.label(RichText::new(key).color(p.muted));
            ui.add(egui::Label::new(value).wrap());
            ui.end_row();
        };
        row(trim("text.scan.time.average"), time_text(millis / info.scanned.max(1) as f64));
        // what sorts of devices are there, the most common first
        let mut kinds: std::collections::BTreeMap<crate::kinds::Kind, usize> = Default::default();
        for row in results.rows().iter().filter(|r| r.result.state.is_present()) {
            *kinds.entry(row.result.kind).or_default() += 1;
        }
        let mut kinds: Vec<(crate::kinds::Kind, usize)> = kinds.into_iter().collect();
        kinds.sort_by_key(|(kind, n)| (*kind == crate::kinds::Kind::Unknown, std::cmp::Reverse(*n)));
        if !kinds.is_empty() {
            let text: Vec<String> = kinds.iter().map(|(kind, n)| format!("{n} × {}", kind.label())).collect();
            row(label("text.scan.kinds").to_string(), text.join(", "));
        }
        row(info.feeder_name.clone(), info.feeder_info.clone());
        if let Some(inventory) = &results.inventory {
            let (new, lost, other) = results.change_counts();
            let counts: Vec<String> = [(new, "text.changes.new"), (lost, "text.changes.lost"), (other, "text.changes.other")]
                .into_iter()
                .filter(|(n, _)| *n > 0)
                .map(|(n, key)| label(key).replace("%N", &n.to_string()))
                .collect();
            let changes = if counts.is_empty() { label("text.changes.none").to_string() } else { counts.join(", ") };
            row(format!("{} {}", trim("text.changes.since"), inventory.updated), changes);
        }
    });
    ui.add_space(4.0);
}

/// A field for a whole number, which is validated when the dialog is confirmed
fn number_field(ui: &mut Ui, text: &str, value: &mut String) {
    ui.label(text);
    ui.add(TextEdit::singleline(value).desired_width(80.0));
    ui.end_row();
}

fn ok_cancel(ui: &mut Ui) -> (bool, bool) {
    ui.add_space(8.0);
    right_row(ui, |ui| {
        let cancel = ui.button(plain("button.cancel")).clicked();
        let ok = ui.add(super::style::primary(ui, &plain("button.OK")).min_size(Vec2::new(70.0, 0.0))).clicked();
        (ok, cancel)
    })
    .inner
}

/// A row of buttons aligned to the right
fn right_row<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    let inner = ui.horizontal(|ui| ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), content).inner);
    egui::InnerResponse::new(inner.inner, inner.response)
}

/// Moves the item one step up or down in the list
fn shift<T>(list: &mut [T], index: Option<usize>, up: bool) -> Option<usize> {
    let index = index?;
    let target = if up { index.checked_sub(1)? } else { index + 1 };
    if target >= list.len() {
        return Some(index);
    }
    list.swap(index, target);
    Some(target)
}

impl App {
    pub(super) fn show_dialogs(&mut self, ctx: &egui::Context) -> Vec<Action> {
        let mut actions = Vec::new();
        let dialogs = std::mem::take(&mut self.dialogs);
        let count = dialogs.len();
        let mut kept = Vec::new();
        for (i, mut dialog) in dialogs.into_iter().enumerate() {
            let top = i + 1 == count;
            let mut open = true;
            egui::Modal::new(egui::Id::new(("dialog", i))).show(ctx, |ui| {
                ui.set_max_width((ctx.screen_rect().width() - 60.0).min(640.0));
                ui.set_max_height(ctx.screen_rect().height() - 60.0);
                open = self.dialog(ui, &mut dialog, &mut actions);
            });
            if top && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
                open = false;
            }
            if open {
                kept.push(dialog);
            }
        }
        kept.append(&mut self.dialogs);
        self.dialogs = kept;
        actions
    }

    /// Returns false when the dialog should be closed
    fn dialog(&mut self, ui: &mut Ui, dialog: &mut Dialog, actions: &mut Vec<Action>) -> bool {
        let heading = |ui: &mut Ui, text: &str| {
            ui.heading(text);
            ui.add_space(6.0);
        };
        match dialog {
            Dialog::Message { title, text } => {
                heading(ui, title);
                ScrollArea::vertical().max_height(ui.ctx().screen_rect().height() - 160.0).show(ui, |ui| {
                    ui.add(egui::Label::new(text.as_str()).wrap());
                });
                ui.add_space(8.0);
                !right_row(ui, |ui| ui.add(super::style::primary(ui, &plain("button.OK")).min_size(Vec2::new(70.0, 0.0))).clicked()).inner
            }
            Dialog::Confirm { title, text, yes } => {
                heading(ui, title);
                ui.label(text.as_str());
                ui.add_space(8.0);
                let (ok, cancel) = ok_cancel(ui);
                if ok {
                    actions.push(yes.clone());
                }
                !(ok || cancel)
            }
            Dialog::Input { purpose, value } => {
                let (title, text, button) = match purpose {
                    InputPurpose::Find => ("title.find", "text.find", "button.find.next"),
                    InputPurpose::AddFavorite => ("title.favorite.add", "text.favorite.add", "button.OK"),
                };
                heading(ui, &plain(title));
                ui.label(label(text));
                let field = ui.add(TextEdit::singleline(value).desired_width(320.0));
                if !field.has_focus() && !ui.ctx().memory(|m| m.focused().is_some()) {
                    field.request_focus();
                }
                let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(8.0);
                let (ok, cancel) = ui
                    .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let cancel = ui.button(plain("button.cancel")).clicked();
                        (ui.button(plain(button)).clicked(), cancel)
                    })
                    .inner;
                if (ok || enter) && !value.trim().is_empty() {
                    actions.push(match purpose {
                        InputPurpose::Find => Action::FindText { text: value.clone(), from_start: false },
                        InputPurpose::AddFavorite => Action::SaveFavorite(value.trim().to_string()),
                    });
                    return false;
                }
                !cancel
            }
            Dialog::Statistics => {
                heading(ui, &plain("title.statistics"));
                if self.results.info.is_some() {
                    statistics(ui, &self.results);
                } else {
                    ui.label(RichText::new(label("text.statistics.none")).color(ui.visuals().weak_text_color()));
                }
                !right_row(ui, |ui| ui.add(super::style::primary(ui, &plain("button.OK")).min_size(Vec2::new(70.0, 0.0))).clicked()).inner
            }
            Dialog::Preferences(draft) => self.preferences(ui, draft, actions),
            Dialog::SelectFetchers { selected, available, focus } => self.select_fetchers(ui, selected, available, focus, actions),
            Dialog::EditOpeners { openers, current } => self.edit_openers(ui, openers, current),
            Dialog::EditFavorites { favorites, selected, renaming } => {
                heading(ui, &plain("title.favorite.edit"));
                ui.label(label("text.favorite.edit"));
                ui.horizontal(|ui| {
                    ScrollArea::vertical().id_salt("favorites").min_scrolled_height(200.0).max_height(200.0).show(ui, |ui| {
                        ui.set_min_width(300.0);
                        ui.vertical(|ui| {
                            if favorites.is_empty() {
                                ui.label(RichText::new(label("text.favorite.none")).weak());
                            }
                            for (i, favorite) in favorites.iter().enumerate() {
                                if ui.add_sized([296.0, 22.0], egui::Button::selectable(*selected == Some(i), &favorite.name)).clicked() {
                                    *selected = Some(i);
                                    *renaming = None;
                                }
                            }
                        });
                    });
                    ui.vertical(|ui| {
                        if ui.button(label("button.up")).on_hover_text(label("button.up.hint")).clicked() {
                            *selected = shift(favorites, *selected, true);
                        }
                        if ui.button(label("button.down")).on_hover_text(label("button.down.hint")).clicked() {
                            *selected = shift(favorites, *selected, false);
                        }
                        if ui.button(plain("button.rename")).clicked() {
                            *renaming = selected.and_then(|i| favorites.get(i)).map(|f| f.name.clone());
                        }
                        if ui.button(plain("button.delete")).clicked() {
                            if let Some(i) = selected.take().filter(|i| *i < favorites.len()) {
                                favorites.remove(i);
                            }
                        }
                    });
                });
                if let (Some(mut name), Some(i)) = (renaming.take(), *selected) {
                    let mut done = false;
                    ui.horizontal(|ui| {
                        ui.label(plain("title.rename"));
                        let field = ui.text_edit_singleline(&mut name);
                        if field.lost_focus() || ui.button(plain("button.OK")).clicked() {
                            let taken = favorites.iter().enumerate().any(|(j, f)| j != i && f.name == name);
                            if !name.trim().is_empty() && !taken && i < favorites.len() {
                                favorites[i].name = name.trim().to_string();
                            }
                            done = true;
                        }
                    });
                    if !done {
                        *renaming = Some(name);
                    }
                }
                let (ok, cancel) = ok_cancel(ui);
                if ok {
                    self.config.favorites = std::mem::take(favorites);
                    self.save_config();
                }
                !(ok || cancel)
            }
            Dialog::GettingStarted { page } => {
                let pages: Vec<&str> = (1..).map_while(|n| label_opt(&format!("guide.{n}"))).collect();
                heading(ui, &plain("title.gettingStarted"));
                ui.horizontal_top(|ui| {
                    ui.add(Image::new(&self.icons.app).fit_to_exact_size(Vec2::splat(64.0)));
                    ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                        // as wide as the window, so no empty strip is left beside the text
                        ui.set_width(ui.available_width().clamp(460.0, 560.0));
                        ui.add(egui::Label::new(pages.get(*page).copied().unwrap_or_default()).wrap());
                    });
                });
                ui.add_space(8.0);
                let muted = ui.visuals().weak_text_color();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{} / {}", *page + 1, pages.len())).color(muted));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let close = ui.button(plain("button.close")).clicked();
                        let next = super::style::primary(ui, &plain("button.next"));
                        if *page + 1 < pages.len() && ui.add(next).clicked() {
                            *page += 1;
                        }
                        !close
                    })
                    .inner
                })
                .inner
            }
            Dialog::About => {
                heading(ui, &plain("title.about"));
                ui.horizontal_top(|ui| {
                    ui.add(Image::new(&self.icons.app).fit_to_exact_size(Vec2::splat(64.0)));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(format!("{NAME} {VERSION}")).strong().size(18.0));
                        ui.label("A network scanner with a native Wayland interface.");
                        ui.add_space(6.0);
                        ui.label(format!("OS: {} ({})", std::env::consts::OS, std::env::consts::ARCH));
                        ui.add_space(6.0);
                        ui.set_max_width(420.0);
                        ui.add(egui::Label::new(format!(
                            "{NAME} is free software, under the GNU General Public License version 2. \
                             It comes WITHOUT ANY WARRANTY, without even the implied warranty of \
                             MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE."
                        )).wrap());
                        if ui.link("Full license").clicked() {
                            actions.push(Action::OpenUrl("https://www.gnu.org/licenses/old-licenses/gpl-2.0.html"));
                        }
                    });
                });
                !ui.vertical_centered(|ui| ui.button(plain("button.close")).clicked()).inner
            }
            Dialog::MacPrefs { separator } => {
                heading(ui, FetcherId::Mac.name());
                ui.label(label("fetcher.mac.separator"));
                ui.text_edit_singleline(separator);
                let (ok, cancel) = ok_cancel(ui);
                if ok {
                    self.config.mac_separator = separator.clone();
                    self.save_config();
                }
                !(ok || cancel)
            }
            Dialog::PortText { fetcher, send, regexp, group } => {
                heading(ui, fetcher.name());
                ui.label(label("text.fetcher.portText.send"));
                ui.add(TextEdit::singleline(send).desired_width(420.0).code_editor());
                ui.label(label("text.fetcher.portText.match"));
                ui.add(TextEdit::singleline(regexp).desired_width(420.0).code_editor());
                ui.label(label("text.fetcher.portText.replace"));
                ui.add(TextEdit::singleline(group).desired_width(80.0).code_editor());
                let (ok, cancel) = ok_cancel(ui);
                if ok {
                    let group = group.trim().trim_start_matches('$').parse::<usize>();
                    match (regex::Regex::new(regexp), group) {
                        (Ok(_), Ok(extract_group)) if extract_group <= 9 => {
                            let prefs = PortTextPrefs { text_to_send: from_editable(send), regexp: regexp.clone(), extract_group };
                            self.config.port_text.insert(*fetcher, prefs);
                            self.save_config();
                            return false;
                        }
                        (Err(e), _) => actions.push(Action::Error(e.to_string())),
                        _ => actions.push(Action::Error(label("text.fetcher.portText.replace").into())),
                    }
                }
                !cancel
            }
        }
    }

    fn preferences(&mut self, ui: &mut Ui, draft: &mut PrefsDraft, actions: &mut Vec<Action>) -> bool {
        ui.heading(plain("title.preferences"));
        ui.horizontal(|ui| {
            for (i, tab) in ["title.preferences.scanning", "title.preferences.ports", "title.preferences.display"].iter().enumerate() {
                ui.selectable_value(&mut draft.tab, i, plain(tab));
            }
        });
        ui.separator();
        let s = &mut draft.scanner;
        ScrollArea::vertical().max_height(ui.ctx().screen_rect().height() - 200.0).show(ui, |ui| {
            ui.set_width(480.0);
            match draft.tab {
                0 => {
                    super::style::section(ui, label("preferences.threads"));
                    form("threads").show(ui, |ui| {
                        number_field(ui, label("preferences.threads.delay"), &mut draft.thread_delay);
                        number_field(ui, label("preferences.threads.maxThreads"), &mut draft.max_threads);
                    });
                    ui.add_space(8.0);
                    super::style::section(ui, label("preferences.pinging"));
                    form("pinging").show(ui, |ui| {
                        ui.label(label("preferences.pinging.type"));
                        egui::ComboBox::from_id_salt("pinger").selected_text(s.pinger.label()).show_ui(ui, |ui| {
                            for pinger in PingerKind::ALL {
                                ui.selectable_value(&mut s.pinger, pinger, pinger.label());
                            }
                        });
                        ui.end_row();
                        number_field(ui, label("preferences.pinging.count"), &mut draft.ping_count);
                        number_field(ui, label("preferences.pinging.timeout"), &mut draft.ping_timeout);
                    });
                    ui.checkbox(&mut s.scan_dead_hosts, label("preferences.pinging.deadHosts"));
                    ui.add_space(8.0);
                    super::style::section(ui, label("preferences.skipping"));
                    ui.checkbox(&mut s.skip_broadcast, label("preferences.skipping.broadcast"));
                    ui.checkbox(&mut s.trust_arp, label("preferences.skipping.noArp"))
                        .on_hover_text(label("preferences.skipping.noArp.info"));
                }
                1 => {
                    super::style::section(ui, label("preferences.ports.timing"));
                    form("timing").show(ui, |ui| {
                        number_field(ui, label("preferences.ports.timing.timeout"), &mut draft.port_timeout);
                    });
                    ui.checkbox(&mut s.adapt_port_timeout, label("preferences.ports.timing.adaptTimeout"));
                    ui.add_enabled_ui(s.adapt_port_timeout, |ui| {
                        form("min-timing").show(ui, |ui| {
                            number_field(ui, label("preferences.ports.timing.minTimeout"), &mut draft.min_port_timeout);
                        });
                    });
                    ui.add_space(8.0);
                    super::style::section(ui, label("preferences.ports.ports"));
                    ui.label(RichText::new(label("preferences.ports.portsDescription")).color(ui.visuals().weak_text_color()));
                    ui.add(TextEdit::multiline(&mut s.ports).desired_rows(3).desired_width(f32::INFINITY));
                    ui.checkbox(&mut s.use_requested_ports, label("preferences.ports.addRequested"))
                        .on_hover_text(label("preferences.ports.addRequested.info"));
                    ui.add_space(8.0);
                    super::style::section_with_info(ui, label("preferences.switches"))
                        .on_hover_text(label("fetcher.switchport.info"));
                    form("switches").show(ui, |ui| {
                        ui.label(label("preferences.switches.community"));
                        ui.add(TextEdit::singleline(&mut s.snmp_community).desired_width(160.0));
                        ui.end_row();
                        ui.label(label("preferences.switches.addresses"));
                        ui.add(TextEdit::singleline(&mut s.switches).hint_text("10.0.0.2, 10.0.0.3").desired_width(240.0));
                        ui.end_row();
                    });
                }
                _ => {
                    super::style::section(ui, label("preferences.display.list"));
                    for method in DisplayMethod::ALL {
                        let text = label(&format!("preferences.display.list.{}", method.key())).to_string();
                        ui.radio_value(&mut draft.display_method, method, text);
                    }
                    ui.add_space(8.0);
                    super::style::section(ui, label("preferences.display.labels"));
                    form("labels").show(ui, |ui| {
                        number_field(ui, label("preferences.display.labels.notAvailable"), &mut s.not_available_text);
                        number_field(ui, label("preferences.display.labels.notScanned"), &mut s.not_scanned_text);
                    });
                    ui.add_space(8.0);
                    super::style::section(ui, label("preferences.display.confirmation"));
                    ui.checkbox(&mut draft.ask_scan_confirmation, label("preferences.display.confirmation.newScan"));
                    ui.checkbox(&mut draft.show_scan_stats, label("preferences.display.confirmation.showInfo"));
                    ui.add_space(8.0);
                    super::style::section(ui, label("preferences.display.compare"));
                    ui.checkbox(&mut draft.compare_scans, label("preferences.display.compare.enabled"));
                    ui.add_space(8.0);
                    super::style::section_with_info(ui, label("preferences.freeIp")).on_hover_text(label("text.freeIp.tooltip"));
                    form("free-ip").show(ui, |ui| {
                        ui.label(label("preferences.freeIp.range"));
                        ui.add(TextEdit::singleline(&mut draft.free_ip_range).hint_text(label("preferences.freeIp.range.hint")).desired_width(240.0))
                            .on_hover_text(label("preferences.freeIp.range.tooltip"));
                        ui.end_row();
                        number_field(ui, label("preferences.freeIp.avoidDays"), &mut draft.free_ip_avoid_days);
                    });
                    ui.add_space(8.0);
                    super::style::section(ui, label("preferences.language"));
                    ui.horizontal(|ui| {
                        let name = |l: &str| label(&format!("language.{l}")).to_string();
                        egui::ComboBox::from_id_salt("language").selected_text(name(&draft.language)).show_ui(ui, |ui| {
                            for language in LANGUAGES {
                                ui.selectable_value(&mut draft.language, language.to_string(), name(language));
                            }
                        });
                        ui.label(label("preferences.language.someIncomplete"));
                    });
                }
            }
        });
        let (ok, cancel) = ok_cancel(ui);
        if ok {
            match self.apply_preferences(draft) {
                Ok(()) => return false,
                Err((tab, message)) => {
                    draft.tab = tab;
                    actions.push(Action::Error(message));
                }
            }
        }
        !cancel
    }

    fn apply_preferences(&mut self, draft: &PrefsDraft) -> Result<(), (usize, String)> {
        let number = |text: &str, tab: usize, name: &str| -> Result<u64, (usize, String)> {
            text.trim().parse().map_err(|_| (tab, format!("{name}: {text}")))
        };
        let mut scanner = draft.scanner.clone();
        scanner.thread_delay = number(&draft.thread_delay, 0, label("preferences.threads.delay"))?;
        let threads = number(&draft.max_threads, 0, label("preferences.threads.maxThreads"))?;
        if !(1..=MAX_THREADS as u64).contains(&threads) {
            return Err((0, format!("{} 1 - {MAX_THREADS}", label("preferences.threads.maxThreads"))));
        }
        scanner.max_threads = threads as usize;
        let count = number(&draft.ping_count, 0, label("preferences.pinging.count"))?;
        scanner.ping_count = count.clamp(1, 1000) as u32;
        scanner.ping_timeout = number(&draft.ping_timeout, 0, label("preferences.pinging.timeout"))?.max(1);
        scanner.port_timeout = number(&draft.port_timeout, 1, label("preferences.ports.timing.timeout"))?.max(1);
        scanner.min_port_timeout = number(&draft.min_port_timeout, 1, label("preferences.ports.timing.minTimeout"))?;
        if PortRanges::parse(&scanner.ports).is_none() {
            return Err((1, label("exception.FetcherException.unparseablePortString").into()));
        }
        let range = draft.free_ip_range.trim();
        if !range.is_empty() && crate::freeip::parse_range(range).is_none() {
            return Err((2, format!("{} {range}", label("preferences.freeIp.range"))));
        }
        let avoid_days = number(&draft.free_ip_avoid_days, 2, label("preferences.freeIp.avoidDays"))?;
        self.config.scanner = scanner;
        let gui = &mut self.config.gui;
        gui.free_ip_range = range.to_string();
        gui.free_ip_avoid_days = avoid_days.min(3650) as u32;
        gui.show_scan_stats = draft.show_scan_stats;
        gui.ask_scan_confirmation = draft.ask_scan_confirmation;
        gui.compare_scans = draft.compare_scans;
        if gui.display_method != draft.display_method {
            gui.display_method = draft.display_method;
            if !self.results.is_empty() {
                self.results.retain_displayed(draft.display_method);
            }
        }
        if self.config.language != draft.language {
            self.config.language = draft.language.clone();
            self.dialogs.push(Dialog::message(plain("preferences.language"), label("preferences.language.needsRestart").into()));
        }
        self.save_config();
        Ok(())
    }

    fn select_fetchers(
        &mut self,
        ui: &mut Ui,
        selected: &mut Vec<FetcherId>,
        available: &mut Vec<FetcherId>,
        focus: &mut Option<FetcherId>,
        actions: &mut Vec<Action>,
    ) -> bool {
        ui.heading(plain("title.fetchers"));
        ui.label(label("text.fetchers.select"));
        ui.add_space(4.0);
        let mut move_between = None;
        let list = |ui: &mut Ui, title: &str, items: &[FetcherId], focus: &mut Option<FetcherId>, id: &str| {
            let mut double = None;
            ui.vertical(|ui| {
                ui.label(RichText::new(title).strong());
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ScrollArea::vertical().id_salt(id).min_scrolled_height(250.0).max_height(250.0).show(ui, |ui| {
                        ui.set_width(250.0);
                        ui.set_min_height(250.0);
                        for fetcher in items {
                            let response = ui.selectable_label(*focus == Some(*fetcher), fetcher.name());
                            if response.clicked() {
                                *focus = Some(*fetcher);
                            }
                            if response.double_clicked() {
                                double = Some(*fetcher);
                            }
                        }
                    });
                });
            });
            double
        };
        ui.horizontal_top(|ui| {
            if let Some(f) = list(ui, label("text.fetchers.selectedList"), selected, focus, "selected") {
                move_between = Some(f);
            }
            ui.vertical(|ui| {
                ui.add_space(20.0);
                let index = focus.and_then(|f| selected.iter().position(|s| *s == f));
                if ui.button(label("button.up")).on_hover_text(label("button.up.hint")).clicked() {
                    shift(selected, index, true);
                }
                if ui.button(label("button.down")).on_hover_text(label("button.down.hint")).clicked() {
                    shift(selected, index, false);
                }
                ui.add_space(12.0);
                if ui.button(label("button.left")).on_hover_text(label("button.left.hint")).clicked() {
                    move_between = focus.filter(|f| available.contains(f));
                }
                if ui.button(label("button.right")).on_hover_text(label("button.right.hint")).clicked() {
                    move_between = focus.filter(|f| selected.contains(f));
                }
                ui.add_space(12.0);
                let prefs = Image::new(&self.icons.prefs).fit_to_exact_size(Vec2::splat(16.0));
                let enabled = focus.is_some_and(|f| f.prefs().is_some());
                if ui.add_enabled(enabled, Button::image(prefs)).on_hover_text(label("text.fetchers.preferences")).clicked() {
                    actions.extend(focus.map(Action::FetcherPreferences));
                }
            });
            if let Some(f) = list(ui, label("text.fetchers.availableList"), available, focus, "available") {
                move_between = Some(f);
            }
        });
        if let Some(fetcher) = move_between {
            if let Some(i) = selected.iter().position(|f| *f == fetcher) {
                available.push(selected.remove(i));
            } else if let Some(i) = available.iter().position(|f| *f == fetcher) {
                selected.push(available.remove(i));
            }
        }
        let (ok, cancel) = ok_cancel(ui);
        if ok {
            let fetchers: Vec<FetcherId> = std::iter::once(FetcherId::Ip).chain(selected.iter().copied()).collect();
            if fetchers != self.config.selected_fetchers {
                self.set_columns(fetchers);
            }
        }
        !(ok || cancel)
    }

    fn edit_openers(&mut self, ui: &mut Ui, openers: &mut Vec<Opener>, current: &mut Option<usize>) -> bool {
        ui.heading(plain("title.openers.edit"));
        ui.label(label("text.openers.edit"));
        ui.add_space(4.0);
        ui.horizontal_top(|ui| {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ScrollArea::vertical().id_salt("openers").min_scrolled_height(220.0).max_height(220.0).show(ui, |ui| {
                    ui.set_width(160.0);
                    ui.set_min_height(220.0);
                    // one below another: the scroll area takes the layout of the row it is in
                    ui.vertical(|ui| {
                        for (i, opener) in openers.iter().enumerate() {
                            let selected = *current == Some(i);
                            if ui.add_sized([156.0, 22.0], egui::Button::selectable(selected, &opener.name)).clicked() {
                                *current = Some(i);
                            }
                        }
                    });
                });
            });
            ui.vertical(|ui| {
                if ui.button(label("button.up")).on_hover_text(label("button.up.hint")).clicked() {
                    *current = shift(openers, *current, true).or(*current);
                }
                if ui.button(label("button.down")).on_hover_text(label("button.down.hint")).clicked() {
                    *current = shift(openers, *current, false);
                }
                ui.add_space(12.0);
                if ui.button(plain("button.add")).clicked() {
                    let at = current.map_or(openers.len(), |c| c + 1);
                    let opener =
                        Opener { name: label("text.openers.new").into(), exec: "${fetcher.ip}".into(), ..Default::default() };
                    openers.insert(at, opener);
                    *current = Some(at);
                }
                if ui.button(plain("button.delete")).clicked() {
                    if let Some(i) = current.filter(|i| *i < openers.len()) {
                        openers.remove(i);
                        *current = (!openers.is_empty()).then(|| i.min(openers.len() - 1));
                    }
                }
            });
            ui.vertical(|ui| {
                ui.set_width(320.0);
                let Some(opener) = current.and_then(|i| openers.get_mut(i)) else { return };
                ui.label(label("text.openers.name"));
                ui.add(TextEdit::singleline(&mut opener.name).desired_width(f32::INFINITY));
                ui.checkbox(&mut opener.in_terminal, label("text.openers.inTerminal"));
                ui.label(label("text.openers.string"));
                ui.add(TextEdit::singleline(&mut opener.exec).desired_width(f32::INFINITY).code_editor());
                if ui.button(plain("text.openers.hint")).clicked() {
                    let mut text = label("text.openers.hintText").to_string();
                    for fetcher in &self.config.selected_fetchers {
                        text += &format!("${{{}}}   - {}\n", fetcher.id(), fetcher.name());
                    }
                    self.dialogs.push(Dialog::message(plain("title.openers.edit"), text));
                }
                ui.label(label("text.openers.directory"));
                ui.add(TextEdit::singleline(&mut opener.working_dir).desired_width(f32::INFINITY));
            });
        });
        let (ok, cancel) = ok_cancel(ui);
        if ok {
            openers.retain(|o| !o.name.trim().is_empty());
            self.config.openers = std::mem::take(openers);
            self.save_config();
        }
        !(ok || cancel)
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editable_text() {
        for text in ["HEAD / HTTP/1.0\r\n\r\n", "a\tb\u{1}c\\d", ""] {
            assert_eq!(from_editable(&to_editable(text)), text);
        }
        assert_eq!(to_editable("\u{1}"), "\\x01");
        assert_eq!(from_editable("\\x4a\\xZZ\\q"), "J\\xZZ\\q");
    }

    #[test]
    fn times() {
        assert_eq!(time_text(1500.0), "1.5\u{a0}sec");
        assert_eq!(time_text(120_000.0), "2\u{a0}min");
        assert_eq!(time_text(5_400_000.0), "1.5\u{a0}h");
        assert_eq!(time_text(12.0), "0.01\u{a0}sec");
    }

    #[test]
    fn shifting() {
        let mut list = [1, 2, 3];
        assert_eq!(shift(&mut list, Some(0), false), Some(1));
        assert_eq!(list, [2, 1, 3]);
        assert_eq!(shift(&mut list, Some(0), true), None);
        assert_eq!(shift(&mut list, Some(2), false), Some(2));
        assert_eq!(shift(&mut list, None, false), None);
    }
}

/// A grid of settings: label, then field. Every one has the same label width, so the fields of
/// all sections line up
fn form(id: &str) -> egui::Grid {
    egui::Grid::new(id).num_columns(2).min_col_width(316.0).spacing([12.0, 8.0])
}
