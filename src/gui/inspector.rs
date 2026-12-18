//! Windows that show everything about one host, and look deeper on request.

use std::net::IpAddr;
use std::sync::atomic::Ordering;

use eframe::egui::{self, Color32, RichText};

use super::style::{self, Palette};
use crate::config::ScannerConfig;
use crate::fetchers::HostState;
use crate::inspect::{Inspection, PortSet, PortState, Protocols, Report, UdpState, service_name, udp_service_name};
use crate::labels::label;

/// What the main scan already knows of the host
#[derive(Clone, Debug, Default)]
pub struct Known {
    pub state: HostState,
    pub kind: crate::kinds::Kind,
    pub mac: Option<String>,
    /// The columns of the table, and their values
    pub values: Vec<(String, String)>,
    pub comment: String,
    /// When it was first seen, and how often
    pub history: Option<String>,
    /// The latest scans, the oldest first, and whether it was present in each
    pub timeline: Vec<(String, bool)>,
    /// How it differs from the earlier scans
    pub change: Option<String>,
}

/// What the window asks of the application
pub enum Event {
    Comment { address: IpAddr, mac: Option<String>, text: String, save: bool },
}

pub struct Inspector {
    pub address: IpAddr,
    known: Known,
    ports: PortSet,
    protocols: Protocols,
    inspection: Option<Inspection>,
    config: ScannerConfig,
    ctx: egui::Context,
    focus: bool,
}

impl Inspector {
    pub fn new(address: IpAddr, known: Known, config: &ScannerConfig, ctx: &egui::Context) -> Self {
        let mut inspector = Inspector {
            address,
            known,
            ports: PortSet::Common,
            protocols: Protocols { tcp: true, udp: false },
            inspection: None,
            config: config.clone(),
            ctx: ctx.clone(),
            focus: true,
        };
        inspector.start();
        inspector
    }

    fn start(&mut self) {
        let ctx = self.ctx.clone();
        self.inspection = Some(Inspection::start(self.address, self.ports, self.protocols, &self.config, move || ctx.request_repaint()));
    }

    /// Returns false when the window has been closed
    pub fn show(&mut self, ctx: &egui::Context, events: &mut Vec<Event>) -> bool {
        let mut open = true;
        let report = self.inspection.as_ref().map(Inspection::report).unwrap_or_default();
        let p = style::palette(ctx.style().visuals.dark_mode);
        let name = report
            .announced
            .as_ref()
            .and_then(|a| a.identity(report.model()))
            .or_else(|| self.known.values.iter().find(|(n, _)| n == label("fetcher.model")).map(|(_, v)| v.clone()))
            .filter(|n| !n.is_empty() && n != label("model.randomMac"));
        let title = match name {
            Some(name) => format!("{}  ·  {name}", self.address),
            None => self.address.to_string(),
        };
        let window = egui::Window::new(RichText::new(title).strong())
            .id(egui::Id::new(("inspect", self.address)))
            .open(&mut open)
            .default_width(620.0)
            .default_height(560.0)
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.contents(ui, &report, &p, events));
            });
        if std::mem::take(&mut self.focus) {
            if let Some(window) = window {
                window.response.request_focus();
                ctx.move_to_top(window.response.layer_id);
            }
        }
        // Escape closes the window in front
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && ctx.top_layer_id() == Some(egui::LayerId::new(egui::Order::Middle, egui::Id::new(("inspect", self.address)))) {
            return false;
        }
        open
    }

    fn contents(&mut self, ui: &mut egui::Ui, report: &Report, p: &Palette, events: &mut Vec<Event>) {
        let value = |name: &str| self.known.values.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()).filter(|v| !v.is_empty());
        // who it is
        let identity = report
            .announced
            .as_ref()
            .and_then(|a| a.identity(report.model()))
            .or_else(|| value(label("fetcher.model")).filter(|m| m != label("model.randomMac")))
            .or_else(|| report.vendor.map(str::to_string))
            // its name, without the domain the router added: "Watch.home" is "Watch"
            .or_else(|| report.hostname.as_deref().map(|h| h.split('.').next().unwrap_or(h).to_string()).filter(|h| !h.is_empty()));
        ui.horizontal_wrapped(|ui| {
            let state = report.state().unwrap_or(self.known.state);
            let (text, colour) = match state {
                HostState::WithPorts => (label("host.state.ports"), p.good),
                HostState::Alive => (label("host.state.alive"), p.accent),
                HostState::Silent => (label("host.state.silent"), p.warn),
                HostState::Dead => (label("host.state.dead"), p.bad),
                HostState::Unknown => (label("host.state.unknown"), p.muted),
            };
            let (rect, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
            let kind = self.kind(report).0;
            if super::kinds::paint(ui.painter(), rect, kind, colour) {
                pill(ui, kind.label(), colour);
            } else {
                ui.painter().circle_filled(rect.center(), 5.0, colour);
            }
            pill(ui, text, colour);
            let treatment = report.treatment();
            if let Some(summary) = treatment.summary() {
                pill(ui, &format!("⛨ {summary}"), p.warn).on_hover_text(treatment.explain());
            }
            if let Some(os) = &report.os {
                pill(ui, &os.system, p.muted).on_hover_text(os.describe());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(label("inspect.copy")).on_hover_text(label("inspect.copy.tooltip")).clicked() {
                    // what the scans before said as well
                    let mut text = report.text(self.address);
                    let extra = [
                        ("Changed", self.known.change.clone()),
                        ("History", self.known.history.clone()),
                        ("Comment", Some(self.known.comment.clone()).filter(|c| !c.trim().is_empty())),
                    ];
                    for (name, value) in extra {
                        if let Some(value) = value {
                            text += &format!("  {:<10} {value}\n", format!("{name}:"));
                        }
                    }
                    ui.ctx().copy_text(text);
                }
            });
        });
        ui.add_space(4.0);
        ui.label(RichText::new(identity.unwrap_or_else(|| self.address.to_string())).size(18.0).strong());
        let mut line = Vec::new();
        line.extend(report.hostname.clone().or_else(|| value(label("fetcher.hostname"))));
        line.extend(report.mac.clone().or_else(|| self.known.mac.clone()));
        if !line.is_empty() {
            ui.label(RichText::new(line.join("  ·  ")).color(p.muted).monospace());
        }
        ui.add_space(8.0);

        section(ui, label("inspect.section.identity"), p);
        egui::Grid::new("facts").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
            let fact = |ui: &mut egui::Ui, key: &str, text: Option<String>| {
                if let Some(text) = text {
                    ui.label(RichText::new(label(key)).color(p.muted));
                    ui.add(egui::Label::new(text).wrap());
                    ui.end_row();
                }
            };
            let random = report.mac.as_deref().or(self.known.mac.as_deref()).is_some_and(crate::fetchers::is_random_mac);
            let vendor = report.vendor.map(str::to_string).or_else(|| random.then(|| label("inspect.vendor.random").to_string()));
            fact(ui, "inspect.vendor", vendor);
            fact(ui, "fetcher.services", report.announced.as_ref().and_then(|a| a.services()).or_else(|| value(label("fetcher.services"))));
            fact(ui, "inspect.os", report.os.as_ref().map(|g| g.describe()).or_else(|| value(label("fetcher.os"))));
            fact(ui, "fetcher.switchport", value(label("fetcher.switchport")));
            if let Some(change) = &self.known.change {
                ui.label(RichText::new(label("inspect.change")).color(p.muted));
                ui.add(egui::Label::new(RichText::new(change).color(p.warn)).wrap());
                ui.end_row();
            }
            fact(ui, "inspect.history", self.known.history.clone());
            if self.known.timeline.len() >= 2 {
                ui.label(RichText::new(label("inspect.timeline")).color(p.muted));
                timeline(ui, &self.known.timeline, p);
                ui.end_row();
            }
            let ipv6 = report.ipv6.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("\n");
            fact(ui, "fetcher.ipv6", Some(ipv6).filter(|a| !a.is_empty()).or_else(|| value(label("fetcher.ipv6"))));
            let ping = report.ping.as_ref().map(|r| {
                if r.arp_only {
                    label("inspect.ping.arp").to_string()
                } else if r.is_alive() {
                    label("inspect.ping.summary")
                        .replace("%REPLIES", &r.replies.to_string())
                        .replace("%SENT", &r.packets.to_string())
                        .replace("%AVG", &r.average_ms().to_string())
                        .replace("%TTL", &r.ttl.map_or("?".into(), |t| t.to_string()))
                } else {
                    label("inspect.ping.none").to_string()
                }
            });
            fact(ui, "inspect.ping", ping.or_else(|| report.finished.then(|| label("inspect.ping.none").to_string())));
            if let Some(tcp) = report.tcp {
                let traits = label("inspect.tcp.traits")
                    .replace("%W", &tcp.window_scale.map_or("-".into(), |w| w.to_string()))
                    .replace("%T", if tcp.timestamps { "✓" } else { "✗" })
                    .replace("%S", if tcp.sack { "✓" } else { "✗" })
                    .replace("%M", &tcp.mss.to_string());
                fact(ui, "inspect.tcp", Some(traits));
            }
            ui.label(RichText::new(label("fetcher.comment")).color(p.muted));
            let field = ui.add(egui::TextEdit::singleline(&mut self.known.comment).hint_text(label("text.comment.edit")).desired_width(f32::INFINITY));
            if field.changed() || field.lost_focus() {
                let mac = report.mac.clone().or_else(|| self.known.mac.clone());
                events.push(Event::Comment { address: self.address, mac, text: self.known.comment.clone(), save: field.lost_focus() });
            }
            ui.end_row();
        });
        ui.add_space(8.0);

        let treatment = report.treatment();
        section(ui, label("inspect.firewall"), p);
        // the verdict first, then what it rests on, then which ports it hides
        let explained = treatment.explain();
        let mut lines: Vec<&str> = explained.lines().collect();
        let verdict = lines.pop().unwrap_or_default();
        let colour = if treatment.filtered() { p.warn } else { p.good };
        ui.label(RichText::new(verdict).strong().color(colour));
        for line in lines {
            ui.label(RichText::new(format!("·  {line}")).color(p.text));
        }
        for (state, key) in [(PortState::Filtered, "inspect.firewall.dropped"), (PortState::Rejected, "inspect.firewall.rejected")] {
            let ports: Vec<String> = report
                .ports
                .iter()
                .filter(|(_, s)| **s == state)
                .map(|(port, _)| crate::inspect::service_name(*port).map_or(port.to_string(), |name| format!("{port} {name}")))
                .collect();
            if !ports.is_empty() {
                const SHOWN: usize = 24;
                let more = ports.len().saturating_sub(SHOWN);
                let mut text = ports[..ports.len().min(SHOWN)].join(", ");
                if more > 0 {
                    text += &label("inspect.firewall.more").replace("%N", &more.to_string());
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(label(key)).color(p.muted));
                    ui.label(RichText::new(text).color(p.warn));
                });
            }
        }
        let (kind, hints, open) = self.kind(report);
        if let Some(likely) = treatment.likely(kind, &hints, &open) {
            ui.label(RichText::new(format!("{}: {likely}", label("inspect.firewall.likely"))).italics().color(p.muted));
        }
        ui.add_space(8.0);

        let concerns = report.concerns();
        if !concerns.is_empty() {
            section(ui, label("inspect.concerns"), p);
            for concern in &concerns {
                ui.label(RichText::new(format!("⚠ {concern}")).color(p.warn));
            }
            ui.add_space(8.0);
        }

        section(ui, label("inspect.section.ports"), p);
        self.port_controls(ui, report, p);
        self.port_lists(ui, report, p);

        if !self.known.values.is_empty() {
            ui.add_space(8.0);
            egui::CollapsingHeader::new(RichText::new(label("inspect.section.scan")).color(p.muted).strong()).show(ui, |ui| {
                egui::Grid::new("values").num_columns(2).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                    for (name, value) in &self.known.values {
                        ui.label(RichText::new(name).color(p.muted));
                        ui.add(egui::Label::new(value).wrap());
                        ui.end_row();
                    }
                });
            });
        }
    }

    /// What sort of device it is: as the scan found, or from what the inspection found; with
    /// what that was told from, and the open ports
    fn kind(&self, report: &Report) -> (crate::kinds::Kind, String, Vec<u16>) {
        let hints = [report.vendor.map(str::to_string), report.model().map(str::to_string), report.os.as_ref().map(|o| o.system.clone()), report.hostname.clone()]
            .into_iter()
            .flatten()
            .chain(report.announced.as_ref().and_then(|a| a.services()))
            .collect::<Vec<_>>()
            .join(" ");
        let open: Vec<u16> = report.ports.iter().filter(|(_, s)| **s == PortState::Open).map(|(p, _)| *p).collect();
        let kind = match self.known.kind {
            crate::kinds::Kind::Unknown => crate::kinds::infer(&hints, &open),
            kind => kind,
        };
        (kind, hints, open)
    }

    fn port_controls(&mut self, ui: &mut egui::Ui, report: &Report, p: &Palette) {
        let running = !report.finished && self.inspection.is_some();
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!running, |ui| {
                ui.toggle_value(&mut self.protocols.tcp, "TCP");
                ui.toggle_value(&mut self.protocols.udp, "UDP").on_hover_text(label("inspect.udp.tooltip"));
                egui::ComboBox::from_id_salt(("ports", self.address)).selected_text(self.ports.label()).show_ui(ui, |ui| {
                    for set in PortSet::ALL {
                        ui.selectable_value(&mut self.ports, set, set.label());
                    }
                });
            });
            if running {
                if ui.button(label("inspect.stop")).clicked() {
                    // what has been found so far stays
                    if let Some(inspection) = self.inspection.take() {
                        let mut kept = inspection.report();
                        kept.finished = true;
                        *inspection.report.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = kept;
                        drop(inspection);
                    }
                }
            } else {
                let scan = egui::Button::new(RichText::new(label("inspect.start")).color(p.on_accent).strong()).fill(p.accent);
                if ui.add_enabled(self.protocols.tcp || self.protocols.udp, scan).clicked() {
                    self.start();
                }
            }
        });
        if let Some(inspection) = &self.inspection {
            let done = inspection.scanned.load(Ordering::Relaxed).min(report.ports_total);
            if !report.finished {
                let text = label("inspect.scanned").replace("%DONE", &done.to_string()).replace("%TOTAL", &report.ports_total.to_string());
                ui.add(egui::ProgressBar::new(done as f32 / report.ports_total.max(1) as f32).text(text).fill(p.accent));
            }
        }
    }

    fn port_lists(&self, ui: &mut egui::Ui, report: &Report, p: &Palette) {
        let open: Vec<u16> = report.ports.iter().filter(|(_, s)| **s == PortState::Open).map(|(p, _)| *p).collect();
        let counts = [
            (PortState::Open, "inspect.count.open", p.good),
            (PortState::Closed, "inspect.count.closed", p.muted),
            (PortState::Rejected, "inspect.count.rejected", p.warn),
            (PortState::Filtered, "inspect.count.dropped", p.warn),
        ];
        ui.horizontal_wrapped(|ui| {
            for (state, key, colour) in counts {
                let n = report.count(state);
                let colour = if n == 0 { p.muted } else { colour };
                ui.label(RichText::new(label(key).replace("%N", &n.to_string())).color(colour));
            }
        });
        if !open.is_empty() {
            egui::Grid::new("open").num_columns(3).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                for port in &open {
                    ui.label(RichText::new(format!("tcp/{port}")).monospace().color(p.good));
                    ui.label(service_name(*port).unwrap_or(""));
                    ui.add(egui::Label::new(RichText::new(report.banners.get(port).map_or("", String::as_str)).color(p.muted)).truncate());
                    ui.end_row();
                }
            });
        }
        if !report.certificates.is_empty() {
            ui.add_space(6.0);
            section(ui, label("inspect.tls"), p);
            let today = chrono::Local::now().format("%Y-%m-%d").to_string();
            egui::Grid::new("tls").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
                for (port, certificate) in &report.certificates {
                    ui.label(RichText::new(format!("tls/{port}")).monospace().color(p.muted));
                    match certificate {
                        Ok(c) => {
                            let colour = if c.expired(&today) { p.bad } else if c.self_signed { p.warn } else { p.text };
                            let mut details = format!("{} – {}", c.not_before, c.not_after);
                            if !c.names.is_empty() {
                                details += &format!("\n{}", c.names.join(", "));
                            }
                            ui.add(egui::Label::new(RichText::new(c.describe(&today)).color(colour)).wrap()).on_hover_text(details);
                        }
                        Err(why) => {
                            ui.label(RichText::new(why).color(p.muted));
                        }
                    }
                    ui.end_row();
                }
            });
        }
                if !report.udp.is_empty() {
            ui.add_space(4.0);
            egui::Grid::new("udp").num_columns(3).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                for (port, state) in &report.udp {
                    let (text, colour) = match state {
                        UdpState::Open(said) => (said.clone(), p.good),
                        UdpState::Closed => (label("inspect.udp.closed").to_string(), p.muted),
                        UdpState::NoAnswer => (label("inspect.udp.noAnswer").to_string(), p.muted),
                    };
                    ui.label(RichText::new(format!("udp/{port}")).monospace().color(colour));
                    ui.label(udp_service_name(*port).unwrap_or(""));
                    ui.add(egui::Label::new(RichText::new(text).color(colour)).truncate());
                    ui.end_row();
                }
            });
        }
    }
}

fn section(ui: &mut egui::Ui, title: &str, _: &Palette) {
    style::section(ui, title);
}

/// A rounded tag, in a colour that says what it is
pub fn pill(ui: &mut egui::Ui, text: &str, colour: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(colour.gamma_multiply(0.16))
        .stroke(egui::Stroke::new(1.0, colour.gamma_multiply(0.6)))
        .corner_radius(10)
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| ui.label(RichText::new(text).color(colour).size(12.5)))
        .response
}

/// A cell for each of the latest scans: filled where the host was there, hollow where it was not
fn timeline(ui: &mut egui::Ui, scans: &[(String, bool)], p: &super::style::Palette) {
    let (cell, gap) = (8.0, 2.0);
    let size = egui::vec2(scans.len() as f32 * (cell + gap), 14.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let mut hovered = None;
    for (i, (_, present)) in scans.iter().enumerate() {
        let x = rect.left() + i as f32 * (cell + gap);
        let cell_rect = egui::Rect::from_min_size(egui::pos2(x, rect.center().y - 5.0), egui::vec2(cell, 10.0));
        if *present {
            painter.rect_filled(cell_rect, 2.0, p.good);
        } else {
            painter.rect_stroke(cell_rect.shrink(0.5), 2.0, egui::Stroke::new(1.0, p.muted.gamma_multiply(0.6)), egui::StrokeKind::Inside);
        }
        if response.hover_pos().is_some_and(|pos| pos.x >= x && pos.x < x + cell + gap) {
            hovered = Some(i);
        }
    }
    let seen = scans.iter().filter(|(_, present)| *present).count();
    let summary = label("inspect.timeline.summary").replace("%SEEN", &seen.to_string()).replace("%N", &scans.len().to_string());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &summary));
    match hovered.and_then(|i| scans.get(i)) {
        Some((time, present)) => {
            let state = label(if *present { "inspect.timeline.present" } else { "inspect.timeline.away" });
            response.on_hover_text(format!("{time}: {state}\n{summary}"));
        }
        None => {
            response.on_hover_text(summary);
        }
    }
}
