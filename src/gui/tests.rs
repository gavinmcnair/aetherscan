//! Tests of the interface, driven without a display.

use std::time::{Duration, Instant};

use eframe::egui::{self, Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use super::{App, dialogs::Dialog};
use crate::cli;
use crate::config::Store;

fn config_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("aetherscan-gui-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn harness(name: &str, args: &[&str]) -> Harness<'static, App> {
    crate::labels::init("en");
    let store = Store::at(config_dir(name));
    let config = store.load();
    let args = (!args.is_empty()).then(|| cli::parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap());
    let app = App::with_context(egui::Context::default(), store, config, args);
    let mut harness = Harness::builder().with_size([1000.0, 600.0]).build_state(|ctx, app: &mut App| app.frame(ctx), app);
    // the context of the harness replaces the one the app was created with
    harness.state_mut().ctx = harness.ctx.clone();
    harness.step();
    harness
}

fn scan_to_completion(harness: &mut Harness<'static, App>) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        harness.step();
        if harness.state().scan.is_none() && harness.state().results.info.as_ref().is_some_and(|i| i.completed_normally()) {
            break;
        }
        assert!(Instant::now() < deadline, "the scan did not finish");
        std::thread::sleep(Duration::from_millis(20));
    }
    harness.step();
}



#[test]
fn first_run_shows_help_that_escape_closes() {
    let mut harness = harness("first-run", &[]);
    assert!(matches!(harness.state().dialogs.as_slice(), [Dialog::GettingStarted { .. }]));
    harness.key_press(Key::Escape);
    harness.step();
    assert!(harness.state().dialogs.is_empty());
    // the shortcuts work once no dialog is open
    harness.key_press_modifiers(Modifiers::COMMAND, Key::F);
    harness.step();
    assert!(matches!(harness.state().dialogs.as_slice(), [Dialog::Input { .. }]));
}

#[test]
fn scans_and_navigates_with_the_keyboard() {
    let mut harness = harness("scan", &["-f:range", "127.0.0.1", "127.0.0.4", "-s"]);
    scan_to_completion(&mut harness);
    assert_eq!(harness.state().results.len(), 4);
    // the status bar sums the scan up, and Ctrl+T shows the statistics
    assert!(harness.state().dialogs.is_empty());
    harness.get_by_label_contains("4 scanned in");
    harness.key_press_modifiers(Modifiers::COMMAND, Key::T);
    harness.step();
    assert!(matches!(harness.state().dialogs.as_slice(), [Dialog::Statistics]));
    harness.key_press(Key::Escape);
    harness.step();
    assert!(harness.state().dialogs.is_empty());

    harness.key_press(Key::ArrowDown);
    harness.step();
    harness.key_press(Key::ArrowDown);
    harness.step();
    assert_eq!(harness.state().results.first_selected(), Some(1));
    harness.key_press_modifiers(Modifiers::SHIFT, Key::End);
    harness.step();
    assert_eq!(harness.state().results.selected().count(), 3);
    harness.key_press(Key::Delete);
    harness.step();
    assert_eq!(harness.state().results.len(), 1);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.step();
    harness.key_press(Key::Enter);
    harness.step();
    // Enter drills into the host
    assert!(harness.state().dialogs.is_empty());
    assert_eq!(harness.state().inspectors.len(), 1);
    harness.step();
    harness.get_by_label_contains("IDENTITY");
}

#[test]
fn rescans_the_selection() {
    let mut harness = harness("rescan", &["-f:range", "127.0.0.1", "127.0.0.2", "-s"]);
    scan_to_completion(&mut harness);
    harness.state_mut().dialogs.clear();
    harness.state_mut().config.gui.show_scan_stats = false;
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.step();
    harness.key_press_modifiers(Modifiers::COMMAND, Key::R);
    harness.step();
    assert!(harness.state().scan.is_some());
    scan_to_completion(&mut harness);
    assert_eq!(harness.state().results.len(), 2);
    assert_eq!(harness.state().results.info.as_ref().unwrap().alive, 2);
}

#[test]
fn clicking_a_column_header_sorts_by_it() {
    let mut harness = harness("sort", &["-f:range", "127.0.0.1", "127.0.0.3", "-s"]);
    scan_to_completion(&mut harness);
    harness.state_mut().dialogs.clear();
    harness.run_steps(2);
    let ip_header = harness.get_by_label("IP");
    ip_header.click();
    harness.run_steps(2);
    assert_eq!(harness.state().sort, Some((Some(0), true)));
    harness.get_by_label("IP ⏶").click();
    harness.run_steps(2);
    assert_eq!(harness.state().sort, Some((Some(0), false)));
    let addresses: Vec<String> = harness.state().results.rows().iter().map(|r| r.result.address.to_string()).collect();
    assert_eq!(addresses, ["127.0.0.3", "127.0.0.2", "127.0.0.1"]);
    // the other options are on the right button, which doesn't sort
    harness.get_by_label("IP ⏷").click_secondary();
    harness.run_steps(2);
    assert_eq!(harness.state().sort, Some((Some(0), false)));
    harness.get_by_label("Columns…");
}

#[test]
fn columns_can_be_added_and_removed_keeping_the_results() {
    let mut harness = harness("columns", &["-f:range", "127.0.0.1", "127.0.0.2", "-s"]);
    scan_to_completion(&mut harness);
    harness.state_mut().dialogs.clear();
    let before = harness.state().results.rows()[0].result.values[1].clone();
    harness.state_mut().run(super::Action::ToggleColumn(crate::fetchers::FetcherId::Ttl));
    harness.step();
    let app = harness.state();
    let ttl = app.results.column(crate::fetchers::FetcherId::Ttl).unwrap();
    assert_eq!(ttl, 2, "after Ping, as in the list of all columns");
    assert_eq!(app.results.rows()[0].result.values[1], before);
    assert_eq!(app.results.rows()[0].result.values[ttl], crate::value::Value::NotScanned);
    assert_eq!(app.results.len(), 2);
    harness.state_mut().run(super::Action::ToggleColumn(crate::fetchers::FetcherId::Ttl));
    harness.state_mut().run(super::Action::ToggleColumn(crate::fetchers::FetcherId::Ip));
    assert!(harness.state().results.column(crate::fetchers::FetcherId::Ttl).is_none());
    assert_eq!(harness.state().results.fetchers[0], crate::fetchers::FetcherId::Ip, "the address stays");
}

#[test]
fn the_filter_narrows_the_table() {
    let mut harness = harness("filter", &["-f:range", "127.0.0.1", "127.0.0.2", "-s"]);
    scan_to_completion(&mut harness);
    harness.state_mut().dialogs.clear();
    harness.state_mut().filter = "127.0.0.2".into();
    harness.run_steps(2);
    assert_eq!(harness.state().visible.as_deref(), Some(&[1][..]));
    harness.get_by_label("1 of 2");
    // selecting all selects only what is shown
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.step();
    assert_eq!(harness.state().results.selected().count(), 1);
    harness.state_mut().filter = "nothing like this".into();
    harness.run_steps(2);
    assert_eq!(harness.state().visible.as_deref(), Some(&[][..]));
    harness.state_mut().filter.clear();
    harness.run_steps(2);
    assert_eq!(harness.state().visible, None);
}

#[test]
fn the_filter_knows_ports_and_states() {
    let mut harness = harness("filter-words", &["-f:range", "127.0.0.1", "127.0.0.2", "-s"]);
    scan_to_completion(&mut harness);
    harness.state_mut().dialogs.clear();
    harness.state_mut().filter = "state:alive".into();
    harness.run_steps(2);
    assert_eq!(harness.state().visible.as_ref().map(Vec::len), Some(2));
    harness.state_mut().filter = "port:9".into();
    harness.run_steps(2);
    assert_eq!(harness.state().visible.as_ref().map(Vec::len), Some(0), "nothing listens on port 9");
    harness.state_mut().filter = "has:ping".into();
    harness.run_steps(2);
    assert_eq!(harness.state().visible.as_ref().map(Vec::len), Some(2), "both answer pings");
    harness.state_mut().filter = "has:hostname".into();
    harness.run_steps(2);
    assert!(harness.state().visible.as_ref().is_some_and(|v| v.len() <= 2));
}

#[test]
fn filters_can_be_saved_and_picked() {
    let mut harness = harness("filter-menu", &["-f:range", "127.0.0.1", "127.0.0.2", "-s"]);
    scan_to_completion(&mut harness);
    harness.state_mut().dialogs.clear();
    harness.state_mut().filter = "state:alive".into();
    harness.run_steps(2);
    harness.get_all_by_label("⏷").last().unwrap().click();
    harness.run_steps(2);
    harness.get_by_label_contains("has:concerns");
    harness.get_by_label("Save “state:alive”").click();
    harness.run_steps(2);
    assert_eq!(harness.state().config.gui.saved_filters, ["state:alive"]);
    harness.state_mut().filter.clear();
    harness.run_steps(2);
    harness.get_all_by_label("⏷").last().unwrap().click();
    harness.run_steps(2);
    harness.get_by_label("state:alive").click();
    harness.run_steps(2);
    assert_eq!(harness.state().filter, "state:alive");
}

#[test]
fn hostnames_lose_the_routers_domain() {
    use super::main_window::short_hostname;
    assert_eq!(short_hostname("nas.home"), "nas");
    assert_eq!(short_hostname("printer.lan"), "printer");
    assert_eq!(short_hostname("nas.local"), "nas.local", "an announced name says so");
    assert_eq!(short_hostname(".home"), ".home");
    assert_eq!(short_hostname("example.com"), "example.com");
}

#[test]
fn the_bell_switches_notifications() {
    let mut harness = harness("bell", &[]);
    harness.state_mut().dialogs.clear();
    harness.run_steps(2);
    assert!(!harness.state().config.gui.live_notify, "off until asked for");
    harness.get_by_label("Notify").click();
    harness.run_steps(2);
    assert!(harness.state().config.gui.live_notify);
    harness.get_by_label("Notify").click();
    harness.run_steps(2);
    assert!(!harness.state().config.gui.live_notify);
}
