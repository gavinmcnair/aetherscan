//! Saving results to files of various formats, and loading them back from text files.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;

use crate::config::ScannerConfig;
use crate::fetchers::{FetcherId, HostState};
use crate::labels::label;
use crate::results::ResultList;
use crate::scanner::HostResult;
use crate::value::Value;

pub const NAME: &str = "Aetherscan";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Txt,
    Csv,
    Xml,
    IpList,
    Sql,
    Json,
    Html,
}

impl Format {
    pub const ALL: [Format; 7] = [Format::Txt, Format::Csv, Format::Xml, Format::IpList, Format::Sql, Format::Json, Format::Html];

    pub fn extension(self) -> &'static str {
        match self {
            Format::Txt => "txt",
            Format::Csv => "csv",
            Format::Xml => "xml",
            Format::IpList => "lst",
            Format::Sql => "sql",
            Format::Json => "json",
            Format::Html => "html",
        }
    }

    pub fn label(self) -> &'static str {
        label(match self {
            Format::Txt => "exporter.txt",
            Format::Csv => "exporter.csv",
            Format::Xml => "exporter.xml",
            Format::IpList => "exporter.ipList",
            Format::Sql => "exporter.sql",
            Format::Json => "exporter.json",
            Format::Html => "exporter.html",
        })
    }

    pub fn for_file(path: &Path) -> Result<Format, String> {
        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_lowercase();
        Format::ALL
            .into_iter()
            .find(|f| f.extension() == extension)
            .ok_or_else(|| label("exception.ExporterException.exporter.unknown").to_string())
    }
}

/// Writes the results, either all of them or only the selected ones
pub fn export(
    path: &Path,
    results: &ResultList,
    only_selected: bool,
    append: bool,
    config: &ScannerConfig,
) -> Result<(), String> {
    let format = Format::for_file(path)?;
    if append && matches!(format, Format::Xml | Format::Json | Format::Html) {
        return Err(label("exception.ExporterException.xml.noAppend").into());
    }
    let chosen: Vec<_> = results.rows().iter().filter(|row| row.selected || !only_selected).collect();
    let rows: Vec<&HostResult> = chosen.iter().map(|row| &row.result).collect();
    let info = results.info.as_ref();
    let feeder = (info.map_or("", |i| i.feeder_name.as_str()), info.map_or("", |i| i.feeder_info.as_str()));
    // spreadsheets get the status of each host, and its changes if there is something to compare with
    let mut leading = vec![(label("host.state.column").to_string(), rows.iter().map(|r| r.state.label().to_string()).collect())];
    if results.inventory.is_some() {
        leading.push((label("host.change.column").to_string(), chosen.iter().map(|row| row.change.describe()).collect()));
    }
    // the sort of device, which the window shows as an icon
    if rows.iter().any(|r| r.kind != crate::kinds::Kind::Unknown) {
        let kinds = rows.iter().map(|r| if r.kind == crate::kinds::Kind::Unknown { String::new() } else { r.kind.label().to_string() }).collect();
        leading.push((label("host.kind.column").to_string(), kinds));
    }
    let text = render(format, &results.fetchers, &rows, &leading, feeder, append, config)?;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true);
    if append { options.append(true) } else { options.truncate(true) };
    std::io::Write::write_all(&mut options.open(path).map_err(|e| e.to_string())?, text.as_bytes())
        .map_err(|e| format!("{}\n\n{e}", label("exception.ExporterException.failed")))
}

/// Writes the rows. CSV files start with the leading columns: their titles and values for each row.
pub fn render(
    format: Format,
    fetchers: &[FetcherId],
    rows: &[&HostResult],
    leading: &[(String, Vec<String>)],
    (feeder_name, feeder_info): (&str, &str),
    append: bool,
    config: &ScannerConfig,
) -> Result<String, String> {
    let names: Vec<&str> = fetchers.iter().map(|f| f.name()).collect();
    let cell = |value: &Value| match value {
        Value::Pending => String::new(),
        value => value.display(config),
    };
    let column = |fetcher| {
        fetchers
            .iter()
            .position(|f| *f == fetcher)
            .ok_or_else(|| label("exception.ExporterException.fetcher.notFound").to_string())
    };
    let mut out = String::new();
    match format {
        Format::Txt => {
            if !append {
                let now = chrono::Local::now().format("%b %-d, %Y, %-I:%M:%S %p");
                let _ = write!(
                    out,
                    "{} {NAME} {VERSION}\n\n{} {feeder_info}\n{now}\n\n",
                    label("exporter.txt.generated"),
                    label("exporter.txt.scanned")
                );
            }
            let widths: Vec<usize> = names.iter().map(|n| (n.chars().count() * 3).max(16)).collect();
            let line = |cells: Vec<String>| -> String {
                let mut line = String::new();
                for (cell, width) in cells.iter().zip(&widths) {
                    // at least two spaces are needed to separate columns when loading the file
                    let padding = width.saturating_sub(cell.chars().count()).max(2);
                    line.push_str(cell);
                    line.extend(std::iter::repeat_n(' ', padding));
                }
                line.trim_end().to_string() + "\n"
            };
            if !append {
                out.push_str(&line(names.iter().map(|n| n.to_string()).collect()));
            }
            for row in rows {
                out.push_str(&line(row.values.iter().map(cell).collect()));
            }
        }
        Format::Csv => {
            let csv = |s: &str| {
                if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.into() }
            };
            if !append {
                let titles = leading.iter().map(|(title, _)| csv(title)).chain(names.iter().map(|n| csv(n)));
                out += &(titles.collect::<Vec<_>>().join(",") + "\n");
            }
            for (i, row) in rows.iter().enumerate() {
                let extra = leading.iter().map(|(_, values)| csv(values.get(i).map_or("", String::as_str)));
                out += &(extra.chain(row.values.iter().map(|v| csv(&cell(v)))).collect::<Vec<_>>().join(",") + "\n");
            }
        }
        Format::Json => {
            let text = |s: &str| {
                let mut quoted = String::from("\"");
                for c in s.chars() {
                    match c {
                        '"' => quoted += "\\\"",
                        '\\' => quoted += "\\\\",
                        '\n' => quoted += "\\n",
                        '\r' => quoted += "\\r",
                        '\t' => quoted += "\\t",
                        c if (c as u32) < 0x20 => quoted += &format!("\\u{:04x}", c as u32),
                        c => quoted.push(c),
                    }
                }
                quoted + "\""
            };
            let _ = write!(
                out,
                "{{\n  \"generator\": {},\n  \"time\": {},\n  \"feeder\": {{\"name\": {}, \"info\": {}}},\n  \"hosts\": [",
                text(&format!("{NAME} {VERSION}")),
                text(&chrono::Local::now().to_rfc3339()),
                text(feeder_name),
                text(feeder_info)
            );
            for (i, row) in rows.iter().enumerate() {
                out += if i == 0 { "\n    {" } else { ",\n    {" };
                let _ = write!(out, "\"address\": {}, \"state\": {}", text(&row.address.to_string()), text(row.state.key()));
                if row.kind != crate::kinds::Kind::Unknown {
                    let _ = write!(out, ", \"kind\": {}", text(row.kind.key()));
                }
                if let Some(mac) = &row.mac {
                    let _ = write!(out, ", \"mac\": {}", text(mac));
                }
                // the kind is already there, by its key
                for (title, values) in leading.iter().skip(1).filter(|(t, _)| t != label("host.kind.column")) {
                    if let Some(value) = values.get(i).filter(|v| !v.is_empty()) {
                        let _ = write!(out, ", {}: {}", text(&title.to_lowercase()), text(value));
                    }
                }
                // the address and MAC address are written once, above
                let written = |f: &FetcherId| *f == FetcherId::Ip || (*f == FetcherId::Mac && row.mac.is_some());
                for (fetcher, value) in fetchers.iter().zip(&row.values).filter(|(f, _)| !written(f)) {
                    let json = match value {
                        Value::Pending | Value::NotAvailable | Value::NotScanned => continue,
                        Value::Ports(ports) => format!("[{}]", ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")),
                        Value::Millis(ms) => ms.to_string(),
                        Value::Number(n) => n.to_string(),
                        value => text(&cell(value)),
                    };
                    let _ = write!(out, ", {}: {json}", text(fetcher.key()));
                }
                out += "}";
            }
            out += "\n  ]\n}\n";
        }
        Format::Html => html(&mut out, &names, fetchers, rows, leading, feeder_info, &cell),
        Format::Xml => {
            let ip = column(FetcherId::Ip)?;
            let attr = |s: &str| s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;");
            let cdata = |s: &str| format!("<![CDATA[{}]]>", s.replace("]]>", "]]]]><![CDATA[>"));
            let _ = write!(
                out,
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
                 <!-- This file has been generated by {NAME} {VERSION} -->\n\
                 <scanning_report time=\"{}\">\n\t<feeder name=\"{}\">{}</feeder>\n\t<hosts>\n",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                attr(feeder_name),
                cdata(feeder_info)
            );
            for row in rows {
                let _ = writeln!(out, "\t\t<host address=\"{}\">", attr(&cell(&row.values[ip])));
                for (name, value) in names.iter().zip(&row.values).filter(|(_, v)| **v != Value::Pending) {
                    let _ = writeln!(out, "\t\t\t<result name=\"{}\">{}</result>", attr(name), cdata(&cell(value)));
                }
                out += "\t\t</host>\n";
            }
            out += "\t</hosts>\n</scanning_report>\n";
        }
        Format::IpList => {
            let (ip, ports) = (column(FetcherId::Ip)?, column(FetcherId::Ports)?);
            for row in rows {
                if let Value::Ports(ports) = &row.values[ports] {
                    for port in ports {
                        let _ = writeln!(out, "{}:{port}", cell(&row.values[ip]));
                    }
                }
            }
        }
        Format::Sql => {
            if !append {
                let columns: Vec<String> = names.iter().map(|n| format!("`{n}` varchar(255)")).collect();
                let _ = write!(out, "DROP TABLE IF EXISTS scan;\nCREATE TABLE scan ({});\n", columns.join(", "));
            }
            for row in rows {
                let values: Vec<String> = row
                    .values
                    .iter()
                    .map(|v| match v {
                        Value::Pending => "NULL".into(),
                        v => format!("'{}'", cell(v).replace('\\', "\\\\").replace('\'', "''")),
                    })
                    .collect();
                let _ = writeln!(out, "INSERT INTO scan VALUES ({});", values.join(", "));
            }
        }
    }
    Ok(out)
}

/// Results loaded from a text file, along with the range to continue the scan with
#[derive(Debug)]
pub struct Loaded {
    pub results: Vec<HostResult>,
    /// The original end of the range, and where to resume it from, if the scan was incomplete
    pub resume: Option<(IpAddr, IpAddr)>,
}

/// Loads a file in the format of the text exporter, mapping its columns to the given fetchers
pub fn load_txt(text: &str, fetchers: &[FetcherId], config: &ScannerConfig) -> Result<Loaded, String> {
    let fail = || label("exception.UserErrorException.fileLoad.failed").to_string();
    let mut lines = text.lines();
    let scanned = lines.find_map(|l| l.strip_prefix(label("exporter.txt.scanned"))).ok_or_else(fail)?;
    let range: Vec<&str> = scanned.split_whitespace().collect();
    let range = match range[..] {
        [start, "-", end] => start.parse::<IpAddr>().ok().zip(end.parse::<IpAddr>().ok()),
        _ => None,
    };
    let split = |line: &str| -> Vec<String> {
        line.trim().split("  ").map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
    };
    let header = lines.find(|l| l.starts_with(FetcherId::Ip.name())).map(split).ok_or_else(fail)?;
    let columns: Vec<Option<usize>> = fetchers.iter().map(|f| header.iter().position(|h| h == f.name())).collect();
    let (ping, ports) = (header.iter().position(|h| h == FetcherId::Ping.name()), header.iter().position(|h| h.starts_with(FetcherId::Ports.name())));
    let ports = ports.or_else(|| header.iter().position(|h| h == FetcherId::Ports.name()));
    let mut results = Vec::new();
    for line in lines {
        let cells = split(line);
        if cells.len() < header.len() {
            continue;
        }
        let Ok(address) = cells[0].parse::<IpAddr>() else { continue };
        let starts_with_digit = |i: Option<usize>| i.is_some_and(|i| cells[i].starts_with(|c: char| c.is_ascii_digit()));
        let state = if starts_with_digit(ports) {
            HostState::WithPorts
        } else if starts_with_digit(ping) {
            HostState::Alive
        } else {
            HostState::Dead
        };
        let values = fetchers
            .iter()
            .zip(&columns)
            .map(|(fetcher, column)| column.map_or(Value::NotScanned, |i| parse_cell(*fetcher, &cells[i], config)))
            .collect();
        results.push(HostResult { address, mac: None, state, values, kind: Default::default() });
    }
    if results.is_empty() {
        return Err(fail());
    }
    let last = results.last().map(|r| r.address);
    let resume = range.zip(last).filter(|((_, end), last)| end != last).map(|((start, end), last)| {
        let next = if start <= end { crate::net::inet::increment(last) } else { crate::net::inet::from_bits(crate::net::inet::to_bits(last).wrapping_sub(1), last) };
        (next, end)
    });
    Ok(Loaded { results, resume })
}

/// Loads a file of the JSON exporter, mapping its values to the given fetchers
pub fn load_json(text: &str, fetchers: &[FetcherId], config: &ScannerConfig) -> Result<Loaded, String> {
    use crate::json::Json;
    let fail = || label("exception.UserErrorException.fileLoad.failed").to_string();
    let json = crate::json::parse(text)?;
    let Some(Json::List(hosts)) = json.get("hosts") else { return Err(fail()) };
    let mut results = Vec::new();
    for host in hosts {
        let Some(address) = host.get("address").and_then(Json::text).and_then(|a| a.parse::<IpAddr>().ok()) else { continue };
        let state = match host.get("state").and_then(Json::text) {
            Some("ports") => HostState::WithPorts,
            Some("alive") => HostState::Alive,
            Some("silent") => HostState::Silent,
            Some("dead") => HostState::Dead,
            _ => HostState::Unknown,
        };
        let kind = host.get("kind").and_then(Json::text).map_or(crate::kinds::Kind::Unknown, crate::kinds::Kind::from_key);
        let mac = host.get("mac").and_then(Json::text).map(str::to_string);
        let values = fetchers
            .iter()
            .map(|fetcher| {
                if *fetcher == FetcherId::Ip {
                    return Value::Address(address);
                }
                match host.get(fetcher.key()) {
                    None | Some(Json::Null) => if state.is_present() { Value::NotAvailable } else { Value::NotScanned },
                    Some(Json::List(ports)) => {
                        Value::Ports(ports.iter().filter_map(|p| if let Json::Number(n) = p { Some(*n as u16) } else { None }).collect())
                    }
                    Some(Json::Number(n)) if *fetcher == FetcherId::Ping => Value::Millis(*n as u32),
                    Some(Json::Number(n)) => Value::Number(*n as i64),
                    Some(Json::Text(text)) => parse_cell(*fetcher, text, config),
                    Some(other) => Value::Text(format!("{other:?}")),
                }
            })
            .collect();
        results.push(HostResult { address, mac, state, values, kind });
    }
    if results.is_empty() {
        return Err(fail());
    }
    Ok(Loaded { results, resume: None })
}

fn parse_cell(fetcher: FetcherId, text: &str, config: &ScannerConfig) -> Value {
    if text == config.not_available_text {
        return Value::NotAvailable;
    }
    if text == config.not_scanned_text {
        return Value::NotScanned;
    }
    let parsed = match fetcher {
        FetcherId::Ip => text.parse().ok().map(Value::Address),
        FetcherId::Ping => text.strip_suffix(label("unit.ms")).and_then(|ms| ms.parse().ok()).map(Value::Millis),
        FetcherId::Ttl => text.parse().ok().map(Value::Number),
        FetcherId::Ports | FetcherId::FilteredPorts => {
            crate::value::PortRanges::parse(text).map(|p| Value::Ports(p.iter().collect()))
        }
        _ => None,
    };
    parsed.unwrap_or_else(|| Value::Text(text.to_string()))
}

/// A page to read or send: what was scanned, the figures, the hosts with concerns, and the table
fn html(
    out: &mut String,
    names: &[&str],
    fetchers: &[FetcherId],
    rows: &[&HostResult],
    leading: &[(String, Vec<String>)],
    feeder_info: &str,
    cell: &dyn Fn(&Value) -> String,
) {
    let escape = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let value = |row: &HostResult, fetcher: FetcherId| {
        fetchers.iter().position(|f| *f == fetcher).and_then(|c| row.values.get(c)).map(cell).filter(|v| !v.is_empty())
    };
    let present = rows.iter().filter(|r| r.state.is_present()).count();
    let with_ports = rows.iter().filter(|r| r.state == crate::fetchers::HostState::WithPorts).count();
    let firewalled = rows.iter().filter(|r| value(r, FetcherId::Firewall).is_some()).count();
    let concerned: Vec<&&HostResult> = rows.iter().filter(|r| value(r, FetcherId::Concerns).is_some()).collect();
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M");
    let title = escape(&format!("{NAME}: {feeder_info}"));
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\n<style>\n\
         body{{font:14px/1.45 system-ui,sans-serif;margin:24px;color:#1d2733;background:#f6f8fa}}\n\
         h1{{font-size:20px;margin:0}} .sub{{color:#667085;margin:2px 0 16px}}\n\
         .figures{{display:flex;gap:10px;margin-bottom:18px}} .figure{{background:#fff;border:1px solid #e3e8ee;border-radius:8px;padding:8px 14px}}\n\
         .figure b{{display:block;font-size:20px}} .figure span{{color:#667085;font-size:12px}}\n\
         h2{{font-size:12px;letter-spacing:.06em;color:#667085;margin:18px 0 6px}}\n\
         ul{{margin:0;padding-left:18px}} li{{margin:2px 0}} .bad{{color:#c0392b}} .warn{{color:#b7791f}}\n\
         table{{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e3e8ee}}\n\
         th,td{{text-align:left;padding:4px 8px;border-bottom:1px solid #eef1f4;vertical-align:top;white-space:nowrap}}\n\
         td.wrap{{white-space:normal;min-width:120px;max-width:240px}} table{{font-size:13px}}\n\
         th{{font-size:12px;color:#667085;background:#fbfcfd}} td.ip{{font-family:ui-monospace,monospace}}\n\
         .dot{{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}}\n\
         .alive{{background:#14a3a3}} .ports{{background:#22a35a}} .silent{{background:#d69e2e}} .dead{{background:#c0392b}} .unknown{{background:#a0aec0}}\n\
         @media print{{body{{background:#fff;margin:0}}}}\n</style></head><body>\n\
         <h1>{title}</h1><div class=\"sub\">{} · {NAME} {VERSION}</div>\n<div class=\"figures\">",
        escape(&now.to_string())
    );
    for (n, key) in [(rows.len(), "html.hosts"), (present, "html.present"), (with_ports, "html.ports"), (firewalled, "html.firewalled"), (concerned.len(), "html.concerns")] {
        let _ = write!(out, "<div class=\"figure\"><b>{n}</b><span>{}</span></div>", escape(label(key)));
    }
    out.push_str("</div>\n");
    if !concerned.is_empty() {
        let _ = write!(out, "<h2>{}</h2><ul>\n", escape(&label("html.concerns").to_uppercase()));
        for row in concerned {
            let name = value(row, FetcherId::Model).or_else(|| value(row, FetcherId::Hostname)).map(|n| format!(" ({})", escape(&n))).unwrap_or_default();
            let concerns = value(row, FetcherId::Concerns).unwrap_or_default();
            let _ = writeln!(out, "<li><b>{}</b>{name}: <span class=\"bad\">{}</span></li>", row.address, escape(&concerns));
        }
        out.push_str("</ul>\n");
    }
    let changes = leading.iter().find(|(title, _)| title == label("host.change.column")).map(|(_, values)| values);
    let changed: Vec<(&&HostResult, &String)> = changes.map_or(Vec::new(), |values| rows.iter().zip(values).filter(|(_, c)| !c.is_empty()).collect());
    if !changed.is_empty() {
        let _ = write!(out, "<h2>{}</h2><ul>\n", escape(&label("html.changes").to_uppercase()));
        for (row, change) in changed {
            let name = value(row, FetcherId::Model).or_else(|| value(row, FetcherId::Hostname)).map(|n| format!(" ({})", escape(&n))).unwrap_or_default();
            let _ = writeln!(out, "<li><b>{}</b>{name}: <span class=\"warn\">{}</span></li>", row.address, escape(change));
        }
        out.push_str("</ul>\n");
    }
    let _ = write!(out, "<h2>{}</h2><table><tr>", escape(&label("html.hosts").to_uppercase()));
    // a column with nothing in it is left out, but the status always says something
    let keep_leading: Vec<bool> = leading.iter().enumerate().map(|(c, (_, values))| c == 0 || values.iter().any(|v| !v.is_empty())).collect();
    let keep: Vec<bool> = (0..fetchers.len()).map(|c| rows.iter().any(|r| r.values.get(c).is_some_and(|v| !cell(v).is_empty()))).collect();
    let titles = leading.iter().map(|(t, _)| t.as_str()).zip(&keep_leading).chain(names.iter().copied().zip(&keep));
    for (title, _) in titles.filter(|(_, k)| **k) {
        let _ = write!(out, "<th>{}</th>", escape(title));
    }
    out.push_str("</tr>\n");
    for (i, row) in rows.iter().enumerate() {
        out.push_str("<tr>");
        for (c, (_, values)) in leading.iter().enumerate().filter(|(c, _)| keep_leading[*c]) {
            let text = escape(values.get(i).map_or("", String::as_str));
            if c == 0 {
                let class = match row.state {
                    crate::fetchers::HostState::Alive => "alive",
                    crate::fetchers::HostState::WithPorts => "ports",
                    crate::fetchers::HostState::Silent => "silent",
                    crate::fetchers::HostState::Dead => "dead",
                    crate::fetchers::HostState::Unknown => "unknown",
                };
                let _ = write!(out, "<td class=\"state\"><span class=\"dot {class}\"></span>{text}</td>");
            } else {
                let _ = write!(out, "<td>{text}</td>");
            }
        }
        for ((fetcher, v), _) in fetchers.iter().zip(&row.values).zip(&keep).filter(|(_, k)| **k) {
            let class = match fetcher {
                FetcherId::Ip => " class=\"ip\"",
                FetcherId::Concerns => " class=\"bad\"",
                FetcherId::Firewall => " class=\"warn\"",
                FetcherId::Hostname | FetcherId::Model | FetcherId::Services | FetcherId::Os | FetcherId::Software => " class=\"wrap\"",
                _ => "",
            };
            let _ = write!(out, "<td{class}>{}</td>", escape(&cell(v)));
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</table>\n</body></html>\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows() -> Vec<HostResult> {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        vec![
            HostResult {
                address: ip("10.0.0.1"),
                mac: None,
                state: HostState::WithPorts,
                kind: crate::kinds::Kind::Printer,
                values: vec![
                    Value::Address(ip("10.0.0.1")),
                    Value::Millis(5),
                    Value::Text("a \"quoted\", <host> ]]> 'x'".into()),
                    Value::Ports(vec![22, 80, 81, 82]),
                ],
            },
            HostResult {
                address: ip("10.0.0.2"),
                mac: None,
                state: HostState::Dead,
                kind: Default::default(),
                values: vec![Value::Address(ip("10.0.0.2")), Value::NotAvailable, Value::Pending, Value::NotScanned],
            },
        ]
    }

    const FETCHERS: [FetcherId; 4] = [FetcherId::Ip, FetcherId::Ping, FetcherId::Hostname, FetcherId::Ports];

    fn render_all(format: Format, append: bool) -> String {
        let rows = rows();
        let refs: Vec<&HostResult> = rows.iter().collect();
        render(format, &FETCHERS, &refs, &[], ("IP Range", "10.0.0.1 - 10.0.0.9"), append, &ScannerConfig { not_available_text: "[n/a]".into(), not_scanned_text: "[n/s]".into(), ..Default::default() })
            .unwrap()
    }

    #[test]
    fn csv() {
        assert_eq!(
            render_all(Format::Csv, false),
            "IP,Ping,Hostname,Ports\n10.0.0.1,5\u{a0}ms,\"a \"\"quoted\"\", <host> ]]> 'x'\",\"22,80-82\"\n\
             10.0.0.2,[n/a],,[n/s]\n"
        );
        assert_eq!(render_all(Format::Csv, true).lines().count(), 2);
    }

    #[test]
    fn ip_list() {
        assert_eq!(render_all(Format::IpList, false), "10.0.0.1:22\n10.0.0.1:80\n10.0.0.1:81\n10.0.0.1:82\n");
        let err = render(Format::IpList, &[FetcherId::Ip], &[], &[], ("", ""), false, &ScannerConfig::default());
        assert!(err.is_err());
    }

    #[test]
    fn sql() {
        let sql = render_all(Format::Sql, false);
        assert!(sql.contains("CREATE TABLE scan (`IP` varchar(255), `Ping` varchar(255),"));
        assert!(sql.contains("'a \"quoted\", <host> ]]> ''x'''"));
        assert!(sql.contains("('10.0.0.2', '[n/a]', NULL, '[n/s]');"));
    }

    #[test]
    fn xml() {
        let xml = render_all(Format::Xml, false);
        assert!(xml.contains("<feeder name=\"IP Range\"><![CDATA[10.0.0.1 - 10.0.0.9]]></feeder>"));
        assert!(xml.contains("<![CDATA[a \"quoted\", <host> ]]]]><![CDATA[> 'x']]>"));
        assert!(xml.contains("<host address=\"10.0.0.2\">"));
        assert!(!xml.contains("name=\"Hostname\"><![CDATA[]]>"));
    }

    #[test]
    fn txt_round_trip() {
        let txt = render_all(Format::Txt, false);
        assert!(txt.starts_with("Generated by Aetherscan"));
        let config = ScannerConfig::default();
        let loaded = load_txt(&txt, &FETCHERS, &config).unwrap();
        assert_eq!(loaded.results.len(), 1, "a row with an empty cell can't be split into columns");
        assert_eq!(loaded.results[0].values, rows()[0].values);
        assert_eq!(loaded.results[0].state, HostState::WithPorts);
        assert_eq!(loaded.resume.map(|r| r.0.to_string()).as_deref(), Some("10.0.0.2"));

        // a different set of columns
        let loaded = load_txt(&txt, &[FetcherId::Ip, FetcherId::Mac], &config).unwrap();
        assert_eq!(loaded.results[0].values[1], Value::NotScanned);
        assert!(load_txt("nothing", &FETCHERS, &config).is_err());
    }

    #[test]
    fn long_values_keep_columns_apart() {
        let mut rows = rows();
        rows[0].values[2] = Value::Text("x".repeat(40));
        let refs: Vec<&HostResult> = rows.iter().collect();
        let config = ScannerConfig::default();
        let txt = render(Format::Txt, &FETCHERS, &refs, &[], ("", "1.1.1.1 - 1.1.1.1"), false, &config).unwrap();
        assert_eq!(load_txt(&txt, &FETCHERS, &config).unwrap().results[0].values[3], rows[0].values[3]);
    }

    #[test]
    fn formats_by_extension() {
        assert_eq!(Format::for_file(Path::new("/a/b.CSV")), Ok(Format::Csv));
        assert_eq!(Format::for_file(Path::new("x.lst")), Ok(Format::IpList));
        assert!(Format::for_file(Path::new("x.doc")).is_err());
        assert!(Format::for_file(Path::new("csv")).is_err());
    }

    #[test]
    fn csv_starts_with_the_status() {
        let rows = rows();
        let refs: Vec<&HostResult> = rows.iter().collect();
        let leading = vec![("Status".to_string(), vec!["Alive, with open ports".to_string(), "No response".to_string()])];
        let csv = render(Format::Csv, &FETCHERS, &refs, &leading, ("", ""), false, &ScannerConfig::default()).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "Status,IP,Ping,Hostname,Ports");
        assert!(lines[1].starts_with("\"Alive, with open ports\",10.0.0.1,"));
        assert!(lines[2].starts_with("No response,10.0.0.2,"));
    }

    #[test]
    fn json() {
        let rows = rows();
        let refs: Vec<&HostResult> = rows.iter().collect();
        let json = render(Format::Json, &FETCHERS, &refs, &[("Status".into(), vec![])], ("Range", "a \"b\""), false, &ScannerConfig::default()).unwrap();
        assert!(json.contains("\"info\": \"a \\\"b\\\"\""), "{json}");
        assert!(json.contains("{\"address\": \"10.0.0.1\", \"state\": \"ports\", \"kind\": \"printer\", \"ping\": 5"), "{json}");
        assert!(json.contains("\"ports\": [22, 80, 81, 82]") || json.contains("\"ports\": [22"), "{json}");
        assert!(json.trim_end().ends_with("]\n}") || json.trim_end().ends_with('}'));
        assert_eq!(FetcherId::MacVendor.key(), "mac_vendor");
        assert_eq!(FetcherId::Ip.key(), "ip");
    }

    #[test]
    fn json_round_trip() {
        let rows = rows();
        let refs: Vec<&HostResult> = rows.iter().collect();
        let json = render(Format::Json, &FETCHERS, &refs, &[("Status".into(), vec![])], ("Range", "x"), false, &ScannerConfig::default()).unwrap();
        let loaded = load_json(&json, &FETCHERS, &ScannerConfig::default()).unwrap();
        assert_eq!(loaded.results.len(), 2);
        let first = &loaded.results[0];
        assert_eq!((first.state, first.kind), (HostState::WithPorts, crate::kinds::Kind::Printer));
        assert_eq!(first.values, rows[0].values);
        assert_eq!(loaded.results[1].state, HostState::Dead);
        assert!(load_json("{}", &FETCHERS, &ScannerConfig::default()).is_err());
    }

    #[test]
    fn html_is_a_page_with_every_host() {
        let page = render_all(Format::Html, false);
        assert!(page.starts_with("<!DOCTYPE html>") && page.trim_end().ends_with("</html>"));
        assert!(page.contains("10.0.0.1") && page.contains("10.0.0.2"));
        // what the hosts say is text, never markup
        assert!(page.contains("&lt;host&gt;") && !page.contains("<host>"));
        assert!(!page.contains(&label("html.changes").to_uppercase()), "no changes, no list");
        let rows = rows();
        let refs: Vec<&HostResult> = rows.iter().collect();
        let leading = [
            (label("host.state.column").to_string(), vec![String::new(); rows.len()]),
            (label("host.change.column").to_string(), (0..rows.len()).map(|i| if i == 0 { "New".to_string() } else { String::new() }).collect()),
        ];
        let page = render(Format::Html, &FETCHERS, &refs, &leading, ("", ""), false, &ScannerConfig::default()).unwrap();
        assert!(page.contains(&label("html.changes").to_uppercase()) && page.contains("<b>10.0.0.1</b>"), "{page}");
    }

    #[test]
    fn json_names_each_field_once() {
        let mut rows = rows();
        rows[0].mac = Some("AA:BB:CC:DD:EE:FF".into());
        rows[0].values.push(Value::Text("AA-BB-CC-DD-EE-FF".into()));
        let fetchers = [FetcherId::Ip, FetcherId::Ping, FetcherId::Hostname, FetcherId::Ports, FetcherId::Mac];
        let refs: Vec<&HostResult> = rows.iter().collect();
        let leading = [("Status".to_string(), vec![]), (label("host.kind.column").to_string(), vec!["Printer".into(), String::new()])];
        let json = render(Format::Json, &fetchers, &refs, &leading, ("Range", "x"), false, &ScannerConfig::default()).unwrap();
        let first = json.lines().find(|l| l.contains("10.0.0.1")).unwrap();
        for key in ["\"mac\"", "\"kind\"", "\"address\""] {
            assert_eq!(first.matches(key).count(), 1, "{key} in {first}");
        }
        let loaded = load_json(&json, &fetchers, &ScannerConfig::default()).unwrap();
        assert_eq!(loaded.results[0].mac.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
    }
}
