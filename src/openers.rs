//! Openers launch programs or URLs for the selected hosts.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use regex::Regex;

use crate::config::Opener;
use crate::fetchers::FetcherId;
use crate::labels::label;
use crate::results::ResultList;
use crate::value::Value;

/// The X11 display is hidden from this process, but programs it launches may need it
pub static CHILD_ENV: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();

fn is_url(exec: &str) -> bool {
    ["http:", "https:", "ftp:", "mailto:"].iter().any(|scheme| exec.starts_with(scheme))
}

/// Replaces `${fetcher.id}` with the values of the row, quoting them for the shell if it's not a URL
pub fn prepare(exec: &str, results: &ResultList, row: usize, config: &crate::config::ScannerConfig) -> Result<String, String> {
    static PARAMETER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{(.+?)\}").expect("valid"));
    let url = is_url(exec);
    let mut error = None;
    let replaced = PARAMETER.replace_all(exec, |captures: &regex::Captures| {
        let id = &captures[1];
        let value = match FetcherId::ALL.iter().find(|f| f.id() == id).and_then(|f| Some((f, results.value(row, *f)?))) {
            None => Err(format!("{}{id}", label("exception.UserErrorException.opener.unknownFetcher"))),
            // the IP address is used instead of a missing hostname
            Some((FetcherId::Hostname, v)) if v.is_empty() => {
                Ok(results.get(row).map(|r| r.result.address.to_string()).unwrap_or_default())
            }
            Some((_, v)) if v.is_empty() => {
                Err(format!("{}{id}", label("exception.UserErrorException.opener.nullFetcherValue")))
            }
            Some((_, v)) => Ok(match v {
                Value::Text(text) => text.clone(),
                v => v.display(config),
            }),
        };
        match value {
            // values come from the network, so they must not be able to inject options
            Ok(value) if !url && value.starts_with('-') => {
                error = Some(format!("{}{value}", label("exception.UserErrorException.opener.failed")));
                String::new()
            }
            Ok(value) if url => value,
            Ok(value) => shell_quote(&value),
            Err(e) => {
                error.get_or_insert(e);
                String::new()
            }
        }
    });
    error.map_or(Ok(replaced.into_owned()), Err)
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

pub fn launch(opener: &Opener, command: &str) -> Result<(), String> {
    let failed = |key: &str| format!("{}{command}", label(key));
    let dir = Some(opener.working_dir.trim()).filter(|d| !d.is_empty()).map(Path::new);
    let mut process = if is_url(command) {
        let mut p = Command::new("xdg-open");
        p.arg(command);
        p
    } else if opener.in_terminal {
        // keep the terminal open with a shell after the command completes
        let script = format!("{command}; exec \"${{SHELL:-sh}}\"");
        terminal(&["sh", "-c", &script]).ok_or_else(|| failed("exception.UserErrorException.openTerminal.failed"))?
    } else {
        let mut p = Command::new("sh");
        p.args(["-c", command]);
        p
    };
    if let Some(dir) = dir {
        process.current_dir(dir);
    }
    process.envs(CHILD_ENV.get().into_iter().flatten().map(|(k, v)| (k, v)));
    let mut child = process
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("{}\n\n{e}", failed("exception.UserErrorException.opener.failed")))?;
    // reap it when it exits
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// A command that runs the arguments in a terminal emulator
fn terminal(args: &[&str]) -> Option<Command> {
    let exists = |name: &str| {
        std::env::var_os("PATH")
            .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(name).is_file()))
    };
    let preferred = std::env::var("TERMINAL").ok().filter(|t| exists(t));
    let candidates = [
        "xdg-terminal-exec", "x-terminal-emulator", "foot", "kitty", "alacritty", "wezterm", "ptyxis",
        "gnome-terminal", "konsole", "xfce4-terminal", "xterm",
    ];
    let name = preferred.or_else(|| candidates.iter().find(|t| exists(t)).map(|t| t.to_string()))?;
    let mut command = Command::new(&name);
    match name.as_str() {
        "xdg-terminal-exec" | "foot" | "kitty" => {}
        "gnome-terminal" | "ptyxis" => _ = command.arg("--"),
        "wezterm" => _ = command.args(["start", "--"]),
        _ => _ = command.arg("-e"),
    }
    command.args(args);
    Some(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetchers::HostState;
    use crate::scanner::HostResult;

    fn results(hostname: Value) -> ResultList {
        let mut list = ResultList::new(vec![FetcherId::Ip, FetcherId::Hostname, FetcherId::Ping]);
        let address = "10.0.0.1".parse().unwrap();
        list.upsert(HostResult {
            address,
            mac: None,
            state: HostState::Alive,
            values: vec![Value::Address(address), hostname, Value::NotAvailable],
            kind: Default::default(),
        });
        list
    }

    fn run(exec: &str, hostname: &str) -> Result<String, String> {
        let config = crate::config::ScannerConfig::default();
        prepare(exec, &results(Value::Text(hostname.into())), 0, &config)
    }

    #[test]
    fn substitutes_values() {
        assert_eq!(run("ssh ${fetcher.ip}", "h").unwrap(), "ssh '10.0.0.1'");
        assert_eq!(run("http://${fetcher.hostname}/", "h.lan").unwrap(), "http://h.lan/");
        assert_eq!(run("echo ${fetcher.hostname}", "it's; rm -rf").unwrap(), r"echo 'it'\''s; rm -rf'");
        let config = crate::config::ScannerConfig::default();
        assert_eq!(prepare("x ${fetcher.hostname}", &results(Value::NotAvailable), 0, &config).unwrap(), "x '10.0.0.1'");
    }

    #[test]
    fn refuses_bad_values() {
        assert!(run("ssh ${fetcher.hostname}", "-oProxyCommand=x").is_err());
        assert!(run("x ${fetcher.ping}", "h").is_err());
        assert!(run("x ${fetcher.mac}", "h").is_err());
        assert!(run("x ${nonsense}", "h").is_err());
    }
}
