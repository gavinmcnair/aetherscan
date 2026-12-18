//! Command-line arguments.

use std::path::PathBuf;

use crate::exporters::Format;
use crate::feeders::{FEEDERS, FeederSpec};
use crate::labels::label;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub feeder: Option<FeederSpec>,
    pub output: Option<PathBuf>,
    pub start: bool,
    pub quit: bool,
    pub append: bool,
    /// A host to open the inspector on
    pub inspect: Option<std::net::IpAddr>,
    /// Columns and ports to use, as chosen in the Columns menu
    pub profile: Option<crate::profiles::Profile>,
}

pub fn parse(args: &[String]) -> Result<Args, String> {
    let mut result = Args::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if let Some(id) = arg.strip_prefix("-f:") {
            if result.feeder.is_some() {
                return Err("Only one feeder is allowed".into());
            }
            let kind = FEEDERS.iter().find(|f| f.id == format!("feeder.{id}")).ok_or(format!("Feeder unknown: {id}"))?;
            let parts: Vec<String> = args.by_ref().take(kind.part_labels.len()).cloned().collect();
            if parts.len() < kind.part_labels.len() || parts.iter().any(|p| p.starts_with('-')) {
                return Err(format!("{} requires {} arguments", label(kind.id), kind.part_labels.len()));
            }
            result.feeder = Some(FeederSpec::from_parts(kind.id, &parts).ok_or("Invalid feeder arguments")?);
        } else if arg == "-o" {
            if result.output.is_some() {
                return Err("Only one exporter is allowed".into());
            }
            let file = args.next().filter(|f| !f.starts_with('-')).ok_or("Output filename missing")?;
            Format::for_file(file.as_ref())?;
            result.output = Some(file.into());
            // exporting means that scanning should start automatically
            result.start = true;
        } else if arg == "--profile" {
            let name = args.next().ok_or("Profile missing")?;
            let profile = crate::profiles::Profile::ALL.into_iter().find(|p| p.name() == name.to_lowercase());
            result.profile = Some(profile.ok_or(format!("Profile unknown: {name} (quick, standard or deep)"))?);
        } else if arg == "-i" {
            let address = args.next().ok_or("Address missing")?;
            result.inspect = Some(address.parse().map_err(|_| format!("Not an address: {address}"))?);
        } else if let Some(options) = arg.strip_prefix('-').filter(|o| !o.is_empty()) {
            for option in options.chars() {
                match option {
                    's' => result.start = true,
                    'q' => result.quit = true,
                    'a' => result.append = true,
                    other => return Err(format!("Unknown option: {other}")),
                }
            }
        } else {
            return Err(format!("Unknown argument: {arg}"));
        }
    }
    if result.feeder.is_none() && result.inspect.is_none() {
        return Err("Feeder missing".into());
    }
    Ok(result)
}

pub fn usage() -> String {
    let mut usage = String::from("Pass the following arguments:\n[options] <feeder> <exporter>\n\nWhere <feeder> is one of:\n");
    for feeder in &FEEDERS {
        usage += &format!("-f:{}", feeder.id.trim_start_matches("feeder."));
        for part in feeder.part_labels {
            usage += &format!(" <{}>", label(part));
        }
        usage.push('\n');
    }
    usage += "\n<exporter> is one of:\n";
    for format in Format::ALL {
        usage += &format!("-o filename.{}\t\t{}\n", format.extension(), format.label());
    }
    usage += "\nAnd possible [options] are (grouping allowed):\n\
              -s\tstart scanning automatically\n\
              -q\tquit after exporting the results (no window is shown)\n\
              -a\tappend to the file, do not overwrite\n\
              -i <address>\topen the inspector on this host (no feeder needed)\n\
              --profile <quick|standard|deep>\tthe columns and ports to use, as in the Columns menu\n\n\
              --inspect <address> [tcp] [udp] [common|top|all]\tinspect a host and print what was found\n\
              --live <start> <end> [seconds] [--json]\twatch the local network, printing hosts that join or leave\n";
    usage
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(s: &str) -> Result<Args, String> {
        parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>())
    }

    #[test]
    fn valid() {
        let args = parse_str("-f:range 1.1.1.1 1.1.1.3 -o out.csv -qa").unwrap();
        assert_eq!(args.feeder, Some(FeederSpec::Range { start: "1.1.1.1".into(), end: "1.1.1.3".into() }));
        assert_eq!((args.start, args.quit, args.append), (true, true, true));
        let args = parse_str("-f:random 1.1.1.1 255...0 5").unwrap();
        assert!(!args.start);
        assert!(parse_str("-s -f:file x.txt").unwrap().start);
        let args = parse_str("-f:file x.txt --profile Deep").unwrap();
        assert_eq!(args.profile, Some(crate::profiles::Profile::Deep));
    }

    #[test]
    fn invalid() {
        for bad in [
            "",
            "-f:range 1.1.1.1",
            "-f:range 1.1.1.1 -s",
            "-f:nope x",
            "-f:file a -f:file b",
            "-f:file a -o",
            "-f:file a -o x.doc",
            "-f:file a -x",
            "-f:file a junk",
            "-f:random 1.1.1.1 /24 many",
            "-f:file a --profile",
            "-f:file a --profile huge",
        ] {
            assert!(parse_str(bad).is_err(), "{bad}");
        }
        assert!(usage().contains("-f:range <Start IP> <End IP>"));
    }
}
