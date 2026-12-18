//! Presets of columns and ports, from a quick look at who is there to a deep look at each host.

use crate::config::{DEFAULT_PORTS, ScannerConfig};
use crate::fetchers::FetcherId;
use crate::labels::label;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Quick,
    Standard,
    Deep,
}

/// The ports a deep scan tries: the services that devices on a local network usually offer
pub const DEEP_PORTS: &str = "21,22,23,25,53,80,110,135,139,143,443,445,548,554,631,993,995,1883,3389,5000,5900,8000,8080,8443,9100";

impl Profile {
    pub const ALL: [Profile; 3] = [Profile::Quick, Profile::Standard, Profile::Deep];

    /// Its name on the command line
    pub fn name(self) -> &'static str {
        match self {
            Profile::Quick => "quick",
            Profile::Standard => "standard",
            Profile::Deep => "deep",
        }
    }

    pub fn label(self) -> &'static str {
        label(match self {
            Profile::Quick => "profile.quick",
            Profile::Standard => "profile.standard",
            Profile::Deep => "profile.deep",
        })
    }

    pub fn info(self) -> &'static str {
        label(match self {
            Profile::Quick => "profile.quick.info",
            Profile::Standard => "profile.standard.info",
            Profile::Deep => "profile.deep.info",
        })
    }

    pub fn fetchers(self) -> Vec<FetcherId> {
        use FetcherId::*;
        match self {
            Profile::Quick => vec![Ip, Ping, Hostname, Model, Mac],
            Profile::Standard => FetcherId::DEFAULT.to_vec(),
            Profile::Deep => vec![Ip, Ping, Hostname, Model, Services, Os, Ports, Firewall, Concerns, Software, Certificate, Ipv6, Mac],
        }
    }

    pub fn ports(self) -> &'static str {
        match self {
            Profile::Deep => DEEP_PORTS,
            _ => DEFAULT_PORTS,
        }
    }

    /// The profile that the settings are, if they are one
    pub fn current(fetchers: &[FetcherId], scanner: &ScannerConfig) -> Option<Profile> {
        Profile::ALL.into_iter().find(|p| p.fetchers() == fetchers && (!fetchers.contains(&FetcherId::Ports) || p.ports() == scanner.ports))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles() {
        let scanner = ScannerConfig::default();
        assert_eq!(Profile::current(&FetcherId::DEFAULT, &scanner), Some(Profile::Standard));
        assert_eq!(Profile::current(&Profile::Quick.fetchers(), &scanner), Some(Profile::Quick));
        // a deep scan needs its ports as well
        assert_eq!(Profile::current(&Profile::Deep.fetchers(), &scanner), None);
        let deep = ScannerConfig { ports: DEEP_PORTS.into(), ..Default::default() };
        assert_eq!(Profile::current(&Profile::Deep.fetchers(), &deep), Some(Profile::Deep));
        assert!(crate::value::PortRanges::parse(DEEP_PORTS).is_some());
        // every column in a profile is one that exists, and the address comes first
        for profile in Profile::ALL {
            assert_eq!(profile.fetchers()[0], FetcherId::Ip);
        }
    }
}
