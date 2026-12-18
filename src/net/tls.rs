//! The certificate that a TLS server presents. Only TLS 1.2 is offered, in which the server
//! sends its certificate before anything is encrypted, so no cryptography is needed to read it.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    /// As "YYYY-MM-DD"
    pub not_before: String,
    pub not_after: String,
    /// The DNS names it is valid for
    pub names: Vec<String>,
    pub self_signed: bool,
}

impl Certificate {
    pub fn expired(&self, today: &str) -> bool {
        !self.not_after.is_empty() && self.not_after.as_str() < today
    }

    /// e.g. "printer.local, issued by itself, valid until 2030-01-01"
    pub fn describe(&self, today: &str) -> String {
        use crate::labels::label;
        let mut parts = vec![if self.subject.is_empty() { self.names.first().cloned().unwrap_or_default() } else { self.subject.clone() }];
        parts.push(if self.self_signed { label("tls.selfSigned").to_string() } else { label("tls.issuer").replace("%I", &self.issuer) });
        if self.expired(today) {
            parts.push(label("tls.expired").replace("%D", &self.not_after));
        } else if !self.not_after.is_empty() {
            parts.push(label("tls.validUntil").replace("%D", &self.not_after));
        }
        parts.retain(|p| !p.is_empty());
        parts.join(", ")
    }
}

/// Ports on which TLS is usually spoken from the start
pub const PORTS: [u16; 12] = [443, 465, 563, 636, 853, 993, 995, 5001, 7443, 8006, 8443, 9443];

/// Connects and reads the certificate; the error says why there is none
pub fn certificate(address: SocketAddr, server_name: Option<&str>, timeout: Duration) -> Result<Certificate, String> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|e| e.to_string())?;
    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
    stream.write_all(&client_hello(server_name)).map_err(|e| e.to_string())?;
    let mut handshake = Vec::new();
    let mut buffer = Vec::new();
    loop {
        // whole records first
        while buffer.len() >= 5 {
            let length = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
            if buffer.len() < 5 + length {
                break;
            }
            let record: Vec<u8> = buffer.drain(..5 + length).collect();
            match record[0] {
                0x16 => handshake.extend_from_slice(&record[5..]),
                0x15 => return Err(crate::labels::label("tls.refused").into()),
                _ => return Err(crate::labels::label("tls.notTls").into()),
            }
        }
        if let Some(der) = certificate_message(&handshake)? {
            return parse(&der).ok_or_else(|| crate::labels::label("tls.unreadable").into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(crate::labels::label("tls.noAnswer").into());
        }
        stream.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk) {
            Ok(0) => return Err(crate::labels::label("tls.closed").into()),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(crate::labels::label("tls.noAnswer").into()),
        }
        if buffer.first().is_some_and(|b| *b != 0x16 && *b != 0x15) {
            return Err(crate::labels::label("tls.notTls").into());
        }
    }
}

fn client_hello(server_name: Option<&str>) -> Vec<u8> {
    let mut random = [0u8; 32];
    let _ = getrandom::fill(&mut random);
    const SUITES: [u16; 15] =
        [0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0xc013, 0xc014, 0xc009, 0xc00a, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a];
    let mut extensions = Vec::new();
    let mut extension = |kind: u16, data: &[u8]| {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(data);
    };
    // a name, but not an address
    if let Some(name) = server_name.filter(|n| n.parse::<std::net::IpAddr>().is_err() && !n.is_empty()) {
        let name = name.trim_end_matches('.').as_bytes();
        let mut data = ((name.len() + 3) as u16).to_be_bytes().to_vec();
        data.push(0);
        data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        data.extend_from_slice(name);
        extension(0x0000, &data);
    }
    extension(0x000a, &[0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    extension(0x000b, &[1, 0]);
    let algorithms: [u16; 11] = [0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0201, 0x0203];
    let mut data = ((algorithms.len() * 2) as u16).to_be_bytes().to_vec();
    algorithms.iter().for_each(|a| data.extend_from_slice(&a.to_be_bytes()));
    extension(0x000d, &data);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&random);
    body.push(0);
    body.extend_from_slice(&((SUITES.len() * 2) as u16).to_be_bytes());
    SUITES.iter().for_each(|s| body.extend_from_slice(&s.to_be_bytes()));
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// The first certificate of the Certificate message, once all of it has arrived
fn certificate_message(handshake: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut rest = handshake;
    while rest.len() >= 4 {
        let length = usize::from(rest[1]) << 16 | usize::from(rest[2]) << 8 | usize::from(rest[3]);
        if rest.len() < 4 + length {
            return Ok(None);
        }
        let (kind, body) = (rest[0], &rest[4..4 + length]);
        match kind {
            // a TLS 1.3 server answers a TLS 1.2 hello with 1.2 too, or not at all
            2 if body.len() >= 2 && body[..2] != [3, 3] && body[..2] != [3, 1] && body[..2] != [3, 2] => {
                return Err(crate::labels::label("tls.notTls").into());
            }
            11 if body.len() >= 6 => {
                let first = usize::from(body[3]) << 16 | usize::from(body[4]) << 8 | usize::from(body[5]);
                return Ok(body.get(6..6 + first).map(<[u8]>::to_vec));
            }
            // the server has nothing more to say before the client answers
            14 => return Err(crate::labels::label("tls.noCertificate").into()),
            _ => {}
        }
        rest = &rest[4 + length..];
    }
    Ok(None)
}

/// One DER element: its tag, its content and what follows it
fn element(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let first = *data.get(1)?;
    let (length, start) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let bytes = usize::from(first & 0x7f);
        if bytes == 0 || bytes > 4 {
            return None;
        }
        let length = data.get(2..2 + bytes)?.iter().fold(0usize, |n, b| n << 8 | usize::from(*b));
        (length, 2 + bytes)
    };
    let content = data.get(start..start + length)?;
    Some((tag, content, &data[start + length..]))
}

fn elements(mut data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut list = Vec::new();
    while let Some((tag, content, rest)) = element(data) {
        list.push((tag, content));
        data = rest;
    }
    list
}

const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const ORGANISATION: &[u8] = &[0x55, 0x04, 0x0a];
const ALT_NAMES: &[u8] = &[0x55, 0x1d, 0x11];

/// The common name of a Name, or its organisation if it has none
fn name(data: &[u8]) -> String {
    let mut found = (None, None);
    for (_, set) in elements(data) {
        for (_, pair) in elements(set) {
            let parts = elements(pair);
            if let [(0x06, oid), (_, value), ..] = parts.as_slice() {
                let text = String::from_utf8_lossy(value).to_string();
                if *oid == COMMON_NAME {
                    found.0 = Some(text);
                } else if *oid == ORGANISATION {
                    found.1 = Some(text);
                }
            }
        }
    }
    found.0.or(found.1).unwrap_or_default()
}

/// UTCTime "YYMMDDHHMMSSZ" or GeneralizedTime "YYYYMMDDHHMMSSZ", as "YYYY-MM-DD"
fn date(tag: u8, value: &[u8]) -> String {
    let text = String::from_utf8_lossy(value);
    let (year, rest) = match tag {
        0x17 if text.len() >= 6 => {
            let short: u32 = text[..2].parse().unwrap_or(0);
            ((if short >= 50 { 1900 } else { 2000 } + short).to_string(), &text[2..])
        }
        0x18 if text.len() >= 8 => (text[..4].to_string(), &text[4..]),
        _ => return String::new(),
    };
    format!("{year}-{}-{}", &rest[..2], &rest[2..4])
}

pub fn parse(der: &[u8]) -> Option<Certificate> {
    let (_, certificate, _) = element(der)?;
    let (_, tbs, _) = element(certificate)?;
    let mut parts = elements(tbs).into_iter().peekable();
    // the version is optional
    if parts.peek().is_some_and(|(tag, _)| *tag == 0xa0) {
        parts.next();
    }
    let _serial = parts.next()?;
    let _algorithm = parts.next()?;
    let (_, issuer) = parts.next()?;
    let (_, validity) = parts.next()?;
    let (_, subject) = parts.next()?;
    let times = elements(validity);
    let mut result = Certificate {
        subject: name(subject),
        issuer: name(issuer),
        not_before: times.first().map(|(t, v)| date(*t, v)).unwrap_or_default(),
        not_after: times.get(1).map(|(t, v)| date(*t, v)).unwrap_or_default(),
        names: Vec::new(),
        self_signed: issuer == subject,
    };
    // the subject's alternative names, among the extensions
    for (tag, content) in parts {
        if tag != 0xa3 {
            continue;
        }
        let Some((_, list, _)) = element(content) else { continue };
        for (_, extension) in elements(list) {
            let fields = elements(extension);
            if fields.first().is_some_and(|(t, oid)| *t == 0x06 && *oid == ALT_NAMES) {
                if let Some((_, octets)) = fields.iter().rev().find(|(t, _)| *t == 0x04) {
                    if let Some((_, names, _)) = element(octets) {
                        result.names = elements(names)
                            .into_iter()
                            .filter(|(t, _)| *t == 0x82)
                            .map(|(_, n)| String::from_utf8_lossy(n).to_string())
                            .collect();
                    }
                }
            }
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.extend_from_slice(&[0x82, (content.len() >> 8) as u8, content.len() as u8]);
        }
        out.extend_from_slice(content);
        out
    }

    fn name_of(cn: &str) -> Vec<u8> {
        let pair = [tlv(0x06, COMMON_NAME), tlv(0x0c, cn.as_bytes())].concat();
        tlv(0x30, &tlv(0x31, &tlv(0x30, &pair)))
    }

    fn sample(issuer: &str, subject: &str) -> Vec<u8> {
        let validity = tlv(0x30, &[tlv(0x17, b"240101000000Z"), tlv(0x18, b"20301231235959Z")].concat());
        let san = tlv(0x30, &[tlv(0x82, b"printer.local"), tlv(0x82, b"printer")].concat());
        let extension = tlv(0x30, &[tlv(0x06, ALT_NAMES), tlv(0x04, &san)].concat());
        let extensions = tlv(0xa3, &tlv(0x30, &extension));
        let tbs = [
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[1, 2, 3]),
            tlv(0x30, &tlv(0x06, &[0x2a, 0x86, 0x48])),
            name_of(issuer),
            validity,
            name_of(subject),
            tlv(0x30, &[0; 10]),
            extensions,
        ]
        .concat();
        tlv(0x30, &[tlv(0x30, &tbs), tlv(0x30, &[]), tlv(0x03, &[0])].concat())
    }

    #[test]
    fn reads_certificates() {
        let certificate = parse(&sample("Example CA", "printer.local")).unwrap();
        assert_eq!(certificate.subject, "printer.local");
        assert_eq!(certificate.issuer, "Example CA");
        assert_eq!(certificate.not_before, "2024-01-01");
        assert_eq!(certificate.not_after, "2030-12-31");
        assert_eq!(certificate.names, ["printer.local", "printer"]);
        assert!(!certificate.self_signed);
        assert!(!certificate.expired("2026-12-18"));
        assert!(certificate.expired("2031-01-01"));
        assert!(parse(&sample("me", "me")).unwrap().self_signed);
    }

    #[test]
    fn finds_the_certificate_in_the_handshake() {
        let der = sample("CA", "host");
        let mut message = vec![11];
        let list_length = der.len() + 3;
        message.extend_from_slice(&((list_length + 3) as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&(list_length as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&der);
        let hello = [2, 0, 0, 2, 3, 3];
        let all = [&hello[..], &message].concat();
        assert_eq!(certificate_message(&all).unwrap(), Some(der));
        assert_eq!(certificate_message(&all[..all.len() - 1]).unwrap(), None, "not all there yet");
        assert!(certificate_message(&[14, 0, 0, 0]).is_err());
    }

    #[test]
    fn hello_names_the_server() {
        let hello = client_hello(Some("printer.local"));
        assert_eq!(&hello[..3], [0x16, 0x03, 0x01]);
        assert!(hello.windows(13).any(|w| w == b"printer.local"));
        assert!(!client_hello(Some("192.168.0.1")).windows(11).any(|w| w == b"192.168.0.1"));
    }

    /// Run with --ignored to read a real certificate
    #[test]
    #[ignore]
    fn reads_a_live_certificate() {
        let address = std::env::var("TLS_TEST").unwrap_or("192.168.0.140:443".into());
        let found = certificate(address.parse().unwrap(), None, Duration::from_secs(3));
        println!("{found:?}");
        assert!(found.is_ok());
    }
}
