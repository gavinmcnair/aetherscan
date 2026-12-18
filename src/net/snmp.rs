//! A small SNMP v2c client: enough to read tables from switches.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use super::Cancel;

pub type Oid = Vec<u32>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    Text(Vec<u8>),
    Oid(Oid),
    /// Counters, gauges and time ticks
    Unsigned(u64),
    /// Null, or the end of a table or of the whole view
    Nothing,
}

impl Value {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Integer(i) => Some(*i),
            Value::Unsigned(u) => i64::try_from(*u).ok(),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<String> {
        match self {
            Value::Text(bytes) => Some(String::from_utf8_lossy(bytes).trim_matches(char::from(0)).trim().to_string()),
            _ => None,
        }
    }
}

pub fn parse_oid(text: &str) -> Oid {
    text.trim_start_matches('.').split('.').filter_map(|part| part.parse().ok()).collect()
}

pub(crate) const GET: u8 = 0xa0;
pub(crate) const GET_BULK: u8 = 0xa5;
const RESPONSE: u8 = 0xa2;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        size @ 0..=127 => out.push(size as u8),
        size => {
            let bytes: Vec<u8> = size.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
    }
    out.extend_from_slice(content);
    out
}

fn integer(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    // the shortest form that keeps the sign
    let mut start = 0;
    while start < 7 && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0) || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0)) {
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

fn encode_oid(oid: &[u32]) -> Vec<u8> {
    let mut content = Vec::new();
    if oid.len() >= 2 {
        content.push((oid[0] * 40 + oid[1]) as u8);
    }
    for &part in oid.iter().skip(2) {
        let mut groups = vec![(part & 0x7f) as u8];
        let mut rest = part >> 7;
        while rest > 0 {
            groups.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        content.extend(groups.into_iter().rev());
    }
    tlv(0x06, &content)
}

/// A request: GetRequest for the OIDs, or GetBulkRequest for what follows them
pub fn request(kind: u8, id: i32, community: &str, oids: &[Oid], repetitions: i64) -> Vec<u8> {
    let bindings: Vec<u8> = oids.iter().flat_map(|oid| tlv(0x30, &[encode_oid(oid), vec![0x05, 0]].concat())).collect();
    let (second, third) = if kind == GET_BULK { (0, repetitions) } else { (0, 0) };
    let pdu = tlv(kind, &[integer(id.into()), integer(second), integer(third), tlv(0x30, &bindings)].concat());
    // version 1 is SNMP v2c
    tlv(0x30, &[integer(1), tlv(0x04, community.as_bytes()), pdu].concat())
}

/// Reads one TLV: its tag, content and what follows
pub(crate) fn read(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let first = *data.get(1)?;
    let (size, start) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let size = data.get(2..2 + count)?.iter().fold(0usize, |size, b| size << 8 | usize::from(*b));
        (size, 2 + count)
    };
    let content = data.get(start..start + size)?;
    Some((tag, content, &data[start + size..]))
}

pub(crate) fn decode_int(content: &[u8]) -> i64 {
    let negative = content.first().is_some_and(|b| b & 0x80 != 0);
    content.iter().fold(if negative { -1 } else { 0 }, |value, b| value << 8 | i64::from(*b))
}

pub(crate) fn decode_oid(content: &[u8]) -> Oid {
    let mut oid = Vec::new();
    if let Some(first) = content.first() {
        oid.push(u32::from(first / 40));
        oid.push(u32::from(first % 40));
    }
    let mut part = 0u32;
    for b in content.iter().skip(1) {
        part = part << 7 | u32::from(b & 0x7f);
        if b & 0x80 == 0 {
            oid.push(part);
            part = 0;
        }
    }
    oid
}

/// The request id and variable bindings of a response
pub fn parse_response(message: &[u8]) -> Option<(i32, Vec<(Oid, Value)>)> {
    let (0x30, message, _) = read(message)? else { return None };
    let (_, _version, rest) = read(message)?;
    let (_, _community, rest) = read(rest)?;
    let (RESPONSE, pdu, _) = read(rest)? else { return None };
    let (_, id, rest) = read(pdu)?;
    let (_, status, rest) = read(rest)?;
    if decode_int(status) != 0 {
        return Some((decode_int(id) as i32, Vec::new()));
    }
    let (_, _index, rest) = read(rest)?;
    let (_, mut bindings, _) = read(rest)?;
    let mut values = Vec::new();
    while !bindings.is_empty() {
        let (_, binding, rest) = read(bindings)?;
        bindings = rest;
        let (_, oid, rest) = read(binding)?;
        let (tag, content, _) = read(rest)?;
        let value = match tag {
            0x02 => Value::Integer(decode_int(content)),
            0x04 => Value::Text(content.to_vec()),
            0x06 => Value::Oid(decode_oid(content)),
            0x41..=0x43 | 0x46 => Value::Unsigned(content.iter().fold(0, |v, b| v << 8 | u64::from(*b))),
            0x40 => Value::Text(content.to_vec()),
            _ => Value::Nothing,
        };
        values.push((decode_oid(oid), value));
    }
    Some((decode_int(id) as i32, values))
}

pub struct Session {
    socket: UdpSocket,
    community: String,
    timeout: Duration,
    next_id: i32,
}

/// The most rows that are read from one table, which is plenty for the switches of one site
const MAX_ROWS: usize = 50_000;

impl Session {
    pub fn new(agent: SocketAddr, community: &str, timeout: Duration) -> std::io::Result<Self> {
        let local: SocketAddr = if agent.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let socket = UdpSocket::bind(local)?;
        socket.connect(agent)?;
        Ok(Session { socket, community: community.to_string(), timeout, next_id: 1 })
    }

    fn exchange(&mut self, kind: u8, oids: &[Oid], cancel: &Cancel) -> Option<Vec<(Oid, Value)>> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let message = request(kind, id, &self.community, oids, 25);
        let mut buffer = vec![0; 65_536];
        for _ in 0..2 {
            self.socket.send(&message).ok()?;
            let deadline = Instant::now() + self.timeout;
            while !cancel.is_cancelled() {
                use std::os::fd::AsFd;
                if !super::wait(self.socket.as_fd(), nix::poll::PollFlags::POLLIN, deadline, cancel).ok()? {
                    break;
                }
                let Ok(size) = self.socket.recv(&mut buffer) else { return None };
                if let Some((answer, bindings)) = parse_response(&buffer[..size]) {
                    if answer == id {
                        return Some(bindings);
                    }
                }
            }
        }
        None
    }

    pub fn get(&mut self, oids: &[Oid], cancel: &Cancel) -> Option<Vec<(Oid, Value)>> {
        self.exchange(GET, oids, cancel)
    }

    /// All the rows of a table, with the OIDs that follow its root
    pub fn walk(&mut self, root: &[u32], cancel: &Cancel) -> Vec<(Oid, Value)> {
        let mut rows = Vec::new();
        let mut at = root.to_vec();
        while rows.len() < MAX_ROWS && !cancel.is_cancelled() {
            let Some(bindings) = self.exchange(GET_BULK, &[at.clone()], cancel) else { break };
            let mut advanced = false;
            for (oid, value) in bindings {
                if !oid.starts_with(root) || value == Value::Nothing || oid <= at {
                    return rows;
                }
                at = oid.clone();
                advanced = true;
                rows.push((oid[root.len()..].to_vec(), value));
            }
            if !advanced {
                break;
            }
        }
        rows
    }
}

/// Asks many hosts the same thing at once, returning those that answered
pub fn get_from_all(addresses: &[IpAddr], community: &str, oids: &[Oid], timeout: Duration, cancel: &Cancel) -> Vec<(IpAddr, Vec<(Oid, Value)>)> {
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else { return Vec::new() };
    let message = request(GET, 0x5157, community, oids, 0);
    let mut answers = Vec::new();
    // a second round for those that missed the first
    for _ in 0..2 {
        for address in addresses.iter().filter(|a| a.is_ipv4() && !answers.iter().any(|(b, _)| b == *a)) {
            let _ = socket.send_to(&message, (*address, 161));
        }
        let deadline = Instant::now() + timeout;
        let mut buffer = vec![0; 65_536];
        while !cancel.is_cancelled() {
            use std::os::fd::AsFd;
            if !super::wait(socket.as_fd(), nix::poll::PollFlags::POLLIN, deadline, cancel).unwrap_or(false) {
                break;
            }
            let Ok((size, from)) = socket.recv_from(&mut buffer) else { break };
            if let Some((_, bindings)) = parse_response(&buffer[..size]) {
                if !answers.iter().any(|(a, _)| *a == from.ip()) && addresses.contains(&from.ip()) {
                    answers.push((from.ip(), bindings));
                }
            }
        }
    }
    answers
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn encodes_requests() {
        let oid = parse_oid("1.3.6.1.2.1.1.5.0");
        let message = request(GET, 0x1234, "public", &[oid.clone()], 0);
        // what a printer answered to this request, from a real network
        assert_eq!(encode_oid(&oid), [6, 8, 0x2b, 6, 1, 2, 1, 1, 5, 0]);
        assert_eq!(message[0], 0x30);
        assert_eq!(encode_oid(&parse_oid("1.3.6.1.4.1.41112")), [6, 8, 0x2b, 6, 1, 4, 1, 0x82, 0xc1, 0x18]);
        assert_eq!(integer(0), [2, 1, 0]);
        assert_eq!(integer(128), [2, 2, 0, 128]);
        assert_eq!(integer(-1), [2, 1, 0xff]);
        assert_eq!(decode_int(&[0, 128]), 128);
        assert_eq!(decode_int(&[0xff]), -1);
        let long = tlv(4, &[b'a'; 300]);
        assert_eq!(&long[..4], [4, 0x82, 1, 44]);
        assert_eq!(read(&long).unwrap().1.len(), 300);
    }

    /// A response, as an agent would make it
    pub(crate) fn response(id: i32, bindings: &[(Oid, Value)]) -> Vec<u8> {
        let encoded: Vec<u8> = bindings
            .iter()
            .flat_map(|(oid, value)| {
                let value = match value {
                    Value::Integer(i) => integer(*i),
                    Value::Text(t) => tlv(4, t),
                    Value::Oid(o) => encode_oid(o),
                    Value::Unsigned(u) => {
                        let mut i = integer(*u as i64);
                        i[0] = 0x42;
                        i
                    }
                    Value::Nothing => vec![0x82, 0],
                };
                tlv(0x30, &[encode_oid(oid), value].concat())
            })
            .collect();
        let pdu = tlv(RESPONSE, &[integer(id.into()), integer(0), integer(0), tlv(0x30, &encoded)].concat());
        tlv(0x30, &[integer(1), tlv(4, b"public"), pdu].concat())
    }

    #[test]
    fn decodes_responses() {
        let printer = [
            0x30, 0x2c, 2, 1, 0, 4, 6, b'p', b'u', b'b', b'l', b'i', b'c', 0xa2, 0x1f, 2, 2, 0x12, 0x34, 2, 1, 0, 2, 1, 0, 0x30,
            0x13, 0x30, 0x11, 6, 8, 0x2b, 6, 1, 2, 1, 1, 5, 0, 4, 5, b'H', b'P', b'L', b'J', b'1',
        ];
        let (id, bindings) = parse_response(&printer).unwrap();
        assert_eq!(id, 0x1234);
        assert_eq!(bindings, [(parse_oid("1.3.6.1.2.1.1.5.0"), Value::Text(b"HPLJ1".to_vec()))]);
        let made = response(7, &[(vec![1, 3, 6, 1, 9], Value::Unsigned(300)), (vec![1, 3, 6, 2], Value::Nothing)]);
        let (_, bindings) = parse_response(&made).unwrap();
        assert_eq!(bindings[0].1.as_int(), Some(300));
        assert_eq!(bindings[1].1, Value::Nothing);
    }
}
