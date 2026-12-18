//! Which switch port each device is plugged into: from the forwarding tables of the switches
//! (BRIDGE-MIB and Q-BRIDGE-MIB over SNMP), with the LLDP neighbours of their ports showing
//! which ports lead to other switches, and LLDP on this computer for its own port.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::net::Cancel;
use crate::net::snmp::{self, Oid, Session, Value, parse_oid};

const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
const BASE_NUM_PORTS: &str = "1.3.6.1.2.1.17.1.2.0";
const BASE_PORT_IF_INDEX: &str = "1.3.6.1.2.1.17.1.4.1.2";
const TP_FDB_PORT: &str = "1.3.6.1.2.1.17.4.3.1.2";
const Q_TP_FDB_PORT: &str = "1.3.6.1.2.1.17.7.1.2.2.1.2";
const IF_NAME: &str = "1.3.6.1.2.1.31.1.1.1.1";
const IF_DESCR: &str = "1.3.6.1.2.1.2.2.1.2";
const IF_ALIAS: &str = "1.3.6.1.2.1.31.1.1.1.18";
const LLDP_REM_SYS_NAME: &str = "1.0.8802.1.1.2.1.4.1.1.9";

const TIMEOUT: Duration = Duration::from_millis(800);

/// Where a device is plugged in
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    pub switch: String,
    pub address: Option<IpAddr>,
    pub port: String,
    /// The description that the port was given
    pub alias: Option<String>,
    pub vlan: Option<u32>,
}

impl Location {
    pub fn describe(&self) -> String {
        let mut text = format!("{} {}", self.switch, self.port);
        if let Some(alias) = self.alias.as_deref().filter(|a| !a.is_empty() && *a != self.port) {
            text += &format!(" ({alias})");
        }
        if let Some(vlan) = self.vlan.filter(|v| *v > 1) {
            text += &format!(", VLAN {vlan}");
        }
        text
    }
}

/// What a switch knows
#[derive(Clone, Debug, Default)]
pub struct SwitchTables {
    pub name: String,
    pub address: Option<IpAddr>,
    /// MAC address, bridge port and VLAN of each address that the switch has learned
    pub forwarding: Vec<(String, u32, Option<u32>)>,
    /// Bridge port to interface
    pub port_interfaces: HashMap<u32, u32>,
    pub interface_names: HashMap<u32, String>,
    pub interface_aliases: HashMap<u32, String>,
    /// Ports, or interfaces, with another LLDP device behind them
    pub lldp_ports: HashSet<u32>,
}

impl SwitchTables {
    fn port_name(&self, port: u32) -> (String, Option<String>) {
        let interface = self.port_interfaces.get(&port).copied().unwrap_or(port);
        let name = self.interface_names.get(&interface).cloned().unwrap_or_else(|| format!("port {port}"));
        // "Port 3" reads better than "3"
        let name = if name.chars().all(|c| c.is_ascii_digit()) { format!("port {name}") } else { name };
        (name, self.interface_aliases.get(&interface).cloned())
    }

    fn is_uplink(&self, port: u32) -> bool {
        let interface = self.port_interfaces.get(&port).copied();
        self.lldp_ports.contains(&port) || interface.is_some_and(|i| self.lldp_ports.contains(&i))
    }
}

/// The location of each MAC address. A device is seen on every switch between it and the
/// switches being asked, so it is placed on the port that leads to the fewest other devices,
/// preferring ports that do not lead to other switches.
pub fn locate(switches: &[SwitchTables]) -> HashMap<String, Location> {
    let mut per_port: HashMap<(usize, u32), usize> = HashMap::new();
    for (index, switch) in switches.iter().enumerate() {
        for (_, port, _) in &switch.forwarding {
            *per_port.entry((index, *port)).or_default() += 1;
        }
    }
    let mut best: HashMap<String, ((bool, usize), Location)> = HashMap::new();
    for (index, switch) in switches.iter().enumerate() {
        for (mac, port, vlan) in &switch.forwarding {
            if *port == 0 {
                continue;
            }
            let rank = (switch.is_uplink(*port), per_port[&(index, *port)]);
            if best.get(mac).is_some_and(|(known, _)| *known <= rank) {
                continue;
            }
            let (name, alias) = switch.port_name(*port);
            let location = Location { switch: switch.name.clone(), address: switch.address, port: name, alias, vlan: *vlan };
            best.insert(mac.clone(), (rank, location));
        }
    }
    best.into_iter().map(|(mac, (_, location))| (mac, location)).collect()
}

fn mac_text(octets: &[u32]) -> Option<String> {
    (octets.len() == 6).then(|| octets.iter().map(|o| format!("{o:02X}")).collect::<Vec<_>>().join(":"))
}

fn integers(rows: Vec<(Oid, Value)>) -> HashMap<u32, u32> {
    rows.into_iter()
        .filter_map(|(index, value)| Some((*index.first()?, u32::try_from(value.as_int()?).ok()?)))
        .collect()
}

fn texts(rows: Vec<(Oid, Value)>) -> HashMap<u32, String> {
    rows.into_iter()
        .filter_map(|(index, value)| Some((*index.first()?, value.as_text().filter(|t| !t.is_empty())?)))
        .collect()
}

/// Reads the tables of one switch
pub fn read_switch(agent: SocketAddr, community: &str, name: String, cancel: &Cancel) -> Option<SwitchTables> {
    let mut session = Session::new(agent, community, TIMEOUT).ok()?;
    let mut tables = SwitchTables { name, address: Some(agent.ip()), ..Default::default() };
    // with VLANs: the forwarding database, then the MAC address
    for (index, value) in session.walk(&parse_oid(Q_TP_FDB_PORT), cancel) {
        let (Some(&fdb), Some(port)) = (index.first(), value.as_int()) else { continue };
        if let Some(mac) = mac_text(&index[1..]) {
            tables.forwarding.push((mac, port as u32, Some(fdb)));
        }
    }
    if tables.forwarding.is_empty() {
        for (index, value) in session.walk(&parse_oid(TP_FDB_PORT), cancel) {
            if let (Some(mac), Some(port)) = (mac_text(&index), value.as_int()) {
                tables.forwarding.push((mac, port as u32, None));
            }
        }
    }
    if tables.forwarding.is_empty() {
        return None;
    }
    tables.port_interfaces = integers(session.walk(&parse_oid(BASE_PORT_IF_INDEX), cancel));
    tables.interface_names = texts(session.walk(&parse_oid(IF_NAME), cancel));
    if tables.interface_names.is_empty() {
        tables.interface_names = texts(session.walk(&parse_oid(IF_DESCR), cancel));
    }
    tables.interface_aliases = texts(session.walk(&parse_oid(IF_ALIAS), cancel));
    // the index is the time mark, the local port and the neighbour
    tables.lldp_ports = session.walk(&parse_oid(LLDP_REM_SYS_NAME), cancel).into_iter().filter_map(|(index, _)| index.get(1).copied()).collect();
    Some(tables)
}

/// Finds the switches among the hosts, and where everything is plugged into them
pub fn survey(candidates: &[IpAddr], community: &str, cancel: &Cancel) -> HashMap<String, Location> {
    let oids = [parse_oid(SYS_NAME), parse_oid(BASE_NUM_PORTS)];
    let answers = snmp::get_from_all(candidates, community, &oids, TIMEOUT, cancel);
    let switches: Vec<(IpAddr, String)> = answers
        .into_iter()
        .filter(|(_, bindings)| bindings.iter().any(|(oid, value)| *oid == oids[1] && value.as_int().is_some_and(|n| n > 0)))
        .map(|(address, bindings)| {
            let name = bindings.iter().find(|(oid, _)| *oid == oids[0]).and_then(|(_, v)| v.as_text()).filter(|n| !n.is_empty());
            (address, name.unwrap_or_else(|| address.to_string()))
        })
        .collect();
    let tables: Vec<SwitchTables> = std::thread::scope(|scope| {
        let readers: Vec<_> = switches
            .into_iter()
            .map(|(address, name)| scope.spawn(move || read_switch(SocketAddr::from((address, 161)), community, name, cancel)))
            .collect();
        readers.into_iter().filter_map(|reader| reader.join().ok().flatten()).collect()
    });
    locate(&tables)
}

/// What LLDP says about the ports of this computer, from lldpd if it runs here
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Neighbour {
    pub interface: String,
    pub switch: String,
    pub port: String,
    pub address: Option<IpAddr>,
    pub vlan: Option<u32>,
}

pub fn own_neighbours() -> Vec<Neighbour> {
    let output = std::process::Command::new("lldpcli")
        .args(["-f", "keyvalue", "show", "neighbors"])
        .stderr(std::process::Stdio::null())
        .output();
    output.map(|o| parse_lldpcli(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default()
}

/// Lines such as "lldp.eth0.chassis.name=sw1"
fn parse_lldpcli(text: &str) -> Vec<Neighbour> {
    let mut neighbours: Vec<Neighbour> = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let Some(rest) = key.strip_prefix("lldp.") else { continue };
        let Some((interface, field)) = rest.split_once('.') else { continue };
        if !neighbours.last().is_some_and(|n| n.interface == interface) {
            neighbours.push(Neighbour { interface: interface.to_string(), ..Default::default() });
        }
        let neighbour = neighbours.last_mut().expect("added above");
        match field {
            "chassis.name" => neighbour.switch = value.to_string(),
            "chassis.mgmt-ip" => neighbour.address = neighbour.address.or_else(|| value.parse().ok()),
            "port.descr" if neighbour.port.is_empty() => neighbour.port = value.to_string(),
            "port.ifname" | "port.local" => neighbour.port = value.to_string(),
            "vlan.vlan-id" => neighbour.vlan = value.parse().ok(),
            _ => {}
        }
    }
    neighbours.retain(|n| !n.switch.is_empty() || !n.port.is_empty());
    neighbours
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::snmp::tests::response;
    use std::collections::BTreeMap;
    use std::net::UdpSocket;

    fn oid(text: &str) -> Oid {
        parse_oid(text)
    }

    fn mac_oid(mac: [u32; 6]) -> String {
        mac.iter().map(|o| o.to_string()).collect::<Vec<_>>().join(".")
    }

    /// An SNMP agent that answers from a table, as a switch would
    fn agent(table: BTreeMap<Oid, Value>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok((size, from)) = socket.recv_from(&mut buffer) {
                let (_, message, _) = snmp::read(&buffer[..size]).unwrap();
                let (_, _, rest) = snmp::read(message).unwrap();
                let (_, _, rest) = snmp::read(rest).unwrap();
                let (kind, pdu, _) = snmp::read(rest).unwrap();
                let (_, id, rest) = snmp::read(pdu).unwrap();
                let (_, _, rest) = snmp::read(rest).unwrap();
                let (_, repetitions, rest) = snmp::read(rest).unwrap();
                let (_, bindings, _) = snmp::read(rest).unwrap();
                let (_, binding, _) = snmp::read(bindings).unwrap();
                let (_, asked, _) = snmp::read(binding).unwrap();
                let asked = snmp::decode_oid(asked);
                let answer: Vec<(Oid, Value)> = if kind == snmp::GET_BULK {
                    let count = snmp::decode_int(repetitions) as usize;
                    let mut rows: Vec<_> = table.range(asked.clone()..).filter(|(o, _)| **o > asked).take(count).map(|(o, v)| (o.clone(), v.clone())).collect();
                    if rows.len() < count {
                        rows.push((vec![2, 0], Value::Nothing));
                    }
                    rows
                } else {
                    vec![(asked.clone(), table.get(&asked).cloned().unwrap_or(Value::Nothing))]
                };
                let _ = socket.send_to(&response(snmp::decode_int(id) as i32, &answer), from);
            }
        });
        address
    }

    #[test]
    fn reads_a_switch_and_places_devices() {
        let mut table = BTreeMap::new();
        let printer = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let laptop = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x02];
        let upstream = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01];
        // VLAN 10: the printer on port 3, the laptop and the router behind port 8, the uplink
        table.insert(oid(&format!("{Q_TP_FDB_PORT}.10.{}", mac_oid(printer))), Value::Integer(3));
        table.insert(oid(&format!("{Q_TP_FDB_PORT}.1.{}", mac_oid(laptop))), Value::Integer(8));
        table.insert(oid(&format!("{Q_TP_FDB_PORT}.1.{}", mac_oid(upstream))), Value::Integer(8));
        for port in 1..=8 {
            table.insert(oid(&format!("{BASE_PORT_IF_INDEX}.{port}")), Value::Integer(100 + port));
            table.insert(oid(&format!("{IF_NAME}.{}", 100 + port)), Value::Text(format!("gi0/{port}").into_bytes()));
        }
        table.insert(oid(&format!("{IF_ALIAS}.103")), Value::Text(b"Office printer".to_vec()));
        table.insert(oid(&format!("{LLDP_REM_SYS_NAME}.0.8.1")), Value::Text(b"core".to_vec()));
        let address = agent(table);
        let tables = read_switch(address, "public", "access-1".into(), &Cancel::default()).unwrap();
        assert_eq!(tables.forwarding.len(), 3);
        assert!(tables.is_uplink(8));

        // the core switch sees the laptop on its own port 2, and the access switch behind port 24
        let core = SwitchTables {
            name: "core".into(),
            forwarding: vec![
                ("02:00:5E:10:00:02".into(), 2, Some(1)),
                ("00:11:22:33:44:55".into(), 24, Some(10)),
                ("02:00:5E:10:00:01".into(), 24, Some(1)),
            ],
            lldp_ports: [24].into(),
            ..Default::default()
        };
        let located = locate(&[tables, core]);
        let printer = &located["00:11:22:33:44:55"];
        assert_eq!(printer.describe(), "access-1 gi0/3 (Office printer), VLAN 10");
        assert_eq!(located["02:00:5E:10:00:02"].describe(), "core port 2");
        // seen only behind uplinks: the one with fewer devices behind it
        assert_eq!(located["02:00:5E:10:00:01"].switch, "access-1");
    }

    #[test]
    fn reads_lldpd() {
        let text = "lldp.eth0.via=LLDP\nlldp.eth0.chassis.name=sw-floor2\nlldp.eth0.chassis.mgmt-ip=10.0.0.2\n\
                    lldp.eth0.port.ifname=Gi1/0/17\nlldp.eth0.port.descr=Desk 17\nlldp.eth0.vlan.vlan-id=20\n";
        let neighbours = parse_lldpcli(text);
        assert_eq!(
            neighbours,
            [Neighbour {
                interface: "eth0".into(),
                switch: "sw-floor2".into(),
                port: "Gi1/0/17".into(),
                address: Some("10.0.0.2".parse().unwrap()),
                vlan: Some(20)
            }]
        );
    }
}
