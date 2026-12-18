# Aetherscan

A fast network scanner with a native Wayland interface.

Aetherscan finds every device on a network and tells you what it is, what it runs and what
is filtered on the way to it, in one compact table you can drill into:

- **What it is**: maker, model and name, from what devices announce (mDNS, UPnP), their web
  pages and their MAC address (e.g. "Apple MacBook Pro (MacBookPro18,2) – Alex's MacBook",
  "HP Color LaserJet M552", "Gigaset N300 IP"), with an icon for its kind (router, laptop,
  phone, printer, speaker, camera, smart home...).
- **What it runs**: announced services, open ports, operating system (TTL, TCP stack,
  banners, announcements), IPv6 addresses, TLS certificates (expired and self-signed flagged).
- **What is filtered**: ports dropped or rejected ("drops port 23", "drops 9/10 ports"),
  pings blocked by hosts that are there, and which firewall that probably is; the inspector
  names every port it hides. Devices that only limit how many resets they send are
  asked again slowly, so they are not taken for firewalls.
- **What is worth a second look**: telnet, FTP, MQTT and other services without encryption,
  open remote access (RDP, VNC), databases without login, expired and self-signed
  certificates, and software many years old ("Old dropbear (2018)").
- **What changed**: new, lost, moved and replaced devices against earlier scans, ports a
  device has open that it never had open before ("Newly open ports (23)"), a live mode
  that watches who joins and leaves, and per-host history: when it was first seen, its
  earlier addresses, and in which of the last 48 scans it was there.
- **Where it is**: the switch port of each device, from switches' SNMP tables and LLDP.

Results export to CSV, JSON, TXT, XML, SQL, an IP:port list, or an **HTML report** to send
or print: the figures, the hosts with concerns, what changed, and the table, in one page.

## Building

    cargo build --release

The binary is `target/release/aetherscan`. It needs Rust 1.85 or newer. At runtime it loads
the Wayland and EGL libraries of the system; nothing else needs to be installed.
For a package, `cargo build --profile dist` makes a smaller binary (about 15 MB rather than
21, in `target/dist/`), but takes several minutes longer.

To add it to the application menu:

    install -Dm755 target/release/aetherscan ~/.local/bin/aetherscan
    install -Dm644 assets/aetherscan.desktop ~/.local/share/applications/aetherscan.desktop
    install -Dm644 assets/aetherscan.svg ~/.local/share/icons/hicolor/scalable/apps/aetherscan.svg

## Usage

Your own network is filled in: press **Start** (or Enter). Hosts appear within a second of
the ARP sweep and fill in as they are scanned. Click a column header to sort; **Columns ▾**
chooses what is shown. The status bar counts hosts that are alive, have open ports, are
firewalled or have concerns (click one to show only those), finds a **free IP** address
(ARP-checked, click to copy), and has a **filter** box (Ctrl+L). Every word typed must appear
somewhere ("apple", "drops", "printer"), and some words are exact:

| Filter          | Shows                                         |
|-----------------|-----------------------------------------------|
| `port:22`       | hosts with port 22 open                       |
| `kind:camera`   | one kind of device (printer, phone, router...)|
| `state:silent`  | hosts that are there but answer nothing       |
| `has:concerns`  | hosts with something in that column           |

The ⏷ beside the filter saves filters, lists the kinds of device found with their counts,
and shows these examples.

**Profiles** (top of the Columns menu): *Quick* finds what is there, *Standard* adds services,
10 telling ports (SSH, telnet, web, SMB, printing, RDP, VNC), firewalls and concerns in about
10 seconds, *Deep* checks 25 common ports, software, certificates, OS and
IPv6 (about 15 seconds for a /24).

**Drill in**: double-click a host (or Enter, Ctrl+E) for everything about it: identity, OS
and why it was guessed, ping, TCP stack, history, comment, the firewall and what it probably
is, every value from the scan, and a deeper scan of its TCP ports (common, top 1000 or all)
and UDP services, with banners and certificates. **Copy** puts the whole report on the
clipboard as text, for a ticket or a note.

### How a scan works

1. **Discovery.** On a directly connected network, every address is probed at once, so the
   kernel asks who is present (ARP). Within about a second every host appears with its MAC
   address. Devices are asked over multicast DNS (and directly, as Wi-Fi loses multicast)
   what they are and offer, and UPnP descriptions are read from those that have them.
2. **Detail.** Each host is then scanned for the columns shown. Addresses that did not answer
   ARP are not pinged, as nothing can reach them; this can be turned off in the preferences.
3. **Comparison.** Each complete scan is compared with earlier scans of the same addresses.
   Devices are recognised by MAC address, and marked **New**, **Lost**, **Moved** (same
   device, other address), **Changed** (another device at a known address) or **Ports** (a
   port is open that the device never had open before, of the ports scanned before).

### Live mode

Press **Live** to keep watching the network: it is swept again every 30 seconds (or as set
in its ⏷ menu), hosts that join are added and scanned, and hosts that miss two sweeps in a row
are marked lost. The bell beside it turns on desktop notifications of hosts joining and
leaving (outline: off, the default; solid: on), for when you are waiting for a device; each
replaces the last rather than piling up.

Keyboard: Enter or Ctrl+E inspects; Ctrl+L filters; Ctrl+G/Ctrl+Shift+G go to the
next/previous change; Ctrl+H/J/K go to the next alive host, host with open ports or dead host
(with Shift, the previous one); Ctrl+F finds text; Ctrl+R rescans the selection; Ctrl+T shows
statistics; Ctrl+1…9 run the openers; Ctrl+S exports; F1 shows help.

### Command line

    aetherscan -f:range 192.168.1.1 192.168.1.254 -o hosts.csv -q
    aetherscan -f:random 10.0.0.1 255.0.0.0 1000 -s
    aetherscan -f:file hosts.txt -o out.txt -a
    aetherscan -f:range 192.168.1.1 192.168.1.254 --profile deep -o report.html -q

    aetherscan -i 192.168.1.20                     # open the inspector on one host
    aetherscan --inspect 192.168.1.20 tcp udp top  # inspect without a window
    aetherscan --live 192.168.1.1 192.168.1.254 10 --json   # who joins and leaves

`--profile quick|standard|deep` picks the columns and ports as the Columns menu does, `-s` starts the scan straight away, `-o` exports the results when it finishes (and implies
`-s`), `-a` appends to the file, and `-q` with `-o` scans without opening a window.
`aetherscan --help` lists everything.

### Pinging

ICMP echo uses unprivileged ICMP sockets where the system allows them
(`net.ipv4.ping_group_range`, enabled on most distributions), and raw sockets when
running with `CAP_NET_RAW`; otherwise it falls back to TCP. UDP, TCP, combined
UDP+TCP and ARP pinging can be chosen in the preferences.

## Notes

- The interface uses Wayland only. Under X11 it refuses to start, except for `-q` scans;
  programs launched by openers still get `DISPLAY`.
- Settings are kept in `~/.config/aetherscan/`, and the hosts seen in earlier scans in its
  `history` folder (hosts not seen for 90 days are forgotten). Comments on hosts are kept by MAC address
  where known, otherwise by IP address.
- The interface follows the desktop's light or dark preference; `AETHERSCAN_THEME=light` or
  `dark` sets it.
- Switch ports need SNMP (v2c, community set in the preferences) on the switches; this
  computer's own port comes from lldpd when it runs.

## License

GNU General Public License, version 2. See [LICENSE.md](LICENSE.md).
