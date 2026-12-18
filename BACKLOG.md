# Aetherscan backlog

Ideas and outstanding work, roughly in order of value. Items move to the bottom ("Done")
when they land.

## In progress


## Discovery and identification

- **LLDP without lldpd**: listen for LLDP frames with an AF_PACKET socket when the program has
  CAP_NET_RAW (setcap), for this computer's own switch port on wired networks.
- **CDP** (Cisco Discovery Protocol) as well as LLDP, from lldpd and from switches' CDP tables.
- **Switch ports over SNMPv3**, and per-switch communities.
- **Switch port names from LLDP-MIB** local port tables where ifName is missing.
- **Wi-Fi access point and client tables** (UniFi controller API, OpenWrt ubus, SNMP
  dot11 MIBs): which AP and SSID each wireless client is on, its signal strength.
- **DHCP lease tables** from routers that expose them (OpenWrt, pfSense, UniFi) for names
  of quiet devices.
- **UPnP/SSDP via the router's IGD** and port-mapping list (who opened which ports).
- **More model sources**: HomeKit `md=`, Matter commissioning data, Sonos/Roku/Chromecast
  APIs, printer IPP attributes (printer-make-and-model), SNMP sysDescr / sysObjectID for
  any device that answers SNMP.

## OS and service detection

- **Raw-socket OS fingerprinting** (nmap-like SYN/ACK probes: window, options order, IP ID,
  DF) when CAP_NET_RAW is available.
- **TLS 1.3-only servers**: their certificate is encrypted; would need real TLS (rustls).
- **Known-vulnerable versions** flagged from banners (an offline CVE list; today only
  old release dates are flagged).

## Scanning

- **UDP port scan** of all ports in the Inspect window (ICMP port-unreachable based, rate
  limited), beyond the probes of known services.
- **epoll-based port scanning** instead of a thread per connection, for big ranges.

## Results and output

- **Network map** view: switches, their ports and what is on them.

## Quality and distribution

- clippy (needs `apt install rust-clippy`), CI, git history (needs a git identity).
- Flatpak and .deb packages; the desktop file and icon are in `assets/`.
- Smaller binary (feature trimming, opt-level "s" for cold code).
- Translations of the new texts (only English so far for the new features).
- Accessibility review with a screen reader (AccessKit is on).

## Done

- **A device with two addresses is not "moved"**: a machine on Wi-Fi and Ethernet in one
  network (Linux answers ARP for either address from either interface) shows one MAC at
  both addresses, or its MACs swapped. While the MAC is present at the other address too,
  that is no move, no replacement, and the history keeps each address's own MAC.
- **Notification bell** beside Live: an outline when off (the default, and settings are
  reset to off once), solid when on; each notification replaces the last.

- **`--profile quick|standard|deep`** on the command line (a Deep /24 to an HTML report
  takes about 18 s with `-q`).
- **Firewall column names a few dropped ports** ("drops port 23") rather than counting them.

- **Menus in plain words**: "Columns…" (was Fetchers), "Rescan", "Remove from the list",
  "Copy address", "Open results…", real ellipses; "Show details" and "Inspect" were the
  same thing and are now one entry. The column chooser says "Shown" / "Not shown", and
  Statistics says so when nothing has been scanned yet. Messages too: "Select a host
  first", "Stop now", "Not a netmask: use /24 or 255.255.255.0", "Start a new scan and
  replace these results?", and the display button says what it shows ("Showing hosts
  present").

- **Preferences line up and speak plainly**: every section's fields start at the same place,
  the labels are rewritten ("Hosts scanned at once", "Wait for a port (ms)", "Pings per
  host", "Shown when nothing was found"), and the free IP range explains itself in a
  tooltip rather than a hint cut short.

- **Getting started** text fills its window (no empty strip) and shows the page ("1 / 4").

- **Text report without filler**: `--inspect` and Copy leave out what is not known (no
  "Hostname: -"), a model that is only the vendor, zero counts and trailing spaces, and
  name the dropped and rejected ports.

- **Firewall section reads at a glance**: the verdict first (amber, or green when nothing
  filters), the evidence as plain points, and the dropped and rejected ports named
  ("23 Telnet, 445 SMB, …").

- **Smaller binary for packages**: `cargo build --profile dist` (fat LTO, one codegen unit)
  makes 15 MB rather than 21 MB; `release` stays quick to build. Panics still unwind, so a
  failing probe cannot take the window down.

- **HTML report** export (`-o scan.html` or the ☰ menu): one self-contained page with the
  figures, the hosts with concerns, what changed since the last scan, and the table (empty
  columns left out); prints well.

- **Shorter hostnames in the table**: the domain the router gives every host (.home, .lan,
  .localdomain, .internal) is not shown; exports, the filter and sorting keep it, and
  ".local" stays (the name was announced).

- **Services without "Computer"**: an mDNS workstation announcement says what a host is,
  not what it offers; the kind icon shows it, and it still counts for the kind.

- **Painted things are named for screen readers**: the kind/state icon of each row, the
  kinds in the filter menu, the presence timeline.

- **A few dropped ports are named** in the Firewall column: "drops port 23", "drops ports 23, 445" (here:
  the router filters telnet).

- **More kinds from names**: "Mac.home" is a computer ("Randomised MAC" no longer counts as
  a word), phone makers (OPPO, OnePlus, Xiaomi, Huawei...) and "pad" tablets.

- **SNMP answers decoded** in the inspector's UDP probes: the system description itself
  ("HP ETHERNET MULTI-ENVIRONMENT,…,JETDIRECT"), not the raw packet.

- **Newly open ports**: history keeps every port each device has been seen with open, and
  which ports have been scanned. A port open now that the device never had open (among
  ports scanned before) marks its row "Ports" (amber), counts as a change, shows in the
  inspector ("Newly open ports (22)") and the CSV Change column, and `-o` prints it.
  Flaky misses and changed port settings do not count, and a device is only judged once
  it has been seen with open ports in two scans (a sleeping printer has none).

- **Standard ports**: 22, 23, 80, 443, 445, 631, 3389, 5900, 8080, 9100 (was 80, 443, 8080;
  the printing ports tell printers apart even when they announce nothing). Tried at the
  same time, so no slower, and they find what matters: here telnet on a camera, VNC on a
  MacBook, SSH (and an old dropbear) on the router, switch and Pis. Settings with the old
  default are updated.

- **Inspector title** falls back to the hostname without its domain ("Watch"), never to
  "Randomised MAC" or the address again.
- **Randomised MACs explained** in the inspector (and `--inspect` says "(randomised)");
  `--inspect` no longer claims "10/10 replies" for a host that only answers ARP.

- **Robust parallel connects**: one helper (`net::connect_all`) with small stacks; when the
  system has no more threads a port is tried in turn instead of the scan panicking.

- **Reset rate limits are not firewalls**: a host that refuses some ports with a reset but
  seems to drop others is asked again about those, 4 at a time. Many small devices only
  limit how many resets they send: the Ubiquiti switch went from "drops 9–15/25" (varying)
  to nothing, the TP-Link from "drops 12/25" to nothing; real firewalls keep the same
  count in every scan. The inspector's port scan does the same (up to 256 ports). Deep profile: 13–17 s for a /24 (was 31–36 s before the parallel
  port scan).

- **Kinds from more evidence**: certificate names, banners and the web server's name, when
  other columns read them already ("*.myfoscam.org" is a camera); Meraki is an access
  point; Google Cast ports mean a TV/streamer.

- **Devices at a glance**: the filter menu lists the kinds of device found, with icon and
  count; a click shows only those.
- **Column headers explain themselves** on hover (what the column is, click to sort,
  right-click for more).

- **Saved filters**: the ⏷ by the filter box saves the current filter, lists the saved
  ones, and shows examples of what a filter can say (has:concerns, state:silent...).
- **Status bar never overlaps**: the right side (filter, free IP) is laid out first; the
  scan summary gets the room left, and drops "scanned in" when narrow.

- **Steadier results from slow devices**: a dropped port's second try waits at least 1 s
  (2 s when every port was silent); a web port that gave no banner is asked again; a
  certificate that could not be read is tried again; a web page that was served counts as
  port 80 open, and its Server header names the software when the banner does not.
  The old camera's thttpd is now found in 5 of 5 scans (was 1 in 4).
  Still open: an HP printer in deep sleep takes no TCP for over 3 s in about 1 of 8 scans
  (it answers pings meanwhile), and then shows as dropping its ports.

- **Concerns shown by default** (they cost about a second on a /24), in short words in the
  column ("Self-signed cert", "Telnet open", "Old thttpd (2003)"); the inspector keeps
  the sentences that say why. Settings with the old default columns get it too.

- **Click a count to drill in**: "with open ports", "firewalled" and "with concerns" in the
  status bar now show only those hosts (click again for all), through new filter words
  `has:firewall`, `has:concerns`, `has:<any column>`.

- **Presence timeline**: the inspector shows a cell for each of the last 48 scans, filled
  where the host was there; hovering one gives the time. History keeps which scans each
  host was in.

- **Small dialogs**: the openers list no longer draws its names on top of each other;
  favourites explain themselves when there are none; About fits without a scroll bar.

- **No "[n/s]"** either: a value that was not scanned is left empty, like "[n/a]" (the
  host's state says why); settings that still had the old text are updated.
- A host that answers pings gets its dropped ports retried too, so a busy moment is not
  reported as a firewall.

- **Kind in exports**: CSV and the other formats get a Kind column next to Status.
- Fixed: JSON wrote "mac" twice when the MAC column was shown (a test checks every field
  appears once).

- **Faster scans**: a host's ports are tried at once (16 at a time) instead of one by one,
  and its UPnP descriptions and web page are asked at the same time; a standard /24 scan
  went from 11–16 s to 7–8 s, Model alone from 10 s to 5.6 s, with the same results.
  The second ping of a quiet host overlaps the first (2.5 s instead of 4 s).

- **Filter words** `port:443`, `kind:camera`, `state:silent` match exactly.
- **Statistics** list the devices by kind ("5 × Smart home, 3 × Laptop...").

- **History keeps earlier addresses** of a device (last 5), shown in the inspector.
- **Copy** in the inspector: the whole report as text (the same as `--inspect` prints,
  with the change, history and comment), for tickets; the text no longer shows "Some(64)" or "true".

- Status bar counts **hosts with concerns** (when that column is shown); a click selects them.
- The inspector works out the kind of device itself when opened on its own (`-i`).
- Checked: the router here offers no UPnP IGD, so port mappings stay on the list untested.

- **Columns fit with many shown**: addresses, MACs and ping times are never cut; other
  columns may go narrower than their titles when 13 are shown. "Linux" no longer makes a
  device a server icon (most devices run it); RTSP makes a camera.

- **Concerns** column (in Deep) and inspector section: telnet, FTP, TFTP, plain POP3/IMAP,
  MQTT without TLS, SMB, RDP, VNC, open databases and Docker, expired or self-signed
  certificates, software with a release date 5+ years old. Found telnet and a 2003 web
  server on .83 (an old camera), and a 2018 SSH server on the router.

- **Scan profiles** at the top of Columns ▾: Quick (who is there), Standard, Deep (OS,
  25 common ports, software, certificates, firewall, IPv6): a /24 in about 30 s.

- **Live notifications** say "joined for the first time" for devices never seen before.

- A four-page **Getting Started** for this interface.

- **Software column** (optional): product and version behind each open port from its
  banner, e.g. "dropbear 2018.76" on the router, "OpenSSH 10.0p2" on the Pis.
- **MAC vendors** completed with 398 prefixes from the IEEE registry (Wireshark's manuf).
- Inspector title shows the device's name next to its address.
- README rewritten for what Aetherscan does now.

- **Which firewall it likely is** (inspector, `--inspect`): macOS stealth mode, iOS, other
  phones, Windows Defender (public), routers, embedded devices, Linux REJECT rules, asleep.
- **Ports cell tooltip** names the service of each open port.

- **Filter box** (status bar, Ctrl+L): shows only hosts with all the words anywhere (model,
  vendor, kind, state, ports, firewall, MAC, change); "N of M"; Ctrl+A selects what is shown.
- **Steadier firewall column**: ports that time out on a host that answers on others are
  tried once more (Wi-Fi loses packets); the same hosts are flagged scan after scan.
- **Wake-on-LAN for lost hosts** works: their rows keep the MAC from history.
- Web titles are only taken from pages that are there (200), never "Moved".

- **JSON import**: Scan ▸ Load opens `.json` as well as `.txt` scans, keeping states,
  kinds, MACs and typed values (small built-in JSON reader, no new dependency).
- NetBIOS names were already used by Hostname when DNS and mDNS have nothing.

- **Model from the web page** as a last resort: the page title or the product in the Server
  header, ignoring generic titles ("Welcome", "Login"...) and web server software
  ("nginx", "thttpd"...). The Gigaset bases now read "Gigaset N300 IP".

- **Headless live mode**: `aetherscan --live START END [SECONDS] [--json]` prints hosts
  present, joining and leaving (MAC, vendor), as text or JSON lines; safe to pipe.

- **Certificate column** (optional): the worst certificate among open TLS ports: expired,
  self-signed, or the issuer. Found an expired (2023) certificate on a Cisco Meraki at .235.

- **TLS certificates** in the inspector and `--inspect`: subject, issuer, validity, DNS names;
  self-signed in amber, expired in red. Read from a plain TLS 1.2 handshake, no TLS library.
  Found an expired 2016 WoSign certificate on the Foscam camera at .162.

- **Preferences and statistics restyled**: section titles, visible checkboxes, teal OK;
  statistics as figure tiles with the details below.
- **Fewer false "blocks ping"**: a host that answered ARP gets a second ping before it is
  said to block ping (Wi-Fi loses single packets); only sleeping phones are left flagged.

- **Device kind icons** in the status cell, tinted by state (router, switch, AP, server,
  storage, computer, laptop, tablet, phone, watch, TV, speaker, console, printer, camera,
  smart home), inferred without extra traffic; in the inspector and JSON (`kind`).
- **Per-host history**: first seen and number of scans present, shown in the inspector.

- **IPv6 column**: all-nodes ping, then the kernel's neighbour table pairs IPv6 addresses
  with MACs; also in the inspector.
- **JSON export** (`.json`): typed values (ports as arrays, ping in ms), state keys, the
  change against the last scan.
- **Wake-on-LAN** for the selected hosts (Commands menu), to the subnet broadcast and the host.
- **Empty-state screen** before the first scan; new teal icon; light theme checked
  (`AETHERSCAN_THEME=light|dark` pins the theme).

- **Free IP** in the status bar: next address in the scanned range (or one set in the
  preferences) not seen in the last N days, confirmed free with ARP; click to copy.
- **Firewall column** and inspector section: dropped vs rejected (ICMP prohibited) vs closed
  ports, blocked ping on hosts that answer ARP, with a plain-language verdict.
- **Fewer [n/a]**: unknown values are blank by default; Model merges maker, model and name;
  Services shows only kinds; random MACs say so; IP-only mDNS names are dropped.
- **A look of its own**: slate and teal theme (dark and light), one command bar (range,
  netmask, hostname finder, Scan, Live with its settings, Columns, Export, settings, menu),
  muted headers, monospace addresses, columns fitted to the window with full text on hover,
  status bar with clickable counts (alive, open ports, firewalled) instead of a pop-up.
- **Drill right in**: Enter or double-click opens the inspector: identity, OS with its basis,
  ping, TCP stack, comment, firewall, deep TCP/UDP port scan, and every value from the scan.
  `aetherscan -i ADDRESS` opens it straight away.

- Columns dropdown (show/hide each column, keeping results); Comment column hidden by default.
- CSV export with Status (and Change) columns written by the CSV writer itself.
- Silent hosts: present by ARP but dropping pings and connections, with their own state colour.
- Inspect window (Ctrl+E, or right-click a host): pings, ports (common / well-known / all),
  open, closed and dropped counts, banners, UDP service probes, OS guess, model, services.
- mDNS discovery that works on Wi-Fi: legacy unicast queries and direct queries to each
  neighbour, so that sleeping devices and responders that suppress answers are found.
- Model column: from mDNS text records (Apple identifiers made readable, Chromecast, printers),
  UPnP descriptions (fetched directly where SSDP is blocked), the computer's own firmware,
  blended with the MAC vendor and the device's own name.
- Services column shows just the kinds of services.
- OS column: from banners, announcements, telltale ports, hostnames, vendors, TCP stack
  traits (TCP_INFO) and TTL, with the basis of each guess.
- Switch port column: SNMP survey of the switches' forwarding tables, LLDP neighbours to pass
  over uplinks, lldpd for this computer's own port.
- Hosts are found alive even when the Ping column isn't shown.
