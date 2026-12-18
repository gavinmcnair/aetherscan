//! What a device's web page says it is: the page title, or the product in the Server header.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// What a web page says
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Page {
    /// The name of the device, if the page names it
    pub identity: Option<String>,
    /// The Server header, whole: "thttpd/2.25b 29dec2003"
    pub server: Option<String>,
}

/// The name of the device from its web page, if the page names it
pub fn identity(address: IpAddr, port: u16, timeout: Duration) -> Option<String> {
    page(address, port, timeout)?.identity
}

/// Asks a device for its web page
pub fn page(address: IpAddr, port: u16, timeout: Duration) -> Option<Page> {
    let mut path = "/".to_string();
    let mut server = None;
    // one redirect to another page of the same device is followed
    for _ in 0..2 {
        let response = get(SocketAddr::new(address, port), &path, timeout)?;
        let (headers, body) = split(&response);
        server = server.or_else(|| header(headers, "server"));
        if let Some(location) = header(headers, "location") {
            let same = location.strip_prefix(&format!("http://{address}")).or_else(|| location.starts_with('/').then_some(location.as_str()));
            if let Some(next) = same.filter(|p| p.starts_with('/') && *p != path) {
                if let Some(found) = server_product(headers) {
                    return Some(Page { identity: Some(found), server });
                }
                path = next.to_string();
                continue;
            }
        }
        // only a page that is there says what the device is: "Moved" is no model
        let ok = headers.lines().next().is_some_and(|status| status.split_whitespace().nth(1) == Some("200"));
        let identity = if ok { title(body).or_else(|| server_product(headers)) } else { server_product(headers) };
        return Some(Page { identity, server });
    }
    Some(Page { identity: None, server })
}

fn get(address: SocketAddr, path: &str, timeout: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&address, timeout).ok()?;
    stream.set_nonblocking(false).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: aetherscan\r\nAccept: text/html\r\n\r\n", address.ip());
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    while response.len() < 64 * 1024 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        stream.set_read_timeout(Some(left)).ok()?;
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
        }
        // the title is near the start: no need to wait for the rest
        if response.windows(8).any(|w| w.eq_ignore_ascii_case(b"</title>")) {
            break;
        }
    }
    response.starts_with(b"HTTP/").then_some(response)
}

fn split(response: &[u8]) -> (&str, String) {
    let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(response.len());
    let headers = std::str::from_utf8(&response[..end]).unwrap_or_default();
    let body = String::from_utf8_lossy(response.get(end + 4..).unwrap_or_default()).to_string();
    (headers, body)
}

fn header(headers: &str, name: &str) -> Option<String> {
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

/// Words of titles that say nothing of the device
const GENERIC: &[&str] = &[
    "welcome", "login", "log in", "sign in", "signin", "index", "configurator", "configuration", "redirect", "home page",
    "homepage", "web server", "webserver", "it works", "error", "not found", "forbidden", "unauthorized", "untitled",
    "loading", "document", "default", "test page", "please wait", "management", "web ui", "webui", "javascript", "status",
    "moved", "found", "see other", "redirect", "temporarily", "permanently", "bad request", "unavailable",
];

fn title(body: String) -> Option<String> {
    let lower = body.to_lowercase();
    let start = lower.find("<title")?;
    let open = start + lower[start..].find('>')? + 1;
    let close = open + lower[open..].find("</title")?;
    let text: String = decode(&body[open..close]).split_whitespace().collect::<Vec<_>>().join(" ");
    let text = text.trim_matches(|c: char| !c.is_alphanumeric()).to_string();
    let lower = text.to_lowercase();
    let generic = GENERIC.iter().any(|g| lower.contains(g)) || text.parse::<IpAddr>().is_ok();
    (!text.is_empty() && !generic && text.chars().count() <= 60).then_some(text)
}

fn decode(text: &str) -> String {
    text.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&nbsp;", " ")
}

/// Servers that are software, not devices
const SERVERS: &[&str] = &[
    "nginx", "apache", "lighttpd", "thttpd", "micro_httpd", "mini_httpd", "boa", "goahead", "microsoft", "virata", "jetty",
    "mbedthis", "allegro", "rompager", "uhttpd", "cloudflare", "openresty", "caddy", "httpd", "webs", "embedthis", "cherokee",
    "node", "express", "python", "werkzeug", "gunicorn", "uvicorn", "tornado", "kestrel", "cowboy", "go-http", "hiawatha",
    "civetweb", "mongoose", "lwip", "squid", "envoy", "tengine", "litespeed", "zope", "twisted", "cups", "ipp", "server",
];

/// The product in a Server header such as "N300 IP/42.250.00", but not "nginx/1.22"
fn server_product(headers: &str) -> Option<String> {
    let server = header(headers, "server")?;
    let product = server.split('/').next()?.trim().to_string();
    let lower = product.to_lowercase();
    let software = SERVERS.iter().any(|s| lower.starts_with(s)) || product.len() < 3;
    (!software && product.chars().count() <= 40).then_some(product)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles() {
        assert_eq!(title("<html><head><TITLE>N300 IP</TITLE>".into()), Some("N300 IP".into()));
        assert_eq!(title("<title>\n  hue personal wireless lighting\n</title>".into()), Some("hue personal wireless lighting".into()));
        assert_eq!(title("<title>.::Welcome to the Web-Based Configurator::.</title>".into()), None);
        assert_eq!(title("<title></title>".into()), None);
        assert_eq!(title("<title>Moved</title>".into()), None);
        assert_eq!(title("<TITLE>301 Moved Permanently</TITLE>".into()), None);
        assert_eq!(title("<title>192.168.0.1</title>".into()), None);
        assert_eq!(title("<title>Synology&nbsp;DiskStation</title>".into()), Some("Synology DiskStation".into()));
    }

    #[test]
    fn servers() {
        assert_eq!(server_product("HTTP/1.1 302 Found\r\nServer: N300 IP/42.250.00.000.000"), Some("N300 IP".into()));
        assert_eq!(server_product("HTTP/1.1 200 OK\r\nServer: nginx"), None);
        assert_eq!(server_product("HTTP/1.1 200 OK\r\nserver: thttpd/2.25b 29dec2003"), None);
        assert_eq!(server_product("HTTP/1.1 200 OK"), None);
    }

    #[test]
    #[ignore]
    fn live_titles() {
        for host in ["192.168.0.135", "192.168.0.136", "192.168.0.1", "192.168.0.83"] {
            println!("{host}: {:?}", identity(host.parse().unwrap(), 80, Duration::from_secs(2)));
        }
    }
}
