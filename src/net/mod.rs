//! Low-level networking. Every blocking operation can be cancelled and has a timeout.

pub mod discover;
pub mod inet;
pub mod ipv6;
pub mod ping;
pub mod resolve;
pub mod snmp;
pub mod tls;
pub mod web;
pub mod wol;

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, SocketAddrV6, TcpStream};
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use socket2::{Domain, Protocol, Socket, Type};

/// How long a cancelled operation may take to notice
const CANCEL_LATENCY: Duration = Duration::from_millis(50);

#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Sleeps unless cancelled
    pub fn sleep(&self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while !self.is_cancelled() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(CANCEL_LATENCY));
        }
    }
}

/// Waits until the socket is ready. Returns false on timeout or cancellation.
pub fn wait(fd: BorrowedFd, flags: PollFlags, deadline: Instant, cancel: &Cancel) -> io::Result<bool> {
    while !cancel.is_cancelled() {
        let left = deadline.saturating_duration_since(Instant::now());
        let slice = left.min(CANCEL_LATENCY);
        // round up, otherwise the last millisecond would be spent spinning
        let timeout = PollTimeout::from(slice.as_micros().div_ceil(1000) as u8);
        match poll(&mut [PollFd::new(fd, flags)], timeout) {
            Ok(0) if left <= CANCEL_LATENCY => return Ok(false),
            Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
            Ok(_) => return Ok(true),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

pub fn recv(socket: &Socket, buffer: &mut [u8], deadline: Instant, cancel: &Cancel) -> io::Result<Option<usize>> {
    loop {
        if !wait(socket.as_fd(), PollFlags::POLLIN, deadline, cancel)? {
            return Ok(None);
        }
        match io::Read::read(&mut &*socket, buffer) {
            Ok(n) => return Ok(Some(n)),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Creates a non-blocking socket, waiting if the process is out of file descriptors.
pub fn new_socket(address: IpAddr, kind: Type, protocol: Option<Protocol>, cancel: &Cancel) -> io::Result<Socket> {
    let domain = if address.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    loop {
        match Socket::new(domain, kind, protocol) {
            Ok(socket) => {
                socket.set_nonblocking(true)?;
                return Ok(socket);
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) && !cancel.is_cancelled() => {
                cancel.sleep(CANCEL_LATENCY);
            }
            Err(e) => return Err(e),
        }
    }
}

/// A socket address, with the interface filled in for IPv6 link-local addresses, which are ambiguous without it.
pub fn socket_addr(address: IpAddr, port: u16, interface_index: u32) -> SocketAddr {
    match address {
        IpAddr::V6(v6) if v6.is_unicast_link_local() => SocketAddrV6::new(v6, port, 0, interface_index).into(),
        _ => SocketAddr::new(address, port),
    }
}

pub fn is_unreachable(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown)
        || matches!(e.raw_os_error(), Some(libc::EHOSTDOWN | libc::EINVAL | libc::EACCES | libc::EPERM))
}

#[derive(Debug)]
pub enum Connect {
    Open(TcpStream),
    /// The host is alive, but there is nothing on this port
    Refused,
    /// No reply at all: either a dead host or a firewall
    Timeout,
    Unreachable,
    Failed(io::Error),
    Cancelled,
}

/// Tries the ports at the same time, so that a host that drops them makes the wait one
/// timeout rather than one for each port. A port that gets no thread of its own (the system
/// may be out of them) is tried in turn.
pub fn connect_all(address: IpAddr, ports: &[u16], interface_index: u32, timeout: Duration, cancel: &Cancel) -> Vec<(u16, Connect)> {
    std::thread::scope(|scope| {
        let tried: Vec<(u16, Result<std::thread::ScopedJoinHandle<'_, Connect>, Connect>)> = ports
            .iter()
            .map(|&port| {
                let target = socket_addr(address, port, interface_index);
                let spawned = std::thread::Builder::new()
                    .stack_size(64 * 1024)
                    .spawn_scoped(scope, move || connect(target, timeout, cancel));
                (port, spawned.map_err(|_| connect(target, timeout, cancel)))
            })
            .collect();
        tried
            .into_iter()
            .filter_map(|(port, tried)| match tried {
                Ok(handle) => handle.join().ok().map(|c| (port, c)),
                Err(done) => Some((port, done)),
            })
            .collect()
    })
}

pub fn connect(address: SocketAddr, timeout: Duration, cancel: &Cancel) -> Connect {
    let attempt = || -> io::Result<Connect> {
        let deadline = Instant::now() + timeout;
        let socket = new_socket(address.ip(), Type::STREAM, Some(Protocol::TCP), cancel)?;
        match socket.connect(&address.into()) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {
                if !wait(socket.as_fd(), PollFlags::POLLOUT, deadline, cancel)? {
                    return Ok(if cancel.is_cancelled() { Connect::Cancelled } else { Connect::Timeout });
                }
                if let Some(e) = socket.take_error()? {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
        // close with RST, so that thousands of sockets do not end up in TIME_WAIT
        let _ = socket.set_linger(Some(Duration::ZERO));
        Ok(Connect::Open(socket.into()))
    };
    match attempt() {
        Ok(result) => result,
        Err(e) if e.kind() == ErrorKind::ConnectionRefused || e.kind() == ErrorKind::ConnectionReset => {
            Connect::Refused
        }
        Err(e) if e.kind() == ErrorKind::TimedOut => Connect::Timeout,
        Err(e) if is_unreachable(&e) => Connect::Unreachable,
        Err(e) => Connect::Failed(e),
    }
}

/// Allows as many sockets as the system permits, as the default of 1024 is too low for big scans.
pub fn raise_file_limit() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    if let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) {
        let wanted = hard.min(65_536);
        if soft < wanted {
            let _ = setrlimit(Resource::RLIMIT_NOFILE, wanted, hard);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn connect_outcomes() {
        let cancel = Cancel::default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(1);
        assert!(matches!(connect(address, timeout, &cancel), Connect::Open(_)));
        drop(listener);
        assert!(matches!(connect(address, timeout, &cancel), Connect::Refused));
    }

    #[test]
    fn waiting_times_out_and_is_cancellable() {
        let socket = new_socket("127.0.0.1".parse().unwrap(), Type::DGRAM, None, &Cancel::default()).unwrap();
        socket.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into()).unwrap();
        let start = Instant::now();
        let cancel = Cancel::default();
        let deadline = start + Duration::from_millis(120);
        assert!(recv(&socket, &mut [0; 10], deadline, &cancel).unwrap().is_none());
        assert!(start.elapsed() >= Duration::from_millis(119), "{:?}", start.elapsed());

        let start = Instant::now();
        let other = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            other.cancel();
        });
        assert!(recv(&socket, &mut [0; 10], start + Duration::from_secs(30), &cancel).unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
