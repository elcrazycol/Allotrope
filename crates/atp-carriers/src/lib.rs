//! Carriers for ATP.
//!
//! # Status
//!
//! * [`UdpCarrier`] — plain UDP scaffolding from M1. **Not stealthy.**
//! * [`tls_ws`] — M2 carrier: real TLS 1.3 + HTTP/1.1 WebSocket upgrade with a
//!   decoy website for probes. The tunnel is carried in binary WebSocket
//!   messages using the same `[kind][payload]` envelope as the UDP carrier.
//!
//! Both implement [`Carrier`] and are interchangeable for the session layer.

#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "macos")]
use std::process::Command;

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

pub mod certgen;
pub mod decoy;
pub mod media;
pub mod stun;
pub mod tls_ws;

pub use certgen::{generate_dev_certs, write_dev_certs, DevCerts};
pub use media::{
    connect_media, connect_media_with_shaping, MediaCarrier, MediaListener, MediaShaping,
};
pub use tls_ws::{
    connect_tls_ws, HttpHandler, HttpResponse, TlsClientOptions, TlsServerOptions,
    TlsWsClientStream, TlsWsListener, TlsWsServerStream, DEFAULT_WS_PATH,
};

/// Envelope tags shared by the M1 UDP carrier and the M2 TLS/WS carrier.
pub const KIND_OSH_INIT: u8 = 1;
pub const KIND_OSH_RESP: u8 = 2;
pub const KIND_FRAME: u8 = 3;
/// OSH ticket-based resumption: client hello with a session ticket.
pub const KIND_OSH_RESUME: u8 = 4;
/// OSH resumption ack: server confirmation + fresh ticket.
pub const KIND_OSH_RESUME_ACK: u8 = 5;
/// OSH resumption rejected (expired/replayed/unknown ticket).
pub const KIND_OSH_RESUME_FAIL: u8 = 6;

/// Default receive buffer for the plain UDP carrier (8 MiB).
pub const DEFAULT_RECV_BUF: usize = 8 * 1024 * 1024;

/// Wrap a payload into the `[kind][payload]` message envelope.
pub fn wrap(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(kind);
    out.extend_from_slice(payload);
    out
}

/// Parse an envelope. Returns `(kind, payload)`.
pub fn unwrap(buf: &[u8]) -> io::Result<(u8, &[u8])> {
    let (&kind, payload) = buf
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty carrier message"))?;
    Ok((kind, payload))
}

/// Message-oriented carrier contract used by the ATP session layer.
///
/// `recv` must be cancel-safe (used inside `tokio::select!` and `timeout`):
/// * UDP: `UdpSocket::recv` is cancel-safe.
/// * TLS/WS: reads are performed by a background task feeding an mpsc channel.
#[async_trait]
pub trait Carrier: Send {
    /// Send one envelope message (`kind` + `payload`).
    async fn send(&mut self, kind: u8, payload: &[u8]) -> io::Result<()>;
    /// Receive the next envelope message, or `None` if the carrier closed.
    async fn recv(&mut self) -> io::Result<Option<(u8, Vec<u8>)>>;
    /// Non-blocking receive attempt. `Ok(None)` means "nothing queued right now"
    /// (or carrier closed); useful for draining ACK queues in benchmarks.
    fn try_recv(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        Ok(None)
    }
}

/// Index of the physical interface carrying the real default route on macOS.
/// Works even when another VPN/TUN (Mihomo, Amnezia, etc.) owns the global
/// default route: the socket itself is then pinned to the physical iface.
#[cfg(target_os = "macos")]
fn physical_interface_index() -> Option<u32> {
    let is_virtual = |iface: &str| {
        iface.starts_with("utun")
            || iface.starts_with("ipsec")
            || iface.starts_with("ppp")
            || iface.starts_with("gif")
            || iface.starts_with("stf")
    };
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(iface) = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("interface:"))
                .map(str::trim)
            {
                if !is_virtual(iface) {
                    candidates.push(iface.to_string());
                }
            }
        }
    }
    if let Ok(out) = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.first().copied() == Some("default")
                    && cols.len() >= 4
                    && !is_virtual(cols[3])
                {
                    candidates.push(cols[3].to_string());
                }
            }
        }
    }
    for iface in candidates {
        if let Ok(c) = CString::new(iface) {
            let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
            if idx != 0 {
                return Some(idx);
            }
        }
    }
    None
}

/// Pin a socket to the physical interface on macOS (IP_BOUND_IF = 25), so
/// carrier/probe traffic bypasses any other active TUN and our own tunnel.
/// No-op on other platforms.
pub fn bind_socket_to_physical(fd: std::os::fd::RawFd) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        if let Some(idx) = physical_interface_index() {
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    25,
                    &idx as *const u32 as *const libc::c_void,
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = fd;
    Ok(())
}

/// Connect a TCP socket, pinned to the physical interface on macOS.
pub async fn connect_tcp(server: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    #[cfg(target_os = "macos")]
    {
        let domain = if server.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        if !server.ip().is_loopback() && server.is_ipv4() {
            bind_socket_to_physical(socket.as_raw_fd())?;
        }
        let _ = socket.set_nodelay(true);
        socket.set_nonblocking(true)?;
        match socket.connect(&server.into()) {
            Ok(()) => {}
            Err(e)
                if e.raw_os_error() == Some(libc::EINPROGRESS)
                    || e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        let std_stream: std::net::TcpStream = socket.into();
        let tcp = tokio::net::TcpStream::from_std(std_stream)?;
        tcp.writable().await?;
        if let Some(err) = tcp.take_error()? {
            return Err(err);
        }
        tcp.peer_addr()?;
        Ok(tcp)
    }
    #[cfg(not(target_os = "macos"))]
    {
        tokio::net::TcpStream::connect(server).await
    }
}

/// Client UDP socket pinned to the physical interface on macOS.
pub fn bind_udp_client(
    addr: SocketAddr,
    recv_buf: usize,
    peer: SocketAddr,
) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(recv_buf);
    let _ = sock.set_send_buffer_size(recv_buf);
    if !peer.ip().is_loopback() && peer.is_ipv4() {
        bind_socket_to_physical(sock.as_raw_fd())?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

/// Bind a UDP socket with enlarged socket buffers and convert it to Tokio.
pub fn bind_udp(addr: SocketAddr, recv_buf: usize) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // Best effort: OS caps may limit the value; keep the largest feasible size.
    let _ = sock.set_recv_buffer_size(recv_buf);
    let _ = sock.set_send_buffer_size(recv_buf);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

/// Connected UDP client carrier (M1 PoC scaffolding; not stealthy).
pub struct UdpCarrier {
    socket: UdpSocket,
    remote: SocketAddr,
}

impl UdpCarrier {
    /// Bind an ephemeral local port and connect the socket to `server`.
    pub async fn connect(server: SocketAddr) -> io::Result<Self> {
        let bind_addr: SocketAddr = if server.is_ipv6() {
            "[::]:0".parse().expect("valid IPv6 bind addr")
        } else {
            "0.0.0.0:0".parse().expect("valid IPv4 bind addr")
        };
        let std_sock = {
            let domain = if server.is_ipv6() {
                Domain::IPV6
            } else {
                Domain::IPV4
            };
            let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
            let _ = sock.set_recv_buffer_size(DEFAULT_RECV_BUF);
            let _ = sock.set_send_buffer_size(DEFAULT_RECV_BUF);
            if !server.ip().is_loopback() {
                bind_socket_to_physical(sock.as_raw_fd())?;
            }
            sock.set_nonblocking(true)?;
            sock.bind(&bind_addr.into())?;
            sock.connect(&server.into())?;
            sock
        };
        let socket = UdpSocket::from_std(std_sock.into())?;
        Ok(Self {
            socket,
            remote: server,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn remote(&self) -> SocketAddr {
        self.remote
    }
}

#[async_trait]
impl Carrier for UdpCarrier {
    async fn send(&mut self, kind: u8, payload: &[u8]) -> io::Result<()> {
        let datagram = wrap(kind, payload);
        self.socket.send(&datagram).await.map(|_| ())
    }

    async fn recv(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        let mut buf = vec![0u8; 65536];
        let n = self.socket.recv(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        let (kind, payload) = unwrap(&buf[..n])?;
        Ok(Some((kind, payload.to_vec())))
    }

    fn try_recv(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        let mut buf = vec![0u8; 65536];
        match self.socket.try_recv(&mut buf) {
            Ok(0) => Ok(None),
            Ok(n) => {
                let (kind, payload) = unwrap(&buf[..n])?;
                Ok(Some((kind, payload.to_vec())))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let datagram = wrap(KIND_FRAME, b"hello");
        assert_eq!(datagram[0], KIND_FRAME);
        let (kind, payload) = unwrap(&datagram).unwrap();
        assert_eq!(kind, KIND_FRAME);
        assert_eq!(payload, b"hello");
        assert!(unwrap(&[]).is_err());
    }
}
