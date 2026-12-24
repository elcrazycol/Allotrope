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

use std::io;
use std::net::SocketAddr;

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
