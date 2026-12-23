//! Carriers for ATP.
//!
//! # M1 status
//!
//! Only the **plain UDP scaffolding carrier** is implemented. It is NOT a
//! stealth carrier: it just wraps `OshInit`, `OshResp` and ATP frames in
//! 1-byte envelope tags. Its purpose is to exercise the core (OSH, frames,
//! FEC, streams, ARQ/CC) end to end. Real cover carriers (DTLS-SRTP media,
//! TLS/H2 decoy, QUIC, CDN) come in M2/M3 and will sit behind the same
//! "send/recv opaque messages" contract.

#![allow(async_fn_in_trait)]

use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// Default socket receive buffer for M1 (8 MiB) to tolerate bursts while the
/// single-threaded PoC loop catches up.
pub const DEFAULT_RECV_BUF: usize = 8 * 1024 * 1024;

/// Envelope tags of the plain-UDP M1 carrier.
pub const KIND_OSH_INIT: u8 = 1;
pub const KIND_OSH_RESP: u8 = 2;
pub const KIND_FRAME: u8 = 3;

/// Wrap a payload with the M1 UDP envelope: `[kind u8][payload...]`.
pub fn wrap(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(kind);
    out.extend_from_slice(payload);
    out
}

/// Parse an M1 UDP envelope.
pub fn unwrap(buf: &[u8]) -> io::Result<(u8, &[u8])> {
    let (&kind, payload) = buf
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty UDP datagram"))?;
    Ok((kind, payload))
}

/// Minimal message-oriented carrier contract shared by future cover carriers.
pub trait Carrier {
    async fn send(&self, kind: u8, payload: &[u8]) -> io::Result<()>;
    async fn recv(&self, buf: &mut [u8]) -> io::Result<(u8, usize)>;
}

/// Bind a UDP socket with an enlarged receive buffer and convert it to Tokio.
pub fn bind_udp(addr: SocketAddr, recv_buf: usize) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // Best effort: OS caps may limit the value; keep the larger feasible size.
    let _ = sock.set_recv_buffer_size(recv_buf);
    let _ = sock.set_send_buffer_size(recv_buf);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

/// Connected UDP client carrier for the M1 PoC.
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

    /// Send `[kind][payload]` as one UDP datagram.
    pub async fn send(&self, kind: u8, payload: &[u8]) -> io::Result<usize> {
        let datagram = wrap(kind, payload);
        self.socket.send(&datagram).await
    }

    /// Receive one datagram. On return, `buf[..len]` holds the payload and the
    /// envelope kind is returned separately.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(u8, usize)> {
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive buffer is empty",
            ));
        }
        let n = self.socket.recv(buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty UDP datagram",
            ));
        }
        let kind = buf[0];
        // Shift the payload to the front so callers can use &buf[..len].
        buf.copy_within(1..n, 0);
        Ok((kind, n - 1))
    }

    /// Non-blocking receive attempt. Returns `Ok(None)` when no datagram is queued.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<(u8, usize)>> {
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive buffer is empty",
            ));
        }
        match self.socket.try_recv(buf) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty UDP datagram",
            )),
            Ok(n) => {
                let kind = buf[0];
                buf.copy_within(1..n, 0);
                Ok(Some((kind, n - 1)))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Carrier for UdpCarrier {
    async fn send(&self, kind: u8, payload: &[u8]) -> io::Result<()> {
        UdpCarrier::send(self, kind, payload).await.map(|_| ())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<(u8, usize)> {
        UdpCarrier::recv(self, buf).await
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
