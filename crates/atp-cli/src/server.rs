//! Server-side runtime for the M1 UDP PoC.
//!
//! One node acts as ingress + exit (self-hosted v1 topology). It terminates
//! OSH, echoes datagrams (for `atp echo`), answers PING with PONG and accepts
//! reliable stream uploads (for `atp bench`), acknowledging them with
//! cumulative ACK + SACK.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use atp_carriers::{wrap, KIND_FRAME, KIND_OSH_INIT, KIND_OSH_RESP};
use atp_core::crypto::IdentityKey;
use atp_core::osh::OshServer;
use atp_core::session::{Inbound, Session};
use atp_core::stream::{decode_stream_payload, StreamReceiver};
use tokio::net::UdpSocket;

const RECV_BUF: usize = 65536;

struct UploadTracker {
    stream_id: u32,
    started: Instant,
    prefix: Vec<u8>,
    total_body: Option<u64>,
    stream_bytes: u64,
}

impl UploadTracker {
    fn new(stream_id: u32) -> Self {
        Self {
            stream_id,
            started: Instant::now(),
            prefix: Vec::with_capacity(8),
            total_body: None,
            stream_bytes: 0,
        }
    }

    fn note(&mut self, delivered: &[u8]) {
        if delivered.is_empty() {
            return;
        }
        self.stream_bytes += delivered.len() as u64;
        if self.total_body.is_none() {
            let need = 8 - self.prefix.len();
            let take = need.min(delivered.len());
            self.prefix.extend_from_slice(&delivered[..take]);
            if self.prefix.len() == 8 {
                let arr: [u8; 8] = self.prefix.as_slice().try_into().expect("8 bytes");
                self.total_body = Some(u64::from_be_bytes(arr));
            }
        }
    }

    /// Returns `Some(total_body)` when the whole stream has been received.
    fn complete(&self) -> Option<u64> {
        self.total_body
            .filter(|total| self.stream_bytes >= 8u64.saturating_add(*total))
    }

    fn report(&self, total_body: u64) {
        let elapsed = self.started.elapsed().as_secs_f64().max(1e-9);
        let bytes = (8 + total_body) as f64;
        println!(
            "[upload] stream {} complete: {:.2} MiB in {:.3} s = {:.1} MiB/s ({:.1} Mbit/s)",
            self.stream_id,
            bytes / (1024.0 * 1024.0),
            elapsed,
            bytes / (1024.0 * 1024.0) / elapsed,
            bytes * 8.0 / elapsed / 1_000_000.0
        );
    }
}

struct ServerPeer {
    session: Session,
    receivers: HashMap<u32, StreamReceiver>,
    uploads: HashMap<u32, UploadTracker>,
}

impl ServerPeer {
    fn new(session: Session) -> Self {
        Self {
            session,
            receivers: HashMap::new(),
            uploads: HashMap::new(),
        }
    }

    /// Handle a `DATA_STREAM` plaintext. Returns the ACK frame to send back.
    fn handle_stream(&mut self, payload: &[u8], verbose: bool) -> Result<Vec<u8>> {
        let (stream_id, offset, data) =
            decode_stream_payload(payload).context("malformed DATA_STREAM payload")?;
        let ack_payload = {
            let receiver = self
                .receivers
                .entry(stream_id)
                .or_insert_with(|| StreamReceiver::new(stream_id));
            let delivered = receiver.ingest(offset, data);
            let ack_payload = receiver.ack_payload();

            let completed = {
                let tracker = self
                    .uploads
                    .entry(stream_id)
                    .or_insert_with(|| UploadTracker::new(stream_id));
                tracker.note(&delivered);
                let completed = tracker.complete();
                if let Some(total) = completed {
                    tracker.report(total);
                }
                completed
            };

            if completed.is_some() {
                // Keep the receiver state: late retransmissions of the final
                // segments must still be answered with `cum_ack = end`, not
                // reset to a fresh receiver at offset 0.
                self.uploads.remove(&stream_id);
            }
            ack_payload
        };
        let frame = self.session.seal_ack(&ack_payload)?;
        if verbose {
            let ack = atp_core::stream::decode_ack_payload(&ack_payload)?;
            eprintln!(
                "  ack stream={} cum={} sacks={:?}",
                ack.stream_id, ack.cum_ack, ack.sacks
            );
        }
        Ok(frame)
    }
}

async fn send_frame(socket: &UdpSocket, addr: SocketAddr, frame: &[u8], verbose: bool) {
    if let Err(e) = socket.send_to(&wrap(KIND_FRAME, frame), addr).await {
        if verbose {
            eprintln!("{addr}: send failed: {e}");
        }
    }
}

pub async fn run(bind: &str, seed: Option<[u8; 32]>, verbose: bool) -> Result<()> {
    let identity = match seed {
        Some(seed) => IdentityKey::from_seed(&seed),
        None => {
            let id = IdentityKey::generate();
            eprintln!(
                "ephemeral identity generated; seed={} (use --seed to persist)",
                hex::encode(id.seed())
            );
            id
        }
    };
    let pubkey = identity.public_bytes();

    let bind_addr: SocketAddr = tokio::net::lookup_host(bind)
        .await
        .with_context(|| format!("cannot resolve bind address {bind}"))?
        .next()
        .ok_or_else(|| anyhow!("no addresses resolved for {bind}"))?;
    let socket = atp_carriers::bind_udp(bind_addr, atp_carriers::DEFAULT_RECV_BUF)
        .with_context(|| format!("cannot bind UDP socket on {bind}"))?;
    let local = socket.local_addr()?;
    println!("pubkey={}", hex::encode(pubkey));
    println!("listening on {local} (plain UDP carrier — M1 PoC, NOT stealthy)");
    println!("press Ctrl-C to stop");

    let mut osh = OshServer::new(identity);
    let mut peers: HashMap<SocketAddr, ServerPeer> = HashMap::new();
    let mut buf = vec![0u8; RECV_BUF];

    loop {
        let (n, addr) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                if verbose {
                    eprintln!("recv_from error: {e}");
                }
                continue;
            }
        };
        if n == 0 {
            continue;
        }
        let kind = buf[0];
        let payload = &buf[1..n];

        match kind {
            KIND_OSH_INIT => match osh.respond(payload, b"") {
                Ok((resp, established)) => {
                    let session_id = established.session_id;
                    peers.insert(
                        addr,
                        ServerPeer::new(Session::from_established(&established)),
                    );
                    let datagram = wrap(KIND_OSH_RESP, &resp);
                    if let Err(e) = socket.send_to(&datagram, addr).await {
                        if verbose {
                            eprintln!("{addr}: failed to send OSH response: {e}");
                        }
                    } else if verbose {
                        println!("{addr}: OSH ok, session={session_id:08x}");
                    }
                }
                Err(e) => {
                    if verbose {
                        eprintln!("{addr}: bad OSH init: {e}");
                    }
                }
            },
            KIND_FRAME => {
                let Some(peer) = peers.get_mut(&addr) else {
                    if verbose {
                        eprintln!("{addr}: frame without established session");
                    }
                    continue;
                };
                let events = match peer.session.open_frame(payload) {
                    Ok(events) => events,
                    Err(e) => {
                        if verbose {
                            eprintln!("{addr}: dropped frame: {e}");
                        }
                        continue;
                    }
                };
                for event in events {
                    match event {
                        Inbound::Ping(cookie) => match peer.session.seal_pong(&cookie) {
                            Ok(frame) => send_frame(&socket, addr, &frame, verbose).await,
                            Err(e) => eprintln!("{addr}: seal pong failed: {e}"),
                        },
                        Inbound::Datagram { flow_id, payload } => {
                            match peer.session.seal_datagram(flow_id, &payload) {
                                Ok(frame) => send_frame(&socket, addr, &frame, verbose).await,
                                Err(e) => eprintln!("{addr}: seal echo failed: {e}"),
                            }
                        }
                        Inbound::Stream(payload) => match peer.handle_stream(&payload, verbose) {
                            Ok(frame) => send_frame(&socket, addr, &frame, verbose).await,
                            Err(e) => {
                                if verbose {
                                    eprintln!("{addr}: stream error: {e}");
                                }
                            }
                        },
                        Inbound::Ack(_) | Inbound::Pong(_) | Inbound::Control(_) => {}
                    }
                }
            }
            other => {
                if verbose {
                    eprintln!("{addr}: unknown envelope kind {other}");
                }
            }
        }
    }
}
