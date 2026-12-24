//! Server-side runtime for the M1 UDP PoC.
//!
//! One node acts as ingress + exit (self-hosted v1 topology). It terminates
//! OSH, echoes datagrams (for `atp echo`), answers PING with PONG and accepts
//! reliable stream uploads (for `atp bench`), acknowledging them with
//! cumulative ACK + SACK.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use atp_carriers::{
    wrap, Carrier, MediaListener, MediaShaping, TlsServerOptions, TlsWsListener, TlsWsServerStream,
    KIND_FRAME, KIND_OSH_INIT, KIND_OSH_RESP, KIND_OSH_RESUME, KIND_OSH_RESUME_ACK,
    KIND_OSH_RESUME_FAIL,
};
use atp_core::crypto::IdentityKey;
use atp_core::osh::{resume_fail_payload, OshServer};
use atp_core::session::{Inbound, Session};
use atp_core::stream::{decode_stream_payload, StreamReceiver};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

use atp_node::auth::SharedAuthenticator;
use atp_node::node::{Node, NodeConfig, NodeHandle, NodeRole};
use atp_node::tun::ExitL3;

const RECV_BUF: usize = 65536;

/// Live server-side nodes keyed by ATP session id (for resumption/ATTACH).
type NodeRegistry = Arc<Mutex<HashMap<u32, NodeHandle>>>;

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

pub async fn run_udp(bind: &str, seed: Option<[u8; 32]>, verbose: bool) -> Result<()> {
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
                        Inbound::Ack(_)
                        | Inbound::Pong(_)
                        | Inbound::Control(_)
                        | Inbound::Auth(_)
                        | Inbound::AuthOk(_)
                        | Inbound::AuthFail(_) => {}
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

fn load_or_generate_identity(seed: Option<[u8; 32]>) -> IdentityKey {
    match seed {
        Some(seed) => IdentityKey::from_seed(&seed),
        None => {
            let id = IdentityKey::generate();
            eprintln!(
                "ephemeral identity generated; seed={} (use --seed to persist)",
                hex::encode(id.seed())
            );
            id
        }
    }
}

/// Run the M2 TLS 1.3 + WebSocket carrier with a decoy website.
///
/// Every accepted WebSocket connection is a separate ATP session. A resumed
/// connection (valid session ticket) is ATTACHed to the existing server-side
/// Node, keeping proxy streams and L3 state alive across carrier loss.
#[allow(clippy::too_many_arguments)]
pub async fn run_tls(
    bind: &str,
    seed: Option<[u8; 32]>,
    verbose: bool,
    cert: PathBuf,
    key: PathBuf,
    ws_path: String,
    exit_l3: Option<Arc<ExitL3>>,
    authenticator: Option<SharedAuthenticator>,
    http_handler: Option<atp_carriers::HttpHandler>,
) -> Result<()> {
    let identity = load_or_generate_identity(seed);
    let pubkey = identity.public_bytes();

    let bind_addr: SocketAddr = tokio::net::lookup_host(bind)
        .await
        .with_context(|| format!("cannot resolve bind address {bind}"))?
        .next()
        .ok_or_else(|| anyhow!("no addresses resolved for {bind}"))?;

    let ws_path = if ws_path.is_empty() {
        atp_carriers::DEFAULT_WS_PATH.to_string()
    } else {
        ws_path
    };
    let opts = TlsServerOptions {
        bind: bind_addr,
        cert_path: cert,
        key_path: key,
        ws_path: ws_path.clone(),
        handshake_timeout: Duration::from_secs(10),
        http_handler,
    };
    let mut listener = TlsWsListener::bind(opts)
        .await
        .context("failed to start TLS/WS listener")?;

    println!("pubkey={}", hex::encode(pubkey));
    println!(
        "listening on {} (TLS 1.3 + WebSocket carrier; decoy site: Kestrel Metrics)",
        listener.local_addr()
    );
    println!("websocket path: {ws_path}");
    println!("press Ctrl-C to stop");

    let osh = Arc::new(Mutex::new(OshServer::new(identity)));
    let nodes: NodeRegistry = Arc::new(Mutex::new(HashMap::new()));
    while let Some(ws) = listener.accept().await {
        let osh = osh.clone();
        let exit_l3 = exit_l3.clone();
        let nodes = nodes.clone();
        let authenticator = authenticator.clone();
        tokio::spawn(async move {
            if let Err(e) =
                handle_tls_connection(ws, osh, verbose, exit_l3, nodes, authenticator).await
            {
                if verbose {
                    eprintln!("tls session ended with error: {e:#}");
                }
            }
        });
    }
    Ok(())
}

async fn handle_tls_connection(
    ws: TlsWsServerStream,
    osh: Arc<Mutex<OshServer>>,
    verbose: bool,
    exit_l3: Option<Arc<ExitL3>>,
    nodes: NodeRegistry,
    authenticator: Option<SharedAuthenticator>,
) -> Result<()> {
    handle_carrier_session(Box::new(ws), osh, verbose, exit_l3, nodes, authenticator).await
}

/// Run the DTLS 1.2 + SRTP media carrier (UDP): WebRTC-like transport with
/// STUN decoy responses and SRTP-protected RTP payloads.
#[allow(clippy::too_many_arguments)]
pub async fn run_media(
    bind: &str,
    seed: Option<[u8; 32]>,
    verbose: bool,
    exit_l3: Option<Arc<ExitL3>>,
    shaping: MediaShaping,
    authenticator: Option<SharedAuthenticator>,
) -> Result<()> {
    let identity = load_or_generate_identity(seed);
    let pubkey = identity.public_bytes();

    let bind_addr: SocketAddr = tokio::net::lookup_host(bind)
        .await
        .with_context(|| format!("cannot resolve bind address {bind}"))?
        .next()
        .ok_or_else(|| anyhow!("no addresses resolved for {bind}"))?;

    let mut listener = MediaListener::bind_with_shaping(bind_addr, shaping)
        .await
        .context("failed to start DTLS/SRTP media listener")?;

    println!("pubkey={}", hex::encode(pubkey));
    println!(
        "listening on {} (DTLS 1.2 + SRTP media carrier; STUN decoy responder; shaping {})",
        listener.local_addr(),
        shaping.name()
    );
    println!("press Ctrl-C to stop");

    let osh = Arc::new(Mutex::new(OshServer::new(identity)));
    let nodes: NodeRegistry = Arc::new(Mutex::new(HashMap::new()));
    while let Some(carrier) = listener.accept().await {
        let osh = osh.clone();
        let exit_l3 = exit_l3.clone();
        let nodes = nodes.clone();
        let authenticator = authenticator.clone();
        if verbose {
            println!("media peer {}: DTLS-SRTP established", carrier.peer());
        }
        tokio::spawn(async move {
            if let Err(e) = handle_carrier_session(
                Box::new(carrier),
                osh,
                verbose,
                exit_l3,
                nodes,
                authenticator,
            )
            .await
            {
                if verbose {
                    eprintln!("media session ended with error: {e:#}");
                }
            }
        });
    }
    Ok(())
}

/// Common server-side handling for any established carrier: full OSH
/// handshake or ticket-based resumption (ATTACH to an existing Node), then
/// the multiplexed [`Node`] runtime (ping/pong, echo, proxy streams, bench
/// fallback, optional L3/TUN forwarding).
async fn handle_carrier_session(
    mut carrier: Box<dyn Carrier>,
    osh: Arc<Mutex<OshServer>>,
    verbose: bool,
    exit_l3: Option<Arc<ExitL3>>,
    nodes: NodeRegistry,
    authenticator: Option<SharedAuthenticator>,
) -> Result<()> {
    let first = tokio::time::timeout(Duration::from_secs(10), carrier.recv())
        .await
        .map_err(|_| anyhow!("timed out waiting for OSH message"))?
        .map_err(|e| anyhow!("carrier recv failed: {e}"))?;
    let Some((kind, payload)) = first else {
        bail!("carrier closed before OSH message");
    };

    match kind {
        KIND_OSH_INIT => {
            let (resp, established) = {
                let mut guard = osh.lock().await;
                guard
                    .respond(&payload, b"")
                    .map_err(|e| anyhow!("OSH error: {e}"))?
            };
            carrier
                .send(KIND_OSH_RESP, &resp)
                .await
                .map_err(|e| anyhow!("failed to send OSH response: {e}"))?;
            if verbose {
                println!("session {:08x}: OSH ok (full)", established.session_id);
            }
            let session = Session::from_established(&established);
            spawn_server_node(carrier, session, verbose, exit_l3, nodes, authenticator).await;
        }
        KIND_OSH_RESUME => {
            let resumed = {
                let mut guard = osh.lock().await;
                guard.resume(&payload, b"")
            };
            match resumed {
                Ok((ack, established)) => {
                    carrier
                        .send(KIND_OSH_RESUME_ACK, &ack)
                        .await
                        .map_err(|e| anyhow!("failed to send OSH resume ack: {e}"))?;
                    let sid = established.session_id;
                    if verbose {
                        println!("session {sid:08x}: OSH resumed");
                    }
                    let session = Session::from_established(&established);
                    let existing = {
                        let guard = nodes.lock().await;
                        guard.get(&sid).cloned()
                    };
                    let (carrier, session) = match existing {
                        Some(handle) => match handle.replace_transport(carrier, session).await {
                            Ok(()) => {
                                if verbose {
                                    println!("session {sid:08x}: carrier ATTACHed to live node");
                                }
                                return Ok(());
                            }
                            Err(values) => {
                                let (carrier, session) = *values;
                                (carrier, session)
                            }
                        },
                        None => (carrier, session),
                    };
                    // No live node for this session (e.g. server restart):
                    // create a fresh node with the resumed keys.
                    spawn_server_node(carrier, session, verbose, exit_l3, nodes, authenticator)
                        .await;
                }
                Err(e) => {
                    if verbose {
                        println!("OSH resume rejected: {e}");
                    }
                    let fail = resume_fail_payload(&payload);
                    let _ = carrier.send(KIND_OSH_RESUME_FAIL, &fail).await;
                }
            }
        }
        other => bail!("expected OSH init/resume envelope, got kind {other}"),
    }
    Ok(())
}

async fn spawn_server_node(
    carrier: Box<dyn Carrier>,
    session: Session,
    verbose: bool,
    exit_l3: Option<Arc<ExitL3>>,
    nodes: NodeRegistry,
    authenticator: Option<SharedAuthenticator>,
) {
    let sid = session.session_id();
    let (config, l3_rx) = if let Some(exit) = &exit_l3 {
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        (
            NodeConfig::server_l3(verbose, tx)
                .with_l3_fec(exit.l3_fec)
                .with_authenticator(authenticator),
            Some(rx),
        )
    } else {
        (
            NodeConfig::server(verbose).with_authenticator(authenticator),
            None,
        )
    };
    let (handle, task) = Node::spawn(carrier, session, NodeRole::Server, config);
    if let (Some(exit), Some(rx)) = (&exit_l3, l3_rx) {
        exit.attach_session(handle.clone(), rx);
    }
    let cleanup_handle = handle.clone();
    nodes.lock().await.insert(sid, handle);
    tokio::spawn(async move {
        let _ = task.await;
        let mut guard = nodes.lock().await;
        if let Some(existing) = guard.get(&sid) {
            if existing.same_channel(&cleanup_handle) {
                guard.remove(&sid);
            }
        }
    });
}
