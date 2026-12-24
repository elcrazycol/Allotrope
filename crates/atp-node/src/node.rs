//! Multiplexed ATP node: drives one established session over a carrier,
//! manages reliable streams for the SOCKS5 proxy plan, and provides the
//! server-side echo/ping/bench fallbacks used by the M2 demo commands.
//!
//! Architecture:
//! ```text
//!  local TCP sockets / SOCKS clients                carrier (UDP or TLS/WS)
//!        │  NodeCmd (data, open, eof)                    ▲
//!        ▼                                               │ sealed frames
//!   ┌── Node task ───────────────────────────────────────┴──┐
//!   │ HashMap<sid, StreamState>: StreamSender, StreamReceiver│
//!   │ handles Inbound::{Stream(Ack), Ctrl, Ping, Datagram}  │
//!   └───────────────────────────────────────────────────────┘
//! ```
//! Data path: local task reads socket → `NodeCmd::SendData` → `StreamSender`
//! → sealed `DATA_STREAM` frames. Inbound `DATA_STREAM` → `StreamReceiver`
//! → ACK + `StreamEvent::Data` → local task writes socket. Inbound `ACK`
//! updates `StreamSender` (SACK, ARQ, NewReno). `CTRL` frames open/close
//! streams (`OPEN_TCP`, `OPEN_OK`, `OPEN_ERR`, `CLOSE`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::Result;
use atp_carriers::{Carrier, KIND_FRAME};
use atp_core::session::{Inbound, Session};
use atp_core::stream::{
    decode_ack_payload, decode_stream_payload, encode_ack_payload, StreamReceiver, StreamSender,
    DEFAULT_MSS,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{interval, MissedTickBehavior};

use crate::auth::{AuthDecision, AuthFail, AuthOk, AuthRequest, SharedAuthenticator};
use crate::proxy_proto::{
    decode_ctrl, encode_ctrl, CtrlMsg, TargetAddr, SOCKS5_REP_COMMAND_NOT_SUPPORTED,
    SOCKS5_REP_CONNECTION_REFUSED, SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_HOST_UNREACHABLE,
};

const TICK_MS: u64 = 5;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const BENCH_STREAM_ID: u32 = 1;
/// Send an encrypted PING after 15 s of outbound silence (keeps UDP NAT maps alive).
const DEFAULT_KEEPALIVE_MS: u64 = 5_000;
/// Rotate traffic keys every hour (or on demand via KEY_UPDATE).
const DEFAULT_REKEY_SECS: u64 = 3600;
/// Never let a wedged carrier write block the node task forever: if a single
/// frame cannot be written within this timeout, the carrier is declared lost.
const SEND_TIMEOUT: Duration = Duration::from_secs(3);
/// Keep session state alive this long after the carrier is lost so a resumed
/// transport can be attached without dropping streams.
const CARRIER_LOST_GRACE_SECS: u64 = 60;
/// Maximum L3 packets buffered while the carrier is being reconnected.
const MAX_L3_OFFLINE_QUEUE: usize = 64;

/// Datagram flow id used by the L3 (TUN) forwarding plan.
pub const L3_FLOW_ID: u32 = 0;

/// FEC policy for L3 datagrams: blocks of `data_shards` packets are protected
/// by `parity_shards` parity shards; a partial block is flushed after
/// `flush_ms` milliseconds (or on the next 5 ms node tick).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3FecConfig {
    pub data_shards: usize,
    pub parity_shards: usize,
    pub flush_ms: u64,
}

impl L3FecConfig {
    pub fn new(data_shards: usize, parity_shards: usize, flush_ms: u64) -> Self {
        Self {
            data_shards,
            parity_shards,
            flush_ms,
        }
    }
}

/// Parse an L3 FEC spec: `K+R`, optionally `K+R@flush_ms`, or `none`.
/// Returns `Ok(None)` when FEC is disabled.
pub fn parse_l3_fec(spec: &str) -> std::result::Result<Option<L3FecConfig>, String> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("none") || spec.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let (block, flush) = match spec.split_once('@') {
        Some((b, f)) => (b, Some(f)),
        None => (spec, None),
    };
    let (k_str, r_str) = block
        .split_once('+')
        .ok_or_else(|| format!("invalid FEC spec {spec:?}; expected K+R, e.g. 4+1"))?;
    let k: usize = k_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid FEC data shard count in {spec:?}"))?;
    let r: usize = r_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid FEC parity shard count in {spec:?}"))?;
    if !(1..=16).contains(&k) {
        return Err("FEC K must be in 1..=16".to_string());
    }
    if !(1..=8).contains(&r) {
        return Err("FEC R must be in 1..=8".to_string());
    }
    let flush_ms = match flush {
        Some(f) => f
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid FEC flush time in {spec:?}"))?,
        None => 2,
    };
    if !(1..=100).contains(&flush_ms) {
        return Err("FEC flush_ms must be in 1..=100".to_string());
    }
    Ok(Some(L3FecConfig::new(k, r, flush_ms)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    Client,
    Server,
}

/// Lifecycle notifications emitted by a node (used by the reconnect supervisor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeEvent {
    CarrierLost,
    CarrierRestored,
}

#[derive(Clone)]
pub struct NodeConfig {
    /// Echo received datagrams back (server-side `atp echo`).
    pub echo_datagrams: bool,
    /// Accept length-prefixed reliable uploads on stream 1 (server-side `atp bench`).
    pub bench_fallback: bool,
    pub verbose: bool,
    /// Enable L3 forwarding: datagrams on [`L3_FLOW_ID`] go to `l3_out`;
    /// `NodeHandle::send_ip` sends raw IP packets on that flow.
    pub l3_enabled: bool,
    pub l3_out: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// Optional FEC protection for outbound L3 datagrams.
    pub l3_fec: Option<L3FecConfig>,
    /// Send an encrypted PING when no frame was sent for this many ms
    /// (NAT keepalive / liveness). `0` disables.
    pub keepalive_ms: u64,
    /// Optional event sink for carrier lifecycle notifications.
    pub event_tx: Option<mpsc::UnboundedSender<NodeEvent>>,
    /// Automatic KEY_UPDATE interval in seconds (`0` disables).
    pub rekey_secs: u64,
    /// How long to wait without a carrier for a replacement transport before
    /// giving up (`0` = wait indefinitely while the reconnect supervisor works).
    pub carrier_lost_grace_secs: u64,
    /// Optional per-user authenticator (server side). When set, clients must
    /// authenticate with FrameType::Auth after OSH and resume.
    pub authenticator: Option<SharedAuthenticator>,
}

impl NodeConfig {
    pub fn client(verbose: bool) -> Self {
        Self {
            echo_datagrams: false,
            bench_fallback: false,
            verbose,
            l3_enabled: false,
            l3_out: None,
            l3_fec: None,
            keepalive_ms: 0,
            event_tx: None,
            rekey_secs: 0,
            carrier_lost_grace_secs: CARRIER_LOST_GRACE_SECS,
            authenticator: None,
        }
        .with_keepalive_ms(DEFAULT_KEEPALIVE_MS)
        .with_rekey_secs(DEFAULT_REKEY_SECS)
    }

    pub fn server(verbose: bool) -> Self {
        Self {
            echo_datagrams: true,
            bench_fallback: true,
            verbose,
            l3_enabled: false,
            l3_out: None,
            l3_fec: None,
            keepalive_ms: 0,
            event_tx: None,
            rekey_secs: 0,
            carrier_lost_grace_secs: CARRIER_LOST_GRACE_SECS,
            authenticator: None,
        }
        .with_keepalive_ms(DEFAULT_KEEPALIVE_MS)
        .with_rekey_secs(DEFAULT_REKEY_SECS)
    }

    pub fn client_l3(verbose: bool, l3_out: mpsc::UnboundedSender<Vec<u8>>) -> Self {
        Self {
            echo_datagrams: false,
            bench_fallback: false,
            verbose,
            l3_enabled: true,
            l3_out: Some(l3_out),
            l3_fec: None,
            keepalive_ms: 0,
            event_tx: None,
            rekey_secs: 0,
            carrier_lost_grace_secs: CARRIER_LOST_GRACE_SECS,
            authenticator: None,
        }
        .with_keepalive_ms(DEFAULT_KEEPALIVE_MS)
        .with_rekey_secs(DEFAULT_REKEY_SECS)
    }

    pub fn server_l3(verbose: bool, l3_out: mpsc::UnboundedSender<Vec<u8>>) -> Self {
        Self {
            echo_datagrams: true,
            bench_fallback: true,
            verbose,
            l3_enabled: true,
            l3_out: Some(l3_out),
            l3_fec: None,
            keepalive_ms: 0,
            event_tx: None,
            rekey_secs: 0,
            carrier_lost_grace_secs: CARRIER_LOST_GRACE_SECS,
            authenticator: None,
        }
        .with_keepalive_ms(DEFAULT_KEEPALIVE_MS)
        .with_rekey_secs(DEFAULT_REKEY_SECS)
    }

    /// Enable (or disable) FEC protection for outbound L3 datagrams.
    pub fn with_l3_fec(mut self, fec: Option<L3FecConfig>) -> Self {
        self.l3_fec = fec;
        self
    }

    /// Override the idle keepalive interval in milliseconds (`0` disables).
    pub fn with_keepalive_ms(mut self, keepalive_ms: u64) -> Self {
        self.keepalive_ms = keepalive_ms;
        self
    }

    /// Attach a lifecycle event sink (carrier lost / restored).
    pub fn with_event_tx(mut self, tx: mpsc::UnboundedSender<NodeEvent>) -> Self {
        self.event_tx = Some(tx);
        self
    }

    /// Override the automatic KEY_UPDATE interval in seconds (`0` disables).
    pub fn with_rekey_secs(mut self, rekey_secs: u64) -> Self {
        self.rekey_secs = rekey_secs;
        self
    }

    /// Override the offline grace period for a lost carrier (`0` = wait forever).
    pub fn with_carrier_lost_grace_secs(mut self, secs: u64) -> Self {
        self.carrier_lost_grace_secs = secs;
        self
    }

    /// Attach a per-user authenticator (requires AUTH before data flows).
    pub fn with_authenticator(mut self, authenticator: Option<SharedAuthenticator>) -> Self {
        self.authenticator = authenticator;
        self
    }
}

/// Events delivered to a local socket task from a tunnel stream.
#[derive(Debug)]
pub enum StreamEvent {
    Data(Vec<u8>),
    RemoteEof,
}

/// Reply channel for an `OPEN_TCP` request: either `(sid, event stream)` or a
/// SOCKS5 error reply code.
type OpenReply =
    oneshot::Sender<std::result::Result<(u32, mpsc::UnboundedReceiver<StreamEvent>), u8>>;

/// Commands from local socket tasks to the node task.
pub enum NodeCmd {
    OpenTcp {
        target: TargetAddr,
        reply: OpenReply,
    },
    SendData {
        sid: u32,
        data: Vec<u8>,
    },
    LocalEof {
        sid: u32,
    },
    /// Send one raw IP packet as an L3 datagram (TUN plan).
    SendIp(Vec<u8>),
    /// Send an encrypted PING and resolve with the RTT in milliseconds.
    Ping {
        reply: oneshot::Sender<f64>,
    },
    /// Drop the current carrier so the reconnect supervisor creates a new one.
    DropCarrier,
    /// Stop the node task (used when switching to another carrier/protocol).
    Shutdown,
    /// Swap the underlying carrier and install a resumed Session (same
    /// Session id, fresh keys) while keeping all streams/state alive.
    ReplaceTransport {
        carrier: Box<dyn Carrier>,
        session: Box<Session>,
    },
}

/// Failed replacement returns ownership of the carrier and session, boxed to
/// keep the error type small.
type ReplacedTransport = Box<(Box<dyn Carrier>, Session)>;

/// Cloneable handle for opening streams and sending data through a node.
#[derive(Clone)]
pub struct NodeHandle {
    cmd_tx: mpsc::Sender<NodeCmd>,
}

impl NodeHandle {
    /// Ask the exit node to connect to `target`. Resolves with a stream id and
    /// an event receiver once the exit confirms `OPEN_OK` (or fails with a
    /// SOCKS5 reply code).
    pub async fn open_tcp(
        &self,
        target: TargetAddr,
    ) -> std::result::Result<(u32, mpsc::UnboundedReceiver<StreamEvent>), u8> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NodeCmd::OpenTcp {
                target,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Err(SOCKS5_REP_GENERAL_FAILURE);
        }
        match tokio::time::timeout(Duration::from_secs(15), reply_rx).await {
            Ok(Ok(result)) => result,
            _ => Err(SOCKS5_REP_HOST_UNREACHABLE),
        }
    }

    pub async fn send_data(&self, sid: u32, data: Vec<u8>) -> std::result::Result<(), ()> {
        self.cmd_tx
            .send(NodeCmd::SendData { sid, data })
            .await
            .map_err(|_| ())
    }

    pub async fn local_eof(&self, sid: u32) -> std::result::Result<(), ()> {
        self.cmd_tx
            .send(NodeCmd::LocalEof { sid })
            .await
            .map_err(|_| ())
    }

    /// Force a carrier reconnect (network handover / external signal).
    pub async fn drop_carrier(&self) -> std::result::Result<(), ()> {
        self.cmd_tx.send(NodeCmd::DropCarrier).await.map_err(|_| ())
    }

    /// Stop the node task cleanly (e.g. before restarting on another carrier).
    pub async fn shutdown(&self) -> std::result::Result<(), ()> {
        self.cmd_tx.send(NodeCmd::Shutdown).await.map_err(|_| ())
    }

    /// Measure encrypted tunnel RTT with an ATP PING/PONG exchange.
    pub async fn ping(&self) -> std::result::Result<f64, ()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCmd::Ping { reply: reply_tx })
            .await
            .map_err(|_| ())?;
        match tokio::time::timeout(Duration::from_secs(4), reply_rx).await {
            Ok(Ok(ms)) => Ok(ms),
            _ => Err(()),
        }
    }

    /// Send one raw IP packet through the tunnel (L3/TUN plan).
    pub async fn send_ip(&self, packet: Vec<u8>) -> std::result::Result<(), ()> {
        self.cmd_tx
            .send(NodeCmd::SendIp(packet))
            .await
            .map_err(|_| ())
    }

    /// Attach a new carrier and resumed session (after a carrier failure).
    /// On failure returns the carrier and session back so the caller can
    /// create a fresh node instead.
    pub async fn replace_transport(
        &self,
        carrier: Box<dyn Carrier>,
        session: Session,
    ) -> std::result::Result<(), ReplacedTransport> {
        let cmd = NodeCmd::ReplaceTransport {
            carrier,
            session: Box::new(session),
        };
        match self.cmd_tx.send(cmd).await {
            Ok(()) => Ok(()),
            Err(mpsc::error::SendError(NodeCmd::ReplaceTransport { carrier, session })) => {
                Err(Box::new((carrier, *session)))
            }
            Err(_) => unreachable!("replace_transport only sends ReplaceTransport"),
        }
    }

    /// True if both handles address the same node task.
    pub fn same_channel(&self, other: &NodeHandle) -> bool {
        self.cmd_tx.same_channel(&other.cmd_tx)
    }
}

struct StreamState {
    sender: StreamSender,
    receiver: StreamReceiver,
    events: mpsc::UnboundedSender<StreamEvent>,
    pending_open: Option<OpenReply>,
    pending_events: Option<mpsc::UnboundedReceiver<StreamEvent>>,
    /// The local sender reached EOF; CLOSE is deferred until the sender drains.
    local_eof_requested: bool,
    close_sent: bool,
}

impl StreamState {
    fn new(sid: u32, events: mpsc::UnboundedSender<StreamEvent>) -> Self {
        Self {
            sender: StreamSender::new(sid, DEFAULT_MSS),
            receiver: StreamReceiver::new(sid),
            events,
            pending_open: None,
            pending_events: None,
            local_eof_requested: false,
            close_sent: false,
        }
    }
}

struct BenchUpload {
    receiver: StreamReceiver,
    tracker: UploadTracker,
}

impl BenchUpload {
    fn new(sid: u32) -> Self {
        Self {
            receiver: StreamReceiver::new(sid),
            tracker: UploadTracker::new(sid),
        }
    }
}

struct UploadTracker {
    stream_id: u32,
    started: Instant,
    prefix: Vec<u8>,
    total_body: Option<u64>,
    stream_bytes: u64,
    reported: bool,
}

impl UploadTracker {
    fn new(stream_id: u32) -> Self {
        Self {
            stream_id,
            started: Instant::now(),
            prefix: Vec::with_capacity(8),
            total_body: None,
            stream_bytes: 0,
            reported: false,
        }
    }

    fn note(&mut self, delivered: &[u8]) {
        if delivered.is_empty() {
            return;
        }
        self.stream_bytes += delivered.len() as u64;
        if self.total_body.is_none() && self.prefix.len() < 8 {
            let need = 8 - self.prefix.len();
            let take = need.min(delivered.len());
            self.prefix.extend_from_slice(&delivered[..take]);
            if self.prefix.len() == 8 {
                let arr: [u8; 8] = self.prefix.as_slice().try_into().expect("8 bytes");
                self.total_body = Some(u64::from_be_bytes(arr));
            }
        }
    }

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

enum Step {
    Inbound(std::io::Result<Option<(u8, Vec<u8>)>>),
    Cmd(Option<NodeCmd>),
    Tick,
}

struct NodeAuthState {
    lease_id: String,
    pending_bytes: u64,
    last_flush: Instant,
}

/// The node task. Created via [`Node::spawn`].
pub struct Node {
    carrier: Option<Box<dyn Carrier>>,
    session: Session,
    role: NodeRole,
    config: NodeConfig,
    cmd_tx: mpsc::Sender<NodeCmd>,
    cmd_rx: mpsc::Receiver<NodeCmd>,
    streams: HashMap<u32, StreamState>,
    bench: HashMap<u32, BenchUpload>,
    next_sid: u32,
    l3_fec_pending: Vec<(u32, Vec<u8>)>,
    l3_fec_first_at: Option<Instant>,
    last_keepalive_at: Instant,
    last_rx_at: Instant,
    carrier_lost_at: Option<Instant>,
    last_rekey_at: Instant,
    keepalive_counter: u64,
    l3_offline_queue: Vec<Vec<u8>>,
    pending_pings: HashMap<u64, (Instant, oneshot::Sender<f64>)>,
    shutdown: bool,
    auth_state: Option<NodeAuthState>,
}

impl Node {
    fn release_auth_lease(&mut self) {
        if let (Some(authenticator), Some(state)) =
            (self.config.authenticator.clone(), self.auth_state.take())
        {
            if state.pending_bytes > 0 {
                let _ = authenticator.refresh(&state.lease_id, state.pending_bytes);
            }
            authenticator.release(&state.lease_id);
        }
    }

    fn note_usage(&mut self, bytes: usize) {
        if let Some(state) = self.auth_state.as_mut() {
            state.pending_bytes = state.pending_bytes.saturating_add(bytes as u64);
        }
    }

    fn flush_auth_usage(&mut self) -> bool {
        let Some(authenticator) = self.config.authenticator.clone() else {
            return false;
        };
        let Some(state) = self.auth_state.as_mut() else {
            return false;
        };
        let decision = authenticator.refresh(&state.lease_id, state.pending_bytes);
        state.pending_bytes = 0;
        state.last_flush = Instant::now();
        match decision {
            AuthDecision::Continue => false,
            AuthDecision::Kick(reason) => {
                if self.config.verbose {
                    eprintln!("node: kicking authenticated session: {reason}");
                }
                true
            }
        }
    }

    async fn handle_auth(&mut self, payload: &[u8]) -> Result<()> {
        let Some(authenticator) = self.config.authenticator.clone() else {
            let fail = AuthFail {
                reason: "user authentication is not enabled on this server".to_string(),
            };
            let frame = self.session.seal_auth_fail(&fail.encode())?;
            let _ = self.send_frame(&frame).await;
            self.shutdown = true;
            return Ok(());
        };
        let req = match AuthRequest::decode(payload) {
            Ok(req) => req,
            Err(e) => {
                let fail = AuthFail {
                    reason: format!("bad auth request: {e}"),
                };
                let frame = self.session.seal_auth_fail(&fail.encode())?;
                let _ = self.send_frame(&frame).await;
                self.shutdown = true;
                return Ok(());
            }
        };
        if let Some(old) = self.auth_state.take() {
            // On resume/re-auth release the previous lease first so the same
            // device can reclaim its tunnel IP without hitting max_devices.
            authenticator.release(&old.lease_id);
        }
        match authenticator.authorize(&req.token, req.requested_ip) {
            Ok(grant) => {
                let ok = AuthOk {
                    assigned_ip: grant.assigned_ip,
                    peer_ip: grant.peer_ip,
                };
                let frame = self.session.seal_auth_ok(&ok.encode())?;
                self.send_frame(&frame).await?;
                self.auth_state = Some(NodeAuthState {
                    lease_id: grant.lease_id,
                    pending_bytes: 0,
                    last_flush: Instant::now(),
                });
            }
            Err(reason) => {
                if self.config.verbose {
                    eprintln!("node: auth failed: {reason}");
                }
                let fail = AuthFail { reason };
                let frame = self.session.seal_auth_fail(&fail.encode())?;
                let _ = self.send_frame(&frame).await;
                self.shutdown = true;
            }
        }
        Ok(())
    }

    /// Spawn the node task for an already established ATP session.
    pub fn spawn(
        carrier: Box<dyn Carrier>,
        session: Session,
        role: NodeRole,
        config: NodeConfig,
    ) -> (NodeHandle, JoinHandle<()>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(1024);
        let handle = NodeHandle {
            cmd_tx: cmd_tx.clone(),
        };
        let node = Node {
            carrier: Some(carrier),
            session,
            role,
            config,
            cmd_tx,
            cmd_rx,
            streams: HashMap::new(),
            bench: HashMap::new(),
            next_sid: 1,
            l3_fec_pending: Vec::new(),
            l3_fec_first_at: None,
            last_keepalive_at: Instant::now(),
            last_rx_at: Instant::now(),
            carrier_lost_at: None,
            last_rekey_at: Instant::now(),
            keepalive_counter: 1,
            l3_offline_queue: Vec::new(),
            pending_pings: HashMap::new(),
            shutdown: false,
            auth_state: None,
        };
        let task = tokio::spawn(async move {
            let verbose = node.config.verbose;
            if let Err(e) = node.run().await {
                if verbose {
                    eprintln!("node: {e:#}");
                }
            }
        });
        (handle, task)
    }

    async fn run(mut self) -> Result<()> {
        let mut ticker = interval(Duration::from_millis(TICK_MS));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            let step = if let Some(carrier) = self.carrier.as_mut() {
                let cmd_rx = &mut self.cmd_rx;
                tokio::select! {
                    r = carrier.recv() => Step::Inbound(r),
                    c = cmd_rx.recv() => Step::Cmd(c),
                    _ = ticker.tick() => Step::Tick,
                }
            } else {
                tokio::select! {
                    c = self.cmd_rx.recv() => Step::Cmd(c),
                    _ = ticker.tick() => Step::Tick,
                }
            };

            match step {
                Step::Inbound(Ok(Some((kind, payload)))) => {
                    self.last_rx_at = Instant::now();
                    if kind == KIND_FRAME {
                        self.handle_frame(&payload).await?;
                    }
                }
                Step::Inbound(Ok(None)) => self.on_carrier_lost(),
                Step::Inbound(Err(e)) => {
                    if self.config.verbose {
                        eprintln!("node: carrier recv failed: {e}");
                    }
                    self.on_carrier_lost();
                }
                Step::Cmd(Some(cmd)) => {
                    self.handle_cmd(cmd).await?;
                    if self.shutdown {
                        break;
                    }
                }
                Step::Cmd(None) => break,
                Step::Tick => {}
            }

            // Keep state alive without a carrier for a grace period so a
            // resumed transport can be attached without dropping streams.
            if self.carrier.is_none() {
                if let Some(lost_at) = self.carrier_lost_at {
                    if self.config.carrier_lost_grace_secs > 0
                        && lost_at.elapsed()
                            >= Duration::from_secs(self.config.carrier_lost_grace_secs)
                    {
                        break;
                    }
                }
            }

            let now = Instant::now();
            if !self.pending_pings.is_empty() {
                self.pending_pings
                    .retain(|_, (started, _)| started.elapsed() < Duration::from_secs(5));
            }
            if self.carrier.is_some() {
                // Media/UDP carriers have no FIN: treat prolonged silence as a
                // lost carrier so the reconnect supervisor can resume.
                if self.config.keepalive_ms > 0 {
                    let dead_after =
                        Duration::from_millis(self.config.keepalive_ms.saturating_mul(3));
                    if self.last_rx_at.elapsed() >= dead_after {
                        if self.config.verbose {
                            eprintln!("node: carrier liveness timeout");
                        }
                        self.on_carrier_lost();
                    }
                }
            }

            if self.carrier.is_some() {
                if self.config.rekey_secs > 0
                    && self.last_rekey_at.elapsed() >= Duration::from_secs(self.config.rekey_secs)
                {
                    let frame = self.session.initiate_key_update()?;
                    self.send_frame(&frame).await?;
                    self.last_rekey_at = now;
                }
                if self.l3_fec_due(now) {
                    self.flush_l3_fec().await?;
                }
                if self.config.keepalive_ms > 0
                    && self.last_keepalive_at.elapsed()
                        >= Duration::from_millis(self.config.keepalive_ms)
                {
                    self.last_keepalive_at = now;
                    let cookie = self.keepalive_counter.to_be_bytes();
                    self.keepalive_counter = self.keepalive_counter.wrapping_add(1);
                    let frame = self.session.seal_ping(&cookie)?;
                    self.send_frame(&frame).await?;
                }
                self.pump_outgoing().await?;
            }
            let auth_due = self.auth_state.as_ref().is_some_and(|s| {
                s.pending_bytes >= 64 * 1024 || s.last_flush.elapsed() >= Duration::from_secs(2)
            });
            if auth_due && self.flush_auth_usage() {
                self.shutdown = true;
            }
            if self.shutdown {
                break;
            }
        }
        Ok(())
    }

    fn on_carrier_lost(&mut self) {
        if self.carrier.take().is_some() {
            self.pending_pings.clear();
            self.carrier_lost_at = Some(Instant::now());
            // Server-side sessions release their per-user lease as soon as the
            // carrier disappears; a resumed ATTACH re-authenticates and gets a
            // fresh lease (possibly the same tunnel IP). This keeps active
            // device counts accurate and allows immediate manual reconnects.
            if self.role == NodeRole::Server {
                self.release_auth_lease();
            }
            if let Some(tx) = &self.config.event_tx {
                let _ = tx.send(NodeEvent::CarrierLost);
            }
        }
    }

    fn l3_fec_due(&self, now: Instant) -> bool {
        if self.l3_fec_pending.is_empty() {
            return false;
        }
        let Some(fec) = self.config.l3_fec else {
            return false;
        };
        if self.l3_fec_pending.len() >= fec.data_shards.max(1) {
            return true;
        }
        self.l3_fec_first_at
            .map(|t| now.saturating_duration_since(t) >= Duration::from_millis(fec.flush_ms))
            .unwrap_or(false)
    }

    /// Seal and send the currently buffered L3 datagrams as one FEC block.
    /// A partial block becomes a smaller valid block; a single-packet block
    /// with `r >= 1` is sent with one duplicate parity shard.
    async fn flush_l3_fec(&mut self) -> Result<()> {
        if self.carrier.is_none() {
            return Ok(());
        }
        let Some(fec) = self.config.l3_fec else {
            return Ok(());
        };
        if self.l3_fec_pending.is_empty() {
            return Ok(());
        }
        let datagrams = std::mem::take(&mut self.l3_fec_pending);
        self.l3_fec_first_at = None;
        let r_eff = fec.parity_shards.min(datagrams.len().max(1)).max(1);
        let frames = self.session.seal_fec_block(&datagrams, r_eff)?;
        for frame in frames {
            self.send_frame(&frame).await?;
        }
        Ok(())
    }

    async fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        let send_result = {
            let Some(carrier) = self.carrier.as_mut() else {
                // Offline: drop datagrams/control frames; reliable streams
                // retransmit after the carrier is replaced.
                return Ok(());
            };
            tokio::time::timeout(SEND_TIMEOUT, carrier.send(KIND_FRAME, frame)).await
        };
        match send_result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                if self.config.verbose {
                    eprintln!("node: carrier send failed: {e}");
                }
                self.on_carrier_lost();
                Ok(())
            }
            Err(_) => {
                if self.config.verbose {
                    eprintln!("node: carrier send timed out");
                }
                self.on_carrier_lost();
                Ok(())
            }
        }
    }

    async fn send_control(&mut self, msg: CtrlMsg) -> Result<()> {
        let payload = encode_ctrl(&msg);
        let frame = self.session.seal_control(&payload)?;
        self.send_frame(&frame).await
    }

    fn alloc_sid(&mut self) -> u32 {
        loop {
            let sid = self.next_sid;
            self.next_sid = self.next_sid.wrapping_add(1);
            if self.next_sid == 0 {
                self.next_sid = 1;
            }
            if !self.streams.contains_key(&sid) && !self.bench.contains_key(&sid) {
                return sid;
            }
        }
    }

    async fn handle_cmd(&mut self, cmd: NodeCmd) -> Result<()> {
        match cmd {
            NodeCmd::OpenTcp { target, reply } => {
                let sid = self.alloc_sid();
                let (events_tx, events_rx) = mpsc::unbounded_channel();
                let mut state = StreamState::new(sid, events_tx);
                state.pending_open = Some(reply);
                state.pending_events = Some(events_rx);
                self.streams.insert(sid, state);
                self.send_control(CtrlMsg::OpenTcp {
                    stream_id: sid,
                    target,
                })
                .await?;
            }
            NodeCmd::SendData { sid, data } => {
                if let Some(state) = self.streams.get_mut(&sid) {
                    state.sender.push(&data);
                }
            }
            NodeCmd::LocalEof { sid } => {
                if let Some(state) = self.streams.get_mut(&sid) {
                    state.local_eof_requested = true;
                }
                // The actual CTRL CLOSE is sent by `pump_outgoing` once all
                // queued stream bytes have been transmitted and acknowledged.
            }
            NodeCmd::SendIp(packet) => {
                if self.config.authenticator.is_some() && self.auth_state.is_none() {
                    return Ok(());
                }
                if self.config.l3_enabled && self.auth_state.is_some() {
                    self.note_usage(packet.len());
                }
                if self.config.verbose {
                    eprintln!(
                        "node: SendIp {} bytes (l3_enabled={}, carrier={})",
                        packet.len(),
                        self.config.l3_enabled,
                        self.carrier.is_some()
                    );
                }
                if self.config.l3_enabled {
                    if self.carrier.is_none() {
                        if self.l3_offline_queue.len() < MAX_L3_OFFLINE_QUEUE {
                            self.l3_offline_queue.push(packet);
                        }
                    } else {
                        self.queue_or_send_l3(packet).await?;
                    }
                }
            }
            NodeCmd::DropCarrier => {
                self.on_carrier_lost();
            }
            NodeCmd::Shutdown => {
                if self.role == NodeRole::Client && self.carrier.is_some() {
                    let _ = self.send_control(CtrlMsg::Logout).await;
                }
                self.shutdown = true;
            }
            NodeCmd::Ping { reply } => {
                if self.carrier.is_none() {
                    drop(reply);
                    return Ok(());
                }
                let cookie = self.keepalive_counter;
                self.keepalive_counter = self.keepalive_counter.wrapping_add(1);
                let frame = self.session.seal_ping(&cookie.to_be_bytes())?;
                let started = Instant::now();
                self.pending_pings.insert(cookie, (started, reply));
                self.send_frame(&frame).await?;
                if self.carrier.is_none() {
                    self.pending_pings.clear();
                }
            }
            NodeCmd::ReplaceTransport { carrier, session } => {
                self.carrier = Some(carrier);
                self.session = *session;
                self.carrier_lost_at = None;
                self.last_rx_at = Instant::now();
                self.last_keepalive_at = Instant::now();
                self.last_rekey_at = Instant::now();
                if let Some(tx) = &self.config.event_tx {
                    let _ = tx.send(NodeEvent::CarrierRestored);
                }
                let queued = std::mem::take(&mut self.l3_offline_queue);
                for packet in queued {
                    self.queue_or_send_l3(packet).await?;
                }
            }
        }
        Ok(())
    }

    async fn queue_or_send_l3(&mut self, packet: Vec<u8>) -> Result<()> {
        if let Some(fec) = self.config.l3_fec {
            if self.l3_fec_first_at.is_none() {
                self.l3_fec_first_at = Some(Instant::now());
            }
            self.l3_fec_pending.push((L3_FLOW_ID, packet));
            if self.l3_fec_pending.len() >= fec.data_shards.max(1) {
                self.flush_l3_fec().await?;
            }
        } else {
            if self.config.verbose {
                eprintln!("node: l3 tx {} bytes", packet.len());
            }
            let frame = self.session.seal_datagram(L3_FLOW_ID, &packet)?;
            self.send_frame(&frame).await?;
        }
        Ok(())
    }

    async fn handle_frame(&mut self, frame_bytes: &[u8]) -> Result<()> {
        let events = match self.session.open_frame(frame_bytes) {
            Ok(events) => events,
            Err(atp_core::Error::Replay) => return Ok(()),
            Err(e) => {
                if self.config.verbose {
                    eprintln!("node: dropped frame: {e}");
                }
                return Ok(());
            }
        };

        for event in events {
            match event {
                Inbound::Ping(cookie) => {
                    let frame = self.session.seal_pong(&cookie)?;
                    self.send_frame(&frame).await?;
                }
                Inbound::Datagram { flow_id, payload } => {
                    if self.config.authenticator.is_some() && self.auth_state.is_none() {
                        let fail = AuthFail {
                            reason: "authentication required".to_string(),
                        };
                        let frame = self.session.seal_auth_fail(&fail.encode())?;
                        let _ = self.send_frame(&frame).await;
                        self.shutdown = true;
                        return Ok(());
                    }
                    if self.config.l3_enabled && flow_id == L3_FLOW_ID {
                        self.note_usage(payload.len());
                        if self.config.verbose {
                            eprintln!("node: l3 rx flow={flow_id} len={}", payload.len());
                        }
                        if let Some(tx) = &self.config.l3_out {
                            let _ = tx.send(payload);
                        }
                    } else if self.config.echo_datagrams {
                        let frame = self.session.seal_datagram(flow_id, &payload)?;
                        self.send_frame(&frame).await?;
                    }
                }
                Inbound::Pong(cookie) => {
                    if cookie.len() == 8 {
                        let key = u64::from_be_bytes(cookie.as_slice().try_into().unwrap());
                        if let Some((started, reply)) = self.pending_pings.remove(&key) {
                            let _ = reply.send(started.elapsed().as_secs_f64() * 1000.0);
                        }
                    }
                }
                Inbound::Ack(payload) => self.handle_ack(&payload).await?,
                Inbound::Stream(payload) => self.handle_stream(&payload).await?,
                Inbound::Control(payload) => {
                    if self.config.authenticator.is_some() && self.auth_state.is_none() {
                        let fail = AuthFail {
                            reason: "authentication required".to_string(),
                        };
                        let frame = self.session.seal_auth_fail(&fail.encode())?;
                        let _ = self.send_frame(&frame).await;
                        self.shutdown = true;
                        return Ok(());
                    }
                    self.handle_control(&payload).await?;
                }
                Inbound::Auth(payload) => self.handle_auth(&payload).await?,
                Inbound::AuthOk(_) | Inbound::AuthFail(_) => {}
            }
        }
        Ok(())
    }

    async fn handle_ack(&mut self, payload: &[u8]) -> Result<()> {
        let ack = match decode_ack_payload(payload) {
            Ok(ack) => ack,
            Err(_) => return Ok(()),
        };
        let now = Instant::now();
        let fast = match self.streams.get_mut(&ack.stream_id) {
            Some(state) => state
                .sender
                .on_ack(ack.cum_ack, &ack.sacks, ack.window, now),
            None => Vec::new(),
        };
        for chunk in fast {
            let frame = self
                .session
                .seal_stream(ack.stream_id, chunk.offset, &chunk.data)?;
            self.send_frame(&frame).await?;
        }
        Ok(())
    }

    async fn handle_stream(&mut self, payload: &[u8]) -> Result<()> {
        let (sid, offset, data) = match decode_stream_payload(payload) {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };

        let ack_payload = if let Some(state) = self.streams.get_mut(&sid) {
            let delivered = state.receiver.ingest(offset, data);
            let ack = state.receiver.ack_payload();
            if !delivered.is_empty() {
                let _ = state.events.send(StreamEvent::Data(delivered));
            }
            ack
        } else if self.role == NodeRole::Server
            && self.config.bench_fallback
            && sid == BENCH_STREAM_ID
        {
            let entry = self
                .bench
                .entry(sid)
                .or_insert_with(|| BenchUpload::new(sid));
            let delivered = entry.receiver.ingest(offset, data);
            let ack = entry.receiver.ack_payload();
            entry.tracker.note(&delivered);
            if let Some(total) = entry.tracker.complete() {
                if !entry.tracker.reported {
                    entry.tracker.reported = true;
                    entry.tracker.report(total);
                }
            }
            ack
        } else {
            // Unknown/closed stream: acknowledge and discard so the peer's
            // StreamSender can drain instead of retransmitting forever.
            encode_ack_payload(sid, offset.saturating_add(data.len() as u64), u32::MAX, &[])
        };

        let frame = self.session.seal_ack(&ack_payload)?;
        self.send_frame(&frame).await?;
        Ok(())
    }

    async fn handle_control(&mut self, payload: &[u8]) -> Result<()> {
        let msg = match decode_ctrl(payload) {
            Ok(msg) => msg,
            Err(_) => return Ok(()),
        };
        match msg {
            CtrlMsg::OpenTcp { stream_id, target } => match self.role {
                NodeRole::Client => {
                    self.send_control(CtrlMsg::OpenErr {
                        stream_id,
                        rep: SOCKS5_REP_COMMAND_NOT_SUPPORTED,
                    })
                    .await?;
                }
                NodeRole::Server => {
                    if self.streams.contains_key(&stream_id) {
                        self.send_control(CtrlMsg::OpenErr {
                            stream_id,
                            rep: SOCKS5_REP_GENERAL_FAILURE,
                        })
                        .await?;
                        return Ok(());
                    }
                    let dialed = tokio::time::timeout(DIAL_TIMEOUT, target.dial()).await;
                    match dialed {
                        Ok(Ok(tcp_stream)) => {
                            let _ = tcp_stream.set_nodelay(true);
                            let (events_tx, events_rx) = mpsc::unbounded_channel();
                            let state = StreamState::new(stream_id, events_tx);
                            self.streams.insert(stream_id, state);
                            self.send_control(CtrlMsg::OpenOk { stream_id }).await?;
                            if self.config.verbose {
                                eprintln!("node: opened sid={stream_id} -> {target:?}");
                            }
                            let handle = NodeHandle {
                                cmd_tx: self.cmd_tx.clone(),
                            };
                            tokio::spawn(bridge_tcp_stream(
                                tcp_stream, stream_id, handle, events_rx,
                            ));
                        }
                        _ => {
                            if self.config.verbose {
                                eprintln!("node: dial failed sid={stream_id} -> {target:?}");
                            }
                            self.send_control(CtrlMsg::OpenErr {
                                stream_id,
                                rep: SOCKS5_REP_CONNECTION_REFUSED,
                            })
                            .await?;
                        }
                    }
                }
            },
            CtrlMsg::OpenOk { stream_id } => {
                if let Some(state) = self.streams.get_mut(&stream_id) {
                    if let (Some(reply), Some(events)) =
                        (state.pending_open.take(), state.pending_events.take())
                    {
                        let _ = reply.send(Ok((stream_id, events)));
                    }
                }
            }
            CtrlMsg::OpenErr { stream_id, rep } => {
                if let Some(mut state) = self.streams.remove(&stream_id) {
                    if let Some(reply) = state.pending_open.take() {
                        let _ = reply.send(Err(rep));
                    }
                }
            }
            CtrlMsg::Close { stream_id } => {
                if let Some(mut state) = self.streams.remove(&stream_id) {
                    if self.config.verbose {
                        eprintln!("node: remote closed sid={stream_id}");
                    }
                    let _ = state.events.send(StreamEvent::RemoteEof);
                    if let Some(reply) = state.pending_open.take() {
                        let _ = reply.send(Err(SOCKS5_REP_GENERAL_FAILURE));
                    }
                }
            }
            CtrlMsg::Logout => {
                if self.role == NodeRole::Server {
                    self.release_auth_lease();
                    self.shutdown = true;
                }
            }
            CtrlMsg::DeviceInfo { name } => {
                if self.role == NodeRole::Server {
                    if let (Some(authenticator), Some(state)) =
                        (self.config.authenticator.clone(), self.auth_state.as_ref())
                    {
                        authenticator.set_device(&state.lease_id, &name);
                    }
                }
            }
        }
        Ok(())
    }

    async fn pump_outgoing(&mut self) -> Result<()> {
        if self.carrier.is_none() {
            return Ok(());
        }
        let now = Instant::now();
        let sids: Vec<u32> = self.streams.keys().copied().collect();
        let mut to_close: Vec<u32> = Vec::new();
        for &sid in &sids {
            let chunks = match self.streams.get_mut(&sid) {
                Some(state) => state.sender.poll(now),
                None => continue,
            };
            for chunk in chunks {
                let frame = self.session.seal_stream(sid, chunk.offset, &chunk.data)?;
                self.send_frame(&frame).await?;
            }
            if let Some(state) = self.streams.get(&sid) {
                if state.local_eof_requested && !state.close_sent && state.sender.is_drained() {
                    to_close.push(sid);
                }
            }
        }
        // Deferred half-close: only after every byte of this direction has
        // been transmitted and acknowledged do we tell the peer there is no
        // more data. This prevents truncating a response that is still being
        // drained from the sender's queue.
        for sid in to_close {
            self.send_control(CtrlMsg::Close { stream_id: sid }).await?;
            if let Some(state) = self.streams.get_mut(&sid) {
                state.close_sent = true;
            }
        }
        self.streams
            .retain(|_, state| !(state.close_sent && state.sender.is_drained()));
        Ok(())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.release_auth_lease();
    }
}

/// Bridge a local TCP socket to a tunnel stream. Runs until either side closes.
pub async fn bridge_tcp_stream(
    stream: TcpStream,
    sid: u32,
    node: NodeHandle,
    mut events: mpsc::UnboundedReceiver<StreamEvent>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            res = reader.read(&mut buf) => match res {
                Ok(0) => {
                    let _ = node.local_eof(sid).await;
                    break;
                }
                Ok(n) => {
                    if node.send_data(sid, buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = node.local_eof(sid).await;
                    break;
                }
            },
            event = events.recv() => match event {
                Some(StreamEvent::Data(data)) => {
                    if writer.write_all(&data).await.is_err() {
                        let _ = node.local_eof(sid).await;
                        break;
                    }
                }
                Some(StreamEvent::RemoteEof) | None => {
                    let _ = writer.shutdown().await;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use atp_carriers::{unwrap, wrap};
    use atp_core::crypto::{IdentityKey, IdentityVerifier};
    use atp_core::osh::{OshClient, OshEstablished, OshServer};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::time::timeout;

    struct ChanCarrier {
        tx: mpsc::UnboundedSender<Vec<u8>>,
        rx: mpsc::UnboundedReceiver<Vec<u8>>,
        /// If set, drops this many outbound frames (simulated packet loss).
        drop_remaining: Option<Arc<AtomicUsize>>,
    }

    #[async_trait]
    impl Carrier for ChanCarrier {
        async fn send(&mut self, kind: u8, payload: &[u8]) -> std::io::Result<()> {
            if let Some(counter) = &self.drop_remaining {
                let current = counter.load(Ordering::SeqCst);
                if current > 0 {
                    counter.store(current - 1, Ordering::SeqCst);
                    return Ok(());
                }
            }
            let _ = self.tx.send(wrap(kind, payload));
            Ok(())
        }

        async fn recv(&mut self) -> std::io::Result<Option<(u8, Vec<u8>)>> {
            match self.rx.recv().await {
                Some(buf) => {
                    let (kind, payload) = unwrap(&buf)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    Ok(Some((kind, payload.to_vec())))
                }
                None => Ok(None),
            }
        }
    }

    fn fake_ipv4(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..].copy_from_slice(payload);
        p
    }

    #[tokio::test]
    async fn l3_datagrams_flow_between_client_and_server_nodes() {
        let identity = IdentityKey::generate();
        let verifier = IdentityVerifier::from_bytes(&identity.public_bytes()).unwrap();
        let mut osh_server = OshServer::new(identity);
        let osh_client = OshClient::start();
        let (resp, server_est) = osh_server.respond(osh_client.init_bytes(), b"").unwrap();
        let client_est = osh_client.finish(&resp, &verifier, b"").unwrap();

        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();

        let (client_l3_tx, mut client_l3_rx) = mpsc::unbounded_channel();
        let (server_l3_tx, mut server_l3_rx) = mpsc::unbounded_channel();

        let client_carrier = ChanCarrier {
            tx: c2s_tx,
            rx: s2c_rx,
            drop_remaining: None,
        };
        let server_carrier = ChanCarrier {
            tx: s2c_tx,
            rx: c2s_rx,
            drop_remaining: None,
        };
        let (client_node, client_task) = Node::spawn(
            Box::new(client_carrier),
            Session::from_established(&client_est),
            NodeRole::Client,
            NodeConfig::client_l3(false, client_l3_tx),
        );
        let (server_node, server_task) = Node::spawn(
            Box::new(server_carrier),
            Session::from_established(&server_est),
            NodeRole::Server,
            NodeConfig::server_l3(false, server_l3_tx),
        );

        // Client TUN -> server exit TUN.
        let up = fake_ipv4([10, 7, 0, 2], [93, 184, 216, 34], b"dns query");
        client_node.send_ip(up.clone()).await.unwrap();
        let got = timeout(Duration::from_secs(2), server_l3_rx.recv())
            .await
            .expect("server l3 timeout")
            .expect("server l3 channel closed");
        assert_eq!(got, up);

        // Server exit TUN -> client TUN.
        let down = fake_ipv4([93, 184, 216, 34], [10, 7, 0, 2], b"dns reply");
        server_node.send_ip(down.clone()).await.unwrap();
        let got = timeout(Duration::from_secs(2), client_l3_rx.recv())
            .await
            .expect("client l3 timeout")
            .expect("client l3 channel closed");
        assert_eq!(got, down);

        client_task.abort();
        server_task.abort();
    }

    type TestNodes = (
        NodeHandle,
        NodeHandle,
        JoinHandle<()>,
        JoinHandle<()>,
        mpsc::UnboundedReceiver<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    );

    fn test_handshake() -> TestNodes {
        test_handshake_with_drop(1)
    }

    fn test_handshake_with_drop(drop_frames: usize) -> TestNodes {
        let identity = IdentityKey::generate();
        let verifier = IdentityVerifier::from_bytes(&identity.public_bytes()).unwrap();
        let mut osh_server = OshServer::new(identity);
        let osh_client = OshClient::start();
        let (resp, server_est) = osh_server.respond(osh_client.init_bytes(), b"").unwrap();
        let client_est = osh_client.finish(&resp, &verifier, b"").unwrap();

        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let (client_l3_tx, client_l3_rx) = mpsc::unbounded_channel();
        let (server_l3_tx, server_l3_rx) = mpsc::unbounded_channel();
        let drop = Arc::new(AtomicUsize::new(drop_frames));

        let client_carrier = ChanCarrier {
            tx: c2s_tx,
            rx: s2c_rx,
            drop_remaining: Some(drop),
        };
        let server_carrier = ChanCarrier {
            tx: s2c_tx,
            rx: c2s_rx,
            drop_remaining: None,
        };
        let (client_node, client_task) = Node::spawn(
            Box::new(client_carrier),
            Session::from_established(&client_est),
            NodeRole::Client,
            NodeConfig::client_l3(false, client_l3_tx)
                .with_l3_fec(Some(L3FecConfig::new(3, 1, 2)))
                .with_keepalive_ms(10),
        );
        let (server_node, server_task) = Node::spawn(
            Box::new(server_carrier),
            Session::from_established(&server_est),
            NodeRole::Server,
            NodeConfig::server_l3(false, server_l3_tx),
        );
        (
            client_node,
            server_node,
            client_task,
            server_task,
            client_l3_rx,
            server_l3_rx,
        )
    }

    #[tokio::test]
    async fn l3_fec_recovers_lost_datagram_and_flushes_partial_blocks() {
        let (client_node, _server_node, client_task, server_task, _client_rx, mut server_rx) =
            test_handshake();

        // First outbound frame is dropped by the simulated lossy link: it is
        // FEC_DATA shard 0 of the first block of 3. The parity shard must
        // reconstruct it.
        let p0 = fake_ipv4([10, 7, 0, 2], [1, 1, 1, 1], b"packet-0");
        let p1 = fake_ipv4([10, 7, 0, 2], [1, 1, 1, 1], b"packet-1");
        let p2 = fake_ipv4([10, 7, 0, 2], [1, 1, 1, 1], b"packet-2");
        for p in [&p0, &p1, &p2] {
            client_node.send_ip(p.clone()).await.unwrap();
        }

        let mut received: Vec<Vec<u8>> = Vec::new();
        for _ in 0..3 {
            let pkt = timeout(Duration::from_secs(2), server_rx.recv())
                .await
                .expect("fec recovery timeout")
                .expect("server l3 channel closed");
            received.push(pkt);
        }
        received.sort();
        let mut expected = vec![p0, p1, p2];
        expected.sort();
        assert_eq!(received, expected);

        // Partial block (1 packet with K=3) is flushed by the timer.
        let single = fake_ipv4([10, 7, 0, 2], [8, 8, 8, 8], b"partial");
        client_node.send_ip(single.clone()).await.unwrap();
        let got = timeout(Duration::from_millis(500), server_rx.recv())
            .await
            .expect("partial FEC flush timeout")
            .expect("server l3 channel closed");
        assert_eq!(got, single);

        client_task.abort();
        server_task.abort();
    }

    fn make_established() -> (OshEstablished, OshEstablished) {
        let identity = IdentityKey::generate();
        let verifier = IdentityVerifier::from_bytes(&identity.public_bytes()).unwrap();
        let mut osh_server = OshServer::new(identity);
        let osh_client = OshClient::start();
        let (resp, server_est) = osh_server.respond(osh_client.init_bytes(), b"").unwrap();
        let client_est = osh_client.finish(&resp, &verifier, b"").unwrap();
        (client_est, server_est)
    }

    fn dead_carrier() -> (ChanCarrier, mpsc::UnboundedReceiver<Vec<u8>>) {
        // rx side is closed (recv -> None immediately), tx sink is kept alive.
        let (tx, rx_keep) = mpsc::unbounded_channel();
        let (closed_tx, closed_rx) = mpsc::unbounded_channel();
        drop(closed_tx);
        (
            ChanCarrier {
                tx,
                rx: closed_rx,
                drop_remaining: None,
            },
            rx_keep,
        )
    }

    #[tokio::test]
    async fn replace_transport_restores_connectivity_and_flushes_offline_l3() {
        let (client_est1, server_est1) = make_established();
        let (client_est2, server_est2) = make_established();

        let (client_l3_tx, mut client_l3_rx) = mpsc::unbounded_channel();
        let (server_l3_tx, mut server_l3_rx) = mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

        let (client_dead, _keep_c) = dead_carrier();
        let (server_dead, _keep_s) = dead_carrier();

        let (client_node, client_task) = Node::spawn(
            Box::new(client_dead),
            Session::from_established(&client_est1),
            NodeRole::Client,
            NodeConfig::client_l3(false, client_l3_tx)
                .with_keepalive_ms(0)
                .with_rekey_secs(0)
                .with_event_tx(ev_tx),
        );
        let (server_node, server_task) = Node::spawn(
            Box::new(server_dead),
            Session::from_established(&server_est1),
            NodeRole::Server,
            NodeConfig::server_l3(false, server_l3_tx)
                .with_keepalive_ms(0)
                .with_rekey_secs(0),
        );

        // The node detects carrier loss and emits an event.
        let ev = timeout(Duration::from_secs(2), ev_rx.recv())
            .await
            .expect("carrier-lost event timeout")
            .expect("event channel closed");
        assert_eq!(ev, NodeEvent::CarrierLost);

        // While offline, L3 packets are queued (bounded) instead of lost.
        let offline = fake_ipv4([10, 7, 0, 2], [1, 1, 1, 1], b"queued offline");
        client_node.send_ip(offline.clone()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(server_l3_rx.try_recv().is_err());

        // Install fresh carriers + resumed sessions (simulating ticket resume).
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let live_client = ChanCarrier {
            tx: c2s_tx,
            rx: s2c_rx,
            drop_remaining: None,
        };
        let live_server = ChanCarrier {
            tx: s2c_tx,
            rx: c2s_rx,
            drop_remaining: None,
        };
        assert!(client_node
            .replace_transport(
                Box::new(live_client),
                Session::from_established(&client_est2),
            )
            .await
            .is_ok());
        assert!(server_node
            .replace_transport(
                Box::new(live_server),
                Session::from_established(&server_est2),
            )
            .await
            .is_ok());

        let got = timeout(Duration::from_secs(2), server_l3_rx.recv())
            .await
            .expect("queued offline packet timeout")
            .expect("server l3 closed");
        assert_eq!(got, offline);

        // Fresh traffic in the reverse direction works on the new transport.
        let down = fake_ipv4([1, 1, 1, 1], [10, 7, 0, 2], b"after attach");
        server_node.send_ip(down.clone()).await.unwrap();
        let got = timeout(Duration::from_secs(2), client_l3_rx.recv())
            .await
            .expect("downlink timeout")
            .expect("client l3 closed");
        assert_eq!(got, down);

        client_task.abort();
        server_task.abort();
    }

    async fn collect_stream_bytes(
        events: &mut mpsc::UnboundedReceiver<StreamEvent>,
        want: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while out.len() < want {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "timed out waiting for {want} bytes");
            match timeout(remaining, events.recv()).await {
                Ok(Some(StreamEvent::Data(data))) => out.extend_from_slice(&data),
                Ok(Some(StreamEvent::RemoteEof)) => break,
                Ok(None) => break,
                Err(_) => panic!("stream event timeout"),
            }
        }
        out
    }

    #[tokio::test]
    async fn proxy_stream_survives_transport_replacement() {
        // Local TCP echo target for the server-side proxy bridge.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.into_split();
                    let mut buf = [0u8; 1024];
                    loop {
                        match reader.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if writer.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let (client_est1, server_est1) = make_established();
        let (client_est2, server_est2) = make_established();
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();

        let (client_node, client_task) = Node::spawn(
            Box::new(ChanCarrier {
                tx: c2s_tx,
                rx: s2c_rx,
                drop_remaining: None,
            }),
            Session::from_established(&client_est1),
            NodeRole::Client,
            NodeConfig::client(false)
                .with_keepalive_ms(0)
                .with_rekey_secs(0),
        );
        let (server_node, server_task) = Node::spawn(
            Box::new(ChanCarrier {
                tx: s2c_tx,
                rx: c2s_rx,
                drop_remaining: None,
            }),
            Session::from_established(&server_est1),
            NodeRole::Server,
            NodeConfig::server(false)
                .with_keepalive_ms(0)
                .with_rekey_secs(0),
        );

        let (sid, mut events) = timeout(
            Duration::from_secs(3),
            client_node.open_tcp(TargetAddr::Ip(echo_addr)),
        )
        .await
        .expect("open_tcp timeout")
        .expect("open_tcp failed");
        client_node
            .send_data(sid, b"before".to_vec())
            .await
            .unwrap();
        assert_eq!(collect_stream_bytes(&mut events, 6).await, b"before");

        // Swap both ends to fresh carriers + resumed sessions, as the
        // reconnect supervisor does after a carrier failure.
        let (c2s_tx2, c2s_rx2) = mpsc::unbounded_channel();
        let (s2c_tx2, s2c_rx2) = mpsc::unbounded_channel();
        assert!(client_node
            .replace_transport(
                Box::new(ChanCarrier {
                    tx: c2s_tx2,
                    rx: s2c_rx2,
                    drop_remaining: None,
                }),
                Session::from_established(&client_est2),
            )
            .await
            .is_ok());
        assert!(server_node
            .replace_transport(
                Box::new(ChanCarrier {
                    tx: s2c_tx2,
                    rx: c2s_rx2,
                    drop_remaining: None,
                }),
                Session::from_established(&server_est2),
            )
            .await
            .is_ok());

        // The same stream id keeps working across the transport migration.
        let payload = b"after-migration";
        client_node.send_data(sid, payload.to_vec()).await.unwrap();
        assert_eq!(
            collect_stream_bytes(&mut events, payload.len()).await,
            payload
        );

        client_task.abort();
        server_task.abort();
        echo_task.abort();
    }

    struct StallCarrier;

    #[async_trait]
    impl Carrier for StallCarrier {
        async fn send(&mut self, _kind: u8, _payload: &[u8]) -> std::io::Result<()> {
            std::future::pending::<()>().await;
            Ok(())
        }

        async fn recv(&mut self) -> std::io::Result<Option<(u8, Vec<u8>)>> {
            std::future::pending::<()>().await;
            Ok(None)
        }

        fn try_recv(&mut self) -> std::io::Result<Option<(u8, Vec<u8>)>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn stalled_carrier_send_times_out_and_reports_carrier_lost() {
        let (client_est, _server_est) = make_established();
        let (l3_tx, _l3_rx) = mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let (node, task) = Node::spawn(
            Box::new(StallCarrier),
            Session::from_established(&client_est),
            NodeRole::Client,
            NodeConfig::client_l3(false, l3_tx)
                .with_l3_fec(None)
                .with_keepalive_ms(0)
                .with_event_tx(ev_tx),
        );
        node.send_ip(fake_ipv4([10, 7, 0, 2], [1, 1, 1, 1], b"probe"))
            .await
            .unwrap();
        let event = timeout(Duration::from_secs(5), ev_rx.recv())
            .await
            .expect("carrier lost event timeout")
            .expect("event channel closed");
        assert_eq!(event, NodeEvent::CarrierLost);
        task.abort();
    }

    #[tokio::test]
    async fn node_ping_reports_encrypted_rtt() {
        let (client_node, _server_node, client_task, server_task, _a, _b) =
            test_handshake_with_drop(0);
        let rtt = timeout(Duration::from_secs(2), client_node.ping())
            .await
            .expect("ping timeout")
            .expect("ping failed");
        assert!((0.0..1000.0).contains(&rtt), "unexpected rtt {rtt}");
        client_task.abort();
        server_task.abort();
    }

    #[test]
    fn parse_l3_fec_specs() {
        assert_eq!(parse_l3_fec("none").unwrap(), None);
        assert_eq!(parse_l3_fec("off").unwrap(), None);
        assert_eq!(
            parse_l3_fec("4+1").unwrap(),
            Some(L3FecConfig::new(4, 1, 2))
        );
        assert_eq!(
            parse_l3_fec("6+2@5").unwrap(),
            Some(L3FecConfig::new(6, 2, 5))
        );
        assert!(parse_l3_fec("0+1").is_err());
        assert!(parse_l3_fec("4").is_err());
        assert!(parse_l3_fec("4+9").is_err());
        assert!(parse_l3_fec("4+1@0").is_err());
    }
}
