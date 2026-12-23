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

use anyhow::{anyhow, Result};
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

use crate::proxy_proto::{
    decode_ctrl, encode_ctrl, CtrlMsg, TargetAddr, SOCKS5_REP_COMMAND_NOT_SUPPORTED,
    SOCKS5_REP_CONNECTION_REFUSED, SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_HOST_UNREACHABLE,
};

const TICK_MS: u64 = 5;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const BENCH_STREAM_ID: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug)]
pub struct NodeConfig {
    /// Echo received datagrams back (server-side `atp echo`).
    pub echo_datagrams: bool,
    /// Accept length-prefixed reliable uploads on stream 1 (server-side `atp bench`).
    pub bench_fallback: bool,
    pub verbose: bool,
}

impl NodeConfig {
    pub fn client(verbose: bool) -> Self {
        Self {
            echo_datagrams: false,
            bench_fallback: false,
            verbose,
        }
    }

    pub fn server(verbose: bool) -> Self {
        Self {
            echo_datagrams: true,
            bench_fallback: true,
            verbose,
        }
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
}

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

/// The node task. Created via [`Node::spawn`].
pub struct Node {
    carrier: Box<dyn Carrier>,
    session: Session,
    role: NodeRole,
    config: NodeConfig,
    cmd_tx: mpsc::Sender<NodeCmd>,
    cmd_rx: mpsc::Receiver<NodeCmd>,
    streams: HashMap<u32, StreamState>,
    bench: HashMap<u32, BenchUpload>,
    next_sid: u32,
}

impl Node {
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
            carrier,
            session,
            role,
            config,
            cmd_tx,
            cmd_rx,
            streams: HashMap::new(),
            bench: HashMap::new(),
            next_sid: 1,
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
            let step = tokio::select! {
                r = self.carrier.recv() => Step::Inbound(r),
                c = self.cmd_rx.recv() => Step::Cmd(c),
                _ = ticker.tick() => Step::Tick,
            };

            match step {
                Step::Inbound(Ok(Some((kind, payload)))) => {
                    if kind == KIND_FRAME {
                        self.handle_frame(&payload).await?;
                    }
                }
                Step::Inbound(Ok(None)) => break,
                Step::Inbound(Err(e)) => return Err(anyhow!("carrier recv failed: {e}")),
                Step::Cmd(Some(cmd)) => self.handle_cmd(cmd).await?,
                Step::Cmd(None) => break,
                Step::Tick => {}
            }

            self.pump_outgoing().await?;
        }
        Ok(())
    }

    async fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        self.carrier
            .send(KIND_FRAME, frame)
            .await
            .map_err(|e| anyhow!("carrier send failed: {e}"))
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
                    if self.config.echo_datagrams {
                        let frame = self.session.seal_datagram(flow_id, &payload)?;
                        self.send_frame(&frame).await?;
                    }
                }
                Inbound::Pong(_) => {}
                Inbound::Ack(payload) => self.handle_ack(&payload).await?,
                Inbound::Stream(payload) => self.handle_stream(&payload).await?,
                Inbound::Control(payload) => self.handle_control(&payload).await?,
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
            Some(state) => state.sender.on_ack(ack.cum_ack, &ack.sacks, now),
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
            encode_ack_payload(sid, offset.saturating_add(data.len() as u64), &[])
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
        }
        Ok(())
    }

    async fn pump_outgoing(&mut self) -> Result<()> {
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
