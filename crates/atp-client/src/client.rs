//! Client-side commands for Allotrope: TCP/UDP carrier selection, OSH
//! handshake, ping/echo/bench and the SOCKS5 proxy listener.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use atp_carriers::{
    connect_tls_ws, Carrier, TlsClientOptions, UdpCarrier, DEFAULT_WS_PATH, KIND_FRAME,
    KIND_OSH_INIT, KIND_OSH_RESP, KIND_OSH_RESUME, KIND_OSH_RESUME_ACK, KIND_OSH_RESUME_FAIL,
};
use atp_core::crypto::IdentityVerifier;
use atp_core::osh::{OshClient, OshEstablished, OshResumeClient};
use atp_core::session::{Inbound, Session};
use atp_core::stream::{decode_ack_payload, StreamSender};
use serde::Serialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use atp_node::auth::{AuthFail, AuthOk, AuthRequest};
use atp_node::node::{
    bridge_tcp_stream, L3FecConfig, Node, NodeConfig, NodeEvent, NodeHandle, NodeRole,
};
use atp_node::proxy_proto;
use atp_node::proxy_proto::{encode_ctrl, CtrlMsg};
use atp_node::tun::TunDevice;
pub use atp_profile::CarrierArgs;
use atp_profile::{Profile, ServerProfile};

use crate::status::ClientStatus;

fn host_from_server(input: &str) -> String {
    if let Some(rest) = input.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_string();
        }
    }
    match input.rsplit_once(':') {
        Some((host, _)) if !host.is_empty() => host.to_string(),
        _ => input.to_string(),
    }
}

async fn make_carrier(
    opts: &CarrierArgs,
    server_input: &str,
    server_addr: SocketAddr,
) -> Result<(Box<dyn Carrier>, String)> {
    match opts.carrier.to_ascii_lowercase().as_str() {
        "udp" => {
            let carrier = UdpCarrier::connect(server_addr)
                .await
                .with_context(|| format!("cannot connect UDP carrier to {server_addr}"))?;
            Ok((
                Box::new(carrier),
                "plain-udp (M1 PoC, not stealthy)".to_string(),
            ))
        }
        "tls" => {
            let sni = opts
                .sni
                .clone()
                .unwrap_or_else(|| host_from_server(server_input));
            let ws_path = if opts.ws_path.is_empty() {
                DEFAULT_WS_PATH.to_string()
            } else {
                opts.ws_path.clone()
            };
            let mut tls_opts = TlsClientOptions::new(server_addr, &sni);
            tls_opts.ws_path = ws_path.clone();
            tls_opts.ca_pem = opts.tls_ca.clone();
            tls_opts.timeout = Duration::from_secs(10);
            let carrier = connect_tls_ws(tls_opts)
                .await
                .with_context(|| format!("TLS/WS connect to {server_addr} (SNI {sni}) failed"))?;
            Ok((
                Box::new(carrier),
                format!("tls-ws (TLS 1.3 + WebSocket, SNI {sni}, path {ws_path})"),
            ))
        }
        "media" => {
            let shaping =
                atp_carriers::MediaShaping::parse(&opts.media_profile).ok_or_else(|| {
                    anyhow!(
                        "invalid --media-profile {:?}; expected `plain`, `voice` or `video`",
                        opts.media_profile
                    )
                })?;
            let carrier = atp_carriers::connect_media_with_shaping(server_addr, shaping)
                .await
                .with_context(|| format!("DTLS/SRTP connect to {server_addr} failed"))?;
            let label = format!(
                "dtls-srtp (DTLS 1.2 + {}, UDP media, shaping {})",
                carrier.profile_name(),
                shaping.name()
            );
            Ok((Box::new(carrier), label))
        }
        other => bail!("unknown carrier {other:?}; expected `udp`, `tls` or `media`"),
    }
}

/// Per-key user credentials sent encrypted immediately after OSH handshake.
#[derive(Clone, Debug)]
pub struct ConnectAuth {
    pub token: String,
    /// Tunnel IP requested on reconnect (None for a fresh session).
    pub requested_ip: Option<Ipv4Addr>,
    /// Human-readable device label shown in the central panel.
    pub device: Option<String>,
}

pub struct Conn {
    carrier: Box<dyn Carrier>,
    session: Session,
    session_id: u32,
    handshake_ms: f64,
    label: String,
    ticket: Option<Vec<u8>>,
    assigned_ip: Option<Ipv4Addr>,
    peer_ip: Option<Ipv4Addr>,
}

impl Conn {
    pub fn carrier(&mut self) -> &mut dyn Carrier {
        self.carrier.as_mut()
    }
    pub fn session(&mut self) -> &mut Session {
        &mut self.session
    }
    pub fn assigned_ip(&self) -> Option<Ipv4Addr> {
        self.assigned_ip
    }
    pub fn peer_ip(&self) -> Option<Ipv4Addr> {
        self.peer_ip
    }
}

async fn authenticate_conn(
    carrier: &mut dyn Carrier,
    session: &mut Session,
    auth: &ConnectAuth,
) -> Result<(Ipv4Addr, Ipv4Addr)> {
    let req = AuthRequest {
        token: auth.token.clone(),
        requested_ip: auth.requested_ip,
    };
    let frame = session.seal_auth(&req.encode())?;
    carrier
        .send(KIND_FRAME, &frame)
        .await
        .context("failed to send AUTH")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("authentication timed out");
        }
        let recv = tokio::time::timeout(remaining, carrier.recv())
            .await
            .map_err(|_| anyhow!("authentication timed out"))?
            .context("carrier recv failed during AUTH")?;
        let Some((kind, payload)) = recv else {
            bail!("carrier closed during AUTH");
        };
        if kind != KIND_FRAME {
            continue;
        }
        let events = session
            .open_frame(&payload)
            .context("failed to decrypt AUTH reply")?;
        for event in events {
            match event {
                Inbound::AuthOk(payload) => {
                    let ok = AuthOk::decode(&payload).map_err(|e| anyhow!(e))?;
                    if let Some(device) = auth.device.as_deref().map(str::trim) {
                        if !device.is_empty() {
                            let clean: String = device.chars().take(120).collect();
                            let ctrl = encode_ctrl(&CtrlMsg::DeviceInfo { name: clean });
                            let frame = session.seal_control(&ctrl)?;
                            let _ = carrier.send(KIND_FRAME, &frame).await;
                        }
                    }
                    return Ok((ok.assigned_ip, ok.peer_ip));
                }
                Inbound::AuthFail(payload) => {
                    let fail = AuthFail::decode(&payload)
                        .map(|f| f.reason)
                        .unwrap_or_else(|_| "authentication rejected".to_string());
                    bail!("authentication failed: {fail}");
                }
                _ => {}
            }
        }
    }
}

/// Perform a full OSH handshake over `carrier`.
async fn full_osh_handshake(
    carrier: &mut dyn Carrier,
    verifier: &IdentityVerifier,
) -> Result<(OshEstablished, f64)> {
    let client = OshClient::start();
    let started = Instant::now();
    carrier
        .send(KIND_OSH_INIT, client.init_bytes())
        .await
        .context("failed to send OSH init")?;

    let response_payload = loop {
        let recv = tokio::time::timeout(Duration::from_secs(5), carrier.recv())
            .await
            .map_err(|_| anyhow!("handshake timed out (no OSH response within 5s)"))?
            .context("carrier recv failed during OSH")?;
        let Some((kind, payload)) = recv else {
            bail!("carrier closed before OSH response");
        };
        if kind == KIND_OSH_RESP {
            break payload;
        }
    };

    let established = client
        .finish(&response_payload, verifier, b"")
        .context("OSH verification/derivation failed")?;
    let handshake_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok((established, handshake_ms))
}

pub async fn connect_with_auth(
    server_input: &str,
    server_addr: SocketAddr,
    opts: &CarrierArgs,
    server_pub: [u8; 32],
    auth: Option<&ConnectAuth>,
) -> Result<Conn> {
    let verifier =
        IdentityVerifier::from_bytes(&server_pub).context("invalid server public key")?;
    let (mut carrier, label) = make_carrier(opts, server_input, server_addr).await?;
    let (established, handshake_ms) = full_osh_handshake(carrier.as_mut(), &verifier).await?;
    let ticket = established.ticket.clone();
    let session_id = established.session_id;
    let mut session = Session::from_established(&established);
    let mut assigned_ip = None;
    let mut peer_ip = None;
    if let Some(auth) = auth {
        let (ip, peer) = authenticate_conn(carrier.as_mut(), &mut session, auth).await?;
        assigned_ip = Some(ip);
        peer_ip = Some(peer);
    }

    Ok(Conn {
        carrier,
        session,
        session_id,
        handshake_ms,
        label,
        ticket,
        assigned_ip,
        peer_ip,
    })
}

async fn connect(
    server_input: &str,
    server_addr: SocketAddr,
    opts: &CarrierArgs,
    server_pub: [u8; 32],
) -> Result<Conn> {
    connect_with_auth(server_input, server_addr, opts, server_pub, None).await
}

fn print_connected(conn: &Conn) {
    println!(
        "handshake: {:.2} ms | session={:08x} | carrier={}",
        conn.handshake_ms, conn.session_id, conn.label
    );
}

// ---------------------------------------------------------------------------
// Ticket-based reconnect / ATTACH
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ResumeCreds {
    session_id: u32,
    ticket: Vec<u8>,
}

#[derive(Clone)]
struct ReconnectTarget {
    server_name: String,
    server_input: String,
    server_addr: SocketAddr,
    carrier_opts: CarrierArgs,
    server_pub: [u8; 32],
    verbose: bool,
    status: Option<Arc<ClientStatus>>,
    /// Install a host bypass route before dialing (desktop TUN clients).
    configure_bypass: bool,
    auth_token: Option<String>,
    device: Option<String>,
    local_ip: Ipv4Addr,
}

fn reconnect_target_from_l3(
    opts: &L3Options,
    status: Option<Arc<ClientStatus>>,
) -> ReconnectTarget {
    ReconnectTarget {
        server_name: opts.server_name.clone(),
        server_input: opts.server_input.clone(),
        server_addr: opts.server_addr,
        carrier_opts: opts.carrier.clone(),
        server_pub: opts.server_pub,
        verbose: opts.verbose,
        status,
        configure_bypass: opts.configure,
        auth_token: opts.auth_token.clone(),
        device: opts.device.clone(),
        local_ip: opts.local_ip,
    }
}

enum ResumeReply {
    Ack(Vec<u8>),
    Rejected,
}

async fn wait_resume_reply(carrier: &mut dyn Carrier, deadline: Instant) -> Result<ResumeReply> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("OSH resume timed out");
        }
        let recv = tokio::time::timeout(remaining, carrier.recv())
            .await
            .map_err(|_| anyhow!("OSH resume timed out"))?
            .context("carrier recv failed during OSH resume")?;
        let Some((kind, payload)) = recv else {
            bail!("carrier closed during OSH resume");
        };
        match kind {
            KIND_OSH_RESUME_ACK => return Ok(ResumeReply::Ack(payload)),
            KIND_OSH_RESUME_FAIL => return Ok(ResumeReply::Rejected),
            _ => {}
        }
    }
}

/// One reconnect attempt: try ticket resumption first (same session id, state
/// preserved on both sides); fall back to a full handshake if the server
/// rejects the ticket (e.g. it restarted or the ticket expired).
async fn reconnect_once(
    target: &ReconnectTarget,
    creds: &ResumeCreds,
    requested_ip: Ipv4Addr,
) -> Result<(
    Box<dyn Carrier>,
    Session,
    Option<Vec<u8>>,
    u32,
    String,
    Option<Ipv4Addr>,
)> {
    let verifier =
        IdentityVerifier::from_bytes(&target.server_pub).context("invalid server public key")?;

    if !creds.ticket.is_empty() {
        let (mut carrier, label) = make_carrier(
            &target.carrier_opts,
            &target.server_input,
            target.server_addr,
        )
        .await?;
        let resume = OshResumeClient::start(&creds.ticket, creds.session_id, b"")?;
        let started = Instant::now();
        carrier
            .send(KIND_OSH_RESUME, resume.resume_bytes())
            .await
            .context("failed to send OSH resume")?;
        let reply =
            wait_resume_reply(carrier.as_mut(), Instant::now() + Duration::from_secs(3)).await;
        match reply {
            Ok(ResumeReply::Ack(payload)) => {
                let established = resume
                    .finish(&payload)
                    .context("OSH resume verification failed")?;
                let sid = established.session_id;
                let ticket = established.ticket.clone();
                let mut session = Session::from_established(&established);
                let mut assigned_ip = None;
                if let Some(token) = &target.auth_token {
                    let auth = ConnectAuth {
                        token: token.clone(),
                        requested_ip: Some(requested_ip),
                        device: target.device.clone(),
                    };
                    let (ip, _peer) =
                        authenticate_conn(carrier.as_mut(), &mut session, &auth).await?;
                    assigned_ip = Some(ip);
                }
                if target.verbose {
                    eprintln!(
                        "reconnect: resumed session {sid:08x} via {label} in {:.2} ms (0-RTT capable)",
                        started.elapsed().as_secs_f64() * 1000.0
                    );
                }
                return Ok((carrier, session, ticket, sid, label, assigned_ip));
            }
            Ok(ResumeReply::Rejected) => {
                if target.verbose {
                    eprintln!("reconnect: resume ticket rejected; falling back to full handshake");
                }
                // Drop this carrier and establish a fresh session below.
            }
            Err(e) => return Err(e.context("resume attempt failed")),
        }
    }

    let (mut carrier, label) = make_carrier(
        &target.carrier_opts,
        &target.server_input,
        target.server_addr,
    )
    .await?;
    let (established, ms) = full_osh_handshake(carrier.as_mut(), &verifier).await?;
    let sid = established.session_id;
    let ticket = established.ticket.clone();
    let mut session = Session::from_established(&established);
    let mut assigned_ip = None;
    if let Some(token) = &target.auth_token {
        let auth = ConnectAuth {
            token: token.clone(),
            requested_ip: Some(requested_ip),
            device: target.device.clone(),
        };
        let (ip, _peer) = authenticate_conn(carrier.as_mut(), &mut session, &auth).await?;
        assigned_ip = Some(ip);
    }
    if target.verbose {
        eprintln!("reconnect: full handshake session {sid:08x} via {label} in {ms:.2} ms");
    }
    Ok((carrier, session, ticket, sid, label, assigned_ip))
}

async fn alternate_reachable(targets: &[ReconnectTarget]) -> bool {
    if targets.is_empty() {
        return false;
    }
    let mut set: JoinSet<bool> = JoinSet::new();
    for target in targets.iter().cloned() {
        set.spawn(async move {
            if target.configure_bypass {
                if let SocketAddr::V4(v4) = target.server_addr {
                    if atp_node::tun::ensure_server_bypass(*v4.ip()).is_err() {
                        return false;
                    }
                }
            }
            let result = tokio::time::timeout(
                Duration::from_secs(4),
                probe_endpoint(
                    &target.server_input,
                    target.server_addr,
                    &target.carrier_opts,
                    target.server_pub,
                ),
            )
            .await;
            matches!(result, Ok(Ok(_)))
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok(true) = joined {
            return true;
        }
    }
    false
}

async fn reconnect_supervisor(
    target: ReconnectTarget,
    failovers: Vec<ReconnectTarget>,
    protocol_alternates: Vec<ReconnectTarget>,
    node: NodeHandle,
    mut events: mpsc::UnboundedReceiver<NodeEvent>,
    mut creds: ResumeCreds,
) {
    let mut targets = Vec::with_capacity(1 + failovers.len());
    targets.push(target);
    targets.extend(failovers);
    let status = targets[0].status.clone();
    let verbose = targets[0].verbose;
    let mut current = 0usize;
    let mut current_local_ip = targets[0].local_ip;

    while let Some(event) = events.recv().await {
        if event != NodeEvent::CarrierLost {
            continue;
        }
        if let Some(status) = &status {
            status.set_reconnecting("reconnecting");
        }
        let lost_at = Instant::now();
        let mut delay = Duration::from_millis(200);
        loop {
            let count = targets.len();
            let mut connected = false;
            for offset in 0..count {
                let idx = (current + offset) % count;
                let candidate = targets[idx].clone();
                if candidate.configure_bypass {
                    if let SocketAddr::V4(v4) = candidate.server_addr {
                        if let Err(e) = atp_node::tun::ensure_server_bypass(*v4.ip()) {
                            if verbose {
                                eprintln!(
                                    "failover: cannot install bypass route for {} ({}): {e}",
                                    candidate.server_name,
                                    v4.ip()
                                );
                            }
                            continue;
                        }
                    }
                }
                let attempt_creds = if idx == current {
                    creds.clone()
                } else {
                    // A different server has no session state/ticket for our
                    // current session: it needs a fresh full handshake.
                    ResumeCreds {
                        session_id: 0,
                        ticket: Vec::new(),
                    }
                };
                let attempt = tokio::time::timeout(
                    Duration::from_secs(4),
                    reconnect_once(&candidate, &attempt_creds, current_local_ip),
                )
                .await;
                match attempt {
                    Ok(Ok((carrier, session, ticket, sid, label, assigned_ip))) => {
                        if let Some(ip) = assigned_ip {
                            if ip != current_local_ip {
                                if verbose {
                                    eprintln!(
                                        "reconnect: assigned tunnel IP changed {current_local_ip} -> {ip}"
                                    );
                                }
                                current_local_ip = ip;
                            }
                        }
                        let next_creds = ResumeCreds {
                            session_id: sid,
                            ticket: ticket.unwrap_or_default(),
                        };
                        match node.replace_transport(carrier, session).await {
                            Ok(()) => {
                                if idx != current {
                                    if verbose {
                                        eprintln!(
                                            "failover: switched to {} ({}) session {sid:08x}",
                                            candidate.server_name, candidate.server_addr
                                        );
                                    }
                                    if let Some(status) = &status {
                                        status.set_server(&candidate.server_name);
                                    }
                                }
                                if let Some(status) = &status {
                                    status.set_reconnected(&label);
                                }
                                creds = next_creds;
                                current = idx;
                                connected = true;
                                break;
                            }
                            Err(values) => {
                                let (carrier, session) = *values;
                                // Node task died: retry with a fresh session if possible.
                                let _ = (carrier, session);
                                if verbose {
                                    eprintln!("reconnect: node ended; stopping supervisor");
                                }
                                return;
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        if verbose {
                            eprintln!(
                                "reconnect attempt failed on {} ({}): {e:#}",
                                candidate.server_name, candidate.server_addr
                            );
                        }
                    }
                    Err(_) => {
                        if verbose {
                            eprintln!(
                                "reconnect attempt timed out on {} ({})",
                                candidate.server_name, candidate.server_addr
                            );
                        }
                    }
                }
            }
            if connected {
                break;
            }
            // If both protocols are enabled (Auto) and the current carrier
            // cannot reconnect anywhere for a few seconds, check whether the
            // other carrier is actually reachable; if so, ask the front-end
            // to restart the TUN session on it (different tunnel IP).
            if !protocol_alternates.is_empty() && lost_at.elapsed() >= Duration::from_secs(5) {
                let other_carrier = protocol_alternates[0].carrier_opts.carrier.clone();
                if alternate_reachable(&protocol_alternates).await {
                    if verbose {
                        eprintln!(
                            "failover: switching protocol {} -> {}",
                            targets[0].carrier_opts.carrier, other_carrier
                        );
                    }
                    if let Some(status) = &status {
                        status.set_switch_carrier(&other_carrier);
                    }
                    let _ = node.shutdown().await;
                    return;
                }
            }
            if verbose {
                eprintln!(
                    "reconnect: all {} server(s) failed; retrying in {delay:?}",
                    targets.len()
                );
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(2));
        }
    }
}

fn spawn_reconnect(
    target: ReconnectTarget,
    failovers: Vec<ReconnectTarget>,
    protocol_alternates: Vec<ReconnectTarget>,
    node: NodeHandle,
    events: mpsc::UnboundedReceiver<NodeEvent>,
    creds: ResumeCreds,
) -> tokio::task::JoinHandle<()> {
    if target.verbose {
        eprintln!(
            "reconnect supervisor started (session {:08x}, {} failover server(s), {} protocol alternate(s))",
            creds.session_id,
            failovers.len(),
            protocol_alternates.len()
        );
    }
    tokio::spawn(reconnect_supervisor(
        target,
        failovers,
        protocol_alternates,
        node,
        events,
        creds,
    ))
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub async fn run_ping(
    server_input: &str,
    server_addr: SocketAddr,
    opts: &CarrierArgs,
    server_pub: [u8; 32],
    count: u32,
    interval: Duration,
) -> Result<()> {
    if count == 0 {
        bail!("--count must be >= 1");
    }
    let mut conn = connect(server_input, server_addr, opts, server_pub).await?;
    print_connected(&conn);

    let mut rtts_ms: Vec<f64> = Vec::with_capacity(count as usize);

    for i in 0..count {
        let cookie = (i as u64 + 1).to_be_bytes();
        let frame = conn.session.seal_ping(&cookie)?;
        let started = Instant::now();
        conn.carrier
            .send(KIND_FRAME, &frame)
            .await
            .context("failed to send PING")?;

        let deadline = started + Duration::from_secs(2);
        'wait: loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("PING #{i} timed out");
            }
            let recv = tokio::time::timeout(remaining, conn.carrier.recv())
                .await
                .map_err(|_| anyhow!("PING #{i} timed out"))?
                .context("recv failed")?;
            let Some((kind, payload)) = recv else {
                bail!("carrier closed during PING #{i}");
            };
            if kind != KIND_FRAME {
                continue;
            }
            let events = conn
                .session
                .open_frame(&payload)
                .context("failed to open PONG frame")?;
            for event in events {
                if let Inbound::Pong(pong) = event {
                    if pong == cookie {
                        rtts_ms.push(started.elapsed().as_secs_f64() * 1000.0);
                        break 'wait;
                    }
                }
            }
        }

        if i + 1 < count && !interval.is_zero() {
            tokio::time::sleep(interval).await;
        }
    }

    let mut sorted = rtts_ms.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let min = sorted[0];
    let max = *sorted.last().unwrap();
    let avg = sorted.iter().sum::<f64>() / sorted.len() as f64;
    let p50 = percentile(&sorted, 0.50);
    let p95 = percentile(&sorted, 0.95);
    println!(
        "rtt: n={} min={:.3} ms avg={:.3} ms p50={:.3} ms p95={:.3} ms max={:.3} ms",
        sorted.len(),
        min,
        avg,
        p50,
        p95,
        max
    );
    Ok(())
}

pub async fn run_echo(
    server_input: &str,
    server_addr: SocketAddr,
    opts: &CarrierArgs,
    server_pub: [u8; 32],
    message: &str,
) -> Result<()> {
    let mut conn = connect(server_input, server_addr, opts, server_pub).await?;
    print_connected(&conn);

    let flow_id: u32 = 1;
    let payload = message.as_bytes();
    let frame = conn.session.seal_datagram(flow_id, payload)?;
    let started = Instant::now();
    conn.carrier
        .send(KIND_FRAME, &frame)
        .await
        .context("failed to send datagram")?;

    let deadline = started + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("echo timed out");
        }
        let recv = tokio::time::timeout(remaining, conn.carrier.recv())
            .await
            .map_err(|_| anyhow!("echo timed out"))?
            .context("recv failed")?;
        let Some((kind, frame_payload)) = recv else {
            bail!("carrier closed during echo");
        };
        if kind != KIND_FRAME {
            continue;
        }
        let events = conn.session.open_frame(&frame_payload)?;
        for event in events {
            if let Inbound::Datagram {
                flow_id: got_flow,
                payload: got_payload,
            } = event
            {
                if got_flow == flow_id && got_payload == payload {
                    println!(
                        "echo ok: {:?} | rtt={:.3} ms",
                        String::from_utf8_lossy(&got_payload),
                        started.elapsed().as_secs_f64() * 1000.0
                    );
                    return Ok(());
                }
            }
        }
    }
}

async fn pump_ack(
    conn: &mut Conn,
    sender: &mut StreamSender,
    stream_id: u32,
    kind: u8,
    payload: &[u8],
) -> Result<()> {
    if kind != KIND_FRAME {
        return Ok(());
    }
    let events = conn
        .session
        .open_frame(payload)
        .context("failed to open inbound frame")?;
    for event in events {
        if let Inbound::Ack(ack_payload) = event {
            let ack = decode_ack_payload(&ack_payload).context("bad ACK payload")?;
            if ack.stream_id == stream_id {
                let fast = sender.on_ack(ack.cum_ack, &ack.sacks, ack.window, Instant::now());
                for chunk in fast {
                    let frame = conn
                        .session
                        .seal_stream(stream_id, chunk.offset, &chunk.data)?;
                    conn.carrier
                        .send(KIND_FRAME, &frame)
                        .await
                        .context("failed to send retransmission")?;
                }
            }
        }
    }
    Ok(())
}

pub async fn run_bench(
    server_input: &str,
    server_addr: SocketAddr,
    opts: &CarrierArgs,
    server_pub: [u8; 32],
    size_mb: u64,
    mss: usize,
    timeout: Duration,
) -> Result<()> {
    if size_mb == 0 {
        bail!("--size-mb must be >= 1");
    }
    if mss < 64 {
        bail!("--mss must be >= 64");
    }
    let mut conn = connect(server_input, server_addr, opts, server_pub).await?;
    print_connected(&conn);

    let body_len = size_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow!("--size-mb is too large"))?;
    let stream_len = body_len
        .checked_add(8)
        .ok_or_else(|| anyhow!("size overflow"))?;
    let stream_id: u32 = 1;

    let mut data = vec![0u8; stream_len as usize];
    data[..8].copy_from_slice(&body_len.to_be_bytes());

    let mut sender = StreamSender::new(stream_id, mss);
    sender.push(&data);
    drop(data);

    let started = Instant::now();
    let mut last_log = Instant::now();

    loop {
        if sender.is_drained() {
            break;
        }
        if started.elapsed() > timeout {
            bail!(
                "bench timed out after {:.0}s (remaining unsent: {} bytes, in-flight: {} bytes)",
                timeout.as_secs_f64(),
                sender.unsent_bytes(),
                sender.in_flight()
            );
        }

        // 1. Send new data and RTO retransmissions allowed by cwnd/timers.
        let chunks = sender.poll(Instant::now());
        for chunk in chunks {
            let frame = conn
                .session
                .seal_stream(stream_id, chunk.offset, &chunk.data)?;
            conn.carrier
                .send(KIND_FRAME, &frame)
                .await
                .context("failed to send stream frame")?;
        }
        if sender.is_drained() {
            break;
        }

        // 2. Drain ACKs already queued in the carrier (non-blocking).
        let mut processed_any = false;
        loop {
            match conn.carrier.try_recv() {
                Ok(Some((kind, payload))) => {
                    processed_any = true;
                    pump_ack(&mut conn, &mut sender, stream_id, kind, &payload).await?;
                }
                Ok(None) => break,
                Err(e) => return Err(e).context("recv failed"),
            }
        }
        if sender.is_drained() {
            break;
        }

        // 3. Otherwise wait briefly for the next ACK / RTO tick.
        if !processed_any {
            match tokio::time::timeout(Duration::from_millis(2), conn.carrier.recv()).await {
                Ok(Ok(Some((kind, payload)))) => {
                    pump_ack(&mut conn, &mut sender, stream_id, kind, &payload).await?;
                }
                Ok(Ok(None)) => bail!("carrier closed during bench"),
                Ok(Err(e)) => return Err(e).context("recv failed"),
                Err(_) => {
                    // Periodic tick: lets `poll` trigger RTO retransmissions.
                }
            }
        }

        if last_log.elapsed() >= Duration::from_secs(2) {
            last_log = Instant::now();
            eprintln!(
                "  ... unsent {:.2} MiB, in-flight {} bytes, cwnd {} bytes",
                sender.unsent_bytes() as f64 / (1024.0 * 1024.0),
                sender.in_flight(),
                sender.cwnd()
            );
        }
    }

    let elapsed = started.elapsed().as_secs_f64();
    let bytes = stream_len as f64;
    let mib_s = bytes / (1024.0 * 1024.0) / elapsed.max(1e-9);
    let mbit_s = bytes * 8.0 / elapsed.max(1e-9) / 1_000_000.0;

    println!(
        "upload ok: {:.2} MiB in {:.3} s = {:.1} MiB/s ({:.1} Mbit/s) | mss={} cwnd={} bytes | reliable stream (SACK/ARQ/NewReno)",
        stream_len as f64 / (1024.0 * 1024.0),
        elapsed,
        mib_s,
        mbit_s,
        mss,
        sender.cwnd()
    );
    Ok(())
}

/// Run a local SOCKS5 proxy whose TCP CONNECT streams are tunnelled over ATP.
pub async fn run_socks(
    server_input: &str,
    server_addr: SocketAddr,
    opts: &CarrierArgs,
    server_pub: [u8; 32],
    listen: &str,
    verbose: bool,
) -> Result<()> {
    if !(opts.is_tls() || opts.is_media()) {
        bail!("`atp socks` requires `--carrier tls` or `--carrier media`");
    }
    let conn = connect(server_input, server_addr, opts, server_pub).await?;
    print_connected(&conn);
    let label = conn.label.clone();
    let session_id = conn.session_id;
    let ticket = conn.ticket.clone();

    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (node, _node_task) = Node::spawn(
        conn.carrier,
        conn.session,
        NodeRole::Client,
        NodeConfig::client(verbose).with_event_tx(event_tx),
    );
    if let Some(ticket) = ticket.filter(|t| !t.is_empty()) {
        spawn_reconnect(
            ReconnectTarget {
                server_name: server_input.to_string(),
                server_input: server_input.to_string(),
                server_addr,
                carrier_opts: opts.clone(),
                server_pub,
                verbose,
                status: None,
                configure_bypass: false,
                auth_token: None,
                device: None,
                local_ip: Ipv4Addr::UNSPECIFIED,
            },
            Vec::new(),
            Vec::new(),
            node.clone(),
            event_rx,
            ResumeCreds { session_id, ticket },
        );
    }

    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot bind SOCKS5 listener on {listen}"))?;
    println!(
        "SOCKS5 proxy listening on {} (CONNECT, no-auth) | carrier={}",
        listener.local_addr()?,
        label
    );

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let node = node.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_socks_connection(stream, node, verbose).await {
                if verbose {
                    eprintln!("socks {peer}: {e:#}");
                }
            }
        });
    }
}

async fn handle_socks_connection(
    mut stream: TcpStream,
    node: NodeHandle,
    verbose: bool,
) -> Result<()> {
    let target = proxy_proto::socks5_handshake(&mut stream)
        .await
        .map_err(|e| anyhow!("SOCKS5 handshake: {e}"))?;
    match node.open_tcp(target.clone()).await {
        Ok((sid, events)) => {
            proxy_proto::socks5_reply(&mut stream, proxy_proto::SOCKS5_REP_SUCCESS)
                .await
                .context("send SOCKS5 reply")?;
            if verbose {
                eprintln!("socks: sid={sid} -> {target:?}");
            }
            bridge_tcp_stream(stream, sid, node, events).await;
            if verbose {
                eprintln!("socks: sid={sid} closed");
            }
        }
        Err(rep) => {
            let _ = proxy_proto::socks5_reply(&mut stream, rep).await;
            if verbose {
                eprintln!("socks: open {target:?} failed rep=0x{rep:02x}");
            }
        }
    }
    Ok(())
}

/// Result of probing one server with an OSH handshake + encrypted ATP PING.
type ProbeOutcome = Result<(f64, String), String>;

#[derive(Clone, Debug, Serialize)]
pub struct ServerPing {
    pub name: String,
    pub host: String,
    pub rtt_ms: Option<f64>,
    pub error: Option<String>,
    /// Carrier chosen for the probe (with protocol Auto, the faster one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carrier: Option<String>,
}

/// One full OSH handshake + encrypted ATP PING/PONG against an endpoint.
/// Prints nothing and returns the measured RTT in milliseconds.
pub async fn probe_endpoint(
    server_input: &str,
    server_addr: SocketAddr,
    opts: &CarrierArgs,
    server_pub: [u8; 32],
) -> Result<f64> {
    let mut conn = connect(server_input, server_addr, opts, server_pub).await?;
    let cookie = 0x5052_4f42_455f_3031u64.to_be_bytes();
    let frame = conn.session.seal_ping(&cookie)?;
    let started = Instant::now();
    conn.carrier
        .send(KIND_FRAME, &frame)
        .await
        .context("failed to send probe PING")?;
    let deadline = started + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("probe PING timed out");
        }
        let recv = tokio::time::timeout(remaining, conn.carrier.recv())
            .await
            .map_err(|_| anyhow!("probe PING timed out"))?
            .context("probe carrier recv failed")?;
        let Some((kind, payload)) = recv else {
            bail!("carrier closed during probe");
        };
        if kind != KIND_FRAME {
            continue;
        }
        let events = conn
            .session
            .open_frame(&payload)
            .context("probe PONG decrypt failed")?;
        for event in events {
            if let Inbound::Pong(pong) = event {
                if pong == cookie {
                    return Ok(started.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }
}

/// Probe one server from a subscription profile (DNS + carrier + OSH + PING).
pub async fn probe_profile_server(
    server: &ServerProfile,
    carrier_override: Option<&str>,
) -> Result<f64> {
    let args = server.carrier_args(carrier_override)?;
    let l3 = server.l3_profile(carrier_override)?;
    let pubkey = server.pubkey_bytes()?;
    let resolved =
        tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host(&l3.server))
            .await
            .map_err(|_| anyhow!("DNS timeout for {}", l3.server))?
            .with_context(|| format!("cannot resolve {}", l3.server))?;
    let addr = resolved
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no addresses resolved for {}", l3.server))?;
    probe_endpoint(&l3.server, addr, &args, pubkey).await
}

/// Normalize a UI carrier override. Empty/`auto`/`__auto__` means automatic
/// selection between TLS and Media (returns `None`); explicit `tls`/`media`
/// returns `Some(carrier)`.
pub fn normalize_carrier_override(override_carrier: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = override_carrier.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lowered = raw.to_ascii_lowercase();
    match lowered.as_str() {
        "auto" | "__auto__" => Ok(None),
        "tls" | "media" => Ok(Some(lowered)),
        other => bail!("unsupported carrier {other:?}; expected `auto`, `tls` or `media`"),
    }
}

/// Probe one server with a specific carrier, bounded by a 5s timeout.
async fn probe_carrier(server: &ServerProfile, carrier: &str) -> Result<f64> {
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        probe_profile_server(server, Some(carrier)),
    )
    .await;
    match result {
        Ok(Ok(ms)) => Ok(ms),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(anyhow!("{carrier} ping timeout")),
    }
}

/// Probe one server and pick the fastest working carrier.
/// With an explicit `tls`/`media` override only that carrier is probed;
/// with `None`/empty/`auto` both are probed concurrently and the lower RTT
/// wins (tie -> TLS). Returns `(rtt_ms, carrier)`.
pub async fn probe_server_best_carrier(
    server: &ServerProfile,
    carrier_override: Option<&str>,
) -> Result<(f64, String)> {
    match normalize_carrier_override(carrier_override)? {
        Some(carrier) => {
            let rtt = probe_carrier(server, &carrier).await?;
            Ok((rtt, carrier))
        }
        None => {
            let tls_fut = probe_carrier(server, "tls");
            let media_fut = probe_carrier(server, "media");
            tokio::pin!(tls_fut);
            tokio::pin!(media_fut);
            let mut tls: Option<Result<f64>> = None;
            let mut media: Option<Result<f64>> = None;
            tokio::select! {
                r = &mut tls_fut => tls = Some(r),
                r = &mut media_fut => media = Some(r),
            }
            let first_ok = tls.as_ref().is_some_and(|r| r.is_ok())
                || media.as_ref().is_some_and(|r| r.is_ok());
            if first_ok {
                // Give the other protocol a short grace period so a slightly
                // faster reachable protocol can still win, without waiting
                // for a full timeout when the other one is blocked/dropped.
                if tls.is_none() {
                    tls = tokio::time::timeout(Duration::from_millis(350), &mut tls_fut)
                        .await
                        .ok();
                } else if media.is_none() {
                    media = tokio::time::timeout(Duration::from_millis(350), &mut media_fut)
                        .await
                        .ok();
                }
            } else if tls.is_none() {
                tls = Some((&mut tls_fut).await);
            } else if media.is_none() {
                media = Some((&mut media_fut).await);
            }
            let tls = tls.unwrap_or_else(|| Err(anyhow!("TLS probe timed out")));
            let media = media.unwrap_or_else(|| Err(anyhow!("Media probe timed out")));
            match (tls, media) {
                (Ok(t), Ok(m)) => {
                    if t <= m {
                        Ok((t, "tls".to_string()))
                    } else {
                        Ok((m, "media".to_string()))
                    }
                }
                (Ok(t), Err(_)) => Ok((t, "tls".to_string())),
                (Err(_), Ok(m)) => Ok((m, "media".to_string())),
                (Err(t), Err(m)) => Err(anyhow!("TLS: {t:#}; Media: {m:#}")),
            }
        }
    }
}

/// Result of picking the best server + carrier pair for a connection.
#[derive(Clone, Debug)]
pub struct SelectedEndpoint {
    pub server: ServerProfile,
    pub carrier: String,
    pub rtt_ms: Option<f64>,
    /// True when the user chose protocol Auto (mid-session switching allowed).
    pub auto_carrier: bool,
}

/// Pick the endpoint to connect to.
///
/// * `carrier_override`: empty/`auto`/`None` = probe both TLS and Media and
///   choose the fastest working one; `tls`/`media` = explicit choice.
/// * `selection`: empty/`auto`/`__auto__` = probe every server and pick the
///   lowest RTT (server + protocol pair in auto mode); otherwise exact server
///   display name from the subscription.
pub async fn select_endpoint_for_connect(
    profile: &Profile,
    carrier_override: Option<&str>,
    selection: Option<&str>,
) -> Result<SelectedEndpoint> {
    if profile.servers.is_empty() {
        bail!("subscription has no servers");
    }
    let explicit_carrier = normalize_carrier_override(carrier_override)?;
    let auto_carrier = explicit_carrier.is_none();
    let sel = selection.map(str::trim).unwrap_or("");
    let is_auto_server = sel.is_empty() || sel.eq_ignore_ascii_case("auto") || sel == "__auto__";

    if !is_auto_server {
        let server = profile
            .server(sel)
            .cloned()
            .ok_or_else(|| anyhow!("unknown server {sel:?} in subscription"))?;
        if let Some(carrier) = explicit_carrier {
            return Ok(SelectedEndpoint {
                server,
                carrier,
                rtt_ms: None,
                auto_carrier: false,
            });
        }
        let (rtt, carrier) = probe_server_best_carrier(&server, None)
            .await
            .with_context(|| format!("no reachable carrier for {sel:?}"))?;
        return Ok(SelectedEndpoint {
            server,
            carrier,
            rtt_ms: Some(rtt),
            auto_carrier,
        });
    }

    let servers = profile.servers.clone();
    let explicit_for_task = explicit_carrier.clone();
    let mut set: JoinSet<(usize, Result<(f64, String)>)> = JoinSet::new();
    for (idx, server) in servers.iter().cloned().enumerate() {
        let carrier = explicit_for_task.clone();
        set.spawn(async move {
            let result = probe_server_best_carrier(&server, carrier.as_deref()).await;
            (idx, result)
        });
    }
    // Do not wait for dead/unreachable servers: the first successful probe
    // is already the fastest responding endpoint. Remaining probes are
    // aborted as soon as a live server answers.
    while let Some(joined) = set.join_next().await {
        let Ok((idx, result)) = joined else {
            continue;
        };
        if let Ok((ms, carrier)) = result {
            set.abort_all();
            return Ok(SelectedEndpoint {
                server: servers[idx].clone(),
                carrier,
                rtt_ms: Some(ms),
                auto_carrier,
            });
        }
    }
    // Nothing answered a probe: still try the first server with the key's
    // default carrier (or the explicit override) so the caller can surface a
    // concrete connection error.
    let server = servers[0].clone();
    let carrier = explicit_carrier.unwrap_or_else(|| {
        server
            .effective_carrier(None)
            .unwrap_or_else(|_| "tls".into())
    });
    Ok(SelectedEndpoint {
        server,
        carrier,
        rtt_ms: None,
        auto_carrier,
    })
}

/// Probe all servers of a subscription concurrently (order preserved).
pub async fn ping_all_servers(
    profile: &Profile,
    carrier_override: Option<&str>,
) -> Vec<ServerPing> {
    let servers = profile.servers.clone();
    let carrier = carrier_override.map(|s| s.to_string());
    let mut set: JoinSet<(usize, ProbeOutcome)> = JoinSet::new();
    for (idx, server) in servers.iter().cloned().enumerate() {
        let carrier = carrier.clone();
        set.spawn(async move {
            let result = tokio::time::timeout(
                Duration::from_secs(3),
                probe_server_best_carrier(&server, carrier.as_deref()),
            )
            .await;
            let mapped = match result {
                Ok(Ok((ms, chosen))) => Ok((ms, chosen)),
                Ok(Err(e)) => Err(format!("{e:#}")),
                Err(_) => Err("ping timeout".to_string()),
            };
            (idx, mapped)
        });
    }
    let mut out: Vec<Option<ServerPing>> = vec![None; servers.len()];
    while let Some(joined) = set.join_next().await {
        let Ok((idx, result)) = joined else {
            continue;
        };
        let server = &servers[idx];
        out[idx] = Some(match result {
            Ok((ms, carrier)) => ServerPing {
                name: server.name.clone(),
                host: server.host.clone(),
                rtt_ms: Some(ms),
                error: None,
                carrier: Some(carrier),
            },
            Err(e) => ServerPing {
                name: server.name.clone(),
                host: server.host.clone(),
                rtt_ms: None,
                error: Some(e),
                carrier: None,
            },
        });
    }
    out.into_iter()
        .enumerate()
        .map(|(i, v)| {
            v.unwrap_or_else(|| ServerPing {
                name: servers[i].name.clone(),
                host: servers[i].host.clone(),
                rtt_ms: None,
                error: Some("probe cancelled".to_string()),
                carrier: None,
            })
        })
        .collect()
}

/// Pick the server to connect to.
///
/// `selection`: `None`/empty/`auto`/`__auto__` = probe all servers and pick the
/// lowest RTT (first server if all probes fail or only one server exists);
/// otherwise exact server display name from the subscription.
pub async fn select_server_for_connect(
    profile: &Profile,
    carrier_override: Option<&str>,
    selection: Option<&str>,
) -> Result<ServerProfile> {
    let sel = selection.map(str::trim).unwrap_or("");
    let is_auto = sel.is_empty() || sel.eq_ignore_ascii_case("auto") || sel == "__auto__";
    if !is_auto {
        return profile
            .server(sel)
            .cloned()
            .ok_or_else(|| anyhow!("unknown server {sel:?} in subscription"));
    }
    if let Some(only) = profile.servers.first() {
        if profile.servers.len() == 1 {
            return Ok(only.clone());
        }
    }
    if profile.servers.is_empty() {
        bail!("subscription has no servers");
    }
    let results = ping_all_servers(profile, carrier_override).await;
    let mut best: Option<(usize, f64)> = None;
    for (idx, res) in results.iter().enumerate() {
        if let Some(ms) = res.rtt_ms {
            if best.is_none_or(|(_, best_ms)| ms < best_ms) {
                best = Some((idx, ms));
            }
        }
    }
    let chosen_idx = best.map(|(i, _)| i).unwrap_or(0);
    Ok(profile.servers[chosen_idx].clone())
}

/// Everything needed to bring up an L3 tunnel over one carrier.
#[derive(Clone, Debug)]
pub struct L3Options {
    /// Selected server display name (shown in clients/status).
    pub server_name: String,
    pub server_input: String,
    pub server_addr: SocketAddr,
    pub carrier: CarrierArgs,
    pub server_pub: [u8; 32],
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub netmask: String,
    pub mtu: u16,
    pub routes: String,
    /// Configure interface addresses and routes (desktop helper/CLI). When
    /// false the device is already configured (Android VpnService).
    pub configure: bool,
    /// Automatically measure RTT every 2 s (CLI). When false, pings run
    /// only when `ClientStatus::request_ping()` is called (desktop/mobile UI).
    pub auto_ping: bool,
    pub verbose: bool,
    pub l3_fec: Option<L3FecConfig>,
    /// Per-user key token (profile v3 auth.token); None = owner/legacy key.
    pub auth_token: Option<String>,
    /// Human-readable device label shown in the central panel.
    pub device: Option<String>,
}

/// Build [`L3Options`] for one chosen server of a subscription (DNS resolve included).
#[allow(clippy::too_many_arguments)]
pub async fn l3_options_for_server(
    server: &ServerProfile,
    carrier_override: Option<&str>,
    configure: bool,
    routes: &str,
    auto_ping: bool,
    verbose: bool,
) -> Result<L3Options> {
    let args = server.carrier_args(carrier_override)?;
    let l3 = server.l3_profile(carrier_override)?;
    let pubkey = server.pubkey_bytes()?;
    let l3_fec = atp_node::node::parse_l3_fec(&l3.fec).map_err(|e| anyhow!("invalid FEC: {e}"))?;
    let local_ip: Ipv4Addr = l3
        .address
        .parse()
        .with_context(|| format!("invalid profile address {}", l3.address))?;
    let peer_ip: Ipv4Addr = l3
        .peer
        .parse()
        .with_context(|| format!("invalid profile peer {}", l3.peer))?;
    let resolved =
        tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host(&l3.server))
            .await
            .map_err(|_| anyhow!("DNS timeout resolving {}", l3.server))?
            .with_context(|| format!("cannot resolve {}", l3.server))?;
    let server_addr = resolved
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no addresses resolved for {}", l3.server))?;
    Ok(L3Options {
        server_name: l3.name,
        server_input: l3.server,
        server_addr,
        carrier: args,
        server_pub: pubkey,
        local_ip,
        peer_ip,
        netmask: l3.netmask,
        mtu: l3.mtu,
        routes: routes.to_string(),
        configure,
        auto_ping,
        verbose,
        l3_fec,
        auth_token: server.auth_token().map(str::to_string),
        device: None,
    })
}

/// Build the primary L3 options plus a list of compatible fallback servers
/// (resolved ahead of time while the physical network is still available).
pub async fn l3_options_with_failover(
    profile: &Profile,
    chosen: &ServerProfile,
    carrier_override: Option<&str>,
    configure: bool,
    routes: &str,
    auto_ping: bool,
    verbose: bool,
) -> Result<(L3Options, Vec<L3Options>)> {
    let primary = l3_options_for_server(
        chosen,
        carrier_override,
        configure,
        routes,
        auto_ping,
        verbose,
    )
    .await?;
    let mut set: JoinSet<(usize, Result<L3Options>)> = JoinSet::new();
    for (idx, server) in profile.servers.iter().cloned().enumerate() {
        if server.host.eq_ignore_ascii_case(&chosen.host)
            && server.port == chosen.port
            && server.pubkey.eq_ignore_ascii_case(&chosen.pubkey)
        {
            continue;
        }
        let carrier = carrier_override.map(str::to_string);
        let routes_owned = routes.to_string();
        set.spawn(async move {
            let resolved = tokio::time::timeout(
                Duration::from_secs(3),
                l3_options_for_server(
                    &server,
                    carrier.as_deref(),
                    configure,
                    &routes_owned,
                    auto_ping,
                    verbose,
                ),
            )
            .await;
            let result = match resolved {
                Ok(Ok(opts)) => Ok(opts),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(anyhow!("DNS timeout resolving {}", server.host)),
            };
            (idx, result)
        });
    }
    let mut collected: Vec<Option<L3Options>> = vec![None; profile.servers.len()];
    // Resolve fallback servers in the background but never block the initial
    // connection for long on a dead server's DNS: collect what resolves within
    // a short grace window and proceed with the rest.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let joined = match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(joined)) => joined,
            Ok(None) => break,
            Err(_) => break,
        };
        let Ok((idx, result)) = joined else {
            continue;
        };
        if let Ok(options) = result {
            let compatible = options
                .carrier
                .carrier
                .eq_ignore_ascii_case(&primary.carrier.carrier)
                && options.local_ip == primary.local_ip
                && options.peer_ip == primary.peer_ip
                && options.netmask == primary.netmask
                && options.mtu == primary.mtu
                && options.l3_fec == primary.l3_fec;
            if compatible {
                collected[idx] = Some(options);
            }
        }
    }
    set.abort_all();
    let failovers = collected.into_iter().flatten().collect();
    Ok((primary, failovers))
}

/// Full L3 launch plan: primary endpoint, same-carrier server failovers and
/// (in protocol Auto mode) alternate-carrier targets for protocol fallback.
#[derive(Clone, Debug)]
pub struct L3Plan {
    pub primary: L3Options,
    pub failovers: Vec<L3Options>,
    pub protocol_alternates: Vec<L3Options>,
}

/// Build [`L3Plan`] for a chosen server/carrier. `carrier_override` should be
/// an explicit carrier (`tls`/`media`); `auto_protocol` controls whether the
/// other carrier is prepared for automatic TLS <-> Media switching.
#[allow(clippy::too_many_arguments)]
pub async fn l3_plan_with_failover(
    profile: &Profile,
    chosen: &ServerProfile,
    carrier_override: Option<&str>,
    auto_protocol: bool,
    configure: bool,
    routes: &str,
    auto_ping: bool,
    verbose: bool,
) -> Result<L3Plan> {
    let explicit = normalize_carrier_override(carrier_override)?.unwrap_or_else(|| {
        chosen
            .effective_carrier(None)
            .unwrap_or_else(|_| "tls".into())
    });
    let (primary, failovers) = l3_options_with_failover(
        profile,
        chosen,
        Some(&explicit),
        configure,
        routes,
        auto_ping,
        verbose,
    )
    .await?;
    let mut protocol_alternates = Vec::new();
    if auto_protocol {
        let other = if explicit.eq_ignore_ascii_case("tls") {
            "media"
        } else {
            "tls"
        };
        let (alt_primary, alt_failovers) = l3_options_with_failover(
            profile,
            chosen,
            Some(other),
            configure,
            routes,
            auto_ping,
            verbose,
        )
        .await?;
        protocol_alternates.push(alt_primary);
        protocol_alternates.extend(alt_failovers);
    }
    Ok(L3Plan {
        primary,
        failovers,
        protocol_alternates,
    })
}

/// Run an L3 tunnel over an already-opened TUN device.
///
/// Updates `status` (connecting → connected, live RTT, errors) and stops
/// cleanly when `cancel` fires (or on Ctrl-C when `cancel` is `None`).
pub async fn run_l3(
    dev: TunDevice,
    opts: &L3Options,
    cancel: Option<watch::Receiver<bool>>,
    status: Arc<ClientStatus>,
) -> Result<()> {
    run_l3_with_failover(dev, opts, Vec::new(), Vec::new(), cancel, status).await
}

/// Like [`run_l3`], but automatically fails over to the supplied fallback
/// server options when the primary server cannot be reached either at startup
/// or after a mid-session carrier loss.
#[allow(clippy::too_many_arguments)]
pub async fn run_l3_with_failover(
    dev: TunDevice,
    opts: &L3Options,
    failovers: Vec<L3Options>,
    protocol_alternates: Vec<L3Options>,
    cancel: Option<watch::Receiver<bool>>,
    status: Arc<ClientStatus>,
) -> Result<()> {
    run_l3_internal(
        dev,
        opts,
        failovers,
        protocol_alternates,
        None,
        cancel,
        status,
    )
    .await
}

/// Like [`run_l3_with_failover`], but the primary carrier/session is already
/// established (used by Android after pre-auth and VpnService setup).
#[allow(clippy::too_many_arguments)]
pub async fn run_l3_preconnected(
    dev: TunDevice,
    opts: &L3Options,
    failovers: Vec<L3Options>,
    protocol_alternates: Vec<L3Options>,
    conn: Conn,
    cancel: Option<watch::Receiver<bool>>,
    status: Arc<ClientStatus>,
) -> Result<()> {
    run_l3_internal(
        dev,
        opts,
        failovers,
        protocol_alternates,
        Some(conn),
        cancel,
        status,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_l3_internal(
    dev: TunDevice,
    opts: &L3Options,
    failovers: Vec<L3Options>,
    protocol_alternates: Vec<L3Options>,
    preconnected: Option<Conn>,
    cancel: Option<watch::Receiver<bool>>,
    status: Arc<ClientStatus>,
) -> Result<()> {
    if !(opts.carrier.is_tls() || opts.carrier.is_media()) {
        bail!("L3 tunnel requires `tls` or `media` carrier");
    }
    let ifname = dev.name().to_string();

    let mut candidates: Vec<L3Options> = Vec::with_capacity(1 + failovers.len());
    candidates.push(opts.clone());
    candidates.extend(failovers);

    let mut last_error: Option<anyhow::Error> = None;
    let mut chosen_index: Option<usize> = None;
    let mut chosen_conn: Option<Conn> = preconnected;
    if chosen_conn.is_some() {
        chosen_index = Some(0);
    } else {
        for (idx, candidate) in candidates.iter().enumerate() {
            if cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
                status.set_disconnected();
                return Ok(());
            }
            status.set_connecting_on(&candidate.carrier.carrier, &candidate.server_name);
            if idx > 0 {
                status.set_message("reconnecting");
            }
            let auth = candidate.auth_token.as_ref().map(|token| ConnectAuth {
                token: token.clone(),
                requested_ip: None,
                device: candidate.device.clone(),
            });
            let attempt = tokio::time::timeout(
                Duration::from_secs(6),
                connect_with_auth(
                    &candidate.server_input,
                    candidate.server_addr,
                    &candidate.carrier,
                    candidate.server_pub,
                    auth.as_ref(),
                ),
            )
            .await;
            let failure = match attempt {
                Ok(Ok(conn)) => {
                    chosen_index = Some(idx);
                    chosen_conn = Some(conn);
                    break;
                }
                Ok(Err(e)) => Some(e),
                Err(_) => Some(anyhow!(
                    "connect to {} ({}) timed out",
                    candidate.server_name,
                    candidate.server_addr
                )),
            };
            if let Some(e) = failure {
                if opts.verbose {
                    eprintln!(
                        "initial connect to {} ({}) failed: {e:#}",
                        candidate.server_name, candidate.server_addr
                    );
                }
                last_error = Some(e);
            }
        }
    }
    let (Some(chosen_index), Some(conn)) = (chosen_index, chosen_conn) else {
        let e = last_error.unwrap_or_else(|| anyhow!("no servers available"));
        status.set_error(format!("{e:#}"));
        return Err(e);
    };
    let mut active = candidates[chosen_index].clone();
    // Keep the selected server visible in UI status (including preconnected/
    // Android Auto mode, where the initial connect loop is skipped).
    status.set_server(&active.server_name);
    if let Some(ip) = conn.assigned_ip() {
        active.local_ip = ip;
    }
    if let Some(peer) = conn.peer_ip() {
        active.peer_ip = peer;
    }
    print_connected(&conn);

    let mut added_routes: Vec<String> = Vec::new();
    if active.configure {
        if let Err(e) = atp_node::tun::configure_interface(
            &ifname,
            active.local_ip,
            Some(active.peer_ip),
            &active.netmask,
            active.mtu,
        ) {
            let e = anyhow::Error::from(e)
                .context(format!("failed to configure TUN interface {ifname}"));
            status.set_error(format!("{e:#}"));
            return Err(e);
        }
        if let SocketAddr::V4(v4) = active.server_addr {
            if let Err(e) = atp_node::tun::ensure_server_bypass(*v4.ip()) {
                let e = anyhow::Error::from(e).context(
                    "cannot install a bypass route for the server; refusing to route the carrier into the tunnel",
                );
                status.set_error(format!("{e:#}"));
                return Err(e);
            }
        }
        let routes_trimmed = active.routes.trim();
        if !routes_trimmed.eq_ignore_ascii_case("none") && !routes_trimmed.is_empty() {
            for cidr in routes_trimmed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Err(e) = atp_node::tun::add_route(&ifname, cidr) {
                    for done in &added_routes {
                        let _ = atp_node::tun::remove_route(&ifname, done);
                    }
                    let e = anyhow::Error::from(e)
                        .context(format!("failed to add route {cidr} via {ifname}"));
                    status.set_error(format!("{e:#}"));
                    return Err(e);
                }
                added_routes.push(cidr.to_string());
            }
        }
        println!(
            "TUN {ifname} up: local {}, peer {}, netmask {}, mtu {}, routes {}",
            active.local_ip, active.peer_ip, active.netmask, active.mtu, active.routes
        );
    } else {
        println!("TUN {ifname} opened (no-config mode)");
    }

    let session_id = conn.session_id;
    let ticket = conn.ticket.clone();
    status.set_connected(&conn.label, conn.handshake_ms);

    let failover_targets: Vec<ReconnectTarget> = candidates
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != chosen_index)
        .map(|(_, options)| reconnect_target_from_l3(options, Some(status.clone())))
        .collect();
    let has_reconnect = ticket.as_ref().is_some_and(|t| !t.is_empty())
        || !failover_targets.is_empty()
        || !protocol_alternates.is_empty();
    let (tun_tx, tun_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    // With a reconnect supervisor, keep the session (streams/L3) alive
    // indefinitely while it retries; without one, use the short default grace.
    let carrier_lost_grace = if has_reconnect { 0 } else { 60 };
    let (node, mut node_task) = Node::spawn(
        conn.carrier,
        conn.session,
        NodeRole::Client,
        NodeConfig::client_l3(active.verbose, tun_tx)
            .with_l3_fec(active.l3_fec)
            .with_event_tx(event_tx)
            .with_carrier_lost_grace_secs(carrier_lost_grace),
    );
    let protocol_alternates: Vec<ReconnectTarget> = protocol_alternates
        .iter()
        .map(|options| reconnect_target_from_l3(options, Some(status.clone())))
        .collect();
    let reconnect_task = if has_reconnect {
        Some(spawn_reconnect(
            reconnect_target_from_l3(&active, Some(status.clone())),
            failover_targets,
            protocol_alternates,
            node.clone(),
            event_rx,
            ResumeCreds {
                session_id,
                ticket: ticket.unwrap_or_default(),
            },
        ))
    } else {
        None
    };
    let (mut reader, mut writer) = dev.split();

    let writer_task = tokio::spawn(async move {
        let mut rx = tun_rx;
        let mut errors: u64 = 0;
        while let Some(packet) = rx.recv().await {
            if let Err(e) = writer.write_packet(&packet).await {
                // A single malformed/oversized packet or transient EINTR/EIO
                // must never silently kill the TUN return path: log it and
                // keep draining packets, otherwise apps lose connectivity
                // while control-plane PING still works.
                errors = errors.saturating_add(1);
                if errors <= 5 || errors.is_multiple_of(200) {
                    eprintln!(
                        "TUN write error ({} bytes, {} total): {e}",
                        packet.len(),
                        errors
                    );
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    });

    // Tunnel RTT for the UI (encrypted ATP PING/PONG over the active carrier):
    // either periodic (desktop) or on demand via `ClientStatus::request_ping`
    // (Android shows the ping only after the user taps the label).
    let ping_node = node.clone();
    let ping_status = status.clone();
    let auto_ping = active.auto_ping;
    let ping_task = tokio::spawn(async move {
        async fn measure_once(
            node: &NodeHandle,
            status: &ClientStatus,
            auto_ping: bool,
            consecutive_failures: &mut u32,
        ) {
            if status.state() == crate::status::State::Connected {
                match node.ping().await {
                    Ok(ms) => {
                        *consecutive_failures = 0;
                        status.set_rtt(ms);
                    }
                    Err(_) => {
                        status.set_ping_failed();
                        if auto_ping {
                            *consecutive_failures = consecutive_failures.saturating_add(1);
                            if *consecutive_failures >= 2
                                && status.state() == crate::status::State::Connected
                            {
                                // Dead session/carrier that hasn't tripped the
                                // liveness timer yet: force a reconnect.
                                *consecutive_failures = 0;
                                status.request_reconnect();
                            }
                        }
                    }
                }
            } else {
                *consecutive_failures = 0;
                status.clear_ping_pending();
            }
        }
        let mut failures = 0u32;
        if auto_ping {
            tokio::time::sleep(Duration::from_millis(350)).await;
            measure_once(&ping_node, &ping_status, auto_ping, &mut failures).await;
        }
        loop {
            if auto_ping {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    _ = ping_status.wait_ping_request() => {}
                }
            } else {
                ping_status.wait_ping_request().await;
            }
            measure_once(&ping_node, &ping_status, auto_ping, &mut failures).await;
        }
    });

    // Health watchdog for clients without automatic UI pings (Android): probe
    // the active Node with an encrypted PING/PONG and force a reconnect (which
    // can fail over to another server) if the session stops answering.
    let health_node = node.clone();
    let health_status = status.clone();
    let health_task = tokio::spawn(async move {
        if auto_ping {
            return;
        }
        loop {
            tokio::time::sleep(Duration::from_secs(7)).await;
            if health_status.state() != crate::status::State::Connected {
                continue;
            }
            if health_node.ping().await.is_err()
                && health_status.state() == crate::status::State::Connected
            {
                health_status.request_reconnect();
            }
        }
    });

    let reconnect_node = node.clone();
    let reconnect_status = status.clone();
    let reconnect_watch_task = tokio::spawn(async move {
        loop {
            reconnect_status.wait_reconnect_request().await;
            if reconnect_node.drop_carrier().await.is_err() {
                break;
            }
        }
    });

    println!("L3 tunnel active: press Ctrl-C to stop");
    let mut buf = vec![0u8; 65536];
    let mut cancel = cancel;
    let mut unexpected: Option<String> = None;
    let reason = loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c(), if cancel.is_none() => break "Ctrl-C",
            _ = async {
                match cancel.as_mut() {
                    Some(rx) => {
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => break "stopped",
            _ = &mut node_task => {
                unexpected = Some("tunnel stopped unexpectedly".to_string());
                break "node stopped";
            }
            result = reader.read_packet(&mut buf) => match result {
                Ok(0) => {
                    unexpected = Some("TUN device closed".to_string());
                    break "TUN closed";
                }
                Ok(n) => {
                    if active.verbose {
                        eprintln!("tun: read {n} bytes");
                    }
                    // The v1 L3 plane is IPv4-only; drop IPv6 packets (Android
                    // routes ::/0 into the VPN to prevent leaks; apps fall back to v4).
                    if n < 20 || (buf[0] >> 4) != 4 {
                        continue;
                    }
                    if node.send_ip(buf[..n].to_vec()).await.is_err() {
                        unexpected = Some("tunnel node closed".to_string());
                        break "node closed";
                    }
                }
                Err(e) => {
                    eprintln!("TUN read error: {e}");
                    unexpected = Some(format!("TUN read error: {e}"));
                    break "TUN error";
                }
            }
        }
    };
    writer_task.abort();
    ping_task.abort();
    health_task.abort();
    reconnect_watch_task.abort();
    if let Some(task) = reconnect_task {
        task.abort();
    }
    // Ensure the node task (and its authenticated lease) is dropped promptly
    // when the tunnel is stopped by the user/caller.
    let _ = node.shutdown().await;
    if tokio::time::timeout(Duration::from_millis(800), &mut node_task)
        .await
        .is_err()
    {
        node_task.abort();
        let _ = node_task.await;
    }
    if active.configure {
        for cidr in &added_routes {
            if let Err(e) = atp_node::tun::remove_route(&ifname, cidr) {
                if active.verbose {
                    eprintln!("route cleanup {cidr} via {ifname}: {e}");
                }
            }
        }
    }
    if let Some(next) = status.switch_carrier() {
        println!("tun switching carrier to {next} ({reason})");
        return Ok(());
    }
    println!("tun stopped ({reason})");
    match unexpected {
        Some(msg) => {
            status.set_error(msg.clone());
            Err(anyhow!(msg))
        }
        None => {
            status.set_disconnected();
            Ok(())
        }
    }
}

/// Run a full L3/TUN client: raw IPv4 packets from the local TUN device are
/// sent as ATP datagrams and replies are written back to the TUN.
#[allow(clippy::too_many_arguments)]
pub async fn run_tun(
    server_input: &str,
    server_addr: SocketAddr,
    opts: &CarrierArgs,
    server_pub: [u8; 32],
    address: &str,
    peer: &str,
    netmask: &str,
    mtu: u16,
    routes: &str,
    no_config: bool,
    verbose: bool,
    l3_fec: Option<L3FecConfig>,
) -> Result<()> {
    if !(opts.is_tls() || opts.is_media()) {
        bail!("`atp tun` requires `--carrier tls` or `--carrier media`");
    }
    let local_ip: Ipv4Addr = address
        .parse()
        .with_context(|| format!("invalid --address {address}"))?;
    let peer_ip: Ipv4Addr = peer
        .parse()
        .with_context(|| format!("invalid --peer {peer}"))?;

    // Open the TUN device first (fail fast if not root), but do NOT configure
    // routes yet: carrier handshake must happen over the physical network.
    let dev = atp_node::tun::open_tun()
        .context("failed to open TUN device (run as root / administrator)")?;
    let options = L3Options {
        server_name: server_input.to_string(),
        server_input: server_input.to_string(),
        server_addr,
        carrier: opts.clone(),
        server_pub,
        local_ip,
        peer_ip,
        netmask: netmask.to_string(),
        mtu,
        routes: routes.to_string(),
        configure: !no_config,
        auto_ping: true,
        verbose,
        l3_fec,
        auth_token: None,
        device: None,
    };
    run_l3(dev, &options, None, Arc::new(ClientStatus::new())).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use atp_profile::Profile;

    fn server(profile: &Profile, name: &str, host: &str, port: u16) -> atp_profile::ServerProfile {
        let template = profile.servers[0].clone();
        let mut s = atp_profile::ServerProfile::default_for(host, &template.pubkey, name);
        s.port = port;
        s.tls.sni = template.tls.sni.clone();
        s
    }

    #[tokio::test]
    async fn l3_failover_plan_includes_compatible_servers_in_order() {
        let base =
            atp_profile::ServerProfile::default_for("127.0.0.1", &"11".repeat(32), "Primary");
        let profile = Profile {
            v: 2,
            name: "test".to_string(),
            servers: vec![
                base.clone(),
                server(
                    &Profile {
                        v: 2,
                        name: "x".into(),
                        servers: vec![base.clone()],
                    },
                    "Second",
                    "127.0.0.2",
                    443,
                ),
                server(
                    &Profile {
                        v: 2,
                        name: "x".into(),
                        servers: vec![base.clone()],
                    },
                    "Third",
                    "127.0.0.3",
                    443,
                ),
            ],
        };
        let (primary, failovers) = l3_options_with_failover(
            &profile,
            &profile.servers[0],
            Some("tls"),
            false,
            "none",
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(primary.server_name, "Primary");
        let names: Vec<String> = failovers.into_iter().map(|o| o.server_name).collect();
        assert_eq!(names, vec!["Second".to_string(), "Third".to_string()]);
    }

    #[tokio::test]
    async fn l3_failover_plan_skips_incompatible_tunnel_addresses() {
        let base =
            atp_profile::ServerProfile::default_for("127.0.0.1", &"22".repeat(32), "Primary");
        let mut media =
            atp_profile::ServerProfile::default_for("127.0.0.2", &"22".repeat(32), "MediaOnly");
        media.carrier = "media".to_string();
        let mut different =
            atp_profile::ServerProfile::default_for("127.0.0.3", &"22".repeat(32), "DifferentAddr");
        different.tls.address = "10.99.0.2".to_string();
        let profile = Profile {
            v: 2,
            name: "test".to_string(),
            servers: vec![base.clone(), media, different],
        };
        let (_, failovers) = l3_options_with_failover(
            &profile,
            &profile.servers[0],
            Some("tls"),
            false,
            "none",
            false,
            false,
        )
        .await
        .unwrap();
        let names: Vec<String> = failovers.into_iter().map(|o| o.server_name).collect();
        // MediaOnly uses TLS via the explicit carrier override, so it is
        // compatible; DifferentAddr has a different tunnel IP and must be
        // skipped.
        assert_eq!(names, vec!["MediaOnly".to_string()]);
    }

    #[tokio::test]
    async fn l3_plan_in_auto_protocol_mode_prepares_alternate_carrier() {
        let base =
            atp_profile::ServerProfile::default_for("127.0.0.1", &"12".repeat(32), "Primary");
        let profile = Profile {
            v: 3,
            name: "test".to_string(),
            servers: vec![base],
        };
        let plan = l3_plan_with_failover(
            &profile,
            &profile.servers[0],
            Some("tls"),
            true,
            false,
            "none",
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(plan.primary.carrier.carrier, "tls");
        assert_eq!(plan.primary.local_ip, Ipv4Addr::new(10, 7, 0, 2));
        assert!(plan.failovers.is_empty());
        assert_eq!(plan.protocol_alternates.len(), 1);
        let alt = &plan.protocol_alternates[0];
        assert_eq!(alt.carrier.carrier, "media");
        assert_eq!(alt.local_ip, Ipv4Addr::new(10, 8, 0, 2));

        // Explicit carrier mode must not prepare a protocol fallback.
        let plan = l3_plan_with_failover(
            &profile,
            &profile.servers[0],
            Some("media"),
            false,
            false,
            "none",
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(plan.primary.carrier.carrier, "media");
        assert!(plan.protocol_alternates.is_empty());

        assert_eq!(normalize_carrier_override(Some("auto")).unwrap(), None);
        assert_eq!(
            normalize_carrier_override(Some("MEDIA")).unwrap(),
            Some("media".to_string())
        );
    }
}
