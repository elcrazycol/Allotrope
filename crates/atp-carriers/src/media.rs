//! M3 carrier: DTLS 1.2 + SRTP over UDP ("WebRTC media" transport).
//!
//! Wire image:
//! * UDP port carries a real DTLS 1.2 handshake with `use_srtp` extension
//!   (profiles `SRTP_AEAD_AES_128_GCM` / `SRTP_AES128_CM_HMAC_SHA1_80`) and
//!   self-signed certificates, as WebRTC peers do.
//! * After the handshake, SRTP master keys are exported via
//!   `EXTRACTOR-dtls_srtp` (RFC 5764); tunnel envelopes `[kind][payload]` are
//!   sent as RTP payloads protected by a real SRTP context (RFC 3711 / 7714).
//! * STUN Binding Requests receive a valid Binding Success Response
//!   (XOR-MAPPED-ADDRESS), so the port looks like an ICE / media endpoint.
//! * Plain garbage and undecryptable datagrams are dropped.
//!
//! M3 is a functional PoC: it does not implement ICE/DTLS renegotiation,
//! RTCP, or media-profile traffic shaping yet.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use util::conn::Conn;
use util::KeyingMaterialExporter;
use webrtc_dtls::config::{Config as DtlsConfig, ExtendedMasterSecretType};
use webrtc_dtls::conn::DTLSConn;
use webrtc_dtls::crypto::Certificate;
use webrtc_dtls::extension::extension_use_srtp::SrtpProtectionProfile as DtlsSrtpProfile;
use webrtc_srtp::context::Context as SrtpContext;
use webrtc_srtp::option::{
    srtcp_no_replay_protection, srtp_no_replay_protection, srtp_replay_protection,
};
use webrtc_srtp::protection_profile::ProtectionProfile;

use crate::stun::stun_binding_response;
use crate::{bind_udp, bind_udp_client, unwrap, wrap, Carrier, DEFAULT_RECV_BUF};

const DTLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RTP_HEADER_LEN: usize = 12;
/// 48 kHz Opus-style payload type; timestamp advances by 20 ms (960 ticks).
const RTP_PAYLOAD_TYPE: u8 = 111;
const RTP_TIMESTAMP_STEP: u32 = 960;
/// One-byte RTP header extension profile (RFC 5285), as used by WebRTC.
const RTP_EXT_PROFILE: u16 = 0xBEDE;
const SRTP_REPLAY_WINDOW: usize = 64;
const DTLS_CERT_NAME: &str = "media.allotrope.local";
const SRTP_EXPORT_LABEL: &str = "EXTRACTOR-dtls_srtp";

/// Traffic shaping profile for the media carrier.
///
/// To keep interactive packets from looking like fixed-size tunnel frames, the
/// sender adds an RFC 5285 RTP header extension (zero padding bytes, profile
/// `0xBEDE`) so that small ATP frames match typical media packet sizes:
/// * `Voice`: interactive frames are padded to 140–220 bytes;
/// * `Video`: interactive frames are padded to 900–1200 bytes.
///
/// Bulk streams (`DATA_STREAM`) and ACKs are not padded. The receiver strips
/// the extension transparently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MediaShaping {
    #[default]
    Plain,
    Voice,
    Video,
}

impl MediaShaping {
    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "plain" | "off" | "none" => Some(Self::Plain),
            "voice" | "audio" => Some(Self::Voice),
            "video" => Some(Self::Video),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Voice => "voice",
            Self::Video => "video",
        }
    }

    fn pad_range(&self) -> Option<(usize, usize)> {
        match self {
            Self::Plain => None,
            Self::Voice => Some((140, 220)),
            Self::Video => Some((900, 1200)),
        }
    }
}

/// Only small interactive frames are padded (ATP frame types: DATAGRAM, FEC
/// data/parity, PING, PONG, CTRL). Data streams and ACKs stay compact.
fn should_shape_envelope(envelope: &[u8]) -> bool {
    matches!(
        envelope,
        [crate::KIND_FRAME, ftype, ..] if matches!(*ftype, 1 | 4 | 5 | 6 | 7 | 8)
    )
}

fn random_pad_target(lo: usize, hi: usize) -> usize {
    if hi <= lo {
        return lo;
    }
    let span = (hi - lo + 1) as u32;
    lo + (rand::random::<u32>() % span) as usize
}

/// Build an RTP packet (fixed header + optional header-extension padding +
/// payload) ready for SRTP encryption.
fn build_rtp_packet(
    seq: u16,
    timestamp: u32,
    ssrc: u32,
    envelope: &[u8],
    shaping: MediaShaping,
) -> Vec<u8> {
    let mut ext_zeros = 0usize;
    if let Some((lo, hi)) = shaping.pad_range() {
        if should_shape_envelope(envelope) {
            let target = random_pad_target(lo, hi);
            let base = RTP_HEADER_LEN + envelope.len();
            if target > base + 4 {
                // 4-byte extension header + data rounded up to 32-bit words.
                ext_zeros = (target - base - 4 + 3) & !3;
            }
        }
    }
    let has_ext = ext_zeros > 0;
    let mut packet = Vec::with_capacity(
        RTP_HEADER_LEN + if has_ext { 4 + ext_zeros } else { 0 } + envelope.len(),
    );
    // V=2; X bit set when the padding extension is present.
    packet.push(if has_ext { 0x90 } else { 0x80 });
    packet.push(RTP_PAYLOAD_TYPE & 0x7F);
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&timestamp.to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    if has_ext {
        packet.extend_from_slice(&RTP_EXT_PROFILE.to_be_bytes());
        packet.extend_from_slice(&((ext_zeros / 4) as u16).to_be_bytes());
        packet.resize(packet.len() + ext_zeros, 0u8);
    }
    packet.extend_from_slice(envelope);
    packet
}

/// Extract the RTP payload from a decrypted RTP packet, skipping CSRC entries,
/// header extensions (X bit) and RTP padding (P bit).
fn rtp_payload(plain: &[u8]) -> Option<&[u8]> {
    if plain.len() < RTP_HEADER_LEN || !is_rtp_like(plain[0]) {
        return None;
    }
    let cc = (plain[0] & 0x0F) as usize;
    let mut offset = RTP_HEADER_LEN + cc * 4;
    if offset > plain.len() {
        return None;
    }
    if plain[0] & 0x10 != 0 {
        if offset + 4 > plain.len() {
            return None;
        }
        let words = u16::from_be_bytes([plain[offset + 2], plain[offset + 3]]) as usize;
        offset = offset.checked_add(4 + words * 4)?;
        if offset > plain.len() {
            return None;
        }
    }
    let mut end = plain.len();
    if plain[0] & 0x20 != 0 {
        if end <= offset {
            return None;
        }
        let pad = plain[end - 1] as usize;
        if pad == 0 || end - pad < offset {
            return None;
        }
        end -= pad;
    }
    Some(&plain[offset..end])
}

/// webrtc-dtls uses rustls internally and needs a process-level crypto
/// provider when rustls is built without its default backend selection.
#[allow(deprecated)] // ring provider: no PQ TLS needed here; ATP OSH handles PQ
fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn is_dtls_record(first: u8) -> bool {
    // change_cipher_spec (20), alert (21), handshake (22), application_data (23)
    matches!(first, 20..=23)
}

fn is_rtp_like(first: u8) -> bool {
    // RTP version 2.
    (first & 0xC0) == 0x80
}

fn random_rtp_params() -> (u16, u32, u32) {
    let mut b = [0u8; 10];
    OsRng.fill_bytes(&mut b);
    let seq = u16::from_be_bytes([b[0], b[1]]);
    let timestamp = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
    let ssrc = u32::from_be_bytes([b[6], b[7], b[8], b[9]]);
    (seq, timestamp, ssrc)
}

// ---------------------------------------------------------------------------
// util::Conn adapter backed by a shared UDP socket and a per-peer datagram queue
// ---------------------------------------------------------------------------

struct PeerConn {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    inbound: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

#[async_trait]
impl Conn for PeerConn {
    async fn connect(&self, _addr: SocketAddr) -> util::Result<()> {
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> util::Result<usize> {
        let mut rx = self.inbound.lock().await;
        match rx.recv().await {
            Some(pkt) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            None => {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "DTLS peer channel closed").into())
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> util::Result<(usize, SocketAddr)> {
        let n = self.recv(buf).await?;
        Ok((n, self.peer))
    }

    async fn send(&self, buf: &[u8]) -> util::Result<usize> {
        Ok(self.socket.send_to(buf, self.peer).await?)
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> util::Result<usize> {
        Ok(self.socket.send_to(buf, target).await?)
    }

    fn local_addr(&self) -> util::Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }

    async fn close(&self) -> util::Result<()> {
        // The UDP socket is shared; do not close it here.
        Ok(())
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

// ---------------------------------------------------------------------------
// DTLS config + SRTP key derivation
// ---------------------------------------------------------------------------

fn new_dtls_certificate() -> io::Result<Certificate> {
    Certificate::generate_self_signed(vec![DTLS_CERT_NAME.to_string()])
        .map_err(|e| io::Error::other(format!("DTLS certificate generation failed: {e}")))
}

fn dtls_config(is_client: bool, certificate: Certificate) -> DtlsConfig {
    DtlsConfig {
        certificates: vec![certificate],
        srtp_protection_profiles: vec![
            DtlsSrtpProfile::Srtp_Aead_Aes_128_Gcm,
            DtlsSrtpProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
        ],
        extended_master_secret: ExtendedMasterSecretType::Require,
        insecure_skip_verify: is_client,
        server_name: if is_client {
            DTLS_CERT_NAME.to_string()
        } else {
            String::new()
        },
        flight_interval: Duration::from_millis(100),
        ..Default::default()
    }
}

struct SrtpPair {
    local: SrtpContext,
    remote: SrtpContext,
    profile: ProtectionProfile,
}

fn map_profile(profile: DtlsSrtpProfile) -> io::Result<ProtectionProfile> {
    match profile {
        DtlsSrtpProfile::Srtp_Aead_Aes_128_Gcm => Ok(ProtectionProfile::AeadAes128Gcm),
        DtlsSrtpProfile::Srtp_Aes128_Cm_Hmac_Sha1_80 => Ok(ProtectionProfile::Aes128CmHmacSha1_80),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("peer selected an unsupported SRTP profile: {other:?}"),
        )),
    }
}

async fn derive_srtp_pair(dtls: &DTLSConn, is_client: bool) -> io::Result<SrtpPair> {
    let profile = map_profile(dtls.selected_srtpprotection_profile())?;
    let key_len = profile.key_len();
    let salt_len = profile.salt_len();
    let material_len = 2 * (key_len + salt_len);

    let state = dtls.connection_state().await;
    let material = state
        .export_keying_material(SRTP_EXPORT_LABEL, &[], material_len)
        .await
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("failed to export DTLS-SRTP keying material: {e}"),
            )
        })?;
    if material.len() < material_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short DTLS-SRTP keying material",
        ));
    }

    // RFC 5764 §4.2: client_write_key, server_write_key,
    // client_write_salt, server_write_salt.
    let client_key = &material[..key_len];
    let server_key = &material[key_len..2 * key_len];
    let client_salt = &material[2 * key_len..2 * key_len + salt_len];
    let server_salt = &material[2 * key_len + salt_len..material_len];

    let (local_key, local_salt, remote_key, remote_salt) = if is_client {
        (client_key, client_salt, server_key, server_salt)
    } else {
        (server_key, server_salt, client_key, client_salt)
    };

    let local = SrtpContext::new(
        local_key,
        local_salt,
        profile,
        Some(srtp_no_replay_protection()),
        Some(srtcp_no_replay_protection()),
    )
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("local SRTP context: {e}"),
        )
    })?;

    let remote = SrtpContext::new(
        remote_key,
        remote_salt,
        profile,
        Some(srtp_replay_protection(SRTP_REPLAY_WINDOW)),
        Some(srtcp_no_replay_protection()),
    )
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("remote SRTP context: {e}"),
        )
    })?;

    Ok(SrtpPair {
        local,
        remote,
        profile,
    })
}

// ---------------------------------------------------------------------------
// MediaCarrier
// ---------------------------------------------------------------------------

/// DTLS-SRTP carrier implementing the common [`Carrier`] contract.
pub struct MediaCarrier {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    local_ctx: SrtpContext,
    remote_ctx: SrtpContext,
    inbound: mpsc::UnboundedReceiver<Vec<u8>>,
    seq: u16,
    timestamp: u32,
    ssrc: u32,
    profile: ProtectionProfile,
    shaping: MediaShaping,
    /// Keeps the DTLS connection object alive for the session lifetime.
    _dtls: DTLSConn,
    /// Client-side router task; aborted when the carrier is dropped.
    router: Option<JoinHandle<()>>,
}

impl Drop for MediaCarrier {
    fn drop(&mut self) {
        if let Some(router) = &self.router {
            router.abort();
        }
    }
}

impl MediaCarrier {
    /// Negotiated SRTP protection profile name.
    pub fn profile_name(&self) -> &'static str {
        match self.profile {
            ProtectionProfile::AeadAes128Gcm => "SRTP_AEAD_AES_128_GCM",
            ProtectionProfile::Aes128CmHmacSha1_80 => "SRTP_AES128_CM_HMAC_SHA1_80",
            _ => "SRTP",
        }
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn shaping(&self) -> MediaShaping {
        self.shaping
    }

    fn build_rtp(&mut self, envelope: &[u8]) -> Vec<u8> {
        let packet = build_rtp_packet(self.seq, self.timestamp, self.ssrc, envelope, self.shaping);
        self.seq = self.seq.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(RTP_TIMESTAMP_STEP);
        packet
    }

    fn decrypt_datagram(&mut self, datagram: &[u8]) -> Option<(u8, Vec<u8>)> {
        if datagram.len() <= RTP_HEADER_LEN || !is_rtp_like(datagram[0]) {
            return None;
        }
        let plain = self.remote_ctx.decrypt_rtp(datagram).ok()?;
        let payload = rtp_payload(&plain)?;
        let (kind, data) = unwrap(payload).ok()?;
        Some((kind, data.to_vec()))
    }
}

#[async_trait]
impl Carrier for MediaCarrier {
    async fn send(&mut self, kind: u8, payload: &[u8]) -> io::Result<()> {
        let envelope = wrap(kind, payload);
        let rtp = self.build_rtp(&envelope);
        let srtp = self
            .local_ctx
            .encrypt_rtp(&rtp)
            .map_err(|e| io::Error::other(format!("SRTP encrypt failed: {e}")))?;
        self.socket.send_to(&srtp, self.peer).await.map(|_| ())
    }

    async fn recv(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        loop {
            let Some(datagram) = self.inbound.recv().await else {
                return Ok(None);
            };
            if let Some(item) = self.decrypt_datagram(&datagram) {
                return Ok(Some(item));
            }
            // Undecryptable / replayed / non-RTP datagram: drop and keep waiting.
        }
    }

    fn try_recv(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        loop {
            match self.inbound.try_recv() {
                Ok(datagram) => {
                    if let Some(item) = self.decrypt_datagram(&datagram) {
                        return Ok(Some(item));
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => return Ok(None),
                Err(mpsc::error::TryRecvError::Disconnected) => return Ok(None),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

fn spawn_client_router(
    socket: Arc<UdpSocket>,
    server: SocketAddr,
    dtls_tx: mpsc::UnboundedSender<Vec<u8>>,
    media_tx: mpsc::UnboundedSender<Vec<u8>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, from) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => continue,
            };
            if n == 0 || from != server {
                continue;
            }
            let first = buf[0];
            let pkt = buf[..n].to_vec();
            if is_dtls_record(first) {
                let _ = dtls_tx.send(pkt);
            } else if is_rtp_like(first) {
                let _ = media_tx.send(pkt);
            }
        }
    })
}

/// Connect to a media server over UDP, complete a DTLS 1.2 handshake with
/// `use_srtp`, derive SRTP keys and return the carrier with `Plain` shaping.
pub async fn connect_media(server: SocketAddr) -> io::Result<MediaCarrier> {
    connect_media_with_shaping(server, MediaShaping::Plain).await
}

struct AbortOnDrop(Option<JoinHandle<()>>);

impl AbortOnDrop {
    fn new(handle: JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    fn take(&mut self) -> Option<JoinHandle<()>> {
        self.0.take()
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Like [`connect_media`], with an outbound media shaping profile.
pub async fn connect_media_with_shaping(
    server: SocketAddr,
    shaping: MediaShaping,
) -> io::Result<MediaCarrier> {
    ensure_crypto_provider();
    let bind_addr: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().expect("valid IPv6 bind addr")
    } else {
        "0.0.0.0:0".parse().expect("valid IPv4 bind addr")
    };
    let socket = Arc::new(bind_udp_client(bind_addr, DEFAULT_RECV_BUF, server)?);
    let (dtls_tx, dtls_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (media_tx, media_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    // Guard aborts the UDP router task if the DTLS handshake is cancelled
    // (e.g. ping probe timeout), otherwise its socket FD would leak forever.
    let mut router = AbortOnDrop::new(spawn_client_router(
        Arc::clone(&socket),
        server,
        dtls_tx,
        media_tx,
    ));

    let conn = Arc::new(PeerConn {
        socket: Arc::clone(&socket),
        peer: server,
        inbound: Mutex::new(dtls_rx),
    });
    let config = dtls_config(true, new_dtls_certificate()?);
    let dtls = timeout(
        DTLS_HANDSHAKE_TIMEOUT,
        DTLSConn::new(conn, config, true, None),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS handshake timed out"))?
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DTLS handshake failed: {e}"),
        )
    })?;

    let pair = derive_srtp_pair(&dtls, true).await?;
    let (seq, timestamp, ssrc) = random_rtp_params();

    Ok(MediaCarrier {
        socket,
        peer: server,
        local_ctx: pair.local,
        remote_ctx: pair.remote,
        inbound: media_rx,
        seq,
        timestamp,
        ssrc,
        profile: pair.profile,
        shaping,
        _dtls: dtls,
        router: router.take(),
    })
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

struct PeerEntry {
    dtls_tx: mpsc::UnboundedSender<Vec<u8>>,
    media_tx: mpsc::UnboundedSender<Vec<u8>>,
}

/// UDP listener for the media carrier: demultiplexes STUN / DTLS / SRTP,
/// performs a DTLS handshake per peer and yields SRTP-backed carriers.
pub struct MediaListener {
    local_addr: SocketAddr,
    established: mpsc::Receiver<MediaCarrier>,
}

impl MediaListener {
    /// Bind with `Plain` outbound shaping.
    pub async fn bind(bind: SocketAddr) -> io::Result<Self> {
        Self::bind_with_shaping(bind, MediaShaping::Plain).await
    }

    /// Bind with a shaping profile applied to outbound interactive frames of
    /// every accepted session.
    pub async fn bind_with_shaping(bind: SocketAddr, shaping: MediaShaping) -> io::Result<Self> {
        ensure_crypto_provider();
        let socket = Arc::new(bind_udp(bind, DEFAULT_RECV_BUF)?);
        let local_addr = socket.local_addr()?;
        let server_cert = new_dtls_certificate()?;
        let (established_tx, established_rx) = mpsc::channel::<MediaCarrier>(64);
        tokio::spawn(media_router(socket, server_cert, shaping, established_tx));
        Ok(Self {
            local_addr,
            established: established_rx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Wait for the next peer whose DTLS handshake and SRTP key export succeeded.
    pub async fn accept(&mut self) -> Option<MediaCarrier> {
        self.established.recv().await
    }
}

async fn media_router(
    socket: Arc<UdpSocket>,
    server_cert: Certificate,
    shaping: MediaShaping,
    established_tx: mpsc::Sender<MediaCarrier>,
) {
    let mut peers: HashMap<SocketAddr, PeerEntry> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, addr) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        if n == 0 {
            continue;
        }
        let packet = &buf[..n];
        let first = packet[0];

        // STUN Binding Requests get a Binding Success Response (decoy ICE endpoint).
        if let Some(resp) = stun_binding_response(packet, addr) {
            let _ = socket.send_to(&resp, addr).await;
            continue;
        }

        if is_dtls_record(first) {
            if let std::collections::hash_map::Entry::Vacant(entry) = peers.entry(addr) {
                let (dtls_tx, dtls_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                let (media_tx, media_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                entry.insert(PeerEntry {
                    dtls_tx: dtls_tx.clone(),
                    media_tx,
                });
                let socket_clone = Arc::clone(&socket);
                let cert = server_cert.clone();
                let est_tx = established_tx.clone();
                tokio::spawn(async move {
                    match accept_peer_dtls(socket_clone, addr, dtls_rx, media_rx, cert, shaping)
                        .await
                    {
                        Ok(carrier) => {
                            let _ = est_tx.send(carrier).await;
                        }
                        Err(_) => {
                            // Handshake failed or timed out; the peer entry is
                            // cleaned up lazily on the next failed send.
                        }
                    }
                });
            }
            let send_failed = match peers.get(&addr) {
                Some(peer) => peer.dtls_tx.send(packet.to_vec()).is_err(),
                None => false,
            };
            if send_failed {
                peers.remove(&addr);
            }
        } else if is_rtp_like(first) {
            let send_failed = match peers.get(&addr) {
                Some(peer) => peer.media_tx.send(packet.to_vec()).is_err(),
                None => false,
            };
            if send_failed {
                peers.remove(&addr);
            }
        }
        // Anything else is silently dropped, like a real media port.
    }
}

async fn accept_peer_dtls(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    dtls_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    media_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    cert: Certificate,
    shaping: MediaShaping,
) -> io::Result<MediaCarrier> {
    let conn = Arc::new(PeerConn {
        socket: Arc::clone(&socket),
        peer,
        inbound: Mutex::new(dtls_rx),
    });
    let config = dtls_config(false, cert);
    let dtls = timeout(
        DTLS_HANDSHAKE_TIMEOUT,
        DTLSConn::new(conn, config, false, None),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS handshake timed out"))?
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DTLS accept failed: {e}"),
        )
    })?;

    let pair = derive_srtp_pair(&dtls, false).await?;
    let (seq, timestamp, ssrc) = random_rtp_params();

    Ok(MediaCarrier {
        socket,
        peer,
        local_ctx: pair.local,
        remote_ctx: pair.remote,
        inbound: media_rx,
        seq,
        timestamp,
        ssrc,
        profile: pair.profile,
        shaping,
        _dtls: dtls,
        router: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KIND_FRAME;

    #[tokio::test]
    async fn dtls_srtp_roundtrip_and_stun_decoy() {
        let mut listener = MediaListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr();

        let server = tokio::spawn(async move {
            let mut carrier = timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("accept timeout")
                .expect("carrier");
            let (kind, payload) = timeout(Duration::from_secs(5), carrier.recv())
                .await
                .expect("recv timeout")
                .unwrap()
                .unwrap();
            carrier.send(kind, &payload).await.unwrap();
        });

        let mut client = timeout(Duration::from_secs(5), connect_media(addr))
            .await
            .expect("connect timeout")
            .unwrap();
        assert!(
            client.profile_name() == "SRTP_AEAD_AES_128_GCM"
                || client.profile_name() == "SRTP_AES128_CM_HMAC_SHA1_80"
        );

        client.send(KIND_FRAME, b"hello dtls-srtp").await.unwrap();
        let (kind, payload) = timeout(Duration::from_secs(5), client.recv())
            .await
            .expect("recv timeout")
            .unwrap()
            .unwrap();
        assert_eq!(kind, KIND_FRAME);
        assert_eq!(payload, b"hello dtls-srtp");
        server.await.unwrap();

        // STUN probe to the same UDP port gets a valid Binding Success Response.
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        probe.connect(addr).await.unwrap();
        let mut req = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        req.extend_from_slice(&[0x42; 12]);
        probe.send(&req).await.unwrap();
        let mut buf = [0u8; 128];
        let _n = timeout(Duration::from_secs(2), probe.recv(&mut buf))
            .await
            .expect("STUN timeout")
            .unwrap();
        assert_eq!(&buf[..2], &[0x01, 0x01]);
        assert_eq!(&buf[8..20], &[0x42; 12]);
    }

    #[tokio::test]
    async fn plain_garbage_is_dropped_and_does_not_break_service() {
        let mut listener = MediaListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr();

        let junk = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        junk.send_to(b"not dtls, not rtp, not stun", addr)
            .await
            .unwrap();
        junk.send_to(&[0x80, 0x6f, 0x00, 0x01, 0, 0, 0, 0], addr)
            .await
            .unwrap();

        let server = tokio::spawn(async move {
            let carrier = timeout(Duration::from_secs(5), listener.accept()).await;
            carrier
        });
        let client = timeout(Duration::from_secs(5), connect_media(addr))
            .await
            .expect("connect timeout")
            .unwrap();
        assert_eq!(client.profile_name(), "SRTP_AEAD_AES_128_GCM");
        drop(client);
        let accepted = server.await.unwrap().expect("accept timeout");
        assert!(accepted.is_some());
    }

    #[test]
    fn shaping_pads_interactive_frames_and_strips_extension() {
        let env = vec![KIND_FRAME, 1, 0xaa, 0xbb, 0xcc]; // DataDgram frame marker

        let plain = build_rtp_packet(7, 960, 42, &env, MediaShaping::Plain);
        assert_eq!(plain[0], 0x80);
        assert_eq!(plain.len(), 12 + env.len());
        assert_eq!(rtp_payload(&plain).unwrap(), &env[..]);

        let voice = build_rtp_packet(7, 960, 42, &env, MediaShaping::Voice);
        assert_eq!(voice[0] & 0x10, 0x10); // X bit set
        assert!(
            (140..=223).contains(&voice.len()),
            "voice len {}",
            voice.len()
        );
        assert_eq!(rtp_payload(&voice).unwrap(), &env[..]);

        let video = build_rtp_packet(7, 960, 42, &env, MediaShaping::Video);
        assert_eq!(video[0] & 0x10, 0x10);
        assert!(
            (900..=1203).contains(&video.len()),
            "video len {}",
            video.len()
        );
        assert_eq!(rtp_payload(&video).unwrap(), &env[..]);

        // Bulk DATA_STREAM frames and ACKs are not padded.
        let mut bulk_env = vec![KIND_FRAME, 2];
        bulk_env.extend_from_slice(&[0u8; 64]);
        let bulk = build_rtp_packet(8, 960, 42, &bulk_env, MediaShaping::Voice);
        assert_eq!(bulk[0], 0x80);
        assert_eq!(bulk.len(), 12 + bulk_env.len());

        let mut ack_env = vec![KIND_FRAME, 3];
        ack_env.extend_from_slice(&[0u8; 20]);
        let ack = build_rtp_packet(9, 960, 42, &ack_env, MediaShaping::Video);
        assert_eq!(ack[0], 0x80);

        // Parsing rejects truncated/invalid packets.
        assert!(rtp_payload(&voice[..10]).is_none());
        assert!(rtp_payload(&[0u8; 12]).is_none());
    }

    #[tokio::test]
    async fn voice_and_video_shaping_roundtrip_over_srtp() {
        let mut listener =
            MediaListener::bind_with_shaping("127.0.0.1:0".parse().unwrap(), MediaShaping::Voice)
                .await
                .unwrap();
        let addr = listener.local_addr();

        let server = tokio::spawn(async move {
            let mut carrier = timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("accept timeout")
                .expect("carrier");
            assert_eq!(carrier.shaping(), MediaShaping::Voice);
            let (kind, payload) = timeout(Duration::from_secs(5), carrier.recv())
                .await
                .expect("recv timeout")
                .unwrap()
                .unwrap();
            carrier.send(kind, &payload).await.unwrap();
        });

        let mut client = timeout(
            Duration::from_secs(5),
            connect_media_with_shaping(addr, MediaShaping::Video),
        )
        .await
        .expect("connect timeout")
        .unwrap();
        assert_eq!(client.shaping(), MediaShaping::Video);

        // A small DataDgram-looking ATP frame: padded to video size outbound,
        // voice size on the reply, and stripped transparently on both sides.
        let payload = vec![1u8, 0xde, 0xad, 0xbe, 0xef];
        client.send(KIND_FRAME, &payload).await.unwrap();
        let (kind, got) = timeout(Duration::from_secs(5), client.recv())
            .await
            .expect("recv timeout")
            .unwrap()
            .unwrap();
        assert_eq!(kind, KIND_FRAME);
        assert_eq!(got, payload);
        server.await.unwrap();
    }
}
