//! M2 carrier: TLS 1.3 + HTTP/1.1 WebSocket, with a decoy website.
//!
//! Wire behavior on port 443/tcp looks like ordinary HTTPS traffic to the
//! decoy site:
//! * non-upgrade HTTP requests (probes, browsers) receive the decoy website;
//! * `GET <ws_path>` with standard WebSocket upgrade headers receives `101`;
//!   binary WebSocket messages then carry ATP envelopes `[kind][payload]`.
//!
//! The OSH handshake is the first binary message; no tunnel state is exposed
//! to unauthenticated clients beyond the WebSocket endpoint that the decoy
//! page itself uses.

use std::fs::File;
use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::decoy::{parse_http_head, ws_handshake_key, ws_upgrade_response, DecoySite};
use crate::{wrap, Carrier};

pub const DEFAULT_WS_PATH: &str = "/api/events";
const MAX_HTTP_HEAD: usize = 16 * 1024;
const MAX_WS_MESSAGE: usize = 64 << 20;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Client-side TLS/WS carrier options.
#[derive(Clone, Debug)]
pub struct TlsClientOptions {
    pub server: SocketAddr,
    /// SNI / certificate DNS name (e.g. `decoy.example.com` or `localhost`).
    pub sni: String,
    pub ws_path: String,
    /// Extra root certificate (PEM) to trust, e.g. the dev CA `ca.pem`.
    pub ca_pem: Option<PathBuf>,
    pub timeout: Duration,
}

impl TlsClientOptions {
    pub fn new(server: SocketAddr, sni: impl Into<String>) -> Self {
        Self {
            server,
            sni: sni.into(),
            ws_path: DEFAULT_WS_PATH.to_string(),
            ca_pem: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// Plain HTTP response returned by an optional [`HttpHandler`].
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

/// Optional hook for extra HTTPS routes on the TLS listener (for example
/// subscription downloads). Returning `None` falls through to the decoy site.
pub type HttpHandler = Arc<dyn Fn(&str, &str) -> Option<HttpResponse> + Send + Sync>;

/// Server-side TLS/WS listener options.
#[derive(Clone)]
pub struct TlsServerOptions {
    pub bind: SocketAddr,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub ws_path: String,
    pub handshake_timeout: Duration,
    pub http_handler: Option<HttpHandler>,
}

impl std::fmt::Debug for TlsServerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerOptions")
            .field("bind", &self.bind)
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("ws_path", &self.ws_path)
            .field("handshake_timeout", &self.handshake_timeout)
            .field(
                "http_handler",
                &self.http_handler.as_ref().map(|_| "<handler>"),
            )
            .finish()
    }
}

impl TlsServerOptions {
    pub fn new(
        bind: SocketAddr,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            bind,
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            ws_path: DEFAULT_WS_PATH.to_string(),
            handshake_timeout: DEFAULT_TIMEOUT,
            http_handler: None,
        }
    }
}

pub type TlsWsClientStream = WsTransport<tokio_rustls::client::TlsStream<TcpStream>>;
pub type TlsWsServerStream = WsTransport<tokio_rustls::server::TlsStream<TcpStream>>;

// ---------------------------------------------------------------------------
// Generic WebSocket transport over any TLS stream
// ---------------------------------------------------------------------------

/// WebSocket-backed [`Carrier`] with a background reader task so that
/// [`Carrier::recv`] is cancel-safe (mpsc receive).
pub struct WsTransport<S> {
    sink: SplitSink<WebSocketStream<S>, Message>,
    inbound: mpsc::Receiver<io::Result<(u8, Vec<u8>)>>,
    reader: JoinHandle<()>,
}

impl<S> Drop for WsTransport<S> {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl<S> WsTransport<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn new(ws: WebSocketStream<S>) -> Self {
        let (sink, mut stream) = ws.split();
        let (tx, rx) = mpsc::channel(256);
        let reader = tokio::spawn(async move {
            while let Some(item) = stream.next().await {
                match item {
                    Ok(Message::Binary(data)) => {
                        let Some((&kind, payload)) = data.split_first() else {
                            continue;
                        };
                        if tx.send(Ok((kind, payload.to_vec()))).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => {
                        // Text/ping/pong frames are handled/ignored by the WS layer.
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                e.to_string(),
                            )))
                            .await;
                        break;
                    }
                }
            }
        });
        Self {
            sink,
            inbound: rx,
            reader,
        }
    }
}

#[async_trait]
impl<S> Carrier for WsTransport<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    async fn send(&mut self, kind: u8, payload: &[u8]) -> io::Result<()> {
        let datagram = wrap(kind, payload);
        self.sink
            .send(Message::Binary(datagram.into()))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e.to_string()))
    }

    async fn recv(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        match self.inbound.recv().await {
            Some(Ok(item)) => Ok(Some(item)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    fn try_recv(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        match self.inbound.try_recv() {
            Ok(Ok(item)) => Ok(Some(item)),
            Ok(Err(e)) => Err(e),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Ok(None),
        }
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

fn load_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("cannot open {}: {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad PEM certs: {e}")))
}

fn load_private_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    let file = File::open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("cannot open {}: {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad PEM key: {e}")))?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no private key found in {}", path.display()),
            )
        })
}

#[allow(deprecated)] // ring provider: no post-quantum TLS yet; ATP uses its own hybrid PQ KEM (OSH)
fn build_client_config(ca_pem: Option<&Path>) -> io::Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_pem {
        for cert in load_certs(path)? {
            roots.add(cert).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid CA certificate: {e}"),
                )
            })?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("TLS config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[allow(deprecated)] // see build_client_config
fn build_server_config(cert_path: &Path, key_path: &Path) -> io::Result<ServerConfig> {
    let certs = load_certs(cert_path)?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate file contains no certificates",
        ));
    }
    let key = load_private_key(key_path)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("TLS config error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid cert/key: {e}"))
        })?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Read an HTTP head (up to CRLFCRLF) one byte at a time so that no bytes
/// belonging to the following protocol (WebSocket frames) are consumed.
async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed during HTTP head",
            ));
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HTTP_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP head too large",
            ));
        }
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

/// Connect to the server over TLS 1.3, perform the WebSocket upgrade and
/// return the carrier stream.
pub async fn connect_tls_ws(opts: TlsClientOptions) -> io::Result<TlsWsClientStream> {
    let config = build_client_config(opts.ca_pem.as_deref())?;
    let connector = TlsConnector::from(Arc::new(config));

    let tcp = tokio::time::timeout(opts.timeout, TcpStream::connect(opts.server))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))??;
    let _ = tcp.set_nodelay(true);

    let server_name = ServerName::try_from(opts.sni.clone())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI server name"))?;
    let mut tls = tokio::time::timeout(opts.timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;

    let ws_path = if opts.ws_path.is_empty() {
        DEFAULT_WS_PATH.to_string()
    } else {
        opts.ws_path.clone()
    };
    let ws_key = generate_key();
    let mut request = String::with_capacity(512);
    request.push_str(&format!("GET {ws_path} HTTP/1.1\r\n"));
    request.push_str(&format!("Host: {}\r\n", opts.sni));
    request.push_str("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n");
    request.push_str("Upgrade: websocket\r\nConnection: Upgrade\r\n");
    request.push_str(&format!("Sec-WebSocket-Key: {ws_key}\r\n"));
    request.push_str("Sec-WebSocket-Version: 13\r\n");
    request.push_str(&format!("Origin: https://{}\r\n", opts.sni));
    request.push_str("Accept-Language: en-US,en;q=0.9\r\n\r\n");

    tls.write_all(request.as_bytes()).await?;
    tls.flush().await?;

    let head_bytes = tokio::time::timeout(opts.timeout, read_http_head(&mut tls))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket upgrade timed out"))??;
    let head = parse_http_head(&head_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP upgrade response",
        )
    })?;

    let status_ok =
        head.first_line.starts_with("HTTP/1.1 101") || head.first_line.starts_with("HTTP/1.0 101");
    if !status_ok {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("WebSocket upgrade rejected: {}", head.first_line),
        ));
    }
    let expected = tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    if head.header("sec-websocket-accept") != Some(expected.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad Sec-WebSocket-Accept from server",
        ));
    }

    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE))
        .max_frame_size(Some(MAX_WS_MESSAGE));
    let ws = WebSocketStream::from_raw_socket(tls, Role::Client, Some(ws_config)).await;
    Ok(WsTransport::new(ws))
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// TLS/WS listener: serves the decoy site for probes and yields carriers for
/// accepted WebSocket upgrades.
pub struct TlsWsListener {
    inbound: mpsc::Receiver<TlsWsServerStream>,
    local_addr: SocketAddr,
}

impl TlsWsListener {
    pub async fn bind(opts: TlsServerOptions) -> io::Result<Self> {
        let config = build_server_config(&opts.cert_path, &opts.key_path)?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let tcp = TcpListener::bind(opts.bind).await?;
        let local_addr = tcp.local_addr()?;

        let ws_path = if opts.ws_path.is_empty() {
            DEFAULT_WS_PATH.to_string()
        } else {
            opts.ws_path.clone()
        };
        let decoy = DecoySite::new(ws_path.clone());
        let timeout = opts.handshake_timeout;
        let http_handler = opts.http_handler.clone();

        let (tx, rx) = mpsc::channel::<TlsWsServerStream>(128);
        tokio::spawn(async move {
            loop {
                if tx.is_closed() {
                    break;
                }
                match tcp.accept().await {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_nodelay(true);
                        let acceptor = acceptor.clone();
                        let tx = tx.clone();
                        let ws_path = ws_path.clone();
                        let decoy = decoy.clone();
                        let http_handler = http_handler.clone();
                        tokio::spawn(async move {
                            if let Ok(Some(ws)) = handle_server_conn(
                                stream,
                                acceptor,
                                ws_path,
                                decoy,
                                timeout,
                                http_handler,
                            )
                            .await
                            {
                                let _ = tx.send(ws).await;
                            }
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        });

        Ok(Self {
            inbound: rx,
            local_addr,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Wait for the next successfully upgraded WebSocket carrier.
    /// Decoy-site requests are answered and dropped internally.
    pub async fn accept(&mut self) -> Option<TlsWsServerStream> {
        self.inbound.recv().await
    }
}

async fn write_http_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp: &HttpResponse,
) -> io::Result<()> {
    let reason = match resp.status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n",
        resp.status,
        reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    Ok(())
}

async fn handle_server_conn(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    ws_path: String,
    decoy: DecoySite,
    timeout: Duration,
    http_handler: Option<HttpHandler>,
) -> io::Result<Option<TlsWsServerStream>> {
    let mut tls = tokio::time::timeout(timeout, acceptor.accept(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;

    let head_bytes = match tokio::time::timeout(timeout, read_http_head(&mut tls)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) | Err(_) => {
            // Not even a valid HTTP request: drop the connection quietly.
            return Ok(None);
        }
    };
    let Some(head) = parse_http_head(&head_bytes) else {
        let _ = tls.write_all(&DecoySite::bad_request()).await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
        return Ok(None);
    };

    if let Some(key) = ws_handshake_key(&head, &ws_path) {
        let resp = ws_upgrade_response(&key);
        tls.write_all(&resp).await?;
        tls.flush().await?;
        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WS_MESSAGE))
            .max_frame_size(Some(MAX_WS_MESSAGE));
        let ws = WebSocketStream::from_raw_socket(tls, Role::Server, Some(ws_config)).await;
        return Ok(Some(WsTransport::new(ws)));
    }

    // Everything else is served by the decoy site unless an extra HTTPS route
    // (for example the subscription endpoint) claims the request.
    let (method, path) = head.request_method_path().unwrap_or(("GET", "/"));
    if let Some(handler) = http_handler.as_ref() {
        if let Some(resp) = handler(method, path) {
            write_http_response(&mut tls, &resp).await?;
            let _ = tls.flush().await;
            let _ = tls.shutdown().await;
            return Ok(None);
        }
    }
    let resp = decoy.respond(method, path);
    let _ = tls.write_all(&resp).await;
    let _ = tls.flush().await;
    let _ = tls.shutdown().await;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certgen::write_dev_certs;
    use crate::KIND_FRAME;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("atp-tls-{tag}-{}-{nanos}", std::process::id()))
    }

    async fn https_request(addr: SocketAddr, ca: &Path, request: &str) -> String {
        let config = build_client_config(Some(ca)).unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost".to_string()).unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(request.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn tls_ws_roundtrip_and_decoy_probe() {
        let dir = temp_dir("roundtrip");
        write_dev_certs(&dir, &["localhost".to_string()]).unwrap();
        let ca = dir.join("ca.pem");

        let opts = TlsServerOptions::new(
            "127.0.0.1:0".parse().unwrap(),
            dir.join("cert.pem"),
            dir.join("key.pem"),
        );
        let mut listener = TlsWsListener::bind(opts).await.unwrap();
        let addr = listener.local_addr();

        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut ws = listener.accept().await.expect("WS upgrade");
            let (kind, payload) = ws.recv().await.unwrap().unwrap();
            ws.send(kind, &payload).await.unwrap();
            // Keep the listener (and its decoy site) alive for the probe checks.
            let _ = done_rx.await;
        });

        let mut client_opts = TlsClientOptions::new(addr, "localhost");
        client_opts.ca_pem = Some(ca.clone());
        client_opts.timeout = Duration::from_secs(3);
        let mut client = connect_tls_ws(client_opts).await.unwrap();
        client.send(KIND_FRAME, b"tls-carrier-hello").await.unwrap();
        let (kind, payload) = client.recv().await.unwrap().unwrap();
        assert_eq!(kind, KIND_FRAME);
        assert_eq!(payload, b"tls-carrier-hello");

        // Plain HTTPS GET / must receive the decoy dashboard.
        let root = https_request(
            addr,
            &ca,
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(root.starts_with("HTTP/1.1 200 OK"), "root response: {root}");
        assert!(root.contains("Kestrel Metrics"));

        // Unknown path -> 404.
        let missing = https_request(
            addr,
            &ca,
            "GET /admin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"));

        // Non-upgrade request on the WS path still gets the decoy site (404),
        // never a 101.
        let plain_ws_path = https_request(
            addr,
            &ca,
            "GET /api/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(plain_ws_path.starts_with("HTTP/1.1 404 Not Found"));

        // All probes are done; let the test server exit.
        let _ = done_tx.send(());
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ws_upgrade_on_wrong_path_is_decoy() {
        let dir = temp_dir("wrongpath");
        write_dev_certs(&dir, &["localhost".to_string()]).unwrap();
        let ca = dir.join("ca.pem");
        let opts = TlsServerOptions::new(
            "127.0.0.1:0".parse().unwrap(),
            dir.join("cert.pem"),
            dir.join("key.pem"),
        );
        let mut listener = TlsWsListener::bind(opts).await.unwrap();
        let addr = listener.local_addr();

        let req = "GET /wrong HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let resp = https_request(addr, &ca, req).await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "resp: {resp}");
        assert!(listener.try_accept_none().await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    impl TlsWsListener {
        async fn try_accept_none(&mut self) -> bool {
            tokio::time::timeout(Duration::from_millis(100), self.accept())
                .await
                .map(|v| v.is_none())
                .unwrap_or(true)
        }
    }
}
