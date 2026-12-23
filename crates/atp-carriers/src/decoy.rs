//! Decoy website and HTTP/WebSocket handshake helpers for the TLS/WS carrier.
//!
//! The decoy is intentionally a complete small website ("Kestrel Metrics"
//! status dashboard) whose own JavaScript connects to the same WebSocket path
//! used by the tunnel. A prober doing `GET /` sees a normal site, unknown
//! paths get 404, and `/healthz` behaves like a regular health endpoint.

use std::collections::HashMap;

use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

/// Parsed HTTP head (request or response).
#[derive(Clone, Debug)]
pub struct HttpHead {
    pub first_line: String,
    pub headers: HashMap<String, String>,
}

impl HttpHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// For a request line `METHOD PATH HTTP/1.1`, return `(METHOD, PATH)`.
    pub fn request_method_path(&self) -> Option<(&str, &str)> {
        let mut parts = self.first_line.split_whitespace();
        let method = parts.next()?;
        let path = parts.next()?;
        Some((method, path))
    }
}

/// Parse an HTTP head (everything up to and including the final CRLFCRLF is ok).
pub fn parse_http_head(bytes: &[u8]) -> Option<HttpHead> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split("\r\n");
    let first_line = lines.next()?.trim().to_string();
    if !first_line.contains("HTTP/") {
        return None;
    }
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    Some(HttpHead {
        first_line,
        headers,
    })
}

/// Validate a WebSocket upgrade request for `ws_path`. Returns the
/// `Sec-WebSocket-Key` value if valid.
pub fn ws_handshake_key(req: &HttpHead, ws_path: &str) -> Option<String> {
    let (method, path) = req.request_method_path()?;
    if !method.eq_ignore_ascii_case("GET") {
        return None;
    }
    let path_only = path.split('?').next().unwrap_or(path);
    if path_only != ws_path {
        return None;
    }
    if !req
        .header("upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
    {
        return None;
    }
    if !req
        .header("connection")
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false)
    {
        return None;
    }
    if req.header("sec-websocket-version") != Some("13") {
        return None;
    }
    let key = req.header("sec-websocket-key")?;
    if key.is_empty() {
        return None;
    }
    Some(key.to_string())
}

/// Build the HTTP 101 Switching Protocols response for a WebSocket key.
pub fn ws_upgrade_response(key: &str) -> Vec<u8> {
    let accept = derive_accept_key(key.as_bytes());
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    .into_bytes()
}

/// Decoy website.
#[derive(Clone, Debug)]
pub struct DecoySite {
    pub ws_path: String,
    pub site_name: String,
}

impl DecoySite {
    pub fn new(ws_path: impl Into<String>) -> Self {
        Self {
            ws_path: ws_path.into(),
            site_name: "Kestrel Metrics".to_string(),
        }
    }

    /// 400 response for malformed HTTP.
    pub fn bad_request() -> Vec<u8> {
        b"HTTP/1.1 400 Bad Request\r\nServer: nginx/1.24.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request".to_vec()
    }

    /// Build a response for a decoy request. Always `Connection: close`.
    pub fn respond(&self, method: &str, path: &str) -> Vec<u8> {
        let method = method.to_ascii_uppercase();
        let path_only = path.split('?').next().unwrap_or(path);

        let (status, ctype, body): (&str, &str, String) = match (method.as_str(), path_only) {
            ("GET", "/") | ("HEAD", "/") => {
                ("200 OK", "text/html; charset=utf-8", self.index_html())
            }
            ("GET", "/assets/app.css") | ("HEAD", "/assets/app.css") => {
                ("200 OK", "text/css; charset=utf-8", APP_CSS.to_string())
            }
            ("GET", "/assets/app.js") | ("HEAD", "/assets/app.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                self.app_js(),
            ),
            ("GET", "/favicon.ico") | ("HEAD", "/favicon.ico") => {
                ("204 No Content", "image/x-icon", String::new())
            }
            ("GET", "/healthz") | ("HEAD", "/healthz") => (
                "200 OK",
                "application/json",
                r#"{"status":"ok","service":"kestrel-metrics"}"#.to_string(),
            ),
            ("GET", _) | ("HEAD", _) => (
                "404 Not Found",
                "text/html; charset=utf-8",
                self.not_found_html(),
            ),
            _ => (
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                "method not allowed".to_string(),
            ),
        };

        let is_head = method == "HEAD";
        let body_bytes = body.as_bytes();
        let mut out = Vec::with_capacity(256 + body_bytes.len());
        out.extend_from_slice(format!("HTTP/1.1 {status}\r\n").as_bytes());
        out.extend_from_slice(b"Server: nginx/1.24.0\r\n");
        out.extend_from_slice(b"X-Content-Type-Options: nosniff\r\n");
        out.extend_from_slice(b"Cache-Control: no-cache\r\n");
        out.extend_from_slice(format!("Content-Type: {ctype}\r\n").as_bytes());
        out.extend_from_slice(format!("Content-Length: {}\r\n", body_bytes.len()).as_bytes());
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        if !is_head {
            out.extend_from_slice(body_bytes);
        }
        out
    }

    fn app_js(&self) -> String {
        let endpoint = js_escape(&self.ws_path);
        APP_JS.replace("__ENDPOINT__", &endpoint)
    }

    fn index_html(&self) -> String {
        format!(
            "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{name} — Status</title>\n<link rel=\"stylesheet\" href=\"/assets/app.css\">\n</head>\n<body>\n<header><h1>{name}</h1><span id=\"conn\" class=\"pill\">Connecting</span></header>\n<main>\n<section class=\"card\"><h2>Requests / sec</h2><div class=\"metric\" id=\"rps\">—</div></section>\n<section class=\"card\"><h2>Edge regions</h2><div class=\"metric\">18</div></section>\n<section class=\"card\"><h2>Error rate</h2><div class=\"metric\">0.02%</div></section>\n</main>\n<p class=\"foot\">Live telemetry streamed over a persistent connection.</p>\n<script src=\"/assets/app.js\"></script>\n</body>\n</html>\n",
            name = html_escape(&self.site_name)
        )
    }

    fn not_found_html(&self) -> String {
        format!(
            "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>404 Not Found — {name}</title>\n<link rel=\"stylesheet\" href=\"/assets/app.css\">\n</head>\n<body>\n<header><h1>{name}</h1></header>\n<main><section class=\"card\"><h2>404</h2><p>The requested page could not be found.</p></section></main>\n</body>\n</html>\n",
            name = html_escape(&self.site_name)
        )
    }
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn js_escape(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\n', '\r'], "")
}

const APP_CSS: &str = r#"
:root { color-scheme: dark; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }
* { box-sizing: border-box; }
body { margin: 0; padding: 2rem; background: #0d1117; color: #e6edf3; }
header { display: flex; align-items: center; gap: 1rem; margin-bottom: 1.5rem; }
h1 { font-size: 1.25rem; margin: 0; letter-spacing: .02em; }
h2 { font-size: .8rem; text-transform: uppercase; letter-spacing: .08em; color: #8b949e; margin: 0 0 .5rem; }
.pill { font-size: .75rem; padding: .2rem .6rem; border-radius: 999px; background: #30363d; color: #8b949e; }
.pill.live { background: #113b2b; color: #3fb950; }
main { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; }
.card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 1rem 1.2rem; }
.metric { font-size: 2rem; font-variant-numeric: tabular-nums; }
.foot { color: #8b949e; font-size: .8rem; margin-top: 1.5rem; }
"#;

const APP_JS: &str = r#"
(() => {
  const endpoint = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + "__ENDPOINT__";
  let ws = null;
  let timer = null;
  function setState(online) {
    const el = document.getElementById('conn');
    if (!el) return;
    el.textContent = online ? 'Live' : 'Reconnecting';
    el.className = online ? 'pill live' : 'pill';
  }
  function update(value) {
    const el = document.getElementById('rps');
    if (el && typeof value === 'number') el.textContent = value.toFixed(0);
  }
  function connect() {
    try { ws = new WebSocket(endpoint); } catch (_) { timer = setTimeout(connect, 2500); return; }
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => {
      setState(true);
      ws.send(JSON.stringify({ type: 'hello', client: 'kestrel-web' }));
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data !== 'string') return;
      try {
        const msg = JSON.parse(ev.data);
        if (msg && msg.type === 'tick') update(Number(msg.value));
      } catch (_) {}
    };
    ws.onclose = () => {
      setState(false);
      ws = null;
      timer = setTimeout(connect, 2500);
    };
    ws.onerror = () => { try { ws.close(); } catch (_) {} };
  }
  connect();
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn response_text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    #[test]
    fn decoy_routes() {
        let site = DecoySite::new("/api/events");

        let root = response_text(&site.respond("GET", "/"));
        assert!(root.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(root.contains("text/html"));
        assert!(root.contains("Kestrel Metrics"));

        let js = response_text(&site.respond("GET", "/assets/app.js"));
        assert!(js.contains("HTTP/1.1 200 OK"));
        assert!(js.contains("wss://"));
        assert!(js.contains("/api/events"));

        let health = response_text(&site.respond("GET", "/healthz"));
        assert!(health.contains("200 OK"));
        assert!(health.contains("\"status\":\"ok\""));

        let missing = response_text(&site.respond("GET", "/admin"));
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"));

        let head = response_text(&site.respond("HEAD", "/"));
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(!head.contains("<html"));

        let post = response_text(&site.respond("POST", "/"));
        assert!(post.starts_with("HTTP/1.1 405"));
    }

    #[test]
    fn parses_http_head_and_upgrade_request() {
        let raw = b"GET /api/events HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let head = parse_http_head(raw).unwrap();
        assert_eq!(head.request_method_path(), Some(("GET", "/api/events")));
        assert_eq!(
            ws_handshake_key(&head, "/api/events").as_deref(),
            Some("dGhlIHNhbXBsZSBub25jZQ==")
        );
        assert!(ws_handshake_key(&head, "/other").is_none());

        // A plain page request on the tunnel path is not an upgrade.
        let plain =
            parse_http_head(b"GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        assert!(ws_handshake_key(&plain, "/api/events").is_none());

        let resp = response_text(&ws_upgrade_response("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(resp.starts_with("HTTP/1.1 101 Switching Protocols"));
        assert!(resp.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    }

    #[test]
    fn malformed_http_head_rejected() {
        assert!(parse_http_head(b"not http at all").is_none());
        assert!(parse_http_head(b"GET / HTTP/1.1\r\nBrokenHeader\r\n\r\n").is_none());
    }
}
