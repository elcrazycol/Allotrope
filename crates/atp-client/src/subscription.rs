//! Live subscription fetch: `GET https://<server>/sub/<token>` returns the
//! current multi-server key, user quota/usage/expiry and server status.

use serde::Serialize;
use serde_json::Value;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Debug, Serialize)]
pub struct SubscriptionServer {
    pub name: String,
    pub host: String,
    pub online: bool,
    pub used_bytes: i64,
    pub active_leases: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SubscriptionData {
    pub key: String,
    pub user: String,
    pub enabled: bool,
    pub quota_bytes: Option<i64>,
    pub used_bytes: i64,
    pub expires_at: Option<i64>,
    pub max_devices: i64,
    pub active_leases: i64,
    pub sub_status: String,
    pub issued_at: Option<i64>,
    pub servers: Vec<SubscriptionServer>,
}

#[allow(deprecated)]
fn ensure_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn parse_url(url: &str) -> Result<(String, String, u16, String), String> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "URL должен начинаться с https://".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err("поддерживаются только https:// (и http:// для локальных тестов)".to_string());
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err("в URL нет хоста".to_string());
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| "некорректный IPv6 хост".to_string())?;
        let host = authority[1..end].to_string();
        let port = match authority[end + 1..].strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| "некорректный порт в URL".to_string())?,
            None => {
                if scheme == "https" {
                    443
                } else {
                    80
                }
            }
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| "некорректный порт в URL".to_string())?,
        )
    } else {
        (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    let host = host.trim().to_string();
    if host.is_empty() {
        return Err("в URL нет хоста".to_string());
    }
    Ok((scheme, host, port, path))
}

#[allow(deprecated)]
async fn http_get(url: &str) -> Result<(u16, Vec<u8>), String> {
    ensure_provider();
    let (scheme, host, port, path) = parse_url(url)?;
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("не удалось разрешить {host}: {e}"))?
        .collect();
    let mut tcp = None;
    let mut last_error: Option<String> = None;
    for addr in &addrs {
        match tokio::time::timeout(Duration::from_secs(10), atp_carriers::connect_tcp(*addr)).await
        {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(e)) => last_error = Some(e.to_string()),
            Err(_) => last_error = Some("таймаут подключения".to_string()),
        }
    }
    // Fallback to the normal system route (e.g. through the active VPN or
    // another TUN) if pinning to the physical interface failed during a
    // route transition.
    if tcp.is_none() {
        for addr in &addrs {
            match tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect(*addr),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    tcp = Some(stream);
                    break;
                }
                Ok(Err(e)) => last_error = Some(e.to_string()),
                Err(_) => last_error = Some("таймаут подключения".to_string()),
            }
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "не удалось подключиться к {host}:{port}: {}",
            last_error.unwrap_or_else(|| "нет адресов".to_string())
        )
    })?;
    let _ = tcp.set_nodelay(true);
    let mut stream: Box<dyn IoStream> = if scheme == "https" {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "некорректное имя сервера в URL".to_string())?;
        let tls =
            tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
                .await
                .map_err(|_| "таймаут TLS-подключения к серверу подписки".to_string())?
                .map_err(|e| format!("ошибка TLS с сервером подписки: {e}"))?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };
    let host_header = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Allotrope-Client/1\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("не удалось отправить запрос подписки: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("не удалось отправить запрос подписки: {e}"))?;
    let mut response = Vec::new();
    let read = async {
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
            if response.len() > 512 * 1024 {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(12), read)
        .await
        .map_err(|_| "таймаут ответа сервера подписки".to_string())?
        .map_err(|e| format!("ошибка чтения ответа подписки: {e}"))?;
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "сервер вернул некорректный HTTP-ответ".to_string())?;
    let head = String::from_utf8_lossy(&response[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, response[split + 4..].to_vec()))
}

trait IoStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> IoStream for T {}

fn value_to_i64(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_u64().map(|x| x as i64))
}

/// Fetch and parse a subscription URL.
pub async fn fetch_subscription(url: &str) -> Result<SubscriptionData, String> {
    let (status, body) = http_get(url).await?;
    let value: Value = serde_json::from_slice(&body)
        .map_err(|_| format!("сервер подписки вернул не JSON (HTTP {status})"))?;
    if status == 404 {
        return Err("подписка отозвана или не найдена".to_string());
    }
    if status != 200 || value.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("не удалось получить подписку");
        return Err(format!("{msg} (HTTP {status})"));
    }
    let key = value
        .get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|k| k.starts_with(atp_profile::KEY_PREFIX))
        .ok_or_else(|| "сервер подписки не вернул ключ".to_string())?
        .to_string();
    let user = value.get("user").cloned().unwrap_or(Value::Null);
    let mut servers = Vec::new();
    if let Some(arr) = value.get("servers").and_then(Value::as_array) {
        for item in arr {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            servers.push(SubscriptionServer {
                name: name.to_string(),
                host: item
                    .get("host")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                online: item.get("online").and_then(Value::as_bool).unwrap_or(true),
                used_bytes: item.get("used_bytes").and_then(value_to_i64).unwrap_or(0),
                active_leases: item
                    .get("active_leases")
                    .and_then(value_to_i64)
                    .unwrap_or(0),
            });
        }
    }
    Ok(SubscriptionData {
        key,
        user: user
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        enabled: user.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        quota_bytes: user
            .get("quota_bytes")
            .and_then(value_to_i64)
            .filter(|q| *q >= 0),
        used_bytes: user.get("used_bytes").and_then(value_to_i64).unwrap_or(0),
        expires_at: user
            .get("expires_at")
            .and_then(value_to_i64)
            .filter(|e| *e > 0),
        max_devices: user.get("max_devices").and_then(value_to_i64).unwrap_or(1),
        active_leases: user
            .get("active_leases")
            .and_then(value_to_i64)
            .unwrap_or(0),
        sub_status: value
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("active")
            .to_string(),
        issued_at: value.get("issued_at").and_then(value_to_i64),
        servers,
    })
}

/// Blocking wrapper for JNI/Android worker threads.
pub fn fetch_subscription_blocking(url: &str) -> Result<SubscriptionData, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("не удалось запустить сетевой поток: {e}"))?;
    runtime.block_on(fetch_subscription(url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls() {
        assert_eq!(
            parse_url("https://status.example.com/sub/abc").unwrap(),
            (
                "https".to_string(),
                "status.example.com".to_string(),
                443,
                "/sub/abc".to_string()
            )
        );
        assert_eq!(
            parse_url("http://127.0.0.1:18189/sub/abc").unwrap(),
            (
                "http".to_string(),
                "127.0.0.1".to_string(),
                18189,
                "/sub/abc".to_string()
            )
        );
        assert!(parse_url("ftp://example.com/x").is_err());
    }
}
