//! Proxy-plan protocol codecs: SOCKS5 (RFC 1928) and ATP control messages.
//!
//! Control payloads (inside `FrameType::Ctrl`):
//! * `OPEN_TCP`  `[0x01][stream_id u32][ATYP][ADDR][PORT]`
//! * `OPEN_OK`   `[0x02][stream_id u32]`
//! * `OPEN_ERR`  `[0x03][stream_id u32][socks5_rep u8]`
//! * `CLOSE`     `[0x04][stream_id u32]` (half-close: no more bytes this way)

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const CTRL_OPEN_TCP: u8 = 1;
pub const CTRL_OPEN_OK: u8 = 2;
pub const CTRL_OPEN_ERR: u8 = 3;
pub const CTRL_CLOSE: u8 = 4;
pub const CTRL_LOGOUT: u8 = 5;
pub const CTRL_DEVICE_INFO: u8 = 6;

pub const SOCKS5_REP_SUCCESS: u8 = 0x00;
pub const SOCKS5_REP_GENERAL_FAILURE: u8 = 0x01;
pub const SOCKS5_REP_HOST_UNREACHABLE: u8 = 0x04;
pub const SOCKS5_REP_CONNECTION_REFUSED: u8 = 0x05;
pub const SOCKS5_REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// Target address as carried in SOCKS5 and ATP `OPEN_TCP` (ATYP+ADDR+PORT).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    /// Append `ATYP || ADDR || PORT` to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            TargetAddr::Domain(host, port) => {
                let bytes = host.as_bytes();
                let len = bytes.len().min(255);
                out.push(0x03);
                out.push(len as u8);
                out.extend_from_slice(&bytes[..len]);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }

    /// Parse `ATYP || ADDR || PORT`. Returns `(target, bytes_consumed)`.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), &'static str> {
        let (&atyp, rest) = buf.split_first().ok_or("short target address")?;
        match atyp {
            0x01 => {
                if rest.len() < 6 {
                    return Err("short IPv4 target");
                }
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let port = u16::from_be_bytes([rest[4], rest[5]]);
                Ok((
                    TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))),
                    1 + 6,
                ))
            }
            0x04 => {
                if rest.len() < 18 {
                    return Err("short IPv6 target");
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&rest[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([rest[16], rest[17]]);
                Ok((
                    TargetAddr::Ip(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))),
                    1 + 18,
                ))
            }
            0x03 => {
                let (&len, rest2) = rest.split_first().ok_or("short domain target")?;
                let len = len as usize;
                if len == 0 || rest2.len() < len + 2 {
                    return Err("short domain target");
                }
                let host = std::str::from_utf8(&rest2[..len])
                    .map_err(|_| "invalid domain name")?
                    .to_string();
                let port = u16::from_be_bytes([rest2[len], rest2[len + 1]]);
                Ok((TargetAddr::Domain(host, port), 1 + 1 + len + 2))
            }
            _ => Err("unsupported address type"),
        }
    }

    /// Dial the target (used by the exit node).
    pub async fn dial(&self) -> io::Result<TcpStream> {
        match self {
            TargetAddr::Ip(addr) => TcpStream::connect(addr).await,
            TargetAddr::Domain(host, port) => TcpStream::connect((host.as_str(), *port)).await,
        }
    }
}

/// Encode an ATP proxy control message.
pub fn encode_ctrl(msg: &CtrlMsg) -> Vec<u8> {
    let mut out = Vec::new();
    match msg {
        CtrlMsg::OpenTcp { stream_id, target } => {
            out.push(CTRL_OPEN_TCP);
            out.extend_from_slice(&stream_id.to_be_bytes());
            target.encode(&mut out);
        }
        CtrlMsg::OpenOk { stream_id } => {
            out.push(CTRL_OPEN_OK);
            out.extend_from_slice(&stream_id.to_be_bytes());
        }
        CtrlMsg::OpenErr { stream_id, rep } => {
            out.push(CTRL_OPEN_ERR);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.push(*rep);
        }
        CtrlMsg::Close { stream_id } => {
            out.push(CTRL_CLOSE);
            out.extend_from_slice(&stream_id.to_be_bytes());
        }
        CtrlMsg::Logout => {
            out.push(CTRL_LOGOUT);
        }
        CtrlMsg::DeviceInfo { name } => {
            out.push(CTRL_DEVICE_INFO);
            let bytes = name.as_bytes();
            let len = bytes.len().min(255);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
    }
    out
}

/// Decode an ATP proxy control message.
pub fn decode_ctrl(buf: &[u8]) -> Result<CtrlMsg, &'static str> {
    let (&op, rest) = buf.split_first().ok_or("empty control payload")?;
    let read_sid = |b: &[u8]| -> Result<u32, &'static str> {
        if b.len() < 4 {
            return Err("short stream id");
        }
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    match op {
        CTRL_OPEN_TCP => {
            let stream_id = read_sid(rest)?;
            let (target, used) = TargetAddr::decode(&rest[4..])?;
            if 4 + used != rest.len() {
                return Err("trailing bytes in OPEN_TCP");
            }
            Ok(CtrlMsg::OpenTcp { stream_id, target })
        }
        CTRL_OPEN_OK => {
            if rest.len() != 4 {
                return Err("bad OPEN_OK length");
            }
            Ok(CtrlMsg::OpenOk {
                stream_id: read_sid(rest)?,
            })
        }
        CTRL_OPEN_ERR => {
            if rest.len() != 5 {
                return Err("bad OPEN_ERR length");
            }
            Ok(CtrlMsg::OpenErr {
                stream_id: read_sid(rest)?,
                rep: rest[4],
            })
        }
        CTRL_CLOSE => {
            if rest.len() != 4 {
                return Err("bad CLOSE length");
            }
            Ok(CtrlMsg::Close {
                stream_id: read_sid(rest)?,
            })
        }
        CTRL_LOGOUT => {
            if !rest.is_empty() {
                return Err("bad LOGOUT length");
            }
            Ok(CtrlMsg::Logout)
        }
        CTRL_DEVICE_INFO => {
            let (&len, data) = rest.split_first().ok_or("short DEVICE_INFO")?;
            let len = len as usize;
            if data.len() != len {
                return Err("bad DEVICE_INFO length");
            }
            let name = std::str::from_utf8(data)
                .map_err(|_| "device name is not utf-8")?
                .to_string();
            Ok(CtrlMsg::DeviceInfo { name })
        }
        _ => Err("unknown control opcode"),
    }
}

/// Proxy-plan ATP control messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtrlMsg {
    OpenTcp {
        stream_id: u32,
        target: TargetAddr,
    },
    OpenOk {
        stream_id: u32,
    },
    OpenErr {
        stream_id: u32,
        rep: u8,
    },
    Close {
        stream_id: u32,
    },
    /// Graceful client shutdown: server releases the auth lease immediately.
    Logout,
    /// Client -> server device label for the current authenticated lease.
    DeviceInfo {
        name: String,
    },
}

// ---------------------------------------------------------------------------
// SOCKS5 (no-auth, CONNECT only)
// ---------------------------------------------------------------------------

fn socks_err(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Perform the SOCKS5 greeting and CONNECT request handshake.
///
/// On success the stream is ready for the caller to send the reply (after the
/// tunnel stream is opened) and then exchange payload bytes.
pub async fn socks5_handshake(stream: &mut TcpStream) -> io::Result<TargetAddr> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(socks_err("unsupported SOCKS version"));
    }
    let nmethods = head[1] as usize;
    if nmethods == 0 {
        return Err(socks_err("SOCKS greeting has no methods"));
    }
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Err(socks_err("no acceptable SOCKS auth method (only no-auth)"));
    }
    stream.write_all(&[0x05, 0x00]).await?;
    stream.flush().await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(socks_err("bad SOCKS request version"));
    }
    if req[1] != 0x01 {
        let _ = socks5_reply(stream, SOCKS5_REP_COMMAND_NOT_SUPPORTED).await;
        return Err(socks_err("only SOCKS5 CONNECT is supported"));
    }

    let mut target_buf = vec![req[3]];
    match req[3] {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            target_buf.extend_from_slice(&b);
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            target_buf.extend_from_slice(&b);
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            target_buf.push(len[0]);
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
            target_buf.extend_from_slice(&rest);
        }
        _ => {
            let _ = socks5_reply(stream, SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED).await;
            return Err(socks_err("unsupported SOCKS5 address type"));
        }
    }
    let (target, _) = TargetAddr::decode(&target_buf).map_err(socks_err)?;
    Ok(target)
}

/// Send a SOCKS5 reply (BND.ADDR is 0.0.0.0:0).
pub async fn socks5_reply(stream: &mut TcpStream, rep: u8) -> io::Result<()> {
    let reply = [0x05u8, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&reply).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn target_address_roundtrip() {
        let targets = [
            TargetAddr::Ip("127.0.0.1:8080".parse().unwrap()),
            TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap()),
            TargetAddr::Domain("example.com".into(), 443),
        ];
        for target in targets {
            let mut buf = Vec::new();
            target.encode(&mut buf);
            let (decoded, used) = TargetAddr::decode(&buf).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(used, buf.len());
        }
        assert!(TargetAddr::decode(&[]).is_err());
        assert!(TargetAddr::decode(&[0x09, 0, 0]).is_err());
    }

    #[test]
    fn control_message_roundtrip() {
        let msgs = [
            CtrlMsg::OpenTcp {
                stream_id: 7,
                target: TargetAddr::Domain("example.com".into(), 80),
            },
            CtrlMsg::OpenTcp {
                stream_id: 8,
                target: TargetAddr::Ip("10.0.0.1:443".parse().unwrap()),
            },
            CtrlMsg::OpenOk { stream_id: 7 },
            CtrlMsg::OpenErr {
                stream_id: 8,
                rep: SOCKS5_REP_CONNECTION_REFUSED,
            },
            CtrlMsg::Close { stream_id: 7 },
        ];
        for msg in msgs {
            let encoded = encode_ctrl(&msg);
            assert_eq!(decode_ctrl(&encoded).unwrap(), msg);
        }
        assert!(decode_ctrl(&[0xff]).is_err());
        assert!(decode_ctrl(&[CTRL_OPEN_OK, 0, 1]).is_err());
    }

    #[tokio::test]
    async fn socks5_connect_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let target = socks5_handshake(&mut sock).await.unwrap();
            socks5_reply(&mut sock, SOCKS5_REP_SUCCESS).await.unwrap();
            target
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        // Greeting: ver 5, 1 method, no-auth.
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);
        // CONNECT example.com:80
        let mut req = vec![0x05, 0x01, 0x00, 0x03, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&80u16.to_be_bytes());
        client.write_all(&req).await.unwrap();

        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00);

        let target = server.await.unwrap();
        assert_eq!(target, TargetAddr::Domain("example.com".into(), 80));
    }

    #[tokio::test]
    async fn socks5_rejects_unsupported_command() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            socks5_handshake(&mut sock).await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        // BIND (0x02) is not supported.
        client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], SOCKS5_REP_COMMAND_NOT_SUPPORTED);
        assert!(server.await.unwrap().is_err());
    }
}
