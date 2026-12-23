//! Client-side commands for the M1 UDP PoC.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use atp_carriers::{UdpCarrier, KIND_FRAME, KIND_OSH_INIT, KIND_OSH_RESP};
use atp_core::crypto::IdentityVerifier;
use atp_core::osh::OshClient;
use atp_core::session::{Inbound, Session};
use atp_core::stream::{decode_ack_payload, StreamSender};

const RECV_BUF: usize = 65536;

struct Conn {
    carrier: UdpCarrier,
    session: Session,
    session_id: u32,
    handshake_ms: f64,
}

/// Connect to the plain UDP carrier and perform the OSH handshake.
async fn handshake(server: SocketAddr, server_pub: [u8; 32]) -> Result<Conn> {
    let verifier =
        IdentityVerifier::from_bytes(&server_pub).context("invalid server public key")?;
    let carrier = UdpCarrier::connect(server)
        .await
        .with_context(|| format!("cannot connect UDP carrier to {server}"))?;
    let client = OshClient::start();

    let started = Instant::now();
    carrier
        .send(KIND_OSH_INIT, client.init_bytes())
        .await
        .context("failed to send OSH init")?;

    let mut buf = vec![0u8; 4096];
    let (kind, len) = tokio::time::timeout(Duration::from_secs(3), carrier.recv(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("handshake timed out (no OSH response within 3s)"))?
        .context("failed to receive OSH response")?;
    if kind != KIND_OSH_RESP {
        bail!("expected OSH response envelope (kind {KIND_OSH_RESP}), got kind {kind}");
    }

    let established = client
        .finish(&buf[..len], &verifier, b"")
        .context("OSH verification/derivation failed")?;
    let handshake_ms = started.elapsed().as_secs_f64() * 1000.0;
    let session_id = established.session_id;

    Ok(Conn {
        carrier,
        session: Session::from_established(&established),
        session_id,
        handshake_ms,
    })
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub async fn run_ping(
    server: SocketAddr,
    server_pub: [u8; 32],
    count: u32,
    interval: Duration,
) -> Result<()> {
    if count == 0 {
        bail!("--count must be >= 1");
    }
    let mut conn = handshake(server, server_pub).await?;
    println!(
        "handshake: {:.2} ms | session={:08x} | carrier=plain-udp (M1 PoC)",
        conn.handshake_ms, conn.session_id
    );

    let mut buf = vec![0u8; RECV_BUF];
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
            let recv = tokio::time::timeout(remaining, conn.carrier.recv(&mut buf))
                .await
                .map_err(|_| anyhow::anyhow!("PING #{i} timed out"))?
                .context("recv failed")?;
            let (kind, len) = recv;
            if kind != KIND_FRAME {
                continue;
            }
            let events = conn
                .session
                .open_frame(&buf[..len])
                .context("failed to open PONG frame")?;
            for event in events {
                if let Inbound::Pong(payload) = event {
                    if payload == cookie {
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

pub async fn run_echo(server: SocketAddr, server_pub: [u8; 32], message: &str) -> Result<()> {
    let mut conn = handshake(server, server_pub).await?;
    println!(
        "handshake: {:.2} ms | session={:08x} | carrier=plain-udp (M1 PoC)",
        conn.handshake_ms, conn.session_id
    );

    let flow_id: u32 = 1;
    let payload = message.as_bytes();
    let frame = conn.session.seal_datagram(flow_id, payload)?;
    let started = Instant::now();
    conn.carrier
        .send(KIND_FRAME, &frame)
        .await
        .context("failed to send datagram")?;

    let mut buf = vec![0u8; RECV_BUF];
    let deadline = started + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("echo timed out");
        }
        let (kind, len) = tokio::time::timeout(remaining, conn.carrier.recv(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("echo timed out"))?
            .context("recv failed")?;
        if kind != KIND_FRAME {
            continue;
        }
        let events = conn.session.open_frame(&buf[..len])?;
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
    bytes: &[u8],
) -> Result<()> {
    if kind != KIND_FRAME {
        return Ok(());
    }
    let events = conn
        .session
        .open_frame(bytes)
        .context("failed to open inbound frame")?;
    for event in events {
        if let Inbound::Ack(payload) = event {
            let ack = decode_ack_payload(&payload).context("bad ACK payload")?;
            if ack.stream_id == stream_id {
                let fast = sender.on_ack(ack.cum_ack, &ack.sacks, Instant::now());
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
    server: SocketAddr,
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
    let mut conn = handshake(server, server_pub).await?;
    println!(
        "handshake: {:.2} ms | session={:08x} | carrier=plain-udp (M1 PoC)",
        conn.handshake_ms, conn.session_id
    );

    let body_len = size_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow::anyhow!("--size-mb is too large"))?;
    let stream_len = body_len
        .checked_add(8)
        .ok_or_else(|| anyhow::anyhow!("size overflow"))?;
    let stream_id: u32 = 1;

    let mut data = vec![0u8; stream_len as usize];
    data[..8].copy_from_slice(&body_len.to_be_bytes());

    let mut sender = StreamSender::new(stream_id, mss);
    sender.push(&data);
    drop(data);

    let mut buf = vec![0u8; RECV_BUF];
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

        // 2. Drain all ACKs already queued in the socket (non-blocking).
        let mut processed_any = false;
        loop {
            match conn.carrier.try_recv(&mut buf) {
                Ok(Some((kind, len))) => {
                    processed_any = true;
                    pump_ack(&mut conn, &mut sender, stream_id, kind, &buf[..len]).await?;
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
            match tokio::time::timeout(Duration::from_millis(2), conn.carrier.recv(&mut buf)).await
            {
                Ok(Ok((kind, len))) => {
                    pump_ack(&mut conn, &mut sender, stream_id, kind, &buf[..len]).await?;
                }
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
