//! Reliable byte streams over ATP datagrams: framing, ACK/SACK, ARQ and
//! congestion control integration.
//!
//! Wire payloads:
//! * `DATA_STREAM`: `[stream_id u32][offset u64][data...]`
//! * `ACK`: `[stream_id u32][cum_ack u64][recv_window u32][num_sacks u8]`
//!   followed by `num_sacks` pairs `[start u64][end u64]` (absolute byte
//!   offsets). `recv_window` is the free receive-buffer space in bytes and
//!   provides stream-level flow control.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::cc::NewReno;
use crate::error::{Error, Result};

/// Default maximum stream payload per ATP frame (keeps IPv4/UDP under 1280).
pub const DEFAULT_MSS: usize = 1100;
/// Default per-stream receive window (32 MiB). Advertised in ACKs.
pub const DEFAULT_STREAM_WINDOW: usize = 32 * 1024 * 1024;
/// Maximum SACK ranges carried in one ACK frame.
pub const MAX_SACK_RANGES: usize = 8;
const STREAM_HDR_LEN: usize = 12;
/// stream_id (4) + cum_ack (8) + recv_window (4) + num_sacks (1).
const ACK_HDR_LEN: usize = 17;
/// Number of bytes SACKed beyond a hole before triggering fast retransmit.
const FAST_RETRANSMIT_THRESHOLD_BYTES: u64 = 3 * DEFAULT_MSS as u64;

pub fn encode_stream_payload(stream_id: u32, offset: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STREAM_HDR_LEN + data.len());
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Parse a `DATA_STREAM` payload.
pub fn decode_stream_payload(payload: &[u8]) -> Result<(u32, u64, &[u8])> {
    if payload.len() < STREAM_HDR_LEN {
        return Err(Error::Malformed("DATA_STREAM payload too short"));
    }
    let stream_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let offset = u64::from_be_bytes([
        payload[4],
        payload[5],
        payload[6],
        payload[7],
        payload[8],
        payload[9],
        payload[10],
        payload[11],
    ]);
    Ok((stream_id, offset, &payload[STREAM_HDR_LEN..]))
}

/// Encode an ACK payload.
pub fn encode_ack_payload(
    stream_id: u32,
    cum_ack: u64,
    recv_window: u32,
    sacks: &[(u64, u64)],
) -> Vec<u8> {
    let sacks = &sacks[..sacks.len().min(MAX_SACK_RANGES)];
    let mut out = Vec::with_capacity(ACK_HDR_LEN + sacks.len() * 16);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&cum_ack.to_be_bytes());
    out.extend_from_slice(&recv_window.to_be_bytes());
    out.push(sacks.len() as u8);
    for &(start, end) in sacks {
        out.extend_from_slice(&start.to_be_bytes());
        out.extend_from_slice(&end.to_be_bytes());
    }
    out
}

/// Decoded ACK payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AckPayload {
    pub stream_id: u32,
    pub cum_ack: u64,
    /// Free bytes in the receiver's reassembly buffer (flow-control window).
    pub window: u32,
    pub sacks: Vec<(u64, u64)>,
}

/// Parse an ACK payload.
pub fn decode_ack_payload(payload: &[u8]) -> Result<AckPayload> {
    if payload.len() < ACK_HDR_LEN {
        return Err(Error::Malformed("ACK payload too short"));
    }
    let stream_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let cum_ack = u64::from_be_bytes([
        payload[4],
        payload[5],
        payload[6],
        payload[7],
        payload[8],
        payload[9],
        payload[10],
        payload[11],
    ]);
    let window = u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]);
    let num = payload[16] as usize;
    if num > MAX_SACK_RANGES {
        return Err(Error::Malformed("too many SACK ranges"));
    }
    let expected = ACK_HDR_LEN + num * 16;
    if payload.len() != expected {
        return Err(Error::Malformed("ACK payload length mismatch"));
    }
    let mut sacks = Vec::with_capacity(num);
    for i in 0..num {
        let base = ACK_HDR_LEN + i * 16;
        let start = u64::from_be_bytes(payload[base..base + 8].try_into().unwrap());
        let end = u64::from_be_bytes(payload[base + 8..base + 16].try_into().unwrap());
        if end < start {
            return Err(Error::Malformed("invalid SACK range"));
        }
        sacks.push((start, end));
    }
    Ok(AckPayload {
        stream_id,
        cum_ack,
        window,
        sacks,
    })
}

// ---------------------------------------------------------------------------
// Stream receiver
// ---------------------------------------------------------------------------

/// Reassembles an ordered byte stream from out-of-order segments.
#[derive(Debug)]
pub struct StreamReceiver {
    stream_id: u32,
    next_offset: u64,
    ooo: BTreeMap<u64, Vec<u8>>,
    buffered_bytes: usize,
    max_buffered_bytes: usize,
}

impl StreamReceiver {
    pub fn new(stream_id: u32) -> Self {
        Self {
            stream_id,
            next_offset: 0,
            ooo: BTreeMap::new(),
            buffered_bytes: 0,
            max_buffered_bytes: DEFAULT_STREAM_WINDOW,
        }
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Next expected contiguous byte offset (cumulative ACK value).
    pub fn next_offset(&self) -> u64 {
        self.next_offset
    }

    /// Feed a received segment. Returns newly contiguous bytes in order.
    pub fn ingest(&mut self, offset: u64, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if data.is_empty() {
            return out;
        }
        let end = offset.saturating_add(data.len() as u64);
        if end <= self.next_offset {
            return out;
        }

        let mut start = offset;
        let mut slice_start = 0usize;
        if start < self.next_offset {
            slice_start = (self.next_offset - start) as usize;
            start = self.next_offset;
        }
        let trimmed = &data[slice_start..];
        if trimmed.is_empty() {
            return out;
        }

        if start == self.next_offset {
            out.extend_from_slice(trimmed);
            self.next_offset = start + trimmed.len() as u64;
            self.drain_ooo(&mut out);
        } else {
            // Out-of-order segment.
            if self.buffered_bytes + trimmed.len() <= self.max_buffered_bytes {
                match self.ooo.get_mut(&start) {
                    Some(existing) => {
                        if trimmed.len() > existing.len() {
                            self.buffered_bytes -= existing.len();
                            existing.clear();
                            existing.extend_from_slice(trimmed);
                            self.buffered_bytes += trimmed.len();
                        }
                    }
                    None => {
                        self.ooo.insert(start, trimmed.to_vec());
                        self.buffered_bytes += trimmed.len();
                    }
                }
            }
        }
        out
    }

    fn drain_ooo(&mut self, out: &mut Vec<u8>) {
        loop {
            let Some((&key, _)) = self.ooo.iter().next() else {
                break;
            };
            if key > self.next_offset {
                break;
            }
            let data = self.ooo.remove(&key).expect("key exists");
            self.buffered_bytes -= data.len();
            let end = key + data.len() as u64;
            if end <= self.next_offset {
                continue;
            }
            let skip = (self.next_offset - key) as usize;
            out.extend_from_slice(&data[skip..]);
            self.next_offset = end;
        }
    }

    /// Build the ACK payload for the current receive state (cumulative + SACK).
    pub fn ack_payload(&self) -> Vec<u8> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for (&start, data) in &self.ooo {
            let s = start.max(self.next_offset);
            let e = start + data.len() as u64;
            if e <= s {
                continue;
            }
            if let Some(last) = ranges.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            if ranges.len() >= MAX_SACK_RANGES {
                break;
            }
            ranges.push((s, e));
        }
        let free = self.max_buffered_bytes.saturating_sub(self.buffered_bytes);
        encode_ack_payload(
            self.stream_id,
            self.next_offset,
            free.min(u32::MAX as usize) as u32,
            &ranges,
        )
    }
}

// ---------------------------------------------------------------------------
// Stream sender
// ---------------------------------------------------------------------------

/// A chunk to be sealed into a `DATA_STREAM` frame by the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingChunk {
    pub offset: u64,
    pub data: Vec<u8>,
    pub retransmit: bool,
}

#[derive(Debug)]
struct Segment {
    offset: u64,
    data: Vec<u8>,
    sent_at: Option<Instant>,
    retransmits: u32,
}

/// Reliable byte-stream sender with sliding window, SACK-aware retransmission
/// and NewReno congestion control.
pub struct StreamSender {
    stream_id: u32,
    mss: usize,
    unsent: Vec<u8>,
    send_cursor: usize,
    segments: BTreeMap<u64, Segment>,
    in_flight: usize,
    cc: NewReno,
    dup_acks: u32,
    /// Receiver-advertised free buffer space (flow control, bytes).
    peer_window: usize,
    /// Highest byte offset known to be SACKed (loss detection).
    sack_high: u64,
    /// While non-zero, the sender is in fast recovery until cum_ack reaches it.
    recovery_high: u64,
    /// Pacing token bucket (bytes), refilled at `cwnd / srtt`.
    pacing_tokens: f64,
    pacing_last: Option<Instant>,
}

impl StreamSender {
    pub fn new(stream_id: u32, mss: usize) -> Self {
        let mss = mss.max(64);
        Self {
            stream_id,
            mss,
            unsent: Vec::new(),
            send_cursor: 0,
            segments: BTreeMap::new(),
            in_flight: 0,
            cc: NewReno::new(mss),
            dup_acks: 0,
            peer_window: DEFAULT_STREAM_WINDOW,
            sack_high: 0,
            recovery_high: 0,
            pacing_tokens: 0.0,
            pacing_last: None,
        }
    }

    /// Pacing rate in bytes/sec (cwnd / srtt), or `None` until an RTT sample exists.
    fn pacing_rate(&self) -> Option<f64> {
        let srtt_ms = self.cc.srtt_ms()?;
        if srtt_ms <= 0.0 {
            return None;
        }
        Some(self.cc.cwnd() as f64 / (srtt_ms / 1000.0))
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Queue application bytes for sending.
    pub fn push(&mut self, data: &[u8]) {
        self.unsent.extend_from_slice(data);
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    pub fn cwnd(&self) -> usize {
        self.cc.cwnd()
    }

    pub fn rto_ms(&self) -> f64 {
        self.cc.rto_ms()
    }

    pub fn unsent_bytes(&self) -> usize {
        self.unsent.len().saturating_sub(self.send_cursor)
    }

    /// True when all queued bytes have been sent and acknowledged.
    pub fn is_drained(&self) -> bool {
        self.send_cursor >= self.unsent.len() && self.segments.is_empty()
    }

    /// Produce outgoing chunks: at most one timeout retransmission, otherwise
    /// new data limited by the congestion window.
    pub fn poll(&mut self, now: Instant) -> Vec<OutgoingChunk> {
        let mut out = Vec::new();

        // 1. Retransmission timeout: retransmit the oldest expired segment.
        let rto = Duration::from_micros((self.cc.rto_ms() * 1000.0) as u64);
        let expired = self
            .segments
            .iter()
            .find(|(_, seg)| {
                seg.sent_at
                    .map(|t| now.saturating_duration_since(t) >= rto)
                    .unwrap_or(false)
            })
            .map(|(&offset, _)| offset);

        if let Some(offset) = expired {
            self.cc.on_timeout();
            if let Some(seg) = self.segments.get_mut(&offset) {
                seg.sent_at = Some(now);
                seg.retransmits += 1;
                out.push(OutgoingChunk {
                    offset: seg.offset,
                    data: seg.data.clone(),
                    retransmit: true,
                });
            }
            return out;
        }

        // 2. Pacing token bucket: refill at cwnd/srtt, capped at a small burst.
        let pacing_rate = self.pacing_rate();
        if let Some(rate) = pacing_rate {
            let burst = (4 * self.mss) as f64;
            match self.pacing_last {
                Some(last) => {
                    let dt = now.saturating_duration_since(last).as_secs_f64();
                    self.pacing_tokens = (self.pacing_tokens + dt * rate).min(burst);
                    self.pacing_last = Some(now);
                }
                None => {
                    self.pacing_last = Some(now);
                    self.pacing_tokens = burst;
                }
            }
        }

        // 3. Send new data within congestion, flow-control and pacing limits.
        while self.send_cursor < self.unsent.len() {
            let limit = self.cc.cwnd().min(self.peer_window);
            if self.in_flight >= limit {
                break;
            }
            let mut allowed = limit - self.in_flight;
            if pacing_rate.is_some() {
                allowed = allowed.min(self.pacing_tokens.max(0.0) as usize);
            }
            if allowed == 0 {
                break;
            }
            let remaining = self.unsent.len() - self.send_cursor;
            let take = self.mss.min(remaining).min(allowed);
            if take == 0 {
                break;
            }
            let offset = self.send_cursor as u64;
            let data = self.unsent[self.send_cursor..self.send_cursor + take].to_vec();
            self.send_cursor += take;
            self.in_flight += take;
            if pacing_rate.is_some() {
                self.pacing_tokens -= take as f64;
            }
            self.segments.insert(
                offset,
                Segment {
                    offset,
                    data: data.clone(),
                    sent_at: Some(now),
                    retransmits: 0,
                },
            );
            out.push(OutgoingChunk {
                offset,
                data,
                retransmit: false,
            });
        }
        out
    }

    /// Process an ACK. Returns chunks to retransmit immediately (fast
    /// retransmit), or empty.
    ///
    /// This is O(segments covered by the ACK + log n), not O(window), so the
    /// per-packet hot path stays cheap at large windows.
    pub fn on_ack(
        &mut self,
        cum_ack: u64,
        sacks: &[(u64, u64)],
        peer_window: u32,
        now: Instant,
    ) -> Vec<OutgoingChunk> {
        self.peer_window = peer_window as usize;
        let mut acked_bytes = 0usize;
        let mut rtt_sample_ms: Option<f64> = None;

        // 1. Cumulative ACK: pop fully acknowledged segments from the front.
        loop {
            let Some((_, first)) = self.segments.first_key_value() else {
                break;
            };
            let end = first.offset + first.data.len() as u64;
            if end > cum_ack {
                break;
            }
            if let Some((_, seg)) = self.segments.pop_first() {
                acked_bytes += seg.data.len();
                if seg.retransmits == 0 {
                    if let Some(t) = seg.sent_at {
                        rtt_sample_ms =
                            Some(now.saturating_duration_since(t).as_secs_f64() * 1000.0);
                    }
                }
            }
        }
        self.sack_high = self.sack_high.max(cum_ack);

        // 2. SACK: only touch segments inside each advertised range, and
        // remember the highest byte known to be at the receiver.
        for &(start, end) in sacks {
            if end <= start {
                continue;
            }
            let fully_covered: Vec<u64> = self
                .segments
                .range(start..end)
                .filter(|(_, seg)| (seg.offset + seg.data.len() as u64) <= end)
                .map(|(&offset, _)| offset)
                .collect();
            for offset in fully_covered {
                if let Some(seg) = self.segments.remove(&offset) {
                    acked_bytes += seg.data.len();
                    if seg.retransmits == 0 {
                        if let Some(t) = seg.sent_at {
                            rtt_sample_ms =
                                Some(now.saturating_duration_since(t).as_secs_f64() * 1000.0);
                        }
                    }
                }
            }
            self.sack_high = self.sack_high.max(end);
        }

        if acked_bytes > 0 {
            self.in_flight = self.in_flight.saturating_sub(acked_bytes);
            self.cc.on_ack(acked_bytes, rtt_sample_ms);
            self.dup_acks = 0;
        }

        // Leave fast recovery once the cumulative ACK covers the recovery point.
        if self.recovery_high != 0 && cum_ack >= self.recovery_high {
            self.recovery_high = 0;
        }

        if self.segments.is_empty() {
            return Vec::new();
        }

        // 3. SACK-based loss detection: if plenty of data after the earliest
        // unacknowledged segment has been SACKed, treat that segment as lost
        // and retransmit it immediately instead of waiting for RTO.
        if self.recovery_high == 0 {
            if let Some((&offset, seg)) = self.segments.iter().next() {
                let end = offset + seg.data.len() as u64;
                let threshold = FAST_RETRANSMIT_THRESHOLD_BYTES.max(self.mss as u64 * 3);
                if self.sack_high >= end.saturating_add(threshold) {
                    self.recovery_high = self.sack_high;
                    self.cc.on_fast_retransmit();
                    if let Some(seg) = self.segments.get_mut(&offset) {
                        let chunk = OutgoingChunk {
                            offset: seg.offset,
                            data: seg.data.clone(),
                            retransmit: true,
                        };
                        seg.sent_at = Some(now);
                        seg.retransmits += 1;
                        return vec![chunk];
                    }
                }
            }
        }

        if acked_bytes > 0 {
            return Vec::new();
        }

        // 4. Duplicate-ACK fallback for ACKs without SACK information.
        self.dup_acks += 1;
        if self.dup_acks == 3 && self.recovery_high == 0 {
            if let Some((&offset, seg)) = self.segments.iter().next() {
                let end = offset + seg.data.len() as u64;
                self.recovery_high = self.sack_high.max(end);
                self.cc.on_fast_retransmit();
                if let Some(seg) = self.segments.get_mut(&offset) {
                    let chunk = OutgoingChunk {
                        offset: seg.offset,
                        data: seg.data.clone(),
                        retransmit: true,
                    };
                    seg.sent_at = Some(now);
                    seg.retransmits += 1;
                    return vec![chunk];
                }
            }
        }
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_payload_roundtrip() {
        let raw = encode_ack_payload(7, 12345, 1_048_576, &[(12400, 13000), (15000, 16000)]);
        let ack = decode_ack_payload(&raw).unwrap();
        assert_eq!(ack.stream_id, 7);
        assert_eq!(ack.cum_ack, 12345);
        assert_eq!(ack.window, 1_048_576);
        assert_eq!(ack.sacks, vec![(12400, 13000), (15000, 16000)]);
        assert!(decode_ack_payload(&raw[..5]).is_err());
    }

    #[test]
    fn stream_payload_roundtrip() {
        let raw = encode_stream_payload(3, 42, b"hello");
        let (id, off, data) = decode_stream_payload(&raw).unwrap();
        assert_eq!((id, off, data), (3, 42, &b"hello"[..]));
        assert!(decode_stream_payload(&raw[..5]).is_err());
    }

    #[test]
    fn receiver_orders_deduplicates_and_reports_sack() {
        let mut rx = StreamReceiver::new(1);
        assert!(rx.ingest(5, b"world").is_empty());
        assert_eq!(rx.next_offset(), 0);
        let ack = decode_ack_payload(&rx.ack_payload()).unwrap();
        assert_eq!(ack.cum_ack, 0);
        assert_eq!(ack.sacks, vec![(5, 10)]);

        assert_eq!(rx.ingest(0, b"hello"), b"helloworld");
        assert_eq!(rx.next_offset(), 10);
        let ack = decode_ack_payload(&rx.ack_payload()).unwrap();
        assert_eq!(ack.cum_ack, 10);
        assert!(ack.sacks.is_empty());

        // Duplicate and overlapping segments.
        assert!(rx.ingest(0, b"hello").is_empty());
        assert!(rx.ingest(8, b"ld").is_empty());
        assert_eq!(rx.next_offset(), 10);
        // Overlap extending past the contiguous point only yields the new tail.
        assert_eq!(rx.ingest(8, b"ld!!"), b"!!");
        assert_eq!(rx.next_offset(), 12);
    }

    #[test]
    fn receiver_handles_overlap_ahead() {
        let mut rx = StreamReceiver::new(1);
        assert!(rx.ingest(10, b"cccc").is_empty());
        assert_eq!(rx.ingest(0, b"aaaa"), b"aaaa".to_vec());
        assert_eq!(rx.next_offset(), 4);

        let ack = decode_ack_payload(&rx.ack_payload()).unwrap();
        assert_eq!(ack.cum_ack, 4);
        assert_eq!(ack.sacks, vec![(10, 14)]);

        assert!(rx.ingest(20, b"eeee").is_empty());
        assert_eq!(rx.ingest(4, b"bbbb"), b"bbbb".to_vec());
        assert_eq!(rx.next_offset(), 8);
        let ack = decode_ack_payload(&rx.ack_payload()).unwrap();
        assert_eq!(ack.sacks, vec![(10, 14), (20, 24)]);

        // Filling the gap 8..10 makes 10..14 contiguous too.
        assert_eq!(rx.ingest(8, b"dd"), b"ddcccc".to_vec());
        assert_eq!(rx.next_offset(), 14);
        let ack = decode_ack_payload(&rx.ack_payload()).unwrap();
        assert_eq!(ack.cum_ack, 14);
        assert_eq!(ack.sacks, vec![(20, 24)]);

        // Filling 14..20 drains 20..24 as well.
        assert_eq!(rx.ingest(14, b"ffffff"), b"ffffffeeee".to_vec());
        assert_eq!(rx.next_offset(), 24);
        assert!(decode_ack_payload(&rx.ack_payload())
            .unwrap()
            .sacks
            .is_empty());
    }

    #[test]
    fn sender_receiver_survive_loss_and_reordering() {
        let mss = 1000usize;
        let stream_id = 5u32;
        let total = 50_000usize;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();

        let mut tx = StreamSender::new(stream_id, mss);
        tx.push(&payload);
        let mut rx = StreamReceiver::new(stream_id);

        let mut now = Instant::now();
        let mut received = Vec::new();
        let mut drop_once: std::collections::HashSet<u64> =
            [0u64, 5000, 5000 + mss as u64].into_iter().collect();
        // Ack every chunk immediately at the same virtual timestamp.
        let mut ticks = 0usize;
        loop {
            ticks += 1;
            assert!(ticks < 20_000, "transfer did not finish");
            let chunks = tx.poll(now);
            let mut produced_ack = false;
            for chunk in chunks {
                if drop_once.remove(&chunk.offset) && !chunk.retransmit {
                    continue; // simulate a lost packet
                }
                let data = rx.ingest(chunk.offset, &chunk.data);
                if !data.is_empty() {
                    received.extend_from_slice(&data);
                    produced_ack = true;
                } else {
                    // Duplicate or out-of-order still triggers an ACK with SACK.
                    produced_ack = true;
                }
            }
            if produced_ack {
                let ack = decode_ack_payload(&rx.ack_payload()).unwrap();
                let fast = tx.on_ack(ack.cum_ack, &ack.sacks, ack.window, now);
                for chunk in fast {
                    let data = rx.ingest(chunk.offset, &chunk.data);
                    if !data.is_empty() {
                        received.extend_from_slice(&data);
                    }
                }
            }
            if tx.is_drained() && received.len() == total {
                break;
            }
            now += Duration::from_millis(10);
        }
        assert_eq!(received, payload);
        assert!(tx.is_drained());
        assert!(tx.cwnd() >= mss);
    }

    #[test]
    fn flow_control_respects_peer_window() {
        let mut tx = StreamSender::new(1, 1000);
        tx.push(&vec![0u8; 20_000]);
        let t0 = Instant::now();

        // Initial cwnd (10 segments) limits the first burst.
        let first = tx.poll(t0);
        assert_eq!(first.len(), 10);
        assert_eq!(tx.in_flight(), 10_000);

        // ACK 1000 bytes but advertise a 4000-byte receive window: the sender
        // still has 9000 bytes in flight, so it must not send anything new.
        let _ = tx.on_ack(1000, &[], 4000, t0 + Duration::from_millis(10));
        assert!(
            tx.poll(t0 + Duration::from_millis(10)).is_empty(),
            "sender exceeded peer-advertised window"
        );

        // After 8000 more bytes are acknowledged, in-flight is 1000; with a
        // 4000-byte window only 3000 more bytes may be sent.
        let _ = tx.on_ack(9000, &[], 4000, t0 + Duration::from_millis(20));
        let more = tx.poll(t0 + Duration::from_millis(20));
        assert_eq!(more.len(), 3);
        assert_eq!(tx.in_flight(), 4000);
    }

    #[test]
    fn sack_fast_retransmit_beats_rto() {
        let mss = 1000usize;
        let total = 10_000usize;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();

        let mut tx = StreamSender::new(3, mss);
        tx.push(&payload);
        let mut rx = StreamReceiver::new(3);

        let t0 = Instant::now();
        let mut now = t0;
        let mut received = Vec::new();
        let mut dropped_first = false;
        let mut ack_queue: Vec<Vec<u8>> = Vec::new();
        let mut ticks = 0usize;

        while !(tx.is_drained() && received.len() == total) {
            ticks += 1;
            assert!(ticks < 1000, "transfer did not finish");

            for chunk in tx.poll(now) {
                if chunk.offset == 0 && !chunk.retransmit && !dropped_first {
                    dropped_first = true;
                    continue; // drop the initial transmission of segment 0
                }
                let data = rx.ingest(chunk.offset, &chunk.data);
                if !data.is_empty() {
                    received.extend_from_slice(&data);
                }
                ack_queue.push(rx.ack_payload());
            }

            let acks = std::mem::take(&mut ack_queue);
            for raw in acks {
                let ack = decode_ack_payload(&raw).unwrap();
                let fast = tx.on_ack(
                    ack.cum_ack,
                    &ack.sacks,
                    ack.window,
                    now + Duration::from_millis(1),
                );
                for chunk in fast {
                    let data = rx.ingest(chunk.offset, &chunk.data);
                    if !data.is_empty() {
                        received.extend_from_slice(&data);
                    }
                    ack_queue.push(rx.ack_payload());
                }
            }

            now += Duration::from_millis(5);
        }

        // RTO min is 200 ms; SACK fast retransmit must recover much faster.
        let elapsed_ms = now.saturating_duration_since(t0).as_millis();
        assert_eq!(received, payload);
        assert!(tx.is_drained());
        assert!(
            elapsed_ms < 100,
            "loss recovery took {elapsed_ms} ms; expected SACK fast retransmit, not RTO"
        );
    }

    #[test]
    fn pacing_smooths_bursts_after_rtt_sample() {
        let mss = 1000usize;
        let mut tx = StreamSender::new(1, mss);
        tx.push(&vec![0u8; 100_000]);
        let t0 = Instant::now();

        // Initial congestion window: 10 segments before any RTT is known.
        assert_eq!(tx.poll(t0).len(), 10);

        // ACK one segment with a 50 ms RTT sample; cwnd grows to 11000 while
        // 9000 bytes remain in flight.
        let t_ack = t0 + Duration::from_millis(50);
        let _ = tx.on_ack(1000, &[], 1_000_000, t_ack);

        // Pacing starts: the initial burst is capped at 4*MSS.
        let burst = tx.poll(t_ack);
        assert!(!burst.is_empty());
        assert!(burst.len() <= 4, "pacing burst too large: {}", burst.len());
        // No time passed and tokens are exhausted (or cwnd is full): nothing more.
        assert!(tx.poll(t_ack).is_empty());

        // After 10 ms the bucket refills at roughly cwnd/srtt (~220 KB/s -> ~2 KB).
        let after = tx.poll(t_ack + Duration::from_millis(10));
        assert!(
            after.len() <= 3,
            "refill burst too large after 10 ms: {} chunks",
            after.len()
        );
    }
}
