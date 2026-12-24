//! Post-handshake ATP session: sealing/opening frames, replay protection,
//! FEC block recovery and typed inbound events.

use std::collections::{HashMap, VecDeque};

use crate::crypto::{nonce_for, AeadKey, AEAD_TAG_LEN};
use crate::error::{Error, Result};
use crate::fec;
use crate::frame::{FecExt, Frame, FrameType, BASE_HEADER_LEN, FEC_EXT_LEN, MAX_PN};
use crate::osh::{OshEstablished, Role};
use crate::replay::ReplayWindow;
use crate::stream::encode_stream_payload;

const MAX_FEC_BLOCKS: usize = 64;

/// Decrypted inbound events produced by [`Session::open_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inbound {
    /// Unreliable application datagram on `flow_id`.
    Datagram { flow_id: u32, payload: Vec<u8> },
    /// Raw `DATA_STREAM` plaintext (parse with `stream::decode_stream_payload`).
    Stream(Vec<u8>),
    /// Raw `ACK` plaintext (parse with `stream::decode_ack_payload`).
    Ack(Vec<u8>),
    /// Ping payload (reply with `seal_pong`).
    Ping(Vec<u8>),
    /// Pong payload.
    Pong(Vec<u8>),
    /// Control payload.
    Control(Vec<u8>),
    /// Client -> server authentication request payload.
    Auth(Vec<u8>),
    /// Server -> client authentication success payload.
    AuthOk(Vec<u8>),
    /// Server -> client authentication failure payload.
    AuthFail(Vec<u8>),
}

#[derive(Debug)]
struct FecBlock {
    k: usize,
    r: usize,
    shard_len: usize,
    shards: Vec<Option<Vec<u8>>>,
    delivered: Vec<bool>,
}

/// Bit 0 of the frame flags carries the key-update phase.
pub const KEY_PHASE_BIT: u8 = 0x01;

/// An established ATP session (one per OSH handshake).
pub struct Session {
    session_id: u32,
    send_key: AeadKey,
    recv_key: AeadKey,
    /// Previous receive key, kept to accept late frames from the old epoch.
    prev_recv_key: Option<AeadKey>,
    send_phase: u8,
    recv_phase: u8,
    tx_pn: u64,
    rx_replay: ReplayWindow,
    fec_blocks: HashMap<u32, FecBlock>,
    fec_order: VecDeque<u32>,
    next_fec_block_id: u32,
}

impl Session {
    /// Create a session from an established OSH state.
    pub fn from_established(est: &OshEstablished) -> Self {
        debug_assert!(matches!(est.role, Role::Client | Role::Server));
        Self {
            session_id: est.session_id,
            send_key: est.send_key.clone(),
            recv_key: est.recv_key.clone(),
            prev_recv_key: None,
            send_phase: 0,
            recv_phase: 0,
            tx_pn: 0,
            rx_replay: ReplayWindow::new(),
            fec_blocks: HashMap::new(),
            fec_order: VecDeque::new(),
            next_fec_block_id: 1,
        }
    }

    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn next_tx_pn(&self) -> u64 {
        self.tx_pn
    }

    /// Current outbound key epoch (0 or 1).
    pub fn send_phase(&self) -> u8 {
        self.send_phase
    }

    /// Current inbound key epoch (0 or 1).
    pub fn recv_phase(&self) -> u8 {
        self.recv_phase
    }

    /// Rotate the outbound key and return a KEY_UPDATE frame sealed with the
    /// new key. Subsequent frames use the new key/phase. The peer switches its
    /// receive key when it first successfully opens a frame with the new phase
    /// (the KEY_UPDATE frame or any later frame if it was reordered/lost).
    pub fn initiate_key_update(&mut self) -> Result<Vec<u8>> {
        let new_phase = self.send_phase ^ 1;
        self.send_key = self.send_key.derive_update(new_phase);
        self.send_phase = new_phase;
        self.seal_plain(FrameType::KeyUpdate, 0, None, &[])
    }

    // -- sealing -----------------------------------------------------------

    fn take_pn(&mut self) -> Result<u64> {
        if self.tx_pn > MAX_PN {
            return Err(Error::Protocol("packet number space exhausted"));
        }
        let pn = self.tx_pn;
        self.tx_pn += 1;
        Ok(pn)
    }

    fn seal_plain(
        &mut self,
        ftype: FrameType,
        flags: u8,
        fec: Option<FecExt>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let pn = self.take_pn()?;
        let body_len = plaintext.len() + AEAD_TAG_LEN;
        if body_len > u16::MAX as usize {
            return Err(Error::Protocol("frame too large"));
        }
        let flags = (flags & !KEY_PHASE_BIT) | (self.send_phase & KEY_PHASE_BIT);
        let mut frame = Frame {
            ftype,
            flags,
            session_id: self.session_id,
            pn,
            fec,
            body: vec![0u8; body_len],
        };
        let aad = frame.header_bytes()?;
        let nonce = nonce_for(pn);
        let ciphertext = self.send_key.seal(&nonce, &aad, plaintext)?;
        if ciphertext.len() != body_len {
            return Err(Error::Crypto("unexpected ciphertext length"));
        }
        frame.body = ciphertext;
        frame.encode()
    }

    /// Seal an unreliable application datagram on `flow_id`.
    pub fn seal_datagram(&mut self, flow_id: u32, payload: &[u8]) -> Result<Vec<u8>> {
        let mut pt = Vec::with_capacity(4 + payload.len());
        pt.extend_from_slice(&flow_id.to_be_bytes());
        pt.extend_from_slice(payload);
        self.seal_plain(FrameType::DataDgram, 0, None, &pt)
    }

    /// Seal a reliable stream chunk.
    pub fn seal_stream(&mut self, stream_id: u32, offset: u64, data: &[u8]) -> Result<Vec<u8>> {
        let pt = encode_stream_payload(stream_id, offset, data);
        self.seal_plain(FrameType::DataStream, 0, None, &pt)
    }

    /// Seal an ACK payload (as produced by `StreamReceiver::ack_payload`).
    pub fn seal_ack(&mut self, ack_payload: &[u8]) -> Result<Vec<u8>> {
        self.seal_plain(FrameType::Ack, 0, None, ack_payload)
    }

    pub fn seal_ping(&mut self, cookie: &[u8]) -> Result<Vec<u8>> {
        self.seal_plain(FrameType::Ping, 0, None, cookie)
    }

    pub fn seal_pong(&mut self, cookie: &[u8]) -> Result<Vec<u8>> {
        self.seal_plain(FrameType::Pong, 0, None, cookie)
    }

    pub fn seal_control(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.seal_plain(FrameType::Ctrl, 0, None, payload)
    }

    pub fn seal_auth(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.seal_plain(FrameType::Auth, 0, None, payload)
    }

    pub fn seal_auth_ok(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.seal_plain(FrameType::AuthOk, 0, None, payload)
    }

    pub fn seal_auth_fail(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.seal_plain(FrameType::AuthFail, 0, None, payload)
    }

    /// Seal a FEC-protected block of datagrams: `k` data shards plus `r` parity
    /// shards (Reed-Solomon over GF(256)). Returns frames in send order: data
    /// shards first, parity shards last.
    pub fn seal_fec_block(
        &mut self,
        datagrams: &[(u32, Vec<u8>)],
        r: usize,
    ) -> Result<Vec<Vec<u8>>> {
        let k = datagrams.len();
        if k == 0 || k > 255 {
            return Err(Error::Protocol("invalid FEC block size"));
        }
        if r == 0 || k + r > 255 {
            return Err(Error::Protocol("invalid FEC parity count"));
        }

        let mut shard_len = 0usize;
        for (_, payload) in datagrams {
            let wire_len = BASE_HEADER_LEN + FEC_EXT_LEN + AEAD_TAG_LEN + 4 + payload.len();
            shard_len = shard_len.max(wire_len);
        }
        if shard_len > u16::MAX as usize {
            return Err(Error::Protocol("FEC shard too large"));
        }

        let block_id = self.next_fec_block_id;
        self.next_fec_block_id = self.next_fec_block_id.wrapping_add(1);

        let mut data_frames: Vec<Vec<u8>> = Vec::with_capacity(k);
        let mut padded: Vec<Vec<u8>> = Vec::with_capacity(k);
        for (i, (flow_id, payload)) in datagrams.iter().enumerate() {
            let mut pt = Vec::with_capacity(4 + payload.len());
            pt.extend_from_slice(&flow_id.to_be_bytes());
            pt.extend_from_slice(payload);
            let ext = FecExt {
                block_id,
                index: i as u8,
                k: k as u8,
                r: r as u8,
                shard_len: shard_len as u16,
            };
            let wire = self.seal_plain(FrameType::FecData, 0, Some(ext), &pt)?;
            if wire.len() > shard_len {
                return Err(Error::Protocol("FEC shard length overflow"));
            }
            let mut p = vec![0u8; shard_len];
            p[..wire.len()].copy_from_slice(&wire);
            padded.push(p);
            data_frames.push(wire);
        }

        let parity = fec::encode(k, r, &padded, shard_len)?;
        let mut out = data_frames;
        for (j, par) in parity.into_iter().enumerate() {
            let ext = FecExt {
                block_id,
                index: (k + j) as u8,
                k: k as u8,
                r: r as u8,
                shard_len: shard_len as u16,
            };
            out.push(self.seal_plain(FrameType::FecParity, 0, Some(ext), &par)?);
        }
        Ok(out)
    }

    // -- opening -----------------------------------------------------------

    /// Decrypt a frame using the receive key chain, switching epochs on the
    /// first valid frame with the new key phase. Late frames from the previous
    /// epoch are accepted via `prev_recv_key`.
    fn decrypt_frame(&mut self, frame: &Frame) -> Result<Vec<u8>> {
        if frame.session_id != self.session_id {
            return Err(Error::Protocol("unknown session id"));
        }
        if !self.rx_replay.check(frame.pn) {
            return Err(Error::Replay);
        }
        let aad = frame.header_bytes()?;
        let nonce = nonce_for(frame.pn);
        let phase = frame.flags & KEY_PHASE_BIT;
        let plaintext = if phase == self.recv_phase {
            self.recv_key.open(&nonce, &aad, &frame.body)?
        } else {
            // Either a late frame from the previous epoch or the first frame of
            // the next epoch. Try the previous key first, then derive the next.
            let mut opened = None;
            if let Some(prev) = &self.prev_recv_key {
                if let Ok(pt) = prev.open(&nonce, &aad, &frame.body) {
                    opened = Some(pt);
                }
            }
            match opened {
                Some(pt) => pt,
                None => {
                    let next_key = self.recv_key.derive_update(phase);
                    let pt = next_key.open(&nonce, &aad, &frame.body)?;
                    let old = std::mem::replace(&mut self.recv_key, next_key);
                    self.prev_recv_key = Some(old);
                    self.recv_phase = phase;
                    pt
                }
            }
        };
        if !self.rx_replay.accept(frame.pn) {
            return Err(Error::Replay);
        }
        Ok(plaintext)
    }

    /// Open one wire frame. Returns zero or more decrypted events (FEC recovery
    /// may yield additional datagrams). KEY_UPDATE frames update the receive
    /// key epoch and produce no application event.
    pub fn open_frame(&mut self, bytes: &[u8]) -> Result<Vec<Inbound>> {
        let frame = Frame::decode(bytes)?;
        match frame.ftype {
            FrameType::FecData | FrameType::FecParity => self.open_fec_shard(&frame, bytes),
            FrameType::DataDgram => {
                let pt = self.decrypt_frame(&frame)?;
                if pt.len() < 4 {
                    return Err(Error::Malformed("datagram payload too short"));
                }
                let flow_id = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
                Ok(vec![Inbound::Datagram {
                    flow_id,
                    payload: pt[4..].to_vec(),
                }])
            }
            FrameType::DataStream => Ok(vec![Inbound::Stream(self.decrypt_frame(&frame)?)]),
            FrameType::Ack => Ok(vec![Inbound::Ack(self.decrypt_frame(&frame)?)]),
            FrameType::Ping => Ok(vec![Inbound::Ping(self.decrypt_frame(&frame)?)]),
            FrameType::Pong => Ok(vec![Inbound::Pong(self.decrypt_frame(&frame)?)]),
            FrameType::Ctrl => Ok(vec![Inbound::Control(self.decrypt_frame(&frame)?)]),
            FrameType::Auth => Ok(vec![Inbound::Auth(self.decrypt_frame(&frame)?)]),
            FrameType::AuthOk => Ok(vec![Inbound::AuthOk(self.decrypt_frame(&frame)?)]),
            FrameType::AuthFail => Ok(vec![Inbound::AuthFail(self.decrypt_frame(&frame)?)]),
            FrameType::KeyUpdate => {
                let _ = self.decrypt_frame(&frame)?;
                Ok(Vec::new())
            }
        }
    }

    fn open_fec_shard(&mut self, frame: &Frame, raw: &[u8]) -> Result<Vec<Inbound>> {
        let ext = frame.fec.ok_or(Error::Malformed("missing FEC extension"))?;
        let k = ext.k as usize;
        let r = ext.r as usize;
        let shard_len = ext.shard_len as usize;

        if k == 0 || r == 0 || k + r > 255 {
            return Err(Error::Malformed("invalid FEC parameters"));
        }
        if shard_len < MAX_FEC_SHARD_MIN {
            return Err(Error::Malformed("invalid FEC shard length"));
        }
        let idx = ext.index as usize;
        if idx >= k + r {
            return Err(Error::Malformed("FEC shard index out of range"));
        }
        match frame.ftype {
            FrameType::FecData if idx >= k => {
                return Err(Error::Malformed("FEC_DATA with parity index"));
            }
            FrameType::FecParity if idx < k => {
                return Err(Error::Malformed("FEC_PARITY with data index"));
            }
            _ => {}
        }

        let pt = self.decrypt_frame(frame)?;

        if !self.fec_blocks.contains_key(&ext.block_id) {
            if self.fec_blocks.len() >= MAX_FEC_BLOCKS {
                if let Some(old) = self.fec_order.pop_front() {
                    self.fec_blocks.remove(&old);
                }
            }
            self.fec_blocks.insert(
                ext.block_id,
                FecBlock {
                    k,
                    r,
                    shard_len,
                    shards: vec![None; k + r],
                    delivered: vec![false; k],
                },
            );
            self.fec_order.push_back(ext.block_id);
        }

        {
            let block = self
                .fec_blocks
                .get(&ext.block_id)
                .ok_or(Error::Protocol("missing FEC block"))?;
            if block.k != k || block.r != r || block.shard_len != shard_len {
                return Err(Error::Malformed("inconsistent FEC block parameters"));
            }
            if block.shards[idx].is_some() {
                return Err(Error::Replay);
            }
        }

        let mut events = Vec::new();
        if frame.ftype == FrameType::FecData {
            if pt.len() < 4 {
                return Err(Error::Malformed("FEC datagram payload too short"));
            }
            let flow_id = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
            let payload = pt[4..].to_vec();
            let mut wire = vec![0u8; shard_len];
            let copy_len = raw.len().min(shard_len);
            wire[..copy_len].copy_from_slice(&raw[..copy_len]);

            let block = self
                .fec_blocks
                .get_mut(&ext.block_id)
                .ok_or(Error::Protocol("missing FEC block"))?;
            block.shards[idx] = Some(wire);
            if !block.delivered[idx] {
                block.delivered[idx] = true;
                events.push(Inbound::Datagram { flow_id, payload });
            }
        } else {
            if pt.len() != shard_len {
                return Err(Error::Malformed("FEC parity length mismatch"));
            }
            let block = self
                .fec_blocks
                .get_mut(&ext.block_id)
                .ok_or(Error::Protocol("missing FEC block"))?;
            block.shards[idx] = Some(pt);
        }

        events.extend(self.try_recover_block(ext.block_id)?);
        Ok(events)
    }

    fn try_recover_block(&mut self, block_id: u32) -> Result<Vec<Inbound>> {
        let (k, r, shard_len, missing, available) = match self.fec_blocks.get(&block_id) {
            Some(block) => {
                let missing = block.shards[..block.k]
                    .iter()
                    .filter(|s| s.is_none())
                    .count();
                let available = block.shards.iter().filter(|s| s.is_some()).count();
                (block.k, block.r, block.shard_len, missing, available)
            }
            None => return Ok(Vec::new()),
        };

        if missing == 0 {
            self.fec_blocks.remove(&block_id);
            self.fec_order.retain(|&id| id != block_id);
            return Ok(Vec::new());
        }
        if available < k {
            return Ok(Vec::new());
        }

        let recovered_indices: Vec<usize> = {
            let block = self
                .fec_blocks
                .get_mut(&block_id)
                .ok_or(Error::Protocol("missing FEC block"))?;
            let before: Vec<bool> = block.shards[..k].iter().map(|s| s.is_some()).collect();
            fec::reconstruct(k, r, shard_len, &mut block.shards)?;
            (0..k)
                .filter(|&i| !before[i] && block.shards[i].is_some())
                .collect()
        };

        let mut events = Vec::new();
        for idx in recovered_indices {
            let shard = match self
                .fec_blocks
                .get(&block_id)
                .and_then(|b| b.shards[idx].clone())
            {
                Some(s) => s,
                None => continue,
            };
            let frame = match Frame::decode(&shard) {
                Ok(f) => f,
                Err(_) => continue,
            };
            if frame.ftype != FrameType::FecData || frame.session_id != self.session_id {
                continue;
            }
            let pt = match self.decrypt_frame(&frame) {
                Ok(pt) => pt,
                Err(_) => continue,
            };
            if pt.len() < 4 {
                continue;
            }
            let flow_id = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
            let payload = pt[4..].to_vec();
            let mut newly_delivered = false;
            if let Some(block) = self.fec_blocks.get_mut(&block_id) {
                if idx < block.delivered.len() && !block.delivered[idx] {
                    block.delivered[idx] = true;
                    newly_delivered = true;
                }
            }
            if newly_delivered {
                events.push(Inbound::Datagram { flow_id, payload });
            }
        }

        let complete = self
            .fec_blocks
            .get(&block_id)
            .map(|b| b.delivered.iter().all(|&d| d))
            .unwrap_or(false);
        if complete {
            self.fec_blocks.remove(&block_id);
            self.fec_order.retain(|&id| id != block_id);
        }
        Ok(events)
    }
}

const MAX_FEC_SHARD_MIN: usize = BASE_HEADER_LEN + FEC_EXT_LEN + AEAD_TAG_LEN;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{IdentityKey, IdentityVerifier};
    use crate::osh::{OshClient, OshServer};

    fn sessions() -> (Session, Session, u32) {
        let identity = IdentityKey::generate();
        let verifier_bytes = identity.public_bytes();
        let verifier = IdentityVerifier::from_bytes(&verifier_bytes).unwrap();
        let mut server = OshServer::new(identity);
        let client = OshClient::start();
        let (resp, server_est) = server.respond(client.init_bytes(), b"").unwrap();
        let client_est = client.finish(&resp, &verifier, b"").unwrap();
        assert_eq!(client_est.session_id, server_est.session_id);
        (
            Session::from_established(&client_est),
            Session::from_established(&server_est),
            client_est.session_id,
        )
    }

    #[test]
    fn datagram_roundtrip_and_replay_rejected() {
        let (mut client, mut server, _) = sessions();
        let frame = client.seal_datagram(42, b"hello allotrope").unwrap();
        let events = server.open_frame(&frame).unwrap();
        assert_eq!(
            events,
            vec![Inbound::Datagram {
                flow_id: 42,
                payload: b"hello allotrope".to_vec()
            }]
        );
        assert!(matches!(server.open_frame(&frame), Err(Error::Replay)));

        let reply = server.seal_datagram(42, b"ack").unwrap();
        assert_eq!(
            client.open_frame(&reply).unwrap(),
            vec![Inbound::Datagram {
                flow_id: 42,
                payload: b"ack".to_vec()
            }]
        );
    }

    #[test]
    fn tampered_frame_is_rejected() {
        let (mut client, mut server, _) = sessions();
        let frame = client.seal_datagram(1, b"secret").unwrap();
        let mut bad = frame.clone();
        let pos = bad.len() - 5;
        bad[pos] ^= 0x01;
        assert!(server.open_frame(&bad).is_err());

        // Header tampering (flags field) must also fail authentication.
        let mut bad = frame.clone();
        bad[1] ^= 0x01;
        assert!(server.open_frame(&bad).is_err());
    }

    #[test]
    fn own_frames_cannot_be_opened() {
        let (mut client, _server, _) = sessions();
        let frame = client.seal_datagram(1, b"x").unwrap();
        assert!(client.open_frame(&frame).is_err());
    }

    #[test]
    fn ping_pong_stream_ack_types() {
        let (mut client, mut server, _) = sessions();
        let ping = client.seal_ping(b"cookie-1").unwrap();
        assert_eq!(
            server.open_frame(&ping).unwrap(),
            vec![Inbound::Ping(b"cookie-1".to_vec())]
        );
        let pong = server.seal_pong(b"cookie-1").unwrap();
        assert_eq!(
            client.open_frame(&pong).unwrap(),
            vec![Inbound::Pong(b"cookie-1".to_vec())]
        );

        let chunk = client.seal_stream(7, 100, b"abcdef").unwrap();
        let opened = server.open_frame(&chunk).unwrap();
        assert_eq!(opened.len(), 1);
        match &opened[0] {
            Inbound::Stream(pt) => assert_eq!(
                crate::stream::decode_stream_payload(pt).unwrap(),
                (7, 100, &b"abcdef"[..])
            ),
            other => panic!("unexpected event: {other:?}"),
        }

        let ack_payload = crate::stream::encode_ack_payload(7, 106, 1_000_000, &[(110, 120)]);
        let ack = server.seal_ack(&ack_payload).unwrap();
        assert_eq!(
            client.open_frame(&ack).unwrap(),
            vec![Inbound::Ack(ack_payload)]
        );

        let ctrl = client.seal_control(b"hello").unwrap();
        assert_eq!(
            server.open_frame(&ctrl).unwrap(),
            vec![Inbound::Control(b"hello".to_vec())]
        );
    }

    fn datagrams(n: usize) -> Vec<(u32, Vec<u8>)> {
        (0..n)
            .map(|i| {
                (
                    10 + i as u32,
                    format!("payload-{i}-{}", "x".repeat(50 + i * 5)).into_bytes(),
                )
            })
            .collect()
    }

    fn collect_payloads(events: Vec<Inbound>, out: &mut Vec<(u32, Vec<u8>)>) {
        for ev in events {
            if let Inbound::Datagram { flow_id, payload } = ev {
                out.push((flow_id, payload));
            }
        }
    }

    #[test]
    fn fec_recovers_one_lost_data_shard() {
        let (mut client, mut server, _) = sessions();
        let dgs = datagrams(4);
        let frames = client.seal_fec_block(&dgs, 1).unwrap();
        assert_eq!(frames.len(), 5);

        let mut got = Vec::new();
        // Drop data shard #1; deliver the rest in a mildly reordered fashion.
        collect_payloads(server.open_frame(&frames[0]).unwrap(), &mut got);
        collect_payloads(server.open_frame(&frames[2]).unwrap(), &mut got);
        collect_payloads(server.open_frame(&frames[4]).unwrap(), &mut got);
        collect_payloads(server.open_frame(&frames[3]).unwrap(), &mut got);

        got.sort();
        let mut expected = dgs.clone();
        expected.sort();
        assert_eq!(got, expected);
    }

    #[test]
    fn fec_recovers_two_lost_data_shards_and_parity_first() {
        let (mut client, mut server, _) = sessions();
        let dgs = datagrams(5);
        let frames = client.seal_fec_block(&dgs, 2).unwrap();
        assert_eq!(frames.len(), 7);

        // Parity first, then data shards 0, 2, 4; shards 1 and 3 are lost.
        let mut got = Vec::new();
        for idx in [5, 6, 0, 2, 4] {
            collect_payloads(server.open_frame(&frames[idx]).unwrap(), &mut got);
        }
        got.sort();
        let mut expected = dgs;
        expected.sort();
        assert_eq!(got, expected);
    }

    #[test]
    fn fec_ignores_everything_when_too_many_lost() {
        let (mut client, mut server, _) = sessions();
        let dgs = datagrams(4);
        let frames = client.seal_fec_block(&dgs, 1).unwrap();
        let mut got = Vec::new();
        // Lose data shards #0 and #1 -> only 2 data + 1 parity = 3 shards (< k=4).
        for idx in [2, 3, 4] {
            collect_payloads(server.open_frame(&frames[idx]).unwrap(), &mut got);
        }
        assert_eq!(got.len(), 2);
    }

    #[test]
    fn fec_duplicate_shards_do_not_duplicate_deliveries() {
        let (mut client, mut server, _) = sessions();
        let dgs = datagrams(3);
        let frames = client.seal_fec_block(&dgs, 1).unwrap();
        let mut got = Vec::new();
        for idx in [0, 1, 2, 3] {
            collect_payloads(server.open_frame(&frames[idx]).unwrap(), &mut got);
        }
        // Replaying the same frames fails (replay window) and adds nothing.
        for idx in [0, 1] {
            assert!(server.open_frame(&frames[idx]).is_err());
        }
        got.sort();
        let mut expected = dgs;
        expected.sort();
        assert_eq!(got, expected);
    }

    #[test]
    fn key_update_rotates_keys_and_accepts_late_old_phase_frames() {
        let (mut client, mut server, _) = sessions();

        // Sealed under phase 0 but delivered after the peer switched to phase 1.
        let late_old = client.seal_datagram(7, b"old phase late").unwrap();

        let ku = client.initiate_key_update().unwrap();
        assert_eq!(client.send_phase(), 1);
        assert!(server.open_frame(&ku).unwrap().is_empty());
        assert_eq!(server.recv_phase(), 1);

        let new_frame = client.seal_datagram(7, b"new phase").unwrap();
        assert_eq!(
            server.open_frame(&new_frame).unwrap(),
            vec![Inbound::Datagram {
                flow_id: 7,
                payload: b"new phase".to_vec()
            }]
        );

        // Late frame from the previous epoch is accepted exactly once.
        assert_eq!(
            server.open_frame(&late_old).unwrap(),
            vec![Inbound::Datagram {
                flow_id: 7,
                payload: b"old phase late".to_vec()
            }]
        );
        assert!(matches!(server.open_frame(&late_old), Err(Error::Replay)));

        // Reverse direction key update.
        let ku2 = server.initiate_key_update().unwrap();
        assert!(client.open_frame(&ku2).unwrap().is_empty());
        assert_eq!(client.recv_phase(), 1);
        let down = server.seal_datagram(9, b"server new").unwrap();
        assert_eq!(
            client.open_frame(&down).unwrap(),
            vec![Inbound::Datagram {
                flow_id: 9,
                payload: b"server new".to_vec()
            }]
        );

        // A second rotation flips the phase bit back to 0.
        let ku3 = client.initiate_key_update().unwrap();
        assert!(server.open_frame(&ku3).unwrap().is_empty());
        assert_eq!(server.recv_phase(), 0);
        let p3 = client.seal_datagram(1, b"phase0 again").unwrap();
        assert_eq!(
            server.open_frame(&p3).unwrap(),
            vec![Inbound::Datagram {
                flow_id: 1,
                payload: b"phase0 again".to_vec()
            }]
        );
    }
}
