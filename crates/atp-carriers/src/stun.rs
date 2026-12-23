//! Minimal STUN (RFC 5389) decoy responder for the media carrier.
//!
//! Real WebRTC media endpoints (SFUs / ICE-lite servers) answer STUN Binding
//! Requests with a Binding Success Response containing XOR-MAPPED-ADDRESS.
//! Answering probes this way keeps the media UDP port looking like an ICE
//! endpoint instead of silently dropping everything.

use std::net::{IpAddr, SocketAddr};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// If `packet` is a valid STUN Binding Request, build a Binding Success
/// Response with XOR-MAPPED-ADDRESS for `src`. Returns `None` for non-STUN or
/// non-binding packets.
pub fn stun_binding_response(packet: &[u8], src: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != BINDING_REQUEST {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if packet.len() != 20 + msg_len {
        return None;
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != MAGIC_COOKIE {
        return None;
    }
    let transaction_id = &packet[8..20];

    let mut attr = Vec::with_capacity(12);
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    attr.extend_from_slice(&8u16.to_be_bytes());
    attr.push(0x00); // reserved

    match src.ip() {
        IpAddr::V4(v4) => {
            attr.push(0x01); // IPv4 family
            let xor_port = src.port() ^ ((MAGIC_COOKIE >> 16) as u16);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let xor_ip = u32::from(v4) ^ MAGIC_COOKIE;
            attr.extend_from_slice(&xor_ip.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            attr.push(0x02); // IPv6 family
            let xor_port = src.port() ^ ((MAGIC_COOKIE >> 16) as u16);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(transaction_id);
            for (b, m) in v6.octets().iter().zip(mask.iter()) {
                attr.push(b ^ m);
            }
        }
    }

    let mut resp = Vec::with_capacity(20 + attr.len());
    resp.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    resp.extend_from_slice(transaction_id);
    resp.extend_from_slice(&attr);
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding_request(txid: [u8; 12]) -> Vec<u8> {
        let mut req = Vec::new();
        req.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        req.extend_from_slice(&txid);
        req
    }

    #[test]
    fn responds_to_ipv4_binding_request() {
        let txid = [0xab; 12];
        let req = binding_request(txid);
        let src: SocketAddr = "203.0.113.7:54321".parse().unwrap();
        let resp = stun_binding_response(&req, src).expect("binding response");

        assert_eq!(&resp[0..2], &BINDING_SUCCESS.to_be_bytes());
        assert_eq!(
            u16::from_be_bytes([resp[2], resp[3]]) as usize,
            resp.len() - 20
        );
        assert_eq!(&resp[4..8], &MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&resp[8..20], &txid);
        // XOR-MAPPED-ADDRESS attribute.
        assert_eq!(&resp[20..22], &ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        assert_eq!(u16::from_be_bytes([resp[22], resp[23]]), 8);
        assert_eq!(resp[24], 0);
        assert_eq!(resp[25], 0x01);
        let xport = u16::from_be_bytes([resp[26], resp[27]]);
        assert_eq!(xport ^ 0x2112, 54321);
        let xip = u32::from_be_bytes([resp[28], resp[29], resp[30], resp[31]]);
        assert_eq!(IpAddr::V4((xip ^ MAGIC_COOKIE).into()), src.ip());
    }

    #[test]
    fn responds_to_ipv6_binding_request() {
        let txid = [0x5a; 12];
        let req = binding_request(txid);
        let src: SocketAddr = "[2001:db8::42]:3478".parse().unwrap();
        let resp = stun_binding_response(&req, src).expect("binding response");
        assert_eq!(resp[25], 0x02);
        let xport = u16::from_be_bytes([resp[26], resp[27]]);
        assert_eq!(xport ^ 0x2112, 3478);
        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        mask[4..].copy_from_slice(&txid);
        let mut ip = [0u8; 16];
        for i in 0..16 {
            ip[i] = resp[28 + i] ^ mask[i];
        }
        assert_eq!(IpAddr::from(ip), src.ip());
    }

    #[test]
    fn ignores_non_stun_packets() {
        let src: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert!(stun_binding_response(&[0x16, 0xfe, 0xfd], src).is_none());
        // RTP-like packet.
        assert!(stun_binding_response(&[0x80, 0x6f, 0, 1], src).is_none());
        // Binding request with a bad magic cookie.
        let mut req = binding_request([0; 12]);
        req[4] = 0x00;
        assert!(stun_binding_response(&req, src).is_none());
        // Declared length mismatch.
        let mut req = binding_request([0; 12]);
        req[3] = 8;
        assert!(stun_binding_response(&req, src).is_none());
    }
}
