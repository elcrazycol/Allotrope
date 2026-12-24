//! ATP/1 frame format.
//!
//! Base header (14 bytes):
//! ```text
//! [0]      frame type
//! [1]      flags
//! [2..6]   session id (u32 BE)
//! [6..12]  packet number (u48 BE)
//! [12..14] payload length (u16 BE) = ciphertext length (plaintext + 16)
//! ```
//! FEC frames append a 9-byte extension:
//! ```text
//! [14..18] block id (u32 BE)
//! [18]     shard index (0..k-1 data, k..k+r-1 parity)
//! [19]     k (data shards per block)
//! [20]     r (parity shards per block)
//! [21..23] shard_len (u16 BE, fixed length used for parity math)
//! ```
//! The header is authenticated as AEAD AAD. `body` is the ciphertext.

use crate::error::{Error, Result};

pub const BASE_HEADER_LEN: usize = 14;
/// block_id (4) + index (1) + k (1) + r (1) + shard_len (2).
pub const FEC_EXT_LEN: usize = 9;
pub const MAX_HEADER_LEN: usize = BASE_HEADER_LEN + FEC_EXT_LEN;
pub const MAX_PN: u64 = (1u64 << 48) - 1;

/// Frame types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    DataDgram = 1,
    DataStream = 2,
    Ack = 3,
    FecData = 4,
    FecParity = 5,
    Ping = 6,
    Pong = 7,
    Ctrl = 8,
    KeyUpdate = 9,
    Auth = 10,
    AuthOk = 11,
    AuthFail = 12,
}

impl FrameType {
    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::DataDgram),
            2 => Ok(Self::DataStream),
            3 => Ok(Self::Ack),
            4 => Ok(Self::FecData),
            5 => Ok(Self::FecParity),
            6 => Ok(Self::Ping),
            7 => Ok(Self::Pong),
            8 => Ok(Self::Ctrl),
            9 => Ok(Self::KeyUpdate),
            10 => Ok(Self::Auth),
            11 => Ok(Self::AuthOk),
            12 => Ok(Self::AuthFail),
            _ => Err(Error::Malformed("unknown frame type")),
        }
    }

    pub fn has_fec_ext(self) -> bool {
        matches!(self, Self::FecData | Self::FecParity)
    }
}

/// FEC shard metadata stored in the frame header extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecExt {
    pub block_id: u32,
    /// 0..k-1 for data shards, k..k+r-1 for parity shards.
    pub index: u8,
    pub k: u8,
    pub r: u8,
    pub shard_len: u16,
}

/// Decoded ATP frame (still encrypted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub ftype: FrameType,
    pub flags: u8,
    pub session_id: u32,
    pub pn: u64,
    pub fec: Option<FecExt>,
    pub body: Vec<u8>,
}

impl Frame {
    /// Header length for this frame type.
    pub fn header_len(&self) -> usize {
        if self.ftype.has_fec_ext() {
            MAX_HEADER_LEN
        } else {
            BASE_HEADER_LEN
        }
    }

    /// Build header bytes using `self.body.len()` as payload length.
    pub fn header_bytes(&self) -> Result<Vec<u8>> {
        if self.pn > MAX_PN {
            return Err(Error::Protocol("packet number exceeds 48 bits"));
        }
        if self.body.len() > u16::MAX as usize {
            return Err(Error::Protocol("frame body too large"));
        }
        if self.ftype.has_fec_ext() != self.fec.is_some() {
            return Err(Error::Malformed("FEC extension mismatch"));
        }

        let mut out = Vec::with_capacity(self.header_len());
        out.push(self.ftype as u8);
        out.push(self.flags);
        out.extend_from_slice(&self.session_id.to_be_bytes());
        let pn_bytes = self.pn.to_be_bytes();
        out.extend_from_slice(&pn_bytes[2..8]); // u48
        out.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        if let Some(ext) = self.fec {
            out.extend_from_slice(&ext.block_id.to_be_bytes());
            out.push(ext.index);
            out.push(ext.k);
            out.push(ext.r);
            out.extend_from_slice(&ext.shard_len.to_be_bytes());
        }
        debug_assert_eq!(out.len(), self.header_len());
        Ok(out)
    }

    /// Serialize the frame. Trailing FEC padding, if any, is not included.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let header = self.header_bytes()?;
        let mut out = Vec::with_capacity(header.len() + self.body.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    /// Parse a frame. Trailing bytes beyond `header + payload_len` are ignored
    /// (used for padded FEC shard buffers).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < BASE_HEADER_LEN {
            return Err(Error::Malformed("frame shorter than base header"));
        }
        let ftype = FrameType::from_u8(bytes[0])?;
        let flags = bytes[1];
        let session_id = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let mut pn_bytes = [0u8; 8];
        pn_bytes[2..].copy_from_slice(&bytes[6..12]);
        let pn = u64::from_be_bytes(pn_bytes);
        let payload_len = u16::from_be_bytes([bytes[12], bytes[13]]) as usize;

        let mut cursor = BASE_HEADER_LEN;
        let fec = if ftype.has_fec_ext() {
            if bytes.len() < MAX_HEADER_LEN {
                return Err(Error::Malformed("frame shorter than FEC header"));
            }
            let block_id = u32::from_be_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
            let ext = FecExt {
                block_id,
                index: bytes[18],
                k: bytes[19],
                r: bytes[20],
                shard_len: u16::from_be_bytes([bytes[21], bytes[22]]),
            };
            cursor = MAX_HEADER_LEN;
            Some(ext)
        } else {
            None
        };

        let end = cursor
            .checked_add(payload_len)
            .ok_or(Error::Malformed("frame length overflow"))?;
        if bytes.len() < end {
            return Err(Error::Malformed("frame truncated"));
        }
        let body = bytes[cursor..end].to_vec();

        Ok(Self {
            ftype,
            flags,
            session_id,
            pn,
            fec,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layout_matches_spec() {
        let frame = Frame {
            ftype: FrameType::DataDgram,
            flags: 0,
            session_id: 0x1122_3344,
            pn: 0x0102_0304_0506,
            fec: None,
            body: vec![0xaa; 20],
        };
        let bytes = frame.encode().unwrap();
        assert_eq!(bytes.len(), 14 + 20);
        assert_eq!(bytes[0], 1);
        assert_eq!(&bytes[2..6], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(&bytes[6..12], &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        assert_eq!(u16::from_be_bytes([bytes[12], bytes[13]]), 20);
        assert_eq!(Frame::decode(&bytes).unwrap(), frame);
    }

    #[test]
    fn fec_frame_layout() {
        let frame = Frame {
            ftype: FrameType::FecData,
            flags: 0,
            session_id: 7,
            pn: 9,
            fec: Some(FecExt {
                block_id: 0xdead_beef,
                index: 2,
                k: 4,
                r: 1,
                shard_len: 1142,
            }),
            body: vec![1, 2, 3],
        };
        let bytes = frame.encode().unwrap();
        assert_eq!(bytes.len(), FEC_EXT_LEN + 14 + 3);
        assert_eq!(&bytes[14..18], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(bytes[18], 2);
        assert_eq!(bytes[19], 4);
        assert_eq!(bytes[20], 1);
        assert_eq!(u16::from_be_bytes([bytes[21], bytes[22]]), 1142);
        assert_eq!(Frame::decode(&bytes).unwrap(), frame);

        // Trailing padding is ignored on decode.
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0u8; 100]);
        assert_eq!(Frame::decode(&padded).unwrap(), frame);
    }

    #[test]
    fn malformed_frames_are_rejected() {
        assert!(Frame::decode(&[0u8; 5]).is_err());
        let mut bytes = vec![0u8; 14];
        bytes[0] = 99;
        assert!(Frame::decode(&bytes).is_err());
        let mut bytes = vec![0u8; 14];
        bytes[0] = 1;
        bytes[12..14].copy_from_slice(&50u16.to_be_bytes());
        assert!(Frame::decode(&bytes).is_err());
    }
}
