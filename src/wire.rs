use crate::crypto::ML_DSA_44_SIG_LEN;
use crate::error::WireError;

/// 32-byte Solana block ID (double Merkle root of the block).
pub type BlockId = [u8; 32];

/// 32-byte Solana vote account address.
pub type VoteAccount = [u8; 32];

/// SIMD-0772 consensus envelope version (MUST equal 2).
pub const CONSENSUS_ENVELOPE_VERSION: u8 = 2;

/// Number of chunks per ML-DSA-44 post-quantum finalization vote.
pub const NUM_SIGNATURE_CHUNKS: usize = 3;

/// Packed header size in bytes (1 + 1 + 2 + 8 + 32 + 32 = 76 bytes, no padding).
pub const VOTE_CHUNK_HEADER_LEN: usize = 76;

/// Signature payload size in chunk 0: bytes [0, 1080).
pub const CHUNK_0_SIG_LEN: usize = 1_080;

/// Signature payload size in chunk 1: bytes [1080, 2160).
pub const CHUNK_1_SIG_LEN: usize = 1_080;

/// Signature payload size in chunk 2: bytes [2160, 2420).
pub const CHUNK_2_SIG_LEN: usize = 260;

/// Exact QUIC datagram size for chunk 0 (76 + 1,080 = 1,156 bytes).
pub const CHUNK_0_DATAGRAM_LEN: usize = VOTE_CHUNK_HEADER_LEN + CHUNK_0_SIG_LEN;

/// Exact QUIC datagram size for chunk 1 (76 + 1,080 = 1,156 bytes).
pub const CHUNK_1_DATAGRAM_LEN: usize = VOTE_CHUNK_HEADER_LEN + CHUNK_1_SIG_LEN;

/// Exact QUIC datagram size for chunk 2 (76 + 260 = 336 bytes).
pub const CHUNK_2_DATAGRAM_LEN: usize = VOTE_CHUNK_HEADER_LEN + CHUNK_2_SIG_LEN;

/// SIMD-0772 signed message `M` length: slot (8 B LE) || block_id (32 B) = 40 bytes.
pub const SIGNING_MESSAGE_LEN: usize = 40;

/// Hardened signed message `M'` length: slot (8 B LE) || block_id (32 B) || vote_account (32 B) = 72 bytes.
pub const STRICT_SIGNING_MESSAGE_LEN: usize = 72;

/// Returns the expected signature slice byte range [start, end) for a valid `chunk_index`.
pub const fn chunk_sig_range(chunk_index: u8) -> Option<(usize, usize)> {
    match chunk_index {
        0 => Some((0, CHUNK_0_SIG_LEN)),
        1 => Some((CHUNK_0_SIG_LEN, CHUNK_0_SIG_LEN + CHUNK_1_SIG_LEN)),
        2 => Some((CHUNK_0_SIG_LEN + CHUNK_1_SIG_LEN, ML_DSA_44_SIG_LEN)),
        _ => None,
    }
}

/// Returns the exact expected QUIC datagram length for `chunk_index`.
pub const fn expected_datagram_len(chunk_index: u8) -> Option<usize> {
    match chunk_index {
        0 => Some(CHUNK_0_DATAGRAM_LEN),
        1 => Some(CHUNK_1_DATAGRAM_LEN),
        2 => Some(CHUNK_2_DATAGRAM_LEN),
        _ => None,
    }
}

/// Encodes the exact SIMD-0772 commit 2d40958 signing message `M = slot_le || block_id` (40 bytes).
pub fn encode_signing_message(slot: u64, block_id: &BlockId) -> [u8; SIGNING_MESSAGE_LEN] {
    let mut msg = [0u8; SIGNING_MESSAGE_LEN];
    msg[0..8].copy_from_slice(&slot.to_le_bytes());
    msg[8..40].copy_from_slice(block_id);
    msg
}

/// Encodes the hardened signing message `M' = slot_le || block_id || vote_account` (72 bytes).
pub fn encode_strict_signing_message(
    slot: u64,
    block_id: &BlockId,
    vote_account: &VoteAccount,
) -> [u8; STRICT_SIGNING_MESSAGE_LEN] {
    let mut msg = [0u8; STRICT_SIGNING_MESSAGE_LEN];
    msg[0..8].copy_from_slice(&slot.to_le_bytes());
    msg[8..40].copy_from_slice(block_id);
    msg[40..72].copy_from_slice(vote_account);
    msg
}

/// A single decoded SIMD-0772 QUIC datagram chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqfVoteChunk {
    pub version: u8,
    pub chunk_index: u8,
    pub shred_version: u16,
    pub slot: u64,
    pub block_id: BlockId,
    pub vote_account: VoteAccount,
    pub signature_chunk: Vec<u8>,
}

impl PqfVoteChunk {
    /// Encodes this chunk into its packed QUIC datagram bytes (no padding).
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.version != CONSENSUS_ENVELOPE_VERSION {
            return Err(WireError::UnsupportedVersion(self.version));
        }
        let expected_len = expected_datagram_len(self.chunk_index)
            .ok_or(WireError::InvalidChunkIndex(self.chunk_index))?;
        let actual_len = VOTE_CHUNK_HEADER_LEN + self.signature_chunk.len();
        if actual_len != expected_len {
            return Err(WireError::InvalidDatagramLength {
                chunk_index: self.chunk_index,
                actual: actual_len,
                expected: expected_len,
            });
        }
        let mut out = Vec::with_capacity(expected_len);
        out.push(self.version);
        out.push(self.chunk_index);
        out.extend_from_slice(&self.shred_version.to_le_bytes());
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.block_id);
        out.extend_from_slice(&self.vote_account);
        out.extend_from_slice(&self.signature_chunk);
        Ok(out)
    }

    /// Decodes a packed QUIC datagram chunk and enforces exact version, chunk length,
    /// and local `shred_version` matching per SIMD-0772.
    pub fn decode(datagram: &[u8], expected_shred_version: u16) -> Result<Self, WireError> {
        if datagram.len() < VOTE_CHUNK_HEADER_LEN {
            return Err(WireError::HeaderTooShort {
                actual: datagram.len(),
                expected: VOTE_CHUNK_HEADER_LEN,
            });
        }
        let version = datagram[0];
        if version != CONSENSUS_ENVELOPE_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let chunk_index = datagram[1];
        let expected_len =
            expected_datagram_len(chunk_index).ok_or(WireError::InvalidChunkIndex(chunk_index))?;
        if datagram.len() != expected_len {
            return Err(WireError::InvalidDatagramLength {
                chunk_index,
                actual: datagram.len(),
                expected: expected_len,
            });
        }
        let shred_version = u16::from_le_bytes([datagram[2], datagram[3]]);
        if shred_version != expected_shred_version {
            return Err(WireError::ShredVersionMismatch {
                got: shred_version,
                expected: expected_shred_version,
            });
        }
        let slot = u64::from_le_bytes([
            datagram[4],
            datagram[5],
            datagram[6],
            datagram[7],
            datagram[8],
            datagram[9],
            datagram[10],
            datagram[11],
        ]);
        let mut block_id = [0u8; 32];
        block_id.copy_from_slice(&datagram[12..44]);
        let mut vote_account = [0u8; 32];
        vote_account.copy_from_slice(&datagram[44..76]);
        let signature_chunk = datagram[76..].to_vec();

        Ok(Self {
            version,
            chunk_index,
            shred_version,
            slot,
            block_id,
            vote_account,
            signature_chunk,
        })
    }
}

/// A complete, reassembled post-quantum finalization vote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqfVote {
    pub slot: u64,
    pub block_id: BlockId,
    pub vote_account: VoteAccount,
    pub signature: [u8; ML_DSA_44_SIG_LEN],
}

impl PqfVote {
    /// Splits this vote into its three exact SIMD-0772 QUIC datagrams (1,156 B, 1,156 B, 336 B).
    pub fn to_datagrams(&self, shred_version: u16) -> [Vec<u8>; NUM_SIGNATURE_CHUNKS] {
        let c0 = PqfVoteChunk {
            version: CONSENSUS_ENVELOPE_VERSION,
            chunk_index: 0,
            shred_version,
            slot: self.slot,
            block_id: self.block_id,
            vote_account: self.vote_account,
            signature_chunk: self.signature[0..CHUNK_0_SIG_LEN].to_vec(),
        }
        .encode()
        .expect("chunk 0 encoding with valid signature slice cannot fail");

        let c1 = PqfVoteChunk {
            version: CONSENSUS_ENVELOPE_VERSION,
            chunk_index: 1,
            shred_version,
            slot: self.slot,
            block_id: self.block_id,
            vote_account: self.vote_account,
            signature_chunk: self.signature[CHUNK_0_SIG_LEN..CHUNK_0_SIG_LEN + CHUNK_1_SIG_LEN]
                .to_vec(),
        }
        .encode()
        .expect("chunk 1 encoding with valid signature slice cannot fail");

        let c2 = PqfVoteChunk {
            version: CONSENSUS_ENVELOPE_VERSION,
            chunk_index: 2,
            shred_version,
            slot: self.slot,
            block_id: self.block_id,
            vote_account: self.vote_account,
            signature_chunk: self.signature[CHUNK_0_SIG_LEN + CHUNK_1_SIG_LEN..ML_DSA_44_SIG_LEN]
                .to_vec(),
        }
        .encode()
        .expect("chunk 2 encoding with valid signature slice cannot fail");

        [c0, c1, c2]
    }
}
