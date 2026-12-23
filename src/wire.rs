use crate::crypto::ML_DSA_44_SIG_LEN;
use crate::error::WireError;

/// 32-byte Solana block ID (double Merkle root of the block).
pub type BlockId = [u8; 32];

/// 32-byte Solana vote account address.
pub type VoteAccount = [u8; 32];

/// 32-byte validator identity, the key that authenticates a QUIC peer.
pub type Identity = [u8; 32];

/// SIMD-0772 consensus envelope version (MUST equal 2).
pub const CONSENSUS_ENVELOPE_VERSION: u8 = 2;

/// Number of chunks per ML-DSA-44 post-quantum finalization vote.
pub const NUM_SIGNATURE_CHUNKS: usize = 3;

/// Packed header size in bytes (1 + 1 + 2 + 8 + 32 = 44 bytes, no padding).
pub const VOTE_CHUNK_HEADER_LEN: usize = 44;

/// Signature payload size in chunk 0: bytes [0, 1080).
pub const CHUNK_0_SIG_LEN: usize = 1_080;

/// Signature payload size in chunk 1: bytes [1080, 2160).
pub const CHUNK_1_SIG_LEN: usize = 1_080;

/// Signature payload size in chunk 2: bytes [2160, 2420).
pub const CHUNK_2_SIG_LEN: usize = 260;

/// Exact QUIC datagram size for chunk 0 (44 + 1,080 = 1,124 bytes).
pub const CHUNK_0_DATAGRAM_LEN: usize = VOTE_CHUNK_HEADER_LEN + CHUNK_0_SIG_LEN;

/// Exact QUIC datagram size for chunk 1 (44 + 1,080 = 1,124 bytes).
pub const CHUNK_1_DATAGRAM_LEN: usize = VOTE_CHUNK_HEADER_LEN + CHUNK_1_SIG_LEN;

/// Exact QUIC datagram size for chunk 2 (44 + 260 = 304 bytes).
pub const CHUNK_2_DATAGRAM_LEN: usize = VOTE_CHUNK_HEADER_LEN + CHUNK_2_SIG_LEN;

/// SIMD-0772 signed message `M` length: slot (8 B LE) || block_id (32 B) = 40 bytes.
pub const SIGNING_MESSAGE_LEN: usize = 40;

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

/// Encodes the SIMD-0772 signing message `M = slot_le || block_id` (40 bytes).
pub fn encode_signing_message(slot: u64, block_id: &BlockId) -> [u8; SIGNING_MESSAGE_LEN] {
    let mut msg = [0u8; SIGNING_MESSAGE_LEN];
    msg[0..8].copy_from_slice(&slot.to_le_bytes());
    msg[8..40].copy_from_slice(block_id);
    msg
}

/// A single decoded SIMD-0772 QUIC datagram chunk.
///
/// The chunk does not name its voter. The receiver finds the vote account from the QUIC
/// peer's identity, see [`crate::reassembly::PeerMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqfVoteChunk {
    pub version: u8,
    pub chunk_index: u8,
    pub shred_version: u16,
    pub slot: u64,
    pub block_id: BlockId,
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
        let signature_chunk = datagram[VOTE_CHUNK_HEADER_LEN..].to_vec();

        Ok(Self {
            version,
            chunk_index,
            shred_version,
            slot,
            block_id,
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
    /// Splits this vote into its three exact SIMD-0772 QUIC datagrams (1,124 B, 1,124 B, 304 B).
    /// The vote account is not in them: the receiver takes it from the sender's identity.
    pub fn to_datagrams(&self, shred_version: u16) -> [Vec<u8>; NUM_SIGNATURE_CHUNKS] {
        let c0 = PqfVoteChunk {
            version: CONSENSUS_ENVELOPE_VERSION,
            chunk_index: 0,
            shred_version,
            slot: self.slot,
            block_id: self.block_id,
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
            signature_chunk: self.signature[CHUNK_0_SIG_LEN + CHUNK_1_SIG_LEN..ML_DSA_44_SIG_LEN]
                .to_vec(),
        }
        .encode()
        .expect("chunk 2 encoding with valid signature slice cannot fail");

        [c0, c1, c2]
    }
}
