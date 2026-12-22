use core::fmt;

/// Errors returned while decoding or validating SIMD-0772 registration data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationError {
    /// Instruction data was shorter than the required 1,316 bytes.
    InstructionTooShort { actual: usize, minimum: usize },
    /// Instruction discriminant did not equal 21u32 (little-endian).
    InvalidInstructionDiscriminant(u32),
    /// Registration PDA account data length was not exactly 1,316 bytes.
    InvalidPdaLength { actual: usize, expected: usize },
    /// Registration PDA discriminant did not equal `PQF1` (0x31465150 LE).
    InvalidPdaDiscriminant([u8; 4]),
    /// The 1,312-byte ML-DSA-44 public key failed FIPS 204 decoding.
    InvalidPublicKey(&'static str),
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InstructionTooShort { actual, minimum } => {
                write!(
                    f,
                    "RegisterMlDsa44Pubkey instruction too short: got {actual} bytes, need at least {minimum}"
                )
            }
            Self::InvalidInstructionDiscriminant(d) => {
                write!(
                    f,
                    "invalid VoteInstruction discriminant: got {d}, expected 21"
                )
            }
            Self::InvalidPdaLength { actual, expected } => {
                write!(
                    f,
                    "registration PDA length mismatch: got {actual} bytes, expected {expected}"
                )
            }
            Self::InvalidPdaDiscriminant(bytes) => {
                write!(
                    f,
                    "invalid registration PDA discriminant: got {bytes:02x?}, expected PQF1 (50 51 46 31)"
                )
            }
            Self::InvalidPublicKey(msg) => {
                write!(f, "invalid ML-DSA-44 public key: {msg}")
            }
        }
    }
}

impl std::error::Error for RegistrationError {}

/// Errors returned while decoding a SIMD-0772 QUIC datagram chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Datagram was shorter than the 76-byte packed header.
    HeaderTooShort { actual: usize, expected: usize },
    /// Consensus envelope version was not 2.
    UnsupportedVersion(u8),
    /// Chunk index was not 0, 1, or 2.
    InvalidChunkIndex(u8),
    /// Datagram length did not match 76 + expected signature chunk length.
    InvalidDatagramLength {
        chunk_index: u8,
        actual: usize,
        expected: usize,
    },
    /// Datagram shred version did not match the receiver's configured shred version.
    ShredVersionMismatch { got: u16, expected: u16 },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTooShort { actual, expected } => {
                write!(
                    f,
                    "datagram shorter than packed header: got {actual} bytes, need at least {expected}"
                )
            }
            Self::UnsupportedVersion(v) => {
                write!(
                    f,
                    "unsupported consensus envelope version: got {v}, expected 2"
                )
            }
            Self::InvalidChunkIndex(idx) => {
                write!(f, "invalid chunk_index: got {idx}, expected 0, 1, or 2")
            }
            Self::InvalidDatagramLength {
                chunk_index,
                actual,
                expected,
            } => {
                write!(
                    f,
                    "invalid datagram length for chunk {chunk_index}: got {actual} bytes, expected {expected}"
                )
            }
            Self::ShredVersionMismatch { got, expected } => {
                write!(f, "shred_version mismatch: got {got}, expected {expected}")
            }
        }
    }
}

impl std::error::Error for WireError {}

/// Errors returned during 3-chunk QUIC datagram reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyError {
    /// Underlying datagram failed wire validation.
    Wire(WireError),
    /// A duplicate chunk arrived with different signature bytes than previously stored.
    ConflictingChunk { chunk_index: u8 },
    /// The bounded in-flight reassembly buffer is full.
    BufferFull { max_entries: usize },
}

impl From<WireError> for ReassemblyError {
    fn from(err: WireError) -> Self {
        Self::Wire(err)
    }
}

impl fmt::Display for ReassemblyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(e) => write!(f, "wire error: {e}"),
            Self::ConflictingChunk { chunk_index } => {
                write!(
                    f,
                    "conflicting duplicate signature bytes received for chunk {chunk_index}"
                )
            }
            Self::BufferFull { max_entries } => {
                write!(
                    f,
                    "reassembly buffer at capacity ({max_entries} in-flight votes)"
                )
            }
        }
    }
}

impl std::error::Error for ReassemblyError {}

/// Errors returned while verifying a direct post-quantum proof or updating finality state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Epoch record for E or E + 1 is not yet available to the verifier.
    MissingEpochRecord { epoch: u64 },
    /// Epoch record has zero total admitted stake (vacuous quorum guard).
    ZeroTotalStake { epoch: u64 },
    /// Epoch E stake threshold was not met (5 * stake(E, S) < 3 * total(E)).
    InsufficientCurrentEpochStake {
        epoch: u64,
        signed_stake: u128,
        total_stake: u128,
    },
    /// Epoch E + 1 stake threshold was not met (5 * stake(E + 1, S) < 3 * total(E + 1)).
    InsufficientNextEpochStake {
        epoch: u64,
        signed_stake: u128,
        total_stake: u128,
    },
    /// Attempted to verify a proof for an epoch before voting activation.
    EpochBeforeActivation { epoch: u64, activation_epoch: u64 },
    /// Proof votes did not all target the same (slot, block_id).
    InconsistentVoteTarget,
    /// Two conflicting direct proofs exist for the same slot with different block IDs.
    ConflictingSlotProof { slot: u64 },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEpochRecord { epoch } => {
                write!(f, "missing authenticated epoch record for epoch {epoch}")
            }
            Self::ZeroTotalStake { epoch } => {
                write!(f, "epoch {epoch} has zero total admitted stake")
            }
            Self::InsufficientCurrentEpochStake {
                epoch,
                signed_stake,
                total_stake,
            } => {
                write!(
                    f,
                    "insufficient stake in epoch {epoch}: {signed_stake}/{total_stake} (need >= 60%)"
                )
            }
            Self::InsufficientNextEpochStake {
                epoch,
                signed_stake,
                total_stake,
            } => {
                write!(
                    f,
                    "insufficient stake in next epoch {epoch}: {signed_stake}/{total_stake} (need >= 60%)"
                )
            }
            Self::EpochBeforeActivation {
                epoch,
                activation_epoch,
            } => {
                write!(
                    f,
                    "epoch {epoch} is before post-quantum voting activation epoch {activation_epoch}"
                )
            }
            Self::InconsistentVoteTarget => {
                write!(
                    f,
                    "direct proof votes do not share a single (slot, block_id)"
                )
            }
            Self::ConflictingSlotProof { slot } => {
                write!(
                    f,
                    "conflicting direct post-quantum proof for slot {slot} with different block_id"
                )
            }
        }
    }
}

impl std::error::Error for VerifyError {}
