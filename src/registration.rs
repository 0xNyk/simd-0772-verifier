use crate::crypto::{MlDsa44PublicKey, ML_DSA_44_PK_LEN};
use crate::error::RegistrationError;

/// VoteInstruction::RegisterMlDsa44Pubkey discriminant (21u32, little-endian 15 00 00 00).
pub const REGISTER_INSTRUCTION_DISCRIMINANT: u32 = 21;

/// Exact byte length of RegisterMlDsa44Pubkey instruction data (4-byte discriminant + 1,312-byte pubkey).
pub const REGISTER_INSTRUCTION_MIN_LEN: usize = 4 + ML_DSA_44_PK_LEN;

/// Registration PDA account discriminant `PQF1` (0x31465150 LE, bytes 50 51 46 31).
pub const REGISTRATION_PDA_DISCRIMINANT: [u8; 4] = *b"PQF1";

/// Little-endian u32 representation of `PQF1`.
pub const REGISTRATION_PDA_DISCRIMINANT_U32: u32 = 0x3146_5150;

/// Exact byte length of the Vote Program registration PDA account data.
pub const REGISTRATION_PDA_LEN: usize = 4 + ML_DSA_44_PK_LEN;

/// Second PDA seed used under the Vote Program ID: [vote_account_address, PDA_SEED_TAG].
pub const REGISTRATION_PDA_SEED_TAG: &[u8] = b"pq_finalization_vote_pubkey";

/// Decoded `VoteInstruction::RegisterMlDsa44Pubkey` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterMlDsa44PubkeyIx {
    pub public_key: [u8; ML_DSA_44_PK_LEN],
}

impl RegisterMlDsa44PubkeyIx {
    /// Encodes the instruction into its canonical 1,316-byte layout.
    pub fn encode(&self) -> [u8; REGISTER_INSTRUCTION_MIN_LEN] {
        let mut out = [0u8; REGISTER_INSTRUCTION_MIN_LEN];
        out[0..4].copy_from_slice(&REGISTER_INSTRUCTION_DISCRIMINANT.to_le_bytes());
        out[4..].copy_from_slice(&self.public_key);
        out
    }

    /// Decodes a `RegisterMlDsa44Pubkey` instruction.
    ///
    /// Per SIMD-0772, input shorter than 1,316 bytes fails with `InstructionTooShort`,
    /// while trailing bytes beyond 1,316 are ignored to match other Vote instructions.
    pub fn decode(data: &[u8]) -> Result<Self, RegistrationError> {
        if data.len() < REGISTER_INSTRUCTION_MIN_LEN {
            return Err(RegistrationError::InstructionTooShort {
                actual: data.len(),
                minimum: REGISTER_INSTRUCTION_MIN_LEN,
            });
        }
        let disc = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if disc != REGISTER_INSTRUCTION_DISCRIMINANT {
            return Err(RegistrationError::InvalidInstructionDiscriminant(disc));
        }
        let mut pk = [0u8; ML_DSA_44_PK_LEN];
        pk.copy_from_slice(&data[4..REGISTER_INSTRUCTION_MIN_LEN]);
        Ok(Self { public_key: pk })
    }
}

/// Decoded Vote Program registration PDA account data (`PQF1` + 1,312-byte ML-DSA-44 public key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationPdaData {
    pub public_key: [u8; ML_DSA_44_PK_LEN],
}

impl RegistrationPdaData {
    /// Encodes the registration PDA into its exact 1,316-byte layout.
    pub fn encode(&self) -> [u8; REGISTRATION_PDA_LEN] {
        let mut out = [0u8; REGISTRATION_PDA_LEN];
        out[0..4].copy_from_slice(&REGISTRATION_PDA_DISCRIMINANT_U32.to_le_bytes());
        out[4..].copy_from_slice(&self.public_key);
        out
    }

    /// Decodes and validates a registration PDA for VAT eligibility and update checks.
    ///
    /// Per SIMD-0772, the account data MUST be exactly 1,316 bytes and start with `PQF1`.
    pub fn decode(data: &[u8]) -> Result<Self, RegistrationError> {
        if data.len() != REGISTRATION_PDA_LEN {
            return Err(RegistrationError::InvalidPdaLength {
                actual: data.len(),
                expected: REGISTRATION_PDA_LEN,
            });
        }
        let disc = [data[0], data[1], data[2], data[3]];
        if disc != REGISTRATION_PDA_DISCRIMINANT {
            return Err(RegistrationError::InvalidPdaDiscriminant(disc));
        }
        let mut pk = [0u8; ML_DSA_44_PK_LEN];
        pk.copy_from_slice(&data[4..REGISTRATION_PDA_LEN]);
        // Validate that the bytes parse as a valid FIPS 204 ML-DSA-44 public key.
        let _ = MlDsa44PublicKey::from_bytes(pk)?;
        Ok(Self { public_key: pk })
    }
}

/// Computes the epoch in which a key registered or rotated during `registered_in_epoch`
/// takes effect for post-quantum finalization voting.
///
/// Per SIMD-0772: "A value set during epoch E is read at the start of epoch E + 1
/// for use in epoch E + 2."
pub const fn key_effective_epoch(registered_in_epoch: u64) -> u64 {
    registered_in_epoch.saturating_add(2)
}
