use crate::crypto::{
    MlDsa44PublicKey, ALPENGLOW_PQ_POP_CONTEXT, ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN,
};
use crate::error::RegistrationError;
use crate::wire::VoteAccount;

/// VoteInstruction::RegisterMlDsa44Pubkey discriminant (21u32, little-endian 15 00 00 00).
pub const REGISTER_INSTRUCTION_DISCRIMINANT: u32 = 21;

/// VoteInstruction::UnregisterMlDsa44Pubkey discriminant (22u32, little-endian 16 00 00 00).
pub const UNREGISTER_INSTRUCTION_DISCRIMINANT: u32 = 22;

/// Byte length of RegisterMlDsa44Pubkey instruction data: discriminant (4), public key (1,312)
/// and proof of possession (2,420).
pub const REGISTER_INSTRUCTION_LEN: usize = 4 + ML_DSA_44_PK_LEN + ML_DSA_44_SIG_LEN;

/// Length of the proof of possession message: vote account address (32) || public key (1,312).
pub const POP_MESSAGE_LEN: usize = 32 + ML_DSA_44_PK_LEN;

/// Encodes the message that a proof of possession signs with context `ALPENGLOW_PQ_POP`.
pub fn encode_pop_message(
    vote_account: &VoteAccount,
    public_key: &[u8; ML_DSA_44_PK_LEN],
) -> [u8; POP_MESSAGE_LEN] {
    let mut msg = [0u8; POP_MESSAGE_LEN];
    msg[..32].copy_from_slice(vote_account);
    msg[32..].copy_from_slice(public_key);
    msg
}

fn check_instruction(data: &[u8], expected: u32, minimum: usize) -> Result<(), RegistrationError> {
    if data.len() < minimum {
        return Err(RegistrationError::InstructionTooShort {
            actual: data.len(),
            minimum,
        });
    }
    let got = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if got != expected {
        return Err(RegistrationError::InvalidInstructionDiscriminant { got, expected });
    }
    Ok(())
}

/// Checks `VoteInstruction::UnregisterMlDsa44Pubkey` data. It has no fields, and trailing
/// bytes are ignored as for other Vote instructions.
pub fn decode_unregister(data: &[u8]) -> Result<(), RegistrationError> {
    check_instruction(data, UNREGISTER_INSTRUCTION_DISCRIMINANT, 4)
}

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
    pub proof_of_possession: [u8; ML_DSA_44_SIG_LEN],
}

impl RegisterMlDsa44PubkeyIx {
    /// Encodes the instruction into its canonical 3,736-byte layout.
    pub fn encode(&self) -> [u8; REGISTER_INSTRUCTION_LEN] {
        let mut out = [0u8; REGISTER_INSTRUCTION_LEN];
        out[0..4].copy_from_slice(&REGISTER_INSTRUCTION_DISCRIMINANT.to_le_bytes());
        out[4..4 + ML_DSA_44_PK_LEN].copy_from_slice(&self.public_key);
        out[4 + ML_DSA_44_PK_LEN..].copy_from_slice(&self.proof_of_possession);
        out
    }

    /// Decodes a `RegisterMlDsa44Pubkey` instruction.
    ///
    /// Per SIMD-0772, input shorter than 3,736 bytes fails with `InstructionTooShort`,
    /// while trailing bytes are ignored to match other Vote instructions. Decoding does not
    /// check the proof, see [`Self::verify_proof`].
    pub fn decode(data: &[u8]) -> Result<Self, RegistrationError> {
        check_instruction(
            data,
            REGISTER_INSTRUCTION_DISCRIMINANT,
            REGISTER_INSTRUCTION_LEN,
        )?;
        let mut public_key = [0u8; ML_DSA_44_PK_LEN];
        public_key.copy_from_slice(&data[4..4 + ML_DSA_44_PK_LEN]);
        let mut proof_of_possession = [0u8; ML_DSA_44_SIG_LEN];
        proof_of_possession.copy_from_slice(&data[4 + ML_DSA_44_PK_LEN..REGISTER_INSTRUCTION_LEN]);
        Ok(Self {
            public_key,
            proof_of_possession,
        })
    }

    /// Checks that the holder of `public_key` signed for this vote account. SIMD-0772
    /// requires this before the registration account is created or changed.
    pub fn verify_proof(&self, vote_account: &VoteAccount) -> Result<(), RegistrationError> {
        let message = encode_pop_message(vote_account, &self.public_key);
        let key = MlDsa44PublicKey::from_bytes(self.public_key)?;
        if key.verify_raw(
            &message,
            &self.proof_of_possession,
            ALPENGLOW_PQ_POP_CONTEXT,
        ) {
            Ok(())
        } else {
            Err(RegistrationError::InvalidProofOfPossession)
        }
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
