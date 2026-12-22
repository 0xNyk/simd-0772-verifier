use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

use crate::error::RegistrationError;
use crate::wire::{encode_signing_message, encode_strict_signing_message, BlockId, VoteAccount};

/// FIPS 204 ML-DSA-44 public key length in bytes.
pub const ML_DSA_44_PK_LEN: usize = 1_312;

/// FIPS 204 ML-DSA-44 signature length in bytes.
pub const ML_DSA_44_SIG_LEN: usize = 2_420;

/// SIMD-0772 domain separation context string (13 ASCII bytes).
pub const ALPENGLOW_PQF_CONTEXT: &[u8] = b"ALPENGLOW_PQF";

/// Signing mode controlling whether `vote_account` is bound into message `M`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SigningMode {
    /// Exact SIMD-0772 commit 2d40958 specification: `M = slot (u64 LE) || block_id ([u8; 32])`.
    #[default]
    Spec2d40958,
    /// Hardened mode proposed in PR #772 review (0 extra wire bytes):
    /// `M' = slot (u64 LE) || block_id ([u8; 32]) || vote_account ([u8; 32])`.
    /// Prevents cross-account signature replay when two vote accounts register the same key.
    StrictVoteAccountBinding,
}

/// Validated FIPS 204 ML-DSA-44 public key wrapper.
#[derive(Clone)]
pub struct MlDsa44PublicKey {
    raw: [u8; ML_DSA_44_PK_LEN],
    parsed: ml_dsa_44::PublicKey,
}

impl core::fmt::Debug for MlDsa44PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsa44PublicKey")
            .field("prefix", &&self.raw[0..8])
            .finish()
    }
}

impl PartialEq for MlDsa44PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for MlDsa44PublicKey {}

impl MlDsa44PublicKey {
    /// Parses a 1,312-byte FIPS 204 ML-DSA-44 public key.
    pub fn from_bytes(bytes: [u8; ML_DSA_44_PK_LEN]) -> Result<Self, RegistrationError> {
        let parsed = ml_dsa_44::PublicKey::try_from_bytes(bytes)
            .map_err(RegistrationError::InvalidPublicKey)?;
        Ok(Self { raw: bytes, parsed })
    }

    /// Returns the raw 1,312-byte FIPS 204 encoding.
    pub fn to_bytes(&self) -> [u8; ML_DSA_44_PK_LEN] {
        self.raw
    }

    /// Verifies a pure ML-DSA-44 signature over `message` with explicit domain `context`.
    pub fn verify_raw(
        &self,
        message: &[u8],
        signature: &[u8; ML_DSA_44_SIG_LEN],
        context: &[u8],
    ) -> bool {
        self.parsed.verify(message, signature, context)
    }

    /// Verifies a SIMD-0772 post-quantum finalization vote signature using `ALPENGLOW_PQF`.
    pub fn verify_pqf_vote(
        &self,
        slot: u64,
        block_id: &BlockId,
        vote_account: &VoteAccount,
        signature: &[u8; ML_DSA_44_SIG_LEN],
        mode: SigningMode,
    ) -> bool {
        match mode {
            SigningMode::Spec2d40958 => {
                let msg = encode_signing_message(slot, block_id);
                self.verify_raw(&msg, signature, ALPENGLOW_PQF_CONTEXT)
            }
            SigningMode::StrictVoteAccountBinding => {
                let msg = encode_strict_signing_message(slot, block_id, vote_account);
                self.verify_raw(&msg, signature, ALPENGLOW_PQF_CONTEXT)
            }
        }
    }
}

/// Deterministic ML-DSA-44 keypair helper for conformance testing and benchmarking.
#[derive(Clone)]
pub struct MlDsa44Keypair {
    pub public: MlDsa44PublicKey,
    secret: ml_dsa_44::PrivateKey,
}

impl MlDsa44Keypair {
    /// Generates an ML-DSA-44 keypair deterministically from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
        let raw = pk.clone().into_bytes();
        Self {
            public: MlDsa44PublicKey { raw, parsed: pk },
            secret: sk,
        }
    }

    /// Signs a raw message with a custom domain context deterministically using `sign_seed`.
    pub fn sign_raw_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
        sign_seed: [u8; 32],
    ) -> [u8; ML_DSA_44_SIG_LEN] {
        self.secret
            .try_sign_with_seed(&sign_seed, message, context)
            .expect("FIPS 204 signing with valid context (<= 255 bytes) must succeed")
    }

    /// Signs a SIMD-0772 post-quantum finalization vote deterministically.
    pub fn sign_pqf_vote(
        &self,
        slot: u64,
        block_id: &BlockId,
        vote_account: &VoteAccount,
        mode: SigningMode,
        sign_seed: [u8; 32],
    ) -> [u8; ML_DSA_44_SIG_LEN] {
        match mode {
            SigningMode::Spec2d40958 => {
                let msg = encode_signing_message(slot, block_id);
                self.sign_raw_deterministic(&msg, ALPENGLOW_PQF_CONTEXT, sign_seed)
            }
            SigningMode::StrictVoteAccountBinding => {
                let msg = encode_strict_signing_message(slot, block_id, vote_account);
                self.sign_raw_deterministic(&msg, ALPENGLOW_PQF_CONTEXT, sign_seed)
            }
        }
    }
}
