#![forbid(unsafe_code)]

//! Standalone, spec-faithful Rust reference verifier and conformance suite for
//! Solana SIMD-0772 (Post-Quantum Consensus Safety for Alpenglow, commit `2d40958`).
//!
//! # Implemented components
//! - `registration`: `RegisterMlDsa44Pubkey` instruction (discriminant `21u32`) and
//!   `PQF1` registration PDA (1,316 bytes) encoding/decoding plus epoch `E -> E + 2` cadence.
//! - `wire`: 76-byte packed QUIC datagram header (envelope `version = 2`) and exact
//!   3-chunk signature framing (1,156 B + 1,156 B + 336 B).
//! - `reassembly`: bounded 3-chunk reassembler keyed by `(slot, block_id, vote_account)`.
//! - `crypto`: pure NIST FIPS 204 ML-DSA-44 verification with context `ALPENGLOW_PQF`.
//! - `verifier`: 60% cross-epoch stake intersection verifier (`E` and `E + 1`) and
//!   stateful cross-epoch finality tracker implementing the epoch-gap halt rule and
//!   late-proof verification across ML-DSA-44 key rotations.

pub mod crypto;
pub mod error;
pub mod reassembly;
pub mod registration;
pub mod verifier;
pub mod wire;

/// Solana Alpenglow slot budget in milliseconds (5 slots/sec).
pub const SOLANA_SLOT_BUDGET_MS: u64 = 200;
