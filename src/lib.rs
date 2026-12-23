#![forbid(unsafe_code)]

//! Standalone Rust verifier and conformance suite for
//! Solana SIMD-0772 (Post-Quantum Consensus Safety for Alpenglow, as merged
//! on December 23, 2026 in commit `22a89cbd`).
//!
//! # Implemented components
//! - `registration`: `RegisterMlDsa44Pubkey` with its proof of possession, `UnregisterMlDsa44Pubkey` and
//!   `PQF1` registration PDA (1,316 bytes) encoding/decoding plus epoch `E -> E + 2` cadence.
//! - `wire`: 44-byte packed QUIC datagram header (envelope `version = 2`) and exact
//!   3-chunk signature framing (1,124 B + 1,124 B + 304 B).
//! - `reassembly`: bounded 3-chunk reassembler that finds the voter from the QUIC peer's identity.
//! - `crypto`: pure NIST FIPS 204 ML-DSA-44 verification with context `ALPENGLOW_PQF`.
//! - `verifier`: the unique key rule for admission, the 60% cross-epoch stake intersection verifier (`E` and `E + 1`) and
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
