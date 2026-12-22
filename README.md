# simd-0772-verifier

Standalone, spec-faithful Rust reference verifier, conformance test suite, and 3-way interop harness for Solana **SIMD-0772: Post-Quantum Consensus Safety** (Alpenglow ML-DSA-44 finality overlay, commit `2d40958c` / `2d40958ce17c733d52a230d374ba1961734c3844`).

I built this crate with zero `unsafe` code (`#![forbid(unsafe_code)]`) and a single runtime dependency (`fips204 = "0.4.6"` for pure NIST FIPS 204 ML-DSA-44).

## What This Verifier Checks

- **Registration instruction & PDA (`src/registration.rs`):**
  - `VoteInstruction::RegisterMlDsa44Pubkey` (discriminant `21u32` LE + 1,312-byte ML-DSA-44 public key = 1,316 bytes; ignores trailing bytes, rejects short input).
  - Canonical `PQF1` Vote Program PDA (`0x31465150` LE + 1,312-byte public key = exact 1,316 bytes; rejects unknown discriminants or wrong lengths).
  - Activation cadence: a key registered in epoch `E` is read at the start of `E + 1` for use in `E + 2`.
- **76-byte wire header & 3-chunk QUIC datagram reassembly (`src/wire.rs`, `src/reassembly.rs`):**
  - 76-byte packed header (`version = 2`, `chunk_index`, `shred_version`, `slot`, `block_id`, `vote_account`).
  - Exact 3-chunk framing: chunk 0 = `1,156 B` (`[0, 1080)`), chunk 1 = `1,156 B` (`[1080, 2160)`), chunk 2 = `336 B` (`[2160, 2420)`), totaling `2,648 B` per vote.
  - Bounded in-flight reassembler keyed by `(slot, block_id, vote_account)` that drops mismatched `shred_version` or wrong lengths, handles out-of-order and idempotent duplicate chunks, rejects conflicting duplicate chunks, and caps memory usage.
- **ML-DSA-44 `fips204 v0.4.6` verification (`src/crypto.rs`):**
  - Context string `ALPENGLOW_PQF` (13 ASCII bytes) over the 40-byte message `M = slot (u64 LE) || block_id ([u8; 32])`.
  - Includes optional `SigningMode::StrictVoteAccountBinding` (`M' = slot || block_id || vote_account`, 0 extra wire bytes) to test the duplicate-pubkey replay mitigation discussed on PR #772.
- **Dual-epoch 60% quorum & `CrossEpochFinalityTracker` (`src/verifier.rs`):**
  - Exact `u128` integer quorum checks: `5 * stake(E, S) >= 3 * total(E)` and `5 * stake(E + 1, S) >= 3 * total(E + 1)` over distinct vote accounts admitted in both `E` and `E + 1`.
  - Preserves immutable per-epoch historical key maps so late-arriving proofs verify against the key active in that older epoch even after key rotation.
  - Enforces the epoch-gap halt rule: retains valid proofs for later epochs while withholding reportable finality until every missing intervening epoch produces a direct proof.

## 3-Way Interop: Noble + OpenSSL + Rust `fips204`

`tests/qavvi_interop.rs` replays all 7 JSON fixture cases (10 steps, 30 raw QUIC datagrams, 9 ML-DSA-44 verifications) from [`qavvi/qavvi-agent-kit`](https://github.com/qavvi/qavvi-agent-kit) at commit `f90872956d7c8968acb36af8ce23d6f4069e48a4` (MIT licensed, vendored under `tests/fixtures/qavvi/`). Every step matches with 0 divergences across Noble, OpenSSL, and my Rust `fips204` (`v0.4.6`) implementation:

| Case | Step (epoch / slot) | `fips204` sig | `current` | `next` | `direct` | `lastSlot` | `gap` | Match |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `rotation-at-threshold` | 1 (ep 11 / 1199) | valid (`B0`) | `[60, 100]` | `[60, 100]` | `true` | `"1199"` | `null` | yes |
| `first-tally-short` | 1 (ep 11 / 1199) | valid (`B0`) | `[59, 100]` | `[60, 100]` | `false` | `null` | `null` | yes |
| `second-tally-short-and-repeated-vote` | 1 (ep 11 / 1199) | valid (`B0`) | `[60, 100]` | `[59, 100]` | `false` | `null` | `null` | yes |
| `second-tally-short-and-repeated-vote` | 2 (ep 11 / 1199, repeat) | valid (`B0`, deduped) | `[60, 100]` | `[59, 100]` | `false` | `null` | `null` | yes |
| `larger-next-denominator` | 1 (ep 11 / 1199) | valid (`B0`) | `[60, 100]` | `[60, 101]` | `false` | `null` | `null` | yes |
| `signature-only-valid-with-next-key` | 1 (ep 11 / 1199) | invalid (`B1`) | `[0, 100]` | `[0, 100]` | `false` | `null` | `null` | yes |
| `voter-leaves` | 1 (ep 11 / 1199) | skipped (absent in ep 12) | `[0, 100]` | `[0, 100]` | `false` | `null` | `null` | yes |
| `late-proof-across-rotation` | 1 (ep 10 / 1050) | valid (`B0`) | `[60, 100]` | `[65, 100]` | `true` | `"1050"` | `null` | yes |
| `late-proof-across-rotation` | 2 (ep 12 / 1204) | valid (`B1`) | `[63, 100]` | `[62, 100]` | `true` | `"1050"` | `"11"` | yes |
| `late-proof-across-rotation` | 3 (ep 11 / 1199) | valid (`B0`) | `[65, 100]` | `[63, 100]` | `true` | `"1204"` | `null` | yes |

## Running Tests

```bash
# Run the full unit, conformance, and qavvi interop suites (debug)
cargo test

# Run in release mode (recommended for fast ML-DSA-44 verification)
cargo test --release

# Run only the qavvi 3-way interop suite
cargo test --release --test qavvi_interop

# Point the interop suite at a custom local fixture directory
QAVVI_FIXTURES_DIR=/path/to/fixtures cargo test --release --test qavvi_interop
```

## Links

- SIMD-0772 specification PR: https://github.com/solana-foundation/solana-improvement-documents/pull/772
- My broader Solana PQ consensus benchmarks & Aerie proofs: https://github.com/0xNyk/solana-pq-consensus-bench
- Upstream `qavvi` fixture source (MIT): https://github.com/qavvi/qavvi-agent-kit

## License

MIT (see `LICENSE`). Vendored JSON test vectors under `tests/fixtures/qavvi/` are Copyright (c) 2026 Qavvi contributors under the MIT License (see `tests/fixtures/qavvi/LICENSE`).
