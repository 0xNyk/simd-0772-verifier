# simd-0772-verifier

Standalone Rust verifier and conformance tests for Solana **SIMD-0772: Post-Quantum Consensus Safety**, the ML-DSA-44 finality votes for Alpenglow. It follows the version [merged on December 23, 2026](https://github.com/solana-foundation/solana-improvement-documents/blob/22a89cbdb526db9f08ec05e5cc3f813ade5e5568/proposals/0772-post-quantum-consensus-safety.md).

Version 0.1.0 (commit `008d6ffe`) followed the earlier draft `2d40958c`. Its vote format is different: that draft had a 76-byte header with the vote account in it, so the two versions can't read each other's votes.

I built this crate with zero `unsafe` code (`#![forbid(unsafe_code)]`) and a single runtime dependency (`fips204 = "0.4.6"` for pure NIST FIPS 204 ML-DSA-44).

## What This Verifier Checks

- **Registration (`src/registration.rs`):**
  - `RegisterMlDsa44Pubkey`: discriminant `21u32`, 1,312-byte public key and 2,420-byte proof of possession, 3,736 bytes in total. Short input is rejected and trailing bytes are ignored.
  - The proof of possession: ML-DSA-44 over `vote_account || public_key` with context `ALPENGLOW_PQ_POP`.
  - `UnregisterMlDsa44Pubkey`: discriminant `22u32` with no fields.
  - The `PQF1` registration account: exactly 1,316 bytes.
  - A key registered in epoch `E` is used from epoch `E + 2`.
- **Vote datagrams (`src/wire.rs`, `src/reassembly.rs`):**
  - 44-byte packed header: `version = 2`, `chunk_index`, `shred_version`, `slot`, `block_id`.
  - Three chunks of 1,124, 1,124 and 304 bytes, 2,552 bytes per vote.
  - The voter is not in the datagram. `PeerMap` finds the vote account from the QUIC peer's identity in the epoch of the vote's slot, and chunks from unknown peers are dropped.
  - Chunks from different voters are never combined. Each voter has its own limit on incomplete votes. At the limit, a vote for a later slot replaces that voter's oldest incomplete one. The proposal asks for bounds but does not set one, so the caller chooses it.
- **Signatures (`src/crypto.rs`):** pure ML-DSA-44 with context `ALPENGLOW_PQF` over the 40-byte message `slot || block_id`.
- **Unique keys (`exclude_shared_keys` in `src/verifier.rs`):** if two or more eligible accounts register the same key, all of them are excluded.
- **Dual-epoch 60% quorum & `CrossEpochFinalityTracker` (`src/verifier.rs`):**
  - Exact `u128` integer quorum checks: `5 * stake(E, S) >= 3 * total(E)` and `5 * stake(E + 1, S) >= 3 * total(E + 1)` over distinct vote accounts admitted in both `E` and `E + 1`.
  - A proof counts only for the epoch its slot belongs to. Votes sign the slot but not the epoch, so each `EpochRecord` carries its slot range.
  - Preserves immutable per-epoch historical key maps so late-arriving proofs verify against the key active in that older epoch even after key rotation.
  - Enforces the epoch-gap halt rule: retains valid proofs for later epochs while withholding reportable finality until every missing intervening epoch produces a direct proof.

## What it leaves out

It doesn't run the Vote Program's account and signer checks, derive the registration account's address, open QUIC connections or decide when a validator may vote. No validator uses it.

## Interop with qavvi's fixtures

The fixtures were made for the earlier draft. The tests remove the vote account from each datagram and pass it as the peer's identity instead. The signed message didn't change, so the keys, signatures and expected results are the originals. They check signatures and stake counting against qavvi's results, but not the new 44-byte header, which only this crate's own tests cover.

`tests/qavvi_interop.rs` replays all 7 JSON fixture cases (10 steps, 30 datagrams, 9 ML-DSA-44 verifications) from [`qavvi/qavvi-agent-kit`](https://github.com/qavvi/qavvi-agent-kit) at commit `f90872956d7c8968acb36af8ce23d6f4069e48a4` (MIT licensed, vendored under `tests/fixtures/qavvi/`). Every step matches the expected results that come with the fixtures. The tests here run only `fips204` 0.4.6. Qavvi's own tool checks these votes with Noble and OpenSSL:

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

# Run only the qavvi interop suite
cargo test --release --test qavvi_interop

# Point the interop suite at a custom local fixture directory
QAVVI_FIXTURES_DIR=/path/to/fixtures cargo test --release --test qavvi_interop
```

## Compared with Anza's code

On December 23, 2026 the registration instruction, the unregister instruction and the proof of possession message were byte for byte the same as those from `solana-vote-interface` at [`939e8246`](https://github.com/anza-xyz/solana-sdk/commit/939e8246440cd3ea9544f4df40f06d1f6dfa9ea9). The `ml-dsa` 0.1.3 library accepted this crate's proof of possession.

## Links

- SIMD-0772 pull request: https://github.com/solana-foundation/solana-improvement-documents/pull/772
- My broader Solana PQ consensus benchmarks & Aerie proofs: https://github.com/0xNyk/solana-pq-consensus-bench
- Upstream `qavvi` fixture source (MIT): https://github.com/qavvi/qavvi-agent-kit

## License

MIT (see `LICENSE`). Vendored JSON test vectors under `tests/fixtures/qavvi/` are Copyright (c) 2026 Qavvi contributors under the MIT License (see `tests/fixtures/qavvi/LICENSE`).
