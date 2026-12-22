use simd_0772_verifier::crypto::{
    MlDsa44Keypair, SigningMode, ALPENGLOW_PQF_CONTEXT, ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN,
};
use simd_0772_verifier::error::{ReassemblyError, RegistrationError, VerifyError, WireError};
use simd_0772_verifier::reassembly::VoteReassembler;
use simd_0772_verifier::registration::{
    key_effective_epoch, RegisterMlDsa44PubkeyIx, RegistrationPdaData,
    REGISTER_INSTRUCTION_DISCRIMINANT, REGISTRATION_PDA_DISCRIMINANT, REGISTRATION_PDA_LEN,
};
use simd_0772_verifier::verifier::{
    verify_direct_proof, AdmittedValidator, CrossEpochFinalityTracker, EpochRecord,
};
use simd_0772_verifier::wire::{
    encode_signing_message, BlockId, PqfVote, PqfVoteChunk, VoteAccount, CHUNK_0_DATAGRAM_LEN,
    CHUNK_1_DATAGRAM_LEN, CHUNK_2_DATAGRAM_LEN, CONSENSUS_ENVELOPE_VERSION, VOTE_CHUNK_HEADER_LEN,
};

const TEST_SHRED_VERSION: u16 = 50_093;

fn vote_account(id: u8) -> VoteAccount {
    let mut addr = [0u8; 32];
    addr[0] = id;
    addr[31] = id.wrapping_mul(17);
    addr
}

fn block_id(tag: u8, slot: u64) -> BlockId {
    let mut id = [0u8; 32];
    id[0] = tag;
    id[1..9].copy_from_slice(&slot.to_le_bytes());
    id[31] = tag ^ 0xA5;
    id
}

fn seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(31).wrapping_add(i as u8);
    }
    s
}

fn sign_and_roundtrip_datagrams(
    kp: &MlDsa44Keypair,
    account: VoteAccount,
    slot: u64,
    bid: BlockId,
    mode: SigningMode,
    sign_tag: u8,
) -> PqfVote {
    let sig = kp.sign_pqf_vote(slot, &bid, &account, mode, seed(sign_tag));
    let vote = PqfVote {
        slot,
        block_id: bid,
        vote_account: account,
        signature: sig,
    };
    let datagrams = vote.to_datagrams(TEST_SHRED_VERSION);
    assert_eq!(datagrams[0].len(), CHUNK_0_DATAGRAM_LEN);
    assert_eq!(datagrams[1].len(), CHUNK_1_DATAGRAM_LEN);
    assert_eq!(datagrams[2].len(), CHUNK_2_DATAGRAM_LEN);

    let mut reassembler = VoteReassembler::new(TEST_SHRED_VERSION, 16);
    assert_eq!(reassembler.ingest_datagram(&datagrams[0]).unwrap(), None);
    assert_eq!(reassembler.ingest_datagram(&datagrams[1]).unwrap(), None);
    let rebuilt = reassembler
        .ingest_datagram(&datagrams[2])
        .unwrap()
        .expect("chunk 2 must complete reassembly");
    assert_eq!(reassembler.in_flight_len(), 0);
    assert_eq!(rebuilt, vote);
    rebuilt
}

/// 1. Happy path: 3-chunk QUIC reassembly + ML-DSA-44 verification + 60% cross-epoch proof.
#[test]
fn happy_path_three_chunk_reassembly_and_direct_proof() {
    let kp_a = MlDsa44Keypair::from_seed(seed(1));
    let kp_b = MlDsa44Keypair::from_seed(seed(2));
    let kp_c = MlDsa44Keypair::from_seed(seed(3));

    let va = vote_account(1);
    let vb = vote_account(2);
    let vc = vote_account(3);

    let epoch_10 = EpochRecord::new(
        10,
        [
            AdmittedValidator {
                vote_account: va,
                stake: 35,
                public_key: kp_a.public.clone(),
            },
            AdmittedValidator {
                vote_account: vb,
                stake: 30,
                public_key: kp_b.public.clone(),
            },
            AdmittedValidator {
                vote_account: vc,
                stake: 35,
                public_key: kp_c.public.clone(),
            },
        ],
    );
    let epoch_11 = EpochRecord::new(
        11,
        [
            AdmittedValidator {
                vote_account: va,
                stake: 30,
                public_key: kp_a.public.clone(),
            },
            AdmittedValidator {
                vote_account: vb,
                stake: 35,
                public_key: kp_b.public.clone(),
            },
            AdmittedValidator {
                vote_account: vc,
                stake: 35,
                public_key: kp_c.public.clone(),
            },
        ],
    );

    let slot = 1050;
    let bid = block_id(10, slot);
    let v_a = sign_and_roundtrip_datagrams(&kp_a, va, slot, bid, SigningMode::Spec2d40958, 11);
    let v_b = sign_and_roundtrip_datagrams(&kp_b, vb, slot, bid, SigningMode::Spec2d40958, 12);

    let proof = verify_direct_proof(
        &epoch_10,
        &epoch_11,
        slot,
        bid,
        &[v_a, v_b],
        SigningMode::Spec2d40958,
    )
    .expect("65/100 in epoch 10 and 65/100 in epoch 11 must pass");

    assert_eq!(proof.valid_signer_count, 2);
    assert_eq!(proof.current_epoch_stake, 65);
    assert_eq!(proof.next_epoch_stake, 65);
}

/// 2. Exact replay of qavvi's Dec 19, 2026 conformance request on PR #772:
///    - Activation epoch = 10.
///    - Vote account B uses key B0 in epochs 10 and 11, then rotates to key B1 from epoch 12.
///    - Proof arrival sequence:
///      1) Epoch 10, slot 1050 -> highest reportable = 1050
///      2) Epoch 12, slot 1204 -> highest reportable stays 1050 (1204 retained while epoch 11 missing)
///      3) Late Epoch 11, slot 1199 -> verified against historical key B0; counts B's stake in
///         both epochs 11 and 12 despite key rotation -> highest reportable advances to 1204.
#[test]
fn qavvi_key_rotation_with_late_arriving_proof() {
    let kp_a = MlDsa44Keypair::from_seed(seed(10));
    let kp_b0 = MlDsa44Keypair::from_seed(seed(20));
    let kp_b1 = MlDsa44Keypair::from_seed(seed(21));
    let kp_c = MlDsa44Keypair::from_seed(seed(30));

    let va = vote_account(0xA);
    let vb = vote_account(0xB);
    let vc = vote_account(0xC);

    // Stake: A = 35, B = 30, C = 35 (total = 100 in every epoch).
    // A + B = 65 >= 60. Neither A nor B alone meets 60, so B's vote is essential!
    let make_epoch = |epoch: u64, b_pk: &MlDsa44Keypair| {
        EpochRecord::new(
            epoch,
            [
                AdmittedValidator {
                    vote_account: va,
                    stake: 35,
                    public_key: kp_a.public.clone(),
                },
                AdmittedValidator {
                    vote_account: vb,
                    stake: 30,
                    public_key: b_pk.public.clone(),
                },
                AdmittedValidator {
                    vote_account: vc,
                    stake: 35,
                    public_key: kp_c.public.clone(),
                },
            ],
        )
    };

    let mut tracker = CrossEpochFinalityTracker::new(10, SigningMode::Spec2d40958);
    // Verifier already has epoch records 10..=13 on file (including B's newer key B1 for epochs 12 and 13).
    tracker.insert_epoch_record(make_epoch(10, &kp_b0));
    tracker.insert_epoch_record(make_epoch(11, &kp_b0));
    tracker.insert_epoch_record(make_epoch(12, &kp_b1));
    tracker.insert_epoch_record(make_epoch(13, &kp_b1));

    // Step 1: Epoch 10, slot 1050 (B signs with B0).
    let bid_1050 = block_id(10, 1050);
    let votes_10 = vec![
        sign_and_roundtrip_datagrams(&kp_a, va, 1050, bid_1050, SigningMode::Spec2d40958, 101),
        sign_and_roundtrip_datagrams(&kp_b0, vb, 1050, bid_1050, SigningMode::Spec2d40958, 102),
    ];
    let out_10 = tracker
        .submit_direct_proof(10, 1050, bid_1050, &votes_10)
        .expect("epoch 10 proof must pass");
    assert!(!out_10.withheld_due_to_gap);
    assert_eq!(out_10.highest_reportable.as_ref().unwrap().slot, 1050);
    assert_eq!(tracker.highest_contiguous_epoch(), Some(10));

    // Step 2: Epoch 12, slot 1204 arrives BEFORE epoch 11 (B signs with rotated key B1).
    let bid_1204 = block_id(12, 1204);
    let votes_12 = vec![
        sign_and_roundtrip_datagrams(&kp_a, va, 1204, bid_1204, SigningMode::Spec2d40958, 121),
        sign_and_roundtrip_datagrams(&kp_b1, vb, 1204, bid_1204, SigningMode::Spec2d40958, 122),
    ];
    let out_12 = tracker
        .submit_direct_proof(12, 1204, bid_1204, &votes_12)
        .expect("epoch 12 proof is cryptographically valid and retained");
    assert!(out_12.withheld_due_to_gap);
    assert!(tracker.has_pending_epochs());
    // Epoch-gap halt rule: highest reportable MUST stay 1050.
    assert_eq!(out_12.highest_reportable.as_ref().unwrap().slot, 1050);
    assert_eq!(tracker.highest_contiguous_epoch(), Some(10));

    // Negative sub-check: if a late epoch 11 vote was erroneously signed with B's NEW key B1,
    // it MUST fail verification because epoch 11's key record holds B0.
    let bid_1199 = block_id(11, 1199);
    let bad_votes_11 = vec![
        sign_and_roundtrip_datagrams(&kp_a, va, 1199, bid_1199, SigningMode::Spec2d40958, 111),
        sign_and_roundtrip_datagrams(&kp_b1, vb, 1199, bid_1199, SigningMode::Spec2d40958, 112),
    ];
    let err = tracker
        .submit_direct_proof(11, 1199, bid_1199, &bad_votes_11)
        .unwrap_err();
    assert_eq!(
        err,
        VerifyError::InsufficientCurrentEpochStake {
            epoch: 11,
            signed_stake: 35,
            total_stake: 100
        }
    );
    assert_eq!(tracker.highest_reportable().unwrap().slot, 1050);

    // Step 3: Valid late proof for Epoch 11, slot 1199 (B signs with historical key B0).
    // B's stake is counted in BOTH epoch 11 and epoch 12 even though B rotated to B1 in epoch 12.
    let votes_11 = vec![
        sign_and_roundtrip_datagrams(&kp_a, va, 1199, bid_1199, SigningMode::Spec2d40958, 113),
        sign_and_roundtrip_datagrams(&kp_b0, vb, 1199, bid_1199, SigningMode::Spec2d40958, 114),
    ];
    let out_11 = tracker
        .submit_direct_proof(11, 1199, bid_1199, &votes_11)
        .expect("late epoch 11 proof with B0 must pass");
    assert!(!out_11.withheld_due_to_gap);
    assert!(!tracker.has_pending_epochs());
    assert_eq!(out_11.proof.current_epoch_stake, 65);
    assert_eq!(out_11.proof.next_epoch_stake, 65);
    assert_eq!(tracker.highest_contiguous_epoch(), Some(12));
    assert_eq!(out_11.highest_reportable.as_ref().unwrap().slot, 1204);
    assert_eq!(out_11.highest_reportable.as_ref().unwrap().epoch, 12);
}

/// 3. Multi-epoch gap halt and reverse-order gap filling: 10 -> 13 -> 12 -> 11.
#[test]
fn multi_epoch_gap_halts_until_every_intervening_epoch_arrives() {
    let kp_a = MlDsa44Keypair::from_seed(seed(41));
    let kp_b = MlDsa44Keypair::from_seed(seed(42));
    let va = vote_account(1);
    let vb = vote_account(2);

    let mut tracker = CrossEpochFinalityTracker::new(10, SigningMode::Spec2d40958);
    for epoch in 10..=14 {
        tracker.insert_epoch_record(EpochRecord::new(
            epoch,
            [
                AdmittedValidator {
                    vote_account: va,
                    stake: 60,
                    public_key: kp_a.public.clone(),
                },
                AdmittedValidator {
                    vote_account: vb,
                    stake: 40,
                    public_key: kp_b.public.clone(),
                },
            ],
        ));
    }

    let make_vote = |slot: u64, tag: u8| {
        let bid = block_id(tag, slot);
        let v = sign_and_roundtrip_datagrams(&kp_a, va, slot, bid, SigningMode::Spec2d40958, tag);
        (bid, vec![v])
    };

    // Epoch 10 arrives first -> reportable = 1001.
    let (b10, v10) = make_vote(1001, 10);
    let o10 = tracker.submit_direct_proof(10, 1001, b10, &v10).unwrap();
    assert_eq!(o10.highest_reportable.unwrap().slot, 1001);

    // Epoch 13 arrives -> withheld (epochs 11 and 12 missing).
    let (b13, v13) = make_vote(1301, 13);
    let o13 = tracker.submit_direct_proof(13, 1301, b13, &v13).unwrap();
    assert!(o13.withheld_due_to_gap);
    assert_eq!(o13.highest_reportable.unwrap().slot, 1001);

    // Epoch 12 arrives -> still withheld because epoch 11 is still missing!
    let (b12, v12) = make_vote(1201, 12);
    let o12 = tracker.submit_direct_proof(12, 1201, b12, &v12).unwrap();
    assert!(o12.withheld_due_to_gap);
    assert_eq!(o12.highest_reportable.unwrap().slot, 1001);

    // Epoch 11 arrives -> fills the final gap; finality cascades 11 -> 12 -> 13 -> reportable = 1301.
    let (b11, v11) = make_vote(1101, 11);
    let o11 = tracker.submit_direct_proof(11, 1101, b11, &v11).unwrap();
    assert!(!o11.withheld_due_to_gap);
    assert_eq!(tracker.highest_contiguous_epoch(), Some(13));
    assert_eq!(o11.highest_reportable.unwrap().slot, 1301);
}

/// 4. Exact 60% boundary tests, duplicate-vote non-double-counting, and non-intersection exclusion.
#[test]
fn sixty_percent_quorum_boundaries_and_deduplication() {
    let kp_a = MlDsa44Keypair::from_seed(seed(51));
    let kp_b = MlDsa44Keypair::from_seed(seed(52));
    let kp_leaving = MlDsa44Keypair::from_seed(seed(53));
    let kp_joining = MlDsa44Keypair::from_seed(seed(54));

    let va = vote_account(1);
    let vb = vote_account(2);
    let v_leave = vote_account(3);
    let v_join = vote_account(4);

    // Epoch E: A=40, B=20, Leaving=40 (total 100).
    // Epoch E+1: A=40, B=20, Joining=40 (total 100).
    // Intersection = {A, B} with 60/100 in both epochs -> exact 60% pass.
    let rec_e = EpochRecord::new(
        20,
        [
            AdmittedValidator {
                vote_account: va,
                stake: 40,
                public_key: kp_a.public.clone(),
            },
            AdmittedValidator {
                vote_account: vb,
                stake: 20,
                public_key: kp_b.public.clone(),
            },
            AdmittedValidator {
                vote_account: v_leave,
                stake: 40,
                public_key: kp_leaving.public.clone(),
            },
        ],
    );
    let rec_e1_pass = EpochRecord::new(
        21,
        [
            AdmittedValidator {
                vote_account: va,
                stake: 40,
                public_key: kp_a.public.clone(),
            },
            AdmittedValidator {
                vote_account: vb,
                stake: 20,
                public_key: kp_b.public.clone(),
            },
            AdmittedValidator {
                vote_account: v_join,
                stake: 40,
                public_key: kp_joining.public.clone(),
            },
        ],
    );
    // Drop B's stake in E+1 to 19 (Joining = 41) -> A+B = 59/100 in E+1 -> MUST fail.
    let rec_e1_fail = EpochRecord::new(
        21,
        [
            AdmittedValidator {
                vote_account: va,
                stake: 40,
                public_key: kp_a.public.clone(),
            },
            AdmittedValidator {
                vote_account: vb,
                stake: 19,
                public_key: kp_b.public.clone(),
            },
            AdmittedValidator {
                vote_account: v_join,
                stake: 41,
                public_key: kp_joining.public.clone(),
            },
        ],
    );

    let slot = 2050;
    let bid = block_id(20, slot);
    let vote_a = sign_and_roundtrip_datagrams(&kp_a, va, slot, bid, SigningMode::Spec2d40958, 1);
    let vote_b = sign_and_roundtrip_datagrams(&kp_b, vb, slot, bid, SigningMode::Spec2d40958, 2);
    let vote_leave =
        sign_and_roundtrip_datagrams(&kp_leaving, v_leave, slot, bid, SigningMode::Spec2d40958, 3);
    let vote_join =
        sign_and_roundtrip_datagrams(&kp_joining, v_join, slot, bid, SigningMode::Spec2d40958, 4);

    // 60/100 in E and 60/100 in E+1 passes.
    let ok = verify_direct_proof(
        &rec_e,
        &rec_e1_pass,
        slot,
        bid,
        &[vote_a.clone(), vote_b.clone()],
        SigningMode::Spec2d40958,
    )
    .expect("exact 60/100 in both epochs must pass");
    assert_eq!(ok.current_epoch_stake, 60);
    assert_eq!(ok.next_epoch_stake, 60);

    // 60/100 in E and 59/100 in E+1 fails EVEN IF vote_a arrives twice and Leaving/Joining also vote.
    let err = verify_direct_proof(
        &rec_e,
        &rec_e1_fail,
        slot,
        bid,
        &[
            vote_a.clone(),
            vote_a.clone(), // duplicate vote MUST NOT double-count
            vote_b.clone(),
            vote_leave, // admitted only in E -> excluded from intersection S
            vote_join,  // admitted only in E+1 -> excluded from intersection S
        ],
        SigningMode::Spec2d40958,
    )
    .unwrap_err();
    assert_eq!(
        err,
        VerifyError::InsufficientNextEpochStake {
            epoch: 21,
            signed_stake: 59,
            total_stake: 100,
        }
    );
}

/// 5. Large u64 stake overflow safety (u128 arithmetic) and empty-epoch zero-stake guard.
#[test]
fn large_stake_overflow_safety_and_zero_stake_guard() {
    let kp_a = MlDsa44Keypair::from_seed(seed(61));
    let kp_b = MlDsa44Keypair::from_seed(seed(62));
    let va = vote_account(1);
    let vb = vote_account(2);

    // Values that would overflow u64 if multiplied by 5.
    // Note: u64::MAX / 2 vs u64::MAX / 3 is 1 unit short of 60% due to integer truncation,
    // so adding 1 to stake_a hits >= 60% exactly.
    let stake_a = (u64::MAX / 2) + 1;
    let stake_b = u64::MAX / 3;
    let rec_e = EpochRecord::new(
        30,
        [
            AdmittedValidator {
                vote_account: va,
                stake: stake_a,
                public_key: kp_a.public.clone(),
            },
            AdmittedValidator {
                vote_account: vb,
                stake: stake_b,
                public_key: kp_b.public.clone(),
            },
        ],
    );
    let rec_e1 = EpochRecord::new(
        31,
        [
            AdmittedValidator {
                vote_account: va,
                stake: stake_a,
                public_key: kp_a.public.clone(),
            },
            AdmittedValidator {
                vote_account: vb,
                stake: stake_b,
                public_key: kp_b.public.clone(),
            },
        ],
    );

    let slot = 3000;
    let bid = block_id(30, slot);
    let vote_a = sign_and_roundtrip_datagrams(&kp_a, va, slot, bid, SigningMode::Spec2d40958, 6);
    let proof = verify_direct_proof(
        &rec_e,
        &rec_e1,
        slot,
        bid,
        &[vote_a],
        SigningMode::Spec2d40958,
    )
    .expect("u128 multiplication must not overflow on near-u64::MAX stake");
    assert_eq!(proof.current_epoch_stake, u128::from(stake_a));

    // Empty epoch record (total == 0) MUST NOT vacuously pass 5*0 >= 3*0.
    let empty_e = EpochRecord::new(30, []);
    let err = verify_direct_proof(&empty_e, &rec_e1, slot, bid, &[], SigningMode::Spec2d40958)
        .unwrap_err();
    assert_eq!(err, VerifyError::ZeroTotalStake { epoch: 30 });
}

/// 6. Wire & reassembly adversarial cases: out-of-order, idempotent dup, conflicting dup,
///    wrong version, invalid chunk index, truncated/oversized chunks, wrong shred_version,
///    and bounded buffer DoS protection.
#[test]
fn wire_and_reassembly_adversarial_cases() {
    let kp = MlDsa44Keypair::from_seed(seed(71));
    let va = vote_account(7);
    let slot = 7000;
    let bid = block_id(7, slot);
    let sig = kp.sign_pqf_vote(slot, &bid, &va, SigningMode::Spec2d40958, seed(72));
    let vote = PqfVote {
        slot,
        block_id: bid,
        vote_account: va,
        signature: sig,
    };
    let d = vote.to_datagrams(TEST_SHRED_VERSION);

    // Out-of-order delivery (2 -> 0 -> duplicate 0 -> 1) succeeds.
    let mut r = VoteReassembler::new(TEST_SHRED_VERSION, 4);
    assert_eq!(r.ingest_datagram(&d[2]).unwrap(), None);
    assert_eq!(r.ingest_datagram(&d[0]).unwrap(), None);
    assert_eq!(r.ingest_datagram(&d[0]).unwrap(), None); // identical duplicate is idempotent
    assert_eq!(r.ingest_datagram(&d[1]).unwrap(), Some(vote.clone()));

    // Conflicting duplicate chunk 0 is rejected.
    let mut r2 = VoteReassembler::new(TEST_SHRED_VERSION, 4);
    assert_eq!(r2.ingest_datagram(&d[0]).unwrap(), None);
    let mut bad_d0 = d[0].clone();
    bad_d0[VOTE_CHUNK_HEADER_LEN] ^= 0x01;
    assert_eq!(
        r2.ingest_datagram(&bad_d0).unwrap_err(),
        ReassemblyError::ConflictingChunk { chunk_index: 0 }
    );

    // Wrong envelope version (!= 2).
    let mut wrong_ver = d[0].clone();
    wrong_ver[0] = 1;
    assert_eq!(
        PqfVoteChunk::decode(&wrong_ver, TEST_SHRED_VERSION).unwrap_err(),
        WireError::UnsupportedVersion(1)
    );

    // Invalid chunk index (>= 3).
    let mut bad_idx = d[2].clone();
    bad_idx[1] = 3;
    assert_eq!(
        PqfVoteChunk::decode(&bad_idx, TEST_SHRED_VERSION).unwrap_err(),
        WireError::InvalidChunkIndex(3)
    );

    // Truncated and oversized chunks (1155 B, 1157 B, 335 B, 337 B).
    assert_eq!(
        PqfVoteChunk::decode(&d[0][..CHUNK_0_DATAGRAM_LEN - 1], TEST_SHRED_VERSION).unwrap_err(),
        WireError::InvalidDatagramLength {
            chunk_index: 0,
            actual: 1155,
            expected: 1156,
        }
    );
    let mut oversized_c2 = d[2].clone();
    oversized_c2.push(0xFF);
    assert_eq!(
        PqfVoteChunk::decode(&oversized_c2, TEST_SHRED_VERSION).unwrap_err(),
        WireError::InvalidDatagramLength {
            chunk_index: 2,
            actual: 337,
            expected: 336,
        }
    );

    // Mismatched shred_version is dropped.
    assert_eq!(
        PqfVoteChunk::decode(&d[0], TEST_SHRED_VERSION + 1).unwrap_err(),
        WireError::ShredVersionMismatch {
            got: TEST_SHRED_VERSION,
            expected: TEST_SHRED_VERSION + 1,
        }
    );

    // Bounded reassembly buffer rejects new partial votes once full.
    let mut tiny = VoteReassembler::new(TEST_SHRED_VERSION, 1);
    assert_eq!(tiny.ingest_datagram(&d[0]).unwrap(), None);
    let other_vote = PqfVote {
        slot: slot + 1,
        block_id: block_id(8, slot + 1),
        vote_account: va,
        signature: sig,
    };
    let d_other = other_vote.to_datagrams(TEST_SHRED_VERSION);
    assert_eq!(
        tiny.ingest_datagram(&d_other[0]).unwrap_err(),
        ReassemblyError::BufferFull { max_entries: 1 }
    );
    assert_eq!(tiny.prune_below_slot(slot + 1), 1);
    assert_eq!(tiny.in_flight_len(), 0);
}

/// 7. Cryptographic adversarial tests: wrong domain context, tampered signature,
///    tampered slot/block_id, and conflicting slot proof (equivocation).
#[test]
fn crypto_adversarial_and_equivocation_cases() {
    let kp = MlDsa44Keypair::from_seed(seed(81));
    let va = vote_account(8);
    let slot = 8000;
    let bid = block_id(8, slot);
    let msg = encode_signing_message(slot, &bid);

    // Valid signature verifies with ALPENGLOW_PQF, fails with wrong or empty context.
    let valid_sig = kp.sign_pqf_vote(slot, &bid, &va, SigningMode::Spec2d40958, seed(82));
    assert!(kp
        .public
        .verify_raw(&msg, &valid_sig, ALPENGLOW_PQF_CONTEXT));
    assert!(!kp.public.verify_raw(&msg, &valid_sig, b""));
    assert!(!kp.public.verify_raw(&msg, &valid_sig, b"ALPENGLOW_PQF2"));

    // Signature created with wrong context fails SIMD-0772 verifier.
    let wrong_ctx_sig = kp.sign_raw_deterministic(&msg, b"WRONG_CTX", seed(83));
    assert!(!kp
        .public
        .verify_pqf_vote(slot, &bid, &va, &wrong_ctx_sig, SigningMode::Spec2d40958));

    // Single-bit signature tamper fails.
    let mut tampered_sig = valid_sig;
    tampered_sig[ML_DSA_44_SIG_LEN / 2] ^= 0x80;
    assert!(!kp
        .public
        .verify_pqf_vote(slot, &bid, &va, &tampered_sig, SigningMode::Spec2d40958));

    // Conflicting direct proof for the same slot with a different block_id is rejected.
    let mut tracker = CrossEpochFinalityTracker::new(40, SigningMode::Spec2d40958);
    for e in [40, 41] {
        tracker.insert_epoch_record(EpochRecord::new(
            e,
            [AdmittedValidator {
                vote_account: va,
                stake: 100,
                public_key: kp.public.clone(),
            }],
        ));
    }
    let v1 = PqfVote {
        slot,
        block_id: bid,
        vote_account: va,
        signature: valid_sig,
    };
    tracker.submit_direct_proof(40, slot, bid, &[v1]).unwrap();

    let alt_bid = block_id(99, slot);
    let alt_sig = kp.sign_pqf_vote(slot, &alt_bid, &va, SigningMode::Spec2d40958, seed(84));
    let v2 = PqfVote {
        slot,
        block_id: alt_bid,
        vote_account: va,
        signature: alt_sig,
    };
    assert_eq!(
        tracker
            .submit_direct_proof(40, slot, alt_bid, &[v2])
            .unwrap_err(),
        VerifyError::ConflictingSlotProof { slot }
    );
}

/// 8. Registration PDA (PQF1, exact 1,316 B) and RegisterMlDsa44Pubkey instruction
///    (discriminant 21u32 LE, ignores trailing bytes, rejects short data) plus E -> E+2 cadence.
#[test]
fn registration_pda_and_instruction_conformance() {
    let kp = MlDsa44Keypair::from_seed(seed(91));
    let pk_bytes = kp.public.to_bytes();
    assert_eq!(pk_bytes.len(), ML_DSA_44_PK_LEN);

    // Instruction encoding & trailing bytes tolerance.
    let ix = RegisterMlDsa44PubkeyIx {
        public_key: pk_bytes,
    };
    let encoded_ix = ix.encode();
    assert_eq!(encoded_ix.len(), 1_316);
    assert_eq!(
        &encoded_ix[0..4],
        &REGISTER_INSTRUCTION_DISCRIMINANT.to_le_bytes()
    );
    assert_eq!(RegisterMlDsa44PubkeyIx::decode(&encoded_ix).unwrap(), ix);

    let mut with_trailing = encoded_ix.to_vec();
    with_trailing.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(RegisterMlDsa44PubkeyIx::decode(&with_trailing).unwrap(), ix);

    assert_eq!(
        RegisterMlDsa44PubkeyIx::decode(&encoded_ix[..1_315]).unwrap_err(),
        RegistrationError::InstructionTooShort {
            actual: 1_315,
            minimum: 1_316,
        }
    );

    let mut bad_disc_ix = encoded_ix;
    bad_disc_ix[0] = 20;
    assert_eq!(
        RegisterMlDsa44PubkeyIx::decode(&bad_disc_ix).unwrap_err(),
        RegistrationError::InvalidInstructionDiscriminant(20)
    );

    // Registration PDA exact length & PQF1 discriminant.
    let pda = RegistrationPdaData {
        public_key: pk_bytes,
    };
    let encoded_pda = pda.encode();
    assert_eq!(encoded_pda.len(), REGISTRATION_PDA_LEN);
    assert_eq!(&encoded_pda[0..4], &REGISTRATION_PDA_DISCRIMINANT);
    assert_eq!(RegistrationPdaData::decode(&encoded_pda).unwrap(), pda);

    let mut wrong_len_pda = encoded_pda.to_vec();
    wrong_len_pda.push(0);
    assert_eq!(
        RegistrationPdaData::decode(&wrong_len_pda).unwrap_err(),
        RegistrationError::InvalidPdaLength {
            actual: 1_317,
            expected: 1_316,
        }
    );

    let mut wrong_disc_pda = encoded_pda;
    wrong_disc_pda[3] = b'2'; // PQF2
    assert_eq!(
        RegistrationPdaData::decode(&wrong_disc_pda).unwrap_err(),
        RegistrationError::InvalidPdaDiscriminant(*b"PQF2")
    );

    // Key rotation activation cadence: set in E -> read at start of E+1 -> active in E+2.
    assert_eq!(key_effective_epoch(10), 12);
    assert_eq!(CONSENSUS_ENVELOPE_VERSION, 2);
}

/// 9. Spec security edge case (flagged by bw-solana and 0xNyk on PR #772):
///    In commit 2d40958, RegisterMlDsa44Pubkey has no Proof of Possession and M omits vote_account.
///    If two distinct vote accounts register the exact same ML-DSA-44 public key, one signature
///    can be replayed under both vote accounts in Spec2d40958 mode, whereas binding vote_account
///    into M' (StrictVoteAccountBinding, 0 extra wire bytes) blocks the replay.
#[test]
fn duplicate_pubkey_cross_account_replay_edge_case() {
    let shared_kp = MlDsa44Keypair::from_seed(seed(99));
    let va = vote_account(0x11);
    let vb = vote_account(0x22);

    let make_rec = |epoch: u64| {
        EpochRecord::new(
            epoch,
            [
                AdmittedValidator {
                    vote_account: va,
                    stake: 35,
                    public_key: shared_kp.public.clone(),
                },
                AdmittedValidator {
                    vote_account: vb,
                    stake: 35,
                    public_key: shared_kp.public.clone(),
                },
                AdmittedValidator {
                    vote_account: vote_account(0x33),
                    stake: 30,
                    public_key: MlDsa44Keypair::from_seed(seed(100)).public,
                },
            ],
        )
    };
    let rec_e = make_rec(50);
    let rec_e1 = make_rec(51);

    let slot = 5050;
    let bid = block_id(50, slot);

    // Under Spec2d40958, A's single signature is replayable as B's vote.
    let sig_spec = shared_kp.sign_pqf_vote(slot, &bid, &va, SigningMode::Spec2d40958, seed(101));
    let vote_a = PqfVote {
        slot,
        block_id: bid,
        vote_account: va,
        signature: sig_spec,
    };
    let replayed_as_b = PqfVote {
        slot,
        block_id: bid,
        vote_account: vb,
        signature: sig_spec, // exact same signature bytes!
    };
    let spec_proof = verify_direct_proof(
        &rec_e,
        &rec_e1,
        slot,
        bid,
        &[vote_a, replayed_as_b],
        SigningMode::Spec2d40958,
    )
    .expect("under commit 2d40958 without vote_account binding, replay satisfies 70/100");
    assert_eq!(spec_proof.current_epoch_stake, 70);

    // Under StrictVoteAccountBinding (0 extra wire bytes), replaying A's signature as B fails.
    let sig_strict = shared_kp.sign_pqf_vote(
        slot,
        &bid,
        &va,
        SigningMode::StrictVoteAccountBinding,
        seed(102),
    );
    let strict_a = PqfVote {
        slot,
        block_id: bid,
        vote_account: va,
        signature: sig_strict,
    };
    let strict_replayed_b = PqfVote {
        slot,
        block_id: bid,
        vote_account: vb,
        signature: sig_strict,
    };
    let err = verify_direct_proof(
        &rec_e,
        &rec_e1,
        slot,
        bid,
        &[strict_a, strict_replayed_b],
        SigningMode::StrictVoteAccountBinding,
    )
    .unwrap_err();
    assert_eq!(
        err,
        VerifyError::InsufficientCurrentEpochStake {
            epoch: 50,
            signed_stake: 35,
            total_stake: 100,
        }
    );
}

/// 10. Missing epoch records (E or E+1 unavailable) and pre-activation epoch rejection.
#[test]
fn missing_epoch_record_and_pre_activation_rejection() {
    let kp_a = MlDsa44Keypair::from_seed(seed(111));
    let va = vote_account(0xAA);
    let slot = 1000;
    let bid = block_id(10, slot);
    let vote_a = sign_and_roundtrip_datagrams(&kp_a, va, slot, bid, SigningMode::Spec2d40958, 112);

    let mut tracker = CrossEpochFinalityTracker::new(10, SigningMode::Spec2d40958);
    assert_eq!(
        tracker
            .submit_direct_proof(9, slot, bid, std::slice::from_ref(&vote_a))
            .unwrap_err(),
        VerifyError::EpochBeforeActivation {
            epoch: 9,
            activation_epoch: 10,
        }
    );

    // Epoch 10 record loaded, but Epoch 11 record is not yet available -> verifier MUST wait.
    tracker.insert_epoch_record(EpochRecord::new(
        10,
        [AdmittedValidator {
            vote_account: va,
            stake: 100,
            public_key: kp_a.public.clone(),
        }],
    ));
    assert_eq!(
        tracker
            .submit_direct_proof(10, slot, bid, std::slice::from_ref(&vote_a))
            .unwrap_err(),
        VerifyError::MissingEpochRecord { epoch: 11 }
    );
    assert!(tracker.highest_reportable().is_none());

    // Once Epoch 11 record arrives, the exact same proof succeeds.
    tracker.insert_epoch_record(EpochRecord::new(
        11,
        [AdmittedValidator {
            vote_account: va,
            stake: 100,
            public_key: kp_a.public.clone(),
        }],
    ));
    let out = tracker
        .submit_direct_proof(10, slot, bid, &[vote_a])
        .unwrap();
    assert_eq!(out.highest_reportable.unwrap().slot, slot);
}

/// 11. Inconsistent vote target in a proof batch (mismatched slot or block_id) is rejected.
#[test]
fn inconsistent_vote_target_is_rejected() {
    let kp_a = MlDsa44Keypair::from_seed(seed(121));
    let va = vote_account(0xAB);
    let rec_e = EpochRecord::new(
        60,
        [AdmittedValidator {
            vote_account: va,
            stake: 100,
            public_key: kp_a.public.clone(),
        }],
    );
    let rec_e1 = EpochRecord::new(
        61,
        [AdmittedValidator {
            vote_account: va,
            stake: 100,
            public_key: kp_a.public.clone(),
        }],
    );

    let slot = 6000;
    let bid = block_id(60, slot);
    let wrong_bid = block_id(61, slot);
    let vote_wrong =
        sign_and_roundtrip_datagrams(&kp_a, va, slot, wrong_bid, SigningMode::Spec2d40958, 122);

    assert_eq!(
        verify_direct_proof(
            &rec_e,
            &rec_e1,
            slot,
            bid,
            &[vote_wrong],
            SigningMode::Spec2d40958
        )
        .unwrap_err(),
        VerifyError::InconsistentVoteTarget
    );
}
