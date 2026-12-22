use std::hint::black_box;
use std::time::{Duration, Instant};

use simd_0772_verifier::crypto::{MlDsa44Keypair, SigningMode};
use simd_0772_verifier::reassembly::VoteReassembler;
use simd_0772_verifier::verifier::{verify_direct_proof, AdmittedValidator, EpochRecord};
use simd_0772_verifier::wire::{BlockId, PqfVote, VoteAccount};
use simd_0772_verifier::SOLANA_SLOT_BUDGET_MS;

const BENCH_SHRED_VERSION: u16 = 50_093;

struct QuorumFixture {
    rec_e: EpochRecord,
    rec_e1: EpochRecord,
    slot: u64,
    bid: BlockId,
    votes: Vec<PqfVote>,
}

struct Stats {
    min_us: f64,
    p50_us: f64,
    p95_us: f64,
    mean_us: f64,
}

fn measure<F: FnMut()>(warmup: usize, iters: usize, mut f: F) -> Stats {
    for _ in 0..warmup {
        f();
    }
    let mut samples: Vec<Duration> = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed());
    }
    samples.sort_unstable();
    let to_us = |d: Duration| d.as_secs_f64() * 1_000_000.0;
    let sum_us: f64 = samples.iter().map(|d| to_us(*d)).sum();
    let p50_idx = samples.len() / 2;
    let p95_idx = ((samples.len() as f64) * 0.95).ceil() as usize;
    let p95_idx = p95_idx.min(samples.len()).saturating_sub(1);
    Stats {
        min_us: to_us(samples[0]),
        p50_us: to_us(samples[p50_idx]),
        p95_us: to_us(samples[p95_idx]),
        mean_us: sum_us / (samples.len() as f64),
    }
}

fn build_quorum_fixture(total_validators: usize) -> QuorumFixture {
    let quorum_signers = (total_validators * 3).div_ceil(5);
    let slot = 420_000;
    let bid = [0x42u8; 32];

    let mut admitted_e = Vec::with_capacity(total_validators);
    let mut admitted_e1 = Vec::with_capacity(total_validators);
    let mut votes = Vec::with_capacity(quorum_signers);

    for i in 0..total_validators {
        let mut seed = [0u8; 32];
        seed[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        seed[8..16].copy_from_slice(&0x0772_u64.to_le_bytes());
        let kp = MlDsa44Keypair::from_seed(seed);

        let mut va: VoteAccount = [0u8; 32];
        va[0..8].copy_from_slice(&(i as u64).to_le_bytes());

        admitted_e.push(AdmittedValidator {
            vote_account: va,
            stake: 1_000,
            public_key: kp.public.clone(),
        });
        admitted_e1.push(AdmittedValidator {
            vote_account: va,
            stake: 1_000,
            public_key: kp.public.clone(),
        });

        if i < quorum_signers {
            let mut sign_seed = seed;
            sign_seed[31] ^= 0xFF;
            let sig = kp.sign_pqf_vote(slot, &bid, &va, SigningMode::Spec2d40958, sign_seed);
            votes.push(PqfVote {
                slot,
                block_id: bid,
                vote_account: va,
                signature: sig,
            });
        }
    }

    QuorumFixture {
        rec_e: EpochRecord::new(100, admitted_e),
        rec_e1: EpochRecord::new(101, admitted_e1),
        slot,
        bid,
        votes,
    }
}

fn verify_quorum_parallel(fixture: &QuorumFixture, threads: usize) -> usize {
    let chunk_size = fixture.votes.len().div_ceil(threads);
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for chunk in fixture.votes.chunks(chunk_size) {
            handles.push(s.spawn(move || {
                let mut valid = 0usize;
                for v in chunk {
                    if let (Some(ve), Some(_ve1)) = (
                        fixture.rec_e.get(&v.vote_account),
                        fixture.rec_e1.get(&v.vote_account),
                    ) {
                        if ve.public_key.verify_pqf_vote(
                            fixture.slot,
                            &fixture.bid,
                            &v.vote_account,
                            &v.signature,
                            SigningMode::Spec2d40958,
                        ) {
                            valid += 1;
                        }
                    }
                }
                valid
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    })
}

fn main() {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    println!("SIMD-0772 Release Microbenchmark (Solana Alpenglow slot budget: {SOLANA_SLOT_BUDGET_MS} ms, 5 slots/sec)");
    println!("Available CPU threads: {threads}");
    println!("--------------------------------------------------------------------------------");

    let kp = MlDsa44Keypair::from_seed([7u8; 32]);
    let va = [1u8; 32];
    let slot = 123_456;
    let bid = [9u8; 32];
    let sig = kp.sign_pqf_vote(slot, &bid, &va, SigningMode::Spec2d40958, [8u8; 32]);
    let vote = PqfVote {
        slot,
        block_id: bid,
        vote_account: va,
        signature: sig,
    };
    let datagrams = vote.to_datagrams(BENCH_SHRED_VERSION);

    let single_sig = measure(50, 1_000, || {
        let ok = kp.public.verify_pqf_vote(
            black_box(slot),
            black_box(&bid),
            black_box(&va),
            black_box(&sig),
            SigningMode::Spec2d40958,
        );
        assert!(ok);
    });
    println!(
        "ml_dsa_44_single_verify (n=1000):         p50={:.2} us | p95={:.2} us | mean={:.2} us | min={:.2} us",
        single_sig.p50_us, single_sig.p95_us, single_sig.mean_us, single_sig.min_us
    );

    let reasm = measure(200, 10_000, || {
        let mut r = VoteReassembler::new(BENCH_SHRED_VERSION, 8);
        assert!(r
            .ingest_datagram(black_box(&datagrams[0]))
            .unwrap()
            .is_none());
        assert!(r
            .ingest_datagram(black_box(&datagrams[1]))
            .unwrap()
            .is_none());
        let out = r.ingest_datagram(black_box(&datagrams[2])).unwrap();
        black_box(out.expect("must reassemble"));
    });
    println!(
        "quic_3chunk_decode_reassemble (n=10000):  p50={:.2} us | p95={:.2} us | mean={:.2} us | min={:.2} us",
        reasm.p50_us, reasm.p95_us, reasm.mean_us, reasm.min_us
    );

    println!("--------------------------------------------------------------------------------");
    for &n in &[100usize, 400, 650] {
        let fixture = build_quorum_fixture(n);
        let quorum_sigs = fixture.votes.len();

        let st = measure(2, 15, || {
            let proof = verify_direct_proof(
                &fixture.rec_e,
                &fixture.rec_e1,
                fixture.slot,
                fixture.bid,
                &fixture.votes,
                SigningMode::Spec2d40958,
            )
            .unwrap();
            black_box(proof);
        });
        let st_p50_ms = st.p50_us / 1_000.0;
        let st_pct = (st_p50_ms / SOLANA_SLOT_BUDGET_MS as f64) * 100.0;

        let mt = measure(2, 15, || {
            let valid = verify_quorum_parallel(&fixture, threads);
            assert_eq!(valid, quorum_sigs);
            black_box(valid);
        });
        let mt_p50_ms = mt.p50_us / 1_000.0;
        let mt_pct = (mt_p50_ms / SOLANA_SLOT_BUDGET_MS as f64) * 100.0;

        println!(
            "quorum N={n:3} (60% = {quorum_sigs:3} sigs): 1T p50={st_p50_ms:6.2} ms ({st_pct:5.1}% of 200ms slot) | {threads}T p50={mt_p50_ms:6.2} ms ({mt_pct:5.1}% of 200ms slot)"
        );
    }
}
