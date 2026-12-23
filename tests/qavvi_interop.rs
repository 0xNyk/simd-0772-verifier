//! Cross-implementation interoperability tests against the 7 SIMD-0772 JSON fixtures
//! from `qavvi/qavvi-agent-kit` (commit `f90872956d7c8968acb36af8ce23d6f4069e48a4`),
//! made for the earlier SIMD-0772 draft `2d40958ce17c733d52a230d374ba1961734c3844`.
//!
//! That draft put the 32-byte vote account in each datagram, at bytes 44 to 76. The merged
//! version leaves it out. These tests remove those bytes, check that they named the expected
//! account and use it as the QUIC peer's vote account. The keys, signatures and expected
//! results are unchanged, because both versions sign the same message.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Deserialize;
use simd_0772_verifier::crypto::MlDsa44PublicKey;
use simd_0772_verifier::reassembly::{PeerMap, VoteReassembler};
use simd_0772_verifier::verifier::{AdmittedValidator, CrossEpochFinalityTracker, EpochRecord};
use simd_0772_verifier::wire::PqfVote;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputsFile {
    revision: String,
    shred_version: u16,
    context: String,
    vote_accounts: HashMap<String, String>,
    public_keys: HashMap<String, String>,
    votes: HashMap<String, VoteFixture>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VoteFixture {
    slot: String,
    block_id: String,
    datagrams: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CaseFixture {
    name: String,
    records: BTreeMap<String, Vec<(String, String, u64)>>,
    steps: Vec<StepFixture>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StepFixture {
    vote: u64,
    current: [u128; 2],
    next: [u128; 2],
    direct: bool,
    last_slot: Option<String>,
    gap: Option<String>,
}

fn fixtures_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("QAVVI_FIXTURES_DIR") {
        return PathBuf::from(override_dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qavvi")
}

fn decode_b58_32(s: &str) -> [u8; 32] {
    let bytes = bs58::decode(s).into_vec().expect("valid base58");
    bytes.try_into().expect("32 bytes")
}

fn load_fixtures() -> (
    InputsFile,
    Vec<CaseFixture>,
    HashMap<String, [u8; 32]>,
    HashMap<String, MlDsa44PublicKey>,
) {
    let dir = fixtures_dir();
    let inputs_str = fs::read_to_string(dir.join("inputs.json"))
        .expect("failed to read inputs.json from fixtures dir");
    let cases_str = fs::read_to_string(dir.join("cases.json"))
        .expect("failed to read cases.json from fixtures dir");

    let inputs: InputsFile = serde_json::from_str(&inputs_str).expect("valid inputs.json");
    let cases: Vec<CaseFixture> = serde_json::from_str(&cases_str).expect("valid cases.json");

    assert_eq!(inputs.context, "ALPENGLOW_PQF", "context string mismatch");
    assert_eq!(
        inputs.revision, "2d40958ce17c733d52a230d374ba1961734c3844",
        "unexpected SIMD-0772 target revision"
    );

    let mut vote_accounts = HashMap::new();
    for (alias, b58) in &inputs.vote_accounts {
        vote_accounts.insert(alias.clone(), decode_b58_32(b58));
    }

    let mut public_keys = HashMap::new();
    for (alias, b64) in &inputs.public_keys {
        let raw = BASE64.decode(b64).expect("valid public key base64");
        let arr: [u8; 1312] = raw.try_into().expect("1312-byte ML-DSA-44 public key");
        let pk = MlDsa44PublicKey::from_bytes(arr).expect("valid ML-DSA-44 public key");
        public_keys.insert(alias.clone(), pk);
    }

    (inputs, cases, vote_accounts, public_keys)
}

fn run_case(
    inputs: &InputsFile,
    case: &CaseFixture,
    vote_accounts: &HashMap<String, [u8; 32]>,
    public_keys: &HashMap<String, MlDsa44PublicKey>,
) -> (usize, usize, usize) {
    let mut epochs: Vec<u64> = case.records.keys().map(|k| k.parse().unwrap()).collect();
    epochs.sort();
    let activation_epoch = epochs[0];

    let mut reassembler = VoteReassembler::new(inputs.shred_version, 64);
    let mut tracker = CrossEpochFinalityTracker::new(activation_epoch);
    let mut epoch_records: HashMap<u64, EpochRecord> = HashMap::new();

    for (ep_str, rows) in &case.records {
        let ep: u64 = ep_str.parse().unwrap();
        let admitted: Vec<AdmittedValidator> = rows
            .iter()
            .map(|(acc_alias, pk_alias, stake)| AdmittedValidator {
                vote_account: vote_accounts[acc_alias],
                stake: *stake,
                public_key: public_keys[pk_alias].clone(),
            })
            .collect();
        let rec = EpochRecord::new(ep, ep * 100..(ep + 1) * 100, admitted);
        epoch_records.insert(ep, rec.clone());
        tracker.insert_epoch_record(rec);
    }

    // The fixtures have 100 slots per epoch and no identities, so each vote account's address
    // stands in for its validator identity.
    let mut peers = PeerMap::default();
    for ep in &epochs {
        let accounts = case.records[&ep.to_string()]
            .iter()
            .map(|(alias, _, _)| (vote_accounts[alias], vote_accounts[alias]));
        peers.insert_epoch(ep * 100..(ep + 1) * 100, accounts);
    }

    let mut votes_by_epoch: HashMap<u64, Vec<PqfVote>> = HashMap::new();
    let mut step_count = 0usize;
    let mut datagram_count = 0usize;
    let mut sig_verify_count = 0usize;

    for (step_idx, step) in case.steps.iter().enumerate() {
        step_count += 1;
        let ep = step.vote;
        let vf = &inputs.votes[&ep.to_string()];
        let expected_slot: u64 = vf.slot.parse().unwrap();
        let expected_block_id = decode_b58_32(&vf.block_id);

        assert_eq!(
            vf.datagrams.len(),
            3,
            "each vote must have 3 QUIC datagrams"
        );

        let mut reassembled: Option<PqfVote> = None;
        for (d_idx, b64) in vf.datagrams.iter().enumerate() {
            datagram_count += 1;
            let mut raw = BASE64.decode(b64).expect("valid datagram base64");
            let expected_len = if d_idx < 2 { 1156 } else { 336 };
            assert_eq!(
                raw.len(),
                expected_len,
                "chunk {} draft length mismatch",
                d_idx
            );

            let account: [u8; 32] = raw.drain(44..76).collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(account, vote_accounts["B"], "every fixture vote is from B");

            let res = reassembler
                .ingest_datagram(&peers, &account, &raw)
                .expect("valid SIMD-0772 datagram");
            if d_idx < 2 {
                assert!(
                    res.is_none(),
                    "unexpected early reassembly at chunk {} in case {}",
                    d_idx,
                    case.name
                );
            } else {
                reassembled = res;
            }
        }

        let vote = reassembled.expect("vote must reassemble on chunk 2");
        assert_eq!(vote.slot, expected_slot);
        assert_eq!(vote.block_id, expected_block_id);

        let ep_votes = votes_by_epoch.entry(ep).or_default();
        ep_votes.push(vote);

        // Compute exact current and next epoch tallies with ML-DSA-44 verification.
        let rec_e = &epoch_records[&ep];
        let rec_e1 = &epoch_records[&(ep + 1)];
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        let mut cur_signed: u128 = 0;
        let mut next_signed: u128 = 0;

        for v in ep_votes.iter() {
            if seen.contains(&v.vote_account) {
                continue;
            }
            if let (Some(ve), Some(ve1)) = (rec_e.get(&v.vote_account), rec_e1.get(&v.vote_account))
            {
                sig_verify_count += 1;
                let ok = ve
                    .public_key
                    .verify_pqf_vote(v.slot, &v.block_id, &v.signature);
                if ok {
                    seen.insert(v.vote_account);
                    cur_signed += u128::from(ve.stake);
                    next_signed += u128::from(ve1.stake);
                }
            }
        }

        let submit_res =
            tracker.submit_direct_proof(ep, expected_slot, expected_block_id, ep_votes);
        let direct = submit_res.is_ok();
        let last_slot = tracker.highest_reportable().map(|c| c.slot.to_string());
        let gap = if tracker.has_pending_epochs() {
            let next_needed = tracker
                .highest_contiguous_epoch()
                .map_or(activation_epoch, |e| e + 1);
            Some(next_needed.to_string())
        } else {
            None
        };

        let actual_current = [cur_signed, rec_e.total_stake()];
        let actual_next = [next_signed, rec_e1.total_stake()];

        assert_eq!(
            actual_current,
            step.current,
            "current tally mismatch on case {} step {}",
            case.name,
            step_idx + 1
        );
        assert_eq!(
            actual_next,
            step.next,
            "next tally mismatch on case {} step {}",
            case.name,
            step_idx + 1
        );
        assert_eq!(
            direct,
            step.direct,
            "direct proof mismatch on case {} step {}",
            case.name,
            step_idx + 1
        );
        assert_eq!(
            last_slot,
            step.last_slot,
            "lastSlot mismatch on case {} step {}",
            case.name,
            step_idx + 1
        );
        assert_eq!(
            gap,
            step.gap,
            "gap mismatch on case {} step {}",
            case.name,
            step_idx + 1
        );
    }

    (step_count, datagram_count, sig_verify_count)
}

#[test]
fn qavvi_all_7_fixtures_match_spec() {
    let (inputs, cases, vote_accounts, public_keys) = load_fixtures();
    assert_eq!(cases.len(), 7, "expected 7 qavvi interop cases");

    let mut total_steps = 0usize;
    let mut total_datagrams = 0usize;
    let mut total_sig_verifies = 0usize;

    for case in &cases {
        let (steps, datagrams, sigs) = run_case(&inputs, case, &vote_accounts, &public_keys);
        total_steps += steps;
        total_datagrams += datagrams;
        total_sig_verifies += sigs;
    }

    assert_eq!(total_steps, 10, "expected 10 total fixture steps");
    assert_eq!(total_datagrams, 30, "expected 30 total QUIC datagrams");
    assert_eq!(
        total_sig_verifies, 9,
        "expected 9 ML-DSA-44 verifications (voter-leaves skips absent voter)"
    );
}

#[test]
fn qavvi_late_proof_across_rotation_exact_sequence() {
    let (inputs, cases, vote_accounts, public_keys) = load_fixtures();
    let case = cases
        .iter()
        .find(|c| c.name == "late-proof-across-rotation")
        .expect("late-proof-across-rotation fixture must exist");

    assert_eq!(case.steps.len(), 3);
    assert_eq!(case.steps[0].last_slot.as_deref(), Some("1050"));
    assert_eq!(case.steps[0].gap, None);
    assert_eq!(case.steps[1].last_slot.as_deref(), Some("1050"));
    assert_eq!(case.steps[1].gap.as_deref(), Some("11"));
    assert_eq!(case.steps[2].last_slot.as_deref(), Some("1204"));
    assert_eq!(case.steps[2].gap, None);

    let (steps, datagrams, sigs) = run_case(&inputs, case, &vote_accounts, &public_keys);
    assert_eq!(steps, 3);
    assert_eq!(datagrams, 9);
    assert_eq!(sigs, 3);
}
