use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use crate::crypto::{MlDsa44PublicKey, ML_DSA_44_PK_LEN};
use crate::error::VerifyError;
use crate::wire::{BlockId, PqfVote, VoteAccount};

/// Admitted validator entry in an authenticated epoch record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedValidator {
    pub vote_account: VoteAccount,
    pub stake: u64,
    pub public_key: MlDsa44PublicKey,
}

/// Applies SIMD-0772's key uniqueness rule for admission: if two or more vote accounts
/// register the same ML-DSA-44 key, all of them are excluded, whatever their stake.
///
/// Call this on every otherwise eligible account, before ranking by stake. Without it one
/// signature could count for several accounts.
pub fn exclude_shared_keys(eligible: Vec<AdmittedValidator>) -> Vec<AdmittedValidator> {
    let mut uses: HashMap<[u8; ML_DSA_44_PK_LEN], usize> = HashMap::new();
    for v in &eligible {
        *uses.entry(v.public_key.to_bytes()).or_default() += 1;
    }
    eligible
        .into_iter()
        .filter(|v| uses[&v.public_key.to_bytes()] == 1)
        .collect()
}

/// Authenticated epoch stake and ML-DSA-44 key snapshot for a single epoch.
///
/// Storing one immutable `EpochRecord` per epoch (rather than a single mutable
/// latest-key map) is required for late-arriving proofs across key rotations.
#[derive(Debug, Clone)]
pub struct EpochRecord {
    pub epoch: u64,
    slots: Range<u64>,
    validators: HashMap<VoteAccount, AdmittedValidator>,
    total_admitted_stake: u128,
}

impl EpochRecord {
    /// Builds an `EpochRecord` from the VAT-admitted validator set for `epoch`,
    /// which covers `slots`.
    ///
    /// The set must already have unique keys, see [`exclude_shared_keys`].
    pub fn new(
        epoch: u64,
        slots: Range<u64>,
        admitted: impl IntoIterator<Item = AdmittedValidator>,
    ) -> Self {
        let mut validators = HashMap::new();
        let mut total_admitted_stake: u128 = 0;
        for v in admitted {
            if let Some(prev) = validators.insert(v.vote_account, v.clone()) {
                total_admitted_stake -= u128::from(prev.stake);
            }
            total_admitted_stake += u128::from(v.stake);
        }
        Self {
            epoch,
            slots,
            validators,
            total_admitted_stake,
        }
    }

    /// Total admitted stake across all VAT-admitted validators in this epoch.
    pub fn total_stake(&self) -> u128 {
        self.total_admitted_stake
    }

    /// Looks up an admitted validator by vote account address.
    pub fn get(&self, vote_account: &VoteAccount) -> Option<&AdmittedValidator> {
        self.validators.get(vote_account)
    }

    /// Returns the number of admitted validators in this epoch.
    pub fn len(&self) -> usize {
        self.validators.len()
    }

    /// Returns true if no validators are admitted in this epoch.
    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }
}

/// Summary of a verified direct post-quantum proof for one `(epoch, slot, block_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDirectProof {
    pub epoch: u64,
    pub slot: u64,
    pub block_id: BlockId,
    pub valid_signer_count: usize,
    pub current_epoch_stake: u128,
    pub current_epoch_total: u128,
    pub next_epoch_stake: u128,
    pub next_epoch_total: u128,
}

/// Verifies a direct post-quantum proof against authenticated records for `epoch E`
/// and `epoch E + 1` using exact SIMD-0772 rules:
///
/// 1. `slot` must belong to epoch `E`. Votes sign the slot but not the epoch, so without this
///    check a proof from one epoch could stand in for another with the same keys.
/// 2. Every vote must target the same `(slot, block_id)`.
/// 3. Each vote account is counted at most once (duplicates are deduplicated).
/// 4. Only vote accounts admitted in BOTH `E` and `E + 1` contribute to `S`.
/// 5. Each signature is verified against the vote account's ML-DSA-44 key in `E`.
/// 6. Both exact integer inequalities must hold (with non-zero total stake):
///    `5 * stake(E, S) >= 3 * total(E)` and `5 * stake(E + 1, S) >= 3 * total(E + 1)`.
pub fn verify_direct_proof(
    epoch_e: &EpochRecord,
    epoch_e_plus_1: &EpochRecord,
    slot: u64,
    block_id: BlockId,
    votes: &[PqfVote],
) -> Result<VerifiedDirectProof, VerifyError> {
    if epoch_e_plus_1.epoch != epoch_e.epoch + 1 {
        return Err(VerifyError::MissingEpochRecord {
            epoch: epoch_e.epoch + 1,
        });
    }
    if !epoch_e.slots.contains(&slot) {
        return Err(VerifyError::SlotOutsideEpoch {
            slot,
            epoch: epoch_e.epoch,
        });
    }
    if epoch_e.total_stake() == 0 {
        return Err(VerifyError::ZeroTotalStake {
            epoch: epoch_e.epoch,
        });
    }
    if epoch_e_plus_1.total_stake() == 0 {
        return Err(VerifyError::ZeroTotalStake {
            epoch: epoch_e_plus_1.epoch,
        });
    }

    let mut seen_signers: HashSet<VoteAccount> = HashSet::new();
    let mut stake_e: u128 = 0;
    let mut stake_e_plus_1: u128 = 0;

    for vote in votes {
        if vote.slot != slot || vote.block_id != block_id {
            return Err(VerifyError::InconsistentVoteTarget);
        }

        // Deduplicate by vote account so repeated votes never double-count stake.
        if seen_signers.contains(&vote.vote_account) {
            continue;
        }

        // Signer MUST be admitted in both epoch E and epoch E + 1.
        let Some(val_e) = epoch_e.get(&vote.vote_account) else {
            continue;
        };
        let Some(val_e1) = epoch_e_plus_1.get(&vote.vote_account) else {
            continue;
        };

        // Verify signature using the vote account's ML-DSA-44 public key from epoch E.
        if val_e
            .public_key
            .verify_pqf_vote(slot, &block_id, &vote.signature)
        {
            seen_signers.insert(vote.vote_account);
            stake_e += u128::from(val_e.stake);
            stake_e_plus_1 += u128::from(val_e1.stake);
        }
    }

    let total_e = epoch_e.total_stake();
    let total_e1 = epoch_e_plus_1.total_stake();

    if 5 * stake_e < 3 * total_e {
        return Err(VerifyError::InsufficientCurrentEpochStake {
            epoch: epoch_e.epoch,
            signed_stake: stake_e,
            total_stake: total_e,
        });
    }
    if 5 * stake_e_plus_1 < 3 * total_e1 {
        return Err(VerifyError::InsufficientNextEpochStake {
            epoch: epoch_e_plus_1.epoch,
            signed_stake: stake_e_plus_1,
            total_stake: total_e1,
        });
    }

    Ok(VerifiedDirectProof {
        epoch: epoch_e.epoch,
        slot,
        block_id,
        valid_signer_count: seen_signers.len(),
        current_epoch_stake: stake_e,
        current_epoch_total: total_e,
        next_epoch_stake: stake_e_plus_1,
        next_epoch_total: total_e1,
    })
}

/// Reportable post-quantum finalized block checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedCheckpoint {
    pub epoch: u64,
    pub slot: u64,
    pub block_id: BlockId,
}

/// Outcome of submitting a verified direct proof to `CrossEpochFinalityTracker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionOutcome {
    /// The verified direct proof that was just accepted.
    pub proof: VerifiedDirectProof,
    /// True if this proof was retained as pending because an earlier epoch still lacks a proof.
    pub withheld_due_to_gap: bool,
    /// The highest reportable post-quantum finalized checkpoint after processing this proof.
    pub highest_reportable: Option<FinalizedCheckpoint>,
}

/// Stateful cross-epoch post-quantum finality verifier implementing SIMD-0772's
/// historical per-epoch key retention, epoch-gap halt rule, and late-proof replay.
#[derive(Debug)]
pub struct CrossEpochFinalityTracker {
    activation_epoch: u64,
    /// Historical per-epoch authenticated stake and ML-DSA-44 key records.
    epoch_records: BTreeMap<u64, EpochRecord>,
    /// Verified direct proofs per epoch, keyed by slot.
    verified_by_epoch: BTreeMap<u64, BTreeMap<u64, VerifiedDirectProof>>,
    /// Highest contiguous epoch that has at least one verified direct proof
    /// starting from `activation_epoch`.
    highest_contiguous_epoch: Option<u64>,
    /// Highest reportable post-quantum finalized block across all contiguous epochs.
    highest_reportable: Option<FinalizedCheckpoint>,
}

impl CrossEpochFinalityTracker {
    /// Creates a new tracker starting at `activation_epoch`.
    pub fn new(activation_epoch: u64) -> Self {
        Self {
            activation_epoch,
            epoch_records: BTreeMap::new(),
            verified_by_epoch: BTreeMap::new(),
            highest_contiguous_epoch: None,
            highest_reportable: None,
        }
    }

    /// Registers an authenticated `EpochRecord`. Historical records are preserved
    /// so late-arriving proofs for older epochs verify against that epoch's key set.
    pub fn insert_epoch_record(&mut self, record: EpochRecord) {
        self.epoch_records.insert(record.epoch, record);
    }

    /// Returns the highest reportable post-quantum finalized checkpoint, or `None`
    /// if `activation_epoch` itself has not yet produced a direct proof.
    pub fn highest_reportable(&self) -> Option<&FinalizedCheckpoint> {
        self.highest_reportable.as_ref()
    }

    /// Returns the highest contiguous epoch with verified direct proofs since activation.
    pub fn highest_contiguous_epoch(&self) -> Option<u64> {
        self.highest_contiguous_epoch
    }

    /// Returns true if the tracker currently holds verified proofs for epochs beyond
    /// a missing epoch gap.
    pub fn has_pending_epochs(&self) -> bool {
        let next_needed = self
            .highest_contiguous_epoch
            .map_or(self.activation_epoch, |e| e + 1);
        self.verified_by_epoch.keys().any(|&e| e > next_needed)
    }

    /// Verifies and records a direct post-quantum proof for `(epoch, slot, block_id)`.
    ///
    /// If an earlier epoch since `activation_epoch` lacks a direct proof, the proof is
    /// verified and retained, while `highest_reportable` remains unchanged until the
    /// gap is filled. Once the missing epoch's proof arrives, all pending subsequent
    /// contiguous epochs are released in order.
    pub fn submit_direct_proof(
        &mut self,
        epoch: u64,
        slot: u64,
        block_id: BlockId,
        votes: &[PqfVote],
    ) -> Result<SubmissionOutcome, VerifyError> {
        if epoch < self.activation_epoch {
            return Err(VerifyError::EpochBeforeActivation {
                epoch,
                activation_epoch: self.activation_epoch,
            });
        }

        let record_e = self
            .epoch_records
            .get(&epoch)
            .ok_or(VerifyError::MissingEpochRecord { epoch })?;
        let next_epoch = epoch + 1;
        let record_e1 = self
            .epoch_records
            .get(&next_epoch)
            .ok_or(VerifyError::MissingEpochRecord { epoch: next_epoch })?;

        let proof = verify_direct_proof(record_e, record_e1, slot, block_id, votes)?;

        // Guard against conflicting proofs at the same slot.
        let epoch_proofs = self.verified_by_epoch.entry(epoch).or_default();
        if let Some(existing) = epoch_proofs.get(&slot) {
            if existing.block_id != block_id {
                return Err(VerifyError::ConflictingSlotProof { slot });
            }
        }
        epoch_proofs.insert(slot, proof.clone());

        self.advance_contiguous_finality();

        let withheld_due_to_gap = self
            .highest_contiguous_epoch
            .is_none_or(|cont| epoch > cont);

        Ok(SubmissionOutcome {
            proof,
            withheld_due_to_gap,
            highest_reportable: self.highest_reportable.clone(),
        })
    }

    fn advance_contiguous_finality(&mut self) {
        let mut cursor = self
            .highest_contiguous_epoch
            .map_or(self.activation_epoch, |e| e + 1);

        // First, if the current highest contiguous epoch received a newer slot,
        // update highest_reportable immediately.
        if let Some(cur_epoch) = self.highest_contiguous_epoch {
            if let Some(proofs) = self.verified_by_epoch.get(&cur_epoch) {
                if let Some((&max_slot, proof)) = proofs.iter().next_back() {
                    self.maybe_advance_checkpoint(cur_epoch, max_slot, proof.block_id);
                }
            }
        }

        // Advance epoch-by-epoch while every epoch has at least one verified direct proof.
        while let Some(proofs) = self.verified_by_epoch.get(&cursor) {
            if let Some((&max_slot, proof)) = proofs.iter().next_back() {
                self.highest_contiguous_epoch = Some(cursor);
                self.maybe_advance_checkpoint(cursor, max_slot, proof.block_id);
                cursor += 1;
            } else {
                break;
            }
        }
    }

    fn maybe_advance_checkpoint(&mut self, epoch: u64, slot: u64, block_id: BlockId) {
        let should_update = match &self.highest_reportable {
            None => true,
            Some(prev) => slot > prev.slot,
        };
        if should_update {
            self.highest_reportable = Some(FinalizedCheckpoint {
                epoch,
                slot,
                block_id,
            });
        }
    }
}
