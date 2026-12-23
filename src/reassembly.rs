use std::collections::HashMap;
use std::ops::Range;

use crate::crypto::ML_DSA_44_SIG_LEN;
use crate::error::ReassemblyError;
use crate::wire::{chunk_sig_range, BlockId, Identity, PqfVote, PqfVoteChunk, VoteAccount};

/// The Alpenglow rank map of each known epoch: which vote account a validator identity
/// votes for.
#[derive(Debug, Clone, Default)]
pub struct PeerMap {
    epochs: Vec<(Range<u64>, HashMap<Identity, VoteAccount>)>,
}

impl PeerMap {
    /// Adds the admitted validators of the epoch that covers `slots`. If epochs overlap,
    /// the one added first is used.
    pub fn insert_epoch(
        &mut self,
        slots: Range<u64>,
        validators: impl IntoIterator<Item = (Identity, VoteAccount)>,
    ) {
        self.epochs.push((slots, validators.into_iter().collect()));
    }

    /// Finds the vote account of `peer` in the epoch of `slot`, which is not always the
    /// current epoch: a chunk can arrive after its epoch has ended.
    pub fn vote_account(&self, slot: u64, peer: &Identity) -> Option<VoteAccount> {
        let (_, validators) = self
            .epochs
            .iter()
            .find(|(slots, _)| slots.contains(&slot))?;
        validators.get(peer).copied()
    }
}

#[derive(Debug, Clone)]
struct PartialVote {
    received_mask: u8,
    signature: [u8; ML_DSA_44_SIG_LEN],
}

impl PartialVote {
    fn new() -> Self {
        Self {
            received_mask: 0,
            signature: [0u8; ML_DSA_44_SIG_LEN],
        }
    }

    fn insert_chunk(&mut self, chunk_index: u8, bytes: &[u8]) -> Result<bool, ReassemblyError> {
        let (start, end) = chunk_sig_range(chunk_index)
            .expect("chunk_index already validated by PqfVoteChunk::decode");
        let bit = 1u8 << chunk_index;
        if (self.received_mask & bit) != 0 {
            if &self.signature[start..end] == bytes {
                // Idempotent duplicate chunk.
                return Ok(self.received_mask == 0b111);
            }
            return Err(ReassemblyError::ConflictingChunk { chunk_index });
        }
        self.signature[start..end].copy_from_slice(bytes);
        self.received_mask |= bit;
        Ok(self.received_mask == 0b111)
    }
}

/// Bounded 3-chunk QUIC datagram reassembler for SIMD-0772 votes.
///
/// The voter of a chunk is the vote account of the QUIC peer that sent it. Chunks are put
/// together by slot, block ID and that vote account, so chunks from different voters never mix.
/// Chunks from unknown peers, with another `shred_version` or with a wrong length are dropped.
/// Identical duplicates are ignored and conflicting ones are rejected.
///
/// Each voter has its own limit on incomplete votes, so one voter cannot use up the space of
/// the others. At the limit, a vote for a later slot replaces that voter's oldest incomplete
/// one, so lost chunks cannot block new votes.
#[derive(Debug)]
pub struct VoteReassembler {
    shred_version: u16,
    max_per_voter: usize,
    in_flight: HashMap<VoteAccount, HashMap<(u64, BlockId), PartialVote>>,
}

impl VoteReassembler {
    /// Creates a new reassembler for the given `shred_version` that keeps at most
    /// `max_per_voter` incomplete votes for each vote account.
    pub fn new(shred_version: u16, max_per_voter: usize) -> Self {
        Self {
            shred_version,
            max_per_voter,
            in_flight: HashMap::new(),
        }
    }

    /// Returns the number of currently buffered incomplete votes.
    pub fn in_flight_len(&self) -> usize {
        self.in_flight.values().map(HashMap::len).sum()
    }

    /// Prunes all incomplete votes strictly older than `min_slot`.
    pub fn prune_below_slot(&mut self, min_slot: u64) -> usize {
        let before = self.in_flight_len();
        self.in_flight.retain(|_, votes| {
            votes.retain(|(slot, _), _| *slot >= min_slot);
            !votes.is_empty()
        });
        before - self.in_flight_len()
    }

    /// Ingests a raw QUIC datagram from the authenticated `peer`. Returns `Ok(Some(PqfVote))`
    /// once all 3 chunks of a vote have been received, or `Ok(None)` if more are still needed.
    /// The signature is not checked here.
    pub fn ingest_datagram(
        &mut self,
        peers: &PeerMap,
        peer: &Identity,
        datagram: &[u8],
    ) -> Result<Option<PqfVote>, ReassemblyError> {
        let chunk = PqfVoteChunk::decode(datagram, self.shred_version)?;
        let slot = chunk.slot;
        let vote_account = peers
            .vote_account(slot, peer)
            .ok_or(ReassemblyError::UnknownPeer { slot })?;

        let key = (slot, chunk.block_id);
        let votes = self.in_flight.entry(vote_account).or_default();
        if !votes.contains_key(&key) && votes.len() >= self.max_per_voter {
            match votes.keys().min().copied() {
                Some(oldest) if oldest.0 < slot => votes.remove(&oldest),
                _ => {
                    return Err(ReassemblyError::BufferFull {
                        max_entries: self.max_per_voter,
                    })
                }
            };
        }
        let partial = votes.entry(key).or_insert_with(PartialVote::new);
        if !partial.insert_chunk(chunk.chunk_index, &chunk.signature_chunk)? {
            return Ok(None);
        }
        let signature = partial.signature;
        votes.remove(&key);
        if votes.is_empty() {
            self.in_flight.remove(&vote_account);
        }
        Ok(Some(PqfVote {
            slot,
            block_id: chunk.block_id,
            vote_account,
            signature,
        }))
    }
}
