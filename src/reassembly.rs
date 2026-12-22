use std::collections::HashMap;

use crate::crypto::ML_DSA_44_SIG_LEN;
use crate::error::ReassemblyError;
use crate::wire::{chunk_sig_range, BlockId, PqfVote, PqfVoteChunk, VoteAccount};

/// Reassembly key per SIMD-0772: (slot, block_id, vote_account).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReassemblyKey {
    pub slot: u64,
    pub block_id: BlockId,
    pub vote_account: VoteAccount,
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
/// Reassembles chunks keyed by `(slot, block_id, vote_account)`, drops chunks with
/// mismatched `shred_version` or invalid lengths, ignores identical duplicates,
/// rejects conflicting duplicate chunks, and enforces a strict upper bound on
/// in-flight partial votes to mitigate DoS memory exhaustion.
#[derive(Debug)]
pub struct VoteReassembler {
    shred_version: u16,
    max_in_flight: usize,
    in_flight: HashMap<ReassemblyKey, PartialVote>,
}

impl VoteReassembler {
    /// Creates a new reassembler for the given `shred_version` and in-flight entry cap.
    pub fn new(shred_version: u16, max_in_flight: usize) -> Self {
        Self {
            shred_version,
            max_in_flight,
            in_flight: HashMap::new(),
        }
    }

    /// Returns the number of currently buffered incomplete votes.
    pub fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    /// Prunes all incomplete votes strictly older than `min_slot`.
    pub fn prune_below_slot(&mut self, min_slot: u64) -> usize {
        let before = self.in_flight.len();
        self.in_flight.retain(|k, _| k.slot >= min_slot);
        before - self.in_flight.len()
    }

    /// Ingests a raw QUIC datagram. Returns `Ok(Some(PqfVote))` once all 3 chunks
    /// for `(slot, block_id, vote_account)` have been received, or `Ok(None)` if
    /// more chunks are still needed.
    pub fn ingest_datagram(&mut self, datagram: &[u8]) -> Result<Option<PqfVote>, ReassemblyError> {
        let chunk = PqfVoteChunk::decode(datagram, self.shred_version)?;
        self.ingest_chunk(chunk)
    }

    /// Ingests an already-decoded `PqfVoteChunk`.
    pub fn ingest_chunk(
        &mut self,
        chunk: PqfVoteChunk,
    ) -> Result<Option<PqfVote>, ReassemblyError> {
        let key = ReassemblyKey {
            slot: chunk.slot,
            block_id: chunk.block_id,
            vote_account: chunk.vote_account,
        };

        if !self.in_flight.contains_key(&key) && self.in_flight.len() >= self.max_in_flight {
            return Err(ReassemblyError::BufferFull {
                max_entries: self.max_in_flight,
            });
        }

        let entry = self.in_flight.entry(key).or_insert_with(PartialVote::new);
        let complete = entry.insert_chunk(chunk.chunk_index, &chunk.signature_chunk)?;
        if complete {
            let finished = self
                .in_flight
                .remove(&key)
                .expect("entry just inserted must exist");
            Ok(Some(PqfVote {
                slot: key.slot,
                block_id: key.block_id,
                vote_account: key.vote_account,
                signature: finished.signature,
            }))
        } else {
            Ok(None)
        }
    }
}
