use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use blake3::Hasher;
use serde::{Deserialize, Serialize};

use crate::crypto::{CryptoError, CryptoScheme, Hash32, PqKeypair, verify_pq_signature};
use crate::folding::FoldedBatchCommitment;

pub type ValidatorId = u16;
pub type Round = u64;

/// A lightweight DAG vertex proposed by a validator in a given round.
/// Carries ONLY parent hashes, compact FoldedBatchCommitments, and the
/// validator's ML-DSA-65 signature—zero raw user signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagVertex {
    pub round: Round,
    pub author: ValidatorId,
    pub parents: Vec<Hash32>,
    pub batches: Vec<FoldedBatchCommitment>,
    pub id: Hash32,
    pub validator_sig: Vec<u8>,
}

impl DagVertex {
    pub fn new(
        round: Round,
        author: ValidatorId,
        parents: Vec<Hash32>,
        batches: Vec<FoldedBatchCommitment>,
    ) -> Self {
        let id = Self::compute_id(round, author, &parents, &batches);
        Self {
            round,
            author,
            parents,
            batches,
            id,
            validator_sig: Vec::new(),
        }
    }

    /// Create and sign a DAG vertex with the validator's NIST ML-DSA-65 keypair.
    pub fn new_signed(
        round: Round,
        author: ValidatorId,
        parents: Vec<Hash32>,
        batches: Vec<FoldedBatchCommitment>,
        validator_kp: &PqKeypair,
    ) -> Self {
        let id = Self::compute_id(round, author, &parents, &batches);
        let validator_sig = validator_kp.sign(&id);
        Self {
            round,
            author,
            parents,
            batches,
            id,
            validator_sig,
        }
    }

    fn compute_id(
        round: Round,
        author: ValidatorId,
        parents: &[Hash32],
        batches: &[FoldedBatchCommitment],
    ) -> Hash32 {
        let mut hasher = Hasher::new();
        hasher.update(&round.to_le_bytes());
        hasher.update(&author.to_le_bytes());
        for p in parents {
            hasher.update(p);
        }
        for b in batches {
            hasher.update(&b.batch_id);
        }
        *hasher.finalize().as_bytes()
    }

    pub fn verify_signature(&self, validator_pubkeys: &[Vec<u8>]) -> Result<(), CryptoError> {
        let pk = validator_pubkeys
            .get(self.author as usize)
            .ok_or(CryptoError::InvalidVerifyingKey)?;
        let expected_id =
            Self::compute_id(self.round, self.author, &self.parents, &self.batches);
        if expected_id != self.id {
            return Err(CryptoError::VerificationFailed);
        }
        verify_pq_signature(CryptoScheme::MlDsa65, pk, &self.id, &self.validator_sig)
    }
}

/// Canonical linearized block produced deterministically from the DAG.
#[derive(Debug, Clone)]
pub struct FinalizedBlock {
    pub sequence: u64,
    pub anchor_round: Round,
    pub anchor_vertex: Hash32,
    pub ordered_batches: Vec<FoldedBatchCommitment>,
    pub block_hash: Hash32,
}

/// Uncertified DAG Consensus Engine (Mysticeti-inspired causal ordering).
///
/// Any vertex in round `r` is committed once a deterministic leader vertex in
/// round `r + 2` has >= `2f + 1` causal support in `r + 1` and `r + 2`,
/// flattening the parallel DAG into a single canonical blockchain sequence.
pub struct UncertifiedDag {
    num_validators: usize,
    quorum: usize,
    vertices: HashMap<Hash32, DagVertex>,
    by_round: BTreeMap<Round, Vec<Hash32>>,
    /// Tracks `(round, author) -> vertex_id` to detect and reject Byzantine equivocations.
    seen_slots: HashMap<(Round, ValidatorId), Hash32>,
    committed_vertices: HashSet<Hash32>,
    chain: Vec<FinalizedBlock>,
}

impl UncertifiedDag {
    pub fn new(num_validators: usize) -> Self {
        let f = (num_validators.saturating_sub(1)) / 3;
        let quorum = 2 * f + 1;
        Self {
            num_validators,
            quorum,
            vertices: HashMap::new(),
            by_round: BTreeMap::new(),
            seen_slots: HashMap::new(),
            committed_vertices: HashSet::new(),
            chain: Vec::new(),
        }
    }

    /// Verify the validator's ML-DSA-65 signature before inserting into the DAG.
    pub fn insert_signed_vertex(
        &mut self,
        vertex: DagVertex,
        validator_pubkeys: &[Vec<u8>],
    ) -> Result<Vec<FinalizedBlock>, CryptoError> {
        vertex.verify_signature(validator_pubkeys)?;
        Ok(self.insert_vertex(vertex))
    }

    /// Insert a validated vertex into the DAG and attempt to finalize new blocks.
    /// Rejects duplicate vertices and Byzantine equivocations for the same `(round, author)`.
    pub fn insert_vertex(&mut self, vertex: DagVertex) -> Vec<FinalizedBlock> {
        let round = vertex.round;
        let author = vertex.author;
        let id = vertex.id;
        if self.vertices.contains_key(&id) {
            return vec![];
        }
        if let Some(&existing_id) = self.seen_slots.get(&(round, author))
            && existing_id != id
        {
            // Byzantine equivocation detected: ignore conflicting vertex for same slot.
            return vec![];
        }
        self.seen_slots.insert((round, author), id);
        self.vertices.insert(id, vertex);
        self.by_round.entry(round).or_default().push(id);

        self.try_commit_up_to(round)
    }

    /// Attempt to commit anchor vertices at `round - 2` using `round` as certification.
    fn try_commit_up_to(&mut self, latest_round: Round) -> Vec<FinalizedBlock> {
        if latest_round < 2 {
            return vec![];
        }
        let target_round = latest_round - 2;
        let leader = (target_round % self.num_validators as u64) as ValidatorId;

        let Some(candidates) = self.by_round.get(&target_round) else {
            return vec![];
        };

        let anchor_id = candidates
            .iter()
            .find(|id| self.vertices.get(*id).is_some_and(|v| v.author == leader))
            .copied();

        let Some(anchor_id) = anchor_id else {
            return vec![];
        };

        if self.committed_vertices.contains(&anchor_id) {
            return vec![];
        }

        // Count distinct validators in round `target_round + 1` that reference `anchor_id`.
        let next_round_voters: HashSet<ValidatorId> = self
            .by_round
            .get(&(target_round + 1))
            .into_iter()
            .flatten()
            .filter_map(|vid| self.vertices.get(vid))
            .filter(|v| v.parents.contains(&anchor_id))
            .map(|v| v.author)
            .collect();

        if next_round_voters.len() < self.quorum {
            return vec![];
        }

        // Collect all uncommitted causal ancestors in deterministic topological order.
        let ordered_ancestors = self.collect_uncommitted_causal_history(anchor_id);
        let mut ordered_batches = Vec::new();
        for vid in &ordered_ancestors {
            self.committed_vertices.insert(*vid);
            if let Some(v) = self.vertices.get(vid) {
                ordered_batches.extend(v.batches.clone());
            }
        }

        let seq = self.chain.len() as u64 + 1;
        let prev_hash = self
            .chain
            .last()
            .map(|b| b.block_hash)
            .unwrap_or([0u8; 32]);

        let mut hasher = Hasher::new();
        hasher.update(&seq.to_le_bytes());
        hasher.update(&prev_hash);
        hasher.update(&anchor_id);
        for b in &ordered_batches {
            hasher.update(&b.batch_id);
        }
        let block_hash = *hasher.finalize().as_bytes();

        let block = FinalizedBlock {
            sequence: seq,
            anchor_round: target_round,
            anchor_vertex: anchor_id,
            ordered_batches,
            block_hash,
        };
        self.chain.push(block.clone());
        vec![block]
    }

    fn collect_uncommitted_causal_history(&self, root: Hash32) -> Vec<Hash32> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        let mut collected = Vec::new();

        queue.push_back(root);
        visited.insert(root);

        while let Some(id) = queue.pop_front() {
            if self.committed_vertices.contains(&id) {
                continue;
            }
            if let Some(v) = self.vertices.get(&id) {
                collected.push((v.round, v.author, id));
                for p in &v.parents {
                    if !visited.contains(p) && !self.committed_vertices.contains(p) {
                        visited.insert(*p);
                        queue.push_back(*p);
                    }
                }
            }
        }

        // Deterministic canonical order: (round ASC, author ASC, id ASC)
        collected.sort();
        collected.into_iter().map(|(_, _, id)| id).collect()
    }

    pub fn chain(&self) -> &[FinalizedBlock] {
        &self.chain
    }
}
