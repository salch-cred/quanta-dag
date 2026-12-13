use blake3::Hasher;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::crypto::{CryptoError, Hash32, blake3_hash};
use crate::types::{PrunedTransaction, SignedTransaction};

/// Constant-size Post-Quantum Batch Proof Commitment.
///
/// In a full production L1, `folded_proof_digest` is a hash-based recursive
/// STARK / FRI proof attesting that all N ML-DSA-44 signatures in `tx_merkle_root`
/// verified validly. In this prototype, edge workers verify all N ML-DSA-44
/// signatures in parallel via `rayon` and produce this compact 96-byte
/// commitment so raw ~2.4 KB signatures never enter DAG consensus.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FoldedBatchCommitment {
    pub batch_id: Hash32,
    pub tx_count: u32,
    pub tx_merkle_root: Hash32,
    pub folded_proof_digest: Hash32,
}

/// Result of edge ingress folding: compact commitment + signature-pruned payloads.
#[derive(Debug, Clone)]
pub struct FoldedBatch {
    pub commitment: FoldedBatchCommitment,
    pub pruned_txs: Vec<PrunedTransaction>,
    pub raw_ingress_bytes: usize,
    pub pruned_payload_bytes: usize,
}

/// Verify all PQC signatures in parallel across CPU cores, fold into a constant-size
/// commitment, and prune raw ~2.4 KB signatures from the consensus payload.
pub fn verify_and_fold_batch(
    signed_txs: Vec<SignedTransaction>,
) -> Result<FoldedBatch, CryptoError> {
    let raw_ingress_bytes = bincode::serialized_size(&signed_txs).unwrap_or(0) as usize;

    // 1. Parallel post-quantum signature verification (saturates all CPU cores).
    signed_txs.par_iter().try_for_each(|tx| tx.verify())?;

    // 2. Compute deterministic BLAKE3 Merkle root of transaction bodies & folded signature digest.
    let tx_digests: Vec<Hash32> = signed_txs.par_iter().map(|tx| tx.body.digest()).collect();
    let tx_merkle_root = compute_merkle_root(&tx_digests);

    let mut proof_hasher = Hasher::new();
    proof_hasher.update(b"PQ_FOLD_V1");
    proof_hasher.update(&tx_merkle_root);
    for tx in &signed_txs {
        proof_hasher.update(&blake3_hash(&tx.signature_bytes));
    }
    let folded_proof_digest = *proof_hasher.finalize().as_bytes();

    // 3. Prune raw ML-DSA signatures & public keys before entering consensus.
    let pruned_txs: Vec<PrunedTransaction> =
        signed_txs.into_iter().map(|tx| tx.prune()).collect();
    let pruned_payload_bytes = bincode::serialized_size(&pruned_txs).unwrap_or(0) as usize;

    let mut id_hasher = Hasher::new();
    id_hasher.update(&tx_merkle_root);
    id_hasher.update(&folded_proof_digest);
    let batch_id = *id_hasher.finalize().as_bytes();

    let commitment = FoldedBatchCommitment {
        batch_id,
        tx_count: pruned_txs.len() as u32,
        tx_merkle_root,
        folded_proof_digest,
    };

    Ok(FoldedBatch {
        commitment,
        pruned_txs,
        raw_ingress_bytes,
        pruned_payload_bytes,
    })
}

/// Binary BLAKE3 Merkle root over a list of 32-byte leaves.
pub fn compute_merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        for pair in level.chunks(2) {
            let mut hasher = Hasher::new();
            hasher.update(&pair[0]);
            if pair.len() == 2 {
                hasher.update(&pair[1]);
            } else {
                hasher.update(&pair[0]);
            }
            next.push(*hasher.finalize().as_bytes());
        }
        level = next;
    }
    level[0]
}
