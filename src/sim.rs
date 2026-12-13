#[cfg(test)]
mod tests {
    use crate::crypto::PqKeypair;
    use crate::dag::{DagVertex, UncertifiedDag, ValidatorId};
    use crate::execution::ParallelExecutor;
    use crate::folding::verify_and_fold_batch;
    use crate::network::{decode_erasure_chunks, encode_erasure_chunks};
    use crate::types::{PrunedTransaction, SignedTransaction};

    /// Deterministic Simulation Test (DST):
    /// - 4 validators (f = 1 Byzantine fault tolerance, quorum = 3)
    /// - Validator 3 is Byzantine: equivocates in round 0 and goes silent in round 2
    /// - Pruned batches are erasure-coded with 1 shard dropped per batch
    /// - Honest validators 0, 1, 2 receive vertices in different orders
    /// - Asserts all 3 honest validators converge on identical block hashes & state roots.
    #[test]
    fn deterministic_byzantine_and_packet_loss_simulation() {
        let alice = PqKeypair::generate();
        let bob = PqKeypair::generate();
        let carol = PqKeypair::generate();

        let tx1 = SignedTransaction::sign_transfer(&alice, bob.address(), 100, 0);
        let tx2 = SignedTransaction::sign_transfer(&bob, carol.address(), 50, 0);

        let folded1 = verify_and_fold_batch(vec![tx1]).unwrap();
        let folded2 = verify_and_fold_batch(vec![tx2]).unwrap();

        // Simulate erasure-coded dissemination with 1 dropped shard each
        let bytes1 = bincode::serialize(&folded1.pruned_txs).unwrap();
        let mut chunks1 = encode_erasure_chunks(folded1.commitment.batch_id, &bytes1, 3);
        chunks1.remove(0); // drop shard 0
        let recovered1: Vec<PrunedTransaction> =
            bincode::deserialize(&decode_erasure_chunks(&chunks1).unwrap()).unwrap();

        let bytes2 = bincode::serialize(&folded2.pruned_txs).unwrap();
        let mut chunks2 = encode_erasure_chunks(folded2.commitment.batch_id, &bytes2, 3);
        chunks2.remove(2); // drop shard 2
        let recovered2: Vec<PrunedTransaction> =
            bincode::deserialize(&decode_erasure_chunks(&chunks2).unwrap()).unwrap();

        let mut dags = [
            UncertifiedDag::new(4),
            UncertifiedDag::new(4),
            UncertifiedDag::new(4),
        ];

        // Round 0: honest validators 0,1,2 + Byzantine validator 3 equivocating
        let v0_r0 = DagVertex::new(0, 0, vec![], vec![folded1.commitment.clone()]);
        let v1_r0 = DagVertex::new(0, 1, vec![], vec![folded2.commitment.clone()]);
        let v2_r0 = DagVertex::new(0, 2, vec![], vec![]);
        let v3_r0_a = DagVertex::new(0, 3, vec![], vec![]);
        let v3_r0_b = DagVertex::new(0, 3, vec![], vec![folded1.commitment.clone()]); // equivocation!

        let r0_parents = vec![v0_r0.id, v1_r0.id, v2_r0.id, v3_r0_a.id];

        // Deliver round 0 in different orders, including equivocation attempt
        for (idx, dag) in dags.iter_mut().enumerate() {
            if idx % 2 == 0 {
                dag.insert_vertex(v0_r0.clone());
                dag.insert_vertex(v1_r0.clone());
                dag.insert_vertex(v2_r0.clone());
                dag.insert_vertex(v3_r0_a.clone());
                dag.insert_vertex(v3_r0_b.clone()); // must be rejected
            } else {
                dag.insert_vertex(v2_r0.clone());
                dag.insert_vertex(v3_r0_a.clone());
                dag.insert_vertex(v3_r0_b.clone()); // must be rejected
                dag.insert_vertex(v1_r0.clone());
                dag.insert_vertex(v0_r0.clone());
            }
        }

        // Round 1 & Round 2: only 3 honest validators (0, 1, 2) participate (Byzantine 3 is offline)
        let mut prev_parents = r0_parents;
        for round in 1..=3u64 {
            let mut next_parents = Vec::new();
            for author in 0..3 as ValidatorId {
                let v = DagVertex::new(round, author, prev_parents.clone(), vec![]);
                next_parents.push(v.id);
                for dag in dags.iter_mut() {
                    dag.insert_vertex(v.clone());
                }
            }
            prev_parents = next_parents;
        }

        // All 3 honest validators must finalize the exact same canonical chain
        assert_eq!(dags[0].chain().len(), dags[1].chain().len());
        assert_eq!(dags[1].chain().len(), dags[2].chain().len());
        assert!(!dags[0].chain().is_empty());

        for (b0, (b1, b2)) in dags[0]
            .chain()
            .iter()
            .zip(dags[1].chain().iter().zip(dags[2].chain().iter()))
        {
            assert_eq!(b0.block_hash, b1.block_hash);
            assert_eq!(b1.block_hash, b2.block_hash);
            assert_eq!(b0.sequence, b1.sequence);
        }

        // Execute finalized batches on independent executors and verify identical state roots
        let mut state_roots = Vec::new();
        for dag in &dags {
            let mut exec = ParallelExecutor::new();
            exec.genesis_mint(alice.address(), 1_000);
            exec.genesis_mint(bob.address(), 500);
            for block in dag.chain() {
                for batch in &block.ordered_batches {
                    if batch.batch_id == folded1.commitment.batch_id {
                        exec.execute_block(&recovered1);
                    } else if batch.batch_id == folded2.commitment.batch_id {
                        exec.execute_block(&recovered2);
                    }
                }
            }
            assert_eq!(exec.total_supply(), 1_500);
            state_roots.push(exec.state_root());
        }

        assert_eq!(state_roots[0], state_roots[1]);
        assert_eq!(state_roots[1], state_roots[2]);
    }

    #[test]
    fn rejects_spoofed_validator_dag_vertex() {
        let validators: Vec<PqKeypair> = (0..4).map(|_| PqKeypair::generate()).collect();
        let pubkeys: Vec<Vec<u8>> = validators
            .iter()
            .map(|k| k.verifying_key_bytes().to_vec())
            .collect();
        let attacker = PqKeypair::generate();

        // Attacker tries to forge a vertex claiming to be validator 0
        let forged = DagVertex::new_signed(0, 0, vec![], vec![], &attacker);
        let mut dag = UncertifiedDag::new(4);
        assert!(dag.insert_signed_vertex(forged, &pubkeys).is_err());
    }
}
