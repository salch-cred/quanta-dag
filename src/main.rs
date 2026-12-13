mod crypto;
mod dag;
mod execution;
mod folding;
mod mcp;
mod network;
mod node;
mod sim;
mod storage;
mod types;

use std::collections::HashMap;
use std::time::Instant;

use rayon::prelude::*;

use crate::crypto::{Hash32, PqKeypair};
use crate::dag::{DagVertex, UncertifiedDag, ValidatorId};
use crate::execution::ParallelExecutor;
use crate::folding::verify_and_fold_batch;
use crate::network::{decode_erasure_chunks, encode_erasure_chunks};
use crate::types::{PrunedTransaction, SignedTransaction};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--mcp") {
        mcp::run_mcp_stdio_server();
        return;
    }
    if args.iter().any(|arg| arg == "--node") {
        let mut validator_id = 0u16;
        let mut p2p_addr = "0.0.0.0:9000".to_string();
        let default_port = std::env::var("PORT").unwrap_or_else(|_| "8545".to_string());
        let mut rpc_addr = format!("0.0.0.0:{default_port}");
        let mut peers: Vec<String> = Vec::new();
        let mut testnet = false;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--testnet" => {
                    testnet = true;
                }
                "--validator-id" if i + 1 < args.len() => {
                    validator_id = args[i + 1].parse().unwrap_or(0);
                    i += 1;
                }
                "--p2p-addr" if i + 1 < args.len() => {
                    p2p_addr = args[i + 1].clone();
                    i += 1;
                }
                "--rpc-addr" if i + 1 < args.len() => {
                    rpc_addr = args[i + 1].clone();
                    i += 1;
                }
                "--peers" if i + 1 < args.len() => {
                    peers = args[i + 1]
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    i += 1;
                }
                _ => {}
            }
            i += 1;
        }
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(node::run_validator_node(node::NodeConfig {
            validator_id,
            num_validators: 4,
            p2p_addr,
            rpc_addr,
            peers,
            testnet,
        }))
        .expect("validator node failed");
        return;
    }

    println!("============================================================");
    println!("  QuantaDAG: Proof-Folded, Zero-Signature L1                ");
    println!("  Post-Quantum (NIST ML-DSA-65 + WOTS+) + BLAKE3 + DAG      ");
    println!("============================================================\n");

    let num_txs = 1_000;
    let num_accounts = num_txs * 2;
    let num_validators = 4;
    let batch_size = 250;

    // 1. Generate Post-Quantum ML-DSA-65 Accounts + Validator Keys
    let t0 = Instant::now();
    let keypairs: Vec<PqKeypair> = (0..num_accounts)
        .into_par_iter()
        .map(|_| PqKeypair::generate())
        .collect();
    let validators: Vec<PqKeypair> = (0..num_validators).map(|_| PqKeypair::generate()).collect();
    let validator_pubkeys: Vec<Vec<u8>> = validators
        .iter()
        .map(|kp| kp.verifying_key_bytes().to_vec())
        .collect();
    let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[1] Generated {num_accounts} ML-DSA-65 keypairs + {num_validators} validator keys in {keygen_ms:.2} ms (parallel across {} threads)",
        rayon::current_num_threads()
    );

    // 2. Initialize Genesis State
    let mut executor = ParallelExecutor::new();
    for kp in &keypairs {
        executor.genesis_mint(kp.address(), 10_000);
    }
    let initial_supply = executor.total_supply();

    // 3. Sign Transactions (1,000 disjoint sender->recipient pairs)
    let t1 = Instant::now();
    let signed_txs: Vec<SignedTransaction> = (0..num_txs)
        .into_par_iter()
        .map(|i| {
            let sender_idx = i * 2;
            let recip_idx = i * 2 + 1;
            SignedTransaction::sign_transfer(
                &keypairs[sender_idx],
                keypairs[recip_idx].address(),
                10,
                0,
            )
        })
        .collect();
    let sign_ms = t1.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[2] Signed {num_txs} ML-DSA-44 transactions in {sign_ms:.2} ms ({:.0} tx/s)",
        num_txs as f64 / (sign_ms / 1000.0)
    );

    // 4. Edge Ingress: Parallel PQC Verification + Signature Folding & Pruning + Erasure Coding
    let t2 = Instant::now();
    let mut folded_batches = Vec::new();
    let mut batch_store: HashMap<Hash32, Vec<PrunedTransaction>> = HashMap::new();
    let mut total_raw_bytes = 0usize;
    let mut total_pruned_bytes = 0usize;

    for chunk in signed_txs.chunks(batch_size) {
        let folded = verify_and_fold_batch(chunk.to_vec())
            .expect("all valid ML-DSA-44 signatures must verify");
        total_raw_bytes += folded.raw_ingress_bytes;
        total_pruned_bytes += folded.pruned_payload_bytes;

        // Erasure-code pruned batch (4 data shards + 1 parity shard) and recover with 1 dropped shard
        let serialized = bincode::serialize(&folded.pruned_txs).unwrap();
        let mut chunks = encode_erasure_chunks(folded.commitment.batch_id, &serialized, 4);
        chunks.remove(0); // simulate 20% shard loss
        let recovered_bytes = decode_erasure_chunks(&chunks).expect("parity recovery succeeds");
        let recovered_txs: Vec<PrunedTransaction> = bincode::deserialize(&recovered_bytes).unwrap();

        batch_store.insert(folded.commitment.batch_id, recovered_txs);
        folded_batches.push(folded.commitment);
    }
    let fold_ms = t2.elapsed().as_secs_f64() * 1000.0;
    let verify_tps = num_txs as f64 / (fold_ms / 1000.0);
    let reduction_pct = (1.0 - (total_pruned_bytes as f64 / total_raw_bytes as f64)) * 100.0;

    println!(
        "[3] Edge PQC Verify + Fold + Erasure-Recover ({num_txs} sigs): {fold_ms:.2} ms ({verify_tps:.0} verifications/s)"
    );
    println!(
        "    Bandwidth Saved by Pruning Raw Signatures: {:.2} MB -> {:.2} KB ({reduction_pct:.1}% reduction)",
        total_raw_bytes as f64 / (1024.0 * 1024.0),
        total_pruned_bytes as f64 / 1024.0
    );

    // 5. Uncertified DAG Consensus (4 Validators, 4 Rounds)
    let t3 = Instant::now();
    let mut dag = UncertifiedDag::new(num_validators);
    let mut prev_round_ids: Vec<Hash32> = Vec::new();
    let mut finalized_blocks = Vec::new();

    for round in 0..4u64 {
        let mut current_round_ids = Vec::new();
        for author in 0..num_validators as ValidatorId {
            let batches = if round == 0 {
                vec![folded_batches[author as usize].clone()]
            } else {
                vec![]
            };
            let vertex = DagVertex::new_signed(
                round,
                author,
                prev_round_ids.clone(),
                batches,
                &validators[author as usize],
            );
            current_round_ids.push(vertex.id);
            let committed = dag
                .insert_signed_vertex(vertex, &validator_pubkeys)
                .expect("valid ML-DSA-65 validator signature");
            finalized_blocks.extend(committed);
        }
        prev_round_ids = current_round_ids;
    }
    let dag_ms = t3.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[4] Uncertified DAG Consensus finalized {} canonical block(s) in {dag_ms:.3} ms (chain len: {})",
        finalized_blocks.len(),
        dag.chain().len()
    );

    // 6. Parallel Object-Centric Execution
    let t4 = Instant::now();
    let mut total_exec_txs = 0usize;
    let mut total_waves = 0usize;
    for block in &finalized_blocks {
        let mut block_txs = Vec::new();
        for batch in &block.ordered_batches {
            if let Some(txs) = batch_store.get(&batch.batch_id) {
                block_txs.extend(txs.clone());
            }
        }
        let metrics = executor.execute_block(&block_txs);
        total_exec_txs += metrics.succeeded_txs;
        total_waves += metrics.parallel_waves;
        let _ = (block.sequence, block.anchor_round, block.anchor_vertex, metrics.total_txs);
    }
    let exec_ms = t4.elapsed().as_secs_f64() * 1000.0;
    let final_supply = executor.total_supply();
    assert_eq!(initial_supply, final_supply, "supply conservation violated");

    println!(
        "[5] Parallel Execution: {total_exec_txs} txs in {total_waves} wave(s), {exec_ms:.3} ms"
    );
    println!(
        "    Final State Root: 0x{}...",
        executor.state_root()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    println!("    Supply Invariant Verified: {initial_supply} == {final_supply}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_to_end_pq_dag_pipeline_preserves_state() {
        let kp_a = PqKeypair::generate();
        let kp_b = PqKeypair::generate();

        let mut exec = ParallelExecutor::new();
        exec.genesis_mint(kp_a.address(), 1_000);
        exec.genesis_mint(kp_b.address(), 500);

        let tx = SignedTransaction::sign_transfer(&kp_a, kp_b.address(), 250, 0);
        let folded = verify_and_fold_batch(vec![tx]).expect("folding succeeds");
        assert!(folded.pruned_payload_bytes < folded.raw_ingress_bytes);

        let mut dag = UncertifiedDag::new(4);
        let mut parents = vec![];
        let mut committed = vec![];
        for r in 0..3u64 {
            let mut next_parents = vec![];
            for author in 0..4u16 {
                let batches = if r == 0 && author == 0 {
                    vec![folded.commitment.clone()]
                } else {
                    vec![]
                };
                let v = DagVertex::new(r, author, parents.clone(), batches);
                next_parents.push(v.id);
                committed.extend(dag.insert_vertex(v));
            }
            parents = next_parents;
        }

        assert_eq!(committed.len(), 1);
        assert_eq!(committed[0].ordered_batches.len(), 1);

        let metrics = exec.execute_block(&folded.pruned_txs);
        assert_eq!(metrics.succeeded_txs, 1);
        assert_eq!(exec.balance_of(&kp_a.address()), 750);
        assert_eq!(exec.balance_of(&kp_b.address()), 750);
        assert_eq!(exec.total_supply(), 1_500);
    }
}
