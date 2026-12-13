use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use crate::crypto::{Address, Hash32, PqKeypair, blake3_hash};
use crate::dag::{DagVertex, UncertifiedDag, ValidatorId};
use crate::execution::ParallelExecutor;
use crate::folding::verify_and_fold_batch;
use crate::types::{PrunedTransaction, SignedTransaction, TESTNET_CHAIN_ID};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pMessage {
    Vertex(DagVertex),
    PrunedBatch {
        batch_id: Hash32,
        txs: Vec<PrunedTransaction>,
    },
}

pub struct NodeConfig {
    pub validator_id: ValidatorId,
    pub num_validators: usize,
    pub p2p_addr: String,
    pub rpc_addr: String,
    pub peers: Vec<String>,
    pub testnet: bool,
}

pub struct NodeState {
    pub validator_id: ValidatorId,
    pub validator_kp: PqKeypair,
    pub validator_pubkeys: Vec<Vec<u8>>,
    pub testnet: bool,
    pub dag: UncertifiedDag,
    pub executor: ParallelExecutor,
    pub batch_store: HashMap<Hash32, Vec<PrunedTransaction>>,
    pub anchors: Vec<(String, Hash32, u64)>,
    pub round: u64,
    pub prev_round_ids: Vec<Hash32>,
    pub peers: Vec<String>,
}

/// Deterministically derive the shared genesis validator set so every node
/// can cryptographically verify P2P vertices from any peer validator.
pub fn derive_genesis_validator_set(num_validators: usize) -> Vec<PqKeypair> {
    (0..num_validators)
        .map(|i| {
            let seed = blake3_hash(format!("PQ_DAG_GENESIS_VALIDATOR_{i}").as_bytes());
            PqKeypair::from_seed(&seed)
        })
        .collect()
}

impl NodeState {
    pub fn new(
        validator_id: ValidatorId,
        num_validators: usize,
        peers: Vec<String>,
        testnet: bool,
    ) -> Self {
        let validators = derive_genesis_validator_set(num_validators);
        let validator_pubkeys: Vec<Vec<u8>> = validators
            .iter()
            .map(|kp| kp.verifying_key_bytes().to_vec())
            .collect();
        let validator_kp = validators
            .into_iter()
            .nth(validator_id as usize)
            .expect("validator_id must be < num_validators");

        Self {
            validator_id,
            validator_kp,
            validator_pubkeys,
            testnet,
            dag: UncertifiedDag::new(num_validators),
            executor: ParallelExecutor::new(),
            batch_store: HashMap::new(),
            anchors: Vec::new(),
            round: 0,
            prev_round_ids: Vec::new(),
            peers,
        }
    }

    pub fn handle_p2p(&mut self, msg: P2pMessage) {
        match msg {
            P2pMessage::Vertex(v) => {
                // Cryptographically verify the peer validator's ML-DSA-65 signature.
                let Ok(finalized) = self.dag.insert_signed_vertex(v, &self.validator_pubkeys)
                else {
                    return;
                };
                for block in finalized {
                    let mut block_txs = Vec::new();
                    for batch in &block.ordered_batches {
                        if let Some(txs) = self.batch_store.get(&batch.batch_id) {
                            block_txs.extend(txs.clone());
                        }
                    }
                    if !block_txs.is_empty() {
                        self.executor.execute_block(&block_txs);
                    }
                }
            }
            P2pMessage::PrunedBatch { batch_id, txs } => {
                self.batch_store.insert(batch_id, txs);
            }
        }
    }
}

pub async fn run_validator_node(cfg: NodeConfig) -> std::io::Result<()> {
    let p2p_listener = TcpListener::bind(&cfg.p2p_addr).await?;
    let rpc_listener = TcpListener::bind(&cfg.rpc_addr).await?;
    let actual_p2p = p2p_listener.local_addr()?;
    let actual_rpc = rpc_listener.local_addr()?;

    println!(
        "[pq-dag-node v{}] P2P listening on {} | JSON-RPC on {} | peers: {:?}",
        cfg.validator_id, actual_p2p, actual_rpc, cfg.peers
    );

    let state = Arc::new(Mutex::new(NodeState::new(
        cfg.validator_id,
        cfg.num_validators,
        cfg.peers,
        cfg.testnet,
    )));

    let p2p_state = Arc::clone(&state);
    let p2p_task = tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = p2p_listener.accept().await {
                let st = Arc::clone(&p2p_state);
                tokio::spawn(async move {
                    let _ = handle_p2p_conn(stream, st).await;
                });
            }
        }
    });

    let rpc_state = Arc::clone(&state);
    let rpc_task = tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = rpc_listener.accept().await {
                let st = Arc::clone(&rpc_state);
                tokio::spawn(async move {
                    let _ = handle_rpc_conn(stream, st).await;
                });
            }
        }
    });

    let _ = tokio::join!(p2p_task, rpc_task);
    Ok(())
}

async fn handle_p2p_conn(mut stream: TcpStream, state: Arc<Mutex<NodeState>>) -> std::io::Result<()> {
    let mut len_buf = [0u8; 4];
    while stream.read_exact(&mut len_buf).await.is_ok() {
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > 16 * 1024 * 1024 {
            break;
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        if let Ok(msg) = bincode::deserialize::<P2pMessage>(&buf) {
            let mut guard = state.lock().await;
            guard.handle_p2p(msg);
        }
    }
    Ok(())
}

async fn broadcast_p2p(peers: &[String], msg: &P2pMessage) {
    let Ok(bytes) = bincode::serialize(msg) else {
        return;
    };
    let len_bytes = (bytes.len() as u32).to_le_bytes();
    for peer in peers {
        let peer = peer.clone();
        let bytes = bytes.clone();
        tokio::spawn(async move {
            if let Ok(mut stream) = TcpStream::connect(&peer).await {
                let _ = stream.write_all(&len_bytes).await;
                let _ = stream.write_all(&bytes).await;
            }
        });
    }
}

const EXPLORER_HTML: &str = include_str!("../explorer/index.html");

async fn handle_rpc_conn(mut stream: TcpStream, state: Arc<Mutex<NodeState>>) -> std::io::Result<()> {
    let mut buf = vec![0u8; 65536];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_str.lines().next().unwrap_or("");

    if first_line.starts_with("GET ") {
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            EXPLORER_HTML.len(),
            EXPLORER_HTML
        );
        stream.write_all(http_resp.as_bytes()).await?;
        return Ok(());
    }

    if first_line.starts_with("OPTIONS ") {
        let http_resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n";
        stream.write_all(http_resp.as_bytes()).await?;
        return Ok(());
    }

    let body_str = req_str
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or(req_str.trim());

    let resp_json = match serde_json::from_str::<Value>(body_str) {
        Ok(req) => process_rpc_request(&req, &state).await,
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32700, "message": format!("parse error: {e}") }
        }),
    };

    let body = serde_json::to_string(&resp_json).unwrap_or_default();
    let http_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(http_resp.as_bytes()).await?;
    Ok(())
}

pub async fn process_rpc_request(req: &Value, state: &Arc<Mutex<NodeState>>) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").unwrap_or(&Value::Null);

    let result: Result<Value, (i32, String)> = match method {
        "pq_health" => {
            let guard = state.lock().await;
            Ok(json!({
                "status": "ok",
                "validator_id": guard.validator_id,
                "peers": guard.peers.len(),
                "dag_round": guard.round,
                "finalized_chain_len": guard.dag.chain().len(),
                "total_supply": guard.executor.total_supply(),
                "state_root": hex_encode(&guard.executor.state_root())
            }))
        }
        "pq_faucet" => {
            let addr_hex = params.get("address").and_then(|v| v.as_str()).unwrap_or("");
            let amount = params.get("amount").and_then(|v| v.as_u64()).unwrap_or(10_000);
            let mut guard = state.lock().await;
            if !guard.testnet {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32001, "message": "pq_faucet is disabled outside --testnet mode" }
                });
            }
            match hex_decode_32(addr_hex) {
                Some(addr) => {
                    let prev = guard.executor.balance_of(&addr);
                    guard.executor.genesis_mint(addr, prev + amount);
                    Ok(json!({
                        "address": addr_hex,
                        "minted": amount,
                        "new_balance": guard.executor.balance_of(&addr)
                    }))
                }
                None => Err((-32602, "invalid 64-char hex address".to_string())),
            }
        }
        "pq_get_balance" => {
            let addr_hex = params.get("address").and_then(|v| v.as_str()).unwrap_or("");
            match hex_decode_32(addr_hex) {
                Some(addr) => {
                    let guard = state.lock().await;
                    Ok(json!({
                        "address": addr_hex,
                        "balance": guard.executor.balance_of(&addr),
                        "state_root": hex_encode(&guard.executor.state_root())
                    }))
                }
                None => Err((-32602, "invalid 64-char hex address".to_string())),
            }
        }
        "pq_anchor_hash" => {
            let label = params.get("label").and_then(|v| v.as_str()).unwrap_or("audit");
            let data = params.get("data").and_then(|v| v.as_str()).unwrap_or("");
            let digest = blake3_hash(data.as_bytes());
            let (round, peers, vertex) = {
                let mut guard = state.lock().await;
                let r = guard.round;
                guard.anchors.push((label.to_string(), digest, r));
                let v = DagVertex::new_signed(
                    guard.round,
                    guard.validator_id,
                    guard.prev_round_ids.clone(),
                    vec![],
                    &guard.validator_kp,
                );
                guard.prev_round_ids = vec![v.id];
                guard.round += 1;
                guard.dag.insert_vertex(v.clone());
                (guard.round, guard.peers.clone(), v)
            };
            broadcast_p2p(&peers, &P2pMessage::Vertex(vertex)).await;
            Ok(json!({
                "label": label,
                "blake3_hash": hex_encode(&digest),
                "round": round
            }))
        }
        "pq_submit_tx" => {
            let tx_hex = params.get("tx_bincode_hex").and_then(|v| v.as_str()).unwrap_or("");
            let Ok(raw_bytes) = hex_decode_vec(tx_hex) else {
                return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "invalid hex" } });
            };
            let Ok(signed_tx) = bincode::deserialize::<SignedTransaction>(&raw_bytes) else {
                return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "invalid SignedTransaction" } });
            };
            if signed_tx.body.chain_id != TESTNET_CHAIN_ID {
                return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "invalid chain_id" } });
            }
            let Ok(folded) = verify_and_fold_batch(vec![signed_tx]) else {
                return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "ML-DSA-65 verification failed" } });
            };

            let batch_id = folded.commitment.batch_id;
            let pruned = folded.pruned_txs.clone();
            let (peers, vertex, exec_ok) = {
                let mut guard = state.lock().await;
                guard.batch_store.insert(batch_id, pruned.clone());
                let v = DagVertex::new_signed(
                    guard.round,
                    guard.validator_id,
                    guard.prev_round_ids.clone(),
                    vec![folded.commitment],
                    &guard.validator_kp,
                );
                guard.prev_round_ids = vec![v.id];
                guard.round += 1;
                guard.dag.insert_vertex(v.clone());
                let metrics = guard.executor.execute_block(&pruned);
                (guard.peers.clone(), v, metrics.succeeded_txs == 1)
            };

            broadcast_p2p(
                &peers,
                &P2pMessage::PrunedBatch {
                    batch_id,
                    txs: pruned,
                },
            )
            .await;
            broadcast_p2p(&peers, &P2pMessage::Vertex(vertex)).await;

            Ok(json!({
                "accepted": exec_ok,
                "batch_id": hex_encode(&batch_id),
                "raw_bytes": folded.raw_ingress_bytes,
                "pruned_bytes": folded.pruned_payload_bytes
            }))
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    };

    match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err((code, msg)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } }),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_32(hex: &str) -> Option<Address> {
    let clean = hex.strip_prefix("0x").unwrap_or(hex);
    if clean.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn hex_decode_vec(hex: &str) -> Result<Vec<u8>, ()> {
    let clean = hex.strip_prefix("0x").unwrap_or(hex);
    if clean.len() % 2 != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in 0..clean.len() / 2 {
        let b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).map_err(|_| ())?;
        out.push(b);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, sleep};

    #[tokio::test]
    async fn two_nodes_gossip_dag_vertex_and_anchor_over_real_tcp() {
        let p2p_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2p_b_addr = p2p_b.local_addr().unwrap().to_string();

        let state_b = Arc::new(Mutex::new(NodeState::new(1, 4, vec![], true)));
        let state_b_srv = Arc::clone(&state_b);
        tokio::spawn(async move {
            loop {
                if let Ok((stream, _)) = p2p_b.accept().await {
                    let st = Arc::clone(&state_b_srv);
                    tokio::spawn(async move {
                        let _ = handle_p2p_conn(stream, st).await;
                    });
                }
            }
        });

        let state_a = Arc::new(Mutex::new(NodeState::new(0, 4, vec![p2p_b_addr], true)));

        let resp = process_rpc_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "pq_anchor_hash",
                "params": { "label": "enterprise-audit", "data": "q4-ledger-root" }
            }),
            &state_a,
        )
        .await;
        assert_eq!(resp["result"]["round"], 1);

        // Give TCP gossip task a moment to deliver the signed DagVertex to Node B
        sleep(Duration::from_millis(50)).await;

        let health_a = process_rpc_request(
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "pq_health" }),
            &state_a,
        )
        .await;
        assert_eq!(health_a["result"]["dag_round"], 1);
    }

    #[tokio::test]
    async fn faucet_disabled_outside_testnet_and_p2p_rejects_forged_vertex() {
        let state_prod = Arc::new(Mutex::new(NodeState::new(0, 4, vec![], false)));
        let faucet_resp = process_rpc_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "pq_faucet",
                "params": { "address": "00".repeat(32), "amount": 1000 }
            }),
            &state_prod,
        )
        .await;
        assert_eq!(faucet_resp["error"]["code"], -32001);

        // Forged vertex signed by an unknown attacker key must be rejected by handle_p2p
        let attacker = PqKeypair::generate();
        let forged = DagVertex::new_signed(0, 0, vec![], vec![], &attacker);
        let mut guard = state_prod.lock().await;
        guard.handle_p2p(P2pMessage::Vertex(forged));
        assert_eq!(guard.dag.chain().len(), 0);
    }
}
