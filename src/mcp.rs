use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::crypto::{Address, Hash32, PqKeypair, blake3_hash};
use crate::dag::{DagVertex, UncertifiedDag};
use crate::execution::ParallelExecutor;
use crate::folding::verify_and_fold_batch;
use crate::storage::{NodeSnapshot, load_snapshot, save_snapshot};
use crate::types::SignedTransaction;

pub struct McpNodeState {
    executor: ParallelExecutor,
    dag: UncertifiedDag,
    validators: Vec<PqKeypair>,
    validator_pubkeys: Vec<Vec<u8>>,
    wallets: HashMap<String, PqKeypair>,
    nonces: HashMap<Address, u64>,
    anchors: Vec<(String, Hash32, u64)>,
    round: u64,
    prev_round_ids: Vec<Hash32>,
    snapshot_path: Option<PathBuf>,
}

impl McpNodeState {
    pub fn new() -> Self {
        Self::with_persistence(None)
    }

    pub fn with_persistence(snapshot_path: Option<PathBuf>) -> Self {
        let validators: Vec<PqKeypair> = (0..4).map(|_| PqKeypair::generate()).collect();
        let validator_pubkeys: Vec<Vec<u8>> = validators
            .iter()
            .map(|kp| kp.verifying_key_bytes().to_vec())
            .collect();

        let mut node = Self {
            executor: ParallelExecutor::new(),
            dag: UncertifiedDag::new(4),
            validators,
            validator_pubkeys,
            wallets: HashMap::new(),
            nonces: HashMap::new(),
            anchors: Vec::new(),
            round: 0,
            prev_round_ids: Vec::new(),
            snapshot_path,
        };

        if let Some(ref path) = node.snapshot_path
            && path.exists()
            && let Ok(snap) = load_snapshot(path)
        {
            node.round = snap.round;
            node.anchors = snap.anchors;
            node.executor.restore_accounts(snap.accounts);
        }
        node
    }

    fn persist(&self) {
        if let Some(ref path) = self.snapshot_path {
            let snap = NodeSnapshot {
                round: self.round,
                accounts: self.executor.export_accounts(),
                anchors: self.anchors.clone(),
            };
            let _ = save_snapshot(path, &snap);
        }
    }

    pub fn handle_request(&mut self, req: &Value) -> Option<Value> {
        let method = req.get("method")?.as_str()?;
        let id = req.get("id").cloned();

        // Notifications have no id and expect no response.
        if method.starts_with("notifications/") || id.is_none() {
            return None;
        }
        let id = id.unwrap();

        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "pq-dag-chain-mcp",
                    "version": "0.1.0"
                }
            })),
            "tools/list" => Ok(tools_list_payload()),
            "tools/call" => self.handle_tool_call(req.get("params").unwrap_or(&Value::Null)),
            _ => Err((-32601, format!("method not found: {method}"))),
        };

        Some(match result {
            Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
            Err((code, msg)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": msg }
            }),
        })
    }

    fn handle_tool_call(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        let name = params
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or((-32602, "missing tool name".to_string()))?;
        let args = params.get("arguments").unwrap_or(&Value::Null);

        let text = match name {
            "pq_create_wallet" => self.tool_create_wallet(args)?,
            "pq_transfer" => self.tool_transfer(args)?,
            "pq_anchor_hash" => self.tool_anchor_hash(args)?,
            "pq_get_state" => self.tool_get_state(args)?,
            _ => return Err((-32602, format!("unknown tool: {name}"))),
        };

        Ok(json!({
            "content": [{ "type": "text", "text": text }]
        }))
    }

    fn tool_create_wallet(&mut self, args: &Value) -> Result<String, (i32, String)> {
        let name = args
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or((-32602, "missing 'name'".to_string()))?;
        let initial_balance = args
            .get("initial_balance")
            .and_then(|v| v.as_u64())
            .unwrap_or(10_000);

        if self.wallets.contains_key(name) {
            return Err((-32602, format!("wallet '{name}' already exists")));
        }

        let kp = PqKeypair::generate();
        let addr = kp.address();
        self.executor.genesis_mint(addr, initial_balance);
        self.nonces.insert(addr, 0);
        let addr_hex = hex_encode(&addr);
        self.wallets.insert(name.to_string(), kp);
        self.persist();

        Ok(json!({
            "wallet": name,
            "address": addr_hex,
            "scheme": "ML-DSA-65 (NIST FIPS 204 Level 3)",
            "balance": initial_balance
        })
        .to_string())
    }

    fn tool_transfer(&mut self, args: &Value) -> Result<String, (i32, String)> {
        let from_name = args
            .get("from_wallet")
            .and_then(|v| v.as_str())
            .ok_or((-32602, "missing 'from_wallet'".to_string()))?;
        let to_hex = args
            .get("to_address")
            .and_then(|v| v.as_str())
            .ok_or((-32602, "missing 'to_address'".to_string()))?;
        let amount = args
            .get("amount")
            .and_then(|v| v.as_u64())
            .ok_or((-32602, "missing 'amount'".to_string()))?;

        let to_addr = hex_decode_32(to_hex).ok_or((-32602, "invalid 'to_address' hex".to_string()))?;
        let kp = self
            .wallets
            .get(from_name)
            .ok_or((-32602, format!("unknown wallet '{from_name}'")))?;

        let sender_addr = kp.address();
        let nonce = *self.nonces.get(&sender_addr).unwrap_or(&0);
        let signed = SignedTransaction::sign_transfer(kp, to_addr, amount, nonce);
        let folded = verify_and_fold_batch(vec![signed])
            .map_err(|e| (-32000, format!("PQC verification failed: {e}")))?;

        // Advance 3 DAG rounds to finalize the folded commitment deterministically.
        let mut finalized_count = 0usize;
        for step in 0..3u64 {
            let mut next_parents = Vec::new();
            for author in 0..4u16 {
                let batches = if step == 0 && author == 0 {
                    vec![folded.commitment.clone()]
                } else {
                    vec![]
                };
                let v = DagVertex::new_signed(
                    self.round,
                    author,
                    self.prev_round_ids.clone(),
                    batches,
                    &self.validators[author as usize],
                );
                next_parents.push(v.id);
                finalized_count += self
                    .dag
                    .insert_signed_vertex(v, &self.validator_pubkeys)
                    .map_err(|e| (-32000, format!("validator sig error: {e}")))?
                    .len();
            }
            self.prev_round_ids = next_parents;
            self.round += 1;
        }

        let metrics = self.executor.execute_block(&folded.pruned_txs);
        if metrics.succeeded_txs == 1 {
            self.nonces.insert(sender_addr, nonce + 1);
            self.persist();
        }

        Ok(json!({
            "succeeded": metrics.succeeded_txs == 1,
            "raw_pqc_bytes": folded.raw_ingress_bytes,
            "pruned_consensus_bytes": folded.pruned_payload_bytes,
            "finalized_blocks_produced": finalized_count,
            "sender_balance": self.executor.balance_of(&sender_addr),
            "recipient_balance": self.executor.balance_of(&to_addr),
            "state_root": hex_encode(&self.executor.state_root())
        })
        .to_string())
    }

    fn tool_anchor_hash(&mut self, args: &Value) -> Result<String, (i32, String)> {
        let label = args
            .get("label")
            .and_then(|v| v.as_str())
            .ok_or((-32602, "missing 'label'".to_string()))?;
        let data = args
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or((-32602, "missing 'data'".to_string()))?;

        let digest = blake3_hash(data.as_bytes());
        self.anchors
            .push((label.to_string(), digest, self.round));
        self.persist();

        Ok(json!({
            "label": label,
            "blake3_hash": hex_encode(&digest),
            "anchored_at_round": self.round,
            "total_anchors": self.anchors.len(),
            "state_root": hex_encode(&self.executor.state_root())
        })
        .to_string())
    }

    fn tool_get_state(&self, args: &Value) -> Result<String, (i32, String)> {
        let addr_opt = args.get("address").and_then(|v| v.as_str());
        let balance = addr_opt
            .and_then(hex_decode_32)
            .map(|a| self.executor.balance_of(&a));

        Ok(json!({
            "queried_balance": balance,
            "total_supply": self.executor.total_supply(),
            "dag_round": self.round,
            "finalized_chain_len": self.dag.chain().len(),
            "total_anchors": self.anchors.len(),
            "state_root": hex_encode(&self.executor.state_root())
        })
        .to_string())
    }
}

pub fn run_mcp_stdio_server() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let state_path = std::env::var_os("PQ_DAG_STATE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("pq-dag-state.bin"));
    let mut state = McpNodeState::with_persistence(Some(state_path));

    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(resp) = state.handle_request(&req) {
            let _ = serde_json::to_writer(&mut out, &resp);
            let _ = out.write_all(b"\n");
            let _ = out.flush();
        }
    }
}

fn tools_list_payload() -> Value {
    json!({
        "tools": [
            {
                "name": "pq_create_wallet",
                "description": "Create a post-quantum ML-DSA-44 wallet on pq-dag-chain with an optional initial balance.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Local wallet alias (e.g. 'hermes-agent')" },
                        "initial_balance": { "type": "integer", "description": "Initial balance to mint (default 10000)" }
                    },
                    "required": ["name"]
                }
            },
            {
                "name": "pq_transfer",
                "description": "Sign a transfer with ML-DSA-44, fold & prune the signature, finalize via Uncertified DAG, and execute in parallel.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from_wallet": { "type": "string" },
                        "to_address": { "type": "string", "description": "64-char hex address" },
                        "amount": { "type": "integer" }
                    },
                    "required": ["from_wallet", "to_address", "amount"]
                }
            },
            {
                "name": "pq_anchor_hash",
                "description": "Compute a BLAKE3 hash of an agent skill, memory, or audit log and anchor it on pq-dag-chain.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "label": { "type": "string" },
                        "data": { "type": "string" }
                    },
                    "required": ["label", "data"]
                }
            },
            {
                "name": "pq_get_state",
                "description": "Query chain height, total supply, BLAKE3 state root, and optional account balance.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "address": { "type": "string", "description": "Optional 64-char hex address" }
                    }
                }
            }
        ]
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_32(hex: &str) -> Option<Hash32> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_stdio_protocol_and_tools_work_end_to_end() {
        let mut node = McpNodeState::new();

        let init = node
            .handle_request(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "pq-dag-chain-mcp");

        let w1 = node
            .handle_request(&json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "pq_create_wallet", "arguments": { "name": "hermes", "initial_balance": 5000 } }
            }))
            .unwrap();
        let w2 = node
            .handle_request(&json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "pq_create_wallet", "arguments": { "name": "worker", "initial_balance": 0 } }
            }))
            .unwrap();

        let w2_json: Value = serde_json::from_str(w2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let w2_addr = w2_json["address"].as_str().unwrap();

        let tx_res = node
            .handle_request(&json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {
                    "name": "pq_transfer",
                    "arguments": { "from_wallet": "hermes", "to_address": w2_addr, "amount": 750 }
                }
            }))
            .unwrap();
        let tx_json: Value = serde_json::from_str(tx_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(tx_json["succeeded"], true);
        assert_eq!(tx_json["sender_balance"], 4250);
        assert_eq!(tx_json["recipient_balance"], 750);
        assert!(tx_json["raw_pqc_bytes"].as_u64().unwrap() > tx_json["pruned_consensus_bytes"].as_u64().unwrap());

        let anchor_res = node
            .handle_request(&json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {
                    "name": "pq_anchor_hash",
                    "arguments": { "label": "hermes-skill-v1", "data": "skill-content-hash" }
                }
            }))
            .unwrap();
        assert!(anchor_res["result"]["content"][0]["text"].as_str().unwrap().contains("blake3_hash"));
        let _ = w1;
    }
}
