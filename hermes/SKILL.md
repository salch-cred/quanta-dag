---
name: quanta-dag
description: Interact with the post-quantum QuantaDAG Layer-1 via MCP to create ML-DSA-65 wallets, send signature-pruned transfers, anchor BLAKE3 audit hashes, and query state.
---

# QuantaDAG Skill (for Hermes Agent)

Use the `quanta-dag` MCP server tools whenever you need quantum-safe identity, tamper-proof audit anchoring, or high-speed agent-to-agent transfers:

1. **`pq_create_wallet`**: Create a NIST FIPS 204 `ML-DSA-65` wallet (`name`, optional `initial_balance`).
2. **`pq_transfer`**: Sign a transfer with `ML-DSA-65`, fold and prune the raw signature at the edge, finalize through the Uncertified DAG, and execute in parallel (`from_wallet`, `to_address`, `amount`).
3. **`pq_anchor_hash`**: Hash any skill definition, memory summary, or task output with `BLAKE3` and anchor it on-chain (`label`, `data`).
4. **`pq_get_state`**: Check account balance, total supply, DAG height, and `BLAKE3` state root (`address` optional).
