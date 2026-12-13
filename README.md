# QuantaDAG (`quanta-dag`)

A Rust Layer-1 blockchain combining **NIST FIPS 204 post-quantum cryptography (`ML-DSA-65`)**, **hash-based WOTS+ quantum fallback**, **edge signature folding & pruning**, **erasure-coded dissemination**, **Uncertified DAG consensus**, **parallel object-centric execution**, an **embedded Testnet Explorer**, and a built-in **MCP (Model Context Protocol)** server for **Hermes Agent**.

## Architecture
- `src/crypto.rs` — `ML-DSA-65` signing/verification + `WOTS+` (`BLAKE3`) quantum fallback.
- `src/folding.rs` — Parallel `rayon` edge verification + constant-size `FoldedBatchCommitment` + raw signature pruning (**~97.1% bandwidth reduction**).
- `src/network.rs` — `k`-of-`(k+1)` XOR-parity erasure-coded chunking & recovery.
- `src/dag.rs` — `UncertifiedDag` consensus with `ML-DSA-65` signed vertices, Byzantine equivocation detection, and causal linearization.
- `src/execution.rs` — Conflict-free wave scheduler & `rayon` parallel executor with `BLAKE3` state roots.
- `src/node.rs` — Multi-node `tokio` P2P gossip, HTTP JSON-RPC 2.0, and embedded Testnet Explorer (`explorer/index.html`).
- `src/storage.rs` — `BLAKE3`-checksummed disk snapshot persistence.
- `src/mcp.rs` — Standard MCP `stdio` JSON-RPC 2.0 server (`--mcp`) for AI agents.

## Quick Start

```bash
# Run unit, security & Byzantine DST simulation tests
cargo test

# Run the release benchmark
cargo run --release

# Launch a local Testnet node + Explorer UI at http://127.0.0.1:8545
cargo run -- --node --testnet --validator-id 0 --p2p-addr 127.0.0.1:9000 --rpc-addr 127.0.0.1:8545

# Launch 4-validator Docker Testnet
docker compose up --build

# Start the MCP stdio server (for Hermes Agent)
cargo build --release
./target/release/quanta-dag --mcp
```

## Hermes Agent MCP Integration
See [`hermes/mcp_config.json`](hermes/mcp_config.json) and [`hermes/SKILL.md`](hermes/SKILL.md).
