# pq-dag-chain

A Rust Layer-1 blockchain prototype combining **NIST FIPS 204 post-quantum cryptography (`ML-DSA-44`)**, **hash-based WOTS+ quantum fallback**, **edge signature folding & pruning**, **erasure-coded dissemination**, **Uncertified DAG consensus**, and **parallel object-centric execution**, with a built-in **MCP (Model Context Protocol)** server for **Hermes Agent**.

## Architecture
- `src/crypto.rs` — `ML-DSA-44` signing/verification + `WOTS+` (`BLAKE3`) quantum fallback.
- `src/folding.rs` — Parallel `rayon` edge verification + constant-size `FoldedBatchCommitment` + raw signature pruning (**~95.9% bandwidth reduction**).
- `src/network.rs` — `k`-of-`(k+1)` XOR-parity erasure-coded chunking & recovery.
- `src/dag.rs` — `UncertifiedDag` consensus with Byzantine equivocation detection and causal linearization.
- `src/execution.rs` — Conflict-free wave scheduler & `rayon` parallel executor with `BLAKE3` state roots.
- `src/mcp.rs` — Standard MCP `stdio` JSON-RPC 2.0 server (`--mcp`) for AI agents.

## Quick Start

```bash
# Run unit & Byzantine DST simulation tests
cargo test

# Run the release benchmark
cargo run --release

# Start the MCP stdio server (for Hermes Agent)
cargo build --release
./target/release/pq-dag-chain --mcp
```

## Hermes Agent MCP Integration
See [`hermes/mcp_config.json`](hermes/mcp_config.json) and [`hermes/SKILL.md`](hermes/SKILL.md).
