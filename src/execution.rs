use std::collections::{HashMap, HashSet};

use rayon::prelude::*;

use crate::crypto::{Address, CryptoPolicy, CryptoScheme, Hash32};
use crate::folding::compute_merkle_root;
use crate::types::{ObjectId, PrunedTransaction};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AccountState {
    pub balance: u64,
    pub nonce: u64,
    pub policy: CryptoPolicy,
}

#[derive(Debug, Default)]
pub struct ExecutionMetrics {
    pub total_txs: usize,
    pub succeeded_txs: usize,
    pub failed_txs: usize,
    pub parallel_waves: usize,
}

/// Object-Centric Parallel Execution Engine.
///
/// Groups transactions into conflict-free waves using their declared
/// `read_objects` / `write_objects` sets and executes each wave concurrently
/// across CPU cores via `rayon`.
pub struct ParallelExecutor {
    accounts: HashMap<Address, AccountState>,
}

impl ParallelExecutor {
    pub fn new() -> Self {
        Self {
            accounts: HashMap::new(),
        }
    }

    pub fn genesis_mint(&mut self, addr: Address, amount: u64) {
        self.accounts.insert(
            addr,
            AccountState {
                balance: amount,
                nonce: 0,
                policy: CryptoPolicy {
                    primary_scheme: CryptoScheme::MlDsa65,
                    fallback_key_hash: None,
                },
            },
        );
    }

    pub fn balance_of(&self, addr: &Address) -> u64 {
        self.accounts.get(addr).map(|a| a.balance).unwrap_or(0)
    }

    pub fn total_supply(&self) -> u128 {
        self.accounts.values().map(|a| a.balance as u128).sum()
    }

    pub fn export_accounts(&self) -> Vec<(Address, AccountState)> {
        let mut out: Vec<(Address, AccountState)> =
            self.accounts.iter().map(|(k, v)| (*k, v.clone())).collect();
        out.sort_by_key(|(addr, _)| *addr);
        out
    }

    pub fn restore_accounts(&mut self, entries: Vec<(Address, AccountState)>) {
        self.accounts = entries.into_iter().collect();
    }

    /// Schedule transactions into conflict-free parallel waves and execute them.
    pub fn execute_block(&mut self, txs: &[PrunedTransaction]) -> ExecutionMetrics {
        let waves = schedule_conflict_free_waves(txs);
        let mut metrics = ExecutionMetrics {
            total_txs: txs.len(),
            parallel_waves: waves.len(),
            ..Default::default()
        };

        for wave in waves {
            // Prepare isolated per-tx snapshots for lock-free parallel evaluation.
            let snapshots: Vec<(usize, Option<AccountState>, Option<AccountState>)> = wave
                .iter()
                .map(|&idx| {
                    let tx = &txs[idx].body;
                    (
                        idx,
                        self.accounts.get(&tx.sender).cloned(),
                        self.accounts.get(&tx.recipient).cloned(),
                    )
                })
                .collect();

            // Execute wave in parallel across CPU cores.
            let results: Vec<(usize, bool, Option<(Address, AccountState, Address, AccountState)>)> =
                snapshots
                    .into_par_iter()
                    .map(|(idx, sender_opt, recip_opt)| {
                        let tx = &txs[idx].body;
                        if tx.sender == tx.recipient {
                            return (idx, false, None);
                        }
                        let Some(mut sender) = sender_opt else {
                            return (idx, false, None);
                        };
                        // Enforce account-level crypto-agile policy.
                        if sender.policy.primary_scheme != CryptoScheme::MlDsa65
                            && sender.policy.fallback_key_hash.is_none()
                        {
                            return (idx, false, None);
                        }
                        if sender.nonce != tx.nonce || sender.balance < tx.amount {
                            return (idx, false, None);
                        }
                        let mut recipient = recip_opt.unwrap_or(AccountState {
                            balance: 0,
                            nonce: 0,
                            policy: CryptoPolicy {
                                primary_scheme: CryptoScheme::MlDsa65,
                                fallback_key_hash: None,
                            },
                        });
                        sender.balance -= tx.amount;
                        sender.nonce += 1;
                        recipient.balance += tx.amount;
                        (idx, true, Some((tx.sender, sender, tx.recipient, recipient)))
                    })
                    .collect();

            for (_, ok, update) in results {
                if ok {
                    metrics.succeeded_txs += 1;
                    if let Some((s_addr, s_state, r_addr, r_state)) = update {
                        self.accounts.insert(s_addr, s_state);
                        self.accounts.insert(r_addr, r_state);
                    }
                } else {
                    metrics.failed_txs += 1;
                }
            }
        }

        metrics
    }

    /// Compute deterministic BLAKE3 state root over all accounts.
    pub fn state_root(&self) -> Hash32 {
        let mut entries: Vec<(&Address, &AccountState)> = self.accounts.iter().collect();
        entries.sort_by_key(|(addr, _)| *addr);
        let leaves: Vec<Hash32> = entries
            .into_iter()
            .map(|(addr, st)| {
                let mut h = blake3::Hasher::new();
                h.update(addr);
                h.update(&st.balance.to_le_bytes());
                h.update(&st.nonce.to_le_bytes());
                *h.finalize().as_bytes()
            })
            .collect();
        compute_merkle_root(&leaves)
    }
}

/// Greedily pack transactions into waves where no two transactions in the same
/// wave share a write-object or read-write conflict.
fn schedule_conflict_free_waves(txs: &[PrunedTransaction]) -> Vec<Vec<usize>> {
    let mut waves: Vec<Vec<usize>> = Vec::new();
    let mut wave_writes: Vec<HashSet<ObjectId>> = Vec::new();
    let mut wave_reads: Vec<HashSet<ObjectId>> = Vec::new();

    for (idx, tx) in txs.iter().enumerate() {
        let writes = &tx.body.write_objects;
        let reads = &tx.body.read_objects;

        let mut placed = false;
        for w_idx in 0..waves.len() {
            let has_write_conflict = writes
                .iter()
                .any(|obj| wave_writes[w_idx].contains(obj) || wave_reads[w_idx].contains(obj));
            let has_read_conflict = reads.iter().any(|obj| wave_writes[w_idx].contains(obj));

            if !has_write_conflict && !has_read_conflict {
                waves[w_idx].push(idx);
                wave_writes[w_idx].extend(writes.iter().copied());
                wave_reads[w_idx].extend(reads.iter().copied());
                placed = true;
                break;
            }
        }

        if !placed {
            waves.push(vec![idx]);
            wave_writes.push(writes.iter().copied().collect());
            wave_reads.push(reads.iter().copied().collect());
        }
    }

    waves
}
