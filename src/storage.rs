use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{Address, Hash32, blake3_hash};
use crate::execution::AccountState;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Codec(#[from] bincode::Error),
    #[error("snapshot integrity check failed (BLAKE3 mismatch)")]
    CorruptedSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub round: u64,
    pub accounts: Vec<(Address, AccountState)>,
    pub anchors: Vec<(String, Hash32, u64)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ChecksummedEnvelope {
    payload: Vec<u8>,
    blake3_checksum: Hash32,
}

/// Atomically persist node state to disk with a BLAKE3 integrity checksum.
pub fn save_snapshot(path: &Path, snapshot: &NodeSnapshot) -> Result<(), StorageError> {
    let payload = bincode::serialize(snapshot)?;
    let blake3_checksum = blake3_hash(&payload);
    let envelope = ChecksummedEnvelope {
        payload,
        blake3_checksum,
    };
    let bytes = bincode::serialize(&envelope)?;

    let tmp_path = path.with_extension("tmp");
    fs::write(&tmp_path, bytes)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Load node state from disk and verify its BLAKE3 integrity checksum.
pub fn load_snapshot(path: &Path) -> Result<NodeSnapshot, StorageError> {
    let bytes = fs::read(path)?;
    let envelope: ChecksummedEnvelope = bincode::deserialize(&bytes)?;
    if blake3_hash(&envelope.payload) != envelope.blake3_checksum {
        return Err(StorageError::CorruptedSnapshot);
    }
    let snapshot: NodeSnapshot = bincode::deserialize(&envelope.payload)?;
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CryptoPolicy, CryptoScheme};

    #[test]
    fn snapshot_save_load_and_tamper_detection() {
        let dir = std::env::temp_dir();
        let path = dir.join("pq_dag_chain_test_snapshot.bin");

        let snap = NodeSnapshot {
            round: 42,
            accounts: vec![(
                [7u8; 32],
                AccountState {
                    balance: 9_999,
                    nonce: 3,
                    policy: CryptoPolicy {
                        primary_scheme: CryptoScheme::MlDsa65,
                        fallback_key_hash: None,
                    },
                },
            )],
            anchors: vec![("skill-v1".to_string(), [3u8; 32], 42)],
        };

        save_snapshot(&path, &snap).expect("save succeeds");
        let loaded = load_snapshot(&path).expect("load succeeds");
        assert_eq!(loaded.round, 42);
        assert_eq!(loaded.accounts[0].1.balance, 9_999);

        // Corrupt 1 byte on disk and verify BLAKE3 catches it
        let mut raw = fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&path, raw).unwrap();

        let err = load_snapshot(&path).expect_err("tampered snapshot must be rejected");
        assert!(matches!(err, StorageError::CorruptedSnapshot));
        let _ = fs::remove_file(&path);
    }
}
