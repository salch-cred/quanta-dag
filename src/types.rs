use serde::{Deserialize, Serialize};

use crate::crypto::{Address, CryptoError, CryptoScheme, Hash32, PqKeypair, blake3_hash, derive_address};

pub type ObjectId = Hash32;

pub const TESTNET_CHAIN_ID: u64 = 9999;

/// Core transaction body (deterministic, zero-signature, chain-id replay protected).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionBody {
    pub chain_id: u64,
    pub sender: Address,
    pub recipient: Address,
    pub amount: u64,
    pub nonce: u64,
    /// Explicit object read/write declarations for lock-free parallel execution.
    pub read_objects: Vec<ObjectId>,
    pub write_objects: Vec<ObjectId>,
}

impl TransactionBody {
    pub fn digest(&self) -> Hash32 {
        let encoded = bincode::serialize(self).expect("tx serialization cannot fail");
        blake3_hash(&encoded)
    }
}

/// Ingress transaction carrying a full ~2.4 KB NIST ML-DSA-44 signature.
/// Only exists at the network edge; pruned before consensus ordering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTransaction {
    pub body: TransactionBody,
    pub scheme: CryptoScheme,
    pub pubkey_bytes: Vec<u8>,
    pub signature_bytes: Vec<u8>,
}

impl SignedTransaction {
    pub fn sign_transfer(
        sender_kp: &PqKeypair,
        recipient: Address,
        amount: u64,
        nonce: u64,
    ) -> Self {
        let sender = sender_kp.address();
        let body = TransactionBody {
            chain_id: TESTNET_CHAIN_ID,
            sender,
            recipient,
            amount,
            nonce,
            read_objects: vec![],
            write_objects: vec![sender, recipient],
        };
        let digest = body.digest();
        let signature_bytes = sender_kp.sign(&digest);
        Self {
            body,
            scheme: CryptoScheme::MlDsa65,
            pubkey_bytes: sender_kp.verifying_key_bytes().to_vec(),
            signature_bytes,
        }
    }

    pub fn verify(&self) -> Result<(), CryptoError> {
        let expected_addr = derive_address(self.scheme, &self.pubkey_bytes);
        if expected_addr != self.body.sender {
            return Err(CryptoError::VerificationFailed);
        }
        let digest = self.body.digest();
        crate::crypto::verify_pq_signature(
            self.scheme,
            &self.pubkey_bytes,
            &digest,
            &self.signature_bytes,
        )
    }

    /// Strip the heavy PQC public key & signature once folded into a batch proof.
    pub fn prune(self) -> PrunedTransaction {
        PrunedTransaction { body: self.body }
    }
}

/// Consensus/execution-ready transaction with PQC signature stripped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrunedTransaction {
    pub body: TransactionBody,
}
