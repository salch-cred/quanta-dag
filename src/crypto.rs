use blake3::Hasher;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, Keypair, MlDsa65, Signature, SigningKey,
    VerifyingKey,
    signature::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 32-byte BLAKE3 cryptographic hash used for vertex IDs, state roots, and addresses.
pub type Hash32 = [u8; 32];

/// Address derived deterministically as `BLAKE3(scheme_tag || pubkey_bytes)`.
pub type Address = [u8; 32];

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid ML-DSA verifying key bytes")]
    InvalidVerifyingKey,
    #[error("invalid ML-DSA signature bytes")]
    InvalidSignatureEncoding,
    #[error("post-quantum signature verification failed")]
    VerificationFailed,
}

/// Protocol-level crypto-agility: accounts are not locked into a single algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CryptoScheme {
    /// NIST FIPS 204 ML-DSA-65 (192-bit PQ security, Level 3).
    MlDsa65 = 1,
    /// Conservative hash-based Winternitz One-Time Fallback (immune to lattice breakthroughs).
    HashFallbackOts = 2,
}

/// Versioned account security policy enabling hot-swapping & quantum fallback vaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoPolicy {
    pub primary_scheme: CryptoScheme,
    /// Optional hash-based emergency override key hash (BLAKE3 of fallback public key).
    pub fallback_key_hash: Option<Hash32>,
}

/// A post-quantum keypair wrapper supporting NIST ML-DSA-65.
pub struct PqKeypair {
    signing_key: SigningKey<MlDsa65>,
    verifying_key_bytes: Vec<u8>,
    address: Address,
}

impl PqKeypair {
    /// Generate a fresh NIST FIPS 204 ML-DSA-65 keypair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::<MlDsa65>::generate();
        Self::from_signing_key(signing_key)
    }

    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte seed.
    pub fn from_seed(seed: &Hash32) -> Self {
        let seed_arr: ml_dsa::Seed = (*seed).into();
        let signing_key = SigningKey::<MlDsa65>::from_seed(&seed_arr);
        Self::from_signing_key(signing_key)
    }

    fn from_signing_key(signing_key: SigningKey<MlDsa65>) -> Self {
        let vk = signing_key.verifying_key();
        let vk_bytes = vk.encode().as_slice().to_vec();
        let address = derive_address(CryptoScheme::MlDsa65, &vk_bytes);
        Self {
            signing_key,
            verifying_key_bytes: vk_bytes,
            address,
        }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn verifying_key_bytes(&self) -> &[u8] {
        &self.verifying_key_bytes
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let sig: Signature<MlDsa65> = self.signing_key.sign(message);
        sig.encode().as_slice().to_vec()
    }
}

/// Derive a quantum-safe account address from scheme tag + public key bytes.
pub fn derive_address(scheme: CryptoScheme, pubkey_bytes: &[u8]) -> Address {
    let mut hasher = Hasher::new();
    hasher.update(&[scheme as u8]);
    hasher.update(pubkey_bytes);
    *hasher.finalize().as_bytes()
}

/// Hash arbitrary bytes using SIMD-accelerated BLAKE3.
pub fn blake3_hash(data: &[u8]) -> Hash32 {
    *blake3::hash(data).as_bytes()
}

/// Verify a post-quantum signature given scheme, public key bytes, message, and signature bytes.
pub fn verify_pq_signature(
    scheme: CryptoScheme,
    pubkey_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CryptoError> {
    match scheme {
        CryptoScheme::MlDsa65 => {
            let vk_arr: EncodedVerifyingKey<MlDsa65> = pubkey_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidVerifyingKey)?;
            let vk = VerifyingKey::<MlDsa65>::decode(&vk_arr);

            let sig_arr: EncodedSignature<MlDsa65> = sig_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
            let sig = Signature::<MlDsa65>::decode(&sig_arr)
                .ok_or(CryptoError::InvalidSignatureEncoding)?;

            vk.verify(message, &sig)
                .map_err(|_| CryptoError::VerificationFailed)
        }
        CryptoScheme::HashFallbackOts => {
            verify_wots_signature(pubkey_bytes, message, sig_bytes)
        }
    }
}

const WOTS_CHAINS: usize = 67; // 64 message nibbles + 3 checksum nibbles (w = 16)
const WOTS_W_MAX: u8 = 15;

/// Hash-based Winternitz One-Time Signature (WOTS+ over BLAKE3) keypair.
/// Immune to lattice breakthroughs; used as an emergency quantum fallback vault.
#[allow(dead_code)]
pub struct WotsKeypair {
    secret_seeds: Vec<Hash32>,
    public_key_bytes: Vec<u8>,
    address: Address,
}

#[allow(dead_code)]
impl WotsKeypair {
    /// Deterministically derive a WOTS+ keypair from a 32-byte master seed.
    pub fn from_seed(master_seed: &Hash32) -> Self {
        let mut secret_seeds = Vec::with_capacity(WOTS_CHAINS);
        let mut public_key_bytes = Vec::with_capacity(WOTS_CHAINS * 32);

        for i in 0..WOTS_CHAINS {
            let mut h = Hasher::new();
            h.update(b"WOTS_SK");
            h.update(master_seed);
            h.update(&(i as u16).to_le_bytes());
            let sk_i = *h.finalize().as_bytes();
            let pk_i = wots_chain_hash(&sk_i, WOTS_W_MAX);
            secret_seeds.push(sk_i);
            public_key_bytes.extend_from_slice(&pk_i);
        }

        let address = derive_address(CryptoScheme::HashFallbackOts, &public_key_bytes);
        Self {
            secret_seeds,
            public_key_bytes,
            address,
        }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let digits = wots_digest_digits(message);
        let mut sig = Vec::with_capacity(WOTS_CHAINS * 32);
        for (i, &d) in digits.iter().enumerate() {
            let node = wots_chain_hash(&self.secret_seeds[i], d);
            sig.extend_from_slice(&node);
        }
        sig
    }
}

fn wots_chain_hash(start: &Hash32, steps: u8) -> Hash32 {
    let mut cur = *start;
    for _ in 0..steps {
        cur = blake3_hash(&cur);
    }
    cur
}

fn wots_digest_digits(message: &[u8]) -> [u8; WOTS_CHAINS] {
    let digest = blake3_hash(message);
    let mut digits = [0u8; WOTS_CHAINS];
    let mut checksum: u32 = 0;

    for (idx, byte) in digest.iter().enumerate() {
        let hi = (byte >> 4) & 0x0F;
        let lo = byte & 0x0F;
        digits[idx * 2] = hi;
        digits[idx * 2 + 1] = lo;
        checksum += (WOTS_W_MAX - hi) as u32 + (WOTS_W_MAX - lo) as u32;
    }

    digits[64] = ((checksum >> 8) & 0x0F) as u8;
    digits[65] = ((checksum >> 4) & 0x0F) as u8;
    digits[66] = (checksum & 0x0F) as u8;
    digits
}

fn verify_wots_signature(
    pubkey_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CryptoError> {
    let expected_len = WOTS_CHAINS * 32;
    if pubkey_bytes.len() != expected_len {
        return Err(CryptoError::InvalidVerifyingKey);
    }
    if sig_bytes.len() != expected_len {
        return Err(CryptoError::InvalidSignatureEncoding);
    }

    let digits = wots_digest_digits(message);
    for (i, &d) in digits.iter().enumerate() {
        let sig_chunk: Hash32 = sig_bytes[i * 32..(i + 1) * 32]
            .try_into()
            .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
        let pk_chunk: Hash32 = pubkey_bytes[i * 32..(i + 1) * 32]
            .try_into()
            .map_err(|_| CryptoError::InvalidVerifyingKey)?;

        let remaining = WOTS_W_MAX - d;
        if wots_chain_hash(&sig_chunk, remaining) != pk_chunk {
            return Err(CryptoError::VerificationFailed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_65_sign_and_verify_roundtrip() {
        let kp = PqKeypair::generate();
        let msg = b"pq-dag-chain-tx-payload";
        let sig = kp.sign(msg);
        assert!(sig.len() > 3000, "ML-DSA-65 signature should be ~3309 bytes");
        verify_pq_signature(
            CryptoScheme::MlDsa65,
            kp.verifying_key_bytes(),
            msg,
            &sig,
        )
        .expect("valid ML-DSA-65 signature must verify");

        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0xFF;
        assert!(
            verify_pq_signature(
                CryptoScheme::MlDsa65,
                kp.verifying_key_bytes(),
                &bad_msg,
                &sig,
            )
            .is_err()
        );
    }

    #[test]
    fn wots_quantum_fallback_sign_and_verify_roundtrip() {
        let seed = blake3_hash(b"emergency-quantum-vault-seed");
        let wots = WotsKeypair::from_seed(&seed);
        let msg = b"rotate-primary-key-to-slh-dsa";
        let sig = wots.sign(msg);
        assert_ne!(wots.address(), [0u8; 32]);

        verify_pq_signature(
            CryptoScheme::HashFallbackOts,
            wots.public_key_bytes(),
            msg,
            &sig,
        )
        .expect("valid WOTS+ fallback signature must verify");

        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(
            verify_pq_signature(
                CryptoScheme::HashFallbackOts,
                wots.public_key_bytes(),
                &bad_msg,
                &sig,
            )
            .is_err()
        );
    }
}
