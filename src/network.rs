use crate::crypto::{Hash32, blake3_hash};

/// A single erasure-coded chunk of a pruned transaction batch.
/// In a k-of-(k+1) parity stripe, any k chunks reconstruct the full payload.
#[derive(Debug, Clone)]
pub struct ErasureChunk {
    pub batch_id: Hash32,
    pub chunk_index: usize,
    pub total_data_chunks: usize,
    pub original_len: usize,
    pub data: Vec<u8>,
    pub chunk_hash: Hash32,
}

/// Split a serialized payload into `data_shards` equal-length shards plus 1 XOR
/// parity shard so any single lost shard can be reconstructed without retransmission.
pub fn encode_erasure_chunks(
    batch_id: Hash32,
    payload: &[u8],
    data_shards: usize,
) -> Vec<ErasureChunk> {
    assert!(data_shards >= 2, "need at least 2 data shards");
    let shard_len = payload.len().div_ceil(data_shards).max(1);
    let mut chunks = Vec::with_capacity(data_shards + 1);
    let mut parity = vec![0u8; shard_len];

    for i in 0..data_shards {
        let start = i * shard_len;
        let end = ((i + 1) * shard_len).min(payload.len());
        let mut shard = vec![0u8; shard_len];
        if start < payload.len() {
            let slice = &payload[start..end];
            shard[..slice.len()].copy_from_slice(slice);
        }
        for (p, &b) in parity.iter_mut().zip(shard.iter()) {
            *p ^= b;
        }
        let chunk_hash = blake3_hash(&shard);
        chunks.push(ErasureChunk {
            batch_id,
            chunk_index: i,
            total_data_chunks: data_shards,
            original_len: payload.len(),
            data: shard,
            chunk_hash,
        });
    }

    let parity_hash = blake3_hash(&parity);
    chunks.push(ErasureChunk {
        batch_id,
        chunk_index: data_shards,
        total_data_chunks: data_shards,
        original_len: payload.len(),
        data: parity,
        chunk_hash: parity_hash,
    });

    chunks
}

/// Reconstruct the original payload from any `total_data_chunks` valid chunks.
pub fn decode_erasure_chunks(chunks: &[ErasureChunk]) -> Option<Vec<u8>> {
    let first = chunks.first()?;
    let k = first.total_data_chunks;
    let orig_len = first.original_len;
    let shard_len = first.data.len();

    let mut present: Vec<Option<&[u8]>> = vec![None; k + 1];
    for c in chunks {
        if c.batch_id != first.batch_id || c.chunk_index > k || c.data.len() != shard_len {
            continue;
        }
        if blake3_hash(&c.data) == c.chunk_hash {
            present[c.chunk_index] = Some(&c.data);
        }
    }

    let missing: Vec<usize> = present
        .iter()
        .enumerate()
        .filter_map(|(i, slot)| slot.is_none().then_some(i))
        .collect();

    if missing.len() > 1 {
        return None;
    }

    let mut reconstructed_missing = vec![0u8; shard_len];
    if let Some(&miss_idx) = missing.first() {
        for (i, slot) in present.iter().enumerate() {
            if i != miss_idx
                && let Some(bytes) = slot
            {
                for (r, &b) in reconstructed_missing.iter_mut().zip(bytes.iter()) {
                    *r ^= b;
                }
            }
        }
    }

    let mut output = Vec::with_capacity(k * shard_len);
    for i in 0..k {
        if let Some(bytes) = present[i] {
            output.extend_from_slice(bytes);
        } else {
            output.extend_from_slice(&reconstructed_missing);
        }
    }
    output.truncate(orig_len);
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erasure_coding_recovers_from_dropped_shard() {
        let payload = b"proof-folded-pq-dag-batch-payload-data-1234567890";
        let batch_id = blake3_hash(payload);
        let mut chunks = encode_erasure_chunks(batch_id, payload, 4);
        assert_eq!(chunks.len(), 5);

        // Drop data shard #1 (simulating packet loss on QUIC stream)
        chunks.remove(1);

        let recovered = decode_erasure_chunks(&chunks).expect("must recover with parity shard");
        assert_eq!(recovered.as_slice(), payload);
    }
}
