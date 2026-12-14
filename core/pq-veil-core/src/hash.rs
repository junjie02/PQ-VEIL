use sha2::{Digest as Sha2Digest, Sha256};

/// Standard 32-byte digest used across PQ-VEIL.
pub type Digest = [u8; 32];

// Explicit domain separation tags to prevent cross-layer / cross-type hash collisions.
pub const DOMAIN_LEAF_CONTENT: &[u8] = b"PQVEIL:leaf_content";
pub const DOMAIN_NODE_CONTENT: &[u8] = b"PQVEIL:node_content";
pub const DOMAIN_LEAF_AUTH_FIXED: &[u8] = b"PQVEIL:leaf_auth_fixed";
pub const DOMAIN_LEAF_AUTH_CH: &[u8] = b"PQVEIL:leaf_auth_ch";
pub const DOMAIN_NODE_AUTH: &[u8] = b"PQVEIL:node_auth";
pub const DOMAIN_LAYOUT: &[u8] = b"PQVEIL:layout";
pub const DOMAIN_IMG_ID: &[u8] = b"PQVEIL:img_id";
pub const DOMAIN_MASK: &[u8] = b"PQVEIL:mask";
pub const DOMAIN_POLICY: &[u8] = b"PQVEIL:policy";
pub const DOMAIN_CH_TAG: &[u8] = b"PQVEIL:ch_tag";

/// Trait for collision-resistant hash functions (SHA-256 by default;
/// allows swapping in ZK-friendly hash functions in Phase 2).
pub trait Hasher {
    fn hash_tagged(domain: &[u8], parts: &[&[u8]]) -> Digest;
}

/// Default SHA-256 hasher with length-prefixed canonical framing.
pub struct Sha256Hasher;

impl Hasher for Sha256Hasher {
    fn hash_tagged(domain: &[u8], parts: &[&[u8]]) -> Digest {
        let mut h = Sha256::new();
        h.update((domain.len() as u64).to_le_bytes());
        h.update(domain);
        for part in parts {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
        let out = h.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        digest
    }
}

/// Convenience helper using the default SHA-256 hasher.
#[inline]
pub fn hash_tagged(domain: &[u8], parts: &[&[u8]]) -> Digest {
    Sha256Hasher::hash_tagged(domain, parts)
}

/// Format a 32-byte digest as a lowercase hex string.
pub fn digest_to_hex(d: &Digest) -> String {
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
