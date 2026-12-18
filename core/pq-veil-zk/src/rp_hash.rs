//! Rescue-Prime (`Rp64_256`) over Goldilocks 64-bit prime field for ZK-friendly quadtree hashing.
//!
//! Uses `winterfell::crypto::hashers::Rp64_256` directly so that out-of-circuit quadtree roots
//! match the in-circuit STARK AIR Rescue-Prime permutations bit-for-bit.

use pq_veil_core::hash::Digest;
use pq_veil_core::image::PaddedImage;
use pq_veil_core::layout::{ImageLayout, QuadPath};
use serde::{Deserialize, Serialize};
use winterfell::crypto::hashers::Rp64_256;
use winterfell::crypto::ElementHasher;
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::FieldElement;

use crate::error::{Result, ZkError};

// Numeric domain separation tags inside the Goldilocks field.
pub const DOM_LEAF_CONTENT: u64 = 0x5051_5645_494C_0001; // "PQVEIL\0\x01"
pub const DOM_NODE_CONTENT: u64 = 0x5051_5645_494C_0002; // "PQVEIL\0\x02"
pub const DOM_STACK_COMMIT: u64 = 0x5051_5645_494C_0003; // "PQVEIL\0\x03"

/// 256-bit Rescue-Prime digest represented as 4 Goldilocks field elements `[u64; 4]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct RpDigest(pub [u64; 4]);

impl RpDigest {
    #[inline]
    pub fn from_elements(elems: [BaseElement; 4]) -> Self {
        Self([
            elems[0].as_int(),
            elems[1].as_int(),
            elems[2].as_int(),
            elems[3].as_int(),
        ])
    }

    #[inline]
    pub fn to_elements(&self) -> [BaseElement; 4] {
        [
            BaseElement::new(self.0[0]),
            BaseElement::new(self.0[1]),
            BaseElement::new(self.0[2]),
            BaseElement::new(self.0[3]),
        ]
    }

    /// Canonical 32-byte little-endian encoding compatible with `pq_veil_core::hash::Digest`.
    pub fn to_bytes(&self) -> Digest {
        let mut out = [0u8; 32];
        for (i, &w) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &Digest) -> Self {
        let mut words = [0u64; 4];
        for i in 0..4 {
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
            words[i] = u64::from_le_bytes(chunk);
        }
        Self(words)
    }

    pub fn to_hex(&self) -> String {
        pq_veil_core::hash::digest_to_hex(&self.to_bytes())
    }
}

/// Convert a 32-byte `Digest` (e.g. `img_id`) losslessly into 8 Goldilocks field elements
/// (4 bytes per element, strictly < 2^32 << p so no modular reduction ambiguity occurs).
pub fn bytes32_to_felts(bytes: &Digest) -> [BaseElement; 8] {
    let mut out = [BaseElement::ZERO; 8];
    for i in 0..8 {
        let w = u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
        out[i] = BaseElement::new(w as u64);
    }
    out
}

/// Pack RGB leaf block bytes (length = 3 * pixels) into Goldilocks field elements.
/// Packs 2 RGB pixels (6 bytes = 48 bits < 64-bit Goldilocks modulus) per field element.
pub fn pack_rgb_block_to_felts(block_bytes: &[u8]) -> Vec<BaseElement> {
    let mut felts = Vec::with_capacity(block_bytes.len().div_ceil(6));
    for chunk in block_bytes.chunks(6) {
        let mut val = 0u64;
        for (i, &b) in chunk.iter().enumerate() {
            val |= (b as u64) << (i * 8);
        }
        felts.push(BaseElement::new(val));
    }
    felts
}

/// Hash an arbitrary slice of Goldilocks field elements using `Rp64_256`.
#[inline]
pub fn rp_hash_elements(elements: &[BaseElement]) -> RpDigest {
    let d = Rp64_256::hash_elements(elements);
    let arr: [BaseElement; 4] = d.into();
    RpDigest::from_elements(arr)
}

/// Compute canonical ZK-friendly Rescue-Prime leaf hash:
/// `RP(DOM_LEAF_CONTENT || img_id(8 felts) || depth || morton_idx || packed_pixels...)`
pub fn rp_hash_leaf(img_id: &Digest, path: &QuadPath, block_bytes: &[u8]) -> RpDigest {
    let packed = pack_rgb_block_to_felts(block_bytes);
    let mut input = Vec::with_capacity(11 + packed.len());
    input.push(BaseElement::new(DOM_LEAF_CONTENT));
    input.extend_from_slice(&bytes32_to_felts(img_id));
    input.push(BaseElement::new(path.depth() as u64));
    input.push(BaseElement::new(path.to_leaf_index() as u64));
    input.extend_from_slice(&packed);
    rp_hash_elements(&input)
}

/// Compute canonical ZK-friendly Rescue-Prime 4-ary internal node hash:
/// `RP(DOM_NODE_CONTENT || level || node_idx || h0[4] || h1[4] || h2[4] || h3[4])`
pub fn rp_hash_internal(level: u32, node_idx: usize, children: &[RpDigest; 4]) -> RpDigest {
    let mut input = [BaseElement::ZERO; 19];
    input[0] = BaseElement::new(DOM_NODE_CONTENT);
    input[1] = BaseElement::new(level as u64);
    input[2] = BaseElement::new(node_idx as u64);
    for (c_idx, child) in children.iter().enumerate() {
        let elems = child.to_elements();
        input[3 + c_idx * 4..3 + (c_idx + 1) * 4].copy_from_slice(&elems);
    }
    rp_hash_elements(&input)
}

/// Compute a Rescue-Prime commitment to a DFS stack of `(old_digest, new_digest)` pairs.
pub fn rp_commit_stack(stack: &[(RpDigest, RpDigest)]) -> RpDigest {
    let mut input = Vec::with_capacity(2 + stack.len() * 8);
    input.push(BaseElement::new(DOM_STACK_COMMIT));
    input.push(BaseElement::new(stack.len() as u64));
    for (old_d, new_d) in stack {
        input.extend_from_slice(&old_d.to_elements());
        input.extend_from_slice(&new_d.to_elements());
    }
    rp_hash_elements(&input)
}

/// Rescue-Prime 4-ary content quadtree for Phase 2 ZK proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpContentTree {
    pub img_id: Digest,
    pub layout: ImageLayout,
    /// `levels[l]` has length `4^l`, indexed by Morton index at level `l`.
    pub levels: Vec<Vec<RpDigest>>,
}

/// Independent 4-ary Rescue-Prime Merkle proof for a single leaf (used in ablation group G2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpQuadMerkleProof {
    pub leaf_idx: usize,
    pub siblings: Vec<[RpDigest; 3]>,
}

impl RpContentTree {
    pub fn build(img_id: Digest, padded: &PaddedImage) -> Result<Self> {
        let depth = padded.layout.depth;
        let num_leaves = padded.layout.num_leaves();
        let mut levels: Vec<Vec<RpDigest>> = vec![Vec::new(); (depth + 1) as usize];

        let mut leaf_hashes = Vec::with_capacity(num_leaves);
        for idx in 0..num_leaves {
            let path = QuadPath::from_leaf_index(idx, depth)?;
            let block = padded.extract_leaf(idx)?;
            leaf_hashes.push(rp_hash_leaf(&img_id, &path, &block));
        }
        levels[depth as usize] = leaf_hashes;

        for level in (0..depth).rev() {
            let count = 1usize << (2 * level);
            let mut cur = Vec::with_capacity(count);
            let child_level = &levels[(level + 1) as usize];
            for node_idx in 0..count {
                let base = node_idx * 4;
                let children = [
                    child_level[base],
                    child_level[base + 1],
                    child_level[base + 2],
                    child_level[base + 3],
                ];
                cur.push(rp_hash_internal(level, node_idx, &children));
            }
            levels[level as usize] = cur;
        }

        Ok(Self {
            img_id,
            layout: padded.layout.clone(),
            levels,
        })
    }

    #[inline]
    pub fn root(&self) -> RpDigest {
        self.levels[0][0]
    }

    #[inline]
    pub fn node_digest(&self, level: u32, node_idx: usize) -> Result<RpDigest> {
        self.levels
            .get(level as usize)
            .and_then(|lvl| lvl.get(node_idx))
            .copied()
            .ok_or_else(|| {
                ZkError::InvalidWitness(format!(
                    "node ({level}, {node_idx}) out of bounds for depth {}",
                    self.layout.depth
                ))
            })
    }

    /// Generate an independent 4-ary Merkle authentication path for `leaf_idx`.
    pub fn prove_leaf(&self, leaf_idx: usize) -> Result<RpQuadMerkleProof> {
        let depth = self.layout.depth;
        if leaf_idx >= self.layout.num_leaves() {
            return Err(ZkError::InvalidWitness(format!(
                "leaf_idx {leaf_idx} out of bounds"
            )));
        }
        let mut siblings = Vec::with_capacity(depth as usize);
        let mut idx = leaf_idx;
        for level in (1..=depth).rev() {
            let q = idx & 0b11;
            let base = idx & !0b11;
            let mut sibs = [RpDigest::default(); 3];
            let mut pos = 0;
            for offset in 0..4 {
                if offset != q {
                    sibs[pos] = self.levels[level as usize][base + offset];
                    pos += 1;
                }
            }
            siblings.push(sibs);
            idx >>= 2;
        }
        Ok(RpQuadMerkleProof { leaf_idx, siblings })
    }

    /// Verify an independent 4-ary Merkle path against `expected_root`.
    pub fn verify_leaf_proof(
        expected_root: RpDigest,
        depth: u32,
        leaf_digest: RpDigest,
        proof: &RpQuadMerkleProof,
    ) -> bool {
        if proof.siblings.len() != depth as usize {
            return false;
        }
        let mut cur = leaf_digest;
        let mut idx = proof.leaf_idx;
        for step in 0..depth as usize {
            let level = depth - 1 - step as u32;
            let q = idx & 0b11;
            let parent_idx = idx >> 2;
            let sibs = &proof.siblings[step];
            let mut children = [RpDigest::default(); 4];
            let mut s = 0;
            for offset in 0..4 {
                if offset == q {
                    children[offset] = cur;
                } else {
                    children[offset] = sibs[s];
                    s += 1;
                }
            }
            cur = rp_hash_internal(level, parent_idx, &children);
            idx = parent_idx;
        }
        cur == expected_root
    }
}
