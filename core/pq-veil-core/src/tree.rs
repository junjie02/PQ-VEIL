use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{PqVeilError, Result};
use crate::hash::{hash_tagged, Digest, DOMAIN_LEAF_CONTENT, DOMAIN_NODE_CONTENT};
use crate::image::PaddedImage;
use crate::layout::{ImageLayout, QuadPath};

/// Concrete content quadtree computing `R_content` (Eq. 2 in the proposal).
/// Levels are stored from `0` (root, len = 1) down to `depth` (leaves, len = 4^depth).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentTree {
    pub img_id: Digest,
    pub layout: ImageLayout,
    /// `levels[l]` has length `4^l`, indexed by Morton index at level `l`.
    pub levels: Vec<Vec<Digest>>,
}

/// Merkle authentication path for a single leaf in the 4-ary content tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuadMerkleProof {
    pub leaf_path: QuadPath,
    /// At each level from bottom (`depth`) up to `1`, the 3 sibling digests in ascending quadrant order.
    pub siblings: Vec<[Digest; 3]>,
}

impl ContentTree {
    /// Compute canonical leaf hash: `H("PQVEIL:leaf_content" || img_id || path_bytes || block_bytes)`.
    pub fn hash_leaf(img_id: &Digest, path: &QuadPath, block_bytes: &[u8]) -> Digest {
        let path_bytes = path.to_bytes();
        hash_tagged(DOMAIN_LEAF_CONTENT, &[img_id, &path_bytes, block_bytes])
    }

    /// Compute canonical internal node hash (Eq. 2):
    /// `H("PQVEIL:node_content" || path_bytes || h0 || h1 || h2 || h3)`.
    pub fn hash_internal(path: &QuadPath, children: &[Digest; 4]) -> Digest {
        let path_bytes = path.to_bytes();
        hash_tagged(
            DOMAIN_NODE_CONTENT,
            &[
                &path_bytes,
                &children[0],
                &children[1],
                &children[2],
                &children[3],
            ],
        )
    }

    /// Build a complete `ContentTree` from a `PaddedImage`.
    pub fn build(img_id: Digest, padded: &PaddedImage) -> Result<Self> {
        let depth = padded.layout.depth;
        let num_leaves = padded.layout.num_leaves();
        let mut levels: Vec<Vec<Digest>> = vec![Vec::new(); (depth + 1) as usize];

        let mut leaf_hashes = Vec::with_capacity(num_leaves);
        for idx in 0..num_leaves {
            let path = QuadPath::from_leaf_index(idx, depth)?;
            let block = padded.extract_leaf(idx)?;
            leaf_hashes.push(Self::hash_leaf(&img_id, &path, &block));
        }
        levels[depth as usize] = leaf_hashes;

        for level in (0..depth).rev() {
            let count = 1usize << (2 * level);
            let mut cur = Vec::with_capacity(count);
            let child_level = &levels[(level + 1) as usize];
            for node_idx in 0..count {
                let path = QuadPath::from_leaf_index(node_idx, level)?;
                let base = node_idx * 4;
                let children = [
                    child_level[base],
                    child_level[base + 1],
                    child_level[base + 2],
                    child_level[base + 3],
                ];
                cur.push(Self::hash_internal(&path, &children));
            }
            levels[level as usize] = cur;
        }

        Ok(Self {
            img_id,
            layout: padded.layout.clone(),
            levels,
        })
    }

    /// Return the concrete content root `R_content`.
    pub fn root(&self) -> Digest {
        self.levels[0][0]
    }

    /// Incrementally update a subset of leaves and recompute only affected internal ancestors.
    /// Returns `(new_root, recomputed_internal_nodes_count)` where the count directly measures
    /// the tree expansion `q <= sum_{l=0}^{d-1} min(4^l, t)` (Eq. 3).
    pub fn update_leaves(&mut self, updates: &[(usize, Vec<u8>)]) -> Result<(Digest, usize)> {
        let depth = self.layout.depth;
        let num_leaves = self.layout.num_leaves();
        let expected_len = self.layout.leaf_byte_len();

        // Phase 1: validate all updates upfront so a failure never leaves the tree partially mutated.
        for (leaf_idx, block_bytes) in updates {
            if *leaf_idx >= num_leaves {
                return Err(PqVeilError::LeafOutOfBounds {
                    index: *leaf_idx,
                    num_leaves,
                });
            }
            if block_bytes.len() != expected_len {
                return Err(PqVeilError::BlockSizeMismatch {
                    expected: expected_len,
                    actual: block_bytes.len(),
                });
            }
        }

        // Phase 2: apply validated leaf updates and recompute dirty ancestor paths.
        let mut dirty = BTreeSet::new();
        for (leaf_idx, block_bytes) in updates {
            let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
            self.levels[depth as usize][*leaf_idx] =
                Self::hash_leaf(&self.img_id, &path, block_bytes);
            dirty.insert(*leaf_idx);
        }

        let mut recomputed_internal = 0usize;
        for level in (0..depth).rev() {
            let parents: BTreeSet<usize> = dirty.iter().map(|&idx| idx / 4).collect();
            for &parent_idx in &parents {
                let path = QuadPath::from_leaf_index(parent_idx, level)?;
                let base = parent_idx * 4;
                let children = [
                    self.levels[(level + 1) as usize][base],
                    self.levels[(level + 1) as usize][base + 1],
                    self.levels[(level + 1) as usize][base + 2],
                    self.levels[(level + 1) as usize][base + 3],
                ];
                self.levels[level as usize][parent_idx] = Self::hash_internal(&path, &children);
                recomputed_internal += 1;
            }
            dirty = parents;
        }

        Ok((self.root(), recomputed_internal))
    }

    /// Generate a 4-ary Merkle inclusion proof for `leaf_idx`.
    pub fn merkle_proof(&self, leaf_idx: usize) -> Result<QuadMerkleProof> {
        let depth = self.layout.depth;
        let leaf_path = QuadPath::from_leaf_index(leaf_idx, depth)?;
        let mut siblings = Vec::with_capacity(depth as usize);
        let mut cur_idx = leaf_idx;

        for level in (1..=depth).rev() {
            let parent_base = (cur_idx / 4) * 4;
            let my_quad = cur_idx % 4;
            let mut sib = [[0u8; 32]; 3];
            let mut pos = 0;
            for q in 0..4 {
                if q != my_quad {
                    sib[pos] = self.levels[level as usize][parent_base + q];
                    pos += 1;
                }
            }
            siblings.push(sib);
            cur_idx /= 4;
        }

        Ok(QuadMerkleProof {
            leaf_path,
            siblings,
        })
    }

    /// Verify a 4-ary Merkle inclusion proof against `expected_root`.
    pub fn verify_merkle_proof(
        img_id: &Digest,
        expected_root: &Digest,
        block_bytes: &[u8],
        proof: &QuadMerkleProof,
    ) -> Result<()> {
        let depth = proof.leaf_path.depth();
        if proof.siblings.len() != depth {
            return Err(PqVeilError::InvalidProof);
        }

        let mut cur = Self::hash_leaf(img_id, &proof.leaf_path, block_bytes);
        for step_from_bottom in 0..depth {
            let parent_depth = depth - 1 - step_from_bottom;
            let my_quad = proof.leaf_path.steps[parent_depth] as usize;
            let sib = &proof.siblings[step_from_bottom];
            let mut children = [[0u8; 32]; 4];
            let mut pos = 0;
            for q in 0..4 {
                if q == my_quad {
                    children[q] = cur;
                } else {
                    children[q] = sib[pos];
                    pos += 1;
                }
            }
            let parent_path = QuadPath {
                steps: proof.leaf_path.steps[..parent_depth].to_vec(),
            };
            cur = Self::hash_internal(&parent_path, &children);
        }

        if &cur == expected_root {
            Ok(())
        } else {
            Err(PqVeilError::InvalidProof)
        }
    }
}
