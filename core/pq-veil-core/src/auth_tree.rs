use std::collections::BTreeMap;

use crate::error::{PqVeilError, Result};
use crate::hash::{
    hash_tagged, Digest, DOMAIN_CH_TAG, DOMAIN_LEAF_AUTH_CH, DOMAIN_LEAF_AUTH_FIXED,
    DOMAIN_NODE_AUTH,
};
use crate::image::PaddedImage;
use crate::layout::{ImageLayout, LeafAuthKind, QuadPath, RegionMask};
use crate::lch::{LchPublicKey, LchRandomness};

const DOMAIN_LEAF_RAW_BLOCK: &[u8] = b"PQVEIL:leaf_raw_block";

/// Compute canonical hash of raw leaf block bytes `H(B_i)` fed into LCH / fixed auth leaves.
pub fn hash_raw_block(block_bytes: &[u8]) -> Digest {
    hash_tagged(DOMAIN_LEAF_RAW_BLOCK, &[block_bytes])
}

/// Compute outer context digest binding `(img_id, policy_id, path, mask_hash)`.
pub fn leaf_context_digest(
    img_id: &Digest,
    policy_id: &Digest,
    path: &QuadPath,
    mask_hash: &Digest,
) -> Digest {
    let path_bytes = path.to_bytes();
    hash_tagged(
        b"PQVEIL:leaf_ctx",
        &[img_id, policy_id, &path_bytes, mask_hash],
    )
}

/// Compute contextual tag `tag_i` fed into Tagged MP12-LCH for an editable leaf.
pub fn leaf_ch_tag(
    img_id: &Digest,
    policy_id: &Digest,
    path: &QuadPath,
    mask_hash: &Digest,
) -> Digest {
    let path_bytes = path.to_bytes();
    hash_tagged(
        DOMAIN_CH_TAG,
        &[img_id, policy_id, &path_bytes, mask_hash],
    )
}

/// Stable Authorization Quadtree computing `R_auth` on the exact same topology as `ContentTree`.
///
/// - Immutable leaves use standard collision-resistant hashing bound to `ctx_i`.
/// - Editable leaves use Tagged MP12-LCH (`CH(pk, tag_i, H(B_i); r_i)`) bound to `ctx_i`.
/// - Compliant adaptation of editable leaves preserves every leaf digest and therefore `R_auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthTree {
    pub img_id: Digest,
    pub policy_id: Digest,
    pub layout: ImageLayout,
    pub levels: Vec<Vec<Digest>>,
}

impl AuthTree {
    /// Compute canonical internal node digest for the authorization tree.
    pub fn hash_internal(path: &QuadPath, children: &[Digest; 4]) -> Digest {
        let path_bytes = path.to_bytes();
        hash_tagged(
            DOMAIN_NODE_AUTH,
            &[
                &path_bytes,
                &children[0],
                &children[1],
                &children[2],
                &children[3],
            ],
        )
    }

    /// Compute the authorization leaf digest for a single leaf.
    pub fn hash_leaf(
        img_id: &Digest,
        policy_id: &Digest,
        path: &QuadPath,
        kind: &LeafAuthKind,
        block_size: u32,
        block_bytes: &[u8],
        ch_pk: &LchPublicKey,
        randomness: Option<&LchRandomness>,
    ) -> Result<Digest> {
        let mask_hash = kind.mask_hash(block_size);
        let ctx = leaf_context_digest(img_id, policy_id, path, &mask_hash);
        let msg_hash = hash_raw_block(block_bytes);

        if !kind.is_editable_leaf() {
            Ok(hash_tagged(DOMAIN_LEAF_AUTH_FIXED, &[&ctx, &msg_hash]))
        } else {
            let r = randomness.ok_or_else(|| {
                PqVeilError::IncompleteMaterial(format!(
                    "missing LCH randomness for editable leaf {}",
                    path.to_leaf_index()
                ))
            })?;
            let tag = leaf_ch_tag(img_id, policy_id, path, &mask_hash);
            let ch_digest = ch_pk.hash(&tag, &msg_hash, r)?;
            let ch_bytes = ch_digest.to_bytes();
            Ok(hash_tagged(DOMAIN_LEAF_AUTH_CH, &[&ctx, &ch_bytes]))
        }
    }

    /// Build `AuthTree` using existing randomness openings for all editable leaves.
    pub fn build(
        img_id: Digest,
        policy_id: Digest,
        union_region: &RegionMask,
        ch_pk: &LchPublicKey,
        padded: &PaddedImage,
        randomness_map: &BTreeMap<usize, LchRandomness>,
    ) -> Result<Self> {
        union_region.validate()?;
        ch_pk.validate()?;
        if union_region.layout != padded.layout {
            return Err(PqVeilError::InvalidLayout(
                "region layout does not match padded image layout".into(),
            ));
        }

        let depth = padded.layout.depth;
        let num_leaves = padded.layout.num_leaves();
        let mut levels: Vec<Vec<Digest>> = vec![Vec::new(); (depth + 1) as usize];

        let mut leaf_hashes = Vec::with_capacity(num_leaves);
        for idx in 0..num_leaves {
            let path = QuadPath::from_leaf_index(idx, depth)?;
            let block = padded.extract_leaf(idx)?;
            let kind = &union_region.leaves[idx];
            let r_opt = randomness_map.get(&idx);
            let h = Self::hash_leaf(
                &img_id,
                &policy_id,
                &path,
                kind,
                padded.layout.block_size,
                &block,
                ch_pk,
                r_opt,
            )?;
            leaf_hashes.push(h);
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
            policy_id,
            layout: padded.layout.clone(),
            levels,
        })
    }

    /// Sample fresh initial LCH randomness for all editable leaves and build `AuthTree`.
    pub fn build_with_initial_randomness(
        img_id: Digest,
        policy_id: Digest,
        union_region: &RegionMask,
        ch_pk: &LchPublicKey,
        padded: &PaddedImage,
    ) -> Result<(Self, BTreeMap<usize, LchRandomness>)> {
        union_region.validate()?;
        ch_pk.validate()?;
        let mut randomness_map = BTreeMap::new();
        for idx in union_region.editable_leaf_indices() {
            let r = LchRandomness::sample_initial(&ch_pk.params)?;
            randomness_map.insert(idx, r);
        }
        let tree = Self::build(
            img_id,
            policy_id,
            union_region,
            ch_pk,
            padded,
            &randomness_map,
        )?;
        Ok((tree, randomness_map))
    }

    /// Return the stable authorization root `R_auth`.
    pub fn root(&self) -> Digest {
        self.levels[0][0]
    }

    /// Atomically update a subset of leaf digests and recompute ONLY their ancestor internal nodes.
    /// Returns `(new_root, recomputed_internal_nodes)`.
    pub fn update_leaf_hashes(&mut self, updates: &[(usize, Digest)]) -> Result<(Digest, usize)> {
        let depth = self.layout.depth;
        let num_leaves = self.layout.num_leaves();
        if updates.is_empty() {
            return Ok((self.root(), 0));
        }

        // Validate all indices first for atomicity
        for &(leaf_idx, _) in updates {
            if leaf_idx >= num_leaves {
                return Err(PqVeilError::LeafOutOfBounds {
                    index: leaf_idx,
                    num_leaves,
                });
            }
        }

        let mut dirty_indices = std::collections::BTreeSet::new();
        for &(leaf_idx, digest) in updates {
            self.levels[depth as usize][leaf_idx] = digest;
            dirty_indices.insert(leaf_idx);
        }

        let mut recomputed_internal = 0usize;
        for level in (0..depth).rev() {
            let mut parent_dirty = std::collections::BTreeSet::new();
            for &child_idx in &dirty_indices {
                parent_dirty.insert(child_idx / 4);
            }
            for &parent_idx in &parent_dirty {
                let path = QuadPath::from_leaf_index(parent_idx, level)?;
                let base = parent_idx * 4;
                let child_level = &self.levels[(level + 1) as usize];
                let children = [
                    child_level[base],
                    child_level[base + 1],
                    child_level[base + 2],
                    child_level[base + 3],
                ];
                self.levels[level as usize][parent_idx] = Self::hash_internal(&path, &children);
                recomputed_internal += 1;
            }
            dirty_indices = parent_dirty;
        }

        Ok((self.root(), recomputed_internal))
    }
}
