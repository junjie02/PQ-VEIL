//! Unified Phase 2 STARK Prover & Verifier supporting all 4 controlled ablation modes
//! (G1 Full-Image, G2 Independent Merkle Paths, G3 Unchunked Joint-Tree, G4 Chunked Joint-Tree).

use std::collections::HashMap;
use std::time::Instant;

use pq_veil_core::hash::Digest;
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{QuadPath, RegionMask};
use pq_veil_core::ops::EditOp;
use serde::{Deserialize, Serialize};

use crate::error::{Result, ZkError};
use crate::rp_hash::{rp_hash_internal, rp_hash_leaf, RpContentTree, RpDigest};
use crate::stark::joint_tree_air::{
    prove_joint_tree_chunk, verify_joint_tree_chunk, JointTreePubInputs, TreeBoundaryState,
    TreeStepRow, OP_LEAF_RO, OP_LEAF_WRITE, OP_MERGE, OP_REUSE,
};
use crate::stark::pixel_op_air::{
    prove_pixel_op_chunk, verify_pixel_op_chunk, PixelOpPubInputs, PixelOpRow, PIXEL_OP_BOXBLUR,
    PIXEL_OP_MOSAIC, PIXEL_OP_REDACT,
};
use crate::stark::StarkSecurityLevel;
use crate::state_machine::{
    compute_active_leaf_sets, verify_state_machine, DfsEvent, EditPublicInputs, JointTreeWitness,
    TraversalStats,
};

/// Controlled ablation modes (Proposal §3.4(4)) running on the exact same Winterfell STARK backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AblationMode {
    /// G1: Full-image block-by-block STARK (no subtree reuse).
    G1FullImage,
    /// G2: Active leaves `W U N` with independent Merkle paths (no path sharing).
    G2IndependentMerkle,
    /// G3: Subtree reuse + path sharing, proved as a single unchunked STARK.
    G3JointTreeUnchunked,
    /// G4: Full PQ-VEIL scheme — subtree reuse + path sharing + fixed-window chunked STARK.
    G4JointTreeChunked {
        /// Maximum active tree steps per chunk (power-of-two trace len <= max_tree_steps_per_chunk * 2).
        max_tree_steps_per_chunk: usize,
        /// Maximum pixel rows per pixel-op STARK chunk (controls prover peak RAM).
        max_pixels_per_chunk: usize,
    },
}

impl AblationMode {
    pub fn default_pq_veil() -> Self {
        Self::G4JointTreeChunked {
            max_tree_steps_per_chunk: 64,
            max_pixels_per_chunk: 512,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            AblationMode::G1FullImage => "G1_FullImage",
            AblationMode::G2IndependentMerkle => "G2_IndependentMerkle",
            AblationMode::G3JointTreeUnchunked => "G3_JointTree_Unchunked",
            AblationMode::G4JointTreeChunked { .. } => "G4_PQVEIL_Chunked",
        }
    }
}

/// A single serialized STARK proof chunk for the tree transition trace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeProofChunk {
    pub pub_inputs: JointTreePubInputs,
    pub stark_proof_bytes: Vec<u8>,
    pub trace_len: usize,
}

/// A single serialized STARK proof chunk for the deterministic pixel operator trace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PixelProofChunk {
    pub pub_inputs: PixelOpPubInputs,
    pub stark_proof_bytes: Vec<u8>,
    pub trace_len: usize,
}

/// Complete, original-image-free Phase 2 zero-knowledge edit proof bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase2EditProof {
    pub mode: AblationMode,
    pub security: StarkSecurityLevel,
    pub public_inputs: EditPublicInputs,
    pub tree_chunks: Vec<TreeProofChunk>,
    pub pixel_chunks: Vec<PixelProofChunk>,
    pub stats: TraversalStats,
}

/// Timing & size telemetry returned alongside proof generation for benchmarks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProofTelemetry {
    pub witness_gen_ms: f64,
    pub tree_prove_ms: f64,
    pub pixel_prove_ms: f64,
    pub total_prove_ms: f64,
    pub tree_trace_rows_total: usize,
    pub tree_trace_rows_max_chunk: usize,
    pub pixel_trace_rows_total: usize,
    pub pixel_trace_rows_max_chunk: usize,
    pub total_proof_bytes: usize,
    pub num_tree_chunks: usize,
    pub num_pixel_chunks: usize,
}

impl Phase2EditProof {
    /// Total raw STARK proof bytes across all tree & pixel chunks.
    pub fn stark_proof_bytes_len(&self) -> usize {
        let t: usize = self.tree_chunks.iter().map(|c| c.stark_proof_bytes.len()).sum();
        let p: usize = self.pixel_chunks.iter().map(|c| c.stark_proof_bytes.len()).sum();
        t + p
    }
}

/// Convert a validated `JointTreeWitness` into flat `(tree_steps, pixel_rows)` for AIR proving.
fn witness_to_air_rows(
    pub_in: &EditPublicInputs,
    witness: &JointTreeWitness,
) -> Result<(Vec<TreeStepRow>, Vec<PixelOpRow>)> {
    let depth = pub_in.layout.depth;
    let b = pub_in.layout.block_size;

    let mut stack: Vec<(RpDigest, RpDigest)> = Vec::new();
    let mut tree_steps = Vec::with_capacity(witness.events.len());
    let mut pixel_rows = Vec::new();

    for ev in &witness.events {
        match ev {
            DfsEvent::SubtreeReuse {
                level,
                node_idx: _,
                digest,
            } => {
                let span = 1u64 << (2 * (depth - *level));
                stack.push((*digest, *digest));
                tree_steps.push(TreeStepRow {
                    op_code: OP_REUSE,
                    span,
                    old_digest: *digest,
                    new_digest: *digest,
                });
            }
            DfsEvent::LeafReadOnly {
                leaf_idx,
                old_block,
            } => {
                let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
                let h = rp_hash_leaf(&pub_in.img_id, &path, old_block);
                stack.push((h, h));
                tree_steps.push(TreeStepRow {
                    op_code: OP_LEAF_RO,
                    span: 1,
                    old_digest: h,
                    new_digest: h,
                });
            }
            DfsEvent::LeafWrite {
                leaf_idx,
                old_block,
                new_block,
                div_witnesses,
            } => {
                let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
                let h_old = rp_hash_leaf(&pub_in.img_id, &path, old_block);
                let h_new = rp_hash_leaf(&pub_in.img_id, &path, new_block);
                stack.push((h_old, h_new));
                tree_steps.push(TreeStepRow {
                    op_code: OP_LEAF_WRITE,
                    span: 1,
                    old_digest: h_old,
                    new_digest: h_new,
                });

                let (bx, by) = path.to_leaf_coords();
                let base_x = bx * b;
                let base_y = by * b;
                let mut div_map = HashMap::new();
                for dw in div_witnesses {
                    div_map.insert((dw.lx, dw.ly), dw);
                }

                for ly in 0..b {
                    let y = base_y + ly;
                    for lx in 0..b {
                        let x = base_x + lx;
                        let off = ((ly as usize) * (b as usize) + (lx as usize)) * 3;
                        let old_rgb = [old_block[off], old_block[off + 1], old_block[off + 2]];
                        let new_rgb = [new_block[off], new_block[off + 1], new_block[off + 2]];
                        let editable = x < pub_in.layout.orig_width
                            && y < pub_in.layout.orig_height
                            && pub_in.region.is_pixel_editable(x, y);

                        let (op_kind, sum_rgb, denom, rem_rgb) = match pub_in.op {
                            EditOp::Redact { color } => (
                                PIXEL_OP_REDACT,
                                [color[0] as u32, color[1] as u32, color[2] as u32],
                                1u32,
                                [0u32; 3],
                            ),
                            EditOp::BoxBlur { .. } => {
                                if editable {
                                    let dw = div_map.get(&(lx, ly)).ok_or_else(|| {
                                        ZkError::InvalidWitness("missing BoxBlur div witness".into())
                                    })?;
                                    (PIXEL_OP_BOXBLUR, dw.sum, dw.count, dw.rem)
                                } else {
                                    (PIXEL_OP_BOXBLUR, [0; 3], 1, [0; 3])
                                }
                            }
                            EditOp::Mosaic { .. } => {
                                if editable {
                                    let dw = div_map.get(&(lx, ly)).ok_or_else(|| {
                                        ZkError::InvalidWitness("missing Mosaic div witness".into())
                                    })?;
                                    (PIXEL_OP_MOSAIC, dw.sum, dw.count, dw.rem)
                                } else {
                                    (PIXEL_OP_MOSAIC, [0; 3], 1, [0; 3])
                                }
                            }
                        };

                        pixel_rows.push(PixelOpRow {
                            editable,
                            op_kind,
                            old_rgb,
                            new_rgb,
                            sum_rgb,
                            denom,
                            rem_rgb,
                        });
                    }
                }
            }
            DfsEvent::InternalMerge { level, node_idx } => {
                let c3 = stack.pop().ok_or_else(|| {
                    ZkError::InvalidWitness("stack underflow building trace".into())
                })?;
                let c2 = stack.pop().ok_or_else(|| {
                    ZkError::InvalidWitness("stack underflow building trace".into())
                })?;
                let c1 = stack.pop().ok_or_else(|| {
                    ZkError::InvalidWitness("stack underflow building trace".into())
                })?;
                let c0 = stack.pop().ok_or_else(|| {
                    ZkError::InvalidWitness("stack underflow building trace".into())
                })?;
                let old_p = rp_hash_internal(*level, *node_idx, &[c0.0, c1.0, c2.0, c3.0]);
                let new_p = rp_hash_internal(*level, *node_idx, &[c0.1, c1.1, c2.1, c3.1]);
                stack.push((old_p, new_p));
                tree_steps.push(TreeStepRow {
                    op_code: OP_MERGE,
                    span: 0,
                    old_digest: old_p,
                    new_digest: new_p,
                });
            }
        }
    }

    Ok((tree_steps, pixel_rows))
}

/// Build independent Merkle path steps for ablation group G2 (no internal path sharing):
/// each active leaf `u in W U N` emits 1 leaf step + `3*depth` sibling pushes + `depth` merges,
/// directly modeling `O(t * log_4 n)` unshared authentication steps on the identical `JointTreeAir`.
fn build_g2_independent_merkle_steps(
    old_img: &RgbImage,
    new_img: &RgbImage,
    pub_in: &EditPublicInputs,
) -> Result<Vec<TreeStepRow>> {
    let layout = &pub_in.layout;
    let depth = layout.depth;
    let old_padded = old_img.pad_to_layout(layout)?;
    let new_padded = new_img.pad_to_layout(layout)?;
    let old_tree = RpContentTree::build(pub_in.img_id, &old_padded)?;
    let new_tree = RpContentTree::build(pub_in.img_id, &new_padded)?;

    let (write_set, read_only_set) = compute_active_leaf_sets(&pub_in.region, &pub_in.op)?;
    let mut active_leaves: Vec<(usize, bool)> = Vec::new();
    for &idx in &write_set {
        active_leaves.push((idx, true));
    }
    for &idx in &read_only_set {
        active_leaves.push((idx, false));
    }
    active_leaves.sort_by_key(|&(idx, _)| idx);

    let mut steps = Vec::with_capacity(active_leaves.len() * (1 + 4 * (depth as usize)));

    for (leaf_idx, is_write) in active_leaves {
        let old_proof = old_tree.prove_leaf(leaf_idx)?;
        let new_proof = new_tree.prove_leaf(leaf_idx)?;
        let h_old = old_tree.node_digest(depth, leaf_idx)?;
        let h_new = new_tree.node_digest(depth, leaf_idx)?;

        steps.push(TreeStepRow {
            op_code: if is_write { OP_LEAF_WRITE } else { OP_LEAF_RO },
            span: 1,
            old_digest: h_old,
            new_digest: h_new,
        });

        let mut cur_old = h_old;
        let mut cur_new = h_new;
        let mut idx = leaf_idx;
        for step in 0..(depth as usize) {
            let level = depth - 1 - (step as u32);
            let q = idx & 0b11;
            let parent_idx = idx >> 2;
            let old_sibs = &old_proof.siblings[step];
            let new_sibs = &new_proof.siblings[step];

            // Push 3 independent siblings per level (unshared across leaves).
            for s in 0..3 {
                steps.push(TreeStepRow {
                    op_code: OP_REUSE,
                    span: 0,
                    old_digest: old_sibs[s],
                    new_digest: old_sibs[s],
                });
            }

            let mut old_children = [RpDigest::default(); 4];
            let mut new_children = [RpDigest::default(); 4];
            let mut s = 0;
            for offset in 0..4 {
                if offset == q {
                    old_children[offset] = cur_old;
                    new_children[offset] = cur_new;
                } else {
                    old_children[offset] = old_sibs[s];
                    new_children[offset] = new_sibs[s];
                    s += 1;
                }
            }
            cur_old = rp_hash_internal(level, parent_idx, &old_children);
            cur_new = rp_hash_internal(level, parent_idx, &new_children);
            steps.push(TreeStepRow {
                op_code: OP_MERGE,
                span: 0,
                old_digest: cur_old,
                new_digest: cur_new,
            });
            idx = parent_idx;
        }
    }

    Ok(steps)
}

/// Generate a complete Phase 2 post-quantum STARK edit proof (without exposing `old_img` to verifier).
pub fn prove_edit_stark(
    old_img: &RgbImage,
    new_img: &RgbImage,
    img_id: Digest,
    region: &RegionMask,
    op: &EditOp,
    mode: AblationMode,
    security: StarkSecurityLevel,
) -> Result<(Phase2EditProof, ProofTelemetry)> {
    let t_all = Instant::now();
    let t_wit = Instant::now();

    let enable_subtree_reuse = !matches!(mode, AblationMode::G1FullImage);
    let (pub_in, witness) =
        JointTreeWitness::generate(old_img, new_img, img_id, region, op, enable_subtree_reuse)?;

    // Always verify the deterministic state machine first (defense in depth against witness bugs).
    verify_state_machine(&pub_in, &witness)?;

    let (mut tree_steps, pixel_rows) = witness_to_air_rows(&pub_in, &witness)?;
    let mut stats = witness.stats.clone();

    if matches!(mode, AblationMode::G2IndependentMerkle) {
        tree_steps = build_g2_independent_merkle_steps(old_img, new_img, &pub_in)?;
        stats.internal_merges = (stats.write_leaves + stats.read_only_leaves) * (region.layout.depth as usize);
        stats.total_events = tree_steps.len();
    }

    let witness_gen_ms = t_wit.elapsed().as_secs_f64() * 1000.0;

    // 1. Prove tree transition trace (single unchunked trace for G1/G2/G3; chunked for G4).
    let t_tree = Instant::now();
    let max_tree_chunk = match mode {
        AblationMode::G4JointTreeChunked {
            max_tree_steps_per_chunk,
            ..
        } => max_tree_steps_per_chunk.max(4),
        _ => tree_steps.len().max(1),
    };

    let mut tree_chunks = Vec::new();
    let mut cur_state = TreeBoundaryState::default();
    let total_tree_steps = tree_steps.len();
    let mut offset = 0usize;
    let mut tree_trace_rows_total = 0usize;
    let mut tree_trace_rows_max_chunk = 0usize;

    while offset < total_tree_steps {
        let end = (offset + max_tree_chunk).min(total_tree_steps);
        let is_final = end == total_tree_steps;
        let (proof_bytes, chunk_pub, trace_len) = prove_joint_tree_chunk(
            &tree_steps[offset..end],
            &cur_state,
            is_final,
            pub_in.r_old,
            pub_in.r_new,
            security,
        )?;
        cur_state = chunk_pub.end.clone();
        tree_trace_rows_total += trace_len;
        tree_trace_rows_max_chunk = tree_trace_rows_max_chunk.max(trace_len);
        tree_chunks.push(TreeProofChunk {
            pub_inputs: chunk_pub,
            stark_proof_bytes: proof_bytes,
            trace_len,
        });
        offset = end;
    }
    let tree_prove_ms = t_tree.elapsed().as_secs_f64() * 1000.0;

    // 2. Prove deterministic integer pixel operator trace (unchunked for G1/G2/G3; chunked for G4).
    let t_pix = Instant::now();
    let max_pix_chunk = match mode {
        AblationMode::G4JointTreeChunked {
            max_pixels_per_chunk,
            ..
        } => max_pixels_per_chunk.max(8),
        _ => pixel_rows.len().max(1),
    };

    let mut pixel_chunks = Vec::new();
    let mut cur_acc = 1u64;
    let mut p_offset = 0usize;
    let mut pixel_trace_rows_total = 0usize;
    let mut pixel_trace_rows_max_chunk = 0usize;

    while p_offset < pixel_rows.len() {
        let end = (p_offset + max_pix_chunk).min(pixel_rows.len());
        let (proof_bytes, chunk_pub, trace_len) =
            prove_pixel_op_chunk(&pixel_rows[p_offset..end], cur_acc, security)?;
        cur_acc = chunk_pub.end_acc;
        pixel_trace_rows_total += trace_len;
        pixel_trace_rows_max_chunk = pixel_trace_rows_max_chunk.max(trace_len);
        pixel_chunks.push(PixelProofChunk {
            pub_inputs: chunk_pub,
            stark_proof_bytes: proof_bytes,
            trace_len,
        });
        p_offset = end;
    }
    let pixel_prove_ms = t_pix.elapsed().as_secs_f64() * 1000.0;

    let proof = Phase2EditProof {
        mode,
        security,
        public_inputs: pub_in,
        tree_chunks,
        pixel_chunks,
        stats,
    };

    let telemetry = ProofTelemetry {
        witness_gen_ms,
        tree_prove_ms,
        pixel_prove_ms,
        total_prove_ms: t_all.elapsed().as_secs_f64() * 1000.0,
        tree_trace_rows_total,
        tree_trace_rows_max_chunk,
        pixel_trace_rows_total,
        pixel_trace_rows_max_chunk,
        total_proof_bytes: proof.stark_proof_bytes_len(),
        num_tree_chunks: proof.tree_chunks.len(),
        num_pixel_chunks: proof.pixel_chunks.len(),
    };

    Ok((proof, telemetry))
}

/// Verify a `Phase2EditProof` completely without access to the original image `old_img`.
pub fn verify_edit_stark(
    proof: &Phase2EditProof,
    expected_r_old: RpDigest,
    expected_r_new: RpDigest,
) -> Result<()> {
    proof.public_inputs.op.validate()?;
    proof.public_inputs.region.validate()?;

    if proof.public_inputs.r_old != expected_r_old {
        return Err(ZkError::StarkVerificationFailed(
            "CE-1 public input R_old mismatch".into(),
        ));
    }
    if proof.public_inputs.r_new != expected_r_new {
        return Err(ZkError::StarkVerificationFailed(
            "public input R_new mismatch".into(),
        ));
    }
    if proof.tree_chunks.is_empty() {
        return Err(ZkError::StarkVerificationFailed(
            "empty tree proof chunks".into(),
        ));
    }

    // 1. Verify tree chunk chaining & every Winterfell STARK proof (blocks CE-1, CE-5, CE-7).
    let mut expected_state = TreeBoundaryState::default();
    let num_tree_chunks = proof.tree_chunks.len();

    for (i, chunk) in proof.tree_chunks.iter().enumerate() {
        let is_last = i + 1 == num_tree_chunks;
        if chunk.pub_inputs.start != expected_state {
            return Err(ZkError::StarkVerificationFailed(format!(
                "CE-7 broken tree chunk boundary between chunk {} and {}",
                i.saturating_sub(1),
                i
            )));
        }
        if chunk.pub_inputs.is_final_chunk != is_last {
            return Err(ZkError::StarkVerificationFailed(
                "CE-7 invalid is_final_chunk flag".into(),
            ));
        }
        if is_last
            && (chunk.pub_inputs.r_old != expected_r_old.0
                || chunk.pub_inputs.r_new != expected_r_new.0)
        {
            return Err(ZkError::StarkVerificationFailed(
                "CE-1 final chunk root mismatch".into(),
            ));
        }

        verify_joint_tree_chunk(&chunk.stark_proof_bytes, &chunk.pub_inputs, proof.security)?;
        expected_state = chunk.pub_inputs.end.clone();
    }

    // Check full-tree leaf coverage for DFS modes (G1, G3, G4).
    if !matches!(proof.mode, AblationMode::G2IndependentMerkle) {
        let expected_leaves = proof.public_inputs.layout.num_leaves() as u64;
        if expected_state.cursor != expected_leaves {
            return Err(ZkError::StarkVerificationFailed(format!(
                "CE-5 incomplete leaf coverage: cursor={}, expected={expected_leaves}",
                expected_state.cursor
            )));
        }
        if expected_state.stack_height != 1 {
            return Err(ZkError::StarkVerificationFailed(format!(
                "CE-5 invalid final stack height: {}, expected 1",
                expected_state.stack_height
            )));
        }
    }

    // 2. Verify pixel operator chunk chaining & every Winterfell STARK proof (blocks CE-2, CE-4, CE-7).
    let (write_set, _) =
        compute_active_leaf_sets(&proof.public_inputs.region, &proof.public_inputs.op)?;
    let expected_pixels = (write_set.len() as u64)
        * (proof.public_inputs.layout.block_size as u64)
        * (proof.public_inputs.layout.block_size as u64);

    let mut expected_acc = 1u64;
    let mut verified_pixels = 0u64;
    for (i, chunk) in proof.pixel_chunks.iter().enumerate() {
        if chunk.pub_inputs.start_acc != expected_acc {
            return Err(ZkError::StarkVerificationFailed(format!(
                "CE-7 broken pixel chunk boundary at chunk {i}"
            )));
        }
        verify_pixel_op_chunk(&chunk.stark_proof_bytes, &chunk.pub_inputs, proof.security)?;
        expected_acc = chunk.pub_inputs.end_acc;
        verified_pixels += chunk.pub_inputs.num_pixels;
    }

    if verified_pixels != expected_pixels {
        return Err(ZkError::StarkVerificationFailed(format!(
            "CE-5 pixel coverage mismatch: verified={verified_pixels}, expected={expected_pixels}"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_veil_core::hash::{hash_tagged, DOMAIN_IMG_ID};
    use pq_veil_core::layout::ImageLayout;
    use pq_veil_core::ops::apply_edit;

    fn sample_image(w: u32, h: u32) -> RgbImage {
        RgbImage::from_fn(w, h, |x, y| {
            [
                ((x * 11 + y * 7 + 15) % 251) as u8,
                ((x * 3 + y * 17 + 60) % 251) as u8,
                ((x * 19 + y * 5 + 110) % 251) as u8,
            ]
        })
        .unwrap()
    }

    #[test]
    fn test_stark_all_three_ops_chunked_pq_veil() {
        let img = sample_image(64, 64);
        let layout = ImageLayout::for_image(64, 64, 8).unwrap(); // 64 leaves, depth 3
        let region = RegionMask::from_rect(layout, 16, 16, 32, 32); // 4 write leaves = 256 pixels
        let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"stark-ops-test"]);

        let ops = [
            EditOp::Redact { color: [0, 0, 0] },
            EditOp::BoxBlur { radius: 2 },
            EditOp::Mosaic { cell_size: 4 },
        ];

        let mode = AblationMode::G4JointTreeChunked {
            max_tree_steps_per_chunk: 6,
            max_pixels_per_chunk: 128,
        };

        for op in &ops {
            let outcome = apply_edit(&img, &region, op).unwrap();
            let (proof, tel) = prove_edit_stark(
                &img,
                &outcome.edited_image,
                img_id,
                &region,
                op,
                mode,
                StarkSecurityLevel::Pq128,
            )
            .unwrap();

            assert!(tel.num_tree_chunks >= 2, "G4 must exercise multi-chunk chaining");
            assert!(tel.num_pixel_chunks >= 2, "G4 must exercise multi-chunk pixel chaining");

            verify_edit_stark(&proof, proof.public_inputs.r_old, proof.public_inputs.r_new)
                .unwrap_or_else(|e| panic!("STARK verify failed for {op:?}: {e}"));
        }
    }

    #[test]
    fn test_stark_all_four_ablation_modes_and_ce7_splice_attack() {
        let img = sample_image(64, 64);
        let layout = ImageLayout::for_image(64, 64, 8).unwrap();
        let region = RegionMask::from_rect(layout, 16, 16, 24, 24); // 1 write leaf
        let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"stark-ablation-test"]);
        let op = EditOp::BoxBlur { radius: 1 };
        let outcome = apply_edit(&img, &region, &op).unwrap();

        let modes = [
            AblationMode::G1FullImage,
            AblationMode::G2IndependentMerkle,
            AblationMode::G3JointTreeUnchunked,
            AblationMode::G4JointTreeChunked {
                max_tree_steps_per_chunk: 16,
                max_pixels_per_chunk: 64,
            },
        ];

        let mut g1_rows = 0;
        let mut g3_rows = 0;
        let mut g4_proof_opt = None;

        for mode in modes {
            let (proof, tel) = prove_edit_stark(
                &img,
                &outcome.edited_image,
                img_id,
                &region,
                &op,
                mode,
                StarkSecurityLevel::FastTest,
            )
            .unwrap();
            verify_edit_stark(&proof, proof.public_inputs.r_old, proof.public_inputs.r_new)
                .unwrap();

            if matches!(mode, AblationMode::G1FullImage) {
                g1_rows = tel.tree_trace_rows_total;
            }
            if matches!(mode, AblationMode::G3JointTreeUnchunked) {
                g3_rows = tel.tree_trace_rows_total;
            }
            if matches!(mode, AblationMode::G4JointTreeChunked { .. }) {
                g4_proof_opt = Some(proof);
            }
        }

        // Subtree reuse (G3) must produce strictly fewer tree rows than full-image (G1).
        assert!(g3_rows < g1_rows, "expected G3 rows ({g3_rows}) < G1 rows ({g1_rows})");

        // CE-7: Broken chunk boundary / tampered STARK proof must be rejected!
        let mut g4 = g4_proof_opt.unwrap();
        let r_old = g4.public_inputs.r_old;
        let r_new = g4.public_inputs.r_new;

        // Tamper boundary state between chunk 0 and chunk 1
        if g4.tree_chunks.len() >= 2 {
            let mut ce7 = g4.clone();
            ce7.tree_chunks[1].pub_inputs.start.cursor += 1;
            assert!(verify_edit_stark(&ce7, r_old, r_new).is_err());
        }

        // Tamper STARK proof bytes directly
        g4.tree_chunks[0].stark_proof_bytes[0] ^= 0xFF;
        assert!(verify_edit_stark(&g4, r_old, r_new).is_err());
    }
}
