//! Post-order DFS joint-tree state machine with subtree reuse and exact integer op checks.
//!
//! This module serves two critical purposes (Proposal §3.1(4) & §3.3(3)):
//! 1. Provides an exact,原图-free (original-image-free) deterministic reference verifier to validate
//!    constraint completeness and catch traversal/boundary/operator bugs before STARK circuitization.
//! 2. Generates canonical post-order DFS execution events and arithmetic witnesses that directly
//!    feed both the unchunked STARK (G1/G2/G3) and chunked STARK (G4) provers.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use pq_veil_core::hash::Digest;
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{ImageLayout, QuadPath, RegionMask};
use pq_veil_core::ops::EditOp;
use serde::{Deserialize, Serialize};

use crate::error::{Result, ZkError};
use crate::rp_hash::{rp_hash_internal, rp_hash_leaf, RpContentTree, RpDigest};

/// Public statement verified by the verifier (contains NO original pixels).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditPublicInputs {
    pub img_id: Digest,
    pub layout: ImageLayout,
    pub region: RegionMask,
    pub op: EditOp,
    pub r_old: RpDigest,
    pub r_new: RpDigest,
}

/// Per-pixel deterministic integer arithmetic witness for `BoxBlur` and `Mosaic`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelDivWitness {
    /// Local pixel coordinates inside the leaf block `(lx, ly)` in `0..block_size`.
    pub lx: u32,
    pub ly: u32,
    /// Exact integer sum of original pixels in the window/cell for `[R, G, B]`.
    pub sum: [u32; 3],
    /// Exact denominator `K` (window size `(2r+1)^2` or clamped cell pixel count).
    pub count: u32,
    /// Integer division remainder `rem[c] = sum[c] - count * new_px[c]`, must satisfy `0 <= rem < count`.
    pub rem: [u32; 3],
}

/// A single event in the post-order DFS joint-tree traversal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DfsEvent {
    /// Reuse an entire unmodified subtree at `(level, node_idx)` without descending.
    /// Enforces `h_old == h_new` and advances `next_leaf_cursor` by `4^(depth - level)`.
    SubtreeReuse {
        level: u32,
        node_idx: usize,
        digest: RpDigest,
    },
    /// Read-only neighborhood leaf `u in N` (`u not in W`):
    /// Enforces `h_old == h_new == H(old_block)` and exposes `old_block` to the authenticated pixel pool.
    LeafReadOnly {
        leaf_idx: usize,
        old_block: Vec<u8>,
    },
    /// Editable write leaf `u in W`:
    /// Verifies `old_block` against `R_old`, `new_block` against `R_new`, and pixel-level op compliance.
    LeafWrite {
        leaf_idx: usize,
        old_block: Vec<u8>,
        new_block: Vec<u8>,
        /// For `BoxBlur` / `Mosaic`, exact quotient-remainder witnesses for editable pixels in this leaf.
        div_witnesses: Vec<PixelDivWitness>,
    },
    /// Merge top 4 `(old, new)` digest pairs on the DFS stack into parent `(level, node_idx)`.
    InternalMerge {
        level: u32,
        node_idx: usize,
    },
}

/// Structural complexity metrics recorded during witness generation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TraversalStats {
    pub total_leaves: usize,
    pub write_leaves: usize,
    pub read_only_leaves: usize,
    pub reused_subtrees: usize,
    pub internal_merges: usize,
    pub total_events: usize,
    pub max_stack_depth: usize,
    /// Upper bound from Proposal Eq. 3: `sum_{l=0}^{d-1} min(4^l, t)` where `t = k + b`.
    pub eq3_upper_bound: usize,
}

/// Complete private witness for the DFS joint-tree state machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JointTreeWitness {
    pub events: Vec<DfsEvent>,
    pub stats: TraversalStats,
}

/// Compute the active leaf sets `(W, N)` directly from `region` and `op`.
/// Notice this depends ONLY on public metadata (`region`, `op`), NOT on pixel values!
pub fn compute_active_leaf_sets(
    region: &RegionMask,
    op: &EditOp,
) -> Result<(BTreeSet<usize>, BTreeSet<usize>)> {
    op.validate()?;
    region.validate()?;

    let b = region.layout.block_size;
    let depth = region.layout.depth;
    let w = region.layout.orig_width;
    let h = region.layout.orig_height;

    let leaf_of = |x: u32, y: u32| -> usize {
        QuadPath::from_leaf_coords(x / b, y / b, depth)
            .expect("valid pixel coord")
            .to_leaf_index()
    };

    let mut write_set = BTreeSet::new();
    let mut read_set = BTreeSet::new();
    let mut visited_mosaic_cells: BTreeSet<(u32, u32)> = BTreeSet::new();

    for y in 0..h {
        for x in 0..w {
            if !region.is_pixel_editable(x, y) {
                continue;
            }
            write_set.insert(leaf_of(x, y));

            match *op {
                EditOp::Redact { .. } => {}
                EditOp::BoxBlur { radius } => {
                    let r = radius as i64;
                    let x0 = (x as i64 - r).clamp(0, (w - 1) as i64) as u32;
                    let x1 = (x as i64 + r).clamp(0, (w - 1) as i64) as u32;
                    let y0 = (y as i64 - r).clamp(0, (h - 1) as i64) as u32;
                    let y1 = (y as i64 + r).clamp(0, (h - 1) as i64) as u32;
                    for by in (y0 / b)..=(y1 / b) {
                        for bx in (x0 / b)..=(x1 / b) {
                            read_set.insert(
                                QuadPath::from_leaf_coords(bx, by, depth)
                                    .expect("valid block coord")
                                    .to_leaf_index(),
                            );
                        }
                    }
                }
                EditOp::Mosaic { cell_size } => {
                    let cell_key = (x / cell_size, y / cell_size);
                    if visited_mosaic_cells.insert(cell_key) {
                        let cx0 = cell_key.0 * cell_size;
                        let cy0 = cell_key.1 * cell_size;
                        let cx1 = (cx0 + cell_size).min(w) - 1;
                        let cy1 = (cy0 + cell_size).min(h) - 1;
                        for by in (cy0 / b)..=(cy1 / b) {
                            for bx in (cx0 / b)..=(cx1 / b) {
                                read_set.insert(
                                    QuadPath::from_leaf_coords(bx, by, depth)
                                        .expect("valid block coord")
                                        .to_leaf_index(),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let read_only_set: BTreeSet<usize> = read_set.difference(&write_set).copied().collect();
    Ok((write_set, read_only_set))
}

/// Proposal Eq. 3 theoretical upper bound on internal merges: `sum_{l=0}^{d-1} min(4^l, t)`.
pub fn eq3_internal_upper_bound(depth: u32, active_leaves: usize) -> usize {
    let mut sum = 0usize;
    for l in 0..depth {
        let level_cap = 1usize << (2 * l);
        sum += level_cap.min(active_leaves);
    }
    sum
}

impl JointTreeWitness {
    /// Generate the post-order DFS witness for `(old_img -> new_img)` under `(region, op)`.
    ///
    /// Set `enable_subtree_reuse = true` for PQ-VEIL (G3/G4), or `false` for the full-image
    /// block-by-block ablation baseline (G1).
    pub fn generate(
        old_img: &RgbImage,
        new_img: &RgbImage,
        img_id: Digest,
        region: &RegionMask,
        op: &EditOp,
        enable_subtree_reuse: bool,
    ) -> Result<(EditPublicInputs, Self)> {
        op.validate()?;
        region.validate()?;

        let layout = &region.layout;
        let old_padded = old_img.pad_to_layout(layout)?;
        let new_padded = new_img.pad_to_layout(layout)?;

        let old_tree = RpContentTree::build(img_id, &old_padded)?;
        let new_tree = RpContentTree::build(img_id, &new_padded)?;

        let (write_set, read_only_set) = compute_active_leaf_sets(region, op)?;
        let mut active_set: BTreeSet<usize> = BTreeSet::new();
        active_set.extend(write_set.iter().copied());
        active_set.extend(read_only_set.iter().copied());

        let depth = layout.depth;
        let b = layout.block_size;

        // Precompute exact cell sums for Mosaic to avoid redundant work.
        let mut mosaic_cell_sums: HashMap<(u32, u32), ([u32; 3], u32)> = HashMap::new();

        let mut events = Vec::new();
        let mut stats = TraversalStats {
            total_leaves: layout.num_leaves(),
            write_leaves: write_set.len(),
            read_only_leaves: read_only_set.len(),
            eq3_upper_bound: eq3_internal_upper_bound(depth, active_set.len()),
            ..Default::default()
        };

        // Helper: check whether subtree `(level, node_idx)` contains any active leaf.
        let subtree_has_active = |level: u32, node_idx: usize| -> bool {
            let span = 1usize << (2 * (depth - level));
            let start = node_idx * span;
            let end = start + span;
            active_set.range(start..end).next().is_some()
        };

        #[allow(clippy::too_many_arguments)]
        fn dfs_build(
            level: u32,
            node_idx: usize,
            depth: u32,
            b: u32,
            enable_subtree_reuse: bool,
            old_img: &RgbImage,
            new_img: &RgbImage,
            old_padded: &pq_veil_core::image::PaddedImage,
            new_padded: &pq_veil_core::image::PaddedImage,
            old_tree: &RpContentTree,
            region: &RegionMask,
            op: &EditOp,
            write_set: &BTreeSet<usize>,
            read_only_set: &BTreeSet<usize>,
            subtree_has_active: &dyn Fn(u32, usize) -> bool,
            mosaic_cell_sums: &mut HashMap<(u32, u32), ([u32; 3], u32)>,
            events: &mut Vec<DfsEvent>,
            stats: &mut TraversalStats,
        ) -> Result<()> {
            if enable_subtree_reuse && !subtree_has_active(level, node_idx) {
                let digest = old_tree.node_digest(level, node_idx)?;
                events.push(DfsEvent::SubtreeReuse {
                    level,
                    node_idx,
                    digest,
                });
                stats.reused_subtrees += 1;
                return Ok(());
            }

            if level == depth {
                let leaf_idx = node_idx;
                let old_block = old_padded.extract_leaf(leaf_idx)?;
                if write_set.contains(&leaf_idx) {
                    let new_block = new_padded.extract_leaf(leaf_idx)?;
                    let path = QuadPath::from_leaf_index(leaf_idx, depth)?;
                    let (bx, by) = path.to_leaf_coords();
                    let base_x = bx * b;
                    let base_y = by * b;

                    let mut div_witnesses = Vec::new();
                    match *op {
                        EditOp::Redact { .. } => {}
                        EditOp::BoxBlur { radius } => {
                            let r = radius as i64;
                            let count = (2 * radius + 1) * (2 * radius + 1);
                            for ly in 0..b {
                                let y = base_y + ly;
                                if y >= old_img.height {
                                    continue;
                                }
                                for lx in 0..b {
                                    let x = base_x + lx;
                                    if x >= old_img.width || !region.is_pixel_editable(x, y) {
                                        continue;
                                    }
                                    let mut sum = [0u32; 3];
                                    for dy in -r..=r {
                                        let ny =
                                            (y as i64 + dy).clamp(0, (old_img.height - 1) as i64)
                                                as u32;
                                        for dx in -r..=r {
                                            let nx = (x as i64 + dx)
                                                .clamp(0, (old_img.width - 1) as i64)
                                                as u32;
                                            let px = old_img.get_pixel(nx, ny);
                                            sum[0] += px[0] as u32;
                                            sum[1] += px[1] as u32;
                                            sum[2] += px[2] as u32;
                                        }
                                    }
                                    let new_px = new_img.get_pixel(x, y);
                                    let rem = [
                                        sum[0].saturating_sub(count * new_px[0] as u32),
                                        sum[1].saturating_sub(count * new_px[1] as u32),
                                        sum[2].saturating_sub(count * new_px[2] as u32),
                                    ];
                                    div_witnesses.push(PixelDivWitness {
                                        lx,
                                        ly,
                                        sum,
                                        count,
                                        rem,
                                    });
                                }
                            }
                        }
                        EditOp::Mosaic { cell_size } => {
                            for ly in 0..b {
                                let y = base_y + ly;
                                if y >= old_img.height {
                                    continue;
                                }
                                for lx in 0..b {
                                    let x = base_x + lx;
                                    if x >= old_img.width || !region.is_pixel_editable(x, y) {
                                        continue;
                                    }
                                    let cell_key = (x / cell_size, y / cell_size);
                                    let (sum, count) =
                                        *mosaic_cell_sums.entry(cell_key).or_insert_with(|| {
                                            let cx0 = cell_key.0 * cell_size;
                                            let cy0 = cell_key.1 * cell_size;
                                            let cx1 = (cx0 + cell_size).min(old_img.width);
                                            let cy1 = (cy0 + cell_size).min(old_img.height);
                                            let mut s = [0u32; 3];
                                            let mut c = 0u32;
                                            for cy in cy0..cy1 {
                                                for cx in cx0..cx1 {
                                                    let px = old_img.get_pixel(cx, cy);
                                                    s[0] += px[0] as u32;
                                                    s[1] += px[1] as u32;
                                                    s[2] += px[2] as u32;
                                                    c += 1;
                                                }
                                            }
                                            (s, c)
                                        });
                                    let new_px = new_img.get_pixel(x, y);
                                    let rem = [
                                        sum[0].saturating_sub(count * new_px[0] as u32),
                                        sum[1].saturating_sub(count * new_px[1] as u32),
                                        sum[2].saturating_sub(count * new_px[2] as u32),
                                    ];
                                    div_witnesses.push(PixelDivWitness {
                                        lx,
                                        ly,
                                        sum,
                                        count,
                                        rem,
                                    });
                                }
                            }
                        }
                    }

                    events.push(DfsEvent::LeafWrite {
                        leaf_idx,
                        old_block,
                        new_block,
                        div_witnesses,
                    });
                } else if read_only_set.contains(&leaf_idx) || !enable_subtree_reuse {
                    events.push(DfsEvent::LeafReadOnly {
                        leaf_idx,
                        old_block,
                    });
                } else {
                    let digest = old_tree.node_digest(level, node_idx)?;
                    events.push(DfsEvent::SubtreeReuse {
                        level,
                        node_idx,
                        digest,
                    });
                    stats.reused_subtrees += 1;
                }
                return Ok(());
            }

            // Internal active node: visit 4 children in canonical Morton order 0..=3, then merge.
            for q in 0..4 {
                dfs_build(
                    level + 1,
                    node_idx * 4 + q,
                    depth,
                    b,
                    enable_subtree_reuse,
                    old_img,
                    new_img,
                    old_padded,
                    new_padded,
                    old_tree,
                    region,
                    op,
                    write_set,
                    read_only_set,
                    subtree_has_active,
                    mosaic_cell_sums,
                    events,
                    stats,
                )?;
            }
            events.push(DfsEvent::InternalMerge { level, node_idx });
            stats.internal_merges += 1;
            Ok(())
        }

        dfs_build(
            0,
            0,
            depth,
            b,
            enable_subtree_reuse,
            old_img,
            new_img,
            &old_padded,
            &new_padded,
            &old_tree,
            region,
            op,
            &write_set,
            &read_only_set,
            &subtree_has_active,
            &mut mosaic_cell_sums,
            &mut events,
            &mut stats,
        )?;

        stats.total_events = events.len();
        stats.max_stack_depth = compute_max_stack_depth(&events);

        let public_inputs = EditPublicInputs {
            img_id,
            layout: layout.clone(),
            region: region.clone(),
            op: op.clone(),
            r_old: old_tree.root(),
            r_new: new_tree.root(),
        };

        Ok((public_inputs, Self { events, stats }))
    }
}

fn compute_max_stack_depth(events: &[DfsEvent]) -> usize {
    let mut cur = 0usize;
    let mut max_d = 0usize;
    for ev in events {
        match ev {
            DfsEvent::SubtreeReuse { .. }
            | DfsEvent::LeafReadOnly { .. }
            | DfsEvent::LeafWrite { .. } => {
                cur += 1;
                max_d = max_d.max(cur);
            }
            DfsEvent::InternalMerge { .. } => {
                cur = cur.saturating_sub(3);
            }
        }
    }
    max_d
}

/// Deterministic, original-image-free reference verifier for the DFS joint-tree state machine.
///
/// Verifies all 4 Phase 2 properties and blocks all 6 single-trace counterexamples (CE-1..CE-6).
pub fn verify_state_machine(
    pub_in: &EditPublicInputs,
    witness: &JointTreeWitness,
) -> Result<()> {
    pub_in.op.validate()?;
    pub_in.region.validate()?;

    let layout = &pub_in.layout;
    let depth = layout.depth;
    let b = layout.block_size;
    let num_leaves = layout.num_leaves();
    let expected_block_len = layout.leaf_byte_len();

    let (write_set, _read_only_set) = compute_active_leaf_sets(&pub_in.region, &pub_in.op)?;

    // Stack stores `(level, node_idx, old_digest, new_digest)`.
    let mut stack: Vec<(u32, usize, RpDigest, RpDigest)> = Vec::new();
    let mut next_leaf_cursor = 0usize;

    // Authenticated old-pixel pool populated ONLY from leaves hashed into `R_old`.
    // Maps `leaf_idx -> old_block_bytes` so cross-boundary `BoxBlur`/`Mosaic` checks
    // can never read unauthenticated/forged neighborhood pixels (blocks CE-3).
    let mut auth_old_blocks: BTreeMap<usize, &[u8]> = BTreeMap::new();
    let mut write_leaf_records: Vec<(usize, &[u8], &[u8], &[PixelDivWitness])> = Vec::new();

    for ev in &witness.events {
        match ev {
            DfsEvent::SubtreeReuse {
                level,
                node_idx,
                digest,
            } => {
                if *level > depth {
                    return Err(ZkError::VerificationFailed("invalid subtree level".into()));
                }
                let span = 1usize << (2 * (depth - *level));
                let expected_start = (*node_idx)
                    .checked_mul(span)
                    .ok_or_else(|| ZkError::VerificationFailed("node_idx overflow".into()))?;
                if expected_start != next_leaf_cursor {
                    return Err(ZkError::VerificationFailed(format!(
                        "CE-5/CE-6 cursor mismatch at SubtreeReuse: expected leaf {next_leaf_cursor}, got {expected_start}"
                    )));
                }
                // Ensure no write leaf lies inside a reused subtree (blocks CE-2 / skipping edits).
                if write_set
                    .range(expected_start..(expected_start + span))
                    .next()
                    .is_some()
                {
                    return Err(ZkError::VerificationFailed(format!(
                        "SubtreeReuse at ({level}, {node_idx}) illegally skips editable write leaves"
                    )));
                }
                next_leaf_cursor += span;
                stack.push((*level, *node_idx, *digest, *digest));
            }
            DfsEvent::LeafReadOnly {
                leaf_idx,
                old_block,
            } => {
                if *leaf_idx != next_leaf_cursor {
                    return Err(ZkError::VerificationFailed(format!(
                        "CE-5/CE-6 cursor mismatch at LeafReadOnly: expected {next_leaf_cursor}, got {leaf_idx}"
                    )));
                }
                if old_block.len() != expected_block_len {
                    return Err(ZkError::VerificationFailed(
                        "LeafReadOnly block size mismatch".into(),
                    ));
                }
                if write_set.contains(leaf_idx) {
                    return Err(ZkError::VerificationFailed(format!(
                        "LeafReadOnly illegally covers editable write leaf {leaf_idx}"
                    )));
                }
                let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
                let h = rp_hash_leaf(&pub_in.img_id, &path, old_block);
                auth_old_blocks.insert(*leaf_idx, old_block.as_slice());
                next_leaf_cursor += 1;
                stack.push((depth, *leaf_idx, h, h));
            }
            DfsEvent::LeafWrite {
                leaf_idx,
                old_block,
                new_block,
                div_witnesses,
            } => {
                if *leaf_idx != next_leaf_cursor {
                    return Err(ZkError::VerificationFailed(format!(
                        "CE-5/CE-6 cursor mismatch at LeafWrite: expected {next_leaf_cursor}, got {leaf_idx}"
                    )));
                }
                if old_block.len() != expected_block_len || new_block.len() != expected_block_len {
                    return Err(ZkError::VerificationFailed(
                        "LeafWrite block size mismatch".into(),
                    ));
                }
                let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
                let h_old = rp_hash_leaf(&pub_in.img_id, &path, old_block);
                let h_new = rp_hash_leaf(&pub_in.img_id, &path, new_block);
                auth_old_blocks.insert(*leaf_idx, old_block.as_slice());
                write_leaf_records.push((
                    *leaf_idx,
                    old_block.as_slice(),
                    new_block.as_slice(),
                    div_witnesses.as_slice(),
                ));
                next_leaf_cursor += 1;
                stack.push((depth, *leaf_idx, h_old, h_new));
            }
            DfsEvent::InternalMerge { level, node_idx } => {
                if *level >= depth {
                    return Err(ZkError::VerificationFailed(
                        "InternalMerge level must be < depth".into(),
                    ));
                }
                if stack.len() < 4 {
                    return Err(ZkError::VerificationFailed(
                        "stack underflow at InternalMerge".into(),
                    ));
                }
                let c3 = stack.pop().unwrap();
                let c2 = stack.pop().unwrap();
                let c1 = stack.pop().unwrap();
                let c0 = stack.pop().unwrap();
                let kids = [c0, c1, c2, c3];
                for (q, &(c_lvl, c_idx, _, _)) in kids.iter().enumerate() {
                    if c_lvl != *level + 1 || c_idx != (*node_idx) * 4 + q {
                        return Err(ZkError::VerificationFailed(format!(
                            "CE-6 child order/path mismatch at InternalMerge({level}, {node_idx}) quadrant {q}"
                        )));
                    }
                }
                let old_parent = rp_hash_internal(
                    *level,
                    *node_idx,
                    &[c0.2, c1.2, c2.2, c3.2],
                );
                let new_parent = rp_hash_internal(
                    *level,
                    *node_idx,
                    &[c0.3, c1.3, c2.3, c3.3],
                );
                stack.push((*level, *node_idx, old_parent, new_parent));
            }
        }
    }

    // Check full tree coverage & root boundary assertions (blocks CE-1, CE-5).
    if next_leaf_cursor != num_leaves {
        return Err(ZkError::VerificationFailed(format!(
            "CE-5 incomplete leaf coverage: cursor={next_leaf_cursor}, expected={num_leaves}"
        )));
    }
    if stack.len() != 1 {
        return Err(ZkError::VerificationFailed(format!(
            "CE-5 invalid final stack height: {}, expected 1",
            stack.len()
        )));
    }
    let (root_lvl, root_idx, final_old, final_new) = stack[0];
    if root_lvl != 0 || root_idx != 0 {
        return Err(ZkError::VerificationFailed(
            "final stack item is not root (0, 0)".into(),
        ));
    }
    if final_old != pub_in.r_old {
        return Err(ZkError::VerificationFailed(
            "CE-1 reconstructed R_old does not match public input".into(),
        ));
    }
    if final_new != pub_in.r_new {
        return Err(ZkError::VerificationFailed(
            "reconstructed R_new does not match public input".into(),
        ));
    }

    // Helper: read an authenticated old pixel `(px, py)` exclusively from `auth_old_blocks`.
    let read_auth_old_pixel = |px: u32, py: u32| -> Result<[u8; 3]> {
        let leaf_idx = QuadPath::from_leaf_coords(px / b, py / b, depth)?.to_leaf_index();
        let block = auth_old_blocks.get(&leaf_idx).ok_or_else(|| {
            ZkError::VerificationFailed(format!(
                "CE-3 pixel ({px}, {py}) in leaf {leaf_idx} is missing from authenticated R_old pool"
            ))
        })?;
        let lx = (px % b) as usize;
        let ly = (py % b) as usize;
        let off = (ly * (b as usize) + lx) * 3;
        Ok([block[off], block[off + 1], block[off + 2]])
    };

    // Verify per-pixel deterministic integer operator constraints on every write leaf.
    for (leaf_idx, old_block, new_block, div_witnesses) in write_leaf_records {
        let path = QuadPath::from_leaf_index(leaf_idx, depth)?;
        let (bx, by) = path.to_leaf_coords();
        let base_x = bx * b;
        let base_y = by * b;

        let mut div_map: HashMap<(u32, u32), &PixelDivWitness> = HashMap::new();
        for dw in div_witnesses {
            if div_map.insert((dw.lx, dw.ly), dw).is_some() {
                return Err(ZkError::VerificationFailed(
                    "duplicate PixelDivWitness coordinate".into(),
                ));
            }
        }

        for ly in 0..b {
            let y = base_y + ly;
            for lx in 0..b {
                let x = base_x + lx;
                let off = ((ly as usize) * (b as usize) + (lx as usize)) * 3;
                let old_px = [old_block[off], old_block[off + 1], old_block[off + 2]];
                let new_px = [new_block[off], new_block[off + 1], new_block[off + 2]];

                let in_bounds = x < layout.orig_width && y < layout.orig_height;
                let editable = in_bounds && pub_in.region.is_pixel_editable(x, y);

                if !editable {
                    // CE-2: out-of-region or padding pixel MUST remain strictly unchanged.
                    if new_px != old_px {
                        return Err(ZkError::VerificationFailed(format!(
                            "CE-2 out-of-region pixel ({x}, {y}) modified"
                        )));
                    }
                    continue;
                }

                match pub_in.op {
                    EditOp::Redact { color } => {
                        if new_px != color {
                            return Err(ZkError::VerificationFailed(format!(
                                "CE-4 Redact mismatch at ({x}, {y}): got {:?}, expected {:?}",
                                new_px, color
                            )));
                        }
                    }
                    EditOp::BoxBlur { radius } => {
                        let dw = div_map.get(&(lx, ly)).ok_or_else(|| {
                            ZkError::VerificationFailed(format!(
                                "missing BoxBlur witness at ({x}, {y})"
                            ))
                        })?;
                        let expected_k = (2 * radius + 1) * (2 * radius + 1);
                        if dw.count != expected_k {
                            return Err(ZkError::VerificationFailed(
                                "CE-4 BoxBlur denominator mismatch".into(),
                            ));
                        }
                        let r = radius as i64;
                        let mut sum = [0u32; 3];
                        for dy in -r..=r {
                            let ny =
                                (y as i64 + dy).clamp(0, (layout.orig_height - 1) as i64) as u32;
                            for dx in -r..=r {
                                let nx =
                                    (x as i64 + dx).clamp(0, (layout.orig_width - 1) as i64) as u32;
                                let px = read_auth_old_pixel(nx, ny)?;
                                sum[0] += px[0] as u32;
                                sum[1] += px[1] as u32;
                                sum[2] += px[2] as u32;
                            }
                        }
                        if dw.sum != sum {
                            return Err(ZkError::VerificationFailed(format!(
                                "CE-3/CE-4 BoxBlur sum mismatch at ({x}, {y})"
                            )));
                        }
                        for c in 0..3 {
                            if dw.rem[c] >= dw.count {
                                return Err(ZkError::VerificationFailed(format!(
                                    "CE-4 BoxBlur remainder out of range at ({x}, {y}) ch {c}"
                                )));
                            }
                            if dw.count * (new_px[c] as u32) + dw.rem[c] != dw.sum[c] {
                                return Err(ZkError::VerificationFailed(format!(
                                    "CE-4 BoxBlur quotient-remainder equation failed at ({x}, {y}) ch {c}"
                                )));
                            }
                        }
                    }
                    EditOp::Mosaic { cell_size } => {
                        let dw = div_map.get(&(lx, ly)).ok_or_else(|| {
                            ZkError::VerificationFailed(format!(
                                "missing Mosaic witness at ({x}, {y})"
                            ))
                        })?;
                        let cx0 = (x / cell_size) * cell_size;
                        let cy0 = (y / cell_size) * cell_size;
                        let cx1 = (cx0 + cell_size).min(layout.orig_width);
                        let cy1 = (cy0 + cell_size).min(layout.orig_height);
                        let expected_k = (cx1 - cx0) * (cy1 - cy0);
                        if dw.count != expected_k {
                            return Err(ZkError::VerificationFailed(
                                "CE-4 Mosaic cell denominator mismatch".into(),
                            ));
                        }
                        let mut sum = [0u32; 3];
                        for cy in cy0..cy1 {
                            for cx in cx0..cx1 {
                                let px = read_auth_old_pixel(cx, cy)?;
                                sum[0] += px[0] as u32;
                                sum[1] += px[1] as u32;
                                sum[2] += px[2] as u32;
                            }
                        }
                        if dw.sum != sum {
                            return Err(ZkError::VerificationFailed(format!(
                                "CE-3/CE-4 Mosaic sum mismatch at ({x}, {y})"
                            )));
                        }
                        for c in 0..3 {
                            if dw.rem[c] >= dw.count {
                                return Err(ZkError::VerificationFailed(format!(
                                    "CE-4 Mosaic remainder out of range at ({x}, {y}) ch {c}"
                                )));
                            }
                            if dw.count * (new_px[c] as u32) + dw.rem[c] != dw.sum[c] {
                                return Err(ZkError::VerificationFailed(format!(
                                    "CE-4 Mosaic quotient-remainder equation failed at ({x}, {y}) ch {c}"
                                )));
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_veil_core::hash::{hash_tagged, DOMAIN_IMG_ID};
    use pq_veil_core::ops::apply_edit;

    fn sample_image(w: u32, h: u32) -> RgbImage {
        RgbImage::from_fn(w, h, |x, y| {
            [
                ((x * 13 + y * 7) % 251) as u8,
                ((x * 5 + y * 19 + 40) % 251) as u8,
                ((x * 23 + y * 3 + 90) % 251) as u8,
            ]
        })
        .unwrap()
    }

    #[test]
    fn test_state_machine_all_three_ops_and_eq3_bound() {
        let img = sample_image(64, 64);
        let layout = ImageLayout::for_image(64, 64, 8).unwrap(); // depth = 3, 64 leaves
        let region = RegionMask::from_rect(layout.clone(), 16, 16, 32, 32);
        let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"phase2-test"]);

        let ops = [
            EditOp::Redact { color: [10, 20, 30] },
            EditOp::BoxBlur { radius: 2 },
            EditOp::Mosaic { cell_size: 6 },
        ];

        for op in &ops {
            let outcome = apply_edit(&img, &region, op).unwrap();
            let (pub_in, witness) = JointTreeWitness::generate(
                &img,
                &outcome.edited_image,
                img_id,
                &region,
                op,
                true,
            )
            .unwrap();

            assert!(witness.stats.write_leaves == 4);
            if matches!(op, EditOp::BoxBlur { .. } | EditOp::Mosaic { .. }) {
                assert!(witness.stats.read_only_leaves > 0);
            }

            assert!(
                witness.stats.internal_merges <= witness.stats.eq3_upper_bound,
                "internal merges {} exceeded Eq.3 bound {}",
                witness.stats.internal_merges,
                witness.stats.eq3_upper_bound
            );
            assert!(witness.stats.reused_subtrees > 0);
            assert!(witness.stats.max_stack_depth <= 3 * (layout.depth as usize) + 1);

            verify_state_machine(&pub_in, &witness)
                .unwrap_or_else(|e| panic!("op {op:?} failed verification: {e}"));
        }
    }

    #[test]
    fn test_state_machine_counterexamples_ce1_to_ce6() {
        let img = sample_image(64, 64);
        let layout = ImageLayout::for_image(64, 64, 8).unwrap();
        let region = RegionMask::from_rect(layout, 16, 16, 32, 32);
        let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"phase2-ce"]);
        let op = EditOp::BoxBlur { radius: 2 };
        let outcome = apply_edit(&img, &region, &op).unwrap();

        let (pub_in, witness) =
            JointTreeWitness::generate(&img, &outcome.edited_image, img_id, &region, &op, true)
                .unwrap();
        assert!(witness.stats.write_leaves == 4);
        assert!(witness.stats.read_only_leaves > 0);

        // CE-1: Wrong R_old
        let mut ce1 = pub_in.clone();
        ce1.r_old.0[0] ^= 1;
        assert!(verify_state_machine(&ce1, &witness).is_err());

        // CE-2: Out-of-region pixel write (modify pixel in a partial-overlap region)
        let partial_region = RegionMask::from_rect(pub_in.layout.clone(), 18, 18, 30, 30);
        let partial_out = apply_edit(&img, &partial_region, &op).unwrap();
        let mut tampered_img = partial_out.edited_image.clone();
        let p = tampered_img.get_pixel(16, 16); // same leaf as (18,18), but outside mask!
        tampered_img.set_pixel(16, 16, [p[0].wrapping_add(1), p[1], p[2]]);
        let (ce2_pub, ce2_wit) = JointTreeWitness::generate(
            &img,
            &tampered_img,
            img_id,
            &partial_region,
            &op,
            true,
        )
        .unwrap();
        assert!(verify_state_machine(&ce2_pub, &ce2_wit).is_err());

        // CE-3: Forged read-only neighborhood pixel
        let mut ce3_wit = witness.clone();
        for ev in &mut ce3_wit.events {
            if let DfsEvent::LeafReadOnly { old_block, .. } = ev {
                old_block[0] ^= 0xFF;
                break;
            }
        }
        assert!(verify_state_machine(&pub_in, &ce3_wit).is_err());

        // CE-4: Remainder cheat / wrong op output
        let mut ce4_wit = witness.clone();
        for ev in &mut ce4_wit.events {
            if let DfsEvent::LeafWrite { div_witnesses, .. } = ev {
                div_witnesses[0].rem[0] = div_witnesses[0].count; // rem == K (illegal)
                break;
            }
        }
        assert!(verify_state_machine(&pub_in, &ce4_wit).is_err());

        // CE-5: Missing leaf (drop first SubtreeReuse)
        let mut ce5_wit = witness.clone();
        let pos = ce5_wit
            .events
            .iter()
            .position(|e| matches!(e, DfsEvent::SubtreeReuse { .. }))
            .unwrap();
        ce5_wit.events.remove(pos);
        assert!(verify_state_machine(&pub_in, &ce5_wit).is_err());

        // CE-6: Swapped subtrees (swap two adjacent events)
        let mut ce6_wit = witness.clone();
        ce6_wit.events.swap(0, 1);
        assert!(verify_state_machine(&pub_in, &ce6_wit).is_err());
    }
}
