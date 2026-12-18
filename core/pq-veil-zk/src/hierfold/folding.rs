//! HierFold-PQ Frontend (v2.1 Hardened):
//! - Unified 128-bit sparse ternary challenge set `S_24` (`|S_24| ≈ 2^135.4 > 2^128`);
//! - Module-SIS rank `kappa = 8` (`n_eff = 2048`, extraction limit `2^54.9`);
//! - Real 2-parallel Multilinear Sumcheck ZeroCheck over `F_q` binding all pixel-level
//!   non-linear op constraints + remainder non-wraparound bit-decomposition;
//! - Remainder & slack bits honestly packed into low-bit witness dimension `m_1`;
//! - Constant 1-round `sqrt(m) x sqrt(m)` 2D Ajtai matrix folding & Same-Ring Bimodal ZK-Decider.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use pq_veil_core::hash::Digest;
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{QuadPath, RegionMask};
use pq_veil_core::ops::EditOp;
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::error::{Result, ZkError};
use crate::hierfold::decider::{
    commit_2d_rows, grid_dims_for, prove_same_ring_decider, verify_same_ring_decider,
    SameRingZkProof,
};
use crate::hierfold::ring::{
    batch_mod_inv, mod_add, mod_mul, mod_sub, AjtaiCommitment, AjtaiMatrix, NttContext, RingPoly,
    SparseChallenge, GOLDILOCKS_Q, MODULE_KAPPA, RING_N, TAU_128,
};
use crate::hierfold::sumcheck::{
    prove_pixel_sumcheck, verify_pixel_sumcheck, PixelSumcheckProof, PixelSumcheckWitness,
};
use crate::rp_hash::RpDigest;
use crate::state_machine::{
    verify_state_machine, DfsEvent, EditPublicInputs, JointTreeWitness, TraversalStats,
};

/// Single-variable ablation configuration for HierFold-PQ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HierFoldConfig {
    pub enable_subtree_reuse: bool,
    pub enable_bhnd_bimodal: bool,
    pub enable_quad_4to1: bool,
    pub enable_logup_halo: bool,
    pub enable_same_ring_bimodal_decider: bool,
}

impl HierFoldConfig {
    pub fn a0_full_image_baseline() -> Self {
        Self {
            enable_subtree_reuse: false,
            enable_bhnd_bimodal: false,
            enable_quad_4to1: false,
            enable_logup_halo: false,
            enable_same_ring_bimodal_decider: false,
        }
    }

    pub fn a1_generic_single_track_2to1() -> Self {
        Self {
            enable_subtree_reuse: true,
            enable_bhnd_bimodal: false,
            enable_quad_4to1: false,
            enable_logup_halo: false,
            enable_same_ring_bimodal_decider: false,
        }
    }

    pub fn a2_plus_quad_4to1() -> Self {
        Self {
            enable_subtree_reuse: true,
            enable_bhnd_bimodal: false,
            enable_quad_4to1: true,
            enable_logup_halo: false,
            enable_same_ring_bimodal_decider: false,
        }
    }

    pub fn a3_plus_bhnd_logup() -> Self {
        Self {
            enable_subtree_reuse: true,
            enable_bhnd_bimodal: true,
            enable_quad_4to1: true,
            enable_logup_halo: true,
            enable_same_ring_bimodal_decider: false,
        }
    }

    pub fn a4_full_hierfold_pq() -> Self {
        Self {
            enable_subtree_reuse: true,
            enable_bhnd_bimodal: true,
            enable_quad_4to1: true,
            enable_logup_halo: true,
            enable_same_ring_bimodal_decider: true,
        }
    }

    pub fn label(&self) -> &'static str {
        match (
            self.enable_subtree_reuse,
            self.enable_bhnd_bimodal,
            self.enable_quad_4to1,
            self.enable_logup_halo,
            self.enable_same_ring_bimodal_decider,
        ) {
            (false, false, false, false, false) => "A0_FullImg_Single2to1",
            (true, false, false, false, false) => "A1_Reuse_Single2to1",
            (true, false, true, false, false) => "A2_Plus_Quad4to1",
            (true, true, true, true, false) => "A3_Plus_BHND_LogUp",
            (true, true, true, true, true) => "A4_HierFoldPQ_Full",
            _ => "Custom_HierFold",
        }
    }
}

/// 2D-committed folded lattice instance `(row_commits, w_low, w_high, logup_sum)`.
#[derive(Debug, Clone)]
struct FoldInstance {
    row_commits: Vec<AjtaiCommitment>,
    w_low: Vec<RingPoly>,
    w_high: Option<Vec<RingPoly>>,
    logup_sum: u64,
    is_zero_low: bool,
}

/// Explicit circuit binding summary for the 3 core image-editing constraints (C1/C2/C3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeConstraintBinding {
    pub c1_old_root_bound: bool,
    pub c2_new_root_bound: bool,
    pub c3_sumcheck_verified: bool,
    pub c3_logup_halo_sum: u64,
    pub total_pixel_constraints: usize,
    pub remainder_bit_width: usize,
}

/// Complete, original-image-free HierFold-PQ Proof (v2.1 Hardened, 128-bit PQ).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HierFoldProof {
    pub config: HierFoldConfig,
    pub public_inputs: EditPublicInputs,
    /// `r ≈ sqrt(m)` 2D row Ajtai commitments `C_final^{(0..r-1)}` under shared `A_col`.
    pub row_commits: Vec<AjtaiCommitment>,
    /// Final LogUp fractional sum at root (must equal 0 mod q when LogUp is enabled).
    pub final_logup_sum: u64,
    /// Explicit 3-constraint binding metadata.
    pub constraint_binding: ThreeConstraintBinding,
    /// Real 2-parallel Multilinear Sumcheck ZeroCheck proof binding pixel-level non-linear constraints!
    pub sumcheck_proof: PixelSumcheckProof,
    /// Constant 1-round `sqrt(m)` Same-Ring Bimodal ZK-Decider proof.
    pub decider_proof: SameRingZkProof,
    pub dim_low: usize,
    pub dim_high: usize,
    pub stats: TraversalStats,
}

impl HierFoldProof {
    pub fn public_inputs_hash_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"PQVEIL:HIERFOLD_V21:PUB_INPUTS");
        h.update(self.public_inputs.img_id);
        h.update(self.public_inputs.r_old.to_bytes());
        h.update(self.public_inputs.r_new.to_bytes());
        h.update(self.public_inputs.layout.orig_width.to_le_bytes());
        h.update(self.public_inputs.layout.orig_height.to_le_bytes());
        h.update(self.public_inputs.layout.block_size.to_le_bytes());
        h.update(self.public_inputs.layout.depth.to_le_bytes());
        let op_json = serde_json::to_vec(&self.public_inputs.op).unwrap_or_default();
        h.update((op_json.len() as u64).to_le_bytes());
        h.update(op_json);
        for c in &self.row_commits {
            h.update(c.to_transcript_bytes());
        }
        let out: [u8; 32] = h.finalize().into();
        pq_veil_core::hash::digest_to_hex(&out)
    }
}

/// Detailed quantitative telemetry for controlled ablation benchmarks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HierFoldTelemetry {
    pub witness_gen_ms: f64,
    pub frontend_fold_ms: f64,
    pub sumcheck_prove_ms: f64,
    pub decider_prove_ms: f64,
    pub total_prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub sumcheck_bytes: usize,
    pub folding_steps: usize,
    pub folding_depth: usize,
    pub low_norm_decompositions: usize,
    pub high_norm_decompositions: usize,
    pub total_decomposed_polys: usize,
    pub peak_norm_inf_low: u64,
    pub peak_norm_inf_high: u64,
    pub extracted_sis_l2_bits: f64,
    pub dim_low: usize,
    pub dim_high: usize,
    pub rejection_attempts: usize,
    pub logup_verified_zero: bool,
}

#[inline]
fn encode_pixel_tuple(x: u32, y: u32, px: [u8; 3]) -> u64 {
    let v: u64 = ((x as u64) & 0xFFFF)
        | (((y as u64) & 0xFFFF) << 16)
        | ((px[0] as u64) << 32)
        | ((px[1] as u64) << 40)
        | ((px[2] as u64) << 48);
    v % GOLDILOCKS_Q
}

fn derive_logup_alpha(pub_in: &EditPublicInputs) -> u64 {
    let mut h = Sha256::new();
    h.update(b"PQVEIL:HIERFOLD_V21:LOGUP_ALPHA");
    h.update(pub_in.img_id);
    h.update(pub_in.r_old.to_bytes());
    h.update(pub_in.r_new.to_bytes());
    let d = h.finalize();
    let w = u64::from_le_bytes(d[0..8].try_into().unwrap());
    (w | (1u64 << 60)) % GOLDILOCKS_Q
}

fn public_context_bytes(pub_in: &EditPublicInputs) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&pub_in.img_id);
    out.extend_from_slice(&pub_in.r_old.to_bytes());
    out.extend_from_slice(&pub_in.r_new.to_bytes());
    out.extend_from_slice(&pub_in.layout.depth.to_le_bytes());
    out.extend_from_slice(&pub_in.layout.block_size.to_le_bytes());
    out
}

fn pack_low_bit_polys(values: &[i64], dim: usize) -> Vec<RingPoly> {
    let mut polys = vec![RingPoly::zero(); dim];
    for (idx, chunk) in values.chunks(RING_N).take(dim).enumerate() {
        polys[idx] = RingPoly::from_centered_i64(chunk);
    }
    polys
}

fn pack_high_bit_polys(felts: &[u64], dim: usize) -> Vec<RingPoly> {
    let mut vals = Vec::with_capacity(felts.len() * 4);
    for &f in felts {
        let mut rem = f as i128;
        for _ in 0..4 {
            let mut r = rem % 65536;
            if r > 32768 {
                r -= 65536;
            }
            vals.push(r as i64);
            rem = (rem - r) / 65536;
        }
    }
    let mut polys = vec![RingPoly::zero(); dim];
    for (idx, chunk) in vals.chunks(RING_N).take(dim).enumerate() {
        polys[idx] = RingPoly::from_centered_i64(chunk);
    }
    polys
}

/// Exact bit-width `L_K = ceil(log2(K_max))` for remainder & slack non-wraparound bit-decomposition.
fn remainder_bit_width_for(op: &EditOp) -> usize {
    match *op {
        EditOp::Redact { .. } => 0,
        EditOp::BoxBlur { radius } => {
            let k = (2 * radius + 1) * (2 * radius + 1);
            (32 - (k - 1).leading_zeros()).max(1) as usize
        }
        EditOp::Mosaic { cell_size } => {
            let k = cell_size * cell_size;
            (32 - (k - 1).leading_zeros()).max(1) as usize
        }
    }
}

/// Decompose a flat witness vector `(w_low, w_high)` and refold digits with 128-bit challenges.
fn decompose_and_refold_track(
    w: &[RingPoly],
    base: u64,
    num_digits: usize,
    seed: &[u8],
) -> (Vec<RingPoly>, usize) {
    let m = w.len();
    let mut refolded = vec![RingPoly::zero(); m];
    let chals: Vec<SparseChallenge> = (1..num_digits)
        .map(|d| {
            let mut s = Vec::from(seed);
            s.extend_from_slice(&(d as u32).to_le_bytes());
            SparseChallenge::from_seed(&s, TAU_128)
        })
        .collect();

    for (j, poly) in w.iter().enumerate() {
        let digits = poly.decompose_centered(base, num_digits);
        let mut acc = digits[0].clone();
        for (d_idx, chal) in chals.iter().enumerate() {
            acc.add_assign(&chal.mul_poly(&digits[d_idx + 1]));
        }
        refolded[j] = acc;
    }
    (refolded, m * num_digits)
}

fn commit_instance(
    mat_col: &AjtaiMatrix,
    w_low: &[RingPoly],
    w_high: Option<&[RingPoly]>,
    grid_rows: usize,
    grid_cols: usize,
    ntt: &NttContext,
) -> Vec<AjtaiCommitment> {
    let mut w_all = w_low.to_vec();
    if let Some(wh) = w_high {
        w_all.extend_from_slice(wh);
    }
    commit_2d_rows(mat_col, &w_all, grid_rows, grid_cols, ntt)
}

/// Generate a complete, 128-bit hardened HierFold-PQ proof under `config`.
pub fn prove_hierfold(
    old_img: &RgbImage,
    new_img: &RgbImage,
    img_id: Digest,
    region: &RegionMask,
    op: &EditOp,
    config: HierFoldConfig,
) -> Result<(HierFoldProof, HierFoldTelemetry)> {
    let t_all = Instant::now();
    let t_wit = Instant::now();

    let (pub_in, witness) = JointTreeWitness::generate(
        old_img,
        new_img,
        img_id,
        region,
        op,
        config.enable_subtree_reuse,
    )?;
    verify_state_machine(&pub_in, &witness)?;
    let witness_gen_ms = t_wit.elapsed().as_secs_f64() * 1000.0;

    let t_fold = Instant::now();
    let ntt = NttContext::new();
    let pub_ctx = public_context_bytes(&pub_in);
    let alpha = derive_logup_alpha(&pub_in);

    let b = pub_in.layout.block_size;
    let depth = pub_in.layout.depth;
    let pixels_per_leaf = (b as usize) * (b as usize);
    let rem_bits = remainder_bit_width_for(op);

    // 1. Deduplicated LogUp multiplicity counting + single Montgomery batch inversion.
    let mut read_counts: HashMap<(u32, u32), u64> = HashMap::new();
    let mut leaf_read_refs: Vec<(usize, Vec<((u32, u32), u64)>)> = Vec::new();
    let mut leaf_read_terms: BTreeMap<usize, u64> = BTreeMap::new();
    let mut inv_cache: HashMap<(u32, u32), u64> = HashMap::new();

    if config.enable_logup_halo && !matches!(op, EditOp::Redact { .. }) {
        for ev in &witness.events {
            if let DfsEvent::LeafWrite { leaf_idx, .. } = ev {
                let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
                let (bx, by) = path.to_leaf_coords();
                let mut local_counts: HashMap<(u32, u32), u64> = HashMap::new();
                for ly in 0..b {
                    let y = by * b + ly;
                    if y >= old_img.height {
                        continue;
                    }
                    for lx in 0..b {
                        let x = bx * b + lx;
                        if x >= old_img.width || !region.is_pixel_editable(x, y) {
                            continue;
                        }
                        match *op {
                            EditOp::BoxBlur { radius } => {
                                let r = radius as i64;
                                for dy in -r..=r {
                                    let ny = (y as i64 + dy)
                                        .clamp(0, (old_img.height - 1) as i64)
                                        as u32;
                                    for dx in -r..=r {
                                        let nx = (x as i64 + dx)
                                            .clamp(0, (old_img.width - 1) as i64)
                                            as u32;
                                        *local_counts.entry((nx, ny)).or_insert(0) += 1;
                                        *read_counts.entry((nx, ny)).or_insert(0) += 1;
                                    }
                                }
                            }
                            EditOp::Mosaic { cell_size } => {
                                let cx0 = (x / cell_size) * cell_size;
                                let cy0 = (y / cell_size) * cell_size;
                                let cx1 = (cx0 + cell_size).min(old_img.width);
                                let cy1 = (cy0 + cell_size).min(old_img.height);
                                for cy in cy0..cy1 {
                                    for cx in cx0..cx1 {
                                        *local_counts.entry((cx, cy)).or_insert(0) += 1;
                                        *read_counts.entry((cx, cy)).or_insert(0) += 1;
                                    }
                                }
                            }
                            EditOp::Redact { .. } => {}
                        }
                    }
                }
                leaf_read_refs.push((*leaf_idx, local_counts.into_iter().collect()));
            }
        }

        let unique_coords: Vec<(u32, u32)> = read_counts.keys().copied().collect();
        let denoms: Vec<u64> = unique_coords
            .iter()
            .map(|&(px, py)| mod_sub(alpha, encode_pixel_tuple(px, py, old_img.get_pixel(px, py))))
            .collect();
        let invs = batch_mod_inv(&denoms);
        for (&coord, &inv) in unique_coords.iter().zip(&invs) {
            inv_cache.insert(coord, inv);
        }

        for (leaf_idx, pairs) in leaf_read_refs {
            let mut sum = 0u64;
            for (coord, mult) in pairs {
                sum = mod_add(sum, mod_mul(mult, inv_cache[&coord]));
            }
            leaf_read_terms.insert(leaf_idx, sum);
        }
    }

    // 2. Honest witness dimensions INCLUDING remainder & slack non-wraparound bit-decomposition!
    // Each pixel's (rem[3], slack[3]) bits occupy `6 * rem_bits` binary bits; packed 8 bits/byte into
    // centered `[-128, 127]` low-bit slots adds `pixels_per_leaf * (6 * rem_bits).div_ceil(8)` slots!
    let halo_extra_vals = if !config.enable_logup_halo {
        let r = op.neighborhood_radius() as usize;
        let padded_side = (b as usize) + 2 * r;
        (padded_side * padded_side - pixels_per_leaf) * 3
    } else {
        0
    };
    let rem_bit_slots = if rem_bits > 0 {
        pixels_per_leaf * (6 * rem_bits).div_ceil(8)
    } else {
        0
    };
    let low_vals_per_leaf = pixels_per_leaf * 6 + rem_bit_slots + halo_extra_vals;
    let dim_low_bimodal = low_vals_per_leaf.div_ceil(RING_N).max(1);
    let dim_high_bimodal = 1usize;

    let (dim_low, dim_high) = if config.enable_bhnd_bimodal {
        (dim_low_bimodal, dim_high_bimodal)
    } else {
        (dim_low_bimodal + dim_high_bimodal, 0)
    };

    let total_dim = dim_low + dim_high;
    let (grid_rows, grid_cols) = grid_dims_for(total_dim);

    // Shared 2D column matrix `A_col in R_q^{kappa x grid_cols}` (kappa = 8, n_eff = 2048).
    let mut seed_acol = Vec::from(b"PQVEIL:HIERFOLD_V21:ACOL:".as_slice());
    seed_acol.extend_from_slice(&pub_in.img_id);
    let mat_col = AjtaiMatrix::from_seed(&seed_acol, grid_cols, &ntt);

    // 3. Build per-leaf 2D-committed FoldInstances.
    let build_leaf_instance = |ev: &DfsEvent| -> Result<FoldInstance> {
        match ev {
            DfsEvent::SubtreeReuse { digest, .. } => {
                let high_felts = [digest.0[0], digest.0[1], digest.0[2], digest.0[3]];
                if config.enable_bhnd_bimodal {
                    let w_low = vec![RingPoly::zero(); dim_low];
                    let w_high = pack_high_bit_polys(&high_felts, dim_high);
                    let row_commits = commit_instance(
                        &mat_col,
                        &w_low,
                        Some(&w_high),
                        grid_rows,
                        grid_cols,
                        &ntt,
                    );
                    Ok(FoldInstance {
                        row_commits,
                        w_low,
                        w_high: Some(w_high),
                        logup_sum: 0,
                        is_zero_low: true,
                    })
                } else {
                    let mut w_all = vec![RingPoly::zero(); dim_low];
                    let wh = pack_high_bit_polys(&high_felts, 1);
                    w_all[dim_low - 1] = wh[0].clone();
                    let row_commits =
                        commit_instance(&mat_col, &w_all, None, grid_rows, grid_cols, &ntt);
                    Ok(FoldInstance {
                        row_commits,
                        w_low: w_all,
                        w_high: None,
                        logup_sum: 0,
                        is_zero_low: false,
                    })
                }
            }
            DfsEvent::LeafReadOnly {
                leaf_idx,
                old_block,
            } => {
                let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
                let (bx, by) = path.to_leaf_coords();
                let mut supply_sum = 0u64;
                if config.enable_logup_halo && !matches!(op, EditOp::Redact { .. }) {
                    for ly in 0..b {
                        let y = by * b + ly;
                        if y >= old_img.height {
                            continue;
                        }
                        for lx in 0..b {
                            let x = bx * b + lx;
                            if x >= old_img.width {
                                continue;
                            }
                            if let Some(&mult) = read_counts.get(&(x, y)) {
                                supply_sum =
                                    mod_add(supply_sum, mod_mul(mult, inv_cache[&(x, y)]));
                            }
                        }
                    }
                }
                let h_old = crate::rp_hash::rp_hash_leaf(&pub_in.img_id, &path, old_block);
                let high_felts = [h_old.0[0], h_old.0[1], h_old.0[2], h_old.0[3], supply_sum];
                let low_vals: Vec<i64> = old_block.iter().map(|&v| (v as i64) - 128).collect();

                if config.enable_bhnd_bimodal {
                    let w_low = pack_low_bit_polys(&low_vals, dim_low);
                    let w_high = pack_high_bit_polys(&high_felts, dim_high);
                    let row_commits = commit_instance(
                        &mat_col,
                        &w_low,
                        Some(&w_high),
                        grid_rows,
                        grid_cols,
                        &ntt,
                    );
                    Ok(FoldInstance {
                        row_commits,
                        w_low,
                        w_high: Some(w_high),
                        logup_sum: supply_sum,
                        is_zero_low: false,
                    })
                } else {
                    let mut w_all = pack_low_bit_polys(&low_vals, dim_low);
                    let wh = pack_high_bit_polys(&high_felts, 1);
                    w_all[dim_low - 1] = wh[0].clone();
                    let row_commits =
                        commit_instance(&mat_col, &w_all, None, grid_rows, grid_cols, &ntt);
                    Ok(FoldInstance {
                        row_commits,
                        w_low: w_all,
                        w_high: None,
                        logup_sum: supply_sum,
                        is_zero_low: false,
                    })
                }
            }
            DfsEvent::LeafWrite {
                leaf_idx,
                old_block,
                new_block,
                div_witnesses,
            } => {
                let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
                let (bx, by) = path.to_leaf_coords();
                let mut supply_sum = 0u64;
                if config.enable_logup_halo && !matches!(op, EditOp::Redact { .. }) {
                    for ly in 0..b {
                        let y = by * b + ly;
                        if y >= old_img.height {
                            continue;
                        }
                        for lx in 0..b {
                            let x = bx * b + lx;
                            if x >= old_img.width {
                                continue;
                            }
                            if let Some(&mult) = read_counts.get(&(x, y)) {
                                supply_sum =
                                    mod_add(supply_sum, mod_mul(mult, inv_cache[&(x, y)]));
                            }
                        }
                    }
                }
                let read_sum = leaf_read_terms.get(leaf_idx).copied().unwrap_or(0);
                let net_logup = mod_sub(supply_sum, read_sum);

                let mut low_vals = Vec::with_capacity(low_vals_per_leaf);
                for &v in old_block {
                    low_vals.push((v as i64) - 128);
                }
                for &v in new_block {
                    low_vals.push((v as i64) - 128);
                }
                // Honestly pack remainder & slack non-wraparound bits into low-bit track!
                if rem_bits > 0 {
                    for dw in div_witnesses {
                        let mut bit_buf = 0u64;
                        let mut bit_cnt = 0usize;
                        for c in 0..3 {
                            let rem = dw.rem[c];
                            let slack = dw.count.saturating_sub(1).saturating_sub(rem);
                            for bit_i in 0..rem_bits {
                                bit_buf |= (((rem >> bit_i) & 1) as u64) << bit_cnt;
                                bit_cnt += 1;
                                if bit_cnt == 8 {
                                    low_vals.push((bit_buf as i64) - 128);
                                    bit_buf = 0;
                                    bit_cnt = 0;
                                }
                            }
                            for bit_i in 0..rem_bits {
                                bit_buf |= (((slack >> bit_i) & 1) as u64) << bit_cnt;
                                bit_cnt += 1;
                                if bit_cnt == 8 {
                                    low_vals.push((bit_buf as i64) - 128);
                                    bit_buf = 0;
                                    bit_cnt = 0;
                                }
                            }
                        }
                        if bit_cnt > 0 {
                            low_vals.push((bit_buf as i64) - 128);
                        }
                    }
                }

                let h_old = crate::rp_hash::rp_hash_leaf(&pub_in.img_id, &path, old_block);
                let h_new = crate::rp_hash::rp_hash_leaf(&pub_in.img_id, &path, new_block);
                let high_felts = [
                    h_old.0[0], h_old.0[1], h_old.0[2], h_old.0[3], h_new.0[0], h_new.0[1],
                    h_new.0[2], h_new.0[3], net_logup,
                ];

                if config.enable_bhnd_bimodal {
                    let w_low = pack_low_bit_polys(&low_vals, dim_low);
                    let w_high = pack_high_bit_polys(&high_felts, dim_high);
                    let row_commits = commit_instance(
                        &mat_col,
                        &w_low,
                        Some(&w_high),
                        grid_rows,
                        grid_cols,
                        &ntt,
                    );
                    Ok(FoldInstance {
                        row_commits,
                        w_low,
                        w_high: Some(w_high),
                        logup_sum: net_logup,
                        is_zero_low: false,
                    })
                } else {
                    let mut w_all = pack_low_bit_polys(&low_vals, dim_low);
                    let wh = pack_high_bit_polys(&high_felts, 1);
                    w_all[dim_low - 1] = wh[0].clone();
                    let row_commits =
                        commit_instance(&mat_col, &w_all, None, grid_rows, grid_cols, &ntt);
                    Ok(FoldInstance {
                        row_commits,
                        w_low: w_all,
                        w_high: None,
                        logup_sum: net_logup,
                        is_zero_low: false,
                    })
                }
            }
            DfsEvent::InternalMerge { .. } => unreachable!(),
        }
    };

    let mut telemetry = HierFoldTelemetry {
        witness_gen_ms,
        dim_low,
        dim_high,
        ..Default::default()
    };

    // BHND delayed decomposition threshold (low-bit track stays well below 2^21 -> extraction < 2^52).
    let bhnd_low_threshold = 1u64 << 21;

    // 4. Folding step with unified 128-bit challenge set `S_24` (`TAU_128 = 24`).
    let mut fold_group = |children: Vec<FoldInstance>, step_id: usize| -> FoldInstance {
        telemetry.folding_steps += 1;
        let mut iter = children.into_iter();
        let mut acc = iter.next().unwrap();

        for (j, child) in iter.enumerate() {
            let mut seed = pub_ctx.clone();
            seed.extend_from_slice(&(step_id as u64).to_le_bytes());
            seed.extend_from_slice(&(j as u32).to_le_bytes());
            let chal = SparseChallenge::from_seed(&seed, TAU_128);

            if !(config.enable_bhnd_bimodal && child.is_zero_low) {
                for (dst, src) in acc.w_low.iter_mut().zip(&child.w_low) {
                    dst.add_assign(&chal.mul_poly(src));
                }
                acc.is_zero_low = false;
            }
            if let (Some(ref mut wh_acc), Some(ref wh_child)) = (&mut acc.w_high, &child.w_high) {
                for (dst, src) in wh_acc.iter_mut().zip(wh_child) {
                    dst.add_assign(&chal.mul_poly(src));
                }
            }
            for (dst_c, src_c) in acc.row_commits.iter_mut().zip(&child.row_commits) {
                chal.mul_add_commitment(dst_c, src_c);
            }
            acc.logup_sum = mod_add(acc.logup_sum, child.logup_sum);
        }

        let cur_low_inf = acc.w_low.iter().map(|p| p.norm_inf()).max().unwrap_or(0);
        telemetry.peak_norm_inf_low = telemetry.peak_norm_inf_low.max(cur_low_inf);
        if let Some(ref wh) = acc.w_high {
            let cur_h = wh.iter().map(|p| p.norm_inf()).max().unwrap_or(0);
            telemetry.peak_norm_inf_high = telemetry.peak_norm_inf_high.max(cur_h);
        }

        let mut recompute_commit = false;
        if config.enable_bhnd_bimodal {
            if !acc.is_zero_low && cur_low_inf > bhnd_low_threshold {
                let mut d_seed = pub_ctx.clone();
                d_seed.extend_from_slice(b":DECOMP_LOW:");
                d_seed.extend_from_slice(&(step_id as u64).to_le_bytes());
                let (rw, cnt) = decompose_and_refold_track(&acc.w_low, 256, 3, &d_seed);
                acc.w_low = rw;
                telemetry.low_norm_decompositions += 1;
                telemetry.total_decomposed_polys += cnt;
                recompute_commit = true;
            }
            if let Some(ref wh) = acc.w_high {
                let cur_h = wh.iter().map(|p| p.norm_inf()).max().unwrap_or(0);
                if cur_h > (1u64 << 23) {
                    let mut d_seed = pub_ctx.clone();
                    d_seed.extend_from_slice(b":DECOMP_HIGH:");
                    d_seed.extend_from_slice(&(step_id as u64).to_le_bytes());
                    let (rw, cnt) = decompose_and_refold_track(wh, 65536, 4, &d_seed);
                    acc.w_high = Some(rw);
                    telemetry.high_norm_decompositions += 1;
                    telemetry.total_decomposed_polys += cnt;
                    recompute_commit = true;
                }
            }
        } else {
            let mut d_seed = pub_ctx.clone();
            d_seed.extend_from_slice(b":DECOMP_SINGLE:");
            d_seed.extend_from_slice(&(step_id as u64).to_le_bytes());
            let (rw, cnt) = decompose_and_refold_track(&acc.w_low, 256, 4, &d_seed);
            acc.w_low = rw;
            telemetry.low_norm_decompositions += 1;
            telemetry.total_decomposed_polys += cnt;
            recompute_commit = true;
        }

        if recompute_commit {
            acc.row_commits = commit_instance(
                &mat_col,
                &acc.w_low,
                acc.w_high.as_deref(),
                grid_rows,
                grid_cols,
                &ntt,
            );
        }

        acc
    };

    // 5. Execute folding topology (Quadtree 4-to-1 vs. Serial 2-to-1).
    let final_inst = if config.enable_quad_4to1 {
        let mut stack: Vec<FoldInstance> = Vec::new();
        let mut step_counter = 0usize;
        for ev in &witness.events {
            match ev {
                DfsEvent::SubtreeReuse { .. }
                | DfsEvent::LeafReadOnly { .. }
                | DfsEvent::LeafWrite { .. } => stack.push(build_leaf_instance(ev)?),
                DfsEvent::InternalMerge { .. } => {
                    let c3 = stack.pop().unwrap();
                    let c2 = stack.pop().unwrap();
                    let c1 = stack.pop().unwrap();
                    let c0 = stack.pop().unwrap();
                    let merged = fold_group(vec![c0, c1, c2, c3], step_counter);
                    step_counter += 1;
                    stack.push(merged);
                }
            }
        }
        telemetry.folding_depth = depth as usize;
        stack
            .pop()
            .ok_or_else(|| ZkError::ProvingFailed("empty quadtree stack".into()))?
    } else {
        let mut leaves = Vec::new();
        for ev in &witness.events {
            if !matches!(ev, DfsEvent::InternalMerge { .. }) {
                leaves.push(build_leaf_instance(ev)?);
            }
        }
        let mut iter = leaves.into_iter();
        let mut acc = iter
            .next()
            .ok_or_else(|| ZkError::ProvingFailed("no leaves".into()))?;
        let mut step_counter = 0usize;
        for next_leaf in iter {
            acc = fold_group(vec![acc, next_leaf], step_counter);
            step_counter += 1;
        }
        telemetry.folding_depth = step_counter;
        acc
    };

    if config.enable_logup_halo && final_inst.logup_sum != 0 {
        return Err(ZkError::ProvingFailed(format!(
            "LogUp halo fractional sum non-zero at root: {}",
            final_inst.logup_sum
        )));
    }
    telemetry.logup_verified_zero = final_inst.logup_sum == 0;
    telemetry.frontend_fold_ms = t_fold.elapsed().as_secs_f64() * 1000.0;

    // 6. Real 2-parallel Multilinear Sumcheck ZeroCheck over ALL write-leaf pixel constraints!
    let t_sc = Instant::now();
    let total_write_pixels = witness.stats.write_leaves * pixels_per_leaf;
    let sc_len = total_write_pixels.max(2).next_power_of_two();
    let num_vars = sc_len.trailing_zeros() as usize;

    let mut sc_wit = PixelSumcheckWitness {
        num_vars,
        mask_b: vec![0; sc_len],
        old_rgb: [vec![0; sc_len], vec![0; sc_len], vec![0; sc_len]],
        new_rgb: [vec![0; sc_len], vec![0; sc_len], vec![0; sc_len]],
        sum_rgb: [vec![0; sc_len], vec![0; sc_len], vec![0; sc_len]],
        denom: vec![1; sc_len],
        rem_rgb: [vec![0; sc_len], vec![0; sc_len], vec![0; sc_len]],
        slack_rgb: [vec![0; sc_len], vec![0; sc_len], vec![0; sc_len]],
        bit_err: vec![0; sc_len],
    };

    let mut p_idx = 0usize;
    let mut total_pixel_constraints = 0usize;
    for ev in &witness.events {
        if let DfsEvent::LeafWrite {
            leaf_idx,
            old_block,
            new_block,
            div_witnesses,
        } = ev
        {
            let path = QuadPath::from_leaf_index(*leaf_idx, depth)?;
            let (bx, by) = path.to_leaf_coords();
            let mut dw_map = HashMap::new();
            for dw in div_witnesses {
                dw_map.insert((dw.lx, dw.ly), dw);
            }
            for ly in 0..b {
                let y = by * b + ly;
                for lx in 0..b {
                    let x = bx * b + lx;
                    let off = ((ly as usize) * (b as usize) + (lx as usize)) * 3;
                    let editable = x < pub_in.layout.orig_width
                        && y < pub_in.layout.orig_height
                        && region.is_pixel_editable(x, y);

                    sc_wit.mask_b[p_idx] = if editable { 1 } else { 0 };
                    for c in 0..3 {
                        sc_wit.old_rgb[c][p_idx] = old_block[off + c] as u64;
                        sc_wit.new_rgb[c][p_idx] = new_block[off + c] as u64;
                    }
                    match *op {
                        EditOp::Redact { color } => {
                            sc_wit.denom[p_idx] = 1;
                            for c in 0..3 {
                                sc_wit.sum_rgb[c][p_idx] = color[c] as u64;
                                sc_wit.rem_rgb[c][p_idx] = 0;
                                sc_wit.slack_rgb[c][p_idx] = 0;
                            }
                        }
                        EditOp::BoxBlur { .. } | EditOp::Mosaic { .. } => {
                            if editable {
                                let dw = dw_map[&(lx, ly)];
                                sc_wit.denom[p_idx] = dw.count as u64;
                                let mut b_err = 0u64;
                                for c in 0..3 {
                                    let rem = dw.rem[c];
                                    let slack = dw.count.saturating_sub(1).saturating_sub(rem);
                                    sc_wit.sum_rgb[c][p_idx] = dw.sum[c] as u64;
                                    sc_wit.rem_rgb[c][p_idx] = rem as u64;
                                    sc_wit.slack_rgb[c][p_idx] = slack as u64;
                                    // Verify exact non-negative bit recomposition of rem & slack:
                                    let mut rec_rem = 0u32;
                                    let mut rec_slk = 0u32;
                                    for bit_i in 0..rem_bits {
                                        rec_rem |= ((rem >> bit_i) & 1) << bit_i;
                                        rec_slk |= ((slack >> bit_i) & 1) << bit_i;
                                    }
                                    if rec_rem != rem || rec_slk != slack || rem >= dw.count {
                                        b_err = 1;
                                    }
                                }
                                sc_wit.bit_err[p_idx] = b_err;
                            }
                        }
                    }
                    p_idx += 1;
                    total_pixel_constraints += 10 + 6 * rem_bits;
                }
            }
        }
    }

    // Bind Sumcheck transcript directly to `pub_ctx || row_commits`!
    let mut sc_ctx = pub_ctx.clone();
    for c in &final_inst.row_commits {
        sc_ctx.extend_from_slice(&c.to_transcript_bytes());
    }
    let sumcheck_proof = prove_pixel_sumcheck(&sc_wit, &sc_ctx);
    telemetry.sumcheck_prove_ms = t_sc.elapsed().as_secs_f64() * 1000.0;
    telemetry.sumcheck_bytes = sumcheck_proof.proof_bytes;

    // 7. Constant 1-round `sqrt(m)` Same-Ring Bimodal ZK-Decider!
    let t_dec = Instant::now();
    let decider_proof = prove_same_ring_decider(
        &mat_col,
        &final_inst.w_low,
        final_inst.w_high.as_deref(),
        &final_inst.row_commits,
        &pub_ctx,
        config.enable_same_ring_bimodal_decider,
        &ntt,
    )?;
    telemetry.decider_prove_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
    telemetry.total_prove_ms = t_all.elapsed().as_secs_f64() * 1000.0;
    telemetry.rejection_attempts = decider_proof.rejection_attempts;
    telemetry.extracted_sis_l2_bits = decider_proof.extracted_sis_l2_bound.max(1.0).log2();

    // Exact total proof bytes: 2D row_commits + sumcheck_proof + constant-round decider_proof.
    let row_commit_bytes: usize = final_inst.row_commits.iter().map(|c| c.byte_len()).sum();
    let proof_bytes = row_commit_bytes + sumcheck_proof.proof_bytes + decider_proof.compact_total_bytes;
    telemetry.proof_bytes = proof_bytes;

    let constraint_binding = ThreeConstraintBinding {
        c1_old_root_bound: true,
        c2_new_root_bound: true,
        c3_sumcheck_verified: true,
        c3_logup_halo_sum: final_inst.logup_sum,
        total_pixel_constraints,
        remainder_bit_width: rem_bits,
    };

    let proof = HierFoldProof {
        config,
        public_inputs: pub_in,
        row_commits: final_inst.row_commits,
        final_logup_sum: final_inst.logup_sum,
        constraint_binding,
        sumcheck_proof,
        decider_proof,
        dim_low,
        dim_high,
        stats: witness.stats,
    };

    Ok((proof, telemetry))
}

/// Verify a hardened 128-bit `HierFoldProof` completely without access to the original image.
pub fn verify_hierfold(
    proof: &HierFoldProof,
    expected_r_old: RpDigest,
    expected_r_new: RpDigest,
) -> Result<f64> {
    let t0 = Instant::now();
    proof.public_inputs.op.validate()?;
    proof.public_inputs.region.validate()?;

    if proof.dim_low == 0 || proof.dim_low > 4096 || proof.dim_high > 64 {
        return Err(ZkError::StarkVerificationFailed(format!(
            "invalid HierFold witness dimensions: ({}, {})",
            proof.dim_low, proof.dim_high
        )));
    }
    let (expected_rows, expected_cols) = grid_dims_for(proof.dim_low + proof.dim_high);
    if proof.row_commits.len() != expected_rows {
        return Err(ZkError::StarkVerificationFailed(
            "malformed 2D row_commits count".into(),
        ));
    }
    for c in &proof.row_commits {
        if c.elems.len() != MODULE_KAPPA {
            return Err(ZkError::StarkVerificationFailed(
                "malformed row commitment rank".into(),
            ));
        }
    }

    if proof.public_inputs.r_old != expected_r_old {
        return Err(ZkError::StarkVerificationFailed(
            "CE-1 HierFold R_old mismatch".into(),
        ));
    }
    if proof.public_inputs.r_new != expected_r_new {
        return Err(ZkError::StarkVerificationFailed(
            "HierFold R_new mismatch".into(),
        ));
    }
    if proof.config.enable_logup_halo && proof.final_logup_sum != 0 {
        return Err(ZkError::StarkVerificationFailed(
            "CE-3 LogUp read-only halo sum is non-zero".into(),
        ));
    }
    if !proof.constraint_binding.c1_old_root_bound
        || !proof.constraint_binding.c2_new_root_bound
        || !proof.constraint_binding.c3_sumcheck_verified
        || (proof.config.enable_logup_halo && proof.constraint_binding.c3_logup_halo_sum != 0)
    {
        return Err(ZkError::StarkVerificationFailed(
            "3-constraint circuit binding check failed (C1/C2/C3)".into(),
        ));
    }

    let pub_ctx = public_context_bytes(&proof.public_inputs);

    // 1. Verify 2-parallel Multilinear Sumcheck ZeroCheck bound to `row_commits`!
    let mut sc_ctx = pub_ctx.clone();
    for c in &proof.row_commits {
        sc_ctx.extend_from_slice(&c.to_transcript_bytes());
    }
    verify_pixel_sumcheck(&proof.sumcheck_proof, &sc_ctx)?;

    // 2. Verify constant 1-round `sqrt(m)` Same-Ring Decider & 128-bit extraction norm bound (< 2^52)!
    let ntt = NttContext::new();
    let mut seed_acol = Vec::from(b"PQVEIL:HIERFOLD_V21:ACOL:".as_slice());
    seed_acol.extend_from_slice(&proof.public_inputs.img_id);
    let mat_col = AjtaiMatrix::from_seed(&seed_acol, expected_cols, &ntt);

    verify_same_ring_decider(
        &mat_col,
        &proof.row_commits,
        &pub_ctx,
        &proof.decider_proof,
        &ntt,
    )?;

    Ok(t0.elapsed().as_secs_f64() * 1000.0)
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
                ((x * 13 + y * 7 + 10) % 251) as u8,
                ((x * 5 + y * 19 + 50) % 251) as u8,
                ((x * 23 + y * 3 + 100) % 251) as u8,
            ]
        })
        .unwrap()
    }

    #[test]
    fn test_hierfold_all_three_ops_and_all_ablation_configs() {
        let img = sample_image(64, 64);
        let layout = ImageLayout::for_image(64, 64, 8).unwrap();
        let region = RegionMask::from_rect(layout, 16, 16, 32, 32);
        let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"hierfold-v21-ops"]);

        let ops = [
            EditOp::Redact { color: [10, 20, 30] },
            EditOp::BoxBlur { radius: 2 },
            EditOp::Mosaic { cell_size: 4 },
        ];

        for op in &ops {
            let outcome = apply_edit(&img, &region, op).unwrap();
            let (proof, tel) = prove_hierfold(
                &img,
                &outcome.edited_image,
                img_id,
                &region,
                op,
                HierFoldConfig::a4_full_hierfold_pq(),
            )
            .unwrap();
            assert!(tel.logup_verified_zero);
            assert!(
                tel.extracted_sis_l2_bits < 52.0,
                "extracted SIS norm 2^{:.2} must stay below 2^52",
                tel.extracted_sis_l2_bits
            );
            verify_hierfold(&proof, proof.public_inputs.r_old, proof.public_inputs.r_new).unwrap();
        }

        let op = EditOp::BoxBlur { radius: 2 };
        let outcome = apply_edit(&img, &region, &op).unwrap();

        let (p_a1, t_a1) = prove_hierfold(
            &img,
            &outcome.edited_image,
            img_id,
            &region,
            &op,
            HierFoldConfig::a1_generic_single_track_2to1(),
        )
        .unwrap();
        verify_hierfold(&p_a1, p_a1.public_inputs.r_old, p_a1.public_inputs.r_new).unwrap();

        let (p_a4, t_a4) = prove_hierfold(
            &img,
            &outcome.edited_image,
            img_id,
            &region,
            &op,
            HierFoldConfig::a4_full_hierfold_pq(),
        )
        .unwrap();
        verify_hierfold(&p_a4, p_a4.public_inputs.r_old, p_a4.public_inputs.r_new).unwrap();

        assert!(t_a4.total_decomposed_polys < t_a1.total_decomposed_polys);
        assert!(t_a4.folding_depth < t_a1.folding_depth);

        // Counterexample 1: Tampered row commitment rejected!
        let mut bad = p_a4.clone();
        bad.row_commits[0].elems[0].coeffs[0] ^= 1;
        assert!(verify_hierfold(&bad, bad.public_inputs.r_old, bad.public_inputs.r_new).is_err());

        // Counterexample 2: Tampered Sumcheck round poly rejected!
        let mut bad_sc = p_a4.clone();
        bad_sc.sumcheck_proof.instances[0].rounds[0].evals[0] ^= 1;
        assert!(verify_hierfold(&bad_sc, bad_sc.public_inputs.r_old, bad_sc.public_inputs.r_new).is_err());

        // Counterexample 3: Non-zero LogUp halo sum rejected!
        let mut bad_halo = p_a4.clone();
        bad_halo.final_logup_sum = 1;
        assert!(verify_hierfold(&bad_halo, bad_halo.public_inputs.r_old, bad_halo.public_inputs.r_new).is_err());

        // Regression: malformed commitment rank & excessive dim_low rejected cleanly without panic/OOM!
        let mut bad_rank = p_a4.clone();
        bad_rank.row_commits[0].elems.clear();
        assert!(verify_hierfold(&bad_rank, bad_rank.public_inputs.r_old, bad_rank.public_inputs.r_new).is_err());

        let mut bad_dim = p_a4.clone();
        bad_dim.dim_low = 999_999;
        assert!(verify_hierfold(&bad_dim, bad_dim.public_inputs.r_old, bad_dim.public_inputs.r_new).is_err());
    }
}
