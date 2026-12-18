//! Same-Ring Bimodal ZK-Decider (v2.1 Hardened — Constant-Round sqrt(m) 2D Matrix Folding).
//!
//! Replaces log2(m)-round ring split-and-fold with a Greyhound/LaBRADOR-style **constant 1-round
//! `r x c` (`r ≈ c ≈ sqrt(m)`) 2D Ajtai matrix folding** over `R_q = Z_q[X]/(X^256 + 1)`:
//! - Unified 128-bit sparse ternary challenge set `S_24` (`|S_24| ≈ 2^135.4 > 2^128`);
//! - Module rank `kappa = 8` (`n_eff = 2048`, 128-bit Module-SIS extraction limit `2^54.9`);
//! - Dual-radius Gaussian masking (`sigma_low << sigma_high`) with Lyubashevsky rejection sampling;
//! - Constant-round algebraic identity:
//!     `A_col * z_hat == sum_{j=0}^{r-1} gamma_j * (T_j + e * C_final_j) (mod q)`
//!   with explicit **knowledge-extractor norm verification** `beta_ext = 4 * tau * ||z_hat||_2 < 2^52`.

use std::f64::consts::PI;

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::error::{Result, ZkError};
use crate::hierfold::ring::{
    AjtaiCommitment, AjtaiMatrix, NttContext, RingPoly, SparseChallenge, MODULE_KAPPA, RING_N,
    TAU_128,
};

/// Fast userspace CSPRNG seeded once from OS entropy (`getrandom`), zeroized on drop.
struct FastRng {
    key: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    pos: usize,
}

impl Drop for FastRng {
    fn drop(&mut self) {
        for b in &mut self.key {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        for b in &mut self.buf {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

impl FastRng {
    fn from_os() -> Self {
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).expect("OS CSPRNG unavailable");
        Self {
            key,
            counter: 0,
            buf: [0u8; 32],
            pos: 32,
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        if self.pos + 8 > 32 {
            let mut h = Sha256::new();
            h.update(self.key);
            h.update(self.counter.to_le_bytes());
            self.buf = h.finalize().into();
            self.counter += 1;
            self.pos = 0;
        }
        let v = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        v
    }

    #[inline]
    fn next_uniform_f64(&mut self) -> f64 {
        let bits = (self.next_u64() >> 11).max(1);
        (bits as f64) / ((1u64 << 53) as f64)
    }

    #[inline]
    fn sample_gaussian_i64(&mut self, sigma: f64) -> i64 {
        let u1 = self.next_uniform_f64();
        let u2 = self.next_uniform_f64();
        let z0 = (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos();
        (z0 * sigma).round() as i64
    }

    fn sample_gaussian_poly(&mut self, sigma: f64) -> RingPoly {
        let mut vals = [0i64; RING_N];
        for v in &mut vals {
            *v = self.sample_gaussian_i64(sigma);
        }
        RingPoly::from_centered_i64(&vals)
    }
}

/// Complete Constant-Round `sqrt(m) x sqrt(m)` Same-Ring Bimodal ZK-Decider Proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SameRingZkProof {
    pub bimodal_same_ring: bool,
    /// 2D grid dimensions `(rows, cols)` where `rows * cols >= m_1 + m_2` and `rows ≈ cols ≈ sqrt(m)`.
    pub grid_rows: usize,
    pub grid_cols: usize,
    /// `r` row blinding commitments `T_j = A_col * y_j mod q` (constant 1 round!).
    pub row_blinding_commits: Vec<AjtaiCommitment>,
    /// 128-bit Fiat-Shamir blinding challenge `e in S_24`.
    pub challenge_e: SparseChallenge,
    /// Single constant-round folded response vector `z_hat = sum_j gamma_j * z_j in R_q^{cols}`.
    pub folded_z: Vec<RingPoly>,
    /// Measured low-track masked response l2 norm.
    pub low_track_l2: f64,
    /// Measured high-track masked response l2 norm.
    pub high_track_l2: f64,
    /// Verified knowledge-extractor SIS norm upper bound `beta_ext = 4 * tau * ||z_hat||_2` (must be < 2^52).
    pub extracted_sis_l2_bound: f64,
    /// Optional legacy bridge commitment overhead (present only when `bimodal_same_ring == false`).
    pub legacy_bridge_commit: Option<AjtaiCommitment>,
    pub rejection_attempts: usize,
    pub compact_total_bytes: usize,
}

/// Compute balanced 2D grid `(rows, cols)` for a total witness of `total_polys` ring elements.
#[inline]
pub fn grid_dims_for(total_polys: usize) -> (usize, usize) {
    let m = total_polys.max(1);
    let cols = (m as f64).sqrt().ceil() as usize;
    let rows = m.div_ceil(cols);
    (rows, cols)
}

fn vec_l2_sq(v: &[RingPoly]) -> f64 {
    v.iter().map(|p| p.norm_l2_sq()).sum()
}

fn vec_inner_prod_centered(a: &[RingPoly], b: &[RingPoly]) -> f64 {
    let mut sum = 0.0f64;
    for (pa, pb) in a.iter().zip(b.iter()) {
        for i in 0..RING_N {
            let ca = crate::hierfold::ring::fq_to_centered(pa.coeffs[i]) as f64;
            let cb = crate::hierfold::ring::fq_to_centered(pb.coeffs[i]) as f64;
            sum += ca * cb;
        }
    }
    sum
}

/// Derive 128-bit challenge `e in S_24` from `(public_ctx, row_commits, row_blinding_commits)`.
fn derive_challenge_e(
    public_ctx: &[u8],
    row_commits: &[AjtaiCommitment],
    row_blinding: &[AjtaiCommitment],
) -> SparseChallenge {
    let mut h = Sha256::new();
    h.update(b"PQVEIL:HIERFOLD_V21:DECIDER_E");
    h.update(public_ctx);
    for c in row_commits {
        h.update(c.to_transcript_bytes());
    }
    for t in row_blinding {
        h.update(t.to_transcript_bytes());
    }
    SparseChallenge::from_seed(&h.finalize(), TAU_128)
}

/// Derive `r - 1` independent 128-bit folding challenges `gamma_1..gamma_{r-1} in S_24` (`gamma_0 = 1`).
fn derive_row_gammas(
    public_ctx: &[u8],
    challenge_e: &SparseChallenge,
    num_rows: usize,
) -> Vec<SparseChallenge> {
    let mut out = Vec::with_capacity(num_rows.saturating_sub(1));
    for j in 1..num_rows {
        let mut h = Sha256::new();
        h.update(b"PQVEIL:HIERFOLD_V21:GAMMA");
        h.update(public_ctx);
        for &(idx, sgn) in &challenge_e.terms {
            h.update([idx, sgn as u8]);
        }
        h.update((j as u32).to_le_bytes());
        out.push(SparseChallenge::from_seed(&h.finalize(), TAU_128));
    }
    out
}

/// Commit a flat witness vector `w` as `r` row commitments `C_j = A_col * w_row_j` under shared `A_col`.
pub fn commit_2d_rows(
    mat_col: &AjtaiMatrix,
    witness: &[RingPoly],
    grid_rows: usize,
    grid_cols: usize,
    ntt: &NttContext,
) -> Vec<AjtaiCommitment> {
    let mut commits = Vec::with_capacity(grid_rows);
    for r in 0..grid_rows {
        let start = r * grid_cols;
        let end = (start + grid_cols).min(witness.len());
        let mut row = Vec::with_capacity(grid_cols);
        if start < witness.len() {
            row.extend_from_slice(&witness[start..end]);
        }
        row.resize(grid_cols, RingPoly::zero());
        commits.push(mat_col.commit(&row, ntt));
    }
    commits
}

/// Prove knowledge of `(w_low, w_high)` opening `row_commits` via constant 1-round `sqrt(m)` folding.
#[allow(clippy::too_many_arguments)]
pub fn prove_same_ring_decider(
    mat_col: &AjtaiMatrix,
    w_low: &[RingPoly],
    w_high: Option<&[RingPoly]>,
    row_commits: &[AjtaiCommitment],
    public_ctx: &[u8],
    bimodal_same_ring: bool,
    ntt: &NttContext,
) -> Result<SameRingZkProof> {
    let mut rng = FastRng::from_os();
    let total_len = w_low.len() + w_high.map(|h| h.len()).unwrap_or(0);
    let (grid_rows, grid_cols) = grid_dims_for(total_len);
    assert_eq!(row_commits.len(), grid_rows);
    assert_eq!(mat_col.cols, grid_cols);

    let norm_low = vec_l2_sq(w_low).sqrt().max(1.0);
    let norm_high = w_high.map(|wh| vec_l2_sq(wh).sqrt().max(1.0)).unwrap_or(0.0);

    // Dual-radius Gaussian masking (sigma_low << sigma_high) matched to TAU_128 = 24.
    let (sigma_low, sigma_high) = if bimodal_same_ring {
        let s_low = (6.0 * (TAU_128 as f64) * norm_low).max(512.0);
        let s_high = (6.0 * (TAU_128 as f64) * norm_high).max(512.0);
        (s_low, s_high)
    } else {
        let max_norm = norm_low.max(norm_high);
        let s_global = (9.0 * (TAU_128 as f64) * max_norm).max(1024.0);
        (s_global, s_global)
    };

    let mut attempts = 0usize;
    let max_attempts = 128usize;

    let (row_blinding_commits, challenge_e, z_low, z_high_opt) = loop {
        attempts += 1;
        if attempts > max_attempts {
            return Err(ZkError::ProvingFailed(
                "Lyubashevsky rejection sampling exceeded max attempts".into(),
            ));
        }

        let y_low: Vec<RingPoly> = (0..w_low.len())
            .map(|_| rng.sample_gaussian_poly(sigma_low))
            .collect();
        let y_high_opt = w_high.map(|wh| {
            (0..wh.len())
                .map(|_| rng.sample_gaussian_poly(sigma_high))
                .collect::<Vec<_>>()
        });

        let mut y_all = y_low.clone();
        if let Some(ref yh) = y_high_opt {
            y_all.extend(yh.iter().cloned());
        }
        let t_rows = commit_2d_rows(mat_col, &y_all, grid_rows, grid_cols, ntt);

        let chal_e = derive_challenge_e(public_ctx, row_commits, &t_rows);

        let c_w_low: Vec<RingPoly> = w_low.iter().map(|p| chal_e.mul_poly(p)).collect();
        let z_low: Vec<RingPoly> = y_low
            .iter()
            .zip(&c_w_low)
            .map(|(y, cw)| y.add(cw))
            .collect();

        let inner_low = vec_inner_prod_centered(&z_low, &c_w_low);
        let cw_sq_low = vec_l2_sq(&c_w_low);
        let mut total_exponent = (-2.0 * inner_low + cw_sq_low) / (2.0 * sigma_low * sigma_low);

        let z_high_opt = if let (Some(yh), Some(wh)) = (&y_high_opt, w_high) {
            let c_w_high: Vec<RingPoly> = wh.iter().map(|p| chal_e.mul_poly(p)).collect();
            let z_high: Vec<RingPoly> = yh
                .iter()
                .zip(&c_w_high)
                .map(|(y, cw)| y.add(cw))
                .collect();
            let inner_h = vec_inner_prod_centered(&z_high, &c_w_high);
            let cw_sq_h = vec_l2_sq(&c_w_high);
            total_exponent += (-2.0 * inner_h + cw_sq_h) / (2.0 * sigma_high * sigma_high);
            Some(z_high)
        } else {
            None
        };

        let m_factor = 3.0f64;
        let accept_prob = (total_exponent.exp() / m_factor).min(1.0);
        if rng.next_uniform_f64() <= accept_prob {
            break (t_rows, chal_e, z_low, z_high_opt);
        }
    };

    let low_track_l2 = vec_l2_sq(&z_low).sqrt();
    let high_track_l2 = z_high_opt
        .as_ref()
        .map(|zh| vec_l2_sq(zh).sqrt())
        .unwrap_or(0.0);

    // Flatten `[z_low || z_high]` into `grid_rows x grid_cols` and apply CONSTANT 1-ROUND folding!
    let mut z_all = z_low;
    if let Some(zh) = z_high_opt {
        z_all.extend(zh);
    }
    z_all.resize(grid_rows * grid_cols, RingPoly::zero());

    let gammas = derive_row_gammas(public_ctx, &challenge_e, grid_rows);
    let mut folded_z = z_all[0..grid_cols].to_vec();
    for (j_idx, gamma) in gammas.iter().enumerate() {
        let row_offset = (j_idx + 1) * grid_cols;
        for c in 0..grid_cols {
            let term = gamma.mul_poly(&z_all[row_offset + c]);
            folded_z[c].add_assign(&term);
        }
    }

    // Honest knowledge-extractor SIS norm upper bound:
    // Rewinding 1 round of folding multiplies by `||gamma_1 - gamma_2||_1 <= 2 * TAU_128`,
    // and rewinding blinding multiplies by 2 => `beta_ext = 4 * TAU_128 * ||z_hat||_2`.
    let z_hat_l2 = vec_l2_sq(&folded_z).sqrt();
    let extracted_sis_l2_bound = 4.0 * (TAU_128 as f64) * z_hat_l2;

    let legacy_bridge_commit = if !bimodal_same_ring {
        Some(row_commits[0].clone())
    } else {
        None
    };

    // Exact honest byte size:
    // - `r` blinding row commitments (can be compressed, here counted at full uncompressed 16 KB each)
    //   Wait: in standard Fiat-Shamir Schnorr/Greyhound, Verifier reconstructs `T_j`? No, `T_j` is sent
    //   (r commitments in R_q^kappa), plus bit-packed `folded_z` (`cols` short polynomials).
    let row_commit_bytes = grid_rows * (MODULE_KAPPA * RING_N * 8);
    let z_hat_bytes: usize = folded_z
        .iter()
        .map(|p| RingPoly::compact_byte_len(p.norm_inf().max(1)))
        .sum();
    let mut compact_total_bytes = row_commit_bytes + TAU_128 * 2 + z_hat_bytes;
    if let Some(ref br) = legacy_bridge_commit {
        compact_total_bytes += br.byte_len();
    }

    Ok(SameRingZkProof {
        bimodal_same_ring,
        grid_rows,
        grid_cols,
        row_blinding_commits,
        challenge_e,
        folded_z,
        low_track_l2,
        high_track_l2,
        extracted_sis_l2_bound,
        legacy_bridge_commit,
        rejection_attempts: attempts,
        compact_total_bytes,
    })
}

/// Verify a constant 1-round `sqrt(m)` `SameRingZkProof` against `row_commits` and 128-bit SIS extraction bound.
pub fn verify_same_ring_decider(
    mat_col: &AjtaiMatrix,
    row_commits: &[AjtaiCommitment],
    public_ctx: &[u8],
    proof: &SameRingZkProof,
    ntt: &NttContext,
) -> Result<()> {
    if proof.grid_rows == 0
        || proof.grid_cols == 0
        || proof.grid_rows > 128
        || proof.grid_cols > 128
        || mat_col.cols != proof.grid_cols
        || row_commits.len() != proof.grid_rows
        || proof.row_blinding_commits.len() != proof.grid_rows
        || proof.folded_z.len() != proof.grid_cols
    {
        return Err(ZkError::StarkVerificationFailed(
            "invalid 2D grid dimensions in SameRingZkProof".into(),
        ));
    }

    for c in row_commits.iter().chain(&proof.row_blinding_commits) {
        if c.elems.len() != MODULE_KAPPA {
            return Err(ZkError::StarkVerificationFailed(
                "invalid Ajtai commitment rank (expected MODULE_KAPPA = 8)".into(),
            ));
        }
    }

    // 1. Re-derive 128-bit challenge `e in S_24`.
    let expected_e = derive_challenge_e(public_ctx, row_commits, &proof.row_blinding_commits);
    if proof.challenge_e != expected_e {
        return Err(ZkError::StarkVerificationFailed(
            "Same-Ring Decider 128-bit challenge e mismatch".into(),
        ));
    }

    // 2. Re-derive `r - 1` 128-bit row-folding challenges `gamma_j in S_24`.
    let gammas = derive_row_gammas(public_ctx, &proof.challenge_e, proof.grid_rows);

    // 3. Compute RHS = sum_{j=0}^{r-1} gamma_j * (T_j + e * C_final_j) (mod q).
    let mut rhs = proof.row_blinding_commits[0].clone();
    proof.challenge_e.mul_add_commitment(&mut rhs, &row_commits[0]);

    for (j_idx, gamma) in gammas.iter().enumerate() {
        let j = j_idx + 1;
        let mut target_j = proof.row_blinding_commits[j].clone();
        proof.challenge_e.mul_add_commitment(&mut target_j, &row_commits[j]);
        gamma.mul_add_commitment(&mut rhs, &target_j);
    }

    // 4. Compute LHS = A_col * z_hat (mod q) and check exact equality!
    let lhs = mat_col.commit(&proof.folded_z, ntt);
    if lhs != rhs {
        return Err(ZkError::StarkVerificationFailed(
            "Constant-round sqrt(m) Same-Ring Decider algebraic verification failed".into(),
        ));
    }

    // 5. Enforce strict 128-bit Module-SIS **knowledge-extractor** norm bound (< 2^52 << 2^54.9)!
    let z_hat_l2 = vec_l2_sq(&proof.folded_z).sqrt();
    let beta_ext = 4.0 * (TAU_128 as f64) * z_hat_l2;
    let max_sis_extraction_bound = (1u64 << 52) as f64;
    if beta_ext > max_sis_extraction_bound {
        return Err(ZkError::StarkVerificationFailed(format!(
            "Knowledge-extractor SIS norm 2^{:.2} exceeds 128-bit Module-SIS limit 2^52",
            beta_ext.log2()
        )));
    }

    Ok(())
}
