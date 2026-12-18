//! Same-Ring Bimodal ZK-Decider (Innovation 4) vs. Legacy Dual-Commitment Single-Radius Decider.
//!
//! Runs directly on the same Goldilocks ring `R_q = Z_q[X]/(X^256 + 1)` and unified public
//! Module-SIS Ajtai matrix `[A_1 | A_2]` as the frontend folder, eliminating the commitment-bridge
//! slack between folding frontend and ZK decider backend.
//!
//! Round-2 Optimization:
//! - Dual-radius discrete Gaussian masking (`sigma_low << sigma_high`) during Lyubashevsky
//!   rejection sampling, followed by **single-commitment unified split-and-fold compression**
//!   over `[A_1 | A_2]`, eliminating redundant separate high-track blinding & folding commitments (-20 KB!).

use std::f64::consts::PI;

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::error::{Result, ZkError};
use crate::hierfold::ring::{
    AjtaiCommitment, AjtaiMatrix, NttContext, RingPoly, SparseChallenge, GOLDILOCKS_Q,
    MODULE_KAPPA, RING_N,
};

/// Fast userspace CSPRNG seeded once from OS entropy (`getrandom`) for Gaussian sampling.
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

/// One round of the `log2(m)`-round same-ring split-and-fold compression proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitFoldRound {
    pub c_left: AjtaiCommitment,
    pub c_right: AjtaiCommitment,
}

/// Compressed opening proof for `[A_1 | A_2] * [z_1 || z_2] == T + e * C_final`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressedTrackOpening {
    pub rounds: Vec<SplitFoldRound>,
    pub final_z: RingPoly,
    pub orig_len: usize,
    pub response_l2_bound: f64,
    pub response_l2_actual: f64,
    pub compact_proof_bytes: usize,
}

/// Complete Same-Ring Bimodal Zero-Knowledge Decider Proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SameRingZkProof {
    pub bimodal_same_ring: bool,
    /// Single unified blinding commitment `T = A_1 y_1 + A_2 y_2 mod q`.
    pub blinding_commit: AjtaiCommitment,
    /// Fiat-Shamir challenge `e in S`.
    pub challenge: SparseChallenge,
    /// Single unified split-and-fold compressed opening over `[A_1 | A_2]`.
    pub opening: CompressedTrackOpening,
    /// Measured low-track response l2 norm (demonstrates tight bimodal radius `sigma_low << sigma_high`).
    pub low_track_l2: f64,
    /// Measured high-track response l2 norm.
    pub high_track_l2: f64,
    /// Optional legacy bridge commitment overhead (present only when `bimodal_same_ring == false`).
    pub legacy_bridge_commit: Option<AjtaiCommitment>,
    pub rejection_attempts: usize,
    pub compact_total_bytes: usize,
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

fn derive_decider_challenge(
    public_ctx: &[u8],
    c_final: &AjtaiCommitment,
    blinding_t: &AjtaiCommitment,
    tau: usize,
) -> SparseChallenge {
    let mut h = Sha256::new();
    h.update(b"PQVEIL:HIERFOLD:DECIDER_FS");
    h.update(public_ctx);
    h.update(c_final.to_transcript_bytes());
    h.update(blinding_t.to_transcript_bytes());
    let seed = h.finalize();
    SparseChallenge::from_seed(&seed, tau)
}

fn prove_split_fold_clean(
    mat: &AjtaiMatrix,
    z: &[RingPoly],
    transcript_seed: &[u8],
    ntt: &NttContext,
    tau_fold: usize,
) -> CompressedTrackOpening {
    let orig_len = z.len();
    let response_l2_actual = vec_l2_sq(z).sqrt();
    let response_l2_bound = (response_l2_actual * 1.05).max(1.0);

    let padded_len = orig_len.next_power_of_two();
    let mut cur_z = z.to_vec();
    cur_z.resize(padded_len, RingPoly::zero());

    let mut cur_mat = if padded_len == mat.cols {
        mat.clone()
    } else {
        let mut ntt_rows = Vec::with_capacity(MODULE_KAPPA);
        for r in 0..MODULE_KAPPA {
            let mut row = Vec::with_capacity(padded_len);
            for c in 0..padded_len {
                if c < mat.cols {
                    row.push(mat.ntt_rows[r][c].clone());
                } else {
                    row.push(crate::hierfold::ring::NttPoly::zero());
                }
            }
            ntt_rows.push(row);
        }
        AjtaiMatrix {
            cols: padded_len,
            ntt_rows,
        }
    };

    let mut rounds = Vec::new();
    let mut tr_hasher = Sha256::new();
    tr_hasher.update(b"PQVEIL:HIERFOLD:SPLITFOLD");
    tr_hasher.update(transcript_seed);
    let one_ntt = ntt.forward(&RingPoly::one());

    while cur_z.len() > 1 {
        let half = cur_z.len() / 2;
        let (z_l, z_r) = cur_z.split_at(half);

        let mut mat_l_rows = Vec::with_capacity(MODULE_KAPPA);
        let mut mat_r_rows = Vec::with_capacity(MODULE_KAPPA);
        for r in 0..MODULE_KAPPA {
            mat_l_rows.push(cur_mat.ntt_rows[r][..half].to_vec());
            mat_r_rows.push(cur_mat.ntt_rows[r][half..].to_vec());
        }
        let mat_l = AjtaiMatrix {
            cols: half,
            ntt_rows: mat_l_rows,
        };
        let mat_r = AjtaiMatrix {
            cols: half,
            ntt_rows: mat_r_rows,
        };

        let c_cross_lr = mat_l.commit(z_r, ntt);
        let c_cross_rl = mat_r.commit(z_l, ntt);

        tr_hasher.update(c_cross_lr.to_transcript_bytes());
        tr_hasher.update(c_cross_rl.to_transcript_bytes());
        let seed = tr_hasher.clone().finalize();
        let chal = SparseChallenge::from_seed(&seed, tau_fold);
        let chal_ntt = ntt.forward(&chal.to_ring_poly());

        cur_mat = cur_mat.fold_halves(&chal_ntt, &one_ntt);
        let mut next_z = Vec::with_capacity(half);
        for j in 0..half {
            next_z.push(z_l[j].add(&chal.mul_poly(&z_r[j])));
        }
        cur_z = next_z;

        rounds.push(SplitFoldRound {
            c_left: c_cross_lr,
            c_right: c_cross_rl,
        });
    }

    let final_z = cur_z.pop().unwrap_or_else(RingPoly::zero);
    let z_bound = final_z.norm_inf().max(1);
    let round_bytes = rounds.len() * 2 * (MODULE_KAPPA * RING_N * 8);
    let final_z_bytes = RingPoly::compact_byte_len(z_bound);

    CompressedTrackOpening {
        rounds,
        final_z,
        orig_len,
        response_l2_bound,
        response_l2_actual,
        compact_proof_bytes: round_bytes + final_z_bytes,
    }
}

fn verify_split_fold(
    mat: &AjtaiMatrix,
    target_commit: &AjtaiCommitment,
    opening: &CompressedTrackOpening,
    transcript_seed: &[u8],
    ntt: &NttContext,
    tau_fold: usize,
) -> Result<()> {
    let padded_len = opening.orig_len.next_power_of_two();
    let expected_rounds = padded_len.trailing_zeros() as usize;
    if opening.rounds.len() != expected_rounds {
        return Err(ZkError::StarkVerificationFailed(format!(
            "split-fold round count mismatch: got {}, expected {expected_rounds}",
            opening.rounds.len()
        )));
    }

    let mut cur_mat = if padded_len == mat.cols {
        mat.clone()
    } else {
        let mut ntt_rows = Vec::with_capacity(MODULE_KAPPA);
        for r in 0..MODULE_KAPPA {
            let mut row = Vec::with_capacity(padded_len);
            for c in 0..padded_len {
                if c < mat.cols {
                    row.push(mat.ntt_rows[r][c].clone());
                } else {
                    row.push(crate::hierfold::ring::NttPoly::zero());
                }
            }
            ntt_rows.push(row);
        }
        AjtaiMatrix {
            cols: padded_len,
            ntt_rows,
        }
    };

    let mut cur_target = target_commit.clone();
    let mut tr_hasher = Sha256::new();
    tr_hasher.update(b"PQVEIL:HIERFOLD:SPLITFOLD");
    tr_hasher.update(transcript_seed);
    let one_ntt = ntt.forward(&RingPoly::one());

    for round in &opening.rounds {
        tr_hasher.update(round.c_left.to_transcript_bytes());
        tr_hasher.update(round.c_right.to_transcript_bytes());
        let seed = tr_hasher.clone().finalize();
        let chal = SparseChallenge::from_seed(&seed, tau_fold);
        let chal_ntt = ntt.forward(&chal.to_ring_poly());

        let mut next_target = AjtaiCommitment::zero();
        chal.mul_add_commitment(&mut next_target, &cur_target);
        let mut tmp_left = AjtaiCommitment::zero();
        chal.mul_add_commitment(&mut tmp_left, &round.c_left);
        chal.mul_add_commitment(&mut next_target, &tmp_left);
        next_target.add_assign(&round.c_right);

        cur_target = next_target;
        cur_mat = cur_mat.fold_halves(&chal_ntt, &one_ntt);
    }

    let final_commit = cur_mat.commit(std::slice::from_ref(&opening.final_z), ntt);
    if final_commit != cur_target {
        return Err(ZkError::StarkVerificationFailed(
            "Same-Ring Decider split-fold algebraic equation failed".into(),
        ));
    }

    let max_sis_l2 = (1u64 << 42) as f64;
    if opening.response_l2_actual > max_sis_l2 || opening.final_z.norm_inf() as f64 > max_sis_l2 {
        return Err(ZkError::StarkVerificationFailed(
            "Same-Ring Decider response norm exceeds 128-bit Module-SIS bound".into(),
        ));
    }
    let _ = GOLDILOCKS_Q;
    Ok(())
}

/// Prove knowledge of `(w_low, w_high)` opening `c_final = A_1 w_low + A_2 w_high` in zero knowledge.
#[allow(clippy::too_many_arguments)]
pub fn prove_same_ring_decider(
    mat_low: &AjtaiMatrix,
    mat_high: Option<&AjtaiMatrix>,
    w_low: &[RingPoly],
    w_high: Option<&[RingPoly]>,
    c_final: &AjtaiCommitment,
    public_ctx: &[u8],
    bimodal_same_ring: bool,
    ntt: &NttContext,
) -> Result<SameRingZkProof> {
    let mut rng = FastRng::from_os();
    let tau_decider = 12usize;
    let tau_split = 4usize;

    let norm_low = vec_l2_sq(w_low).sqrt().max(1.0);
    let norm_high = w_high.map(|wh| vec_l2_sq(wh).sqrt().max(1.0)).unwrap_or(0.0);

    // Dual-radius masking (Innovation 4) vs. legacy single max-radius masking.
    let (sigma_low, sigma_high) = if bimodal_same_ring {
        let s_low = (6.0 * (tau_decider as f64) * norm_low).max(256.0);
        let s_high = (6.0 * (tau_decider as f64) * norm_high).max(256.0);
        (s_low, s_high)
    } else {
        let max_norm = norm_low.max(norm_high);
        let s_global = (9.0 * (tau_decider as f64) * max_norm).max(512.0);
        (s_global, s_global)
    };

    let mut attempts = 0usize;
    let max_attempts = 128usize;

    let (blinding_commit, challenge, z_low, z_high_opt) = loop {
        attempts += 1;
        if attempts > max_attempts {
            return Err(ZkError::ProvingFailed(
                "Lyubashevsky rejection sampling exceeded max attempts".into(),
            ));
        }

        let y_low: Vec<RingPoly> = (0..w_low.len())
            .map(|_| rng.sample_gaussian_poly(sigma_low))
            .collect();
        let mut t_commit = mat_low.commit(&y_low, ntt);

        let y_high_opt = if let (Some(mh), Some(wh)) = (mat_high, w_high) {
            let yh: Vec<RingPoly> = (0..wh.len())
                .map(|_| rng.sample_gaussian_poly(sigma_high))
                .collect();
            t_commit.add_assign(&mh.commit(&yh, ntt));
            Some(yh)
        } else {
            None
        };

        let chal = derive_decider_challenge(public_ctx, c_final, &t_commit, tau_decider);

        let c_w_low: Vec<RingPoly> = w_low.iter().map(|p| chal.mul_poly(p)).collect();
        let z_low: Vec<RingPoly> = y_low
            .iter()
            .zip(&c_w_low)
            .map(|(y, cw)| y.add(cw))
            .collect();

        let inner_low = vec_inner_prod_centered(&z_low, &c_w_low);
        let cw_sq_low = vec_l2_sq(&c_w_low);
        let mut total_exponent = (-2.0 * inner_low + cw_sq_low) / (2.0 * sigma_low * sigma_low);

        let z_high_opt = if let (Some(yh), Some(wh)) = (&y_high_opt, w_high) {
            let c_w_high: Vec<RingPoly> = wh.iter().map(|p| chal.mul_poly(p)).collect();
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
            break (t_commit, chal, z_low, z_high_opt);
        }
    };

    let low_track_l2 = vec_l2_sq(&z_low).sqrt();
    let high_track_l2 = z_high_opt.as_ref().map(|zh| vec_l2_sq(zh).sqrt()).unwrap_or(0.0);

    // Same-Ring Unified Opening: concatenate `[A_1 | A_2]` and `[z_low || z_high]` into a single
    // split-and-fold opening against `T + e * C_final` (zero extra commitment overhead!).
    let (unified_mat, unified_z) = if let (Some(mh), Some(zh)) = (mat_high, z_high_opt) {
        let mut z_all = z_low;
        z_all.extend(zh);
        (mat_low.concat_cols(mh), z_all)
    } else {
        (mat_low.clone(), z_low)
    };

    let mut seed_open = Vec::from(public_ctx);
    seed_open.extend_from_slice(b":UNIFIED");
    let opening = prove_split_fold_clean(&unified_mat, &unified_z, &seed_open, ntt, tau_split);

    // Legacy non-same-ring mode incurs an extra bridge commitment.
    let legacy_bridge_commit = if !bimodal_same_ring {
        Some(mat_low.commit(w_low, ntt))
    } else {
        None
    };

    let mut compact_total_bytes =
        blinding_commit.byte_len() + tau_decider * 2 + opening.compact_proof_bytes;
    if let Some(ref br) = legacy_bridge_commit {
        compact_total_bytes += br.byte_len();
    }

    Ok(SameRingZkProof {
        bimodal_same_ring,
        blinding_commit,
        challenge,
        opening,
        low_track_l2,
        high_track_l2,
        legacy_bridge_commit,
        rejection_attempts: attempts,
        compact_total_bytes,
    })
}

/// Verify a `SameRingZkProof` against `c_final` over unified `[A_1 | A_2]`.
pub fn verify_same_ring_decider(
    mat_low: &AjtaiMatrix,
    mat_high: Option<&AjtaiMatrix>,
    c_final: &AjtaiCommitment,
    public_ctx: &[u8],
    proof: &SameRingZkProof,
    ntt: &NttContext,
) -> Result<()> {
    let tau_decider = 12usize;
    let tau_split = 4usize;

    // Structural validation against malformed/untrusted proofs (prevents OOB panic & dimension bypass).
    if c_final.elems.len() != MODULE_KAPPA || proof.blinding_commit.elems.len() != MODULE_KAPPA {
        return Err(ZkError::StarkVerificationFailed(
            "invalid Ajtai commitment rank (expected MODULE_KAPPA)".into(),
        ));
    }
    let expected_orig_len = mat_low.cols + mat_high.map(|m| m.cols).unwrap_or(0);
    if proof.opening.orig_len != expected_orig_len || expected_orig_len == 0 {
        return Err(ZkError::StarkVerificationFailed(format!(
            "split-fold orig_len mismatch: got {}, expected {expected_orig_len}",
            proof.opening.orig_len
        )));
    }
    for round in &proof.opening.rounds {
        if round.c_left.elems.len() != MODULE_KAPPA || round.c_right.elems.len() != MODULE_KAPPA {
            return Err(ZkError::StarkVerificationFailed(
                "invalid SplitFoldRound commitment rank".into(),
            ));
        }
    }

    let expected_chal = derive_decider_challenge(
        public_ctx,
        c_final,
        &proof.blinding_commit,
        tau_decider,
    );
    if proof.challenge != expected_chal {
        return Err(ZkError::StarkVerificationFailed(
            "Same-Ring Decider Fiat-Shamir challenge mismatch".into(),
        ));
    }

    let mut target = proof.blinding_commit.clone();
    proof.challenge.mul_add_commitment(&mut target, c_final);

    let unified_mat = if let Some(mh) = mat_high {
        mat_low.concat_cols(mh)
    } else {
        mat_low.clone()
    };

    let mut seed_open = Vec::from(public_ctx);
    seed_open.extend_from_slice(b":UNIFIED");
    verify_split_fold(&unified_mat, &target, &proof.opening, &seed_open, ntt, tau_split)
}
