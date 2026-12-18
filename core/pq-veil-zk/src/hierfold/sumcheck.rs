//! Multilinear ZeroCheck / Sumcheck Protocol over the 64-bit Goldilocks Field `F_q`.
//!
//! Cryptographically binds all non-linear pixel-level constraints inside `C_final`:
//! 1. Mask binary constraint: `b * (b - 1) == 0`
//! 2. Out-of-region zero-change: `(1 - b) * (Y_c - X_c) == 0`
//! 3. Deterministic integer op equation: `b * (Sum_c - K * Y_c - rem_c) == 0`
//! 4. Finite-field remainder non-wraparound: `b * (rem_c + slack_c - (K - 1)) == 0`
//!    plus bit-decomposition consistency for `rem_c` and `slack_c`.
//!
//! Uses 2 independent parallel ZeroCheck challenges `(z_eq^(0), z_eq^(1))` so the combined
//! Schwartz-Zippel soundness error is `<= (3 * num_vars / q)^2 < 2^-114`, with only ~1 KB overhead.

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::error::{Result, ZkError};
use crate::hierfold::ring::{mod_add, mod_inv, mod_mul, mod_sub, GOLDILOCKS_Q};

/// Pixel-level multilinear witness arrays over `F_q` (all arrays have length `M = 2^num_vars`).
#[derive(Debug, Clone)]
pub struct PixelSumcheckWitness {
    pub num_vars: usize,
    pub mask_b: Vec<u64>,
    pub old_rgb: [Vec<u64>; 3],
    pub new_rgb: [Vec<u64>; 3],
    pub sum_rgb: [Vec<u64>; 3],
    pub denom: Vec<u64>,
    pub rem_rgb: [Vec<u64>; 3],
    pub slack_rgb: [Vec<u64>; 3],
    /// Per-pixel bit-decomposition error for `(rem_rgb, slack_rgb)` (strictly 0 for valid witnesses).
    pub bit_err: Vec<u64>,
}

/// One univariate degree-4 round polynomial `g_k(X)` sent as evaluations at `X in {0, 1, 2, 3, 4}`.
/// Degree 4 handles `eq(X) * b(X) * denom(X) * new_c(X)` exactly even when `denom` varies (e.g. edge Mosaic cells).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SumcheckRoundPoly {
    pub evals: [u64; 5],
}

/// Final multilinear evaluations at the verifier's random point `r in F_q^num_vars`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SumcheckFinalEvals {
    pub mask_b: u64,
    pub old_rgb: [u64; 3],
    pub new_rgb: [u64; 3],
    pub sum_rgb: [u64; 3],
    pub denom: u64,
    pub rem_rgb: [u64; 3],
    pub slack_rgb: [u64; 3],
    pub bit_err: u64,
}

/// Single ZeroCheck instance proof (one independent `z_eq` challenge vector).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroCheckInstanceProof {
    pub rounds: Vec<SumcheckRoundPoly>,
    pub final_evals: SumcheckFinalEvals,
}

/// Complete 2-parallel Multilinear Sumcheck ZeroCheck proof for all write-leaf pixel constraints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PixelSumcheckProof {
    pub num_vars: usize,
    pub instances: [ZeroCheckInstanceProof; 2],
    pub proof_bytes: usize,
}

/// Evaluate `eq(x, z) = prod_k (x_k * z_k + (1 - x_k) * (1 - z_k))` at all `x in {0,1}^nu`.
fn build_eq_table(z: &[u64]) -> Vec<u64> {
    let mut table = vec![1u64];
    for &zi in z {
        let one_minus_z = mod_sub(1, zi);
        let mut next = Vec::with_capacity(table.len() * 2);
        for &v in &table {
            next.push(mod_mul(v, one_minus_z));
            next.push(mod_mul(v, zi));
        }
        table = next;
    }
    table
}

/// Evaluate `eq(r, z)` at two vectors `r, z in F_q^nu`.
fn eval_eq(r: &[u64], z: &[u64]) -> u64 {
    let mut acc = 1u64;
    for (&ri, &zi) in r.iter().zip(z.iter()) {
        let t1 = mod_mul(ri, zi);
        let t2 = mod_mul(mod_sub(1, ri), mod_sub(1, zi));
        acc = mod_mul(acc, mod_add(t1, t2));
    }
    acc
}

/// Derive a deterministic `F_q` element from transcript bytes.
fn hash_to_fq(tag: &[u8], seed: &[u8], idx: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(seed);
    h.update(idx.to_le_bytes());
    let d = h.finalize();
    u64::from_le_bytes(d[0..8].try_into().unwrap()) % GOLDILOCKS_Q
}

/// Evaluate the combined degree-2 constraint polynomial `F(point)` at a single point
/// given precomputed powers `lambdas = [lambda^1, ..., lambda^10]`.
#[inline]
#[allow(clippy::too_many_arguments)]
fn eval_constraint_poly(
    b: u64,
    old_rgb: [u64; 3],
    new_rgb: [u64; 3],
    sum_rgb: [u64; 3],
    denom: u64,
    rem_rgb: [u64; 3],
    slack_rgb: [u64; 3],
    bit_err: u64,
    lambdas: &[u64; 10],
) -> u64 {
    // 0: b * (b - 1)
    let mut acc = mod_mul(b, mod_sub(b, 1));
    let one_minus_b = mod_sub(1, b);
    let denom_minus_1 = mod_sub(denom, 1);

    for c in 0..3 {
        // Out-of-region zero-change: (1 - b) * (Y_c - X_c)
        let out_term = mod_mul(one_minus_b, mod_sub(new_rgb[c], old_rgb[c]));
        acc = mod_add(acc, mod_mul(lambdas[c], out_term));

        // Deterministic integer op: b * (Sum_c - K * Y_c - rem_c)
        let ky_plus_rem = mod_add(mod_mul(denom, new_rgb[c]), rem_rgb[c]);
        let op_term = mod_mul(b, mod_sub(sum_rgb[c], ky_plus_rem));
        acc = mod_add(acc, mod_mul(lambdas[3 + c], op_term));

        // Non-wraparound slack: b * (rem_c + slack_c - (K - 1))
        let rem_plus_slack = mod_add(rem_rgb[c], slack_rgb[c]);
        let rng_term = mod_mul(b, mod_sub(rem_plus_slack, denom_minus_1));
        acc = mod_add(acc, mod_mul(lambdas[6 + c], rng_term));
    }

    // Bit-decomposition consistency error
    acc = mod_add(acc, mod_mul(lambdas[9], bit_err));
    acc
}

/// Lagrange interpolation of a degree-4 univariate polynomial given `f(0), f(1), f(2), f(3), f(4)`
/// evaluated at an arbitrary point `x in F_q`.
pub fn eval_deg4_at(evals: &[u64; 5], x: u64) -> u64 {
    // Denominators for nodes {0, 1, 2, 3, 4}:
    // d0 = (-1)(-2)(-3)(-4) =  24
    // d1 = (1)(-1)(-2)(-3)  =  -6
    // d2 = (2)(1)(-1)(-2)   =   4
    // d3 = (3)(2)(1)(-1)    =  -6
    // d4 = (4)(3)(2)(1)     =  24
    let inv_24 = mod_inv(24);
    let inv_neg_6 = mod_sub(0, mod_inv(6));
    let inv_4 = mod_inv(4);
    let inv_denoms = [inv_24, inv_neg_6, inv_4, inv_neg_6, inv_24];

    let x_sub = [
        x,
        mod_sub(x, 1),
        mod_sub(x, 2),
        mod_sub(x, 3),
        mod_sub(x, 4),
    ];

    let mut acc = 0u64;
    for i in 0..5 {
        let mut num = 1u64;
        for j in 0..5 {
            if i != j {
                num = mod_mul(num, x_sub[j]);
            }
        }
        let basis = mod_mul(num, inv_denoms[i]);
        acc = mod_add(acc, mod_mul(evals[i], basis));
    }
    acc
}

/// Linearly extrapolate `(v0, v1)` at `t in {0, 1, 2, 3}`: `v0 + t * (v1 - v0)`.
#[inline]
fn lin_extrap(v0: u64, v1: u64, t: u64) -> u64 {
    match t {
        0 => v0,
        1 => v1,
        2 => mod_sub(mod_add(v1, v1), v0),
        3 => mod_add(v0, mod_mul(3, mod_sub(v1, v0))),
        _ => mod_add(v0, mod_mul(t, mod_sub(v1, v0))),
    }
}

/// Fold a multilinear evaluation vector in half at challenge `r`: `v'[i] = v[2i]*(1-r) + v[2i+1]*r`.
fn fold_mle(v: &[u64], r: u64) -> Vec<u64> {
    let half = v.len() / 2;
    let one_minus_r = mod_sub(1, r);
    let mut out = Vec::with_capacity(half);
    for i in 0..half {
        let a = mod_mul(v[2 * i], one_minus_r);
        let b = mod_mul(v[2 * i + 1], r);
        out.push(mod_add(a, b));
    }
    out
}

fn derive_lambdas(seed: &[u8]) -> [u64; 10] {
    let lam = hash_to_fq(b"PQVEIL:SUMCHECK:LAMBDA", seed, 0);
    let mut out = [0u64; 10];
    let mut cur = lam;
    for slot in &mut out {
        *slot = cur;
        cur = mod_mul(cur, lam);
    }
    out
}

fn prove_single_instance(
    wit: &PixelSumcheckWitness,
    instance_seed: &[u8],
    lambdas: &[u64; 10],
) -> ZeroCheckInstanceProof {
    let nu = wit.num_vars;
    let z_eq: Vec<u64> = (0..nu)
        .map(|k| hash_to_fq(b"PQVEIL:SUMCHECK:ZEQ", instance_seed, k as u64))
        .collect();
    // Reverse `z_eq` so `eq_table[2i]` / `eq_table[2i+1]` matches LSB folding order!
    let z_eq_rev: Vec<u64> = z_eq.iter().rev().copied().collect();
    let mut eq = build_eq_table(&z_eq_rev);

    let mut mask_b = wit.mask_b.clone();
    let mut old_rgb = wit.old_rgb.clone();
    let mut new_rgb = wit.new_rgb.clone();
    let mut sum_rgb = wit.sum_rgb.clone();
    let mut denom = wit.denom.clone();
    let mut rem_rgb = wit.rem_rgb.clone();
    let mut slack_rgb = wit.slack_rgb.clone();
    let mut bit_err = wit.bit_err.clone();

    let mut tr = Sha256::new();
    tr.update(b"PQVEIL:SUMCHECK:TR");
    tr.update(instance_seed);

    let mut rounds = Vec::with_capacity(nu);

    for _round in 0..nu {
        let half = mask_b.len() / 2;
        let mut evals = [0u64; 5];

        for i in 0..half {
            let i0 = 2 * i;
            let i1 = 2 * i + 1;
            for t in 0..5u64 {
                let eq_t = lin_extrap(eq[i0], eq[i1], t);
                let b_t = lin_extrap(mask_b[i0], mask_b[i1], t);
                let old_t = [
                    lin_extrap(old_rgb[0][i0], old_rgb[0][i1], t),
                    lin_extrap(old_rgb[1][i0], old_rgb[1][i1], t),
                    lin_extrap(old_rgb[2][i0], old_rgb[2][i1], t),
                ];
                let new_t = [
                    lin_extrap(new_rgb[0][i0], new_rgb[0][i1], t),
                    lin_extrap(new_rgb[1][i0], new_rgb[1][i1], t),
                    lin_extrap(new_rgb[2][i0], new_rgb[2][i1], t),
                ];
                let sum_t = [
                    lin_extrap(sum_rgb[0][i0], sum_rgb[0][i1], t),
                    lin_extrap(sum_rgb[1][i0], sum_rgb[1][i1], t),
                    lin_extrap(sum_rgb[2][i0], sum_rgb[2][i1], t),
                ];
                let den_t = lin_extrap(denom[i0], denom[i1], t);
                let rem_t = [
                    lin_extrap(rem_rgb[0][i0], rem_rgb[0][i1], t),
                    lin_extrap(rem_rgb[1][i0], rem_rgb[1][i1], t),
                    lin_extrap(rem_rgb[2][i0], rem_rgb[2][i1], t),
                ];
                let slk_t = [
                    lin_extrap(slack_rgb[0][i0], slack_rgb[0][i1], t),
                    lin_extrap(slack_rgb[1][i0], slack_rgb[1][i1], t),
                    lin_extrap(slack_rgb[2][i0], slack_rgb[2][i1], t),
                ];
                let err_t = lin_extrap(bit_err[i0], bit_err[i1], t);

                let f_val = eval_constraint_poly(
                    b_t, old_t, new_t, sum_t, den_t, rem_t, slk_t, err_t, lambdas,
                );
                evals[t as usize] = mod_add(evals[t as usize], mod_mul(eq_t, f_val));
            }
        }

        for &e in &evals {
            tr.update(e.to_le_bytes());
        }
        let d = tr.clone().finalize();
        let r_k = u64::from_le_bytes(d[0..8].try_into().unwrap()) % GOLDILOCKS_Q;

        rounds.push(SumcheckRoundPoly { evals });

        eq = fold_mle(&eq, r_k);
        mask_b = fold_mle(&mask_b, r_k);
        for c in 0..3 {
            old_rgb[c] = fold_mle(&old_rgb[c], r_k);
            new_rgb[c] = fold_mle(&new_rgb[c], r_k);
            sum_rgb[c] = fold_mle(&sum_rgb[c], r_k);
            rem_rgb[c] = fold_mle(&rem_rgb[c], r_k);
            slack_rgb[c] = fold_mle(&slack_rgb[c], r_k);
        }
        denom = fold_mle(&denom, r_k);
        bit_err = fold_mle(&bit_err, r_k);
    }

    let final_evals = SumcheckFinalEvals {
        mask_b: mask_b[0],
        old_rgb: [old_rgb[0][0], old_rgb[1][0], old_rgb[2][0]],
        new_rgb: [new_rgb[0][0], new_rgb[1][0], new_rgb[2][0]],
        sum_rgb: [sum_rgb[0][0], sum_rgb[1][0], sum_rgb[2][0]],
        denom: denom[0],
        rem_rgb: [rem_rgb[0][0], rem_rgb[1][0], rem_rgb[2][0]],
        slack_rgb: [slack_rgb[0][0], slack_rgb[1][0], slack_rgb[2][0]],
        bit_err: bit_err[0],
    };

    ZeroCheckInstanceProof {
        rounds,
        final_evals,
    }
}

fn verify_single_instance(
    num_vars: usize,
    inst: &ZeroCheckInstanceProof,
    instance_seed: &[u8],
    lambdas: &[u64; 10],
) -> Result<()> {
    if inst.rounds.len() != num_vars {
        return Err(ZkError::StarkVerificationFailed(format!(
            "Sumcheck round count mismatch: got {}, expected {num_vars}",
            inst.rounds.len()
        )));
    }
    let z_eq: Vec<u64> = (0..num_vars)
        .map(|k| hash_to_fq(b"PQVEIL:SUMCHECK:ZEQ", instance_seed, k as u64))
        .collect();

    let mut tr = Sha256::new();
    tr.update(b"PQVEIL:SUMCHECK:TR");
    tr.update(instance_seed);

    let mut claimed_sum = 0u64; // ZeroCheck: initial sum over hypercube MUST be 0!
    let mut r_vec = Vec::with_capacity(num_vars);

    for (round_idx, poly) in inst.rounds.iter().enumerate() {
        let lhs = mod_add(poly.evals[0], poly.evals[1]);
        if lhs != claimed_sum {
            return Err(ZkError::StarkVerificationFailed(format!(
                "Sumcheck ZeroCheck failed at round {round_idx}: g(0)+g(1)={lhs} != {claimed_sum}"
            )));
        }
        for &e in &poly.evals {
            tr.update(e.to_le_bytes());
        }
        let d = tr.clone().finalize();
        let r_k = u64::from_le_bytes(d[0..8].try_into().unwrap()) % GOLDILOCKS_Q;
        claimed_sum = eval_deg4_at(&poly.evals, r_k);
        r_vec.push(r_k);
    }

    // Final point check: claimed_sum == eq(r, z_eq) * F(final_evals).
    let eq_val = eval_eq(&r_vec, &z_eq);
    let f_val = eval_constraint_poly(
        inst.final_evals.mask_b,
        inst.final_evals.old_rgb,
        inst.final_evals.new_rgb,
        inst.final_evals.sum_rgb,
        inst.final_evals.denom,
        inst.final_evals.rem_rgb,
        inst.final_evals.slack_rgb,
        inst.final_evals.bit_err,
        lambdas,
    );
    let expected_final = mod_mul(eq_val, f_val);
    if claimed_sum != expected_final {
        return Err(ZkError::StarkVerificationFailed(format!(
            "Sumcheck final evaluation mismatch: claimed={claimed_sum}, expected={expected_final}"
        )));
    }
    Ok(())
}

/// Generate a 2-parallel Multilinear Sumcheck ZeroCheck proof over `wit`.
pub fn prove_pixel_sumcheck(wit: &PixelSumcheckWitness, public_ctx: &[u8]) -> PixelSumcheckProof {
    let lambdas = derive_lambdas(public_ctx);
    let mut s0 = Vec::from(public_ctx);
    s0.extend_from_slice(b":INST0");
    let mut s1 = Vec::from(public_ctx);
    s1.extend_from_slice(b":INST1");

    let inst0 = prove_single_instance(wit, &s0, &lambdas);
    let inst1 = prove_single_instance(wit, &s1, &lambdas);

    // Exact serialized size: 2 instances * (num_vars * 5 u64 + 18 final eval u64) * 8 bytes.
    let proof_bytes = 2 * (wit.num_vars * 5 + 18) * 8;
    PixelSumcheckProof {
        num_vars: wit.num_vars,
        instances: [inst0, inst1],
        proof_bytes,
    }
}

/// Verify a 2-parallel Multilinear Sumcheck ZeroCheck proof.
pub fn verify_pixel_sumcheck(proof: &PixelSumcheckProof, public_ctx: &[u8]) -> Result<()> {
    if proof.num_vars > 24 {
        return Err(ZkError::StarkVerificationFailed(
            "Sumcheck num_vars exceeds safe upper bound".into(),
        ));
    }
    let lambdas = derive_lambdas(public_ctx);
    let mut s0 = Vec::from(public_ctx);
    s0.extend_from_slice(b":INST0");
    let mut s1 = Vec::from(public_ctx);
    s1.extend_from_slice(b":INST1");

    verify_single_instance(proof.num_vars, &proof.instances[0], &s0, &lambdas)?;
    verify_single_instance(proof.num_vars, &proof.instances[1], &s1, &lambdas)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pixel_sumcheck_valid_and_tampered_rejected() {
        let mut wit = PixelSumcheckWitness {
            num_vars: 4, // 16 pixels
            mask_b: vec![0; 16],
            old_rgb: [vec![100; 16], vec![120; 16], vec![140; 16]],
            new_rgb: [vec![100; 16], vec![120; 16], vec![140; 16]],
            sum_rgb: [vec![0; 16], vec![0; 16], vec![0; 16]],
            denom: vec![1; 16],
            rem_rgb: [vec![0; 16], vec![0; 16], vec![0; 16]],
            slack_rgb: [vec![0; 16], vec![0; 16], vec![0; 16]],
            bit_err: vec![0; 16],
        };
        // Set pixels 0..8 as editable BoxBlur with K = 9, sum = 905 => new = 100, rem = 5, slack = 3
        for i in 0..8 {
            wit.mask_b[i] = 1;
            wit.denom[i] = 9;
            for c in 0..3 {
                wit.sum_rgb[c][i] = 905;
                wit.new_rgb[c][i] = 100;
                wit.rem_rgb[c][i] = 5;
                wit.slack_rgb[c][i] = 3; // 5 + 3 == 9 - 1
            }
        }

        let ctx = b"sumcheck-unit-test";
        let proof = prove_pixel_sumcheck(&wit, ctx);
        verify_pixel_sumcheck(&proof, ctx).unwrap();

        // Tamper 1 single pixel out of 16: out-of-region pixel modified!
        let mut bad_wit = wit.clone();
        bad_wit.new_rgb[0][10] = 101; // mask_b[10] == 0, illegal write!
        let bad_proof = prove_pixel_sumcheck(&bad_wit, ctx);
        assert!(verify_pixel_sumcheck(&bad_proof, ctx).is_err());

        // Tamper 1 remainder bit error!
        let mut bad_rem = wit.clone();
        bad_rem.bit_err[3] = 1;
        let bad_rem_proof = prove_pixel_sumcheck(&bad_rem, ctx);
        assert!(verify_pixel_sumcheck(&bad_rem_proof, ctx).is_err());
    }
}
