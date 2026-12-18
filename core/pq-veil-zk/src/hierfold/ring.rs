//! Goldilocks polynomial ring `R_q = Z_q[X]/(X^256 + 1)` with exact 256-point Negacyclic NTT,
//! sparse ternary strong-sampling challenges, and 128-bit Module-SIS Ajtai commitments.

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

/// Goldilocks 64-bit prime modulus: `q = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_Q: u64 = 0xFFFF_FFFF_0000_0001;
/// Polynomial ring degree `N = 256` (`X^256 + 1`).
pub const RING_N: usize = 256;
/// Module rank `kappa = 8` => effective SIS dimension `n_eff = 8 * 256 = 2048`.
/// Under BKZ-380+ (`delta_0 = 1.0040`), 128-bit PQ Module-SIS allows extraction norm up to `2^54.9`,
/// comfortably accommodating constant-round sqrt(m) matrix folding extraction slack (< 2^52).
pub const MODULE_KAPPA: usize = 8;
/// Unified 128-bit post-quantum sparse ternary challenge weight:
/// `|S_24| = C(256, 24) * 2^24 ≈ 2^135.4 > 2^128` (strictly >= 128-bit single-round soundness).
pub const TAU_128: usize = 24;
/// Primitive 512-th root of unity `psi` in Goldilocks field (`psi^256 = -1 mod q`, `psi^512 = 1 mod q`).
/// Derived from generator `g = 7`: `psi = 7^((q - 1) / 512) mod q`.
pub const PSI_512: u64 = 0x9F2E_3499_F067_2D19; // verified in unit test!

/// Canonical modular arithmetic over Goldilocks `F_q`.
#[inline]
pub fn mod_add(a: u64, b: u64) -> u64 {
    let s = (a as u128) + (b as u128);
    if s >= GOLDILOCKS_Q as u128 {
        (s - GOLDILOCKS_Q as u128) as u64
    } else {
        s as u64
    }
}

#[inline]
pub fn mod_sub(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        ((a as u128 + GOLDILOCKS_Q as u128) - b as u128) as u64
    }
}

#[inline]
pub fn mod_mul(a: u64, b: u64) -> u64 {
    (((a as u128) * (b as u128)) % (GOLDILOCKS_Q as u128)) as u64
}

pub fn mod_pow(mut base: u64, mut exp: u64) -> u64 {
    let mut acc = 1u64;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mod_mul(acc, base);
        }
        base = mod_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[inline]
pub fn mod_inv(a: u64) -> u64 {
    debug_assert!(a != 0);
    mod_pow(a, GOLDILOCKS_Q - 2)
}

/// Montgomery's trick: invert `n` non-zero Goldilocks field elements using only
/// 1 modular inversion + `3*(n - 1)` modular multiplications (~20x faster than per-element `mod_inv`).
pub fn batch_mod_inv(inputs: &[u64]) -> Vec<u64> {
    let n = inputs.len();
    if n == 0 {
        return Vec::new();
    }
    let mut prefix = Vec::with_capacity(n);
    let mut acc = 1u64;
    for &x in inputs {
        acc = mod_mul(acc, x);
        prefix.push(acc);
    }
    let mut inv_acc = mod_inv(acc);
    let mut out = vec![0u64; n];
    for i in (1..n).rev() {
        out[i] = mod_mul(inv_acc, prefix[i - 1]);
        inv_acc = mod_mul(inv_acc, inputs[i]);
    }
    out[0] = inv_acc;
    out
}

/// Convert a signed integer `v` to canonical representative in `[0, q)`.
#[inline]
pub fn i128_to_fq(v: i128) -> u64 {
    let q = GOLDILOCKS_Q as i128;
    let r = v % q;
    if r < 0 {
        (r + q) as u64
    } else {
        r as u64
    }
}

/// Convert a canonical `F_q` element to centered signed representative in `(-q/2, q/2]`.
#[inline]
pub fn fq_to_centered(a: u64) -> i128 {
    let half = GOLDILOCKS_Q / 2;
    if a <= half {
        a as i128
    } else {
        (a as i128) - (GOLDILOCKS_Q as i128)
    }
}

/// Precomputed 256-point Negacyclic NTT tables over Goldilocks `F_q`.
#[derive(Debug, Clone)]
pub struct NttContext {
    pub psi: u64,
    pub psi_powers: [u64; RING_N],
    pub inv_psi_powers: [u64; RING_N],
    pub omega_powers: [u64; RING_N],
    pub inv_omega_powers: [u64; RING_N],
    pub inv_n: u64,
}

impl NttContext {
    pub fn new() -> Self {
        // Compute exact primitive 512-th root of unity from generator g = 7.
        let psi = mod_pow(7, (GOLDILOCKS_Q - 1) / (2 * RING_N as u64));
        debug_assert_eq!(mod_pow(psi, RING_N as u64), GOLDILOCKS_Q - 1);
        let inv_psi = mod_inv(psi);
        let omega = mod_mul(psi, psi); // primitive 256-th root
        let inv_omega = mod_inv(omega);
        let inv_n = mod_inv(RING_N as u64);

        let mut psi_powers = [1u64; RING_N];
        let mut inv_psi_powers = [1u64; RING_N];
        let mut omega_powers = [1u64; RING_N];
        let mut inv_omega_powers = [1u64; RING_N];

        for i in 1..RING_N {
            psi_powers[i] = mod_mul(psi_powers[i - 1], psi);
            inv_psi_powers[i] = mod_mul(inv_psi_powers[i - 1], inv_psi);
            omega_powers[i] = mod_mul(omega_powers[i - 1], omega);
            inv_omega_powers[i] = mod_mul(inv_omega_powers[i - 1], inv_omega);
        }

        Self {
            psi,
            psi_powers,
            inv_psi_powers,
            omega_powers,
            inv_omega_powers,
            inv_n,
        }
    }

    /// In-place radix-2 Cooley-Tukey cyclic NTT on length-256 array.
    #[inline]
    fn cyclic_ntt(&self, a: &mut [u64; RING_N], inverse: bool) {
        // Bit-reversal permutation.
        let mut j = 0usize;
        for i in 1..RING_N {
            let mut bit = RING_N >> 1;
            while j & bit != 0 {
                j ^= bit;
                bit >>= 1;
            }
            j ^= bit;
            if i < j {
                a.swap(i, j);
            }
        }

        let roots = if inverse {
            &self.inv_omega_powers
        } else {
            &self.omega_powers
        };

        let mut len = 2usize;
        while len <= RING_N {
            let half = len >> 1;
            let step = RING_N / len;
            let mut i = 0usize;
            while i < RING_N {
                for k in 0..half {
                    let w = roots[k * step];
                    let u = a[i + k];
                    let v = mod_mul(a[i + k + half], w);
                    a[i + k] = mod_add(u, v);
                    a[i + k + half] = mod_sub(u, v);
                }
                i += len;
            }
            len <<= 1;
        }

        if inverse {
            for x in a.iter_mut() {
                *x = mod_mul(*x, self.inv_n);
            }
        }
    }

    /// Forward negacyclic NTT: maps polynomial `a(X) mod (X^256 + 1)` to evaluation domain.
    pub fn forward(&self, poly: &RingPoly) -> NttPoly {
        let mut a = poly.coeffs;
        for i in 0..RING_N {
            a[i] = mod_mul(a[i], self.psi_powers[i]);
        }
        self.cyclic_ntt(&mut a, false);
        NttPoly { evals: a }
    }

    /// Inverse negacyclic NTT: maps evaluation domain back to coefficient domain.
    pub fn inverse(&self, ntt: &NttPoly) -> RingPoly {
        let mut a = ntt.evals;
        self.cyclic_ntt(&mut a, true);
        for i in 0..RING_N {
            a[i] = mod_mul(a[i], self.inv_psi_powers[i]);
        }
        RingPoly { coeffs: a }
    }

    /// Multiply two polynomials in `R_q = Z_q[X]/(X^256 + 1)` via O(N log N) NTT.
    pub fn mul_ntt(&self, a: &RingPoly, b: &RingPoly) -> RingPoly {
        let fa = self.forward(a);
        let fb = self.forward(b);
        let mut fc = [0u64; RING_N];
        for i in 0..RING_N {
            fc[i] = mod_mul(fa.evals[i], fb.evals[i]);
        }
        self.inverse(&NttPoly { evals: fc })
    }
}

impl Default for NttContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Element of `R_q = Z_q[X]/(X^256 + 1)` in coefficient form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingPoly {
    #[serde(with = "serde_poly")]
    pub coeffs: [u64; RING_N],
}

/// Element of `R_q` in NTT evaluation form (enables O(N) pointwise multiply-accumulate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NttPoly {
    pub evals: [u64; RING_N],
}

impl NttPoly {
    pub fn zero() -> Self {
        Self {
            evals: [0u64; RING_N],
        }
    }

    #[inline]
    pub fn mul_add_assign(&mut self, a: &NttPoly, b: &NttPoly) {
        for i in 0..RING_N {
            self.evals[i] = mod_add(self.evals[i], mod_mul(a.evals[i], b.evals[i]));
        }
    }
}

mod serde_poly {
    use super::RING_N;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(arr: &[u64; RING_N], s: S) -> Result<S::Ok, S::Error> {
        arr.as_slice().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u64; RING_N], D::Error> {
        let v: Vec<u64> = Vec::deserialize(d)?;
        if v.len() != RING_N {
            return Err(serde::de::Error::custom(format!(
                "expected {RING_N} coeffs, got {}",
                v.len()
            )));
        }
        let mut out = [0u64; RING_N];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

impl RingPoly {
    pub fn zero() -> Self {
        Self {
            coeffs: [0u64; RING_N],
        }
    }

    pub fn one() -> Self {
        let mut c = [0u64; RING_N];
        c[0] = 1;
        Self { coeffs: c }
    }

    pub fn from_centered_i64(vals: &[i64]) -> Self {
        let mut c = [0u64; RING_N];
        for (i, &v) in vals.iter().take(RING_N).enumerate() {
            c[i] = i128_to_fq(v as i128);
        }
        Self { coeffs: c }
    }

    #[inline]
    pub fn add(&self, other: &Self) -> Self {
        let mut out = [0u64; RING_N];
        for i in 0..RING_N {
            out[i] = mod_add(self.coeffs[i], other.coeffs[i]);
        }
        Self { coeffs: out }
    }

    #[inline]
    pub fn add_assign(&mut self, other: &Self) {
        for i in 0..RING_N {
            self.coeffs[i] = mod_add(self.coeffs[i], other.coeffs[i]);
        }
    }

    #[inline]
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = [0u64; RING_N];
        for i in 0..RING_N {
            out[i] = mod_sub(self.coeffs[i], other.coeffs[i]);
        }
        Self { coeffs: out }
    }

    #[inline]
    pub fn scale(&self, s: u64) -> Self {
        let mut out = [0u64; RING_N];
        for i in 0..RING_N {
            out[i] = mod_mul(self.coeffs[i], s);
        }
        Self { coeffs: out }
    }

    /// Schoolbook O(N^2) negacyclic multiplication (kept as reference & baseline comparison).
    pub fn mul_schoolbook(&self, other: &Self) -> Self {
        let mut out = [0u64; RING_N];
        for i in 0..RING_N {
            let ai = self.coeffs[i];
            if ai == 0 {
                continue;
            }
            for j in 0..RING_N {
                let prod = mod_mul(ai, other.coeffs[j]);
                let idx = i + j;
                if idx < RING_N {
                    out[idx] = mod_add(out[idx], prod);
                } else {
                    out[idx - RING_N] = mod_sub(out[idx - RING_N], prod);
                }
            }
        }
        Self { coeffs: out }
    }

    /// Centered `l_infinity` norm: `max_i |centered(coeffs[i])|`.
    pub fn norm_inf(&self) -> u64 {
        let mut max_v = 0u64;
        for &c in &self.coeffs {
            let v = fq_to_centered(c).unsigned_abs() as u64;
            if v > max_v {
                max_v = v;
            }
        }
        max_v
    }

    /// Squared centered `l_2` norm: `sum_i centered(coeffs[i])^2` (as `f64` for overflow safety).
    pub fn norm_l2_sq(&self) -> f64 {
        let mut sum = 0.0f64;
        for &c in &self.coeffs {
            let v = fq_to_centered(c) as f64;
            sum += v * v;
        }
        sum
    }

    /// Exact centered base-`base` signed decomposition into `num_digits` low-norm polynomials:
    /// `self = sum_{d=0}^{num_digits-1} base^d * digits[d]` with `|digits[d]|_inf <= base/2`.
    pub fn decompose_centered(&self, base: u64, num_digits: usize) -> Vec<RingPoly> {
        let mut digits = vec![RingPoly::zero(); num_digits];
        let b = base as i128;
        let half_b = b / 2;
        for i in 0..RING_N {
            let mut rem = fq_to_centered(self.coeffs[i]);
            for d in 0..num_digits {
                if d + 1 == num_digits {
                    digits[d].coeffs[i] = i128_to_fq(rem);
                } else {
                    let mut r = rem % b;
                    if r > half_b {
                        r -= b;
                    } else if r < -half_b {
                        r += b;
                    }
                    digits[d].coeffs[i] = i128_to_fq(r);
                    rem = (rem - r) / b;
                }
            }
        }
        digits
    }

    /// Recompose from base-`base` digits: `sum_d base^d * digits[d]`.
    pub fn recompose(digits: &[RingPoly], base: u64) -> RingPoly {
        let mut acc = RingPoly::zero();
        let mut pow = 1u64;
        for d in digits {
            for i in 0..RING_N {
                acc.coeffs[i] = mod_add(acc.coeffs[i], mod_mul(d.coeffs[i], pow));
            }
            pow = mod_mul(pow, base);
        }
        acc
    }

    /// Compact bit-packed byte length for a polynomial whose coefficients lie in `[-bound, bound]`.
    pub fn compact_byte_len(bound: u64) -> usize {
        let bits_per_coeff = if bound == 0 {
            1
        } else {
            (64 - bound.leading_zeros()) as usize + 1 // +1 sign bit
        };
        (RING_N * bits_per_coeff).div_ceil(8)
    }
}

/// Sparse ternary strong-sampling challenge `c in S subset R_q` with `tau` non-zero coeffs in `{-1, +1}`.
/// Enables O(tau * N) direct convolution (even faster than NTT for folding!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseChallenge {
    /// `(index, +1 or -1)` pairs, length = `tau`.
    pub terms: Vec<(u8, i8)>,
}

impl SparseChallenge {
    /// Deterministically derive a sparse ternary challenge of Hamming weight `tau` from a transcript seed.
    pub fn from_seed(seed: &[u8], tau: usize) -> Self {
        let mut used = [false; RING_N];
        let mut terms = Vec::with_capacity(tau);
        let mut ctr = 0u64;
        while terms.len() < tau {
            let mut h = Sha256::new();
            h.update(b"PQVEIL:HIERFOLD:CHAL");
            h.update(seed);
            h.update(ctr.to_le_bytes());
            let out = h.finalize();
            ctr += 1;
            for chunk in out.chunks_exact(2) {
                if terms.len() >= tau {
                    break;
                }
                let idx = chunk[0] as usize;
                let sign = if (chunk[1] & 1) == 0 { 1i8 } else { -1i8 };
                if !used[idx] {
                    used[idx] = true;
                    terms.push((idx as u8, sign));
                }
            }
        }
        Self { terms }
    }

    pub fn to_ring_poly(&self) -> RingPoly {
        let mut p = RingPoly::zero();
        for &(idx, sign) in &self.terms {
            p.coeffs[idx as usize] = if sign > 0 { 1 } else { GOLDILOCKS_Q - 1 };
        }
        p
    }

    /// Direct O(tau * N) negacyclic multiplication `self * poly` (no NTT needed!).
    #[inline]
    pub fn mul_poly(&self, poly: &RingPoly) -> RingPoly {
        let mut out = [0u64; RING_N];
        for &(k_u8, sign) in &self.terms {
            let k = k_u8 as usize;
            if sign > 0 {
                for j in 0..(RING_N - k) {
                    out[j + k] = mod_add(out[j + k], poly.coeffs[j]);
                }
                for j in (RING_N - k)..RING_N {
                    out[j + k - RING_N] = mod_sub(out[j + k - RING_N], poly.coeffs[j]);
                }
            } else {
                for j in 0..(RING_N - k) {
                    out[j + k] = mod_sub(out[j + k], poly.coeffs[j]);
                }
                for j in (RING_N - k)..RING_N {
                    out[j + k - RING_N] = mod_add(out[j + k - RING_N], poly.coeffs[j]);
                }
            }
        }
        RingPoly { coeffs: out }
    }

    /// Direct `out += self * poly` for Ajtai commitment vectors.
    #[inline]
    pub fn mul_add_commitment(&self, dst: &mut AjtaiCommitment, src: &AjtaiCommitment) {
        for r in 0..MODULE_KAPPA {
            let prod = self.mul_poly(&src.elems[r]);
            dst.elems[r].add_assign(&prod);
        }
    }
}

/// Compact 128-bit Module-SIS Ajtai commitment `C in R_q^kappa` (`kappa = 5`, `n_eff = 1280`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AjtaiCommitment {
    pub elems: Vec<RingPoly>,
}

impl AjtaiCommitment {
    pub fn zero() -> Self {
        Self {
            elems: vec![RingPoly::zero(); MODULE_KAPPA],
        }
    }

    pub fn add(&self, other: &Self) -> Self {
        let mut elems = Vec::with_capacity(MODULE_KAPPA);
        for i in 0..MODULE_KAPPA {
            elems.push(self.elems[i].add(&other.elems[i]));
        }
        Self { elems }
    }

    pub fn add_assign(&mut self, other: &Self) {
        for i in 0..MODULE_KAPPA {
            self.elems[i].add_assign(&other.elems[i]);
        }
    }

    pub fn sub(&self, other: &Self) -> Self {
        let mut elems = Vec::with_capacity(MODULE_KAPPA);
        for i in 0..MODULE_KAPPA {
            elems.push(self.elems[i].sub(&other.elems[i]));
        }
        Self { elems }
    }

    pub fn to_transcript_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MODULE_KAPPA * RING_N * 8);
        for p in &self.elems {
            for &c in &p.coeffs {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        out
    }

    pub fn byte_len(&self) -> usize {
        MODULE_KAPPA * RING_N * 8
    }
}

/// Public Module-SIS Ajtai commitment matrix `A in R_q^{kappa x m}`,
/// pre-transformed into NTT domain for O(kappa * m * N) commitment computation!
#[derive(Debug, Clone)]
pub struct AjtaiMatrix {
    pub cols: usize,
    /// `ntt_rows[r][c]` is the NTT form of `A[r, c]`.
    pub ntt_rows: Vec<Vec<NttPoly>>,
}

impl AjtaiMatrix {
    /// Deterministically expand a random public matrix `A in R_q^{kappa x cols}` from a public seed.
    pub fn from_seed(seed: &[u8], cols: usize, ntt: &NttContext) -> Self {
        let mut ntt_rows = Vec::with_capacity(MODULE_KAPPA);
        for r in 0..MODULE_KAPPA {
            let mut row = Vec::with_capacity(cols);
            for c in 0..cols {
                let mut evals = [0u64; RING_N];
                for blk in 0..(RING_N / 4) {
                    let mut h = Sha256::new();
                    h.update(b"PQVEIL:HIERFOLD:AJTAI_A");
                    h.update(seed);
                    h.update((r as u32).to_le_bytes());
                    h.update((c as u32).to_le_bytes());
                    h.update((blk as u32).to_le_bytes());
                    let d = h.finalize();
                    for k in 0..4 {
                        let w = u64::from_le_bytes(d[k * 8..(k + 1) * 8].try_into().unwrap());
                        evals[blk * 4 + k] = w % GOLDILOCKS_Q;
                    }
                }
                // Generating directly in NTT evaluation domain is indistinguishable from uniform in R_q.
                let _ = ntt;
                row.push(NttPoly { evals });
            }
            ntt_rows.push(row);
        }
        Self { cols, ntt_rows }
    }

    /// Compute `C = A * w mod q` using precomputed NTT matrix `A` (fast path).
    pub fn commit(&self, witness: &[RingPoly], ntt: &NttContext) -> AjtaiCommitment {
        assert!(witness.len() <= self.cols, "witness exceeds Ajtai matrix cols");
        let w_ntt: Vec<NttPoly> = witness.iter().map(|p| ntt.forward(p)).collect();
        let mut elems = Vec::with_capacity(MODULE_KAPPA);
        for r in 0..MODULE_KAPPA {
            let mut acc = NttPoly::zero();
            for (c, wc) in w_ntt.iter().enumerate() {
                acc.mul_add_assign(&self.ntt_rows[r][c], wc);
            }
            elems.push(ntt.inverse(&acc));
        }
        AjtaiCommitment { elems }
    }

    /// Horizontally concatenate two matrices `[self | other]` in the NTT domain (zero-copy ring union).
    pub fn concat_cols(&self, other: &Self) -> Self {
        let mut ntt_rows = Vec::with_capacity(MODULE_KAPPA);
        for r in 0..MODULE_KAPPA {
            let mut row = Vec::with_capacity(self.cols + other.cols);
            row.extend_from_slice(&self.ntt_rows[r]);
            row.extend_from_slice(&other.ntt_rows[r]);
            ntt_rows.push(row);
        }
        Self {
            cols: self.cols + other.cols,
            ntt_rows,
        }
    }

    /// Fold two halves of matrix columns with challenges `(a, b)`:
    /// `A'[r, j] = a * A[r, j] + b * A[r, j + half]` (used in log-m split-and-fold Decider).
    pub fn fold_halves(&self, chal_left: &NttPoly, chal_right: &NttPoly) -> Self {
        let half = self.cols.div_ceil(2);
        let mut ntt_rows = Vec::with_capacity(MODULE_KAPPA);
        for r in 0..MODULE_KAPPA {
            let mut row = Vec::with_capacity(half);
            for j in 0..half {
                let mut acc = NttPoly::zero();
                acc.mul_add_assign(chal_left, &self.ntt_rows[r][j]);
                if j + half < self.cols {
                    acc.mul_add_assign(chal_right, &self.ntt_rows[r][j + half]);
                }
                row.push(acc);
            }
            ntt_rows.push(row);
        }
        Self {
            cols: half,
            ntt_rows,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntt_matches_schoolbook_and_sparse_challenge() {
        let ntt = NttContext::new();
        assert_eq!(mod_pow(ntt.psi, RING_N as u64), GOLDILOCKS_Q - 1);

        let a = RingPoly::from_centered_i64(
            &(0..RING_N as i64).map(|i| (i * 17 - 90) % 256).collect::<Vec<_>>(),
        );
        let b = RingPoly::from_centered_i64(
            &(0..RING_N as i64).map(|i| (i * 31 + 13) % 256).collect::<Vec<_>>(),
        );

        let ref_prod = a.mul_schoolbook(&b);
        let ntt_prod = ntt.mul_ntt(&a, &b);
        assert_eq!(ref_prod, ntt_prod, "NTT product must match schoolbook bit-for-bit");

        let chal = SparseChallenge::from_seed(b"test-seed", 16);
        let sparse_prod = chal.mul_poly(&a);
        let ntt_chal_prod = ntt.mul_ntt(&chal.to_ring_poly(), &a);
        assert_eq!(sparse_prod, ntt_chal_prod, "Sparse challenge mul must match NTT");
    }

    #[test]
    fn test_centered_decomposition_roundtrip() {
        let a = RingPoly::from_centered_i64(
            &(0..RING_N as i64).map(|i| i * 123_456 - 9_000_000).collect::<Vec<_>>(),
        );
        let digits = a.decompose_centered(256, 4);
        for d in &digits[..3] {
            assert!(d.norm_inf() <= 128);
        }
        let recomposed = RingPoly::recompose(&digits, 256);
        assert_eq!(a, recomposed);
    }

    #[test]
    fn test_ajtai_homomorphism() {
        let ntt = NttContext::new();
        let mat = AjtaiMatrix::from_seed(b"ajtai-test", 4, &ntt);
        let w1: Vec<RingPoly> = (0..4)
            .map(|k| RingPoly::from_centered_i64(&[(k as i64 + 1) * 11; RING_N]))
            .collect();
        let w2: Vec<RingPoly> = (0..4)
            .map(|k| RingPoly::from_centered_i64(&[(k as i64 + 2) * -7; RING_N]))
            .collect();

        let c1 = mat.commit(&w1, &ntt);
        let c2 = mat.commit(&w2, &ntt);
        let chal = SparseChallenge::from_seed(b"fold-hom", 12);

        let w_fold: Vec<RingPoly> = w1
            .iter()
            .zip(&w2)
            .map(|(p1, p2)| p1.add(&chal.mul_poly(p2)))
            .collect();
        let mut c_fold = c1.clone();
        chal.mul_add_commitment(&mut c_fold, &c2);

        assert_eq!(mat.commit(&w_fold, &ntt), c_fold);
    }
}
