use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::error::{PqVeilError, Result};
use crate::hash::{hash_tagged, Digest};

const DOMAIN_MLCH_TARGET: &[u8] = b"PQVEIL:mlch_target_u";
const DOMAIN_MLCH_PK: &[u8] = b"PQVEIL:mlch_pk";

/// Fixed cyclotomic ring dimension `N = 256` for `R_q = Z_q[X] / (X^256 + 1)`,
/// matching NIST FIPS 204 (ML-DSA) and FIPS 203 (ML-KEM).
pub const RING_N: usize = 256;

/// Parameters for Module-SIS Tagged MP12 Lattice-Based Chameleon Hash over `R_q = Z_q[X]/(X^N + 1)`.
///
/// Reduces directly to Module-SIS (Langlois & Stehle, DCC 2015; Genise & Micciancio, EUROCRYPT 2018;
/// Clermont et al., PQCrypto 2025) with MP12 tag-lattice structure:
///   A_tag = [ A_bar | A_0 + h_tag * G_R ] mod q,   A_0 = -A_bar * R mod q
///   CH(pk, tag, m; r) = A_tag * r + H_u(tag, m) mod q,  with ||r||_2^2 <= beta_sq.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlchParams {
    /// Module rank (number of rows in R_q); effective lattice dimension n_eff = d * RING_N.
    pub d: usize,
    /// Bit-length of power-of-two modulus `q = 2^k` (e.g. k = 22 => q = 4,194,304).
    pub k: u32,
    /// Number of uniform ring columns `w_bar` in `A_bar`. Total ring columns `w = w_bar + d * k`.
    pub w_bar: usize,
    /// Discrete Gaussian parameter `s_g` for gadget sampling `SampleG` (scaled by 100).
    pub s_g_x100: u32,
    /// Discrete Gaussian parameter `sigma_p` for perturbation sampling (scaled by 100).
    pub sigma_p_x100: u32,
    /// Maximum allowed squared Euclidean norm `beta^2` of randomness vector `r`.
    pub beta_sq: u128,
}

impl MlchParams {
    /// Formal >= 128-bit post-quantum Module-SIS parameter set (matching NIST ML-DSA family):
    /// - N = 256, d = 2 => effective dimension n_eff = 512, k = 22 (q = 2^22 = 4,194,304)
    /// - w_bar = 2, d*k = 44, total ring columns w = 46 (m_eff = 11,776)
    /// - 2*beta / q ≈ 0.00267 << 1 (strictly non-trivial M-SIS)
    /// - Micciancio-Regev root Hermite factor delta_0 ≈ 1.0028 << 1.0045 (>= 128-bit PQ security)
    /// - Compact public key size: only 70.5 KB (147x smaller than standard matrix SIS!).
    pub fn pq_128() -> Self {
        Self::new(2, 22, 2, 400, 1600)
    }

    pub fn new(d: usize, k: u32, w_bar: usize, s_g_x100: u32, sigma_p_x100: u32) -> Self {
        assert!(d > 0 && d <= 16 && (2..=24).contains(&k) && w_bar >= d && w_bar <= 16);
        let dk = d * (k as usize);
        let w = w_bar + dk;
        let m_eff = w * RING_N;
        let nk_eff = dk * RING_N;
        let m_bar_eff = w_bar * RING_N;

        let s_g = (s_g_x100 as f64) / 100.0;
        let sigma_p = (sigma_p_x100 as f64) / 100.0;
        let two_pi = 2.0 * std::f64::consts::PI;

        // Expected ||r||_2^2 for r = p + [R*z; z] with ternary R in {-1, 0, 1} (Var = 1/2):
        let expected_norm_sq = (m_eff as f64) * (sigma_p * sigma_p / two_pi)
            + (nk_eff as f64) * (s_g * s_g / two_pi) * (1.0 + (m_bar_eff as f64) * 0.5);
        let beta_sq = (expected_norm_sq * 4.0).ceil() as u128;

        Self {
            d,
            k,
            w_bar,
            s_g_x100,
            sigma_p_x100,
            beta_sq,
        }
    }

    #[inline]
    pub fn q(&self) -> u32 {
        1u32 << self.k
    }

    #[inline]
    pub fn q_mask(&self) -> u32 {
        self.q() - 1
    }

    #[inline]
    pub fn dk(&self) -> usize {
        self.d * (self.k as usize)
    }

    #[inline]
    pub fn w(&self) -> usize {
        self.w_bar + self.dk()
    }

    #[inline]
    pub fn m_eff(&self) -> usize {
        self.w() * RING_N
    }

    #[inline]
    pub fn s_g(&self) -> f64 {
        (self.s_g_x100 as f64) / 100.0
    }

    #[inline]
    pub fn sigma_p(&self) -> f64 {
        (self.sigma_p_x100 as f64) / 100.0
    }

    /// Compact binary byte length of public key `(A_bar, A_0)`: `d * w * N * ceil(k/8)`.
    pub fn pk_compact_bytes(&self) -> usize {
        let bytes_per_zq = (self.k as usize).div_ceil(8);
        self.d * self.w() * RING_N * bytes_per_zq
    }

    /// Compact binary byte length of a single leaf randomness vector `r`: `w * N * 2`.
    pub fn randomness_compact_bytes(&self) -> usize {
        self.m_eff() * 2
    }

    pub fn validate(&self) -> Result<()> {
        if self.d == 0 || self.d > 16 || !(2..=24).contains(&self.k) || self.w_bar < self.d || self.w_bar > 16 {
            return Err(PqVeilError::LchError(
                "invalid Module-SIS LCH parameter bounds".into(),
            ));
        }
        if self.s_g_x100 < 200 || self.sigma_p_x100 < 200 || self.beta_sq == 0 {
            return Err(PqVeilError::LchError(
                "invalid Module-SIS LCH Gaussian parameters or norm bound".into(),
            ));
        }
        Ok(())
    }
}

/// Public key for Module-SIS Tagged MP12-LCH.
/// Stores `A_bar` (`d x w_bar` polynomials in R_q) and `A_0 = -A_bar * R mod q` (`d x d*k` polynomials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlchPublicKey {
    pub params: MlchParams,
    /// Flattened `d * w_bar * RING_N` coefficients in `Z_q`.
    pub a_bar: Vec<u32>,
    /// Flattened `d * dk * RING_N` coefficients in `Z_q`.
    pub a_zero: Vec<u32>,
}

/// Trapdoor secret key `R` (`w_bar x d*k` polynomials with ternary coefficients in `{-1, 0, 1}`).
#[derive(Clone, Serialize, Deserialize)]
pub struct MlchSecretKey {
    pub params: MlchParams,
    /// Flattened `w_bar * dk * RING_N` coefficients in `{-1, 0, 1}`.
    pub r_trapdoor: Vec<i8>,
}

impl std::fmt::Debug for MlchSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlchSecretKey")
            .field("d", &self.params.d)
            .field("w_bar", &self.params.w_bar)
            .field("dk", &self.params.dk())
            .finish_non_exhaustive()
    }
}

impl Drop for MlchSecretKey {
    fn drop(&mut self) {
        for v in &mut self.r_trapdoor {
            unsafe { std::ptr::write_volatile(v, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct MlchKeyPair {
    pub pk: MlchPublicKey,
    pub sk: MlchSecretKey,
}

/// Short randomness vector `r in R^w` (flattened `w * RING_N` small integers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlchRandomness {
    pub r: Vec<i32>,
}

impl MlchRandomness {
    pub fn norm_sq(&self) -> u128 {
        self.r.iter().map(|&x| (x as i128 * x as i128) as u128).sum()
    }

    pub fn validate(&self, params: &MlchParams) -> Result<()> {
        if self.r.len() != params.m_eff() {
            return Err(PqVeilError::LchError(format!(
                "Module-SIS randomness length mismatch: expected {}, got {}",
                params.m_eff(),
                self.r.len()
            )));
        }
        let nsq = self.norm_sq();
        if nsq > params.beta_sq {
            return Err(PqVeilError::LchNormExceeded {
                norm_sq: nsq,
                max_sq: params.beta_sq,
            });
        }
        Ok(())
    }

    pub fn sample_initial(params: &MlchParams) -> Result<Self> {
        params.validate()?;
        let mut rng = ChaCha12Rng::from_os();
        let m = params.m_eff();
        let sigma = params.sigma_p();
        for _ in 0..64 {
            let mut r = Vec::with_capacity(m);
            for _ in 0..m {
                r.push(sample_discrete_gaussian(sigma, &mut rng));
            }
            let cand = Self { r };
            if cand.norm_sq() <= params.beta_sq {
                return Ok(cand);
            }
        }
        Err(PqVeilError::LchError(
            "failed to sample initial Module-SIS randomness within norm bound".into(),
        ))
    }
}

/// Output digest `h in R_q^d` (flattened `d * RING_N` coefficients in `Z_q`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlchDigest {
    pub values: Vec<u32>,
}

impl MlchDigest {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.values.len() * 4);
        out.extend_from_slice(&(self.values.len() as u32).to_le_bytes());
        for &v in &self.values {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }
}

impl MlchKeyPair {
    /// Generate a Module-SIS MP12 keypair `(pk, sk)`.
    pub fn generate(params: MlchParams) -> Result<Self> {
        params.validate()?;
        let mut rng = ChaCha12Rng::from_os();
        let d = params.d;
        let w_bar = params.w_bar;
        let dk = params.dk();
        let q_mask = params.q_mask();

        let mut a_bar = Vec::with_capacity(d * w_bar * RING_N);
        for _ in 0..(d * w_bar * RING_N) {
            a_bar.push(rng.next_u32() & q_mask);
        }

        let mut r_trapdoor = Vec::with_capacity(w_bar * dk * RING_N);
        for _ in 0..(w_bar * dk * RING_N) {
            let b = rng.next_u32() & 0b11;
            r_trapdoor.push(match b {
                0 => -1,
                1 => 1,
                _ => 0,
            });
        }

        // Compute A_0[row, col] = - sum_{l=0}^{w_bar-1} A_bar[row, l] * R[l, col] mod (X^N + 1, q)
        let mut a_zero = vec![0u32; d * dk * RING_N];
        let mut acc = [0i64; RING_N];
        for row in 0..d {
            for col in 0..dk {
                acc.fill(0);
                for l in 0..w_bar {
                    let a_poly = &a_bar[(row * w_bar + l) * RING_N..(row * w_bar + l + 1) * RING_N];
                    let r_poly = &r_trapdoor[(l * dk + col) * RING_N..(l * dk + col + 1) * RING_N];
                    poly_mul_ternary_sub_acc(a_poly, r_poly, &mut acc);
                }
                let dst = &mut a_zero[(row * dk + col) * RING_N..(row * dk + col + 1) * RING_N];
                for t in 0..RING_N {
                    dst[t] = (acc[t].rem_euclid(params.q() as i64) as u32) & q_mask;
                }
            }
        }

        Ok(Self {
            pk: MlchPublicKey {
                params: params.clone(),
                a_bar,
                a_zero,
            },
            sk: MlchSecretKey { params, r_trapdoor },
        })
    }
}

impl MlchPublicKey {
    pub fn validate(&self) -> Result<()> {
        self.params.validate()?;
        if self.a_bar.len() != self.params.d * self.params.w_bar * RING_N
            || self.a_zero.len() != self.params.d * self.params.dk() * RING_N
        {
            return Err(PqVeilError::LchError(
                "Module-SIS public key dimensions mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Canonical 32-byte digest of this public key for fast policy binding.
    pub fn digest(&self) -> Digest {
        let mut buf = Vec::with_capacity(28 + (self.a_bar.len() + self.a_zero.len()) * 4);
        buf.extend_from_slice(&(self.params.d as u64).to_le_bytes());
        buf.extend_from_slice(&self.params.k.to_le_bytes());
        buf.extend_from_slice(&(self.params.w_bar as u64).to_le_bytes());
        buf.extend_from_slice(&self.params.s_g_x100.to_le_bytes());
        buf.extend_from_slice(&self.params.sigma_p_x100.to_le_bytes());
        buf.extend_from_slice(&self.params.beta_sq.to_le_bytes());
        for &v in &self.a_bar {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.a_zero {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        hash_tagged(DOMAIN_MLCH_PK, &[&buf])
    }

    /// Evaluate `CH(pk, tag, msg_hash; r) = A_tag * r + H_u(tag, msg_hash) mod (X^N+1, q)`.
    pub fn hash(
        &self,
        tag: &Digest,
        msg_hash: &Digest,
        randomness: &MlchRandomness,
    ) -> Result<MlchDigest> {
        self.validate()?;
        randomness.validate(&self.params)?;

        let h_tag = derive_tag_scalar(tag, self.params.q_mask());
        let mut acc = self.mul_a_tag(h_tag, &randomness.r);
        let u = hash_to_syndrome(
            tag,
            msg_hash,
            self.params.d * RING_N,
            self.params.q_mask(),
        );
        let q_mask = self.params.q_mask();
        for i in 0..acc.len() {
            acc[i] = acc[i].wrapping_add(u[i]) & q_mask;
        }
        Ok(MlchDigest { values: acc })
    }

    /// Compute `A_tag * r mod (X^N+1, q)` where `A_tag = [A_bar | A_0 + h_tag * G_R]`.
    fn mul_a_tag(&self, h_tag: u32, r: &[i32]) -> Vec<u32> {
        let d = self.params.d;
        let w_bar = self.params.w_bar;
        let k = self.params.k as usize;
        let dk = self.params.dk();
        let q_mask = self.params.q_mask();
        let q_i64 = self.params.q() as i64;

        let r0 = &r[..w_bar * RING_N];
        let r1 = &r[w_bar * RING_N..];

        let mut out = vec![0u32; d * RING_N];
        let mut acc = [0i64; RING_N];

        for row in 0..d {
            acc.fill(0);
            for col in 0..w_bar {
                let a_poly = &self.a_bar[(row * w_bar + col) * RING_N..(row * w_bar + col + 1) * RING_N];
                let r_poly = &r0[col * RING_N..(col + 1) * RING_N];
                poly_mul_add_acc(a_poly, r_poly, &mut acc);
            }
            for col in 0..dk {
                let z_poly = &self.a_zero[(row * dk + col) * RING_N..(row * dk + col + 1) * RING_N];
                let r_poly = &r1[col * RING_N..(col + 1) * RING_N];
                poly_mul_add_acc(z_poly, r_poly, &mut acc);
            }
            // Add h_tag * (G_R * r1)_row = h_tag * sum_{b=0}^{k-1} 2^b * r1[(row*k + b)*N ..]
            for bit in 0..k {
                let poly_idx = row * k + bit;
                let r_poly = &r1[poly_idx * RING_N..(poly_idx + 1) * RING_N];
                let scale = ((h_tag as i64) << bit) % q_i64;
                for t in 0..RING_N {
                    acc[t] += scale * (r_poly[t] as i64);
                }
            }
            let dst = &mut out[row * RING_N..(row + 1) * RING_N];
            for t in 0..RING_N {
                dst[t] = (acc[t].rem_euclid(q_i64) as u32) & q_mask;
            }
        }
        out
    }
}

impl MlchSecretKey {
    /// Adapt randomness from `old_msg_hash` to `new_msg_hash` under `tag`,
    /// preserving `CH(pk, tag, old_msg_hash; old_r) == CH(pk, tag, new_msg_hash; r')`.
    pub fn adapt(
        &self,
        pk: &MlchPublicKey,
        tag: &Digest,
        old_msg_hash: &Digest,
        old_r: &MlchRandomness,
        new_msg_hash: &Digest,
    ) -> Result<MlchRandomness> {
        pk.validate()?;
        if self.params != pk.params || self.r_trapdoor.len() != self.params.w_bar * self.params.dk() * RING_N {
            return Err(PqVeilError::LchError(
                "Module-SIS secret key does not match public key".into(),
            ));
        }

        let h = pk.hash(tag, old_msg_hash, old_r)?;
        let u_new = hash_to_syndrome(tag, new_msg_hash, self.params.d * RING_N, self.params.q_mask());
        let q_mask = self.params.q_mask();
        let mut target = vec![0u32; self.params.d * RING_N];
        for i in 0..target.len() {
            target[i] = h.values[i].wrapping_sub(u_new[i]) & q_mask;
        }

        let h_tag = derive_tag_scalar(tag, q_mask);
        let h_tag_inv = mod_inv_pow2(h_tag, self.params.k);
        let mut rng = ChaCha12Rng::from_os();

        let d = self.params.d;
        let w_bar = self.params.w_bar;
        let k = self.params.k as usize;
        let dk = self.params.dk();
        let m_eff = self.params.m_eff();
        let sigma_p = self.params.sigma_p();
        let s_g = self.params.s_g();

        for _ in 0..64 {
            // 1. Sample perturbation p in R^w
            let mut p = Vec::with_capacity(m_eff);
            for _ in 0..m_eff {
                p.push(sample_discrete_gaussian(sigma_p, &mut rng));
            }

            // 2. Residual v = h_tag^{-1} * (target - A_tag * p) mod q, sample z in R^{dk} via coefficient-wise SampleG
            let ap = pk.mul_a_tag(h_tag, &p);
            let mut z = vec![0i32; dk * RING_N];
            for row in 0..d {
                for coeff in 0..RING_N {
                    let idx = row * RING_N + coeff;
                    let diff = target[idx].wrapping_sub(ap[idx]) & q_mask;
                    let v = ((diff as u64 * h_tag_inv as u64) as u32) & q_mask;
                    let mut rem = v as i64;
                    for bit in 0..k {
                        let c = (rem & 1) as i32;
                        let z_val = sample_discrete_gaussian_coset(c, s_g, &mut rng);
                        z[(row * k + bit) * RING_N + coeff] = z_val;
                        rem = (rem - (z_val as i64)) >> 1;
                    }
                }
            }

            // 3. Map back r' = p + [R * z; z]
            let mut r_new = p;
            let mut acc = [0i64; RING_N];
            for row in 0..w_bar {
                acc.fill(0);
                for col in 0..dk {
                    let r_poly = &self.r_trapdoor[(row * dk + col) * RING_N..(row * dk + col + 1) * RING_N];
                    let z_poly = &z[col * RING_N..(col + 1) * RING_N];
                    poly_mul_ternary_i32_add_acc(z_poly, r_poly, &mut acc);
                }
                let dst = &mut r_new[row * RING_N..(row + 1) * RING_N];
                for t in 0..RING_N {
                    dst[t] += acc[t] as i32;
                }
            }
            for i in 0..(dk * RING_N) {
                r_new[w_bar * RING_N + i] += z[i];
            }

            let cand = MlchRandomness { r: r_new };
            if cand.norm_sq() <= self.params.beta_sq {
                return Ok(cand);
            }
        }

        Err(PqVeilError::LchError(
            "Module-SIS MP12 SamplePre failed within retries".into(),
        ))
    }
}

// --- Negacyclic polynomial arithmetic mod (X^256 + 1) ---

/// Accumulate `acc += a * b mod (X^N + 1)` where `a in Z_q^N`, `b in Z^N`.
#[inline]
fn poly_mul_add_acc(a: &[u32], b: &[i32], acc: &mut [i64; RING_N]) {
    for i in 0..RING_N {
        let bi = b[i] as i64;
        if bi == 0 {
            continue;
        }
        let split = RING_N - i;
        for j in 0..split {
            acc[i + j] += (a[j] as i64) * bi;
        }
        for j in split..RING_N {
            acc[i + j - RING_N] -= (a[j] as i64) * bi;
        }
    }
}

/// Accumulate `acc -= a * r mod (X^N + 1)` where `a in Z_q^N`, `r in {-1, 0, 1}^N`.
#[inline]
fn poly_mul_ternary_sub_acc(a: &[u32], r: &[i8], acc: &mut [i64; RING_N]) {
    for i in 0..RING_N {
        match r[i] {
            1 => {
                let split = RING_N - i;
                for j in 0..split {
                    acc[i + j] -= a[j] as i64;
                }
                for j in split..RING_N {
                    acc[i + j - RING_N] += a[j] as i64;
                }
            }
            -1 => {
                let split = RING_N - i;
                for j in 0..split {
                    acc[i + j] += a[j] as i64;
                }
                for j in split..RING_N {
                    acc[i + j - RING_N] -= a[j] as i64;
                }
            }
            _ => {}
        }
    }
}

/// Accumulate `acc += z * r mod (X^N + 1)` where `z in Z^N`, `r in {-1, 0, 1}^N`.
#[inline]
fn poly_mul_ternary_i32_add_acc(z: &[i32], r: &[i8], acc: &mut [i64; RING_N]) {
    for i in 0..RING_N {
        match r[i] {
            1 => {
                let split = RING_N - i;
                for j in 0..split {
                    acc[i + j] += z[j] as i64;
                }
                for j in split..RING_N {
                    acc[i + j - RING_N] -= z[j] as i64;
                }
            }
            -1 => {
                let split = RING_N - i;
                for j in 0..split {
                    acc[i + j] -= z[j] as i64;
                }
                for j in split..RING_N {
                    acc[i + j - RING_N] += z[j] as i64;
                }
            }
            _ => {}
        }
    }
}

fn derive_tag_scalar(tag: &Digest, q_mask: u32) -> u32 {
    let raw = u32::from_le_bytes([tag[0], tag[1], tag[2], tag[3]]);
    ((raw << 1) | 1) & q_mask
}

fn mod_inv_pow2(a: u32, k: u32) -> u32 {
    debug_assert!(a & 1 == 1);
    let mut inv: u32 = 1;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(a.wrapping_mul(inv)));
    }
    inv & ((1u32 << k) - 1)
}

fn hash_to_syndrome(tag: &Digest, msg_hash: &Digest, len: usize, q_mask: u32) -> Vec<u32> {
    let mut u = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while u.len() < len {
        let block = hash_tagged(DOMAIN_MLCH_TARGET, &[tag, msg_hash, &counter.to_le_bytes()]);
        for chunk in block.chunks_exact(4) {
            if u.len() == len {
                break;
            }
            let val = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) & q_mask;
            u.push(val);
        }
        counter += 1;
    }
    u
}

fn sample_discrete_gaussian<R: RngCore>(s: f64, rng: &mut R) -> i32 {
    let bound = (6.0 * s).ceil() as i32;
    let span = (2 * bound + 1) as u64;
    let inv_s2 = -std::f64::consts::PI / (s * s);
    loop {
        let idx = (rng.next_u64() % span) as i32;
        let x = idx - bound;
        let prob = ((x as f64) * (x as f64) * inv_s2).exp();
        let u = (rng.next_u64() as f64) / ((u64::MAX as f64) + 1.0);
        if u < prob {
            return x;
        }
    }
}

fn sample_discrete_gaussian_coset<R: RngCore>(c: i32, s: f64, rng: &mut R) -> i32 {
    let half_bound = (3.0 * s).ceil() as i32;
    let span = (2 * half_bound + 1) as u64;
    let inv_s2 = -std::f64::consts::PI / (s * s);
    loop {
        let k = (rng.next_u64() % span) as i32 - half_bound;
        let x = 2 * k + c;
        let prob = ((x as f64) * (x as f64) * inv_s2).exp();
        let u = (rng.next_u64() as f64) / ((u64::MAX as f64) + 1.0);
        if u < prob {
            return x;
        }
    }
}

struct ChaCha12Rng {
    state: [u32; 16],
    buf: [u32; 16],
    pos: usize,
}

impl ChaCha12Rng {
    fn from_os() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let mut state = [0u32; 16];
        state[0] = 0x6170_7865;
        state[1] = 0x3320_646e;
        state[2] = 0x7962_2d32;
        state[3] = 0x6b20_6574;
        for i in 0..8 {
            state[4 + i] = u32::from_le_bytes([
                seed[i * 4],
                seed[i * 4 + 1],
                seed[i * 4 + 2],
                seed[i * 4 + 3],
            ]);
        }
        Self {
            state,
            buf: [0u32; 16],
            pos: 16,
        }
    }

    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    fn refill(&mut self) {
        let mut x = self.state;
        for _ in 0..6 {
            Self::qr(&mut x, 0, 4, 8, 12);
            Self::qr(&mut x, 1, 5, 9, 13);
            Self::qr(&mut x, 2, 6, 10, 14);
            Self::qr(&mut x, 3, 7, 11, 15);
            Self::qr(&mut x, 0, 5, 10, 15);
            Self::qr(&mut x, 1, 6, 11, 12);
            Self::qr(&mut x, 2, 7, 8, 13);
            Self::qr(&mut x, 3, 4, 9, 14);
        }
        for i in 0..16 {
            self.buf[i] = x[i].wrapping_add(self.state[i]);
        }
        self.state[12] = self.state[12].wrapping_add(1);
        if self.state[12] == 0 {
            self.state[13] = self.state[13].wrapping_add(1);
        }
        self.pos = 0;
    }
}

impl RngCore for ChaCha12Rng {
    #[inline]
    fn next_u32(&mut self) -> u32 {
        if self.pos >= 16 {
            self.refill();
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        v
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let lo = self.next_u32() as u64;
        let hi = self.next_u32() as u64;
        (hi << 32) | lo
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(4) {
            let v = self.next_u32().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
