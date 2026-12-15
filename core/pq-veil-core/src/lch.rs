use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::error::{PqVeilError, Result};
use crate::hash::{hash_tagged, Digest};

const DOMAIN_LCH_TARGET: &[u8] = b"PQVEIL:lch_target_u";

/// Parameters for Tagged MP12 Lattice-Based Chameleon Hash over `Z_q` with `q = 2^k`.
///
/// Follows the Micciancio-Peikert (EUROCRYPT 2012, Section 5) tag-lattice trapdoor construction
/// combined with contextual tag binding (Li & Liu, PKC 2024; Clermont et al., PQCrypto 2025):
///   A_tag = [ A_bar | h_tag * G - A_bar * R ] mod q
///   CH(pk, tag, m; r) = A_tag * r + H_u(tag, m) mod q,  with ||r||_2^2 <= beta_sq.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LchParams {
    /// Lattice dimension `n`.
    pub n: usize,
    /// Bit-length of power-of-two modulus `q = 2^k` (e.g. k = 14 => q = 16384, k = 16 => q = 65536).
    pub k: u32,
    /// Number of uniform columns `m_bar` in `A_bar`. Total columns `m = m_bar + n * k`.
    pub m_bar: usize,
    /// Discrete Gaussian parameter `s_g` for gadget sampling `SampleG` (scaled by 100 as integer).
    pub s_g_x100: u32,
    /// Discrete Gaussian parameter `sigma_p` for perturbation sampling (scaled by 100 as integer).
    pub sigma_p_x100: u32,
    /// Maximum allowed squared Euclidean norm `beta^2` of randomness `r`.
    pub beta_sq: u128,
}

impl LchParams {
    /// Fast parameter set strictly for unit tests and interactive local Web demos
    /// (NOT for 128-bit security claims). n = 32, q = 2^14 = 16384, m_bar = 64, m = 512.
    pub fn fast_test() -> Self {
        Self::new(32, 14, 64, 400, 1200)
    }

    /// Medium scaling parameter set (parameter sweep only; not 128-bit PQ).
    /// n = 64, q = 2^16 = 65536, m_bar = 128, m = 1152.
    pub fn standard() -> Self {
        Self::new(64, 16, 128, 400, 1600)
    }

    /// High-dimension scaling parameter set (parameter sweep only).
    /// n = 128, q = 2^16 = 65536, m_bar = 256, m = 2304.
    pub fn high_security() -> Self {
        Self::new(128, 16, 256, 400, 2000)
    }

    /// Formal >= 128-bit post-quantum SIS parameter set for paper benchmarks (apples-to-apples with P-256).
    /// - n = 384, k = 22 (q = 2^22 = 4,194,304), m_bar = 768, m = 768 + 384*22 = 9,216.
    /// - Collision norm bound 2*beta ≈ 11,000 << q (strictly non-trivial SIS).
    /// - Micciancio-Regev root Hermite factor delta_0 ≈ 1.0037 < 1.0045 (>= 128-bit classical & PQ security).
    pub fn pq_128() -> Self {
        Self::new(384, 22, 768, 400, 1600)
    }

    pub fn new(n: usize, k: u32, m_bar: usize, s_g_x100: u32, sigma_p_x100: u32) -> Self {
        assert!(n > 0 && (2..=24).contains(&k) && m_bar >= n);
        let nk = n * (k as usize);
        let m = m_bar + nk;
        let s_g = (s_g_x100 as f64) / 100.0;
        let sigma_p = (sigma_p_x100 as f64) / 100.0;
        let two_pi = 2.0 * std::f64::consts::PI;
        // Expected ||r||_2^2 for r = p + [R*z; z] with R in {-1, 0, 1} (Var(R_ij) = 1/2):
        // E[||r||_2^2] = m * (sigma_p^2 / 2pi) + nk * (s_g^2 / 2pi) * (1 + m_bar / 2)
        let expected_norm_sq = (m as f64) * (sigma_p * sigma_p / two_pi)
            + (nk as f64) * (s_g * s_g / two_pi) * (1.0 + (m_bar as f64) * 0.5);
        // Set beta^2 = 4 * E[||r||_2^2] so honest preimage sampling succeeds with overwhelming probability.
        let beta_sq = (expected_norm_sq * 4.0).ceil() as u128;
        Self {
            n,
            k,
            m_bar,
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
    pub fn nk(&self) -> usize {
        self.n * (self.k as usize)
    }

    #[inline]
    pub fn m(&self) -> usize {
        self.m_bar + self.nk()
    }

    /// Compact binary byte length of the public key `(A_bar, A_0)` using `ceil(k / 8)` bytes per Z_q entry.
    pub fn pk_compact_bytes(&self) -> usize {
        let bytes_per_zq = (self.k as usize).div_ceil(8);
        self.n * self.m() * bytes_per_zq
    }

    /// Compact binary byte length of a single leaf randomness vector `r in Z^m` (2 bytes per small i16 entry).
    pub fn randomness_compact_bytes(&self) -> usize {
        self.m() * 2
    }

    #[inline]
    pub fn s_g(&self) -> f64 {
        (self.s_g_x100 as f64) / 100.0
    }

    #[inline]
    pub fn sigma_p(&self) -> f64 {
        (self.sigma_p_x100 as f64) / 100.0
    }

    pub fn validate(&self) -> Result<()> {
        if self.n == 0
            || self.n > 4096
            || !(2..=24).contains(&self.k)
            || self.m_bar < self.n
            || self.m_bar > 16384
        {
            return Err(PqVeilError::LchError("invalid LCH parameter bounds".into()));
        }
        let nk = self
            .n
            .checked_mul(self.k as usize)
            .ok_or_else(|| PqVeilError::LchError("LCH nk dimension overflow".into()))?;
        if self.m_bar.checked_add(nk).is_none() {
            return Err(PqVeilError::LchError("LCH m dimension overflow".into()));
        }
        if self.s_g_x100 < 200 || self.sigma_p_x100 < 200 || self.beta_sq == 0 {
            return Err(PqVeilError::LchError(
                "invalid LCH Gaussian parameters or norm bound".into(),
            ));
        }
        Ok(())
    }
}

/// Public key for Tagged MP12-LCH: stores `A_bar` (`n x m_bar`) and `A_0 = -A_bar * R mod q` (`n x nk`).
/// For any tag `tag`, the effective public matrix is `A_tag = [A_bar | A_0 + h_tag * G] mod q`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LchPublicKey {
    pub params: LchParams,
    /// Row-major `n x m_bar` matrix over `Z_q`.
    pub a_bar: Vec<u32>,
    /// Row-major `n x nk` matrix `-A_bar * R mod q` over `Z_q`.
    pub a_zero: Vec<u32>,
}

/// Trapdoor secret key `R` (`m_bar x nk`) with entries in `{-1, 0, 1}`.
#[derive(Clone, Serialize, Deserialize)]
pub struct LchSecretKey {
    pub params: LchParams,
    /// Row-major `m_bar x nk` short trapdoor matrix.
    pub r_trapdoor: Vec<i8>,
}

impl std::fmt::Debug for LchSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LchSecretKey")
            .field("n", &self.params.n)
            .field("m_bar", &self.params.m_bar)
            .field("nk", &self.params.nk())
            .finish_non_exhaustive()
    }
}

impl Drop for LchSecretKey {
    fn drop(&mut self) {
        for v in &mut self.r_trapdoor {
            unsafe { std::ptr::write_volatile(v, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Keypair for Tagged MP12-LCH.
#[derive(Clone)]
pub struct LchKeyPair {
    pub pk: LchPublicKey,
    pub sk: LchSecretKey,
}

/// Short randomness vector `r in Z^m` opening a lattice chameleon hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LchRandomness {
    pub r: Vec<i32>,
}

impl LchRandomness {
    pub fn norm_sq(&self) -> u128 {
        self.r.iter().map(|&x| (x as i128 * x as i128) as u128).sum()
    }

    pub fn validate(&self, params: &LchParams) -> Result<()> {
        if self.r.len() != params.m() {
            return Err(PqVeilError::LchError(format!(
                "randomness length mismatch: expected {}, got {}",
                params.m(),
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

    /// Sample an initial honest short randomness vector `r` for `CHHash`.
    pub fn sample_initial(params: &LchParams) -> Result<Self> {
        params.validate()?;
        let mut rng = FastCsprng::from_os();
        let m = params.m();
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
            "failed to sample initial randomness within norm bound".into(),
        ))
    }
}

/// Chameleon hash output vector `h in Z_q^n`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LchDigest {
    pub values: Vec<u32>,
}

impl LchDigest {
    /// Canonical little-endian byte encoding for outer quadtree hashing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.values.len() * 4);
        out.extend_from_slice(&(self.values.len() as u32).to_le_bytes());
        for &v in &self.values {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }
}

impl LchKeyPair {
    /// Generate an MP12 tag-lattice keypair `(pk, sk)`.
    pub fn generate(params: LchParams) -> Result<Self> {
        params.validate()?;
        let mut rng = FastCsprng::from_os();
        let n = params.n;
        let m_bar = params.m_bar;
        let nk = params.nk();
        let q_mask = params.q_mask();

        // 1. Uniform A_bar in Z_q^{n x m_bar}
        let mut a_bar = Vec::with_capacity(n * m_bar);
        for _ in 0..(n * m_bar) {
            a_bar.push(rng.next_u32() & q_mask);
        }

        // 2. Short trapdoor R in {-1, 0, 1}^{m_bar x nk} with P(-1)=1/4, P(0)=1/2, P(1)=1/4
        let mut r_trapdoor = Vec::with_capacity(m_bar * nk);
        for _ in 0..(m_bar * nk) {
            let b = rng.next_u32() & 0b11;
            let val: i8 = match b {
                0 => -1,
                1 => 1,
                _ => 0,
            };
            r_trapdoor.push(val);
        }

        // 3. Compute A_0 = -A_bar * R mod q in Z_q^{n x nk}
        let mut a_zero = vec![0u32; n * nk];
        for i in 0..n {
            let a_row = &a_bar[i * m_bar..(i + 1) * m_bar];
            let z_row = &mut a_zero[i * nk..(i + 1) * nk];
            for l in 0..m_bar {
                let a_il = a_row[l];
                if a_il == 0 {
                    continue;
                }
                let r_row = &r_trapdoor[l * nk..(l + 1) * nk];
                for j in 0..nk {
                    match r_row[j] {
                        1 => z_row[j] = z_row[j].wrapping_sub(a_il) & q_mask,
                        -1 => z_row[j] = z_row[j].wrapping_add(a_il) & q_mask,
                        _ => {}
                    }
                }
            }
        }

        Ok(Self {
            pk: LchPublicKey {
                params: params.clone(),
                a_bar,
                a_zero,
            },
            sk: LchSecretKey { params, r_trapdoor },
        })
    }
}

impl LchPublicKey {
    pub fn validate(&self) -> Result<()> {
        self.params.validate()?;
        let expected_bar = self.params.n * self.params.m_bar;
        let expected_zero = self.params.n * self.params.nk();
        if self.a_bar.len() != expected_bar || self.a_zero.len() != expected_zero {
            return Err(PqVeilError::LchError(
                "public key matrix dimensions mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Evaluate `CH(pk, tag, msg_hash; r) = A_tag * r + H_u(tag, msg_hash) mod q`.
    pub fn hash(
        &self,
        tag: &Digest,
        msg_hash: &Digest,
        randomness: &LchRandomness,
    ) -> Result<LchDigest> {
        self.validate()?;
        randomness.validate(&self.params)?;

        let h_tag = derive_tag_scalar(tag, self.params.q_mask());
        let mut acc = self.mul_a_tag(h_tag, &randomness.r);
        let u = hash_to_syndrome(tag, msg_hash, self.params.n, self.params.q_mask());
        let q_mask = self.params.q_mask();
        for i in 0..self.params.n {
            acc[i] = acc[i].wrapping_add(u[i]) & q_mask;
        }
        Ok(LchDigest { values: acc })
    }

    /// Compute `A_tag * vec mod q` where `A_tag = [A_bar | A_0 + h_tag * G] mod q`.
    fn mul_a_tag(&self, h_tag: u32, vec: &[i32]) -> Vec<u32> {
        let n = self.params.n;
        let m_bar = self.params.m_bar;
        let k = self.params.k as usize;
        let nk = self.params.nk();
        let q_mask = self.params.q_mask();
        let q_i64 = self.params.q() as i64;

        let r0 = &vec[..m_bar];
        let r1 = &vec[m_bar..];
        let mut out = vec![0u32; n];

        for i in 0..n {
            let mut sum: i64 = 0;
            let a_row = &self.a_bar[i * m_bar..(i + 1) * m_bar];
            for j in 0..m_bar {
                sum += (a_row[j] as i64) * (r0[j] as i64);
            }
            let z_row = &self.a_zero[i * nk..(i + 1) * nk];
            for j in 0..nk {
                sum += (z_row[j] as i64) * (r1[j] as i64);
            }
            // Add h_tag * (G * r1)_i = h_tag * sum_{b=0}^{k-1} 2^b * r1[i*k + b]
            let mut g_part: i64 = 0;
            let base = i * k;
            for bit in 0..k {
                g_part += (r1[base + bit] as i64) << bit;
            }
            sum += (h_tag as i64) * (g_part.rem_euclid(q_i64));
            out[i] = (sum.rem_euclid(q_i64) as u32) & q_mask;
        }
        out
    }
}

impl LchSecretKey {
    /// Adapt randomness from `old_msg_hash` to `new_msg_hash` under the same `tag`,
    /// returning a fresh short `r'` satisfying:
    ///   `pk.hash(tag, old_msg_hash, old_r) == pk.hash(tag, new_msg_hash, r')`.
    ///
    /// Because `r'` is freshly sampled via MP12 `SamplePre`, its norm and byte size
    /// remain constant regardless of how many consecutive edits are performed.
    pub fn adapt(
        &self,
        pk: &LchPublicKey,
        tag: &Digest,
        old_msg_hash: &Digest,
        old_r: &LchRandomness,
        new_msg_hash: &Digest,
    ) -> Result<LchRandomness> {
        pk.validate()?;
        if self.params != pk.params || self.r_trapdoor.len() != self.params.m_bar * self.params.nk()
        {
            return Err(PqVeilError::LchError(
                "secret key does not match public key parameters".into(),
            ));
        }

        // 1. Verify old opening and obtain target digest h
        let h = pk.hash(tag, old_msg_hash, old_r)?;

        // 2. Compute required syndrome t = h - u' mod q
        let u_new = hash_to_syndrome(tag, new_msg_hash, self.params.n, self.params.q_mask());
        let q_mask = self.params.q_mask();
        let mut target = vec![0u32; self.params.n];
        for i in 0..self.params.n {
            target[i] = h.values[i].wrapping_sub(u_new[i]) & q_mask;
        }

        // 3. MP12 SamplePre(A_tag, R, target)
        let h_tag = derive_tag_scalar(tag, q_mask);
        let h_tag_inv = mod_inv_pow2(h_tag, self.params.k);
        let mut rng = FastCsprng::from_os();
        let m = self.params.m();
        let m_bar = self.params.m_bar;
        let nk = self.params.nk();
        let k = self.params.k as usize;
        let sigma_p = self.params.sigma_p();
        let s_g = self.params.s_g();

        for _ in 0..64 {
            // Step 3a: Sample perturbation p in Z^m
            let mut p = Vec::with_capacity(m);
            for _ in 0..m {
                p.push(sample_discrete_gaussian(sigma_p, &mut rng));
            }

            // Step 3b: Compute residual v = h_tag^{-1} * (target - A_tag * p) mod q
            let ap = pk.mul_a_tag(h_tag, &p);
            let mut z = Vec::with_capacity(nk);
            for i in 0..self.params.n {
                let diff = target[i].wrapping_sub(ap[i]) & q_mask;
                let v_i = ((diff as u64 * h_tag_inv as u64) as u32) & q_mask;
                sample_g_into(v_i, k, s_g, &mut rng, &mut z);
            }

            // Step 3c: Map back r' = p + [R * z; z]
            let mut r_new = p;
            for row in 0..m_bar {
                let mut rz: i32 = 0;
                let r_row = &self.r_trapdoor[row * nk..(row + 1) * nk];
                for col in 0..nk {
                    match r_row[col] {
                        1 => rz += z[col],
                        -1 => rz -= z[col],
                        _ => {}
                    }
                }
                r_new[row] += rz;
            }
            for col in 0..nk {
                r_new[m_bar + col] += z[col];
            }

            let cand = LchRandomness { r: r_new };
            if cand.norm_sq() <= self.params.beta_sq {
                return Ok(cand);
            }
        }

        Err(PqVeilError::LchError(
            "MP12 SamplePre failed to produce short preimage within retries".into(),
        ))
    }
}

/// Derive an odd invertible scalar `h_tag in Z_{2^k}^*` from a 32-byte context tag.
fn derive_tag_scalar(tag: &Digest, q_mask: u32) -> u32 {
    let raw = u32::from_le_bytes([tag[0], tag[1], tag[2], tag[3]]);
    ((raw << 1) | 1) & q_mask
}

/// Compute modular inverse of an odd `a` modulo `2^k` via Newton-Raphson iteration.
fn mod_inv_pow2(a: u32, k: u32) -> u32 {
    debug_assert!(a & 1 == 1);
    let mut inv: u32 = 1;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(a.wrapping_mul(inv)));
    }
    inv & ((1u32 << k) - 1)
}

/// Expand `(tag, msg_hash)` deterministically into `u in Z_q^n` via counter-mode SHA-256 XOF.
fn hash_to_syndrome(tag: &Digest, msg_hash: &Digest, n: usize, q_mask: u32) -> Vec<u32> {
    let mut u = Vec::with_capacity(n);
    let mut counter: u32 = 0;
    while u.len() < n {
        let block = hash_tagged(DOMAIN_LCH_TARGET, &[tag, msg_hash, &counter.to_le_bytes()]);
        for chunk in block.chunks_exact(4) {
            if u.len() == n {
                break;
            }
            let val = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) & q_mask;
            u.push(val);
        }
        counter += 1;
    }
    u
}

/// Exact rejection sampling from discrete Gaussian `D_{Z, s}` centered at 0.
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

/// Exact rejection sampling from coset discrete Gaussian `D_{2Z + c, s}` where `c in {0, 1}`.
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

/// MP12 gadget sampler `SampleG` for `q = 2^k`:
/// appends `k` short integers `z_0..z_{k-1}` to `out` such that `sum_{i=0}^{k-1} 2^i * z_i == v (mod 2^k)`.
fn sample_g_into<R: RngCore>(v: u32, k: usize, s_g: f64, rng: &mut R, out: &mut Vec<i32>) {
    let mut rem = v as i64;
    for _ in 0..k {
        let c = (rem & 1) as i32;
        let z_i = sample_discrete_gaussian_coset(c, s_g, rng);
        out.push(z_i);
        // Since z_i == rem (mod 2), (rem - z_i) is strictly even.
        rem = (rem - (z_i as i64)) >> 1;
    }
}

/// Fast userspace CSPRNG seeded once from `OsRng` (32 bytes OS entropy) using ChaCha20 quarter-rounds
/// to avoid tens of thousands of per-sample OS `getrandom` syscalls during discrete Gaussian sampling.
struct FastCsprng {
    state: [u32; 16],
    buf: [u32; 16],
    pos: usize,
}

impl FastCsprng {
    fn from_os() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let mut state = [0u32; 16];
        // ChaCha20 constants "expand 32-byte k"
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
        // 12 rounds (ChaCha12, standard high-speed CSPRNG)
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

impl RngCore for FastCsprng {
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
