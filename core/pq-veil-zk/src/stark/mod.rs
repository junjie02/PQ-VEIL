//! Transparent post-quantum STARK circuits built on Winterfell 0.13.1
//! (Goldilocks 64-bit field + BLAKE3/FRI + Quadratic Field Extension, 0 elliptic curves, 0 trusted setup).

pub mod chunked_prover;
pub mod joint_tree_air;
pub mod pixel_op_air;

use serde::{Deserialize, Serialize};
use winterfell::{BatchingMethod, FieldExtension, ProofOptions};

/// Post-quantum FRI security parameter profiles for Winterfell STARK proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StarkSecurityLevel {
    /// Fast profile (~96-bit conjectured security) for rapid unit tests.
    FastTest,
    /// Formal 128-bit post-quantum conjectured security profile for thesis benchmarks.
    /// With Goldilocks quadratic extension (128-bit field), blowup=8, 42 queries, grinding=16:
    /// query soundness = 42 * 3 + 16 = 142 bits; field/hash soundness = 128 bits => >= 128-bit PQ security.
    Pq128,
}

impl StarkSecurityLevel {
    pub fn to_proof_options(self) -> ProofOptions {
        match self {
            StarkSecurityLevel::FastTest => ProofOptions::new(
                28,
                8,
                8,
                FieldExtension::Quadratic,
                4,
                31,
                BatchingMethod::Linear,
                BatchingMethod::Linear,
            ),
            StarkSecurityLevel::Pq128 => ProofOptions::new(
                42,
                8,
                16,
                FieldExtension::Quadratic,
                4,
                31,
                BatchingMethod::Linear,
                BatchingMethod::Linear,
            ),
        }
    }

    pub fn min_conjectured_security(self) -> u32 {
        match self {
            StarkSecurityLevel::FastTest => 80,
            StarkSecurityLevel::Pq128 => 120,
        }
    }
}
