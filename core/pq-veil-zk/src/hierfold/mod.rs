//! HierFold-PQ: Quadtree-Isomorphic Bimodal Lattice Folding & Same-Ring ZK-Decider
//! over Goldilocks polynomial ring `R_q = Z_q[X]/(X^256 + 1)`, `q = 2^64 - 2^32 + 1`.
//!
//! Innovations implemented & benchmarked:
//! 1. BHND (Bimodal Heterogeneous Norm Decomposition) with amortized low-bit folding;
//! 2. Quadtree-Isomorphic 4-to-1 Hierarchical Folding (depth O(log_4 n));
//! 3. Homomorphic LogUp Fractional-Sum Read-Only Halo Absorption;
//! 4. Same-Ring Bimodal ZK-Decider (dual-radius Gaussian masking + rejection sampling + log-m split-fold compression).

pub mod decider;
pub mod folding;
pub mod ring;
pub mod sumcheck;
