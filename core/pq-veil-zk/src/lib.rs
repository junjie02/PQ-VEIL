//! PQ-VEIL Phase 2: Post-Quantum Privacy-Preserving Verifiable Image Editing Proofs.
//!
//! Includes:
//! - `hierfold`: HierFold-PQ — Quadtree-Isomorphic Bimodal Lattice Folding & Same-Ring ZK-Decider
//!   over Goldilocks polynomial ring `R_q = Z_q[X]/(X^256 + 1)` (128-bit Module-SIS);
//! - `stark`: Transparent hash-based STARK baseline (Winterfell 0.13.1, Goldilocks + BLAKE3/FRI)
//!   for cross-paradigm comparison;
//! - `rp_hash` & `state_machine`: Rescue-Prime 4-ary content tree and deterministic DFS verifier.

pub mod error;
pub mod hierfold;
pub mod rp_hash;
pub mod stark;
pub mod state_machine;
