use thiserror::Error;

/// Unified error type for PQ-VEIL core operations and security counterexample checks.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqVeilError {
    #[error("invalid image dimensions: {0}")]
    InvalidDimensions(String),

    #[error("invalid quadtree layout: {0}")]
    InvalidLayout(String),

    #[error("invalid quadtree path: {0}")]
    InvalidPath(String),

    #[error("leaf index {index} out of bounds (num_leaves={num_leaves})")]
    LeafOutOfBounds { index: usize, num_leaves: usize },

    #[error("block size mismatch: expected {expected} bytes, got {actual}")]
    BlockSizeMismatch { expected: usize, actual: usize },

    #[error("unauthorized modification on immutable leaf {leaf_idx}")]
    UnauthorizedLeafEdit { leaf_idx: usize },

    #[error("out-of-bounds pixel write at ({x}, {y}) inside leaf {leaf_idx}")]
    UnauthorizedPixelWrite { leaf_idx: usize, x: u32, y: u32 },

    #[error("invalid edit operation parameters: {0}")]
    InvalidOpParams(String),

    #[error("merkle proof verification failed")]
    InvalidProof,

    #[error("cryptographic key generation or signing failed: {0}")]
    CryptoError(String),

    #[error("invalid ML-DSA signature")]
    InvalidSignature,

    #[error("identity verification failed: {0}")]
    InvalidIdentity(String),

    #[error("lattice chameleon hash randomness norm exceeded bound: norm_sq={norm_sq} > max_sq={max_sq}")]
    LchNormExceeded { norm_sq: u128, max_sq: u128 },

    #[error("lattice chameleon hash error: {0}")]
    LchError(String),

    #[error("authorization policy violation: {0}")]
    PolicyViolation(String),

    #[error("transaction binding mismatch: {0}")]
    BindingMismatch(String),

    #[error("stable authorization root mismatch")]
    AuthRootMismatch,

    #[error("concrete content root mismatch: {0}")]
    ContentRootMismatch(String),

    #[error("missing or incomplete authentication material: {0}")]
    IncompleteMaterial(String),
}

pub type Result<T> = std::result::Result<T, PqVeilError>;
