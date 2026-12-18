use thiserror::Error;

pub type Result<T> = std::result::Result<T, ZkError>;

#[derive(Debug, Error)]
pub enum ZkError {
    #[error("core error: {0}")]
    Core(#[from] pq_veil_core::error::PqVeilError),
    #[error("invalid witness: {0}")]
    InvalidWitness(String),
    #[error("state machine verification failed: {0}")]
    VerificationFailed(String),
    #[error("stark proving failed: {0}")]
    ProvingFailed(String),
    #[error("stark verification failed: {0}")]
    StarkVerificationFailed(String),
}
