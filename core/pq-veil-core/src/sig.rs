use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};

use crate::error::{PqVeilError, Result};

// Native FIPS 204 ML-DSA context strings for explicit cross-protocol domain separation.
pub const CTX_IDENTITY: &[u8] = b"PQVEIL:ml_dsa:identity";
pub const CTX_AUTH_CERT: &[u8] = b"PQVEIL:ml_dsa:auth_cert";
pub const CTX_EDIT_REQUEST: &[u8] = b"PQVEIL:ml_dsa:edit_request";
pub const CTX_EDIT_RECEIPT: &[u8] = b"PQVEIL:ml_dsa:edit_receipt";

/// Public key wrapper for NIST FIPS 204 ML-DSA-65 (NIST Security Level 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsaPublicKey {
    pub bytes: Vec<u8>,
}

/// Secret key wrapper for NIST FIPS 204 ML-DSA-65.
#[derive(Clone, Serialize, Deserialize)]
pub struct MlDsaSecretKey {
    pub bytes: Vec<u8>,
}

impl Drop for MlDsaSecretKey {
    fn drop(&mut self) {
        for b in &mut self.bytes {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl std::fmt::Debug for MlDsaSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaSecretKey")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Detached ML-DSA-65 signature wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsaSignature {
    pub bytes: Vec<u8>,
}

/// Keypair for ML-DSA-65.
#[derive(Clone)]
pub struct MlDsaKeyPair {
    pub pk: MlDsaPublicKey,
    pub sk: MlDsaSecretKey,
}

impl MlDsaKeyPair {
    /// Generate a fresh ML-DSA-65 keypair using OS randomness.
    pub fn generate() -> Result<Self> {
        let (pk, sk) = ml_dsa_65::try_keygen()
            .map_err(|e| PqVeilError::CryptoError(format!("ML-DSA-65 keygen failed: {e}")))?;
        Ok(Self {
            pk: MlDsaPublicKey {
                bytes: pk.into_bytes().to_vec(),
            },
            sk: MlDsaSecretKey {
                bytes: sk.into_bytes().to_vec(),
            },
        })
    }

    /// Sign `msg` with explicit FIPS 204 `context` domain separation.
    pub fn sign(&self, context: &[u8], msg: &[u8]) -> Result<MlDsaSignature> {
        self.sk.sign(context, msg)
    }
}

impl MlDsaSecretKey {
    /// Sign `msg` under FIPS 204 `context`.
    pub fn sign(&self, context: &[u8], msg: &[u8]) -> Result<MlDsaSignature> {
        let sk_arr: [u8; ml_dsa_65::SK_LEN] = self.bytes.as_slice().try_into().map_err(|_| {
            PqVeilError::CryptoError(format!(
                "invalid ML-DSA-65 secret key length: expected {}, got {}",
                ml_dsa_65::SK_LEN,
                self.bytes.len()
            ))
        })?;
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| PqVeilError::CryptoError(format!("invalid ML-DSA-65 secret key: {e}")))?;
        let sig = sk
            .try_sign(msg, context)
            .map_err(|e| PqVeilError::CryptoError(format!("ML-DSA-65 sign failed: {e}")))?;
        Ok(MlDsaSignature {
            bytes: sig.to_vec(),
        })
    }
}

impl MlDsaPublicKey {
    /// Verify `sig` over `msg` under FIPS 204 `context`.
    pub fn verify(&self, context: &[u8], msg: &[u8], sig: &MlDsaSignature) -> Result<()> {
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = self.bytes.as_slice().try_into().map_err(|_| {
            PqVeilError::CryptoError(format!(
                "invalid ML-DSA-65 public key length: expected {}, got {}",
                ml_dsa_65::PK_LEN,
                self.bytes.len()
            ))
        })?;
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| PqVeilError::InvalidSignature)?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| PqVeilError::CryptoError(format!("invalid ML-DSA-65 public key: {e}")))?;
        if pk.verify(msg, &sig_arr, context) {
            Ok(())
        } else {
            Err(PqVeilError::InvalidSignature)
        }
    }
}
