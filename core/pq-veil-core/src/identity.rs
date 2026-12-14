use serde::{Deserialize, Serialize};

use crate::error::{PqVeilError, Result};
use crate::sig::{MlDsaKeyPair, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, CTX_IDENTITY};

/// Participant roles in the PQ-VEIL platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Role {
    PlatformCa = 0,
    Issuer = 1,
    Editor = 2,
    Sanitizer = 3,
    Verifier = 4,
}

/// Platform-certified identity binding `user_id`, `role`, and `ml_dsa_pk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub user_id: String,
    pub role: Role,
    pub ml_dsa_pk: MlDsaPublicKey,
    /// Unix timestamp in seconds when the identity was issued.
    pub issued_at: u64,
    /// ML-DSA signature by the Platform CA over the canonical binary identity payload.
    pub platform_sig: MlDsaSignature,
}

/// Deterministic, length-prefixed canonical binary encoding for identity signing & verification.
fn encode_identity_payload(
    user_id: &str,
    role: Role,
    ml_dsa_pk: &MlDsaPublicKey,
    issued_at: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + user_id.len() + 1 + 8 + ml_dsa_pk.bytes.len() + 8);
    out.extend_from_slice(&(user_id.len() as u64).to_le_bytes());
    out.extend_from_slice(user_id.as_bytes());
    out.push(role as u8);
    out.extend_from_slice(&(ml_dsa_pk.bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&ml_dsa_pk.bytes);
    out.extend_from_slice(&issued_at.to_le_bytes());
    out
}

impl IdentityRecord {
    fn signing_bytes(&self) -> Vec<u8> {
        encode_identity_payload(&self.user_id, self.role, &self.ml_dsa_pk, self.issued_at)
    }

    /// Offline verification of this identity certificate against the Platform CA public key.
    pub fn verify(&self, platform_ca_pk: &MlDsaPublicKey) -> Result<()> {
        if self.user_id.trim().is_empty() {
            return Err(PqVeilError::InvalidIdentity("empty user_id".into()));
        }
        let msg = self.signing_bytes();
        platform_ca_pk
            .verify(CTX_IDENTITY, &msg, &self.platform_sig)
            .map_err(|_| PqVeilError::InvalidIdentity("invalid platform CA signature".into()))
    }

    /// Verify both certificate authenticity and expected role.
    pub fn verify_with_role(&self, platform_ca_pk: &MlDsaPublicKey, expected: Role) -> Result<()> {
        self.verify(platform_ca_pk)?;
        if self.role != expected {
            return Err(PqVeilError::InvalidIdentity(format!(
                "role mismatch: expected {:?}, got {:?}",
                expected, self.role
            )));
        }
        Ok(())
    }
}

/// Platform Identity Authority (CA) responsible for issuing ML-DSA identities on the Web platform.
pub struct IdentityAuthority {
    ca_keypair: MlDsaKeyPair,
}

impl IdentityAuthority {
    pub fn new() -> Result<Self> {
        Ok(Self {
            ca_keypair: MlDsaKeyPair::generate()?,
        })
    }

    pub fn from_keypair(ca_keypair: MlDsaKeyPair) -> Self {
        Self { ca_keypair }
    }

    pub fn public_key(&self) -> &MlDsaPublicKey {
        &self.ca_keypair.pk
    }

    /// Mode 1: Platform generates a keypair for a user and issues a signed `IdentityRecord`.
    /// The returned `MlDsaSecretKey` is handed off to the user for offline signing.
    pub fn issue_identity(
        &self,
        user_id: impl Into<String>,
        role: Role,
        issued_at: u64,
    ) -> Result<(IdentityRecord, MlDsaSecretKey)> {
        let kp = MlDsaKeyPair::generate()?;
        let record = self.register_public_key(user_id, role, kp.pk, issued_at)?;
        Ok((record, kp.sk))
    }

    /// Mode 2: User generates their own keypair offline and registers only their public key.
    pub fn register_public_key(
        &self,
        user_id: impl Into<String>,
        role: Role,
        ml_dsa_pk: MlDsaPublicKey,
        issued_at: u64,
    ) -> Result<IdentityRecord> {
        let user_id = user_id.into();
        if user_id.trim().is_empty() {
            return Err(PqVeilError::InvalidIdentity("empty user_id".into()));
        }
        let msg = encode_identity_payload(&user_id, role, &ml_dsa_pk, issued_at);
        let platform_sig = self.ca_keypair.sign(CTX_IDENTITY, &msg)?;
        Ok(IdentityRecord {
            user_id,
            role,
            ml_dsa_pk,
            issued_at,
            platform_sig,
        })
    }
}
