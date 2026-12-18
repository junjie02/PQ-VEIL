use std::collections::BTreeMap;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use pq_veil_core::cache::TrustedVerifyCache;
use pq_veil_core::hash::{digest_to_hex, hash_tagged};
use pq_veil_core::identity::{IdentityAuthority, IdentityRecord, Role};
use pq_veil_core::sig::MlDsaSecretKey;

use crate::schema::{IdentitySummaryDto, StoredImageRecord};

pub struct StoredIdentity {
    pub cert: IdentityRecord,
    pub sk: MlDsaSecretKey,
}

impl StoredIdentity {
    pub fn summary(&self) -> IdentitySummaryDto {
        let fp = hash_tagged(b"PQVEIL:pk_fp", &[&self.cert.ml_dsa_pk.bytes]);
        IdentitySummaryDto {
            user_id: self.cert.user_id.clone(),
            role: self.cert.role,
            issued_at: self.cert.issued_at,
            pk_fingerprint: digest_to_hex(&fp)[..16].to_string(),
            pk_bytes_len: self.cert.ml_dsa_pk.bytes.len(),
            cert: self.cert.clone(),
        }
    }
}

pub struct AppState {
    pub ca: IdentityAuthority,
    pub identities: RwLock<BTreeMap<String, StoredIdentity>>,
    pub images: RwLock<BTreeMap<String, StoredImageRecord>>,
    pub verify_cache: RwLock<TrustedVerifyCache>,
    pub seq_counter: RwLock<u64>,
}

impl AppState {
    pub fn new_with_demo_identities() -> Self {
        let ca = IdentityAuthority::new().expect("failed to initialize Platform CA");
        let mut identities = BTreeMap::new();
        let now = unix_now();

        let defaults = [
            ("issuer_hospital", Role::Issuer),
            ("editor_alice", Role::Editor),
            ("editor_bob", Role::Editor),
            ("platform_sanitizer", Role::Sanitizer),
        ];

        for (uid, role) in defaults {
            let (cert, sk) = ca
                .issue_identity(uid, role, now)
                .expect("failed to issue demo identity");
            identities.insert(uid.to_string(), StoredIdentity { cert, sk });
        }

        Self {
            ca,
            identities: RwLock::new(identities),
            images: RwLock::new(BTreeMap::new()),
            verify_cache: RwLock::new(TrustedVerifyCache::new()),
            seq_counter: RwLock::new(1),
        }
    }

    pub fn next_seq(&self) -> u64 {
        let mut guard = self.seq_counter.write().unwrap();
        let val = *guard;
        *guard += 1;
        val
    }

    pub fn ca_pk_fingerprint(&self) -> String {
        let fp = hash_tagged(b"PQVEIL:pk_fp", &[&self.ca.public_key().bytes]);
        digest_to_hex(&fp)[..16].to_string()
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
