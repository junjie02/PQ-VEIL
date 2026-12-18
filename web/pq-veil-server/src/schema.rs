use std::collections::BTreeMap;

use pq_veil_core::identity::{IdentityRecord, Role};
use pq_veil_core::layout::ImageLayout;
use pq_veil_core::lch::LchRandomness;
use pq_veil_core::ops::EditOp;
use pq_veil_core::protocol::{AuthCert, EditBundle, EditReceipt, EditStep, OpRule};
use pq_veil_core::sig::MlDsaSecretKey;
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "1.0";

/// Forward-compatible proof container embedded in offline submission bundles.
/// - Phase 1 uses `DeterministicReference` (authorization & boundary check without ZKP).
/// - Phase 2 will populate `ZkProof` with folding/subtree-reuse proof bytes without breaking v1 APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ProofPayload {
    Phase1DeterministicReference,
    Phase2ZkProof {
        zk_backend: String,
        proof_bytes_b64: String,
        public_inputs_hash: String,
    },
}

impl Default for ProofPayload {
    fn default() -> Self {
        Self::Phase1DeterministicReference
    }
}

/// Forward-compatible verification mode selector (Phase 3 will activate `CachedIncremental`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyMode {
    Full,
    CachedIncremental,
}

impl Default for VerifyMode {
    fn default() -> Self {
        Self::Full
    }
}

/// Versioned submission envelope uploaded by an offline Editor to the Sanitizer platform.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionedEditBundle {
    pub schema_version: String,
    pub img_id_hex: String,
    pub bundle: EditBundle,
    #[serde(default)]
    pub proof_payload: ProofPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RectDto {
    pub x0: u32,
    pub y0: u32,
    pub x1: u32,
    pub y1: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditorRuleInputDto {
    pub editor_id: String,
    pub rect: RectDto,
    pub allowed_ops: Vec<OpRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueIdentityRequest {
    pub user_id: String,
    pub role: Role,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentitySummaryDto {
    pub user_id: String,
    pub role: Role,
    pub issued_at: u64,
    pub pk_fingerprint: String,
    pub pk_bytes_len: usize,
    pub cert: IdentityRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedIdentityResponse {
    pub schema_version: String,
    pub summary: IdentitySummaryDto,
    /// Offline secret key bundle that can be exported to an Editor's local machine.
    pub offline_secret_key: MlDsaSecretKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignAuthRequest {
    pub title: String,
    pub issuer_id: String,
    /// Base64-encoded PNG or JPEG image bytes (with or without data URL prefix).
    pub image_b64: String,
    pub block_size: u32,
    /// "fast_test" (n=32) or "standard" (n=64)
    #[serde(default = "default_lch_profile")]
    pub lch_profile: String,
    pub rules: Vec<EditorRuleInputDto>,
}

fn default_lch_profile() -> String {
    "fast_test".into()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateOfflineBundleRequest {
    pub img_id_hex: String,
    pub editor_id: String,
    pub rect: RectDto,
    pub op: EditOp,
    #[serde(default)]
    pub req_id: Option<String>,
    /// Enable Phase 2 HierFold-PQ 128-bit post-quantum zero-knowledge proof generation (default: true).
    #[serde(default = "default_true")]
    pub enable_hierfold_zkp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateOfflineBundleResponse {
    pub schema_version: String,
    pub versioned_bundle: VersionedEditBundle,
    pub preview_png_b64: String,
    pub write_leaves_count: usize,
    pub neighborhood_leaves_count: usize,
    pub elapsed_ms: f64,
    pub zkp_prove_ms: Option<f64>,
    pub zkp_proof_kb: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizeSubmitRequest {
    pub versioned_bundle: VersionedEditBundle,
    #[serde(default)]
    pub sanitizer_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizeSubmitResponse {
    pub schema_version: String,
    pub receipt: EditReceipt,
    pub r_auth_hex: String,
    pub r_auth_preserved: bool,
    pub r_old_hex: String,
    pub r_new_hex: String,
    pub adapted_leaves_count: usize,
    pub elapsed_ms: f64,
    pub current_png_b64: String,
    pub edit_count: usize,
}

/// Optional security counterexample fault injection for functional verification experiments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultInjection {
    None,
    TamperImmutablePixel,
    TamperBoundaryReadonlyPixel,
    SwapLeafRandomness,
    SkipIntermediateStep,
    DropEditChain,
    TamperZkProof,
}

impl Default for FaultInjection {
    fn default() -> Self {
        Self::None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRequest {
    pub img_id_hex: String,
    #[serde(default)]
    pub verify_mode: VerifyMode,
    #[serde(default)]
    pub fault_injection: FaultInjection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResponse {
    pub schema_version: String,
    pub verify_mode: VerifyMode,
    pub fault_injection: FaultInjection,
    pub verdict: String,
    pub ok: bool,
    pub detail: String,
    pub error_code: Option<String>,
    pub r_orig_hex: String,
    pub r_auth_expected_hex: String,
    pub r_current_hex: String,
    pub edit_count: usize,
    pub zkp_verified_steps: usize,
    pub zkp_detail: Option<String>,
    /// Phase 3 trusted-cache incremental verification telemetry.
    pub cache_hit: bool,
    pub total_leaves: usize,
    pub recomputed_leaves: usize,
    pub recomputed_internal_nodes: usize,
    pub reused_leaves: usize,
    pub verified_new_steps: usize,
    pub cache_digest_bytes: usize,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepSummaryDto {
    pub step_index: usize,
    pub req_id: String,
    pub receipt_id: String,
    pub editor_id: String,
    pub sanitizer_id: String,
    pub op: EditOp,
    pub r_old_hex: String,
    pub r_new_hex: String,
    pub adapted_leaves_count: usize,
    pub proof_mode: String,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageSummaryDto {
    pub img_id_hex: String,
    pub title: String,
    pub issuer_id: String,
    pub width: u32,
    pub height: u32,
    pub block_size: u32,
    pub depth: u32,
    pub lch_profile: String,
    pub r_orig_hex: String,
    pub r_auth_hex: String,
    pub r_current_hex: String,
    pub edit_count: usize,
    pub editable_leaves_count: usize,
    pub total_leaves_count: usize,
    pub sign_elapsed_ms: f64,
    pub cached_in_verifier: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafCellDto {
    pub leaf_idx: usize,
    pub bx: u32,
    pub by: u32,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageDetailResponse {
    pub schema_version: String,
    pub summary: ImageSummaryDto,
    pub layout: ImageLayout,
    pub policy_id_hex: String,
    pub orig_png_b64: String,
    pub current_png_b64: String,
    pub rules: Vec<EditorRuleInputDto>,
    pub leaf_map: Vec<LeafCellDto>,
    pub steps: Vec<StepSummaryDto>,
    pub auth_cert: AuthCert,
    pub current_randomness_leaves: usize,
}

/// Internal persisted record for an image managed by the platform.
pub struct StoredImageRecord {
    pub img_id_hex: String,
    pub title: String,
    pub lch_profile: String,
    pub orig_image: pq_veil_core::image::RgbImage,
    pub current_image: pq_veil_core::image::RgbImage,
    pub auth_cert: AuthCert,
    pub ch_sk: pq_veil_core::lch::LchSecretKey,
    pub current_randomness: BTreeMap<usize, LchRandomness>,
    pub rules_input: Vec<EditorRuleInputDto>,
    pub steps: Vec<EditStep>,
    pub step_summaries: Vec<StepSummaryDto>,
    /// Verified Phase 2 HierFold-PQ proofs aligned 1-to-1 with `steps`.
    pub zkp_proofs: Vec<Option<pq_veil_zk::hierfold::folding::HierFoldProof>>,
    pub sign_elapsed_ms: f64,
}
