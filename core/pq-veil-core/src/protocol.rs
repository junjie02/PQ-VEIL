use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::auth_tree::{hash_raw_block, leaf_ch_tag, AuthTree};
use crate::error::{PqVeilError, Result};
use crate::hash::{hash_tagged, Digest, DOMAIN_IMG_ID, DOMAIN_POLICY};
use crate::identity::{IdentityRecord, Role};
use crate::image::RgbImage;
use crate::layout::{BoundaryMask, ImageLayout, LeafAuthKind, QuadPath, RegionMask};
use crate::lch::{LchPublicKey, LchRandomness, LchSecretKey};
use crate::ops::{apply_edit, verify_pixel_boundary, EditOp};
use crate::sig::{
    MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, CTX_AUTH_CERT, CTX_EDIT_RECEIPT,
    CTX_EDIT_REQUEST,
};
use crate::tree::ContentTree;

/// Allowed operation rule with parameter upper bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpRule {
    Redact,
    BoxBlur { max_radius: u32 },
    Mosaic { max_cell_size: u32 },
}

impl OpRule {
    pub fn allows(&self, op: &EditOp) -> bool {
        match (self, op) {
            (OpRule::Redact, EditOp::Redact { .. }) => true,
            (OpRule::BoxBlur { max_radius }, EditOp::BoxBlur { radius }) => {
                *radius >= 1 && radius <= max_radius
            }
            (OpRule::Mosaic { max_cell_size }, EditOp::Mosaic { cell_size }) => {
                *cell_size >= 2 && cell_size <= max_cell_size
            }
            _ => false,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match *self {
            OpRule::Redact => out.push(0),
            OpRule::BoxBlur { max_radius } => {
                out.push(1);
                out.extend_from_slice(&max_radius.to_le_bytes());
            }
            OpRule::Mosaic { max_cell_size } => {
                out.push(2);
                out.extend_from_slice(&max_cell_size.to_le_bytes());
            }
        }
    }
}

/// Per-editor spatial and operational permission rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorRule {
    pub editor_id: String,
    pub allowed_region: RegionMask,
    pub allowed_ops: Vec<OpRule>,
}

/// Image-level region authorization policy supporting multiple editors with distinct scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionPolicy {
    pub img_id: Digest,
    pub layout_hash: Digest,
    pub rules: Vec<EditorRule>,
    pub ch_pk: LchPublicKey,
}

impl RegionPolicy {
    pub fn validate(&self, layout: &ImageLayout) -> Result<()> {
        if self.layout_hash != layout.layout_hash() {
            return Err(PqVeilError::BindingMismatch(
                "policy layout_hash does not match layout".into(),
            ));
        }
        if self.rules.is_empty() {
            return Err(PqVeilError::PolicyViolation(
                "policy must contain at least one editor rule".into(),
            ));
        }
        self.ch_pk.validate()?;
        for rule in &self.rules {
            if rule.editor_id.trim().is_empty() {
                return Err(PqVeilError::PolicyViolation("empty editor_id in rule".into()));
            }
            if &rule.allowed_region.layout != layout {
                return Err(PqVeilError::BindingMismatch(
                    "editor rule region layout mismatch".into(),
                ));
            }
            rule.allowed_region.validate()?;
            if rule.allowed_ops.is_empty() {
                return Err(PqVeilError::PolicyViolation(format!(
                    "editor {} has no allowed operations",
                    rule.editor_id
                )));
            }
        }
        Ok(())
    }

    /// Compute canonical `policy_id` digest over all rules and `ch_pk`.
    pub fn policy_id(&self) -> Digest {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.img_id);
        buf.extend_from_slice(&self.layout_hash);
        // Encode LCH public key parameters and matrices
        buf.extend_from_slice(&(self.ch_pk.params.n as u64).to_le_bytes());
        buf.extend_from_slice(&self.ch_pk.params.k.to_le_bytes());
        buf.extend_from_slice(&(self.ch_pk.params.m_bar as u64).to_le_bytes());
        buf.extend_from_slice(&self.ch_pk.params.s_g_x100.to_le_bytes());
        buf.extend_from_slice(&self.ch_pk.params.sigma_p_x100.to_le_bytes());
        buf.extend_from_slice(&self.ch_pk.params.beta_sq.to_le_bytes());
        buf.extend_from_slice(&(self.ch_pk.a_bar.len() as u64).to_le_bytes());
        for &v in &self.ch_pk.a_bar {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        buf.extend_from_slice(&(self.ch_pk.a_zero.len() as u64).to_le_bytes());
        for &v in &self.ch_pk.a_zero {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        // Encode editor rules
        buf.extend_from_slice(&(self.rules.len() as u64).to_le_bytes());
        for rule in &self.rules {
            buf.extend_from_slice(&(rule.editor_id.len() as u64).to_le_bytes());
            buf.extend_from_slice(rule.editor_id.as_bytes());
            encode_region_mask_into(&rule.allowed_region, &mut buf);
            buf.extend_from_slice(&(rule.allowed_ops.len() as u64).to_le_bytes());
            for op_rule in &rule.allowed_ops {
                op_rule.encode_into(&mut buf);
            }
        }
        hash_tagged(DOMAIN_POLICY, &[&buf])
    }

    /// Compute the pixel-wise union of all editors' allowed regions.
    /// Leaves intersecting this union use LCH in `AuthTree`; all other leaves remain fixed.
    pub fn union_editable_region(&self, layout: &ImageLayout) -> Result<RegionMask> {
        self.validate(layout)?;
        let num_leaves = layout.num_leaves();
        let b = layout.block_size;
        let mut leaves = Vec::with_capacity(num_leaves);
        for idx in 0..num_leaves {
            let mut mask = BoundaryMask::empty(b);
            for ly in 0..b {
                for lx in 0..b {
                    let any_editable = self
                        .rules
                        .iter()
                        .any(|r| r.allowed_region.leaves[idx].is_pixel_editable(lx, ly));
                    if any_editable {
                        mask.set(lx, ly, true);
                    }
                }
            }
            let kind = if mask.is_all_false() {
                LeafAuthKind::Immutable
            } else if mask.is_all_true() {
                LeafAuthKind::FullEditable
            } else {
                LeafAuthKind::PartialEditable(mask)
            };
            leaves.push(kind);
        }
        Ok(RegionMask {
            layout: layout.clone(),
            leaves,
        })
    }

    /// Check whether `editor_id` is authorized to apply `op` on every pixel of `requested_region`.
    pub fn check_editor_permission(
        &self,
        editor_id: &str,
        requested_region: &RegionMask,
        op: &EditOp,
    ) -> Result<()> {
        op.validate()?;
        requested_region.validate()?;
        if requested_region.editable_leaf_indices().is_empty() {
            return Err(PqVeilError::PolicyViolation(
                "requested_region must contain at least one editable pixel".into(),
            ));
        }

        let matching_rules: Vec<&EditorRule> = self
            .rules
            .iter()
            .filter(|r| r.editor_id == editor_id)
            .collect();
        if matching_rules.is_empty() {
            return Err(PqVeilError::PolicyViolation(format!(
                "editor '{editor_id}' is not authorized in this policy"
            )));
        }

        // Find at least one rule for this editor that allows both the operation and the entire requested region.
        for rule in &matching_rules {
            if !rule.allowed_ops.iter().any(|allowed| allowed.allows(op)) {
                continue;
            }
            if is_region_subset(requested_region, &rule.allowed_region) {
                return Ok(());
            }
        }

        Err(PqVeilError::PolicyViolation(format!(
            "editor '{editor_id}' requested out-of-scope region or disallowed operation"
        )))
    }
}

/// Source & Region Authorization Certificate signed by the Issuer (`AuthCert`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthCert {
    pub img_id: Digest,
    pub layout: ImageLayout,
    pub policy: RegionPolicy,
    pub policy_id: Digest,
    pub r_auth: Digest,
    pub r_orig: Digest,
    pub issuer_cert: IdentityRecord,
    pub sig_issuer: MlDsaSignature,
}

/// Offline Edit Request signed by an authorized Editor (`EditRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditRequest {
    pub req_id: String,
    pub img_id: Digest,
    pub layout_hash: Digest,
    pub policy_id: Digest,
    pub editor_cert: IdentityRecord,
    pub requested_region: RegionMask,
    pub op: EditOp,
    pub r_old: Digest,
    pub r_new: Digest,
    pub sig_editor: MlDsaSignature,
}

/// Offline submission bundle uploaded by the Editor to the platform (`EditBundle`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditBundle {
    pub request: EditRequest,
    pub edited_width: u32,
    pub edited_height: u32,
    pub edited_rgb_data: Vec<u8>,
}

/// Sanitization Receipt signed by the platform Sanitizer (`EditReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditReceipt {
    pub receipt_id: String,
    pub req_id: String,
    pub img_id: Digest,
    pub layout_hash: Digest,
    pub policy_id: Digest,
    pub r_auth: Digest,
    pub r_old: Digest,
    pub r_new: Digest,
    /// Newly adapted LCH randomness for modified editable leaves.
    pub adapted_randomness: BTreeMap<usize, LchRandomness>,
    pub sanitizer_cert: IdentityRecord,
    pub sig_sanitizer: MlDsaSignature,
}

/// One complete edit step in the verification chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditStep {
    pub request: EditRequest,
    pub receipt: EditReceipt,
}

/// Three-way verification verdict matching Proposal Section 3.3(5) and SPEC Section 5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationVerdict {
    /// Current image matches original signed image (`R_content == R_orig` and `R_auth` valid).
    VerifiedOriginal {
        img_id: Digest,
        r_orig: Digest,
        r_auth: Digest,
    },
    /// Current image is the result of a valid authenticated edit chain (`R_auth` preserved).
    VerifiedEdited {
        img_id: Digest,
        r_orig: Digest,
        r_current: Digest,
        r_auth: Digest,
        edit_count: usize,
    },
    /// Authentication material is missing or any verification check failed.
    IncompleteOrInvalid { reason: String },
}

/// Derive a canonical unique `img_id` binding issuer public key, nonce, and original content root.
pub fn derive_img_id(issuer_pk: &MlDsaPublicKey, nonce: &[u8], layout_hash: &Digest) -> Digest {
    hash_tagged(DOMAIN_IMG_ID, &[&issuer_pk.bytes, nonce, layout_hash])
}

/// Step 1 (Issuer): Build dual roots (`R_orig`, `R_auth`), sample initial LCH randomness,
/// and sign `AuthCert`.
pub fn sign_auth(
    platform_ca_pk: &MlDsaPublicKey,
    issuer_cert: IdentityRecord,
    issuer_sk: &MlDsaSecretKey,
    orig_image: &RgbImage,
    layout: ImageLayout,
    policy: RegionPolicy,
) -> Result<(AuthCert, BTreeMap<usize, LchRandomness>)> {
    issuer_cert.verify_with_role(platform_ca_pk, Role::Issuer)?;
    policy.validate(&layout)?;

    let padded = orig_image.pad_to_layout(&layout)?;
    let content_tree = ContentTree::build(policy.img_id, &padded)?;
    let r_orig = content_tree.root();

    let policy_id = policy.policy_id();
    let union_region = policy.union_editable_region(&layout)?;
    let (auth_tree, initial_randomness) = AuthTree::build_with_initial_randomness(
        policy.img_id,
        policy_id,
        &union_region,
        &policy.ch_pk,
        &padded,
    )?;
    let r_auth = auth_tree.root();

    let msg = encode_auth_cert_payload(
        &policy.img_id,
        &layout.layout_hash(),
        &policy_id,
        &r_auth,
        &r_orig,
        &issuer_cert.user_id,
    );
    let sig_issuer = issuer_sk.sign(CTX_AUTH_CERT, &msg)?;

    let cert = AuthCert {
        img_id: policy.img_id,
        layout,
        policy,
        policy_id,
        r_auth,
        r_orig,
        issuer_cert,
        sig_issuer,
    };
    Ok((cert, initial_randomness))
}

/// Step 2 (Editor - Offline): Execute deterministic edit locally, compute `(R_old, R_new)`,
/// sign `EditRequest`, and package `EditBundle`.
pub fn create_edit_bundle(
    req_id: impl Into<String>,
    auth_cert: &AuthCert,
    editor_cert: IdentityRecord,
    editor_sk: &MlDsaSecretKey,
    current_image: &RgbImage,
    requested_region: RegionMask,
    op: EditOp,
) -> Result<EditBundle> {
    let req_id = req_id.into();
    if req_id.trim().is_empty() {
        return Err(PqVeilError::IncompleteMaterial("empty req_id".into()));
    }
    requested_region.validate()?;
    op.validate()?;

    let padded_old = current_image.pad_to_layout(&auth_cert.layout)?;
    let r_old = ContentTree::build(auth_cert.img_id, &padded_old)?.root();

    let outcome = apply_edit(current_image, &requested_region, &op)?;
    let padded_new = outcome.edited_image.pad_to_layout(&auth_cert.layout)?;
    let r_new = ContentTree::build(auth_cert.img_id, &padded_new)?.root();

    let layout_hash = auth_cert.layout.layout_hash();
    let msg = encode_edit_request_payload(
        &req_id,
        &auth_cert.img_id,
        &layout_hash,
        &auth_cert.policy_id,
        &editor_cert.user_id,
        &requested_region,
        &op,
        &r_old,
        &r_new,
    );
    let sig_editor = editor_sk.sign(CTX_EDIT_REQUEST, &msg)?;

    let request = EditRequest {
        req_id,
        img_id: auth_cert.img_id,
        layout_hash,
        policy_id: auth_cert.policy_id,
        editor_cert,
        requested_region,
        op,
        r_old,
        r_new,
        sig_editor,
    };
    Ok(EditBundle {
        request,
        edited_width: outcome.edited_image.width,
        edited_height: outcome.edited_image.height,
        edited_rgb_data: outcome.edited_image.data,
    })
}

/// Step 3 (Sanitizer - Platform): Verify certificates, policy permissions, pixel bounds,
/// and deterministic edit result; adapt LCH randomness to preserve `R_auth`; sign `EditReceipt`.
#[allow(clippy::too_many_arguments)]
pub fn sanitize_edit(
    receipt_id: impl Into<String>,
    platform_ca_pk: &MlDsaPublicKey,
    auth_cert: &AuthCert,
    sanitizer_cert: IdentityRecord,
    sanitizer_sk: &MlDsaSecretKey,
    ch_sk: &LchSecretKey,
    current_image: &RgbImage,
    current_randomness: &BTreeMap<usize, LchRandomness>,
    bundle: &EditBundle,
) -> Result<(EditReceipt, BTreeMap<usize, LchRandomness>)> {
    let receipt_id = receipt_id.into();
    if receipt_id.trim().is_empty() {
        return Err(PqVeilError::IncompleteMaterial("empty receipt_id".into()));
    }

    // 1. Verify AuthCert & Sanitizer/Editor identities
    verify_auth_cert_only(platform_ca_pk, auth_cert)?;
    sanitizer_cert.verify_with_role(platform_ca_pk, Role::Sanitizer)?;
    bundle
        .request
        .editor_cert
        .verify_with_role(platform_ca_pk, Role::Editor)?;

    // 2. Verify EditRequest signature & 4-field transaction bindings
    let req = &bundle.request;
    verify_edit_request_binding(auth_cert, req)?;

    // 3. Check editor spatial & operational policy permissions
    auth_cert
        .policy
        .check_editor_permission(&req.editor_cert.user_id, &req.requested_region, &req.op)?;

    // 4. Verify input image matches req.r_old and submitted image matches req.r_new & deterministic op
    let padded_old = current_image.pad_to_layout(&auth_cert.layout)?;
    let actual_old_root = ContentTree::build(auth_cert.img_id, &padded_old)?.root();
    if actual_old_root != req.r_old {
        return Err(PqVeilError::ContentRootMismatch(
            "current image root does not match request.r_old".into(),
        ));
    }

    let submitted_img = RgbImage::new(
        bundle.edited_width,
        bundle.edited_height,
        bundle.edited_rgb_data.clone(),
    )?;
    verify_pixel_boundary(current_image, &submitted_img, &req.requested_region)?;

    // Phase 1 deterministic edit check (replaced by ZK proof verification in Phase 2)
    let expected_outcome = apply_edit(current_image, &req.requested_region, &req.op)?;
    if submitted_img != expected_outcome.edited_image {
        return Err(PqVeilError::PolicyViolation(
            "submitted edited image does not match deterministic reference operation".into(),
        ));
    }

    let padded_new = submitted_img.pad_to_layout(&auth_cert.layout)?;
    let actual_new_root = ContentTree::build(auth_cert.img_id, &padded_new)?.root();
    if actual_new_root != req.r_new {
        return Err(PqVeilError::ContentRootMismatch(
            "submitted image root does not match request.r_new".into(),
        ));
    }

    // 5. Adapt LCH randomness for all modified leaves to preserve R_auth
    let union_region = auth_cert.policy.union_editable_region(&auth_cert.layout)?;
    let mut next_randomness = current_randomness.clone();
    let mut adapted_randomness = BTreeMap::new();

    for &leaf_idx in &expected_outcome.write_leaves {
        let kind = &union_region.leaves[leaf_idx];
        if !kind.is_editable_leaf() {
            return Err(PqVeilError::UnauthorizedLeafEdit { leaf_idx });
        }
        let path = QuadPath::from_leaf_index(leaf_idx, auth_cert.layout.depth)?;
        let mask_hash = kind.mask_hash(auth_cert.layout.block_size);
        let tag = leaf_ch_tag(&auth_cert.img_id, &auth_cert.policy_id, &path, &mask_hash);

        let old_block = padded_old.extract_leaf(leaf_idx)?;
        let new_block = padded_new.extract_leaf(leaf_idx)?;
        let old_msg = hash_raw_block(&old_block);
        let new_msg = hash_raw_block(&new_block);

        let old_r = current_randomness.get(&leaf_idx).ok_or_else(|| {
            PqVeilError::IncompleteMaterial(format!("missing old randomness for leaf {leaf_idx}"))
        })?;
        let new_r = ch_sk.adapt(&auth_cert.policy.ch_pk, &tag, &old_msg, old_r, &new_msg)?;
        adapted_randomness.insert(leaf_idx, new_r.clone());
        next_randomness.insert(leaf_idx, new_r);
    }

    // 6. Sanity check: verify R_auth is strictly preserved after adaptation
    let rebuilt_auth = AuthTree::build(
        auth_cert.img_id,
        auth_cert.policy_id,
        &union_region,
        &auth_cert.policy.ch_pk,
        &padded_new,
        &next_randomness,
    )?;
    if rebuilt_auth.root() != auth_cert.r_auth {
        return Err(PqVeilError::AuthRootMismatch);
    }

    // 7. Sign EditReceipt binding (receipt_id, req_id, 4 fields, R_auth, adapted_randomness)
    let layout_hash = auth_cert.layout.layout_hash();
    let receipt_msg = encode_edit_receipt_payload(
        &receipt_id,
        &req.req_id,
        &auth_cert.img_id,
        &layout_hash,
        &auth_cert.policy_id,
        &auth_cert.r_auth,
        &req.r_old,
        &req.r_new,
        &adapted_randomness,
        &sanitizer_cert.user_id,
    );
    let sig_sanitizer = sanitizer_sk.sign(CTX_EDIT_RECEIPT, &receipt_msg)?;

    let receipt = EditReceipt {
        receipt_id,
        req_id: req.req_id.clone(),
        img_id: auth_cert.img_id,
        layout_hash,
        policy_id: auth_cert.policy_id,
        r_auth: auth_cert.r_auth,
        r_old: req.r_old,
        r_new: req.r_new,
        adapted_randomness,
        sanitizer_cert,
        sig_sanitizer,
    };

    Ok((receipt, next_randomness))
}

/// Step 4 (Verifier): Strict verification returning `Ok(VerifiedOriginal | VerifiedEdited)`
/// or a granular `Err(PqVeilError)` identifying the exact security violation.
pub fn verify_auth(
    platform_ca_pk: &MlDsaPublicKey,
    auth_cert: &AuthCert,
    current_image: &RgbImage,
    current_randomness: &BTreeMap<usize, LchRandomness>,
    steps: &[EditStep],
) -> Result<VerificationVerdict> {
    // 1. Verify AuthCert authenticity and policy integrity
    verify_auth_cert_only(platform_ca_pk, auth_cert)?;

    // 2. Rebuild both R_content and R_auth for the received image
    let padded = current_image.pad_to_layout(&auth_cert.layout)?;
    let r_current = ContentTree::build(auth_cert.img_id, &padded)?.root();
    let union_region = auth_cert.policy.union_editable_region(&auth_cert.layout)?;
    let rebuilt_auth = AuthTree::build(
        auth_cert.img_id,
        auth_cert.policy_id,
        &union_region,
        &auth_cert.policy.ch_pk,
        &padded,
        current_randomness,
    )?;
    if rebuilt_auth.root() != auth_cert.r_auth {
        return Err(PqVeilError::AuthRootMismatch);
    }

    // 3. No edit chain => image must match R_orig exactly
    if steps.is_empty() {
        if r_current == auth_cert.r_orig {
            return Ok(VerificationVerdict::VerifiedOriginal {
                img_id: auth_cert.img_id,
                r_orig: auth_cert.r_orig,
                r_auth: auth_cert.r_auth,
            });
        }
        return Err(PqVeilError::IncompleteMaterial(
            "image content differs from R_orig but no edit chain was provided".into(),
        ));
    }

    // 4. Verify each step in the edit chain and enforce contiguous version transitions
    let layout_hash = auth_cert.layout.layout_hash();
    let mut expected_old = auth_cert.r_orig;
    let mut seen_req_ids = BTreeSet::new();
    let mut seen_receipt_ids = BTreeSet::new();

    for step in steps {
        let req = &step.request;
        let rec = &step.receipt;

        if !seen_req_ids.insert(req.req_id.as_str()) {
            return Err(PqVeilError::BindingMismatch(format!(
                "duplicate req_id '{}' in edit chain",
                req.req_id
            )));
        }
        if !seen_receipt_ids.insert(rec.receipt_id.as_str()) {
            return Err(PqVeilError::BindingMismatch(format!(
                "duplicate receipt_id '{}' in edit chain",
                rec.receipt_id
            )));
        }

        req.editor_cert
            .verify_with_role(platform_ca_pk, Role::Editor)?;
        rec.sanitizer_cert
            .verify_with_role(platform_ca_pk, Role::Sanitizer)?;

        verify_edit_request_binding(auth_cert, req)?;
        auth_cert.policy.check_editor_permission(
            &req.editor_cert.user_id,
            &req.requested_region,
            &req.op,
        )?;

        // Cross-request & 4-field transaction binding checks between request and receipt
        if rec.req_id != req.req_id
            || rec.img_id != auth_cert.img_id
            || rec.layout_hash != layout_hash
            || rec.policy_id != auth_cert.policy_id
            || rec.r_auth != auth_cert.r_auth
            || rec.r_old != req.r_old
            || rec.r_new != req.r_new
        {
            return Err(PqVeilError::BindingMismatch(
                "EditReceipt transaction fields do not match EditRequest / AuthCert".into(),
            ));
        }

        // Contiguous version chain check: R_orig -> R_1 -> ... -> R_current
        if req.r_old != expected_old {
            return Err(PqVeilError::BindingMismatch(
                "broken version chain: step.r_old does not match previous content root".into(),
            ));
        }

        // Verify sanitizer ML-DSA signature over receipt
        let receipt_msg = encode_edit_receipt_payload(
            &rec.receipt_id,
            &rec.req_id,
            &rec.img_id,
            &rec.layout_hash,
            &rec.policy_id,
            &rec.r_auth,
            &rec.r_old,
            &rec.r_new,
            &rec.adapted_randomness,
            &rec.sanitizer_cert.user_id,
        );
        rec.sanitizer_cert
            .ml_dsa_pk
            .verify(CTX_EDIT_RECEIPT, &receipt_msg, &rec.sig_sanitizer)?;

        expected_old = rec.r_new;
    }

    if expected_old != r_current {
        return Err(PqVeilError::ContentRootMismatch(
            "final edit receipt r_new does not match current image content root".into(),
        ));
    }

    Ok(VerificationVerdict::VerifiedEdited {
        img_id: auth_cert.img_id,
        r_orig: auth_cert.r_orig,
        r_current,
        r_auth: auth_cert.r_auth,
        edit_count: steps.len(),
    })
}

/// Convenience wrapper returning the three-way verdict enum (ideal for Web UI responses).
pub fn verify_auth_verdict(
    platform_ca_pk: &MlDsaPublicKey,
    auth_cert: &AuthCert,
    current_image: &RgbImage,
    current_randomness: &BTreeMap<usize, LchRandomness>,
    steps: &[EditStep],
) -> VerificationVerdict {
    match verify_auth(
        platform_ca_pk,
        auth_cert,
        current_image,
        current_randomness,
        steps,
    ) {
        Ok(v) => v,
        Err(e) => VerificationVerdict::IncompleteOrInvalid {
            reason: e.to_string(),
        },
    }
}

pub(crate) fn verify_auth_cert_only(platform_ca_pk: &MlDsaPublicKey, auth_cert: &AuthCert) -> Result<()> {
    auth_cert
        .issuer_cert
        .verify_with_role(platform_ca_pk, Role::Issuer)?;
    auth_cert.policy.validate(&auth_cert.layout)?;
    if auth_cert.img_id != auth_cert.policy.img_id {
        return Err(PqVeilError::BindingMismatch(
            "AuthCert img_id does not match policy.img_id".into(),
        ));
    }
    if auth_cert.policy_id != auth_cert.policy.policy_id() {
        return Err(PqVeilError::BindingMismatch(
            "AuthCert policy_id does not match recomputed policy digest".into(),
        ));
    }
    let msg = encode_auth_cert_payload(
        &auth_cert.img_id,
        &auth_cert.layout.layout_hash(),
        &auth_cert.policy_id,
        &auth_cert.r_auth,
        &auth_cert.r_orig,
        &auth_cert.issuer_cert.user_id,
    );
    auth_cert
        .issuer_cert
        .ml_dsa_pk
        .verify(CTX_AUTH_CERT, &msg, &auth_cert.sig_issuer)
}

pub(crate) fn verify_edit_request_binding(auth_cert: &AuthCert, req: &EditRequest) -> Result<()> {
    req.requested_region.validate()?;
    req.op.validate()?;
    let layout_hash = auth_cert.layout.layout_hash();
    if req.img_id != auth_cert.img_id
        || req.layout_hash != layout_hash
        || req.policy_id != auth_cert.policy_id
        || req.requested_region.layout != auth_cert.layout
    {
        return Err(PqVeilError::BindingMismatch(
            "EditRequest binding fields do not match AuthCert".into(),
        ));
    }
    let msg = encode_edit_request_payload(
        &req.req_id,
        &req.img_id,
        &req.layout_hash,
        &req.policy_id,
        &req.editor_cert.user_id,
        &req.requested_region,
        &req.op,
        &req.r_old,
        &req.r_new,
    );
    req.editor_cert
        .ml_dsa_pk
        .verify(CTX_EDIT_REQUEST, &msg, &req.sig_editor)
}

fn is_region_subset(sub: &RegionMask, sup: &RegionMask) -> bool {
    if sub.layout != sup.layout || sub.leaves.len() != sup.leaves.len() {
        return false;
    }
    let b = sub.layout.block_size;
    for (sub_leaf, sup_leaf) in sub.leaves.iter().zip(sup.leaves.iter()) {
        match (sub_leaf, sup_leaf) {
            (LeafAuthKind::Immutable, _) => {}
            (_, LeafAuthKind::FullEditable) => {}
            (_, LeafAuthKind::Immutable) => return false,
            (LeafAuthKind::FullEditable, LeafAuthKind::PartialEditable(_)) => return false,
            (LeafAuthKind::PartialEditable(sm), LeafAuthKind::PartialEditable(pm)) => {
                for ly in 0..b {
                    for lx in 0..b {
                        if sm.get(lx, ly) && !pm.get(lx, ly) {
                            return false;
                        }
                    }
                }
            }
        }
    }
    true
}

// --- Deterministic length-prefixed canonical binary encoders ---

fn encode_region_mask_into(region: &RegionMask, out: &mut Vec<u8>) {
    out.extend_from_slice(&region.layout.layout_hash());
    out.extend_from_slice(&(region.leaves.len() as u64).to_le_bytes());
    for leaf in &region.leaves {
        match leaf {
            LeafAuthKind::Immutable => out.push(0),
            LeafAuthKind::FullEditable => out.push(1),
            LeafAuthKind::PartialEditable(m) => {
                out.push(2);
                out.extend_from_slice(&m.block_size.to_le_bytes());
                out.extend_from_slice(&(m.bits.len() as u64).to_le_bytes());
                out.extend_from_slice(&m.bits);
            }
        }
    }
}

fn encode_edit_op_into(op: &EditOp, out: &mut Vec<u8>) {
    match *op {
        EditOp::Redact { color } => {
            out.push(0);
            out.extend_from_slice(&color);
        }
        EditOp::BoxBlur { radius } => {
            out.push(1);
            out.extend_from_slice(&radius.to_le_bytes());
        }
        EditOp::Mosaic { cell_size } => {
            out.push(2);
            out.extend_from_slice(&cell_size.to_le_bytes());
        }
    }
}

fn encode_auth_cert_payload(
    img_id: &Digest,
    layout_hash: &Digest,
    policy_id: &Digest,
    r_auth: &Digest,
    r_orig: &Digest,
    issuer_id: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * 5 + 8 + issuer_id.len());
    out.extend_from_slice(img_id);
    out.extend_from_slice(layout_hash);
    out.extend_from_slice(policy_id);
    out.extend_from_slice(r_auth);
    out.extend_from_slice(r_orig);
    out.extend_from_slice(&(issuer_id.len() as u64).to_le_bytes());
    out.extend_from_slice(issuer_id.as_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn encode_edit_request_payload(
    req_id: &str,
    img_id: &Digest,
    layout_hash: &Digest,
    policy_id: &Digest,
    editor_id: &str,
    requested_region: &RegionMask,
    op: &EditOp,
    r_old: &Digest,
    r_new: &Digest,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(req_id.len() as u64).to_le_bytes());
    out.extend_from_slice(req_id.as_bytes());
    out.extend_from_slice(img_id);
    out.extend_from_slice(layout_hash);
    out.extend_from_slice(policy_id);
    out.extend_from_slice(&(editor_id.len() as u64).to_le_bytes());
    out.extend_from_slice(editor_id.as_bytes());
    encode_region_mask_into(requested_region, &mut out);
    encode_edit_op_into(op, &mut out);
    out.extend_from_slice(r_old);
    out.extend_from_slice(r_new);
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_edit_receipt_payload(
    receipt_id: &str,
    req_id: &str,
    img_id: &Digest,
    layout_hash: &Digest,
    policy_id: &Digest,
    r_auth: &Digest,
    r_old: &Digest,
    r_new: &Digest,
    adapted_randomness: &BTreeMap<usize, LchRandomness>,
    sanitizer_id: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(receipt_id.len() as u64).to_le_bytes());
    out.extend_from_slice(receipt_id.as_bytes());
    out.extend_from_slice(&(req_id.len() as u64).to_le_bytes());
    out.extend_from_slice(req_id.as_bytes());
    out.extend_from_slice(img_id);
    out.extend_from_slice(layout_hash);
    out.extend_from_slice(policy_id);
    out.extend_from_slice(r_auth);
    out.extend_from_slice(r_old);
    out.extend_from_slice(r_new);
    out.extend_from_slice(&(adapted_randomness.len() as u64).to_le_bytes());
    for (&leaf_idx, rand) in adapted_randomness {
        out.extend_from_slice(&(leaf_idx as u64).to_le_bytes());
        out.extend_from_slice(&(rand.r.len() as u64).to_le_bytes());
        for &v in &rand.r {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out.extend_from_slice(&(sanitizer_id.len() as u64).to_le_bytes());
    out.extend_from_slice(sanitizer_id.as_bytes());
    out
}
