//! Phase 3: Trusted Subtree Cache & Incremental Verification (`VerifyMode::CachedIncremental`).
//!
//! Aligns with Proposal §3.1(6) & §3.4(5):
//! - First-time full verification (`Full`) builds and authenticates the entire quadtree `ContentTree`
//!   and `AuthTree`, verifies the full edit chain, and populates a `TrustedImageCacheEntry` snapshot;
//! - Subsequent edits (`CachedIncremental`) reuse authenticated high-level subtree digests from the
//!   trusted cache, recomputing ONLY the delta-affected leaves `W_delta` and their `q` ancestor nodes
//!   (`O(t * log_4(n/t))`), while enforcing 100% identical security rejections on all tamper counterexamples.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use crate::auth_tree::AuthTree;
use crate::error::Result;
use crate::hash::Digest;
use crate::identity::Role;
use crate::image::RgbImage;
use crate::layout::QuadPath;
use crate::lch::LchRandomness;
use crate::protocol::{
    encode_edit_receipt_payload, verify_auth, verify_edit_request_binding, AuthCert, EditStep,
    VerificationVerdict,
};
use crate::sig::{MlDsaPublicKey, CTX_EDIT_RECEIPT};
use crate::tree::ContentTree;

/// Authenticated subtree snapshot persisted in the Verifier's trusted cache.
#[derive(Debug, Clone)]
pub struct TrustedImageCacheEntry {
    pub img_id: Digest,
    pub r_auth: Digest,
    pub policy_id: Digest,
    pub cached_ca_pk: MlDsaPublicKey,
    pub cached_auth_cert: AuthCert,
    pub cached_tree: ContentTree,
    pub cached_auth_tree: AuthTree,
    pub cached_image: RgbImage,
    pub cached_randomness: BTreeMap<usize, LchRandomness>,
    pub cached_prefix_steps: Vec<EditStep>,
    pub cached_step_count: usize,
    pub last_r_content: Digest,
    pub seen_req_ids: BTreeSet<String>,
    pub seen_receipt_ids: BTreeSet<String>,
}

impl TrustedImageCacheEntry {
    /// Approximate memory footprint of the cached quadtree digests (bytes).
    pub fn digest_cache_bytes(&self) -> usize {
        let content_nodes: usize = self.cached_tree.levels.iter().map(|l| l.len()).sum();
        let auth_nodes: usize = self.cached_auth_tree.levels.iter().map(|l| l.len()).sum();
        (content_nodes + auth_nodes) * 32
    }
}

/// Telemetry & verdict returned by `TrustedVerifyCache::verify_full_and_cache` / `verify_incremental`.
#[derive(Debug, Clone)]
pub struct IncrementalVerifyReport {
    pub verdict: VerificationVerdict,
    pub cache_hit: bool,
    pub total_leaves: usize,
    pub recomputed_leaves: usize,
    pub recomputed_internal_nodes: usize,
    pub reused_leaves: usize,
    pub verified_new_steps: usize,
    pub cache_digest_bytes: usize,
    pub elapsed_ms: f64,
}

/// Verifier-side trusted cache mapping `img_id -> TrustedImageCacheEntry`.
#[derive(Debug, Default)]
pub struct TrustedVerifyCache {
    entries: BTreeMap<Digest, TrustedImageCacheEntry>,
}

impl TrustedVerifyCache {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, img_id: &Digest) -> bool {
        self.entries.contains_key(img_id)
    }

    pub fn get(&self, img_id: &Digest) -> Option<&TrustedImageCacheEntry> {
        self.entries.get(img_id)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn remove(&mut self, img_id: &Digest) {
        self.entries.remove(img_id);
    }

    /// Run a full verification (`VerifyMode::Full`).
    /// When `commit_cache == true` and verification succeeds, populates/refreshes the trusted cache.
    pub fn verify_full_and_cache(
        &mut self,
        ca_pk: &MlDsaPublicKey,
        auth_cert: &AuthCert,
        candidate_img: &RgbImage,
        current_randomness: &BTreeMap<usize, LchRandomness>,
        steps: &[EditStep],
        commit_cache: bool,
    ) -> Result<IncrementalVerifyReport> {
        let t0 = Instant::now();
        let total_leaves = auth_cert.layout.num_leaves();
        let total_internal: usize = (0..auth_cert.layout.depth)
            .map(|l| 1usize << (2 * l))
            .sum();

        let verdict = match verify_auth(ca_pk, auth_cert, candidate_img, current_randomness, steps)
        {
            Ok(v) => v,
            Err(e) => {
                return Ok(IncrementalVerifyReport {
                    verdict: VerificationVerdict::IncompleteOrInvalid {
                        reason: e.to_string(),
                    },
                    cache_hit: false,
                    total_leaves,
                    recomputed_leaves: total_leaves,
                    recomputed_internal_nodes: total_internal,
                    reused_leaves: 0,
                    verified_new_steps: steps.len(),
                    cache_digest_bytes: 0,
                    elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                });
            }
        };

        let mut cache_digest_bytes = 0usize;
        if commit_cache
            && matches!(
                verdict,
                VerificationVerdict::VerifiedOriginal { .. }
                    | VerificationVerdict::VerifiedEdited { .. }
            )
        {
            let padded = candidate_img.pad_to_layout(&auth_cert.layout)?;
            let content_tree = ContentTree::build(auth_cert.img_id, &padded)?;
            let union = auth_cert.policy.union_editable_region(&auth_cert.layout)?;
            let auth_tree = AuthTree::build(
                auth_cert.img_id,
                auth_cert.policy_id,
                &union,
                &auth_cert.policy.ch_pk,
                &padded,
                current_randomness,
            )?;
            let seen_req_ids = steps.iter().map(|s| s.request.req_id.clone()).collect();
            let seen_receipt_ids = steps.iter().map(|s| s.receipt.receipt_id.clone()).collect();
            let entry = TrustedImageCacheEntry {
                img_id: auth_cert.img_id,
                r_auth: auth_cert.r_auth,
                policy_id: auth_cert.policy_id,
                cached_ca_pk: ca_pk.clone(),
                cached_auth_cert: auth_cert.clone(),
                last_r_content: content_tree.root(),
                cached_tree: content_tree,
                cached_auth_tree: auth_tree,
                cached_image: candidate_img.clone(),
                cached_randomness: current_randomness.clone(),
                cached_prefix_steps: steps.to_vec(),
                cached_step_count: steps.len(),
                seen_req_ids,
                seen_receipt_ids,
            };
            cache_digest_bytes = entry.digest_cache_bytes();
            self.entries.insert(auth_cert.img_id, entry);
        }

        Ok(IncrementalVerifyReport {
            verdict,
            cache_hit: false,
            total_leaves,
            recomputed_leaves: total_leaves,
            recomputed_internal_nodes: total_internal,
            reused_leaves: 0,
            verified_new_steps: steps.len(),
            cache_digest_bytes,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }

    /// Run a trusted-cache incremental verification (`VerifyMode::CachedIncremental`).
    ///
    /// - If no cache exists (or `steps.len() < cached_step_count`, e.g. `DropEditChain` /
    ///   `SkipIntermediateStep`), falls back cleanly to `verify_full_and_cache` so no security
    ///   counterexample can ever be bypassed;
    /// - If cache hits:
    ///   1. Verifies ONLY the delta steps `steps[cached_step_count..]` (identities, ML-DSA
    ///      signatures, 4-field transaction binding, policy permission, duplicate ID check);
    ///   2. Diffs `candidate_img` against `cached_image` to catch ANY unauthorized pixel tamper
    ///      outside `union_editable_region` without hashing untouched leaves, and diffs
    ///      `current_randomness` against `cached_randomness` to catch ANY randomness swap;
    ///   3. Incrementally updates ONLY the dirty leaves `W_delta` in `cached_tree` and
    ///      `cached_auth_tree`, reusing all unmodified subtrees in `O(t * log_4(n/t))`;
    ///   4. Verifies `R_new` consistency and `R_auth` invariance, then advances the cache
    ///      when `commit_cache == true`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_incremental(
        &mut self,
        ca_pk: &MlDsaPublicKey,
        auth_cert: &AuthCert,
        candidate_img: &RgbImage,
        current_randomness: &BTreeMap<usize, LchRandomness>,
        steps: &[EditStep],
        commit_cache: bool,
    ) -> Result<IncrementalVerifyReport> {
        let t0 = Instant::now();

        let cached = match self.entries.get(&auth_cert.img_id) {
            Some(e)
                if e.r_auth == auth_cert.r_auth
                    && e.policy_id == auth_cert.policy_id
                    && e.cached_ca_pk == *ca_pk
                    && e.cached_auth_cert == *auth_cert
                    && steps.len() >= e.cached_step_count
                    && steps[..e.cached_step_count] == e.cached_prefix_steps[..] =>
            {
                e.clone()
            }
            _ => {
                return self.verify_full_and_cache(
                    ca_pk,
                    auth_cert,
                    candidate_img,
                    current_randomness,
                    steps,
                    commit_cache,
                );
            }
        };

        let layout = &auth_cert.layout;
        let depth = layout.depth;
        let b = layout.block_size;
        let total_leaves = layout.num_leaves();
        let cache_digest_bytes = cached.digest_cache_bytes();

        let reject = |reason: String,
                      recomputed_leaves: usize,
                      recomputed_internal_nodes: usize,
                      verified_new_steps: usize| {
            Ok(IncrementalVerifyReport {
                verdict: VerificationVerdict::IncompleteOrInvalid { reason },
                cache_hit: true,
                total_leaves,
                recomputed_leaves,
                recomputed_internal_nodes,
                reused_leaves: total_leaves.saturating_sub(recomputed_leaves),
                verified_new_steps,
                cache_digest_bytes,
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            })
        };

        if candidate_img.width != cached.cached_image.width
            || candidate_img.height != cached.cached_image.height
        {
            return reject(
                "candidate image dimensions mismatch cached layout".into(),
                0,
                0,
                0,
            );
        }

        let union = match auth_cert.policy.union_editable_region(layout) {
            Ok(u) => u,
            Err(e) => return reject(e.to_string(), 0, 0, 0),
        };

        // 1. Validate ONLY newly appended delta steps `steps[cached_step_count..]`.
        let new_steps = &steps[cached.cached_step_count..];
        let layout_hash = layout.layout_hash();
        let mut expected_prev_root = cached.last_r_content;
        let mut seen_req_ids = cached.seen_req_ids.clone();
        let mut seen_receipt_ids = cached.seen_receipt_ids.clone();
        let mut declared_delta_leaves: BTreeSet<usize> = BTreeSet::new();

        for step in new_steps {
            let req = &step.request;
            let rec = &step.receipt;

            if !seen_req_ids.insert(req.req_id.clone()) {
                return reject(
                    format!("duplicate req_id '{}' in incremental edit chain", req.req_id),
                    0,
                    0,
                    new_steps.len(),
                );
            }
            if !seen_receipt_ids.insert(rec.receipt_id.clone()) {
                return reject(
                    format!(
                        "duplicate receipt_id '{}' in incremental edit chain",
                        rec.receipt_id
                    ),
                    0,
                    0,
                    new_steps.len(),
                );
            }

            if let Err(e) = req.editor_cert.verify_with_role(ca_pk, Role::Editor) {
                return reject(e.to_string(), 0, 0, new_steps.len());
            }
            if let Err(e) = rec.sanitizer_cert.verify_with_role(ca_pk, Role::Sanitizer) {
                return reject(e.to_string(), 0, 0, new_steps.len());
            }
            if let Err(e) = verify_edit_request_binding(auth_cert, req) {
                return reject(e.to_string(), 0, 0, new_steps.len());
            }
            if let Err(e) = auth_cert.policy.check_editor_permission(
                &req.editor_cert.user_id,
                &req.requested_region,
                &req.op,
            ) {
                return reject(e.to_string(), 0, 0, new_steps.len());
            }

            if rec.req_id != req.req_id
                || rec.img_id != auth_cert.img_id
                || rec.layout_hash != layout_hash
                || rec.policy_id != auth_cert.policy_id
                || rec.r_auth != auth_cert.r_auth
                || rec.r_old != req.r_old
                || rec.r_new != req.r_new
            {
                return reject(
                    "incremental delta step transaction binding mismatch".into(),
                    0,
                    0,
                    new_steps.len(),
                );
            }

            if req.r_old != expected_prev_root {
                return reject(
                    "incremental chain continuity broken (step.r_old != cached root)".into(),
                    0,
                    0,
                    new_steps.len(),
                );
            }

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
            if let Err(e) = rec.sanitizer_cert.ml_dsa_pk.verify(
                CTX_EDIT_RECEIPT,
                &receipt_msg,
                &rec.sig_sanitizer,
            ) {
                return reject(e.to_string(), 0, 0, new_steps.len());
            }

            for &leaf_idx in rec.adapted_randomness.keys() {
                declared_delta_leaves.insert(leaf_idx);
            }
            expected_prev_root = rec.r_new;
        }

        // 2. Fast row-slice diff against cached authenticated image to detect ANY modified leaf
        //    (catches TamperImmutablePixel & TamperBoundaryReadonlyPixel without hashing untouched leaves).
        let mut dirty_leaves: BTreeSet<usize> = declared_delta_leaves;
        let w = candidate_img.width as usize;
        let h = candidate_img.height as usize;
        let old_data = &cached.cached_image.data;
        let new_data = &candidate_img.data;

        for y in 0..h {
            let row_off = y * w * 3;
            if old_data[row_off..row_off + w * 3] == new_data[row_off..row_off + w * 3] {
                continue;
            }
            for x in 0..w {
                let off = row_off + x * 3;
                if old_data[off..off + 3] != new_data[off..off + 3] {
                    let bx = (x as u32) / b;
                    let by = (y as u32) / b;
                    let leaf_idx = QuadPath::from_leaf_coords(bx, by, depth)?.to_leaf_index();
                    let lx = (x as u32) % b;
                    let ly = (y as u32) % b;
                    if !union.leaves[leaf_idx].is_pixel_editable(lx, ly) {
                        return reject(
                            format!(
                                "incremental check detected unauthorized pixel tamper at ({x}, {y}) in leaf {leaf_idx}"
                            ),
                            0,
                            0,
                            new_steps.len(),
                        );
                    }
                    dirty_leaves.insert(leaf_idx);
                }
            }
        }

        // Also detect ANY changed or removed LCH randomness entry (catches SwapLeafRandomness!).
        for (&leaf_idx, r_cur) in current_randomness {
            if cached.cached_randomness.get(&leaf_idx) != Some(r_cur) {
                dirty_leaves.insert(leaf_idx);
            }
        }
        for &leaf_idx in cached.cached_randomness.keys() {
            if !current_randomness.contains_key(&leaf_idx) {
                dirty_leaves.insert(leaf_idx);
            }
        }

        // 3. Incrementally update ONLY the dirty leaves in `cached_tree` (O(t * log_4(n/t))).
        let padded = candidate_img.pad_to_layout(layout)?;
        let mut content_tree = cached.cached_tree.clone();
        let mut updates: Vec<(usize, Vec<u8>)> = Vec::with_capacity(dirty_leaves.len());
        for &leaf_idx in &dirty_leaves {
            updates.push((leaf_idx, padded.extract_leaf(leaf_idx)?));
        }

        let (new_content_root, recomputed_internal_nodes) = if updates.is_empty() {
            (content_tree.root(), 0)
        } else {
            content_tree.update_leaves(&updates)?
        };

        if new_content_root != expected_prev_root {
            return reject(
                "incremental content root does not match latest edit receipt r_new".into(),
                updates.len(),
                recomputed_internal_nodes,
                new_steps.len(),
            );
        }

        // 4. Incrementally verify LCH stable auth leaf hashes ONLY for dirty editable leaves.
        let mut auth_tree = cached.cached_auth_tree.clone();
        let mut auth_updates: Vec<(usize, Digest)> = Vec::new();
        for &(leaf_idx, ref block_bytes) in &updates {
            let path = QuadPath::from_leaf_index(leaf_idx, depth)?;
            let kind = &union.leaves[leaf_idx];
            if kind.is_editable_leaf() {
                let h_leaf = match AuthTree::hash_leaf(
                    &auth_cert.img_id,
                    &auth_cert.policy_id,
                    &path,
                    kind,
                    b,
                    block_bytes,
                    &auth_cert.policy.ch_pk,
                    current_randomness.get(&leaf_idx),
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        return reject(
                            e.to_string(),
                            updates.len(),
                            recomputed_internal_nodes,
                            new_steps.len(),
                        );
                    }
                };
                auth_updates.push((leaf_idx, h_leaf));
            }
        }

        let new_r_auth = if auth_updates.is_empty() {
            auth_tree.root()
        } else {
            auth_tree.update_leaf_hashes(&auth_updates)?.0
        };

        if new_r_auth != auth_cert.r_auth {
            return reject(
                "incremental R_auth mismatch (LCH randomness tampered or swapped)".into(),
                updates.len(),
                recomputed_internal_nodes,
                new_steps.len(),
            );
        }

        let verdict = if steps.is_empty() {
            VerificationVerdict::VerifiedOriginal {
                img_id: auth_cert.img_id,
                r_orig: auth_cert.r_orig,
                r_auth: auth_cert.r_auth,
            }
        } else {
            VerificationVerdict::VerifiedEdited {
                img_id: auth_cert.img_id,
                r_orig: auth_cert.r_orig,
                r_current: new_content_root,
                r_auth: auth_cert.r_auth,
                edit_count: steps.len(),
            }
        };

        if commit_cache {
            self.entries.insert(
                auth_cert.img_id,
                TrustedImageCacheEntry {
                    img_id: auth_cert.img_id,
                    r_auth: auth_cert.r_auth,
                    policy_id: auth_cert.policy_id,
                    cached_ca_pk: ca_pk.clone(),
                    cached_auth_cert: auth_cert.clone(),
                    cached_tree: content_tree,
                    cached_auth_tree: auth_tree,
                    cached_image: candidate_img.clone(),
                    cached_randomness: current_randomness.clone(),
                    cached_prefix_steps: steps.to_vec(),
                    cached_step_count: steps.len(),
                    last_r_content: new_content_root,
                    seen_req_ids,
                    seen_receipt_ids,
                },
            );
        }

        Ok(IncrementalVerifyReport {
            verdict,
            cache_hit: true,
            total_leaves,
            recomputed_leaves: updates.len(),
            recomputed_internal_nodes,
            reused_leaves: total_leaves.saturating_sub(updates.len()),
            verified_new_steps: new_steps.len(),
            cache_digest_bytes,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{IdentityAuthority, Role};
    use crate::layout::{ImageLayout, RegionMask};
    use crate::lch::{LchKeyPair, LchParams};
    use crate::ops::EditOp;
    use crate::protocol::{
        create_edit_bundle, derive_img_id, sanitize_edit, sign_auth, EditorRule, OpRule,
        RegionPolicy,
    };

    fn sample_img(w: u32, h: u32) -> RgbImage {
        RgbImage::from_fn(w, h, |x, y| {
            [
                ((x * 13 + y * 5) % 256) as u8,
                ((x * 3 + y * 17) % 256) as u8,
                ((x * 7 + y * 11) % 256) as u8,
            ]
        })
        .unwrap()
    }

    #[test]
    fn incremental_cache_hit_and_all_tamper_counterexamples_rejected() {
        let ca = IdentityAuthority::new().unwrap();
        let (issuer_cert, issuer_sk) = ca.issue_identity("issuer", Role::Issuer, 100).unwrap();
        let (editor_cert, editor_sk) = ca.issue_identity("editor", Role::Editor, 101).unwrap();
        let (sanitizer_cert, sanitizer_sk) =
            ca.issue_identity("sanitizer", Role::Sanitizer, 102).unwrap();

        let img0 = sample_img(64, 64);
        let layout = ImageLayout::for_image(64, 64, 8).unwrap(); // 64 leaves, depth=3
        let img_id = derive_img_id(&issuer_cert.ml_dsa_pk, b"p3-cache-test", &layout.layout_hash());
        let lch_kp = LchKeyPair::generate(LchParams::fast_test()).unwrap();

        // Authorize [12, 36) x [12, 36)
        let allowed_region = RegionMask::from_rect(layout.clone(), 12, 12, 36, 36);
        let policy = RegionPolicy {
            img_id,
            layout_hash: layout.layout_hash(),
            rules: vec![EditorRule {
                editor_id: "editor".into(),
                allowed_region,
                allowed_ops: vec![
                    OpRule::Redact,
                    OpRule::BoxBlur { max_radius: 2 },
                    OpRule::Mosaic { max_cell_size: 4 },
                ],
            }],
            ch_pk: lch_kp.pk.clone(),
        };

        let (auth_cert, rand0) = sign_auth(
            ca.public_key(),
            issuer_cert,
            &issuer_sk,
            &img0,
            layout.clone(),
            policy,
        )
        .unwrap();

        let mut cache = TrustedVerifyCache::new();

        // 1. First Full verification on original image populates cache
        let rep0 = cache
            .verify_full_and_cache(ca.public_key(), &auth_cert, &img0, &rand0, &[], true)
            .unwrap();
        assert!(matches!(rep0.verdict, VerificationVerdict::VerifiedOriginal { .. }));
        assert!(!rep0.cache_hit);
        assert_eq!(rep0.recomputed_leaves, 64);
        assert!(cache.contains(&img_id));

        // 2. Edit 1 on [16, 24) x [16, 24) (only 1 leaf out of 64!)
        let req1_region = RegionMask::from_rect(layout.clone(), 16, 16, 24, 24);
        let bundle1 = create_edit_bundle(
            "req-1",
            &auth_cert,
            editor_cert.clone(),
            &editor_sk,
            &img0,
            req1_region,
            EditOp::Redact { color: [0, 0, 0] },
        )
        .unwrap();
        let (rec1, rand1) = sanitize_edit(
            "rec-1",
            ca.public_key(),
            &auth_cert,
            sanitizer_cert.clone(),
            &sanitizer_sk,
            &lch_kp.sk,
            &img0,
            &rand0,
            &bundle1,
        )
        .unwrap();
        let img1 = RgbImage::new(
            bundle1.edited_width,
            bundle1.edited_height,
            bundle1.edited_rgb_data.clone(),
        )
        .unwrap();
        let step1 = EditStep {
            request: bundle1.request,
            receipt: rec1,
        };

        let rep1 = cache
            .verify_incremental(
                ca.public_key(),
                &auth_cert,
                &img1,
                &rand1,
                std::slice::from_ref(&step1),
                true,
            )
            .unwrap();
        assert!(matches!(
            rep1.verdict,
            VerificationVerdict::VerifiedEdited { edit_count: 1, .. }
        ));
        assert!(rep1.cache_hit);
        assert_eq!(rep1.recomputed_leaves, 1);
        assert_eq!(rep1.reused_leaves, 63);
        assert_eq!(rep1.recomputed_internal_nodes, 3); // depth=3, single leaf path
        assert_eq!(rep1.verified_new_steps, 1);

        // 3. Edit 2 on [24, 32) x [24, 32) (another 1 leaf out of 64!)
        let req2_region = RegionMask::from_rect(layout.clone(), 24, 24, 32, 32);
        let bundle2 = create_edit_bundle(
            "req-2",
            &auth_cert,
            editor_cert,
            &editor_sk,
            &img1,
            req2_region,
            EditOp::Mosaic { cell_size: 4 },
        )
        .unwrap();
        let (rec2, rand2) = sanitize_edit(
            "rec-2",
            ca.public_key(),
            &auth_cert,
            sanitizer_cert,
            &sanitizer_sk,
            &lch_kp.sk,
            &img1,
            &rand1,
            &bundle2,
        )
        .unwrap();
        let img2 = RgbImage::new(
            bundle2.edited_width,
            bundle2.edited_height,
            bundle2.edited_rgb_data.clone(),
        )
        .unwrap();
        let step2 = EditStep {
            request: bundle2.request,
            receipt: rec2,
        };
        let steps = vec![step1.clone(), step2.clone()];

        let rep2 = cache
            .verify_incremental(ca.public_key(), &auth_cert, &img2, &rand2, &steps, true)
            .unwrap();
        assert!(matches!(
            rep2.verdict,
            VerificationVerdict::VerifiedEdited { edit_count: 2, .. }
        ));
        assert!(rep2.cache_hit);
        assert_eq!(rep2.recomputed_leaves, 1);
        assert_eq!(rep2.reused_leaves, 63);
        assert_eq!(rep2.verified_new_steps, 1);

        // 4. Security Counterexample A: TamperImmutablePixel at (0, 0) (commit_cache = false)
        let mut tampered_imm = img2.clone();
        let p = tampered_imm.get_pixel(0, 0);
        tampered_imm.set_pixel(0, 0, [p[0] ^ 0xFF, p[1], p[2]]);
        let rep_imm = cache
            .verify_incremental(
                ca.public_key(),
                &auth_cert,
                &tampered_imm,
                &rand2,
                &steps,
                false,
            )
            .unwrap();
        assert!(matches!(
            rep_imm.verdict,
            VerificationVerdict::IncompleteOrInvalid { .. }
        ));

        // 5. Security Counterexample B: TamperBoundaryReadonlyPixel at (10, 10) inside partial leaf (1,1)
        let mut tampered_bnd = img2.clone();
        let p2 = tampered_bnd.get_pixel(10, 10);
        tampered_bnd.set_pixel(10, 10, [p2[0] ^ 0x55, p2[1], p2[2]]);
        let rep_bnd = cache
            .verify_incremental(
                ca.public_key(),
                &auth_cert,
                &tampered_bnd,
                &rand2,
                &steps,
                false,
            )
            .unwrap();
        assert!(matches!(
            rep_bnd.verdict,
            VerificationVerdict::IncompleteOrInvalid { .. }
        ));

        // 6. Security Counterexample C: SwapLeafRandomness between two editable leaves
        let mut swapped_rand = rand2.clone();
        let keys: Vec<usize> = swapped_rand.keys().copied().collect();
        let r_a = swapped_rand.get(&keys[0]).unwrap().clone();
        let r_b = swapped_rand.get(&keys[1]).unwrap().clone();
        swapped_rand.insert(keys[0], r_b);
        swapped_rand.insert(keys[1], r_a);
        let rep_swap = cache
            .verify_incremental(
                ca.public_key(),
                &auth_cert,
                &img2,
                &swapped_rand,
                &steps,
                false,
            )
            .unwrap();
        assert!(matches!(
            rep_swap.verdict,
            VerificationVerdict::IncompleteOrInvalid { .. }
        ));

        // 7. Security Counterexample D: DropEditChain (falls back cleanly and rejects)
        let rep_drop = cache
            .verify_incremental(ca.public_key(), &auth_cert, &img2, &rand2, &[], false)
            .unwrap();
        assert!(matches!(
            rep_drop.verdict,
            VerificationVerdict::IncompleteOrInvalid { .. }
        ));

        // 8. Security Counterexample E: SkipIntermediateStep (steps = [step2])
        let rep_skip = cache
            .verify_incremental(
                ca.public_key(),
                &auth_cert,
                &img2,
                &rand2,
                std::slice::from_ref(&step2),
                false,
            )
            .unwrap();
        assert!(matches!(
            rep_skip.verdict,
            VerificationVerdict::IncompleteOrInvalid { .. }
        ));

        // 9. Security Counterexample F: Tamper AuthCert policy.rules while keeping policy_id unchanged
        let mut forged_cert = auth_cert.clone();
        forged_cert.policy.rules[0].allowed_region =
            RegionMask::from_rect(layout.clone(), 0, 0, 64, 64);
        let rep_forged_cert = cache
            .verify_incremental(ca.public_key(), &forged_cert, &img2, &rand2, &steps, false)
            .unwrap();
        assert!(!rep_forged_cert.cache_hit);
        assert!(matches!(
            rep_forged_cert.verdict,
            VerificationVerdict::IncompleteOrInvalid { .. }
        ));

        // 10. Security Counterexample G: Tamper historical prefix step[0] while keeping steps.len() unchanged
        let mut tampered_prefix = steps.clone();
        tampered_prefix[0].request.req_id = "req-1-forged".into();
        let rep_prefix = cache
            .verify_incremental(
                ca.public_key(),
                &auth_cert,
                &img2,
                &rand2,
                &tampered_prefix,
                false,
            )
            .unwrap();
        assert!(!rep_prefix.cache_hit);
        assert!(matches!(
            rep_prefix.verdict,
            VerificationVerdict::IncompleteOrInvalid { .. }
        ));
    }
}
