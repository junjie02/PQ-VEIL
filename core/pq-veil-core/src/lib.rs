pub mod auth_tree;
pub mod cache;
pub mod error;
pub mod hash;
pub mod identity;
pub mod image;
pub mod layout;
pub mod lch;
pub mod mlch;
pub mod ops;
pub mod protocol;
pub mod sig;
pub mod tree;

#[cfg(test)]
mod tests {
    use crate::error::PqVeilError;
    use crate::hash::{hash_tagged, DOMAIN_IMG_ID};
    use crate::image::RgbImage;
    use crate::layout::{ImageLayout, LeafAuthKind, QuadPath, RegionMask};
    use crate::ops::{apply_edit, verify_pixel_boundary, EditOp};
    use crate::tree::ContentTree;

    fn sample_image(w: u32, h: u32) -> RgbImage {
        RgbImage::from_fn(w, h, |x, y| {
            [
                ((x * 7 + y * 3) % 256) as u8,
                ((x * 5 + y * 11) % 256) as u8,
                ((x + y * 13) % 256) as u8,
            ]
        })
        .unwrap()
    }

    #[test]
    fn quad_path_roundtrip_coords_and_index() {
        let depth = 4;
        let side = 1u32 << depth;
        for by in 0..side {
            for bx in 0..side {
                let p = QuadPath::from_leaf_coords(bx, by, depth).unwrap();
                assert_eq!(p.to_leaf_coords(), (bx, by));
                let idx = p.to_leaf_index();
                let p2 = QuadPath::from_leaf_index(idx, depth).unwrap();
                assert_eq!(p, p2);
            }
        }
    }

    #[test]
    fn region_mask_distinguishes_full_partial_and_immutable_leaves() {
        // 64x64 image with 16x16 blocks => 4x4 grid, depth = 2
        let layout = ImageLayout::for_image(64, 64, 16).unwrap();
        assert_eq!(layout.depth, 2);
        assert_eq!(layout.num_leaves(), 16);

        // Rectangle [0, 32) x [0, 20):
        // - Top-left 2 blocks (0,0) and (1,0) are FullEditable (all 16x16 inside)
        // - Blocks (0,1) and (1,1) are PartialEditable (only y in 16..20 editable)
        // - All other 12 blocks are Immutable
        let region = RegionMask::from_rect(layout.clone(), 0, 0, 32, 20);
        let p_tl = QuadPath::from_leaf_coords(0, 0, 2).unwrap().to_leaf_index();
        let p_bl_boundary = QuadPath::from_leaf_coords(0, 1, 2).unwrap().to_leaf_index();
        let p_br = QuadPath::from_leaf_coords(3, 3, 2).unwrap().to_leaf_index();

        assert!(matches!(region.leaves[p_tl], LeafAuthKind::FullEditable));
        assert!(matches!(
            region.leaves[p_bl_boundary],
            LeafAuthKind::PartialEditable(_)
        ));
        assert!(matches!(region.leaves[p_br], LeafAuthKind::Immutable));

        let (full_subtrees, partial_leaves) = region.compact_representation();
        assert_eq!(full_subtrees.len(), 2);
        assert_eq!(partial_leaves.len(), 2);
    }

    #[test]
    fn incremental_content_tree_update_matches_full_rebuild_and_eq3_bound() {
        let img = sample_image(64, 64);
        let layout = ImageLayout::for_image(64, 64, 8).unwrap(); // depth = 3, 64 leaves
        let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"test-img-1"]);

        let padded_orig = img.pad_to_layout(&layout).unwrap();
        let mut tree = ContentTree::build(img_id, &padded_orig).unwrap();
        let root_orig = tree.root();

        // Region spanning a non-aligned box [12, 28) x [12, 28) with BoxBlur radius = 2
        let region = RegionMask::from_rect(layout.clone(), 12, 12, 28, 28);
        let outcome = apply_edit(&img, &region, &EditOp::BoxBlur { radius: 2 }).unwrap();

        // Boundary check must pass
        verify_pixel_boundary(&img, &outcome.edited_image, &region).unwrap();

        let padded_new = outcome.edited_image.pad_to_layout(&layout).unwrap();
        let full_new_tree = ContentTree::build(img_id, &padded_new).unwrap();

        // Incrementally update only write_leaves
        let updates: Vec<(usize, Vec<u8>)> = outcome
            .write_leaves
            .iter()
            .map(|&idx| (idx, padded_new.extract_leaf(idx).unwrap()))
            .collect();
        let (inc_root, recomputed_internal) = tree.update_leaves(&updates).unwrap();

        assert_ne!(root_orig, inc_root);
        assert_eq!(inc_root, full_new_tree.root());

        // Verify proposal Eq. 3 upper bound: q <= sum_{l=0}^{d-1} min(4^l, t)
        let t = outcome.write_leaves.len();
        let eq3_upper: usize = (0..layout.depth).map(|l| (1usize << (2 * l)).min(t)).sum();
        assert!(recomputed_internal <= eq3_upper);

        // Verify Merkle proof for a modified leaf and an unmodified leaf
        let mod_leaf = outcome.write_leaves[0];
        let proof = tree.merkle_proof(mod_leaf).unwrap();
        let block = padded_new.extract_leaf(mod_leaf).unwrap();
        ContentTree::verify_merkle_proof(&img_id, &inc_root, &block, &proof).unwrap();

        // Tampered block must fail Merkle proof
        let mut bad_block = block.clone();
        bad_block[0] ^= 0xFF;
        assert_eq!(
            ContentTree::verify_merkle_proof(&img_id, &inc_root, &bad_block, &proof),
            Err(PqVeilError::InvalidProof)
        );
    }

    #[test]
    fn counterexample_out_of_bounds_pixel_write_rejected() {
        let img = sample_image(32, 32);
        let layout = ImageLayout::for_image(32, 32, 8).unwrap();
        // Editable only in [2, 6) x [2, 6) inside leaf (0,0)
        let region = RegionMask::from_rect(layout, 2, 2, 6, 6);

        // Case 1: Tamper a read-only pixel inside the SAME partial editable leaf (0,0)
        let mut bad_pixel = img.clone();
        let px = bad_pixel.get_pixel(0, 0);
        bad_pixel.set_pixel(0, 0, [px[0].wrapping_add(1), px[1], px[2]]);
        assert!(matches!(
            verify_pixel_boundary(&img, &bad_pixel, &region),
            Err(PqVeilError::UnauthorizedPixelWrite { x: 0, y: 0, .. })
        ));

        // Case 2: Tamper a pixel in an Immutable leaf (3,3)
        let mut bad_leaf = img.clone();
        let px2 = bad_leaf.get_pixel(30, 30);
        bad_leaf.set_pixel(30, 30, [px2[0].wrapping_add(1), px2[1], px2[2]]);
        assert!(matches!(
            verify_pixel_boundary(&img, &bad_leaf, &region),
            Err(PqVeilError::UnauthorizedLeafEdit { .. })
        ));
    }

    #[test]
    fn ml_dsa_sign_verify_and_context_separation() {
        use crate::sig::{MlDsaKeyPair, CTX_AUTH_CERT, CTX_EDIT_REQUEST};

        let kp = MlDsaKeyPair::generate().unwrap();
        let msg = b"pq-veil-test-message";
        let sig = kp.sign(CTX_AUTH_CERT, msg).unwrap();

        // Valid verification
        kp.pk.verify(CTX_AUTH_CERT, msg, &sig).unwrap();

        // Cross-context replay must fail
        assert_eq!(
            kp.pk.verify(CTX_EDIT_REQUEST, msg, &sig),
            Err(PqVeilError::InvalidSignature)
        );

        // Tampered message must fail
        assert_eq!(
            kp.pk.verify(CTX_AUTH_CERT, b"pq-veil-tampered", &sig),
            Err(PqVeilError::InvalidSignature)
        );

        // Wrong public key must fail
        let other = MlDsaKeyPair::generate().unwrap();
        assert_eq!(
            other.pk.verify(CTX_AUTH_CERT, msg, &sig),
            Err(PqVeilError::InvalidSignature)
        );
    }

    #[test]
    fn platform_identity_issuance_and_role_forgery_rejected() {
        use crate::identity::{IdentityAuthority, Role};

        let ca = IdentityAuthority::new().unwrap();
        let (editor_cert, editor_sk) = ca
            .issue_identity("editor_alice", Role::Editor, 1_765_700_000)
            .unwrap();

        // Valid certificate & role check
        editor_cert
            .verify_with_role(ca.public_key(), Role::Editor)
            .unwrap();

        // Offline signing by editor using the issued secret key works
        let sig = editor_sk
            .sign(crate::sig::CTX_EDIT_REQUEST, b"req-1")
            .unwrap();
        editor_cert
            .ml_dsa_pk
            .verify(crate::sig::CTX_EDIT_REQUEST, b"req-1", &sig)
            .unwrap();

        // Counterexample 1: Role escalation (Editor -> Issuer) must fail
        let mut forged_role = editor_cert.clone();
        forged_role.role = Role::Issuer;
        assert!(matches!(
            forged_role.verify(ca.public_key()),
            Err(PqVeilError::InvalidIdentity(_))
        ));

        // Counterexample 2: Identity spoofing (changing user_id) must fail
        let mut spoofed_id = editor_cert.clone();
        spoofed_id.user_id = "issuer_bob".into();
        assert!(matches!(
            spoofed_id.verify(ca.public_key()),
            Err(PqVeilError::InvalidIdentity(_))
        ));

        // Counterexample 3: Expecting wrong role must fail even if cert is valid
        assert!(matches!(
            editor_cert.verify_with_role(ca.public_key(), Role::Issuer),
            Err(PqVeilError::InvalidIdentity(_))
        ));
    }

    #[test]
    fn update_leaves_is_atomic_on_error() {
        let img = sample_image(32, 32);
        let layout = ImageLayout::for_image(32, 32, 16).unwrap(); // 4 leaves
        let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"atomic-test"]);
        let padded = img.pad_to_layout(&layout).unwrap();
        let mut tree = ContentTree::build(img_id, &padded).unwrap();
        let snapshot = tree.clone();

        // First update is valid, second update has out-of-bounds index => must fail without mutating tree
        let valid_block = vec![42u8; layout.leaf_byte_len()];
        let err = tree.update_leaves(&[(0, valid_block), (99, vec![0u8; layout.leaf_byte_len()])]);
        assert!(matches!(err, Err(PqVeilError::LeafOutOfBounds { index: 99, .. })));
        assert_eq!(tree, snapshot);
    }

    #[test]
    fn malformed_boundary_mask_rejected_without_panic() {
        use crate::layout::BoundaryMask;

        let img = sample_image(16, 16);
        let layout = ImageLayout::for_image(16, 16, 8).unwrap();
        let mut region = RegionMask::from_rect(layout, 2, 2, 6, 6);
        // Corrupt the first leaf's mask by truncating its bit vector
        region.leaves[0] = LeafAuthKind::PartialEditable(BoundaryMask {
            block_size: 8,
            bits: vec![0u8; 2], // should be 8 bytes for 8x8
        });

        assert!(matches!(region.validate(), Err(PqVeilError::InvalidLayout(_))));
        assert!(matches!(
            apply_edit(&img, &region, &EditOp::Redact { color: [0, 0, 0] }),
            Err(PqVeilError::InvalidLayout(_))
        ));
    }

    #[test]
    fn mosaic_cached_and_depth_zero_tree_work() {
        // depth = 0 (single 8x8 leaf)
        let img = sample_image(8, 8);
        let layout = ImageLayout::for_image(8, 8, 8).unwrap();
        assert_eq!(layout.depth, 0);
        assert_eq!(layout.num_leaves(), 1);

        let region = RegionMask::from_rect(layout.clone(), 0, 0, 8, 8);
        let outcome = apply_edit(&img, &region, &EditOp::Mosaic { cell_size: 4 }).unwrap();
        // All pixels in cell (0,0) -> [0..4, 0..4) must share the exact same RGB value
        let first = outcome.edited_image.get_pixel(0, 0);
        for y in 0..4 {
            for x in 0..4 {
                assert_eq!(outcome.edited_image.get_pixel(x, y), first);
            }
        }

        let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"depth-zero"]);
        let padded = outcome.edited_image.pad_to_layout(&layout).unwrap();
        let tree = ContentTree::build(img_id, &padded).unwrap();
        let proof = tree.merkle_proof(0).unwrap();
        ContentTree::verify_merkle_proof(&img_id, &tree.root(), &padded.extract_leaf(0).unwrap(), &proof).unwrap();
    }

    #[test]
    fn lch_hash_adapt_and_repeated_20_edits_stability() {
        use crate::hash::DOMAIN_CH_TAG;
        use crate::lch::{LchKeyPair, LchParams, LchRandomness};

        let params = LchParams::fast_test();
        let kp = LchKeyPair::generate(params.clone()).unwrap();
        let tag = hash_tagged(DOMAIN_CH_TAG, &[b"img-1", b"policy-1", b"path-0-1"]);

        let mut cur_msg = hash_tagged(b"TEST:block", &[b"original-leaf-pixels"]);
        let mut cur_r = LchRandomness::sample_initial(&params).unwrap();
        let initial_digest = kp.pk.hash(&tag, &cur_msg, &cur_r).unwrap();
        let initial_len = cur_r.r.len();

        let mut max_norm_sq = cur_r.norm_sq();
        // Perform 20 consecutive adaptations on the SAME leaf
        for step in 1..=20u32 {
            let next_msg = hash_tagged(b"TEST:block", &[b"edited-leaf", &step.to_le_bytes()]);
            let next_r = kp
                .sk
                .adapt(&kp.pk, &tag, &cur_msg, &cur_r, &next_msg)
                .unwrap();

            // Length must remain strictly constant (no opening material accumulation)
            assert_eq!(next_r.r.len(), initial_len);
            // Norm must stay strictly within beta^2
            assert!(next_r.norm_sq() <= params.beta_sq);
            max_norm_sq = max_norm_sq.max(next_r.norm_sq());

            // Proposal Eq. (1): CH(pk, tag, H(B); r) == CH(pk, tag, H(B'); r')
            let adapted_digest = kp.pk.hash(&tag, &next_msg, &next_r).unwrap();
            assert_eq!(adapted_digest, initial_digest);

            cur_msg = next_msg;
            cur_r = next_r;
        }
        assert!(max_norm_sq <= params.beta_sq);
    }

    #[test]
    fn lch_counterexamples_cross_tag_norm_and_tamper_rejected() {
        use crate::hash::DOMAIN_CH_TAG;
        use crate::lch::{LchKeyPair, LchParams, LchRandomness};

        let params = LchParams::fast_test();
        let kp = LchKeyPair::generate(params.clone()).unwrap();
        let tag_a = hash_tagged(DOMAIN_CH_TAG, &[b"img-1", b"path-0"]);
        let tag_b = hash_tagged(DOMAIN_CH_TAG, &[b"img-1", b"path-1"]);

        let msg_old = hash_tagged(b"TEST:block", &[b"old"]);
        let msg_new = hash_tagged(b"TEST:block", &[b"new"]);
        let r_old = LchRandomness::sample_initial(&params).unwrap();
        let digest_a = kp.pk.hash(&tag_a, &msg_old, &r_old).unwrap();

        // Counterexample 1: Tampered message without adaptation changes digest
        let digest_tampered = kp.pk.hash(&tag_a, &msg_new, &r_old).unwrap();
        assert_ne!(digest_tampered, digest_a);

        // Counterexample 2: Cross-tag / cross-position replay produces different digest
        let r_adapted = kp.sk.adapt(&kp.pk, &tag_a, &msg_old, &r_old, &msg_new).unwrap();
        let digest_cross_tag = kp.pk.hash(&tag_b, &msg_new, &r_adapted).unwrap();
        assert_ne!(digest_cross_tag, digest_a);

        // Counterexample 3: Forged oversized randomness exceeds norm bound beta
        let oversized = LchRandomness {
            r: vec![10_000; params.m()],
        };
        assert!(matches!(
            kp.pk.hash(&tag_a, &msg_old, &oversized),
            Err(PqVeilError::LchNormExceeded { .. })
        ));

        // Counterexample 4: Truncated randomness rejected without panic
        let truncated = LchRandomness { r: vec![0; 10] };
        assert!(matches!(
            kp.pk.hash(&tag_a, &msg_old, &truncated),
            Err(PqVeilError::LchError(_))
        ));
    }

    #[test]
    fn mlch_pq128_hash_adapt_repeated_10_edits_and_counterexamples() {
        use crate::hash::DOMAIN_CH_TAG;
        use crate::mlch::{MlchKeyPair, MlchParams, MlchRandomness};

        let params = MlchParams::pq_128();
        let kp = MlchKeyPair::generate(params.clone()).unwrap();
        let tag_a = hash_tagged(DOMAIN_CH_TAG, &[b"img-msis", b"path-0"]);
        let tag_b = hash_tagged(DOMAIN_CH_TAG, &[b"img-msis", b"path-1"]);

        let mut cur_msg = hash_tagged(b"TEST:msis", &[b"orig"]);
        let mut cur_r = MlchRandomness::sample_initial(&params).unwrap();
        let initial_digest = kp.pk.hash(&tag_a, &cur_msg, &cur_r).unwrap();

        for step in 1..=10u32 {
            let next_msg = hash_tagged(b"TEST:msis", &[b"edit", &step.to_le_bytes()]);
            let next_r = kp.sk.adapt(&kp.pk, &tag_a, &cur_msg, &cur_r, &next_msg).unwrap();
            assert_eq!(next_r.r.len(), params.m_eff());
            assert!(next_r.norm_sq() <= params.beta_sq);
            let adapted = kp.pk.hash(&tag_a, &next_msg, &next_r).unwrap();
            assert_eq!(adapted, initial_digest);
            cur_msg = next_msg;
            cur_r = next_r;
        }

        // Cross-tag replay must fail
        let cross = kp.pk.hash(&tag_b, &cur_msg, &cur_r).unwrap();
        assert_ne!(cross, initial_digest);

        // Oversized norm must fail
        let oversized = MlchRandomness {
            r: vec![10_000; params.m_eff()],
        };
        assert!(matches!(
            kp.pk.hash(&tag_a, &cur_msg, &oversized),
            Err(PqVeilError::LchNormExceeded { .. })
        ));
    }
}
