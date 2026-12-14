use std::collections::BTreeMap;

use pq_veil_core::error::PqVeilError;
use pq_veil_core::identity::{IdentityAuthority, IdentityRecord, Role};
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{ImageLayout, RegionMask};
use pq_veil_core::lch::{LchKeyPair, LchParams, LchRandomness};
use pq_veil_core::ops::EditOp;
use pq_veil_core::protocol::{
    create_edit_bundle, derive_img_id, sanitize_edit, sign_auth, verify_auth, verify_auth_verdict,
    AuthCert, EditStep, EditorRule, OpRule, RegionPolicy, VerificationVerdict,
};
use pq_veil_core::sig::MlDsaSecretKey;

struct TestFixture {
    ca: IdentityAuthority,
    issuer_cert: IdentityRecord,
    issuer_sk: MlDsaSecretKey,
    editor_a_cert: IdentityRecord,
    editor_a_sk: MlDsaSecretKey,
    editor_b_cert: IdentityRecord,
    editor_b_sk: MlDsaSecretKey,
    sanitizer_cert: IdentityRecord,
    sanitizer_sk: MlDsaSecretKey,
    ch_kp: LchKeyPair,
    img: RgbImage,
    layout: ImageLayout,
    region_a: RegionMask,
    region_b: RegionMask,
    auth_cert: AuthCert,
    initial_rand: BTreeMap<usize, LchRandomness>,
}

fn setup_fixture(nonce: &[u8]) -> TestFixture {
    let ca = IdentityAuthority::new().unwrap();
    let (issuer_cert, issuer_sk) = ca.issue_identity("issuer_hospital", Role::Issuer, 1000).unwrap();
    let (editor_a_cert, editor_a_sk) = ca.issue_identity("editor_alice", Role::Editor, 1001).unwrap();
    let (editor_b_cert, editor_b_sk) = ca.issue_identity("editor_bob", Role::Editor, 1002).unwrap();
    let (sanitizer_cert, sanitizer_sk) = ca
        .issue_identity("platform_sanitizer", Role::Sanitizer, 1003)
        .unwrap();

    let ch_kp = LchKeyPair::generate(LchParams::fast_test()).unwrap();

    // 32x32 image with 8x8 blocks => depth = 2, 16 leaves (non-linear texture so BoxBlur changes pixels)
    let img = RgbImage::from_fn(32, 32, |x, y| {
        [
            ((x * x * 7 + y * 19) % 256) as u8,
            ((x * 13 + y * y * 5) % 256) as u8,
            (((x ^ y) * 17 + x * 3) % 256) as u8,
        ]
    })
    .unwrap();
    let layout = ImageLayout::for_image(32, 32, 8).unwrap();
    let img_id = derive_img_id(&issuer_cert.ml_dsa_pk, nonce, &layout.layout_hash());

    // Editor A: non-aligned region [2, 14) x [2, 14) (includes partial boundary leaves), BoxBlur <= 2
    let region_a = RegionMask::from_rect(layout.clone(), 2, 2, 14, 14);
    // Editor B: region [16, 30) x [16, 30), Redact & Mosaic <= 4
    let region_b = RegionMask::from_rect(layout.clone(), 16, 16, 30, 30);

    let policy = RegionPolicy {
        img_id,
        layout_hash: layout.layout_hash(),
        rules: vec![
            EditorRule {
                editor_id: "editor_alice".into(),
                allowed_region: region_a.clone(),
                allowed_ops: vec![OpRule::BoxBlur { max_radius: 2 }],
            },
            EditorRule {
                editor_id: "editor_bob".into(),
                allowed_region: region_b.clone(),
                allowed_ops: vec![OpRule::Redact, OpRule::Mosaic { max_cell_size: 4 }],
            },
        ],
        ch_pk: ch_kp.pk.clone(),
    };

    let (auth_cert, initial_rand) = sign_auth(
        ca.public_key(),
        issuer_cert.clone(),
        &issuer_sk,
        &img,
        layout.clone(),
        policy,
    )
    .unwrap();

    TestFixture {
        ca,
        issuer_cert,
        issuer_sk,
        editor_a_cert,
        editor_a_sk,
        editor_b_cert,
        editor_b_sk,
        sanitizer_cert,
        sanitizer_sk,
        ch_kp,
        img,
        layout,
        region_a,
        region_b,
        auth_cert,
        initial_rand,
    }
}

#[test]
fn end_to_end_original_and_multi_editor_consecutive_edits_succeed() {
    let fx = setup_fixture(b"nonce-e2e");

    // 1. Original unmodified image verifies as VerifiedOriginal
    let v0 = verify_auth(
        fx.ca.public_key(),
        &fx.auth_cert,
        &fx.img,
        &fx.initial_rand,
        &[],
    )
    .unwrap();
    assert!(matches!(v0, VerificationVerdict::VerifiedOriginal { .. }));

    // 2. Edit Step 1 (Editor Alice applies BoxBlur radius=1 on sub-region [4, 12) x [4, 12))
    let sub_region_a = RegionMask::from_rect(fx.layout.clone(), 4, 4, 12, 12);
    let bundle1 = create_edit_bundle(
        "req-001",
        &fx.auth_cert,
        fx.editor_a_cert.clone(),
        &fx.editor_a_sk,
        &fx.img,
        sub_region_a,
        EditOp::BoxBlur { radius: 1 },
    )
    .unwrap();
    let img1 = RgbImage::new(
        bundle1.edited_width,
        bundle1.edited_height,
        bundle1.edited_rgb_data.clone(),
    )
    .unwrap();
    let (receipt1, rand1) = sanitize_edit(
        "rec-001",
        fx.ca.public_key(),
        &fx.auth_cert,
        fx.sanitizer_cert.clone(),
        &fx.sanitizer_sk,
        &fx.ch_kp.sk,
        &fx.img,
        &fx.initial_rand,
        &bundle1,
    )
    .unwrap();
    assert_eq!(receipt1.r_auth, fx.auth_cert.r_auth);

    let step1 = EditStep {
        request: bundle1.request,
        receipt: receipt1,
    };

    // 3. Edit Step 2 (Editor Bob applies Redact on [18, 28) x [18, 28) WITHOUT issuer participation)
    let sub_region_b = RegionMask::from_rect(fx.layout.clone(), 18, 18, 28, 28);
    let bundle2 = create_edit_bundle(
        "req-002",
        &fx.auth_cert,
        fx.editor_b_cert.clone(),
        &fx.editor_b_sk,
        &img1,
        sub_region_b,
        EditOp::Redact { color: [0, 0, 0] },
    )
    .unwrap();
    let img2 = RgbImage::new(
        bundle2.edited_width,
        bundle2.edited_height,
        bundle2.edited_rgb_data.clone(),
    )
    .unwrap();
    let (receipt2, rand2) = sanitize_edit(
        "rec-002",
        fx.ca.public_key(),
        &fx.auth_cert,
        fx.sanitizer_cert.clone(),
        &fx.sanitizer_sk,
        &fx.ch_kp.sk,
        &img1,
        &rand1,
        &bundle2,
    )
    .unwrap();
    assert_eq!(receipt2.r_auth, fx.auth_cert.r_auth);

    let step2 = EditStep {
        request: bundle2.request,
        receipt: receipt2,
    };

    // 4. Verifier verifies the 2-step multi-editor chain
    let v2 = verify_auth(
        fx.ca.public_key(),
        &fx.auth_cert,
        &img2,
        &rand2,
        &[step1, step2],
    )
    .unwrap();
    assert!(matches!(
        v2,
        VerificationVerdict::VerifiedEdited { edit_count: 2, .. }
    ));
}

#[test]
fn counterexamples_all_security_violations_rejected() {
    let fx = setup_fixture(b"nonce-sec-A");

    // Prepare a valid step 1 for replay/tampering attacks
    let sub_a = RegionMask::from_rect(fx.layout.clone(), 4, 4, 12, 12);
    let bundle1 = create_edit_bundle(
        "req-1",
        &fx.auth_cert,
        fx.editor_a_cert.clone(),
        &fx.editor_a_sk,
        &fx.img,
        sub_a.clone(),
        EditOp::BoxBlur { radius: 1 },
    )
    .unwrap();
    let img1 = RgbImage::new(
        bundle1.edited_width,
        bundle1.edited_height,
        bundle1.edited_rgb_data.clone(),
    )
    .unwrap();
    let (receipt1, rand1) = sanitize_edit(
        "rec-1",
        fx.ca.public_key(),
        &fx.auth_cert,
        fx.sanitizer_cert.clone(),
        &fx.sanitizer_sk,
        &fx.ch_kp.sk,
        &fx.img,
        &fx.initial_rand,
        &bundle1,
    )
    .unwrap();

    // --- Counterexample 1: Unauthorized modification of an Immutable leaf ---
    let mut tamper_immutable = img1.clone();
    let px = tamper_immutable.get_pixel(31, 0); // top-right immutable leaf
    tamper_immutable.set_pixel(31, 0, [px[0].wrapping_add(1), px[1], px[2]]);
    let err1 = verify_auth(
        fx.ca.public_key(),
        &fx.auth_cert,
        &tamper_immutable,
        &rand1,
        &[EditStep {
            request: bundle1.request.clone(),
            receipt: receipt1.clone(),
        }],
    );
    assert!(matches!(err1, Err(PqVeilError::AuthRootMismatch)));

    // --- Counterexample 2: Out-of-bounds pixel write inside PartialEditable leaf ---
    let mut bad_bundle = bundle1.clone();
    let mut bad_img = img1.clone();
    // Pixel (0, 0) is inside leaf (0,0) which is PartialEditable ([2,14)x[2,14)), so (0,0) is read-only!
    let p0 = bad_img.get_pixel(0, 0);
    bad_img.set_pixel(0, 0, [p0[0].wrapping_add(1), p0[1], p0[2]]);
    bad_bundle.edited_rgb_data = bad_img.data;
    let err2 = sanitize_edit(
        "rec-bad-pixel",
        fx.ca.public_key(),
        &fx.auth_cert,
        fx.sanitizer_cert.clone(),
        &fx.sanitizer_sk,
        &fx.ch_kp.sk,
        &fx.img,
        &fx.initial_rand,
        &bad_bundle,
    );
    assert!(matches!(
        err2,
        Err(PqVeilError::UnauthorizedPixelWrite { x: 0, y: 0, .. })
    ));

    // --- Counterexample 3: Cross-image replay (use Image A's receipt on Image B) ---
    let fx_b = setup_fixture(b"nonce-sec-B");
    let err3 = verify_auth(
        fx_b.ca.public_key(),
        &fx_b.auth_cert,
        &fx_b.img,
        &fx_b.initial_rand,
        &[EditStep {
            request: bundle1.request.clone(),
            receipt: receipt1.clone(),
        }],
    );
    assert!(err3.is_err());

    // --- Counterexample 4: Cross-position replay (swap randomness of two editable leaves) ---
    let editable_indices: Vec<usize> = rand1.keys().copied().collect();
    assert!(editable_indices.len() >= 2);
    let mut swapped_rand = rand1.clone();
    let idx0 = editable_indices[0];
    let idx1 = editable_indices[1];
    let r0 = swapped_rand.get(&idx0).unwrap().clone();
    let r1 = swapped_rand.get(&idx1).unwrap().clone();
    swapped_rand.insert(idx0, r1);
    swapped_rand.insert(idx1, r0);
    let err4 = verify_auth(
        fx.ca.public_key(),
        &fx.auth_cert,
        &img1,
        &swapped_rand,
        &[EditStep {
            request: bundle1.request.clone(),
            receipt: receipt1.clone(),
        }],
    );
    assert!(matches!(err4, Err(PqVeilError::AuthRootMismatch)));

    // --- Counterexample 5: Cross-request splicing (Step 2 executed, splice Request 1 with Receipt 2) ---
    let bundle2 = create_edit_bundle(
        "req-2",
        &fx.auth_cert,
        fx.editor_b_cert.clone(),
        &fx.editor_b_sk,
        &img1,
        RegionMask::from_rect(fx.layout.clone(), 18, 18, 26, 26),
        EditOp::Redact { color: [1, 2, 3] },
    )
    .unwrap();
    let img2 = RgbImage::new(
        bundle2.edited_width,
        bundle2.edited_height,
        bundle2.edited_rgb_data.clone(),
    )
    .unwrap();
    let (receipt2, rand2) = sanitize_edit(
        "rec-2",
        fx.ca.public_key(),
        &fx.auth_cert,
        fx.sanitizer_cert.clone(),
        &fx.sanitizer_sk,
        &fx.ch_kp.sk,
        &img1,
        &rand1,
        &bundle2,
    )
    .unwrap();

    // Splice req1 + rec2
    let err5a = verify_auth(
        fx.ca.public_key(),
        &fx.auth_cert,
        &img2,
        &rand2,
        &[EditStep {
            request: bundle1.request.clone(),
            receipt: receipt2.clone(),
        }],
    );
    assert!(matches!(err5a, Err(PqVeilError::BindingMismatch(_))));

    // Skip step 1 (broken version chain: provide only step 2 against R_orig)
    let err5b = verify_auth(
        fx.ca.public_key(),
        &fx.auth_cert,
        &img2,
        &rand2,
        &[EditStep {
            request: bundle2.request.clone(),
            receipt: receipt2.clone(),
        }],
    );
    assert!(matches!(err5b, Err(PqVeilError::BindingMismatch(_))));

    // --- Counterexample 6: Operation parameter exceeded & cross-editor unauthorized region ---
    // Alice allowed BoxBlur max_radius=2, tries radius=4
    let over_param_bundle = create_edit_bundle(
        "req-over-param",
        &fx.auth_cert,
        fx.editor_a_cert.clone(),
        &fx.editor_a_sk,
        &fx.img,
        sub_a.clone(),
        EditOp::BoxBlur { radius: 4 },
    )
    .unwrap();
    let err6a = sanitize_edit(
        "rec-over-param",
        fx.ca.public_key(),
        &fx.auth_cert,
        fx.sanitizer_cert.clone(),
        &fx.sanitizer_sk,
        &fx.ch_kp.sk,
        &fx.img,
        &fx.initial_rand,
        &over_param_bundle,
    );
    assert!(matches!(err6a, Err(PqVeilError::PolicyViolation(_))));

    // Bob tries to edit Alice's region
    let cross_editor_bundle = create_edit_bundle(
        "req-cross-editor",
        &fx.auth_cert,
        fx.editor_b_cert.clone(),
        &fx.editor_b_sk,
        &fx.img,
        sub_a,
        EditOp::Redact { color: [0, 0, 0] },
    )
    .unwrap();
    let err6b = sanitize_edit(
        "rec-cross-editor",
        fx.ca.public_key(),
        &fx.auth_cert,
        fx.sanitizer_cert.clone(),
        &fx.sanitizer_sk,
        &fx.ch_kp.sk,
        &fx.img,
        &fx.initial_rand,
        &cross_editor_bundle,
    );
    assert!(matches!(err6b, Err(PqVeilError::PolicyViolation(_))));

    // --- Counterexample 7: Forged content root / missing edit chain on edited image ---
    let verdict_missing_chain = verify_auth_verdict(
        fx.ca.public_key(),
        &fx.auth_cert,
        &img1,
        &rand1,
        &[],
    );
    assert!(matches!(
        verdict_missing_chain,
        VerificationVerdict::IncompleteOrInvalid { .. }
    ));

    // --- Counterexample 8: Empty requested region & duplicate req_id in chain rejected ---
    let empty_region = RegionMask::from_rect(fx.layout.clone(), 4, 4, 4, 4);
    let empty_bundle = create_edit_bundle(
        "req-empty",
        &fx.auth_cert,
        fx.editor_a_cert.clone(),
        &fx.editor_a_sk,
        &fx.img,
        empty_region,
        EditOp::BoxBlur { radius: 1 },
    )
    .unwrap();
    let err8a = sanitize_edit(
        "rec-empty",
        fx.ca.public_key(),
        &fx.auth_cert,
        fx.sanitizer_cert.clone(),
        &fx.sanitizer_sk,
        &fx.ch_kp.sk,
        &fx.img,
        &fx.initial_rand,
        &empty_bundle,
    );
    assert!(matches!(err8a, Err(PqVeilError::PolicyViolation(_))));

    let dup_step = EditStep {
        request: bundle1.request.clone(),
        receipt: receipt1.clone(),
    };
    let err8b = verify_auth(
        fx.ca.public_key(),
        &fx.auth_cert,
        &img1,
        &rand1,
        &[dup_step.clone(), dup_step],
    );
    assert!(matches!(err8b, Err(PqVeilError::BindingMismatch(_))));

    // Malformed oversized LCH parameters rejected without overflow/OOM
    let bad_params = LchParams {
        n: usize::MAX,
        k: 16,
        m_bar: usize::MAX,
        s_g_x100: 400,
        sigma_p_x100: 1200,
        beta_sq: 1000,
    };
    assert!(matches!(bad_params.validate(), Err(PqVeilError::LchError(_))));

    // Verify helper fields aren't dead code
    assert_eq!(fx.issuer_cert.user_id, "issuer_hospital");
    assert!(!fx.region_a.editable_leaf_indices().is_empty());
    assert!(!fx.region_b.editable_leaf_indices().is_empty());
    let _ = &fx.issuer_sk;
}
