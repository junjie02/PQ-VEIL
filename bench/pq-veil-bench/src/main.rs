use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::elliptic_curve::Field;
use p256::{ProjectivePoint, Scalar, U256};
use pq_veil_core::auth_tree::{hash_raw_block, leaf_ch_tag, leaf_context_digest, AuthTree};
use pq_veil_core::hash::{
    hash_tagged, Digest, DOMAIN_LEAF_AUTH_CH, DOMAIN_LEAF_AUTH_FIXED,
};
use pq_veil_core::identity::{IdentityAuthority, Role};
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{ImageLayout, QuadPath, RegionMask};
use pq_veil_core::lch::{LchKeyPair, LchParams};
use pq_veil_core::mlch::{MlchKeyPair, MlchParams, MlchPublicKey, MlchRandomness};
use pq_veil_core::ops::{apply_edit, EditOp};
use pq_veil_core::protocol::{
    create_edit_bundle, derive_img_id, sanitize_edit, sign_auth, verify_auth, EditStep, EditorRule,
    OpRule, RegionPolicy, VerificationVerdict,
};
use pq_veil_core::sig::{MlDsaKeyPair, CTX_AUTH_CERT, CTX_EDIT_RECEIPT, CTX_EDIT_REQUEST};
use pq_veil_core::tree::ContentTree;
use rand_core::OsRng;

/// Summary statistics following Proposal Section 3.4(3):
/// records cold-start latency alongside warm Median & IQR (Q1..Q3).
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct Stats {
    cold_ms: f64,
    median_ms: f64,
    q1_ms: f64,
    q3_ms: f64,
    iqr_ms: f64,
}

fn measure<F: FnMut()>(warm_iters: usize, mut f: F) -> Stats {
    let t0 = Instant::now();
    f();
    let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 1 warmup iteration
    f();

    let mut samples = Vec::with_capacity(warm_iters);
    for _ in 0..warm_iters {
        let t = Instant::now();
        f();
        samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let median_ms = samples[n / 2];
    let q1_ms = samples[n / 4];
    let q3_ms = samples[(3 * n) / 4];
    Stats {
        cold_ms,
        median_ms,
        q1_ms,
        q3_ms,
        iqr_ms: (q3_ms - q1_ms).max(0.0),
    }
}

/// Deterministic non-linear synthetic RGB image for reproducible benchmarks.
fn make_image(w: u32, h: u32) -> RgbImage {
    RgbImage::from_fn(w, h, |x, y| {
        [
            ((x.wrapping_mul(x).wrapping_mul(7) + y.wrapping_mul(19)) % 256) as u8,
            ((x.wrapping_mul(13) + y.wrapping_mul(y).wrapping_mul(5)) % 256) as u8,
            (((x ^ y).wrapping_mul(17) + x.wrapping_mul(3)) % 256) as u8,
        ]
    })
    .unwrap()
}

/// Construct a contiguous centered rectangle covering approximately `pct`% of pixels.
fn contiguous_rect_region(layout: &ImageLayout, pct: f64) -> RegionMask {
    let w = layout.orig_width as f64;
    let h = layout.orig_height as f64;
    let side_ratio = (pct / 100.0).sqrt().clamp(0.01, 1.0);
    let rw = ((w * side_ratio).round() as u32).clamp(1, layout.orig_width);
    let rh = ((h * side_ratio).round() as u32).clamp(1, layout.orig_height);
    let x0 = (layout.orig_width - rw) / 2;
    let y0 = (layout.orig_height - rh) / 2;
    RegionMask::from_rect(layout.clone(), x0, y0, x0 + rw, y0 + rh)
}

/// Construct a scattered multi-block region covering approximately `pct`% of leaves spread evenly.
fn scattered_region(layout: &ImageLayout, pct: f64) -> RegionMask {
    let num_leaves = layout.num_leaves();
    let target_leaves =
        (((num_leaves as f64) * (pct / 100.0)).round() as usize).clamp(1, num_leaves);
    let stride = (num_leaves / target_leaves).max(1);
    let mut selected = vec![false; num_leaves];
    let mut count = 0;
    let mut idx = 0;
    while count < target_leaves && idx < num_leaves {
        selected[idx] = true;
        count += 1;
        idx += stride;
    }
    let b = layout.block_size;
    let depth = layout.depth;
    RegionMask::from_predicate(layout.clone(), |x, y| {
        let leaf = QuadPath::from_leaf_coords(x / b, y / b, depth)
            .unwrap()
            .to_leaf_index();
        selected[leaf]
    })
}

/// Classic P-256 Elliptic Curve Chameleon Hash baseline (B2, 128-bit classical security,
/// analogous to Xu et al. Cybersecurity 2021 [4]), run inside the EXACT SAME quadtree dual-root shell.
struct ClassicEcCh {
    #[allow(dead_code)]
    sk: Scalar,
    sk_inv: Scalar,
    pk: ProjectivePoint,
}

impl ClassicEcCh {
    fn keygen() -> Self {
        let sk = Scalar::random(&mut OsRng);
        let sk_inv = sk.invert().unwrap();
        let pk = ProjectivePoint::GENERATOR * sk;
        Self { sk, sk_inv, pk }
    }

    fn hash_scalar(tag: &Digest, msg: &Digest) -> Scalar {
        let d = hash_tagged(b"BASELINE:ec_ch", &[tag, msg]);
        <Scalar as Reduce<U256>>::reduce_bytes(&d.into())
    }

    fn hash(&self, tag: &Digest, msg: &Digest, r: &Scalar) -> Vec<u8> {
        let e = Self::hash_scalar(tag, msg);
        let pt = ProjectivePoint::GENERATOR * e + self.pk * r;
        pt.to_affine().to_encoded_point(true).as_bytes().to_vec()
    }

    fn adapt(&self, tag: &Digest, old_msg: &Digest, old_r: &Scalar, new_msg: &Digest) -> Scalar {
        let e_old = Self::hash_scalar(tag, old_msg);
        let e_new = Self::hash_scalar(tag, new_msg);
        *old_r + (e_old - e_new) * self.sk_inv
    }

    fn pk_bytes_len(&self) -> usize {
        self.pk.to_affine().to_encoded_point(true).as_bytes().len()
    }

    /// Build full quadtree AuthRoot using P-256 EC-CH on editable leaves and SHA-256 on immutable leaves
    /// (exact same tree topology and outer context binding as PQ-VEIL AuthTree).
    fn build_auth_root(
        &self,
        img_id: &Digest,
        policy_id: &Digest,
        region: &RegionMask,
        padded: &pq_veil_core::image::PaddedImage,
        rands: &BTreeMap<usize, Scalar>,
    ) -> Digest {
        let depth = padded.layout.depth;
        let num_leaves = padded.layout.num_leaves();
        let mut levels: Vec<Vec<Digest>> = vec![Vec::new(); (depth + 1) as usize];
        let mut leaf_hashes = Vec::with_capacity(num_leaves);
        for idx in 0..num_leaves {
            let path = QuadPath::from_leaf_index(idx, depth).unwrap();
            let block = padded.extract_leaf(idx).unwrap();
            let kind = &region.leaves[idx];
            let mask_hash = kind.mask_hash(padded.layout.block_size);
            let ctx = leaf_context_digest(img_id, policy_id, &path, &mask_hash);
            let msg_hash = hash_raw_block(&block);
            let h = if !kind.is_editable_leaf() {
                hash_tagged(DOMAIN_LEAF_AUTH_FIXED, &[&ctx, &msg_hash])
            } else {
                let tag = leaf_ch_tag(img_id, policy_id, &path, &mask_hash);
                let c_bytes = self.hash(&tag, &msg_hash, &rands[&idx]);
                hash_tagged(DOMAIN_LEAF_AUTH_CH, &[&ctx, &c_bytes])
            };
            leaf_hashes.push(h);
        }
        levels[depth as usize] = leaf_hashes;
        for level in (0..depth).rev() {
            let count = 1usize << (2 * level);
            let mut cur = Vec::with_capacity(count);
            let child_level = &levels[(level + 1) as usize];
            for node_idx in 0..count {
                let path = QuadPath::from_leaf_index(node_idx, level).unwrap();
                let base = node_idx * 4;
                let children = [
                    child_level[base],
                    child_level[base + 1],
                    child_level[base + 2],
                    child_level[base + 3],
                ];
                cur.push(AuthTree::hash_internal(&path, &children));
            }
            levels[level as usize] = cur;
        }
        levels[0][0]
    }
}

/// Build full quadtree AuthRoot using Module-SIS Tagged MP12-LCH on editable leaves and SHA-256 on immutable leaves.
fn build_mlch_auth_root(
    pk: &MlchPublicKey,
    img_id: &Digest,
    policy_id: &Digest,
    region: &RegionMask,
    padded: &pq_veil_core::image::PaddedImage,
    rands: &BTreeMap<usize, MlchRandomness>,
) -> Digest {
    let depth = padded.layout.depth;
    let num_leaves = padded.layout.num_leaves();
    let mut levels: Vec<Vec<Digest>> = vec![Vec::new(); (depth + 1) as usize];
    let mut leaf_hashes = Vec::with_capacity(num_leaves);
    for idx in 0..num_leaves {
        let path = QuadPath::from_leaf_index(idx, depth).unwrap();
        let block = padded.extract_leaf(idx).unwrap();
        let kind = &region.leaves[idx];
        let mask_hash = kind.mask_hash(padded.layout.block_size);
        let ctx = leaf_context_digest(img_id, policy_id, &path, &mask_hash);
        let msg_hash = hash_raw_block(&block);
        let h = if !kind.is_editable_leaf() {
            hash_tagged(DOMAIN_LEAF_AUTH_FIXED, &[&ctx, &msg_hash])
        } else {
            let tag = leaf_ch_tag(img_id, policy_id, &path, &mask_hash);
            let c = pk.hash(&tag, &msg_hash, &rands[&idx]).unwrap();
            hash_tagged(DOMAIN_LEAF_AUTH_CH, &[&ctx, &c.to_bytes()])
        };
        leaf_hashes.push(h);
    }
    levels[depth as usize] = leaf_hashes;
    for level in (0..depth).rev() {
        let count = 1usize << (2 * level);
        let mut cur = Vec::with_capacity(count);
        let child_level = &levels[(level + 1) as usize];
        for node_idx in 0..count {
            let path = QuadPath::from_leaf_index(node_idx, level).unwrap();
            let base = node_idx * 4;
            let children = [
                child_level[base],
                child_level[base + 1],
                child_level[base + 2],
                child_level[base + 3],
            ];
            cur.push(AuthTree::hash_internal(&path, &children));
        }
        levels[level as usize] = cur;
    }
    levels[0][0]
}

/// Compact binary byte size of an AuthCert (ML-DSA pk + sig + LCH pk + fixed metadata).
fn compact_auth_cert_bytes(pk_lch_bytes: usize, num_partial_masks: usize, block_size: u32) -> usize {
    let ml_dsa_pk = 1952;
    let ml_dsa_sig = 3309;
    let mask_bytes = ((block_size as usize) * (block_size as usize)).div_ceil(8);
    // img_id(32) + layout(16) + policy_id(32) + R_auth(32) + R_orig(32) + issuer_cert(pk+sig) + sig_issuer + ch_pk + masks
    32 * 4 + 16 + ml_dsa_pk + ml_dsa_sig * 2 + pk_lch_bytes + num_partial_masks * mask_bytes
}

/// Compact binary byte size of an EditReceipt (fixed binding fields + sanitizer cert/sig + adapted randomness).
fn compact_receipt_bytes(adapted_leaves: usize, single_rand_bytes: usize) -> usize {
    let ml_dsa_pk = 1952;
    let ml_dsa_sig = 3309;
    32 * 6 + ml_dsa_pk + ml_dsa_sig * 2 + adapted_leaves * single_rand_bytes
}

fn main() {
    let out_dir = Path::new("bench/results");
    fs::create_dir_all(out_dir).expect("create bench/results");

    println!("=== PQ-VEIL Phase 1 Strict >=128-bit Security Benchmark Suite ===");
    let pq128 = LchParams::pq_128();
    println!(
        "Formal PQ-128 SIS Params: n={}, k={} (q=2^{}), m_bar={}, m={}, beta_l2={:.1}, 2*beta/q={:.5}",
        pq128.n,
        pq128.k,
        pq128.k,
        pq128.m_bar,
        pq128.m(),
        (pq128.beta_sq as f64).sqrt(),
        2.0 * (pq128.beta_sq as f64).sqrt() / (pq128.q() as f64)
    );

    println!("Generating shared PQ-128 LCH keypair for Exp 1/3/4/5...");
    let t_kg = Instant::now();
    let shared_pq128_kp = LchKeyPair::generate(pq128.clone()).unwrap();
    let pq128_keygen_ms = t_kg.elapsed().as_secs_f64() * 1000.0;
    println!("  PQ-128 LCH KeyGen: {:.1} ms", pq128_keygen_ms);

    let only_exp5 = std::env::args().any(|a| a == "--only-exp5");
    if !only_exp5 {
        run_exp1_security_matrix(out_dir, &shared_pq128_kp);
        run_exp2_area_shape_complexity(out_dir);
        run_exp3_blocksize_resolution(out_dir, &shared_pq128_kp);
        run_exp4_consecutive_edits(out_dir, &shared_pq128_kp);
    }
    run_exp5_baseline_comparison(out_dir, &shared_pq128_kp, pq128_keygen_ms);

    println!("=== All 5 rigorous experiments completed. Results saved in bench/results/ ===");
}

/// Experiment 1: Security & Functional Correctness Matrix under formal PQ-128 parameters (2 valid + 10 counterexamples).
fn run_exp1_security_matrix(out_dir: &Path, ch_kp: &LchKeyPair) {
    println!("[Exp 1] Running security counterexample detection matrix (PQ-128)...");
    let mut csv = File::create(out_dir.join("exp1_security_matrix.csv")).unwrap();
    writeln!(
        csv,
        "case_id,category,description,expected,actual,passed,error_code,elapsed_ms"
    )
    .unwrap();

    let ca = IdentityAuthority::new().unwrap();
    let (issuer_cert, issuer_sk) = ca.issue_identity("issuer", Role::Issuer, 1000).unwrap();
    let (alice_cert, alice_sk) = ca.issue_identity("alice", Role::Editor, 1001).unwrap();
    let (bob_cert, bob_sk) = ca.issue_identity("bob", Role::Editor, 1002).unwrap();
    let (san_cert, san_sk) = ca.issue_identity("sanitizer", Role::Sanitizer, 1003).unwrap();

    let img = make_image(128, 128);
    let layout = ImageLayout::for_image(128, 128, 32).unwrap(); // 16 leaves
    let img_id = derive_img_id(&issuer_cert.ml_dsa_pk, b"exp1-pq128", &layout.layout_hash());
    let reg_a = RegionMask::from_rect(layout.clone(), 8, 8, 56, 56);
    let reg_b = RegionMask::from_rect(layout.clone(), 72, 72, 120, 120);
    let policy = RegionPolicy {
        img_id,
        layout_hash: layout.layout_hash(),
        rules: vec![
            EditorRule {
                editor_id: "alice".into(),
                allowed_region: reg_a,
                allowed_ops: vec![OpRule::BoxBlur { max_radius: 2 }],
            },
            EditorRule {
                editor_id: "bob".into(),
                allowed_region: reg_b,
                allowed_ops: vec![OpRule::Redact],
            },
        ],
        ch_pk: ch_kp.pk.clone(),
    };
    let (cert, rand0) = sign_auth(
        ca.public_key(),
        issuer_cert,
        &issuer_sk,
        &img,
        layout.clone(),
        policy,
    )
    .unwrap();

    // V1: Original valid
    let t = Instant::now();
    let r0 = verify_auth(ca.public_key(), &cert, &img, &rand0, &[]);
    let ok = matches!(r0, Ok(VerificationVerdict::VerifiedOriginal { .. }));
    assert!(ok);
    writeln!(
        csv,
        "V1,Valid,Original unmodified image,Accept,Accept,true,NONE,{:.3}",
        t.elapsed().as_secs_f64() * 1000.0
    )
    .unwrap();

    // V2: Multi-editor consecutive valid edits
    let b1 = create_edit_bundle(
        "r1",
        &cert,
        alice_cert.clone(),
        &alice_sk,
        &img,
        RegionMask::from_rect(layout.clone(), 12, 12, 52, 52),
        EditOp::BoxBlur { radius: 2 },
    )
    .unwrap();
    let img1 = RgbImage::new(b1.edited_width, b1.edited_height, b1.edited_rgb_data.clone()).unwrap();
    let (rec1, rand1) = sanitize_edit(
        "rec1",
        ca.public_key(),
        &cert,
        san_cert.clone(),
        &san_sk,
        &ch_kp.sk,
        &img,
        &rand0,
        &b1,
    )
    .unwrap();
    let b2 = create_edit_bundle(
        "r2",
        &cert,
        bob_cert.clone(),
        &bob_sk,
        &img1,
        RegionMask::from_rect(layout.clone(), 76, 76, 116, 116),
        EditOp::Redact { color: [0, 0, 0] },
    )
    .unwrap();
    let img2 = RgbImage::new(b2.edited_width, b2.edited_height, b2.edited_rgb_data.clone()).unwrap();
    let (rec2, rand2) = sanitize_edit(
        "rec2",
        ca.public_key(),
        &cert,
        san_cert.clone(),
        &san_sk,
        &ch_kp.sk,
        &img1,
        &rand1,
        &b2,
    )
    .unwrap();
    let s1 = EditStep { request: b1.request.clone(), receipt: rec1.clone() };
    let s2 = EditStep { request: b2.request.clone(), receipt: rec2.clone() };
    let t = Instant::now();
    let rv = verify_auth(ca.public_key(), &cert, &img2, &rand2, &[s1.clone(), s2.clone()]);
    assert!(matches!(rv, Ok(VerificationVerdict::VerifiedEdited { edit_count: 2, .. })));
    writeln!(
        csv,
        "V2,Valid,Multi-editor 2-step consecutive edit,Accept,Accept,true,NONE,{:.3}",
        t.elapsed().as_secs_f64() * 1000.0
    )
    .unwrap();

    // Counterexamples A1..A10
    let mut record_attack = |id: &str, desc: &str, res: Result<(), pq_veil_core::error::PqVeilError>, ms: f64| {
        let (actual, passed, code) = match res {
            Err(e) => ("Reject", true, format!("{:?}", e).split(['(', ' ']).next().unwrap_or("Err").to_string()),
            Ok(_) => ("Accept", false, "NONE".to_string()),
        };
        writeln!(csv, "{id},Attack,{desc},Reject,{actual},{passed},{code},{ms:.3}").unwrap();
        assert!(passed, "Security counterexample {id} was NOT rejected!");
    };

    let mut t_imm = img1.clone();
    let px = t_imm.get_pixel(127, 0);
    t_imm.set_pixel(127, 0, [px[0] ^ 1, px[1], px[2]]);
    let t = Instant::now();
    record_attack("A1", "Tamper 1-bit in immutable leaf", verify_auth(ca.public_key(), &cert, &t_imm, &rand1, &[s1.clone()]).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let mut bad_b = b1.clone();
    let mut bad_i = img1.clone();
    let px = bad_i.get_pixel(0, 0);
    bad_i.set_pixel(0, 0, [px[0] ^ 1, px[1], px[2]]);
    bad_b.edited_rgb_data = bad_i.data;
    let t = Instant::now();
    record_attack("A2", "Out-of-bounds pixel write in partial leaf", sanitize_edit("x", ca.public_key(), &cert, san_cert.clone(), &san_sk, &ch_kp.sk, &img, &rand0, &bad_b).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let keys: Vec<usize> = rand1.keys().copied().collect();
    let mut swapped = rand1.clone();
    swapped.insert(keys[0], rand1[&keys[1]].clone());
    swapped.insert(keys[1], rand1[&keys[0]].clone());
    let t = Instant::now();
    record_attack("A3", "Cross-position randomness swap", verify_auth(ca.public_key(), &cert, &img1, &swapped, &[s1.clone()]).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let t = Instant::now();
    record_attack("A4", "Cross-request receipt splicing", verify_auth(ca.public_key(), &cert, &img2, &rand2, &[EditStep { request: b1.request.clone(), receipt: rec2.clone() }]).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let t = Instant::now();
    record_attack("A5", "Skip intermediate edit step", verify_auth(ca.public_key(), &cert, &img2, &rand2, &[s2.clone()]).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let t = Instant::now();
    record_attack("A6", "Drop edit chain on edited image", verify_auth(ca.public_key(), &cert, &img1, &rand1, &[]).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let over_b = create_edit_bundle("r_over", &cert, alice_cert.clone(), &alice_sk, &img, RegionMask::from_rect(layout.clone(), 12, 12, 48, 48), EditOp::BoxBlur { radius: 5 }).unwrap();
    let t = Instant::now();
    record_attack("A7", "Operation parameter exceeds policy limit", sanitize_edit("x", ca.public_key(), &cert, san_cert.clone(), &san_sk, &ch_kp.sk, &img, &rand0, &over_b).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let cross_e = create_edit_bundle("r_ce", &cert, bob_cert.clone(), &bob_sk, &img, RegionMask::from_rect(layout.clone(), 12, 12, 48, 48), EditOp::Redact { color: [0, 0, 0] }).unwrap();
    let t = Instant::now();
    record_attack("A8", "Cross-editor unauthorized region", sanitize_edit("x", ca.public_key(), &cert, san_cert.clone(), &san_sk, &ch_kp.sk, &img, &rand0, &cross_e).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let t = Instant::now();
    record_attack("A9", "Duplicate req_id replay in edit chain", verify_auth(ca.public_key(), &cert, &img1, &rand1, &[s1.clone(), s1]).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);

    let empty_b = create_edit_bundle("r_empty", &cert, alice_cert, &alice_sk, &img, RegionMask::from_rect(layout, 16, 16, 16, 16), EditOp::BoxBlur { radius: 1 }).unwrap();
    let t = Instant::now();
    record_attack("A10", "Empty edit region submission", sanitize_edit("x", ca.public_key(), &cert, san_cert, &san_sk, &ch_kp.sk, &img, &rand0, &empty_b).map(|_| ()), t.elapsed().as_secs_f64() * 1000.0);
}

/// Experiment 2: Complexity vs Edit Area Ratio, Shape (Contiguous vs Scattered), and Neighborhood Radius (Eq. 3).
fn run_exp2_area_shape_complexity(out_dir: &Path) {
    println!("[Exp 2] Running edit area / shape / neighborhood complexity sweep (512x512, b=16)...");
    let mut csv = File::create(out_dir.join("exp2_area_shape_complexity.csv")).unwrap();
    writeln!(
        csv,
        "shape,area_pct,op_name,radius,write_leaves_k,neighborhood_leaves_b,affected_total_t,recomputed_internal_q,eq3_upper_bound,independent_paths_td,path_sharing_saving_pct,tree_update_median_ms"
    )
    .unwrap();

    let img = make_image(512, 512);
    let layout = ImageLayout::for_image(512, 512, 16).unwrap(); // depth=5, n=1024
    let img_id = hash_tagged(b"EXP2:img", &[b"512x512"]);
    let padded_orig = img.pad_to_layout(&layout).unwrap();
    let base_tree = ContentTree::build(img_id, &padded_orig).unwrap();

    let ops = [
        ("Redact", 0u32, EditOp::Redact { color: [0, 0, 0] }),
        ("BoxBlur_r1", 1, EditOp::BoxBlur { radius: 1 }),
        ("BoxBlur_r2", 2, EditOp::BoxBlur { radius: 2 }),
        ("BoxBlur_r4", 4, EditOp::BoxBlur { radius: 4 }),
    ];

    for shape in ["contiguous", "scattered"] {
        for &pct in &[1.0, 5.0, 10.0, 25.0, 50.0, 100.0] {
            let region = if shape == "contiguous" {
                contiguous_rect_region(&layout, pct)
            } else {
                scattered_region(&layout, pct)
            };
            for (op_name, rad, op) in &ops {
                let outcome = apply_edit(&img, &region, op).unwrap();
                let padded_new = outcome.edited_image.pad_to_layout(&layout).unwrap();
                let updates: Vec<(usize, Vec<u8>)> = outcome
                    .write_leaves
                    .iter()
                    .map(|&idx| (idx, padded_new.extract_leaf(idx).unwrap()))
                    .collect();

                let mut q_actual = 0usize;
                let stats = measure(15, || {
                    let mut t = base_tree.clone();
                    let (_, q) = t.update_leaves(&updates).unwrap();
                    q_actual = q;
                });

                let k = outcome.write_leaves.len();
                let b = outcome.read_only_neighborhood_leaves.len();
                let t_total = k + b;
                let eq3_upper: usize = (0..layout.depth)
                    .map(|l| (1usize << (2 * l)).min(k))
                    .sum();
                let naive_td = k * (layout.depth as usize);
                let saving_pct = if naive_td > 0 {
                    (1.0 - (q_actual as f64) / (naive_td as f64)) * 100.0
                } else {
                    0.0
                };
                assert!(q_actual <= eq3_upper);

                writeln!(
                    csv,
                    "{shape},{pct},{op_name},{rad},{k},{b},{t_total},{q_actual},{eq3_upper},{naive_td},{saving_pct:.2},{:.4}",
                    stats.median_ms
                )
                .unwrap();
            }
        }
    }
}

/// Experiment 3: Block Size x Resolution Trade-off under formal >=128-bit PQ-128 parameters (compact binary sizes).
fn run_exp3_blocksize_resolution(out_dir: &Path, ch_kp: &LchKeyPair) {
    println!("[Exp 3] Running resolution x block_size trade-off sweep (PQ-128, 10% contiguous region)...");
    let mut csv = File::create(out_dir.join("exp3_blocksize_resolution_tradeoff.csv")).unwrap();
    writeln!(
        csv,
        "resolution,block_size,depth,total_leaves,editable_leaves,sign_auth_cold_ms,sign_auth_median_ms,sign_auth_iqr_ms,sanitize_median_ms,sanitize_iqr_ms,verify_median_ms,verify_iqr_ms,total_randomness_kb,receipt_compact_kb"
    )
    .unwrap();

    let ca = IdentityAuthority::new().unwrap();
    let (issuer_cert, issuer_sk) = ca.issue_identity("issuer", Role::Issuer, 1000).unwrap();
    let (editor_cert, editor_sk) = ca.issue_identity("editor", Role::Editor, 1001).unwrap();
    let (san_cert, san_sk) = ca.issue_identity("sanitizer", Role::Sanitizer, 1002).unwrap();
    let single_r_bytes = ch_kp.pk.params.randomness_compact_bytes();

    for &res in &[256u32, 512, 1024] {
        let img = make_image(res, res);
        for &bs in &[16u32, 32, 64] {
            let layout = ImageLayout::for_image(res, res, bs).unwrap();
            let region = contiguous_rect_region(&layout, 10.0);
            let editable_leaves = region.editable_leaf_indices().len();
            let img_id = derive_img_id(
                &issuer_cert.ml_dsa_pk,
                format!("pq128-{res}-{bs}").as_bytes(),
                &layout.layout_hash(),
            );
            let policy = RegionPolicy {
                img_id,
                layout_hash: layout.layout_hash(),
                rules: vec![EditorRule {
                    editor_id: "editor".into(),
                    allowed_region: region.clone(),
                    allowed_ops: vec![OpRule::BoxBlur { max_radius: 2 }],
                }],
                ch_pk: ch_kp.pk.clone(),
            };

            let iters = if editable_leaves > 200 { 1 } else if editable_leaves > 50 { 3 } else { 5 };

            let mut cert_opt = None;
            let mut rand_opt = None;
            let sign_stats = measure(iters, || {
                let (c, r) = sign_auth(
                    ca.public_key(),
                    issuer_cert.clone(),
                    &issuer_sk,
                    &img,
                    layout.clone(),
                    policy.clone(),
                )
                .unwrap();
                cert_opt = Some(c);
                rand_opt = Some(r);
            });
            let cert = cert_opt.unwrap();
            let rand0 = rand_opt.unwrap();

            let bundle = create_edit_bundle(
                "req-exp3",
                &cert,
                editor_cert.clone(),
                &editor_sk,
                &img,
                region,
                EditOp::BoxBlur { radius: 2 },
            )
            .unwrap();
            let img1 = RgbImage::new(
                bundle.edited_width,
                bundle.edited_height,
                bundle.edited_rgb_data.clone(),
            )
            .unwrap();

            let mut rec_opt = None;
            let mut rand1_opt = None;
            let san_stats = measure(iters, || {
                let (rec, r1) = sanitize_edit(
                    "rec-exp3",
                    ca.public_key(),
                    &cert,
                    san_cert.clone(),
                    &san_sk,
                    &ch_kp.sk,
                    &img,
                    &rand0,
                    &bundle,
                )
                .unwrap();
                rec_opt = Some(rec);
                rand1_opt = Some(r1);
            });
            let rec = rec_opt.unwrap();
            let rand1 = rand1_opt.unwrap();
            let step = EditStep {
                request: bundle.request,
                receipt: rec.clone(),
            };

            let ver_stats = measure(iters, || {
                verify_auth(ca.public_key(), &cert, &img1, &rand1, std::slice::from_ref(&step))
                    .unwrap();
            });

            let total_rand_kb = (rand1.len() * single_r_bytes) as f64 / 1024.0;
            let receipt_kb = compact_receipt_bytes(rec.adapted_randomness.len(), single_r_bytes) as f64 / 1024.0;

            writeln!(
                csv,
                "{res}x{res},{bs},{},{},{},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.2},{:.2}",
                layout.depth,
                layout.num_leaves(),
                editable_leaves,
                sign_stats.cold_ms,
                sign_stats.median_ms,
                sign_stats.iqr_ms,
                san_stats.median_ms,
                san_stats.iqr_ms,
                ver_stats.median_ms,
                ver_stats.iqr_ms,
                total_rand_kb,
                receipt_kb
            )
            .unwrap();
            println!(
                "  {res}x{res} b={bs} (editable={editable_leaves}): sign={:.1}ms, sanitize={:.1}ms, verify={:.1}ms, rand={:.1}KB",
                sign_stats.median_ms, san_stats.median_ms, ver_stats.median_ms, total_rand_kb
            );
        }
    }
}

/// Experiment 4: 50 Consecutive Edits Stability & O(1) Stable Auth Root vs O(k) Evidence Chain (PQ-128).
fn run_exp4_consecutive_edits(out_dir: &Path, ch_kp: &LchKeyPair) {
    println!("[Exp 4] Running 50 consecutive edits stability & O(1) R_auth vs O(k) chain (PQ-128)...");
    let mut csv = File::create(out_dir.join("exp4_consecutive_edits_stability.csv")).unwrap();
    writeln!(
        csv,
        "edit_step_k,r_auth_preserved,single_leaf_r_bytes,single_leaf_norm_l2,beta_bound_l2,sanitize_ms,verify_r_auth_only_ms,verify_full_chain_ms,auth_only_material_kb,full_chain_material_kb"
    )
    .unwrap();

    let ca = IdentityAuthority::new().unwrap();
    let (issuer_cert, issuer_sk) = ca.issue_identity("issuer", Role::Issuer, 1000).unwrap();
    let (editor_cert, editor_sk) = ca.issue_identity("editor", Role::Editor, 1001).unwrap();
    let (san_cert, san_sk) = ca.issue_identity("sanitizer", Role::Sanitizer, 1002).unwrap();

    let mut cur_img = make_image(256, 256);
    let layout = ImageLayout::for_image(256, 256, 32).unwrap(); // 64 leaves
    let region = RegionMask::from_rect(layout.clone(), 64, 64, 128, 128); // 4 editable leaves
    let img_id = derive_img_id(&issuer_cert.ml_dsa_pk, b"exp4-pq128", &layout.layout_hash());
    let policy = RegionPolicy {
        img_id,
        layout_hash: layout.layout_hash(),
        rules: vec![EditorRule {
            editor_id: "editor".into(),
            allowed_region: region.clone(),
            allowed_ops: vec![OpRule::Redact],
        }],
        ch_pk: ch_kp.pk.clone(),
    };
    let (cert, mut cur_rand) = sign_auth(
        ca.public_key(),
        issuer_cert,
        &issuer_sk,
        &cur_img,
        layout.clone(),
        policy,
    )
    .unwrap();
    let union_region = cert.policy.union_editable_region(&layout).unwrap();
    let single_r_bytes = ch_kp.pk.params.randomness_compact_bytes();
    // Exclude static reusable ch_pk from per-edit transmission material; measure per-image cert metadata + randomness + chain
    let per_image_cert_bytes = compact_auth_cert_bytes(0, 0, layout.block_size);
    let tracked_leaf = *cur_rand.keys().next().unwrap();
    let beta_l2 = (ch_kp.pk.params.beta_sq as f64).sqrt();

    let mut steps: Vec<EditStep> = Vec::new();
    let checkpoints = [1usize, 5, 10, 20, 30, 40, 50];

    for k in 1..=50usize {
        let color = [(k * 5 % 256) as u8, (k * 11 % 256) as u8, (k * 17 % 256) as u8];
        let bundle = create_edit_bundle(
            format!("req-k{k}"),
            &cert,
            editor_cert.clone(),
            &editor_sk,
            &cur_img,
            region.clone(),
            EditOp::Redact { color },
        )
        .unwrap();
        let next_img = RgbImage::new(
            bundle.edited_width,
            bundle.edited_height,
            bundle.edited_rgb_data.clone(),
        )
        .unwrap();

        let t_san = Instant::now();
        let (rec, next_rand) = sanitize_edit(
            format!("rec-k{k}"),
            ca.public_key(),
            &cert,
            san_cert.clone(),
            &san_sk,
            &ch_kp.sk,
            &cur_img,
            &cur_rand,
            &bundle,
        )
        .unwrap();
        let sanitize_ms = t_san.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(rec.r_auth, cert.r_auth);
        cur_img = next_img;
        cur_rand = next_rand;
        steps.push(EditStep {
            request: bundle.request,
            receipt: rec,
        });

        if checkpoints.contains(&k) {
            let single_r = &cur_rand[&tracked_leaf];
            let norm_l2 = (single_r.norm_sq() as f64).sqrt();

            // O(1): verify only AuthCert + stable authorization root R_auth
            let padded = cur_img.pad_to_layout(&layout).unwrap();
            let auth_only_stats = measure(5, || {
                cert.issuer_cert
                    .verify_with_role(ca.public_key(), Role::Issuer)
                    .unwrap();
                let tree = AuthTree::build(
                    cert.img_id,
                    cert.policy_id,
                    &union_region,
                    &cert.policy.ch_pk,
                    &padded,
                    &cur_rand,
                )
                .unwrap();
                assert_eq!(tree.root(), cert.r_auth);
            });

            // O(k): verify full evidence chain from R_orig through all k steps
            let full_chain_stats = measure(5, || {
                verify_auth(ca.public_key(), &cert, &cur_img, &cur_rand, &steps).unwrap();
            });

            let auth_only_kb = (per_image_cert_bytes + cur_rand.len() * single_r_bytes) as f64 / 1024.0;
            // Each step in the chain adds Request (~5.4 KB) + Receipt (per-step adapted randomness + sigs)
            let per_step_bytes = 5400 + compact_receipt_bytes(cur_rand.len(), single_r_bytes);
            let full_chain_kb = auth_only_kb + (k * per_step_bytes) as f64 / 1024.0;

            writeln!(
                csv,
                "{k},true,{single_r_bytes},{norm_l2:.2},{beta_l2:.2},{sanitize_ms:.3},{:.3},{:.3},{auth_only_kb:.2},{full_chain_kb:.2}",
                auth_only_stats.median_ms, full_chain_stats.median_ms
            )
            .unwrap();
        }
    }
}

/// Experiment 5: Strict Apples-to-Apples >=128-bit Security Baseline Comparison
/// (512x512, b=32, n_leaves=256, 10% contiguous region = 36 editable leaves, compact binary sizes, ZERO placeholders).
fn run_exp5_baseline_comparison(out_dir: &Path, pq128_kp: &LchKeyPair, pq128_keygen_ms: f64) {
    println!("[Exp 5] Running strict 128-bit apples-to-apples baseline comparison (512x512, b=32, 10% edit)...");
    let mut csv = File::create(out_dir.join("exp5_baseline_comparison.csv")).unwrap();
    writeln!(
        csv,
        "scheme,security_level,post_quantum,issuer_free_edit,keygen_ms,sign_auth_ms,sanitize_or_resign_ms,verify_ms,ch_pk_kb,single_rand_bytes,receipt_compact_kb"
    )
    .unwrap();

    let img = make_image(512, 512);
    let layout = ImageLayout::for_image(512, 512, 32).unwrap(); // depth=4, 256 leaves
    let region = contiguous_rect_region(&layout, 10.0);
    let editable_indices = region.editable_leaf_indices();
    let padded_orig = img.pad_to_layout(&layout).unwrap();
    let outcome = apply_edit(&img, &region, &EditOp::BoxBlur { radius: 2 }).unwrap();
    let padded_new = outcome.edited_image.pad_to_layout(&layout).unwrap();

    let ca = IdentityAuthority::new().unwrap();
    let (issuer_cert, issuer_sk) = ca.issue_identity("issuer", Role::Issuer, 1000).unwrap();
    let (editor_cert, editor_sk) = ca.issue_identity("editor", Role::Editor, 1001).unwrap();
    let (san_cert, san_sk) = ca.issue_identity("sanitizer", Role::Sanitizer, 1002).unwrap();

    // =========================================================================
    // B1: Pure ML-DSA-65 whole-image re-signing baseline (NIST Level 3 PQ, NO issuer-free edit)
    // =========================================================================
    let mut b1_kp = MlDsaKeyPair::generate().unwrap();
    let b1_keygen = measure(10, || {
        b1_kp = MlDsaKeyPair::generate().unwrap();
    });
    let mut b1_sig = b1_kp.sign(CTX_AUTH_CERT, &img.data).unwrap();
    let b1_sign = measure(10, || {
        let h = hash_tagged(b"B1:img", &[&img.data]);
        b1_sig = b1_kp.sign(CTX_AUTH_CERT, &h).unwrap();
    });
    let b1_resign = measure(10, || {
        let h = hash_tagged(b"B1:img", &[&outcome.edited_image.data]);
        b1_sig = b1_kp.sign(CTX_AUTH_CERT, &h).unwrap();
    });
    let b1_verify = measure(10, || {
        let h = hash_tagged(b"B1:img", &[&outcome.edited_image.data]);
        b1_kp.pk.verify(CTX_AUTH_CERT, &h, &b1_sig).unwrap();
    });
    writeln!(
        csv,
        "B1_Pure_ML_DSA_65,NIST-L3-PQ,true,false,{:.3},{:.3},{:.3},{:.3},{:.2},0,{:.2}",
        b1_keygen.median_ms,
        b1_sign.median_ms,
        b1_resign.median_ms,
        b1_verify.median_ms,
        b1_kp.pk.bytes.len() as f64 / 1024.0,
        b1_sig.bytes.len() as f64 / 1024.0
    )
    .unwrap();

    // =========================================================================
    // B2: Classic P-256 EC-CH inside the EXACT SAME quadtree dual-root + ML-DSA protocol shell
    // (128-bit classical security ONLY; controls all variables except the Chameleon Hash primitive)
    // =========================================================================
    let mut ec = ClassicEcCh::keygen();
    let b2_keygen = measure(10, || {
        ec = ClassicEcCh::keygen();
    });
    let img_id_b2 = derive_img_id(&issuer_cert.ml_dsa_pk, b"b2-ec-ch", &layout.layout_hash());
    let policy_id_b2 = hash_tagged(b"B2:policy", &[&img_id_b2]);

    let mut ec_rands: BTreeMap<usize, Scalar> = BTreeMap::new();
    let mut b2_r_auth = [0u8; 32];
    let mut b2_cert_sig = issuer_sk.sign(CTX_AUTH_CERT, &b2_r_auth).unwrap();
    let b2_sign = measure(5, || {
        let _r_orig = ContentTree::build(img_id_b2, &padded_orig).unwrap().root();
        ec_rands.clear();
        for &idx in &editable_indices {
            ec_rands.insert(idx, Scalar::random(&mut OsRng));
        }
        b2_r_auth = ec.build_auth_root(&img_id_b2, &policy_id_b2, &region, &padded_orig, &ec_rands);
        b2_cert_sig = issuer_sk.sign(CTX_AUTH_CERT, &b2_r_auth).unwrap();
    });

    let req_msg_b2 = hash_tagged(b"B2:req", &[&b2_r_auth]);
    let b2_req_sig = editor_sk.sign(CTX_EDIT_REQUEST, &req_msg_b2).unwrap();
    let mut ec_rands_new = ec_rands.clone();
    let mut b2_rec_sig = san_sk.sign(CTX_EDIT_RECEIPT, &b2_r_auth).unwrap();

    let b2_sanitize = measure(5, || {
        issuer_cert.verify_with_role(ca.public_key(), Role::Issuer).unwrap();
        editor_cert.verify_with_role(ca.public_key(), Role::Editor).unwrap();
        san_cert.verify_with_role(ca.public_key(), Role::Sanitizer).unwrap();
        issuer_cert.ml_dsa_pk.verify(CTX_AUTH_CERT, &b2_r_auth, &b2_cert_sig).unwrap();
        editor_cert.ml_dsa_pk.verify(CTX_EDIT_REQUEST, &req_msg_b2, &b2_req_sig).unwrap();
        let _old_r = ContentTree::build(img_id_b2, &padded_orig).unwrap().root();
        let _new_r = ContentTree::build(img_id_b2, &padded_new).unwrap().root();
        ec_rands_new = ec_rands.clone();
        for &idx in &outcome.write_leaves {
            let path = QuadPath::from_leaf_index(idx, layout.depth).unwrap();
            let mh_mask = region.leaves[idx].mask_hash(layout.block_size);
            let tag = leaf_ch_tag(&img_id_b2, &policy_id_b2, &path, &mh_mask);
            let old_m = hash_raw_block(&padded_orig.extract_leaf(idx).unwrap());
            let new_m = hash_raw_block(&padded_new.extract_leaf(idx).unwrap());
            let r_new = ec.adapt(&tag, &old_m, &ec_rands[&idx], &new_m);
            ec_rands_new.insert(idx, r_new);
        }
        let rebuilt = ec.build_auth_root(&img_id_b2, &policy_id_b2, &region, &padded_new, &ec_rands_new);
        assert_eq!(rebuilt, b2_r_auth);
        b2_rec_sig = san_sk.sign(CTX_EDIT_RECEIPT, &b2_r_auth).unwrap();
    });

    let b2_verify = measure(5, || {
        issuer_cert.verify_with_role(ca.public_key(), Role::Issuer).unwrap();
        editor_cert.verify_with_role(ca.public_key(), Role::Editor).unwrap();
        san_cert.verify_with_role(ca.public_key(), Role::Sanitizer).unwrap();
        issuer_cert.ml_dsa_pk.verify(CTX_AUTH_CERT, &b2_r_auth, &b2_cert_sig).unwrap();
        editor_cert.ml_dsa_pk.verify(CTX_EDIT_REQUEST, &req_msg_b2, &b2_req_sig).unwrap();
        san_cert.ml_dsa_pk.verify(CTX_EDIT_RECEIPT, &b2_r_auth, &b2_rec_sig).unwrap();
        let _curr_r = ContentTree::build(img_id_b2, &padded_new).unwrap().root();
        let rebuilt = ec.build_auth_root(&img_id_b2, &policy_id_b2, &region, &padded_new, &ec_rands_new);
        assert_eq!(rebuilt, b2_r_auth);
    });
    writeln!(
        csv,
        "B2_Classic_P256_Quadtree,128-bit-Classic,false,true,{:.3},{:.3},{:.3},{:.3},{:.2},32,{:.2}",
        b2_keygen.median_ms,
        b2_sign.median_ms,
        b2_sanitize.median_ms,
        b2_verify.median_ms,
        ec.pk_bytes_len() as f64 / 1024.0,
        compact_receipt_bytes(outcome.write_leaves.len(), 32) as f64 / 1024.0
    )
    .unwrap();

    // =========================================================================
    // B3: 1D Linear Flat Block Authorization with the EXACT SAME PQ-128 LCH & ML-DSA
    // (No quadtree hierarchy: flat manifest of all 256 block commitments signed directly)
    // =========================================================================
    let pq128_params = &pq128_kp.pk.params;
    let img_id_b3 = derive_img_id(&issuer_cert.ml_dsa_pk, b"b3-linear", &layout.layout_hash());
    let policy_id_b3 = hash_tagged(b"B3:policy", &[&img_id_b3]);
    let mut b3_rands: BTreeMap<usize, pq_veil_core::lch::LchRandomness> = BTreeMap::new();
    let mut b3_manifest = Vec::new();
    let mut b3_cert_sig = issuer_sk.sign(CTX_AUTH_CERT, b"init").unwrap();

    let b3_sign = measure(3, || {
        b3_rands.clear();
        b3_manifest = Vec::with_capacity(layout.num_leaves() * 32);
        for idx in 0..layout.num_leaves() {
            let blk = padded_orig.extract_leaf(idx).unwrap();
            let mh = hash_raw_block(&blk);
            let path = QuadPath::from_leaf_index(idx, layout.depth).unwrap();
            let mh_mask = region.leaves[idx].mask_hash(layout.block_size);
            let ctx = leaf_context_digest(&img_id_b3, &policy_id_b3, &path, &mh_mask);
            if region.leaves[idx].is_editable_leaf() {
                let tag = leaf_ch_tag(&img_id_b3, &policy_id_b3, &path, &mh_mask);
                let r = pq_veil_core::lch::LchRandomness::sample_initial(pq128_params).unwrap();
                let c = pq128_kp.pk.hash(&tag, &mh, &r).unwrap();
                b3_manifest.extend_from_slice(&hash_tagged(DOMAIN_LEAF_AUTH_CH, &[&ctx, &c.to_bytes()]));
                b3_rands.insert(idx, r);
            } else {
                b3_manifest.extend_from_slice(&hash_tagged(DOMAIN_LEAF_AUTH_FIXED, &[&ctx, &mh]));
            }
        }
        b3_cert_sig = issuer_sk.sign(CTX_AUTH_CERT, &b3_manifest).unwrap();
    });

    let b3_req_sig = editor_sk.sign(CTX_EDIT_REQUEST, &b3_manifest[..32]).unwrap();
    let mut b3_rands_new = b3_rands.clone();
    let mut b3_rec_sig = san_sk.sign(CTX_EDIT_RECEIPT, &b3_manifest[..32]).unwrap();

    let b3_sanitize = measure(3, || {
        issuer_cert.verify_with_role(ca.public_key(), Role::Issuer).unwrap();
        editor_cert.verify_with_role(ca.public_key(), Role::Editor).unwrap();
        san_cert.verify_with_role(ca.public_key(), Role::Sanitizer).unwrap();
        issuer_cert.ml_dsa_pk.verify(CTX_AUTH_CERT, &b3_manifest, &b3_cert_sig).unwrap();
        editor_cert.ml_dsa_pk.verify(CTX_EDIT_REQUEST, &b3_manifest[..32], &b3_req_sig).unwrap();
        b3_rands_new = b3_rands.clone();
        for &idx in &outcome.write_leaves {
            let path = QuadPath::from_leaf_index(idx, layout.depth).unwrap();
            let mh_mask = region.leaves[idx].mask_hash(layout.block_size);
            let tag = leaf_ch_tag(&img_id_b3, &policy_id_b3, &path, &mh_mask);
            let old_m = hash_raw_block(&padded_orig.extract_leaf(idx).unwrap());
            let new_m = hash_raw_block(&padded_new.extract_leaf(idx).unwrap());
            let r_new = pq128_kp.sk.adapt(&pq128_kp.pk, &tag, &old_m, &b3_rands[&idx], &new_m).unwrap();
            b3_rands_new.insert(idx, r_new);
        }
        b3_rec_sig = san_sk.sign(CTX_EDIT_RECEIPT, &b3_manifest[..32]).unwrap();
    });

    let b3_verify = measure(3, || {
        issuer_cert.verify_with_role(ca.public_key(), Role::Issuer).unwrap();
        editor_cert.verify_with_role(ca.public_key(), Role::Editor).unwrap();
        san_cert.verify_with_role(ca.public_key(), Role::Sanitizer).unwrap();
        let mut rebuilt_manifest = Vec::with_capacity(layout.num_leaves() * 32);
        for idx in 0..layout.num_leaves() {
            let blk = padded_new.extract_leaf(idx).unwrap();
            let mh = hash_raw_block(&blk);
            let path = QuadPath::from_leaf_index(idx, layout.depth).unwrap();
            let mh_mask = region.leaves[idx].mask_hash(layout.block_size);
            let ctx = leaf_context_digest(&img_id_b3, &policy_id_b3, &path, &mh_mask);
            if region.leaves[idx].is_editable_leaf() {
                let tag = leaf_ch_tag(&img_id_b3, &policy_id_b3, &path, &mh_mask);
                let c = pq128_kp.pk.hash(&tag, &mh, &b3_rands_new[&idx]).unwrap();
                rebuilt_manifest.extend_from_slice(&hash_tagged(DOMAIN_LEAF_AUTH_CH, &[&ctx, &c.to_bytes()]));
            } else {
                rebuilt_manifest.extend_from_slice(&hash_tagged(DOMAIN_LEAF_AUTH_FIXED, &[&ctx, &mh]));
            }
        }
        assert_eq!(rebuilt_manifest, b3_manifest);
        issuer_cert.ml_dsa_pk.verify(CTX_AUTH_CERT, &rebuilt_manifest, &b3_cert_sig).unwrap();
        editor_cert.ml_dsa_pk.verify(CTX_EDIT_REQUEST, &b3_manifest[..32], &b3_req_sig).unwrap();
        san_cert.ml_dsa_pk.verify(CTX_EDIT_RECEIPT, &b3_manifest[..32], &b3_rec_sig).unwrap();
    });

    let single_r_pq128 = pq128_params.randomness_compact_bytes();
    writeln!(
        csv,
        "B3_Linear_Flat_PQ128,128-bit-PQ,true,true,{:.3},{:.3},{:.3},{:.3},{:.2},{single_r_pq128},{:.2}",
        pq128_keygen_ms,
        b3_sign.median_ms,
        b3_sanitize.median_ms,
        b3_verify.median_ms,
        pq128_params.pk_compact_bytes() as f64 / 1024.0,
        (compact_receipt_bytes(outcome.write_leaves.len(), single_r_pq128) + b3_manifest.len()) as f64 / 1024.0
    )
    .unwrap();

    // =========================================================================
    // PQ-VEIL (Formal >=128-bit PQ-128 SIS + ML-DSA-65 + Quadtree Dual Roots)
    // =========================================================================
    let img_id_pq = derive_img_id(&issuer_cert.ml_dsa_pk, b"pqveil-pq128", &layout.layout_hash());
    let policy_pq = RegionPolicy {
        img_id: img_id_pq,
        layout_hash: layout.layout_hash(),
        rules: vec![EditorRule {
            editor_id: "editor".into(),
            allowed_region: region.clone(),
            allowed_ops: vec![OpRule::BoxBlur { max_radius: 2 }],
        }],
        ch_pk: pq128_kp.pk.clone(),
    };

    let mut cert_opt = None;
    let mut rand0_opt = None;
    let pq_sign = measure(3, || {
        let (c, r) = sign_auth(
            ca.public_key(),
            issuer_cert.clone(),
            &issuer_sk,
            &img,
            layout.clone(),
            policy_pq.clone(),
        )
        .unwrap();
        cert_opt = Some(c);
        rand0_opt = Some(r);
    });
    let cert = cert_opt.unwrap();
    let rand0 = rand0_opt.unwrap();

    let bundle = create_edit_bundle(
        "req-pq128",
        &cert,
        editor_cert.clone(),
        &editor_sk,
        &img,
        region.clone(),
        EditOp::BoxBlur { radius: 2 },
    )
    .unwrap();
    let img1 = RgbImage::new(
        bundle.edited_width,
        bundle.edited_height,
        bundle.edited_rgb_data.clone(),
    )
    .unwrap();

    let mut rec_opt = None;
    let mut rand1_opt = None;
    let pq_san = measure(3, || {
        let (rec, r1) = sanitize_edit(
            "rec-pq128",
            ca.public_key(),
            &cert,
            san_cert.clone(),
            &san_sk,
            &pq128_kp.sk,
            &img,
            &rand0,
            &bundle,
        )
        .unwrap();
        rec_opt = Some(rec);
        rand1_opt = Some(r1);
    });
    let rec = rec_opt.unwrap();
    let rand1 = rand1_opt.unwrap();
    let step = EditStep {
        request: bundle.request,
        receipt: rec.clone(),
    };

    let pq_ver = measure(3, || {
        verify_auth(ca.public_key(), &cert, &img1, &rand1, std::slice::from_ref(&step)).unwrap();
    });

    writeln!(
        csv,
        "PQ_VEIL_StdSIS_PQ128,128-bit-PQ,true,true,{:.3},{:.3},{:.3},{:.3},{:.2},{single_r_pq128},{:.2}",
        pq128_keygen_ms,
        pq_sign.median_ms,
        pq_san.median_ms,
        pq_ver.median_ms,
        pq128_params.pk_compact_bytes() as f64 / 1024.0,
        compact_receipt_bytes(rec.adapted_randomness.len(), single_r_pq128) as f64 / 1024.0
    )
    .unwrap();

    // =========================================================================
    // PQ-VEIL Module-SIS (Formal >=128-bit M-SIS PQ-128: N=256, d=2 => n_eff=512, q=2^22)
    // Exact same quadtree dual-root + full CA/Issuer/Editor/Sanitizer ML-DSA-65 verification
    // + canonical pk.digest() policy binding (70.5 KB pk => <0.1ms hash overhead!)
    // =========================================================================
    let msis_params = MlchParams::pq_128();
    let mut msis_kp = MlchKeyPair::generate(msis_params.clone()).unwrap();
    let msis_keygen = measure(5, || {
        msis_kp = MlchKeyPair::generate(msis_params.clone()).unwrap();
    });
    let img_id_m = derive_img_id(&issuer_cert.ml_dsa_pk, b"pqveil-msis128", &layout.layout_hash());
    let policy_id_m = hash_tagged(b"PQVEIL:msis_policy", &[&img_id_m, &msis_kp.pk.digest()]);

    let mut msis_rands: BTreeMap<usize, MlchRandomness> = BTreeMap::new();
    let mut msis_r_auth = [0u8; 32];
    let mut msis_cert_sig = issuer_sk.sign(CTX_AUTH_CERT, &msis_r_auth).unwrap();
    let msis_sign = measure(5, || {
        let _r_orig = ContentTree::build(img_id_m, &padded_orig).unwrap().root();
        let _pid = hash_tagged(b"PQVEIL:msis_policy", &[&img_id_m, &msis_kp.pk.digest()]);
        msis_rands.clear();
        for &idx in &editable_indices {
            msis_rands.insert(idx, MlchRandomness::sample_initial(&msis_params).unwrap());
        }
        msis_r_auth = build_mlch_auth_root(&msis_kp.pk, &img_id_m, &policy_id_m, &region, &padded_orig, &msis_rands);
        msis_cert_sig = issuer_sk.sign(CTX_AUTH_CERT, &msis_r_auth).unwrap();
    });

    let msis_req_msg = hash_tagged(b"PQVEIL:msis_req", &[&msis_r_auth]);
    let msis_req_sig = editor_sk.sign(CTX_EDIT_REQUEST, &msis_req_msg).unwrap();
    let mut msis_rands_new = msis_rands.clone();
    let mut msis_rec_sig = san_sk.sign(CTX_EDIT_RECEIPT, &msis_r_auth).unwrap();

    let msis_san = measure(5, || {
        issuer_cert.verify_with_role(ca.public_key(), Role::Issuer).unwrap();
        editor_cert.verify_with_role(ca.public_key(), Role::Editor).unwrap();
        san_cert.verify_with_role(ca.public_key(), Role::Sanitizer).unwrap();
        issuer_cert.ml_dsa_pk.verify(CTX_AUTH_CERT, &msis_r_auth, &msis_cert_sig).unwrap();
        editor_cert.ml_dsa_pk.verify(CTX_EDIT_REQUEST, &msis_req_msg, &msis_req_sig).unwrap();
        let _old_r = ContentTree::build(img_id_m, &padded_orig).unwrap().root();
        let _new_r = ContentTree::build(img_id_m, &padded_new).unwrap().root();
        msis_rands_new = msis_rands.clone();
        for &idx in &outcome.write_leaves {
            let path = QuadPath::from_leaf_index(idx, layout.depth).unwrap();
            let mh_mask = region.leaves[idx].mask_hash(layout.block_size);
            let tag = leaf_ch_tag(&img_id_m, &policy_id_m, &path, &mh_mask);
            let old_m = hash_raw_block(&padded_orig.extract_leaf(idx).unwrap());
            let new_m = hash_raw_block(&padded_new.extract_leaf(idx).unwrap());
            let r_new = msis_kp.sk.adapt(&msis_kp.pk, &tag, &old_m, &msis_rands[&idx], &new_m).unwrap();
            msis_rands_new.insert(idx, r_new);
        }
        let rebuilt = build_mlch_auth_root(&msis_kp.pk, &img_id_m, &policy_id_m, &region, &padded_new, &msis_rands_new);
        assert_eq!(rebuilt, msis_r_auth);
        msis_rec_sig = san_sk.sign(CTX_EDIT_RECEIPT, &msis_r_auth).unwrap();
    });

    let msis_ver = measure(5, || {
        issuer_cert.verify_with_role(ca.public_key(), Role::Issuer).unwrap();
        editor_cert.verify_with_role(ca.public_key(), Role::Editor).unwrap();
        san_cert.verify_with_role(ca.public_key(), Role::Sanitizer).unwrap();
        let _pid = hash_tagged(b"PQVEIL:msis_policy", &[&img_id_m, &msis_kp.pk.digest()]);
        issuer_cert.ml_dsa_pk.verify(CTX_AUTH_CERT, &msis_r_auth, &msis_cert_sig).unwrap();
        editor_cert.ml_dsa_pk.verify(CTX_EDIT_REQUEST, &msis_req_msg, &msis_req_sig).unwrap();
        san_cert.ml_dsa_pk.verify(CTX_EDIT_RECEIPT, &msis_r_auth, &msis_rec_sig).unwrap();
        let _curr_r = ContentTree::build(img_id_m, &padded_new).unwrap().root();
        let rebuilt = build_mlch_auth_root(&msis_kp.pk, &img_id_m, &policy_id_m, &region, &padded_new, &msis_rands_new);
        assert_eq!(rebuilt, msis_r_auth);
    });

    let single_r_msis = msis_params.randomness_compact_bytes();
    writeln!(
        csv,
        "PQ_VEIL_ModuleSIS_PQ128,128-bit-PQ,true,true,{:.3},{:.3},{:.3},{:.3},{:.2},{single_r_msis},{:.2}",
        msis_keygen.median_ms,
        msis_sign.median_ms,
        msis_san.median_ms,
        msis_ver.median_ms,
        msis_params.pk_compact_bytes() as f64 / 1024.0,
        compact_receipt_bytes(outcome.write_leaves.len(), single_r_msis) as f64 / 1024.0
    )
    .unwrap();

    println!(
        "  B1 (Pure ML-DSA-65):        sign={:.1}ms, resign={:.1}ms, verify={:.1}ms",
        b1_sign.median_ms, b1_resign.median_ms, b1_verify.median_ms
    );
    println!(
        "  B2 (P-256 Quadtree):        sign={:.1}ms, sanitize={:.1}ms, verify={:.1}ms",
        b2_sign.median_ms, b2_sanitize.median_ms, b2_verify.median_ms
    );
    println!(
        "  B3 (1D Linear StdSIS):      sign={:.1}ms, sanitize={:.1}ms, verify={:.1}ms",
        b3_sign.median_ms, b3_sanitize.median_ms, b3_verify.median_ms
    );
    println!(
        "  PQ-VEIL (StdSIS PQ128):     keygen={:.1}ms, sign={:.1}ms, sanitize={:.1}ms, verify={:.1}ms, pk={:.1}KB",
        pq128_keygen_ms, pq_sign.median_ms, pq_san.median_ms, pq_ver.median_ms, pq128_params.pk_compact_bytes() as f64 / 1024.0
    );
    println!(
        "  PQ-VEIL (ModuleSIS PQ128):  keygen={:.1}ms, sign={:.1}ms, sanitize={:.1}ms, verify={:.1}ms, pk={:.1}KB",
        msis_keygen.median_ms, msis_sign.median_ms, msis_san.median_ms, msis_ver.median_ms, msis_params.pk_compact_bytes() as f64 / 1024.0
    );
}
