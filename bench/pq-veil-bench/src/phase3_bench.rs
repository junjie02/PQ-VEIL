//! Phase 3 System Evaluation Suite (`phase3-bench`)
//!
//! Measures end-to-end PQ-VEIL system performance with Phase 3 Trusted Subtree Cache
//! (`VerifyMode::CachedIncremental` vs. `VerifyMode::Full`):
//! - Exp-P3-1: Resolution & Edit-Area Scaling (256x256, 512x512, 1024x1024; 1.6%..25.0% edit area)
//! - Exp-P3-2: 10-Step Consecutive Editing Cumulative Verification + Full E2E Pipeline Breakdown
//!             (ML-DSA-65 + Tagged MP12-LCH + HierFold-PQ 128-bit ZKP + CachedIncremental Verify)

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use pq_veil_core::cache::TrustedVerifyCache;
use pq_veil_core::identity::{IdentityAuthority, Role};
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{ImageLayout, RegionMask};
use pq_veil_core::lch::{LchKeyPair, LchParams};
use pq_veil_core::ops::EditOp;
use pq_veil_core::protocol::{
    create_edit_bundle, derive_img_id, sanitize_edit, sign_auth, EditStep, EditorRule, OpRule,
    RegionPolicy, VerificationVerdict,
};
use pq_veil_zk::hierfold::folding::{prove_hierfold, verify_hierfold, HierFoldConfig};

fn sample_image(w: u32, h: u32) -> RgbImage {
    RgbImage::from_fn(w, h, |x, y| {
        [
            ((x * 7 + y * 3 + 17) % 256) as u8,
            ((x * 5 + y * 11 + 43) % 256) as u8,
            ((x * 3 + y * 13 + 91) % 256) as u8,
        ]
    })
    .unwrap()
}

fn median(mut vals: Vec<f64>) -> f64 {
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        0.5 * (vals[n / 2 - 1] + vals[n / 2])
    }
}

fn run_exp_p3_1(out_dir: &Path) {
    println!("=== Exp-P3-1: Full vs. CachedIncremental across Resolutions & Edit Ratios ===");
    let mut csv = File::create(out_dir.join("exp_p3_1_resolution_scaling.csv")).unwrap();
    writeln!(
        csv,
        "resolution,block_size,total_leaves,edit_ratio_pct,recomputed_leaves,reused_leaves,recomputed_internal_nodes,cache_digest_kb,full_verify_ms,inc_verify_ms,speedup"
    )
    .unwrap();

    let ca = IdentityAuthority::new().unwrap();
    let (issuer_cert, issuer_sk) = ca.issue_identity("issuer_bench", Role::Issuer, 1000).unwrap();
    let (editor_cert, editor_sk) = ca.issue_identity("editor_bench", Role::Editor, 1001).unwrap();
    let (sanitizer_cert, sanitizer_sk) =
        ca.issue_identity("sanitizer_bench", Role::Sanitizer, 1002).unwrap();
    let lch_kp = LchKeyPair::generate(LchParams::standard()).unwrap();

    let resolutions = [256u32, 512, 1024];
    let block_size = 16u32;
    // Side fractions: 1/8 (1.56%), 1/4 (6.25%), 3/8 (14.06%), 1/2 (25.00%)
    let side_fracs: [(u32, u32, f64); 4] = [
        (1, 8, 1.56),
        (1, 4, 6.25),
        (3, 8, 14.06),
        (1, 2, 25.00),
    ];

    for &dim in &resolutions {
        let img0 = sample_image(dim, dim);
        let layout = ImageLayout::for_image(dim, dim, block_size).unwrap();
        let total_leaves = layout.num_leaves();

        for &(num, den, ratio_pct) in &side_fracs {
            let edit_side = (dim * num) / den;
            let allowed_region = RegionMask::from_rect(layout.clone(), 0, 0, edit_side, edit_side);
            let nonce = format!("p3-1-{dim}-{num}-{den}");
            let img_id = derive_img_id(
                &issuer_cert.ml_dsa_pk,
                nonce.as_bytes(),
                &layout.layout_hash(),
            );
            let policy = RegionPolicy {
                img_id,
                layout_hash: layout.layout_hash(),
                rules: vec![EditorRule {
                    editor_id: "editor_bench".into(),
                    allowed_region: allowed_region.clone(),
                    allowed_ops: vec![OpRule::Redact, OpRule::BoxBlur { max_radius: 2 }],
                }],
                ch_pk: lch_kp.pk.clone(),
            };

            let (auth_cert, rand0) = sign_auth(
                ca.public_key(),
                issuer_cert.clone(),
                &issuer_sk,
                &img0,
                layout.clone(),
                policy,
            )
            .unwrap();

            // Perform 1 edit on the authorized region
            let bundle1 = create_edit_bundle(
                format!("req-{dim}-{num}"),
                &auth_cert,
                editor_cert.clone(),
                &editor_sk,
                &img0,
                allowed_region,
                EditOp::Redact { color: [0, 0, 0] },
            )
            .unwrap();
            let (rec1, rand1) = sanitize_edit(
                format!("rec-{dim}-{num}"),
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
            let steps = vec![EditStep {
                request: bundle1.request,
                receipt: rec1,
            }];

            // Measure Full verify (median of 5 runs)
            let mut full_times = Vec::with_capacity(5);
            for _ in 0..5 {
                let mut c = TrustedVerifyCache::new();
                let rep = c
                    .verify_full_and_cache(
                        ca.public_key(),
                        &auth_cert,
                        &img1,
                        &rand1,
                        &steps,
                        false,
                    )
                    .unwrap();
                assert!(matches!(rep.verdict, VerificationVerdict::VerifiedEdited { .. }));
                full_times.push(rep.elapsed_ms);
            }
            let full_ms = median(full_times);

            // Warm cache at original image (step 0), then measure CachedIncremental on step 1 (median of 5 runs)
            let mut inc_times = Vec::with_capacity(5);
            let mut last_rep = None;
            for _ in 0..5 {
                let mut c = TrustedVerifyCache::new();
                c.verify_full_and_cache(ca.public_key(), &auth_cert, &img0, &rand0, &[], true)
                    .unwrap();
                let rep = c
                    .verify_incremental(
                        ca.public_key(),
                        &auth_cert,
                        &img1,
                        &rand1,
                        &steps,
                        false,
                    )
                    .unwrap();
                assert!(rep.cache_hit);
                assert!(matches!(rep.verdict, VerificationVerdict::VerifiedEdited { .. }));
                inc_times.push(rep.elapsed_ms);
                last_rep = Some(rep);
            }
            let inc_ms = median(inc_times);
            let rep = last_rep.unwrap();
            let speedup = full_ms / inc_ms.max(0.001);
            let cache_kb = rep.cache_digest_bytes as f64 / 1024.0;

            println!(
                "  {dim}x{dim} | area={ratio_pct:5.2}% | leaves={:4}/{:4} | int={:4} | Full={:7.2} ms | Inc={:6.2} ms | speedup={:5.2}x | cache={:6.2} KB",
                rep.recomputed_leaves,
                total_leaves,
                rep.recomputed_internal_nodes,
                full_ms,
                inc_ms,
                speedup,
                cache_kb
            );
            writeln!(
                csv,
                "{dim}x{dim},{block_size},{total_leaves},{ratio_pct:.2},{},{},{},{cache_kb:.2},{full_ms:.3},{inc_ms:.3},{speedup:.2}",
                rep.recomputed_leaves,
                rep.reused_leaves,
                rep.recomputed_internal_nodes
            )
            .unwrap();
        }
    }
}

fn run_exp_p3_2(out_dir: &Path) {
    println!("\n=== Exp-P3-2: 10-Step Consecutive Edits (Full vs. CachedIncremental + HierFold-PQ ZKP) ===");
    let mut csv_steps = File::create(out_dir.join("exp_p3_2_consecutive_10edits.csv")).unwrap();
    writeln!(
        csv_steps,
        "resolution,step,op,zkp_prove_ms,zkp_proof_kb,sanitize_ms,full_verify_total_ms,inc_verify_total_ms,cum_full_ms,cum_inc_ms,step_speedup,recomputed_leaves,reused_leaves"
    )
    .unwrap();

    let ca = IdentityAuthority::new().unwrap();
    let (issuer_cert, issuer_sk) = ca.issue_identity("issuer_e2e", Role::Issuer, 2000).unwrap();
    let (editor_cert, editor_sk) = ca.issue_identity("editor_e2e", Role::Editor, 2001).unwrap();
    let (sanitizer_cert, sanitizer_sk) =
        ca.issue_identity("sanitizer_e2e", Role::Sanitizer, 2002).unwrap();
    let lch_kp = LchKeyPair::generate(LchParams::standard()).unwrap();

    for &dim in &[512u32, 1024u32] {
        let block_size = 16u32;
        let layout = ImageLayout::for_image(dim, dim, block_size).unwrap();
        let img0 = sample_image(dim, dim);
        let img_id = derive_img_id(
            &issuer_cert.ml_dsa_pk,
            format!("p3-2-10step-{dim}").as_bytes(),
            &layout.layout_hash(),
        );

        // Authorize a 256x160 region containing 10 distinct 32x32 sub-patches (4 leaves each)
        let allowed_region = RegionMask::from_rect(layout.clone(), 0, 0, 256, 160);
        let policy = RegionPolicy {
            img_id,
            layout_hash: layout.layout_hash(),
            rules: vec![EditorRule {
                editor_id: "editor_e2e".into(),
                allowed_region,
                allowed_ops: vec![
                    OpRule::Redact,
                    OpRule::BoxBlur { max_radius: 2 },
                    OpRule::Mosaic { max_cell_size: 4 },
                ],
            }],
            ch_pk: lch_kp.pk.clone(),
        };

        let t_sign = Instant::now();
        let (auth_cert, mut cur_rand) = sign_auth(
            ca.public_key(),
            issuer_cert.clone(),
            &issuer_sk,
            &img0,
            layout.clone(),
            policy,
        )
        .unwrap();
        let sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;
        println!("  [{dim}x{dim}] SignAuth = {sign_ms:.2} ms");

        // Warm verifier cache with original image (Step 0)
        let mut inc_cache = TrustedVerifyCache::new();
        inc_cache
            .verify_full_and_cache(ca.public_key(), &auth_cert, &img0, &cur_rand, &[], true)
            .unwrap();

        let mut cur_img = img0.clone();
        let mut steps = Vec::new();
        let mut zkps = Vec::new();
        let mut cum_full = 0.0;
        let mut cum_inc = 0.0;

        for step_idx in 1..=10usize {
            let col = ((step_idx - 1) % 5) as u32;
            let row = ((step_idx - 1) / 5) as u32;
            let x0 = col * 48 + 16;
            let y0 = row * 64 + 16;
            let x1 = x0 + 32;
            let y1 = y0 + 32;
            let req_region = RegionMask::from_rect(layout.clone(), x0, y0, x1, y1);

            let (op_name, op) = match step_idx % 3 {
                1 => ("Redact", EditOp::Redact { color: [0, 0, 0] }),
                2 => ("BoxBlur(r=2)", EditOp::BoxBlur { radius: 2 }),
                _ => ("Mosaic(c=4)", EditOp::Mosaic { cell_size: 4 }),
            };

            let bundle = create_edit_bundle(
                format!("req-{dim}-{step_idx}"),
                &auth_cert,
                editor_cert.clone(),
                &editor_sk,
                &cur_img,
                req_region.clone(),
                op.clone(),
            )
            .unwrap();
            let next_img = RgbImage::new(
                bundle.edited_width,
                bundle.edited_height,
                bundle.edited_rgb_data.clone(),
            )
            .unwrap();

            // Phase 2: Generate real HierFold-PQ 128-bit ZKP
            let (zkp, zkp_tel) = prove_hierfold(
                &cur_img,
                &next_img,
                img_id,
                &req_region,
                &op,
                HierFoldConfig::a4_full_hierfold_pq(),
            )
            .unwrap();

            // Phase 1+2: Sanitize + LCH adapt
            let t_san = Instant::now();
            verify_hierfold(&zkp, zkp.public_inputs.r_old, zkp.public_inputs.r_new).unwrap();
            let (rec, next_rand) = sanitize_edit(
                format!("rec-{dim}-{step_idx}"),
                ca.public_key(),
                &auth_cert,
                sanitizer_cert.clone(),
                &sanitizer_sk,
                &lch_kp.sk,
                &cur_img,
                &cur_rand,
                &bundle,
            )
            .unwrap();
            let sanitize_ms = t_san.elapsed().as_secs_f64() * 1000.0;

            cur_img = next_img;
            cur_rand = next_rand;
            steps.push(EditStep {
                request: bundle.request,
                receipt: rec,
            });
            zkps.push(zkp);

            // Full Verify (auth full tree + all edit steps + all ZKPs)
            let t_full = Instant::now();
            let mut tmp_cache = TrustedVerifyCache::new();
            let rep_full = tmp_cache
                .verify_full_and_cache(
                    ca.public_key(),
                    &auth_cert,
                    &cur_img,
                    &cur_rand,
                    &steps,
                    false,
                )
                .unwrap();
            assert!(matches!(
                rep_full.verdict,
                VerificationVerdict::VerifiedEdited { .. }
            ));
            for p in &zkps {
                verify_hierfold(p, p.public_inputs.r_old, p.public_inputs.r_new).unwrap();
            }
            let full_total_ms = t_full.elapsed().as_secs_f64() * 1000.0;

            // CachedIncremental Verify (reused subtree cache + delta step + delta ZKP)
            let t_inc = Instant::now();
            let rep_inc = inc_cache
                .verify_incremental(
                    ca.public_key(),
                    &auth_cert,
                    &cur_img,
                    &cur_rand,
                    &steps,
                    true,
                )
                .unwrap();
            assert!(rep_inc.cache_hit);
            assert!(matches!(
                rep_inc.verdict,
                VerificationVerdict::VerifiedEdited { .. }
            ));
            let latest_p = zkps.last().unwrap();
            verify_hierfold(
                latest_p,
                latest_p.public_inputs.r_old,
                latest_p.public_inputs.r_new,
            )
            .unwrap();
            let inc_total_ms = t_inc.elapsed().as_secs_f64() * 1000.0;

            cum_full += full_total_ms;
            cum_inc += inc_total_ms;
            let step_speedup = full_total_ms / inc_total_ms.max(0.001);
            let zkp_kb = zkp_tel.proof_bytes as f64 / 1024.0;

            println!(
                "    Step {:2} ({:12}): ZKP={:6.1}ms ({:6.1}KB) | Full={:7.2}ms | Inc={:6.2}ms ({:5.2}x) | reused={}/{}",
                step_idx,
                op_name,
                zkp_tel.total_prove_ms,
                zkp_kb,
                full_total_ms,
                inc_total_ms,
                step_speedup,
                rep_inc.reused_leaves,
                rep_inc.total_leaves
            );
            writeln!(
                csv_steps,
                "{dim}x{dim},{step_idx},{op_name},{:.3},{zkp_kb:.2},{sanitize_ms:.3},{full_total_ms:.3},{inc_total_ms:.3},{cum_full:.3},{cum_inc:.3},{step_speedup:.2},{},{}",
                zkp_tel.total_prove_ms,
                rep_inc.recomputed_leaves,
                rep_inc.reused_leaves
            )
            .unwrap();
        }
        println!(
            "  => [{dim}x{dim}] 10-Step Cumulative Verify: Full = {cum_full:.2} ms vs. CachedIncremental = {cum_inc:.2} ms (Overall {:.2}x speedup)",
            cum_full / cum_inc.max(0.001)
        );
    }
}

fn main() {
    let out_dir = Path::new("bench/results/phase3");
    fs::create_dir_all(out_dir).unwrap();
    run_exp_p3_1(out_dir);
    run_exp_p3_2(out_dir);
    println!("\nPhase 3 benchmarks complete. CSVs written to {}", out_dir.display());
}
