//! Reproducible Phase 2 Controlled Ablation & Cross-Paradigm Benchmark Suite for PQ-VEIL.
//!
//! Runs 5 strict 128-bit post-quantum experiments (zero placeholders, all real proving & verification):
//! - Exp-P2-1: Single-variable ablation of HierFold-PQ's 4 mathematical innovations (A0 -> A1 -> A2 -> A3 -> A4)
//! - Exp-P2-2: Edit area ratio scaling (1%..50%) + Cross-paradigm comparison (HierFold-PQ vs. Winterfell PQ-128 STARK)
//! - Exp-P2-3: Operator & read-only neighborhood radius sensitivity (`Redact`, `BoxBlur r=1,2,4`, `Mosaic s=4,8`)
//! - Exp-P2-4: Region shape (contiguous vs. scattered) & 4-group STARK ablation (G1/G2/G3/G4) vs. HierFold-PQ
//! - Exp-P2-5: Goldilocks R_q arithmetic micro-benchmark (Schoolbook vs. NTT vs. Sparse Challenge)

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use pq_veil_core::hash::{hash_tagged, DOMAIN_IMG_ID};
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{ImageLayout, RegionMask};
use pq_veil_core::ops::{apply_edit, EditOp};
use pq_veil_zk::hierfold::folding::{prove_hierfold, verify_hierfold, HierFoldConfig};
use pq_veil_zk::hierfold::ring::{NttContext, RingPoly, SparseChallenge, RING_N};
use pq_veil_zk::stark::chunked_prover::{prove_edit_stark, verify_edit_stark, AblationMode};
use pq_veil_zk::stark::StarkSecurityLevel;

fn make_image(w: u32, h: u32) -> RgbImage {
    RgbImage::from_fn(w, h, |x, y| {
        [
            ((x * 13 + y * 7 + 19) % 251) as u8,
            ((x * 5 + y * 17 + 61) % 251) as u8,
            ((x * 23 + y * 3 + 109) % 251) as u8,
        ]
    })
    .unwrap()
}

fn op_label(op: &EditOp) -> String {
    match op {
        EditOp::Redact { .. } => "Redact(r=0)".into(),
        EditOp::BoxBlur { radius } => format!("BoxBlur(r={radius})"),
        EditOp::Mosaic { cell_size } => format!("Mosaic(s={cell_size})"),
    }
}

fn main() {
    let out_dir = Path::new("bench/results/phase2");
    fs::create_dir_all(out_dir).expect("create phase2 results dir");

    println!("==================================================================");
    println!(" PQ-VEIL Phase 2 Benchmark Suite (128-bit Post-Quantum Security)");
    println!("==================================================================\n");

    run_exp1_hierfold_ablation(out_dir);
    run_exp2_area_scaling_and_cross_paradigm(out_dir);
    run_exp3_halo_radius_sensitivity(out_dir);
    run_exp4_shape_and_4group_ablation(out_dir);
    run_exp5_ring_microbench(out_dir);
    run_exp6_1024_hd_ablation(out_dir);

    println!("\nAll Phase 2 benchmark CSVs saved to: {}", out_dir.display());
}

/// Exp-P2-1: Single-variable ablation A0 -> A1 -> A2 -> A3 -> A4 on 256x256 (block=16, 256 leaves).
fn run_exp1_hierfold_ablation(out_dir: &Path) {
    println!("[Exp-P2-1] HierFold-PQ Single-Variable Innovation Ablation (256x256, b=16, 10% edit)...");
    let img = make_image(256, 256);
    let layout = ImageLayout::for_image(256, 256, 16).unwrap(); // depth=4, 256 leaves
    // 5x5 blocks = 25/256 = 9.8% edit area in center
    let region = RegionMask::from_rect(layout, 64, 64, 144, 144);
    let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"exp-p2-1"]);

    let ops = [
        EditOp::Redact { color: [0, 0, 0] },
        EditOp::BoxBlur { radius: 2 },
        EditOp::Mosaic { cell_size: 8 },
    ];
    let configs = [
        HierFoldConfig::a0_full_image_baseline(),
        HierFoldConfig::a1_generic_single_track_2to1(),
        HierFoldConfig::a2_plus_quad_4to1(),
        HierFoldConfig::a3_plus_bhnd_logup(),
        HierFoldConfig::a4_full_hierfold_pq(),
    ];

    let mut f = File::create(out_dir.join("exp_p2_1_hierfold_ablation.csv")).unwrap();
    writeln!(
        f,
        "op,config,prove_ms,witness_ms,fold_ms,sumcheck_ms,decider_ms,verify_ms,proof_kb,folding_steps,folding_depth,decomposed_polys,dim_low,dim_high,peak_norm_low,extracted_sis_l2_bits,rejection_attempts"
    )
    .unwrap();

    for op in &ops {
        let outcome = apply_edit(&img, &region, op).unwrap();
        for &cfg in &configs {
            let (proof, tel) = prove_hierfold(
                &img,
                &outcome.edited_image,
                img_id,
                &region,
                op,
                cfg,
            )
            .unwrap();
            let verify_ms = verify_hierfold(
                &proof,
                proof.public_inputs.r_old,
                proof.public_inputs.r_new,
            )
            .unwrap();
            let proof_kb = (tel.proof_bytes as f64) / 1024.0;
            println!(
                "  {:14} | {:22} | prove={:7.2}ms (fold={:6.2}, sc={:5.2}, dec={:5.2}) | ver={:5.2}ms | size={:6.1}KB | depth={:3} decomp={:5} dim=({},{}) ext=2^{:.1}",
                op_label(op),
                cfg.label(),
                tel.total_prove_ms,
                tel.frontend_fold_ms,
                tel.sumcheck_prove_ms,
                tel.decider_prove_ms,
                verify_ms,
                proof_kb,
                tel.folding_depth,
                tel.total_decomposed_polys,
                tel.dim_low,
                tel.dim_high,
                tel.extracted_sis_l2_bits,
            );
            writeln!(
                f,
                "{},{},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.2},{},{},{},{},{},{},{:.2},{}",
                op_label(op),
                cfg.label(),
                tel.total_prove_ms,
                tel.witness_gen_ms,
                tel.frontend_fold_ms,
                tel.sumcheck_prove_ms,
                tel.decider_prove_ms,
                verify_ms,
                proof_kb,
                tel.folding_steps,
                tel.folding_depth,
                tel.total_decomposed_polys,
                tel.dim_low,
                tel.dim_high,
                tel.peak_norm_inf_low,
                tel.extracted_sis_l2_bits,
                tel.rejection_attempts,
            )
            .unwrap();
        }
    }
}

/// Exp-P2-2: Area ratio scaling (1.6%..50%) comparing A0, A1, A4 (HierFold-PQ) vs. Winterfell PQ-128 STARK (G3/G4).
fn run_exp2_area_scaling_and_cross_paradigm(out_dir: &Path) {
    println!("\n[Exp-P2-2] Edit Area Scaling & Cross-Paradigm Comparison (256x256, b=16, BoxBlur r=2)...");
    let img = make_image(256, 256);
    let layout = ImageLayout::for_image(256, 256, 16).unwrap(); // 16x16 blocks = 256 leaves
    let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"exp-p2-2"]);
    let op = EditOp::BoxBlur { radius: 2 };

    // Edit rectangles in block units: 2x2 (1.6%), 4x4 (6.3%), 6x6 (14.1%), 8x8 (25.0%), 11x12 (51.6%)
    let cases: [(&str, u32, u32); 5] = [
        ("1.6%", 32, 32),
        ("6.3%", 64, 64),
        ("14.1%", 96, 96),
        ("25.0%", 128, 128),
        ("50.0%", 128, 256),
    ];

    let mut f = File::create(out_dir.join("exp_p2_2_area_scaling.csv")).unwrap();
    writeln!(
        f,
        "area_pct,scheme,prove_ms,verify_ms,proof_kb,write_leaves,read_only_leaves,decomposed_or_chunks"
    )
    .unwrap();

    for &(pct, w, h) in &cases {
        let x0 = (256 - w) / 2;
        let y0 = (256 - h) / 2;
        let region = RegionMask::from_rect(layout.clone(), x0, y0, x0 + w, y0 + h);
        let outcome = apply_edit(&img, &region, &op).unwrap();

        // 1. A1 Generic Single-Track 2-to-1
        let (p_a1, t_a1) = prove_hierfold(
            &img,
            &outcome.edited_image,
            img_id,
            &region,
            &op,
            HierFoldConfig::a1_generic_single_track_2to1(),
        )
        .unwrap();
        let v_a1 = verify_hierfold(&p_a1, p_a1.public_inputs.r_old, p_a1.public_inputs.r_new).unwrap();
        writeln!(
            f,
            "{},A1_Single2to1,{:.3},{:.3},{:.2},{},{},{}",
            pct,
            t_a1.total_prove_ms,
            v_a1,
            t_a1.proof_bytes as f64 / 1024.0,
            p_a1.stats.write_leaves,
            p_a1.stats.read_only_leaves,
            t_a1.total_decomposed_polys
        )
        .unwrap();

        // 2. A4 HierFold-PQ Full
        let (p_a4, t_a4) = prove_hierfold(
            &img,
            &outcome.edited_image,
            img_id,
            &region,
            &op,
            HierFoldConfig::a4_full_hierfold_pq(),
        )
        .unwrap();
        let v_a4 = verify_hierfold(&p_a4, p_a4.public_inputs.r_old, p_a4.public_inputs.r_new).unwrap();
        writeln!(
            f,
            "{},A4_HierFoldPQ,{:.3},{:.3},{:.2},{},{},{}",
            pct,
            t_a4.total_prove_ms,
            v_a4,
            t_a4.proof_bytes as f64 / 1024.0,
            p_a4.stats.write_leaves,
            p_a4.stats.read_only_leaves,
            t_a4.total_decomposed_polys
        )
        .unwrap();

        // 3. Winterfell PQ-128 STARK (G4 Chunked)
        let (p_st, t_st) = prove_edit_stark(
            &img,
            &outcome.edited_image,
            img_id,
            &region,
            &op,
            AblationMode::G4JointTreeChunked {
                max_tree_steps_per_chunk: 64,
                max_pixels_per_chunk: 4096,
            },
            StarkSecurityLevel::Pq128,
        )
        .unwrap();
        let t_ver_st = Instant::now();
        verify_edit_stark(&p_st, p_st.public_inputs.r_old, p_st.public_inputs.r_new).unwrap();
        let v_st = t_ver_st.elapsed().as_secs_f64() * 1000.0;
        writeln!(
            f,
            "{},STARK_PQ128_G4,{:.3},{:.3},{:.2},{},{},{}",
            pct,
            t_st.total_prove_ms,
            v_st,
            t_st.total_proof_bytes as f64 / 1024.0,
            p_st.stats.write_leaves,
            p_st.stats.read_only_leaves,
            t_st.num_tree_chunks + t_st.num_pixel_chunks
        )
        .unwrap();

        println!(
            "  area={:5} (W={:3},N={:2}) | A1={:7.1}ms ({:5.1}KB) | A4_HierFold={:6.1}ms ({:5.1}KB, ver={:4.2}ms) | STARK_G4={:7.1}ms ({:6.1}KB, ver={:4.2}ms)",
            pct,
            p_a4.stats.write_leaves,
            p_a4.stats.read_only_leaves,
            t_a1.total_prove_ms,
            t_a1.proof_bytes as f64 / 1024.0,
            t_a4.total_prove_ms,
            t_a4.proof_bytes as f64 / 1024.0,
            v_a4,
            t_st.total_prove_ms,
            t_st.total_proof_bytes as f64 / 1024.0,
            v_st,
        );
    }
}

/// Exp-P2-3: Operator & neighborhood radius sensitivity (isolates Innovation 3 LogUp Halo Absorption).
fn run_exp3_halo_radius_sensitivity(out_dir: &Path) {
    println!("\n[Exp-P2-3] Operator & Halo Radius Sensitivity (LogUp Halo OFF vs. ON, 256x256 b=16)...");
    let img = make_image(256, 256);
    let layout = ImageLayout::for_image(256, 256, 16).unwrap();
    let region = RegionMask::from_rect(layout, 64, 64, 128, 128); // 4x4 = 16 write leaves
    let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"exp-p2-3"]);

    let ops = [
        EditOp::Redact { color: [10, 20, 30] },
        EditOp::BoxBlur { radius: 1 },
        EditOp::BoxBlur { radius: 2 },
        EditOp::BoxBlur { radius: 4 },
        EditOp::Mosaic { cell_size: 4 },
        EditOp::Mosaic { cell_size: 8 },
    ];

    let mut cfg_no_logup = HierFoldConfig::a4_full_hierfold_pq();
    cfg_no_logup.enable_logup_halo = false;
    let cfg_with_logup = HierFoldConfig::a4_full_hierfold_pq();

    let mut f = File::create(out_dir.join("exp_p2_3_halo_radius.csv")).unwrap();
    writeln!(
        f,
        "op,radius,mode,prove_ms,verify_ms,proof_kb,dim_low,read_only_leaves,decomposed_polys"
    )
    .unwrap();

    for op in &ops {
        let outcome = apply_edit(&img, &region, op).unwrap();
        for (mode_name, cfg) in [("NoLogUp_DupHalo", cfg_no_logup), ("WithLogUp_Halo", cfg_with_logup)] {
            let (p, tel) = prove_hierfold(&img, &outcome.edited_image, img_id, &region, op, cfg).unwrap();
            let ver = verify_hierfold(&p, p.public_inputs.r_old, p.public_inputs.r_new).unwrap();
            println!(
                "  {:14} r={} | {:16} | prove={:6.2}ms ver={:4.2}ms size={:5.1}KB dim_low={:2} N={:2}",
                op_label(op),
                op.neighborhood_radius(),
                mode_name,
                tel.total_prove_ms,
                ver,
                tel.proof_bytes as f64 / 1024.0,
                tel.dim_low,
                p.stats.read_only_leaves,
            );
            writeln!(
                f,
                "{},{},{},{:.3},{:.3},{:.2},{},{},{}",
                op_label(op),
                op.neighborhood_radius(),
                mode_name,
                tel.total_prove_ms,
                ver,
                tel.proof_bytes as f64 / 1024.0,
                tel.dim_low,
                p.stats.read_only_leaves,
                tel.total_decomposed_polys,
            )
            .unwrap();
        }
    }
}

/// Exp-P2-4: Contiguous vs. Scattered region shape & Proposal's 4-group ablation (G1/G2/G3/G4) vs. HierFold-PQ.
fn run_exp4_shape_and_4group_ablation(out_dir: &Path) {
    println!("\n[Exp-P2-4] Shape (Contiguous vs. Scattered) & 4-Group STARK vs. HierFold-PQ (128x128 b=8)...");
    let img = make_image(128, 128);
    let layout = ImageLayout::for_image(128, 128, 8).unwrap(); // 16x16 = 256 leaves, depth=4
    let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"exp-p2-4"]);
    let op = EditOp::BoxBlur { radius: 1 };

    // Both regions have exactly 16 write leaves (6.25% area):
    // 1. Contiguous 4x4 block square at (32..64, 32..64)
    let r_contig = RegionMask::from_rect(layout.clone(), 32, 32, 64, 64);
    // 2. Scattered 16 isolated 8x8 blocks spaced every 4 blocks across the 16x16 grid
    let r_scatter = RegionMask::from_predicate(layout.clone(), |x, y| {
        let bx = x / 8;
        let by = y / 8;
        (bx % 4 == 1) && (by % 4 == 1)
    });

    let mut f = File::create(out_dir.join("exp_p2_4_shape_4group.csv")).unwrap();
    writeln!(
        f,
        "shape,scheme,prove_ms,verify_ms,proof_kb,internal_merges,tree_rows_or_steps,max_chunk_rows"
    )
    .unwrap();

    for (shape, region) in [("Contiguous_4x4", &r_contig), ("Scattered_16x1", &r_scatter)] {
        let outcome = apply_edit(&img, region, &op).unwrap();

        let stark_modes = [
            AblationMode::G1FullImage,
            AblationMode::G2IndependentMerkle,
            AblationMode::G3JointTreeUnchunked,
            AblationMode::G4JointTreeChunked {
                max_tree_steps_per_chunk: 64,
                max_pixels_per_chunk: 512,
            },
        ];

        for mode in stark_modes {
            let (p, t) = prove_edit_stark(
                &img,
                &outcome.edited_image,
                img_id,
                region,
                &op,
                mode,
                StarkSecurityLevel::Pq128,
            )
            .unwrap();
            let t0 = Instant::now();
            verify_edit_stark(&p, p.public_inputs.r_old, p.public_inputs.r_new).unwrap();
            let ver_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "  {:14} | {:22} | prove={:7.2}ms ver={:5.2}ms size={:6.1}KB merges={:3} rows={:4} max_chunk={:4}",
                shape,
                mode.label(),
                t.total_prove_ms,
                ver_ms,
                t.total_proof_bytes as f64 / 1024.0,
                p.stats.internal_merges,
                t.tree_trace_rows_total,
                t.tree_trace_rows_max_chunk.max(t.pixel_trace_rows_max_chunk),
            );
            writeln!(
                f,
                "{},{},{:.3},{:.3},{:.2},{},{},{}",
                shape,
                mode.label(),
                t.total_prove_ms,
                ver_ms,
                t.total_proof_bytes as f64 / 1024.0,
                p.stats.internal_merges,
                t.tree_trace_rows_total,
                t.tree_trace_rows_max_chunk.max(t.pixel_trace_rows_max_chunk),
            )
            .unwrap();
        }

        // Compare directly against HierFold-PQ (A4) on the exact same image, region, and op!
        let (p_hf, t_hf) = prove_hierfold(
            &img,
            &outcome.edited_image,
            img_id,
            region,
            &op,
            HierFoldConfig::a4_full_hierfold_pq(),
        )
        .unwrap();
        let v_hf = verify_hierfold(&p_hf, p_hf.public_inputs.r_old, p_hf.public_inputs.r_new).unwrap();
        println!(
            "  {:14} | {:22} | prove={:7.2}ms ver={:5.2}ms size={:6.1}KB merges={:3} steps={:4} depth={:4}",
            shape,
            "HierFoldPQ_A4",
            t_hf.total_prove_ms,
            v_hf,
            t_hf.proof_bytes as f64 / 1024.0,
            p_hf.stats.internal_merges,
            t_hf.folding_steps,
            t_hf.folding_depth,
        );
        writeln!(
            f,
            "{},HierFoldPQ_A4,{:.3},{:.3},{:.2},{},{},{}",
            shape,
            t_hf.total_prove_ms,
            v_hf,
            t_hf.proof_bytes as f64 / 1024.0,
            p_hf.stats.internal_merges,
            t_hf.folding_steps,
            t_hf.folding_depth,
        )
        .unwrap();
    }
}

/// Exp-P2-5: Goldilocks R_q arithmetic micro-benchmark (Schoolbook vs. NTT vs. Sparse Challenge).
fn run_exp5_ring_microbench(out_dir: &Path) {
    println!("\n[Exp-P2-5] Goldilocks R_q = Z_q[X]/(X^256+1) Arithmetic Micro-Benchmark...");
    let ntt = NttContext::new();
    let a = RingPoly::from_centered_i64(&(0..RING_N as i64).map(|i| i * 7 - 50).collect::<Vec<_>>());
    let b = RingPoly::from_centered_i64(&(0..RING_N as i64).map(|i| i * 11 + 3).collect::<Vec<_>>());
    let chal = SparseChallenge::from_seed(b"microbench", 16);

    let iters = 2000usize;
    let t0 = Instant::now();
    let mut acc = RingPoly::zero();
    for _ in 0..200 {
        acc = a.mul_schoolbook(&b);
    }
    let schoolbook_us = t0.elapsed().as_secs_f64() * 1e6 / 200.0;

    let t1 = Instant::now();
    for _ in 0..iters {
        acc = ntt.mul_ntt(&a, &b);
    }
    let ntt_us = t1.elapsed().as_secs_f64() * 1e6 / (iters as f64);

    let t2 = Instant::now();
    for _ in 0..iters {
        acc = chal.mul_poly(&a);
    }
    let sparse_us = t2.elapsed().as_secs_f64() * 1e6 / (iters as f64);
    let _ = acc.coeffs[0];

    println!(
        "  Schoolbook O(N^2): {:6.2} us | NTT O(N log N): {:5.2} us ({:.1}x) | Sparse tau=16: {:5.2} us ({:.1}x)",
        schoolbook_us,
        ntt_us,
        schoolbook_us / ntt_us,
        sparse_us,
        schoolbook_us / sparse_us
    );

    let mut f = File::create(out_dir.join("exp_p2_5_ring_microbench.csv")).unwrap();
    writeln!(f, "method,latency_us,speedup_vs_schoolbook").unwrap();
    writeln!(f, "Schoolbook_ON2,{:.3},1.00", schoolbook_us).unwrap();
    writeln!(f, "Negacyclic_NTT,{:.3},{:.2}", ntt_us, schoolbook_us / ntt_us).unwrap();
    writeln!(f, "SparseChallenge_tau16,{:.3},{:.2}", sparse_us, schoolbook_us / sparse_us).unwrap();
}

/// Exp-P2-6: High-Resolution 1024x1024 (1,048,576 pixels, b=32, 1024 leaves, depth=5)
/// Controlled Ablation (A0..A4) & Cross-Paradigm Comparison vs. Winterfell PQ-128 STARK (G4).
fn run_exp6_1024_hd_ablation(out_dir: &Path) {
    println!("\n[Exp-P2-6] 1024x1024 High-Res Image Ablation & Cross-Paradigm (b=32, 1024 leaves, depth=5)...");
    let img = make_image(1024, 1024);
    let layout = ImageLayout::for_image(1024, 1024, 32).unwrap(); // 32x32 = 1024 leaves, depth=5
    let img_id = hash_tagged(DOMAIN_IMG_ID, &[b"exp-p2-6-1024hd"]);

    let mut f = File::create(out_dir.join("exp_p2_6_1024_hd_ablation.csv")).unwrap();
    writeln!(
        f,
        "area_pct,op,scheme,prove_ms,fold_ms,decider_ms,verify_ms,proof_kb,folding_steps,folding_depth,decomposed_polys,pixel_constraints"
    )
    .unwrap();

    // Part A: 1024x1024 single-variable ablation across 3 operators on 6.25% (256x256 = 64 write leaves)
    let region_6pct = RegionMask::from_rect(layout.clone(), 384, 384, 640, 640);
    let ops = [
        EditOp::Redact { color: [0, 0, 0] },
        EditOp::BoxBlur { radius: 2 },
        EditOp::Mosaic { cell_size: 8 },
    ];
    let configs = [
        HierFoldConfig::a0_full_image_baseline(),
        HierFoldConfig::a1_generic_single_track_2to1(),
        HierFoldConfig::a2_plus_quad_4to1(),
        HierFoldConfig::a3_plus_bhnd_logup(),
        HierFoldConfig::a4_full_hierfold_pq(),
    ];

    for op in &ops {
        let outcome = apply_edit(&img, &region_6pct, op).unwrap();
        for &cfg in &configs {
            let (p, tel) =
                prove_hierfold(&img, &outcome.edited_image, img_id, &region_6pct, op, cfg).unwrap();
            let ver = verify_hierfold(&p, p.public_inputs.r_old, p.public_inputs.r_new).unwrap();
            let kb = tel.proof_bytes as f64 / 1024.0;
            println!(
                "  1024^2 6.3% | {:13} | {:22} | prove={:8.1}ms (fold={:7.1}, dec={:5.1}) | ver={:5.2}ms | size={:6.1}KB | depth={:4} decomp={:6}",
                op_label(op),
                cfg.label(),
                tel.total_prove_ms,
                tel.frontend_fold_ms,
                tel.decider_prove_ms,
                ver,
                kb,
                tel.folding_depth,
                tel.total_decomposed_polys,
            );
            writeln!(
                f,
                "6.3%,{},{},{:.3},{:.3},{:.3},{:.3},{:.2},{},{},{},{}",
                op_label(op),
                cfg.label(),
                tel.total_prove_ms,
                tel.frontend_fold_ms,
                tel.decider_prove_ms,
                ver,
                kb,
                tel.folding_steps,
                tel.folding_depth,
                tel.total_decomposed_polys,
                p.constraint_binding.total_pixel_constraints,
            )
            .unwrap();
        }
    }

    // Part B: 1024x1024 Cross-Paradigm (HierFold-PQ A4 vs. Winterfell PQ-128 STARK G4) on BoxBlur r=2
    // across 1.6% (128x128 = 16 write leaves) and 6.3% (256x256 = 64 write leaves)
    let op_blur = EditOp::BoxBlur { radius: 2 };
    let r_1pct = RegionMask::from_rect(layout.clone(), 448, 448, 576, 576);
    for (pct, reg) in [("1.6%", &r_1pct), ("6.3%", &region_6pct)] {
        let outcome = apply_edit(&img, reg, &op_blur).unwrap();

        if pct == "1.6%" {
            let (p, tel) = prove_hierfold(
                &img,
                &outcome.edited_image,
                img_id,
                reg,
                &op_blur,
                HierFoldConfig::a4_full_hierfold_pq(),
            )
            .unwrap();
            let ver = verify_hierfold(&p, p.public_inputs.r_old, p.public_inputs.r_new).unwrap();
            let kb = tel.proof_bytes as f64 / 1024.0;
            println!(
                "  1024^2 {:4} | BoxBlur(r=2)  | {:22} | prove={:8.1}ms | ver={:5.2}ms | size={:6.1}KB",
                pct, "A4_HierFoldPQ_Full", tel.total_prove_ms, ver, kb
            );
            writeln!(
                f,
                "{},BoxBlur(r=2),A4_HierFoldPQ_Full,{:.3},{:.3},{:.3},{:.3},{:.2},{},{},{},{}",
                pct,
                tel.total_prove_ms,
                tel.frontend_fold_ms,
                tel.decider_prove_ms,
                ver,
                kb,
                tel.folding_steps,
                tel.folding_depth,
                tel.total_decomposed_polys,
                p.constraint_binding.total_pixel_constraints,
            )
            .unwrap();
        }

        let (p_st, t_st) = prove_edit_stark(
            &img,
            &outcome.edited_image,
            img_id,
            reg,
            &op_blur,
            AblationMode::G4JointTreeChunked {
                max_tree_steps_per_chunk: 128,
                max_pixels_per_chunk: 8192,
            },
            StarkSecurityLevel::Pq128,
        )
        .unwrap();
        let t0 = Instant::now();
        verify_edit_stark(&p_st, p_st.public_inputs.r_old, p_st.public_inputs.r_new).unwrap();
        let v_st = t0.elapsed().as_secs_f64() * 1000.0;
        let kb_st = t_st.total_proof_bytes as f64 / 1024.0;
        println!(
            "  1024^2 {:4} | BoxBlur(r=2)  | {:22} | prove={:8.1}ms | ver={:5.2}ms | size={:6.1}KB (chunks={})",
            pct,
            "STARK_PQ128_G4",
            t_st.total_prove_ms,
            v_st,
            kb_st,
            t_st.num_tree_chunks + t_st.num_pixel_chunks
        );
        writeln!(
            f,
            "{},BoxBlur(r=2),STARK_PQ128_G4,{:.3},0.000,0.000,{:.3},{:.2},{},0,0,0",
            pct,
            t_st.total_prove_ms,
            v_st,
            kb_st,
            t_st.num_tree_chunks + t_st.num_pixel_chunks,
        )
        .unwrap();
    }
}
