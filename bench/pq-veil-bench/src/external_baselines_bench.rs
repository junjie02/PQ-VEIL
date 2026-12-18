//! Real Third-Party Mainstream External Baseline Benchmarks on Apple M2:
//! Runs 5 real cryptographic systems head-to-head on identical images & `BoxBlur(r=2)` (10% edit):
//!   1. PhotoProof paradigm : `ark-groth16 0.5.0` (BN254 pairing SNARK, full-image R1CS, trusted setup)
//!   2. ZK-IMG paradigm     : `halo2_proofs 0.4.2` (Pasta Plonkish transparent circuit, full-image)
//!   3. VIMz paradigm       : `nova-snark 0.76.0` (Microsoft Nova IVC block-scan folding, full-image)
//!   4. Hash-Based STARK    : `winterfell 0.13.1` (128-bit PQ FRI)
//!   5. HierFold-PQ (Ours)  : 128-bit PQ Goldilocks lattice folding + 2-parallel Sumcheck
//!
//! Saves raw CSV to `bench/results/phase2/exp_p2_7_external_mainstream.csv`.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use ark_bn254::{Bn254, Fr as BnFr};
use ark_groth16::Groth16;
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError as ArkSynErr};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use ark_std::rand::SeedableRng;
use ff::Field as NovaField;
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit as Halo2Circuit, Column,
        ConstraintSystem as Halo2CS, Error as Halo2Error, Selector, SingleVerifier,
    },
    poly::{commitment::Params, Rotation},
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use nova_snark::{
    frontend::{num::AllocatedNum, ConstraintSystem as NovaCS, SynthesisError as NovaSynErr},
    nova::{CompressedSNARK, PublicParams, RecursiveSNARK},
    provider::{PallasEngine, VestaEngine},
    traits::{circuit::StepCircuit, snark::RelaxedR1CSSNARKTrait, Engine},
};
use pasta_curves::{EqAffine, Fp as PastaFp};
use pq_veil_core::hash::{hash_tagged, DOMAIN_IMG_ID};
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{ImageLayout, RegionMask};
use pq_veil_core::ops::{apply_edit, EditOp};
use pq_veil_zk::hierfold::folding::{prove_hierfold, verify_hierfold, HierFoldConfig};
use pq_veil_zk::stark::chunked_prover::{prove_edit_stark, verify_edit_stark, AblationMode};
use pq_veil_zk::stark::StarkSecurityLevel;

/// Per-pixel deterministic BoxBlur witness row shared by all 3 external classical circuits.
#[derive(Clone, Debug)]
struct PixelRow {
    mask: u64,
    old_rgb: [u64; 3],
    new_rgb: [u64; 3],
    sum_rgb: [u64; 3],
    denom: u64,
    rem_rgb: [u64; 3],
}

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

fn build_full_image_pixel_rows(
    old_img: &RgbImage,
    new_img: &RgbImage,
    region: &RegionMask,
    radius: u32,
) -> Vec<PixelRow> {
    let r = radius as i64;
    let denom = ((2 * radius + 1) * (2 * radius + 1)) as u64;
    let mut rows = Vec::with_capacity((old_img.width * old_img.height) as usize);
    for y in 0..old_img.height {
        for x in 0..old_img.width {
            let old_px = old_img.get_pixel(x, y);
            let new_px = new_img.get_pixel(x, y);
            let editable = region.is_pixel_editable(x, y);
            let mut sum = [0u64; 3];
            let mut rem = [0u64; 3];
            if editable {
                for dy in -r..=r {
                    let ny = (y as i64 + dy).clamp(0, (old_img.height - 1) as i64) as u32;
                    for dx in -r..=r {
                        let nx = (x as i64 + dx).clamp(0, (old_img.width - 1) as i64) as u32;
                        let px = old_img.get_pixel(nx, ny);
                        for c in 0..3 {
                            sum[c] += px[c] as u64;
                        }
                    }
                }
                for c in 0..3 {
                    rem[c] = sum[c] - denom * (new_px[c] as u64);
                }
            }
            rows.push(PixelRow {
                mask: if editable { 1 } else { 0 },
                old_rgb: [old_px[0] as u64, old_px[1] as u64, old_px[2] as u64],
                new_rgb: [new_px[0] as u64, new_px[1] as u64, new_px[2] as u64],
                sum_rgb: sum,
                denom,
                rem_rgb: rem,
            });
        }
    }
    rows
}

// ============================================================================
// 1. PhotoProof Paradigm: `ark-groth16 0.5.0` (BN254 Pairing SNARK, Full Image)
// ============================================================================
#[derive(Clone)]
struct PhotoProofGroth16Circuit {
    rows: Vec<PixelRow>,
}

impl ConstraintSynthesizer<BnFr> for PhotoProofGroth16Circuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<BnFr>) -> Result<(), ArkSynErr> {
        let one = ark_relations::r1cs::Variable::One;
        for row in &self.rows {
            let b = cs.new_witness_variable(|| Ok(BnFr::from(row.mask)))?;
            // b * (b - 1) == 0
            cs.enforce_constraint(lc!() + b, lc!() + b - one, lc!())?;

            let denom_f = BnFr::from(row.denom);
            for c in 0..3 {
                let old_v = cs.new_witness_variable(|| Ok(BnFr::from(row.old_rgb[c])))?;
                let new_v = cs.new_witness_variable(|| Ok(BnFr::from(row.new_rgb[c])))?;
                let sum_v = cs.new_witness_variable(|| Ok(BnFr::from(row.sum_rgb[c])))?;
                let rem_v = cs.new_witness_variable(|| Ok(BnFr::from(row.rem_rgb[c])))?;

                // (1 - b) * (new - old) == 0
                cs.enforce_constraint(lc!() + one - b, lc!() + new_v - old_v, lc!())?;
                // b * (sum - denom * new - rem) == 0
                cs.enforce_constraint(
                    lc!() + b,
                    lc!() + sum_v - (denom_f, new_v) - rem_v,
                    lc!(),
                )?;
            }
        }
        Ok(())
    }
}

fn bench_photoproof_groth16(rows: &[PixelRow]) -> (f64, f64, f64, f64, usize) {
    let mut rng = ark_std::rand::rngs::StdRng::seed_from_u64(42);
    let circuit = PhotoProofGroth16Circuit {
        rows: rows.to_vec(),
    };
    let t_setup = Instant::now();
    let (pk, vk) =
        Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut rng).expect("g16 setup");
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let t_prove = Instant::now();
    let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut rng).expect("g16 prove");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let pvk = Groth16::<Bn254>::process_vk(&vk).expect("pvk");
    let t_ver = Instant::now();
    let ok = Groth16::<Bn254>::verify_proof(&pvk, &proof, &[]).expect("g16 verify");
    assert!(ok);
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    let proof_kb = (proof.compressed_size() as f64) / 1024.0;
    let num_constraints = rows.len() * 7;
    (setup_ms, prove_ms, verify_ms, proof_kb, num_constraints)
}

// ============================================================================
// 2. ZK-IMG Paradigm: `halo2_proofs 0.4.2` (Pasta Plonkish Transparent Circuit)
// ============================================================================
#[derive(Clone, Debug)]
struct ZkImgConfig {
    s_pixel: Selector,
    mask: Column<Advice>,
    old_c: [Column<Advice>; 3],
    new_c: [Column<Advice>; 3],
    sum_c: [Column<Advice>; 3],
    rem_c: [Column<Advice>; 3],
}

#[derive(Clone)]
struct ZkImgHalo2Circuit {
    rows: Vec<PixelRow>,
    denom: u64,
}

impl Halo2Circuit<PastaFp> for ZkImgHalo2Circuit {
    type Config = ZkImgConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            rows: vec![
                PixelRow {
                    mask: 0,
                    old_rgb: [0; 3],
                    new_rgb: [0; 3],
                    sum_rgb: [0; 3],
                    denom: self.denom,
                    rem_rgb: [0; 3],
                };
                self.rows.len()
            ],
            denom: self.denom,
        }
    }

    fn configure(meta: &mut Halo2CS<PastaFp>) -> Self::Config {
        let s_pixel = meta.selector();
        let mask = meta.advice_column();
        let old_c = [meta.advice_column(), meta.advice_column(), meta.advice_column()];
        let new_c = [meta.advice_column(), meta.advice_column(), meta.advice_column()];
        let sum_c = [meta.advice_column(), meta.advice_column(), meta.advice_column()];
        let rem_c = [meta.advice_column(), meta.advice_column(), meta.advice_column()];

        let denom_const = PastaFp::from(25u64); // BoxBlur r=2 => K=25
        meta.create_gate("zk_img_pixel_blur", |meta| {
            let s = meta.query_selector(s_pixel);
            let b = meta.query_advice(mask, Rotation::cur());
            let one = halo2_proofs::plonk::Expression::Constant(PastaFp::from(1u64));
            let k_expr = halo2_proofs::plonk::Expression::Constant(denom_const);

            let mut constraints = Vec::with_capacity(7);
            constraints.push(s.clone() * b.clone() * (b.clone() - one.clone()));
            for c in 0..3 {
                let o = meta.query_advice(old_c[c], Rotation::cur());
                let n = meta.query_advice(new_c[c], Rotation::cur());
                let sm = meta.query_advice(sum_c[c], Rotation::cur());
                let rm = meta.query_advice(rem_c[c], Rotation::cur());
                constraints.push(s.clone() * (one.clone() - b.clone()) * (n.clone() - o));
                constraints.push(s.clone() * b.clone() * (sm - k_expr.clone() * n - rm));
            }
            constraints
        });

        ZkImgConfig {
            s_pixel,
            mask,
            old_c,
            new_c,
            sum_c,
            rem_c,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<PastaFp>,
    ) -> Result<(), Halo2Error> {
        layouter.assign_region(
            || "full_image_pixels",
            |mut region| {
                for (i, row) in self.rows.iter().enumerate() {
                    config.s_pixel.enable(&mut region, i)?;
                    region.assign_advice(|| "b", config.mask, i, || Value::known(PastaFp::from(row.mask)))?;
                    for c in 0..3 {
                        region.assign_advice(|| "o", config.old_c[c], i, || Value::known(PastaFp::from(row.old_rgb[c])))?;
                        region.assign_advice(|| "n", config.new_c[c], i, || Value::known(PastaFp::from(row.new_rgb[c])))?;
                        region.assign_advice(|| "s", config.sum_c[c], i, || Value::known(PastaFp::from(row.sum_rgb[c])))?;
                        region.assign_advice(|| "r", config.rem_c[c], i, || Value::known(PastaFp::from(row.rem_rgb[c])))?;
                    }
                }
                Ok(())
            },
        )
    }
}

fn bench_zkimg_halo2(rows: &[PixelRow]) -> (f64, f64, f64, f64, usize) {
    // Choose smallest k such that 2^k >= rows.len() + 64 (blinding rows).
    let min_rows = rows.len() + 64;
    let k = min_rows.next_power_of_two().trailing_zeros();

    let t_setup = Instant::now();
    let params: Params<EqAffine> = Params::new(k);
    let empty = ZkImgHalo2Circuit {
        rows: rows.to_vec(),
        denom: 25,
    };
    let vk = keygen_vk(&params, &empty).expect("halo2 vk");
    let pk = keygen_pk(&params, vk.clone(), &empty).expect("halo2 pk");
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let circuit = ZkImgHalo2Circuit {
        rows: rows.to_vec(),
        denom: 25,
    };
    let t_prove = Instant::now();
    let mut transcript = Blake2bWrite::<_, EqAffine, Challenge255<_>>::init(vec![]);
    let mut rng = rand10::rand_core::UnwrapErr(rand10::rngs::SysRng);
    create_proof(&params, &pk, &[circuit], &[&[]], &mut rng, &mut transcript).expect("halo2 prove");
    let proof_bytes = transcript.finalize();
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let t_ver = Instant::now();
    let strategy = SingleVerifier::new(&params);
    let mut ver_transcript = Blake2bRead::<_, EqAffine, Challenge255<_>>::init(&proof_bytes[..]);
    verify_proof(&params, &vk, strategy, &[&[]], &mut ver_transcript).expect("halo2 verify");
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    let proof_kb = (proof_bytes.len() as f64) / 1024.0;
    (setup_ms, prove_ms, verify_ms, proof_kb, 1usize << k)
}

// ============================================================================
// 3. VIMz Paradigm: `nova-snark 0.76.0` (Microsoft Nova IVC Full-Image Scan)
// ============================================================================
type NovaE1 = PallasEngine;
type NovaE2 = VestaEngine;
type NovaEE1 = nova_snark::provider::ipa_pc::EvaluationEngine<NovaE1>;
type NovaEE2 = nova_snark::provider::ipa_pc::EvaluationEngine<NovaE2>;
type NovaS1 = nova_snark::spartan::snark::RelaxedR1CSSNARK<NovaE1, NovaEE1>;
type NovaS2 = nova_snark::spartan::snark::RelaxedR1CSSNARK<NovaE2, NovaEE2>;
type NovaF = <NovaE1 as Engine>::Scalar;

#[derive(Clone, Debug)]
struct VimzNovaStepCircuit {
    chunk: Vec<PixelRow>,
}

impl StepCircuit<NovaF> for VimzNovaStepCircuit {
    fn arity(&self) -> usize {
        1
    }

    fn synthesize<CS: NovaCS<NovaF>>(
        &self,
        cs: &mut CS,
        z: &[AllocatedNum<NovaF>],
    ) -> Result<Vec<AllocatedNum<NovaF>>, NovaSynErr> {
        let mut acc = z[0].clone();
        for (i, row) in self.chunk.iter().enumerate() {
            let b = AllocatedNum::alloc(cs.namespace(|| format!("b_{i}")), || {
                Ok(NovaF::from(row.mask))
            })?;
            // b * (b - 1) == 0
            cs.enforce(
                || format!("bin_{i}"),
                |lc| lc + b.get_variable(),
                |lc| lc + b.get_variable() - CS::one(),
                |lc| lc,
            );

            let denom_f = NovaF::from(row.denom);
            for c in 0..3 {
                let old_v = AllocatedNum::alloc(cs.namespace(|| format!("o_{i}_{c}")), || {
                    Ok(NovaF::from(row.old_rgb[c]))
                })?;
                let new_v = AllocatedNum::alloc(cs.namespace(|| format!("n_{i}_{c}")), || {
                    Ok(NovaF::from(row.new_rgb[c]))
                })?;
                let sum_v = AllocatedNum::alloc(cs.namespace(|| format!("s_{i}_{c}")), || {
                    Ok(NovaF::from(row.sum_rgb[c]))
                })?;
                let rem_v = AllocatedNum::alloc(cs.namespace(|| format!("r_{i}_{c}")), || {
                    Ok(NovaF::from(row.rem_rgb[c]))
                })?;

                // (1 - b) * (new - old) == 0
                cs.enforce(
                    || format!("out_{i}_{c}"),
                    |lc| lc + CS::one() - b.get_variable(),
                    |lc| lc + new_v.get_variable() - old_v.get_variable(),
                    |lc| lc,
                );
                // b * (sum - denom * new - rem) == 0
                cs.enforce(
                    || format!("op_{i}_{c}"),
                    |lc| lc + b.get_variable(),
                    |lc| lc + sum_v.get_variable() - (denom_f, new_v.get_variable()) - rem_v.get_variable(),
                    |lc| lc,
                );

                if c == 0 && i == 0 {
                    // Fold step state into running accumulator `acc' = acc + new_v + 1`
                    let next_acc = AllocatedNum::alloc(cs.namespace(|| "next_acc"), || {
                        let a = acc.get_value().ok_or(NovaSynErr::AssignmentMissing)?;
                        let n = new_v.get_value().ok_or(NovaSynErr::AssignmentMissing)?;
                        Ok(a + n + NovaF::ONE)
                    })?;
                    cs.enforce(
                        || "acc_step",
                        |lc| lc + acc.get_variable() + new_v.get_variable() + CS::one(),
                        |lc| lc + CS::one(),
                        |lc| lc + next_acc.get_variable(),
                    );
                    acc = next_acc;
                }
            }
        }
        Ok(vec![acc])
    }
}

fn bench_vimz_nova(rows: &[PixelRow], pixels_per_step: usize) -> (f64, f64, f64, f64, usize) {
    let chunks: Vec<VimzNovaStepCircuit> = rows
        .chunks(pixels_per_step)
        .map(|ch| VimzNovaStepCircuit { chunk: ch.to_vec() })
        .collect();
    let num_steps = chunks.len();

    let t_setup = Instant::now();
    let pp = PublicParams::<NovaE1, NovaE2, VimzNovaStepCircuit>::setup(
        &chunks[0],
        &*NovaS1::ck_floor(),
        &*NovaS2::ck_floor(),
    )
    .expect("nova pp setup");
    let (pk, vk) =
        CompressedSNARK::<NovaE1, NovaE2, VimzNovaStepCircuit, NovaS1, NovaS2>::setup(&pp)
            .expect("nova compressed setup");
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

    let z0 = vec![NovaF::ZERO];
    let t_prove = Instant::now();
    let mut rec = RecursiveSNARK::<NovaE1, NovaE2, VimzNovaStepCircuit>::new(&pp, &chunks[0], &z0)
        .expect("nova rec new");
    for ch in &chunks {
        rec.prove_step(&pp, ch).expect("nova prove_step");
    }
    let compressed =
        CompressedSNARK::<NovaE1, NovaE2, VimzNovaStepCircuit, NovaS1, NovaS2>::prove(&pp, &pk, &rec)
            .expect("nova compress");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let t_ver = Instant::now();
    compressed
        .verify(&vk, num_steps, &z0)
        .expect("nova compressed verify");
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    let encoded = bincode::serde::encode_to_vec(&compressed, bincode::config::standard())
        .expect("bincode nova");
    let proof_kb = (encoded.len() as f64) / 1024.0;
    (setup_ms, prove_ms, verify_ms, proof_kb, num_steps)
}

fn main() {
    let out_dir = Path::new("bench/results/phase2");
    fs::create_dir_all(out_dir).expect("create results dir");
    let mut csv = File::create(out_dir.join("exp_p2_7_external_mainstream.csv")).unwrap();
    writeln!(
        csv,
        "resolution,scheme,library,post_quantum,transparent,setup_ms,prove_ms,verify_ms,proof_kb,notes"
    )
    .unwrap();

    println!("=========================================================================");
    println!(" Real Third-Party Mainstream External Baselines Benchmark (Apple M2)");
    println!(" PhotoProof(ark-groth16) vs ZK-IMG(halo2) vs VIMz(nova) vs STARK vs Ours");
    println!("=========================================================================\n");

    let op = EditOp::BoxBlur { radius: 2 };

    // Test at 64x64 (4,096 pixels) and 128x128 (16,384 pixels), both ~10% local BoxBlur(r=2) edit!
    let configs: [(&str, u32, u32, u32, u32, usize); 2] = [
        ("64x64", 64, 8, 24, 44, 512),     // 20x20 edit (~9.8%), Nova: 8 steps x 512 px
        ("128x128", 128, 16, 48, 88, 1024), // 40x40 edit (~9.8%), Nova: 16 steps x 1024 px
    ];

    for &(label, dim, block_size, x0, x1, nova_step_px) in &configs {
        println!(">>> Resolution: {label} ({} pixels), BoxBlur(r=2), ~10% local edit <<<", dim * dim);
        let img = make_image(dim, dim);
        let layout = ImageLayout::for_image(dim, dim, block_size).unwrap();
        let region = RegionMask::from_rect(layout, x0, x0, x1, x1);
        let img_id = hash_tagged(DOMAIN_IMG_ID, &[label.as_bytes(), b"-ext"]);
        let outcome = apply_edit(&img, &region, &op).unwrap();
        let full_rows = build_full_image_pixel_rows(&img, &outcome.edited_image, &region, 2);

        // 1. PhotoProof (ark-groth16 0.5.0, BN254)
        let (s1, p1, v1, kb1, n1) = bench_photoproof_groth16(&full_rows);
        println!("  [PhotoProof]  ark-groth16 0.5  (BN254) | setup={:7.1}ms | prove={:7.1}ms | ver={:5.2}ms | size={:6.2}KB | r1cs={}", s1, p1, v1, kb1, n1);
        writeln!(csv, "{},PhotoProof,ark-groth16 0.5 (BN254),No,No,{:.3},{:.3},{:.3},{:.3},full_image_{}_r1cs", label, s1, p1, v1, kb1, n1).unwrap();

        // 2. ZK-IMG (halo2_proofs 0.4.2, Pasta)
        let (s2, p2, v2, kb2, n2) = bench_zkimg_halo2(&full_rows);
        println!("  [ZK-IMG]      halo2_proofs 0.4 (Pasta) | setup={:7.1}ms | prove={:7.1}ms | ver={:5.2}ms | size={:6.2}KB | rows={}", s2, p2, v2, kb2, n2);
        writeln!(csv, "{},ZK-IMG,halo2_proofs 0.4.2 (Pasta),No,Yes,{:.3},{:.3},{:.3},{:.3},full_image_{}_rows", label, s2, p2, v2, kb2, n2).unwrap();

        // 3. VIMz (nova-snark 0.76.0, Bn256/Grumpkin)
        let (s3, p3, v3, kb3, n3) = bench_vimz_nova(&full_rows, nova_step_px);
        println!("  [VIMz]        nova-snark 0.76  (Nova)  | setup={:7.1}ms | prove={:7.1}ms | ver={:5.2}ms | size={:6.2}KB | steps={}", s3, p3, v3, kb3, n3);
        writeln!(csv, "{},VIMz,nova-snark 0.76.0 (Pallas/Vesta),No,Yes,{:.3},{:.3},{:.3},{:.3},full_scan_{}_steps", label, s3, p3, v3, kb3, n3).unwrap();

        // 4. Winterfell PQ-128 STARK (winterfell 0.13.1)
        let (p_st, t_st) = prove_edit_stark(
            &img,
            &outcome.edited_image,
            img_id,
            &region,
            &op,
            AblationMode::G4JointTreeChunked {
                max_tree_steps_per_chunk: 64,
                max_pixels_per_chunk: 2048,
            },
            StarkSecurityLevel::Pq128,
        )
        .unwrap();
        let t_vst = Instant::now();
        verify_edit_stark(&p_st, p_st.public_inputs.r_old, p_st.public_inputs.r_new).unwrap();
        let v_st = t_vst.elapsed().as_secs_f64() * 1000.0;
        let kb_st = t_st.total_proof_bytes as f64 / 1024.0;
        println!("  [STARK G4]    winterfell 0.13  (PQ128) | setup=    0.0ms | prove={:7.1}ms | ver={:5.2}ms | size={:6.2}KB | chunks={}", t_st.total_prove_ms, v_st, kb_st, t_st.num_tree_chunks + t_st.num_pixel_chunks);
        writeln!(csv, "{},Winterfell-STARK,winterfell 0.13.1 (PQ-128),Yes,Yes,0.000,{:.3},{:.3},{:.3},chunked_{}_chunks", label, t_st.total_prove_ms, v_st, kb_st, t_st.num_tree_chunks + t_st.num_pixel_chunks).unwrap();

        // 5. HierFold-PQ (Ours, v2.1 Hardened 128-bit PQ)
        let (p_hf, t_hf) = prove_hierfold(
            &img,
            &outcome.edited_image,
            img_id,
            &region,
            &op,
            HierFoldConfig::a4_full_hierfold_pq(),
        )
        .unwrap();
        let v_hf = verify_hierfold(&p_hf, p_hf.public_inputs.r_old, p_hf.public_inputs.r_new).unwrap();
        let kb_hf = t_hf.proof_bytes as f64 / 1024.0;
        println!("  [HierFold-PQ] PQ-VEIL v2.1     (PQ128) | setup=    0.0ms | prove={:7.1}ms | ver={:5.2}ms | size={:6.2}KB | ext=2^{:.1}\n", t_hf.total_prove_ms, v_hf, kb_hf, t_hf.extracted_sis_l2_bits);
        writeln!(csv, "{},HierFold-PQ,PQ-VEIL v2.1 (Module-SIS PQ-128),Yes,Yes,0.000,{:.3},{:.3},{:.3},ext_2^{:.1}", label, t_hf.total_prove_ms, v_hf, kb_hf, t_hf.extracted_sis_l2_bits).unwrap();
    }

    println!("Saved real external baselines CSV to bench/results/phase2/exp_p2_7_external_mainstream.csv");
}
