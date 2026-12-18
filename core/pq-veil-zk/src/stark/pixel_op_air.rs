//! Winterfell AIR for Deterministic Integer Pixel Operators (`Redact`, `BoxBlur`, `Mosaic`).
//!
//! Enforces per-pixel zero-knowledge constraints over all pixels in write leaves `W`:
//! - Out-of-region pixels (`editable == 0`) strictly satisfy `new_rgb == old_rgb` (blocks CE-2).
//! - `Redact`: editable pixels satisfy `new_rgb == target_color`.
//! - `BoxBlur` / `Mosaic`: editable pixels satisfy exact integer floor division
//!   `sum_c == denom * new_c + rem_c` and `rem_c + diff_c == denom - 1` (blocks CE-4).
//! - Supports fixed-window chunking via `(start_acc, end_acc)` boundary chaining (G4).

use serde::{Deserialize, Serialize};
use winterfell::crypto::hashers::Blake3_256;
use winterfell::crypto::{DefaultRandomCoin, MerkleTree};
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::{FieldElement, ToElements};
use winterfell::matrix::ColMatrix;
use winterfell::{
    AcceptableOptions, Air, AirContext, Assertion, AuxRandElements, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame, PartitionOptions, Proof,
    ProofOptions, Prover, StarkDomain, Trace, TraceInfo, TracePolyTable, TraceTable,
    TransitionConstraintDegree,
};

use crate::error::{Result, ZkError};
use crate::stark::StarkSecurityLevel;

pub const PIXEL_TRACE_WIDTH: usize = 22;
pub const MIN_PIXEL_TRACE_LEN: usize = 8;

// Column layout:
//  0: editable (0 or 1)
//  1: op_kind  (0=Redact, 1=BoxBlur, 2=Mosaic, 3=Pad)
//  2..5:   old_r, old_g, old_b (private witness)
//  5..8:   new_r, new_g, new_b
//  8..11:  sum_r, sum_g, sum_b (target color for Redact; window/cell sum for BoxBlur/Mosaic)
//  11:     denom (1 for Redact; K for BoxBlur/Mosaic)
//  12..15: rem_r, rem_g, rem_b
//  15..18: diff_r, diff_g, diff_b (= denom - 1 - rem_c)
//  18..21: one-hot selectors (is_redact, is_div_op, is_pad)
//  21:     pixel_acc (rolling commitment to old/new pixels across chunks)

pub const PIXEL_OP_REDACT: u64 = 0;
pub const PIXEL_OP_BOXBLUR: u64 = 1;
pub const PIXEL_OP_MOSAIC: u64 = 2;
pub const PIXEL_OP_PAD: u64 = 3;

const PIXEL_ACC_MIX: u64 = 0x517C_C1B7_2722_0A95;

/// Single pixel transition row fed into `PixelOpProver::build_trace`.
#[derive(Debug, Clone)]
pub struct PixelOpRow {
    pub editable: bool,
    pub op_kind: u64,
    pub old_rgb: [u8; 3],
    pub new_rgb: [u8; 3],
    pub sum_rgb: [u32; 3],
    pub denom: u32,
    pub rem_rgb: [u32; 3],
}

/// Public inputs for a single `PixelOpAir` trace or chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelOpPubInputs {
    pub start_acc: u64,
    pub end_acc: u64,
    pub num_pixels: u64,
}

impl ToElements<BaseElement> for PixelOpPubInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        vec![
            BaseElement::new(self.start_acc),
            BaseElement::new(self.end_acc),
            BaseElement::new(self.num_pixels),
        ]
    }
}

#[inline]
fn next_pixel_acc<E: FieldElement + From<BaseElement>>(
    cur_acc: E,
    editable: E,
    old_rgb: [E; 3],
    new_rgb: [E; 3],
    is_pad: E,
) -> E {
    let mix = E::from(BaseElement::new(PIXEL_ACC_MIX));
    let two56 = E::from(BaseElement::new(256));
    let old_pack = old_rgb[0] + two56 * (old_rgb[1] + two56 * old_rgb[2]);
    let new_pack = new_rgb[0] + two56 * (new_rgb[1] + two56 * new_rgb[2]);
    let updated = cur_acc * mix + old_pack + two56 * new_pack + editable;
    (E::ONE - is_pad) * updated + is_pad * cur_acc
}

pub struct PixelOpAir {
    context: AirContext<BaseElement>,
    pub_inputs: PixelOpPubInputs,
}

impl Air for PixelOpAir {
    type BaseField = BaseElement;
    type PublicInputs = PixelOpPubInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        // 18 transition constraints:
        //  0:     editable * (editable - 1) = 0                             (deg 2)
        //  1..4:  is_redact, is_div_op, is_pad binary                       (deg 2)
        //  4:     is_redact + is_div_op + is_pad - 1 = 0                    (deg 1)
        //  5..8:  (1 - editable) * (1 - is_pad) * (new_c - old_c) = 0       (deg 3)
        //  8..11: editable * is_redact * (new_c - sum_c) = 0                (deg 3)
        // 11..14: editable * is_div_op * (sum_c - denom * new_c - rem_c)=0  (deg 4)
        // 14..17: editable * is_div_op * (rem_c + diff_c - (denom - 1)) = 0 (deg 3)
        // 17:     pixel_acc' = next_pixel_acc(...)                          (deg 2)
        let degrees = vec![
            TransitionConstraintDegree::new(2), // 0
            TransitionConstraintDegree::new(2), // 1
            TransitionConstraintDegree::new(2), // 2
            TransitionConstraintDegree::new(2), // 3
            TransitionConstraintDegree::new(1), // 4
            TransitionConstraintDegree::new(3), // 5
            TransitionConstraintDegree::new(3), // 6
            TransitionConstraintDegree::new(3), // 7
            TransitionConstraintDegree::new(3), // 8
            TransitionConstraintDegree::new(3), // 9
            TransitionConstraintDegree::new(3), // 10
            TransitionConstraintDegree::new(4), // 11
            TransitionConstraintDegree::new(4), // 12
            TransitionConstraintDegree::new(4), // 13
            TransitionConstraintDegree::new(3), // 14
            TransitionConstraintDegree::new(3), // 15
            TransitionConstraintDegree::new(3), // 16
            TransitionConstraintDegree::new(2), // 17
        ];

        let context = AirContext::new(trace_info, degrees, 2, options);
        Self {
            context,
            pub_inputs,
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current();
        let nxt = frame.next();

        let m = cur[0];
        let old_rgb = [cur[2], cur[3], cur[4]];
        let new_rgb = [cur[5], cur[6], cur[7]];
        let sum_rgb = [cur[8], cur[9], cur[10]];
        let denom = cur[11];
        let rem_rgb = [cur[12], cur[13], cur[14]];
        let diff_rgb = [cur[15], cur[16], cur[17]];
        let is_redact = cur[18];
        let is_div_op = cur[19];
        let is_pad = cur[20];
        let acc = cur[21];

        // 0: binary editable flag
        result[0] = m * (m - E::ONE);

        // 1..4: binary selectors
        result[1] = is_redact * (is_redact - E::ONE);
        result[2] = is_div_op * (is_div_op - E::ONE);
        result[3] = is_pad * (is_pad - E::ONE);

        // 4: one-hot selectors sum to 1
        result[4] = (is_redact + is_div_op + is_pad) - E::ONE;

        // 5..8: out-of-region pixels remain unmodified (blocks CE-2)
        let not_m = E::ONE - m;
        let active = E::ONE - is_pad;
        for c in 0..3 {
            result[5 + c] = not_m * active * (new_rgb[c] - old_rgb[c]);
        }

        // 8..11: Redact constraint
        for c in 0..3 {
            result[8 + c] = m * is_redact * (new_rgb[c] - sum_rgb[c]);
        }

        // 11..14: BoxBlur & Mosaic exact integer division constraint (blocks CE-4)
        for c in 0..3 {
            result[11 + c] = m * is_div_op * (sum_rgb[c] - denom * new_rgb[c] - rem_rgb[c]);
        }

        // 14..17: remainder upper bound identity rem + diff == denom - 1
        for c in 0..3 {
            result[14 + c] = m * is_div_op * (rem_rgb[c] + diff_rgb[c] - (denom - E::ONE));
        }

        // 17: rolling pixel commitment accumulator
        let expected_acc = next_pixel_acc(acc, m, old_rgb, new_rgb, is_pad);
        result[17] = nxt[21] - expected_acc;
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let last = self.trace_length() - 1;
        vec![
            Assertion::single(21, 0, BaseElement::new(self.pub_inputs.start_acc)),
            Assertion::single(21, last, BaseElement::new(self.pub_inputs.end_acc)),
        ]
    }
}

pub struct PixelOpProver {
    options: ProofOptions,
    pub_inputs: PixelOpPubInputs,
}

impl PixelOpProver {
    pub fn new(options: ProofOptions, pub_inputs: PixelOpPubInputs) -> Self {
        Self {
            options,
            pub_inputs,
        }
    }

    pub fn build_trace(
        rows: &[PixelOpRow],
        start_acc: u64,
    ) -> Result<(TraceTable<BaseElement>, u64)> {
        let min_rows = (rows.len() + 1).max(MIN_PIXEL_TRACE_LEN);
        let trace_len = min_rows.next_power_of_two();

        let mut trace = TraceTable::new(PIXEL_TRACE_WIDTH, trace_len);
        let mut acc = BaseElement::new(start_acc);

        for row_idx in 0..trace_len {
            let (m_fe, op_kind, old_fe, new_fe, sum_fe, denom_fe, rem_fe, diff_fe, is_red, is_div, is_pad) =
                if row_idx < rows.len() {
                    let r = &rows[row_idx];
                    let m = if r.editable { BaseElement::ONE } else { BaseElement::ZERO };
                    let is_red = if r.op_kind == PIXEL_OP_REDACT { BaseElement::ONE } else { BaseElement::ZERO };
                    let is_div = if r.op_kind == PIXEL_OP_BOXBLUR || r.op_kind == PIXEL_OP_MOSAIC {
                        BaseElement::ONE
                    } else {
                        BaseElement::ZERO
                    };
                    let mut diff = [BaseElement::ZERO; 3];
                    if r.editable && (r.op_kind == PIXEL_OP_BOXBLUR || r.op_kind == PIXEL_OP_MOSAIC) {
                        for c in 0..3 {
                            if r.denom == 0 || r.rem_rgb[c] >= r.denom {
                                return Err(ZkError::ProvingFailed(format!(
                                    "CE-4 remainder {} >= denom {} at pixel row {row_idx}",
                                    r.rem_rgb[c], r.denom
                                )));
                            }
                            diff[c] = BaseElement::new((r.denom - 1 - r.rem_rgb[c]) as u64);
                        }
                    }
                    (
                        m,
                        r.op_kind,
                        [
                            BaseElement::new(r.old_rgb[0] as u64),
                            BaseElement::new(r.old_rgb[1] as u64),
                            BaseElement::new(r.old_rgb[2] as u64),
                        ],
                        [
                            BaseElement::new(r.new_rgb[0] as u64),
                            BaseElement::new(r.new_rgb[1] as u64),
                            BaseElement::new(r.new_rgb[2] as u64),
                        ],
                        [
                            BaseElement::new(r.sum_rgb[0] as u64),
                            BaseElement::new(r.sum_rgb[1] as u64),
                            BaseElement::new(r.sum_rgb[2] as u64),
                        ],
                        BaseElement::new(r.denom as u64),
                        [
                            BaseElement::new(r.rem_rgb[0] as u64),
                            BaseElement::new(r.rem_rgb[1] as u64),
                            BaseElement::new(r.rem_rgb[2] as u64),
                        ],
                        diff,
                        is_red,
                        is_div,
                        BaseElement::ZERO,
                    )
                } else {
                    (
                        BaseElement::ZERO,
                        PIXEL_OP_PAD,
                        [BaseElement::ZERO; 3],
                        [BaseElement::ZERO; 3],
                        [BaseElement::ZERO; 3],
                        BaseElement::ONE,
                        [BaseElement::ZERO; 3],
                        [BaseElement::ZERO; 3],
                        BaseElement::ZERO,
                        BaseElement::ZERO,
                        BaseElement::ONE,
                    )
                };

            trace.set(0, row_idx, m_fe);
            trace.set(1, row_idx, BaseElement::new(op_kind));
            for c in 0..3 {
                trace.set(2 + c, row_idx, old_fe[c]);
                trace.set(5 + c, row_idx, new_fe[c]);
                trace.set(8 + c, row_idx, sum_fe[c]);
                trace.set(12 + c, row_idx, rem_fe[c]);
                trace.set(15 + c, row_idx, diff_fe[c]);
            }
            trace.set(11, row_idx, denom_fe);
            trace.set(18, row_idx, is_red);
            trace.set(19, row_idx, is_div);
            trace.set(20, row_idx, is_pad);
            trace.set(21, row_idx, acc);

            acc = next_pixel_acc(acc, m_fe, old_fe, new_fe, is_pad);
        }

        let end_acc = trace.get(21, trace_len - 1).as_int();
        Ok((trace, end_acc))
    }
}

impl Prover for PixelOpProver {
    type BaseField = BaseElement;
    type Air = PixelOpAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> PixelOpPubInputs {
        self.pub_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_options)
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: winterfell::ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: winterfell::CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, winterfell::CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }
}

pub fn prove_pixel_op_chunk(
    rows: &[PixelOpRow],
    start_acc: u64,
    security: StarkSecurityLevel,
) -> Result<(Vec<u8>, PixelOpPubInputs, usize)> {
    let (trace, end_acc) = PixelOpProver::build_trace(rows, start_acc)?;
    let trace_len = trace.info().length();
    let pub_inputs = PixelOpPubInputs {
        start_acc,
        end_acc,
        num_pixels: rows.len() as u64,
    };
    let prover = PixelOpProver::new(security.to_proof_options(), pub_inputs.clone());
    let proof = prover
        .prove(trace)
        .map_err(|e| ZkError::ProvingFailed(format!("PixelOpAir prove error: {e}")))?;
    Ok((proof.to_bytes(), pub_inputs, trace_len))
}

pub fn verify_pixel_op_chunk(
    proof_bytes: &[u8],
    pub_inputs: &PixelOpPubInputs,
    security: StarkSecurityLevel,
) -> Result<()> {
    let proof = Proof::from_bytes(proof_bytes)
        .map_err(|e| ZkError::StarkVerificationFailed(format!("invalid pixel proof bytes: {e}")))?;
    let acceptable = AcceptableOptions::MinConjecturedSecurity(security.min_conjectured_security());
    winterfell::verify::<
        PixelOpAir,
        Blake3_256<BaseElement>,
        DefaultRandomCoin<Blake3_256<BaseElement>>,
        MerkleTree<Blake3_256<BaseElement>>,
    >(proof, pub_inputs.clone(), &acceptable)
    .map_err(|e| ZkError::StarkVerificationFailed(format!("PixelOpAir verify error: {e}")))
}
