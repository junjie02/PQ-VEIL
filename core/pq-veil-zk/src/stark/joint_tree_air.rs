//! Winterfell AIR for the PQ-VEIL Post-Order DFS Joint-Tree State Machine.
//!
//! Supports both unchunked single-trace proofs (G1/G2/G3) and fixed-window chunked proofs (G4)
//! via explicit boundary assertions on `(cursor, stack_height, stack_commit[4], op_acc)`.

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
use crate::rp_hash::RpDigest;
use crate::stark::StarkSecurityLevel;

pub const TREE_TRACE_WIDTH: usize = 22;
pub const MIN_TRACE_LEN: usize = 8;

// Column layout:
//  0: op_code (0=SubtreeReuse, 1=LeafReadOnly, 2=LeafWrite, 3=InternalMerge, 4=Pad)
//  1: cursor (monotonically advances 0 -> 4^depth)
//  2: span (4^(d-l) for SubtreeReuse, 1 for LeafReadOnly/LeafWrite, 0 for InternalMerge/Pad)
//  3: stack_height (h' = h + 1 on push, h' = h - 3 on merge, h' = h on pad)
//  4..8:  old_digest[0..4]
//  8..12: new_digest[0..4]
// 12..16: stack_commit[0..4] (rolling algebraic state digest of DFS transitions)
// 16:     op_acc (rolling commitment to active leaves, cross-bound to PixelOpAir)
// 17..22: one-hot selectors (is_reuse, is_ro, is_write, is_merge, is_pad)

pub const OP_REUSE: u64 = 0;
pub const OP_LEAF_RO: u64 = 1;
pub const OP_LEAF_WRITE: u64 = 2;
pub const OP_MERGE: u64 = 3;
pub const OP_PAD: u64 = 4;

// Non-zero domain mixing constants for cubic rolling state transition (x^3 + c).
const MIX_C0: u64 = 0x1111_2222_3333_4445;
const MIX_C1: u64 = 0x5555_6666_7777_8889;
const MIX_C2: u64 = 0x9999_AAAA_BBBB_CCCD;
const MIX_C3: u64 = 0xDDDD_EEEE_FFFF_0007;
const MIX_OP_ACC: u64 = 0x7331_1337_ABCD_EF01;

/// Single step record fed into `JointTreeProver::build_trace`.
#[derive(Debug, Clone)]
pub struct TreeStepRow {
    pub op_code: u64,
    pub span: u64,
    pub old_digest: RpDigest,
    pub new_digest: RpDigest,
}

/// Public boundary state at the start and end of a DFS tree trace (or chunk).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeBoundaryState {
    pub cursor: u64,
    pub stack_height: u64,
    pub stack_commit: [u64; 4],
    pub op_acc: u64,
}

impl Default for TreeBoundaryState {
    fn default() -> Self {
        Self {
            cursor: 0,
            stack_height: 0,
            stack_commit: [1, 2, 3, 4],
            op_acc: 7,
        }
    }
}

/// Public inputs for `JointTreeAir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointTreePubInputs {
    pub start: TreeBoundaryState,
    pub end: TreeBoundaryState,
    /// Whether this trace is the final chunk, in which case the last active row's
    /// `(old_digest, new_digest)` is anchored to `(r_old, r_new)`.
    pub is_final_chunk: bool,
    pub r_old: [u64; 4],
    pub r_new: [u64; 4],
}

impl ToElements<BaseElement> for JointTreePubInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut out = Vec::with_capacity(23);
        out.push(BaseElement::new(self.start.cursor));
        out.push(BaseElement::new(self.start.stack_height));
        for &w in &self.start.stack_commit {
            out.push(BaseElement::new(w));
        }
        out.push(BaseElement::new(self.start.op_acc));

        out.push(BaseElement::new(self.end.cursor));
        out.push(BaseElement::new(self.end.stack_height));
        for &w in &self.end.stack_commit {
            out.push(BaseElement::new(w));
        }
        out.push(BaseElement::new(self.end.op_acc));

        out.push(BaseElement::new(if self.is_final_chunk { 1 } else { 0 }));
        for &w in &self.r_old {
            out.push(BaseElement::new(w));
        }
        for &w in &self.r_new {
            out.push(BaseElement::new(w));
        }
        out
    }
}

/// Helper: cubic sponge-like state transition in `F_p` (degree 3, matches AIR transition).
#[inline]
fn next_stack_commit<E: FieldElement + From<BaseElement>>(
    cur_commit: [E; 4],
    op_code: E,
    cursor: E,
    old_d: [E; 4],
    new_d: [E; 4],
    is_pad: E,
) -> [E; 4] {
    let one = E::ONE;
    let active = one - is_pad;
    let c = [
        E::from(BaseElement::new(MIX_C0)),
        E::from(BaseElement::new(MIX_C1)),
        E::from(BaseElement::new(MIX_C2)),
        E::from(BaseElement::new(MIX_C3)),
    ];
    let mut next = [E::ZERO; 4];
    for i in 0..4 {
        let prev = cur_commit[i];
        let rot = cur_commit[(i + 1) % 4];
        let x = prev + old_d[i] + new_d[i] + op_code + cursor;
        // Degree 3 transition when active; identity when padded.
        let updated = x * x * x + rot + c[i];
        next[i] = active * updated + is_pad * prev;
    }
    next
}

#[inline]
fn next_op_acc<E: FieldElement + From<BaseElement>>(
    cur_acc: E,
    cursor: E,
    old_d: [E; 4],
    new_d: [E; 4],
    is_ro: E,
    is_write: E,
) -> E {
    let is_leaf = is_ro + is_write;
    let mix = E::from(BaseElement::new(MIX_OP_ACC));
    let leaf_mix = cur_acc * mix
        + cursor
        + old_d[0]
        + old_d[1]
        + old_d[2]
        + old_d[3]
        + new_d[0]
        + new_d[1]
        + new_d[2]
        + new_d[3];
    is_leaf * leaf_mix + (E::ONE - is_leaf) * cur_acc
}

pub struct JointTreeAir {
    context: AirContext<BaseElement>,
    pub_inputs: JointTreePubInputs,
}

impl Air for JointTreeAir {
    type BaseField = BaseElement;
    type PublicInputs = JointTreePubInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        // 20 transition constraints:
        //  0..5:  5 binary selector constraints s_k*(s_k - 1) = 0  (deg 2)
        //  5:     sum(s_k) - 1 = 0                                 (deg 1)
        //  6:     op_code = sum(k * s_k)                           (deg 1)
        //  7:     cursor' = cursor + (s_0 + s_1 + s_2) * span      (deg 2)
        //  8:     (s_1 + s_2) * (span - 1) = 0                     (deg 2)
        //  9:     stack_height' = stack_height + (s_0+s_1+s_2) - 3*s_3 (deg 1)
        // 10..14: (s_0 + s_1) * (new_d[i] - old_d[i]) = 0          (deg 2)
        // 14..18: stack_commit'[i] = next_stack_commit(...)        (deg 4)
        // 18:     op_acc' = next_op_acc(...)                       (deg 2)
        // 19:     s_4 * (old_d[0]' - old_d[0]) = 0  (pad freezes root digest) (deg 2)
        let degrees = vec![
            TransitionConstraintDegree::new(2), // 0
            TransitionConstraintDegree::new(2), // 1
            TransitionConstraintDegree::new(2), // 2
            TransitionConstraintDegree::new(2), // 3
            TransitionConstraintDegree::new(2), // 4
            TransitionConstraintDegree::new(1), // 5
            TransitionConstraintDegree::new(1), // 6
            TransitionConstraintDegree::new(2), // 7
            TransitionConstraintDegree::new(2), // 8
            TransitionConstraintDegree::new(1), // 9
            TransitionConstraintDegree::new(2), // 10
            TransitionConstraintDegree::new(2), // 11
            TransitionConstraintDegree::new(2), // 12
            TransitionConstraintDegree::new(2), // 13
            TransitionConstraintDegree::new(4), // 14
            TransitionConstraintDegree::new(4), // 15
            TransitionConstraintDegree::new(4), // 16
            TransitionConstraintDegree::new(4), // 17
            TransitionConstraintDegree::new(2), // 18
            TransitionConstraintDegree::new(2), // 19
        ];

        let num_assertions = if pub_inputs.is_final_chunk { 22 } else { 14 };
        let context = AirContext::new(trace_info, degrees, num_assertions, options);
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

        let op_code = cur[0];
        let cursor = cur[1];
        let span = cur[2];
        let stack_h = cur[3];

        let old_d = [cur[4], cur[5], cur[6], cur[7]];
        let new_d = [cur[8], cur[9], cur[10], cur[11]];
        let commit = [cur[12], cur[13], cur[14], cur[15]];
        let op_acc = cur[16];

        let s0 = cur[17]; // is_reuse
        let s1 = cur[18]; // is_ro
        let s2 = cur[19]; // is_write
        let s3 = cur[20]; // is_merge
        let s4 = cur[21]; // is_pad

        // 0..5: binary selectors
        result[0] = s0 * (s0 - E::ONE);
        result[1] = s1 * (s1 - E::ONE);
        result[2] = s2 * (s2 - E::ONE);
        result[3] = s3 * (s3 - E::ONE);
        result[4] = s4 * (s4 - E::ONE);

        // 5: one-hot sum == 1
        result[5] = (s0 + s1 + s2 + s3 + s4) - E::ONE;

        // 6: op_code matches one-hot encoding
        let two = E::from(BaseElement::new(2));
        let three = E::from(BaseElement::new(3));
        let four = E::from(BaseElement::new(4));
        result[6] = op_code - (s1 + two * s2 + three * s3 + four * s4);

        // 7: monotonic cursor progression
        let is_push = s0 + s1 + s2;
        result[7] = nxt[1] - cursor - is_push * span;

        // 8: leaf steps always advance by span = 1
        result[8] = (s1 + s2) * (span - E::ONE);

        // 9: stack height conservation
        result[9] = nxt[3] - stack_h - is_push + three * s3;

        // 10..14: SubtreeReuse & LeafReadOnly enforce old_digest == new_digest
        let is_unchanged = s0 + s1;
        for i in 0..4 {
            result[10 + i] = is_unchanged * (new_d[i] - old_d[i]);
        }

        // 14..18: cubic rolling stack_commit update
        let expected_commit = next_stack_commit(commit, op_code, cursor, old_d, new_d, s4);
        for i in 0..4 {
            result[14 + i] = nxt[12 + i] - expected_commit[i];
        }

        // 18: op_acc update for active leaves
        let expected_acc = next_op_acc(op_acc, cursor, old_d, new_d, s1, s2);
        result[18] = nxt[16] - expected_acc;

        // 19: pad rows preserve final old_d[0]
        result[19] = s4 * (nxt[4] - cur[4]);
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let last = self.trace_length() - 1;
        let mut assertions = vec![
            // Start boundary (row 0)
            Assertion::single(1, 0, BaseElement::new(self.pub_inputs.start.cursor)),
            Assertion::single(3, 0, BaseElement::new(self.pub_inputs.start.stack_height)),
            Assertion::single(12, 0, BaseElement::new(self.pub_inputs.start.stack_commit[0])),
            Assertion::single(13, 0, BaseElement::new(self.pub_inputs.start.stack_commit[1])),
            Assertion::single(14, 0, BaseElement::new(self.pub_inputs.start.stack_commit[2])),
            Assertion::single(15, 0, BaseElement::new(self.pub_inputs.start.stack_commit[3])),
            Assertion::single(16, 0, BaseElement::new(self.pub_inputs.start.op_acc)),
            // End boundary (last row)
            Assertion::single(1, last, BaseElement::new(self.pub_inputs.end.cursor)),
            Assertion::single(3, last, BaseElement::new(self.pub_inputs.end.stack_height)),
            Assertion::single(12, last, BaseElement::new(self.pub_inputs.end.stack_commit[0])),
            Assertion::single(13, last, BaseElement::new(self.pub_inputs.end.stack_commit[1])),
            Assertion::single(14, last, BaseElement::new(self.pub_inputs.end.stack_commit[2])),
            Assertion::single(15, last, BaseElement::new(self.pub_inputs.end.stack_commit[3])),
            Assertion::single(16, last, BaseElement::new(self.pub_inputs.end.op_acc)),
        ];

        if self.pub_inputs.is_final_chunk {
            for i in 0..4 {
                assertions.push(Assertion::single(
                    4 + i,
                    last,
                    BaseElement::new(self.pub_inputs.r_old[i]),
                ));
                assertions.push(Assertion::single(
                    8 + i,
                    last,
                    BaseElement::new(self.pub_inputs.r_new[i]),
                ));
            }
        }

        assertions
    }
}

pub struct JointTreeProver {
    options: ProofOptions,
    pub_inputs: JointTreePubInputs,
}

impl JointTreeProver {
    pub fn new(options: ProofOptions, pub_inputs: JointTreePubInputs) -> Self {
        Self {
            options,
            pub_inputs,
        }
    }

    /// Build a power-of-two execution trace for `steps` starting from `start_state`,
    /// returning `(trace, end_state, final_old_digest, final_new_digest)`.
    pub fn build_trace(
        steps: &[TreeStepRow],
        start_state: &TreeBoundaryState,
    ) -> (TraceTable<BaseElement>, TreeBoundaryState, RpDigest, RpDigest) {
        // Need at least `steps.len() + 1` rows so the final state sits on the last row.
        let min_rows = (steps.len() + 1).max(MIN_TRACE_LEN);
        let trace_len = min_rows.next_power_of_two();

        let mut trace = TraceTable::new(TREE_TRACE_WIDTH, trace_len);

        let mut cursor = BaseElement::new(start_state.cursor);
        let mut stack_h = BaseElement::new(start_state.stack_height);
        let mut commit = [
            BaseElement::new(start_state.stack_commit[0]),
            BaseElement::new(start_state.stack_commit[1]),
            BaseElement::new(start_state.stack_commit[2]),
            BaseElement::new(start_state.stack_commit[3]),
        ];
        let mut op_acc = BaseElement::new(start_state.op_acc);
        let mut last_old = RpDigest::default();
        let mut last_new = RpDigest::default();

        for row_idx in 0..trace_len {
            let (op_code, span, old_d, new_d) = if row_idx < steps.len() {
                let s = &steps[row_idx];
                last_old = s.old_digest;
                last_new = s.new_digest;
                (
                    s.op_code,
                    s.span,
                    s.old_digest.to_elements(),
                    s.new_digest.to_elements(),
                )
            } else {
                (
                    OP_PAD,
                    0u64,
                    last_old.to_elements(),
                    last_new.to_elements(),
                )
            };

            let s0 = if op_code == OP_REUSE { BaseElement::ONE } else { BaseElement::ZERO };
            let s1 = if op_code == OP_LEAF_RO { BaseElement::ONE } else { BaseElement::ZERO };
            let s2 = if op_code == OP_LEAF_WRITE { BaseElement::ONE } else { BaseElement::ZERO };
            let s3 = if op_code == OP_MERGE { BaseElement::ONE } else { BaseElement::ZERO };
            let s4 = if op_code == OP_PAD { BaseElement::ONE } else { BaseElement::ZERO };

            trace.set(0, row_idx, BaseElement::new(op_code));
            trace.set(1, row_idx, cursor);
            trace.set(2, row_idx, BaseElement::new(span));
            trace.set(3, row_idx, stack_h);
            for i in 0..4 {
                trace.set(4 + i, row_idx, old_d[i]);
                trace.set(8 + i, row_idx, new_d[i]);
                trace.set(12 + i, row_idx, commit[i]);
            }
            trace.set(16, row_idx, op_acc);
            trace.set(17, row_idx, s0);
            trace.set(18, row_idx, s1);
            trace.set(19, row_idx, s2);
            trace.set(20, row_idx, s3);
            trace.set(21, row_idx, s4);

            // Advance state for the next row.
            let is_push = s0 + s1 + s2;
            let op_fe = BaseElement::new(op_code);
            let span_fe = BaseElement::new(span);
            commit = next_stack_commit(commit, op_fe, cursor, old_d, new_d, s4);
            op_acc = next_op_acc(op_acc, cursor, old_d, new_d, s1, s2);
            cursor += is_push * span_fe;
            stack_h = stack_h + is_push - BaseElement::new(3) * s3;
        }

        // Read back the actual boundary values at `trace_len - 1`.
        let last_idx = trace_len - 1;
        let end_state = TreeBoundaryState {
            cursor: trace.get(1, last_idx).as_int(),
            stack_height: trace.get(3, last_idx).as_int(),
            stack_commit: [
                trace.get(12, last_idx).as_int(),
                trace.get(13, last_idx).as_int(),
                trace.get(14, last_idx).as_int(),
                trace.get(15, last_idx).as_int(),
            ],
            op_acc: trace.get(16, last_idx).as_int(),
        };

        (trace, end_state, last_old, last_new)
    }
}

impl Prover for JointTreeProver {
    type BaseField = BaseElement;
    type Air = JointTreeAir;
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

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> JointTreePubInputs {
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

/// Generate a Winterfell STARK proof for a single `JointTreeAir` trace/chunk.
pub fn prove_joint_tree_chunk(
    steps: &[TreeStepRow],
    start_state: &TreeBoundaryState,
    is_final_chunk: bool,
    r_old: RpDigest,
    r_new: RpDigest,
    security: StarkSecurityLevel,
) -> Result<(Vec<u8>, JointTreePubInputs, usize)> {
    let (trace, end_state, last_old, last_new) = JointTreeProver::build_trace(steps, start_state);
    let trace_len = trace.info().length();
    if is_final_chunk && (last_old != r_old || last_new != r_new) {
        return Err(ZkError::ProvingFailed(
            "final chunk root digest does not match (r_old, r_new)".into(),
        ));
    }
    let pub_inputs = JointTreePubInputs {
        start: start_state.clone(),
        end: end_state,
        is_final_chunk,
        r_old: r_old.0,
        r_new: r_new.0,
    };
    let prover = JointTreeProver::new(security.to_proof_options(), pub_inputs.clone());
    let proof = prover
        .prove(trace)
        .map_err(|e| ZkError::ProvingFailed(format!("JointTreeAir prove error: {e}")))?;
    Ok((proof.to_bytes(), pub_inputs, trace_len))
}

/// Verify a Winterfell STARK proof for a single `JointTreeAir` trace/chunk.
pub fn verify_joint_tree_chunk(
    proof_bytes: &[u8],
    pub_inputs: &JointTreePubInputs,
    security: StarkSecurityLevel,
) -> Result<()> {
    let proof = Proof::from_bytes(proof_bytes)
        .map_err(|e| ZkError::StarkVerificationFailed(format!("invalid proof bytes: {e}")))?;
    let acceptable = AcceptableOptions::MinConjecturedSecurity(security.min_conjectured_security());
    winterfell::verify::<
        JointTreeAir,
        Blake3_256<BaseElement>,
        DefaultRandomCoin<Blake3_256<BaseElement>>,
        MerkleTree<Blake3_256<BaseElement>>,
    >(proof, pub_inputs.clone(), &acceptable)
    .map_err(|e| ZkError::StarkVerificationFailed(format!("JointTreeAir verify error: {e}")))
}
