# PQ-VEIL Phase 2 Protocol & Circuit Specification (`SPEC_PHASE2`)

> **Status**: Active (M2.1 Frozen)  
> **Scope**: Research Content 2 — Privacy-Preserving Verifiable Image Editing Proof via Subtree Reuse and Chunked Post-Quantum STARK  
> **Backend**: 100% Post-Quantum Transparent STARK (`winterfell 0.13.1`, Goldilocks 64-bit Field $\mathbb{F}_p$, Rescue-Prime `Rp64_256`, BLAKE3/FRI, zero elliptic curves, zero trusted setup)

---

## 1. Design Goals & Security Model

Phase 1 (`v1.0-phase1`) proved **who is authorized to edit which region** via $R_{\text{auth}}$, ML-DSA-65, and Module-SIS Tagged MP12-LCH. However, verifying edit compliance without leaking the original image requires a zero-knowledge proof.

Phase 2 constructs a **transparent, post-quantum zero-knowledge proof** $\pi_{\text{edit}}$ that hides the original image $X$ (especially old pixels inside the edited region $W$) while proving four properties simultaneously:

1. **Out-of-Region Integrity**: Every pixel $(x, y) \notin M$ satisfies $Y(x,y) = X(x,y)$.
2. **In-Region Deterministic Op Compliance**: Every pixel $(x, y) \in M$ satisfies $Y(x,y) = \mathsf{Op}(X, M, x, y)$ under exact integer semantics for all three supported ops:
   - `EditOp::Redact { color }` ($r = 0$)
   - `EditOp::BoxBlur { radius }` ($r \in [1, 32]$)
   - `EditOp::Mosaic { cell_size }` ($r = \text{cell\_size} - 1$)
3. **Read-Only Neighborhood Authenticity**: For cross-boundary ops (`BoxBlur`, `Mosaic`), every read-only neighborhood pixel in leaves $N$ (where $N \cap W = \emptyset$) is authenticated against $R_{\text{old}}$ and remains unmodified in $R_{\text{new}}$.
4. **Joint Dual-Root Reconstruction & Authorization Binding**: The old content root $R_{\text{old}}$ and new content root $R_{\text{new}}$ are jointly reconstructed in a single quadtree traversal, bound to Phase 1 public context `(img_id, layout_hash, mask_hash, op_commitment)`.

### Post-Quantum Soundness Guarantee
Unlike classical elliptic-curve folding schemes (e.g., Nova over Pallas/Vesta), PQ-VEIL Phase 2 uses **hash-based FRI-STARKs** exclusively. Together with Phase 1 (ML-DSA-65 + Module-SIS), the entire PQ-VEIL system achieves **end-to-end post-quantum security** with no discrete-logarithm or pairing assumptions and no trusted setup.

---

## 2. Algebraic Field & ZK-Friendly Quadtree Hash

To avoid the ~25,000+ constraint cost of SHA-256 inside arithmetic circuits while keeping 256-bit collision resistance:

- **Base Field**: Goldilocks prime field $\mathbb{F}_p$, $p = 2^{64} - 2^{32} + 1$.
- **Hash Function**: Rescue-Prime over Goldilocks (`Rp64_256`, width $m = 12$, rate $r = 8$, capacity $c = 4$, 7 rounds, 128-bit post-quantum collision/preimage security).
- **Digest Representation**: 4 field elements `[u64; 4]` serialized canonically in little-endian to `Digest = [u8; 32]`, pluggable into `pq_veil_core::hash::Hasher` as `RescuePrimeHasher` without breaking Phase 1's `Sha256Hasher`.
- **Canonical Packing**:
  - Each RGB pixel `(r, g, b)` occupies 24 bits; 2 pixels pack losslessly into 48 bits inside a single 64-bit Goldilocks element (`r0 | g0<<8 | b0<<16 | r1<<24 | g1<<32 | b1<<40`), cutting sponge absorption steps by 2x while remaining strictly $< 2^{48} \ll p$.
  - **Leaf Hash**:
    $$h_{\text{leaf}}(X_u) = \mathsf{RP}(\text{DOM\_LEAF} \parallel \text{img\_id} \parallel \text{level} \parallel \text{morton\_idx} \parallel \text{packed}(X_u))$$
  - **4-ary Internal Node Hash**:
    $$h_{\text{node}}(u) = \mathsf{RP}(\text{DOM\_NODE} \parallel \text{level} \parallel \text{morton\_idx} \parallel h_0 \parallel h_1 \parallel h_2 \parallel h_3)$$

---

## 3. Subtree Reuse & Post-Order DFS Joint-Tree State Machine

Let $W$ be the write leaf set ($k = |W|$), $N$ be the disjoint read-only neighborhood leaf set ($b = |N|$), and $T = W \cup N$ be the active leaf set ($t = k + b$).

### 3.1 Node Classification
For any quadtree node $u$ (at level $\ell \in [0, d]$):
- **Unmodified Subtree (`SubtreeReuse`)**: No descendant leaf of $u$ lies in $T$. We emit a single shared digest $h_u(X) = h_u(Y)$ without descending into $u$.
- **Active Internal Node (`InternalMerge`)**: At least one descendant leaf of $u$ lies in $T$. We traverse all 4 children $u_0, u_1, u_2, u_3$ in Morton order `0, 1, 2, 3`, then merge them.
- **Active Leaf (`LeafWrite` or `LeafReadOnly`)**: Leaf $u \in W$ or $u \in N$.

By Proposal Eq. 3, the exact number of `InternalMerge` nodes satisfies:
$$q \le \sum_{\ell=0}^{d-1} \min(4^\ell, t) = O\!\left(t \cdot \left(1 + \log_4\frac{4^d}{t}\right)\right)$$

### 3.2 Post-Order DFS Events
Each step in the execution trace processes one of 4 opcodes:

| Opcode | Code | Stack Effect (Old & New Dual Stack) | Algebraic Constraints |
| :--- | :---: | :--- | :--- |
| `SubtreeReuse` | `0` | Push `(h, h)` | Enforce `h_old == h_new`; enforce no pixel in subtree is in $M$ (bound via `mask_hash`) |
| `LeafReadOnly` | `1` | Push `(h_old, h_old)` | Enforce `h_old == h_new`; enforce leaf $u \in N$; bind pixel RLC into read-only multiset accumulator |
| `LeafWrite` | `2` | Push `(h_old, h_new)` | Verify `h_old = H(X_u)`, `h_new = H(Y_u)`; verify deterministic integer op on every pixel in $u$ |
| `InternalMerge` | `3` | Pop 4 pairs $\to$ Push `(H_4(old), H_4(new))` | Enforce exact 4-to-1 Rescue-Prime hash on both old and new child quadruples; advance Morton parent path |

### 3.3 Stack & Traversal Invariants
- Maximum DFS stack depth is strictly bounded by $3d + 1$ (e.g., for $d = 6$, max stack depth = 19, independent of image area).
- **Order Soundness**: A canonical post-order counter tracks `(next_leaf_cursor, stack_height)`. Every `SubtreeReuse` at level $\ell$ advances `next_leaf_cursor` by $4^{d-\ell}$; every leaf event advances it by `1`; at termination `next_leaf_cursor == 4^d` and `stack_height == 1`. This mathematically forbids **omitted leaves, duplicated leaves, or swapped subtrees**.
- **Boundary Assertions**:
  - Initial state: `stack_height = 0`, `next_leaf_cursor = 0`.
  - Final state: `stack_height = 1`, `next_leaf_cursor = 4^d`, `stack_top.old == R_old`, `stack_top.new == R_new`.

---

## 4. Exact Integer Operator Constraints (AIR)

All three ops share a per-pixel binary editability flag $m \in \{0, 1\}$ (constrained by $m(m - 1) = 0$) and RGB channel range constraints $0 \le X_c, Y_c \le 255$.

### 4.1 `EditOp::Redact { color: [C_R, C_G, C_B] }` ($r = 0$)
For each channel $c \in \{R, G, B\}$:
$$m \cdot (Y_c - C_c) + (1 - m) \cdot (Y_c - X_c) = 0$$

### 4.2 `EditOp::BoxBlur { radius: r }` ($r \ge 1$)
For each editable pixel $(x, y)$, let $S(x, y)$ be the $(2r+1)\times(2r+1)$ edge-clamped window with $K = (2r+1)^2$. Let $\Sigma_c = \sum_{(x',y') \in S(x,y)} X_{x',y',c}$.
With prover-supplied integer remainder $rem_c$:
$$m \cdot (\Sigma_c - K \cdot Y_c - rem_c) = 0, \qquad (1 - m) \cdot (Y_c - X_c) = 0$$
$$0 \le rem_c \le K - 1 \quad \text{(range-checked via bit decomposition)}$$
Cross-leaf pixel lookups $(x', y') \in W \cup N$ are verified via a **randomized polynomial multiset check (Schwartz-Zippel RLC)** between the pixels hashed into `LeafWrite`/`LeafReadOnly` and the pixels consumed by `BoxBlur` windows, guaranteeing that read-only neighborhood pixels come strictly from $R_{\text{old}}$.

### 4.3 `EditOp::Mosaic { cell_size: s }` ($s \ge 2$)
Each pixel belongs to cell $(g_x, g_y) = (\lfloor x/s \rfloor, \lfloor y/s \rfloor)$ with exact pixel count $K_{\text{cell}} = (\min((g_x+1)s, W) - g_x s) \cdot (\min((g_y+1)s, H) - g_y s)$.
For each editable pixel:
$$m \cdot (\Sigma_{\text{cell}, c} - K_{\text{cell}} \cdot Y_c - rem_{\text{cell}, c}) = 0, \qquad (1 - m) \cdot (Y_c - X_c) = 0$$
$$0 \le rem_{\text{cell}, c} \le K_{\text{cell}} - 1$$
All pixels within the same cell reference the same cell sum $\Sigma_{\text{cell}, c}$ authenticated against $W \cup N$.

---

## 5. Chunked / Folding STARK Architecture (Memory-Bounded Proving)

To prevent prover RAM from scaling linearly with the number of edited blocks $t$, the DFS execution trace is partitioned into fixed-length chunks of $L_{\text{chunk}} = 2^k$ rows:

- Each chunk $i \in \{0, \dots, M-1\}$ generates an independent transparent STARK proof $\pi_i$ with public boundary state:
  $$\text{State}_i = (\text{step\_idx}_i,\; \text{next\_leaf\_cursor}_i,\; \text{stack\_height}_i,\; \text{stack\_digest}_i,\; \text{op\_acc}_i)$$
- **Chaining Rule**: Verifier enforces $\text{State}_i^{\text{out}} = \text{State}_{i+1}^{\text{in}}$ for all $0 \le i < M-1$, $\text{State}_0^{\text{in}} = \text{Init}$, and $\text{State}_{M-1}^{\text{out}} = \text{Final}(R_{\text{old}}, R_{\text{new}})$.
- **Prover Peak Memory**: Strictly $O(L_{\text{chunk}})$, independent of total image resolution and total edited block count.

---

## 6. Mandatory Security Counterexample Matrix (7 Negative Tests)

Every implementation (Rust reference verifier, non-chunked STARK, and chunked STARK) MUST reject all 7 attacks:

| ID | Attack Vector | Expected Result |
| :---: | :--- | :--- |
| **CE-1** | **Wrong Old Image** ($R_{\text{old}}$ mismatch) | Reject (final boundary assertion fails) |
| **CE-2** | **Out-of-Region Write** (modify pixel with $m = 0$) | Reject (op transition constraint fails) |
| **CE-3** | **Forged Read-Only Neighborhood** (alter pixel in $N$ to bias `BoxBlur`/`Mosaic`) | Reject (RLC binding / `LeafReadOnly` hash fails) |
| **CE-4** | **Wrong Op Output / Remainder Cheat** (e.g., `Y_c + 1` or `rem_c >= K`) | Reject (quotient-remainder / bit-range constraint fails) |
| **CE-5** | **Missing or Duplicated Leaf** (skip a leaf or visit twice) | Reject (`next_leaf_cursor != 4^d` or `stack_height != 1`) |
| **CE-6** | **Swapped Subtrees / Wrong Morton Order** | Reject (parent path / child order hash mismatch) |
| **CE-7** | **Broken Chunk Boundary** (splice chunk from another edit) | Reject ($\text{State}_i^{\text{out}} \neq \text{State}_{i+1}^{\text{in}}$) |

---

## 7. Controlled 4-Group Ablation Benchmark Plan (Proposal §3.4(4))

All 4 ablation groups run on the **exact same image, same edit region, same operator, same `winterfell 0.13.1` backend, and identical 128-bit FRI security parameters**:

| Group | Configuration | What It Isolates |
| :---: | :--- | :--- |
| **G1** | **Full-Image Block-by-Block STARK** (no subtree reuse) | Baseline without quadtree subtree reuse |
| **G2** | **Active Leaves + Independent Merkle Paths STARK** (no path sharing) | Baseline without shared internal ancestors ($O(t \log_4 n)$ hashes) |
| **G3** | **Subtree Reuse + Path Sharing (Single Unchunked STARK)** | Baseline without chunked/folding memory control |
| **G4** | **Full PQ-VEIL Scheme** (Subtree Reuse + Path Sharing + Chunked STARK) | Complete Phase 2 proposal |

**Swept Variables**:
1. Edit area ratio ($1\%, 5\%, 10\%, 25\%, 50\%$);
2. Region shape (contiguous rectangle vs. scattered multi-region);
3. Operator & neighborhood radius (`Redact` $r=0$, `BoxBlur` $r \in \{1, 2, 4\}$, `Mosaic` $s \in \{4, 8\}$);
4. Block size ($8\times 8$, $16\times 16$, $32\times 32$).

**Metrics**: Trace length (rows), total hash permutations, proving time (ms), verification time (ms), proof size (KB), and prover peak RSS memory (MB).
