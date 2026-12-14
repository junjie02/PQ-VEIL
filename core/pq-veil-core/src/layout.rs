use serde::{Deserialize, Serialize};

use crate::error::{PqVeilError, Result};
use crate::hash::{hash_tagged, Digest, DOMAIN_LAYOUT, DOMAIN_MASK};

/// Fixed child ordering in quadtree:
/// 0 = Top-Left (0,0), 1 = Top-Right (1,0), 2 = Bottom-Left (0,1), 3 = Bottom-Right (1,1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuadPath {
    /// Path steps from root (level 0) down to the target node.
    /// Each element is in {0, 1, 2, 3}.
    pub steps: Vec<u8>,
}

impl QuadPath {
    pub fn root() -> Self {
        Self { steps: Vec::new() }
    }

    pub fn new(steps: Vec<u8>) -> Result<Self> {
        if steps.iter().any(|&s| s > 3) {
            return Err(PqVeilError::InvalidPath(
                "quadtree child index must be in 0..=3".into(),
            ));
        }
        Ok(Self { steps })
    }

    pub fn depth(&self) -> usize {
        self.steps.len()
    }

    pub fn child(&self, quadrant: u8) -> Result<Self> {
        if quadrant > 3 {
            return Err(PqVeilError::InvalidPath(
                "quadtree child index must be in 0..=3".into(),
            ));
        }
        let mut next = self.steps.clone();
        next.push(quadrant);
        Ok(Self { steps: next })
    }

    /// Convert a leaf coordinate `(bx, by)` in `[0, 2^depth)^2` to its canonical `QuadPath`.
    pub fn from_leaf_coords(bx: u32, by: u32, depth: u32) -> Result<Self> {
        let side = 1u32
            .checked_shl(depth)
            .ok_or_else(|| PqVeilError::InvalidLayout("depth overflow".into()))?;
        if bx >= side || by >= side {
            return Err(PqVeilError::InvalidPath(format!(
                "leaf coords ({bx}, {by}) out of range for depth {depth}"
            )));
        }
        let mut steps = Vec::with_capacity(depth as usize);
        for level in (0..depth).rev() {
            let x_bit = ((bx >> level) & 1) as u8;
            let y_bit = ((by >> level) & 1) as u8;
            let quadrant = (y_bit << 1) | x_bit;
            steps.push(quadrant);
        }
        Ok(Self { steps })
    }

    /// Convert a canonical `QuadPath` back to leaf block coordinates `(bx, by)`.
    pub fn to_leaf_coords(&self) -> (u32, u32) {
        let mut bx = 0u32;
        let mut by = 0u32;
        for &q in &self.steps {
            bx = (bx << 1) | ((q & 1) as u32);
            by = (by << 1) | (((q >> 1) & 1) as u32);
        }
        (bx, by)
    }

    /// Convert a leaf path (length = depth) to its dense Morton index in `0..4^depth`.
    pub fn to_leaf_index(&self) -> usize {
        let mut idx = 0usize;
        for &q in &self.steps {
            idx = (idx << 2) | (q as usize);
        }
        idx
    }

    /// Reconstruct a leaf `QuadPath` from its dense Morton index and tree depth.
    pub fn from_leaf_index(leaf_idx: usize, depth: u32) -> Result<Self> {
        let num_leaves = 1usize
            .checked_shl(2 * depth)
            .ok_or_else(|| PqVeilError::InvalidLayout("depth overflow".into()))?;
        if leaf_idx >= num_leaves {
            return Err(PqVeilError::LeafOutOfBounds {
                index: leaf_idx,
                num_leaves,
            });
        }
        let mut steps = vec![0u8; depth as usize];
        let mut rem = leaf_idx;
        for i in (0..depth as usize).rev() {
            steps[i] = (rem & 0b11) as u8;
            rem >>= 2;
        }
        Ok(Self { steps })
    }

    /// Canonical byte encoding: `[depth as u8, steps...]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.steps.len());
        out.push(self.steps.len() as u8);
        out.extend_from_slice(&self.steps);
        out
    }
}

/// Fixed equal-depth quadtree layout metadata for a normalized image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageLayout {
    pub orig_width: u32,
    pub orig_height: u32,
    pub block_size: u32,
    pub depth: u32,
}

impl ImageLayout {
    /// Construct a layout automatically choosing the minimal depth `d` such that
    /// `block_size * 2^d >= max(orig_width, orig_height)`.
    pub fn for_image(orig_width: u32, orig_height: u32, block_size: u32) -> Result<Self> {
        if orig_width == 0 || orig_height == 0 {
            return Err(PqVeilError::InvalidDimensions(
                "image width and height must be positive".into(),
            ));
        }
        if block_size == 0 || !block_size.is_power_of_two() {
            return Err(PqVeilError::InvalidLayout(
                "block_size must be a positive power of two".into(),
            ));
        }
        let max_dim = orig_width.max(orig_height);
        let blocks_needed = max_dim.div_ceil(block_size);
        let side_blocks = blocks_needed.next_power_of_two();
        let depth = side_blocks.trailing_zeros();
        Ok(Self {
            orig_width,
            orig_height,
            block_size,
            depth,
        })
    }

    /// Number of leaf blocks along each axis (`2^depth`).
    pub fn grid_side(&self) -> u32 {
        1u32 << self.depth
    }

    /// Padded square image dimension (`block_size * 2^depth`).
    pub fn padded_size(&self) -> u32 {
        self.block_size * self.grid_side()
    }

    /// Total number of leaves `n = 4^depth`.
    pub fn num_leaves(&self) -> usize {
        1usize << (2 * self.depth)
    }

    /// Number of bytes in one raw RGB leaf block (`block_size * block_size * 3`).
    pub fn leaf_byte_len(&self) -> usize {
        (self.block_size as usize) * (self.block_size as usize) * 3
    }

    /// Canonical digest of this layout (`layout_hash`).
    pub fn layout_hash(&self) -> Digest {
        hash_tagged(
            DOMAIN_LAYOUT,
            &[
                &self.orig_width.to_le_bytes(),
                &self.orig_height.to_le_bytes(),
                &self.block_size.to_le_bytes(),
                &self.depth.to_le_bytes(),
            ],
        )
    }
}

/// Pixel-level permission bitmap inside a single `block_size x block_size` leaf block.
/// Bit = 1 means editable pixel; Bit = 0 means read-only protected pixel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryMask {
    pub block_size: u32,
    /// Packed bits in row-major order, LSB first within each byte.
    pub bits: Vec<u8>,
}

impl BoundaryMask {
    pub fn empty(block_size: u32) -> Self {
        let total_bits = (block_size as usize) * (block_size as usize);
        Self {
            block_size,
            bits: vec![0u8; total_bits.div_ceil(8)],
        }
    }

    pub fn full(block_size: u32) -> Self {
        let mut m = Self::empty(block_size);
        for y in 0..block_size {
            for x in 0..block_size {
                m.set(x, y, true);
            }
        }
        m
    }

    pub fn set(&mut self, x: u32, y: u32, editable: bool) {
        assert!(x < self.block_size && y < self.block_size);
        let bit_idx = (y as usize) * (self.block_size as usize) + (x as usize);
        let byte_idx = bit_idx / 8;
        let bit_off = bit_idx % 8;
        if editable {
            self.bits[byte_idx] |= 1u8 << bit_off;
        } else {
            self.bits[byte_idx] &= !(1u8 << bit_off);
        }
    }

    pub fn get(&self, x: u32, y: u32) -> bool {
        assert!(x < self.block_size && y < self.block_size);
        let bit_idx = (y as usize) * (self.block_size as usize) + (x as usize);
        (self.bits[bit_idx / 8] >> (bit_idx % 8)) & 1 == 1
    }

    pub fn count_editable(&self) -> usize {
        self.bits.iter().map(|b| b.count_ones() as usize).sum()
    }

    pub fn is_all_false(&self) -> bool {
        self.count_editable() == 0
    }

    pub fn is_all_true(&self) -> bool {
        self.count_editable() == (self.block_size as usize) * (self.block_size as usize)
    }

    pub fn digest(&self) -> Digest {
        hash_tagged(DOMAIN_MASK, &[&self.block_size.to_le_bytes(), &self.bits])
    }

    /// Validate deserialized/external `BoundaryMask` dimensions and packed bit length.
    pub fn validate(&self, expected_block_size: u32) -> Result<()> {
        if self.block_size == 0 || self.block_size != expected_block_size {
            return Err(PqVeilError::InvalidLayout(format!(
                "BoundaryMask block_size mismatch: expected {expected_block_size}, got {}",
                self.block_size
            )));
        }
        let expected_bytes = ((self.block_size as usize) * (self.block_size as usize)).div_ceil(8);
        if self.bits.len() != expected_bytes {
            return Err(PqVeilError::InvalidLayout(format!(
                "BoundaryMask bits len mismatch: expected {expected_bytes}, got {}",
                self.bits.len()
            )));
        }
        Ok(())
    }
}

/// Authorization classification of a single leaf block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafAuthKind {
    /// No pixel in this leaf may be modified.
    Immutable,
    /// All pixels in this leaf may be modified.
    FullEditable,
    /// Boundary leaf containing both editable and protected pixels.
    PartialEditable(BoundaryMask),
}

impl LeafAuthKind {
    pub fn is_editable_leaf(&self) -> bool {
        !matches!(self, LeafAuthKind::Immutable)
    }

    pub fn is_pixel_editable(&self, lx: u32, ly: u32) -> bool {
        match self {
            LeafAuthKind::Immutable => false,
            LeafAuthKind::FullEditable => true,
            LeafAuthKind::PartialEditable(mask) => mask.get(lx, ly),
        }
    }

    pub fn mask_hash(&self, block_size: u32) -> Digest {
        match self {
            LeafAuthKind::Immutable => BoundaryMask::empty(block_size).digest(),
            LeafAuthKind::FullEditable => BoundaryMask::full(block_size).digest(),
            LeafAuthKind::PartialEditable(m) => m.digest(),
        }
    }
}

/// Full-image pixel-level region specification mapped onto a quadtree layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionMask {
    pub layout: ImageLayout,
    /// One entry per leaf in Morton index order `0..num_leaves`.
    pub leaves: Vec<LeafAuthKind>,
}

impl RegionMask {
    /// Validate that `leaves` matches `layout.num_leaves()` and every `PartialEditable` mask is well-formed.
    pub fn validate(&self) -> Result<()> {
        let expected_leaves = self.layout.num_leaves();
        if self.leaves.len() != expected_leaves {
            return Err(PqVeilError::InvalidLayout(format!(
                "RegionMask leaf count mismatch: expected {expected_leaves}, got {}",
                self.leaves.len()
            )));
        }
        for leaf in &self.leaves {
            if let LeafAuthKind::PartialEditable(mask) = leaf {
                mask.validate(self.layout.block_size)?;
            }
        }
        Ok(())
    }

    /// Build a `RegionMask` from a pixel predicate `f(x, y) -> bool` over the original image.
    /// Pixels outside `(orig_width, orig_height)` are always marked non-editable.
    pub fn from_predicate<F>(layout: ImageLayout, mut pred: F) -> Self
    where
        F: FnMut(u32, u32) -> bool,
    {
        let num_leaves = layout.num_leaves();
        let mut leaves = Vec::with_capacity(num_leaves);
        for leaf_idx in 0..num_leaves {
            let path = QuadPath::from_leaf_index(leaf_idx, layout.depth).unwrap();
            let (bx, by) = path.to_leaf_coords();
            let base_x = bx * layout.block_size;
            let base_y = by * layout.block_size;
            let mut mask = BoundaryMask::empty(layout.block_size);
            for ly in 0..layout.block_size {
                for lx in 0..layout.block_size {
                    let gx = base_x + lx;
                    let gy = base_y + ly;
                    if gx < layout.orig_width && gy < layout.orig_height && pred(gx, gy) {
                        mask.set(lx, ly, true);
                    }
                }
            }
            let kind = if mask.is_all_false() {
                LeafAuthKind::Immutable
            } else if mask.is_all_true() {
                LeafAuthKind::FullEditable
            } else {
                LeafAuthKind::PartialEditable(mask)
            };
            leaves.push(kind);
        }
        Self { layout, leaves }
    }

    /// Build a `RegionMask` covering the inclusive-exclusive rectangle `[x0, x1) x [y0, y1)`.
    pub fn from_rect(layout: ImageLayout, x0: u32, y0: u32, x1: u32, y1: u32) -> Self {
        Self::from_predicate(layout, |x, y| x >= x0 && x < x1 && y >= y0 && y < y1)
    }

    pub fn is_pixel_editable(&self, x: u32, y: u32) -> bool {
        if x >= self.layout.orig_width || y >= self.layout.orig_height {
            return false;
        }
        let bx = x / self.layout.block_size;
        let by = y / self.layout.block_size;
        let lx = x % self.layout.block_size;
        let ly = y % self.layout.block_size;
        let path = QuadPath::from_leaf_coords(bx, by, self.layout.depth).unwrap();
        self.leaves[path.to_leaf_index()].is_pixel_editable(lx, ly)
    }

    /// Return all editable leaf indices (`FullEditable` or `PartialEditable`).
    pub fn editable_leaf_indices(&self) -> Vec<usize> {
        self.leaves
            .iter()
            .enumerate()
            .filter_map(|(i, k)| if k.is_editable_leaf() { Some(i) } else { None })
            .collect()
    }

    /// Compress maximal full-editable subtrees into their root `QuadPath`s,
    /// returning `(full_editable_subtrees, partial_boundary_leaves)`.
    pub fn compact_representation(&self) -> (Vec<QuadPath>, Vec<(QuadPath, BoundaryMask)>) {
        let mut full_subtrees = Vec::new();
        let mut partial_leaves = Vec::new();
        self.collect_compact(QuadPath::root(), 0, &mut full_subtrees, &mut partial_leaves);
        (full_subtrees, partial_leaves)
    }

    /// Returns true if the entire subtree rooted at `path` is `FullEditable`.
    fn collect_compact(
        &self,
        path: QuadPath,
        level: u32,
        full_subtrees: &mut Vec<QuadPath>,
        partial_leaves: &mut Vec<(QuadPath, BoundaryMask)>,
    ) -> bool {
        if level == self.layout.depth {
            let idx = path.to_leaf_index();
            return match &self.leaves[idx] {
                LeafAuthKind::FullEditable => true,
                LeafAuthKind::PartialEditable(mask) => {
                    partial_leaves.push((path, mask.clone()));
                    false
                }
                LeafAuthKind::Immutable => false,
            };
        }

        let mut child_full = [false; 4];
        let mut child_paths = Vec::with_capacity(4);
        for q in 0..4u8 {
            let cp = path.child(q).unwrap();
            child_full[q as usize] =
                self.collect_compact(cp.clone(), level + 1, full_subtrees, partial_leaves);
            child_paths.push(cp);
        }

        if child_full.iter().all(|&f| f) {
            if level == 0 {
                full_subtrees.push(path);
            }
            true
        } else {
            for q in 0..4 {
                if child_full[q] {
                    full_subtrees.push(child_paths[q].clone());
                }
            }
            false
        }
    }
}
