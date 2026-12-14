use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::error::{PqVeilError, Result};
use crate::image::RgbImage;
use crate::layout::{QuadPath, RegionMask};

/// Deterministic integer edit operations.
/// Exact integer semantics are frozen here so the reference executor and future ZK circuits match identically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EditOp {
    /// Replace editable pixels with a solid RGB color (neighborhood radius = 0).
    Redact { color: [u8; 3] },
    /// Deterministic integer box blur with window `(2r+1) x (2r+1)` using edge clamping
    /// and integer floor division `sum / count` (neighborhood radius = `radius`).
    BoxBlur { radius: u32 },
    /// Deterministic integer mosaic: partitions editable coordinates into `cell_size x cell_size`
    /// cells and replaces editable pixels with the integer floor average of original pixels in that cell.
    Mosaic { cell_size: u32 },
}

impl EditOp {
    /// Read-only halo/neighborhood radius required outside the write region.
    pub fn neighborhood_radius(&self) -> u32 {
        match self {
            EditOp::Redact { .. } => 0,
            EditOp::BoxBlur { radius } => *radius,
            EditOp::Mosaic { cell_size } => cell_size.saturating_sub(1),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            EditOp::Redact { .. } => Ok(()),
            EditOp::BoxBlur { radius } => {
                if *radius == 0 || *radius > 32 {
                    return Err(PqVeilError::InvalidOpParams(
                        "BoxBlur radius must be in 1..=32".into(),
                    ));
                }
                Ok(())
            }
            EditOp::Mosaic { cell_size } => {
                if *cell_size < 2 || *cell_size > 64 {
                    return Err(PqVeilError::InvalidOpParams(
                        "Mosaic cell_size must be in 2..=64".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Output of applying a deterministic reference edit operation.
#[derive(Debug, Clone)]
pub struct EditOutcome {
    pub edited_image: RgbImage,
    /// Write leaf indices `W` (`k = |W|`).
    pub write_leaves: Vec<usize>,
    /// Extra read-only neighborhood leaf indices `N` (`b = |N|`, disjoint from `W`).
    pub read_only_neighborhood_leaves: Vec<usize>,
}

/// Apply `op` strictly within `region` (pixels outside `region` are guaranteed untouched).
pub fn apply_edit(img: &RgbImage, region: &RegionMask, op: &EditOp) -> Result<EditOutcome> {
    op.validate()?;
    region.validate()?;
    if img.width != region.layout.orig_width || img.height != region.layout.orig_height {
        return Err(PqVeilError::InvalidDimensions(
            "image dimensions do not match region layout".into(),
        ));
    }

    let mut out = img.clone();
    let mut write_set = BTreeSet::new();
    let mut read_set = BTreeSet::new();
    let mut mosaic_cache: HashMap<(u32, u32), [u8; 3]> = HashMap::new();
    let b = region.layout.block_size;
    let depth = region.layout.depth;

    let leaf_of = |x: u32, y: u32| -> usize {
        QuadPath::from_leaf_coords(x / b, y / b, depth)
            .unwrap()
            .to_leaf_index()
    };

    for y in 0..img.height {
        for x in 0..img.width {
            if !region.is_pixel_editable(x, y) {
                continue;
            }
            write_set.insert(leaf_of(x, y));

            let new_px = match *op {
                EditOp::Redact { color } => color,
                EditOp::BoxBlur { radius } => {
                    let r = radius as i64;
                    let mut sum = [0u32; 3];
                    let mut count = 0u32;
                    for dy in -r..=r {
                        let ny = (y as i64 + dy).clamp(0, (img.height - 1) as i64) as u32;
                        for dx in -r..=r {
                            let nx = (x as i64 + dx).clamp(0, (img.width - 1) as i64) as u32;
                            read_set.insert(leaf_of(nx, ny));
                            let px = img.get_pixel(nx, ny);
                            sum[0] += px[0] as u32;
                            sum[1] += px[1] as u32;
                            sum[2] += px[2] as u32;
                            count += 1;
                        }
                    }
                    [
                        (sum[0] / count) as u8,
                        (sum[1] / count) as u8,
                        (sum[2] / count) as u8,
                    ]
                }
                EditOp::Mosaic { cell_size } => {
                    let cell_key = (x / cell_size, y / cell_size);
                    *mosaic_cache.entry(cell_key).or_insert_with(|| {
                        let cx0 = cell_key.0 * cell_size;
                        let cy0 = cell_key.1 * cell_size;
                        let cx1 = (cx0 + cell_size).min(img.width);
                        let cy1 = (cy0 + cell_size).min(img.height);
                        let mut sum = [0u32; 3];
                        let mut count = 0u32;
                        for cy in cy0..cy1 {
                            for cx in cx0..cx1 {
                                read_set.insert(leaf_of(cx, cy));
                                let px = img.get_pixel(cx, cy);
                                sum[0] += px[0] as u32;
                                sum[1] += px[1] as u32;
                                sum[2] += px[2] as u32;
                                count += 1;
                            }
                        }
                        [
                            (sum[0] / count) as u8,
                            (sum[1] / count) as u8,
                            (sum[2] / count) as u8,
                        ]
                    })
                }
            };
            out.set_pixel(x, y, new_px);
        }
    }

    let read_only_neighborhood_leaves: Vec<usize> =
        read_set.difference(&write_set).copied().collect();
    let write_leaves: Vec<usize> = write_set.into_iter().collect();

    Ok(EditOutcome {
        edited_image: out,
        write_leaves,
        read_only_neighborhood_leaves,
    })
}

/// Verify that `edited` differs from `original` ONLY on pixels allowed by `region`.
/// Used in Phase 1 checks and security counterexample tests.
pub fn verify_pixel_boundary(
    original: &RgbImage,
    edited: &RgbImage,
    region: &RegionMask,
) -> Result<()> {
    region.validate()?;
    if original.width != edited.width || original.height != edited.height {
        return Err(PqVeilError::InvalidDimensions(
            "original and edited image dimensions differ".into(),
        ));
    }
    let b = region.layout.block_size;
    let depth = region.layout.depth;
    for y in 0..original.height {
        for x in 0..original.width {
            if original.get_pixel(x, y) != edited.get_pixel(x, y) && !region.is_pixel_editable(x, y)
            {
                let leaf_idx = QuadPath::from_leaf_coords(x / b, y / b, depth)
                    .unwrap()
                    .to_leaf_index();
                if !region.leaves[leaf_idx].is_editable_leaf() {
                    return Err(PqVeilError::UnauthorizedLeafEdit { leaf_idx });
                }
                return Err(PqVeilError::UnauthorizedPixelWrite { leaf_idx, x, y });
            }
        }
    }
    Ok(())
}
