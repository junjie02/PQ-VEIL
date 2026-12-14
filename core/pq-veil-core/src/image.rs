use crate::error::{PqVeilError, Result};
use crate::layout::{ImageLayout, QuadPath};

/// Deterministic 8-bit RGB image buffer in row-major order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbImage {
    pub width: u32,
    pub height: u32,
    /// Length = `width * height * 3`.
    pub data: Vec<u8>,
}

impl RgbImage {
    pub fn new(width: u32, height: u32, data: Vec<u8>) -> Result<Self> {
        let expected = (width as usize) * (height as usize) * 3;
        if width == 0 || height == 0 || data.len() != expected {
            return Err(PqVeilError::InvalidDimensions(format!(
                "width={width}, height={height}, data.len()={}, expected={expected}",
                data.len()
            )));
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }

    pub fn from_fn<F>(width: u32, height: u32, mut f: F) -> Result<Self>
    where
        F: FnMut(u32, u32) -> [u8; 3],
    {
        if width == 0 || height == 0 {
            return Err(PqVeilError::InvalidDimensions(
                "width and height must be positive".into(),
            ));
        }
        let mut data = Vec::with_capacity((width as usize) * (height as usize) * 3);
        for y in 0..height {
            for x in 0..width {
                let px = f(x, y);
                data.extend_from_slice(&px);
            }
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }

    #[inline]
    pub fn get_pixel(&self, x: u32, y: u32) -> [u8; 3] {
        let off = ((y as usize) * (self.width as usize) + (x as usize)) * 3;
        [self.data[off], self.data[off + 1], self.data[off + 2]]
    }

    #[inline]
    pub fn set_pixel(&mut self, x: u32, y: u32, rgb: [u8; 3]) {
        let off = ((y as usize) * (self.width as usize) + (x as usize)) * 3;
        self.data[off] = rgb[0];
        self.data[off + 1] = rgb[1];
        self.data[off + 2] = rgb[2];
    }

    /// Normalize and zero-pad this image to match `layout`.
    pub fn pad_to_layout(&self, layout: &ImageLayout) -> Result<PaddedImage> {
        if self.width != layout.orig_width || self.height != layout.orig_height {
            return Err(PqVeilError::InvalidDimensions(format!(
                "image {}x{} does not match layout orig {}x{}",
                self.width, self.height, layout.orig_width, layout.orig_height
            )));
        }
        let size = layout.padded_size();
        let mut data = vec![0u8; (size as usize) * (size as usize) * 3];
        for y in 0..self.height {
            let src_start = (y as usize) * (self.width as usize) * 3;
            let src_end = src_start + (self.width as usize) * 3;
            let dst_start = (y as usize) * (size as usize) * 3;
            data[dst_start..dst_start + (self.width as usize) * 3]
                .copy_from_slice(&self.data[src_start..src_end]);
        }
        Ok(PaddedImage {
            layout: layout.clone(),
            data,
        })
    }
}

/// Square zero-padded image aligned to a fixed `ImageLayout`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddedImage {
    pub layout: ImageLayout,
    /// Length = `padded_size * padded_size * 3`.
    pub data: Vec<u8>,
}

impl PaddedImage {
    /// Extract the raw bytes of leaf `leaf_idx` (in Morton path order).
    pub fn extract_leaf(&self, leaf_idx: usize) -> Result<Vec<u8>> {
        let path = QuadPath::from_leaf_index(leaf_idx, self.layout.depth)?;
        let (bx, by) = path.to_leaf_coords();
        let b = self.layout.block_size as usize;
        let stride = (self.layout.padded_size() as usize) * 3;
        let base_x = (bx as usize) * b;
        let base_y = (by as usize) * b;
        let mut out = Vec::with_capacity(b * b * 3);
        for ly in 0..b {
            let row_start = (base_y + ly) * stride + base_x * 3;
            out.extend_from_slice(&self.data[row_start..row_start + b * 3]);
        }
        Ok(out)
    }

    /// Overwrite leaf `leaf_idx` with raw block bytes.
    pub fn write_leaf(&mut self, leaf_idx: usize, block_bytes: &[u8]) -> Result<()> {
        let expected = self.layout.leaf_byte_len();
        if block_bytes.len() != expected {
            return Err(PqVeilError::BlockSizeMismatch {
                expected,
                actual: block_bytes.len(),
            });
        }
        let path = QuadPath::from_leaf_index(leaf_idx, self.layout.depth)?;
        let (bx, by) = path.to_leaf_coords();
        let b = self.layout.block_size as usize;
        let stride = (self.layout.padded_size() as usize) * 3;
        let base_x = (bx as usize) * b;
        let base_y = (by as usize) * b;
        for ly in 0..b {
            let src_start = ly * b * 3;
            let dst_start = (base_y + ly) * stride + base_x * 3;
            self.data[dst_start..dst_start + b * 3]
                .copy_from_slice(&block_bytes[src_start..src_start + b * 3]);
        }
        Ok(())
    }

    /// Crop back to the original unpadded image dimensions.
    pub fn to_rgb_image(&self) -> RgbImage {
        let w = self.layout.orig_width as usize;
        let h = self.layout.orig_height as usize;
        let stride = (self.layout.padded_size() as usize) * 3;
        let mut data = Vec::with_capacity(w * h * 3);
        for y in 0..h {
            let start = y * stride;
            data.extend_from_slice(&self.data[start..start + w * 3]);
        }
        RgbImage {
            width: self.layout.orig_width,
            height: self.layout.orig_height,
            data,
        }
    }
}
