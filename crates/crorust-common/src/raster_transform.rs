use anyhow::{Context, Result};
use image::imageops::FilterType;
use image::ImageReader;
use image::{DynamicImage, ImageFormat, RgbaImage};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Crate-owned resampling filter enum preventing `image` crate version leaks in `pub` APIs.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResizeFilter {
    /// Nearest neighbor.
    Nearest,
    /// Linear (triangle) interpolation.
    Triangle,
    /// Cubic (Catmull-Rom) interpolation.
    CatmullRom,
    /// Gaussian filter.
    Gaussian,
    /// Lanczos with window 3 (default high-quality icon downsampling).
    Lanczos3,
}

impl ResizeFilter {
    pub(crate) fn to_image_filter(self) -> FilterType {
        match self {
            Self::Nearest => FilterType::Nearest,
            Self::Triangle => FilterType::Triangle,
            Self::CatmullRom => FilterType::CatmullRom,
            Self::Gaussian => FilterType::Gaussian,
            Self::Lanczos3 => FilterType::Lanczos3,
        }
    }
}

/// Maximum allowed source image width or height before refusing to decode pixels (`[F-08]`).
pub const MAX_RASTER_SOURCE_DIM: u32 = 8192;

/// Decodes an image from `bytes` after probing its header dimensions first, failing closed
/// if width or height is zero or exceeds `(max_width, max_height)` before allocating pixel buffers.
pub fn decode_image_bounded(bytes: &[u8], max_width: u32, max_height: u32) -> Result<DynamicImage> {
    let reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .context("Failed detecting image format from bytes")?;
    let (w, h) = reader
        .into_dimensions()
        .context("Unable to probe image dimensions")?;
    anyhow::ensure!(
        w > 0 && h > 0,
        "Image must have non-zero dimensions (received {w}x{h})"
    );
    anyhow::ensure!(
        w <= max_width && h <= max_height,
        "Image dimensions {w}x{h} exceed maximum allowed {max_width}x{max_height}"
    );
    ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .context("Failed detecting image format from bytes")?
        .decode()
        .context("Failed decoding bounded image bitmap")
}

pub struct RasterResizer {
    source_path: PathBuf,
    raw_bytes: Vec<u8>,
    source_hash: String,
    decoded_cache: OnceLock<DynamicImage>,
    optimized: bool,
    cache_dir: Option<PathBuf>,
}

impl RasterResizer {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let (w, h) = ImageReader::open(path)
            .with_context(|| {
                format!(
                    "RasterResizer failed opening source asset `{}`",
                    path.display()
                )
            })?
            .with_guessed_format()
            .with_context(|| {
                format!(
                    "RasterResizer failed detecting format of `{}`",
                    path.display()
                )
            })?
            .into_dimensions()
            .with_context(|| {
                format!(
                    "RasterResizer unable to probe dimensions of `{}`",
                    path.display()
                )
            })?;
        anyhow::ensure!(
            w > 0 && h > 0 && w <= MAX_RASTER_SOURCE_DIM && h <= MAX_RASTER_SOURCE_DIM,
            "Application icon dimensions {w}x{h} must be between 1x1 and {MAX_RASTER_SOURCE_DIM}x{MAX_RASTER_SOURCE_DIM}"
        );
        anyhow::ensure!(w == h, "Application icon must be square (received {w}x{h})");
        if w < 512 {
            tracing::warn!(
                path = %path.display(),
                width = w,
                height = h,
                "Application icon is smaller than recommended 512x512 pixels ({w}x{h}); \
                 larger icon variants will be upscaled and may appear blurry"
            );
        }

        const MAX_ICON_SOURCE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

        let file = std::fs::File::open(path).with_context(|| {
            format!(
                "RasterResizer failed opening source asset `{}`",
                path.display()
            )
        })?;
        let meta = file.metadata().with_context(|| {
            format!(
                "RasterResizer failed inspecting source asset `{}`",
                path.display()
            )
        })?;
        anyhow::ensure!(
            meta.len() <= MAX_ICON_SOURCE_BYTES,
            "Image `{}` ({} bytes) exceeds maximum allowed size ({} bytes)",
            path.display(),
            meta.len(),
            MAX_ICON_SOURCE_BYTES
        );
        let mut raw_bytes = Vec::with_capacity(meta.len().min(MAX_ICON_SOURCE_BYTES) as usize);
        std::io::Read::read_to_end(
            &mut std::io::Read::take(file, MAX_ICON_SOURCE_BYTES + 1),
            &mut raw_bytes,
        )
        .with_context(|| {
            format!(
                "RasterResizer failed reading source asset `{}`",
                path.display()
            )
        })?;
        anyhow::ensure!(
            (raw_bytes.len() as u64) <= MAX_ICON_SOURCE_BYTES,
            "Image `{}` grew past {} bytes while reading",
            path.display(),
            MAX_ICON_SOURCE_BYTES
        );
        let source_hash = hex::encode(Sha256::digest(&raw_bytes));

        Ok(Self {
            source_path: path.to_path_buf(),
            raw_bytes,
            source_hash,
            decoded_cache: OnceLock::new(),
            optimized: false,
            cache_dir: None,
        })
    }

    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
    }

    pub fn set_cache_dir(&mut self, dir: Option<PathBuf>) {
        self.cache_dir = dir;
    }

    pub fn source_hash(&self) -> &str {
        &self.source_hash
    }

    fn compact_pixel_depth(img: &mut DynamicImage) {
        let rgba = img.to_rgba8();
        let mut uniform_gray = true;
        let mut full_opacity = true;

        for &[r, g, b, a] in rgba.as_chunks::<4>().0 {
            if r != g || g != b {
                uniform_gray = false;
            }
            if a != 255 {
                full_opacity = false;
            }
            if !uniform_gray && !full_opacity {
                return;
            }
        }

        *img = match (uniform_gray, full_opacity) {
            (true, true) => DynamicImage::ImageLuma8(img.to_luma8()),
            (true, false) => DynamicImage::ImageLumaA8(img.to_luma_alpha8()),
            (false, true) => DynamicImage::ImageRgb8(img.to_rgb8()),
            (false, false) => return,
        };
    }

    fn with_decoded_image<F, R>(&self, action: F) -> Result<R>
    where
        F: FnOnce(&DynamicImage) -> Result<R>,
    {
        if let Some(decoded) = self.decoded_cache.get() {
            return action(decoded);
        }

        let mut decoded = decode_image_bounded(
            &self.raw_bytes,
            MAX_RASTER_SOURCE_DIM,
            MAX_RASTER_SOURCE_DIM,
        )
        .with_context(|| {
            format!(
                "RasterResizer failed decoding bitmap at `{}`",
                self.source_path.display()
            )
        })?;

        if self.optimized {
            Self::compact_pixel_depth(&mut decoded);
        }

        let _ = self.decoded_cache.set(decoded);
        action(
            self.decoded_cache
                .get()
                .expect("decoded image must be cached"),
        )
    }

    pub fn optimize(&mut self) {
        if !self.optimized {
            self.optimized = true;
            if let Some(img) = self.decoded_cache.get_mut() {
                Self::compact_pixel_depth(img);
            }
        }
    }

    fn resolve_cache_artifact_path(&self, spec: TransformConstraint) -> Option<PathBuf> {
        let base = self.cache_dir.as_ref()?;
        let filter_name = match spec.filter {
            ResizeFilter::Nearest => "nearest",
            ResizeFilter::Triangle => "triangle",
            ResizeFilter::CatmullRom => "catmullrom",
            ResizeFilter::Gaussian => "gaussian",
            ResizeFilter::Lanczos3 => "lanczos3",
        };
        let mode_suffix = if self.optimized { "opt" } else { "raw" };
        let artifact_name = format!(
            "w{}_h{}_s{}_{}_{}.png",
            spec.target_width, spec.target_height, spec.scaled_size, filter_name, mode_suffix
        );
        Some(base.join(&self.source_hash).join(artifact_name))
    }

    pub fn write<W: Write + Seek>(&self, writer: &mut W, spec: TransformConstraint) -> Result<()> {
        if let Some(cached_target) = self.resolve_cache_artifact_path(spec) {
            if cached_target.is_file() {
                if let Ok(bytes) = std::fs::read(&cached_target) {
                    writer.write_all(&bytes)?;
                    return Ok(());
                }
            }

            let mut encoded = Vec::new();
            {
                let mut sink = Cursor::new(&mut encoded);
                self.render_uncached(&mut sink, spec)?;
            }

            if let Some(parent) = cached_target.parent() {
                let _ = std::fs::create_dir_all(parent);
                let tmp_file = crate::fs::unique_temp_path(parent, ".resample");
                let mut guard = crate::temp::TempPathGuard::new(tmp_file.clone());
                if std::fs::write(&tmp_file, &encoded).is_ok()
                    && crate::fs::atomic_replace_file(&tmp_file, &cached_target).is_ok()
                {
                    guard.disarm();
                }
            }

            writer.write_all(&encoded)?;
            return Ok(());
        }

        self.render_uncached(writer, spec)
    }

    fn render_uncached<W: Write + Seek>(
        &self,
        writer: &mut W,
        spec: TransformConstraint,
    ) -> Result<()> {
        anyhow::ensure!(
            spec.target_width > 0 && spec.target_height > 0 && spec.scaled_size > 0,
            "RasterResizer target dimensions and scaled_size must all be non-zero (received {}x{}, scaled={})",
            spec.target_width,
            spec.target_height,
            spec.scaled_size
        );
        self.with_decoded_image(|source| {
            let resampled = source.resize(
                spec.scaled_size,
                spec.scaled_size,
                spec.filter.to_image_filter(),
            );
            if spec.scaled_size == spec.target_width && spec.scaled_size == spec.target_height {
                resampled.write_to(writer, ImageFormat::Png)?;
            } else {
                let offset_x = (spec.target_width.saturating_sub(spec.scaled_size)) / 2;
                let offset_y = (spec.target_height.saturating_sub(spec.scaled_size)) / 2;
                let mut surface = RgbaImage::new(spec.target_width, spec.target_height);
                image::imageops::overlay(
                    &mut surface,
                    &resampled,
                    offset_x as i64,
                    offset_y as i64,
                );
                let mut surface_img = DynamicImage::ImageRgba8(surface);
                if self.optimized {
                    Self::compact_pixel_depth(&mut surface_img);
                }
                surface_img.write_to(writer, ImageFormat::Png)?;
            }
            Ok(())
        })
    }

    pub fn try_to_vec(&self, spec: TransformConstraint) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        let mut cursor = Cursor::new(&mut output);
        self.write(&mut cursor, spec)?;
        Ok(output)
    }

    /// Renders multiple icon constraints in parallel across Rayon worker threads.
    pub fn render_batch_parallel(
        &self,
        constraints: &[TransformConstraint],
    ) -> Result<Vec<(TransformConstraint, Vec<u8>)>> {
        // Warm decoded image once on the calling thread so Rayon workers never race on PNG decode.
        self.with_decoded_image(|_| Ok(()))?;
        constraints
            .par_iter()
            .map(|&spec| {
                let bytes = self.try_to_vec(spec)?;
                Ok((spec, bytes))
            })
            .collect()
    }
}

/// Encodes a transparent `width x height` RGBA PNG into memory.
pub fn synthesize_transparent_png(width: u32, height: u32) -> Result<Vec<u8>> {
    anyhow::ensure!(
        width > 0 && height > 0,
        "synthesize_transparent_png dimensions must be non-zero (received {width}x{height})"
    );
    let img = RgbaImage::new(width, height);
    let mut out = Vec::new();
    let mut cursor = Cursor::new(&mut out);
    DynamicImage::ImageRgba8(img)
        .write_to(&mut cursor, ImageFormat::Png)
        .with_context(|| format!("Failed encoding {width}x{height} transparent PNG"))?;
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResampleConfigurationBuilder {
    base_width: u32,
    base_height: u32,
    scaling_ratio: f32,
    inset_fraction: f32,
    sampling_filter: ResizeFilter,
}

impl ResampleConfigurationBuilder {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            base_width: width,
            base_height: height,
            scaling_ratio: 1.0,
            inset_fraction: 0.0,
            sampling_filter: ResizeFilter::Lanczos3,
        }
    }

    pub fn scale(mut self, factor: f32) -> Self {
        self.scaling_ratio = factor;
        self
    }

    pub fn padding(mut self, fraction: f32) -> Self {
        self.inset_fraction = fraction;
        self
    }

    pub fn filter(mut self, filter: ResizeFilter) -> Self {
        self.sampling_filter = filter;
        self
    }

    pub fn build(self) -> TransformConstraint {
        let outer_w = (self.base_width as f32 * self.scaling_ratio).round() as u32;
        let outer_h = (self.base_height as f32 * self.scaling_ratio).round() as u32;
        let square_dim = outer_w.min(outer_h);
        let safe_inset =
            (square_dim as f32 * (1.0 - self.inset_fraction.clamp(0.0, 0.95))).round() as u32;

        TransformConstraint {
            target_width: outer_w,
            target_height: outer_h,
            scaled_size: safe_inset.max(1),
            filter: self.sampling_filter,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TransformConstraint {
    pub target_width: u32,
    pub target_height: u32,
    pub scaled_size: u32,
    pub filter: ResizeFilter,
}

impl TransformConstraint {
    pub fn new(size: u32) -> Self {
        Self {
            target_width: size,
            target_height: size,
            scaled_size: size,
            filter: ResizeFilter::Lanczos3,
        }
    }

    pub fn with_filter(mut self, filter: ResizeFilter) -> Self {
        self.filter = filter;
        self
    }

    pub fn filter(&self) -> ResizeFilter {
        self.filter
    }

    pub fn target_width(&self) -> u32 {
        self.target_width
    }

    pub fn target_height(&self) -> u32 {
        self.target_height
    }

    pub fn scaled_size(&self) -> u32 {
        self.scaled_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_raster_resizer_concurrent_parallel_batches_no_collision() {
        let dir = tempfile::tempdir().unwrap();
        let src_png = dir.path().join("icon.png");
        let cache_dir = dir.path().join("cache");
        let img = RgbaImage::from_pixel(512, 512, image::Rgba([0x22, 0x66, 0xCC, 0xFF]));
        img.save(&src_png).unwrap();

        let resizer = std::sync::Arc::new(
            RasterResizer::open(&src_png)
                .unwrap()
                .with_cache_dir(&cache_dir),
        );
        let specs = vec![
            TransformConstraint::new(48),
            TransformConstraint::new(72),
            TransformConstraint::new(96),
            TransformConstraint::new(144),
        ];

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let r = std::sync::Arc::clone(&resizer);
                let s = specs.clone();
                std::thread::spawn(move || r.render_batch_parallel(&s).unwrap())
            })
            .collect();

        for h in handles {
            let results = h.join().unwrap();
            assert_eq!(results.len(), 4);
            for (_, bytes) in results {
                assert!(bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]));
            }
        }
    }

    #[test]
    fn test_f08_decode_image_bounded_and_zero_dimension_guard() -> Result<()> {
        let img = RgbaImage::from_pixel(32, 32, image::Rgba([0x11, 0x22, 0x33, 0xFF]));
        let mut png_bytes = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)?;

        assert!(decode_image_bounded(&png_bytes, 32, 32).is_ok());
        let err = decode_image_bounded(&png_bytes, 16, 16)
            .expect_err("dimensions exceeding max must be rejected");
        assert!(err.to_string().contains("exceed maximum allowed"));

        let dir = tempfile::tempdir()?;
        let src = dir.path().join("icon.png");
        std::fs::write(&src, &png_bytes)?;
        let resizer = RasterResizer::open(&src)?;
        let zero_spec = TransformConstraint {
            target_width: 0,
            target_height: 32,
            scaled_size: 32,
            filter: ResizeFilter::Lanczos3,
        };
        assert!(resizer.try_to_vec(zero_spec).is_err());
        Ok(())
    }
}
