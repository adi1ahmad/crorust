use anyhow::{bail, ensure, Context, Result};
use std::io::Cursor;

const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const TRANSPARENT_COLOR: u32 = 0x0000_0000;
const NO_COLOR: u32 = 0x0000_0001;

const OPAQUE_BLACK: [u8; 4] = [0, 0, 0, 255];
const OPAQUE_RED: [u8; 4] = [255, 0, 0, 255];

/// Crunches an uncompiled Android `.9.png` nine-patch PNG into a compiled PNG with:
/// - 1-pixel outer guide border stripped (output dimensions `(W - 2) x (H - 2)`),
/// - big-endian `npTc` (`Res_png_9patch`) chunk injected before `IDAT`,
/// - optional little-endian `npLb` (optical bounds) chunk injected before `IDAT` when red markers exist.
///
/// Idempotent: if the input PNG already contains an `npTc` chunk, returns the bytes unchanged.
pub fn crunch_nine_patch_png(png_bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        png_bytes.len() >= 8 && png_bytes[..8] == PNG_SIGNATURE,
        "Invalid PNG signature in .9.png input"
    );

    if has_png_chunk(png_bytes, b"npTc") {
        return Ok(png_bytes.to_vec());
    }

    let decoded = crorust_common::decode_image_bounded(png_bytes, 4096, 4096)
        .context("Failed to decode .9.png image")?;
    let img = decoded.to_rgba8();
    let (w, h) = img.dimensions();
    ensure!(
        (3..=4096).contains(&w) && (3..=4096).contains(&h),
        ".9.png image must be at least 3x3 pixels (got {w}x{h})"
    );

    let content_w = (w - 2) as i32;
    let content_h = (h - 2) as i32;

    // 1. Top row (y = 0, x in 1..w-1): black stretch spans -> x_divs
    let x_divs = scan_black_runs(1..w - 1, |x| img.get_pixel(x, 0).0);
    // 2. Left column (x = 0, y in 1..h-1): black stretch spans -> y_divs
    let y_divs = scan_black_runs(1..h - 1, |y| img.get_pixel(0, y).0);

    ensure!(
        !x_divs.is_empty(),
        "Invalid .9.png: no horizontal stretch region marked on top 1px border"
    );
    ensure!(
        !y_divs.is_empty(),
        "Invalid .9.png: no vertical stretch region marked on left 1px border"
    );
    ensure!(
        x_divs.len() <= 255 && y_divs.len() <= 255,
        "Invalid .9.png: stretch division count ({}x{}) exceeds u8::MAX (255)",
        x_divs.len(),
        y_divs.len()
    );

    // 3. Bottom row (y = h-1, x in 1..w-1): black content padding & red optical bounds
    let bottom_black = scan_black_runs(1..w - 1, |x| img.get_pixel(x, h - 1).0);
    let (pad_left, pad_right) = if bottom_black.len() >= 2 {
        (bottom_black[0], content_w - *bottom_black.last().unwrap())
    } else {
        // AOSP aapt2 NinePatch.cpp default when bottom padding line is omitted:
        (x_divs[0], content_w - *x_divs.last().unwrap())
    };

    // 4. Right column (x = w-1, y in 1..h-1): black content padding & red optical bounds
    let right_black = scan_black_runs(1..h - 1, |y| img.get_pixel(w - 1, y).0);
    let (pad_top, pad_bottom) = if right_black.len() >= 2 {
        (right_black[0], content_h - *right_black.last().unwrap())
    } else {
        // AOSP aapt2 NinePatch.cpp default when right padding line is omitted:
        (y_divs[0], content_h - *y_divs.last().unwrap())
    };

    // Optical layout bounds (red pixels `#FFFF0000` at leading/trailing edges of bottom & right borders)
    let (opt_left, opt_right) = scan_optical_insets(1..w - 1, |x| img.get_pixel(x, h - 1).0);
    let (opt_top, opt_bottom) = scan_optical_insets(1..h - 1, |y| img.get_pixel(w - 1, y).0);
    let has_optical_bounds = opt_left > 0 || opt_top > 0 || opt_right > 0 || opt_bottom > 0;

    // 5. Compute region colors strictly over non-empty interior intervals
    let x_bounds = build_non_empty_bounds(&x_divs, content_w);
    let y_bounds = build_non_empty_bounds(&y_divs, content_h);
    let region_count = x_bounds.len().saturating_mul(y_bounds.len());
    ensure!(
        region_count <= 255,
        "Invalid .9.png: region color count ({region_count}) exceeds u8::MAX (255)"
    );
    let mut colors = Vec::with_capacity(region_count);
    for &(y0, y1) in &y_bounds {
        for &(x0, x1) in &x_bounds {
            colors.push(compute_region_color(&img, x0 + 1, y0 + 1, x1 + 1, y1 + 1));
        }
    }

    let nptc_data = serialize_nptc(
        &x_divs,
        &y_divs,
        [pad_left, pad_right, pad_top, pad_bottom],
        &colors,
    )?;
    let nplb_data = if has_optical_bounds {
        Some(serialize_nplb([opt_left, opt_top, opt_right, opt_bottom]))
    } else {
        None
    };

    // 6. Crop 1px border to (w - 2) x (h - 2) and re-encode PNG
    let cropped = image::imageops::crop_imm(&img, 1, 1, w - 2, h - 2).to_image();
    let mut encoded_png = Vec::new();
    image::DynamicImage::ImageRgba8(cropped)
        .write_to(&mut Cursor::new(&mut encoded_png), image::ImageFormat::Png)
        .context("Failed encoding cropped .9.png")?;

    // 7. Splice `npTc` (and optional `npLb`) immediately before the first `IDAT` chunk
    let mut extra_chunks: Vec<([u8; 4], &[u8])> = vec![(*b"npTc", &nptc_data)];
    if let Some(ref lb) = nplb_data {
        extra_chunks.push((*b"npLb", lb));
    }
    splice_png_chunks_before_idat(&encoded_png, &extra_chunks)
}

fn scan_black_runs<I, F>(range: I, pixel_at: F) -> Vec<i32>
where
    I: Iterator<Item = u32>,
    F: Fn(u32) -> [u8; 4],
{
    let mut divs = Vec::new();
    let mut in_black = false;
    let mut last_idx = 0i32;

    for (rel_idx, coord) in range.enumerate() {
        let idx = rel_idx as i32;
        last_idx = idx + 1;
        let is_black = pixel_at(coord) == OPAQUE_BLACK;
        if is_black && !in_black {
            divs.push(idx);
            in_black = true;
        } else if !is_black && in_black {
            divs.push(idx);
            in_black = false;
        }
    }
    if in_black {
        divs.push(last_idx);
    }
    divs
}

fn scan_optical_insets<I, F>(range: I, pixel_at: F) -> (i32, i32)
where
    I: Iterator<Item = u32>,
    F: Fn(u32) -> [u8; 4],
{
    let pixels: Vec<bool> = range.map(|c| pixel_at(c) == OPAQUE_RED).collect();
    let leading = pixels.iter().take_while(|&&r| r).count() as i32;
    let trailing = if leading as usize == pixels.len() {
        0
    } else {
        pixels.iter().rev().take_while(|&&r| r).count() as i32
    };
    (leading, trailing)
}

fn build_non_empty_bounds(divs: &[i32], total: i32) -> Vec<(u32, u32)> {
    let mut pts = Vec::with_capacity(divs.len() + 2);
    pts.push(0);
    pts.extend_from_slice(divs);
    pts.push(total);
    pts.windows(2)
        .filter(|w| w[1] > w[0]) // strictly exclude 0-width edge intervals
        .map(|w| (w[0] as u32, w[1] as u32))
        .collect()
}

fn compute_region_color(img: &image::RgbaImage, x0: u32, y0: u32, x1: u32, y1: u32) -> u32 {
    let first = img.get_pixel(x0, y0).0;
    let mut all_transparent = first[3] == 0;
    let mut all_equal = true;

    for y in y0..y1 {
        for x in x0..x1 {
            let px = img.get_pixel(x, y).0;
            if px[3] != 0 {
                all_transparent = false;
            }
            if px != first {
                all_equal = false;
                if !all_transparent {
                    return NO_COLOR;
                }
            }
        }
    }

    if all_transparent {
        TRANSPARENT_COLOR
    } else if all_equal {
        // AOSP ARGB (0xAARRGGBB), not RGBA
        let argb = (u32::from(first[3]) << 24)
            | (u32::from(first[0]) << 16)
            | (u32::from(first[1]) << 8)
            | u32::from(first[2]);
        if argb == NO_COLOR {
            // Avoid accidental collision with the NO_COLOR sentinel (0x00000001)
            TRANSPARENT_COLOR
        } else {
            argb
        }
    } else {
        NO_COLOR
    }
}

/// Serializes AOSP `Res_png_9patch` (`npTc`) strictly in BIG-ENDIAN byte order.
fn serialize_nptc(
    x_divs: &[i32],
    y_divs: &[i32],
    pad: [i32; 4], // [left, right, top, bottom]
    colors: &[u32],
) -> Result<Vec<u8>> {
    ensure!(
        x_divs.len() <= 255,
        "9-patch x_divs count ({}) exceeds u8::MAX",
        x_divs.len()
    );
    ensure!(
        y_divs.len() <= 255,
        "9-patch y_divs count ({}) exceeds u8::MAX",
        y_divs.len()
    );
    ensure!(
        colors.len() <= 255,
        "9-patch colors count ({}) exceeds u8::MAX",
        colors.len()
    );

    let mut out = Vec::with_capacity(32 + (x_divs.len() + y_divs.len() + colors.len()) * 4);
    out.push(0u8); // wasDeserialized = 0
    out.push(x_divs.len() as u8);
    out.push(y_divs.len() as u8);
    out.push(colors.len() as u8);
    out.extend_from_slice(&0u32.to_be_bytes()); // xDivsOffset (0 on disk)
    out.extend_from_slice(&0u32.to_be_bytes()); // yDivsOffset (0 on disk)
    for p in pad {
        out.extend_from_slice(&p.to_be_bytes()); // padLeft, padRight, padTop, padBottom
    }
    out.extend_from_slice(&0u32.to_be_bytes()); // colorsOffset (0 on disk)
    for &d in x_divs {
        out.extend_from_slice(&d.to_be_bytes());
    }
    for &d in y_divs {
        out.extend_from_slice(&d.to_be_bytes());
    }
    for &c in colors {
        out.extend_from_slice(&c.to_be_bytes());
    }
    Ok(out)
}

/// Serializes optional AOSP optical-bounds `npLb` chunk strictly in LITTLE-ENDIAN byte order.
/// Field order is `[left, top, right, bottom]` (distinct from `npTc`'s `[left, right, top, bottom]`).
fn serialize_nplb(opt: [i32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, v) in opt.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

fn has_png_chunk(png_bytes: &[u8], target: &[u8; 4]) -> bool {
    let mut pos = 8usize;
    while pos + 12 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[pos],
            png_bytes[pos + 1],
            png_bytes[pos + 2],
            png_bytes[pos + 3],
        ]) as usize;
        let chunk_type = &png_bytes[pos + 4..pos + 8];
        if chunk_type == target {
            return true;
        }
        let Some(next) = pos.checked_add(12).and_then(|p| p.checked_add(len)) else {
            break;
        };
        pos = next;
    }
    false
}

fn splice_png_chunks_before_idat(png_bytes: &[u8], chunks: &[([u8; 4], &[u8])]) -> Result<Vec<u8>> {
    let mut pos = 8usize;
    let mut idat_pos = None;
    while pos + 12 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[pos],
            png_bytes[pos + 1],
            png_bytes[pos + 2],
            png_bytes[pos + 3],
        ]) as usize;
        let chunk_type = &png_bytes[pos + 4..pos + 8];
        if chunk_type == b"IDAT" {
            idat_pos = Some(pos);
            break;
        }
        pos = pos
            .checked_add(12)
            .and_then(|p| p.checked_add(len))
            .context("Truncated PNG chunk stream")?;
    }
    let Some(insert_at) = idat_pos else {
        bail!("Encoded PNG missing IDAT chunk");
    };

    let extra_len: usize = chunks.iter().map(|(_, d)| 12 + d.len()).sum();
    let mut out = Vec::with_capacity(png_bytes.len() + extra_len);
    out.extend_from_slice(&png_bytes[..insert_at]);
    for &(ctype, data) in chunks {
        let len = u32::try_from(data.len()).context("PNG chunk payload exceeds u32::MAX")?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&ctype);
        out.extend_from_slice(data);
        let crc = png_crc32(&ctype, data);
        out.extend_from_slice(&crc.to_be_bytes());
    }
    out.extend_from_slice(&png_bytes[insert_at..]);
    Ok(out)
}

fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_chunk<'a>(png: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
        let mut pos = 8usize;
        while pos + 12 <= png.len() {
            let len =
                u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            if &png[pos + 4..pos + 8] == tag {
                return Some(&png[pos + 8..pos + 8 + len]);
            }
            pos += 12 + len;
        }
        None
    }

    #[test]
    fn test_nine_patch_cruncher_crops_border_and_is_idempotent() {
        let mut img = image::RgbaImage::from_pixel(10, 10, image::Rgba([0, 0, 0, 0]));
        for y in 1..9 {
            for x in 1..9 {
                img.put_pixel(x, y, image::Rgba([0, 0, 255, 255]));
            }
        }
        // Stretch region x in [3..6] (content 2..5), y in [2..7] (content 1..6)
        for x in 3..6 {
            img.put_pixel(x, 0, image::Rgba([0, 0, 0, 255]));
        }
        for y in 2..7 {
            img.put_pixel(0, y, image::Rgba([0, 0, 0, 255]));
        }
        let mut raw_png = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut raw_png), image::ImageFormat::Png)
            .unwrap();

        let crunched = crunch_nine_patch_png(&raw_png).unwrap();
        let decoded = image::load_from_memory(&crunched).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (8, 8));

        let nptc = find_chunk(&crunched, b"npTc").expect("npTc chunk must be present");
        assert_eq!(nptc[0], 0); // wasDeserialized
        assert_eq!(nptc[1], 2); // numXDivs
        assert_eq!(nptc[2], 2); // numYDivs
        assert_eq!(nptc[3], 9); // 3x3 non-empty regions
                                // Default padding when bottom/right omitted: padLeft=2, padRight=3, padTop=1, padBottom=2 (big-endian)
        assert_eq!(i32::from_be_bytes(nptc[12..16].try_into().unwrap()), 2);
        assert_eq!(i32::from_be_bytes(nptc[16..20].try_into().unwrap()), 3);
        assert_eq!(i32::from_be_bytes(nptc[20..24].try_into().unwrap()), 1);
        assert_eq!(i32::from_be_bytes(nptc[24..28].try_into().unwrap()), 2);
        // x_divs = [2, 5], y_divs = [1, 6]
        assert_eq!(i32::from_be_bytes(nptc[32..36].try_into().unwrap()), 2);
        assert_eq!(i32::from_be_bytes(nptc[36..40].try_into().unwrap()), 5);
        assert_eq!(i32::from_be_bytes(nptc[40..44].try_into().unwrap()), 1);
        assert_eq!(i32::from_be_bytes(nptc[44..48].try_into().unwrap()), 6);
        // First region color is solid blue ARGB = 0xFF0000FF
        assert_eq!(
            u32::from_be_bytes(nptc[48..52].try_into().unwrap()),
            0xFF00_00FF
        );

        // Idempotent second pass
        assert_eq!(crunch_nine_patch_png(&crunched).unwrap(), crunched);
    }

    #[test]
    fn test_nine_patch_optical_bounds_little_endian_and_zero_width_edge_exclusion() {
        let mut img = image::RgbaImage::from_pixel(8, 8, image::Rgba([0, 0, 0, 0]));
        for y in 1..7 {
            for x in 1..7 {
                img.put_pixel(x, y, image::Rgba([10, 20, 30, 255]));
            }
        }
        // Stretch starts at content x=0 (border x=1) -> 0-width left edge excluded!
        for x in 1..4 {
            img.put_pixel(x, 0, image::Rgba([0, 0, 0, 255]));
        }
        for y in 1..7 {
            img.put_pixel(0, y, image::Rgba([0, 0, 0, 255]));
        }
        // Optical bounds: 1px red on bottom-left, 2px red on bottom-right, 1px red on right-top
        img.put_pixel(1, 7, image::Rgba([255, 0, 0, 255]));
        img.put_pixel(5, 7, image::Rgba([255, 0, 0, 255]));
        img.put_pixel(6, 7, image::Rgba([255, 0, 0, 255]));
        img.put_pixel(7, 1, image::Rgba([255, 0, 0, 255]));

        let mut raw_png = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut raw_png), image::ImageFormat::Png)
            .unwrap();

        let crunched = crunch_nine_patch_png(&raw_png).unwrap();
        let nptc = find_chunk(&crunched, b"npTc").unwrap();
        // x_divs = [0, 3] -> 2 non-empty x regions ([0,3), [3,6)); y_divs = [0, 6] -> 1 non-empty y region ([0,6))
        assert_eq!(
            nptc[3], 2,
            "0-width edge intervals must be excluded from numColors"
        );

        let nplb = find_chunk(&crunched, b"npLb").expect("npLb chunk must be present");
        assert_eq!(nplb.len(), 16);
        // Little-endian [left=1, top=1, right=2, bottom=0]
        assert_eq!(i32::from_le_bytes(nplb[0..4].try_into().unwrap()), 1);
        assert_eq!(i32::from_le_bytes(nplb[4..8].try_into().unwrap()), 1);
        assert_eq!(i32::from_le_bytes(nplb[8..12].try_into().unwrap()), 2);
        assert_eq!(i32::from_le_bytes(nplb[12..16].try_into().unwrap()), 0);
    }

    #[test]
    fn test_nine_patch_rejects_oversized_png_header_before_decoding() {
        // Minimal PNG signature + IHDR claiming 5000x5000 RGBA with no pixel data.
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&5000u32.to_be_bytes());
        ihdr.extend_from_slice(&5000u32.to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(6); // RGBA
        ihdr.push(0); // compression
        ihdr.push(0); // filter
        ihdr.push(0); // interlace

        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIGNATURE);
        png.extend_from_slice(&(ihdr.len() as u32).to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&ihdr);
        png.extend_from_slice(&png_crc32(b"IHDR", &ihdr).to_be_bytes());
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IDAT");
        png.extend_from_slice(&png_crc32(b"IDAT", &[]).to_be_bytes());
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&png_crc32(b"IEND", &[]).to_be_bytes());

        let err = crunch_nine_patch_png(&png)
            .expect_err("5000x5000 PNG must fail header dimension guard before decoding");
        assert!(
            format!("{err:#}").contains("exceed maximum allowed"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn test_crunch_nine_patch_rejects_2x2_png() -> Result<()> {
        let mut png = Vec::new();
        image::DynamicImage::ImageRgba8(image::RgbaImage::new(2, 2))
            .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)?;
        let err =
            crunch_nine_patch_png(&png).expect_err("2x2 PNG must be rejected as smaller than 3x3");
        assert!(
            err.to_string().contains("at least 3x3 pixels"),
            "unexpected error: {err}"
        );
        Ok(())
    }
}
