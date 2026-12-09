//! Client thumbnails (`core/preview`) of JPEG, PNG, WebP and GIF images, computed on request and never stored
//! (§0.3, §0.4, §0.5).
//!
//! `jpeg-decoder` (image-rs, `forbid(unsafe_code)` with `platform_independent`) decodes **directly at 1/2, 1/4 or
//! 1/8 of the size** (scaled IDCT): a 12 Mpx photo never occupies 36 MB. Its own size limit is only checked after
//! decoding, so the dimensions are checked here **before**: a progressive JPEG keeps all its coefficients
//! (≈ 3 bytes per pixel), hence a lower cap. `png`, `image-webp` and `gif` (all image-rs, `forbid(unsafe_code)`) are
//! bounded by `MAX_DECODED_BYTES` before allocating; alpha channels are composited onto white. `jpeg-encoder`
//! (`forbid(unsafe_code)` without `simd`) writes the result.

use jpeg_decoder::{CodingProcess, Decoder, PixelFormat};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::num::NonZeroU64;

/// Largest side served; a bigger request gets this size (like Nextcloud's own preview cap).
pub const MAX_SIDE: u16 = 1280;
/// Bytes read from the file at most (the decoder streams; this bounds the CPU spent on one file).
const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Full image size decoded at most: sequential (memory = the reduced output only) and progressive (≈ 3 bytes/pixel).
const MAX_PIXELS: u64 = 100_000_000;
const MAX_PIXELS_PROGRESSIVE: u64 = 12_000_000;
/// Largest decoded pixel buffer kept in memory (blocks high-aspect-ratio and decompression-bomb OOM).
const MAX_DECODED_BYTES: usize = 32 * 1024 * 1024;
const QUALITY: u8 = 80;

/// Image formats that `core/preview` can turn into a JPEG thumbnail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Jpeg,
    Png,
    Webp,
    Gif,
}

impl Format {
    /// Format deduced from a file name (or a URL path ending with it).
    pub fn from_name(name: &str) -> Option<Self> {
        let ext = name.rsplit_once('.')?.1;
        if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
            Some(Self::Jpeg)
        } else if ext.eq_ignore_ascii_case("png") {
            Some(Self::Png)
        } else if ext.eq_ignore_ascii_case("webp") {
            Some(Self::Webp)
        } else if ext.eq_ignore_ascii_case("gif") {
            Some(Self::Gif)
        } else {
            None
        }
    }
}

/// Decoded 8-bit pixels (`channels` is 1 = Luma8 or 3 = Rgb8) with dimensions and EXIF orientation (1–8).
type Decoded = (Vec<u8>, usize, usize, usize, u16);

/// A JPEG thumbnail whose short side is `side` (never enlarged), upright according to the image's EXIF orientation.
/// `None`: wrong format, too big, unsupported (lossless JPEG, CMYK, 16-bit JPEG) or corrupt.
pub fn make(file: impl Read + Seek, fmt: Format, side: u16) -> Option<Vec<u8>> {
    let side = side.clamp(1, MAX_SIDE);
    let (px, w, h, channels, o) = match fmt {
        Format::Jpeg => decode_jpeg(file, side)?,
        Format::Png => decode_png(file)?,
        Format::Webp => decode_webp(file)?,
        Format::Gif => decode_gif(file)?,
    };
    let (px, w, h) = shrink(px, w, h, channels, usize::from(side))?;
    let (px, w, h) = orient(px, w, h, channels, o)?;
    let color = if channels == 1 {
        jpeg_encoder::ColorType::Luma
    } else {
        jpeg_encoder::ColorType::Rgb
    };
    let mut out = Vec::new();
    jpeg_encoder::Encoder::new(&mut out, QUALITY)
        .encode(&px, u16::try_from(w).ok()?, u16::try_from(h).ok()?, color)
        .ok()?;
    Some(out)
}

fn decode_jpeg(file: impl Read, side: u16) -> Option<Decoded> {
    let mut d = Decoder::new(BufReader::with_capacity(64 * 1024, file.take(MAX_BYTES)));
    d.read_info().ok()?;
    let info = d.info()?;
    let pixels = u64::from(info.width) * u64::from(info.height);
    let cap = match info.coding_process {
        CodingProcess::DctSequential => MAX_PIXELS,
        CodingProcess::DctProgressive => MAX_PIXELS_PROGRESSIVE,
        _ => return None,
    };
    let channels = match info.pixel_format {
        PixelFormat::L8 => 1,
        PixelFormat::RGB24 => 3,
        _ => return None,
    };
    if pixels > cap {
        return None;
    }
    // The decoder stops reducing as soon as one axis reaches the request: ask for the size whose short side is `side`.
    let short = u64::from(info.width.min(info.height)).max(1);
    let want = |len: u16| u16::try_from((u64::from(len) * u64::from(side)).div_ceil(short)).unwrap_or(u16::MAX);
    let (w, h) = d.scale(want(info.width), want(info.height)).ok()?;
    let (w, h) = (usize::from(w), usize::from(h));
    let decoded = w.checked_mul(h)?.checked_mul(channels)?;
    if decoded > MAX_DECODED_BYTES {
        return None;
    }
    d.set_max_decoding_buffer_size(decoded);
    let px = d.decode().ok()?;
    let o = d.exif_data().and_then(orientation).unwrap_or(1);
    Some((px, w, h, channels, o))
}

/// Composites channel `c` with alpha `a` onto white (255).
fn blend_white(c: u8, a: u8) -> u8 {
    let a = u16::from(a);
    ((u16::from(c) * a + 255 * (255 - a) + 127) / 255) as u8
}

fn flatten_rgba(rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgba.len() / 4 * 3);
    for &[r, g, b, a] in rgba.as_chunks::<4>().0 {
        out.extend_from_slice(&[blend_white(r, a), blend_white(g, a), blend_white(b, a)]);
    }
    out
}

fn flatten_la(la: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(la.len() / 2);
    for &[l, a] in la.as_chunks::<2>().0 {
        out.push(blend_white(l, a));
    }
    out
}

fn bounded_reader<R: Read + Seek>(mut file: R) -> Option<BufReader<R>> {
    let len = file.seek(SeekFrom::End(0)).ok()?;
    if len > MAX_BYTES {
        return None;
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    Some(BufReader::with_capacity(64 * 1024, file))
}

fn decode_png(file: impl Read + Seek) -> Option<Decoded> {
    let mut d = png::Decoder::new_with_limits(
        bounded_reader(file)?,
        png::Limits {
            bytes: MAX_DECODED_BYTES,
        },
    );
    d.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut r = d.read_info().ok()?;
    let (color, depth) = r.output_color_type();
    if depth != png::BitDepth::Eight {
        return None;
    }
    let len = r.output_buffer_size().filter(|&n| n > 0 && n <= MAX_DECODED_BYTES)?;
    let o = r.info().exif_metadata.as_deref().and_then(orientation).unwrap_or(1);
    let mut buf = vec![0u8; len];
    let out = r.next_frame(&mut buf).ok()?;
    let (w, h) = (usize::try_from(out.width).ok()?, usize::try_from(out.height).ok()?);
    if w == 0 || h == 0 {
        return None;
    }
    let n = out.buffer_size();
    let raw = buf.get(..n)?;
    match color {
        png::ColorType::Grayscale => {
            buf.truncate(n);
            Some((buf, w, h, 1, o))
        }
        png::ColorType::Rgb => {
            buf.truncate(n);
            Some((buf, w, h, 3, o))
        }
        png::ColorType::GrayscaleAlpha => Some((flatten_la(raw), w, h, 1, o)),
        png::ColorType::Rgba => Some((flatten_rgba(raw), w, h, 3, o)),
        _ => None,
    }
}

fn decode_webp(file: impl Read + Seek) -> Option<Decoded> {
    let mut d = image_webp::WebPDecoder::new(bounded_reader(file)?).ok()?;
    let (w, h) = d.dimensions();
    let (w, h) = (usize::try_from(w).ok()?, usize::try_from(h).ok()?);
    // VP8L lossless temporarily allocates w*h*4 internally even when !has_alpha(): bound that too.
    if w == 0 || h == 0 || w.checked_mul(h)?.checked_mul(4)? > MAX_DECODED_BYTES {
        return None;
    }
    let buf_len = d.output_buffer_size().filter(|&n| n > 0 && n <= MAX_DECODED_BYTES)?;
    let o = d
        .exif_metadata()
        .ok()
        .flatten()
        .as_deref()
        .and_then(orientation)
        .unwrap_or(1);
    let mut buf = vec![0u8; buf_len];
    d.read_image(&mut buf).ok()?;
    if d.has_alpha() {
        Some((flatten_rgba(&buf), w, h, 3, o))
    } else {
        Some((buf, w, h, 3, o))
    }
}

fn decode_gif(file: impl Read) -> Option<Decoded> {
    let mut opts = gif::DecodeOptions::new();
    opts.set_color_output(gif::ColorOutput::RGBA);
    opts.set_memory_limit(gif::MemoryLimit::Bytes(NonZeroU64::new(MAX_DECODED_BYTES as u64)?));
    opts.check_frame_consistency(true);
    let mut d = opts
        .read_info(BufReader::with_capacity(64 * 1024, file.take(MAX_BYTES)))
        .ok()?;
    let (sw, sh) = (usize::from(d.width()), usize::from(d.height()));
    if sw == 0 || sh == 0 || sw.checked_mul(sh)?.checked_mul(4)? > MAX_DECODED_BYTES {
        return None;
    }
    let frame = d.read_next_frame().ok()??;
    let (fl, ft, fw, fh) = (
        usize::from(frame.left),
        usize::from(frame.top),
        usize::from(frame.width),
        usize::from(frame.height),
    );
    if fl == 0 && ft == 0 && fw == sw && fh == sh {
        return Some((flatten_rgba(&frame.buffer), sw, sh, 3, 1));
    }
    if fl.checked_add(fw)? > sw || ft.checked_add(fh)? > sh {
        return None;
    }
    let mut rgb = vec![255u8; sw.checked_mul(sh)?.checked_mul(3)?];
    for y in 0..fh {
        let src_off = y.checked_mul(fw)?.checked_mul(4)?;
        let dst_off = (ft + y).checked_mul(sw)?.checked_add(fl)?.checked_mul(3)?;
        let src = frame.buffer.get(src_off..src_off.checked_add(fw.checked_mul(4)?)?)?;
        let dst = rgb.get_mut(dst_off..dst_off.checked_add(fw.checked_mul(3)?)?)?;
        for (&[r, g, b, a], out) in src.as_chunks::<4>().0.iter().zip(dst.as_chunks_mut::<3>().0) {
            *out = [blend_white(r, a), blend_white(g, a), blend_white(b, a)];
        }
    }
    Some((rgb, sw, sh, 3, 1))
}

/// Area average down to a short side of `side` (never enlarges).
fn shrink(mut px: Vec<u8>, w: usize, h: usize, c: usize, side: usize) -> Option<(Vec<u8>, usize, usize)> {
    let need = w.checked_mul(h)?.checked_mul(c)?;
    if px.len() < need {
        return None;
    }
    let short = w.min(h);
    if short <= side {
        px.truncate(need);
        return Some((px, w, h));
    }
    let (nw, nh) = ((w * side / short).max(1), (h * side / short).max(1));
    let span = |i: usize, n: usize, len: usize| (i * len / n, ((i + 1) * len / n).max(i * len / n + 1));
    let mut out = Vec::with_capacity(nw * nh * c);
    for y in 0..nh {
        let (y0, y1) = span(y, nh, h);
        for x in 0..nw {
            let (x0, x1) = span(x, nw, w);
            let n = ((y1 - y0) * (x1 - x0)) as u32;
            for k in 0..c {
                let mut sum = 0u32;
                for sy in y0..y1 {
                    for sx in x0..x1 {
                        sum += u32::from(*px.get((sy * w + sx) * c + k)?);
                    }
                }
                out.push((sum / n) as u8);
            }
        }
    }
    Some((out, nw, nh))
}

/// Applies the EXIF orientation (1–8): the pixels are turned upright, whatever the client does with EXIF.
fn orient(px: Vec<u8>, w: usize, h: usize, c: usize, o: u16) -> Option<(Vec<u8>, usize, usize)> {
    if !(2..=8).contains(&o) {
        return Some((px, w, h));
    }
    let (nw, nh) = if o >= 5 { (h, w) } else { (w, h) };
    let mut out = Vec::with_capacity(px.len());
    for y in 0..nh {
        for x in 0..nw {
            let (sx, sy) = match o {
                2 => (w - 1 - x, y),
                3 => (w - 1 - x, h - 1 - y),
                4 => (x, h - 1 - y),
                5 => (y, x),
                6 => (y, h - 1 - x),
                7 => (w - 1 - y, h - 1 - x),
                8 => (w - 1 - y, x),
                _ => (x, y),
            };
            let i = (sy * w + sx) * c;
            out.extend_from_slice(px.get(i..i + c)?);
        }
    }
    Some((out, nw, nh))
}

/// EXIF orientation (tag 0x0112 of IFD0) from the TIFF data; every offset is checked, `None` if absent or invalid.
pub fn orientation(t: &[u8]) -> Option<u16> {
    let le = match t.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let u16_at = |o: usize| -> Option<u16> {
        let s: [u8; 2] = t.get(o..o.checked_add(2)?)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(s)
        } else {
            u16::from_be_bytes(s)
        })
    };
    let s: [u8; 4] = t.get(4..8)?.try_into().ok()?;
    let ifd0 = usize::try_from(if le {
        u32::from_le_bytes(s)
    } else {
        u32::from_be_bytes(s)
    })
    .ok()?;
    (0..usize::from(u16_at(ifd0)?))
        .map(|k| ifd0.checked_add(2 + 12 * k))
        .find_map(|e| {
            let e = e?;
            (u16_at(e)? == 0x0112).then(|| u16_at(e + 8)).flatten()
        })
        .filter(|o| (1..=8).contains(o))
}

/// Fuzzing entry point (`fuzz/fuzz_targets/thumb.rs`): an arbitrary file never crashes any decoder nor our code
/// (orientation, alpha compositing, shrink, rotation), and a result is always a JPEG whose short side is at most the
/// one asked.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
#[allow(clippy::panic)]
pub fn fuzz(data: &[u8]) {
    let _ = orientation(data);
    for fmt in [Format::Jpeg, Format::Png, Format::Webp, Format::Gif] {
        if let Some(t) = make(std::io::Cursor::new(data), fmt, 64) {
            let mut d = Decoder::new(t.as_slice());
            let Some(i) = d.read_info().ok().and(d.info()) else {
                panic!("thumbnail not readable ({fmt:?})");
            };
            if i.width.min(i.height) > 64 {
                panic!("thumbnail too big ({fmt:?})");
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    /// TIFF data with the orientation in IFD0, in either byte order.
    fn tiff(le: bool, o: u16) -> Vec<u8> {
        let w16 = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let w32 = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let mut t = Vec::new();
        t.extend_from_slice(if le { b"II*\0" } else { b"MM\0*" });
        t.extend_from_slice(&w32(8));
        t.extend_from_slice(&w16(1));
        t.extend_from_slice(&w16(0x0112));
        t.extend_from_slice(&w16(3));
        t.extend_from_slice(&w32(1));
        t.extend_from_slice(&w16(o));
        t.extend_from_slice(&[0; 6]);
        t
    }

    /// A real JPEG of `w`×`h` (red on the left half, blue on the right), with an EXIF orientation if not 1.
    pub(crate) fn photo(w: u16, h: u16, o: u16) -> Vec<u8> {
        let mut px = Vec::new();
        for _ in 0..h {
            for x in 0..w {
                let v = if x < w / 2 { 255 } else { 0 };
                px.extend_from_slice(&[v, 0, 255 - v]);
            }
        }
        let mut out = Vec::new();
        let mut e = jpeg_encoder::Encoder::new(&mut out, 90);
        if o != 1 {
            e.add_app_segment(1, [b"Exif\0\0".as_slice(), &tiff(false, o)].concat())
                .unwrap();
        }
        e.encode(&px, w, h, jpeg_encoder::ColorType::Rgb).unwrap();
        out
    }

    /// A real PNG of `w`×`h`: transparent left half (black RGB, alpha 0 → composited white), opaque red right half.
    pub(crate) fn png_rgba(w: u32, h: u32) -> Vec<u8> {
        let mut px = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..h {
            for x in 0..w {
                if x < w / 2 {
                    px.extend_from_slice(&[0, 0, 0, 0]);
                } else {
                    px.extend_from_slice(&[255, 0, 0, 255]);
                }
            }
        }
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, w, h);
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        let mut wr = e.write_header().unwrap();
        wr.write_image_data(&px).unwrap();
        drop(wr);
        out
    }

    /// A real WebP of `w`×`h` (RGBA if `alpha`, RGB otherwise).
    pub(crate) fn webp_img(w: u32, h: u32, alpha: bool) -> Vec<u8> {
        let mut px = Vec::new();
        for _ in 0..h {
            for x in 0..w {
                if alpha {
                    if x < w / 2 {
                        px.extend_from_slice(&[0, 0, 0, 0]);
                    } else {
                        px.extend_from_slice(&[0, 0, 255, 255]);
                    }
                } else {
                    px.extend_from_slice(&[0, 200, 0]);
                }
            }
        }
        let mut out = Vec::new();
        let color = if alpha {
            image_webp::ColorType::Rgba8
        } else {
            image_webp::ColorType::Rgb8
        };
        image_webp::WebPEncoder::new(&mut out).encode(&px, w, h, color).unwrap();
        out
    }

    /// A real GIF of `sw`×`sh` with a single frame at (`left`, `top`) of size `fw`×`fh`.
    pub(crate) fn gif_img(sw: u16, sh: u16, left: u16, top: u16, fw: u16, fh: u16) -> Vec<u8> {
        let palette = [0, 0, 0, 255, 0, 0]; // 0 = transparent black, 1 = opaque red
        let mut out = Vec::new();
        let mut enc = gif::Encoder::new(&mut out, sw, sh, &palette).unwrap();
        let mut buf = vec![1; usize::from(fw) * usize::from(fh)];
        buf[0] = 0; // top-left pixel of frame is transparent → becomes white
        let frame = gif::Frame {
            left,
            top,
            width: fw,
            height: fh,
            transparent: Some(0),
            buffer: std::borrow::Cow::Owned(buf),
            ..Default::default()
        };
        enc.write_frame(&frame).unwrap();
        drop(enc);
        out
    }

    pub(crate) fn size(jpeg: &[u8]) -> (u16, u16, Vec<u8>) {
        let mut d = Decoder::new(jpeg);
        let px = d.decode().unwrap();
        let i = d.info().unwrap();
        (i.width, i.height, px)
    }

    #[test]
    fn format_from_name_cases() {
        for (n, f) in [
            ("a.jpg", Some(Format::Jpeg)),
            ("a.JPEG", Some(Format::Jpeg)),
            ("dir/shot.PnG", Some(Format::Png)),
            ("pic.webp", Some(Format::Webp)),
            ("anim.GIF", Some(Format::Gif)),
            ("clip.mp4", None),
            ("doc.pdf", None),
            ("noext", None),
        ] {
            assert_eq!(Format::from_name(n), f, "{n}");
        }
    }

    #[test]
    fn orientation_both_byte_orders() {
        for le in [true, false] {
            for o in 1..=8 {
                assert_eq!(orientation(&tiff(le, o)), Some(o));
            }
            assert_eq!(orientation(&tiff(le, 9)), None);
        }
        let t = tiff(true, 6);
        for n in 0..t.len() - 6 {
            assert!(orientation(&t[..n]).is_none(), "{n}");
        }
        assert!(orientation(b"II*\0\xff\xff\xff\xff").is_none());
        assert!(orientation(b"XXXX\0\0\0\0").is_none());
    }

    #[test]
    fn rotations() {
        // 3×2, one byte per pixel: 0 1 2 / 3 4 5.
        let px = [0u8, 1, 2, 3, 4, 5];
        let r = |o| orient(px.to_vec(), 3, 2, 1, o).unwrap();
        assert_eq!(r(1), (px.to_vec(), 3, 2));
        assert_eq!(r(3), (vec![5, 4, 3, 2, 1, 0], 3, 2));
        // 90° clockwise: the left column (0, 3) becomes the top row, bottom first.
        assert_eq!(r(6), (vec![3, 0, 4, 1, 5, 2], 2, 3));
        assert_eq!(r(8), (vec![2, 5, 1, 4, 0, 3], 2, 3));
        for o in [2, 4, 5, 7] {
            // Mirrors and transpositions: involutions.
            let (a, w, h) = r(o);
            assert_eq!(orient(a, w, h, 1, o).unwrap().0, px, "{o}");
        }
        assert!(orient(vec![0; 2], 2, 2, 1, 6).is_none());
    }

    #[test]
    fn shrink_averages() {
        let px = [0u8, 255, 100, 100];
        assert_eq!(shrink(px.to_vec(), 2, 2, 1, 1).unwrap(), (vec![113], 1, 1));
        assert_eq!(shrink(px.to_vec(), 2, 2, 1, 5).unwrap(), (px.to_vec(), 2, 2));
        assert!(shrink(px.to_vec(), 3, 3, 1, 1).is_none());
    }

    #[test]
    fn thumbnail_of_a_photo() {
        // 800×400 → short side 100: 200×100.
        let (w, h, _) = size(&make(Cursor::new(photo(800, 400, 1)), Format::Jpeg, 100).unwrap());
        assert_eq!((w, h), (200, 100));
        // Taken in portrait (orientation 6): served upright, 100×200, red at the top.
        let (w, h, px) = size(&make(Cursor::new(photo(800, 400, 6)), Format::Jpeg, 100).unwrap());
        assert_eq!((w, h), (100, 200));
        let (top, bottom) = (&px[..3], &px[px.len() - 3..]);
        assert!(
            top[0] > 200 && top[2] < 60 && bottom[0] < 60 && bottom[2] > 200,
            "{top:?} {bottom:?}"
        );
        // Small image: never enlarged; side asked above the cap: capped.
        assert_eq!(
            size(&make(Cursor::new(photo(40, 30, 1)), Format::Jpeg, 256).unwrap()).0,
            40
        );
        let (w, h, _) = size(&make(Cursor::new(photo(3000, 2000, 1)), Format::Jpeg, 4000).unwrap());
        assert_eq!(w.min(h), MAX_SIDE);
        // Grayscale (L8) and progressive JPEGs both decode cleanly.
        let mut gray = Vec::new();
        jpeg_encoder::Encoder::new(&mut gray, 90)
            .encode(&vec![128u8; 32 * 24], 32, 24, jpeg_encoder::ColorType::Luma)
            .unwrap();
        let (w, h, _) = size(&make(Cursor::new(gray), Format::Jpeg, 16).unwrap());
        assert_eq!((w, h), (21, 16));
        let mut prog = Vec::new();
        let mut enc = jpeg_encoder::Encoder::new(&mut prog, 90);
        enc.set_progressive(true);
        enc.encode(&vec![128u8; 32 * 24 * 3], 32, 24, jpeg_encoder::ColorType::Rgb)
            .unwrap();
        let (w, h, _) = size(&make(Cursor::new(prog), Format::Jpeg, 16).unwrap());
        assert_eq!((w, h), (21, 16));
    }

    #[test]
    fn thumbnail_of_png_webp_and_gif() {
        // Alpha compositing onto white (exact rounding).
        assert_eq!(blend_white(0, 0), 255);
        assert_eq!(blend_white(0, 255), 0);
        assert_eq!(blend_white(100, 128), 177);

        // PNG RGBA: transparent left half composites to white, right half stays red.
        let (w, h, px) = size(&make(Cursor::new(png_rgba(200, 100)), Format::Png, 50).unwrap());
        assert_eq!((w, h), (100, 50));
        let left = &px[..3];
        let right = &px[(100 - 1) * 3..100 * 3];
        assert!(left[0] > 230 && left[1] > 230 && left[2] > 230, "left={left:?}");
        assert!(right[0] > 200 && right[1] < 40 && right[2] < 40, "right={right:?}");

        // PNG Grayscale + GrayscaleAlpha (half transparent, half opaque black) + RGB.
        let mut ga = Vec::with_capacity(16 * 16 * 2);
        for _ in 0..16 {
            for x in 0..16 {
                ga.extend_from_slice(if x < 8 { &[0, 0] } else { &[0, 255] });
            }
        }
        for (color, data) in [
            (png::ColorType::Grayscale, vec![120u8; 16 * 16]),
            (png::ColorType::GrayscaleAlpha, ga),
            (png::ColorType::Rgb, [10u8, 20, 30].repeat(16 * 16)),
        ] {
            let mut out = Vec::new();
            let mut e = png::Encoder::new(&mut out, 16, 16);
            e.set_color(color);
            e.set_depth(png::BitDepth::Eight);
            e.write_header().unwrap().write_image_data(&data).unwrap();
            let (w, h, px) = size(&make(Cursor::new(out), Format::Png, 64).unwrap());
            assert_eq!((w, h), (16, 16), "{color:?}");
            if color == png::ColorType::GrayscaleAlpha {
                assert!(px[0] > 230 && px[15] < 30, "ga={:?} {:?}", px[0], px[15]);
            }
        }

        // WebP RGBA (transparent left → white, opaque blue right) and RGB.
        let (w, h, px) = size(&make(Cursor::new(webp_img(200, 100, true)), Format::Webp, 50).unwrap());
        assert_eq!((w, h), (100, 50));
        assert!(px[0] > 230 && px[1] > 230 && px[2] > 230, "webp left={:?}", &px[..3]);
        let right = &px[(100 - 1) * 3..100 * 3];
        assert!(right[2] > 200 && right[0] < 40, "webp right={right:?}");
        let (w, h, _) = size(&make(Cursor::new(webp_img(120, 80, false)), Format::Webp, 40).unwrap());
        assert_eq!((w, h), (60, 40));

        // GIF full-frame and sub-frame offset onto white canvas.
        let (w, h, _) = size(&make(Cursor::new(gif_img(120, 60, 0, 0, 120, 60)), Format::Gif, 30).unwrap());
        assert_eq!((w, h), (60, 30));
        let (w, h, px) = size(&make(Cursor::new(gif_img(80, 40, 20, 10, 40, 20)), Format::Gif, 40).unwrap());
        assert_eq!((w, h), (80, 40));
        // Outside sub-frame (0, 0) stays white; inside sub-frame center (40, 20) is red.
        assert!(px[0] > 230 && px[1] > 230 && px[2] > 230, "gif canvas={:?}", &px[..3]);
        let inside = &px[(20 * 80 + 40) * 3..(20 * 80 + 40) * 3 + 3];
        assert!(
            inside[0] > 200 && inside[1] < 40 && inside[2] < 40,
            "gif inside={inside:?}"
        );
    }

    #[test]
    fn refused_inputs() {
        let p = photo(64, 64, 1);
        for fmt in [Format::Jpeg, Format::Png, Format::Webp, Format::Gif] {
            assert!(make(Cursor::new(b""), fmt, 64).is_none(), "{fmt:?}");
        }
        assert!(make(Cursor::new(b"\x89PNG\r\n\x1a\n"), Format::Jpeg, 64).is_none());
        assert!(make(Cursor::new(&p), Format::Png, 64).is_none());
        assert!(make(Cursor::new(&p), Format::Webp, 64).is_none());
        assert!(make(Cursor::new(&p), Format::Gif, 64).is_none());

        // Truncations of every format: never a panic.
        for (fmt, raw) in [
            (Format::Jpeg, p.clone()),
            (Format::Png, png_rgba(32, 32)),
            (Format::Webp, webp_img(32, 32, true)),
            (Format::Gif, gif_img(32, 32, 0, 0, 32, 32)),
        ] {
            for n in (0..raw.len()).step_by(7) {
                let _ = make(Cursor::new(&raw[..n]), fmt, 32);
            }
        }

        // Announced JPEG size above the cap (dimensions in the SOF segment): refused before any decoding.
        let mut huge = p.clone();
        let sof = huge.windows(2).position(|w| w == [0xFF, 0xC0]).unwrap();
        huge[sof + 5..sof + 9].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(make(Cursor::new(huge), Format::Jpeg, 64).is_none());
        // High-aspect-ratio JPEG under MAX_PIXELS whose scaled RGB24 buffer exceeds 32 MiB (11200×1000×3 = 33.6 MB):
        // must be refused before decoding to prevent OOM.
        let wide = photo(11_200, 1_000, 1);
        assert!(
            make(Cursor::new(wide), Format::Jpeg, MAX_SIDE).is_none(),
            "decoded buffer > 32 MiB must be rejected"
        );
        // Oversized PNG header (10000×10000 RGBA = 400 MB > 32 MiB): refused before decoding.
        let mut huge_png = png_rgba(8, 8);
        huge_png[16..24].copy_from_slice(&[0, 0, 0x27, 0x10, 0, 0, 0x27, 0x10]);
        let crc = crc32fast::hash(&huge_png[12..29]);
        huge_png[29..33].copy_from_slice(&crc.to_be_bytes());
        assert!(make(Cursor::new(huge_png), Format::Png, 64).is_none());
        // Oversized GIF logical screen (4000×4000×4 = 64 MB > 32 MiB): refused before decoding.
        let mut huge_gif = gif_img(8, 8, 0, 0, 8, 8);
        huge_gif[6..10].copy_from_slice(&[0xA0, 0x0F, 0xA0, 0x0F]);
        assert!(make(Cursor::new(huge_gif), Format::Gif, 64).is_none());
        // CMYK JPEG: unsupported pixel format → refused.
        let mut cmyk = Vec::new();
        jpeg_encoder::Encoder::new(&mut cmyk, 90)
            .encode(&vec![0u8; 8 * 8 * 4], 8, 8, jpeg_encoder::ColorType::Cmyk)
            .unwrap();
        assert!(make(Cursor::new(cmyk), Format::Jpeg, 64).is_none());
        // Zero-sized GIF logical screen (width or height), frameless GIF, and out-of-bounds GIF sub-frame: refused.
        let mut zero_gif = gif_img(8, 8, 0, 0, 8, 8);
        zero_gif[6..8].copy_from_slice(&[0, 0]);
        assert!(make(Cursor::new(zero_gif), Format::Gif, 64).is_none());
        let mut zero_gif_h = gif_img(8, 8, 0, 0, 8, 8);
        zero_gif_h[8..10].copy_from_slice(&[0, 0]);
        assert!(make(Cursor::new(zero_gif_h), Format::Gif, 64).is_none());
        assert!(make(Cursor::new(b"GIF89a\x08\x00\x08\x00\x00\x00\x00;"), Format::Gif, 64).is_none());
        assert!(make(Cursor::new(gif_img(8, 8, 6, 0, 4, 4)), Format::Gif, 64).is_none());
        assert!(make(Cursor::new(gif_img(8, 8, 0, 6, 4, 4)), Format::Gif, 64).is_none());
        // Oversized WebP VP8X canvas (4096×4096×4 = 64 MiB > 32 MiB): refused before decoding.
        let mut huge_webp = Vec::new();
        huge_webp.extend_from_slice(b"RIFF\x1e\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00");
        huge_webp.extend_from_slice(&[0x10, 0, 0, 0]); // flags (alpha) + reserved
        huge_webp.extend_from_slice(&[0xFF, 0x0F, 0x00, 0xFF, 0x0F, 0x00]); // 4096×4096 (dim - 1)
        huge_webp.extend_from_slice(b"VP8L\x00\x00\x00\x00");
        assert!(make(Cursor::new(huge_webp), Format::Webp, 64).is_none());
        // Stream larger than MAX_BYTES: refused by bounded_reader before decoding.
        struct HugeReader;
        impl Read for HugeReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl Seek for HugeReader {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                match pos {
                    SeekFrom::End(0) => Ok(MAX_BYTES + 1),
                    _ => Ok(0),
                }
            }
        }
        assert!(bounded_reader(HugeReader).is_none());
    }
}
