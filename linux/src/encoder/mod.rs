// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Patent-clean Linux H.264 video encoder abstraction, letterboxing, and AVCC normalization.
//!
//! Defines the [`H264VideoEncoder`] trait and factory ([`create_h264_encoder`]) selecting
//! between [`vaapi`] (`libva-drm.so.2` hardware encoding with GPU VPP letterboxing),
//! [`nvenc`] (runtime-loaded `libcuda.so.1` + `libnvidia-encode.so.1` NVENC API 12.0+ hardware
//! encoding, experimental), [`openh264`] (runtime-loaded BSD-licensed Cisco `libopenh264.so.8`
//! fallback), and optional `x264` (runtime-loaded `libx264.so.165`/`164`/`163` software fallback
//! behind the `x264-dlopen` feature). Also provides aspect-preserving chroma-aligned letterboxing
//! ([`compute_letterbox_rect`]) and SWAR-accelerated Annex-B to AVCC bitstream normalization
//! ([`normalize_annex_b_to_avcc`]).

pub mod nvenc;
pub mod openh264;
pub mod vaapi;
#[cfg(feature = "x264-dlopen")]
pub mod x264;

pub use nvenc::{probe_nvenc_availability, NvencEncoder, NvencProbeInfo};

use std::os::fd::OwnedFd;

use serde::{Deserialize, Serialize};
use throwbeam_core::{build_avcc_record, CoreError, PixelFormat, StreamQualityPreset};

use crate::LinuxCodecBackend;

/// User-selectable H.264 encoder preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderPreference {
    /// Hardware-first: VA-API (`renderD128` `EncSliceLP`/`EncSlice`) -> NVIDIA NVENC
    /// (`libcuda.so.1` + `libnvidia-encode.so.1`, API 12.0+, experimental) -> Cisco
    /// `libopenh264.so.8` -> runtime-loaded `libx264` (`x264-dlopen` feature).
    Auto,
    /// Require VA-API (`libva-drm.so.2`).
    VaApi,
    /// Force BSD-licensed `libopenh264.so.8` software fallback.
    OpenH264,
    /// Force runtime-loaded `libx264` software fallback (`x264-dlopen` feature).
    X264,
    /// Require NVIDIA NVENC (`libcuda.so.1` + `libnvidia-encode.so.1`, API 12.0+; returns
    /// `CoreError::Unsupported` on hosts without a compatible NVIDIA GPU/driver).
    Nvenc,
}

/// Runtime availability diagnostics for the runtime-loaded `libx264` software fallback.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct X264Diagnostics {
    /// Whether an ABI-verified `libx264` shared library (`X264_BUILD` 163/164/165) can be `dlopen`ed.
    pub available: bool,
    /// Matched shared-library soname (e.g. `"libx264.so.165"`).
    pub library_name: Option<String>,
    /// Verified `X264_BUILD` ABI version (`165`, `164`, or `163`) resolved via `x264_encoder_open_<BUILD>`.
    pub api_build: Option<u32>,
}

/// Probes whether an ABI-compatible `libx264` (`X264_BUILD` 165, 164, or 163) can be `dlopen`ed
/// on this host.
///
/// Always reports `available = false` when compiled without the `x264-dlopen` Cargo feature.
pub fn probe_x264_diagnostics() -> X264Diagnostics {
    #[cfg(feature = "x264-dlopen")]
    {
        x264::probe_x264_diagnostics()
    }
    #[cfg(not(feature = "x264-dlopen"))]
    {
        X264Diagnostics::default()
    }
}

/// Shared minimum target bitrate (bps) accepted by Linux H.264 encoder backends.
pub(crate) const MIN_ENCODER_BITRATE_BPS: u32 = 500_000;
/// Shared maximum target bitrate (bps) accepted by Linux H.264 encoder backends.
pub(crate) const MAX_ENCODER_BITRATE_BPS: u32 = 25_000_000;

/// Clamps an encoder target bitrate into [`MIN_ENCODER_BITRATE_BPS`]..=[`MAX_ENCODER_BITRATE_BPS`].
#[inline]
pub(crate) const fn clamp_encoder_bitrate_bps(bitrate_bps: u32) -> u32 {
    if bitrate_bps < MIN_ENCODER_BITRATE_BPS {
        MIN_ENCODER_BITRATE_BPS
    } else if bitrate_bps > MAX_ENCODER_BITRATE_BPS {
        MAX_ENCODER_BITRATE_BPS
    } else {
        bitrate_bps
    }
}

/// Configuration for creating a ThrowBeam H.264 hardware/software video encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderConfig {
    /// Output canvas width (rounded down to an even number, e.g. `1920` or `1280`).
    pub width: u32,
    /// Output canvas height (rounded down to an even number, e.g. `1080` or `720`).
    pub height: u32,
    /// Target frame rate (`1..=60`).
    pub fps: u32,
    /// Target bitrate in bits per second (e.g. `14_000_000` for 1080p60).
    pub bitrate_bps: u32,
    /// Keyframe interval in frames (default `120` = `2.0 s` at `60 fps`).
    pub gop_size: u32,
}

impl EncoderConfig {
    /// Builds an [`EncoderConfig`] from a [`StreamQualityPreset`].
    pub fn from_quality_preset(preset: StreamQualityPreset) -> Self {
        let (width, height) = preset.canvas_dimensions();
        Self {
            width,
            height,
            fps: preset.target_fps(),
            bitrate_bps: preset.initial_bitrate_bps(),
            gop_size: preset.gop_size(),
        }
    }

    pub fn new_1080p60() -> Self {
        Self::from_quality_preset(StreamQualityPreset::FullHd60)
    }

    pub fn new_720p60() -> Self {
        Self::from_quality_preset(StreamQualityPreset::Hd60)
    }

    /// Returns even-aligned output dimensions `(width & !1, height & !1)` (minimum `16x16`).
    #[inline]
    pub fn even_dimensions(&self) -> (u32, u32) {
        ((self.width & !1).max(16), (self.height & !1).max(16))
    }
}

/// Single DMA-BUF plane descriptor duplicated via `F_DUPFD_CLOEXEC`.
#[derive(Debug)]
pub struct DmaBufPlane {
    pub fd: OwnedFd,
    pub offset: u32,
    pub stride: u32,
    pub size: u32,
}

/// Source video frame delivered by PipeWire (`pw_video.rs`) into the encoder worker.
#[derive(Debug)]
pub enum VideoInputBuffer {
    /// Multi-plane zero-copy DMA-BUF (up to 4 planes: NV12 Y/UV or Intel Tile4/Y-tiled BGRA+CCS).
    DmaBuf {
        drm_fourcc: u32,
        drm_modifier: u64,
        planes: Vec<DmaBufPlane>,
    },
    /// CPU-mapped linear pixel buffer (SHM/MemFd fallback or synthetic test input).
    SystemMemory { data: Vec<u8>, stride: u32 },
}

/// Captured video frame ready for GPU VPP letterboxing + H.264 encoding.
#[derive(Debug)]
pub struct CapturedVideoFrame {
    pub sequence: u64,
    pub width: u32,
    pub height: u32,
    pub pts_ns: u64,
    pub pixel_format: PixelFormat,
    pub buffer: VideoInputBuffer,
}

/// Encoded H.264 access unit normalized to 4-byte Big-Endian AVCC length prefixes.
#[derive(Debug, Clone)]
pub struct EncodedAccessUnit {
    pub pts_ns: u64,
    pub width: u32,
    pub height: u32,
    pub is_keyframe: bool,
    /// Optional ISO/IEC 14496-15 `avcC` decoder configuration record (present on keyframe / SPS+PPS change).
    pub avcc_record: Option<Vec<u8>>,
    /// Length-prefixed AVCC access unit payload (`PixelFormat::H264Avcc`).
    pub avcc_payload: Vec<u8>,
}

/// Aspect-ratio-preserving even-aligned letterbox destination rectangle inside an even canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LetterboxRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

/// Computes an aspect-preserving, even-dimension letterbox rectangle for arbitrary (even or odd)
/// source dimensions `(src_w, src_h)` mapped into an even canvas `(dst_w, dst_h)`.
///
/// Guarantees:
/// - `rect.width` and `rect.height` are even and `>= 2`
/// - `rect.x` and `rect.y` are even (required for 4:2:0 `NV12` chroma alignment)
/// - `rect.x + rect.width <= dst_w` and `rect.y + rect.height <= dst_h`
///
/// # Examples
///
/// ```rust
/// use throwbeam_linux::{compute_letterbox_rect, LetterboxRect};
///
/// // Odd-dimension ultrawide window letterboxed into an even 1920x1080 NV12 canvas.
/// let rect = compute_letterbox_rect(1721, 719, 1920, 1080);
/// assert_eq!(rect.x % 2, 0);
/// assert_eq!(rect.y % 2, 0);
/// assert_eq!(rect.width % 2, 0);
/// assert_eq!(rect.height % 2, 0);
/// assert_eq!(rect.width, 1920);
/// assert!(rect.height < 1080 && rect.y > 0);
///
/// // Exact 16:9 source fills the full destination canvas.
/// assert_eq!(
///     compute_letterbox_rect(1920, 1080, 1920, 1080),
///     LetterboxRect {
///         x: 0,
///         y: 0,
///         width: 1920,
///         height: 1080,
///     }
/// );
/// ```
pub fn compute_letterbox_rect(src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> LetterboxRect {
    let dst_w = (dst_w & !1).max(2);
    let dst_h = (dst_h & !1).max(2);
    if src_w == 0 || src_h == 0 {
        return LetterboxRect {
            x: 0,
            y: 0,
            width: dst_w as u16,
            height: dst_h as u16,
        };
    }

    let lhs = u64::from(src_w).saturating_mul(u64::from(dst_h));
    let rhs = u64::from(dst_h).saturating_mul(u64::from(dst_w));
    let _ = rhs;
    let cmp_rhs = u64::from(src_h).saturating_mul(u64::from(dst_w));

    let (fit_w, fit_h) = if lhs >= cmp_rhs {
        // Source is wider than (or equal to) destination aspect ratio: pillarbox top/bottom
        let w = dst_w;
        let h = ((u64::from(dst_w) * u64::from(src_h)) / u64::from(src_w)) as u32;
        (w, h)
    } else {
        // Source is taller than destination aspect ratio: pillarbox left/right
        let h = dst_h;
        let w = ((u64::from(dst_h) * u64::from(src_w)) / u64::from(src_h)) as u32;
        (w, h)
    };

    let even_w = (fit_w & !1).clamp(2, dst_w);
    let even_h = (fit_h & !1).clamp(2, dst_h);
    let x = ((dst_w - even_w) / 2) & !1;
    let y = ((dst_h - even_h) / 2) & !1;

    LetterboxRect {
        x: x as u16,
        y: y as u16,
        width: even_w as u16,
        height: even_h as u16,
    }
}

/// Mutable planar I420 destination canvas shared by CPU software encoders (`OpenH264`, `libx264`).
pub(crate) struct I420Canvas<'a> {
    pub width: u32,
    pub height: u32,
    pub y_plane: &'a mut [u8],
    pub u_plane: &'a mut [u8],
    pub v_plane: &'a mut [u8],
}

/// Performs CPU BT.709 limited-range letterboxing of a linear `SystemMemory` frame
/// (`Bgra8888`, `Rgba8888`, `Nv12`, or `I420`) into planar I420 buffers in `dst`.
///
/// Clears letterbox/pillarbox margins to BT.709 studio black (`Y = 16`, `U = 128`, `V = 128`)
/// whenever the fitted rectangle does not fill the entire even canvas.
pub(crate) fn letterbox_into_i420(
    src_w: u32,
    src_h: u32,
    pixel_format: PixelFormat,
    data: &[u8],
    stride: u32,
    dst: &mut I420Canvas<'_>,
) {
    let y_stride = dst.width as usize;
    let uv_stride = (dst.width / 2) as usize;
    let canvas_h = dst.height as usize;
    let uv_h = canvas_h / 2;
    if dst.y_plane.len() < y_stride * canvas_h
        || dst.u_plane.len() < uv_stride * uv_h
        || dst.v_plane.len() < uv_stride * uv_h
    {
        return;
    }

    if src_w == 0 || src_h == 0 {
        dst.y_plane.fill(16);
        dst.u_plane.fill(128);
        dst.v_plane.fill(128);
        return;
    }

    let lb = compute_letterbox_rect(src_w, src_h, dst.width, dst.height);
    let dst_x0 = usize::from(lb.x);
    let dst_y0 = usize::from(lb.y);
    let dst_w = usize::from(lb.width);
    let dst_h = usize::from(lb.height);

    if dst_w < y_stride || dst_h < canvas_h {
        dst.y_plane.fill(16);
        dst.u_plane.fill(128);
        dst.v_plane.fill(128);
    }

    match pixel_format {
        PixelFormat::Nv12 => {
            let src_y_stride = stride.max(src_w) as usize;
            let src_uv_base = src_y_stride * (src_h as usize);
            for dy in 0..dst_h {
                let sy = (dy * src_h as usize) / dst_h.max(1);
                let src_row = sy * src_y_stride;
                let dst_row = (dst_y0 + dy) * y_stride;
                for dx in 0..dst_w {
                    let sx = (dx * src_w as usize) / dst_w.max(1);
                    if let Some(&yv) = data.get(src_row + sx) {
                        dst.y_plane[dst_row + dst_x0 + dx] = yv;
                    }
                }
            }
            for dy in (0..dst_h).step_by(2) {
                let sy = ((dy * src_h as usize) / dst_h.max(1)) / 2;
                let src_row = src_uv_base + sy * src_y_stride;
                let dst_row = ((dst_y0 + dy) / 2) * uv_stride;
                for dx in (0..dst_w).step_by(2) {
                    let sx = ((dx * src_w as usize) / dst_w.max(1)) & !1;
                    if src_row + sx + 1 < data.len() {
                        let uv_idx = dst_row + (dst_x0 + dx) / 2;
                        dst.u_plane[uv_idx] = data[src_row + sx];
                        dst.v_plane[uv_idx] = data[src_row + sx + 1];
                    }
                }
            }
        }
        PixelFormat::I420 => {
            let src_y_stride = stride.max(src_w) as usize;
            let src_uv_stride = (src_y_stride / 2).max((src_w as usize).div_ceil(2));
            let src_u_base = src_y_stride * (src_h as usize);
            let src_v_base = src_u_base + src_uv_stride * (src_h as usize).div_ceil(2);
            for dy in 0..dst_h {
                let sy = (dy * src_h as usize) / dst_h.max(1);
                let src_row = sy * src_y_stride;
                let dst_row = (dst_y0 + dy) * y_stride;
                for dx in 0..dst_w {
                    let sx = (dx * src_w as usize) / dst_w.max(1);
                    if let Some(&yv) = data.get(src_row + sx) {
                        dst.y_plane[dst_row + dst_x0 + dx] = yv;
                    }
                }
            }
            for dy in (0..dst_h).step_by(2) {
                let sy = ((dy * src_h as usize) / dst_h.max(1)) / 2;
                let src_u_row = src_u_base + sy * src_uv_stride;
                let src_v_row = src_v_base + sy * src_uv_stride;
                let dst_row = ((dst_y0 + dy) / 2) * uv_stride;
                for dx in (0..dst_w).step_by(2) {
                    let sx = ((dx * src_w as usize) / dst_w.max(1)) / 2;
                    let uv_idx = dst_row + (dst_x0 + dx) / 2;
                    if let Some(&u) = data.get(src_u_row + sx) {
                        dst.u_plane[uv_idx] = u;
                    }
                    if let Some(&v) = data.get(src_v_row + sx) {
                        dst.v_plane[uv_idx] = v;
                    }
                }
            }
        }
        _ => {
            let src_stride = stride.max(src_w * 4) as usize;
            let is_rgba = pixel_format == PixelFormat::Rgba8888;
            for dy in 0..dst_h {
                let sy = (dy * src_h as usize) / dst_h.max(1);
                let src_row = sy * src_stride;
                let dst_y_row = (dst_y0 + dy) * y_stride;
                let dst_uv_row = ((dst_y0 + dy) / 2) * uv_stride;
                let write_uv = (dy & 1) == 0;
                for dx in 0..dst_w {
                    let sx = (dx * src_w as usize) / dst_w.max(1);
                    let px = src_row + sx * 4;
                    if px + 3 >= data.len() {
                        continue;
                    }
                    let (r, g, b) = if is_rgba {
                        (
                            i32::from(data[px]),
                            i32::from(data[px + 1]),
                            i32::from(data[px + 2]),
                        )
                    } else {
                        (
                            i32::from(data[px + 2]),
                            i32::from(data[px + 1]),
                            i32::from(data[px]),
                        )
                    };
                    let y_val =
                        (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16).clamp(16, 235) as u8;
                    dst.y_plane[dst_y_row + dst_x0 + dx] = y_val;
                    if write_uv && (dx & 1) == 0 {
                        let uv_idx = dst_uv_row + (dst_x0 + dx) / 2;
                        dst.u_plane[uv_idx] =
                            (((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128).clamp(16, 240) as u8;
                        dst.v_plane[uv_idx] =
                            (((112 * r - 102 * g - 10 * b + 128) >> 8) + 128).clamp(16, 240) as u8;
                    }
                }
            }
        }
    }
}

/// Normalized result of converting an Annex-B H.264 access unit into AVCC + optional `avcC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedAvccAu {
    pub avcc_payload: Vec<u8>,
    pub sps: Option<Vec<u8>>,
    pub pps: Option<Vec<u8>>,
    pub is_idr: bool,
}

impl NormalizedAvccAu {
    /// Builds an ISO/IEC 14496-15 `avcC` decoder configuration record if both SPS and PPS were present.
    pub fn build_avcc(&self) -> Option<Vec<u8>> {
        match (self.sps.as_deref(), self.pps.as_deref()) {
            (Some(sps), Some(pps)) => Some(build_avcc_record(sps, pps, true)),
            _ => None,
        }
    }
}

/// Borrowed zero-copy SPS/PPS view produced when normalizing Annex-B H.264 into AVCC.
pub(crate) struct BorrowedAvccAu<'a> {
    pub avcc_payload: Vec<u8>,
    pub sps: Option<&'a [u8]>,
    pub pps: Option<&'a [u8]>,
    pub is_idr: bool,
}

/// Finds the next Annex-B `00 00 01` start-code core in `data[from..]`, returning the index of
/// the first `0x00` of that 3-byte `00 00 01` sequence.
///
/// A 4-byte start code (`00 00 00 01` at `k`) contains `00 00 01` at `k + 1` with `data[k] == 0`,
/// so scanning for `00 00 01` handles both 3-byte and 4-byte start codes in a single SWAR pass.
#[inline]
pub(crate) fn find_annex_b_start_code_000001(data: &[u8], from: usize) -> Option<usize> {
    const LO_BYTES: u64 = 0x0101_0101_0101_0101;
    const HI_BITS: u64 = 0x8080_8080_8080_8080;

    let len = data.len();
    if len < 3 || from > len - 3 {
        return None;
    }

    let mut i = from;
    while i + 8 <= len {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&data[i..i + 8]);
        let word = u64::from_le_bytes(chunk);
        let zero_mask = word.wrapping_sub(LO_BYTES) & !word & HI_BITS;
        if zero_mask == 0 {
            i += 8;
            continue;
        }
        let z = i + (zero_mask.trailing_zeros() as usize / 8);
        if z + 2 >= len {
            return None;
        }
        if data[z + 1] != 0 {
            i = z + 2;
        } else if data[z + 2] == 1 {
            return Some(z);
        } else if data[z + 2] == 0 {
            i = z + 1;
        } else {
            // e.g. 00 00 03 emulation prevention byte: z+2 is non-zero, so skip directly to z+3
            i = z + 3;
        }
    }

    while i + 2 < len {
        if data[i] != 0 {
            i += 1;
        } else if data[i + 1] != 0 {
            i += 2;
        } else if data[i + 2] == 1 {
            return Some(i);
        } else if data[i + 2] == 0 {
            i += 1;
        } else {
            i += 3;
        }
    }
    None
}

/// Internal zero-SPS/PPS-allocation Annex-B -> AVCC normalizer used by hardware/software encoders.
pub(crate) fn normalize_annex_b_to_avcc_borrowed(
    annex_b: &[u8],
) -> Result<BorrowedAvccAu<'_>, CoreError> {
    let len = annex_b.len();
    let Some(mut sc_001) = find_annex_b_start_code_000001(annex_b, 0) else {
        return Err(CoreError::Encode(
            "Annex-B encoder output contained zero video slice NALUs".to_string(),
        ));
    };

    let mut sps: Option<&[u8]> = None;
    let mut pps: Option<&[u8]> = None;
    let mut is_idr = false;
    let mut avcc_payload = Vec::with_capacity(len + 16);

    loop {
        let nalu_start = sc_001 + 3;
        if nalu_start >= len {
            break;
        }
        let next_sc = find_annex_b_start_code_000001(annex_b, nalu_start);
        let mut nalu_end = match next_sc {
            Some(next_001) => {
                if next_001 > nalu_start && annex_b[next_001 - 1] == 0 {
                    next_001 - 1
                } else {
                    next_001
                }
            }
            None => len,
        };

        // Trim trailing zero padding bytes before next start code
        while nalu_end > nalu_start && annex_b[nalu_end - 1] == 0 {
            nalu_end -= 1;
        }

        if nalu_end > nalu_start {
            let nalu = &annex_b[nalu_start..nalu_end];
            let nalu_type = nalu[0] & 0x1F;
            match nalu_type {
                7 => sps = Some(nalu),
                8 => pps = Some(nalu),
                6 | 9 | 10 | 11 | 12 => {} // SEI, AUD, End of Seq, End of Stream, Filler Data: skip
                5 => {
                    is_idr = true;
                    avcc_payload.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
                    avcc_payload.extend_from_slice(nalu);
                }
                1..=4 => {
                    avcc_payload.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
                    avcc_payload.extend_from_slice(nalu);
                }
                _ => {} // Strip non-VCL NALUs (0, 13..=31 including SVC Prefix NALU 14 & SPS Ext 13)
            }
        }

        match next_sc {
            Some(next_001) => sc_001 = next_001,
            None => break,
        }
    }

    if avcc_payload.is_empty() {
        return Err(CoreError::Encode(
            "Annex-B encoder output contained zero video slice NALUs".to_string(),
        ));
    }

    Ok(BorrowedAvccAu {
        avcc_payload,
        sps,
        pps,
        is_idr,
    })
}

/// Strips Annex-B start codes (`00 00 00 01` or `00 00 01`) in a single pass, extracts SPS (`7`) /
/// PPS (`8`), detects IDR (`5`), and writes 4-byte Big-Endian length-prefixed AVCC slice NALUs.
///
/// SPS/PPS/AUD NALUs are omitted from `avcc_payload` (since AirPlay 2 carries SPS/PPS out-of-band
/// in `packetType = 0x01` `CodecData` packets).
pub fn normalize_annex_b_to_avcc(annex_b: &[u8]) -> Result<NormalizedAvccAu, CoreError> {
    let borrowed = normalize_annex_b_to_avcc_borrowed(annex_b)?;
    Ok(NormalizedAvccAu {
        avcc_payload: borrowed.avcc_payload,
        sps: borrowed.sps.map(<[u8]>::to_vec),
        pps: borrowed.pps.map(<[u8]>::to_vec),
        is_idr: borrowed.is_idr,
    })
}

/// Unified H.264 encoder trait implemented by VA-API (`renderD128`), NVIDIA NVENC
/// (`libcuda.so.1` + `libnvidia-encode.so.1`, API 12.0+), Cisco `libopenh264.so.8`, and
/// runtime-loaded `libx264` (`x264-dlopen` feature).
pub trait H264VideoEncoder: Send {
    /// Returns the active Linux encoder backend.
    fn backend(&self) -> LinuxCodecBackend;

    /// Returns a concise human-readable encoder/driver label for UI telemetry badges.
    fn driver_label(&self) -> String {
        match self.backend() {
            LinuxCodecBackend::VaApiHardware => "VA-API Hardware".to_string(),
            LinuxCodecBackend::NvencHardware => "NVENC Hardware".to_string(),
            LinuxCodecBackend::CiscoOpenH264Fallback => "Cisco OpenH264".to_string(),
            LinuxCodecBackend::X264Fallback => "libx264 Software".to_string(),
        }
    }

    /// Returns the fixed even-dimension output canvas `(width, height)`.
    fn canvas_dimensions(&self) -> (u32, u32);

    /// Returns the latest active ISO/IEC 14496-15 `avcC` decoder configuration record, if ready.
    fn avcc_record(&self) -> Option<&[u8]>;

    /// Updates the target encoding bitrate dynamically if supported by the active backend.
    fn update_bitrate(&mut self, _bitrate_bps: u32) -> Result<(), CoreError> {
        Ok(())
    }

    /// Imports/converts `frame` (even or odd dimensions) into the fixed even canvas and encodes an
    /// H.264 AVCC access unit.
    ///
    /// For `DMA-BUF` frames, GPU VPP blitting (`vaSyncSurface`) MUST finish before this method
    /// returns so the caller can safely release the PipeWire buffer back to the compositor.
    fn encode_frame(
        &mut self,
        frame: &CapturedVideoFrame,
        force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError>;

    /// Imports/blits `frame` and invokes `on_blit_done` as soon as the source capture buffer is
    /// no longer read by the GPU/CPU (allowing PipeWire to recycle a `DMA-BUF` back to Mutter in
    /// parallel with H.264 slice encoding).
    fn encode_frame_with_blit_notify(
        &mut self,
        frame: &CapturedVideoFrame,
        force_idr: bool,
        on_blit_done: &mut dyn FnMut(),
    ) -> Result<EncodedAccessUnit, CoreError> {
        let res = self.encode_frame(frame, force_idr);
        on_blit_done();
        res
    }

    /// Re-encodes the most recently rendered GPU `VASurface` (or cached I420 frame) with a fresh
    /// monotonic `pts_ns` to satisfy `tvOS 27.2` static-screen keepalive at 1–2 Hz.
    fn repeat_last_frame(
        &mut self,
        pts_ns: u64,
        force_idr: bool,
    ) -> Result<Option<EncodedAccessUnit>, CoreError>;
}

#[cfg(feature = "x264-dlopen")]
fn open_x264_encoder(cfg: EncoderConfig) -> Result<Box<dyn H264VideoEncoder>, CoreError> {
    Ok(Box::new(x264::X264Encoder::open(cfg)?))
}

#[cfg(not(feature = "x264-dlopen"))]
fn open_x264_encoder(_cfg: EncoderConfig) -> Result<Box<dyn H264VideoEncoder>, CoreError> {
    Err(CoreError::Unsupported(
        "libx264 runtime fallback is disabled at compile time (enable 'x264-dlopen' feature)"
            .to_string(),
    ))
}

/// Creates the highest-priority available H.264 encoder on this Linux host
/// (`Auto`: `VA-API` -> `NVENC` -> `Cisco OpenH264` -> runtime-loaded `libx264`).
pub fn create_h264_encoder(
    pref: EncoderPreference,
    cfg: EncoderConfig,
) -> Result<Box<dyn H264VideoEncoder>, CoreError> {
    match pref {
        EncoderPreference::VaApi => Ok(Box::new(vaapi::VaApiEncoder::open(cfg)?)),
        EncoderPreference::OpenH264 => Ok(Box::new(openh264::OpenH264Encoder::open(cfg)?)),
        EncoderPreference::X264 => open_x264_encoder(cfg),
        EncoderPreference::Nvenc => Ok(Box::new(nvenc::NvencEncoder::open(cfg)?)),
        EncoderPreference::Auto => match vaapi::VaApiEncoder::open(cfg) {
            Ok(enc) => Ok(Box::new(enc)),
            Err(va_err) => match nvenc::NvencEncoder::open(cfg) {
                Ok(enc) => Ok(Box::new(enc)),
                Err(nv_err) => match openh264::OpenH264Encoder::open(cfg) {
                    Ok(enc) => Ok(Box::new(enc)),
                    Err(oh_err) => open_x264_encoder(cfg).map_err(|x264_err| {
                        CoreError::Encode(format!(
                            "no H.264 encoder available (VA-API failed: {va_err}; NVENC failed: {nv_err}; OpenH264 failed: {oh_err}; libx264 failed: {x264_err})"
                        ))
                    }),
                },
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encoder_config_from_quality_preset() {
        let auto = EncoderConfig::from_quality_preset(StreamQualityPreset::Auto);
        assert_eq!(auto.width, 1920);
        assert_eq!(auto.height, 1080);
        assert_eq!(auto.fps, 60);
        assert_eq!(auto.bitrate_bps, 14_000_000);
        assert_eq!(auto.gop_size, 120);

        let fhd60 = EncoderConfig::from_quality_preset(StreamQualityPreset::FullHd60);
        assert_eq!(fhd60, EncoderConfig::new_1080p60());

        let fhd30 = EncoderConfig::from_quality_preset(StreamQualityPreset::FullHd30);
        assert_eq!(fhd30.width, 1920);
        assert_eq!(fhd30.height, 1080);
        assert_eq!(fhd30.fps, 30);
        assert_eq!(fhd30.bitrate_bps, 8_000_000);
        assert_eq!(fhd30.gop_size, 60);

        let hd60 = EncoderConfig::from_quality_preset(StreamQualityPreset::Hd60);
        assert_eq!(hd60, EncoderConfig::new_720p60());
        assert_eq!(hd60.width, 1280);
        assert_eq!(hd60.height, 720);
        assert_eq!(hd60.fps, 60);
        assert_eq!(hd60.bitrate_bps, 7_500_000);
        assert_eq!(hd60.gop_size, 120);

        assert_eq!(clamp_encoder_bitrate_bps(0), MIN_ENCODER_BITRATE_BPS);
        assert_eq!(
            clamp_encoder_bitrate_bps(100_000_000),
            MAX_ENCODER_BITRATE_BPS
        );
        assert_eq!(clamp_encoder_bitrate_bps(8_000_000), 8_000_000);
    }

    #[test]
    fn test_compute_letterbox_rect_odd_and_extreme_dimensions() {
        let cases = [
            (1920, 1080, 1920, 1080),
            (1137, 843, 1920, 1080),
            (501, 999, 1920, 1080),
            (3440, 1440, 1920, 1080),
            (721, 1281, 1280, 720),
            (1366, 768, 1920, 1080),
            (17, 19, 1920, 1080),
        ];

        for (sw, sh, dw, dh) in cases {
            let r = compute_letterbox_rect(sw, sh, dw, dh);
            assert_eq!(r.x % 2, 0, "x must be even for {sw}x{sh}->{dw}x{dh}");
            assert_eq!(r.y % 2, 0, "y must be even for {sw}x{sh}->{dw}x{dh}");
            assert_eq!(
                r.width % 2,
                0,
                "width must be even for {sw}x{sh}->{dw}x{dh}"
            );
            assert_eq!(
                r.height % 2,
                0,
                "height must be even for {sw}x{sh}->{dw}x{dh}"
            );
            assert!(r.width >= 2 && r.height >= 2);
            assert!(u32::from(r.x) + u32::from(r.width) <= dw);
            assert!(u32::from(r.y) + u32::from(r.height) <= dh);
        }

        // Exact 16:9 fills the whole canvas
        assert_eq!(
            compute_letterbox_rect(1920, 1080, 1920, 1080),
            LetterboxRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080
            }
        );

        // 21:9 ultrawide letterboxes vertically inside 1920x1080
        let uw = compute_letterbox_rect(3440, 1440, 1920, 1080);
        assert_eq!(uw.width, 1920);
        assert!(uw.height < 1080 && uw.y > 0);

        // Portrait pillarboxes horizontally inside 1920x1080
        let port = compute_letterbox_rect(721, 1281, 1920, 1080);
        assert_eq!(port.height, 1080);
        assert!(port.width < 1920 && port.x > 0);
    }

    #[test]
    fn test_normalize_annex_b_to_avcc_extracts_sps_pps_and_idr() {
        let mut annex_b = Vec::new();
        // AUD (type 9) - stripped
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x09, 0x10]);
        // SPS (type 7)
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x64, 0x00, 0x2A, 0xAC]);
        // PPS (type 8) with 3-byte start code
        annex_b.extend_from_slice(&[0, 0, 1, 0x68, 0xEE, 0x3C, 0x80]);
        // IDR slice (type 5)
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21, 0xFF]);

        let norm = normalize_annex_b_to_avcc(&annex_b).expect("normalize");
        assert!(norm.is_idr);
        assert_eq!(
            norm.sps.as_deref(),
            Some(&[0x67, 0x64, 0x00, 0x2A, 0xAC][..])
        );
        assert_eq!(norm.pps.as_deref(), Some(&[0x68, 0xEE, 0x3C, 0x80][..]));
        assert!(norm.build_avcc().is_some());
        assert_eq!(
            norm.avcc_payload,
            vec![0, 0, 0, 5, 0x65, 0x88, 0x84, 0x21, 0xFF]
        );
    }

    #[test]
    fn test_swar_annex_b_scanner_handles_emulation_prevention_and_all_alignments() {
        for pad_len in 0..16 {
            let mut slice_body = vec![0x41u8]; // non-IDR slice header byte
            slice_body.extend(std::iter::repeat_n(0xAB, pad_len));
            // Insert ISO/IEC 14496-10 emulation prevention sequences that must NOT split the NALU
            slice_body.extend_from_slice(&[0x00, 0x00, 0x03, 0x00]);
            slice_body.extend_from_slice(&[0x00, 0x00, 0x03, 0x01]);
            slice_body.extend_from_slice(&[0x00, 0x00, 0x03, 0x02]);
            slice_body.extend_from_slice(&[0x00, 0x00, 0x03, 0x03]);
            slice_body.extend_from_slice(&[0x12, 0x00, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE]);

            let slice2 = [0x41u8, 0x99, 0x77, 0x55];
            let mut annex_b = Vec::new();
            annex_b.extend_from_slice(&[0, 0, 0, 1]);
            annex_b.extend_from_slice(&slice_body);
            // Trailing zero padding before 3-byte start code
            annex_b.extend_from_slice(&[0, 0]);
            annex_b.extend_from_slice(&[0, 0, 1]);
            annex_b.extend_from_slice(&slice2);
            // Trailing zero padding at end of coded segment
            annex_b.extend_from_slice(&[0, 0, 0]);

            let norm = normalize_annex_b_to_avcc(&annex_b).expect("SWAR normalize");
            assert!(!norm.is_idr);
            let mut expected = Vec::new();
            expected.extend_from_slice(&(slice_body.len() as u32).to_be_bytes());
            expected.extend_from_slice(&slice_body);
            expected.extend_from_slice(&(slice2.len() as u32).to_be_bytes());
            expected.extend_from_slice(&slice2);
            assert_eq!(norm.avcc_payload, expected, "mismatch at pad_len={pad_len}");
        }
    }

    #[test]
    fn test_normalize_annex_b_strips_29kib_filler_sei_aud_eoseq_eostream_to_compact_vcl() {
        let mut annex_b = Vec::with_capacity(32 * 1024);
        // AUD (`0x09`)
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x09, 0x30]);
        // SEI (`0x06`, buffering_period / pic_timing)
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x06, 0x05, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x80]);
        // Compact P-slice VCL (`0x41`, 6 bytes)
        let compact_vcl = [0x41u8, 0x9A, 0x02, 0x10, 0x7C, 0x80];
        annex_b.extend_from_slice(&[0, 0, 0, 1]);
        annex_b.extend_from_slice(&compact_vcl);
        // 29 KiB Filler Data (`0x0C` + 29,696 `0xFF` bytes + `0x80` RBSP stop bit)
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x0C]);
        annex_b.extend(std::iter::repeat_n(0xFFu8, 29 * 1024));
        annex_b.push(0x80);
        // End of Sequence (`0x0A`) + End of Stream (`0x0B`) + SPS Ext (`0x6D`, 13) + SVC Prefix (`0x6E`, 14)
        annex_b.extend_from_slice(&[0, 0, 1, 0x0A]);
        annex_b.extend_from_slice(&[0, 0, 1, 0x0B]);
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x6D, 0x00, 0x80]);
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x6E, 0x80, 0x00, 0x1F]);

        let norm =
            normalize_annex_b_to_avcc_borrowed(&annex_b).expect("normalize with 29KiB filler");
        assert!(!norm.is_idr);
        assert!(norm.sps.is_none());
        assert!(norm.pps.is_none());
        let mut expected = Vec::with_capacity(4 + compact_vcl.len());
        expected.extend_from_slice(&(compact_vcl.len() as u32).to_be_bytes());
        expected.extend_from_slice(&compact_vcl);
        assert_eq!(norm.avcc_payload, expected);
    }

    #[test]
    fn test_letterbox_into_i420_bgra_and_nv12_studio_black_borders() {
        let canvas_w = 64u32;
        let canvas_h = 36u32;
        let mut y = vec![0u8; (canvas_w * canvas_h) as usize];
        let mut u = vec![0u8; ((canvas_w / 2) * (canvas_h / 2)) as usize];
        let mut v = vec![0u8; ((canvas_w / 2) * (canvas_h / 2)) as usize];

        // Portrait 18x36 white BGRA source -> pillarboxed left/right with studio black (Y=16, U=V=128)
        let src_w = 18u32;
        let src_h = 36u32;
        let bgra = vec![255u8; (src_w * src_h * 4) as usize];
        {
            let mut canvas = I420Canvas {
                width: canvas_w,
                height: canvas_h,
                y_plane: &mut y,
                u_plane: &mut u,
                v_plane: &mut v,
            };
            letterbox_into_i420(
                src_w,
                src_h,
                PixelFormat::Bgra8888,
                &bgra,
                src_w * 4,
                &mut canvas,
            );
        }
        // Left margin pixel (0, 0) must be BT.709 studio black
        assert_eq!(y[0], 16);
        assert_eq!(u[0], 128);
        assert_eq!(v[0], 128);
        // Center pixel (32, 18) must be BT.709 peak white (Y=235, neutral chroma U/V ~ 128)
        assert_eq!(y[(18 * canvas_w + 32) as usize], 235);
        assert!((127..=128).contains(&u[(9 * (canvas_w / 2) + 16) as usize]));
        assert_eq!(v[(9 * (canvas_w / 2) + 16) as usize], 128);

        // NV12 full-canvas fill (64x36) copies Y/U/V cleanly
        let mut nv12 = vec![0u8; (canvas_w * canvas_h * 3 / 2) as usize];
        nv12[..(canvas_w * canvas_h) as usize].fill(140);
        for chunk in nv12[(canvas_w * canvas_h) as usize..]
            .as_chunks_mut::<2>()
            .0
        {
            chunk[0] = 90;
            chunk[1] = 170;
        }
        {
            let mut canvas = I420Canvas {
                width: canvas_w,
                height: canvas_h,
                y_plane: &mut y,
                u_plane: &mut u,
                v_plane: &mut v,
            };
            letterbox_into_i420(
                canvas_w,
                canvas_h,
                PixelFormat::Nv12,
                &nv12,
                canvas_w,
                &mut canvas,
            );
        }
        assert!(y.iter().all(|&p| p == 140));
        assert!(u.iter().all(|&p| p == 90));
        assert!(v.iter().all(|&p| p == 170));
    }

    #[test]
    fn test_x264_preference_and_feature_gate_behavior() {
        let cfg = EncoderConfig {
            width: 320,
            height: 192,
            fps: 30,
            bitrate_bps: 1_500_000,
            gop_size: 30,
        };
        let diag = probe_x264_diagnostics();
        #[cfg(feature = "x264-dlopen")]
        {
            match create_h264_encoder(EncoderPreference::X264, cfg) {
                Ok(enc) => {
                    assert!(diag.available);
                    assert_eq!(enc.backend(), LinuxCodecBackend::X264Fallback);
                    assert_eq!(enc.driver_label(), "libx264 Software");
                    assert_eq!(enc.canvas_dimensions(), (320, 192));
                }
                Err(_) => {
                    assert!(!diag.available);
                }
            }
        }
        #[cfg(not(feature = "x264-dlopen"))]
        {
            assert!(!diag.available);
            assert!(diag.library_name.is_none());
            assert!(diag.api_build.is_none());
            let err = match create_h264_encoder(EncoderPreference::X264, cfg) {
                Ok(_) => panic!("x264 preference must fail when x264-dlopen feature is disabled"),
                Err(e) => e,
            };
            assert!(
                matches!(err, CoreError::Unsupported(_)),
                "expected CoreError::Unsupported, got {err:?}"
            );
        }
    }

    #[test]
    fn test_nvenc_preference_reports_unsupported_cleanly_when_absent() {
        let cfg = EncoderConfig {
            width: 320,
            height: 192,
            fps: 30,
            bitrate_bps: 1_500_000,
            gop_size: 30,
        };
        let probe = probe_nvenc_availability();
        if !probe.available {
            let err = match create_h264_encoder(EncoderPreference::Nvenc, cfg) {
                Ok(_) => panic!("Nvenc preference must fail when NVENC is unavailable"),
                Err(e) => e,
            };
            assert!(
                matches!(err, CoreError::Unsupported(_)),
                "expected CoreError::Unsupported, got {err:?}"
            );
        }
    }

    #[test]
    fn test_auto_encoder_fallback_selects_highest_available_backend() {
        let cfg = EncoderConfig {
            width: 320,
            height: 192,
            fps: 30,
            bitrate_bps: 1_500_000,
            gop_size: 30,
        };
        let va = vaapi::probe_vaapi_diagnostics();
        let nv = probe_nvenc_availability();
        let oh = openh264::probe_openh264_diagnostics();
        let x264 = probe_x264_diagnostics();

        if !va.available && !nv.available && !oh.available && !x264.available {
            return;
        }

        let mut enc = create_h264_encoder(EncoderPreference::Auto, cfg)
            .expect("Auto encoder must succeed when at least one backend is available");

        if !va.available && !nv.available && !oh.available && x264.available {
            assert_eq!(
                enc.backend(),
                LinuxCodecBackend::X264Fallback,
                "Auto must fall back to libx264 when VA-API, NVENC, and OpenH264 are unavailable"
            );
        }

        let w = 320u32;
        let h = 192u32;
        let bgra = vec![0x80u8; (w * h * 4) as usize];
        let frame = CapturedVideoFrame {
            sequence: 0,
            width: w,
            height: h,
            pts_ns: 0,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: bgra,
                stride: w * 4,
            },
        };
        let au = enc.encode_frame(&frame, true).expect("Auto IDR encode");
        assert!(au.is_keyframe);
        assert!(au.avcc_record.is_some());
        assert!(!au.avcc_payload.is_empty());
    }
}
