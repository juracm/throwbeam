// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runtime-loaded `libx264` software H.264 encoder fallback (`x264-dlopen` feature).
//!
//! Dynamically opens `libx264.so.165`, `libx264.so.164`, `libx264.so.163`, or ABI-verified
//! unversioned `libx264.so` via `libc::dlopen` (including Freedesktop `25.08` Flatpak
//! `org.freedesktop.Platform.codecs-extra` on both `x86_64` and `aarch64`), resolves the exact
//! matching `x264_encoder_open_<BUILD>` symbol (`_165`, `_164`, `_163`), configures zero-latency
//! Constrained Baseline (`bframes=0`, `ref=1`, `repeat-headers=1`, `annexb=1`, BT.709 VUI),
//! performs CPU BT.709 letterboxing into I420 planes, and normalizes output NALUs into 4-byte
//! AVCC access units.
//!
//! # ABI Verification (`X264_BUILD` 163 / 164 / 165)
//!
//! Upstream VideoLAN `x264.h` had zero struct layout changes across `X264_BUILD` 163, 164, and
//! 165 (`163 -> 164` added XAVC Class 300/480 presets; `164 -> 165` added AArch64 `DOTPROD`/`I8MM`
//! CPU flag macros). To remain resilient against struct tail growth:
//! - Only the fixed, pointer-free head fields of `x264_param_t` (`cpu..=i_nal_hrd`, offsets
//!   `0x00..0x38`, setting `i_width`/`i_height`/`i_csp`/`i_bitdepth`) are accessed directly inside
//!   a 16-byte-aligned 4096-byte buffer (actual `sizeof(x264_param_t) == 1024` on LP64); all other
//!   parameters (`fps`, `bitrate`, `vbv-*`, `keyint`, `repeat-headers`, `annexb`, `bframes`, `ref`,
//!   VUI colorimetry, `log`) are configured by string name through `x264_param_parse`.
//! - `x264_picture_t` is initialized via `x264_picture_init` inside a 16-byte-aligned 512-byte
//!   buffer (actual `sizeof(x264_picture_t) == 240` on LP64), accessing only the verified head
//!   fields through `img` (`0x00..0x60`).
//! - Unversioned `libx264.so` is rejected unless it exports `x264_encoder_open_165`, `_164`, or
//!   `_163`.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr::null_mut;

use throwbeam_core::{build_avcc_record, CoreError};

use crate::LinuxCodecBackend;

pub use super::X264Diagnostics;
use super::{
    letterbox_into_i420, normalize_annex_b_to_avcc_borrowed, CapturedVideoFrame, EncodedAccessUnit,
    EncoderConfig, H264VideoEncoder, I420Canvas, VideoInputBuffer,
};

// ============================================================================
// x264 C ABI constants & layout-verified structures (X264_BUILD 163 / 164 / 165)
// ============================================================================

/// `X264_CSP_I420`: planar YUV 4:2:0 (`Y`, `U`, `V`).
const X264_CSP_I420: c_int = 0x0002;
/// `X264_TYPE_AUTO`: allow x264 to choose slice type (P-slice when `bframes=0`).
const X264_TYPE_AUTO: c_int = 0x0000;
/// `X264_TYPE_IDR`: force an Instantaneous Decoder Refresh keyframe.
const X264_TYPE_IDR: c_int = 0x0001;
/// `X264_QP_AUTO`: let rate control choose the frame quantizer.
const X264_QP_AUTO: c_int = 0;

/// H.264 NAL unit types reported in `x264_nal_t.i_type`.
const NAL_SPS: c_int = 7;
const NAL_PPS: c_int = 8;

/// Generous oversized storage for `x264_param_t` (actual LP64 size in builds 163..=165 is 1024 B).
const X264_PARAM_BUF_BYTES: usize = 4096;
/// Generous oversized storage for `x264_picture_t` (actual LP64 size in builds 163..=165 is 240 B).
const X264_PICTURE_BUF_BYTES: usize = 512;

/// Minimum and maximum clamped target bitrates (bps) matching `OpenH264Encoder`.
const MIN_BITRATE_BPS: u32 = 500_000;
const MAX_BITRATE_BPS: u32 = 25_000_000;

/// Opaque `x264_t` encoder handle.
#[repr(C)]
struct X264EncoderHandle {
    _private: [u8; 0],
}

/// Exact `x264_nal_t` C layout (`sizeof == 40` on 64-bit LP64, `X264_BUILD` 163..=165).
#[repr(C)]
#[derive(Clone, Copy)]
struct X264Nal {
    i_ref_idc: c_int,
    i_type: c_int,
    b_long_startcode: c_int,
    i_first_mb: c_int,
    i_last_mb: c_int,
    i_payload: c_int,
    p_payload: *mut u8,
    i_padding: c_int,
}

/// Exact `x264_image_t` C layout (`sizeof == 56` on 64-bit LP64, `X264_BUILD` 163..=165).
#[repr(C)]
#[derive(Clone, Copy)]
struct X264Image {
    i_csp: c_int,
    i_plane: c_int,
    i_stride: [c_int; 4],
    plane: [*mut u8; 4],
}

/// Exact head of `x264_picture_t` through `img` (`0x00..0x60` on 64-bit LP64).
#[repr(C)]
#[derive(Clone, Copy)]
struct X264PictureHead {
    i_type: c_int,
    i_qpplus1: c_int,
    i_pic_struct: c_int,
    b_keyframe: c_int,
    i_pts: i64,
    i_dts: i64,
    param: *mut c_void,
    img: X264Image,
}

/// 16-byte-aligned oversized buffer for `x264_picture_t` (`512` bytes vs `240` bytes actual).
#[repr(C, align(16))]
struct X264PictureBuf {
    head: X264PictureHead,
    _tail: [u8; X264_PICTURE_BUF_BYTES - std::mem::size_of::<X264PictureHead>()],
}

impl X264PictureBuf {
    fn zeroed() -> Self {
        Self {
            head: X264PictureHead {
                i_type: 0,
                i_qpplus1: 0,
                i_pic_struct: 0,
                b_keyframe: 0,
                i_pts: 0,
                i_dts: 0,
                param: null_mut(),
                img: X264Image {
                    i_csp: 0,
                    i_plane: 0,
                    i_stride: [0; 4],
                    plane: [null_mut(); 4],
                },
            },
            _tail: [0u8; X264_PICTURE_BUF_BYTES - std::mem::size_of::<X264PictureHead>()],
        }
    }
}

/// Exact pointer-free head of `x264_param_t` through `i_nal_hrd` (`0x00..0x38` on all ABIs).
#[repr(C)]
#[derive(Clone, Copy)]
struct X264ParamHead {
    cpu: u32,
    i_threads: c_int,
    i_lookahead_threads: c_int,
    b_sliced_threads: c_int,
    b_deterministic: c_int,
    b_cpu_independent: c_int,
    i_sync_lookahead: c_int,
    i_width: c_int,
    i_height: c_int,
    i_csp: c_int,
    i_bitdepth: c_int,
    i_level_idc: c_int,
    i_frame_total: c_int,
    i_nal_hrd: c_int,
}

/// 16-byte-aligned oversized buffer for `x264_param_t` (`4096` bytes vs `1024` bytes actual).
#[repr(C, align(16))]
struct X264ParamBuf {
    head: X264ParamHead,
    _tail: [u8; X264_PARAM_BUF_BYTES - std::mem::size_of::<X264ParamHead>()],
}

impl X264ParamBuf {
    fn zeroed() -> Self {
        Self {
            head: X264ParamHead {
                cpu: 0,
                i_threads: 0,
                i_lookahead_threads: 0,
                b_sliced_threads: 0,
                b_deterministic: 0,
                b_cpu_independent: 0,
                i_sync_lookahead: 0,
                i_width: 0,
                i_height: 0,
                i_csp: 0,
                i_bitdepth: 0,
                i_level_idc: 0,
                i_frame_total: 0,
                i_nal_hrd: 0,
            },
            _tail: [0u8; X264_PARAM_BUF_BYTES - std::mem::size_of::<X264ParamHead>()],
        }
    }
}

// ============================================================================
// Runtime dlopen function pointers
// ============================================================================

type ParamDefaultPresetFn =
    unsafe extern "C" fn(*mut X264ParamBuf, *const c_char, *const c_char) -> c_int;
type ParamParseFn = unsafe extern "C" fn(*mut X264ParamBuf, *const c_char, *const c_char) -> c_int;
type ParamApplyProfileFn = unsafe extern "C" fn(*mut X264ParamBuf, *const c_char) -> c_int;
type ParamCleanupFn = unsafe extern "C" fn(*mut X264ParamBuf);
type PictureInitFn = unsafe extern "C" fn(*mut X264PictureBuf);
type EncoderOpenFn = unsafe extern "C" fn(*mut X264ParamBuf) -> *mut X264EncoderHandle;
type EncoderReconfigFn = unsafe extern "C" fn(*mut X264EncoderHandle, *mut X264ParamBuf) -> c_int;
type EncoderParametersFn = unsafe extern "C" fn(*mut X264EncoderHandle, *mut X264ParamBuf);
type EncoderHeadersFn =
    unsafe extern "C" fn(*mut X264EncoderHandle, *mut *mut X264Nal, *mut c_int) -> c_int;
type EncoderEncodeFn = unsafe extern "C" fn(
    *mut X264EncoderHandle,
    *mut *mut X264Nal,
    *mut c_int,
    *mut X264PictureBuf,
    *mut X264PictureBuf,
) -> c_int;
type EncoderCloseFn = unsafe extern "C" fn(*mut X264EncoderHandle);

/// Supported `X264_BUILD` ABI versions with identical struct layouts, in preference order.
const SUPPORTED_BUILDS: &[(u32, &CStr)] = &[
    (165, c"x264_encoder_open_165"),
    (164, c"x264_encoder_open_164"),
    (163, c"x264_encoder_open_163"),
];

/// Candidate shared-library sonames tried in order via `libc::dlopen`.
///
/// Versioned sonames require their exact matching `x264_encoder_open_<BUILD>` symbol; unversioned
/// `libx264.so` is accepted only if it exports one of `_165`, `_164`, or `_163`.
const LIBX264_CANDIDATES: &[(&str, &CStr, Option<u32>)] = &[
    ("libx264.so.165", c"libx264.so.165", Some(165)),
    ("libx264.so.164", c"libx264.so.164", Some(164)),
    ("libx264.so.163", c"libx264.so.163", Some(163)),
    ("libx264.so", c"libx264.so", None),
];

/// Owned `dlopen` handle and resolved C ABI symbol table for `libx264`.
struct LibX264Api {
    lib: *mut c_void,
    library_name: &'static str,
    api_build: u32,
    param_default_preset: ParamDefaultPresetFn,
    param_parse: ParamParseFn,
    param_apply_profile: ParamApplyProfileFn,
    param_cleanup: Option<ParamCleanupFn>,
    picture_init: PictureInitFn,
    encoder_open: EncoderOpenFn,
    encoder_reconfig: EncoderReconfigFn,
    encoder_parameters: EncoderParametersFn,
    encoder_headers: EncoderHeadersFn,
    encoder_encode: EncoderEncodeFn,
    encoder_close: EncoderCloseFn,
}

impl Drop for LibX264Api {
    fn drop(&mut self) {
        if !self.lib.is_null() {
            // SAFETY: `self.lib` is a valid non-null handle returned by `libc::dlopen`.
            // `X264Encoder::drop` closes any live `x264_t*` handle before `LibX264Api` drops, so
            // no encoder objects or code pointers remain in use when `dlclose` runs.
            unsafe {
                libc::dlclose(self.lib);
            }
            self.lib = null_mut();
        }
    }
}

/// Resolves a required symbol from `lib`, returning `None` if absent.
///
/// # Safety
///
/// `lib` must be a valid non-null `libc::dlopen` handle that remains open while the returned
/// pointer is used.
unsafe fn resolve_symbol(lib: *mut c_void, sym: &CStr) -> Option<*mut c_void> {
    // SAFETY: Caller guarantees `lib` is a valid non-null `dlopen` handle and `sym` is a valid
    // NUL-terminated C string.
    let ptr = unsafe { libc::dlsym(lib, sym.as_ptr()) };
    if ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

/// Resolves the exact verified `x264_encoder_open_<BUILD>` symbol from a loaded `libx264` handle.
///
/// # Safety
///
/// `lib` must be a valid non-null `libc::dlopen` handle.
unsafe fn resolve_open_symbol(
    lib: *mut c_void,
    expected_build: Option<u32>,
) -> Option<(u32, *mut c_void)> {
    for &(build, sym) in SUPPORTED_BUILDS {
        if let Some(expected) = expected_build {
            if build != expected {
                continue;
            }
        }
        // SAFETY: Caller guarantees `lib` is a valid non-null `dlopen` handle.
        if let Some(ptr) = unsafe { resolve_symbol(lib, sym) } {
            return Some((build, ptr));
        }
    }
    None
}

impl LibX264Api {
    fn load() -> Result<Self, CoreError> {
        let mut last_err: Option<String> = None;
        for &(label, c_name, expected_build) in LIBX264_CANDIDATES {
            // SAFETY: `c_name` is a static NUL-terminated `CStr` library soname; `dlopen` returns
            // either a valid shared-object handle or NULL.
            let lib = unsafe { libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if lib.is_null() {
                continue;
            }

            // SAFETY: `lib` was just returned non-null by `dlopen` and remains open here.
            let Some((api_build, open_ptr)) = (unsafe { resolve_open_symbol(lib, expected_build) })
            else {
                // SAFETY: `lib` is a valid non-null `dlopen` handle with no live encoder objects.
                unsafe { libc::dlclose(lib) };
                last_err = Some(format!(
                    "loaded {label} but it does not export a supported ABI symbol (x264_encoder_open_165 / _164 / _163)"
                ));
                continue;
            };

            // SAFETY: `lib` is a valid non-null `dlopen` handle; each symbol name is a static
            // NUL-terminated `CStr` matching the documented `x264.h` C API.
            let resolved = unsafe {
                (
                    resolve_symbol(lib, c"x264_param_default_preset"),
                    resolve_symbol(lib, c"x264_param_parse"),
                    resolve_symbol(lib, c"x264_param_apply_profile"),
                    resolve_symbol(lib, c"x264_param_cleanup"),
                    resolve_symbol(lib, c"x264_picture_init"),
                    resolve_symbol(lib, c"x264_encoder_reconfig"),
                    resolve_symbol(lib, c"x264_encoder_parameters"),
                    resolve_symbol(lib, c"x264_encoder_headers"),
                    resolve_symbol(lib, c"x264_encoder_encode"),
                    resolve_symbol(lib, c"x264_encoder_close"),
                )
            };

            let (
                Some(default_preset_ptr),
                Some(parse_ptr),
                Some(apply_profile_ptr),
                cleanup_ptr,
                Some(picture_init_ptr),
                Some(reconfig_ptr),
                Some(parameters_ptr),
                Some(headers_ptr),
                Some(encode_ptr),
                Some(close_ptr),
            ) = resolved
            else {
                // SAFETY: `lib` is a valid non-null `dlopen` handle with no live encoder objects.
                unsafe { libc::dlclose(lib) };
                last_err = Some(format!(
                    "loaded {label} (build {api_build}) but required x264 C API symbols are missing"
                ));
                continue;
            };

            // SAFETY: Every pointer was resolved non-null from an ABI-verified `libx264`
            // (`X264_BUILD` 163/164/165) and transmuted to the exact C function pointer signature
            // declared in `x264.h`.
            unsafe {
                return Ok(Self {
                    lib,
                    library_name: label,
                    api_build,
                    param_default_preset: std::mem::transmute::<*mut c_void, ParamDefaultPresetFn>(
                        default_preset_ptr,
                    ),
                    param_parse: std::mem::transmute::<*mut c_void, ParamParseFn>(parse_ptr),
                    param_apply_profile: std::mem::transmute::<*mut c_void, ParamApplyProfileFn>(
                        apply_profile_ptr,
                    ),
                    param_cleanup: cleanup_ptr
                        .map(|p| std::mem::transmute::<*mut c_void, ParamCleanupFn>(p)),
                    picture_init: std::mem::transmute::<*mut c_void, PictureInitFn>(
                        picture_init_ptr,
                    ),
                    encoder_open: std::mem::transmute::<*mut c_void, EncoderOpenFn>(open_ptr),
                    encoder_reconfig: std::mem::transmute::<*mut c_void, EncoderReconfigFn>(
                        reconfig_ptr,
                    ),
                    encoder_parameters: std::mem::transmute::<*mut c_void, EncoderParametersFn>(
                        parameters_ptr,
                    ),
                    encoder_headers: std::mem::transmute::<*mut c_void, EncoderHeadersFn>(
                        headers_ptr,
                    ),
                    encoder_encode: std::mem::transmute::<*mut c_void, EncoderEncodeFn>(encode_ptr),
                    encoder_close: std::mem::transmute::<*mut c_void, EncoderCloseFn>(close_ptr),
                });
            }
        }

        Err(CoreError::Encode(last_err.unwrap_or_else(|| {
            "failed to dlopen libx264.so.165 / libx264.so.164 / libx264.so.163 / libx264.so"
                .to_string()
        })))
    }

    fn cleanup_param(&self, param: &mut X264ParamBuf) {
        if let Some(cleanup) = self.param_cleanup {
            // SAFETY: `param` was initialized by `x264_param_default_preset` or
            // `x264_encoder_parameters` (which sets `opaque = NULL`) and is exclusively owned here.
            unsafe {
                cleanup(param);
            }
        }
    }

    fn parse_param_cstr(
        &self,
        param: &mut X264ParamBuf,
        name: &CStr,
        value: &CStr,
    ) -> Result<(), CoreError> {
        // SAFETY: `param` is an initialized 4096-byte `X264ParamBuf`; `name` and `value` are valid
        // NUL-terminated C strings.
        let rc = unsafe { (self.param_parse)(param, name.as_ptr(), value.as_ptr()) };
        if rc != 0 {
            return Err(CoreError::Encode(format!(
                "x264_param_parse({:?}={:?}) failed with code {rc}",
                name.to_string_lossy(),
                value.to_string_lossy()
            )));
        }
        Ok(())
    }

    fn parse_param_str(
        &self,
        param: &mut X264ParamBuf,
        name: &CStr,
        value: &str,
    ) -> Result<(), CoreError> {
        let c_val = CString::new(value).map_err(|_| {
            CoreError::Encode(format!(
                "x264 parameter {:?} value contains interior NUL",
                name.to_string_lossy()
            ))
        })?;
        self.parse_param_cstr(param, name, &c_val)
    }
}

/// Computes a low-latency VBV buffer size in kilobits for target `bitrate_kbps` at `fps`.
///
/// Uses a ~500 ms window (capped to at least 2 frames and 250 kbit) so IDR keyframes stay crisp
/// without stalling Wi-Fi delivery.
#[inline]
fn compute_vbv_bufsize_kbit(bitrate_kbps: u32, fps: u32) -> u32 {
    let half_sec = bitrate_kbps / 2;
    let two_frames = (bitrate_kbps / fps.max(1)).saturating_mul(2);
    half_sec.max(two_frames).max(250)
}

/// Computes a safe sliced-thread count for low-latency encoding without overslicing small canvases.
#[inline]
fn compute_slice_threads(height: u32) -> u32 {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(2);
    let max_by_height = (height / 64).max(1);
    cpus.clamp(1, 6).min(max_by_height)
}

/// Strips a leading Annex-B start code (`00 00 00 01` or `00 00 01`) from a single NAL buffer.
fn strip_annex_b_start_code(nal: &[u8]) -> &[u8] {
    if nal.len() >= 4 && nal[0] == 0 && nal[1] == 0 && nal[2] == 0 && nal[3] == 1 {
        &nal[4..]
    } else if nal.len() >= 3 && nal[0] == 0 && nal[1] == 0 && nal[2] == 1 {
        &nal[3..]
    } else {
        nal
    }
}

/// Software H.264 Constrained Baseline encoder backed by runtime `dlopen` of `libx264`
/// (`X264_BUILD` 165 / 164 / 163), configured in `veryfast` + `zerolatency` mode with BT.709 VUI
/// and even-dimension CPU letterboxing.
pub struct X264Encoder {
    encoder: *mut X264EncoderHandle,
    // Declared AFTER `encoder` so drop order closes `encoder` before `dlclose` even on unwind,
    // reinforced explicitly in `Drop::drop`.
    api: LibX264Api,
    width: u32,
    height: u32,
    fps: u32,
    bitrate_bps: u32,
    gop_size: u32,
    frame_counter: u64,
    y_plane: Vec<u8>,
    u_plane: Vec<u8>,
    v_plane: Vec<u8>,
    bitstream_scratch: Vec<u8>,
    last_sps: Vec<u8>,
    last_pps: Vec<u8>,
    has_last_frame: bool,
    avcc_record: Option<Vec<u8>>,
}

// SAFETY: `X264Encoder` exclusively owns its `x264_t*` instance (`encoder`) and `dlopen` handle
// (`api`). `libx264` encoder instances have no thread affinity as long as all API calls are
// serialized through `&mut self` (and `X264Encoder` is `!Sync`), so moving ownership across
// threads (into `LinuxCastPipeline`'s dedicated encoder worker thread) is sound.
unsafe impl Send for X264Encoder {}

impl Drop for X264Encoder {
    fn drop(&mut self) {
        if !self.encoder.is_null() {
            // SAFETY: `self.encoder` was created via `(self.api.encoder_open)` and has not yet
            // been closed; `self.api` is still alive so `libx264` remains mapped during close.
            unsafe {
                (self.api.encoder_close)(self.encoder);
            }
            self.encoder = null_mut();
        }
    }
}

impl X264Encoder {
    /// Dynamically opens an ABI-verified `libx264` (`165`, `164`, or `163`) and initializes
    /// zero-latency Constrained Baseline H.264 encoding (`bframes=0`, `repeat-headers=1`,
    /// `annexb=1`, BT.709 limited-range VUI).
    pub fn open(cfg: EncoderConfig) -> Result<Self, CoreError> {
        let api = LibX264Api::load()?;

        let (width, height) = cfg.even_dimensions();
        let fps = cfg.fps.clamp(1, 60);
        let bitrate_bps = cfg.bitrate_bps.clamp(MIN_BITRATE_BPS, MAX_BITRATE_BPS);
        let bitrate_kbps = (bitrate_bps / 1000).max(MIN_BITRATE_BPS / 1000);
        let vbv_buf_kbit = compute_vbv_bufsize_kbit(bitrate_kbps, fps);
        let gop_size = cfg.gop_size.max(1);
        let threads = compute_slice_threads(height);

        let mut param = X264ParamBuf::zeroed();
        // SAFETY: `param` is a 16-byte-aligned 4096-byte buffer (4x `sizeof(x264_param_t)`),
        // and `"veryfast"` / `"zerolatency"` are static NUL-terminated C strings.
        let preset_rc = unsafe {
            (api.param_default_preset)(&mut param, c"veryfast".as_ptr(), c"zerolatency".as_ptr())
        };
        if preset_rc != 0 {
            return Err(CoreError::Encode(format!(
                "x264_param_default_preset(veryfast, zerolatency) failed with code {preset_rc}"
            )));
        }

        // Set the fixed pointer-free head geometry/colorspace fields verified across builds 163..=165.
        param.head.i_width = width as c_int;
        param.head.i_height = height as c_int;
        param.head.i_csp = X264_CSP_I420;
        param.head.i_bitdepth = 8;

        // Configure all remaining rate-control, GOP, muxing, threading, logging, and VUI options
        // by string name via `x264_param_parse` so deep struct offsets are never hardcoded.
        let parse_res = (|| -> Result<(), CoreError> {
            api.parse_param_cstr(&mut param, c"log", c"-1")?;
            api.parse_param_str(&mut param, c"fps", &format!("{fps}/1"))?;
            api.parse_param_cstr(&mut param, c"force-cfr", c"1")?;
            api.parse_param_str(&mut param, c"bitrate", &bitrate_kbps.to_string())?;
            api.parse_param_str(&mut param, c"vbv-maxrate", &bitrate_kbps.to_string())?;
            api.parse_param_str(&mut param, c"vbv-bufsize", &vbv_buf_kbit.to_string())?;
            api.parse_param_cstr(&mut param, c"filler", c"0")?;
            api.parse_param_cstr(&mut param, c"nal-hrd", c"none")?;
            api.parse_param_str(&mut param, c"keyint", &gop_size.to_string())?;
            api.parse_param_cstr(&mut param, c"min-keyint", c"1")?;
            api.parse_param_cstr(&mut param, c"scenecut", c"0")?;
            api.parse_param_cstr(&mut param, c"bframes", c"0")?;
            api.parse_param_cstr(&mut param, c"ref", c"1")?;
            api.parse_param_cstr(&mut param, c"repeat-headers", c"1")?;
            api.parse_param_cstr(&mut param, c"annexb", c"1")?;
            api.parse_param_cstr(&mut param, c"aud", c"0")?;
            api.parse_param_cstr(&mut param, c"sliced-threads", c"1")?;
            api.parse_param_str(&mut param, c"threads", &threads.to_string())?;
            api.parse_param_cstr(&mut param, c"colorprim", c"bt709")?;
            api.parse_param_cstr(&mut param, c"transfer", c"bt709")?;
            api.parse_param_cstr(&mut param, c"colormatrix", c"bt709")?;
            api.parse_param_cstr(&mut param, c"fullrange", c"off")?;
            Ok(())
        })();
        if let Err(err) = parse_res {
            api.cleanup_param(&mut param);
            return Err(err);
        }

        // Enforce Constrained Baseline (`profile_idc = 66`, `constraint_set0 = 1`,
        // `constraint_set1 = 1`, CAVLC, zero B-frames, zero 8x8dct) for universal instant
        // VideoToolbox / hardware decode compatibility.
        // SAFETY: `param` is an initialized `X264ParamBuf` and `"baseline"` is a static
        // NUL-terminated C string supported by `x264_param_apply_profile`.
        let prof_rc = unsafe { (api.param_apply_profile)(&mut param, c"baseline".as_ptr()) };
        if prof_rc != 0 {
            api.cleanup_param(&mut param);
            return Err(CoreError::Encode(format!(
                "x264_param_apply_profile(baseline) failed with code {prof_rc}"
            )));
        }

        // SAFETY: `param` is fully configured for 8-bit I420 Constrained Baseline and
        // `api.encoder_open` is the exact `x264_encoder_open_<BUILD>` symbol matching this ABI.
        let encoder = unsafe { (api.encoder_open)(&mut param) };
        api.cleanup_param(&mut param);
        if encoder.is_null() {
            return Err(CoreError::Encode(format!(
                "x264_encoder_open_{} returned NULL for {width}x{height}@{fps}",
                api.api_build
            )));
        }

        let mut last_sps = Vec::new();
        let mut last_pps = Vec::new();
        let mut avcc_record = None;

        // Eagerly extract SPS/PPS via `x264_encoder_headers` so `avcc_record()` is immediately
        // populated before the first frame (matching `VaApiEncoder`).
        let mut hdr_nals_ptr: *mut X264Nal = null_mut();
        let mut hdr_nal_count: c_int = 0;
        // SAFETY: `encoder` is a freshly opened non-null `x264_t*`; out-pointers are valid and
        // writable; returned NAL buffers remain valid until the next `x264_encoder_*` call.
        let hdr_bytes =
            unsafe { (api.encoder_headers)(encoder, &mut hdr_nals_ptr, &mut hdr_nal_count) };
        if hdr_bytes > 0 && hdr_nal_count > 0 && !hdr_nals_ptr.is_null() {
            // SAFETY: `x264_encoder_headers` returned positive byte count and `hdr_nal_count > 0`
            // valid contiguous `X264Nal` entries owned by `encoder` until the next encode call.
            let nals = unsafe { std::slice::from_raw_parts(hdr_nals_ptr, hdr_nal_count as usize) };
            for nal in nals {
                if nal.p_payload.is_null() || nal.i_payload <= 0 {
                    continue;
                }
                // SAFETY: `nal.p_payload` is non-null and holds `nal.i_payload` valid bytes owned
                // by `encoder` until the next encode call.
                let raw =
                    unsafe { std::slice::from_raw_parts(nal.p_payload, nal.i_payload as usize) };
                let body = strip_annex_b_start_code(raw);
                if nal.i_type == NAL_SPS && !body.is_empty() {
                    last_sps.clear();
                    last_sps.extend_from_slice(body);
                } else if nal.i_type == NAL_PPS && !body.is_empty() {
                    last_pps.clear();
                    last_pps.extend_from_slice(body);
                }
            }
            if !last_sps.is_empty() && !last_pps.is_empty() {
                avcc_record = Some(build_avcc_record(&last_sps, &last_pps, true));
            }
        }

        let y_len = (width * height) as usize;
        let uv_len = ((width / 2) * (height / 2)) as usize;

        Ok(Self {
            encoder,
            api,
            width,
            height,
            fps,
            bitrate_bps,
            gop_size,
            frame_counter: 0,
            y_plane: vec![16u8; y_len],
            u_plane: vec![128u8; uv_len],
            v_plane: vec![128u8; uv_len],
            bitstream_scratch: Vec::with_capacity(128 * 1024),
            last_sps,
            last_pps,
            has_last_frame: false,
            avcc_record,
        })
    }

    /// Returns the resolved `X264_BUILD` ABI version (`165`, `164`, or `163`).
    pub fn api_build(&self) -> u32 {
        self.api.api_build
    }

    /// Returns the loaded `libx264` soname (e.g. `"libx264.so.165"`).
    pub fn library_name(&self) -> &'static str {
        self.api.library_name
    }

    /// Dynamically updates target CBR/VBV bitrate via `x264_encoder_reconfig`.
    pub fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
        let clamped_bps = bitrate_bps.clamp(MIN_BITRATE_BPS, MAX_BITRATE_BPS);
        if clamped_bps == self.bitrate_bps {
            return Ok(());
        }
        let bitrate_kbps = (clamped_bps / 1000).max(MIN_BITRATE_BPS / 1000);
        let vbv_buf_kbit = compute_vbv_bufsize_kbit(bitrate_kbps, self.fps);

        let mut param = X264ParamBuf::zeroed();
        // SAFETY: `self.encoder` is an open, exclusively owned `x264_t*`, and `param` is a
        // 16-byte-aligned 4096-byte writable buffer (`x264_encoder_parameters` copies internal
        // parameters and zeroes `param->opaque`).
        unsafe {
            (self.api.encoder_parameters)(self.encoder, &mut param);
        }

        let parse_res = (|| -> Result<(), CoreError> {
            self.api
                .parse_param_str(&mut param, c"bitrate", &bitrate_kbps.to_string())?;
            self.api
                .parse_param_str(&mut param, c"vbv-maxrate", &bitrate_kbps.to_string())?;
            self.api
                .parse_param_str(&mut param, c"vbv-bufsize", &vbv_buf_kbit.to_string())?;
            Ok(())
        })();
        if let Err(err) = parse_res {
            self.api.cleanup_param(&mut param);
            return Err(err);
        }

        // SAFETY: `self.encoder` is exclusively owned via `&mut self` and `param` was populated by
        // `x264_encoder_parameters` with updated CBR VBV fields supported by
        // `x264_encoder_reconfig`.
        let rc = unsafe { (self.api.encoder_reconfig)(self.encoder, &mut param) };
        self.api.cleanup_param(&mut param);
        if rc < 0 {
            return Err(CoreError::Encode(format!(
                "x264_encoder_reconfig(bitrate={bitrate_kbps} kbps) failed with code {rc}"
            )));
        }

        self.bitrate_bps = clamped_bps;
        Ok(())
    }

    fn encode_cached_i420(
        &mut self,
        pts_ns: u64,
        force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError> {
        let want_idr = force_idr
            || self.frame_counter == 0
            || self.frame_counter.is_multiple_of(u64::from(self.gop_size));

        let mut pic_in = X264PictureBuf::zeroed();
        let mut pic_out = X264PictureBuf::zeroed();
        // SAFETY: `pic_in` and `pic_out` are 16-byte-aligned 512-byte buffers (over 2x
        // `sizeof(x264_picture_t)` in builds 163..=165).
        unsafe {
            (self.api.picture_init)(&mut pic_in);
            (self.api.picture_init)(&mut pic_out);
        }

        pic_in.head.i_type = if want_idr {
            X264_TYPE_IDR
        } else {
            X264_TYPE_AUTO
        };
        pic_in.head.i_qpplus1 = X264_QP_AUTO;
        pic_in.head.i_pts = self.frame_counter as i64;
        pic_in.head.img.i_csp = X264_CSP_I420;
        pic_in.head.img.i_plane = 3;
        pic_in.head.img.i_stride = [
            self.width as c_int,
            (self.width / 2) as c_int,
            (self.width / 2) as c_int,
            0,
        ];
        pic_in.head.img.plane = [
            self.y_plane.as_mut_ptr(),
            self.u_plane.as_mut_ptr(),
            self.v_plane.as_mut_ptr(),
            null_mut(),
        ];

        let mut nals_ptr: *mut X264Nal = null_mut();
        let mut nal_count: c_int = 0;
        // SAFETY: `self.encoder` is an open `x264_t*` exclusively borrowed via `&mut self`;
        // `pic_in` points to live `y_plane`/`u_plane`/`v_plane` buffers sized for `width x height`
        // planar I420; `pic_out`, `nals_ptr`, and `nal_count` are valid writable out-pointers.
        let frame_size = unsafe {
            (self.api.encoder_encode)(
                self.encoder,
                &mut nals_ptr,
                &mut nal_count,
                &mut pic_in,
                &mut pic_out,
            )
        };
        if frame_size < 0 {
            return Err(CoreError::Encode(format!(
                "x264_encoder_encode failed with code {frame_size}"
            )));
        }
        if frame_size == 0 || nal_count <= 0 || nals_ptr.is_null() {
            return Err(CoreError::Encode(
                "x264_encoder_encode produced zero NAL units in zerolatency mode".to_string(),
            ));
        }

        self.bitstream_scratch.clear();
        let needed = frame_size as usize;
        if needed > self.bitstream_scratch.capacity() {
            self.bitstream_scratch.reserve(needed);
        }

        // SAFETY: `x264_encoder_encode` succeeded with `nal_count > 0` and non-null `nals_ptr`;
        // the `X264Nal` array and each `p_payload` buffer remain valid until the next
        // `x264_encoder_encode` / `x264_encoder_headers` / `x264_encoder_close` call.
        let nals = unsafe { std::slice::from_raw_parts(nals_ptr, nal_count as usize) };
        for nal in nals {
            if nal.p_payload.is_null() || nal.i_payload <= 0 {
                continue;
            }
            // SAFETY: `nal.p_payload` was checked non-null and holds `nal.i_payload` Annex-B bytes.
            let raw_nal =
                unsafe { std::slice::from_raw_parts(nal.p_payload, nal.i_payload as usize) };
            self.bitstream_scratch.extend_from_slice(raw_nal);
        }

        let norm = normalize_annex_b_to_avcc_borrowed(&self.bitstream_scratch)?;
        let mut avcc_changed = false;
        if let (Some(sps), Some(pps)) = (norm.sps, norm.pps) {
            if self.avcc_record.is_none()
                || sps != self.last_sps.as_slice()
                || pps != self.last_pps.as_slice()
            {
                self.last_sps.clear();
                self.last_sps.extend_from_slice(sps);
                self.last_pps.clear();
                self.last_pps.extend_from_slice(pps);
                self.avcc_record = Some(build_avcc_record(sps, pps, true));
                avcc_changed = true;
            }
        }

        self.frame_counter = self.frame_counter.saturating_add(1);
        let is_keyframe = norm.is_idr || pic_out.head.b_keyframe != 0;
        Ok(EncodedAccessUnit {
            pts_ns,
            width: self.width,
            height: self.height,
            is_keyframe,
            avcc_record: if is_keyframe || avcc_changed {
                self.avcc_record.clone()
            } else {
                None
            },
            avcc_payload: norm.avcc_payload,
        })
    }
}

impl H264VideoEncoder for X264Encoder {
    fn backend(&self) -> LinuxCodecBackend {
        LinuxCodecBackend::X264Fallback
    }

    fn driver_label(&self) -> String {
        "libx264 Software".to_string()
    }

    fn canvas_dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn avcc_record(&self) -> Option<&[u8]> {
        self.avcc_record.as_deref()
    }

    fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
        X264Encoder::update_bitrate(self, bitrate_bps)
    }

    fn encode_frame(
        &mut self,
        frame: &CapturedVideoFrame,
        force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError> {
        match &frame.buffer {
            VideoInputBuffer::SystemMemory { data, stride } => {
                let mut canvas = I420Canvas {
                    width: self.width,
                    height: self.height,
                    y_plane: &mut self.y_plane,
                    u_plane: &mut self.u_plane,
                    v_plane: &mut self.v_plane,
                };
                letterbox_into_i420(
                    frame.width,
                    frame.height,
                    frame.pixel_format,
                    data,
                    *stride,
                    &mut canvas,
                );
                self.has_last_frame = true;
                self.encode_cached_i420(frame.pts_ns, force_idr)
            }
            VideoInputBuffer::DmaBuf { .. } => Err(CoreError::Encode(
                "libx264 software fallback requires SystemMemory (MemFd) buffers, not DMA-BUF"
                    .to_string(),
            )),
        }
    }

    fn repeat_last_frame(
        &mut self,
        pts_ns: u64,
        force_idr: bool,
    ) -> Result<Option<EncodedAccessUnit>, CoreError> {
        if !self.has_last_frame {
            return Ok(None);
        }
        self.encode_cached_i420(pts_ns, force_idr).map(Some)
    }
}

/// Probes whether an ABI-compatible `libx264` (`165`, `164`, or `163`) can be `dlopen`ed on this
/// host without allocating an encoder instance.
pub fn probe_x264_diagnostics() -> X264Diagnostics {
    match LibX264Api::load() {
        Ok(api) => X264Diagnostics {
            available: true,
            library_name: Some(api.library_name.to_string()),
            api_build: Some(api.api_build),
        },
        Err(_) => X264Diagnostics::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};
    use throwbeam_core::PixelFormat;

    /// Parses all 4-byte Big-Endian AVCC length-prefixed NAL units from `avcc_payload`, verifying
    /// exact framing and returning their `(nal_type, body_len)` pairs.
    fn parse_avcc_nalus(payload: &[u8]) -> Vec<(u8, usize)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < payload.len() {
            assert!(
                pos + 4 <= payload.len(),
                "truncated AVCC NALU length prefix at offset {pos}"
            );
            let len = u32::from_be_bytes([
                payload[pos],
                payload[pos + 1],
                payload[pos + 2],
                payload[pos + 3],
            ]) as usize;
            pos += 4;
            assert!(len > 0, "zero-length AVCC NALU at offset {pos}");
            assert!(
                pos + len <= payload.len(),
                "AVCC NALU length {len} exceeds payload tail {} at offset {pos}",
                payload.len() - pos
            );
            let nal_type = payload[pos] & 0x1F;
            out.push((nal_type, len));
            pos += len;
        }
        assert_eq!(pos, payload.len());
        out
    }

    /// Parses SPS and PPS from an ISO/IEC 14496-15 `avcC` record (with 4-byte Apple TV trailer).
    fn extract_sps_pps_from_avcc(avcc: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert!(avcc.len() >= 15, "avcC record too short: {}", avcc.len());
        assert_eq!(avcc[0], 1, "avcC configurationVersion must be 1");
        let num_sps = avcc[5] & 0x1F;
        assert_eq!(num_sps, 1, "expected 1 SPS in avcC");
        let sps_len = u16::from_be_bytes([avcc[6], avcc[7]]) as usize;
        let sps_end = 8 + sps_len;
        let sps = avcc[8..sps_end].to_vec();
        let num_pps = avcc[sps_end];
        assert_eq!(num_pps, 1, "expected 1 PPS in avcC");
        let pps_len = u16::from_be_bytes([avcc[sps_end + 1], avcc[sps_end + 2]]) as usize;
        let pps_start = sps_end + 3;
        let pps = avcc[pps_start..pps_start + pps_len].to_vec();
        (sps, pps)
    }

    #[test]
    fn test_x264_abi_struct_layouts_match_builds_163_164_165() {
        // Verified against upstream VideoLAN x264.h (X264_BUILD 163/164/165) and ELF disassembly.
        assert_eq!(offset_of!(X264ParamHead, cpu), 0x00);
        assert_eq!(offset_of!(X264ParamHead, i_threads), 0x04);
        assert_eq!(offset_of!(X264ParamHead, i_sync_lookahead), 0x18);
        assert_eq!(offset_of!(X264ParamHead, i_width), 0x1C);
        assert_eq!(offset_of!(X264ParamHead, i_height), 0x20);
        assert_eq!(offset_of!(X264ParamHead, i_csp), 0x24);
        assert_eq!(offset_of!(X264ParamHead, i_bitdepth), 0x28);
        assert_eq!(offset_of!(X264ParamHead, i_level_idc), 0x2C);
        assert_eq!(size_of::<X264ParamHead>(), 0x38);
        assert_eq!(size_of::<X264ParamBuf>(), X264_PARAM_BUF_BYTES);
        assert_eq!(align_of::<X264ParamBuf>(), 16);

        assert_eq!(offset_of!(X264PictureHead, i_type), 0x00);
        assert_eq!(offset_of!(X264PictureHead, i_qpplus1), 0x04);
        assert_eq!(offset_of!(X264PictureHead, i_pic_struct), 0x08);
        assert_eq!(offset_of!(X264PictureHead, b_keyframe), 0x0C);
        assert_eq!(offset_of!(X264PictureHead, i_pts), 0x10);
        assert_eq!(offset_of!(X264PictureHead, i_dts), 0x18);
        assert_eq!(offset_of!(X264PictureHead, param), 0x20);
        assert_eq!(offset_of!(X264PictureHead, img), 0x28);
        assert_eq!(size_of::<X264PictureBuf>(), X264_PICTURE_BUF_BYTES);
        assert_eq!(align_of::<X264PictureBuf>(), 16);

        assert_eq!(offset_of!(X264Image, i_csp), 0x00);
        assert_eq!(offset_of!(X264Image, i_plane), 0x04);
        assert_eq!(offset_of!(X264Image, i_stride), 0x08);
        assert_eq!(offset_of!(X264Image, plane), 0x18);

        assert_eq!(offset_of!(X264Nal, i_ref_idc), 0x00);
        assert_eq!(offset_of!(X264Nal, i_type), 0x04);
        assert_eq!(offset_of!(X264Nal, b_long_startcode), 0x08);
        assert_eq!(offset_of!(X264Nal, i_payload), 0x14);
        assert_eq!(offset_of!(X264Nal, p_payload), 0x18);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<X264Image>(), 0x38);
            assert_eq!(size_of::<X264PictureHead>(), 0x60);
            assert_eq!(size_of::<X264Nal>(), 0x28);
        }
    }

    #[test]
    fn test_x264_runtime_dlopen_encode_bgra_nv12_forced_idr_and_bitrate_reconfig() {
        let diag = probe_x264_diagnostics();
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_500_000,
            gop_size: 60,
        };
        let mut enc = match X264Encoder::open(cfg) {
            Ok(enc) => enc,
            Err(e) => {
                assert!(!diag.available);
                eprintln!("[skip] libx264 smoke test skipped (libx264 unavailable): {e}");
                return;
            }
        };

        assert!(diag.available);
        assert_eq!(diag.api_build, Some(enc.api_build()));
        assert_eq!(enc.backend(), LinuxCodecBackend::X264Fallback);
        assert_eq!(enc.canvas_dimensions(), (640, 360));
        assert!(
            enc.avcc_record().is_some(),
            "avcC must be eagerly populated via x264_encoder_headers"
        );

        // 1. Frame 0: Odd-dimension BGRA input (501x333) -> letterboxed IDR with avcC
        let bgra_w = 501u32;
        let bgra_h = 333u32;
        let mut bgra = vec![0u8; (bgra_w * bgra_h * 4) as usize];
        for y in 0..bgra_h {
            for x in 0..bgra_w {
                let idx = ((y * bgra_w + x) * 4) as usize;
                bgra[idx] = ((x * 255) / bgra_w) as u8; // B
                bgra[idx + 1] = ((y * 255) / bgra_h) as u8; // G
                bgra[idx + 2] = 0xC8; // R
                bgra[idx + 3] = 0xFF; // A
            }
        }
        let bgra_frame = CapturedVideoFrame {
            sequence: 0,
            width: bgra_w,
            height: bgra_h,
            pts_ns: 0,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: bgra,
                stride: bgra_w * 4,
            },
        };

        let au0 = enc
            .encode_frame(&bgra_frame, false)
            .expect("x264 frame 0 IDR");
        assert!(au0.is_keyframe);
        assert_eq!((au0.width, au0.height), (640, 360));
        let avcc0 = au0.avcc_record.as_deref().expect("IDR must carry avcC");
        let (sps, pps) = extract_sps_pps_from_avcc(avcc0);
        assert_eq!(sps[0] & 0x1F, 7, "SPS NALU type");
        assert_eq!(
            sps[1], 66,
            "SPS profile_idc must be Constrained Baseline (66)"
        );
        assert_eq!(
            sps[2] & 0xC0,
            0xC0,
            "SPS constraint_set0 + constraint_set1 must be set"
        );
        assert_eq!(pps[0] & 0x1F, 8, "PPS NALU type");
        let nalus0 = parse_avcc_nalus(&au0.avcc_payload);
        assert!(!nalus0.is_empty());
        assert!(
            nalus0.iter().all(|&(ty, _)| ty == 5),
            "IDR AVCC payload must contain only IDR slice NALUs (type 5), got {nalus0:?}"
        );

        // 2. Frame 1: NV12 input (640x360) -> P-frame (non-IDR, no redundant avcC)
        let nv12_w = 640u32;
        let nv12_h = 360u32;
        let y_bytes = (nv12_w * nv12_h) as usize;
        let uv_bytes = y_bytes / 2;
        let mut nv12 = vec![0u8; y_bytes + uv_bytes];
        for y in 0..nv12_h {
            for x in 0..nv12_w {
                nv12[(y * nv12_w + x) as usize] = (16 + ((x + y) % 210)) as u8;
            }
        }
        for i in (0..uv_bytes).step_by(2) {
            nv12[y_bytes + i] = 96; // U
            nv12[y_bytes + i + 1] = 160; // V
        }
        let nv12_frame = CapturedVideoFrame {
            sequence: 1,
            width: nv12_w,
            height: nv12_h,
            pts_ns: 33_333_333,
            pixel_format: PixelFormat::Nv12,
            buffer: VideoInputBuffer::SystemMemory {
                data: nv12,
                stride: nv12_w,
            },
        };

        let au1 = enc
            .encode_frame(&nv12_frame, false)
            .expect("x264 frame 1 P");
        assert!(!au1.is_keyframe);
        assert!(au1.avcc_record.is_none());
        let nalus1 = parse_avcc_nalus(&au1.avcc_payload);
        assert!(!nalus1.is_empty());
        assert!(
            nalus1.iter().all(|&(ty, _)| ty == 1),
            "P-frame AVCC payload must contain non-IDR slices (type 1), got {nalus1:?}"
        );

        // 3. Dynamic bitrate update via x264_encoder_reconfig
        enc.update_bitrate(4_000_000)
            .expect("x264 bitrate reconfig");

        // 4. Frame 2: Forced IDR via X264_TYPE_IDR
        let au2 = enc
            .encode_frame(&nv12_frame, true)
            .expect("x264 frame 2 forced IDR");
        assert!(au2.is_keyframe);
        assert!(au2.avcc_record.is_some());
        let nalus2 = parse_avcc_nalus(&au2.avcc_payload);
        assert!(nalus2.iter().all(|&(ty, _)| ty == 5));

        // 5. Frame 3: Static-screen keepalive repeat_last_frame
        let au3 = enc
            .repeat_last_frame(100_000_000, false)
            .expect("x264 repeat")
            .expect("cached I420 frame");
        assert!(!au3.is_keyframe);
        assert_eq!(au3.pts_ns, 100_000_000);
        let nalus3 = parse_avcc_nalus(&au3.avcc_payload);
        assert!(nalus3.iter().all(|&(ty, _)| ty == 1));
    }

    #[test]
    fn test_x264_avcc_stream_decodes_cleanly_with_ffmpeg_when_present() {
        let cfg = EncoderConfig {
            width: 320,
            height: 192,
            fps: 30,
            bitrate_bps: 1_500_000,
            gop_size: 30,
        };
        let mut enc = match X264Encoder::open(cfg) {
            Ok(enc) => enc,
            Err(_) => return,
        };

        // Reconstruct an Annex-B elementary stream from the encoder's AVCC SPS/PPS + 6 frames
        // (IDR + P + P + forced IDR + P + repeat) and validate with `ffmpeg` if installed.
        let mut annex_b = Vec::new();
        let w = 320u32;
        let h = 192u32;

        for idx in 0u64..5 {
            let mut bgra = vec![0u8; (w * h * 4) as usize];
            if idx == 0 {
                // Frame 0: solid BT.709 red (B=30, G=30, R=220) so decoded Y/U/V verifies exact
                // channel order, chroma planes, and stride (Y~77, U~109, V~211).
                for px in bgra.as_chunks_mut::<4>().0 {
                    px[0] = 30;
                    px[1] = 30;
                    px[2] = 220;
                    px[3] = 255;
                }
            } else {
                for y in 0..h {
                    for x in 0..w {
                        let p = ((y * w + x) * 4) as usize;
                        bgra[p] = ((x + (idx as u32) * 17) & 0xFF) as u8;
                        bgra[p + 1] = ((y * 2) & 0xFF) as u8;
                        bgra[p + 2] = 0xA0;
                        bgra[p + 3] = 0xFF;
                    }
                }
            }
            let frame = CapturedVideoFrame {
                sequence: idx,
                width: w,
                height: h,
                pts_ns: idx * 33_333_333,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: bgra,
                    stride: w * 4,
                },
            };
            let au = enc.encode_frame(&frame, idx == 3).expect("encode frame");
            if let Some(avcc) = au.avcc_record.as_deref() {
                let (sps, pps) = extract_sps_pps_from_avcc(avcc);
                annex_b.extend_from_slice(&[0, 0, 0, 1]);
                annex_b.extend_from_slice(&sps);
                annex_b.extend_from_slice(&[0, 0, 0, 1]);
                annex_b.extend_from_slice(&pps);
            }
            let mut pos = 0usize;
            while pos < au.avcc_payload.len() {
                let len = u32::from_be_bytes([
                    au.avcc_payload[pos],
                    au.avcc_payload[pos + 1],
                    au.avcc_payload[pos + 2],
                    au.avcc_payload[pos + 3],
                ]) as usize;
                pos += 4;
                annex_b.extend_from_slice(&[0, 0, 0, 1]);
                annex_b.extend_from_slice(&au.avcc_payload[pos..pos + len]);
                pos += len;
            }
        }
        let rep = enc
            .repeat_last_frame(5 * 33_333_333, false)
            .expect("repeat")
            .expect("cached frame");
        let mut pos = 0usize;
        while pos < rep.avcc_payload.len() {
            let len = u32::from_be_bytes([
                rep.avcc_payload[pos],
                rep.avcc_payload[pos + 1],
                rep.avcc_payload[pos + 2],
                rep.avcc_payload[pos + 3],
            ]) as usize;
            pos += 4;
            annex_b.extend_from_slice(&[0, 0, 0, 1]);
            annex_b.extend_from_slice(&rep.avcc_payload[pos..pos + len]);
            pos += len;
        }

        // Feed elementary stream to `ffmpeg` and verify all 6 frames decode cleanly into raw
        // 320x192 yuv420p pixels with zero warnings/errors.
        let Ok(mut child) = std::process::Command::new("ffmpeg")
            .args([
                "-v", "error", "-f", "h264", "-i", "pipe:0", "-f", "rawvideo", "-pix_fmt",
                "yuv420p", "pipe:1",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        else {
            return;
        };
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin.write_all(&annex_b).expect("write h264 to ffmpeg");
        }
        let out = child.wait_with_output().expect("wait ffmpeg");
        assert!(
            out.status.success(),
            "ffmpeg failed to decode libx264 output: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "ffmpeg reported decode errors/warnings on libx264 stream: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let expected_raw_bytes = 6 * (w as usize) * (h as usize) * 3 / 2;
        assert_eq!(
            out.stdout.len(),
            expected_raw_bytes,
            "expected 6 decoded 320x192 yuv420p frames ({expected_raw_bytes} bytes), got {}",
            out.stdout.len()
        );
        // Verify decoded Frame 0 center pixel matches BT.709 red (proves stride, channel order,
        // and U/V plane alignment survived encode -> AVCC -> Annex-B -> ffmpeg decode intact).
        let y_size = (w * h) as usize;
        let uv_size = y_size / 4;
        let center_y = out.stdout[((h / 2) * w + (w / 2)) as usize];
        let center_u = out.stdout[y_size + (((h / 4) * (w / 2)) + (w / 4)) as usize];
        let center_v = out.stdout[y_size + uv_size + (((h / 4) * (w / 2)) + (w / 4)) as usize];
        assert!(
            (65..=90).contains(&center_y),
            "decoded Frame 0 Y expected ~77, got {center_y}"
        );
        assert!(
            (95..=120).contains(&center_u),
            "decoded Frame 0 U expected ~109, got {center_u}"
        );
        assert!(
            (195..=225).contains(&center_v),
            "decoded Frame 0 V expected ~211, got {center_v}"
        );

        // Verify H.264 stream metadata via `ffprobe` if installed.
        if let Ok(mut probe) = std::process::Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=codec_name,profile,width,height,pix_fmt,color_range,color_space,color_transfer,color_primaries",
                "-of",
                "default=noprint_wrappers=1",
                "-f",
                "h264",
                "pipe:0",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = probe.stdin.take() {
                use std::io::Write;
                stdin.write_all(&annex_b).expect("write h264 to ffprobe");
            }
            let pout = probe.wait_with_output().expect("wait ffprobe");
            assert!(
                pout.status.success(),
                "ffprobe failed: {}",
                String::from_utf8_lossy(&pout.stderr)
            );
            let meta = String::from_utf8_lossy(&pout.stdout);
            assert!(meta.contains("codec_name=h264"), "meta:\n{meta}");
            assert!(
                meta.contains("profile=Constrained Baseline"),
                "meta:\n{meta}"
            );
            assert!(meta.contains("width=320"), "meta:\n{meta}");
            assert!(meta.contains("height=192"), "meta:\n{meta}");
            assert!(meta.contains("pix_fmt=yuv420p"), "meta:\n{meta}");
            assert!(meta.contains("color_range=tv"), "meta:\n{meta}");
            assert!(meta.contains("color_space=bt709"), "meta:\n{meta}");
            assert!(meta.contains("color_transfer=bt709"), "meta:\n{meta}");
            assert!(meta.contains("color_primaries=bt709"), "meta:\n{meta}");
        }
    }
}
