// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runtime-loaded Cisco BSD-licensed `libopenh264` software H.264 encoder fallback.
//!
//! Dynamically opens `libopenh264.so.8` (`OpenH264 >= 2.6`, or unversioned `libopenh264.so`
//! after verifying `WelsGetCodecVersion` reports `2.6+`) via `dlopen`, drives the Linux Itanium
//! C++ ABI `ISVCEncoder` virtual table in low-delay Constrained Baseline mode
//! (`skip_frames = false`), performs CPU BT.709 letterboxing into I420 planes, and normalizes
//! output NALUs into 4-byte AVCC access units.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{c_char, c_int, c_uchar, c_void, CStr};
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};
use throwbeam_core::{build_avcc_record, CoreError, PixelFormat};

use crate::LinuxCodecBackend;

use super::{
    clamp_encoder_bitrate_bps, letterbox_into_i420, normalize_annex_b_to_avcc_borrowed,
    CapturedVideoFrame, EncodedAccessUnit, EncoderConfig, H264VideoEncoder, I420Canvas,
    VideoInputBuffer,
};

// ============================================================================
// Runtime dlopen Cisco BSD-licensed libopenh264.so.8 (OpenH264 >= 2.6 C++ ABI)
// ============================================================================

const CAMERA_VIDEO_REAL_TIME: c_int = 0;
const RC_BITRATE_MODE: c_int = 1;
const VIDEO_FORMAT_I420: c_int = 23;

// ENCODER_OPTION values (codec_app_def.h, OpenH264 2.x)
const ENCODER_OPTION_IDR_INTERVAL: c_int = 1;
const ENCODER_OPTION_BITRATE: c_int = 5;
const ENCODER_OPTION_MAX_BITRATE: c_int = 6;
const ENCODER_OPTION_RC_FRAME_SKIP: c_int = 9;

// LAYER_NUM::SPATIAL_LAYER_ALL (codec_app_def.h, OpenH264 2.x)
const SPATIAL_LAYER_ALL: c_int = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SBitrateInfo {
    iLayer: c_int,
    iBitrate: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SEncParamBase {
    iUsageType: c_int,
    iPicWidth: c_int,
    iPicHeight: c_int,
    iTargetBitrate: c_int,
    iRCMode: c_int,
    fMaxFrameRate: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SSourcePicture {
    iColorFormat: c_int,
    iStride: [c_int; 4],
    pData: [*mut c_uchar; 4],
    iPicWidth: c_int,
    iPicHeight: c_int,
    uiTimeStamp: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SLayerBSInfo {
    uiTemporalId: c_uchar,
    uiSpatialId: c_uchar,
    uiQualityId: c_uchar,
    eFrameType: c_int,
    uiLayerType: c_uchar,
    iSubSeqId: c_int,
    iNalCount: c_int,
    pNalLengthInByte: *mut c_int,
    pBsBuf: *mut c_uchar,
    /// OpenH264 2.6 (`libopenh264.so.8`) trailing fields bringing `sizeof(SLayerBSInfo)` to `0x38` (56 bytes).
    _tail_reserved: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SFrameBSInfo {
    iLayerNum: c_int,
    sLayerInfo: [SLayerBSInfo; 128],
    eFrameType: c_int,
    iFrameSizeInBytes: c_int,
    uiTimeStamp: i64,
}

/// C++ `ISVCEncoder` virtual table layout on Linux Itanium C++ ABI (`x86_64` / `aarch64`),
/// verified directly against `libopenh264.so.8` (`CWelsH264SVCEncoder` vtable):
/// Slot 0 = `Initialize(const SEncParamBase*)`,
/// Slot 1 = `InitializeExt(const SEncParamExt*)`,
/// Slot 2 = `GetDefaultParams(SEncParamExt*)`,
/// Slot 3 = `Uninitialize()`,
/// Slot 4 = `EncodeFrame(const SSourcePicture*, SFrameBSInfo*)`,
/// Slot 5 = `EncodeParameterSets(SFrameBSInfo*)`,
/// Slot 6 = `ForceIntraFrame(bool, int)`,
/// Slot 7 = `SetOption(ENCODER_OPTION, void*)`,
/// Slot 8 = `GetOption(ENCODER_OPTION, void*)`,
/// Slot 9..10 = virtual destructors.
#[repr(C)]
struct ISVCEncoderVtbl {
    initialize: unsafe extern "C" fn(*mut ISVCEncoder, *const SEncParamBase) -> c_int,
    initialize_ext: unsafe extern "C" fn(*mut ISVCEncoder, *const c_void) -> c_int,
    get_default_params: unsafe extern "C" fn(*mut ISVCEncoder, *mut c_void) -> c_int,
    uninitialize: unsafe extern "C" fn(*mut ISVCEncoder) -> c_int,
    encode_frame:
        unsafe extern "C" fn(*mut ISVCEncoder, *const SSourcePicture, *mut SFrameBSInfo) -> c_int,
    encode_parameter_sets: unsafe extern "C" fn(*mut ISVCEncoder, *mut SFrameBSInfo) -> c_int,
    force_intra_frame: unsafe extern "C" fn(*mut ISVCEncoder, bool, c_int) -> c_int,
    set_option: unsafe extern "C" fn(*mut ISVCEncoder, c_int, *mut c_void) -> c_int,
    get_option: unsafe extern "C" fn(*mut ISVCEncoder, c_int, *mut c_void) -> c_int,
    _dtor_complete: unsafe extern "C" fn(*mut ISVCEncoder),
    _dtor_deleting: unsafe extern "C" fn(*mut ISVCEncoder),
}

#[repr(C)]
struct ISVCEncoder {
    vptr: *const ISVCEncoderVtbl,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenH264Version {
    uMajor: std::ffi::c_uint,
    uMinor: std::ffi::c_uint,
    uRevision: std::ffi::c_uint,
    uReserved: std::ffi::c_uint,
}

type WelsCreateSVCEncoderFn = unsafe extern "C" fn(*mut *mut ISVCEncoder) -> c_int;
type WelsDestroySVCEncoderFn = unsafe extern "C" fn(*mut ISVCEncoder);
type WelsGetCodecVersionFn = unsafe extern "C" fn() -> OpenH264Version;

const fn is_supported_openh264_abi_version(major: u32, minor: u32) -> bool {
    major == 2 && minor >= 6
}

/// Queries the runtime OpenH264 codec version from a `dlopen` handle via `WelsGetCodecVersion`.
///
/// # Safety
///
/// `lib` must be a valid, non-null `dlopen` handle to a loaded `libopenh264` shared object that
/// remains open for the duration of this call.
unsafe fn query_openh264_version(lib: *mut c_void) -> Option<OpenH264Version> {
    // SAFETY: Caller guarantees `lib` is a valid non-null `dlopen` handle, and the symbol name
    // is a static NUL-terminated `CStr`.
    let ver_ptr = unsafe { libc::dlsym(lib, c"WelsGetCodecVersion".as_ptr().cast::<c_char>()) };
    if ver_ptr.is_null() {
        return None;
    }
    // SAFETY: `ver_ptr` is a non-null symbol resolved from `libopenh264` with C ABI signature
    // `OpenH264Version WelsGetCodecVersion(void)` matching `WelsGetCodecVersionFn`.
    let ver_fn: WelsGetCodecVersionFn = unsafe { std::mem::transmute(ver_ptr) };
    // SAFETY: `ver_fn` is a valid function pointer from `lib` which remains loaded for this call.
    Some(unsafe { ver_fn() })
}

/// Software H.264 Constrained Baseline encoder backed by runtime `dlopen` of Cisco's BSD-licensed
/// `libopenh264.so.8` (`OpenH264 >= 2.6`, or ABI-verified `libopenh264.so`), configured for
/// low-delay (`skip_frames = false`) even-dimension letterboxing.
pub struct OpenH264Encoder {
    lib: *mut c_void,
    destroy_fn: WelsDestroySVCEncoderFn,
    encoder: *mut ISVCEncoder,
    width: u32,
    height: u32,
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

// SAFETY: `OpenH264Encoder` exclusively owns its `dlopen` handle (`lib`) and `ISVCEncoder`
// instance (`encoder`). OpenH264 encoder instances have no thread affinity as long as all calls
// are serialized through `&mut self` (and `OpenH264Encoder` is `!Sync`), so transferring
// ownership across threads is sound.
unsafe impl Send for OpenH264Encoder {}

impl Drop for OpenH264Encoder {
    fn drop(&mut self) {
        // SAFETY: When non-null, `self.encoder` was created via `WelsCreateSVCEncoder` from
        // `self.lib` with a valid `ISVCEncoderVtbl` and has not yet been destroyed. Uninitializing
        // and destroying `self.encoder` before `dlclose(self.lib)` ensures vtable code stays mapped.
        unsafe {
            if !self.encoder.is_null() {
                let vtbl = &*(*self.encoder).vptr;
                let _ = (vtbl.uninitialize)(self.encoder);
                (self.destroy_fn)(self.encoder);
                self.encoder = null_mut();
            }
            if !self.lib.is_null() {
                libc::dlclose(self.lib);
                self.lib = null_mut();
            }
        }
    }
}

impl OpenH264Encoder {
    /// Dynamically opens `libopenh264.so.8` (`OpenH264 >= 2.6`, or unversioned `libopenh264.so`
    /// verified via `WelsGetCodecVersion`) and initializes Constrained Baseline low-delay encoding
    /// with `skip_frames = false`.
    pub fn open(cfg: EncoderConfig) -> Result<Self, CoreError> {
        // `SLayerBSInfo` uses OpenH264 >= 2.6's 56-byte (`0x38`) struct layout (`libopenh264.so.8`).
        // Older OpenH264 2.4 (`libopenh264.so.7`, 40-byte `SLayerBSInfo`) is ABI-incompatible and
        // must not be loaded; unversioned `libopenh264.so` is accepted only after verifying
        // `WelsGetCodecVersion` reports `2.6+`.
        let candidates: [&CStr; 2] = [c"libopenh264.so.8", c"libopenh264.so"];

        let mut lib: *mut c_void = null_mut();
        let mut version_mismatch: Option<String> = None;
        for name in candidates {
            // SAFETY: `name` is a static NUL-terminated `CStr` library soname; `dlopen` returns
            // either a valid shared-object handle or NULL.
            lib = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if !lib.is_null() {
                // SAFETY: `lib` was just returned non-null by `dlopen` and remains open here.
                if let Some(ver) = unsafe { query_openh264_version(lib) } {
                    if !is_supported_openh264_abi_version(ver.uMajor, ver.uMinor) {
                        // SAFETY: `lib` is a valid non-null `dlopen` handle with no live encoder objects.
                        unsafe { libc::dlclose(lib) };
                        lib = null_mut();
                        version_mismatch = Some(format!(
                            "found OpenH264 {}.{} which is ABI-incompatible with ThrowBeam's OpenH264 >= 2.6 (libopenh264.so.8) layout; use hardware VA-API or install libopenh264.so.8",
                            ver.uMajor, ver.uMinor
                        ));
                        continue;
                    }
                }
                break;
            }
        }
        if lib.is_null() {
            return Err(CoreError::Encode(version_mismatch.unwrap_or_else(|| {
                "failed to dlopen libopenh264.so.8 / libopenh264.so (OpenH264 >= 2.6 required; use hardware VA-API on systems with older libopenh264)"
                    .to_string()
            })));
        }

        // SAFETY: `lib` is a non-null `dlopen` handle and the symbol name is a static NUL-terminated `CStr`.
        let create_ptr =
            unsafe { libc::dlsym(lib, c"WelsCreateSVCEncoder".as_ptr().cast::<c_char>()) };
        // SAFETY: `lib` is a non-null `dlopen` handle and the symbol name is a static NUL-terminated `CStr`.
        let destroy_ptr =
            unsafe { libc::dlsym(lib, c"WelsDestroySVCEncoder".as_ptr().cast::<c_char>()) };
        if create_ptr.is_null() || destroy_ptr.is_null() {
            // SAFETY: `lib` is a valid non-null `dlopen` handle with no live encoder objects.
            unsafe { libc::dlclose(lib) };
            return Err(CoreError::Encode(
                "libopenh264 missing WelsCreateSVCEncoder / WelsDestroySVCEncoder".to_string(),
            ));
        }

        // SAFETY: `create_ptr` is a non-null symbol resolved from `libopenh264` with C ABI
        // signature `int WelsCreateSVCEncoder(ISVCEncoder**)` matching `WelsCreateSVCEncoderFn`.
        let create_fn: WelsCreateSVCEncoderFn = unsafe { std::mem::transmute(create_ptr) };
        // SAFETY: `destroy_ptr` is a non-null symbol resolved from `libopenh264` with C ABI
        // signature `void WelsDestroySVCEncoder(ISVCEncoder*)` matching `WelsDestroySVCEncoderFn`.
        let destroy_fn: WelsDestroySVCEncoderFn = unsafe { std::mem::transmute(destroy_ptr) };

        let mut encoder: *mut ISVCEncoder = null_mut();
        // SAFETY: `create_fn` is a valid `WelsCreateSVCEncoder` pointer from `lib` and
        // `&mut encoder` is a valid aligned out-pointer.
        let rc = unsafe { create_fn(&mut encoder) };
        if rc != 0 || encoder.is_null() {
            // SAFETY: `WelsCreateSVCEncoder` failed or returned NULL, so `lib` has no live instances.
            unsafe { libc::dlclose(lib) };
            return Err(CoreError::Encode(format!(
                "WelsCreateSVCEncoder failed with code {rc}"
            )));
        }

        let (width, height) = cfg.even_dimensions();
        let fps = cfg.fps.clamp(1, 60);
        let bitrate_bps = clamp_encoder_bitrate_bps(cfg.bitrate_bps);
        let params = SEncParamBase {
            iUsageType: CAMERA_VIDEO_REAL_TIME,
            iPicWidth: width as c_int,
            iPicHeight: height as c_int,
            iTargetBitrate: bitrate_bps as c_int,
            iRCMode: RC_BITRATE_MODE,
            fMaxFrameRate: fps as f32,
        };

        // SAFETY: `encoder` is a valid non-null `ISVCEncoder` created by `WelsCreateSVCEncoder`
        // whose Linux Itanium C++ ABI vtable slot 0 is `Initialize(const SEncParamBase*)`, and
        // `&params` is a valid `SEncParamBase`.
        let init_rc = unsafe {
            let vtbl = &*(*encoder).vptr;
            (vtbl.initialize)(encoder, &params)
        };
        if init_rc != 0 {
            // SAFETY: `encoder` was created from `lib`; destroying it before `dlclose(lib)`
            // releases both resources in reverse creation order.
            unsafe {
                destroy_fn(encoder);
                libc::dlclose(lib);
            }
            return Err(CoreError::Encode(format!(
                "OpenH264 ISVCEncoder::Initialize failed with code {init_rc}"
            )));
        }

        // Low-delay Constrained Baseline tuning: disable frame skipping (skip_frames = false)
        // and align IDR period with GOP size.
        // SAFETY: `encoder` is initialized and exclusively owned here; `ENCODER_OPTION_RC_FRAME_SKIP`
        // expects `*mut bool` and `ENCODER_OPTION_IDR_INTERVAL` expects `*mut u32` per OpenH264 2.x.
        unsafe {
            let vtbl = &*(*encoder).vptr;
            let mut skip_frames: bool = false;
            let _ = (vtbl.set_option)(
                encoder,
                ENCODER_OPTION_RC_FRAME_SKIP,
                (&mut skip_frames as *mut bool).cast::<c_void>(),
            );
            let mut intra_period: u32 = cfg.gop_size.max(1);
            let _ = (vtbl.set_option)(
                encoder,
                ENCODER_OPTION_IDR_INTERVAL,
                (&mut intra_period as *mut u32).cast::<c_void>(),
            );
        }

        let y_len = (width * height) as usize;
        let uv_len = ((width / 2) * (height / 2)) as usize;

        Ok(Self {
            lib,
            destroy_fn,
            encoder,
            width,
            height,
            bitrate_bps,
            gop_size: cfg.gop_size.max(1),
            frame_counter: 0,
            y_plane: vec![16u8; y_len],
            u_plane: vec![128u8; uv_len],
            v_plane: vec![128u8; uv_len],
            bitstream_scratch: Vec::with_capacity(128 * 1024),
            last_sps: Vec::new(),
            last_pps: Vec::new(),
            has_last_frame: false,
            avcc_record: None,
        })
    }

    /// Returns the currently configured target bitrate in bits per second.
    pub fn current_bitrate_bps(&self) -> u32 {
        self.bitrate_bps
    }

    /// Dynamically updates the target bitrate via OpenH264 `SetOption(ENCODER_OPTION_BITRATE, ...)`.
    ///
    /// Clamps `bitrate_bps` into `[500_000, 25_000_000]` (matching `X264Encoder::update_bitrate`)
    /// and returns immediately without calling into `libopenh264` when the clamped value is unchanged.
    pub fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
        let clamped_bps = clamp_encoder_bitrate_bps(bitrate_bps);
        if clamped_bps == self.bitrate_bps {
            return Ok(());
        }

        let mut info = SBitrateInfo {
            iLayer: SPATIAL_LAYER_ALL,
            iBitrate: clamped_bps as c_int,
        };
        // SAFETY: `self.encoder` is an initialized, non-null `ISVCEncoder` exclusively owned via
        // `&mut self`; vtable slot 7 is `SetOption(ENCODER_OPTION, void*)`, and
        // `ENCODER_OPTION_BITRATE` expects `*mut SBitrateInfo` per OpenH264 2.x `codec_app_def.h`.
        let rc = unsafe {
            let vtbl = &*(*self.encoder).vptr;
            (vtbl.set_option)(
                self.encoder,
                ENCODER_OPTION_BITRATE,
                (&mut info as *mut SBitrateInfo).cast::<c_void>(),
            )
        };
        if rc != 0 {
            return Err(CoreError::Encode(format!(
                "OpenH264 SetOption(ENCODER_OPTION_BITRATE, {clamped_bps}) failed with code {rc}"
            )));
        }

        self.bitrate_bps = clamped_bps;
        Ok(())
    }

    fn fill_i420_letterbox(
        &mut self,
        src_w: u32,
        src_h: u32,
        pixel_format: PixelFormat,
        data: &[u8],
        stride: u32,
    ) {
        let mut canvas = I420Canvas {
            width: self.width,
            height: self.height,
            y_plane: &mut self.y_plane,
            u_plane: &mut self.u_plane,
            v_plane: &mut self.v_plane,
        };
        letterbox_into_i420(src_w, src_h, pixel_format, data, stride, &mut canvas);
    }

    fn encode_cached_i420(
        &mut self,
        pts_ns: u64,
        force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError> {
        let want_idr = force_idr
            || self.frame_counter == 0
            || self.frame_counter.is_multiple_of(u64::from(self.gop_size));

        // SAFETY: `self.encoder` is an initialized `ISVCEncoder` exclusively owned via `&mut self`.
        unsafe {
            let vtbl = &*(*self.encoder).vptr;
            if want_idr {
                let _ = (vtbl.force_intra_frame)(self.encoder, true, -1);
            }
        }

        let src_pic = SSourcePicture {
            iColorFormat: VIDEO_FORMAT_I420,
            iStride: [
                self.width as c_int,
                (self.width / 2) as c_int,
                (self.width / 2) as c_int,
                0,
            ],
            pData: [
                self.y_plane.as_mut_ptr(),
                self.u_plane.as_mut_ptr(),
                self.v_plane.as_mut_ptr(),
                null_mut(),
            ],
            iPicWidth: self.width as c_int,
            iPicHeight: self.height as c_int,
            uiTimeStamp: (pts_ns / 1_000_000) as i64,
        };

        // SAFETY: `SFrameBSInfo` is a `#[repr(C)]` FFI struct containing only integers, raw
        // pointers, and `SLayerBSInfo` arrays for which an all-zero representation is valid.
        let mut bs_info: SFrameBSInfo = unsafe { std::mem::zeroed() };
        // SAFETY: `self.encoder` is initialized and exclusively borrowed via `&mut self`;
        // `src_pic` points to live `y_plane`/`u_plane`/`v_plane` buffers sized for `width x height`
        // I420; and `&mut bs_info` is a valid writable output struct.
        let rc = unsafe {
            let vtbl = &*(*self.encoder).vptr;
            (vtbl.encode_frame)(self.encoder, &src_pic, &mut bs_info)
        };
        if rc != 0 {
            return Err(CoreError::Encode(format!(
                "OpenH264 EncodeFrame failed with code {rc}"
            )));
        }

        self.bitstream_scratch.clear();
        let needed = bs_info.iFrameSizeInBytes.max(0) as usize;
        if needed > self.bitstream_scratch.capacity() {
            self.bitstream_scratch
                .reserve(needed - self.bitstream_scratch.len());
        }
        let layer_count = (bs_info.iLayerNum.max(0) as usize).min(bs_info.sLayerInfo.len());
        for layer in &bs_info.sLayerInfo[..layer_count] {
            if layer.pBsBuf.is_null() || layer.pNalLengthInByte.is_null() || layer.iNalCount <= 0 {
                continue;
            }
            // SAFETY: `EncodeFrame` succeeded, `layer.pNalLengthInByte` was checked non-null, and
            // `layer.iNalCount > 0` specifies the valid `c_int` array length owned by OpenH264
            // until the next encode call.
            let nal_lens = unsafe {
                std::slice::from_raw_parts(layer.pNalLengthInByte, layer.iNalCount as usize)
            };
            let total_layer_bytes: usize = nal_lens.iter().map(|&l| l.max(0) as usize).sum();
            // SAFETY: `layer.pBsBuf` was checked non-null and holds at least `total_layer_bytes`
            // contiguous Annex-B bitstream bytes owned by OpenH264 until the next encode call.
            let raw_layer = unsafe { std::slice::from_raw_parts(layer.pBsBuf, total_layer_bytes) };
            self.bitstream_scratch.extend_from_slice(raw_layer);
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
        let is_keyframe = want_idr || norm.is_idr;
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

impl H264VideoEncoder for OpenH264Encoder {
    fn backend(&self) -> LinuxCodecBackend {
        LinuxCodecBackend::CiscoOpenH264Fallback
    }

    fn driver_label(&self) -> String {
        "Cisco OpenH264".to_string()
    }

    fn canvas_dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn avcc_record(&self) -> Option<&[u8]> {
        self.avcc_record.as_deref()
    }

    fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
        OpenH264Encoder::update_bitrate(self, bitrate_bps)
    }

    fn encode_frame(
        &mut self,
        frame: &CapturedVideoFrame,
        force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError> {
        match &frame.buffer {
            VideoInputBuffer::SystemMemory { data, stride } => {
                self.fill_i420_letterbox(
                    frame.width,
                    frame.height,
                    frame.pixel_format,
                    data,
                    *stride,
                );
                self.has_last_frame = true;
                self.encode_cached_i420(frame.pts_ns, force_idr)
            }
            VideoInputBuffer::DmaBuf { .. } => Err(CoreError::Encode(
                "OpenH264 software fallback requires SystemMemory (MemFd) buffers, not DMA-BUF"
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

/// Runtime availability diagnostics for Cisco's BSD-licensed `libopenh264` fallback.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenH264Diagnostics {
    pub available: bool,
    pub library_name: Option<String>,
}

/// Probes whether an ABI-compatible `libopenh264.so.8` (`OpenH264 >= 2.6`) or `libopenh264.so`
/// can be `dlopen`ed on this host.
pub fn probe_openh264_diagnostics() -> OpenH264Diagnostics {
    let candidates: [(&str, &CStr); 2] = [
        ("libopenh264.so.8", c"libopenh264.so.8"),
        ("libopenh264.so", c"libopenh264.so"),
    ];
    for (label, c_name) in candidates {
        // SAFETY: `c_name` is a static NUL-terminated `CStr`; `dlopen` returns a handle or NULL.
        let h = unsafe { libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if !h.is_null() {
            // SAFETY: `h` was checked non-null and is a valid `dlopen` handle.
            let abi_ok = unsafe { query_openh264_version(h) }
                .is_none_or(|ver| is_supported_openh264_abi_version(ver.uMajor, ver.uMinor));
            let create = if abi_ok {
                // SAFETY: `h` was checked non-null and the symbol name is a static NUL-terminated `CStr`.
                unsafe { libc::dlsym(h, c"WelsCreateSVCEncoder".as_ptr().cast::<c_char>()) }
            } else {
                null_mut()
            };
            // SAFETY: `h` is a valid non-null `dlopen` handle and `create` is only null-checked.
            unsafe { libc::dlclose(h) };
            if abi_ok && !create.is_null() {
                return OpenH264Diagnostics {
                    available: true,
                    library_name: Some(label.to_string()),
                };
            }
        }
    }
    OpenH264Diagnostics {
        available: false,
        library_name: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openh264_abi_version_guard_and_layer_layout() {
        assert!(is_supported_openh264_abi_version(2, 6));
        assert!(is_supported_openh264_abi_version(2, 7));

        assert!(!is_supported_openh264_abi_version(2, 4));
        assert!(!is_supported_openh264_abi_version(2, 5));
        assert!(!is_supported_openh264_abi_version(3, 0));
        assert!(!is_supported_openh264_abi_version(1, 9));

        assert_eq!(std::mem::size_of::<SLayerBSInfo>(), 56);
        assert_eq!(std::mem::size_of::<SLayerBSInfo>(), 0x38);
        assert_eq!(std::mem::size_of::<OpenH264Version>(), 16);
        assert_eq!(std::mem::size_of::<SBitrateInfo>(), 8);
        assert_eq!(std::mem::offset_of!(SBitrateInfo, iLayer), 0);
        assert_eq!(std::mem::offset_of!(SBitrateInfo, iBitrate), 4);
        assert_eq!(ENCODER_OPTION_BITRATE, 5);
        assert_eq!(SPATIAL_LAYER_ALL, 4);
    }

    #[test]
    fn test_openh264_bitrate_clamp_bounds() {
        use super::super::{MAX_ENCODER_BITRATE_BPS, MIN_ENCODER_BITRATE_BPS};

        assert_eq!(clamp_encoder_bitrate_bps(0), MIN_ENCODER_BITRATE_BPS);
        assert_eq!(clamp_encoder_bitrate_bps(100_000), MIN_ENCODER_BITRATE_BPS);
        assert_eq!(clamp_encoder_bitrate_bps(2_500_000), 2_500_000);
        assert_eq!(
            clamp_encoder_bitrate_bps(100_000_000),
            MAX_ENCODER_BITRATE_BPS
        );
    }

    #[test]
    fn test_openh264_dynamic_update_bitrate_and_encode() {
        use super::super::{MAX_ENCODER_BITRATE_BPS, MIN_ENCODER_BITRATE_BPS};

        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop_size: 60,
        };
        let mut enc = match OpenH264Encoder::open(cfg) {
            Ok(enc) => enc,
            Err(e) => {
                eprintln!(
                    "[skip] OpenH264 dynamic bitrate test skipped (libopenh264 unavailable): {e}"
                );
                return;
            }
        };

        let query_bitrate = |encoder: &OpenH264Encoder| -> i32 {
            let mut info = SBitrateInfo {
                iLayer: SPATIAL_LAYER_ALL,
                iBitrate: 0,
            };
            // SAFETY: `encoder.encoder` is a valid initialized `ISVCEncoder` and
            // `ENCODER_OPTION_BITRATE` expects `*mut SBitrateInfo`.
            let rc = unsafe {
                let vtbl = &*(*encoder.encoder).vptr;
                (vtbl.get_option)(
                    encoder.encoder,
                    ENCODER_OPTION_BITRATE,
                    (&mut info as *mut SBitrateInfo).cast::<c_void>(),
                )
            };
            assert_eq!(rc, 0, "GetOption(ENCODER_OPTION_BITRATE) failed: {rc}");
            info.iBitrate
        };

        assert_eq!(enc.current_bitrate_bps(), 2_000_000);
        assert_eq!(query_bitrate(&enc), 2_000_000);

        let w = 640u32;
        let h = 360u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = ((i * 5) & 0xFF) as u8;
            px[1] = ((i / 640) & 0xFF) as u8;
            px[2] = 0xB0;
            px[3] = 0xFF;
        }
        let make_frame = |seq: u64, buf: &[u8]| CapturedVideoFrame {
            sequence: seq,
            width: w,
            height: h,
            pts_ns: seq * 33_333_333,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: buf.to_vec(),
                stride: w * 4,
            },
        };

        let idr = enc
            .encode_frame(&make_frame(0, &bgra), true)
            .expect("initial IDR");
        assert!(idr.is_keyframe);
        assert!(idr.avcc_record.is_some());

        // Step down via trait method
        {
            let dyn_enc: &mut dyn H264VideoEncoder = &mut enc;
            dyn_enc
                .update_bitrate(1_000_000)
                .expect("step down to 1 Mbps");
            // Unchanged bitrate is a no-op
            dyn_enc.update_bitrate(1_000_000).expect("no-op at 1 Mbps");
        }
        assert_eq!(enc.current_bitrate_bps(), 1_000_000);
        assert_eq!(query_bitrate(&enc), 1_000_000);

        let p1 = enc
            .encode_frame(&make_frame(1, &bgra), false)
            .expect("P-frame after step-down");
        assert!(!p1.is_keyframe);
        assert!(!p1.avcc_payload.is_empty());

        // Step up above initial bitrate
        enc.update_bitrate(6_000_000).expect("step up to 6 Mbps");
        assert_eq!(enc.current_bitrate_bps(), 6_000_000);
        assert_eq!(query_bitrate(&enc), 6_000_000);

        let p2 = enc
            .encode_frame(&make_frame(2, &bgra), false)
            .expect("P-frame after step-up");
        assert!(!p2.is_keyframe);
        assert!(!p2.avcc_payload.is_empty());

        // Clamp below minimum and above maximum
        enc.update_bitrate(50_000).expect("clamp to min");
        assert_eq!(enc.current_bitrate_bps(), MIN_ENCODER_BITRATE_BPS);
        assert_eq!(query_bitrate(&enc), MIN_ENCODER_BITRATE_BPS as i32);

        enc.update_bitrate(99_000_000).expect("clamp to max");
        assert_eq!(enc.current_bitrate_bps(), MAX_ENCODER_BITRATE_BPS);
        assert_eq!(query_bitrate(&enc), MAX_ENCODER_BITRATE_BPS as i32);

        let idr2 = enc
            .encode_frame(&make_frame(3, &bgra), true)
            .expect("post-reconfig forced IDR");
        assert!(idr2.is_keyframe);
        assert!(!idr2.avcc_payload.is_empty());
    }

    #[test]
    fn test_openh264_runtime_dlopen_encode_idr_and_repeat() {
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop_size: 60,
        };
        let mut enc = match OpenH264Encoder::open(cfg) {
            Ok(enc) => enc,
            Err(e) => {
                eprintln!("[skip] OpenH264 smoke test skipped (libopenh264 unavailable): {e}");
                return;
            }
        };

        // Feed odd-dimension BGRA input (501x333) to verify software letterbox + Constrained Baseline
        let w = 501u32;
        let h = 333u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        assert_eq!(std::mem::size_of::<SLayerBSInfo>(), 56);
        for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = ((i * 3) & 0xFF) as u8;
            px[1] = 0x60;
            px[2] = 0xD0;
            px[3] = 0xFF;
        }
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

        let idr = enc.encode_frame(&frame, true).expect("OpenH264 IDR");
        assert!(idr.is_keyframe);
        assert_eq!((idr.width, idr.height), (640, 360));
        assert!(idr.avcc_record.is_some());
        assert!(!idr.avcc_payload.is_empty());

        let rep = enc
            .repeat_last_frame(500_000_000, false)
            .expect("OpenH264 repeat")
            .expect("cached I420 frame");
        assert!(!rep.is_keyframe);
        assert!(!rep.avcc_payload.is_empty());
    }
}
