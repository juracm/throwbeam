// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runtime-loaded NVIDIA NVENC hardware H.264 encoder backend (API 12.0 ABI baseline).
//!
//! Dynamically opens `libcuda.so.1` and `libnvidia-encode.so.1` via `libc::dlopen`
//! (`RTLD_NOW | RTLD_LOCAL`), verifies `NvEncodeAPIGetMaxSupportedVersion >= 12.0` for binary
//! backward compatibility across NVIDIA Linux drivers 550 / 560 / 570 / 580+, initializes a CUDA
//! driver context, opens an NVENC H.264 low-latency session (`P4`/`P1`, `ULTRA_LOW_LATENCY`, CBR),
//! uploads pitch- and bounds-validated `BGRA`/`RGBA`/`NV12`/`I420` frames, extracts Annex-B
//! SPS/PPS into ISO/IEC 14496-15 `avcC`, supports static-screen `repeat_last_frame()`, and applies
//! live mid-stream Adaptive Bitrate (ABR) changes via `nvEncReconfigureEncoder`.
//!
//! All `unsafe` FFI and memory access for NVENC is strictly isolated in this module with explicit
//! `// SAFETY:` invariants and RAII resource teardown (`Drop`) even on partial initialization
//! failures.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};
use throwbeam_core::{build_avcc_record, CoreError, PixelFormat};

use crate::LinuxCodecBackend;

use super::{
    clamp_encoder_bitrate_bps, compute_letterbox_rect, find_annex_b_start_code_000001,
    normalize_annex_b_to_avcc_borrowed, CapturedVideoFrame, EncodedAccessUnit, EncoderConfig,
    H264VideoEncoder, VideoInputBuffer,
};

// ============================================================================
// CUDA Driver API FFI definitions (`libcuda.so.1`)
// ============================================================================

type CuResult = c_int;
type CuDevice = c_int;
type CuContext = *mut c_void;

const CUDA_SUCCESS: CuResult = 0;

type CuInitFn = unsafe extern "C" fn(flags: c_uint) -> CuResult;
type CuDeviceGetCountFn = unsafe extern "C" fn(count: *mut c_int) -> CuResult;
type CuDeviceGetFn = unsafe extern "C" fn(device: *mut CuDevice, ordinal: c_int) -> CuResult;
type CuDevicePrimaryCtxRetainFn =
    unsafe extern "C" fn(pctx: *mut CuContext, dev: CuDevice) -> CuResult;
type CuDevicePrimaryCtxReleaseFn = unsafe extern "C" fn(dev: CuDevice) -> CuResult;
type CuCtxCreateV2Fn =
    unsafe extern "C" fn(pctx: *mut CuContext, flags: c_uint, dev: CuDevice) -> CuResult;
type CuCtxDestroyV2Fn = unsafe extern "C" fn(ctx: CuContext) -> CuResult;
type CuCtxPushCurrentV2Fn = unsafe extern "C" fn(ctx: CuContext) -> CuResult;
type CuCtxPopCurrentV2Fn = unsafe extern "C" fn(pctx: *mut CuContext) -> CuResult;

// ============================================================================
// NVENC API 12.0 baseline constants, GUIDs, and ABI-verified C structs
// Cross-checked against NVIDIA Video Codec SDK 12.0 (`nvEncodeAPI.h`) on LP64.
// ============================================================================

/// Baseline NVENC API major version targeted for binary compatibility across 550/560/570/580+.
pub(crate) const NVENCAPI_MAJOR_VERSION: u32 = 12;
/// Baseline NVENC API minor version targeted for binary compatibility across 550/560/570/580+.
pub(crate) const NVENCAPI_MINOR_VERSION: u32 = 0;

/// Packed `(major << 4) | minor` version returned by `NvEncodeAPIGetMaxSupportedVersion` for 12.0.
pub(crate) const NVENCAPI_MIN_SUPPORTED_PACKED: u32 =
    (NVENCAPI_MAJOR_VERSION << 4) | NVENCAPI_MINOR_VERSION;

/// Official `nvEncodeAPI.h` `NVENCAPI_VERSION` macro (`major | (minor << 24)`) passed in
/// `NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS.apiVersion` and embedded in every struct version tag.
pub(crate) const NVENCAPI_VERSION: u32 = NVENCAPI_MAJOR_VERSION | (NVENCAPI_MINOR_VERSION << 24);

/// Official `nvEncodeAPI.h` `NVENCAPI_STRUCT_VERSION(ver)` macro for API 12.0.
#[inline]
pub(crate) const fn nvencapi_struct_version(ver: u32) -> u32 {
    NVENCAPI_VERSION | (ver << 16) | (0x7 << 28)
}

/// Decodes the `(major << 4) | minor` value returned by `NvEncodeAPIGetMaxSupportedVersion`.
#[inline]
pub(crate) const fn decode_nvenc_packed_version(packed: u32) -> (u32, u32) {
    (packed >> 4, packed & 0x0F)
}

/// Returns `true` when the driver-reported packed NVENC API version satisfies the `>= 12.0` baseline.
#[inline]
pub(crate) const fn is_supported_nvenc_api_version(packed: u32) -> bool {
    packed >= NVENCAPI_MIN_SUPPORTED_PACKED
}

/// SDK 12.0 struct version tags (`nvEncodeAPI.h` v12.0).
const NV_ENCODE_API_FUNCTION_LIST_VER: u32 = nvencapi_struct_version(2);
const NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER: u32 = nvencapi_struct_version(1);
const NV_ENC_CREATE_INPUT_BUFFER_VER: u32 = nvencapi_struct_version(1);
const NV_ENC_LOCK_INPUT_BUFFER_VER: u32 = nvencapi_struct_version(1);
const NV_ENC_CREATE_BITSTREAM_BUFFER_VER: u32 = nvencapi_struct_version(1);
const NV_ENC_LOCK_BITSTREAM_VER: u32 = nvencapi_struct_version(2);
const NV_ENC_RC_PARAMS_VER: u32 = nvencapi_struct_version(1);
const NV_ENC_SEQUENCE_PARAM_PAYLOAD_VER: u32 = nvencapi_struct_version(1);
const NV_ENC_CONFIG_VER: u32 = nvencapi_struct_version(8) | (1 << 31);
const NV_ENC_PRESET_CONFIG_VER: u32 = nvencapi_struct_version(4) | (1 << 31);
const NV_ENC_INITIALIZE_PARAMS_VER: u32 = nvencapi_struct_version(5) | (1 << 31);
const NV_ENC_RECONFIGURE_PARAMS_VER: u32 = nvencapi_struct_version(1) | (1 << 31);
const NV_ENC_PIC_PARAMS_VER: u32 = nvencapi_struct_version(6) | (1 << 31);

/// NVENC return status (`NVENCSTATUS`).
type NvEncStatus = c_int;

const NV_ENC_SUCCESS: NvEncStatus = 0;
const NV_ENC_ERR_NO_ENCODE_DEVICE: NvEncStatus = 1;
const NV_ENC_ERR_UNSUPPORTED_DEVICE: NvEncStatus = 2;
const NV_ENC_ERR_INVALID_ENCODERDEVICE: NvEncStatus = 3;
const NV_ENC_ERR_INVALID_DEVICE: NvEncStatus = 4;
const NV_ENC_ERR_DEVICE_NOT_EXIST: NvEncStatus = 5;
const NV_ENC_ERR_INVALID_PTR: NvEncStatus = 6;
const NV_ENC_ERR_INVALID_EVENT: NvEncStatus = 7;
const NV_ENC_ERR_INVALID_PARAM: NvEncStatus = 8;
const NV_ENC_ERR_INVALID_CALL: NvEncStatus = 9;
const NV_ENC_ERR_OUT_OF_MEMORY: NvEncStatus = 10;
const NV_ENC_ERR_ENCODER_NOT_INITIALIZED: NvEncStatus = 11;
const NV_ENC_ERR_UNSUPPORTED_PARAM: NvEncStatus = 12;
const NV_ENC_ERR_LOCK_BUSY: NvEncStatus = 13;
const NV_ENC_ERR_NOT_ENOUGH_BUFFER: NvEncStatus = 14;
const NV_ENC_ERR_INVALID_VERSION: NvEncStatus = 15;
const NV_ENC_ERR_MAP_FAILED: NvEncStatus = 16;
const NV_ENC_ERR_NEED_MORE_INPUT: NvEncStatus = 17;
const NV_ENC_ERR_ENCODER_BUSY: NvEncStatus = 18;
const NV_ENC_ERR_EVENT_NOT_REGISTERD: NvEncStatus = 19;
const NV_ENC_ERR_GENERIC: NvEncStatus = 20;
const NV_ENC_ERR_INCOMPATIBLE_CLIENT_KEY: NvEncStatus = 21;
const NV_ENC_ERR_UNIMPLEMENTED: NvEncStatus = 22;
const NV_ENC_ERR_RESOURCE_REGISTER_FAILED: NvEncStatus = 23;
const NV_ENC_ERR_RESOURCE_NOT_REGISTERED: NvEncStatus = 24;
const NV_ENC_ERR_RESOURCE_NOT_MAPPED: NvEncStatus = 25;

/// `NV_ENC_DEVICE_TYPE_CUDA`.
const NV_ENC_DEVICE_TYPE_CUDA: u32 = 0x1;

/// `NV_ENC_BUFFER_FORMAT` values.
const NV_ENC_BUFFER_FORMAT_UNDEFINED: u32 = 0x0000_0000;
const NV_ENC_BUFFER_FORMAT_NV12: u32 = 0x0000_0001;
/// 8-bit packed `A8R8G8B8` word-order (`[B, G, R, A]` in little-endian memory = `PixelFormat::Bgra8888`).
const NV_ENC_BUFFER_FORMAT_ARGB: u32 = 0x0100_0000;

/// `NV_ENC_MEMORY_HEAP` (deprecated in SDK 12 but still present in layout).
const NV_ENC_MEMORY_HEAP_SYSMEM_CACHED: u32 = 2;

/// `NV_ENC_PARAMS_FRAME_FIELD_MODE_FRAME`.
const NV_ENC_PARAMS_FRAME_FIELD_MODE_FRAME: u32 = 0x01;

/// `NV_ENC_MV_PRECISION_QUARTER_PEL`.
const NV_ENC_MV_PRECISION_QUARTER_PEL: u32 = 0x03;

/// `NV_ENC_PARAMS_RC_MODE` values.
const NV_ENC_PARAMS_RC_CBR: u32 = 0x02;

/// `NV_ENC_MULTI_PASS_DISABLED`.
const NV_ENC_MULTI_PASS_DISABLED: u32 = 0x0;

/// `NV_ENC_TUNING_INFO` values.
const NV_ENC_TUNING_INFO_LOW_LATENCY: u32 = 2;
const NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY: u32 = 3;

/// `NV_ENC_PIC_STRUCT_FRAME`.
const NV_ENC_PIC_STRUCT_FRAME: u32 = 0x01;

/// `NV_ENC_PIC_TYPE` values.
const NV_ENC_PIC_TYPE_P: u32 = 0x00;
const NV_ENC_PIC_TYPE_IDR: u32 = 0x03;

/// `NV_ENC_PIC_FLAGS` bitmask constants.
const NV_ENC_PIC_FLAG_FORCEIDR: u32 = 0x02;
const NV_ENC_PIC_FLAG_OUTPUT_SPSPPS: u32 = 0x04;

/// `NV_ENC_H264_ENTROPY_CODING_MODE_CABAC`.
const NV_ENC_H264_ENTROPY_CODING_MODE_CABAC: u32 = 0x01;
/// `NV_ENC_H264_ENTROPY_CODING_MODE_CAVLC`.
const NV_ENC_H264_ENTROPY_CODING_MODE_CAVLC: u32 = 0x02;

/// `NV_ENC_RC_PARAMS` bitfield masks.
const RC_FLAG_ENABLE_MIN_QP: u32 = 1 << 0;
const RC_FLAG_ENABLE_MAX_QP: u32 = 1 << 1;
const RC_FLAG_ZERO_REORDER_DELAY: u32 = 1 << 9;

/// `NV_ENC_CONFIG_H264` bitfield masks.
const H264_FLAG_REPEAT_SPS_PPS: u32 = 1 << 12;
const H264_FLAG_DISABLE_SVC_PREFIX_NALU: u32 = 1 << 18;

/// Maximum sane encoded bitstream packet size accepted from `nvEncLockBitstream` (32 MiB).
const MAX_NVENC_BITSTREAM_BYTES: usize = 32 * 1024 * 1024;
/// Buffer capacity for `nvEncGetSequenceParams` SPS/PPS extraction.
const MAX_SEQUENCE_PARAMS_BYTES: usize = 4096;

/// Windows/NVENC 128-bit GUID (`#[repr(C)]`, 16 bytes, align 4).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// `NV_ENC_CODEC_H264_GUID`: `{6BC82762-4E63-4CA4-AA85-1E50F321F6BF}`.
const NV_ENC_CODEC_H264_GUID: Guid = Guid {
    data1: 0x6bc8_2762,
    data2: 0x4e63,
    data3: 0x4ca4,
    data4: [0xaa, 0x85, 0x1e, 0x50, 0xf3, 0x21, 0xf6, 0xbf],
};

/// `NV_ENC_PRESET_P1_GUID`: `{FC0A8D3E-45F8-4CF8-80C7-298871590EBF}` (fastest low-latency).
const NV_ENC_PRESET_P1_GUID: Guid = Guid {
    data1: 0xfc0a_8d3e,
    data2: 0x45f8,
    data3: 0x4cf8,
    data4: [0x80, 0xc7, 0x29, 0x88, 0x71, 0x59, 0x0e, 0xbf],
};

/// `NV_ENC_PRESET_P4_GUID`: `{90A7B826-DF06-4862-B9D2-CD6D73A08681}` (balanced low-latency).
const NV_ENC_PRESET_P4_GUID: Guid = Guid {
    data1: 0x90a7_b826,
    data2: 0xdf06,
    data3: 0x4862,
    data4: [0xb9, 0xd2, 0xcd, 0x6d, 0x73, 0xa0, 0x86, 0x81],
};

/// `NV_ENC_H264_PROFILE_BASELINE_GUID`: `{0727BCAA-78C4-4C83-8C2F-EF3DFF267C6A}`.
const NV_ENC_H264_PROFILE_BASELINE_GUID: Guid = Guid {
    data1: 0x0727_bcaa,
    data2: 0x78c4,
    data3: 0x4c83,
    data4: [0x8c, 0x2f, 0xef, 0x3d, 0xff, 0x26, 0x7c, 0x6a],
};

/// `NV_ENC_H264_PROFILE_MAIN_GUID`: `{60B5C1D4-67FE-4790-94D5-C4726D7B6E6D}`.
const NV_ENC_H264_PROFILE_MAIN_GUID: Guid = Guid {
    data1: 0x60b5_c1d4,
    data2: 0x67fe,
    data3: 0x4790,
    data4: [0x94, 0xd5, 0xc4, 0x72, 0x6d, 0x7b, 0x6e, 0x6d],
};

/// `_NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS` (1552 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncOpenEncodeSessionExParams {
    version: u32,
    device_type: u32,
    device: *mut c_void,
    reserved: *mut c_void,
    api_version: u32,
    reserved1: [u32; 253],
    reserved2: [*mut c_void; 64],
}

impl NvEncOpenEncodeSessionExParams {
    fn new_cuda(ctx: CuContext) -> Self {
        Self {
            version: NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER,
            device_type: NV_ENC_DEVICE_TYPE_CUDA,
            device: ctx,
            reserved: null_mut(),
            api_version: NVENCAPI_VERSION,
            reserved1: [0; 253],
            reserved2: [null_mut(); 64],
        }
    }
}

/// `_NV_ENC_QP` (12 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct NvEncQp {
    qp_inter_p: u32,
    qp_inter_b: u32,
    qp_intra: u32,
}

/// `_NV_ENC_RC_PARAMS` (128 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncRcParams {
    version: u32,
    rate_control_mode: u32,
    const_qp: NvEncQp,
    average_bit_rate: u32,
    max_bit_rate: u32,
    vbv_buffer_size: u32,
    vbv_initial_delay: u32,
    bitfields: u32,
    min_qp: NvEncQp,
    max_qp: NvEncQp,
    initial_rc_qp: NvEncQp,
    temporal_layer_idx_mask: u32,
    temporal_layer_qp: [u8; 8],
    target_quality: u8,
    target_quality_lsb: u8,
    lookahead_depth: u16,
    low_delay_key_frame_scale: u8,
    y_dc_qp_index_offset: i8,
    u_dc_qp_index_offset: i8,
    v_dc_qp_index_offset: i8,
    qp_map_mode: u32,
    multi_pass: u32,
    alpha_layer_bitrate_ratio: u32,
    cb_qp_index_offset: i8,
    cr_qp_index_offset: i8,
    reserved2: u16,
    reserved: [u32; 4],
}

impl Default for NvEncRcParams {
    fn default() -> Self {
        Self {
            version: NV_ENC_RC_PARAMS_VER,
            rate_control_mode: 0,
            const_qp: NvEncQp::default(),
            average_bit_rate: 0,
            max_bit_rate: 0,
            vbv_buffer_size: 0,
            vbv_initial_delay: 0,
            bitfields: 0,
            min_qp: NvEncQp::default(),
            max_qp: NvEncQp::default(),
            initial_rc_qp: NvEncQp::default(),
            temporal_layer_idx_mask: 0,
            temporal_layer_qp: [0; 8],
            target_quality: 0,
            target_quality_lsb: 0,
            lookahead_depth: 0,
            low_delay_key_frame_scale: 0,
            y_dc_qp_index_offset: 0,
            u_dc_qp_index_offset: 0,
            v_dc_qp_index_offset: 0,
            qp_map_mode: 0,
            multi_pass: 0,
            alpha_layer_bitrate_ratio: 0,
            cb_qp_index_offset: 0,
            cr_qp_index_offset: 0,
            reserved2: 0,
            reserved: [0; 4],
        }
    }
}

/// `_NV_ENC_CONFIG_H264_VUI_PARAMETERS` (112 bytes).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy, Default)]
struct NvEncConfigH264VuiParameters {
    overscan_info_present_flag: u32,
    overscan_info: u32,
    video_signal_type_present_flag: u32,
    video_format: u32,
    video_full_range_flag: u32,
    colour_description_present_flag: u32,
    colour_primaries: u32,
    transfer_characteristics: u32,
    colour_matrix: u32,
    chroma_sample_location_flag: u32,
    chroma_sample_location_top: u32,
    chroma_sample_location_bot: u32,
    bitstream_restriction_flag: u32,
    reserved: [u32; 15],
}

/// `_NV_ENC_CONFIG_H264` (1792 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncConfigH264 {
    bitfields: u32,
    level: u32,
    idr_period: u32,
    separate_colour_plane_flag: u32,
    disable_deblocking_filter_idc: u32,
    num_temporal_layers: u32,
    sps_id: u32,
    pps_id: u32,
    adaptive_transform_mode: u32,
    fmo_mode: u32,
    bdirect_mode: u32,
    entropy_coding_mode: u32,
    stereo_mode: u32,
    intra_refresh_period: u32,
    intra_refresh_cnt: u32,
    max_num_ref_frames: u32,
    slice_mode: u32,
    slice_mode_data: u32,
    h264_vui_parameters: NvEncConfigH264VuiParameters,
    ltr_num_frames: u32,
    ltr_trust_mode: u32,
    chroma_format_idc: u32,
    max_temporal_layers: u32,
    use_b_frames_as_ref: u32,
    num_ref_l0: u32,
    num_ref_l1: u32,
    reserved1: [u32; 267],
    reserved2: [*mut c_void; 64],
}

impl Default for NvEncConfigH264 {
    fn default() -> Self {
        Self {
            bitfields: 0,
            level: 0,
            idr_period: 0,
            separate_colour_plane_flag: 0,
            disable_deblocking_filter_idc: 0,
            num_temporal_layers: 0,
            sps_id: 0,
            pps_id: 0,
            adaptive_transform_mode: 0,
            fmo_mode: 0,
            bdirect_mode: 0,
            entropy_coding_mode: 0,
            stereo_mode: 0,
            intra_refresh_period: 0,
            intra_refresh_cnt: 0,
            max_num_ref_frames: 0,
            slice_mode: 0,
            slice_mode_data: 0,
            h264_vui_parameters: NvEncConfigH264VuiParameters::default(),
            ltr_num_frames: 0,
            ltr_trust_mode: 0,
            chroma_format_idc: 0,
            max_temporal_layers: 0,
            use_b_frames_as_ref: 0,
            num_ref_l0: 0,
            num_ref_l1: 0,
            reserved1: [0; 267],
            reserved2: [null_mut(); 64],
        }
    }
}

/// `_NV_ENC_CODEC_CONFIG` (1792 bytes on LP64, matching `NV_ENC_CONFIG_H264` & `reserved[320]`).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
union NvEncCodecConfig {
    h264_config: NvEncConfigH264,
    reserved: [u32; 320],
}

impl Default for NvEncCodecConfig {
    fn default() -> Self {
        Self {
            h264_config: NvEncConfigH264::default(),
        }
    }
}

/// `_NV_ENC_CONFIG` (3584 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncConfig {
    version: u32,
    profile_guid: Guid,
    gop_length: u32,
    frame_interval_p: i32,
    monochrome_encoding: u32,
    frame_field_mode: u32,
    mv_precision: u32,
    rc_params: NvEncRcParams,
    encode_codec_config: NvEncCodecConfig,
    reserved: [u32; 278],
    reserved2: [*mut c_void; 64],
}

impl Default for NvEncConfig {
    fn default() -> Self {
        Self {
            version: NV_ENC_CONFIG_VER,
            profile_guid: Guid::default(),
            gop_length: 0,
            frame_interval_p: 1,
            monochrome_encoding: 0,
            frame_field_mode: NV_ENC_PARAMS_FRAME_FIELD_MODE_FRAME,
            mv_precision: NV_ENC_MV_PRECISION_QUARTER_PEL,
            rc_params: NvEncRcParams::default(),
            encode_codec_config: NvEncCodecConfig::default(),
            reserved: [0; 278],
            reserved2: [null_mut(); 64],
        }
    }
}

/// `_NV_ENC_PRESET_CONFIG` (5128 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncPresetConfig {
    version: u32,
    reserved: u32,
    preset_cfg: NvEncConfig,
    reserved1: [u32; 255],
    reserved2: [*mut c_void; 64],
}

impl Default for NvEncPresetConfig {
    fn default() -> Self {
        Self {
            version: NV_ENC_PRESET_CONFIG_VER,
            reserved: 0,
            preset_cfg: NvEncConfig::default(),
            reserved1: [0; 255],
            reserved2: [null_mut(); 64],
        }
    }
}

/// `_NVENC_EXTERNAL_ME_HINT_COUNTS_PER_BLOCKTYPE` (16 bytes).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy, Default)]
struct NvEncExternalMeHintCountsPerBlockType {
    bitfields: u32,
    reserved1: [u32; 3],
}

/// `_NV_ENC_INITIALIZE_PARAMS` (1808 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncInitializeParams {
    version: u32,
    encode_guid: Guid,
    preset_guid: Guid,
    encode_width: u32,
    encode_height: u32,
    dar_width: u32,
    dar_height: u32,
    frame_rate_num: u32,
    frame_rate_den: u32,
    enable_encode_async: u32,
    enable_ptd: u32,
    bitfields: u32,
    priv_data_size: u32,
    reserved_align: u32,
    priv_data: *mut c_void,
    encode_config: *mut NvEncConfig,
    max_encode_width: u32,
    max_encode_height: u32,
    max_me_hint_counts_per_block: [NvEncExternalMeHintCountsPerBlockType; 2],
    tuning_info: u32,
    buffer_format: u32,
    num_state_buffers: u32,
    reserved: [u32; 286],
    reserved2: [*mut c_void; 64],
}

impl Default for NvEncInitializeParams {
    fn default() -> Self {
        Self {
            version: NV_ENC_INITIALIZE_PARAMS_VER,
            encode_guid: Guid::default(),
            preset_guid: Guid::default(),
            encode_width: 0,
            encode_height: 0,
            dar_width: 0,
            dar_height: 0,
            frame_rate_num: 0,
            frame_rate_den: 1,
            enable_encode_async: 0,
            enable_ptd: 1,
            bitfields: 0,
            priv_data_size: 0,
            reserved_align: 0,
            priv_data: null_mut(),
            encode_config: null_mut(),
            max_encode_width: 0,
            max_encode_height: 0,
            max_me_hint_counts_per_block: [NvEncExternalMeHintCountsPerBlockType::default(); 2],
            tuning_info: NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY,
            buffer_format: NV_ENC_BUFFER_FORMAT_UNDEFINED,
            num_state_buffers: 0,
            reserved: [0; 286],
            reserved2: [null_mut(); 64],
        }
    }
}

/// `_NV_ENC_RECONFIGURE_PARAMS` (1824 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncReconfigureParams {
    version: u32,
    reserved: u32,
    re_init_encode_params: NvEncInitializeParams,
    /// Bit 0: `resetEncoder`, bit 1: `forceIDR`, bits 2..31: `reserved1`.
    flags: u32,
    reserved2: u32,
}

/// `_NV_ENC_CREATE_INPUT_BUFFER` (776 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncCreateInputBuffer {
    version: u32,
    width: u32,
    height: u32,
    memory_heap: u32,
    buffer_fmt: u32,
    reserved: u32,
    input_buffer: *mut c_void,
    p_sys_mem_buffer: *mut c_void,
    reserved1: [u32; 57],
    reserved2: [*mut c_void; 63],
}

impl NvEncCreateInputBuffer {
    fn new(width: u32, height: u32, buffer_fmt: u32) -> Self {
        Self {
            version: NV_ENC_CREATE_INPUT_BUFFER_VER,
            width,
            height,
            memory_heap: NV_ENC_MEMORY_HEAP_SYSMEM_CACHED,
            buffer_fmt,
            reserved: 0,
            input_buffer: null_mut(),
            p_sys_mem_buffer: null_mut(),
            reserved1: [0; 57],
            reserved2: [null_mut(); 63],
        }
    }
}

/// `_NV_ENC_LOCK_INPUT_BUFFER` (1544 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncLockInputBuffer {
    version: u32,
    bitfields: u32,
    input_buffer: *mut c_void,
    buffer_data_ptr: *mut c_void,
    pitch: u32,
    reserved1: [u32; 251],
    reserved2: [*mut c_void; 64],
}

impl NvEncLockInputBuffer {
    fn new(input_buffer: *mut c_void) -> Self {
        Self {
            version: NV_ENC_LOCK_INPUT_BUFFER_VER,
            bitfields: 0,
            input_buffer,
            buffer_data_ptr: null_mut(),
            pitch: 0,
            reserved1: [0; 251],
            reserved2: [null_mut(); 64],
        }
    }
}

/// `_NV_ENC_CREATE_BITSTREAM_BUFFER` (776 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncCreateBitstreamBuffer {
    version: u32,
    size: u32,
    memory_heap: u32,
    reserved: u32,
    bitstream_buffer: *mut c_void,
    bitstream_buffer_ptr: *mut c_void,
    reserved1: [u32; 58],
    reserved2: [*mut c_void; 64],
}

impl NvEncCreateBitstreamBuffer {
    fn new() -> Self {
        Self {
            version: NV_ENC_CREATE_BITSTREAM_BUFFER_VER,
            size: 0,
            memory_heap: NV_ENC_MEMORY_HEAP_SYSMEM_CACHED,
            reserved: 0,
            bitstream_buffer: null_mut(),
            bitstream_buffer_ptr: null_mut(),
            reserved1: [0; 58],
            reserved2: [null_mut(); 64],
        }
    }
}

/// `_NV_ENC_LOCK_BITSTREAM` (1544 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncLockBitstream {
    version: u32,
    bitfields: u32,
    output_bitstream: *mut c_void,
    slice_offsets: *mut u32,
    frame_idx: u32,
    hw_encode_status: u32,
    num_slices: u32,
    bitstream_size_in_bytes: u32,
    output_time_stamp: u64,
    output_duration: u64,
    bitstream_buffer_ptr: *mut c_void,
    picture_type: u32,
    picture_struct: u32,
    frame_avg_qp: u32,
    frame_satd: u32,
    ltr_frame_idx: u32,
    ltr_frame_bitmap: u32,
    temporal_id: u32,
    reserved: [u32; 12],
    intra_mb_count: u32,
    inter_mb_count: u32,
    average_mv_x: i32,
    average_mv_y: i32,
    alpha_layer_size_in_bytes: u32,
    reserved1: [u32; 218],
    reserved2: [*mut c_void; 64],
}

impl NvEncLockBitstream {
    fn new(output_bitstream: *mut c_void) -> Self {
        Self {
            version: NV_ENC_LOCK_BITSTREAM_VER,
            bitfields: 0,
            output_bitstream,
            slice_offsets: null_mut(),
            frame_idx: 0,
            hw_encode_status: 0,
            num_slices: 0,
            bitstream_size_in_bytes: 0,
            output_time_stamp: 0,
            output_duration: 0,
            bitstream_buffer_ptr: null_mut(),
            picture_type: 0,
            picture_struct: 0,
            frame_avg_qp: 0,
            frame_satd: 0,
            ltr_frame_idx: 0,
            ltr_frame_bitmap: 0,
            temporal_id: 0,
            reserved: [0; 12],
            intra_mb_count: 0,
            inter_mb_count: 0,
            average_mv_x: 0,
            average_mv_y: 0,
            alpha_layer_size_in_bytes: 0,
            reserved1: [0; 218],
            reserved2: [null_mut(); 64],
        }
    }
}

/// `_NV_ENC_PIC_PARAMS` with exact head layout through `picture_type` (offsets `0..76`) and
/// generous zero-initialized tail storage covering `codecPicParams` (`NV_ENC_CODEC_PIC_PARAMS`),
/// ME hint fields, and `reserved3`/`reserved4` across SDK 12.x/13.x without touching tail fields.
#[repr(C, align(8))]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncPicParams {
    version: u32,
    input_width: u32,
    input_height: u32,
    input_pitch: u32,
    encode_pic_flags: u32,
    frame_idx: u32,
    input_time_stamp: u64,
    input_duration: u64,
    input_buffer: *mut c_void,
    output_bitstream: *mut c_void,
    completion_event: *mut c_void,
    buffer_fmt: u32,
    picture_struct: u32,
    picture_type: u32,
    _pad_before_codec: u32,
    /// Zeroed tail covering `codecPicParams` (`<= 2048` bytes) + ME hints + `reserved3[286]` +
    /// `reserved4[60]` (`4096` bytes total tail > actual SDK 12.x/13.x tail).
    _codec_and_tail: [u64; 512],
}

/// `_NV_ENC_SEQUENCE_PARAM_PAYLOAD` (1544 bytes on LP64).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct NvEncSequenceParamPayload {
    version: u32,
    in_buffer_size: u32,
    sps_id: u32,
    pps_id: u32,
    spspps_buffer: *mut c_void,
    out_spspps_payload_size: *mut u32,
    reserved: [u32; 250],
    reserved2: [*mut c_void; 64],
}

impl NvEncSequenceParamPayload {
    fn new(buf: &mut [u8], out_size: &mut u32) -> Self {
        Self {
            version: NV_ENC_SEQUENCE_PARAM_PAYLOAD_VER,
            in_buffer_size: buf.len() as u32,
            sps_id: 0,
            pps_id: 0,
            spspps_buffer: buf.as_mut_ptr().cast::<c_void>(),
            out_spspps_payload_size: out_size as *mut u32,
            reserved: [0; 250],
            reserved2: [null_mut(); 64],
        }
    }
}

// ============================================================================
// NVENC Function Pointer Table (`NV_ENCODE_API_FUNCTION_LIST`, 2552 bytes)
// ============================================================================

type NvEncGetEncodeGuidCountFn = unsafe extern "C" fn(*mut c_void, *mut u32) -> NvEncStatus;
type NvEncGetEncodeGuidsFn =
    unsafe extern "C" fn(*mut c_void, *mut Guid, u32, *mut u32) -> NvEncStatus;
type NvEncGetEncodePresetConfigFn =
    unsafe extern "C" fn(*mut c_void, Guid, Guid, *mut NvEncPresetConfig) -> NvEncStatus;
type NvEncGetEncodePresetConfigExFn =
    unsafe extern "C" fn(*mut c_void, Guid, Guid, u32, *mut NvEncPresetConfig) -> NvEncStatus;
type NvEncInitializeEncoderFn =
    unsafe extern "C" fn(*mut c_void, *mut NvEncInitializeParams) -> NvEncStatus;
type NvEncCreateInputBufferFn =
    unsafe extern "C" fn(*mut c_void, *mut NvEncCreateInputBuffer) -> NvEncStatus;
type NvEncDestroyInputBufferFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> NvEncStatus;
type NvEncCreateBitstreamBufferFn =
    unsafe extern "C" fn(*mut c_void, *mut NvEncCreateBitstreamBuffer) -> NvEncStatus;
type NvEncDestroyBitstreamBufferFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> NvEncStatus;
type NvEncEncodePictureFn = unsafe extern "C" fn(*mut c_void, *mut NvEncPicParams) -> NvEncStatus;
type NvEncLockBitstreamFn =
    unsafe extern "C" fn(*mut c_void, *mut NvEncLockBitstream) -> NvEncStatus;
type NvEncUnlockBitstreamFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> NvEncStatus;
type NvEncLockInputBufferFn =
    unsafe extern "C" fn(*mut c_void, *mut NvEncLockInputBuffer) -> NvEncStatus;
type NvEncUnlockInputBufferFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> NvEncStatus;
type NvEncGetSequenceParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut NvEncSequenceParamPayload) -> NvEncStatus;
type NvEncDestroyEncoderFn = unsafe extern "C" fn(*mut c_void) -> NvEncStatus;
type NvEncOpenEncodeSessionExFn =
    unsafe extern "C" fn(*mut NvEncOpenEncodeSessionExParams, *mut *mut c_void) -> NvEncStatus;
type NvEncReconfigureEncoderFn =
    unsafe extern "C" fn(*mut c_void, *mut NvEncReconfigureParams) -> NvEncStatus;
type NvEncGetLastErrorStringFn = unsafe extern "C" fn(*mut c_void) -> *const c_char;

type NvEncodeApiGetMaxSupportedVersionFn = unsafe extern "C" fn(*mut u32) -> NvEncStatus;
type NvEncodeApiCreateInstanceFn =
    unsafe extern "C" fn(*mut NvEncodeApiFunctionList) -> NvEncStatus;

/// Exact LP64 `NV_ENCODE_API_FUNCTION_LIST` dispatch table (`8 + 318 * 8 = 2552` bytes).
#[repr(C)]
#[allow(dead_code)]
struct NvEncodeApiFunctionList {
    version: u32,
    reserved: u32,
    nv_enc_open_encode_session: *mut c_void,
    nv_enc_get_encode_guid_count: Option<NvEncGetEncodeGuidCountFn>,
    nv_enc_get_encode_profile_guid_count: *mut c_void,
    nv_enc_get_encode_profile_guids: *mut c_void,
    nv_enc_get_encode_guids: Option<NvEncGetEncodeGuidsFn>,
    nv_enc_get_input_format_count: *mut c_void,
    nv_enc_get_input_formats: *mut c_void,
    nv_enc_get_encode_caps: *mut c_void,
    nv_enc_get_encode_preset_count: *mut c_void,
    nv_enc_get_encode_preset_guids: *mut c_void,
    nv_enc_get_encode_preset_config: Option<NvEncGetEncodePresetConfigFn>,
    nv_enc_initialize_encoder: Option<NvEncInitializeEncoderFn>,
    nv_enc_create_input_buffer: Option<NvEncCreateInputBufferFn>,
    nv_enc_destroy_input_buffer: Option<NvEncDestroyInputBufferFn>,
    nv_enc_create_bitstream_buffer: Option<NvEncCreateBitstreamBufferFn>,
    nv_enc_destroy_bitstream_buffer: Option<NvEncDestroyBitstreamBufferFn>,
    nv_enc_encode_picture: Option<NvEncEncodePictureFn>,
    nv_enc_lock_bitstream: Option<NvEncLockBitstreamFn>,
    nv_enc_unlock_bitstream: Option<NvEncUnlockBitstreamFn>,
    nv_enc_lock_input_buffer: Option<NvEncLockInputBufferFn>,
    nv_enc_unlock_input_buffer: Option<NvEncUnlockInputBufferFn>,
    nv_enc_get_encode_stats: *mut c_void,
    nv_enc_get_sequence_params: Option<NvEncGetSequenceParamsFn>,
    nv_enc_register_async_event: *mut c_void,
    nv_enc_unregister_async_event: *mut c_void,
    nv_enc_map_input_resource: *mut c_void,
    nv_enc_unmap_input_resource: *mut c_void,
    nv_enc_destroy_encoder: Option<NvEncDestroyEncoderFn>,
    nv_enc_invalidate_ref_frames: *mut c_void,
    nv_enc_open_encode_session_ex: Option<NvEncOpenEncodeSessionExFn>,
    nv_enc_register_resource: *mut c_void,
    nv_enc_unregister_resource: *mut c_void,
    nv_enc_reconfigure_encoder: Option<NvEncReconfigureEncoderFn>,
    reserved1: *mut c_void,
    nv_enc_create_mv_buffer: *mut c_void,
    nv_enc_destroy_mv_buffer: *mut c_void,
    nv_enc_run_motion_estimation_only: *mut c_void,
    nv_enc_get_last_error_string: Option<NvEncGetLastErrorStringFn>,
    nv_enc_set_io_cuda_streams: *mut c_void,
    nv_enc_get_encode_preset_config_ex: Option<NvEncGetEncodePresetConfigExFn>,
    nv_enc_get_sequence_param_ex: *mut c_void,
    nv_enc_restore_encoder_state: *mut c_void,
    nv_enc_lookahead_picture: *mut c_void,
    reserved2: [*mut c_void; 275],
}

impl NvEncodeApiFunctionList {
    fn new_boxed() -> Box<Self> {
        Box::new(Self {
            version: NV_ENCODE_API_FUNCTION_LIST_VER,
            reserved: 0,
            nv_enc_open_encode_session: null_mut(),
            nv_enc_get_encode_guid_count: None,
            nv_enc_get_encode_profile_guid_count: null_mut(),
            nv_enc_get_encode_profile_guids: null_mut(),
            nv_enc_get_encode_guids: None,
            nv_enc_get_input_format_count: null_mut(),
            nv_enc_get_input_formats: null_mut(),
            nv_enc_get_encode_caps: null_mut(),
            nv_enc_get_encode_preset_count: null_mut(),
            nv_enc_get_encode_preset_guids: null_mut(),
            nv_enc_get_encode_preset_config: None,
            nv_enc_initialize_encoder: None,
            nv_enc_create_input_buffer: None,
            nv_enc_destroy_input_buffer: None,
            nv_enc_create_bitstream_buffer: None,
            nv_enc_destroy_bitstream_buffer: None,
            nv_enc_encode_picture: None,
            nv_enc_lock_bitstream: None,
            nv_enc_unlock_bitstream: None,
            nv_enc_lock_input_buffer: None,
            nv_enc_unlock_input_buffer: None,
            nv_enc_get_encode_stats: null_mut(),
            nv_enc_get_sequence_params: None,
            nv_enc_register_async_event: null_mut(),
            nv_enc_unregister_async_event: null_mut(),
            nv_enc_map_input_resource: null_mut(),
            nv_enc_unmap_input_resource: null_mut(),
            nv_enc_destroy_encoder: None,
            nv_enc_invalidate_ref_frames: null_mut(),
            nv_enc_open_encode_session_ex: None,
            nv_enc_register_resource: null_mut(),
            nv_enc_unregister_resource: null_mut(),
            nv_enc_reconfigure_encoder: None,
            reserved1: null_mut(),
            nv_enc_create_mv_buffer: null_mut(),
            nv_enc_destroy_mv_buffer: null_mut(),
            nv_enc_run_motion_estimation_only: null_mut(),
            nv_enc_get_last_error_string: None,
            nv_enc_set_io_cuda_streams: null_mut(),
            nv_enc_get_encode_preset_config_ex: None,
            nv_enc_get_sequence_param_ex: null_mut(),
            nv_enc_restore_encoder_state: null_mut(),
            nv_enc_lookahead_picture: null_mut(),
            reserved2: [null_mut(); 275],
        })
    }

    fn has_required_entry_points(&self) -> bool {
        self.nv_enc_open_encode_session_ex.is_some()
            && self.nv_enc_initialize_encoder.is_some()
            && self.nv_enc_create_input_buffer.is_some()
            && self.nv_enc_destroy_input_buffer.is_some()
            && self.nv_enc_lock_input_buffer.is_some()
            && self.nv_enc_unlock_input_buffer.is_some()
            && self.nv_enc_create_bitstream_buffer.is_some()
            && self.nv_enc_destroy_bitstream_buffer.is_some()
            && self.nv_enc_encode_picture.is_some()
            && self.nv_enc_lock_bitstream.is_some()
            && self.nv_enc_unlock_bitstream.is_some()
            && self.nv_enc_destroy_encoder.is_some()
    }
}

fn nvenc_status_name(status: NvEncStatus) -> &'static str {
    match status {
        NV_ENC_SUCCESS => "NV_ENC_SUCCESS",
        NV_ENC_ERR_NO_ENCODE_DEVICE => "NV_ENC_ERR_NO_ENCODE_DEVICE",
        NV_ENC_ERR_UNSUPPORTED_DEVICE => "NV_ENC_ERR_UNSUPPORTED_DEVICE",
        NV_ENC_ERR_INVALID_ENCODERDEVICE => "NV_ENC_ERR_INVALID_ENCODERDEVICE",
        NV_ENC_ERR_INVALID_DEVICE => "NV_ENC_ERR_INVALID_DEVICE",
        NV_ENC_ERR_DEVICE_NOT_EXIST => "NV_ENC_ERR_DEVICE_NOT_EXIST",
        NV_ENC_ERR_INVALID_PTR => "NV_ENC_ERR_INVALID_PTR",
        NV_ENC_ERR_INVALID_EVENT => "NV_ENC_ERR_INVALID_EVENT",
        NV_ENC_ERR_INVALID_PARAM => "NV_ENC_ERR_INVALID_PARAM",
        NV_ENC_ERR_INVALID_CALL => "NV_ENC_ERR_INVALID_CALL",
        NV_ENC_ERR_OUT_OF_MEMORY => "NV_ENC_ERR_OUT_OF_MEMORY",
        NV_ENC_ERR_ENCODER_NOT_INITIALIZED => "NV_ENC_ERR_ENCODER_NOT_INITIALIZED",
        NV_ENC_ERR_UNSUPPORTED_PARAM => "NV_ENC_ERR_UNSUPPORTED_PARAM",
        NV_ENC_ERR_LOCK_BUSY => "NV_ENC_ERR_LOCK_BUSY",
        NV_ENC_ERR_NOT_ENOUGH_BUFFER => "NV_ENC_ERR_NOT_ENOUGH_BUFFER",
        NV_ENC_ERR_INVALID_VERSION => "NV_ENC_ERR_INVALID_VERSION",
        NV_ENC_ERR_MAP_FAILED => "NV_ENC_ERR_MAP_FAILED",
        NV_ENC_ERR_NEED_MORE_INPUT => "NV_ENC_ERR_NEED_MORE_INPUT",
        NV_ENC_ERR_ENCODER_BUSY => "NV_ENC_ERR_ENCODER_BUSY",
        NV_ENC_ERR_EVENT_NOT_REGISTERD => "NV_ENC_ERR_EVENT_NOT_REGISTERD",
        NV_ENC_ERR_GENERIC => "NV_ENC_ERR_GENERIC",
        NV_ENC_ERR_INCOMPATIBLE_CLIENT_KEY => "NV_ENC_ERR_INCOMPATIBLE_CLIENT_KEY",
        NV_ENC_ERR_UNIMPLEMENTED => "NV_ENC_ERR_UNIMPLEMENTED",
        NV_ENC_ERR_RESOURCE_REGISTER_FAILED => "NV_ENC_ERR_RESOURCE_REGISTER_FAILED",
        NV_ENC_ERR_RESOURCE_NOT_REGISTERED => "NV_ENC_ERR_RESOURCE_NOT_REGISTERED",
        NV_ENC_ERR_RESOURCE_NOT_MAPPED => "NV_ENC_ERR_RESOURCE_NOT_MAPPED",
        _ => "NV_ENC_ERR_UNKNOWN",
    }
}

// ============================================================================
// RAII dlopen handles & runtime loader tables
// ============================================================================

/// RAII wrapper around a `libc::dlopen` shared-object handle that always invokes `libc::dlclose`.
struct DlHandle(*mut c_void);

// SAFETY: A `dlopen` handle is an opaque process-global linker handle with no thread affinity;
// exclusive ownership guarantees `dlclose` runs once after all symbols/sessions are torn down.
unsafe impl Send for DlHandle {}

impl DlHandle {
    fn open(soname: &CStr) -> Option<Self> {
        // SAFETY: `soname` is a valid NUL-terminated C string; `RTLD_NOW | RTLD_LOCAL` avoids
        // polluting global symbol resolution and validates dependencies eagerly.
        let handle = unsafe { libc::dlopen(soname.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }

    /// Resolves a dynamic function symbol and reinterprets it as `T`.
    ///
    /// # Safety
    ///
    /// - `T` must be a pointer-sized `unsafe extern "C" fn` type (`size_of::<T>() ==
    ///   size_of::<*mut c_void>()`) matching the exact C ABI signature of `sym` in this library.
    /// - The returned function pointer must not outlive `self`.
    unsafe fn load_sym<T: Copy>(&self, sym: &CStr) -> Option<T> {
        debug_assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<*mut c_void>());
        // SAFETY: `self.0` is a valid non-null `dlopen` handle and `sym` is NUL-terminated.
        let ptr = unsafe { libc::dlsym(self.0, sym.as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` is non-null and caller guarantees `T` is a pointer-sized `extern "C" fn`
        // matching the C ABI of `sym`.
        Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) })
    }
}

impl Drop for DlHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid non-null `dlopen` handle owned exclusively by `self`;
            // all encoder sessions and CUDA contexts referencing symbols from this handle are
            // declared before `_lib` and destroyed before `DlHandle::drop` runs.
            unsafe {
                libc::dlclose(self.0);
            }
            self.0 = null_mut();
        }
    }
}

/// Loaded `libcuda.so.1` driver API symbols + RAII library handle (or mock function table in tests).
struct CudaRuntime {
    cu_init: CuInitFn,
    cu_device_get_count: CuDeviceGetCountFn,
    cu_device_get: CuDeviceGetFn,
    cu_device_primary_ctx_retain: Option<CuDevicePrimaryCtxRetainFn>,
    cu_device_primary_ctx_release: Option<CuDevicePrimaryCtxReleaseFn>,
    cu_ctx_create_v2: Option<CuCtxCreateV2Fn>,
    cu_ctx_destroy_v2: Option<CuCtxDestroyV2Fn>,
    cu_ctx_push_current_v2: CuCtxPushCurrentV2Fn,
    cu_ctx_pop_current_v2: CuCtxPopCurrentV2Fn,
    _lib: Option<DlHandle>,
}

// SAFETY: Function pointers loaded from `libcuda.so.1` and `DlHandle` have no thread affinity.
unsafe impl Send for CudaRuntime {}

impl CudaRuntime {
    fn load() -> Result<Self, CoreError> {
        let lib = DlHandle::open(c"libcuda.so.1").ok_or_else(|| {
            CoreError::Unsupported(
                "libcuda.so.1 not found (NVIDIA CUDA driver unavailable)".to_string(),
            )
        })?;

        // SAFETY: Every symbol name is a documented `libcuda.so.1` CUDA Driver API function whose
        // C ABI signature exactly matches its corresponding `unsafe extern "C" fn` type alias, and
        // `lib` stays owned inside `CudaRuntime` for the lifetime of all calls.
        let runtime = unsafe {
            let cu_init: CuInitFn = lib.load_sym(c"cuInit").ok_or_else(|| {
                CoreError::Unsupported("libcuda.so.1 missing symbol cuInit".to_string())
            })?;
            let cu_device_get_count: CuDeviceGetCountFn =
                lib.load_sym(c"cuDeviceGetCount").ok_or_else(|| {
                    CoreError::Unsupported(
                        "libcuda.so.1 missing symbol cuDeviceGetCount".to_string(),
                    )
                })?;
            let cu_device_get: CuDeviceGetFn = lib.load_sym(c"cuDeviceGet").ok_or_else(|| {
                CoreError::Unsupported("libcuda.so.1 missing symbol cuDeviceGet".to_string())
            })?;
            let cu_device_primary_ctx_retain: Option<CuDevicePrimaryCtxRetainFn> =
                lib.load_sym(c"cuDevicePrimaryCtxRetain");
            let cu_device_primary_ctx_release: Option<CuDevicePrimaryCtxReleaseFn> = lib
                .load_sym(c"cuDevicePrimaryCtxRelease_v2")
                .or_else(|| lib.load_sym(c"cuDevicePrimaryCtxRelease"));
            let cu_ctx_create_v2: Option<CuCtxCreateV2Fn> = lib.load_sym(c"cuCtxCreate_v2");
            let cu_ctx_destroy_v2: Option<CuCtxDestroyV2Fn> = lib.load_sym(c"cuCtxDestroy_v2");
            let cu_ctx_push_current_v2: CuCtxPushCurrentV2Fn =
                lib.load_sym(c"cuCtxPushCurrent_v2").ok_or_else(|| {
                    CoreError::Unsupported(
                        "libcuda.so.1 missing symbol cuCtxPushCurrent_v2".to_string(),
                    )
                })?;
            let cu_ctx_pop_current_v2: CuCtxPopCurrentV2Fn =
                lib.load_sym(c"cuCtxPopCurrent_v2").ok_or_else(|| {
                    CoreError::Unsupported(
                        "libcuda.so.1 missing symbol cuCtxPopCurrent_v2".to_string(),
                    )
                })?;

            let has_primary =
                cu_device_primary_ctx_retain.is_some() && cu_device_primary_ctx_release.is_some();
            let has_create = cu_ctx_create_v2.is_some() && cu_ctx_destroy_v2.is_some();
            if !has_primary && !has_create {
                return Err(CoreError::Unsupported(
                    "libcuda.so.1 missing both primary-context and cuCtxCreate_v2 symbols"
                        .to_string(),
                ));
            }

            Self {
                cu_init,
                cu_device_get_count,
                cu_device_get,
                cu_device_primary_ctx_retain,
                cu_device_primary_ctx_release,
                cu_ctx_create_v2,
                cu_ctx_destroy_v2,
                cu_ctx_push_current_v2,
                cu_ctx_pop_current_v2,
                _lib: Some(lib),
            }
        };
        Ok(runtime)
    }

    fn init_and_count_devices(&self) -> Result<c_int, CoreError> {
        // SAFETY: `cuInit(0)` has no pointer preconditions and is safe to call repeatedly in CUDA.
        let rc = unsafe { (self.cu_init)(0) };
        if rc != CUDA_SUCCESS {
            return Err(CoreError::Unsupported(format!(
                "CUDA cuInit(0) failed with CUresult({rc})"
            )));
        }
        let mut count: c_int = 0;
        // SAFETY: `cuInit` succeeded and `&mut count` is a valid aligned `c_int` out-pointer.
        let rc = unsafe { (self.cu_device_get_count)(&mut count) };
        if rc != CUDA_SUCCESS {
            return Err(CoreError::Unsupported(format!(
                "CUDA cuDeviceGetCount failed with CUresult({rc})"
            )));
        }
        if count <= 0 {
            return Err(CoreError::Unsupported(
                "CUDA driver initialized with 0 available GPU devices".to_string(),
            ));
        }
        Ok(count)
    }
}

/// Loaded `libnvidia-encode.so.1` entry points + RAII library handle (or mock pointers in tests).
struct NvencRuntime {
    get_max_supported_version: NvEncodeApiGetMaxSupportedVersionFn,
    create_instance: NvEncodeApiCreateInstanceFn,
    _lib: Option<DlHandle>,
}

// SAFETY: Function pointers loaded from `libnvidia-encode.so.1` and `DlHandle` have no thread affinity.
unsafe impl Send for NvencRuntime {}

impl NvencRuntime {
    fn load() -> Result<Self, CoreError> {
        let lib = DlHandle::open(c"libnvidia-encode.so.1").ok_or_else(|| {
            CoreError::Unsupported(
                "libnvidia-encode.so.1 not found (NVIDIA NVENC driver library unavailable)"
                    .to_string(),
            )
        })?;

        // SAFETY: Both symbols are the two documented exported C entry points of
        // `libnvidia-encode.so.1` with exact signatures matching the function pointer types, and
        // `lib` remains owned inside `NvencRuntime` for as long as the symbols are called.
        let runtime = unsafe {
            let get_max_supported_version: NvEncodeApiGetMaxSupportedVersionFn = lib
                .load_sym(c"NvEncodeAPIGetMaxSupportedVersion")
                .ok_or_else(|| {
                    CoreError::Unsupported(
                        "libnvidia-encode.so.1 missing NvEncodeAPIGetMaxSupportedVersion"
                            .to_string(),
                    )
                })?;
            let create_instance: NvEncodeApiCreateInstanceFn =
                lib.load_sym(c"NvEncodeAPICreateInstance").ok_or_else(|| {
                    CoreError::Unsupported(
                        "libnvidia-encode.so.1 missing NvEncodeAPICreateInstance".to_string(),
                    )
                })?;
            Self {
                get_max_supported_version,
                create_instance,
                _lib: Some(lib),
            }
        };
        Ok(runtime)
    }

    fn query_max_supported_version(&self) -> Result<u32, CoreError> {
        let mut max_ver: u32 = 0;
        // SAFETY: `&mut max_ver` is a valid aligned `u32` out-pointer.
        let status = unsafe { (self.get_max_supported_version)(&mut max_ver) };
        if status != NV_ENC_SUCCESS {
            return Err(CoreError::Unsupported(format!(
                "NvEncodeAPIGetMaxSupportedVersion failed: {} ({status})",
                nvenc_status_name(status)
            )));
        }
        Ok(max_ver)
    }

    fn create_function_list(&self) -> Result<Box<NvEncodeApiFunctionList>, CoreError> {
        let mut fn_list = NvEncodeApiFunctionList::new_boxed();
        // SAFETY: `fn_list` is heap-allocated, initialized with `NV_ENCODE_API_FUNCTION_LIST_VER`,
        // and matches the exact LP64 `NV_ENCODE_API_FUNCTION_LIST` layout.
        let status = unsafe { (self.create_instance)(fn_list.as_mut()) };
        if status != NV_ENC_SUCCESS {
            return Err(CoreError::Unsupported(format!(
                "NvEncodeAPICreateInstance failed: {} ({status})",
                nvenc_status_name(status)
            )));
        }
        if !fn_list.has_required_entry_points() {
            return Err(CoreError::Unsupported(
                "NvEncodeAPICreateInstance returned incomplete NVENC function table".to_string(),
            ));
        }
        Ok(fn_list)
    }
}

/// RAII owned CUDA context bound to device 0, released/destroyed before `libcuda.so.1` closes.
struct OwnedCudaContext {
    ctx: CuContext,
    device: CuDevice,
    is_primary: bool,
    // Declared AFTER `ctx` so `Drop::drop` releases `ctx` while `libcuda.so.1` is still open.
    cuda: CudaRuntime,
}

// SAFETY: `OwnedCudaContext` exclusively owns its CUDA context reference (`ctx`) and `CudaRuntime`.
// The context is never left current on a thread across calls (every NVENC operation uses
// `CudaCtxGuard` to push on entry and pop on exit), so moving between threads is sound.
unsafe impl Send for OwnedCudaContext {}

impl OwnedCudaContext {
    fn open(cuda: CudaRuntime) -> Result<Self, CoreError> {
        let _count = cuda.init_and_count_devices()?;

        let mut device: CuDevice = 0;
        // SAFETY: `cuInit` and `cuDeviceGetCount > 0` succeeded; ordinal 0 is valid and `&mut device`
        // is an aligned writable out-pointer.
        let rc = unsafe { (cuda.cu_device_get)(&mut device, 0) };
        if rc != CUDA_SUCCESS {
            return Err(CoreError::Unsupported(format!(
                "CUDA cuDeviceGet(0) failed with CUresult({rc})"
            )));
        }

        if let (Some(retain_fn), Some(_release_fn)) = (
            cuda.cu_device_primary_ctx_retain,
            cuda.cu_device_primary_ctx_release,
        ) {
            let mut ctx: CuContext = null_mut();
            // SAFETY: `device` was returned by `cuDeviceGet(0)` and `&mut ctx` is a valid aligned
            // out-pointer; `retain_fn` does not push the context onto the calling thread.
            let rc = unsafe { retain_fn(&mut ctx, device) };
            if rc == CUDA_SUCCESS && !ctx.is_null() {
                return Ok(Self {
                    ctx,
                    device,
                    is_primary: true,
                    cuda,
                });
            }
        }

        if let (Some(create_fn), Some(destroy_fn)) = (cuda.cu_ctx_create_v2, cuda.cu_ctx_destroy_v2)
        {
            let mut ctx: CuContext = null_mut();
            // SAFETY: `device` was returned by `cuDeviceGet(0)` and `&mut ctx` is a valid aligned
            // out-pointer; `cuCtxCreate_v2` pushes the created context onto the current thread.
            let rc = unsafe { create_fn(&mut ctx, 0, device) };
            if rc != CUDA_SUCCESS || ctx.is_null() {
                return Err(CoreError::Unsupported(format!(
                    "CUDA cuCtxCreate_v2 failed with CUresult({rc})"
                )));
            }
            let mut popped: CuContext = null_mut();
            // SAFETY: `cuCtxCreate_v2` just pushed `ctx` onto the current thread; popping it
            // leaves the calling thread's context stack balanced before moving across threads.
            let pop_rc = unsafe { (cuda.cu_ctx_pop_current_v2)(&mut popped) };
            if pop_rc != CUDA_SUCCESS {
                // SAFETY: `ctx` is a valid created context; destroy it before returning error.
                unsafe {
                    let _ = destroy_fn(ctx);
                }
                return Err(CoreError::Encode(format!(
                    "CUDA cuCtxPopCurrent_v2 after context creation failed with CUresult({pop_rc})"
                )));
            }
            return Ok(Self {
                ctx,
                device,
                is_primary: false,
                cuda,
            });
        }

        Err(CoreError::Unsupported(
            "failed to acquire a CUDA context via cuDevicePrimaryCtxRetain or cuCtxCreate_v2"
                .to_string(),
        ))
    }

    fn push_current(&self) -> Result<CudaCtxGuard<'_>, CoreError> {
        // SAFETY: `self.ctx` is a valid non-null CUDA context owned by `self`.
        let rc = unsafe { (self.cuda.cu_ctx_push_current_v2)(self.ctx) };
        if rc != CUDA_SUCCESS {
            return Err(CoreError::Encode(format!(
                "CUDA cuCtxPushCurrent_v2 failed with CUresult({rc})"
            )));
        }
        Ok(CudaCtxGuard {
            pop_fn: self.cuda.cu_ctx_pop_current_v2,
            _owner: self,
        })
    }
}

impl Drop for OwnedCudaContext {
    fn drop(&mut self) {
        if self.ctx.is_null() {
            return;
        }
        if self.is_primary {
            if let Some(release_fn) = self.cuda.cu_device_primary_ctx_release {
                // SAFETY: `self.device` had its primary context retained in `OwnedCudaContext::open`
                // and `self.cuda` keeps `libcuda.so.1` mapped until after `Drop::drop` returns.
                unsafe {
                    let _ = release_fn(self.device);
                }
            }
        } else if let Some(destroy_fn) = self.cuda.cu_ctx_destroy_v2 {
            // SAFETY: `self.ctx` was created via `cuCtxCreate_v2`, is not active on any thread,
            // and `self.cuda` keeps `libcuda.so.1` mapped until after `Drop::drop` returns.
            unsafe {
                let _ = destroy_fn(self.ctx);
            }
        }
        self.ctx = null_mut();
    }
}

/// Scoped RAII guard that pops the CUDA context on drop, even on early error return.
struct CudaCtxGuard<'a> {
    pop_fn: CuCtxPopCurrentV2Fn,
    _owner: &'a OwnedCudaContext,
}

impl Drop for CudaCtxGuard<'_> {
    fn drop(&mut self) {
        let mut popped: CuContext = null_mut();
        // SAFETY: `CudaCtxGuard` is constructed only after a matching `cuCtxPushCurrent_v2`
        // succeeded, and `_owner` keeps `libcuda.so.1` alive for the guard's lifetime.
        unsafe {
            let _ = (self.pop_fn)(&mut popped);
        }
    }
}

/// NVENC encoder handle, input/bitstream buffer handles, function table, and `dlopen` handle.
///
/// Split from `OwnedCudaContext` inside [`NvencSession`] so callers can push a borrow-checked
/// [`CudaCtxGuard`] while mutably operating on NVENC handles without aliasing `cuda_ctx`.
struct NvencHandles {
    encoder: *mut c_void,
    input_buf_nv12: *mut c_void,
    input_buf_argb: *mut c_void,
    bitstream_buf: *mut c_void,
    fn_list: Box<NvEncodeApiFunctionList>,
    _nvenc_runtime: NvencRuntime,
}

// SAFETY: `NvencHandles` exclusively owns its NVENC session handle, buffers, function table, and
// `NvencRuntime`. All operations serialize through `&mut NvencEncoder` (`!Sync`).
unsafe impl Send for NvencHandles {}

impl NvencHandles {
    fn last_error_detail(&self) -> Option<String> {
        if self.encoder.is_null() {
            return None;
        }
        let get_err = self.fn_list.nv_enc_get_last_error_string?;
        // SAFETY: `self.encoder` is an open non-null NVENC session handle and `get_err` returns
        // either NULL or a NUL-terminated static/session error string valid until the next call.
        let ptr = unsafe { get_err(self.encoder) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` was verified non-null and points to a C string returned by NVENC.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .trim()
            .to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    fn format_status(&self, op: &str, status: NvEncStatus) -> String {
        let code_name = nvenc_status_name(status);
        match self.last_error_detail() {
            Some(detail) => format!("NVENC {op} failed: {code_name} ({status}): {detail}"),
            None => format!("NVENC {op} failed: {code_name} ({status})"),
        }
    }
}

/// RAII NVENC session owning encoder handle, input/bitstream buffers, function table, and runtimes.
///
/// Field declaration order guarantees deterministic teardown:
/// 1. `Drop::drop` pushes CUDA context -> destroys bitstream buffer -> destroys input buffers ->
///    destroys encoder session -> pops CUDA context.
/// 2. Fields drop in order: `handles` (`fn_list` -> `_nvenc_runtime` `dlclose(libnvidia-encode.so.1)`)
///    -> `cuda_ctx` (releases/destroys CUDA context, then `dlclose(libcuda.so.1)`).
struct NvencSession {
    handles: NvencHandles,
    cuda_ctx: OwnedCudaContext,
}

// SAFETY: Both `NvencHandles` and `OwnedCudaContext` are `Send` and exclusively owned.
unsafe impl Send for NvencSession {}

impl Drop for NvencSession {
    fn drop(&mut self) {
        if self.handles.encoder.is_null() {
            return;
        }
        let _ctx_guard = self.cuda_ctx.push_current().ok();

        if !self.handles.bitstream_buf.is_null() {
            if let Some(destroy_bs) = self.handles.fn_list.nv_enc_destroy_bitstream_buffer {
                // SAFETY: `self.handles.encoder` and `self.handles.bitstream_buf` are valid non-null
                // NVENC handles created in this session and not yet destroyed.
                unsafe {
                    let _ = destroy_bs(self.handles.encoder, self.handles.bitstream_buf);
                }
            }
            self.handles.bitstream_buf = null_mut();
        }

        if !self.handles.input_buf_argb.is_null() {
            if let Some(destroy_in) = self.handles.fn_list.nv_enc_destroy_input_buffer {
                // SAFETY: `self.handles.encoder` and `self.handles.input_buf_argb` are valid non-null
                // NVENC handles created in this session and not yet destroyed.
                unsafe {
                    let _ = destroy_in(self.handles.encoder, self.handles.input_buf_argb);
                }
            }
            self.handles.input_buf_argb = null_mut();
        }

        if !self.handles.input_buf_nv12.is_null() {
            if let Some(destroy_in) = self.handles.fn_list.nv_enc_destroy_input_buffer {
                // SAFETY: `self.handles.encoder` and `self.handles.input_buf_nv12` are valid non-null
                // NVENC handles created in this session and not yet destroyed.
                unsafe {
                    let _ = destroy_in(self.handles.encoder, self.handles.input_buf_nv12);
                }
            }
            self.handles.input_buf_nv12 = null_mut();
        }

        if let Some(destroy_enc) = self.handles.fn_list.nv_enc_destroy_encoder {
            // SAFETY: All input and bitstream buffers belonging to `self.handles.encoder` were
            // destroyed above; `_nvenc_runtime` keeps `libnvidia-encode.so.1` mapped until after drop.
            unsafe {
                let _ = destroy_enc(self.handles.encoder);
            }
        }
        self.handles.encoder = null_mut();
    }
}

/// RAII unlock guard ensuring `nvEncUnlockInputBuffer` always runs even on validation error.
struct LockedInputGuard<'a> {
    handles: &'a NvencHandles,
    input_buf: *mut c_void,
    unlocked: bool,
}

impl LockedInputGuard<'_> {
    fn unlock(mut self) -> Result<(), CoreError> {
        let unlock_fn = self
            .handles
            .fn_list
            .nv_enc_unlock_input_buffer
            .ok_or_else(|| {
                CoreError::Encode("NVENC function table missing nvEncUnlockInputBuffer".to_string())
            })?;
        self.unlocked = true;
        // SAFETY: `self.handles.encoder` and `self.input_buf` are valid, currently locked handles
        // within an active CUDA context guard.
        let status = unsafe { unlock_fn(self.handles.encoder, self.input_buf) };
        if status != NV_ENC_SUCCESS {
            return Err(CoreError::Encode(
                self.handles.format_status("nvEncUnlockInputBuffer", status),
            ));
        }
        Ok(())
    }
}

impl Drop for LockedInputGuard<'_> {
    fn drop(&mut self) {
        if !self.unlocked {
            if let Some(unlock_fn) = self.handles.fn_list.nv_enc_unlock_input_buffer {
                // SAFETY: `self.handles.encoder` and `self.input_buf` remain locked and valid
                // because `unlock()` was not reached before early return/unwind.
                unsafe {
                    let _ = unlock_fn(self.handles.encoder, self.input_buf);
                }
            }
            self.unlocked = true;
        }
    }
}

/// RAII unlock guard ensuring `nvEncUnlockBitstream` always runs even on parse error.
struct LockedBitstreamGuard<'a> {
    handles: &'a NvencHandles,
    bitstream_buf: *mut c_void,
    unlocked: bool,
}

impl LockedBitstreamGuard<'_> {
    fn unlock(mut self) -> Result<(), CoreError> {
        let unlock_fn = self
            .handles
            .fn_list
            .nv_enc_unlock_bitstream
            .ok_or_else(|| {
                CoreError::Encode("NVENC function table missing nvEncUnlockBitstream".to_string())
            })?;
        self.unlocked = true;
        // SAFETY: `self.handles.encoder` and `self.bitstream_buf` are valid, currently locked
        // handles within an active CUDA context guard.
        let status = unsafe { unlock_fn(self.handles.encoder, self.bitstream_buf) };
        if status != NV_ENC_SUCCESS {
            return Err(CoreError::Encode(
                self.handles.format_status("nvEncUnlockBitstream", status),
            ));
        }
        Ok(())
    }
}

impl Drop for LockedBitstreamGuard<'_> {
    fn drop(&mut self) {
        if !self.unlocked {
            if let Some(unlock_fn) = self.handles.fn_list.nv_enc_unlock_bitstream {
                // SAFETY: `self.handles.encoder` and `self.bitstream_buf` remain locked and valid
                // because `unlock()` was not reached before early return/unwind.
                unsafe {
                    let _ = unlock_fn(self.handles.encoder, self.bitstream_buf);
                }
            }
            self.unlocked = true;
        }
    }
}

// ============================================================================
// Lightweight NVENC Availability Probe (for `doctor.rs`)
// ============================================================================

/// Lightweight runtime availability diagnostics for NVIDIA NVENC (`libcuda.so.1` +
/// `libnvidia-encode.so.1`), designed for privacy-safe reporting in `doctor.rs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvencProbeInfo {
    /// Whether `libcuda.so.1`, `libnvidia-encode.so.1`, at least one CUDA GPU device, and NVENC
    /// API >= 12.0 are available on this host.
    pub available: bool,
    /// Driver-reported maximum supported NVENC API version formatted as `"<major>.<minor>"`
    /// (e.g., `"12.2"` or `"13.0"`), if `libnvidia-encode.so.1` was loaded and queried.
    pub driver_api_version: Option<String>,
    /// Whether live mid-stream ABR bitrate reconfiguration (`nvEncReconfigureEncoder`) is ready.
    pub dynamic_bitrate_ready: bool,
    /// Concise, privacy-safe human-readable status note.
    pub detail: String,
}

fn probe_nvenc_with_runtimes(
    nvenc_res: Result<NvencRuntime, CoreError>,
    cuda_res: Result<CudaRuntime, CoreError>,
) -> NvencProbeInfo {
    let nvenc = match nvenc_res {
        Ok(rt) => rt,
        Err(err) => {
            return NvencProbeInfo {
                available: false,
                driver_api_version: None,
                dynamic_bitrate_ready: false,
                detail: err.to_string(),
            };
        }
    };

    let max_ver = match nvenc.query_max_supported_version() {
        Ok(v) => v,
        Err(err) => {
            return NvencProbeInfo {
                available: false,
                driver_api_version: None,
                dynamic_bitrate_ready: false,
                detail: err.to_string(),
            };
        }
    };

    let (major, minor) = decode_nvenc_packed_version(max_ver);
    let version_str = format!("{major}.{minor}");

    if !is_supported_nvenc_api_version(max_ver) {
        return NvencProbeInfo {
            available: false,
            driver_api_version: Some(version_str),
            dynamic_bitrate_ready: false,
            detail: format!(
                "NVENC API {major}.{minor} is below required 12.0 baseline (NVIDIA driver 550+ required)"
            ),
        };
    }

    let fn_list = match nvenc.create_function_list() {
        Ok(fl) => fl,
        Err(err) => {
            return NvencProbeInfo {
                available: false,
                driver_api_version: Some(version_str),
                dynamic_bitrate_ready: false,
                detail: err.to_string(),
            };
        }
    };

    let cuda = match cuda_res {
        Ok(rt) => rt,
        Err(err) => {
            return NvencProbeInfo {
                available: false,
                driver_api_version: Some(version_str),
                dynamic_bitrate_ready: false,
                detail: err.to_string(),
            };
        }
    };

    if let Err(err) = cuda.init_and_count_devices() {
        return NvencProbeInfo {
            available: false,
            driver_api_version: Some(version_str),
            dynamic_bitrate_ready: false,
            detail: err.to_string(),
        };
    }

    let dynamic_bitrate_ready = fn_list.nv_enc_reconfigure_encoder.is_some();
    let detail = if dynamic_bitrate_ready {
        format!(
            "NVENC API {major}.{minor} ready (12.0 ABI baseline, nvEncReconfigureEncoder ABR ready, experimental)"
        )
    } else {
        format!("NVENC API {major}.{minor} ready (12.0 ABI baseline, experimental)")
    };

    NvencProbeInfo {
        available: true,
        driver_api_version: Some(version_str),
        dynamic_bitrate_ready,
        detail,
    }
}

/// Probes whether NVIDIA CUDA (`libcuda.so.1`) and NVENC (`libnvidia-encode.so.1`, API >= 12.0)
/// are available on the current Linux host without allocating an encoder session or VRAM.
pub fn probe_nvenc_availability() -> NvencProbeInfo {
    let nvenc_res = NvencRuntime::load();
    if nvenc_res.is_err() {
        return probe_nvenc_with_runtimes(
            nvenc_res,
            Err(CoreError::Unsupported("skipped CUDA probe".to_string())),
        );
    }
    let cuda_res = CudaRuntime::load();
    probe_nvenc_with_runtimes(nvenc_res, cuda_res)
}

// ============================================================================
// Validated Frame Upload & Annex-B SPS/PPS Extraction Helpers
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveInputSlot {
    Nv12 { pitch: u32 },
    Argb { pitch: u32 },
}

/// Bounds-validated source pixel view passed into safe pixel copy/letterbox helpers.
struct SourceImage<'a> {
    width: u32,
    height: u32,
    stride: usize,
    data: &'a [u8],
}

/// Pitch- and bounds-validated locked NVENC input surface view.
struct LockedCanvas<'a> {
    width: u32,
    height: u32,
    pitch: usize,
    data: &'a mut [u8],
}

/// Extracts raw SPS (NAL type 7) and PPS (NAL type 8) bodies from an Annex-B header buffer such
/// as the payload returned by `nvEncGetSequenceParams` (which contains no video slice NALUs).
fn extract_annex_b_sps_pps(annex_b: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let len = annex_b.len();
    let Some(mut sc_001) = find_annex_b_start_code_000001(annex_b, 0) else {
        return (None, None);
    };

    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;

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
        while nalu_end > nalu_start && annex_b[nalu_end - 1] == 0 {
            nalu_end -= 1;
        }
        if nalu_end > nalu_start {
            let nalu = &annex_b[nalu_start..nalu_end];
            match nalu[0] & 0x1F {
                7 => sps = Some(nalu.to_vec()),
                8 => pps = Some(nalu.to_vec()),
                _ => {}
            }
        }
        match next_sc {
            Some(next_001) => sc_001 = next_001,
            None => break,
        }
    }

    (sps, pps)
}

/// Validates source stride and byte length for 32-bit packed BGRA/RGBA frames.
fn validate_packed_rgba32_source(
    width: u32,
    height: u32,
    stride: u32,
    data_len: usize,
) -> Result<(usize, usize), CoreError> {
    if width == 0 || height == 0 {
        return Err(CoreError::Encode(format!(
            "NVENC rejected empty source frame dimensions {width}x{height}"
        )));
    }
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| CoreError::Encode("NVENC BGRA row size overflow".to_string()))?;
    let src_stride = stride as usize;
    if src_stride < row_bytes {
        return Err(CoreError::Encode(format!(
            "NVENC BGRA source stride {src_stride} is smaller than row width {row_bytes} ({width}x{height})"
        )));
    }
    let required = (height as usize - 1)
        .checked_mul(src_stride)
        .and_then(|v| v.checked_add(row_bytes))
        .ok_or_else(|| CoreError::Encode("NVENC BGRA source buffer size overflow".to_string()))?;
    if data_len < required {
        return Err(CoreError::Encode(format!(
            "NVENC BGRA source buffer too small: got {data_len} bytes, need at least {required} bytes ({width}x{height}, stride {src_stride})"
        )));
    }
    Ok((src_stride, row_bytes))
}

/// Validates source stride and byte length for semi-planar NV12 frames.
fn validate_nv12_source(
    width: u32,
    height: u32,
    stride: u32,
    data_len: usize,
) -> Result<(usize, usize), CoreError> {
    if width == 0 || height == 0 {
        return Err(CoreError::Encode(format!(
            "NVENC rejected empty NV12 source frame dimensions {width}x{height}"
        )));
    }
    let src_stride = stride as usize;
    let w = width as usize;
    let h = height as usize;
    let uv_row_bytes = w
        .div_ceil(2)
        .checked_mul(2)
        .ok_or_else(|| CoreError::Encode("NVENC NV12 chroma row size overflow".to_string()))?;
    if src_stride < w || src_stride < uv_row_bytes {
        return Err(CoreError::Encode(format!(
            "NVENC NV12 source stride {src_stride} is smaller than required row width {uv_row_bytes} ({width}x{height})"
        )));
    }
    let y_plane_bytes = h
        .checked_mul(src_stride)
        .ok_or_else(|| CoreError::Encode("NVENC NV12 luma plane size overflow".to_string()))?;
    let uv_rows = h.div_ceil(2);
    let required = y_plane_bytes
        .checked_add(
            (uv_rows - 1)
                .checked_mul(src_stride)
                .and_then(|v| v.checked_add(uv_row_bytes))
                .ok_or_else(|| {
                    CoreError::Encode("NVENC NV12 chroma plane size overflow".to_string())
                })?,
        )
        .ok_or_else(|| CoreError::Encode("NVENC NV12 total size overflow".to_string()))?;
    if data_len < required {
        return Err(CoreError::Encode(format!(
            "NVENC NV12 source buffer too small: got {data_len} bytes, need at least {required} bytes ({width}x{height}, stride {src_stride})"
        )));
    }
    Ok((src_stride, y_plane_bytes))
}

/// Validates source stride and byte length for planar I420 frames.
fn validate_i420_source(
    width: u32,
    height: u32,
    stride: u32,
    data_len: usize,
) -> Result<(usize, usize, usize, usize), CoreError> {
    if width == 0 || height == 0 {
        return Err(CoreError::Encode(format!(
            "NVENC rejected empty I420 source frame dimensions {width}x{height}"
        )));
    }
    let src_stride = stride as usize;
    let w = width as usize;
    let h = height as usize;
    if src_stride < w {
        return Err(CoreError::Encode(format!(
            "NVENC I420 source stride {src_stride} is smaller than width {w} ({width}x{height})"
        )));
    }
    let uv_w = w.div_ceil(2);
    let uv_h = h.div_ceil(2);
    let uv_stride = (src_stride / 2).max(uv_w);
    let u_base = h
        .checked_mul(src_stride)
        .ok_or_else(|| CoreError::Encode("NVENC I420 Y plane size overflow".to_string()))?;
    let uv_plane_bytes = uv_h
        .checked_mul(uv_stride)
        .ok_or_else(|| CoreError::Encode("NVENC I420 UV plane size overflow".to_string()))?;
    let v_base = u_base
        .checked_add(uv_plane_bytes)
        .ok_or_else(|| CoreError::Encode("NVENC I420 V plane offset overflow".to_string()))?;
    let required = v_base
        .checked_add(
            (uv_h - 1)
                .checked_mul(uv_stride)
                .and_then(|v| v.checked_add(uv_w))
                .ok_or_else(|| CoreError::Encode("NVENC I420 total size overflow".to_string()))?,
        )
        .ok_or_else(|| CoreError::Encode("NVENC I420 total size overflow".to_string()))?;
    if data_len < required {
        return Err(CoreError::Encode(format!(
            "NVENC I420 source buffer too small: got {data_len} bytes, need at least {required} bytes ({width}x{height}, stride {src_stride})"
        )));
    }
    Ok((src_stride, uv_stride, u_base, v_base))
}

/// Copies or letterboxes validated `BGRA`/`RGBA` source pixels into a pitch-validated locked
/// `NV_ENC_BUFFER_FORMAT_ARGB` (`[B, G, R, A]` little-endian) destination canvas.
fn write_packed_bgra_into_locked_argb(
    src: &SourceImage<'_>,
    is_rgba: bool,
    dst: &mut LockedCanvas<'_>,
) {
    let canvas_w = dst.width as usize;
    let canvas_h = dst.height as usize;
    if src.width == dst.width && src.height == dst.height {
        let row_bytes = canvas_w * 4;
        if !is_rgba {
            for y in 0..canvas_h {
                let s0 = y * src.stride;
                let d0 = y * dst.pitch;
                dst.data[d0..d0 + row_bytes].copy_from_slice(&src.data[s0..s0 + row_bytes]);
            }
        } else {
            for y in 0..canvas_h {
                let s_row = &src.data[y * src.stride..y * src.stride + row_bytes];
                let d_row = &mut dst.data[y * dst.pitch..y * dst.pitch + row_bytes];
                for x in 0..canvas_w {
                    let i = x * 4;
                    d_row[i] = s_row[i + 2];
                    d_row[i + 1] = s_row[i + 1];
                    d_row[i + 2] = s_row[i];
                    d_row[i + 3] = s_row[i + 3];
                }
            }
        }
        return;
    }

    let lb = compute_letterbox_rect(src.width, src.height, dst.width, dst.height);
    let x0 = usize::from(lb.x);
    let y0 = usize::from(lb.y);
    let fit_w = usize::from(lb.width);
    let fit_h = usize::from(lb.height);

    // Clear full canvas rows to opaque black BGRA `[0, 0, 0, 255]` when letterboxing.
    for y in 0..canvas_h {
        let d_row = &mut dst.data[y * dst.pitch..y * dst.pitch + canvas_w * 4];
        for px in d_row.as_chunks_mut::<4>().0 {
            px[0] = 0;
            px[1] = 0;
            px[2] = 0;
            px[3] = 0xFF;
        }
    }

    for dy in 0..fit_h {
        let sy = (dy * src.height as usize) / fit_h.max(1);
        let s_row_base = sy * src.stride;
        let d_row_base = (y0 + dy) * dst.pitch;
        for dx in 0..fit_w {
            let sx = (dx * src.width as usize) / fit_w.max(1);
            let s_idx = s_row_base + sx * 4;
            let d_idx = d_row_base + (x0 + dx) * 4;
            if is_rgba {
                dst.data[d_idx] = src.data[s_idx + 2];
                dst.data[d_idx + 1] = src.data[s_idx + 1];
                dst.data[d_idx + 2] = src.data[s_idx];
                dst.data[d_idx + 3] = src.data[s_idx + 3];
            } else {
                dst.data[d_idx..d_idx + 4].copy_from_slice(&src.data[s_idx..s_idx + 4]);
            }
        }
    }
}

/// Copies or letterboxes validated `NV12` source pixels into a pitch-validated locked
/// `NV_ENC_BUFFER_FORMAT_NV12` destination canvas.
fn write_nv12_into_locked_nv12(
    src: &SourceImage<'_>,
    src_uv_base: usize,
    dst: &mut LockedCanvas<'_>,
) {
    let canvas_w = dst.width as usize;
    let canvas_h = dst.height as usize;
    let dst_uv_base = canvas_h * dst.pitch;
    let dst_uv_h = canvas_h / 2;

    if src.width == dst.width && src.height == dst.height {
        for y in 0..canvas_h {
            let s0 = y * src.stride;
            let d0 = y * dst.pitch;
            dst.data[d0..d0 + canvas_w].copy_from_slice(&src.data[s0..s0 + canvas_w]);
        }
        for y in 0..dst_uv_h {
            let s0 = src_uv_base + y * src.stride;
            let d0 = dst_uv_base + y * dst.pitch;
            dst.data[d0..d0 + canvas_w].copy_from_slice(&src.data[s0..s0 + canvas_w]);
        }
        return;
    }

    // Clear canvas to BT.709 studio black (`Y = 16`, `UV = 128`).
    for y in 0..canvas_h {
        dst.data[y * dst.pitch..y * dst.pitch + canvas_w].fill(16);
    }
    for y in 0..dst_uv_h {
        dst.data[dst_uv_base + y * dst.pitch..dst_uv_base + y * dst.pitch + canvas_w].fill(128);
    }

    let lb = compute_letterbox_rect(src.width, src.height, dst.width, dst.height);
    let x0 = usize::from(lb.x);
    let y0 = usize::from(lb.y);
    let fit_w = usize::from(lb.width);
    let fit_h = usize::from(lb.height);

    for dy in 0..fit_h {
        let sy = (dy * src.height as usize) / fit_h.max(1);
        let s_row = sy * src.stride;
        let d_row = (y0 + dy) * dst.pitch;
        for dx in 0..fit_w {
            let sx = (dx * src.width as usize) / fit_w.max(1);
            dst.data[d_row + x0 + dx] = src.data[s_row + sx];
        }
    }

    for dy in (0..fit_h).step_by(2) {
        let sy = ((dy * src.height as usize) / fit_h.max(1)) / 2;
        let s_row = src_uv_base + sy * src.stride;
        let d_row = dst_uv_base + ((y0 + dy) / 2) * dst.pitch;
        for dx in (0..fit_w).step_by(2) {
            let sx = ((dx * src.width as usize) / fit_w.max(1)) & !1;
            dst.data[d_row + x0 + dx] = src.data[s_row + sx];
            dst.data[d_row + x0 + dx + 1] = src.data[s_row + sx + 1];
        }
    }
}

/// Converts and letterboxes validated `BGRA`/`RGBA` source pixels into BT.709 limited-range `NV12`
/// (fallback path if a GPU/driver rejects `NV_ENC_BUFFER_FORMAT_ARGB`).
fn write_packed_bgra_into_locked_nv12(
    src: &SourceImage<'_>,
    is_rgba: bool,
    dst: &mut LockedCanvas<'_>,
) {
    let canvas_w = dst.width as usize;
    let canvas_h = dst.height as usize;
    let dst_uv_base = canvas_h * dst.pitch;
    let dst_uv_h = canvas_h / 2;

    let lb = compute_letterbox_rect(src.width, src.height, dst.width, dst.height);
    let x0 = usize::from(lb.x);
    let y0 = usize::from(lb.y);
    let fit_w = usize::from(lb.width);
    let fit_h = usize::from(lb.height);

    if fit_w < canvas_w || fit_h < canvas_h {
        for y in 0..canvas_h {
            dst.data[y * dst.pitch..y * dst.pitch + canvas_w].fill(16);
        }
        for y in 0..dst_uv_h {
            dst.data[dst_uv_base + y * dst.pitch..dst_uv_base + y * dst.pitch + canvas_w].fill(128);
        }
    }

    for dy in 0..fit_h {
        let sy = (dy * src.height as usize) / fit_h.max(1);
        let s_row = sy * src.stride;
        let d_y_row = (y0 + dy) * dst.pitch;
        let d_uv_row = dst_uv_base + ((y0 + dy) / 2) * dst.pitch;
        let write_uv = (dy & 1) == 0;
        for dx in 0..fit_w {
            let sx = (dx * src.width as usize) / fit_w.max(1);
            let px = s_row + sx * 4;
            let (r, g, b) = if is_rgba {
                (
                    i32::from(src.data[px]),
                    i32::from(src.data[px + 1]),
                    i32::from(src.data[px + 2]),
                )
            } else {
                (
                    i32::from(src.data[px + 2]),
                    i32::from(src.data[px + 1]),
                    i32::from(src.data[px]),
                )
            };
            dst.data[d_y_row + x0 + dx] =
                (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16).clamp(16, 235) as u8;
            if write_uv && (dx & 1) == 0 {
                let uv_off = d_uv_row + x0 + dx;
                dst.data[uv_off] =
                    (((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128).clamp(16, 240) as u8;
                dst.data[uv_off + 1] =
                    (((112 * r - 102 * g - 10 * b + 128) >> 8) + 128).clamp(16, 240) as u8;
            }
        }
    }
}

/// Converts and letterboxes validated planar `I420` source pixels into a pitch-validated locked
/// `NV_ENC_BUFFER_FORMAT_NV12` destination canvas.
fn write_i420_into_locked_nv12(
    src: &SourceImage<'_>,
    src_uv_stride: usize,
    src_u_base: usize,
    src_v_base: usize,
    dst: &mut LockedCanvas<'_>,
) {
    let canvas_w = dst.width as usize;
    let canvas_h = dst.height as usize;
    let dst_uv_base = canvas_h * dst.pitch;
    let dst_uv_h = canvas_h / 2;

    let lb = compute_letterbox_rect(src.width, src.height, dst.width, dst.height);
    let x0 = usize::from(lb.x);
    let y0 = usize::from(lb.y);
    let fit_w = usize::from(lb.width);
    let fit_h = usize::from(lb.height);

    if fit_w < canvas_w || fit_h < canvas_h {
        for y in 0..canvas_h {
            dst.data[y * dst.pitch..y * dst.pitch + canvas_w].fill(16);
        }
        for y in 0..dst_uv_h {
            dst.data[dst_uv_base + y * dst.pitch..dst_uv_base + y * dst.pitch + canvas_w].fill(128);
        }
    }

    for dy in 0..fit_h {
        let sy = (dy * src.height as usize) / fit_h.max(1);
        let s_row = sy * src.stride;
        let d_row = (y0 + dy) * dst.pitch;
        for dx in 0..fit_w {
            let sx = (dx * src.width as usize) / fit_w.max(1);
            dst.data[d_row + x0 + dx] = src.data[s_row + sx];
        }
    }

    for dy in (0..fit_h).step_by(2) {
        let sy = ((dy * src.height as usize) / fit_h.max(1)) / 2;
        let s_u_row = src_u_base + sy * src_uv_stride;
        let s_v_row = src_v_base + sy * src_uv_stride;
        let d_row = dst_uv_base + ((y0 + dy) / 2) * dst.pitch;
        for dx in (0..fit_w).step_by(2) {
            let sx = ((dx * src.width as usize) / fit_w.max(1)) / 2;
            dst.data[d_row + x0 + dx] = src.data[s_u_row + sx];
            dst.data[d_row + x0 + dx + 1] = src.data[s_v_row + sx];
        }
    }
}

// ============================================================================
// NVIDIA NVENC Hardware H.264 Encoder (`NvencEncoder`)
// ============================================================================

/// Mutable per-frame stream state split from [`NvencSession`] so `cuda_ctx` can remain borrowed
/// across upload and encode steps.
struct NvencStreamState {
    width: u32,
    height: u32,
    gop_size: u32,
    frame_counter: u64,
    last_input_slot: Option<ActiveInputSlot>,
    argb_unsupported: bool,
    bitstream_scratch: Vec<u8>,
    last_sps: Vec<u8>,
    last_pps: Vec<u8>,
    avcc_record: Option<Vec<u8>>,
}

/// Hardware H.264 encoder backed by runtime `dlopen` of `libcuda.so.1` and
/// `libnvidia-encode.so.1`, targeting the NVENC API 12.0 ABI baseline across NVIDIA Linux drivers
/// 550 / 560 / 570 / 580+.
pub struct NvencEncoder {
    session: NvencSession,
    init_params: NvEncInitializeParams,
    encode_config: NvEncConfig,
    bitrate_bps: u32,
    driver_api_major: u32,
    driver_api_minor: u32,
    state: NvencStreamState,
}

// SAFETY: `NvencSession` is `Send`, `NvencStreamState` is `Send`, and the stored FFI parameter
// snapshots (`init_params`, `encode_config`) have all raw pointer fields (`encode_config`,
// `priv_data`, `reserved2`) zeroed/null while stored and are only accessed via `&mut self`.
unsafe impl Send for NvencEncoder {}

impl NvencEncoder {
    /// Dynamically loads `libcuda.so.1` and `libnvidia-encode.so.1`, verifies NVENC API >= 12.0,
    /// acquires a CUDA context, and initializes a low-latency H.264 encoding session.
    ///
    /// Returns [`CoreError::Unsupported`] when NVIDIA libraries, a CUDA GPU, NVENC API >= 12.0,
    /// or H.264 hardware encoding are absent so the automatic encoder cascade falls back silently.
    pub fn open(cfg: EncoderConfig) -> Result<Self, CoreError> {
        let nvenc_runtime = NvencRuntime::load()?;
        let cuda_runtime = CudaRuntime::load()?;
        Self::open_with_runtimes(cfg, cuda_runtime, nvenc_runtime)
    }

    fn open_with_runtimes(
        cfg: EncoderConfig,
        cuda_runtime: CudaRuntime,
        nvenc_runtime: NvencRuntime,
    ) -> Result<Self, CoreError> {
        let max_ver = nvenc_runtime.query_max_supported_version()?;
        let (driver_api_major, driver_api_minor) = decode_nvenc_packed_version(max_ver);
        if !is_supported_nvenc_api_version(max_ver) {
            return Err(CoreError::Unsupported(format!(
                "NVENC driver API {driver_api_major}.{driver_api_minor} is below required 12.0 baseline (NVIDIA driver 550+ required)"
            )));
        }

        let fn_list = nvenc_runtime.create_function_list()?;
        let cuda_ctx = OwnedCudaContext::open(cuda_runtime)?;

        let mut session = {
            let _ctx_guard = cuda_ctx.push_current()?;
            let open_ex = fn_list.nv_enc_open_encode_session_ex.ok_or_else(|| {
                CoreError::Unsupported(
                    "NVENC function table missing nvEncOpenEncodeSessionEx".to_string(),
                )
            })?;
            let mut open_params = NvEncOpenEncodeSessionExParams::new_cuda(cuda_ctx.ctx);
            let mut encoder: *mut c_void = null_mut();
            // SAFETY: `open_params` is initialized with `NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER`
            // and a valid CUDA context active on this thread; `&mut encoder` is a valid out-pointer.
            let status = unsafe { open_ex(&mut open_params, &mut encoder) };
            if status != NV_ENC_SUCCESS || encoder.is_null() {
                return Err(
                    if matches!(
                        status,
                        NV_ENC_ERR_NO_ENCODE_DEVICE
                            | NV_ENC_ERR_UNSUPPORTED_DEVICE
                            | NV_ENC_ERR_INVALID_VERSION
                            | NV_ENC_ERR_DEVICE_NOT_EXIST
                    ) {
                        CoreError::Unsupported(format!(
                            "nvEncOpenEncodeSessionEx rejected device/version: {} ({status})",
                            nvenc_status_name(status)
                        ))
                    } else {
                        CoreError::Encode(format!(
                            "nvEncOpenEncodeSessionEx failed: {} ({status})",
                            nvenc_status_name(status)
                        ))
                    },
                );
            }
            drop(_ctx_guard);

            NvencSession {
                handles: NvencHandles {
                    encoder,
                    input_buf_nv12: null_mut(),
                    input_buf_argb: null_mut(),
                    bitstream_buf: null_mut(),
                    fn_list,
                    _nvenc_runtime: nvenc_runtime,
                },
                cuda_ctx,
            }
        };

        let (width, height) = cfg.even_dimensions();
        let fps = cfg.fps.clamp(1, 60);
        let bitrate_bps = clamp_encoder_bitrate_bps(cfg.bitrate_bps);
        let gop_size = cfg.gop_size.max(1);

        let (init_params, encode_config, last_sps, last_pps, avcc_record) = {
            let _ctx_guard = session.cuda_ctx.push_current()?;

            // Verify H.264 encode GUID is supported when query entry points are present.
            if let (Some(get_count), Some(get_guids)) = (
                session.handles.fn_list.nv_enc_get_encode_guid_count,
                session.handles.fn_list.nv_enc_get_encode_guids,
            ) {
                let mut guid_count: u32 = 0;
                // SAFETY: `session.handles.encoder` is open under an active CUDA context and
                // `&mut guid_count` is a valid aligned out-pointer.
                let status = unsafe { get_count(session.handles.encoder, &mut guid_count) };
                if status != NV_ENC_SUCCESS {
                    return Err(CoreError::Encode(
                        session
                            .handles
                            .format_status("nvEncGetEncodeGUIDCount", status),
                    ));
                }
                let alloc_count = (guid_count as usize).min(64);
                let mut guids = vec![Guid::default(); alloc_count];
                let mut filled: u32 = 0;
                if alloc_count > 0 {
                    // SAFETY: `guids` has capacity/length `alloc_count` matching `guid_array_size`.
                    let status = unsafe {
                        get_guids(
                            session.handles.encoder,
                            guids.as_mut_ptr(),
                            alloc_count as u32,
                            &mut filled,
                        )
                    };
                    if status != NV_ENC_SUCCESS {
                        return Err(CoreError::Encode(
                            session.handles.format_status("nvEncGetEncodeGUIDs", status),
                        ));
                    }
                }
                let actual = (filled as usize).min(guids.len());
                if !guids[..actual].contains(&NV_ENC_CODEC_H264_GUID) {
                    return Err(CoreError::Unsupported(
                        "NVIDIA NVENC device does not expose H.264 encode GUID".to_string(),
                    ));
                }
            }

            // Query low-latency preset defaults (P4 Ultra-Low-Latency -> P1 Low-Latency fallback).
            let (preset_guid, tuning_info, mut encode_config) =
                Self::load_low_latency_preset(&session.handles)?;

            Self::apply_h264_low_latency_config(&mut encode_config, bitrate_bps, gop_size);

            let mut init_params = NvEncInitializeParams {
                version: NV_ENC_INITIALIZE_PARAMS_VER,
                encode_guid: NV_ENC_CODEC_H264_GUID,
                preset_guid,
                encode_width: width,
                encode_height: height,
                dar_width: width,
                dar_height: height,
                frame_rate_num: fps,
                frame_rate_den: 1,
                enable_encode_async: 0,
                enable_ptd: 1,
                encode_config: &mut encode_config as *mut NvEncConfig,
                max_encode_width: width,
                max_encode_height: height,
                tuning_info,
                buffer_format: NV_ENC_BUFFER_FORMAT_UNDEFINED,
                ..Default::default()
            };

            let init_fn = session
                .handles
                .fn_list
                .nv_enc_initialize_encoder
                .ok_or_else(|| {
                    CoreError::Encode(
                        "NVENC function table missing nvEncInitializeEncoder".to_string(),
                    )
                })?;
            // SAFETY: `session.handles.encoder` is open, `init_params` has
            // `NV_ENC_INITIALIZE_PARAMS_VER`, and `init_params.encode_config` points to live
            // initialized `encode_config` for the duration of the call.
            let status = unsafe { init_fn(session.handles.encoder, &mut init_params) };
            // Clear stack pointer before moving `init_params` into `Self`.
            init_params.encode_config = null_mut();
            if status != NV_ENC_SUCCESS {
                return Err(if status == NV_ENC_ERR_INVALID_VERSION {
                    CoreError::Unsupported(
                        session
                            .handles
                            .format_status("nvEncInitializeEncoder", status),
                    )
                } else {
                    CoreError::Encode(
                        session
                            .handles
                            .format_status("nvEncInitializeEncoder", status),
                    )
                });
            }

            // Allocate baseline NV12 input buffer eagerly so allocation/session limits fail fast
            // inside `open()` and let `EncoderPreference::Auto` fall back cleanly.
            session.handles.input_buf_nv12 = Self::create_input_buffer(
                &session.handles,
                width,
                height,
                NV_ENC_BUFFER_FORMAT_NV12,
            )?;

            // Allocate output bitstream buffer eagerly.
            session.handles.bitstream_buf = Self::create_bitstream_buffer(&session.handles)?;

            // Eagerly extract SPS/PPS via `nvEncGetSequenceParams` so `avcc_record()` is ready
            // before the first frame (matching `VaApiEncoder` and `X264Encoder`).
            let (last_sps, last_pps, avcc_record) =
                Self::query_initial_sequence_params(&session.handles);

            (init_params, encode_config, last_sps, last_pps, avcc_record)
        };

        Ok(Self {
            session,
            init_params,
            encode_config,
            bitrate_bps,
            driver_api_major,
            driver_api_minor,
            state: NvencStreamState {
                width,
                height,
                gop_size,
                frame_counter: 0,
                last_input_slot: None,
                argb_unsupported: false,
                bitstream_scratch: Vec::with_capacity(256 * 1024),
                last_sps,
                last_pps,
                avcc_record,
            },
        })
    }

    fn load_low_latency_preset(
        handles: &NvencHandles,
    ) -> Result<(Guid, u32, NvEncConfig), CoreError> {
        let candidates = [
            (NV_ENC_PRESET_P4_GUID, NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY),
            (NV_ENC_PRESET_P1_GUID, NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY),
            (NV_ENC_PRESET_P1_GUID, NV_ENC_TUNING_INFO_LOW_LATENCY),
        ];

        if let Some(get_preset_ex) = handles.fn_list.nv_enc_get_encode_preset_config_ex {
            for (preset_guid, tuning_info) in candidates {
                let mut preset_cfg = Box::new(NvEncPresetConfig::default());
                // SAFETY: `handles.encoder` is open under an active CUDA context and `preset_cfg`
                // is initialized with `NV_ENC_PRESET_CONFIG_VER` and `NV_ENC_CONFIG_VER`.
                let status = unsafe {
                    get_preset_ex(
                        handles.encoder,
                        NV_ENC_CODEC_H264_GUID,
                        preset_guid,
                        tuning_info,
                        preset_cfg.as_mut(),
                    )
                };
                if status == NV_ENC_SUCCESS {
                    let mut cfg = preset_cfg.preset_cfg;
                    cfg.version = NV_ENC_CONFIG_VER;
                    return Ok((preset_guid, tuning_info, cfg));
                }
            }
        }

        if let Some(get_preset) = handles.fn_list.nv_enc_get_encode_preset_config {
            for (preset_guid, tuning_info) in candidates {
                let mut preset_cfg = Box::new(NvEncPresetConfig::default());
                // SAFETY: `handles.encoder` is open under an active CUDA context and `preset_cfg`
                // is initialized with `NV_ENC_PRESET_CONFIG_VER` and `NV_ENC_CONFIG_VER`.
                let status = unsafe {
                    get_preset(
                        handles.encoder,
                        NV_ENC_CODEC_H264_GUID,
                        preset_guid,
                        preset_cfg.as_mut(),
                    )
                };
                if status == NV_ENC_SUCCESS {
                    let mut cfg = preset_cfg.preset_cfg;
                    cfg.version = NV_ENC_CONFIG_VER;
                    return Ok((preset_guid, tuning_info, cfg));
                }
            }
        }

        Ok((
            NV_ENC_PRESET_P4_GUID,
            NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY,
            NvEncConfig::default(),
        ))
    }

    fn apply_h264_low_latency_config(config: &mut NvEncConfig, bitrate_bps: u32, gop_size: u32) {
        let clamped_bps = clamp_encoder_bitrate_bps(bitrate_bps);
        let vbv_buf = (clamped_bps / 4).max(125_000);

        config.version = NV_ENC_CONFIG_VER;
        config.profile_guid = if config.profile_guid == NV_ENC_H264_PROFILE_BASELINE_GUID {
            NV_ENC_H264_PROFILE_BASELINE_GUID
        } else {
            NV_ENC_H264_PROFILE_MAIN_GUID
        };
        config.gop_length = gop_size;
        config.frame_interval_p = 1; // IPPP only (zero B-frames for minimal interactive latency)
        config.monochrome_encoding = 0;
        config.frame_field_mode = NV_ENC_PARAMS_FRAME_FIELD_MODE_FRAME;
        config.mv_precision = NV_ENC_MV_PRECISION_QUARTER_PEL;

        config.rc_params.version = NV_ENC_RC_PARAMS_VER;
        config.rc_params.rate_control_mode = NV_ENC_PARAMS_RC_CBR;
        config.rc_params.average_bit_rate = clamped_bps;
        config.rc_params.max_bit_rate = clamped_bps;
        config.rc_params.vbv_buffer_size = vbv_buf;
        config.rc_params.vbv_initial_delay = vbv_buf / 2;
        config.rc_params.bitfields =
            RC_FLAG_ENABLE_MIN_QP | RC_FLAG_ENABLE_MAX_QP | RC_FLAG_ZERO_REORDER_DELAY;
        config.rc_params.min_qp = NvEncQp {
            qp_inter_p: 20,
            qp_inter_b: 22,
            qp_intra: 20,
        };
        config.rc_params.max_qp = NvEncQp {
            qp_inter_p: 40,
            qp_inter_b: 42,
            qp_intra: 38,
        };
        config.rc_params.lookahead_depth = 0;
        config.rc_params.low_delay_key_frame_scale = 1;
        config.rc_params.multi_pass = NV_ENC_MULTI_PASS_DISABLED;

        // SAFETY: `encode_codec_config` is configured exclusively for H.264 (`NV_ENC_CODEC_H264_GUID`)
        // and all fields in `NvEncConfigH264` are plain integers/pointers valid for all bit patterns.
        let h264 = unsafe { &mut config.encode_codec_config.h264_config };
        h264.bitfields = H264_FLAG_REPEAT_SPS_PPS | H264_FLAG_DISABLE_SVC_PREFIX_NALU;
        h264.level = 0; // NV_ENC_LEVEL_AUTOSELECT
        h264.idr_period = gop_size;
        h264.separate_colour_plane_flag = 0;
        h264.disable_deblocking_filter_idc = 0;
        h264.sps_id = 0;
        h264.pps_id = 0;
        h264.entropy_coding_mode = if config.profile_guid == NV_ENC_H264_PROFILE_BASELINE_GUID {
            NV_ENC_H264_ENTROPY_CODING_MODE_CAVLC
        } else {
            NV_ENC_H264_ENTROPY_CODING_MODE_CABAC
        };
        h264.max_num_ref_frames = 1;
        h264.chroma_format_idc = 1; // 4:2:0
        h264.h264_vui_parameters = NvEncConfigH264VuiParameters {
            overscan_info_present_flag: 0,
            overscan_info: 0,
            video_signal_type_present_flag: 1,
            video_format: 5,          // Unspecified
            video_full_range_flag: 0, // Limited (BT.709 TV range)
            colour_description_present_flag: 1,
            colour_primaries: 1,         // BT.709
            transfer_characteristics: 1, // BT.709
            colour_matrix: 1,            // BT.709
            chroma_sample_location_flag: 0,
            chroma_sample_location_top: 0,
            chroma_sample_location_bot: 0,
            bitstream_restriction_flag: 0,
            reserved: [0; 15],
        };
    }

    fn create_input_buffer(
        handles: &NvencHandles,
        width: u32,
        height: u32,
        buffer_fmt: u32,
    ) -> Result<*mut c_void, CoreError> {
        let create_fn = handles.fn_list.nv_enc_create_input_buffer.ok_or_else(|| {
            CoreError::Encode("NVENC function table missing nvEncCreateInputBuffer".to_string())
        })?;
        let mut params = NvEncCreateInputBuffer::new(width, height, buffer_fmt);
        // SAFETY: `handles.encoder` is initialized under an active CUDA context and `params` has
        // `NV_ENC_CREATE_INPUT_BUFFER_VER`.
        let status = unsafe { create_fn(handles.encoder, &mut params) };
        if status != NV_ENC_SUCCESS || params.input_buffer.is_null() {
            return Err(CoreError::Encode(
                handles.format_status("nvEncCreateInputBuffer", status),
            ));
        }
        Ok(params.input_buffer)
    }

    fn create_bitstream_buffer(handles: &NvencHandles) -> Result<*mut c_void, CoreError> {
        let create_fn = handles
            .fn_list
            .nv_enc_create_bitstream_buffer
            .ok_or_else(|| {
                CoreError::Encode(
                    "NVENC function table missing nvEncCreateBitstreamBuffer".to_string(),
                )
            })?;
        let mut params = NvEncCreateBitstreamBuffer::new();
        // SAFETY: `handles.encoder` is initialized under an active CUDA context and `params` has
        // `NV_ENC_CREATE_BITSTREAM_BUFFER_VER`.
        let status = unsafe { create_fn(handles.encoder, &mut params) };
        if status != NV_ENC_SUCCESS || params.bitstream_buffer.is_null() {
            return Err(CoreError::Encode(
                handles.format_status("nvEncCreateBitstreamBuffer", status),
            ));
        }
        Ok(params.bitstream_buffer)
    }

    fn query_initial_sequence_params(
        handles: &NvencHandles,
    ) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
        let Some(get_seq_params) = handles.fn_list.nv_enc_get_sequence_params else {
            return (Vec::new(), Vec::new(), None);
        };
        let mut raw = [0u8; MAX_SEQUENCE_PARAMS_BYTES];
        let mut out_size: u32 = 0;
        let mut payload = NvEncSequenceParamPayload::new(&mut raw, &mut out_size);
        // SAFETY: `handles.encoder` is initialized under an active CUDA context; `payload` points
        // to valid writable `raw` (`4096` bytes) and `out_size` buffers for the duration of the call.
        let status = unsafe { get_seq_params(handles.encoder, &mut payload) };
        if status != NV_ENC_SUCCESS {
            return (Vec::new(), Vec::new(), None);
        }
        let valid_len = (out_size as usize).min(raw.len());
        if valid_len == 0 {
            return (Vec::new(), Vec::new(), None);
        }
        let (sps_opt, pps_opt) = extract_annex_b_sps_pps(&raw[..valid_len]);
        match (sps_opt, pps_opt) {
            (Some(sps), Some(pps)) => {
                let avcc = build_avcc_record(&sps, &pps, true);
                (sps, pps, Some(avcc))
            }
            _ => (Vec::new(), Vec::new(), None),
        }
    }

    /// Returns the currently configured target bitrate in bits per second.
    pub fn current_bitrate_bps(&self) -> u32 {
        self.bitrate_bps
    }

    /// Returns the `(major, minor)` NVENC API version reported by the host NVIDIA driver.
    pub fn driver_api_version(&self) -> (u32, u32) {
        (self.driver_api_major, self.driver_api_minor)
    }

    /// Dynamically updates target CBR bitrate and VBV window mid-stream via
    /// `nvEncReconfigureEncoder` without tearing down the NVENC session.
    pub fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
        let clamped_bps = clamp_encoder_bitrate_bps(bitrate_bps);
        if clamped_bps == self.bitrate_bps {
            return Ok(());
        }

        let reconfig_fn = self
            .session
            .handles
            .fn_list
            .nv_enc_reconfigure_encoder
            .ok_or_else(|| {
                CoreError::Unsupported(
                    "NVENC driver does not expose nvEncReconfigureEncoder".to_string(),
                )
            })?;

        let mut updated_cfg = self.encode_config;
        let vbv_buf = (clamped_bps / 4).max(125_000);
        updated_cfg.version = NV_ENC_CONFIG_VER;
        updated_cfg.rc_params.version = NV_ENC_RC_PARAMS_VER;
        updated_cfg.rc_params.average_bit_rate = clamped_bps;
        updated_cfg.rc_params.max_bit_rate = clamped_bps;
        updated_cfg.rc_params.vbv_buffer_size = vbv_buf;
        updated_cfg.rc_params.vbv_initial_delay = vbv_buf / 2;

        let mut re_init = self.init_params;
        re_init.version = NV_ENC_INITIALIZE_PARAMS_VER;
        re_init.encode_config = &mut updated_cfg as *mut NvEncConfig;

        let mut reconfig_params = NvEncReconfigureParams {
            version: NV_ENC_RECONFIGURE_PARAMS_VER,
            reserved: 0,
            re_init_encode_params: re_init,
            flags: 0,
            reserved2: 0,
        };

        let _ctx_guard = self.session.cuda_ctx.push_current()?;
        // SAFETY: `self.session.handles.encoder` is open under an active CUDA context;
        // `reconfig_params` has `NV_ENC_RECONFIGURE_PARAMS_VER` and points to live `updated_cfg`.
        let status = unsafe { reconfig_fn(self.session.handles.encoder, &mut reconfig_params) };
        if status != NV_ENC_SUCCESS {
            return Err(CoreError::Encode(
                self.session
                    .handles
                    .format_status("nvEncReconfigureEncoder", status),
            ));
        }

        self.encode_config = updated_cfg;
        self.bitrate_bps = clamped_bps;
        Ok(())
    }
}

impl NvencStreamState {
    fn ensure_argb_input_buffer(
        &mut self,
        handles: &mut NvencHandles,
    ) -> Result<Option<*mut c_void>, CoreError> {
        if !handles.input_buf_argb.is_null() {
            return Ok(Some(handles.input_buf_argb));
        }
        if self.argb_unsupported {
            return Ok(None);
        }
        match NvencEncoder::create_input_buffer(
            handles,
            self.width,
            self.height,
            NV_ENC_BUFFER_FORMAT_ARGB,
        ) {
            Ok(buf) => {
                handles.input_buf_argb = buf;
                Ok(Some(buf))
            }
            Err(_) => {
                self.argb_unsupported = true;
                Ok(None)
            }
        }
    }

    /// Validates and uploads `frame` into the appropriate locked NVENC input buffer (`ARGB` for
    /// packed BGRA/RGBA when supported, `NV12` otherwise) under an active CUDA context.
    fn upload_system_memory_frame(
        &mut self,
        handles: &mut NvencHandles,
        frame: &CapturedVideoFrame,
        data: &[u8],
        stride: u32,
    ) -> Result<ActiveInputSlot, CoreError> {
        let lock_fn = handles.fn_list.nv_enc_lock_input_buffer.ok_or_else(|| {
            CoreError::Encode("NVENC function table missing nvEncLockInputBuffer".to_string())
        })?;

        match frame.pixel_format {
            PixelFormat::Bgra8888 | PixelFormat::Rgba8888 => {
                let (src_stride, _row_bytes) =
                    validate_packed_rgba32_source(frame.width, frame.height, stride, data.len())?;
                let src = SourceImage {
                    width: frame.width,
                    height: frame.height,
                    stride: src_stride,
                    data,
                };
                let is_rgba = frame.pixel_format == PixelFormat::Rgba8888;

                if let Some(argb_buf) = self.ensure_argb_input_buffer(handles)? {
                    let mut lock = NvEncLockInputBuffer::new(argb_buf);
                    // SAFETY: `handles.encoder` and `argb_buf` are valid under the caller's active
                    // CUDA context guard; `lock` has `NV_ENC_LOCK_INPUT_BUFFER_VER`.
                    let status = unsafe { lock_fn(handles.encoder, &mut lock) };
                    if status != NV_ENC_SUCCESS {
                        return Err(CoreError::Encode(
                            handles.format_status("nvEncLockInputBuffer", status),
                        ));
                    }
                    let guard = LockedInputGuard {
                        handles,
                        input_buf: argb_buf,
                        unlocked: false,
                    };

                    let min_pitch = (self.width as usize).checked_mul(4).ok_or_else(|| {
                        CoreError::Encode("NVENC ARGB pitch overflow".to_string())
                    })?;
                    let dst_pitch = lock.pitch as usize;
                    if lock.buffer_data_ptr.is_null() || dst_pitch < min_pitch {
                        return Err(CoreError::Encode(format!(
                            "NVENC locked ARGB input buffer invalid (ptr_null={}, pitch={dst_pitch}, min_pitch={min_pitch})",
                            lock.buffer_data_ptr.is_null()
                        )));
                    }
                    let total_bytes = dst_pitch
                        .checked_mul(self.height as usize)
                        .filter(|&n| n <= isize::MAX as usize)
                        .ok_or_else(|| {
                            CoreError::Encode("NVENC locked ARGB buffer size overflow".to_string())
                        })?;
                    // SAFETY: `nvEncLockInputBuffer` succeeded, `lock.buffer_data_ptr` is non-null,
                    // `dst_pitch >= self.width * 4`, and `total_bytes = dst_pitch * self.height <=
                    // isize::MAX` bytes are exclusively mapped for CPU write until `guard.unlock()`.
                    let dst_slice = unsafe {
                        std::slice::from_raw_parts_mut(
                            lock.buffer_data_ptr.cast::<u8>(),
                            total_bytes,
                        )
                    };
                    let mut dst = LockedCanvas {
                        width: self.width,
                        height: self.height,
                        pitch: dst_pitch,
                        data: dst_slice,
                    };
                    write_packed_bgra_into_locked_argb(&src, is_rgba, &mut dst);
                    guard.unlock()?;
                    return Ok(ActiveInputSlot::Argb { pitch: lock.pitch });
                }

                // Fallback to NV12 input buffer if ARGB creation is unsupported on this driver.
                let nv12_buf = handles.input_buf_nv12;
                let mut lock = NvEncLockInputBuffer::new(nv12_buf);
                // SAFETY: `handles.encoder` and `nv12_buf` are valid under the active CUDA context.
                let status = unsafe { lock_fn(handles.encoder, &mut lock) };
                if status != NV_ENC_SUCCESS {
                    return Err(CoreError::Encode(
                        handles.format_status("nvEncLockInputBuffer", status),
                    ));
                }
                let guard = LockedInputGuard {
                    handles,
                    input_buf: nv12_buf,
                    unlocked: false,
                };
                let (dst_pitch, total_bytes) = self.validate_locked_nv12_buffer(&lock)?;
                // SAFETY: `nvEncLockInputBuffer` succeeded, `lock.buffer_data_ptr` is non-null,
                // `dst_pitch >= self.width`, and `total_bytes = dst_pitch * (height * 3 / 2) <=
                // isize::MAX` bytes are exclusively mapped for CPU write until `guard.unlock()`.
                let dst_slice = unsafe {
                    std::slice::from_raw_parts_mut(lock.buffer_data_ptr.cast::<u8>(), total_bytes)
                };
                let mut dst = LockedCanvas {
                    width: self.width,
                    height: self.height,
                    pitch: dst_pitch,
                    data: dst_slice,
                };
                write_packed_bgra_into_locked_nv12(&src, is_rgba, &mut dst);
                guard.unlock()?;
                Ok(ActiveInputSlot::Nv12 { pitch: lock.pitch })
            }
            PixelFormat::Nv12 => {
                let (src_stride, src_uv_base) =
                    validate_nv12_source(frame.width, frame.height, stride, data.len())?;
                let src = SourceImage {
                    width: frame.width,
                    height: frame.height,
                    stride: src_stride,
                    data,
                };
                let nv12_buf = handles.input_buf_nv12;
                let mut lock = NvEncLockInputBuffer::new(nv12_buf);
                // SAFETY: `handles.encoder` and `nv12_buf` are valid under the active CUDA context.
                let status = unsafe { lock_fn(handles.encoder, &mut lock) };
                if status != NV_ENC_SUCCESS {
                    return Err(CoreError::Encode(
                        handles.format_status("nvEncLockInputBuffer", status),
                    ));
                }
                let guard = LockedInputGuard {
                    handles,
                    input_buf: nv12_buf,
                    unlocked: false,
                };
                let (dst_pitch, total_bytes) = self.validate_locked_nv12_buffer(&lock)?;
                // SAFETY: `nvEncLockInputBuffer` succeeded, `lock.buffer_data_ptr` is non-null,
                // `dst_pitch >= self.width`, and `total_bytes <= isize::MAX` bytes are mapped for
                // exclusive CPU write until `guard.unlock()`.
                let dst_slice = unsafe {
                    std::slice::from_raw_parts_mut(lock.buffer_data_ptr.cast::<u8>(), total_bytes)
                };
                let mut dst = LockedCanvas {
                    width: self.width,
                    height: self.height,
                    pitch: dst_pitch,
                    data: dst_slice,
                };
                write_nv12_into_locked_nv12(&src, src_uv_base, &mut dst);
                guard.unlock()?;
                Ok(ActiveInputSlot::Nv12 { pitch: lock.pitch })
            }
            PixelFormat::I420 => {
                let (src_stride, src_uv_stride, src_u_base, src_v_base) =
                    validate_i420_source(frame.width, frame.height, stride, data.len())?;
                let src = SourceImage {
                    width: frame.width,
                    height: frame.height,
                    stride: src_stride,
                    data,
                };
                let nv12_buf = handles.input_buf_nv12;
                let mut lock = NvEncLockInputBuffer::new(nv12_buf);
                // SAFETY: `handles.encoder` and `nv12_buf` are valid under the active CUDA context.
                let status = unsafe { lock_fn(handles.encoder, &mut lock) };
                if status != NV_ENC_SUCCESS {
                    return Err(CoreError::Encode(
                        handles.format_status("nvEncLockInputBuffer", status),
                    ));
                }
                let guard = LockedInputGuard {
                    handles,
                    input_buf: nv12_buf,
                    unlocked: false,
                };
                let (dst_pitch, total_bytes) = self.validate_locked_nv12_buffer(&lock)?;
                // SAFETY: `nvEncLockInputBuffer` succeeded, `lock.buffer_data_ptr` is non-null,
                // `dst_pitch >= self.width`, and `total_bytes <= isize::MAX` bytes are mapped for
                // exclusive CPU write until `guard.unlock()`.
                let dst_slice = unsafe {
                    std::slice::from_raw_parts_mut(lock.buffer_data_ptr.cast::<u8>(), total_bytes)
                };
                let mut dst = LockedCanvas {
                    width: self.width,
                    height: self.height,
                    pitch: dst_pitch,
                    data: dst_slice,
                };
                write_i420_into_locked_nv12(&src, src_uv_stride, src_u_base, src_v_base, &mut dst);
                guard.unlock()?;
                Ok(ActiveInputSlot::Nv12 { pitch: lock.pitch })
            }
            other => Err(CoreError::Encode(format!(
                "NVENC backend does not accept pre-encoded or unsupported pixel format {other:?}"
            ))),
        }
    }

    fn validate_locked_nv12_buffer(
        &self,
        lock: &NvEncLockInputBuffer,
    ) -> Result<(usize, usize), CoreError> {
        let min_pitch = self.width as usize;
        let dst_pitch = lock.pitch as usize;
        if lock.buffer_data_ptr.is_null() || dst_pitch < min_pitch {
            return Err(CoreError::Encode(format!(
                "NVENC locked NV12 input buffer invalid (ptr_null={}, pitch={dst_pitch}, min_pitch={min_pitch})",
                lock.buffer_data_ptr.is_null()
            )));
        }
        let total_rows = (self.height as usize)
            .checked_add((self.height / 2) as usize)
            .ok_or_else(|| CoreError::Encode("NVENC NV12 row count overflow".to_string()))?;
        let total_bytes = dst_pitch
            .checked_mul(total_rows)
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| {
                CoreError::Encode("NVENC locked NV12 buffer size overflow".to_string())
            })?;
        Ok((dst_pitch, total_bytes))
    }

    /// Submits the currently populated GPU input buffer (`slot`) to `nvEncEncodePicture`, locks
    /// and copies the encoded Annex-B bitstream, unlocks it, and normalizes to 4-byte AVCC.
    fn encode_active_input_locked(
        &mut self,
        handles: &NvencHandles,
        slot: ActiveInputSlot,
        pts_ns: u64,
        force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError> {
        let want_idr = force_idr
            || self.frame_counter == 0
            || self.frame_counter.is_multiple_of(u64::from(self.gop_size));
        let encode_pic_flags = if want_idr {
            NV_ENC_PIC_FLAG_FORCEIDR | NV_ENC_PIC_FLAG_OUTPUT_SPSPPS
        } else {
            0
        };

        let (input_buf, buffer_fmt, input_pitch) = match slot {
            ActiveInputSlot::Nv12 { pitch } => {
                (handles.input_buf_nv12, NV_ENC_BUFFER_FORMAT_NV12, pitch)
            }
            ActiveInputSlot::Argb { pitch } => {
                (handles.input_buf_argb, NV_ENC_BUFFER_FORMAT_ARGB, pitch)
            }
        };
        if input_buf.is_null() {
            return Err(CoreError::Encode(
                "NVENC internal error: active input buffer handle is null".to_string(),
            ));
        }

        let encode_fn = handles.fn_list.nv_enc_encode_picture.ok_or_else(|| {
            CoreError::Encode("NVENC function table missing nvEncEncodePicture".to_string())
        })?;
        let lock_bs_fn = handles.fn_list.nv_enc_lock_bitstream.ok_or_else(|| {
            CoreError::Encode("NVENC function table missing nvEncLockBitstream".to_string())
        })?;

        let mut pic_params = Box::new(NvEncPicParams {
            version: NV_ENC_PIC_PARAMS_VER,
            input_width: self.width,
            input_height: self.height,
            input_pitch,
            encode_pic_flags,
            frame_idx: self.frame_counter as u32,
            input_time_stamp: pts_ns,
            input_duration: 0,
            input_buffer: input_buf,
            output_bitstream: handles.bitstream_buf,
            completion_event: null_mut(),
            buffer_fmt,
            picture_struct: NV_ENC_PIC_STRUCT_FRAME,
            picture_type: if want_idr {
                NV_ENC_PIC_TYPE_IDR
            } else {
                NV_ENC_PIC_TYPE_P
            },
            _pad_before_codec: 0,
            _codec_and_tail: [0; 512],
        });

        // SAFETY: `handles.encoder`, `input_buf`, and `bitstream_buf` are valid under the caller's
        // active CUDA context guard; `pic_params` is initialized with `NV_ENC_PIC_PARAMS_VER`.
        let status = unsafe { encode_fn(handles.encoder, pic_params.as_mut()) };
        if status != NV_ENC_SUCCESS {
            return Err(CoreError::Encode(
                handles.format_status("nvEncEncodePicture", status),
            ));
        }

        let mut lock_bs = NvEncLockBitstream::new(handles.bitstream_buf);
        // SAFETY: `nvEncEncodePicture` succeeded synchronously (`enable_encode_async = 0`), and
        // `lock_bs` is initialized with `NV_ENC_LOCK_BITSTREAM_VER`.
        let status = unsafe { lock_bs_fn(handles.encoder, &mut lock_bs) };
        if status != NV_ENC_SUCCESS {
            return Err(CoreError::Encode(
                handles.format_status("nvEncLockBitstream", status),
            ));
        }
        let bs_guard = LockedBitstreamGuard {
            handles,
            bitstream_buf: handles.bitstream_buf,
            unlocked: false,
        };

        let bs_len = lock_bs.bitstream_size_in_bytes as usize;
        if lock_bs.bitstream_buffer_ptr.is_null()
            || bs_len == 0
            || bs_len > MAX_NVENC_BITSTREAM_BYTES
        {
            return Err(CoreError::Encode(format!(
                "NVENC locked bitstream buffer invalid (ptr_null={}, bytes={bs_len})",
                lock_bs.bitstream_buffer_ptr.is_null()
            )));
        }

        self.bitstream_scratch.clear();
        // SAFETY: `nvEncLockBitstream` succeeded, `bitstream_buffer_ptr` is non-null, and
        // `0 < bs_len <= MAX_NVENC_BITSTREAM_BYTES` holds valid Annex-B bytes until `bs_guard.unlock()`.
        let raw_bs = unsafe {
            std::slice::from_raw_parts(lock_bs.bitstream_buffer_ptr.cast::<u8>(), bs_len)
        };
        self.bitstream_scratch.extend_from_slice(raw_bs);
        let reported_idr = lock_bs.picture_type == NV_ENC_PIC_TYPE_IDR;
        bs_guard.unlock()?;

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
        let is_keyframe = want_idr || reported_idr || norm.is_idr;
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

impl H264VideoEncoder for NvencEncoder {
    fn backend(&self) -> LinuxCodecBackend {
        LinuxCodecBackend::NvencHardware
    }

    fn driver_label(&self) -> String {
        format!(
            "NVENC Hardware (API {}.{}, experimental)",
            self.driver_api_major, self.driver_api_minor
        )
    }

    fn canvas_dimensions(&self) -> (u32, u32) {
        (self.state.width, self.state.height)
    }

    fn avcc_record(&self) -> Option<&[u8]> {
        self.state.avcc_record.as_deref()
    }

    fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
        NvencEncoder::update_bitrate(self, bitrate_bps)
    }

    fn encode_frame(
        &mut self,
        frame: &CapturedVideoFrame,
        force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError> {
        self.encode_frame_with_blit_notify(frame, force_idr, &mut || {})
    }

    fn encode_frame_with_blit_notify(
        &mut self,
        frame: &CapturedVideoFrame,
        force_idr: bool,
        on_blit_done: &mut dyn FnMut(),
    ) -> Result<EncodedAccessUnit, CoreError> {
        let (data, stride) = match &frame.buffer {
            VideoInputBuffer::SystemMemory { data, stride } => (data.as_slice(), *stride),
            VideoInputBuffer::DmaBuf { .. } => {
                on_blit_done();
                return Err(CoreError::Encode(
                    "NVENC backend requires SystemMemory buffers, not DMA-BUF".to_string(),
                ));
            }
        };

        let _ctx_guard = match self.session.cuda_ctx.push_current() {
            Ok(guard) => guard,
            Err(err) => {
                on_blit_done();
                return Err(err);
            }
        };
        let upload_res =
            self.state
                .upload_system_memory_frame(&mut self.session.handles, frame, data, stride);
        // Source CPU buffer is completely copied and unlocked before encoding starts.
        on_blit_done();
        let slot = upload_res?;
        self.state.last_input_slot = Some(slot);
        self.state
            .encode_active_input_locked(&self.session.handles, slot, frame.pts_ns, force_idr)
    }

    fn repeat_last_frame(
        &mut self,
        pts_ns: u64,
        force_idr: bool,
    ) -> Result<Option<EncodedAccessUnit>, CoreError> {
        let Some(slot) = self.state.last_input_slot else {
            return Ok(None);
        };
        let _ctx_guard = self.session.cuda_ctx.push_current()?;
        self.state
            .encode_active_input_locked(&self.session.handles, slot, pts_ns, force_idr)
            .map(Some)
    }
}

// ============================================================================
// Deterministic Mock-Vtable Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};
    use std::sync::{Mutex, MutexGuard};

    use super::super::{MAX_ENCODER_BITRATE_BPS, MIN_ENCODER_BITRATE_BPS};
    use super::*;

    /// Serializes tests that install deterministic state into the mock C callbacks.
    static MOCK_TEST_SERIAL: Mutex<()> = Mutex::new(());
    static MOCK_STATE: Mutex<Option<MockNvencDriver>> = Mutex::new(None);

    const MOCK_CTX_HANDLE: usize = 0x1000_0001;
    const MOCK_ENCODER_HANDLE: usize = 0x2000_0001;
    const MOCK_INPUT_NV12_HANDLE: usize = 0x3000_0001;
    const MOCK_INPUT_ARGB_HANDLE: usize = 0x3000_0002;
    const MOCK_BITSTREAM_HANDLE: usize = 0x4000_0001;

    /// Valid minimal Annex-B H.264 SPS (Main profile 4.0) + PPS used by the mock encoder.
    const MOCK_SPS: &[u8] = &[0x67, 0x4D, 0x40, 0x28, 0x9A, 0x74, 0x05, 0x01];
    const MOCK_PPS: &[u8] = &[0x68, 0xEE, 0x3C, 0x80];
    const MOCK_IDR_SLICE: &[u8] = &[0x65, 0x88, 0x84, 0x21, 0xA0, 0xFF];
    const MOCK_P_SLICE: &[u8] = &[0x41, 0x9A, 0x02, 0x10, 0x7C, 0x80];

    #[derive(Debug, Default)]
    struct MockNvencDriver {
        max_supported_version: u32,
        device_count: c_int,
        fail_cu_init: bool,
        fail_primary_retain: bool,
        fail_open_session: Option<NvEncStatus>,
        expose_h264_guid: bool,
        fail_initialize: Option<NvEncStatus>,
        fail_create_input_nv12: Option<NvEncStatus>,
        fail_create_input_argb: Option<NvEncStatus>,
        fail_create_bitstream: Option<NvEncStatus>,
        fail_reconfigure: Option<NvEncStatus>,
        omit_reconfigure_fn: bool,
        bad_lock_input_pitch: Option<u32>,
        null_lock_input_ptr: bool,

        // Observable lifecycle / ABI verification counters
        events: Vec<&'static str>,
        ctx_push_count: usize,
        ctx_pop_count: usize,
        ctx_stack_depth: usize,
        primary_ctx_retained: bool,
        primary_ctx_released: bool,
        dedicated_ctx_created: bool,
        dedicated_ctx_destroyed: bool,
        session_open: bool,
        session_destroyed: bool,
        nv12_buf_live: bool,
        argb_buf_live: bool,
        bitstream_buf_live: bool,
        nv12_buf_locked: bool,
        argb_buf_locked: bool,
        bitstream_locked: bool,

        // Backing memory for locked buffers (padded pitch > width to exercise stride math)
        nv12_backing: Vec<u8>,
        nv12_pitch: u32,
        argb_backing: Vec<u8>,
        argb_pitch: u32,
        bitstream_backing: Vec<u8>,
        last_encoded_pic_type: u32,
        last_encoded_flags: u32,
        last_encoded_buffer_fmt: u32,
        last_encoded_pts: u64,
        encode_count: usize,
        lock_input_count: usize,
        unlock_input_count: usize,
        reconfig_calls: Vec<(u32, u32, u32)>,
        init_avg_bps: u32,
        init_width: u32,
        init_height: u32,
    }

    impl MockNvencDriver {
        fn healthy(major: u32, minor: u32) -> Self {
            Self {
                max_supported_version: (major << 4) | minor,
                device_count: 1,
                expose_h264_guid: true,
                ..Default::default()
            }
        }
    }

    struct MockGuard {
        _serial: MutexGuard<'static, ()>,
    }

    impl MockGuard {
        fn install(driver: MockNvencDriver) -> Self {
            let serial = MOCK_TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            let mut slot = MOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
            *slot = Some(driver);
            Self { _serial: serial }
        }

        fn with_state<R>(&self, f: impl FnOnce(&MockNvencDriver) -> R) -> R {
            let slot = MOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
            f(slot.as_ref().expect("mock state installed"))
        }

        fn with_state_mut<R>(&self, f: impl FnOnce(&mut MockNvencDriver) -> R) -> R {
            let mut slot = MOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
            f(slot.as_mut().expect("mock state installed"))
        }
    }

    impl Drop for MockGuard {
        fn drop(&mut self) {
            let mut slot = MOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
            *slot = None;
        }
    }

    fn with_mock<R>(f: impl FnOnce(&mut MockNvencDriver) -> R) -> R {
        let mut slot = MOCK_STATE.lock().unwrap_or_else(|e| e.into_inner());
        f(slot.as_mut().expect("mock state must be installed"))
    }

    unsafe extern "C" fn mock_cu_init(_flags: c_uint) -> CuResult {
        with_mock(|m| {
            m.events.push("cuInit");
            if m.fail_cu_init {
                100
            } else {
                CUDA_SUCCESS
            }
        })
    }

    unsafe extern "C" fn mock_cu_device_get_count(count: *mut c_int) -> CuResult {
        with_mock(|m| {
            // SAFETY: Test harness passes valid aligned out-pointer.
            unsafe {
                *count = m.device_count;
            }
            CUDA_SUCCESS
        })
    }

    unsafe extern "C" fn mock_cu_device_get(device: *mut CuDevice, ordinal: c_int) -> CuResult {
        with_mock(|m| {
            if ordinal < 0 || ordinal >= m.device_count {
                return 101;
            }
            // SAFETY: Test harness passes valid aligned out-pointer.
            unsafe {
                *device = ordinal;
            }
            CUDA_SUCCESS
        })
    }

    unsafe extern "C" fn mock_cu_primary_ctx_retain(
        pctx: *mut CuContext,
        _dev: CuDevice,
    ) -> CuResult {
        with_mock(|m| {
            m.events.push("cuDevicePrimaryCtxRetain");
            if m.fail_primary_retain {
                return 201;
            }
            m.primary_ctx_retained = true;
            // SAFETY: Test harness passes valid aligned out-pointer.
            unsafe {
                *pctx = MOCK_CTX_HANDLE as CuContext;
            }
            CUDA_SUCCESS
        })
    }

    unsafe extern "C" fn mock_cu_primary_ctx_release(_dev: CuDevice) -> CuResult {
        with_mock(|m| {
            assert_eq!(
                m.ctx_stack_depth, 0,
                "CUDA context stack must be empty before primary ctx release"
            );
            m.events.push("cuDevicePrimaryCtxRelease");
            m.primary_ctx_released = true;
            CUDA_SUCCESS
        })
    }

    unsafe extern "C" fn mock_cu_ctx_create_v2(
        pctx: *mut CuContext,
        _flags: c_uint,
        _dev: CuDevice,
    ) -> CuResult {
        with_mock(|m| {
            m.events.push("cuCtxCreate_v2");
            m.dedicated_ctx_created = true;
            // `cuCtxCreate_v2` pushes the new context onto the calling thread stack.
            m.ctx_push_count += 1;
            m.ctx_stack_depth += 1;
            // SAFETY: Test harness passes valid aligned out-pointer.
            unsafe {
                *pctx = MOCK_CTX_HANDLE as CuContext;
            }
            CUDA_SUCCESS
        })
    }

    unsafe extern "C" fn mock_cu_ctx_destroy_v2(ctx: CuContext) -> CuResult {
        with_mock(|m| {
            assert_eq!(ctx as usize, MOCK_CTX_HANDLE);
            assert_eq!(
                m.ctx_stack_depth, 0,
                "CUDA context stack must be empty before cuCtxDestroy_v2"
            );
            m.events.push("cuCtxDestroy_v2");
            m.dedicated_ctx_destroyed = true;
            CUDA_SUCCESS
        })
    }

    unsafe extern "C" fn mock_cu_ctx_push(ctx: CuContext) -> CuResult {
        with_mock(|m| {
            assert_eq!(ctx as usize, MOCK_CTX_HANDLE);
            m.ctx_push_count += 1;
            m.ctx_stack_depth += 1;
            CUDA_SUCCESS
        })
    }

    unsafe extern "C" fn mock_cu_ctx_pop(pctx: *mut CuContext) -> CuResult {
        with_mock(|m| {
            assert!(
                m.ctx_stack_depth > 0,
                "unbalanced cuCtxPopCurrent_v2 on empty stack"
            );
            m.ctx_pop_count += 1;
            m.ctx_stack_depth -= 1;
            // SAFETY: Test harness passes valid aligned out-pointer.
            unsafe {
                *pctx = MOCK_CTX_HANDLE as CuContext;
            }
            CUDA_SUCCESS
        })
    }

    unsafe extern "C" fn mock_nvenc_get_max_version(ver: *mut u32) -> NvEncStatus {
        with_mock(|m| {
            // SAFETY: Test harness passes valid aligned out-pointer.
            unsafe {
                *ver = m.max_supported_version;
            }
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_nvenc_create_instance(
        fn_list: *mut NvEncodeApiFunctionList,
    ) -> NvEncStatus {
        with_mock(|m| {
            // SAFETY: Caller passes initialized boxed `NvEncodeApiFunctionList`.
            let list = unsafe { &mut *fn_list };
            if list.version != NV_ENCODE_API_FUNCTION_LIST_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            list.nv_enc_open_encode_session_ex = Some(mock_open_session_ex);
            list.nv_enc_get_encode_guid_count = Some(mock_get_guid_count);
            list.nv_enc_get_encode_guids = Some(mock_get_guids);
            list.nv_enc_get_encode_preset_config_ex = Some(mock_get_preset_config_ex);
            list.nv_enc_initialize_encoder = Some(mock_initialize_encoder);
            list.nv_enc_create_input_buffer = Some(mock_create_input_buffer);
            list.nv_enc_destroy_input_buffer = Some(mock_destroy_input_buffer);
            list.nv_enc_lock_input_buffer = Some(mock_lock_input_buffer);
            list.nv_enc_unlock_input_buffer = Some(mock_unlock_input_buffer);
            list.nv_enc_create_bitstream_buffer = Some(mock_create_bitstream_buffer);
            list.nv_enc_destroy_bitstream_buffer = Some(mock_destroy_bitstream_buffer);
            list.nv_enc_encode_picture = Some(mock_encode_picture);
            list.nv_enc_lock_bitstream = Some(mock_lock_bitstream);
            list.nv_enc_unlock_bitstream = Some(mock_unlock_bitstream);
            list.nv_enc_get_sequence_params = Some(mock_get_sequence_params);
            list.nv_enc_destroy_encoder = Some(mock_destroy_encoder);
            list.nv_enc_get_last_error_string = Some(mock_get_last_error_string);
            list.nv_enc_reconfigure_encoder = if m.omit_reconfigure_fn {
                None
            } else {
                Some(mock_reconfigure_encoder)
            };
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_open_session_ex(
        params: *mut NvEncOpenEncodeSessionExParams,
        encoder: *mut *mut c_void,
    ) -> NvEncStatus {
        with_mock(|m| {
            m.events.push("nvEncOpenEncodeSessionEx");
            assert!(
                m.ctx_stack_depth > 0,
                "CUDA context must be pushed during nvEncOpenEncodeSessionEx"
            );
            // SAFETY: Caller passes valid initialized `NvEncOpenEncodeSessionExParams`.
            let p = unsafe { &*params };
            if p.version != NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER
                || p.api_version != NVENCAPI_VERSION
            {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            if p.device_type != NV_ENC_DEVICE_TYPE_CUDA || p.device as usize != MOCK_CTX_HANDLE {
                return NV_ENC_ERR_INVALID_DEVICE;
            }
            if let Some(err) = m.fail_open_session {
                return err;
            }
            m.session_open = true;
            // SAFETY: Caller passes valid writable out-pointer.
            unsafe {
                *encoder = MOCK_ENCODER_HANDLE as *mut c_void;
            }
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_get_guid_count(encoder: *mut c_void, count: *mut u32) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            // SAFETY: Caller passes valid aligned out-pointer.
            unsafe {
                *count = if m.expose_h264_guid { 1 } else { 0 };
            }
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_get_guids(
        encoder: *mut c_void,
        guids: *mut Guid,
        array_size: u32,
        guid_count: *mut u32,
    ) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            if m.expose_h264_guid && array_size >= 1 {
                // SAFETY: Caller allocated at least `array_size >= 1` `Guid` slots.
                unsafe {
                    *guids = NV_ENC_CODEC_H264_GUID;
                    *guid_count = 1;
                }
            } else {
                // SAFETY: Caller passes valid aligned out-pointer.
                unsafe {
                    *guid_count = 0;
                }
            }
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_get_preset_config_ex(
        encoder: *mut c_void,
        encode_guid: Guid,
        _preset_guid: Guid,
        _tuning_info: u32,
        preset_cfg: *mut NvEncPresetConfig,
    ) -> NvEncStatus {
        assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
        assert_eq!(encode_guid, NV_ENC_CODEC_H264_GUID);
        // SAFETY: Caller passes valid initialized `NvEncPresetConfig`.
        let cfg = unsafe { &mut *preset_cfg };
        if cfg.version != NV_ENC_PRESET_CONFIG_VER || cfg.preset_cfg.version != NV_ENC_CONFIG_VER {
            return NV_ENC_ERR_INVALID_VERSION;
        }
        cfg.preset_cfg.profile_guid = NV_ENC_H264_PROFILE_MAIN_GUID;
        NV_ENC_SUCCESS
    }

    unsafe extern "C" fn mock_initialize_encoder(
        encoder: *mut c_void,
        params: *mut NvEncInitializeParams,
    ) -> NvEncStatus {
        with_mock(|m| {
            m.events.push("nvEncInitializeEncoder");
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.ctx_stack_depth > 0);
            // SAFETY: Caller passes valid initialized `NvEncInitializeParams`.
            let p = unsafe { &*params };
            if p.version != NV_ENC_INITIALIZE_PARAMS_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            if p.encode_config.is_null() {
                return NV_ENC_ERR_INVALID_PTR;
            }
            // SAFETY: Checked non-null; points to caller's `NvEncConfig`.
            let cfg = unsafe { &*p.encode_config };
            if cfg.version != NV_ENC_CONFIG_VER || cfg.rc_params.version != NV_ENC_RC_PARAMS_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            if let Some(err) = m.fail_initialize {
                return err;
            }
            m.init_width = p.encode_width;
            m.init_height = p.encode_height;
            m.init_avg_bps = cfg.rc_params.average_bit_rate;
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_create_input_buffer(
        encoder: *mut c_void,
        params: *mut NvEncCreateInputBuffer,
    ) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.ctx_stack_depth > 0);
            // SAFETY: Caller passes valid initialized `NvEncCreateInputBuffer`.
            let p = unsafe { &mut *params };
            if p.version != NV_ENC_CREATE_INPUT_BUFFER_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            if p.buffer_fmt == NV_ENC_BUFFER_FORMAT_NV12 {
                m.events.push("nvEncCreateInputBuffer(NV12)");
                if let Some(err) = m.fail_create_input_nv12 {
                    return err;
                }
                // Pad pitch to 64-byte alignment (always >= width + extra padding) to test pitch math!
                let pitch = (p.width + 64) & !63;
                m.nv12_pitch = pitch;
                m.nv12_backing = vec![0u8; (pitch * (p.height + p.height / 2)) as usize];
                m.nv12_buf_live = true;
                p.input_buffer = MOCK_INPUT_NV12_HANDLE as *mut c_void;
                NV_ENC_SUCCESS
            } else if p.buffer_fmt == NV_ENC_BUFFER_FORMAT_ARGB {
                m.events.push("nvEncCreateInputBuffer(ARGB)");
                if let Some(err) = m.fail_create_input_argb {
                    return err;
                }
                let pitch = (p.width * 4 + 64) & !63;
                m.argb_pitch = pitch;
                m.argb_backing = vec![0u8; (pitch * p.height) as usize];
                m.argb_buf_live = true;
                p.input_buffer = MOCK_INPUT_ARGB_HANDLE as *mut c_void;
                NV_ENC_SUCCESS
            } else {
                NV_ENC_ERR_UNSUPPORTED_PARAM
            }
        })
    }

    unsafe extern "C" fn mock_destroy_input_buffer(
        encoder: *mut c_void,
        input_buf: *mut c_void,
    ) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.ctx_stack_depth > 0);
            match input_buf as usize {
                MOCK_INPUT_NV12_HANDLE => {
                    assert!(m.nv12_buf_live, "double free of NV12 input buffer");
                    assert!(!m.nv12_buf_locked, "destroying locked NV12 input buffer");
                    m.nv12_buf_live = false;
                    m.events.push("nvEncDestroyInputBuffer(NV12)");
                }
                MOCK_INPUT_ARGB_HANDLE => {
                    assert!(m.argb_buf_live, "double free of ARGB input buffer");
                    assert!(!m.argb_buf_locked, "destroying locked ARGB input buffer");
                    m.argb_buf_live = false;
                    m.events.push("nvEncDestroyInputBuffer(ARGB)");
                }
                other => panic!("unexpected input buffer handle {other:#x}"),
            }
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_lock_input_buffer(
        encoder: *mut c_void,
        params: *mut NvEncLockInputBuffer,
    ) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.ctx_stack_depth > 0);
            // SAFETY: Caller passes valid initialized `NvEncLockInputBuffer`.
            let p = unsafe { &mut *params };
            if p.version != NV_ENC_LOCK_INPUT_BUFFER_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            m.lock_input_count += 1;
            match p.input_buffer as usize {
                MOCK_INPUT_NV12_HANDLE => {
                    assert!(m.nv12_buf_live && !m.nv12_buf_locked);
                    m.nv12_buf_locked = true;
                    p.pitch = m.bad_lock_input_pitch.unwrap_or(m.nv12_pitch);
                    p.buffer_data_ptr = if m.null_lock_input_ptr {
                        null_mut()
                    } else {
                        m.nv12_backing.as_mut_ptr().cast::<c_void>()
                    };
                }
                MOCK_INPUT_ARGB_HANDLE => {
                    assert!(m.argb_buf_live && !m.argb_buf_locked);
                    m.argb_buf_locked = true;
                    p.pitch = m.bad_lock_input_pitch.unwrap_or(m.argb_pitch);
                    p.buffer_data_ptr = if m.null_lock_input_ptr {
                        null_mut()
                    } else {
                        m.argb_backing.as_mut_ptr().cast::<c_void>()
                    };
                }
                _ => return NV_ENC_ERR_INVALID_PTR,
            }
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_unlock_input_buffer(
        encoder: *mut c_void,
        input_buf: *mut c_void,
    ) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            m.unlock_input_count += 1;
            match input_buf as usize {
                MOCK_INPUT_NV12_HANDLE => {
                    assert!(m.nv12_buf_locked);
                    m.nv12_buf_locked = false;
                }
                MOCK_INPUT_ARGB_HANDLE => {
                    assert!(m.argb_buf_locked);
                    m.argb_buf_locked = false;
                }
                _ => return NV_ENC_ERR_INVALID_PTR,
            }
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_create_bitstream_buffer(
        encoder: *mut c_void,
        params: *mut NvEncCreateBitstreamBuffer,
    ) -> NvEncStatus {
        with_mock(|m| {
            m.events.push("nvEncCreateBitstreamBuffer");
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.ctx_stack_depth > 0);
            // SAFETY: Caller passes valid initialized `NvEncCreateBitstreamBuffer`.
            let p = unsafe { &mut *params };
            if p.version != NV_ENC_CREATE_BITSTREAM_BUFFER_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            if let Some(err) = m.fail_create_bitstream {
                return err;
            }
            m.bitstream_buf_live = true;
            p.bitstream_buffer = MOCK_BITSTREAM_HANDLE as *mut c_void;
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_destroy_bitstream_buffer(
        encoder: *mut c_void,
        bs_buf: *mut c_void,
    ) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert_eq!(bs_buf as usize, MOCK_BITSTREAM_HANDLE);
            assert!(m.bitstream_buf_live, "double free of bitstream buffer");
            assert!(!m.bitstream_locked, "destroying locked bitstream buffer");
            m.bitstream_buf_live = false;
            m.events.push("nvEncDestroyBitstreamBuffer");
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_get_sequence_params(
        encoder: *mut c_void,
        payload: *mut NvEncSequenceParamPayload,
    ) -> NvEncStatus {
        assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
        // SAFETY: Caller passes valid initialized `NvEncSequenceParamPayload`.
        let p = unsafe { &mut *payload };
        if p.version != NV_ENC_SEQUENCE_PARAM_PAYLOAD_VER {
            return NV_ENC_ERR_INVALID_VERSION;
        }
        let mut annex_b = Vec::new();
        annex_b.extend_from_slice(&[0, 0, 0, 1]);
        annex_b.extend_from_slice(MOCK_SPS);
        annex_b.extend_from_slice(&[0, 0, 0, 1]);
        annex_b.extend_from_slice(MOCK_PPS);
        if (p.in_buffer_size as usize) < annex_b.len() {
            return NV_ENC_ERR_NOT_ENOUGH_BUFFER;
        }
        // SAFETY: Caller provided `in_buffer_size >= annex_b.len()` writable bytes and valid out-size ptr.
        unsafe {
            std::ptr::copy_nonoverlapping(
                annex_b.as_ptr(),
                p.spspps_buffer.cast::<u8>(),
                annex_b.len(),
            );
            *p.out_spspps_payload_size = annex_b.len() as u32;
        }
        NV_ENC_SUCCESS
    }

    unsafe extern "C" fn mock_encode_picture(
        encoder: *mut c_void,
        params: *mut NvEncPicParams,
    ) -> NvEncStatus {
        with_mock(|m| {
            m.events.push("nvEncEncodePicture");
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.ctx_stack_depth > 0);
            assert!(!m.nv12_buf_locked && !m.argb_buf_locked);
            // SAFETY: Caller passes valid initialized `NvEncPicParams`.
            let p = unsafe { &*params };
            if p.version != NV_ENC_PIC_PARAMS_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            assert_eq!(p.output_bitstream as usize, MOCK_BITSTREAM_HANDLE);
            let is_idr = (p.encode_pic_flags & NV_ENC_PIC_FLAG_FORCEIDR) != 0;
            m.last_encoded_flags = p.encode_pic_flags;
            m.last_encoded_buffer_fmt = p.buffer_fmt;
            m.last_encoded_pts = p.input_time_stamp;
            m.last_encoded_pic_type = if is_idr {
                NV_ENC_PIC_TYPE_IDR
            } else {
                NV_ENC_PIC_TYPE_P
            };
            m.encode_count += 1;

            m.bitstream_backing.clear();
            // Include AUD (stripped during Annex-B -> AVCC normalization)
            m.bitstream_backing
                .extend_from_slice(&[0, 0, 0, 1, 0x09, 0x10]);
            if is_idr {
                m.bitstream_backing.extend_from_slice(&[0, 0, 0, 1]);
                m.bitstream_backing.extend_from_slice(MOCK_SPS);
                m.bitstream_backing.extend_from_slice(&[0, 0, 1]);
                m.bitstream_backing.extend_from_slice(MOCK_PPS);
                m.bitstream_backing.extend_from_slice(&[0, 0, 0, 1]);
                m.bitstream_backing.extend_from_slice(MOCK_IDR_SLICE);
            } else {
                m.bitstream_backing.extend_from_slice(&[0, 0, 0, 1]);
                m.bitstream_backing.extend_from_slice(MOCK_P_SLICE);
            }
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_lock_bitstream(
        encoder: *mut c_void,
        params: *mut NvEncLockBitstream,
    ) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.bitstream_buf_live && !m.bitstream_locked);
            // SAFETY: Caller passes valid initialized `NvEncLockBitstream`.
            let p = unsafe { &mut *params };
            if p.version != NV_ENC_LOCK_BITSTREAM_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            m.bitstream_locked = true;
            p.bitstream_buffer_ptr = m.bitstream_backing.as_mut_ptr().cast::<c_void>();
            p.bitstream_size_in_bytes = m.bitstream_backing.len() as u32;
            p.picture_type = m.last_encoded_pic_type;
            p.picture_struct = NV_ENC_PIC_STRUCT_FRAME;
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_unlock_bitstream(
        encoder: *mut c_void,
        bs_buf: *mut c_void,
    ) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert_eq!(bs_buf as usize, MOCK_BITSTREAM_HANDLE);
            assert!(m.bitstream_locked);
            m.bitstream_locked = false;
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_reconfigure_encoder(
        encoder: *mut c_void,
        params: *mut NvEncReconfigureParams,
    ) -> NvEncStatus {
        with_mock(|m| {
            m.events.push("nvEncReconfigureEncoder");
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.ctx_stack_depth > 0);
            // SAFETY: Caller passes valid initialized `NvEncReconfigureParams`.
            let p = unsafe { &*params };
            if p.version != NV_ENC_RECONFIGURE_PARAMS_VER
                || p.re_init_encode_params.version != NV_ENC_INITIALIZE_PARAMS_VER
            {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            if p.re_init_encode_params.encode_config.is_null() {
                return NV_ENC_ERR_INVALID_PTR;
            }
            // SAFETY: Checked non-null; points to caller's updated `NvEncConfig`.
            let cfg = unsafe { &*p.re_init_encode_params.encode_config };
            if cfg.version != NV_ENC_CONFIG_VER || cfg.rc_params.version != NV_ENC_RC_PARAMS_VER {
                return NV_ENC_ERR_INVALID_VERSION;
            }
            if let Some(err) = m.fail_reconfigure {
                return err;
            }
            m.reconfig_calls.push((
                cfg.rc_params.average_bit_rate,
                cfg.rc_params.max_bit_rate,
                cfg.rc_params.vbv_buffer_size,
            ));
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_destroy_encoder(encoder: *mut c_void) -> NvEncStatus {
        with_mock(|m| {
            assert_eq!(encoder as usize, MOCK_ENCODER_HANDLE);
            assert!(m.session_open, "double destroy of NVENC session");
            assert!(
                !m.bitstream_buf_live && !m.nv12_buf_live && !m.argb_buf_live,
                "buffers must be destroyed before nvEncDestroyEncoder"
            );
            m.session_open = false;
            m.session_destroyed = true;
            m.events.push("nvEncDestroyEncoder");
            NV_ENC_SUCCESS
        })
    }

    unsafe extern "C" fn mock_get_last_error_string(_encoder: *mut c_void) -> *const c_char {
        c"mock nvenc error detail".as_ptr()
    }

    fn mock_cuda_runtime(with_primary_ctx: bool) -> CudaRuntime {
        CudaRuntime {
            cu_init: mock_cu_init,
            cu_device_get_count: mock_cu_device_get_count,
            cu_device_get: mock_cu_device_get,
            cu_device_primary_ctx_retain: with_primary_ctx
                .then_some(mock_cu_primary_ctx_retain as CuDevicePrimaryCtxRetainFn),
            cu_device_primary_ctx_release: with_primary_ctx
                .then_some(mock_cu_primary_ctx_release as CuDevicePrimaryCtxReleaseFn),
            cu_ctx_create_v2: Some(mock_cu_ctx_create_v2),
            cu_ctx_destroy_v2: Some(mock_cu_ctx_destroy_v2),
            cu_ctx_push_current_v2: mock_cu_ctx_push,
            cu_ctx_pop_current_v2: mock_cu_ctx_pop,
            _lib: None,
        }
    }

    fn mock_nvenc_runtime() -> NvencRuntime {
        NvencRuntime {
            get_max_supported_version: mock_nvenc_get_max_version,
            create_instance: mock_nvenc_create_instance,
            _lib: None,
        }
    }

    fn small_cfg() -> EncoderConfig {
        EncoderConfig {
            width: 64,
            height: 36,
            fps: 60,
            bitrate_bps: 8_000_000,
            gop_size: 120,
        }
    }

    #[test]
    fn test_nvenc_api_12_0_struct_layouts_and_version_macros() {
        assert_eq!(NVENCAPI_MIN_SUPPORTED_PACKED, 0xC0);
        assert_eq!(NVENCAPI_VERSION, 12);
        assert_eq!(nvencapi_struct_version(1), 0x7001_000C);
        assert_eq!(nvencapi_struct_version(2), 0x7002_000C);
        assert_eq!(NV_ENC_CONFIG_VER, 0xF008_000C);
        assert_eq!(NV_ENC_PRESET_CONFIG_VER, 0xF004_000C);
        assert_eq!(NV_ENC_INITIALIZE_PARAMS_VER, 0xF005_000C);
        assert_eq!(NV_ENC_RECONFIGURE_PARAMS_VER, 0xF001_000C);
        assert_eq!(NV_ENC_PIC_PARAMS_VER, 0xF006_000C);
        assert_eq!(NV_ENC_LOCK_BITSTREAM_VER, 0x7002_000C);
        assert_eq!(NV_ENC_RC_PARAMS_VER, 0x7001_000C);
        assert_eq!(NvEncRcParams::default().version, NV_ENC_RC_PARAMS_VER);

        // Verify exact LP64 ABI sizes & critical field offsets.
        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(size_of::<NvEncOpenEncodeSessionExParams>(), 1552);
        assert_eq!(offset_of!(NvEncOpenEncodeSessionExParams, api_version), 24);
        assert_eq!(size_of::<NvEncQp>(), 12);
        assert_eq!(size_of::<NvEncRcParams>(), 128);
        assert_eq!(offset_of!(NvEncRcParams, average_bit_rate), 20);
        assert_eq!(offset_of!(NvEncRcParams, multi_pass), 100);
        assert_eq!(size_of::<NvEncConfigH264VuiParameters>(), 112);
        assert_eq!(size_of::<NvEncConfigH264>(), 1792);
        assert_eq!(offset_of!(NvEncConfigH264, level), 4);
        assert_eq!(offset_of!(NvEncConfigH264, idr_period), 8);
        assert_eq!(offset_of!(NvEncConfigH264, h264_vui_parameters), 72);
        assert_eq!(offset_of!(NvEncConfigH264, reserved2), 1280);
        assert_eq!(size_of::<NvEncCodecConfig>(), 1792);
        assert_eq!(size_of::<NvEncConfig>(), 3584);
        assert_eq!(offset_of!(NvEncConfig, rc_params), 40);
        assert_eq!(offset_of!(NvEncConfig, encode_codec_config), 168);
        assert_eq!(size_of::<NvEncPresetConfig>(), 5128);
        assert_eq!(offset_of!(NvEncPresetConfig, preset_cfg), 8);
        assert_eq!(size_of::<NvEncInitializeParams>(), 1808);
        assert_eq!(offset_of!(NvEncInitializeParams, encode_config), 88);
        assert_eq!(offset_of!(NvEncInitializeParams, tuning_info), 136);
        assert_eq!(offset_of!(NvEncInitializeParams, buffer_format), 140);
        assert_eq!(size_of::<NvEncReconfigureParams>(), 1824);
        assert_eq!(offset_of!(NvEncReconfigureParams, re_init_encode_params), 8);
        assert_eq!(offset_of!(NvEncReconfigureParams, flags), 1816);
        assert_eq!(size_of::<NvEncCreateInputBuffer>(), 776);
        assert_eq!(offset_of!(NvEncCreateInputBuffer, input_buffer), 24);
        assert_eq!(size_of::<NvEncLockInputBuffer>(), 1544);
        assert_eq!(offset_of!(NvEncLockInputBuffer, buffer_data_ptr), 16);
        assert_eq!(offset_of!(NvEncLockInputBuffer, pitch), 24);
        assert_eq!(size_of::<NvEncCreateBitstreamBuffer>(), 776);
        assert_eq!(offset_of!(NvEncCreateBitstreamBuffer, bitstream_buffer), 16);
        assert_eq!(size_of::<NvEncLockBitstream>(), 1544);
        assert_eq!(offset_of!(NvEncLockBitstream, bitstream_size_in_bytes), 36);
        assert_eq!(offset_of!(NvEncLockBitstream, bitstream_buffer_ptr), 56);
        assert_eq!(offset_of!(NvEncLockBitstream, picture_type), 64);
        assert_eq!(size_of::<NvEncSequenceParamPayload>(), 1544);
        assert_eq!(offset_of!(NvEncPicParams, input_buffer), 40);
        assert_eq!(offset_of!(NvEncPicParams, output_bitstream), 48);
        assert_eq!(offset_of!(NvEncPicParams, buffer_fmt), 64);
        assert_eq!(offset_of!(NvEncPicParams, picture_type), 72);
        assert_eq!(size_of::<NvEncodeApiFunctionList>(), 2552);
        assert_eq!(
            offset_of!(NvEncodeApiFunctionList, nv_enc_open_encode_session_ex),
            240
        );
        assert_eq!(
            offset_of!(NvEncodeApiFunctionList, nv_enc_reconfigure_encoder),
            264
        );
        assert_eq!(
            offset_of!(NvEncodeApiFunctionList, nv_enc_get_last_error_string),
            304
        );
        assert_eq!(
            offset_of!(NvEncodeApiFunctionList, nv_enc_get_encode_preset_config_ex),
            320
        );
    }

    #[test]
    fn test_nvenc_api_version_negotiation_accepts_12_plus_and_rejects_11_x() {
        for (major, minor, expected) in [
            (12, 0, true),
            (12, 1, true),
            (12, 2, true),
            (13, 0, true),
            (11, 1, false),
            (11, 0, false),
            (10, 0, false),
            (0, 0, false),
        ] {
            let packed = (major << 4) | minor;
            assert_eq!(decode_nvenc_packed_version(packed), (major, minor));
            assert_eq!(
                is_supported_nvenc_api_version(packed),
                expected,
                "version {major}.{minor}"
            );
        }

        // Verify 12.0, 12.2, and 13.0 open cleanly against mock vtable.
        for (major, minor) in [(12, 0), (12, 2), (13, 0)] {
            let guard = MockGuard::install(MockNvencDriver::healthy(major, minor));
            let probe =
                probe_nvenc_with_runtimes(Ok(mock_nvenc_runtime()), Ok(mock_cuda_runtime(true)));
            assert!(probe.available, "probe should accept {major}.{minor}");
            assert_eq!(probe.driver_api_version, Some(format!("{major}.{minor}")));
            assert!(probe.dynamic_bitrate_ready);

            let enc = NvencEncoder::open_with_runtimes(
                small_cfg(),
                mock_cuda_runtime(true),
                mock_nvenc_runtime(),
            )
            .expect("open accepted version");
            assert_eq!(enc.driver_api_version(), (major, minor));
            assert!(enc.driver_label().contains(&format!("{major}.{minor}")));
            drop(enc);
            guard.with_state(|m| {
                assert!(m.session_destroyed);
                assert!(m.primary_ctx_released);
            });
        }

        // Verify 11.x is rejected cleanly with CoreError::Unsupported.
        for (major, minor) in [(11, 0), (11, 1)] {
            let guard = MockGuard::install(MockNvencDriver::healthy(major, minor));
            let probe =
                probe_nvenc_with_runtimes(Ok(mock_nvenc_runtime()), Ok(mock_cuda_runtime(true)));
            assert!(!probe.available);
            assert_eq!(probe.driver_api_version, Some(format!("{major}.{minor}")));
            assert!(!probe.dynamic_bitrate_ready);
            assert!(probe.detail.contains("12.0"));

            let err = match NvencEncoder::open_with_runtimes(
                small_cfg(),
                mock_cuda_runtime(true),
                mock_nvenc_runtime(),
            ) {
                Ok(_) => panic!("NVENC {major}.{minor} must be rejected"),
                Err(e) => e,
            };
            assert!(
                matches!(err, CoreError::Unsupported(_)),
                "expected CoreError::Unsupported, got {err:?}"
            );
            guard.with_state(|m| {
                assert!(!m.session_open);
                assert!(!m.primary_ctx_retained);
            });
        }
    }

    #[test]
    fn test_nvenc_full_lifecycle_idr_pframe_avcc_repeat_abr_and_drop() {
        let guard = MockGuard::install(MockNvencDriver::healthy(12, 2));
        let mut enc = NvencEncoder::open_with_runtimes(
            small_cfg(),
            mock_cuda_runtime(true),
            mock_nvenc_runtime(),
        )
        .expect("open mock nvenc");

        assert_eq!(enc.backend(), LinuxCodecBackend::NvencHardware);
        assert_eq!(enc.canvas_dimensions(), (64, 36));
        assert_eq!(enc.current_bitrate_bps(), 8_000_000);
        // Eager SPS/PPS extracted during open() via nvEncGetSequenceParams.
        let expected_avcc = build_avcc_record(MOCK_SPS, MOCK_PPS, true);
        assert_eq!(enc.avcc_record(), Some(expected_avcc.as_slice()));

        // repeat_last_frame before any frame returns Ok(None).
        assert!(enc
            .repeat_last_frame(1_000_000, false)
            .expect("repeat before first frame")
            .is_none());

        // 1) Encode BGRA IDR frame with padded source stride (width*4 + 16) and verify blit callback order.
        let src_stride = 64 * 4 + 16;
        let mut bgra = vec![0u8; src_stride * 36];
        bgra[0..4].copy_from_slice(&[0x11, 0x22, 0x33, 0xFF]);
        let last_px = 35 * src_stride + 63 * 4;
        bgra[last_px..last_px + 4].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF]);
        let frame0 = CapturedVideoFrame {
            sequence: 0,
            width: 64,
            height: 36,
            pts_ns: 10_000_000,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: bgra,
                stride: src_stride as u32,
            },
        };
        let mut blit_notified_before_encode = false;
        let idr = enc
            .encode_frame_with_blit_notify(&frame0, true, &mut || {
                guard.with_state(|m| {
                    blit_notified_before_encode = m.encode_count == 0;
                });
            })
            .expect("encode BGRA IDR");
        assert!(blit_notified_before_encode);
        assert!(idr.is_keyframe);
        assert_eq!(idr.pts_ns, 10_000_000);
        assert_eq!(idr.width, 64);
        assert_eq!(idr.height, 36);
        assert_eq!(idr.avcc_record.as_deref(), Some(expected_avcc.as_slice()));
        let mut expected_idr_payload = Vec::new();
        expected_idr_payload.extend_from_slice(&(MOCK_IDR_SLICE.len() as u32).to_be_bytes());
        expected_idr_payload.extend_from_slice(MOCK_IDR_SLICE);
        assert_eq!(idr.avcc_payload, expected_idr_payload);

        // Verify copied pixels landed at exact pitched offsets in mock ARGB GPU buffer.
        guard.with_state(|m| {
            assert_eq!(m.last_encoded_buffer_fmt, NV_ENC_BUFFER_FORMAT_ARGB);
            assert!(m.argb_pitch > 64 * 4);
            assert_eq!(&m.argb_backing[0..4], &[0x11, 0x22, 0x33, 0xFF]);
            let dst_last = 35 * (m.argb_pitch as usize) + 63 * 4;
            assert_eq!(
                &m.argb_backing[dst_last..dst_last + 4],
                &[0xAA, 0xBB, 0xCC, 0xFF]
            );
        });

        // 2) Encode NV12 P-frame with padded source stride (width + 16).
        let nv12_stride = 64 + 16;
        let mut nv12 = vec![0u8; nv12_stride * (36 + 18)];
        nv12[0] = 0x5A;
        nv12[35 * nv12_stride + 63] = 0xA5;
        let uv_base = 36 * nv12_stride;
        nv12[uv_base] = 0x77;
        nv12[uv_base + 1] = 0x88;
        let frame1 = CapturedVideoFrame {
            sequence: 1,
            width: 64,
            height: 36,
            pts_ns: 26_666_667,
            pixel_format: PixelFormat::Nv12,
            buffer: VideoInputBuffer::SystemMemory {
                data: nv12,
                stride: nv12_stride as u32,
            },
        };
        let p_frame = enc
            .encode_frame(&frame1, false)
            .expect("encode NV12 P-frame");
        assert!(!p_frame.is_keyframe);
        assert!(p_frame.avcc_record.is_none());
        let mut expected_p_payload = Vec::new();
        expected_p_payload.extend_from_slice(&(MOCK_P_SLICE.len() as u32).to_be_bytes());
        expected_p_payload.extend_from_slice(MOCK_P_SLICE);
        assert_eq!(p_frame.avcc_payload, expected_p_payload);

        guard.with_state(|m| {
            assert_eq!(m.last_encoded_buffer_fmt, NV_ENC_BUFFER_FORMAT_NV12);
            assert!(m.nv12_pitch > 64);
            assert_eq!(m.nv12_backing[0], 0x5A);
            assert_eq!(m.nv12_backing[35 * (m.nv12_pitch as usize) + 63], 0xA5);
            let dst_uv = 36 * (m.nv12_pitch as usize);
            assert_eq!(m.nv12_backing[dst_uv], 0x77);
            assert_eq!(m.nv12_backing[dst_uv + 1], 0x88);
        });

        // 3) repeat_last_frame() re-encodes without locking/re-uploading input buffer.
        let locks_before_repeat = guard.with_state(|m| m.lock_input_count);
        let rep_p = enc
            .repeat_last_frame(50_000_000, false)
            .expect("repeat P")
            .expect("some repeat P");
        assert!(!rep_p.is_keyframe);
        assert_eq!(rep_p.pts_ns, 50_000_000);
        let rep_idr = enc
            .repeat_last_frame(66_666_667, true)
            .expect("repeat IDR")
            .expect("some repeat IDR");
        assert!(rep_idr.is_keyframe);
        assert_eq!(
            rep_idr.avcc_record.as_deref(),
            Some(expected_avcc.as_slice())
        );
        guard.with_state(|m| {
            assert_eq!(m.lock_input_count, locks_before_repeat);
            assert_eq!(
                m.last_encoded_flags,
                NV_ENC_PIC_FLAG_FORCEIDR | NV_ENC_PIC_FLAG_OUTPUT_SPSPPS
            );
            assert_eq!(m.last_encoded_pts, 66_666_667);
        });

        // 4) Live ABR update_bitrate via H264VideoEncoder trait -> nvEncReconfigureEncoder.
        {
            let dyn_enc: &mut dyn H264VideoEncoder = &mut enc;
            dyn_enc.update_bitrate(4_000_000).expect("step down 4 Mbps");
            // Unchanged bitrate is a no-op (must not trigger redundant driver reconfig).
            dyn_enc.update_bitrate(4_000_000).expect("no-op 4 Mbps");
            // Clamping below min and above max.
            dyn_enc.update_bitrate(10_000).expect("clamp min");
            dyn_enc.update_bitrate(99_000_000).expect("clamp max");
        }
        assert_eq!(enc.current_bitrate_bps(), MAX_ENCODER_BITRATE_BPS);

        // Verify atomic rollback when nvEncReconfigureEncoder returns an error.
        guard.with_state_mut(|m| m.fail_reconfigure = Some(NV_ENC_ERR_GENERIC));
        assert!(enc.update_bitrate(3_000_000).is_err());
        assert_eq!(enc.current_bitrate_bps(), MAX_ENCODER_BITRATE_BPS);

        guard.with_state(|m| {
            assert_eq!(
                m.reconfig_calls,
                vec![
                    (4_000_000, 4_000_000, 1_000_000),
                    (
                        MIN_ENCODER_BITRATE_BPS,
                        MIN_ENCODER_BITRATE_BPS,
                        MIN_ENCODER_BITRATE_BPS / 4
                    ),
                    (
                        MAX_ENCODER_BITRATE_BPS,
                        MAX_ENCODER_BITRATE_BPS,
                        MAX_ENCODER_BITRATE_BPS / 4
                    ),
                ]
            );
        });

        // 5) Drop and verify exact RAII cleanup order + balanced CUDA context stack.
        drop(enc);
        guard.with_state(|m| {
            assert!(!m.bitstream_buf_live);
            assert!(!m.nv12_buf_live);
            assert!(!m.argb_buf_live);
            assert!(m.session_destroyed);
            assert!(m.primary_ctx_released);
            assert_eq!(m.ctx_push_count, m.ctx_pop_count);
            assert_eq!(m.ctx_stack_depth, 0);
            assert_eq!(m.lock_input_count, m.unlock_input_count);
            let bs_pos = m
                .events
                .iter()
                .position(|&e| e == "nvEncDestroyBitstreamBuffer")
                .expect("destroy bitstream");
            let enc_pos = m
                .events
                .iter()
                .position(|&e| e == "nvEncDestroyEncoder")
                .expect("destroy encoder");
            let ctx_pos = m
                .events
                .iter()
                .position(|&e| e == "cuDevicePrimaryCtxRelease")
                .expect("release cuda ctx");
            assert!(bs_pos < enc_pos && enc_pos < ctx_pos);
        });
    }

    #[test]
    fn test_nvenc_fallback_to_cu_ctx_create_v2_when_primary_ctx_absent() {
        let guard = MockGuard::install(MockNvencDriver::healthy(12, 0));
        let enc = NvencEncoder::open_with_runtimes(
            small_cfg(),
            mock_cuda_runtime(false),
            mock_nvenc_runtime(),
        )
        .expect("open with cuCtxCreate_v2 fallback");
        guard.with_state(|m| {
            assert!(m.dedicated_ctx_created);
            assert!(!m.primary_ctx_retained);
            assert_eq!(m.ctx_stack_depth, 0);
        });
        drop(enc);
        guard.with_state(|m| {
            assert!(m.dedicated_ctx_destroyed);
            assert!(m.session_destroyed);
            assert_eq!(m.ctx_push_count, m.ctx_pop_count);
            assert_eq!(m.ctx_stack_depth, 0);
        });
    }

    #[test]
    fn test_nvenc_stride_bounds_and_driver_pitch_mismatch_rejection() {
        let guard = MockGuard::install(MockNvencDriver::healthy(12, 2));
        let mut enc = NvencEncoder::open_with_runtimes(
            small_cfg(),
            mock_cuda_runtime(true),
            mock_nvenc_runtime(),
        )
        .expect("open mock nvenc");

        // 1) BGRA stride smaller than width * 4
        let bad_bgra_stride = CapturedVideoFrame {
            sequence: 0,
            width: 64,
            height: 36,
            pts_ns: 0,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: vec![0u8; 64 * 36 * 4],
                stride: 64 * 4 - 4,
            },
        };
        assert!(enc.encode_frame(&bad_bgra_stride, true).is_err());

        // 2) BGRA truncated data slice
        let truncated_bgra = CapturedVideoFrame {
            sequence: 1,
            width: 64,
            height: 36,
            pts_ns: 1,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: vec![0u8; 64 * 36 * 4 - 1],
                stride: 64 * 4,
            },
        };
        assert!(enc.encode_frame(&truncated_bgra, true).is_err());

        // 3) NV12 stride smaller than width & truncated UV plane
        let bad_nv12_stride = CapturedVideoFrame {
            sequence: 2,
            width: 64,
            height: 36,
            pts_ns: 2,
            pixel_format: PixelFormat::Nv12,
            buffer: VideoInputBuffer::SystemMemory {
                data: vec![0u8; 64 * 36 * 3 / 2],
                stride: 60,
            },
        };
        assert!(enc.encode_frame(&bad_nv12_stride, true).is_err());

        let truncated_nv12 = CapturedVideoFrame {
            sequence: 3,
            width: 64,
            height: 36,
            pts_ns: 3,
            pixel_format: PixelFormat::Nv12,
            buffer: VideoInputBuffer::SystemMemory {
                data: vec![0u8; 64 * 36 * 3 / 2 - 1],
                stride: 64,
            },
        };
        assert!(enc.encode_frame(&truncated_nv12, true).is_err());

        // 4) Zero dimensions rejected
        let zero_frame = CapturedVideoFrame {
            sequence: 4,
            width: 0,
            height: 36,
            pts_ns: 4,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: vec![],
                stride: 0,
            },
        };
        assert!(enc.encode_frame(&zero_frame, true).is_err());

        // 5) DMA-BUF rejected cleanly
        let dmabuf_frame = CapturedVideoFrame {
            sequence: 5,
            width: 64,
            height: 36,
            pts_ns: 5,
            pixel_format: PixelFormat::Nv12,
            buffer: VideoInputBuffer::DmaBuf {
                drm_fourcc: 0x3231_564E,
                drm_modifier: 0,
                planes: vec![],
            },
        };
        assert!(enc.encode_frame(&dmabuf_frame, true).is_err());

        // 6) Driver returns invalid locked pitch (< width) or NULL ptr -> rejected AND unlocked via RAII guard!
        let valid_nv12 = CapturedVideoFrame {
            sequence: 6,
            width: 64,
            height: 36,
            pts_ns: 6,
            pixel_format: PixelFormat::Nv12,
            buffer: VideoInputBuffer::SystemMemory {
                data: vec![0u8; 64 * 36 * 3 / 2],
                stride: 64,
            },
        };
        guard.with_state_mut(|m| m.bad_lock_input_pitch = Some(32));
        assert!(enc.encode_frame(&valid_nv12, true).is_err());
        guard.with_state(|m| {
            assert!(!m.nv12_buf_locked, "RAII guard must unlock on bad pitch");
            assert_eq!(m.lock_input_count, m.unlock_input_count);
            assert_eq!(m.ctx_stack_depth, 0);
        });

        guard.with_state_mut(|m| {
            m.bad_lock_input_pitch = None;
            m.null_lock_input_ptr = true;
        });
        assert!(enc.encode_frame(&valid_nv12, true).is_err());
        guard.with_state(|m| {
            assert!(!m.nv12_buf_locked, "RAII guard must unlock on NULL ptr");
            assert_eq!(m.lock_input_count, m.unlock_input_count);
            assert_eq!(m.ctx_stack_depth, 0);
        });

        drop(enc);
    }

    #[test]
    fn test_nvenc_partial_init_cleanup_at_every_stage() {
        // Stage 1: zero CUDA devices -> clean Unsupported, nothing leaked
        {
            let guard = MockGuard::install(MockNvencDriver {
                device_count: 0,
                ..MockNvencDriver::healthy(12, 2)
            });
            let res = NvencEncoder::open_with_runtimes(
                small_cfg(),
                mock_cuda_runtime(true),
                mock_nvenc_runtime(),
            );
            assert!(matches!(res, Err(CoreError::Unsupported(_))));
            guard.with_state(|m| {
                assert!(!m.primary_ctx_retained);
                assert!(!m.session_open);
                assert_eq!(m.ctx_stack_depth, 0);
            });
        }

        // Stage 2: nvEncOpenEncodeSessionEx fails -> CUDA context still released cleanly!
        {
            let guard = MockGuard::install(MockNvencDriver {
                fail_open_session: Some(NV_ENC_ERR_NO_ENCODE_DEVICE),
                ..MockNvencDriver::healthy(12, 2)
            });
            let res = NvencEncoder::open_with_runtimes(
                small_cfg(),
                mock_cuda_runtime(true),
                mock_nvenc_runtime(),
            );
            assert!(matches!(res, Err(CoreError::Unsupported(_))));
            guard.with_state(|m| {
                assert!(m.primary_ctx_retained && m.primary_ctx_released);
                assert!(!m.session_open);
                assert_eq!(m.ctx_push_count, m.ctx_pop_count);
                assert_eq!(m.ctx_stack_depth, 0);
            });
        }

        // Stage 3: H.264 GUID absent -> session destroyed AND CUDA context released!
        {
            let guard = MockGuard::install(MockNvencDriver {
                expose_h264_guid: false,
                ..MockNvencDriver::healthy(12, 2)
            });
            let res = NvencEncoder::open_with_runtimes(
                small_cfg(),
                mock_cuda_runtime(true),
                mock_nvenc_runtime(),
            );
            assert!(matches!(res, Err(CoreError::Unsupported(_))));
            guard.with_state(|m| {
                assert!(m.session_destroyed);
                assert!(m.primary_ctx_released);
                assert_eq!(m.ctx_push_count, m.ctx_pop_count);
                assert_eq!(m.ctx_stack_depth, 0);
            });
        }

        // Stage 4: nvEncInitializeEncoder fails -> session destroyed AND CUDA context released!
        {
            let guard = MockGuard::install(MockNvencDriver {
                fail_initialize: Some(NV_ENC_ERR_OUT_OF_MEMORY),
                ..MockNvencDriver::healthy(12, 2)
            });
            let res = NvencEncoder::open_with_runtimes(
                small_cfg(),
                mock_cuda_runtime(true),
                mock_nvenc_runtime(),
            );
            assert!(matches!(res, Err(CoreError::Encode(_))));
            guard.with_state(|m| {
                assert!(m.session_destroyed);
                assert!(m.primary_ctx_released);
                assert_eq!(m.ctx_push_count, m.ctx_pop_count);
                assert_eq!(m.ctx_stack_depth, 0);
            });
        }

        // Stage 5: nvEncCreateInputBuffer fails -> session destroyed AND CUDA context released!
        {
            let guard = MockGuard::install(MockNvencDriver {
                fail_create_input_nv12: Some(NV_ENC_ERR_OUT_OF_MEMORY),
                ..MockNvencDriver::healthy(12, 2)
            });
            let res = NvencEncoder::open_with_runtimes(
                small_cfg(),
                mock_cuda_runtime(true),
                mock_nvenc_runtime(),
            );
            assert!(res.is_err());
            guard.with_state(|m| {
                assert!(!m.nv12_buf_live);
                assert!(m.session_destroyed);
                assert!(m.primary_ctx_released);
                assert_eq!(m.ctx_push_count, m.ctx_pop_count);
            });
        }

        // Stage 6: nvEncCreateBitstreamBuffer fails -> NV12 input buffer destroyed, session destroyed, CUDA context released!
        {
            let guard = MockGuard::install(MockNvencDriver {
                fail_create_bitstream: Some(NV_ENC_ERR_OUT_OF_MEMORY),
                ..MockNvencDriver::healthy(12, 2)
            });
            let res = NvencEncoder::open_with_runtimes(
                small_cfg(),
                mock_cuda_runtime(true),
                mock_nvenc_runtime(),
            );
            assert!(res.is_err());
            guard.with_state(|m| {
                assert!(!m.bitstream_buf_live);
                assert!(
                    !m.nv12_buf_live,
                    "NV12 input buffer must be freed on rollback"
                );
                assert!(m.session_destroyed);
                assert!(m.primary_ctx_released);
                assert_eq!(m.ctx_push_count, m.ctx_pop_count);
                assert_eq!(m.ctx_stack_depth, 0);
            });
        }
    }

    #[test]
    fn test_nvenc_letterbox_odd_bgra_and_nv12_fallback_when_argb_unsupported() {
        let guard = MockGuard::install(MockNvencDriver {
            fail_create_input_argb: Some(NV_ENC_ERR_UNSUPPORTED_PARAM),
            ..MockNvencDriver::healthy(12, 2)
        });
        let mut enc = NvencEncoder::open_with_runtimes(
            small_cfg(),
            mock_cuda_runtime(true),
            mock_nvenc_runtime(),
        )
        .expect("open mock nvenc");

        // Portrait 18x36 white BGRA source -> pillarboxed in 64x36 NV12 fallback buffer.
        let src_w = 18u32;
        let src_h = 36u32;
        let bgra = vec![255u8; (src_w * src_h * 4) as usize];
        let frame = CapturedVideoFrame {
            sequence: 0,
            width: src_w,
            height: src_h,
            pts_ns: 0,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: bgra,
                stride: src_w * 4,
            },
        };
        let au = enc
            .encode_frame(&frame, true)
            .expect("BGRA->NV12 fallback letterbox encode");
        assert!(au.is_keyframe);

        guard.with_state(|m| {
            assert_eq!(m.last_encoded_buffer_fmt, NV_ENC_BUFFER_FORMAT_NV12);
            // Left border pixel (0,0) = BT.709 studio black (Y=16, UV=128)
            assert_eq!(m.nv12_backing[0], 16);
            let uv0 = 36 * (m.nv12_pitch as usize);
            assert_eq!(m.nv12_backing[uv0], 128);
            assert_eq!(m.nv12_backing[uv0 + 1], 128);
            // Center pixel (32, 18) = BT.709 peak white (Y=235)
            assert_eq!(m.nv12_backing[18 * (m.nv12_pitch as usize) + 32], 235);
        });
    }

    #[test]
    fn test_nvenc_graceful_fallback_when_libraries_absent() {
        let probe = probe_nvenc_availability();
        assert!(!probe.detail.is_empty());

        // Simulated missing-library probe must never panic and must report unavailable cleanly.
        let absent_probe = probe_nvenc_with_runtimes(
            Err(CoreError::Unsupported(
                "libnvidia-encode.so.1 not found".to_string(),
            )),
            Err(CoreError::Unsupported("libcuda.so.1 not found".to_string())),
        );
        assert!(!absent_probe.available);
        assert!(absent_probe.driver_api_version.is_none());
        assert!(!absent_probe.dynamic_bitrate_ready);
        assert!(absent_probe.detail.contains("libnvidia-encode.so.1"));

        // On hosts without NVIDIA GPUs/drivers, real NvencEncoder::open() must fail cleanly
        // with CoreError::Unsupported so Auto cascade falls through silently.
        if !probe.available {
            let err = match NvencEncoder::open(small_cfg()) {
                Ok(_) => panic!("NvencEncoder::open succeeded despite probe.available == false"),
                Err(e) => e,
            };
            assert!(
                matches!(err, CoreError::Unsupported(_)),
                "expected CoreError::Unsupported when NVIDIA libraries are absent, got {err:?}"
            );
        }
    }
}
