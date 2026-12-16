// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runtime-loaded `libva` / `libva-drm` hardware H.264 encoder and GPU VPP letterboxer.
//!
//! Dynamically loads `libva.so.2` and `libva-drm.so.2` via `dlopen`, opens a DRM render node
//! (`/dev/dri/renderD128` or `renderD129`), imports multi-plane `DMA-BUF` frames through
//! `VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2`, performs GPU VPP color conversion and letterboxing
//! into a persistent `NV12` surface, and encodes H.264 via `VAEntrypointEncSliceLP` (Intel `iHD`)
//! or `VAEntrypointEncSlice` with packed SPS/PPS/Slice headers.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::fs::OpenOptions;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};
use throwbeam_core::{build_avcc_record, CoreError, PixelFormat};

use crate::LinuxCodecBackend;

use super::{
    clamp_encoder_bitrate_bps, compute_letterbox_rect, normalize_annex_b_to_avcc_borrowed,
    CapturedVideoFrame, EncodedAccessUnit, EncoderConfig, H264VideoEncoder, VideoInputBuffer,
};

// ============================================================================
// Header-verified libva 1.24 + libdrm FFI definitions
// Cross-checked against /usr/include/va/{va.h,va_drm.h,va_drmcommon.h,va_vpp.h,va_enc_h264.h}
// and /usr/include/libdrm/drm_fourcc.h on Ubuntu Wayland / Intel Gen Graphics.
// ============================================================================

pub type VAStatus = c_int;
pub type VADisplay = *mut c_void;
pub type VAConfigID = u32;
pub type VAContextID = u32;
pub type VASurfaceID = u32;
pub type VABufferID = u32;
pub type VAImageID = u32;

const VA_STATUS_SUCCESS: VAStatus = 0;
const VA_INVALID_ID: u32 = 0xFFFF_FFFF;
const VA_INVALID_SURFACE: VASurfaceID = 0xFFFF_FFFF;

const VA_PROFILE_NONE: i32 = -1;
const VA_PROFILE_H264_MAIN: i32 = 6;
const VA_PROFILE_H264_HIGH: i32 = 7;
const VA_PROFILE_H264_CONSTRAINED_BASELINE: i32 = 13;

const VA_ENTRYPOINT_ENC_SLICE: i32 = 6;
const VA_ENTRYPOINT_ENC_SLICE_LP: i32 = 8;
const VA_ENTRYPOINT_VIDEO_PROC: i32 = 10;

const VA_CONFIG_ATTRIB_RT_FORMAT: i32 = 0;
const VA_CONFIG_ATTRIB_RATE_CONTROL: i32 = 5;
const VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS: i32 = 10;
const VA_CONFIG_ATTRIB_MAX_FRAME_SIZE: i32 = 38;

const VA_ATTRIB_NOT_SUPPORTED: u32 = 0x8000_0000;

const VA_RT_FORMAT_YUV420: u32 = 0x0000_0001;
const VA_RT_FORMAT_RGB32: u32 = 0x0002_0000;

const VA_RC_CBR: u32 = 0x0000_0002;
const VA_RC_VBR: u32 = 0x0000_0004;
const VA_RC_CQP: u32 = 0x0000_0010;

/// `VAEncMiscParameterRateControl.rc_flags.bits.reset` (bit 0).
const VA_RC_FLAG_RESET: u32 = 1 << 0;
/// `VAEncMiscParameterRateControl.rc_flags.bits.disable_bit_stuffing` (bit 2).
const VA_RC_FLAG_DISABLE_BIT_STUFFING: u32 = 1 << 2;

const VA_ENC_PACKED_HEADER_SEQUENCE: u32 = 0x0000_0001;
const VA_ENC_PACKED_HEADER_PICTURE: u32 = 0x0000_0002;
const VA_ENC_PACKED_HEADER_SLICE: u32 = 0x0000_0004;

const VA_ENC_PACKED_HEADER_TYPE_SEQUENCE: u32 = 1;
const VA_ENC_PACKED_HEADER_TYPE_PICTURE: u32 = 2;
const VA_ENC_PACKED_HEADER_TYPE_SLICE: u32 = 3;

const VA_BUFFER_TYPE_ENC_CODED: i32 = 21;
const VA_BUFFER_TYPE_ENC_SEQUENCE_PARAM: i32 = 22;
const VA_BUFFER_TYPE_ENC_PICTURE_PARAM: i32 = 23;
const VA_BUFFER_TYPE_ENC_SLICE_PARAM: i32 = 24;
const VA_BUFFER_TYPE_ENC_PACKED_HEADER_PARAM: i32 = 25;
const VA_BUFFER_TYPE_ENC_PACKED_HEADER_DATA: i32 = 26;
const VA_BUFFER_TYPE_ENC_MISC_PARAM: i32 = 27;
const VA_BUFFER_TYPE_PROC_PIPELINE_PARAM: i32 = 41;

const VA_ENC_MISC_PARAM_TYPE_FRAME_RATE: i32 = 0;
const VA_ENC_MISC_PARAM_TYPE_RATE_CONTROL: i32 = 1;
const VA_ENC_MISC_PARAM_TYPE_MAX_FRAME_SIZE: i32 = 4;
const VA_ENC_MISC_PARAM_TYPE_HRD: i32 = 5;

const VA_SURFACE_ATTRIB_PIXEL_FORMAT: i32 = 1;
const VA_SURFACE_ATTRIB_MEMORY_TYPE: i32 = 6;
const VA_SURFACE_ATTRIB_EXTERNAL_BUFFER_DESCRIPTOR: i32 = 7;

const VA_SURFACE_ATTRIB_SETTABLE: u32 = 0x0000_0002;
const VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2: i32 = 0x4000_0000;

const VA_GENERIC_VALUE_TYPE_INTEGER: i32 = 1;
const VA_GENERIC_VALUE_TYPE_POINTER: i32 = 3;

const VA_PROGRESSIVE: c_int = 0x0000_0001;

const VA_PICTURE_H264_INVALID: u32 = 0x0000_0001;
const VA_PICTURE_H264_SHORT_TERM_REFERENCE: u32 = 0x0000_0008;

const VA_PROC_COLOR_STANDARD_BT709: i32 = 2;
const VA_PROC_COLOR_STANDARD_SRGB: i32 = 8;
const VA_SOURCE_RANGE_REDUCED: u8 = 1;
const VA_SOURCE_RANGE_FULL: u8 = 2;

const VA_FOURCC_NV12: u32 = 0x3231_564E;
const VA_FOURCC_BGRX: u32 = 0x5852_4742;
const VA_FOURCC_BGRA: u32 = 0x4152_4742;
const VA_FOURCC_RGBA: u32 = 0x4142_4752;

pub const DRM_FORMAT_NV12: u32 = 0x3231_564E;
pub const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;
pub const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241;
pub const DRM_FORMAT_XBGR8888: u32 = 0x3432_4258;
pub const DRM_FORMAT_ABGR8888: u32 = 0x3432_4241;

pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;
pub const DRM_FORMAT_MOD_INVALID: u64 = 0x00FF_FFFF_FFFF_FFFF;
pub const I915_FORMAT_MOD_X_TILED: u64 = 0x0100_0000_0000_0001;
pub const I915_FORMAT_MOD_Y_TILED: u64 = 0x0100_0000_0000_0002;
pub const I915_FORMAT_MOD_4_TILED: u64 = 0x0100_0000_0000_0009;
pub const I915_FORMAT_MOD_Y_TILED_CCS: u64 = 0x0100_0000_0000_0004;
pub const I915_FORMAT_MOD_Y_TILED_GEN12_RC_CCS: u64 = 0x0100_0000_0000_0006;
pub const I915_FORMAT_MOD_4_TILED_DG2_RC_CCS: u64 = 0x0100_0000_0000_000A;
pub const I915_FORMAT_MOD_4_TILED_MTL_RC_CCS: u64 = 0x0100_0000_0000_000D;

/// Returns the preferred DRM format modifiers supported by `/dev/dri/renderD128` (`Intel iHD`
/// and standard linear/tiled DMA-BUF importers) for GNOME Mutter two-pod PipeWire negotiation.
pub fn preferred_render_node_drm_modifiers() -> Vec<u64> {
    vec![
        I915_FORMAT_MOD_4_TILED,
        I915_FORMAT_MOD_Y_TILED,
        I915_FORMAT_MOD_X_TILED,
        I915_FORMAT_MOD_4_TILED_MTL_RC_CCS,
        I915_FORMAT_MOD_Y_TILED_GEN12_RC_CCS,
        I915_FORMAT_MOD_Y_TILED_CCS,
        DRM_FORMAT_MOD_LINEAR,
    ]
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAConfigAttrib {
    type_: i32,
    value: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
union VAGenericValueUnion {
    i: i32,
    f: f32,
    p: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VAGenericValue {
    type_: i32,
    _pad: u32,
    value: VAGenericValueUnion,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VASurfaceAttrib {
    type_: i32,
    flags: u32,
    value: VAGenericValue,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VADRMPRIMEObject {
    fd: c_int,
    size: u32,
    drm_format_modifier: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VADRMPRIMELayer {
    drm_format: u32,
    num_planes: u32,
    object_index: [u32; 4],
    offset: [u32; 4],
    pitch: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VADRMPRIMESurfaceDescriptor {
    fourcc: u32,
    width: u32,
    height: u32,
    num_objects: u32,
    objects: [VADRMPRIMEObject; 4],
    num_layers: u32,
    layers: [VADRMPRIMELayer; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VARectangle {
    x: i16,
    y: i16,
    width: u16,
    height: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAProcColorProperties {
    chroma_sample_location: u8,
    color_range: u8,
    colour_primaries: u8,
    transfer_characteristics: u8,
    matrix_coefficients: u8,
    reserved: [u8; 3],
}

#[repr(C)]
struct VAProcPipelineParameterBuffer {
    surface: VASurfaceID,
    surface_region: *const VARectangle,
    surface_color_standard: i32,
    output_region: *const VARectangle,
    output_background_color: u32,
    output_color_standard: i32,
    pipeline_flags: u32,
    filter_flags: u32,
    filters: *mut VABufferID,
    num_filters: u32,
    forward_references: *mut VASurfaceID,
    num_forward_references: u32,
    backward_references: *mut VASurfaceID,
    num_backward_references: u32,
    rotation_state: u32,
    blend_state: *const c_void,
    mirror_state: u32,
    additional_outputs: *mut VASurfaceID,
    num_additional_outputs: u32,
    input_surface_flag: u32,
    output_surface_flag: u32,
    input_color_properties: VAProcColorProperties,
    output_color_properties: VAProcColorProperties,
    processing_mode: i32,
    output_hdr_metadata: *mut c_void,
    va_reserved: [u32; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VAPictureH264 {
    picture_id: VASurfaceID,
    frame_idx: u32,
    flags: u32,
    top_field_order_cnt: i32,
    bottom_field_order_cnt: i32,
    va_reserved: [u32; 4],
}

impl Default for VAPictureH264 {
    fn default() -> Self {
        Self {
            picture_id: VA_INVALID_SURFACE,
            frame_idx: 0,
            flags: VA_PICTURE_H264_INVALID,
            top_field_order_cnt: 0,
            bottom_field_order_cnt: 0,
            va_reserved: [0; 4],
        }
    }
}

#[repr(C)]
struct VAEncSequenceParameterBufferH264 {
    seq_parameter_set_id: u8,
    level_idc: u8,
    intra_period: u32,
    intra_idr_period: u32,
    ip_period: u32,
    bits_per_second: u32,
    max_num_ref_frames: u32,
    picture_width_in_mbs: u16,
    picture_height_in_mbs: u16,
    seq_fields: u32,
    bit_depth_luma_minus8: u8,
    bit_depth_chroma_minus8: u8,
    num_ref_frames_in_pic_order_cnt_cycle: u8,
    offset_for_non_ref_pic: i32,
    offset_for_top_to_bottom_field: i32,
    offset_for_ref_frame: [i32; 256],
    frame_cropping_flag: u8,
    frame_crop_left_offset: u32,
    frame_crop_right_offset: u32,
    frame_crop_top_offset: u32,
    frame_crop_bottom_offset: u32,
    vui_parameters_present_flag: u8,
    vui_fields: u32,
    aspect_ratio_idc: u8,
    sar_width: u32,
    sar_height: u32,
    num_units_in_tick: u32,
    time_scale: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
struct VAEncPictureParameterBufferH264 {
    curr_pic: VAPictureH264,
    reference_frames: [VAPictureH264; 16],
    coded_buf: VABufferID,
    pic_parameter_set_id: u8,
    seq_parameter_set_id: u8,
    last_picture: u8,
    frame_num: u16,
    pic_init_qp: u8,
    num_ref_idx_l0_active_minus1: u8,
    num_ref_idx_l1_active_minus1: u8,
    chroma_qp_index_offset: i8,
    second_chroma_qp_index_offset: i8,
    pic_fields: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
struct VAEncSliceParameterBufferH264 {
    macroblock_address: u32,
    num_macroblocks: u32,
    macroblock_info: VABufferID,
    slice_type: u8,
    pic_parameter_set_id: u8,
    idr_pic_id: u16,
    pic_order_cnt_lsb: u16,
    delta_pic_order_cnt_bottom: i32,
    delta_pic_order_cnt: [i32; 2],
    direct_spatial_mv_pred_flag: u8,
    num_ref_idx_active_override_flag: u8,
    num_ref_idx_l0_active_minus1: u8,
    num_ref_idx_l1_active_minus1: u8,
    ref_pic_list_0: [VAPictureH264; 32],
    ref_pic_list_1: [VAPictureH264; 32],
    luma_log2_weight_denom: u8,
    chroma_log2_weight_denom: u8,
    luma_weight_l0_flag: u8,
    luma_weight_l0: [i16; 32],
    luma_offset_l0: [i16; 32],
    chroma_weight_l0_flag: u8,
    chroma_weight_l0: [[i16; 2]; 32],
    chroma_offset_l0: [[i16; 2]; 32],
    luma_weight_l1_flag: u8,
    luma_weight_l1: [i16; 32],
    luma_offset_l1: [i16; 32],
    chroma_weight_l1_flag: u8,
    chroma_weight_l1: [[i16; 2]; 32],
    chroma_offset_l1: [[i16; 2]; 32],
    cabac_init_idc: u8,
    slice_qp_delta: i8,
    disable_deblocking_filter_idc: u8,
    slice_alpha_c0_offset_div2: i8,
    slice_beta_offset_div2: i8,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAEncPackedHeaderParameterBuffer {
    type_: u32,
    bit_length: u32,
    has_emulation_bytes: u8,
    _pad: [u8; 3],
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAEncMiscParameterRateControl {
    bits_per_second: u32,
    target_percentage: u32,
    window_size: u32,
    initial_qp: u32,
    min_qp: u32,
    basic_unit_size: u32,
    rc_flags: u32,
    icq_quality_factor: u32,
    max_qp: u32,
    quality_factor: u32,
    target_frame_size: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAEncMiscParameterFrameRate {
    framerate: u32,
    framerate_flags: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAEncMiscParameterHRD {
    initial_buffer_fullness: u32,
    buffer_size: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAEncMiscParameterBufferMaxFrameSize {
    max_frame_size: u32,
    va_reserved: [u32; 4],
}

/// Computed VA-API BRC misc-parameter buffers for a given target bitrate and frame rate.
#[derive(Clone, Copy)]
struct VaApiRateControlParams {
    rate_control: VAEncMiscParameterRateControl,
    frame_rate: VAEncMiscParameterFrameRate,
    hrd: VAEncMiscParameterHRD,
    max_frame_size: VAEncMiscParameterBufferMaxFrameSize,
}

/// Builds low-latency VA-API CBR/VBR rate-control, frame-rate, HRD, and max-frame-size misc
/// parameter payloads for `bitrate_bps` at `fps`.
///
/// - `min_qp = 20` prevents idle HRD underflow from slamming QP=16 on sudden dense-text scroll bursts.
/// - `disable_bit_stuffing = 1` prevents CBR filler padding from bloating static keepalive frames.
/// - `window_size = 250 ms` and `HRD = bitrate / 4` keep burst convergence tight across dynamic
///   ABR changes.
/// - When `reset_brc` is `true` (mid-stream dynamic bitrate change), sets `rc_flags.bits.reset`
///   so Intel `iHD` / Mesa drivers apply the updated rate-control & HRD targets cleanly on the
///   very next frame without tearing down `VAContext`.
fn build_rate_control_params(
    rate_control_mode: u32,
    bitrate_bps: u32,
    fps: u32,
    reset_brc: bool,
) -> VaApiRateControlParams {
    let clamped_bps = clamp_encoder_bitrate_bps(bitrate_bps);
    let fps = fps.clamp(1, 60);
    let mut rc_flags = VA_RC_FLAG_DISABLE_BIT_STUFFING;
    if reset_brc {
        rc_flags |= VA_RC_FLAG_RESET;
    }

    let rate_control = VAEncMiscParameterRateControl {
        bits_per_second: clamped_bps,
        target_percentage: if rate_control_mode == VA_RC_CBR {
            100
        } else {
            85
        },
        window_size: 250,
        initial_qp: 26,
        min_qp: 20,
        rc_flags,
        max_qp: 40,
        ..Default::default()
    };
    let frame_rate = VAEncMiscParameterFrameRate {
        framerate: fps,
        ..Default::default()
    };
    let hrd_buffer_size = (clamped_bps / 4).max(125_000);
    let hrd = VAEncMiscParameterHRD {
        buffer_size: hrd_buffer_size,
        initial_buffer_fullness: hrd_buffer_size / 2,
        ..Default::default()
    };
    let max_frame_bits = (clamped_bps / 5).max(400_000);
    let max_frame_size = VAEncMiscParameterBufferMaxFrameSize {
        max_frame_size: max_frame_bits,
        ..Default::default()
    };

    VaApiRateControlParams {
        rate_control,
        frame_rate,
        hrd,
        max_frame_size,
    }
}

#[repr(C)]
struct VACodedBufferSegment {
    size: u32,
    bit_offset: u32,
    status: u32,
    reserved: u32,
    buf: *mut c_void,
    next: *mut VACodedBufferSegment,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAImageFormat {
    fourcc: u32,
    byte_order: u32,
    bits_per_pixel: u32,
    depth: u32,
    red_mask: u32,
    green_mask: u32,
    blue_mask: u32,
    alpha_mask: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAImage {
    image_id: VAImageID,
    format: VAImageFormat,
    buf: VABufferID,
    width: u16,
    height: u16,
    data_size: u32,
    num_planes: u32,
    pitches: [u32; 3],
    offsets: [u32; 3],
    num_palette_entries: i32,
    entry_bytes: i32,
    component_order: [i8; 4],
    va_reserved: [u32; 4],
}

// ============================================================================
// Runtime dlopen function table for libva.so.2 + libva-drm.so.2
// ============================================================================

struct LibVaApi {
    _libva: *mut c_void,
    _libva_drm: *mut c_void,
    va_get_display_drm: unsafe extern "C" fn(fd: c_int) -> VADisplay,
    va_initialize:
        unsafe extern "C" fn(dpy: VADisplay, major: *mut c_int, minor: *mut c_int) -> VAStatus,
    va_terminate: unsafe extern "C" fn(dpy: VADisplay) -> VAStatus,
    va_query_vendor_string: unsafe extern "C" fn(dpy: VADisplay) -> *const c_char,
    va_error_str: unsafe extern "C" fn(status: VAStatus) -> *const c_char,
    va_max_num_entrypoints: unsafe extern "C" fn(dpy: VADisplay) -> c_int,
    va_query_config_entrypoints: unsafe extern "C" fn(
        dpy: VADisplay,
        profile: i32,
        entrypoints: *mut i32,
        num_entrypoints: *mut c_int,
    ) -> VAStatus,
    va_get_config_attributes: unsafe extern "C" fn(
        dpy: VADisplay,
        profile: i32,
        entrypoint: i32,
        attrib_list: *mut VAConfigAttrib,
        num_attribs: c_int,
    ) -> VAStatus,
    va_create_config: unsafe extern "C" fn(
        dpy: VADisplay,
        profile: i32,
        entrypoint: i32,
        attrib_list: *mut VAConfigAttrib,
        num_attribs: c_int,
        config_id: *mut VAConfigID,
    ) -> VAStatus,
    va_destroy_config: unsafe extern "C" fn(dpy: VADisplay, config_id: VAConfigID) -> VAStatus,
    va_create_surfaces: unsafe extern "C" fn(
        dpy: VADisplay,
        format: c_uint,
        width: c_uint,
        height: c_uint,
        surfaces: *mut VASurfaceID,
        num_surfaces: c_uint,
        attrib_list: *mut VASurfaceAttrib,
        num_attribs: c_uint,
    ) -> VAStatus,
    va_destroy_surfaces: unsafe extern "C" fn(
        dpy: VADisplay,
        surfaces: *mut VASurfaceID,
        num_surfaces: c_int,
    ) -> VAStatus,
    va_create_context: unsafe extern "C" fn(
        dpy: VADisplay,
        config_id: VAConfigID,
        picture_width: c_int,
        picture_height: c_int,
        flag: c_int,
        render_targets: *mut VASurfaceID,
        num_render_targets: c_int,
        context: *mut VAContextID,
    ) -> VAStatus,
    va_destroy_context: unsafe extern "C" fn(dpy: VADisplay, context: VAContextID) -> VAStatus,
    va_create_buffer: unsafe extern "C" fn(
        dpy: VADisplay,
        context: VAContextID,
        buf_type: i32,
        size: c_uint,
        num_elements: c_uint,
        data: *mut c_void,
        buf_id: *mut VABufferID,
    ) -> VAStatus,
    va_destroy_buffer: unsafe extern "C" fn(dpy: VADisplay, buf_id: VABufferID) -> VAStatus,
    va_map_buffer: unsafe extern "C" fn(
        dpy: VADisplay,
        buf_id: VABufferID,
        pbuf: *mut *mut c_void,
    ) -> VAStatus,
    va_unmap_buffer: unsafe extern "C" fn(dpy: VADisplay, buf_id: VABufferID) -> VAStatus,
    va_begin_picture: unsafe extern "C" fn(
        dpy: VADisplay,
        context: VAContextID,
        render_target: VASurfaceID,
    ) -> VAStatus,
    va_render_picture: unsafe extern "C" fn(
        dpy: VADisplay,
        context: VAContextID,
        buffers: *mut VABufferID,
        num_buffers: c_int,
    ) -> VAStatus,
    va_end_picture: unsafe extern "C" fn(dpy: VADisplay, context: VAContextID) -> VAStatus,
    va_sync_surface: unsafe extern "C" fn(dpy: VADisplay, render_target: VASurfaceID) -> VAStatus,
    va_derive_image:
        unsafe extern "C" fn(dpy: VADisplay, surface: VASurfaceID, image: *mut VAImage) -> VAStatus,
    va_destroy_image: unsafe extern "C" fn(dpy: VADisplay, image: VAImageID) -> VAStatus,
}

// SAFETY: `LibVaApi` holds `dlopen` handles (`_libva`, `_libva_drm`) and immutable function
// pointers loaded from those shared objects. `dlopen` handles and resolved symbols are
// process-global and safe to move across threads when ownership is exclusive.
unsafe impl Send for LibVaApi {}

impl Drop for LibVaApi {
    fn drop(&mut self) {
        if !self._libva_drm.is_null() {
            // SAFETY: `self._libva_drm` is a valid non-null `dlopen` handle owned exclusively by
            // `self`; `VaApiEncoder::drop` runs before field drops, so no `VADisplay` remains live.
            unsafe { libc::dlclose(self._libva_drm) };
        }
        if !self._libva.is_null() {
            // SAFETY: `self._libva` is a valid non-null `dlopen` handle owned exclusively by `self`
            // and is closed after `libva-drm` which depends on it.
            unsafe { libc::dlclose(self._libva) };
        }
    }
}

/// Resolves a dynamic function symbol from an open `dlopen` handle and reinterprets it as `T`.
///
/// # Safety
///
/// - `handle` must be a valid, non-null shared-object handle returned by `libc::dlopen` that
///   remains open for at least as long as the returned function pointer `T` is invoked.
/// - `name` must be a NUL-terminated C symbol name slice.
/// - `T` must be a pointer-sized `extern "C" fn` type (`size_of::<T>() == size_of::<*mut c_void>()`)
///   whose ABI signature exactly matches the resolved symbol in `handle`.
unsafe fn load_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Result<T, CoreError> {
    debug_assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<*mut c_void>());
    // SAFETY: Caller guarantees `handle` is a valid `dlopen` handle and `name` is NUL-terminated.
    let ptr = unsafe { libc::dlsym(handle, name.as_ptr().cast::<c_char>()) };
    if ptr.is_null() {
        let sym = CStr::from_bytes_with_nul(name)
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unknown".to_string());
        return Err(CoreError::Encode(format!(
            "missing required VA-API symbol '{sym}'"
        )));
    }
    // SAFETY: `ptr` was verified non-null and caller guarantees `T` is a pointer-sized `extern "C" fn`
    // matching the resolved symbol's ABI (`size_of::<T>() == size_of::<*mut c_void>()`).
    let sym = unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) };
    Ok(sym)
}

impl LibVaApi {
    fn load() -> Result<Self, CoreError> {
        // SAFETY: Both sonames are static NUL-terminated `CStr` literals; `dlopen` returns a
        // valid shared-object handle or NULL.
        let libva = unsafe {
            let h = libc::dlopen(c"libva.so.2".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if h.is_null() {
                libc::dlopen(c"libva.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL)
            } else {
                h
            }
        };
        if libva.is_null() {
            return Err(CoreError::Encode(
                "failed to dlopen libva.so.2 (VA-API unavailable)".to_string(),
            ));
        }

        // SAFETY: Both sonames are static NUL-terminated `CStr` literals; `dlopen` returns a
        // valid shared-object handle or NULL.
        let libva_drm = unsafe {
            let h = libc::dlopen(
                c"libva-drm.so.2".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if h.is_null() {
                libc::dlopen(c"libva-drm.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL)
            } else {
                h
            }
        };
        if libva_drm.is_null() {
            // SAFETY: `libva` is a valid non-null `dlopen` handle with no active symbols or displays.
            unsafe { libc::dlclose(libva) };
            return Err(CoreError::Encode(
                "failed to dlopen libva-drm.so.2 (VA-API DRM unavailable)".to_string(),
            ));
        }

        // SAFETY: `libva` and `libva_drm` are valid non-null `dlopen` handles kept alive inside
        // `LibVaApi`, every symbol literal is NUL-terminated, and each target field type is a
        // pointer-sized `unsafe extern "C" fn` verified against `libva` / `libva-drm` C headers.
        let loaded = unsafe {
            (|| -> Result<Self, CoreError> {
                Ok(Self {
                    _libva: libva,
                    _libva_drm: libva_drm,
                    va_get_display_drm: load_sym(libva_drm, b"vaGetDisplayDRM\0")?,
                    va_initialize: load_sym(libva, b"vaInitialize\0")?,
                    va_terminate: load_sym(libva, b"vaTerminate\0")?,
                    va_query_vendor_string: load_sym(libva, b"vaQueryVendorString\0")?,
                    va_error_str: load_sym(libva, b"vaErrorStr\0")?,
                    va_max_num_entrypoints: load_sym(libva, b"vaMaxNumEntrypoints\0")?,
                    va_query_config_entrypoints: load_sym(libva, b"vaQueryConfigEntrypoints\0")?,
                    va_get_config_attributes: load_sym(libva, b"vaGetConfigAttributes\0")?,
                    va_create_config: load_sym(libva, b"vaCreateConfig\0")?,
                    va_destroy_config: load_sym(libva, b"vaDestroyConfig\0")?,
                    va_create_surfaces: load_sym(libva, b"vaCreateSurfaces\0")?,
                    va_destroy_surfaces: load_sym(libva, b"vaDestroySurfaces\0")?,
                    va_create_context: load_sym(libva, b"vaCreateContext\0")?,
                    va_destroy_context: load_sym(libva, b"vaDestroyContext\0")?,
                    va_create_buffer: load_sym(libva, b"vaCreateBuffer\0")?,
                    va_destroy_buffer: load_sym(libva, b"vaDestroyBuffer\0")?,
                    va_map_buffer: load_sym(libva, b"vaMapBuffer\0")?,
                    va_unmap_buffer: load_sym(libva, b"vaUnmapBuffer\0")?,
                    va_begin_picture: load_sym(libva, b"vaBeginPicture\0")?,
                    va_render_picture: load_sym(libva, b"vaRenderPicture\0")?,
                    va_end_picture: load_sym(libva, b"vaEndPicture\0")?,
                    va_sync_surface: load_sym(libva, b"vaSyncSurface\0")?,
                    va_derive_image: load_sym(libva, b"vaDeriveImage\0")?,
                    va_destroy_image: load_sym(libva, b"vaDestroyImage\0")?,
                })
            })()
        };

        if loaded.is_err() {
            // SAFETY: Symbol loading failed before constructing `LibVaApi`, so both non-null
            // handles are unreferenced and must be closed here to avoid leaking them.
            unsafe {
                libc::dlclose(libva_drm);
                libc::dlclose(libva);
            }
        }
        loaded
    }

    fn check(&self, status: VAStatus, op: &str) -> Result<(), CoreError> {
        if status == VA_STATUS_SUCCESS {
            return Ok(());
        }
        // SAFETY: `va_error_str` is a valid `libva` function returning either NULL or a static
        // NUL-terminated error description string valid while `self._libva` is open.
        let msg = unsafe {
            let p = (self.va_error_str)(status);
            if p.is_null() {
                format!("VAStatus({status})")
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        Err(CoreError::Encode(format!("VA-API {op} failed: {msg}")))
    }
}

// ============================================================================
// Exact H.264 Bitstream Writer for Intel iHD Packed SPS / PPS / Slice Headers
// ============================================================================

struct H264BitWriter {
    bytes: Vec<u8>,
    bit_count: usize,
}

impl H264BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(64),
            bit_count: 0,
        }
    }

    fn write_bit(&mut self, bit: u8) {
        let byte_idx = self.bit_count / 8;
        let bit_in_byte = 7 - (self.bit_count % 8);
        if byte_idx == self.bytes.len() {
            self.bytes.push(0);
        }
        if (bit & 1) != 0 {
            self.bytes[byte_idx] |= 1 << bit_in_byte;
        }
        self.bit_count += 1;
    }

    fn write_bits(&mut self, value: u32, count: usize) {
        for shift in (0..count).rev() {
            self.write_bit(((value >> shift) & 1) as u8);
        }
    }

    fn write_ue(&mut self, value: u32) {
        let code_num = u64::from(value) + 1;
        let bits = (64 - code_num.leading_zeros()) as usize;
        let leading_zeros = bits - 1;
        for _ in 0..leading_zeros {
            self.write_bit(0);
        }
        for shift in (0..bits).rev() {
            self.write_bit(((code_num >> shift) & 1) as u8);
        }
    }

    fn write_se(&mut self, value: i32) {
        let mapped: u32 = if value <= 0 {
            ((-i64::from(value)) * 2) as u32
        } else {
            (i64::from(value) * 2 - 1) as u32
        };
        self.write_ue(mapped);
    }

    fn write_rbsp_trailing_bits(&mut self) {
        self.write_bit(1);
        while !self.bit_count.is_multiple_of(8) {
            self.write_bit(0);
        }
    }

    /// Wraps raw RBSP payload with Annex-B `00 00 00 01` + `nal_header` and inserts ISO/IEC 14496-10
    /// `0x03` emulation prevention bytes into `out`. Returns `total_bit_length`.
    ///
    /// When `preserve_exact_trailing_bits` is `true` (used for `VAEncPackedHeaderSlice`),
    /// `total_bit_length` counts the exact bits up to the end of `slice_header()` (accounting for any
    /// inserted emulation prevention bytes).
    fn finish_annex_b_nalu_into(
        &self,
        nal_header: u8,
        preserve_exact_trailing_bits: bool,
        out: &mut Vec<u8>,
    ) -> u32 {
        out.clear();
        out.reserve(5 + self.bytes.len() + 8);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, nal_header]);

        let mut zero_run = 0usize;
        let mut inserted_epb = 0usize;
        for &b in &self.bytes {
            if zero_run == 2 && b <= 0x03 {
                out.push(0x03);
                inserted_epb += 1;
                zero_run = 0;
            }
            out.push(b);
            if b == 0x00 {
                zero_run += 1;
            } else {
                zero_run = 0;
            }
        }

        if preserve_exact_trailing_bits {
            ((5 + inserted_epb) * 8 + self.bit_count) as u32
        } else {
            (out.len() * 8) as u32
        }
    }

    fn finish_annex_b_nalu(
        self,
        nal_header: u8,
        preserve_exact_trailing_bits: bool,
    ) -> (Vec<u8>, u32) {
        let mut out = Vec::with_capacity(5 + self.bytes.len() + 8);
        let bit_len =
            self.finish_annex_b_nalu_into(nal_header, preserve_exact_trailing_bits, &mut out);
        (out, bit_len)
    }

    fn clear(&mut self) {
        self.bytes.clear();
        self.bit_count = 0;
    }
}

#[derive(Debug, Clone, Copy)]
struct H264ProfileConfig {
    va_profile: i32,
    profile_idc: u8,
    constraint_flags: u8,
    use_cabac: bool,
    transform_8x8: bool,
}

impl H264ProfileConfig {
    fn candidates() -> [Self; 3] {
        [
            Self {
                va_profile: VA_PROFILE_H264_CONSTRAINED_BASELINE,
                profile_idc: 66,
                constraint_flags: 0xE0,
                use_cabac: false,
                transform_8x8: false,
            },
            Self {
                va_profile: VA_PROFILE_H264_MAIN,
                profile_idc: 77,
                constraint_flags: 0x00,
                use_cabac: true,
                transform_8x8: false,
            },
            Self {
                va_profile: VA_PROFILE_H264_HIGH,
                profile_idc: 100,
                constraint_flags: 0x00,
                use_cabac: true,
                transform_8x8: true,
            },
        ]
    }
}

fn build_packed_sps(
    profile: H264ProfileConfig,
    mb_width: u16,
    mb_height: u16,
    crop_right: u32,
    crop_bottom: u32,
    fps: u32,
) -> (Vec<u8>, u32) {
    let mut w = H264BitWriter::new();
    w.write_bits(u32::from(profile.profile_idc), 8);
    w.write_bits(u32::from(profile.constraint_flags), 8);
    w.write_bits(42, 8); // Level 4.2 (1080p60)
    w.write_ue(0); // seq_parameter_set_id

    if profile.profile_idc == 100 {
        w.write_ue(1); // chroma_format_idc = 4:2:0
        w.write_ue(0); // bit_depth_luma_minus8
        w.write_ue(0); // bit_depth_chroma_minus8
        w.write_bit(0); // qpprime_y_zero_transform_bypass_flag
        w.write_bit(0); // seq_scaling_matrix_present_flag
    }

    w.write_ue(4); // log2_max_frame_num_minus4 => MaxFrameNum = 256 (8-bit frame_num)
    w.write_ue(0); // pic_order_cnt_type = 0
    w.write_ue(6); // log2_max_pic_order_cnt_lsb_minus4 => MaxPicOrderCntLsb = 1024 (10-bit poc_lsb)
    w.write_ue(1); // max_num_ref_frames = 1 (zero B-frames)
    w.write_bit(0); // gaps_in_frame_num_value_allowed_flag
    w.write_ue(u32::from(mb_width.saturating_sub(1)));
    w.write_ue(u32::from(mb_height.saturating_sub(1)));
    w.write_bit(1); // frame_mbs_only_flag
    w.write_bit(1); // direct_8x8_inference_flag

    if crop_right > 0 || crop_bottom > 0 {
        w.write_bit(1); // frame_cropping_flag
        w.write_ue(0); // left
        w.write_ue(crop_right);
        w.write_ue(0); // top
        w.write_ue(crop_bottom);
    } else {
        w.write_bit(0);
    }

    // VUI parameters: BT.709 + timing info + max_num_reorder_frames = 0 for zero-delay tvOS decode
    w.write_bit(1); // vui_parameters_present_flag
    w.write_bit(0); // aspect_ratio_info_present_flag
    w.write_bit(0); // overscan_info_present_flag
    w.write_bit(1); // video_signal_type_present_flag
    w.write_bits(5, 3); // video_format = unspecified
    w.write_bit(0); // video_full_range_flag = limited (BT.709 video range)
    w.write_bit(1); // colour_description_present_flag
    w.write_bits(1, 8); // colour_primaries = BT.709
    w.write_bits(1, 8); // transfer_characteristics = BT.709
    w.write_bits(1, 8); // matrix_coefficients = BT.709
    w.write_bit(0); // chroma_loc_info_present_flag
    w.write_bit(1); // timing_info_present_flag
    w.write_bits(1, 32); // num_units_in_tick
    w.write_bits(fps.max(1) * 2, 32); // time_scale
    w.write_bit(0); // fixed_frame_rate_flag = 0 (Wayland damage-driven VFR)
    w.write_bit(0); // nal_hrd_parameters_present_flag
    w.write_bit(0); // vcl_hrd_parameters_present_flag
    w.write_bit(0); // pic_struct_present_flag
    w.write_bit(1); // bitstream_restriction_flag
    w.write_bit(1); // motion_vectors_over_pic_boundaries_flag
    w.write_ue(0); // max_bytes_per_pic_denom
    w.write_ue(0); // max_bits_per_mb_denom
    w.write_ue(15); // log2_max_mv_length_horizontal
    w.write_ue(15); // log2_max_mv_length_vertical
    w.write_ue(0); // max_num_reorder_frames = 0 (zero-delay decode on tvOS 27.2!)
    w.write_ue(1); // max_dec_frame_buffering = 1
    w.write_rbsp_trailing_bits();

    w.finish_annex_b_nalu(0x67, false)
}

fn build_packed_pps(profile: H264ProfileConfig) -> (Vec<u8>, u32) {
    let mut w = H264BitWriter::new();
    w.write_ue(0); // pic_parameter_set_id
    w.write_ue(0); // seq_parameter_set_id
    w.write_bit(u8::from(profile.use_cabac)); // entropy_coding_mode_flag
    w.write_bit(0); // bottom_field_pic_order_in_frame_present_flag
    w.write_ue(0); // num_slice_groups_minus1
    w.write_ue(0); // num_ref_idx_l0_default_active_minus1
    w.write_ue(0); // num_ref_idx_l1_default_active_minus1
    w.write_bit(0); // weighted_pred_flag
    w.write_bits(0, 2); // weighted_bipred_idc
    w.write_se(0); // pic_init_qp_minus26 (QP = 26)
    w.write_se(0); // pic_init_qs_minus26
    w.write_se(0); // chroma_qp_index_offset
    w.write_bit(1); // deblocking_filter_control_present_flag
    w.write_bit(0); // constrained_intra_pred_flag
    w.write_bit(0); // redundant_pic_cnt_present_flag

    if profile.profile_idc == 100 {
        w.write_bit(u8::from(profile.transform_8x8));
        w.write_bit(0); // pic_scaling_matrix_present_flag
        w.write_se(0); // second_chroma_qp_index_offset
    }
    w.write_rbsp_trailing_bits();

    w.finish_annex_b_nalu(0x68, false)
}

#[allow(clippy::too_many_arguments)]
fn write_packed_slice_header_into(
    w: &mut H264BitWriter,
    out: &mut Vec<u8>,
    profile: H264ProfileConfig,
    is_idr: bool,
    frame_num: u16,
    idr_pic_id: u16,
    pic_order_cnt_lsb: u16,
    slice_qp_delta: i8,
) -> u32 {
    w.clear();
    w.write_ue(0); // first_mb_in_slice
    w.write_ue(if is_idr { 2 } else { 0 }); // slice_type: 2=I, 0=P
    w.write_ue(0); // pic_parameter_set_id
    w.write_bits(u32::from(frame_num & 0xFF), 8); // log2_max_frame_num_minus4 = 4 => 8 bits
    if is_idr {
        w.write_ue(u32::from(idr_pic_id));
    }
    w.write_bits(u32::from(pic_order_cnt_lsb & 0x3FF), 10); // log2_max_pic_order_cnt_lsb_minus4 = 6 => 10 bits

    if !is_idr {
        w.write_bit(0); // num_ref_idx_active_override_flag
        w.write_bit(0); // ref_pic_list_modification_flag_l0
    }

    // dec_ref_pic_marking()
    if is_idr {
        w.write_bit(0); // no_output_of_prior_pics_flag
        w.write_bit(0); // long_term_reference_flag
    } else {
        w.write_bit(0); // adaptive_ref_pic_marking_mode_flag
    }

    if profile.use_cabac && !is_idr {
        w.write_ue(0); // cabac_init_idc
    }
    w.write_se(i32::from(slice_qp_delta));
    w.write_ue(0); // disable_deblocking_filter_idc
    w.write_se(0); // slice_alpha_c0_offset_div2
    w.write_se(0); // slice_beta_offset_div2

    let nal_header = if is_idr { 0x65 } else { 0x41 };
    w.finish_annex_b_nalu_into(nal_header, true, out)
}

fn build_packed_slice_header(
    profile: H264ProfileConfig,
    is_idr: bool,
    frame_num: u16,
    idr_pic_id: u16,
    pic_order_cnt_lsb: u16,
    slice_qp_delta: i8,
) -> (Vec<u8>, u32) {
    let mut w = H264BitWriter::new();
    let mut out = Vec::with_capacity(32);
    let bit_len = write_packed_slice_header_into(
        &mut w,
        &mut out,
        profile,
        is_idr,
        frame_num,
        idr_pic_id,
        pic_order_cnt_lsb,
        slice_qp_delta,
    );
    (out, bit_len)
}

// ============================================================================
// VaApiEncoder (Intel iHD VAEntrypointEncSliceLP + VPP DMA-BUF Letterbox)
// ============================================================================

/// Hardware VA-API H.264 encoder loaded dynamically via `dlopen` (`libva.so.2` + `libva-drm.so.2`).
///
/// - Probes `VAEntrypointEncSliceLP` first (required on Intel Gen Graphics / `iHD`), falling back
///   to `VAEntrypointEncSlice` on non-Intel GPUs.
/// - Runs `VAEntrypointVideoProc` (VPP) on `/dev/dri/renderD128` to import arbitrary-dimension
///   multi-plane `DMA-BUF`s (including odd-pixel Wayland windows and Intel Tile4/Y-tiled CCS) and
///   letterbox/color-convert them into a persistent even-MB-aligned `NV12` `VASurface` (`1920x1088`
///   for `1920x1080` with `frame_crop_bottom_offset = 4`).
/// - Dynamically negotiates `VA_RC_CBR` -> `VA_RC_VBR` -> `VA_RC_CQP` and supplies Intel `iHD`
///   packed SPS/PPS/Slice headers when requested by `VAConfigAttribEncPackedHeaders`.
pub struct VaApiEncoder {
    api: LibVaApi,
    _drm_fd: OwnedFd,
    display: VADisplay,
    // VPP pipeline (DMA-BUF -> persistent NV12 canvas)
    vpp_config: VAConfigID,
    vpp_context: VAContextID,
    // H.264 encode pipeline
    enc_config: VAConfigID,
    enc_context: VAContextID,
    profile: H264ProfileConfig,
    rate_control: u32,
    packed_headers_caps: u32,
    supports_max_frame_size: bool,
    driver_label: String,
    // Surfaces & coded output buffer
    vpp_nv12_surface: VASurfaceID,
    recon_surfaces: [VASurfaceID; 2],
    coded_buf: VABufferID,
    // Dimensions & stream state
    display_width: u32,
    display_height: u32,
    coded_width: u32,
    coded_height: u32,
    mb_width: u16,
    mb_height: u16,
    crop_right: u32,
    crop_bottom: u32,
    fps: u32,
    bitrate_bps: u32,
    bitrate_update_pending: bool,
    gop_size: u32,
    frame_counter: u64,
    frames_since_idr: u32,
    frame_num: u16,
    poc_lsb: u16,
    idr_pic_id: u16,
    recon_idx: usize,
    has_last_surface: bool,
    last_ref_pic: VAPictureH264,
    avcc_record: Vec<u8>,
    last_sps: Vec<u8>,
    last_pps: Vec<u8>,
    packed_sps: (Vec<u8>, u32),
    packed_pps: (Vec<u8>, u32),
    bitstream_scratch: Vec<u8>,
    slice_bit_writer: H264BitWriter,
    slice_header_scratch: Vec<u8>,
}

// SAFETY: `VaApiEncoder` exclusively owns its DRM render-node fd, `LibVaApi` handle, `VADisplay`,
// and all child VA-API configs/contexts/surfaces/buffers. All operations require `&mut self` (it
// is `!Sync`) and libva DRM displays are not thread-affine, so moving ownership across threads is sound.
unsafe impl Send for VaApiEncoder {}

impl Drop for VaApiEncoder {
    fn drop(&mut self) {
        // SAFETY: `self.display` and all non-invalid VA-API object IDs belong exclusively to
        // `self`, `_drm_fd` and `api` remain alive until after `Drop::drop` returns, and objects
        // are destroyed in dependency order (buffers -> surfaces -> contexts -> configs -> display).
        unsafe {
            if self.coded_buf != VA_INVALID_ID {
                let _ = (self.api.va_destroy_buffer)(self.display, self.coded_buf);
            }
            let mut surfs = [
                self.vpp_nv12_surface,
                self.recon_surfaces[0],
                self.recon_surfaces[1],
            ];
            let _ = (self.api.va_destroy_surfaces)(self.display, surfs.as_mut_ptr(), 3);
            if self.enc_context != VA_INVALID_ID {
                let _ = (self.api.va_destroy_context)(self.display, self.enc_context);
            }
            if self.enc_config != VA_INVALID_ID {
                let _ = (self.api.va_destroy_config)(self.display, self.enc_config);
            }
            if self.vpp_context != VA_INVALID_ID {
                let _ = (self.api.va_destroy_context)(self.display, self.vpp_context);
            }
            if self.vpp_config != VA_INVALID_ID {
                let _ = (self.api.va_destroy_config)(self.display, self.vpp_config);
            }
            if !self.display.is_null() {
                let _ = (self.api.va_terminate)(self.display);
            }
        }
    }
}

impl VaApiEncoder {
    /// Opens `/dev/dri/renderD128` (fallback `renderD129`), initializes VA-API + VPP + H.264
    /// `EncSliceLP`/`EncSlice`, and allocates the persistent NV12 + DPB surfaces.
    pub fn open(cfg: EncoderConfig) -> Result<Self, CoreError> {
        let api = LibVaApi::load()?;

        let mut last_err = "no /dev/dri/renderD* node found".to_string();
        let mut opened: Option<(OwnedFd, VADisplay)> = None;
        for node in ["/dev/dri/renderD128", "/dev/dri/renderD129"] {
            let file = match OpenOptions::new().read(true).write(true).open(node) {
                Ok(f) => f,
                Err(e) => {
                    last_err = format!("{node}: {e}");
                    continue;
                }
            };
            let fd: OwnedFd = file.into();
            // SAFETY: `fd` is an open DRM render-node descriptor kept alive at least as long as `dpy`.
            let dpy = unsafe { (api.va_get_display_drm)(fd.as_raw_fd()) };
            if dpy.is_null() {
                last_err = format!("{node}: vaGetDisplayDRM returned NULL");
                continue;
            }
            let mut major = 0;
            let mut minor = 0;
            // SAFETY: `dpy` is a non-null `VADisplay` from `vaGetDisplayDRM` and `&mut major` /
            // `&mut minor` are valid writable out-pointers.
            let st = unsafe { (api.va_initialize)(dpy, &mut major, &mut minor) };
            if st == VA_STATUS_SUCCESS {
                opened = Some((fd, dpy));
                break;
            }
            // SAFETY: `dpy` is non-null and failed initialization; terminating releases its handle.
            unsafe {
                let _ = (api.va_terminate)(dpy);
            }
            last_err = format!("{node}: vaInitialize returned {st}");
        }

        let (drm_fd, display) = opened.ok_or_else(|| {
            CoreError::Encode(format!("VA-API DRM initialization failed: {last_err}"))
        })?;

        Self::init_with_display(api, drm_fd, display, cfg)
    }

    fn init_with_display(
        api: LibVaApi,
        drm_fd: OwnedFd,
        display: VADisplay,
        cfg: EncoderConfig,
    ) -> Result<Self, CoreError> {
        let (display_width, display_height) = cfg.even_dimensions();
        let mb_width = display_width.div_ceil(16) as u16;
        let mb_height = display_height.div_ceil(16) as u16;
        let coded_width = u32::from(mb_width) * 16;
        let coded_height = u32::from(mb_height) * 16;
        // 4:2:0 crop units are 2 pixels per unit
        let crop_right = (coded_width - display_width) / 2;
        let crop_bottom = (coded_height - display_height) / 2;

        // 1. Probe H.264 profile + entrypoint (VAEntrypointEncSliceLP FIRST for Intel iHD!)
        // SAFETY: `display` is an initialized `VADisplay` backed by live `drm_fd`.
        let max_ep_raw = unsafe { (api.va_max_num_entrypoints)(display) };
        let max_ep = max_ep_raw.max(16) as usize;
        let mut selected: Option<(H264ProfileConfig, i32)> = None;
        for entrypoint in [VA_ENTRYPOINT_ENC_SLICE_LP, VA_ENTRYPOINT_ENC_SLICE] {
            for profile in H264ProfileConfig::candidates() {
                let mut eps = vec![0i32; max_ep];
                let mut count: c_int = 0;
                // SAFETY: `display` is initialized, `eps` has capacity `max_ep >= vaMaxNumEntrypoints`,
                // and `&mut count` is a valid writable out-pointer.
                let st = unsafe {
                    (api.va_query_config_entrypoints)(
                        display,
                        profile.va_profile,
                        eps.as_mut_ptr(),
                        &mut count,
                    )
                };
                if st == VA_STATUS_SUCCESS && count > 0 {
                    let slice = &eps[..(count as usize).min(eps.len())];
                    if slice.contains(&entrypoint) {
                        selected = Some((profile, entrypoint));
                        break;
                    }
                }
            }
            if selected.is_some() {
                break;
            }
        }

        let (profile, enc_entrypoint) = selected.ok_or_else(|| {
            // SAFETY: No H.264 entrypoint was found; terminate `display` before returning `Err`.
            unsafe {
                let _ = (api.va_terminate)(display);
            }
            CoreError::Encode(
                "VA-API device exposes neither VAEntrypointEncSliceLP nor VAEntrypointEncSlice for H.264"
                    .to_string(),
            )
        })?;

        // 2. Query rate control, packed headers, and max-frame-size capabilities dynamically
        let mut query_attribs = [
            VAConfigAttrib {
                type_: VA_CONFIG_ATTRIB_RT_FORMAT,
                value: 0,
            },
            VAConfigAttrib {
                type_: VA_CONFIG_ATTRIB_RATE_CONTROL,
                value: 0,
            },
            VAConfigAttrib {
                type_: VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS,
                value: 0,
            },
            VAConfigAttrib {
                type_: VA_CONFIG_ATTRIB_MAX_FRAME_SIZE,
                value: 0,
            },
        ];
        // SAFETY: `display` is initialized and `query_attribs` is a valid mutable slice of
        // `query_attribs.len()` `VAConfigAttrib` entries.
        let attr_st = unsafe {
            (api.va_get_config_attributes)(
                display,
                profile.va_profile,
                enc_entrypoint,
                query_attribs.as_mut_ptr(),
                query_attribs.len() as c_int,
            )
        };
        api.check(attr_st, "vaGetConfigAttributes(H264)")?;

        let rc_caps = if query_attribs[1].value == VA_ATTRIB_NOT_SUPPORTED {
            0
        } else {
            query_attribs[1].value
        };
        let rate_control = if (rc_caps & VA_RC_CBR) != 0 {
            VA_RC_CBR
        } else if (rc_caps & VA_RC_VBR) != 0 {
            VA_RC_VBR
        } else {
            VA_RC_CQP
        };

        let raw_packed = if query_attribs[2].value == VA_ATTRIB_NOT_SUPPORTED {
            0
        } else {
            query_attribs[2].value
        };
        let packed_headers_caps = raw_packed
            & (VA_ENC_PACKED_HEADER_SEQUENCE
                | VA_ENC_PACKED_HEADER_PICTURE
                | VA_ENC_PACKED_HEADER_SLICE);
        let supports_max_frame_size =
            query_attribs[3].value != VA_ATTRIB_NOT_SUPPORTED && (query_attribs[3].value & 1) != 0;

        // 3. Create H.264 encode config (if CBR/VBR fails e.g. missing HuC firmware, fall back to CQP)
        let mut enc_config: VAConfigID = VA_INVALID_ID;
        let mut chosen_rc = rate_control;
        let mut create_enc_cfg = |rc_mode: u32| -> VAStatus {
            let mut attribs = vec![
                VAConfigAttrib {
                    type_: VA_CONFIG_ATTRIB_RT_FORMAT,
                    value: VA_RT_FORMAT_YUV420,
                },
                VAConfigAttrib {
                    type_: VA_CONFIG_ATTRIB_RATE_CONTROL,
                    value: rc_mode,
                },
            ];
            if packed_headers_caps != 0 {
                attribs.push(VAConfigAttrib {
                    type_: VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS,
                    value: packed_headers_caps,
                });
            }
            // SAFETY: `display` is initialized, `attribs` points to `attribs.len()` valid
            // `VAConfigAttrib` entries, and `&mut enc_config` is a valid out-pointer.
            unsafe {
                (api.va_create_config)(
                    display,
                    profile.va_profile,
                    enc_entrypoint,
                    attribs.as_mut_ptr(),
                    attribs.len() as c_int,
                    &mut enc_config,
                )
            }
        };

        let mut cfg_st = create_enc_cfg(chosen_rc);
        if cfg_st != VA_STATUS_SUCCESS && chosen_rc != VA_RC_CQP {
            chosen_rc = VA_RC_CQP;
            cfg_st = create_enc_cfg(chosen_rc);
        }
        api.check(cfg_st, "vaCreateConfig(H264)")?;

        // 4. Create VPP config (VAProfileNone : VAEntrypointVideoProc)
        let mut vpp_config: VAConfigID = VA_INVALID_ID;
        // SAFETY: `display` is initialized, `num_attribs == 0` allows a NULL `attrib_list`, and
        // `&mut vpp_config` is a valid out-pointer.
        let vpp_cfg_st = unsafe {
            (api.va_create_config)(
                display,
                VA_PROFILE_NONE,
                VA_ENTRYPOINT_VIDEO_PROC,
                null_mut(),
                0,
                &mut vpp_config,
            )
        };
        api.check(vpp_cfg_st, "vaCreateConfig(VPP)")?;

        // 5. Allocate persistent NV12 VPP output surface + 2 DPB reconstructed surfaces (1920x1088)
        let mut nv12_attrib = VASurfaceAttrib {
            type_: VA_SURFACE_ATTRIB_PIXEL_FORMAT,
            flags: VA_SURFACE_ATTRIB_SETTABLE,
            value: VAGenericValue {
                type_: VA_GENERIC_VALUE_TYPE_INTEGER,
                _pad: 0,
                value: VAGenericValueUnion {
                    i: VA_FOURCC_NV12 as i32,
                },
            },
        };
        let mut surfaces = [VA_INVALID_SURFACE; 3];
        // SAFETY: `display` is initialized, `surfaces` has space for 3 `VASurfaceID` outputs, and
        // `&mut nv12_attrib` points to 1 initialized `VASurfaceAttrib`.
        let surf_st = unsafe {
            (api.va_create_surfaces)(
                display,
                VA_RT_FORMAT_YUV420,
                coded_width,
                coded_height,
                surfaces.as_mut_ptr(),
                3,
                &mut nv12_attrib,
                1,
            )
        };
        api.check(surf_st, "vaCreateSurfaces(NV12)")?;

        let vpp_nv12_surface = surfaces[0];
        let recon_surfaces = [surfaces[1], surfaces[2]];

        // 6. Create VPP context & H.264 encode context
        let mut vpp_context: VAContextID = VA_INVALID_ID;
        let mut vpp_rt = vpp_nv12_surface;
        // SAFETY: `display`, `vpp_config`, and `vpp_rt` are valid VA-API objects, and
        // `&mut vpp_context` is a valid out-pointer.
        let vpp_ctx_st = unsafe {
            (api.va_create_context)(
                display,
                vpp_config,
                coded_width as c_int,
                coded_height as c_int,
                0,
                &mut vpp_rt,
                1,
                &mut vpp_context,
            )
        };
        api.check(vpp_ctx_st, "vaCreateContext(VPP)")?;

        let mut enc_context: VAContextID = VA_INVALID_ID;
        let mut enc_rts = [vpp_nv12_surface, recon_surfaces[0], recon_surfaces[1]];
        // SAFETY: `display`, `enc_config`, and all 3 `enc_rts` surfaces are valid VA-API objects,
        // and `&mut enc_context` is a valid out-pointer.
        let enc_ctx_st = unsafe {
            (api.va_create_context)(
                display,
                enc_config,
                coded_width as c_int,
                coded_height as c_int,
                VA_PROGRESSIVE,
                enc_rts.as_mut_ptr(),
                enc_rts.len() as c_int,
                &mut enc_context,
            )
        };
        api.check(enc_ctx_st, "vaCreateContext(H264)")?;

        // 7. Create coded output buffer (2 MiB headroom for 1080p IDR frames)
        let coded_size = (coded_width * coded_height).max(1024 * 1024);
        let mut coded_buf: VABufferID = VA_INVALID_ID;
        // SAFETY: `display` and `enc_context` are valid; `data == NULL` allocates an uninitialized
        // coded output buffer of `coded_size` bytes and writes its ID to `&mut coded_buf`.
        let coded_st = unsafe {
            (api.va_create_buffer)(
                display,
                enc_context,
                VA_BUFFER_TYPE_ENC_CODED,
                coded_size,
                1,
                null_mut(),
                &mut coded_buf,
            )
        };
        api.check(coded_st, "vaCreateBuffer(Coded)")?;

        let fps = cfg.fps.clamp(1, 60);
        let packed_sps =
            build_packed_sps(profile, mb_width, mb_height, crop_right, crop_bottom, fps);
        let packed_pps = build_packed_pps(profile);
        let last_sps = packed_sps.0[4..].to_vec();
        let last_pps = packed_pps.0[4..].to_vec();
        let avcc_record = build_avcc_record(&last_sps, &last_pps, true);

        // SAFETY: `display` is initialized; `vaQueryVendorString` returns either NULL or a
        // NUL-terminated C string owned by the VA-API driver for the lifetime of `display`.
        let vendor = unsafe {
            let p = (api.va_query_vendor_string)(display);
            if p.is_null() {
                String::new()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        let ep_name = if enc_entrypoint == VA_ENTRYPOINT_ENC_SLICE_LP {
            "EncSliceLP"
        } else {
            "EncSlice"
        };
        let driver_label = if vendor.contains("iHD") {
            format!("Intel iHD VA-API {ep_name}")
        } else if vendor.to_ascii_lowercase().contains("radeonsi")
            || vendor.to_ascii_lowercase().contains("amd")
        {
            format!("AMD RadeonSI VA-API {ep_name}")
        } else {
            format!("VA-API {ep_name}")
        };

        Ok(Self {
            api,
            _drm_fd: drm_fd,
            display,
            vpp_config,
            vpp_context,
            enc_config,
            enc_context,
            profile,
            rate_control: chosen_rc,
            packed_headers_caps,
            supports_max_frame_size,
            driver_label,
            vpp_nv12_surface,
            recon_surfaces,
            coded_buf,
            display_width,
            display_height,
            coded_width,
            coded_height,
            mb_width,
            mb_height,
            crop_right,
            crop_bottom,
            fps,
            bitrate_bps: clamp_encoder_bitrate_bps(cfg.bitrate_bps),
            bitrate_update_pending: false,
            gop_size: cfg.gop_size.max(1),
            frame_counter: 0,
            frames_since_idr: 0,
            frame_num: 0,
            poc_lsb: 0,
            idr_pic_id: 0,
            recon_idx: 0,
            has_last_surface: false,
            last_ref_pic: VAPictureH264::default(),
            avcc_record,
            last_sps,
            last_pps,
            packed_sps,
            packed_pps,
            bitstream_scratch: Vec::with_capacity(256 * 1024),
            slice_bit_writer: H264BitWriter::new(),
            slice_header_scratch: Vec::with_capacity(32),
        })
    }

    /// Imports a multi-plane DMA-BUF via `VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2` and runs GPU VPP
    /// color-space conversion + aspect-preserving letterboxing into `self.vpp_nv12_surface`,
    /// waiting for `vaSyncSurface` before returning so the caller can safely release the DMA-BUF.
    fn blit_dmabuf_into_vpp_surface(
        &mut self,
        src_w: u32,
        src_h: u32,
        pixel_format: PixelFormat,
        drm_fourcc: u32,
        drm_modifier: u64,
        planes: &[super::DmaBufPlane],
    ) -> Result<(), CoreError> {
        if planes.is_empty() || planes.len() > 4 {
            return Err(CoreError::Encode(format!(
                "invalid DMA-BUF plane count: {}",
                planes.len()
            )));
        }

        let (va_fourcc, rt_format, default_drm_fourcc, input_color_std, input_range) =
            match pixel_format {
                PixelFormat::Nv12 => (
                    VA_FOURCC_NV12,
                    VA_RT_FORMAT_YUV420,
                    DRM_FORMAT_NV12,
                    VA_PROC_COLOR_STANDARD_BT709,
                    VA_SOURCE_RANGE_REDUCED,
                ),
                PixelFormat::Rgba8888 => (
                    VA_FOURCC_RGBA,
                    VA_RT_FORMAT_RGB32,
                    DRM_FORMAT_ABGR8888,
                    VA_PROC_COLOR_STANDARD_SRGB,
                    VA_SOURCE_RANGE_FULL,
                ),
                _ => (
                    VA_FOURCC_BGRX,
                    VA_RT_FORMAT_RGB32,
                    DRM_FORMAT_XRGB8888,
                    VA_PROC_COLOR_STANDARD_SRGB,
                    VA_SOURCE_RANGE_FULL,
                ),
            };

        let resolved_drm_fourcc = if drm_fourcc != 0 {
            drm_fourcc
        } else {
            default_drm_fourcc
        };

        let mut desc = VADRMPRIMESurfaceDescriptor {
            fourcc: va_fourcc,
            width: src_w,
            height: src_h,
            num_objects: planes.len() as u32,
            num_layers: 1,
            ..Default::default()
        };

        // Populate every plane (supports NV12 2-plane AND Intel Tile4/Y-tiled BGRx+CCS multi-plane!)
        desc.layers[0].drm_format = resolved_drm_fourcc;
        desc.layers[0].num_planes = planes.len() as u32;
        for (idx, plane) in planes.iter().enumerate() {
            let inferred_size = if plane.size > 0 {
                plane.size
            } else {
                plane
                    .offset
                    .saturating_add(plane.stride.saturating_mul(src_h))
            };
            desc.objects[idx] = VADRMPRIMEObject {
                fd: plane.fd.as_raw_fd(),
                size: inferred_size,
                drm_format_modifier: drm_modifier,
            };
            desc.layers[0].object_index[idx] = idx as u32;
            desc.layers[0].offset[idx] = plane.offset;
            desc.layers[0].pitch[idx] = plane.stride;
        }

        let mut attribs = [
            VASurfaceAttrib {
                type_: VA_SURFACE_ATTRIB_MEMORY_TYPE,
                flags: VA_SURFACE_ATTRIB_SETTABLE,
                value: VAGenericValue {
                    type_: VA_GENERIC_VALUE_TYPE_INTEGER,
                    _pad: 0,
                    value: VAGenericValueUnion {
                        i: VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2,
                    },
                },
            },
            VASurfaceAttrib {
                type_: VA_SURFACE_ATTRIB_EXTERNAL_BUFFER_DESCRIPTOR,
                flags: VA_SURFACE_ATTRIB_SETTABLE,
                value: VAGenericValue {
                    type_: VA_GENERIC_VALUE_TYPE_POINTER,
                    _pad: 0,
                    value: VAGenericValueUnion {
                        p: (&mut desc as *mut VADRMPRIMESurfaceDescriptor).cast::<c_void>(),
                    },
                },
            },
        ];

        let mut src_surface: VASurfaceID = VA_INVALID_SURFACE;
        // SAFETY: `self.display` is initialized, `attribs` points to 2 initialized
        // `VASurfaceAttrib`s referencing stack-live `desc` (whose DMA-BUF fds stay open for the
        // duration of `planes`), and `&mut src_surface` is a valid out-pointer.
        let import_st = unsafe {
            (self.api.va_create_surfaces)(
                self.display,
                rt_format,
                src_w,
                src_h,
                &mut src_surface,
                1,
                attribs.as_mut_ptr(),
                attribs.len() as c_uint,
            )
        };
        self.api.check(import_st, "vaCreateSurfaces(DRM_PRIME_2)")?;

        let blit_res =
            self.run_vpp_letterbox(src_surface, src_w, src_h, input_color_std, input_range);

        // Always destroy the transient imported DMA-BUF surface wrapper after sync completes
        // SAFETY: `src_surface` was successfully created on `self.display` above and `run_vpp_letterbox`
        // has either synchronized GPU execution or failed prior to returning.
        unsafe {
            let _ = (self.api.va_destroy_surfaces)(self.display, &mut src_surface, 1);
        }

        blit_res
    }

    fn run_vpp_letterbox(
        &mut self,
        src_surface: VASurfaceID,
        src_w: u32,
        src_h: u32,
        input_color_std: i32,
        input_range: u8,
    ) -> Result<(), CoreError> {
        let src_rect = VARectangle {
            x: 0,
            y: 0,
            width: src_w.min(u32::from(u16::MAX)) as u16,
            height: src_h.min(u32::from(u16::MAX)) as u16,
        };
        let lb = compute_letterbox_rect(src_w, src_h, self.display_width, self.display_height);
        let dst_rect = VARectangle {
            x: lb.x as i16,
            y: lb.y as i16,
            width: lb.width,
            height: lb.height,
        };

        // SAFETY: `VAProcPipelineParameterBuffer` is a `#[repr(C)]` FFI struct of integers,
        // POD color structs, and raw pointers for which an all-zero representation is valid.
        let mut pipe_param: VAProcPipelineParameterBuffer = unsafe { zeroed() };
        pipe_param.surface = src_surface;
        pipe_param.surface_region = &src_rect;
        pipe_param.surface_color_standard = input_color_std;
        pipe_param.output_region = &dst_rect;
        pipe_param.output_background_color = 0xFF00_0000; // Opaque black letterbox bars
        pipe_param.output_color_standard = VA_PROC_COLOR_STANDARD_BT709;
        pipe_param.input_color_properties = VAProcColorProperties {
            color_range: input_range,
            ..Default::default()
        };
        pipe_param.output_color_properties = VAProcColorProperties {
            color_range: VA_SOURCE_RANGE_REDUCED,
            ..Default::default()
        };

        let mut param_buf: VABufferID = VA_INVALID_ID;
        // SAFETY: `self.display` and `self.vpp_context` are valid; `&mut pipe_param` (and its
        // borrowed `src_rect`/`dst_rect` pointers) remain valid across `vaCreateBuffer` and
        // `vaRenderPicture` within this stack frame.
        let buf_st = unsafe {
            (self.api.va_create_buffer)(
                self.display,
                self.vpp_context,
                VA_BUFFER_TYPE_PROC_PIPELINE_PARAM,
                size_of::<VAProcPipelineParameterBuffer>() as c_uint,
                1,
                (&mut pipe_param as *mut VAProcPipelineParameterBuffer).cast::<c_void>(),
                &mut param_buf,
            )
        };
        self.api.check(buf_st, "vaCreateBuffer(VPP)")?;

        let run_res = (|| -> Result<(), CoreError> {
            // SAFETY: `self.display`, `self.vpp_context`, and `self.vpp_nv12_surface` are valid
            // VA-API objects owned exclusively via `&mut self`.
            let begin_st = unsafe {
                (self.api.va_begin_picture)(self.display, self.vpp_context, self.vpp_nv12_surface)
            };
            self.api.check(begin_st, "vaBeginPicture(VPP)")?;
            let mut b = param_buf;
            // SAFETY: `vaBeginPicture` succeeded for `self.vpp_context` and `&mut b` holds 1 valid
            // VPP pipeline parameter buffer ID.
            let render_st =
                unsafe { (self.api.va_render_picture)(self.display, self.vpp_context, &mut b, 1) };
            self.api.check(render_st, "vaRenderPicture(VPP)")?;
            // SAFETY: Matches the successful `vaBeginPicture(self.vpp_context)` above.
            let end_st = unsafe { (self.api.va_end_picture)(self.display, self.vpp_context) };
            self.api.check(end_st, "vaEndPicture(VPP)")?;
            // Synchronize GPU blit BEFORE releasing PipeWire DMA-BUF back to Mutter!
            // SAFETY: `self.vpp_nv12_surface` is a valid surface on `self.display`.
            let sync_st =
                unsafe { (self.api.va_sync_surface)(self.display, self.vpp_nv12_surface) };
            self.api.check(sync_st, "vaSyncSurface(VPP)")?;
            Ok(())
        })();

        // SAFETY: `param_buf` was successfully created on `self.display` and is no longer referenced.
        unsafe {
            let _ = (self.api.va_destroy_buffer)(self.display, param_buf);
        }
        run_res
    }

    /// Uploads a linear CPU buffer (e.g. MemFd fallback or unit test input) directly into
    /// `self.vpp_nv12_surface` with aspect-preserving letterboxing.
    fn upload_system_memory_into_nv12(
        &mut self,
        src_w: u32,
        src_h: u32,
        pixel_format: PixelFormat,
        data: &[u8],
        stride: u32,
    ) -> Result<(), CoreError> {
        let mut image = VAImage::default();
        // SAFETY: `self.display` and `self.vpp_nv12_surface` are valid and `&mut image` is a
        // valid writable `VAImage` out-pointer.
        let derive_st =
            unsafe { (self.api.va_derive_image)(self.display, self.vpp_nv12_surface, &mut image) };
        self.api.check(derive_st, "vaDeriveImage(NV12)")?;

        let upload_res = (|| -> Result<(), CoreError> {
            let mut raw_ptr: *mut c_void = null_mut();
            // SAFETY: `image.buf` is the valid `VABufferID` populated by `vaDeriveImage` and
            // `&mut raw_ptr` is a valid out-pointer.
            let map_st = unsafe { (self.api.va_map_buffer)(self.display, image.buf, &mut raw_ptr) };
            self.api.check(map_st, "vaMapBuffer(VAImage)")?;

            let map_len = image.data_size as usize;
            // SAFETY: `vaMapBuffer` succeeded for `image.buf`, mapping `image.data_size` writable
            // bytes exclusively for `&mut self` until `vaUnmapBuffer` is called below.
            let dst = unsafe { std::slice::from_raw_parts_mut(raw_ptr.cast::<u8>(), map_len) };

            let y_off = image.offsets[0] as usize;
            let uv_off = image.offsets[1] as usize;
            let y_pitch = image.pitches[0] as usize;
            let uv_pitch = image.pitches[1] as usize;
            let coded_h = self.coded_height as usize;

            let lb = compute_letterbox_rect(src_w, src_h, self.display_width, self.display_height);
            let dst_x0 = usize::from(lb.x);
            let dst_y0 = usize::from(lb.y);
            let dst_w = usize::from(lb.width);
            let dst_h = usize::from(lb.height);
            let coded_w = self.coded_width as usize;
            let src_stride = stride.max(src_w * 4) as usize;

            // Fill only letterbox / macroblock-alignment border regions with BT.709 black (Y=16, UV=128)
            if dst_w < coded_w {
                for row in 0..coded_h {
                    let start = y_off + row * y_pitch;
                    if start + coded_w <= dst.len() {
                        dst[start..start + coded_w].fill(16);
                    }
                }
                for row in 0..(coded_h / 2) {
                    let start = uv_off + row * uv_pitch;
                    if start + coded_w <= dst.len() {
                        dst[start..start + coded_w].fill(128);
                    }
                }
            } else {
                for row in (0..dst_y0).chain((dst_y0 + dst_h)..coded_h) {
                    let start = y_off + row * y_pitch;
                    if start + coded_w <= dst.len() {
                        dst[start..start + coded_w].fill(16);
                    }
                }
                for row in (0..(dst_y0 / 2)).chain(((dst_y0 + dst_h) / 2)..(coded_h / 2)) {
                    let start = uv_off + row * uv_pitch;
                    if start + coded_w <= dst.len() {
                        dst[start..start + coded_w].fill(128);
                    }
                }
            }

            match pixel_format {
                PixelFormat::Nv12 => {
                    let src_y_stride = stride.max(src_w) as usize;
                    let src_uv_base = src_y_stride * (src_h as usize);
                    for dy in 0..dst_h {
                        let sy = (dy * src_h as usize) / dst_h.max(1);
                        let dst_row = y_off + (dst_y0 + dy) * y_pitch;
                        let src_row = sy * src_y_stride;
                        for dx in 0..dst_w {
                            let sx = (dx * src_w as usize) / dst_w.max(1);
                            if let Some(&yv) = data.get(src_row + sx) {
                                if let Some(slot) = dst.get_mut(dst_row + dst_x0 + dx) {
                                    *slot = yv;
                                }
                            }
                        }
                    }
                    for dy in (0..dst_h).step_by(2) {
                        let sy = ((dy * src_h as usize) / dst_h.max(1)) / 2;
                        let dst_row = uv_off + ((dst_y0 + dy) / 2) * uv_pitch;
                        let src_row = src_uv_base + sy * src_y_stride;
                        for dx in (0..dst_w).step_by(2) {
                            let sx = ((dx * src_w as usize) / dst_w.max(1)) & !1;
                            if src_row + sx + 1 < data.len()
                                && dst_row + dst_x0 + dx + 1 < dst.len()
                            {
                                dst[dst_row + dst_x0 + dx] = data[src_row + sx];
                                dst[dst_row + dst_x0 + dx + 1] = data[src_row + sx + 1];
                            }
                        }
                    }
                }
                _ => {
                    let is_rgba = pixel_format == PixelFormat::Rgba8888;
                    for dy in 0..dst_h {
                        let sy = (dy * src_h as usize) / dst_h.max(1);
                        let src_row = sy * src_stride;
                        let dst_y_row = y_off + (dst_y0 + dy) * y_pitch;
                        let dst_uv_row = uv_off + ((dst_y0 + dy) / 2) * uv_pitch;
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
                            // BT.709 limited-range YUV
                            let y_val = (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16)
                                .clamp(16, 235) as u8;
                            if let Some(slot) = dst.get_mut(dst_y_row + dst_x0 + dx) {
                                *slot = y_val;
                            }
                            if write_uv && (dx & 1) == 0 {
                                let u_val = (((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128)
                                    .clamp(16, 240)
                                    as u8;
                                let v_val = (((112 * r - 102 * g - 10 * b + 128) >> 8) + 128)
                                    .clamp(16, 240)
                                    as u8;
                                if dst_uv_row + dst_x0 + dx + 1 < dst.len() {
                                    dst[dst_uv_row + dst_x0 + dx] = u_val;
                                    dst[dst_uv_row + dst_x0 + dx + 1] = v_val;
                                }
                            }
                        }
                    }
                }
            }

            // SAFETY: `image.buf` was mapped by `vaMapBuffer` above and `dst` is no longer used.
            let unmap_st = unsafe { (self.api.va_unmap_buffer)(self.display, image.buf) };
            self.api.check(unmap_st, "vaUnmapBuffer(VAImage)")
        })();

        // SAFETY: `image.image_id` was created by `vaDeriveImage` on `self.display` and its buffer
        // has been unmapped (or failed to map).
        unsafe {
            let _ = (self.api.va_destroy_image)(self.display, image.image_id);
        }
        upload_res
    }

    fn create_misc_buffer<T>(&self, misc_type: i32, payload: &T) -> Result<VABufferID, CoreError> {
        let total_size = size_of::<i32>() + size_of::<T>();
        let mut raw = [0u8; 128];
        if total_size > raw.len() {
            return Err(CoreError::Encode(format!(
                "VAEncMiscParameterBuffer payload too large ({total_size} > {})",
                raw.len()
            )));
        }
        raw[..4].copy_from_slice(&misc_type.to_ne_bytes());
        // SAFETY: `total_size == 4 + size_of::<T>() <= raw.len()` was verified above, `payload`
        // points to an initialized POD `#[repr(C)]` VA-API misc parameter struct (`u32`-only, no
        // padding bytes), and `raw` is a disjoint stack array.
        unsafe {
            std::ptr::copy_nonoverlapping(
                (payload as *const T).cast::<u8>(),
                raw.as_mut_ptr().add(4),
                size_of::<T>(),
            );
        }
        let mut buf_id: VABufferID = VA_INVALID_ID;
        // SAFETY: `self.display` and `self.enc_context` are valid, `raw` holds `total_size`
        // initialized bytes copied by `vaCreateBuffer`, and `&mut buf_id` is a valid out-pointer.
        let misc_st = unsafe {
            (self.api.va_create_buffer)(
                self.display,
                self.enc_context,
                VA_BUFFER_TYPE_ENC_MISC_PARAM,
                total_size as c_uint,
                1,
                raw.as_mut_ptr().cast::<c_void>(),
                &mut buf_id,
            )
        };
        self.api.check(misc_st, "vaCreateBuffer(Misc)")?;
        Ok(buf_id)
    }

    fn create_packed_header_buffers(
        &self,
        header_type: u32,
        bytes: &[u8],
        bit_length: u32,
    ) -> Result<[VABufferID; 2], CoreError> {
        let mut param = VAEncPackedHeaderParameterBuffer {
            type_: header_type,
            bit_length,
            has_emulation_bytes: 1,
            _pad: [0; 3],
            va_reserved: [0; 4],
        };
        let mut param_id: VABufferID = VA_INVALID_ID;
        // SAFETY: `self.display` and `self.enc_context` are valid, `&mut param` points to an
        // initialized `VAEncPackedHeaderParameterBuffer`, and `&mut param_id` is a valid out-pointer.
        let param_st = unsafe {
            (self.api.va_create_buffer)(
                self.display,
                self.enc_context,
                VA_BUFFER_TYPE_ENC_PACKED_HEADER_PARAM,
                size_of::<VAEncPackedHeaderParameterBuffer>() as c_uint,
                1,
                (&mut param as *mut VAEncPackedHeaderParameterBuffer).cast::<c_void>(),
                &mut param_id,
            )
        };
        self.api
            .check(param_st, "vaCreateBuffer(PackedHeaderParam)")?;

        let mut data_id: VABufferID = VA_INVALID_ID;
        // SAFETY: `self.display` and `self.enc_context` are valid, `bytes` is readable for
        // `bytes.len()` bytes (only read by `vaCreateBuffer` despite `*mut c_void` C signature),
        // and `&mut data_id` is a valid out-pointer.
        let data_st = unsafe {
            (self.api.va_create_buffer)(
                self.display,
                self.enc_context,
                VA_BUFFER_TYPE_ENC_PACKED_HEADER_DATA,
                bytes.len() as c_uint,
                1,
                bytes.as_ptr().cast_mut().cast::<c_void>(),
                &mut data_id,
            )
        };
        let data_res = self.api.check(data_st, "vaCreateBuffer(PackedHeaderData)");
        if let Err(e) = data_res {
            // SAFETY: `param_id` was created above on `self.display` and must be freed on error.
            unsafe {
                let _ = (self.api.va_destroy_buffer)(self.display, param_id);
            }
            return Err(e);
        }
        Ok([param_id, data_id])
    }

    /// Returns the currently configured target bitrate in bits per second.
    pub fn current_bitrate_bps(&self) -> u32 {
        self.bitrate_bps
    }

    /// Dynamically updates the VA-API rate-control target bitrate for subsequent frames without
    /// tearing down the `VAContext` or disturbing IDR/SPS/DPB state.
    ///
    /// Clamps `bitrate_bps` into `[500_000, 25_000_000]` and acts as a no-op when unchanged.
    /// In `VA_RC_CBR` / `VA_RC_VBR` modes, schedules updated `VAEncMiscParameterRateControl`,
    /// `VAEncMiscParameterFrameRate`, `VAEncMiscParameterHRD`, and optional
    /// `VAEncMiscParameterBufferMaxFrameSize` buffers on the next encoded frame.
    pub fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
        let clamped_bps = clamp_encoder_bitrate_bps(bitrate_bps);
        if clamped_bps == self.bitrate_bps {
            return Ok(());
        }
        self.bitrate_bps = clamped_bps;
        if self.rate_control == VA_RC_CBR || self.rate_control == VA_RC_VBR {
            self.bitrate_update_pending = true;
        }
        Ok(())
    }

    fn push_rate_control_buffers(
        &self,
        reset_brc: bool,
        buffers_to_render: &mut [VABufferID; 16],
        num_buffers: &mut usize,
    ) -> Result<(), CoreError> {
        let params =
            build_rate_control_params(self.rate_control, self.bitrate_bps, self.fps, reset_brc);
        buffers_to_render[*num_buffers] =
            self.create_misc_buffer(VA_ENC_MISC_PARAM_TYPE_RATE_CONTROL, &params.rate_control)?;
        *num_buffers += 1;
        buffers_to_render[*num_buffers] =
            self.create_misc_buffer(VA_ENC_MISC_PARAM_TYPE_FRAME_RATE, &params.frame_rate)?;
        *num_buffers += 1;
        buffers_to_render[*num_buffers] =
            self.create_misc_buffer(VA_ENC_MISC_PARAM_TYPE_HRD, &params.hrd)?;
        *num_buffers += 1;
        if self.supports_max_frame_size {
            buffers_to_render[*num_buffers] = self.create_misc_buffer(
                VA_ENC_MISC_PARAM_TYPE_MAX_FRAME_SIZE,
                &params.max_frame_size,
            )?;
            *num_buffers += 1;
        }
        Ok(())
    }

    fn encode_current_vpp_surface(
        &mut self,
        pts_ns: u64,
        force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError> {
        let is_idr = force_idr
            || self.frame_counter == 0
            || self.frame_counter.is_multiple_of(u64::from(self.gop_size));

        let (cur_frame_num, cur_poc_lsb, cur_frames_since_idr, cur_idr_pic_id) = if is_idr {
            (0u16, 0u16, 0u32, self.idr_pic_id.wrapping_add(1) & 0x7FFF)
        } else {
            (
                self.frame_num,
                self.poc_lsb,
                self.frames_since_idr,
                self.idr_pic_id,
            )
        };

        let full_poc: i32 = (cur_frames_since_idr.saturating_mul(2)).min(i32::MAX as u32) as i32;
        let curr_recon = self.recon_surfaces[self.recon_idx];
        let curr_pic = VAPictureH264 {
            picture_id: curr_recon,
            frame_idx: u32::from(cur_frame_num),
            flags: 0,
            top_field_order_cnt: full_poc,
            bottom_field_order_cnt: full_poc,
            va_reserved: [0; 4],
        };

        let mut buffers_to_render = [VA_INVALID_ID; 16];
        let mut num_buffers = 0usize;
        let push_buf = |buf: VABufferID, arr: &mut [VABufferID; 16], len: &mut usize| {
            arr[*len] = buf;
            *len += 1;
        };

        let prep_res = (|| -> Result<(), CoreError> {
            // 1. Sequence + Misc RateControl/FrameRate/HRD + Packed SPS/PPS on IDR
            if is_idr {
                // SAFETY: `VAEncSequenceParameterBufferH264` is a `#[repr(C)]` FFI struct of
                // integer primitives and arrays for which an all-zero representation is valid.
                let mut seq: VAEncSequenceParameterBufferH264 = unsafe { zeroed() };
                seq.seq_parameter_set_id = 0;
                seq.level_idc = 42;
                seq.intra_period = self.gop_size;
                seq.intra_idr_period = self.gop_size;
                seq.ip_period = 1; // Zero B-frames
                seq.bits_per_second = self.bitrate_bps;
                seq.max_num_ref_frames = 1;
                seq.picture_width_in_mbs = self.mb_width;
                seq.picture_height_in_mbs = self.mb_height;
                // chroma_format_idc=1 (bits 0..2), frame_mbs_only=1 (bit 2),
                // direct_8x8_inference=1 (bit 5), log2_max_frame_num_minus4=4 (bits 6..10),
                // pic_order_cnt_type=0 (bits 10..12), log2_max_pic_order_cnt_lsb_minus4=6 (bits 12..16)
                seq.seq_fields = 1 | (1 << 2) | (1 << 5) | (4 << 6) | (6 << 12);
                if self.crop_right > 0 || self.crop_bottom > 0 {
                    seq.frame_cropping_flag = 1;
                    seq.frame_crop_right_offset = self.crop_right;
                    seq.frame_crop_bottom_offset = self.crop_bottom;
                }
                seq.vui_parameters_present_flag = 1;
                // timing_info_present_flag (bit 1) | bitstream_restriction_flag (bit 2)
                // | log2_max_mv_length_horizontal=15 (bits 3..8) | log2_max_mv_length_vertical=15 (bits 8..13)
                // | motion_vectors_over_pic_boundaries_flag=1 (bit 15)
                seq.vui_fields = (1 << 1) | (1 << 2) | (15 << 3) | (15 << 8) | (1 << 15);
                seq.num_units_in_tick = 1;
                seq.time_scale = self.fps * 2;

                let mut seq_buf: VABufferID = VA_INVALID_ID;
                // SAFETY: `self.display` and `self.enc_context` are valid, `&mut seq` points to an
                // initialized `VAEncSequenceParameterBufferH264`, and `&mut seq_buf` is valid.
                let seq_st = unsafe {
                    (self.api.va_create_buffer)(
                        self.display,
                        self.enc_context,
                        VA_BUFFER_TYPE_ENC_SEQUENCE_PARAM,
                        size_of::<VAEncSequenceParameterBufferH264>() as c_uint,
                        1,
                        (&mut seq as *mut VAEncSequenceParameterBufferH264).cast::<c_void>(),
                        &mut seq_buf,
                    )
                };
                self.api.check(seq_st, "vaCreateBuffer(SeqParam)")?;
                push_buf(seq_buf, &mut buffers_to_render, &mut num_buffers);

                if self.rate_control == VA_RC_CBR || self.rate_control == VA_RC_VBR {
                    self.push_rate_control_buffers(
                        self.bitrate_update_pending,
                        &mut buffers_to_render,
                        &mut num_buffers,
                    )?;
                }

                if (self.packed_headers_caps & VA_ENC_PACKED_HEADER_SEQUENCE) != 0 {
                    let pair = self.create_packed_header_buffers(
                        VA_ENC_PACKED_HEADER_TYPE_SEQUENCE,
                        &self.packed_sps.0,
                        self.packed_sps.1,
                    )?;
                    push_buf(pair[0], &mut buffers_to_render, &mut num_buffers);
                    push_buf(pair[1], &mut buffers_to_render, &mut num_buffers);
                }
                if (self.packed_headers_caps & VA_ENC_PACKED_HEADER_PICTURE) != 0 {
                    let pair = self.create_packed_header_buffers(
                        VA_ENC_PACKED_HEADER_TYPE_PICTURE,
                        &self.packed_pps.0,
                        self.packed_pps.1,
                    )?;
                    push_buf(pair[0], &mut buffers_to_render, &mut num_buffers);
                    push_buf(pair[1], &mut buffers_to_render, &mut num_buffers);
                }
            } else if self.bitrate_update_pending
                && (self.rate_control == VA_RC_CBR || self.rate_control == VA_RC_VBR)
            {
                // Mid-GOP dynamic bitrate update: submit fresh rate-control/HRD misc buffers
                // without re-sending sequence headers or disturbing DPB/SPS state.
                self.push_rate_control_buffers(true, &mut buffers_to_render, &mut num_buffers)?;
            }

            // 2. Picture Parameter Buffer
            // SAFETY: `VAEncPictureParameterBufferH264` is a `#[repr(C)]` FFI struct of integers
            // and `VAPictureH264` POD arrays for which an all-zero representation is valid.
            let mut pic: VAEncPictureParameterBufferH264 = unsafe { zeroed() };
            pic.curr_pic = curr_pic;
            for r in &mut pic.reference_frames {
                *r = VAPictureH264::default();
            }
            if !is_idr && self.last_ref_pic.picture_id != VA_INVALID_SURFACE {
                pic.reference_frames[0] = self.last_ref_pic;
            }
            pic.coded_buf = self.coded_buf;
            pic.pic_parameter_set_id = 0;
            pic.seq_parameter_set_id = 0;
            pic.frame_num = cur_frame_num;
            pic.pic_init_qp = 26;
            pic.num_ref_idx_l0_active_minus1 = 0;
            pic.num_ref_idx_l1_active_minus1 = 0;
            // idr_pic_flag (bit 0) | reference_pic_flag=1 (bits 1..3) | entropy_coding_mode_flag (bit 3)
            // | transform_8x8_mode_flag (bit 8) | deblocking_filter_control_present_flag=1 (bit 9)
            let mut pic_fields = (1u32 << 1) | (1u32 << 9);
            if is_idr {
                pic_fields |= 1;
            }
            if self.profile.use_cabac {
                pic_fields |= 1 << 3;
            }
            if self.profile.transform_8x8 {
                pic_fields |= 1 << 8;
            }
            pic.pic_fields = pic_fields;

            let mut pic_buf: VABufferID = VA_INVALID_ID;
            // SAFETY: `self.display` and `self.enc_context` are valid, `&mut pic` points to an
            // initialized `VAEncPictureParameterBufferH264`, and `&mut pic_buf` is valid.
            let pic_st = unsafe {
                (self.api.va_create_buffer)(
                    self.display,
                    self.enc_context,
                    VA_BUFFER_TYPE_ENC_PICTURE_PARAM,
                    size_of::<VAEncPictureParameterBufferH264>() as c_uint,
                    1,
                    (&mut pic as *mut VAEncPictureParameterBufferH264).cast::<c_void>(),
                    &mut pic_buf,
                )
            };
            self.api.check(pic_st, "vaCreateBuffer(PicParam)")?;
            push_buf(pic_buf, &mut buffers_to_render, &mut num_buffers);

            // 3. Slice Parameter Buffer + Packed Slice Header
            let slice_qp_delta: i8 = 0i8.clamp(-26, 25);
            // SAFETY: `VAEncSliceParameterBufferH264` is a `#[repr(C)]` FFI struct of integers
            // and `VAPictureH264` POD arrays for which an all-zero representation is valid.
            let mut slice: VAEncSliceParameterBufferH264 = unsafe { zeroed() };
            slice.macroblock_address = 0;
            slice.num_macroblocks = u32::from(self.mb_width) * u32::from(self.mb_height);
            slice.macroblock_info = VA_INVALID_ID;
            slice.slice_type = if is_idr { 2 } else { 0 };
            slice.pic_parameter_set_id = 0;
            slice.idr_pic_id = cur_idr_pic_id;
            slice.pic_order_cnt_lsb = cur_poc_lsb;
            for r in &mut slice.ref_pic_list_0 {
                *r = VAPictureH264::default();
            }
            for r in &mut slice.ref_pic_list_1 {
                *r = VAPictureH264::default();
            }
            if !is_idr && self.last_ref_pic.picture_id != VA_INVALID_SURFACE {
                slice.ref_pic_list_0[0] = self.last_ref_pic;
            }
            slice.cabac_init_idc = 0;
            slice.slice_qp_delta = slice_qp_delta;
            slice.disable_deblocking_filter_idc = 0;

            let mut slice_buf: VABufferID = VA_INVALID_ID;
            // SAFETY: `self.display` and `self.enc_context` are valid, `&mut slice` points to an
            // initialized `VAEncSliceParameterBufferH264`, and `&mut slice_buf` is valid.
            let slice_st = unsafe {
                (self.api.va_create_buffer)(
                    self.display,
                    self.enc_context,
                    VA_BUFFER_TYPE_ENC_SLICE_PARAM,
                    size_of::<VAEncSliceParameterBufferH264>() as c_uint,
                    1,
                    (&mut slice as *mut VAEncSliceParameterBufferH264).cast::<c_void>(),
                    &mut slice_buf,
                )
            };
            self.api.check(slice_st, "vaCreateBuffer(SliceParam)")?;
            push_buf(slice_buf, &mut buffers_to_render, &mut num_buffers);

            if (self.packed_headers_caps & VA_ENC_PACKED_HEADER_SLICE) != 0 {
                let slice_hdr_bits = write_packed_slice_header_into(
                    &mut self.slice_bit_writer,
                    &mut self.slice_header_scratch,
                    self.profile,
                    is_idr,
                    cur_frame_num,
                    cur_idr_pic_id,
                    cur_poc_lsb,
                    slice_qp_delta,
                );
                let pair = self.create_packed_header_buffers(
                    VA_ENC_PACKED_HEADER_TYPE_SLICE,
                    &self.slice_header_scratch,
                    slice_hdr_bits,
                )?;
                push_buf(pair[0], &mut buffers_to_render, &mut num_buffers);
                push_buf(pair[1], &mut buffers_to_render, &mut num_buffers);
            }
            Ok(())
        })();

        if let Err(e) = prep_res {
            for &b in &buffers_to_render[..num_buffers] {
                // SAFETY: Each `b` in `buffers_to_render[..num_buffers]` was created on
                // `self.display` above and must be destroyed on early error return.
                unsafe {
                    let _ = (self.api.va_destroy_buffer)(self.display, b);
                }
            }
            return Err(e);
        }

        // 4. Submit & synchronize hardware H.264 encode into reusable `bitstream_scratch`
        self.bitstream_scratch.clear();
        let exec_res = (|| -> Result<(), CoreError> {
            // SAFETY: `self.display`, `self.enc_context`, and `self.vpp_nv12_surface` are valid
            // VA-API objects owned exclusively via `&mut self`.
            let begin_st = unsafe {
                (self.api.va_begin_picture)(self.display, self.enc_context, self.vpp_nv12_surface)
            };
            self.api.check(begin_st, "vaBeginPicture(H264)")?;
            // SAFETY: `vaBeginPicture` succeeded and `buffers_to_render[..num_buffers]` contains
            // `num_buffers` valid `VABufferID`s created for `self.enc_context`.
            let render_st = unsafe {
                (self.api.va_render_picture)(
                    self.display,
                    self.enc_context,
                    buffers_to_render.as_mut_ptr(),
                    num_buffers as c_int,
                )
            };
            self.api.check(render_st, "vaRenderPicture(H264)")?;
            // SAFETY: Matches the successful `vaBeginPicture(self.enc_context)` above.
            let end_st = unsafe { (self.api.va_end_picture)(self.display, self.enc_context) };
            self.api.check(end_st, "vaEndPicture(H264)")?;
            // SAFETY: `self.vpp_nv12_surface` is a valid surface on `self.display`.
            let sync_st =
                unsafe { (self.api.va_sync_surface)(self.display, self.vpp_nv12_surface) };
            self.api.check(sync_st, "vaSyncSurface(H264)")?;

            // Map coded output buffer chain & copy into L1/L2 cached `bitstream_scratch`
            let mut seg_ptr: *mut c_void = null_mut();
            // SAFETY: `self.coded_buf` is a valid coded buffer whose GPU write finished at
            // `vaSyncSurface`, and `&mut seg_ptr` is a valid out-pointer.
            let map_st =
                unsafe { (self.api.va_map_buffer)(self.display, self.coded_buf, &mut seg_ptr) };
            self.api.check(map_st, "vaMapBuffer(Coded)")?;

            let mut cur = seg_ptr.cast::<VACodedBufferSegment>();
            while !cur.is_null() {
                // SAFETY: `cur` is non-null and points to a `VACodedBufferSegment` node owned by
                // the mapped `self.coded_buf` linked list until `vaUnmapBuffer`.
                let seg = unsafe { &*cur };
                if !seg.buf.is_null() && seg.size > 0 {
                    // SAFETY: `seg.buf` was verified non-null and holds `seg.size` valid encoded
                    // bytes while `self.coded_buf` remains mapped.
                    let slice_bytes = unsafe {
                        std::slice::from_raw_parts(seg.buf.cast::<u8>(), seg.size as usize)
                    };
                    self.bitstream_scratch.extend_from_slice(slice_bytes);
                }
                cur = seg.next;
            }

            // SAFETY: `self.coded_buf` was mapped by `vaMapBuffer` above and no references to its
            // segment chain or slices remain live.
            let unmap_st = unsafe { (self.api.va_unmap_buffer)(self.display, self.coded_buf) };
            self.api.check(unmap_st, "vaUnmapBuffer(Coded)")?;
            Ok(())
        })();

        for &b in &buffers_to_render[..num_buffers] {
            // SAFETY: Each `b` in `buffers_to_render[..num_buffers]` was created on `self.display`
            // for this frame and is no longer referenced after `vaSyncSurface` / error exit.
            unsafe {
                let _ = (self.api.va_destroy_buffer)(self.display, b);
            }
        }

        exec_res?;
        self.bitrate_update_pending = false;
        let norm = normalize_annex_b_to_avcc_borrowed(&self.bitstream_scratch)?;
        let mut avcc_changed = false;
        if let (Some(sps), Some(pps)) = (norm.sps, norm.pps) {
            if sps != self.last_sps.as_slice() || pps != self.last_pps.as_slice() {
                self.last_sps.clear();
                self.last_sps.extend_from_slice(sps);
                self.last_pps.clear();
                self.last_pps.extend_from_slice(pps);
                self.avcc_record = build_avcc_record(sps, pps, true);
                avcc_changed = true;
            }
        }

        // Advance DPB & counters atomically after encode + normalization succeed
        self.idr_pic_id = cur_idr_pic_id;
        self.last_ref_pic = VAPictureH264 {
            picture_id: curr_recon,
            frame_idx: u32::from(cur_frame_num),
            flags: VA_PICTURE_H264_SHORT_TERM_REFERENCE,
            top_field_order_cnt: full_poc,
            bottom_field_order_cnt: full_poc,
            va_reserved: [0; 4],
        };
        self.recon_idx = (self.recon_idx + 1) % self.recon_surfaces.len();
        self.frame_num = (cur_frame_num + 1) & 0xFF;
        self.poc_lsb = (cur_poc_lsb + 2) & 0x3FF;
        self.frames_since_idr = cur_frames_since_idr.saturating_add(1);
        self.frame_counter = self.frame_counter.saturating_add(1);

        let is_keyframe = is_idr || norm.is_idr;
        Ok(EncodedAccessUnit {
            pts_ns,
            width: self.display_width,
            height: self.display_height,
            is_keyframe,
            avcc_record: if is_keyframe || avcc_changed {
                Some(self.avcc_record.clone())
            } else {
                None
            },
            avcc_payload: norm.avcc_payload,
        })
    }
}

impl H264VideoEncoder for VaApiEncoder {
    fn backend(&self) -> LinuxCodecBackend {
        LinuxCodecBackend::VaApiHardware
    }

    fn driver_label(&self) -> String {
        self.driver_label.clone()
    }

    fn canvas_dimensions(&self) -> (u32, u32) {
        (self.display_width, self.display_height)
    }

    fn avcc_record(&self) -> Option<&[u8]> {
        Some(&self.avcc_record)
    }

    fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
        VaApiEncoder::update_bitrate(self, bitrate_bps)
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
        let upload_res = match &frame.buffer {
            VideoInputBuffer::DmaBuf {
                drm_fourcc,
                drm_modifier,
                planes,
            } => self.blit_dmabuf_into_vpp_surface(
                frame.width,
                frame.height,
                frame.pixel_format,
                *drm_fourcc,
                *drm_modifier,
                planes,
            ),
            VideoInputBuffer::SystemMemory { data, stride } => self.upload_system_memory_into_nv12(
                frame.width,
                frame.height,
                frame.pixel_format,
                data,
                *stride,
            ),
        };
        // VPP blit (`vaSyncSurface`) + transient imported `VASurface` teardown are complete, so
        // PipeWire can return the DMA-BUF to GNOME Mutter immediately while H.264 encode runs!
        on_blit_done();
        upload_res?;
        self.has_last_surface = true;
        self.encode_current_vpp_surface(frame.pts_ns, force_idr)
    }

    fn repeat_last_frame(
        &mut self,
        pts_ns: u64,
        force_idr: bool,
    ) -> Result<Option<EncodedAccessUnit>, CoreError> {
        if !self.has_last_surface {
            return Ok(None);
        }
        self.encode_current_vpp_surface(pts_ns, force_idr).map(Some)
    }
}

/// Non-destructive VA-API hardware capability report used by `throwbeam doctor --bundle`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaApiDiagnostics {
    pub available: bool,
    pub render_node: Option<String>,
    pub va_version: Option<String>,
    pub driver_vendor: Option<String>,
    pub vpp_supported: bool,
    pub h264_profiles: Vec<String>,
    pub h264_entrypoints: Vec<String>,
    pub rate_control_modes: Vec<String>,
    pub error: Option<String>,
}

/// Probes `/dev/dri/renderD128` (fallback `renderD129`) via runtime `dlopen` of `libva-drm.so.2`
/// to report VA-API version, driver vendor string, VPP support, H.264 profiles/entrypoints,
/// and supported rate-control modes without allocating encode contexts.
pub fn probe_vaapi_diagnostics() -> VaApiDiagnostics {
    let api = match LibVaApi::load() {
        Ok(api) => api,
        Err(e) => {
            return VaApiDiagnostics {
                available: false,
                error: Some(e.to_string()),
                ..Default::default()
            };
        }
    };

    let mut last_err = "no accessible /dev/dri/renderD* node".to_string();
    let mut opened: Option<(String, OwnedFd, VADisplay, c_int, c_int)> = None;
    for node in ["/dev/dri/renderD128", "/dev/dri/renderD129"] {
        let file = match OpenOptions::new().read(true).write(true).open(node) {
            Ok(f) => f,
            Err(e) => {
                last_err = format!("{node}: {e}");
                continue;
            }
        };
        let fd: OwnedFd = file.into();
        // SAFETY: `fd` is an open DRM render-node descriptor kept alive until after `vaTerminate`.
        let dpy = unsafe { (api.va_get_display_drm)(fd.as_raw_fd()) };
        if dpy.is_null() {
            last_err = format!("{node}: vaGetDisplayDRM returned NULL");
            continue;
        }
        let mut major = 0;
        let mut minor = 0;
        // SAFETY: `dpy` is non-null from `vaGetDisplayDRM` and `&mut major` / `&mut minor` are
        // valid writable out-pointers.
        let st = unsafe { (api.va_initialize)(dpy, &mut major, &mut minor) };
        if st == VA_STATUS_SUCCESS {
            opened = Some((node.to_string(), fd, dpy, major, minor));
            break;
        }
        // SAFETY: `dpy` is non-null and failed initialization; terminating releases its resources.
        unsafe {
            let _ = (api.va_terminate)(dpy);
        }
        last_err = format!("{node}: vaInitialize returned {st}");
    }

    let Some((render_node, _fd, display, major, minor)) = opened else {
        return VaApiDiagnostics {
            available: false,
            error: Some(last_err),
            ..Default::default()
        };
    };

    // SAFETY: `display` is initialized; `vaQueryVendorString` returns either NULL or a static
    // driver-owned NUL-terminated C string valid until `vaTerminate`.
    let driver_vendor = unsafe {
        let p = (api.va_query_vendor_string)(display);
        if p.is_null() {
            None
        } else {
            Some(CStr::from_ptr(p).to_string_lossy().trim().to_string())
        }
    };

    // SAFETY: `display` is an initialized `VADisplay`.
    let max_ep_raw = unsafe { (api.va_max_num_entrypoints)(display) };
    let max_ep = max_ep_raw.max(16) as usize;

    // Check VPP
    let mut vpp_eps = vec![0i32; max_ep];
    let mut vpp_cnt: c_int = 0;
    // SAFETY: `display` is initialized, `vpp_eps` has capacity `max_ep >= vaMaxNumEntrypoints`,
    // and `&mut vpp_cnt` is a valid out-pointer.
    let vpp_st = unsafe {
        (api.va_query_config_entrypoints)(
            display,
            VA_PROFILE_NONE,
            vpp_eps.as_mut_ptr(),
            &mut vpp_cnt,
        )
    };
    let vpp_supported = vpp_st == VA_STATUS_SUCCESS
        && vpp_eps[..(vpp_cnt.max(0) as usize).min(max_ep)].contains(&VA_ENTRYPOINT_VIDEO_PROC);

    let mut h264_profiles = Vec::new();
    let mut h264_entrypoints = Vec::new();
    let mut rc_bits: u32 = 0;

    let profile_names = [
        (
            VA_PROFILE_H264_CONSTRAINED_BASELINE,
            "H264ConstrainedBaseline",
        ),
        (VA_PROFILE_H264_MAIN, "H264Main"),
        (VA_PROFILE_H264_HIGH, "H264High"),
    ];

    for (va_prof, prof_name) in profile_names {
        let mut eps = vec![0i32; max_ep];
        let mut cnt: c_int = 0;
        // SAFETY: `display` is initialized, `eps` has capacity `max_ep >= vaMaxNumEntrypoints`,
        // and `&mut cnt` is a valid out-pointer.
        let st = unsafe {
            (api.va_query_config_entrypoints)(display, va_prof, eps.as_mut_ptr(), &mut cnt)
        };
        if st != VA_STATUS_SUCCESS {
            continue;
        }
        let slice = &eps[..(cnt.max(0) as usize).min(max_ep)];
        let has_lp = slice.contains(&VA_ENTRYPOINT_ENC_SLICE_LP);
        let has_std = slice.contains(&VA_ENTRYPOINT_ENC_SLICE);
        if has_lp || has_std {
            h264_profiles.push(prof_name.to_string());
        }
        if has_lp
            && !h264_entrypoints
                .iter()
                .any(|s| s == "VAEntrypointEncSliceLP")
        {
            h264_entrypoints.push("VAEntrypointEncSliceLP".to_string());
        }
        if has_std && !h264_entrypoints.iter().any(|s| s == "VAEntrypointEncSlice") {
            h264_entrypoints.push("VAEntrypointEncSlice".to_string());
        }

        for ep in [VA_ENTRYPOINT_ENC_SLICE_LP, VA_ENTRYPOINT_ENC_SLICE] {
            if slice.contains(&ep) {
                let mut attr = VAConfigAttrib {
                    type_: VA_CONFIG_ATTRIB_RATE_CONTROL,
                    value: 0,
                };
                // SAFETY: `display` is initialized and `&mut attr` points to 1 initialized
                // `VAConfigAttrib` entry.
                let attr_st =
                    unsafe { (api.va_get_config_attributes)(display, va_prof, ep, &mut attr, 1) };
                if attr_st == VA_STATUS_SUCCESS && attr.value != VA_ATTRIB_NOT_SUPPORTED {
                    rc_bits |= attr.value;
                }
            }
        }
    }

    let mut rate_control_modes = Vec::new();
    if (rc_bits & VA_RC_CBR) != 0 {
        rate_control_modes.push("CBR".to_string());
    }
    if (rc_bits & VA_RC_VBR) != 0 {
        rate_control_modes.push("VBR".to_string());
    }
    if (rc_bits & VA_RC_CQP) != 0 {
        rate_control_modes.push("CQP".to_string());
    }

    // SAFETY: `display` is an initialized `VADisplay` with no active child objects and `_fd` is
    // still open; terminating releases driver resources before `_fd` and `api` drop.
    unsafe {
        let _ = (api.va_terminate)(display);
    }

    VaApiDiagnostics {
        available: !h264_entrypoints.is_empty(),
        render_node: Some(render_node),
        va_version: Some(format!("{major}.{minor}")),
        driver_vendor,
        vpp_supported,
        h264_profiles,
        h264_entrypoints,
        rate_control_modes,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn test_vaapi_struct_sizes_and_offsets_match_libva_1_24() {
        assert_eq!(size_of::<VAConfigAttrib>(), 8);
        assert_eq!(size_of::<VAGenericValue>(), 16);
        assert_eq!(size_of::<VASurfaceAttrib>(), 24);
        assert_eq!(size_of::<VADRMPRIMESurfaceDescriptor>(), 312);
        assert_eq!(offset_of!(VADRMPRIMESurfaceDescriptor, num_objects), 12);
        assert_eq!(offset_of!(VADRMPRIMESurfaceDescriptor, objects), 16);
        assert_eq!(offset_of!(VADRMPRIMESurfaceDescriptor, num_layers), 80);
        assert_eq!(offset_of!(VADRMPRIMESurfaceDescriptor, layers), 84);
        assert_eq!(size_of::<VARectangle>(), 8);
        assert_eq!(size_of::<VAProcPipelineParameterBuffer>(), 224);
        assert_eq!(offset_of!(VAProcPipelineParameterBuffer, surface_region), 8);
        assert_eq!(offset_of!(VAProcPipelineParameterBuffer, output_region), 24);
        assert_eq!(
            offset_of!(VAProcPipelineParameterBuffer, output_background_color),
            32
        );
        assert_eq!(
            offset_of!(VAProcPipelineParameterBuffer, input_color_properties),
            132
        );
        assert_eq!(
            offset_of!(VAProcPipelineParameterBuffer, output_color_properties),
            140
        );
        assert_eq!(offset_of!(VAProcPipelineParameterBuffer, va_reserved), 160);
        assert_eq!(size_of::<VAPictureH264>(), 36);
        assert_eq!(size_of::<VAEncSequenceParameterBufferH264>(), 1132);
        assert_eq!(
            offset_of!(
                VAEncSequenceParameterBufferH264,
                vui_parameters_present_flag
            ),
            1088
        );
        assert_eq!(
            offset_of!(VAEncSequenceParameterBufferH264, va_reserved),
            1116
        );
        assert_eq!(size_of::<VAEncPictureParameterBufferH264>(), 648);
        assert_eq!(offset_of!(VAEncPictureParameterBufferH264, coded_buf), 612);
        assert_eq!(
            offset_of!(VAEncPictureParameterBufferH264, pic_init_qp),
            622
        );
        assert_eq!(offset_of!(VAEncPictureParameterBufferH264, pic_fields), 628);
        assert_eq!(
            offset_of!(VAEncPictureParameterBufferH264, va_reserved),
            632
        );
        assert_eq!(size_of::<VAEncSliceParameterBufferH264>(), 3140);
        assert_eq!(
            offset_of!(VAEncSliceParameterBufferH264, ref_pic_list_0),
            36
        );
        assert_eq!(
            offset_of!(VAEncSliceParameterBufferH264, ref_pic_list_1),
            1188
        );
        assert_eq!(
            offset_of!(VAEncSliceParameterBufferH264, slice_qp_delta),
            3119
        );
        assert_eq!(offset_of!(VAEncSliceParameterBufferH264, va_reserved), 3124);
        assert_eq!(size_of::<VAEncPackedHeaderParameterBuffer>(), 28);
        assert_eq!(size_of::<VAEncMiscParameterRateControl>(), 60);
        assert_eq!(size_of::<VAEncMiscParameterFrameRate>(), 24);
        assert_eq!(size_of::<VAEncMiscParameterHRD>(), 24);
        assert_eq!(size_of::<VAEncMiscParameterBufferMaxFrameSize>(), 20);
        assert_eq!(size_of::<VACodedBufferSegment>(), 48);
        assert_eq!(size_of::<VAImageFormat>(), 48);
        assert_eq!(size_of::<VAImage>(), 120);
        assert_eq!(offset_of!(VAImage, buf), 52);
        assert_eq!(offset_of!(VAImage, data_size), 60);
        assert_eq!(offset_of!(VAImage, pitches), 68);
        assert_eq!(offset_of!(VAImage, offsets), 80);
    }

    struct RbspBitReader<'a> {
        bytes: &'a [u8],
        bit_pos: usize,
    }

    impl<'a> RbspBitReader<'a> {
        fn new(rbsp: &'a [u8]) -> Self {
            Self {
                bytes: rbsp,
                bit_pos: 0,
            }
        }

        fn read_bit(&mut self) -> u32 {
            let byte_idx = self.bit_pos / 8;
            let bit_idx = 7 - (self.bit_pos % 8);
            self.bit_pos += 1;
            u32::from((self.bytes[byte_idx] >> bit_idx) & 1)
        }

        fn read_bits(&mut self, n: usize) -> u32 {
            let mut v = 0u32;
            for _ in 0..n {
                v = (v << 1) | self.read_bit();
            }
            v
        }

        fn read_ue(&mut self) -> u32 {
            let mut zeros = 0usize;
            while self.read_bit() == 0 {
                zeros += 1;
            }
            if zeros == 0 {
                0
            } else {
                ((1u32 << zeros) - 1) + self.read_bits(zeros)
            }
        }
    }

    fn strip_annex_b_and_epb(nalu_with_sc: &[u8]) -> Vec<u8> {
        let start = if nalu_with_sc.starts_with(&[0, 0, 0, 1]) {
            4
        } else if nalu_with_sc.starts_with(&[0, 0, 1]) {
            3
        } else {
            0
        };
        let raw = &nalu_with_sc[start..];
        let mut out = Vec::with_capacity(raw.len());
        let mut zeros = 0u8;
        for &b in raw {
            if zeros == 2 && b == 0x03 {
                zeros = 0;
                continue;
            }
            out.push(b);
            if b == 0 {
                zeros += 1;
            } else {
                zeros = 0;
            }
        }
        out
    }

    #[test]
    fn test_packed_sps_pps_slice_headers_for_1080p_crop_bottom_4() {
        let cands = H264ProfileConfig::candidates();
        assert_eq!(cands[0].va_profile, VA_PROFILE_H264_CONSTRAINED_BASELINE);
        assert_eq!(cands[0].profile_idc, 66);
        assert_eq!(cands[0].constraint_flags, 0xE0);
        assert!(!cands[0].use_cabac);
        assert!(!cands[0].transform_8x8);
        assert_eq!(cands[1].va_profile, VA_PROFILE_H264_MAIN);
        assert_eq!(cands[1].profile_idc, 77);
        assert_eq!(cands[2].va_profile, VA_PROFILE_H264_HIGH);
        assert_eq!(cands[2].profile_idc, 100);

        for profile in cands {
            let (sps, sps_bits) = build_packed_sps(profile, 120, 68, 0, 4, 60);
            assert!(sps.starts_with(&[
                0,
                0,
                0,
                1,
                0x67,
                profile.profile_idc,
                profile.constraint_flags,
                42
            ]));
            assert_eq!(sps_bits as usize, sps.len() * 8);

            // Decode SPS RBSP to verify `log2_max_frame_num_minus4 == 4` (MaxFrameNum = 256)
            // and `log2_max_pic_order_cnt_lsb_minus4 == 6` (MaxPicOrderCntLsb = 1024).
            let rbsp = strip_annex_b_and_epb(&sps);
            let mut r = RbspBitReader::new(&rbsp[4..]); // skip nal_hdr, profile_idc, constraints, level_idc
            assert_eq!(r.read_ue(), 0); // seq_parameter_set_id
            if profile.profile_idc == 100 {
                assert_eq!(r.read_ue(), 1); // chroma_format_idc
                assert_eq!(r.read_ue(), 0); // bit_depth_luma_minus8
                assert_eq!(r.read_ue(), 0); // bit_depth_chroma_minus8
                assert_eq!(r.read_bit(), 0); // qpprime_y_zero_transform_bypass_flag
                assert_eq!(r.read_bit(), 0); // seq_scaling_matrix_present_flag
            }
            assert_eq!(
                r.read_ue(),
                4,
                "log2_max_frame_num_minus4 must be 4 (8-bit frame_num)"
            );
            assert_eq!(r.read_ue(), 0, "pic_order_cnt_type must be 0");
            assert_eq!(
                r.read_ue(),
                6,
                "log2_max_pic_order_cnt_lsb_minus4 must be 6 (10-bit poc_lsb)"
            );
            assert_eq!(r.read_ue(), 1, "max_num_ref_frames must be 1");

            let (pps, pps_bits) = build_packed_pps(profile);
            assert!(pps.starts_with(&[0, 0, 0, 1, 0x68]));
            assert_eq!(pps_bits as usize, pps.len() * 8);

            // Verify ISO/IEC 14496-15 §5.3.3.1.2 `build_avcc_record` across all 3 candidate profiles
            let avcc = build_avcc_record(&sps[4..], &pps[4..], true);
            if profile.profile_idc == 100 {
                assert!(
                    avcc.ends_with(&[0xFD, 0xF8, 0xF8, 0x00, 0x02, 0x00, 0x00, 0x00]),
                    "High Profile avcC must append [0xFD, 0xF8, 0xF8, 0x00] before Apple TV trailer"
                );
            } else {
                assert_eq!(
                    avcc.len(),
                    6 + 2 + (sps.len() - 4) + 1 + 2 + (pps.len() - 4) + 4
                );
                assert!(avcc.ends_with(&[0x02, 0x00, 0x00, 0x00]));
            }

            let (idr_slice, idr_bits) = build_packed_slice_header(profile, true, 0, 1, 0, 0);
            assert!(idr_slice.starts_with(&[0, 0, 0, 1, 0x65]));
            assert!(idr_bits > 40);

            let (p_slice, p_bits) = build_packed_slice_header(profile, false, 200, 1, 400, 0);
            assert!(p_slice.starts_with(&[0, 0, 0, 1, 0x41]));
            assert!(p_bits > 40);
            let p_rbsp = strip_annex_b_and_epb(&p_slice);
            let mut pr = RbspBitReader::new(&p_rbsp[1..]);
            assert_eq!(pr.read_ue(), 0); // first_mb_in_slice
            assert_eq!(pr.read_ue(), 0); // slice_type = P
            assert_eq!(pr.read_ue(), 0); // pic_parameter_set_id
            assert_eq!(pr.read_bits(8), 200); // 8-bit frame_num
            assert_eq!(pr.read_bits(10), 400); // 10-bit pic_order_cnt_lsb
            assert_eq!(pr.read_bit(), 0); // num_ref_idx_active_override_flag
            assert_eq!(pr.read_bit(), 0); // ref_pic_list_modification_flag_l0
            assert_eq!(pr.read_bit(), 0); // adaptive_ref_pic_marking_mode_flag
            if profile.use_cabac {
                assert_eq!(pr.read_ue(), 0); // cabac_init_idc
            }
            assert_eq!(pr.read_ue(), 0); // slice_qp_delta = se(0) -> ue(0)
            assert_eq!(pr.read_ue(), 0); // disable_deblocking_filter_idc
            assert_eq!(pr.read_ue(), 0); // slice_alpha_c0_offset_div2 = se(0) -> ue(0)
            assert_eq!(pr.read_ue(), 0); // slice_beta_offset_div2 = se(0) -> ue(0)
        }
    }

    #[test]
    fn test_vaapi_hardware_smoke_encode_when_render_node_accessible() {
        let cfg = EncoderConfig::new_1080p60();
        let mut enc = match VaApiEncoder::open(cfg) {
            Ok(enc) => enc,
            Err(e) => {
                // Sandbox or headless CI without /dev/dri/renderD128 permission: skip gracefully.
                eprintln!(
                    "[skip] VA-API hardware smoke test skipped (render node unavailable): {e}"
                );
                return;
            }
        };

        // Feed an odd-dimension BGRA window (1137x843) to verify zero-crash letterboxing!
        let odd_w = 1137u32;
        let odd_h = 843u32;
        let mut bgra = vec![0u8; (odd_w * odd_h * 4) as usize];
        for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = (i & 0xFF) as u8;
            px[1] = 0x80;
            px[2] = 0xC0;
            px[3] = 0xFF;
        }
        let frame = CapturedVideoFrame {
            sequence: 0,
            width: odd_w,
            height: odd_h,
            pts_ns: 0,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: bgra,
                stride: odd_w * 4,
            },
        };

        let idr = enc.encode_frame(&frame, true).expect("VA-API IDR encode");
        assert!(idr.is_keyframe);
        assert_eq!((idr.width, idr.height), (1920, 1080));
        assert!(idr.avcc_record.is_some());
        assert!(!idr.avcc_payload.is_empty());

        let rep = enc
            .repeat_last_frame(500_000_000, false)
            .expect("VA-API repeat_last_frame")
            .expect("cached surface exists");
        assert!(!rep.is_keyframe);
        assert!(!rep.avcc_payload.is_empty());
    }

    #[test]
    fn test_vaapi_idle_to_dense_text_scroll_burst_stays_bounded() {
        let cfg = EncoderConfig::new_1080p60();
        let mut enc = match VaApiEncoder::open(cfg) {
            Ok(enc) => enc,
            Err(e) => {
                eprintln!("[skip] VA-API scroll burst test skipped (render node unavailable): {e}");
                return;
            }
        };

        // Build a synthetic 1920x1080 high-contrast dense-text page (simulating Gemini chat dark
        // mode with sharp horizontal glyphs and code blocks), run idle static repeats first to
        // drain HRD, then scroll rapidly across 12 frames including a mid-scroll IDR.
        let w = 1920u32;
        let h = 1080u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        let fill_dense_text = |buf: &mut [u8], scroll_y: u32| {
            for y in 0..h {
                let vy = y.wrapping_add(scroll_y);
                let row_off = (y * w * 4) as usize;
                let text_band = (vy % 24) >= 4 && (vy % 24) <= 16;
                for x in 0..w {
                    let glyph = text_band
                        && ((x.wrapping_mul(17) ^ vy.wrapping_mul(31)) % 7 < 3)
                        && (x % 11 != 0);
                    let v = if glyph { 235u8 } else { 22u8 };
                    let idx = row_off + (x * 4) as usize;
                    buf[idx] = v;
                    buf[idx + 1] = v;
                    buf[idx + 2] = v;
                    buf[idx + 3] = 255;
                }
            }
        };

        fill_dense_text(&mut bgra, 0);
        let init_frame = CapturedVideoFrame {
            sequence: 0,
            width: w,
            height: h,
            pts_ns: 0,
            pixel_format: PixelFormat::Bgra8888,
            buffer: VideoInputBuffer::SystemMemory {
                data: bgra.clone(),
                stride: w * 4,
            },
        };
        let idr0 = enc.encode_frame(&init_frame, true).expect("initial IDR");
        assert!(idr0.avcc_payload.len() < crate::pipeline::VIDEO_RING_SLOT_CAPACITY_BYTES);

        // Simulate 5 seconds of 2 Hz static keepalives while reading
        for i in 1..=10u64 {
            let rep = enc
                .repeat_last_frame(i * 500_000_000, false)
                .expect("idle repeat")
                .expect("cached surface");
            assert!(!rep.avcc_payload.is_empty());
        }

        // Sudden 60 fps scroll burst with dense high-contrast text + mid-scroll IDR
        let mut max_frame_bytes = 0usize;
        for step in 1..=12u32 {
            fill_dense_text(&mut bgra, step * 37);
            let frame = CapturedVideoFrame {
                sequence: u64::from(step),
                width: w,
                height: h,
                pts_ns: 5_000_000_000 + u64::from(step) * 16_666_667,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: bgra.clone(),
                    stride: w * 4,
                },
            };
            let au = enc
                .encode_frame(&frame, step == 6)
                .expect("scroll frame encode");
            max_frame_bytes = max_frame_bytes.max(au.avcc_payload.len());
            assert!(
                au.avcc_payload.len() < crate::pipeline::VIDEO_RING_SLOT_CAPACITY_BYTES,
                "scroll frame {step} size {} exceeded ring slot capacity",
                au.avcc_payload.len()
            );
        }
        assert!(max_frame_bytes > 0);
    }

    #[test]
    fn test_vaapi_145_consecutive_frames_across_poc_boundaries_and_compact_static_repeats() {
        let mut cfg = EncoderConfig::new_1080p60();
        // Set GOP > 520 so a single P-frame chain runs continuously across former Frame 16 (`frame_num`),
        // Frame 32 (`poc_lsb = 64`), Frame 256 (`8`-bit `frame_num` wraparound), and Frame 512
        // (`10`-bit `poc_lsb = 1024 -> 0` wraparound with unwrapped monotonic `full_poc = 1024`)!
        cfg.gop_size = 600;
        let mut enc = match VaApiEncoder::open(cfg) {
            Ok(enc) => enc,
            Err(e) => {
                eprintln!("[skip] VA-API 145-frame regression test skipped (render node unavailable): {e}");
                return;
            }
        };

        assert_eq!(
            enc.profile.va_profile, VA_PROFILE_H264_CONSTRAINED_BASELINE,
            "renderD128 must select Constrained Baseline first for zero-reorder tvOS VideoToolbox decode"
        );
        assert_eq!(enc.profile.profile_idc, 66);
        assert!(!enc.profile.use_cabac);

        let w = 1280u32;
        let h = 720u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = ((i * 7) & 0xFF) as u8;
            px[1] = ((i / 1280) & 0xFF) as u8;
            px[2] = 0x38;
            px[3] = 0xFF;
        }
        let init_frame = CapturedVideoFrame {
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

        let check_pure_vcl_avcc = |payload: &[u8], expect_idr: bool| {
            assert!(payload.len() >= 5);
            let mut pos = 0usize;
            let mut saw_vcl = false;
            while pos < payload.len() {
                assert!(pos + 4 <= payload.len(), "truncated AVCC length prefix");
                let nlen = u32::from_be_bytes([
                    payload[pos],
                    payload[pos + 1],
                    payload[pos + 2],
                    payload[pos + 3],
                ]) as usize;
                pos += 4;
                assert!(
                    nlen > 0 && pos + nlen <= payload.len(),
                    "invalid AVCC NALU length {nlen}"
                );
                let nal_type = payload[pos] & 0x1F;
                assert!(
                    matches!(nal_type, 1..=5),
                    "non-VCL NALU type {nal_type} leaked into AVCC payload!"
                );
                if expect_idr {
                    assert_eq!(nal_type, 5);
                } else {
                    assert_ne!(nal_type, 5);
                }
                saw_vcl = true;
                pos += nlen;
            }
            assert!(saw_vcl);
        };

        let idr = enc.encode_frame(&init_frame, true).expect("initial IDR");
        assert!(idr.is_keyframe);
        check_pure_vcl_avcc(&idr.avcc_payload, true);

        // Encode 520 consecutive static P-frame repeats (`frames 1..=520`), crossing Frame 16, 32, 64,
        // 128, Frame 256 (`8`-bit `frame_num` wrap), and Frame 512 (`10`-bit `poc_lsb` wrap)!
        let mut steady_repeat_sizes = Vec::with_capacity(520);
        for idx in 1..=520u64 {
            let rep = enc
                .repeat_last_frame(idx * 100_000_000, false)
                .unwrap_or_else(|e| panic!("VA-API failed at frame {idx}: {e}"))
                .expect("cached surface");
            assert!(!rep.is_keyframe, "unexpected IDR at frame {idx}");
            check_pure_vcl_avcc(&rep.avcc_payload, false);
            if idx >= 5 {
                steady_repeat_sizes.push(rep.avcc_payload.len());
            }
        }
        assert_eq!(enc.frames_since_idr, 521);
        assert_eq!(enc.frame_num, 521 & 0xFF);
        assert_eq!(enc.poc_lsb, (521 * 2) & 0x3FF);
        assert_eq!(enc.last_ref_pic.top_field_order_cnt, 520 * 2);
        assert_eq!(enc.last_ref_pic.bottom_field_order_cnt, 520 * 2);

        // With `disable_bit_stuffing = 1` + `0x0C` filler stripping, steady static P-frames must be
        // ultra-compact (`< 2048` bytes instead of `~29,166` bytes of CBR filler stuffing!).
        let max_steady_bytes = steady_repeat_sizes.iter().copied().max().unwrap_or(0);
        assert!(
            max_steady_bytes < 2048,
            "static repeat P-frame bloated to {max_steady_bytes} bytes (expected < 2048 bytes without bit stuffing)"
        );
    }

    #[test]
    fn test_vaapi_rate_control_params_clamping_and_flags() {
        use super::super::{MAX_ENCODER_BITRATE_BPS, MIN_ENCODER_BITRATE_BPS};

        let cbr_init = build_rate_control_params(VA_RC_CBR, 14_000_000, 60, false);
        assert_eq!(cbr_init.rate_control.bits_per_second, 14_000_000);
        assert_eq!(cbr_init.rate_control.target_percentage, 100);
        assert_eq!(cbr_init.rate_control.window_size, 250);
        assert_eq!(
            cbr_init.rate_control.rc_flags,
            VA_RC_FLAG_DISABLE_BIT_STUFFING
        );
        assert_eq!(cbr_init.frame_rate.framerate, 60);
        assert_eq!(cbr_init.hrd.buffer_size, 3_500_000);
        assert_eq!(cbr_init.hrd.initial_buffer_fullness, 1_750_000);
        assert_eq!(cbr_init.max_frame_size.max_frame_size, 2_800_000);

        let vbr_update = build_rate_control_params(VA_RC_VBR, 4_000_000, 30, true);
        assert_eq!(vbr_update.rate_control.bits_per_second, 4_000_000);
        assert_eq!(vbr_update.rate_control.target_percentage, 85);
        assert_eq!(
            vbr_update.rate_control.rc_flags,
            VA_RC_FLAG_DISABLE_BIT_STUFFING | VA_RC_FLAG_RESET
        );
        assert_eq!(vbr_update.frame_rate.framerate, 30);
        assert_eq!(vbr_update.hrd.buffer_size, 1_000_000);
        assert_eq!(vbr_update.hrd.initial_buffer_fullness, 500_000);
        assert_eq!(vbr_update.max_frame_size.max_frame_size, 800_000);

        let low_clamped = build_rate_control_params(VA_RC_CBR, 10_000, 0, true);
        assert_eq!(
            low_clamped.rate_control.bits_per_second,
            MIN_ENCODER_BITRATE_BPS
        );
        assert_eq!(low_clamped.frame_rate.framerate, 1);
        assert_eq!(low_clamped.hrd.buffer_size, 125_000);
        assert_eq!(low_clamped.max_frame_size.max_frame_size, 400_000);

        let high_clamped = build_rate_control_params(VA_RC_CBR, 90_000_000, 120, false);
        assert_eq!(
            high_clamped.rate_control.bits_per_second,
            MAX_ENCODER_BITRATE_BPS
        );
        assert_eq!(high_clamped.frame_rate.framerate, 60);
        assert_eq!(high_clamped.hrd.buffer_size, MAX_ENCODER_BITRATE_BPS / 4);
    }

    #[test]
    fn test_vaapi_dynamic_update_bitrate_mid_gop_when_render_node_accessible() {
        use super::super::{MAX_ENCODER_BITRATE_BPS, MIN_ENCODER_BITRATE_BPS};

        let cfg = EncoderConfig::new_1080p60();
        let mut enc = match VaApiEncoder::open(cfg) {
            Ok(enc) => enc,
            Err(e) => {
                eprintln!(
                    "[skip] VA-API dynamic bitrate test skipped (render node unavailable): {e}"
                );
                return;
            }
        };

        assert_eq!(enc.current_bitrate_bps(), 14_000_000);
        assert!(!enc.bitrate_update_pending);
        let initial_avcc = enc
            .avcc_record()
            .expect("VA-API avcC ready on open")
            .to_vec();

        // No-op when bitrate is unchanged
        enc.update_bitrate(14_000_000).expect("no-op same bitrate");
        assert!(!enc.bitrate_update_pending);

        let w = 1280u32;
        let h = 720u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        let fill_motion = |buf: &mut [u8], step: u32| {
            for y in 0..h {
                let row = (y * w * 4) as usize;
                let vy = y.wrapping_add(step * 19);
                for x in 0..w {
                    let vx = x.wrapping_add(step * 13);
                    let p = row + (x * 4) as usize;
                    buf[p] = ((vx.wrapping_mul(7) ^ vy.wrapping_mul(11)) & 0xFF) as u8;
                    buf[p + 1] = ((vx.wrapping_add(vy * 3)) & 0xFF) as u8;
                    buf[p + 2] = ((vy.wrapping_mul(5)) & 0xFF) as u8;
                    buf[p + 3] = 0xFF;
                }
            }
        };

        let mut annex_b = Vec::new();
        let push_avcc_to_annex_b = |out: &mut Vec<u8>, au: &EncodedAccessUnit| {
            if let Some(avcc) = au.avcc_record.as_deref() {
                let sps_len = u16::from_be_bytes([avcc[6], avcc[7]]) as usize;
                let sps_end = 8 + sps_len;
                let pps_len = u16::from_be_bytes([avcc[sps_end + 1], avcc[sps_end + 2]]) as usize;
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(&avcc[8..sps_end]);
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(&avcc[sps_end + 3..sps_end + 3 + pps_len]);
            }
            let mut pos = 0usize;
            while pos < au.avcc_payload.len() {
                let nlen = u32::from_be_bytes([
                    au.avcc_payload[pos],
                    au.avcc_payload[pos + 1],
                    au.avcc_payload[pos + 2],
                    au.avcc_payload[pos + 3],
                ]) as usize;
                pos += 4;
                assert!(nlen > 0 && pos + nlen <= au.avcc_payload.len());
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(&au.avcc_payload[pos..pos + nlen]);
                pos += nlen;
            }
        };

        let mut frame_seq = 0u64;
        let encode_step = |enc: &mut VaApiEncoder,
                           buf: &mut Vec<u8>,
                           seq: &mut u64,
                           force_idr: bool|
         -> EncodedAccessUnit {
            fill_motion(buf, *seq as u32);
            let frame = CapturedVideoFrame {
                sequence: *seq,
                width: w,
                height: h,
                pts_ns: *seq * 16_666_667,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: buf.clone(),
                    stride: w * 4,
                },
            };
            *seq += 1;
            enc.encode_frame(&frame, force_idr)
                .expect("VA-API encode step")
        };

        // 1. Encode initial IDR + 3 P-frames at 14 Mbps
        let au0 = encode_step(&mut enc, &mut bgra, &mut frame_seq, true);
        assert!(au0.is_keyframe);
        push_avcc_to_annex_b(&mut annex_b, &au0);
        for _ in 0..3 {
            let au = encode_step(&mut enc, &mut bgra, &mut frame_seq, false);
            assert!(!au.is_keyframe);
            push_avcc_to_annex_b(&mut annex_b, &au);
        }

        // 2. Dynamically drop bitrate mid-GOP via trait method (no forced IDR, no context teardown)
        let prev_context = enc.enc_context;
        {
            let dyn_enc: &mut dyn H264VideoEncoder = &mut enc;
            dyn_enc
                .update_bitrate(2_000_000)
                .expect("mid-GOP drop to 2 Mbps");
        }
        assert_eq!(enc.current_bitrate_bps(), 2_000_000);
        assert_eq!(
            enc.enc_context, prev_context,
            "VAContext must not be recreated"
        );
        if enc.rate_control == VA_RC_CBR || enc.rate_control == VA_RC_VBR {
            assert!(enc.bitrate_update_pending);
        }

        let p_after_drop = encode_step(&mut enc, &mut bgra, &mut frame_seq, false);
        assert!(!p_after_drop.is_keyframe);
        assert!(
            !enc.bitrate_update_pending,
            "pending flag must clear after encode"
        );
        assert_eq!(
            enc.avcc_record().expect("avcC intact"),
            initial_avcc.as_slice(),
            "SPS/PPS/avcC must remain uncorrupted across bitrate updates"
        );
        push_avcc_to_annex_b(&mut annex_b, &p_after_drop);

        for _ in 0..3 {
            let au = encode_step(&mut enc, &mut bgra, &mut frame_seq, false);
            assert!(!au.is_keyframe);
            push_avcc_to_annex_b(&mut annex_b, &au);
        }

        // 3. Step back up to 10 Mbps mid-GOP, encode P-frames + forced IDR + clamping bounds
        enc.update_bitrate(10_000_000).expect("step up to 10 Mbps");
        assert_eq!(enc.current_bitrate_bps(), 10_000_000);
        let p_after_up = encode_step(&mut enc, &mut bgra, &mut frame_seq, false);
        assert!(!p_after_up.is_keyframe);
        assert!(!enc.bitrate_update_pending);
        push_avcc_to_annex_b(&mut annex_b, &p_after_up);

        enc.update_bitrate(100_000).expect("clamp below min");
        assert_eq!(enc.current_bitrate_bps(), MIN_ENCODER_BITRATE_BPS);
        let idr_low = encode_step(&mut enc, &mut bgra, &mut frame_seq, true);
        assert!(idr_low.is_keyframe);
        push_avcc_to_annex_b(&mut annex_b, &idr_low);

        enc.update_bitrate(99_000_000).expect("clamp above max");
        assert_eq!(enc.current_bitrate_bps(), MAX_ENCODER_BITRATE_BPS);
        let p_high = encode_step(&mut enc, &mut bgra, &mut frame_seq, false);
        assert!(!p_high.is_keyframe);
        push_avcc_to_annex_b(&mut annex_b, &p_high);

        // 4. Verify the entire multi-bitrate bitstream decodes cleanly with `ffmpeg` when installed
        if let Ok(mut child) = std::process::Command::new("ffmpeg")
            .args([
                "-v", "error", "-f", "h264", "-i", "pipe:0", "-f", "null", "-",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                stdin.write_all(&annex_b).expect("write VA-API h264 stream");
            }
            let out = child.wait_with_output().expect("wait ffmpeg");
            assert!(
                out.status.success(),
                "ffmpeg decode failed across VA-API bitrate updates: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.stderr.is_empty(),
                "ffmpeg reported decode errors across VA-API bitrate updates: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
