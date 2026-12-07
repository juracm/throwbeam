// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! No-op NVENC H.264 encoder backend stub.
//!
//! Preserves the [`super::H264VideoEncoder`] trait boundary for future NVIDIA NVENC support
//! without shipping unverified `libnvidia-encode.so.1` FFI bindings.

use throwbeam_core::CoreError;

use crate::LinuxCodecBackend;

use super::{CapturedVideoFrame, EncodedAccessUnit, EncoderConfig, H264VideoEncoder};

/// No-op NVENC trait stub.
///
/// Keeps the `H264VideoEncoder` backend boundary intact for future NVIDIA hosts while shipping
/// zero untested NVENC FFI (`libnvidia-encode.so.1` is absent on Ubuntu Wayland / Intel Gen Graphics hosts).
pub struct NvencStubEncoder {
    width: u32,
    height: u32,
}

impl NvencStubEncoder {
    pub fn open(cfg: EncoderConfig) -> Result<Self, CoreError> {
        let _ = cfg.even_dimensions();
        Err(CoreError::Unsupported(
            "NVENC runtime backend is a stub (libnvidia-encode.so.1 not enabled on this host)"
                .to_string(),
        ))
    }
}

impl H264VideoEncoder for NvencStubEncoder {
    fn backend(&self) -> LinuxCodecBackend {
        LinuxCodecBackend::NvencHardware
    }

    fn canvas_dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn avcc_record(&self) -> Option<&[u8]> {
        None
    }

    fn encode_frame(
        &mut self,
        _frame: &CapturedVideoFrame,
        _force_idr: bool,
    ) -> Result<EncodedAccessUnit, CoreError> {
        Err(CoreError::Unsupported(
            "NVENC runtime backend is a stub".to_string(),
        ))
    }

    fn repeat_last_frame(
        &mut self,
        _pts_ns: u64,
        _force_idr: bool,
    ) -> Result<Option<EncodedAccessUnit>, CoreError> {
        Ok(None)
    }
}
