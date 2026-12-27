// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unified error definitions ([`CoreError`]) for the `throwbeam_core` protocol and transport engine.

use thiserror::Error;

/// Unified error type for `throwbeam-core` core engine operations.
#[derive(Debug, Clone, Error)]
pub enum CoreError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("wire protocol parse error: {0}")]
    ProtocolParse(String),

    #[error("binary plist parse error: {0}")]
    BinaryPlist(String),

    #[error("network I/O error: {0}")]
    Network(String),

    #[error("capture error: {0}")]
    Capture(String),

    #[error("video/audio encode error: {0}")]
    Encode(String),

    #[error("ring buffer full (capacity={capacity})")]
    RingBufferFull { capacity: usize },

    #[error("unsupported operation or state: {0}")]
    Unsupported(String),

    #[error("pairing failed: {0}")]
    PairingFailed(String),

    #[error("receiver identity verification mismatch: {0}")]
    IdentityVerificationMismatch(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("RTSP error {status}: {message}")]
    RtspStatus { status: u16, message: String },
}

impl From<std::io::Error> for CoreError {
    fn from(err: std::io::Error) -> Self {
        CoreError::Network(err.to_string())
    }
}
