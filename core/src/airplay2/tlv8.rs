// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! HomeKit Accessory Protocol (HAP) TLV8 encoder/decoder and OPACK `ScreenCapture` ACL token.

use std::collections::BTreeMap;

use crate::error::CoreError;

/// HomeKit Accessory Protocol (HAP) TLV8 tag identifiers.
pub const TLV_METHOD: u8 = 0x00;
pub const TLV_IDENTIFIER: u8 = 0x01;
pub const TLV_SALT: u8 = 0x02;
pub const TLV_PUBLIC_KEY: u8 = 0x03;
pub const TLV_PROOF: u8 = 0x04;
pub const TLV_ENCRYPTED_DATA: u8 = 0x05;
pub const TLV_STATE: u8 = 0x06;
pub const TLV_ERROR: u8 = 0x07;
pub const TLV_RETRY_DELAY: u8 = 0x08;
pub const TLV_CERTIFICATE: u8 = 0x09;
pub const TLV_SIGNATURE: u8 = 0x0A;
pub const TLV_PERMISSIONS: u8 = 0x0B;
pub const TLV_FRAGMENT_DATA: u8 = 0x0C;
pub const TLV_FRAGMENT_LAST: u8 = 0x0D;
/// Mandatory AirPlay 2 OPACK ScreenCapture ACL token tag in Pair-Setup M5.
pub const TLV_ACL: u8 = 0x12;
/// HomeKit pairing flags (`0x00000010` = transient PIN `"3939"` mode).
pub const TLV_FLAGS: u8 = 0x13;
pub const TLV_SEPARATOR: u8 = 0xFF;

/// HAP pairing methods (`TLV_METHOD`).
pub const METHOD_PAIR_SETUP: u8 = 0x00;
pub const METHOD_PAIR_SETUP_WITH_AUTH: u8 = 0x01;
pub const METHOD_PAIR_VERIFY: u8 = 0x02;

/// HomeKit pairing flag bit for transient pairing (`PIN = "3939"`, M1–M4 only).
pub const PAIRING_FLAG_TRANSIENT: u32 = 0x0000_0010;

/// HAP TLV8 error codes (`TLV_ERROR`).
pub const TLV_ERR_UNKNOWN: u8 = 0x01;
pub const TLV_ERR_AUTHENTICATION: u8 = 0x02;
pub const TLV_ERR_BACKOFF: u8 = 0x03;
pub const TLV_ERR_MAX_PEERS: u8 = 0x04;
pub const TLV_ERR_MAX_TRIES: u8 = 0x05;
pub const TLV_ERR_UNAVAILABLE: u8 = 0x06;
pub const TLV_ERR_BUSY: u8 = 0x07;

/// Single TLV8 record to serialize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvItem {
    pub tag: u8,
    pub value: Vec<u8>,
}

impl TlvItem {
    pub fn new(tag: u8, value: impl Into<Vec<u8>>) -> Self {
        Self {
            tag,
            value: value.into(),
        }
    }

    pub fn byte(tag: u8, v: u8) -> Self {
        Self {
            tag,
            value: vec![v],
        }
    }
}

/// Encodes a sequence of [`TlvItem`]s into HomeKit HAP TLV8 wire bytes.
///
/// Values exceeding `255` bytes (such as 384-byte RFC 5054 SRP public keys) are automatically
/// fragmented into contiguous `<= 255`-byte chunks sharing the same tag byte.
pub fn encode_tlv8(items: &[TlvItem]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        if item.value.is_empty() {
            out.push(item.tag);
            out.push(0);
            continue;
        }
        for chunk in item.value.chunks(255) {
            out.push(item.tag);
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
    }
    out
}

/// Decodes a HomeKit HAP TLV8 byte slice into a map of `tag -> coalesced bytes`.
///
/// Contiguous fragmented chunks sharing the same tag (e.g., 255 + 129 bytes for a 384-byte SRP key)
/// are concatenated in order.
pub fn decode_tlv8(data: &[u8]) -> Result<BTreeMap<u8, Vec<u8>>, CoreError> {
    let mut map: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    let mut pos = 0usize;

    while pos < data.len() {
        if pos + 2 > data.len() {
            return Err(CoreError::ProtocolParse(format!(
                "truncated TLV8 header at offset {pos} (total len={})",
                data.len()
            )));
        }
        let tag = data[pos];
        let len = data[pos + 1] as usize;
        pos += 2;

        if pos + len > data.len() {
            return Err(CoreError::ProtocolParse(format!(
                "truncated TLV8 value for tag 0x{tag:02x}: need {len} bytes at offset {pos}, have {}",
                data.len() - pos
            )));
        }
        let val = &data[pos..pos + len];
        pos += len;

        if tag == TLV_SEPARATOR {
            continue;
        }
        map.entry(tag).or_default().extend_from_slice(val);
    }

    Ok(map)
}

/// Returns the mandatory 26-byte OPACK ACL token for `{"com.apple.ScreenCapture": true}`
/// transmitted under `Tag 0x12` (`TLV_ACL`) inside Pair-Setup M5.
///
/// Layout:
/// - `[0]`: `0xE1` (1-entry OPACK dictionary)
/// - `[1]`: `0x57` (OPACK string header `0x40 | 23`)
/// - `[2..25]`: `"com.apple.ScreenCapture"` (23 ASCII bytes)
/// - `[25]`: `0x01` (OPACK boolean `true`)
pub fn screen_capture_acl_opack() -> Vec<u8> {
    let mut out = Vec::with_capacity(26);
    out.push(0xE1);
    out.push(0x57);
    out.extend_from_slice(b"com.apple.ScreenCapture");
    out.push(0x01);
    out
}

/// Human-readable description of a HAP `TLV_ERROR` (`0x07`) code.
pub fn describe_tlv_error(code: u8) -> &'static str {
    match code {
        TLV_ERR_UNKNOWN => "Unknown (0x01)",
        TLV_ERR_AUTHENTICATION => "Authentication failed (0x02)",
        TLV_ERR_BACKOFF => "Backoff required (0x03)",
        TLV_ERR_MAX_PEERS => "MaxPeers reached (0x04)",
        TLV_ERR_MAX_TRIES => "MaxTries exceeded (0x05)",
        TLV_ERR_UNAVAILABLE => "Unavailable (0x06)",
        TLV_ERR_BUSY => "Busy (0x07)",
        _ => "Unrecognized HAP error",
    }
}
