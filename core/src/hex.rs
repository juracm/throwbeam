// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Dependency-free hexadecimal encoding and fixed/variable-length decoding utilities.

/// Encodes a byte slice as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hex string into an exact fixed-size byte array `[u8; N]`.
pub fn decode_hex_exact<const N: usize>(hex_str: &str) -> Result<[u8; N], String> {
    let vec = decode_hex_vec(hex_str)?;
    if vec.len() != N {
        return Err(format!("expected {} bytes, got {}", N, vec.len()));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&vec);
    Ok(arr)
}

/// Decodes an even-length hexadecimal string into a `Vec<u8>`.
pub fn decode_hex_vec(hex_str: &str) -> Result<Vec<u8>, String> {
    let s = hex_str.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd hex string length: {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character '{}'", b as char)),
    }
}
