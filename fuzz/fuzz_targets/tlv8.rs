// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use libfuzzer_sys::fuzz_target;
use throwbeam_core::{decode_tlv8, encode_tlv8, TlvItem};

fuzz_target!(|data: &[u8]| {
    if let Ok(decoded) = decode_tlv8(data) {
        let items: Vec<TlvItem> = decoded
            .into_iter()
            .map(|(tag, value)| TlvItem::new(tag, value))
            .collect();
        let reencoded = encode_tlv8(&items);
        let _ = decode_tlv8(&reencoded);
    }
});
