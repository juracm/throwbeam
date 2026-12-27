// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use libfuzzer_sys::fuzz_target;
use throwbeam_core::{encode_bplist, parse_bplist};

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = parse_bplist(data) {
        let reencoded = encode_bplist(&value);
        let _ = parse_bplist(&reencoded);
    }
});
