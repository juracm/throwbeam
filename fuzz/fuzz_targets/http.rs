// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use libfuzzer_sys::fuzz_target;
use throwbeam_core::{parse_get_info_http_message, HttpByteDecoder};

fuzz_target!(|data: &[u8]| {
    // 1. Single-shot feed
    let mut decoder = HttpByteDecoder::new();
    if decoder.try_feed(data).is_ok() {
        for _ in 0..16 {
            match decoder.next_message() {
                Ok(Some(msg)) => {
                    let _ =
                        parse_get_info_http_message(&msg, IpAddr::V4(Ipv4Addr::LOCALHOST), 7000);
                }
                Ok(None) | Err(_) => break,
            }
        }
    }

    // 2. Fragmented streaming feed driven by leading byte chunk size
    if let Some((&first, rest)) = data.split_first() {
        let chunk_len = usize::from(first % 64) + 1;
        let mut streamed = HttpByteDecoder::new();
        for chunk in rest.chunks(chunk_len) {
            if streamed.try_feed(chunk).is_err() {
                break;
            }
            for _ in 0..8 {
                match streamed.next_message() {
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
});
