// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use libfuzzer_sys::fuzz_target;
use throwbeam_core::{
    decode_dmap_listing, encode_dmap_listing, sanitize_dmap_string, validate_artwork_payload,
    NowPlayingMetadata, PlaybackProgress, MIME_IMAGE_JPEG, MIME_IMAGE_PNG,
};

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz DMAP mlit wire decoder + round-trip encoder.
    if let Ok(decoded) = decode_dmap_listing(data) {
        let reencoded = encode_dmap_listing(&decoded);
        let _ = decode_dmap_listing(&reencoded);
    }

    // 2. Fuzz UTF-8 metadata sanitization, DMAP encoding, and text/parameters progress parser.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = sanitize_dmap_string(text);

        if let Ok(progress) = PlaybackProgress::parse_parameter(text) {
            let formatted = progress.format_parameter();
            let _ = PlaybackProgress::parse_parameter(&formatted);
        }

        let mut lines = text.lines();
        let title = lines.next().unwrap_or("");
        let mut meta = NowPlayingMetadata::new(title);
        if let Some(artist) = lines.next() {
            meta = meta.with_artist(artist);
        }
        if let Some(album) = lines.next() {
            meta = meta.with_album(album);
        }
        let encoded = encode_dmap_listing(&meta);
        let _ = decode_dmap_listing(&encoded);
    }

    // 3. Fuzz artwork MIME/size validation gate.
    let _ = validate_artwork_payload(MIME_IMAGE_PNG, data);
    let _ = validate_artwork_payload(MIME_IMAGE_JPEG, data);
});
