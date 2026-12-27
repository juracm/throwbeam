// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use throwbeam_core::{unpack_ntp_time_announce, unpack_ptp_time_announce, TimingClock};

fuzz_target!(|data: &[u8]| {
    let _ = unpack_ptp_time_announce(data);
    let _ = unpack_ntp_time_announce(data);

    // Exercise RTSP header timestamp discipline parser on arbitrary UTF-8 header values.
    if let Ok(text) = std::str::from_utf8(data) {
        let mut lines = text.lines();
        let mut hdrs = BTreeMap::new();
        if let Some(ts) = lines.next() {
            hdrs.insert(
                "x-apple-requestreceivedtimestamp".to_string(),
                ts.to_string(),
            );
        }
        if let Some(proc_ms) = lines.next() {
            hdrs.insert("x-apple-processingtime".to_string(), proc_ms.to_string());
        }
        let clock = TimingClock::new(0, 0);
        let _ = clock.observe_rtsp_headers_at(&hdrs, Some(1_000_000), 5_000_000);
    }
});
