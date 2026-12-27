// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use libfuzzer_sys::fuzz_target;
use throwbeam_core::discovery::decode_dns_name;
use throwbeam_core::{parse_mdns_response_packet, MdnsRecordCache};

fuzz_target!(|data: &[u8]| {
    let fallback_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let _ = parse_mdns_response_packet(data, fallback_ip);
    let _ = decode_dns_name(data, 0);

    // Exercise multi-packet cache merging and record-cap enforcement.
    let split = data.len() / 2;
    let mut cache = MdnsRecordCache::new();
    let _ = cache.ingest_packet(&data[..split], fallback_ip);
    let _ = cache.ingest_packet(&data[split..], fallback_ip);
    let _ = cache.materialize_devices();
});
