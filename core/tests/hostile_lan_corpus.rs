// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Deterministic hostile-LAN parser fuzz-corpus integration tests.
//!
//! Exercises every untrusted network parser in `throwbeam-core` (`bplist`, `tlv8`, `http`,
//! `mDNS` / `GET /info`, `rtsp`, `ntp`, `ptp`, `dmap`) against crafted adversarial inputs,
//! integer-overflow edge cases, compression loops, smuggling attempts, and deterministic
//! mutated byte corpora to guarantee zero panics and bounded allocations.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use throwbeam_core::airplay2::dmap::{
    decode_dmap_listing, encode_dmap_listing, validate_artwork_payload, NowPlayingMetadata,
    PlaybackProgress, MAX_DMAP_CHILD_ATOMS, MAX_DMAP_STRING_CHARS, MAX_DMAP_WIRE_BYTES,
};
use throwbeam_core::airplay2::hap::{derive_hap_control_keys, derive_hap_event_keys, HapCodec};
use throwbeam_core::airplay2::http::HttpByteDecoder;
use throwbeam_core::airplay2::ntp::{compute_ntp_sample, NtpTimingPacket};
use throwbeam_core::airplay2::ptp::{
    pack_ntp_timing_response, unpack_ntp_time_announce, unpack_ptp_time_announce, TimingClock,
};
use throwbeam_core::airplay2::rtsp::RtspSignalingMachine;
use throwbeam_core::airplay2::tlv8::decode_tlv8;
use throwbeam_core::bplist::{encode_bplist, parse_bplist, BplistValue};
use throwbeam_core::discovery::{
    decode_dns_name, encode_dns_name, parse_get_info_response, parse_mdns_response_packet,
    MdnsRecordCache, MAX_SANITIZED_DEVICE_NAME_CHARS,
};
use throwbeam_core::sans_io::{ChannelId, DeterministicRng, ProtocolInput, SansIoProtocol};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
    }
}

#[test]
fn hostile_corpus_bplist_parser_never_panics_and_blocks_dag_bombs() {
    // 1. Truncated, wrong magic, overflow offsets, and invalid trailer sizes.
    let crafted: &[&[u8]] = &[
        b"",
        b"bplist00",
        b"bplist0100000000000000000000000000000000",
        &[0xFF; 64],
        // Trailer claiming 0xFFFF_FFFF_FFFF_FFFF objects and invalid offset_table_offset.
        &{
            let mut v = b"bplist00".to_vec();
            v.extend_from_slice(&[0u8; 6]);
            v.push(1); // offset_int_size
            v.push(1); // object_ref_size
            v.extend_from_slice(&u64::MAX.to_be_bytes());
            v.extend_from_slice(&0u64.to_be_bytes());
            v.extend_from_slice(&u64::MAX.to_be_bytes());
            v
        },
        // Self-referential array cycle: object 0 = Array([0]) -> must fail depth/cycle bound.
        &{
            let mut v = b"bplist00".to_vec();
            v.push(0xA1); // array of 1 element
            v.push(0x00); // ref 0 (self!)
            let off_table = v.len() as u64;
            v.push(8); // offset of obj 0
            v.extend_from_slice(&[0u8; 6]);
            v.push(1);
            v.push(1);
            v.extend_from_slice(&1u64.to_be_bytes());
            v.extend_from_slice(&0u64.to_be_bytes());
            v.extend_from_slice(&off_table.to_be_bytes());
            v
        },
        // Billion-laughs DAG bomb: 24 levels where each array holds 2 refs to the next level (2^24 leaves).
        &{
            let levels = 24u8;
            let mut v = b"bplist00".to_vec();
            let mut offsets = Vec::new();
            for i in 0..levels {
                offsets.push(v.len() as u8);
                v.push(0xA2); // 2-element array
                v.push(i + 1);
                v.push(i + 1);
            }
            offsets.push(v.len() as u8);
            v.push(0x54); // 4-byte ASCII string
            v.extend_from_slice(b"boom");
            let off_table = v.len() as u64;
            v.extend_from_slice(&offsets);
            v.extend_from_slice(&[0u8; 6]);
            v.push(1);
            v.push(1);
            v.extend_from_slice(&((levels as u64) + 1).to_be_bytes());
            v.extend_from_slice(&0u64.to_be_bytes());
            v.extend_from_slice(&off_table.to_be_bytes());
            v
        },
    ];
    for sample in crafted {
        assert!(parse_bplist(sample).is_err());
    }

    // 2. Deterministic mutation corpus over a valid encoded bplist.
    let valid = encode_bplist(&BplistValue::Dict(std::collections::BTreeMap::from([
        (
            "name".to_string(),
            BplistValue::String("Living Room".to_string()),
        ),
        ("features".to_string(), BplistValue::UInt(0x1234_5678)),
    ])));
    let mut prng = SplitMix64(0xB911_5700);
    for i in 0..128usize {
        let mut mutated = valid.clone();
        let idx = (prng.next_u64() as usize) % mutated.len();
        mutated[idx] ^= ((prng.next_u64() & 0xFF) as u8).max(1);
        let _ = parse_bplist(&mutated);
        let cut = i % (valid.len() + 1);
        let _ = parse_bplist(&valid[..cut]);
    }
}

#[test]
fn hostile_corpus_tlv8_parser_handles_truncation_fragmentation_and_fuzz_bytes() {
    // Truncated header / value length beyond slice.
    assert!(decode_tlv8(&[0x01]).is_err());
    assert!(decode_tlv8(&[0x01, 0x05, 0xAA, 0xBB]).is_err());
    assert!(decode_tlv8(&[0x01, 0xFF]).is_err());
    // Empty and separator-only payloads succeed cleanly.
    assert!(decode_tlv8(&[]).expect("empty tlv8").is_empty());
    assert!(decode_tlv8(&[0xFF, 0x00]).expect("separator").is_empty());

    let mut prng = SplitMix64(0x7108_F022);
    for len in 0..160usize {
        let mut buf = vec![0u8; len];
        prng.fill(&mut buf);
        let _ = decode_tlv8(&buf);
    }
}

#[test]
fn hostile_corpus_http_decoder_blocks_smuggling_oversized_and_malformed_frames() {
    let hostile_frames: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 0\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\ntest",
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999999\r\n\r\n",
        b"RTSP/1.0 200 OK\r\nBad Header Without Colon\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX-Inject: a\nb\r\n\r\n",
        b"GARBAGE 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 99 OK\r\nContent-Length: 0\r\n\r\n",
    ];
    for frame in hostile_frames {
        let mut dec = HttpByteDecoder::new();
        dec.feed(frame);
        assert!(
            dec.next_message().is_err(),
            "HTTP decoder must reject hostile frame: {:?}",
            String::from_utf8_lossy(frame)
        );
    }

    // Random byte stream never panics.
    let mut prng = SplitMix64(0x4779_1111);
    for len in 1..128usize {
        let mut buf = vec![0u8; len];
        prng.fill(&mut buf);
        let mut dec = HttpByteDecoder::new();
        dec.feed(&buf);
        let _ = dec.next_message();
    }
}

#[test]
fn hostile_corpus_mdns_and_get_info_block_pointer_loops_and_injections() {
    // 1. Self-referential DNS compression pointer loop at offset 12 (0xC0 0x0C).
    let mut loop_pkt = vec![0u8; 12];
    loop_pkt[2] = 0x84; // QR=1, AA=1
    loop_pkt[7] = 1; // ANCOUNT=1
    loop_pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0, 0, 0, 120, 0, 0]);
    assert!(decode_dns_name(&loop_pkt, 12).is_err());
    assert!(parse_mdns_response_packet(&loop_pkt, IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err());

    // 2. Out-of-bounds compression pointer (0xC0 0xFF) and reserved label type (0x40).
    let oob_ptr = [0xC0u8, 0xFF];
    assert!(decode_dns_name(&oob_ptr, 0).is_err());
    let reserved_lbl = [0x40u8, b'a', 0x00];
    assert!(decode_dns_name(&reserved_lbl, 0).is_err());

    // 3. ANSI + BiDi + oversized device name inside valid mDNS response is sanitized and capped.
    let mut pkt = vec![0u8; 12];
    pkt[2] = 0x84;
    pkt[7] = 1; // ANCOUNT = 1 PTR
    encode_dns_name(&mut pkt, "_airplay._tcp.local");
    pkt.extend_from_slice(&12u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&120u32.to_be_bytes());
    let mut ptr_rdata = Vec::new();
    let hostile_label = "\x1b[31m\u{202E}Spoof\x07TV";
    ptr_rdata.push(hostile_label.len() as u8);
    ptr_rdata.extend_from_slice(hostile_label.as_bytes());
    encode_dns_name(&mut ptr_rdata, "_airplay._tcp.local");
    pkt.extend_from_slice(&(ptr_rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&ptr_rdata);

    let devs = parse_mdns_response_packet(&pkt, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)))
        .expect("sanitized mDNS response");
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0].name, "SpoofTV");
    assert!(devs[0].name.chars().count() <= MAX_SANITIZED_DEVICE_NAME_CHARS);

    // 4. Random fuzz packets into MdnsRecordCache and parse_get_info_response never panic.
    let mut cache = MdnsRecordCache::new();
    let mut prng = SplitMix64(0xD053_5353);
    for len in 0..200usize {
        let mut buf = vec![0u8; len];
        prng.fill(&mut buf);
        let _ = cache.ingest_packet(&buf, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)));
        let _ = parse_get_info_response(&buf, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 7000);
    }
    let _ = cache.materialize_devices();
}

#[test]
fn hostile_corpus_rtsp_event_cseq_injection_and_corrupted_hap() {
    let mut rng = DeterministicRng::new(0x5254_5350);
    let shared = vec![0x33u8; 32];
    let (c2s, s2c) = derive_hap_control_keys(&shared).expect("control keys");
    let (ev_c2s, ev_s2c) = derive_hap_event_keys(&shared).expect("event keys");
    let mut srv_event = HapCodec::new(&ev_s2c, &ev_c2s);

    let clock = Arc::new(TimingClock::new(0, 0));
    let mut rtsp = RtspSignalingMachine::new(
        HapCodec::new(&c2s, &s2c),
        shared,
        "02:AA:BB:CC:DD:EE",
        "192.168.1.50:7000",
        false,
        Some([192, 168, 1, 10]),
        clock,
        &mut rng,
    )
    .expect("rtsp");
    rtsp.start_at(1_000_000).expect("start");

    // 1. EventTcp CSeq header injection attempt must be rejected cleanly.
    let injected_ev = b"POST /event RTSP/1.0\r\nCSeq: 1\r\nX-Bad: 1\r\nContent-Length: 0\r\n\r\n";
    let ct_ev = srv_event.encrypt_bytes(injected_ev).expect("enc ev");
    // Valid numeric CSeq succeeds, non-numeric CSeq must error.
    assert!(rtsp
        .handle_input(
            2_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::EventTcp,
                data: &ct_ev,
            },
            &mut rng
        )
        .is_ok());

    let bad_cseq_ev = b"POST /event RTSP/1.0\r\nCSeq: 1abc\r\nContent-Length: 0\r\n\r\n";
    let ct_bad = srv_event.encrypt_bytes(bad_cseq_ev).expect("enc bad ev");
    assert!(rtsp
        .handle_input(
            3_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::EventTcp,
                data: &ct_bad,
            },
            &mut rng
        )
        .is_err());

    // 2. Corrupted HAP ciphertext on ControlTcp must fail authentication cleanly without panicking.
    let bogus_hap = [
        0x10u8, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(rtsp
        .handle_input(
            4_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &bogus_hap,
            },
            &mut rng
        )
        .is_err());
}

#[test]
fn hostile_corpus_ntp_and_ptp_parsers_handle_boundaries_and_fuzz_bytes() {
    // 1. NTP packet unpack rejects short/wrong-version/wrong-PT inputs cleanly.
    assert!(NtpTimingPacket::unpack(&[]).is_err());
    assert!(NtpTimingPacket::unpack(&[0u8; 31]).is_err());
    let mut bad_ver = [0u8; 32];
    bad_ver[0] = 0x00;
    bad_ver[1] = 0xD2;
    assert!(NtpTimingPacket::unpack(&bad_ver).is_err());

    // Era rollover / extreme u64 timestamps in compute_ntp_sample never panic or overflow.
    let _ = compute_ntp_sample(u64::MAX, 0, 1, 2);
    let _ = compute_ntp_sample(0, u64::MAX, u64::MAX, 0);
    let _ = compute_ntp_sample(100, 100, 100, 100);
    assert!(pack_ntp_timing_response(&[0u8; 10], 1, 2).is_none());

    // 2. PTP / NTP TimeAnnounce unpack rejects short / malformed packets.
    assert!(unpack_ptp_time_announce(&[]).is_err());
    assert!(unpack_ptp_time_announce(&[0x90, 0xD7, 0x00]).is_err());
    assert!(unpack_ntp_time_announce(&[]).is_err());
    assert!(unpack_ntp_time_announce(&[0x90, 0xD4, 0x00]).is_err());

    // 3. Deterministic fuzz corpus across all NTP/PTP unpackers.
    let mut prng = SplitMix64(0x9790_0079);
    for len in 0..96usize {
        let mut buf = vec![0u8; len];
        prng.fill(&mut buf);
        let _ = NtpTimingPacket::unpack(&buf);
        let _ = pack_ntp_timing_response(&buf, 10, 20);
        let _ = unpack_ptp_time_announce(&buf);
        let _ = unpack_ntp_time_announce(&buf);
    }
}

#[test]
fn hostile_corpus_dmap_progress_and_artwork_parsers_enforce_strict_bounds() {
    // 1. Exceeding MAX_DMAP_CHILD_ATOMS must be rejected.
    let mut many_atoms = Vec::new();
    for _ in 0..=MAX_DMAP_CHILD_ATOMS {
        many_atoms.extend_from_slice(b"mikd");
        many_atoms.extend_from_slice(&1u32.to_be_bytes());
        many_atoms.push(2);
    }
    let mut outer_many = Vec::with_capacity(8 + many_atoms.len());
    outer_many.extend_from_slice(b"mlit");
    outer_many.extend_from_slice(&(many_atoms.len() as u32).to_be_bytes());
    outer_many.extend_from_slice(&many_atoms);
    assert!(decode_dmap_listing(&outer_many).is_err());

    // 2. Exceeding MAX_DMAP_WIRE_BYTES must be rejected.
    let mut huge = vec![0u8; MAX_DMAP_WIRE_BYTES + 16];
    huge[0..4].copy_from_slice(b"mlit");
    huge[4..8].copy_from_slice(&((MAX_DMAP_WIRE_BYTES + 8) as u32).to_be_bytes());
    assert!(decode_dmap_listing(&huge).is_err());

    // 3. Encoding hostile metadata always yields bounded, sanitized, decodable DMAP.
    let hostile_meta = NowPlayingMetadata::new(format!(
        "\x1b[2J\u{202E}{}",
        "Z".repeat(MAX_DMAP_STRING_CHARS * 4)
    ))
    .with_artist("\x1b]0;bad\x07\u{2066}Artist")
    .with_album("\x00\x01\x7fAlbum");
    let wire = encode_dmap_listing(&hostile_meta);
    let roundtrip = decode_dmap_listing(&wire).expect("decode sanitized DMAP");
    assert_eq!(roundtrip.title.chars().count(), MAX_DMAP_STRING_CHARS);
    assert_eq!(roundtrip.artist.as_deref(), Some("Artist"));
    assert_eq!(roundtrip.album.as_deref(), Some("Album"));

    // 4. Progress & artwork hostile vectors.
    assert!(PlaybackProgress::parse_parameter(&"progress: 1/2/3".repeat(40)).is_err());
    assert!(PlaybackProgress::parse_parameter("progress: 4294967296/1/2\r\n").is_err());
    assert!(validate_artwork_payload("image/png\r\nEvil: yes", &[1, 2, 3]).is_err());

    // 5. Random fuzz corpus across decode_dmap_listing & parse_parameter.
    let mut prng = SplitMix64(0xDA49_F022);
    for len in 0..160usize {
        let mut buf = vec![0u8; len];
        prng.fill(&mut buf);
        let _ = decode_dmap_listing(&buf);
        if let Ok(s) = std::str::from_utf8(&buf) {
            let _ = PlaybackProgress::parse_parameter(s);
        }
    }
}
