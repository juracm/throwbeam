// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use criterion::{
    black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput,
};
use throwbeam_core::adaptive_bitrate::{
    AdaptiveBitrateController, AdaptiveBitrateSample, StreamQualityPreset,
};
use throwbeam_core::airplay2::{
    ntp::{compute_ntp_sample, NtpTimingPacket},
    ptp::{
        compact_timestamp_from_ns, pack_ntp_timing_response, NTP_EPOCH_OFFSET_SECS,
        NTP_TIMING_PACKET_LEN,
    },
};
use throwbeam_core::discovery::{AirPlayFeatures, DiscoveredDevice};
use throwbeam_core::traits::SinkTransportStats;
use throwbeam_core::{
    convert_annex_b_to_avcc, encode_alac_apple_verbatim, encode_bplist, encode_lpcm_s16be,
    parse_bplist, ApScreenProtocolHeader, AudioFormat, AudioFrame, AudioFramer, BplistValue,
    FramePoolRingBuffer, HapCodec, HttpByteDecoder, MirrorCipherMode, PixelFormat,
    RealtimeAudioFormat, VideoEncryptor, ZeroCopyRingBuffer, ALAC_CHANNELS, ALAC_SAMPLES_PER_FRAME,
    ALAC_SAMPLE_RATE, AUDIO_SAMPLE_RATE_48K, RAW_PCM_FRAME_BYTES,
};

fn bench_hap_chacha20_rtsp_framing(c: &mut Criterion) {
    let mut group = c.benchmark_group("hap_chacha20_rtsp_framing");
    let write_key = [0x11u8; 32];
    let read_key = [0x22u8; 32];

    for size in [256usize, 1024, 4096, 65536] {
        let payload: Vec<u8> = (0..size).map(|i| ((i * 31) & 0xFF) as u8).collect();
        group.throughput(Throughput::Bytes(size as u64));

        group.bench_with_input(BenchmarkId::from_parameter(size), &payload, |b, data| {
            let mut sender = HapCodec::new(&write_key, &read_key);
            let mut receiver = HapCodec::new(&read_key, &write_key);

            b.iter(|| {
                if let Ok(wire) = sender.encrypt_bytes(black_box(data)) {
                    receiver.feed_ciphertext(&wire);
                    while let Ok(Some(pt)) = receiver.poll_plaintext() {
                        black_box(pt);
                    }
                }
            });
        });
    }

    group.finish();
}

fn bench_video_encryption_and_avcc(c: &mut Criterion) {
    let mut group = c.benchmark_group("video_encryption_and_avcc");
    let slice_size = 32_768usize;
    let avcc_slice: Vec<u8> = (0..slice_size)
        .map(|i| ((i * 17 + 3) & 0xFF) as u8)
        .collect();
    let secret = [0x42u8; 32];

    group.throughput(Throughput::Bytes(slice_size as u64));

    group.bench_function("chacha20_1080p_slice_32768", |b| {
        let Ok(mut enc) =
            VideoEncryptor::new(MirrorCipherMode::HapDataStreamChaCha, &secret, 0x1234_5678)
        else {
            return;
        };
        let mut hdr = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: 0,
            frame_flags: 0x10,
            payload_options: 0,
            network_time: 0x1122_3344_5566_7788,
            canvas_width: 1920.0,
            canvas_height: 1080.0,
            timeline_id: 0x0123_4567_89AB_CDEF,
            source_width: 1920.0,
            source_height: 1080.0,
        };
        b.iter(|| {
            let res = enc.encrypt_frame(&mut hdr, black_box(&avcc_slice));
            let _ = black_box(res);
        });
    });

    group.bench_function("aes128ctr_1080p_slice_32768", |b| {
        let Ok(mut enc) =
            VideoEncryptor::new(MirrorCipherMode::Aes128CtrStreamKey16, &secret, 0x1234_5678)
        else {
            return;
        };
        let mut hdr = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: 0,
            frame_flags: 0x00,
            payload_options: 0,
            network_time: 0x1122_3344_5566_7788,
            canvas_width: 1920.0,
            canvas_height: 1080.0,
            timeline_id: 0x0123_4567_89AB_CDEF,
            source_width: 1920.0,
            source_height: 1080.0,
        };
        b.iter(|| {
            let res = enc.encrypt_frame(&mut hdr, black_box(&avcc_slice));
            let _ = black_box(res);
        });
    });

    let mut annex_b = Vec::with_capacity(slice_size + 32);
    annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x28, 0xD9, 0x00]);
    annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80]);
    annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x65]);
    for i in 0..slice_size {
        // Avoid accidental start-code sequences inside synthetic slice body
        annex_b.push((((i * 29) & 0x7F) | 0x04) as u8);
    }

    group.bench_function("annex_b_to_avcc_32768", |b| {
        b.iter(|| {
            let res = convert_annex_b_to_avcc(black_box(&annex_b));
            let _ = black_box(res);
        });
    });

    group.finish();
}

fn bench_audio_alac_and_red_framing(c: &mut Criterion) {
    let mut group = c.benchmark_group("audio_alac_and_red_framing");

    let mut pcm = Vec::with_capacity(RAW_PCM_FRAME_BYTES);
    for i in 0..ALAC_SAMPLES_PER_FRAME as usize {
        let l = ((i as i32 * 197) - 28_000).clamp(-32_768, 32_767) as i16;
        let r = ((i as i32 * -173) + 27_500).clamp(-32_768, 32_767) as i16;
        pcm.extend_from_slice(&l.to_le_bytes());
        pcm.extend_from_slice(&r.to_le_bytes());
    }

    group.throughput(Throughput::Bytes(RAW_PCM_FRAME_BYTES as u64));

    group.bench_function("alac_verbatim_with_tv_gain_1408", |b| {
        b.iter(|| {
            let res = encode_alac_apple_verbatim(black_box(&pcm), true);
            let _ = black_box(res);
        });
    });

    group.bench_function("alac_verbatim_passthrough_1408", |b| {
        b.iter(|| {
            let res = encode_alac_apple_verbatim(black_box(&pcm), false);
            let _ = black_box(res);
        });
    });

    group.bench_function("lpcm_s16be_passthrough_1408", |b| {
        b.iter(|| {
            let res = encode_lpcm_s16be(black_box(&pcm), false);
            let _ = black_box(res);
        });
    });

    let frame = AudioFrame {
        sequence: 0,
        sample_rate: ALAC_SAMPLE_RATE,
        channels: ALAC_CHANNELS,
        samples_per_channel: ALAC_SAMPLES_PER_FRAME,
        pts_ns: 0,
        format: AudioFormat::PcmS16Le,
        payload: pcm.clone(),
    };
    let frame_48k = AudioFrame {
        sequence: 0,
        sample_rate: AUDIO_SAMPLE_RATE_48K,
        channels: ALAC_CHANNELS,
        samples_per_channel: ALAC_SAMPLES_PER_FRAME,
        pts_ns: 0,
        format: AudioFormat::PcmS16Le,
        payload: pcm.clone(),
    };
    let audio_key = [0x5Au8; 32];

    group.bench_function("audio_framer_pcm_to_red_48k_0db_1408", |b| {
        let mut framer =
            AudioFramer::with_format(&audio_key, false, RealtimeAudioFormat::Alac48kHz16BitStereo);
        b.iter(|| {
            let res = framer.frame_audio(black_box(&frame_48k));
            let _ = black_box(res);
        });
    });

    group.bench_function("audio_framer_pcm_to_red_1408", |b| {
        let mut framer = AudioFramer::new(&audio_key, false);
        b.iter(|| {
            let res = framer.frame_audio(black_box(&frame));
            let _ = black_box(res);
        });
    });

    let compact_alac = vec![0x33u8; 200];
    group.bench_function("audio_framer_red_3block_200", |b| {
        let mut framer = AudioFramer::new(&audio_key, false);
        let _ = framer.frame_alac_payload(&compact_alac);
        let _ = framer.frame_alac_payload(&compact_alac);
        b.iter(|| {
            let res = framer.frame_alac_payload(black_box(&compact_alac));
            let _ = black_box(res);
        });
    });

    group.finish();
}

fn bench_zero_copy_ring_buffer(c: &mut Criterion) {
    let mut group = c.benchmark_group("zero_copy_ring_buffer");

    group.bench_function("spsc_u64_64_push_pop", |b| {
        let ring = ZeroCopyRingBuffer::<u64, 64>::new();
        let mut seq = 0u64;
        b.iter(|| {
            seq = seq.wrapping_add(1);
            let _ = ring.try_push(black_box(seq));
            black_box(ring.try_pop());
        });
    });

    let frame_payload: Vec<u8> = (0..4096).map(|i| (i & 0xFF) as u8).collect();
    group.throughput(Throughput::Bytes(frame_payload.len() as u64));
    group.bench_function("frame_pool_16_1080p60_push_pop", |b| {
        let pool = FramePoolRingBuffer::<16>::new(65536);
        let mut seq = 0u64;
        b.iter(|| {
            seq = seq.wrapping_add(1);
            let _ = pool.push_encoded_slice(
                seq,
                1920,
                1080,
                seq.saturating_mul(16_666_667),
                seq.is_multiple_of(60),
                PixelFormat::H264Avcc,
                black_box(&frame_payload),
            );
            let popped = pool.pop_with_slice(|desc, slice| (desc.sequence, slice.len()));
            black_box(popped);
        });
    });

    group.finish();
}

fn bench_bplist_and_http(c: &mut Criterion) {
    let mut group = c.benchmark_group("bplist_and_http");

    let mut root_map = BTreeMap::new();
    root_map.insert(
        "deviceID".to_string(),
        BplistValue::String("AA:BB:CC:11:22:33".to_string()),
    );
    root_map.insert(
        "name".to_string(),
        BplistValue::String("Living Room Apple TV 4K".to_string()),
    );
    root_map.insert(
        "model".to_string(),
        BplistValue::String("AppleTV14,1".to_string()),
    );
    root_map.insert(
        "features".to_string(),
        BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
    );
    root_map.insert("statusFlags".to_string(), BplistValue::UInt(0x100644));
    root_map.insert("pk".to_string(), BplistValue::Data(vec![0x77u8; 32]));
    let mut disp = BTreeMap::new();
    disp.insert("width".to_string(), BplistValue::UInt(1920));
    disp.insert("height".to_string(), BplistValue::UInt(1080));
    disp.insert("refreshRate".to_string(), BplistValue::UInt(60));
    root_map.insert(
        "displays".to_string(),
        BplistValue::Array(vec![BplistValue::Dict(disp)]),
    );
    let root_val = BplistValue::Dict(root_map);
    let encoded_bplist = encode_bplist(&root_val);

    group.bench_function("bplist_encode_and_parse_get_info", |b| {
        b.iter(|| {
            let bytes = encode_bplist(black_box(&root_val));
            let parsed = parse_bplist(black_box(&bytes));
            let _ = black_box(parsed);
        });
    });

    let mut rtsp_wire = format!(
        "RTSP/1.0 200 OK\r\nCSeq: 4\r\nServer: AirTunes/320.20\r\nX-Apple-RequestReceivedTimestamp: 123456789\r\nX-Apple-ProcessingTime: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
        encoded_bplist.len()
    )
    .into_bytes();
    rtsp_wire.extend_from_slice(&encoded_bplist);

    group.bench_function("http_byte_decoder_rtsp_200", |b| {
        let mut decoder = HttpByteDecoder::new();
        b.iter(|| {
            decoder.feed(black_box(&rtsp_wire));
            let msg = decoder.next_message();
            let _ = black_box(msg);
        });
    });

    group.finish();
}

fn bench_adaptive_bitrate_controller(c: &mut Criterion) {
    const SEC_NS: u64 = 1_000_000_000;
    let mut group = c.benchmark_group("adaptive_bitrate_controller");

    let make_healthy_sample = |sec: u64| AdaptiveBitrateSample {
        transport: SinkTransportStats {
            video_frames_sent: sec.saturating_mul(60),
            video_keyframes_sent: sec / 2 + 1,
            video_bytes_sent: sec.saturating_mul(1_500_000),
            audio_packets_sent: sec.saturating_mul(125),
            audio_nacks_received: 0,
            audio_retransmits_sent: 0,
            avg_write_latency_us: 6_000,
            heartbeats_sent: sec / 2,
        },
        rtt_us: Some(8_000),
        wifi_signal_dbm: Some(-48),
        wifi_link_quality: Some(64),
        dropped_video_frames: 0,
        send_queue_depth: 1,
        send_queue_capacity: 16,
    };

    group.bench_function("observe_steady_state", |b| {
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
        for sec in 0..=40u64 {
            let _ = abr.observe(sec * SEC_NS, &make_healthy_sample(sec));
        }
        let mut sec = 41u64;
        let mut sample = make_healthy_sample(sec);
        b.iter(|| {
            sec = sec.saturating_add(1);
            sample.transport.video_frames_sent =
                sample.transport.video_frames_sent.saturating_add(60);
            sample.transport.video_keyframes_sent = sec / 2 + 1;
            sample.transport.video_bytes_sent =
                sample.transport.video_bytes_sent.saturating_add(1_500_000);
            sample.transport.audio_packets_sent =
                sample.transport.audio_packets_sent.saturating_add(125);
            sample.transport.heartbeats_sent = sec / 2;
            let update = abr.observe(black_box(sec.saturating_mul(SEC_NS)), black_box(&sample));
            black_box(update);
        });
    });

    let mut primed_severe = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
    let _ = primed_severe.observe(0, &make_healthy_sample(0));
    let _ = primed_severe.observe(SEC_NS, &make_healthy_sample(1));

    let mut severe_sample = make_healthy_sample(3);
    severe_sample.transport.audio_nacks_received = 15;
    severe_sample.transport.audio_retransmits_sent = 15;
    severe_sample.transport.avg_write_latency_us = 95_000;
    severe_sample.rtt_us = Some(120_000);
    severe_sample.wifi_signal_dbm = Some(-78);
    severe_sample.wifi_link_quality = Some(20);
    severe_sample.dropped_video_frames = 4;
    severe_sample.send_queue_depth = 14;
    severe_sample.send_queue_capacity = 16;

    group.bench_function("observe_congestion_step_down", |b| {
        b.iter_batched_ref(
            || primed_severe.clone(),
            |abr| abr.observe(black_box(3 * SEC_NS), black_box(&severe_sample)),
            BatchSize::LargeInput,
        );
    });

    let mut primed_moderate = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
    let _ = primed_moderate.observe(0, &make_healthy_sample(0));
    let _ = primed_moderate.observe(SEC_NS, &make_healthy_sample(1));
    let mut moderate_sample_1 = make_healthy_sample(2);
    moderate_sample_1.rtt_us = Some(60_000);
    moderate_sample_1.transport.avg_write_latency_us = 55_000;
    moderate_sample_1.wifi_signal_dbm = Some(-76);
    moderate_sample_1.wifi_link_quality = Some(24);
    moderate_sample_1.send_queue_depth = 9;
    moderate_sample_1.send_queue_capacity = 16;
    let _ = primed_moderate.observe(2 * SEC_NS, &moderate_sample_1);

    let mut moderate_sample_2 = moderate_sample_1;
    moderate_sample_2.transport.video_frames_sent += 60;
    moderate_sample_2.transport.audio_packets_sent += 125;

    group.bench_function("observe_moderate_step_down", |b| {
        b.iter_batched_ref(
            || primed_moderate.clone(),
            |abr| abr.observe(black_box(3 * SEC_NS), black_box(&moderate_sample_2)),
            BatchSize::LargeInput,
        );
    });

    group.finish();
}

fn bench_ntp_timing_packets(c: &mut Criterion) {
    let mut group = c.benchmark_group("ntp_timing_packets");
    let base_ntp = NTP_EPOCH_OFFSET_SECS << 32;
    let t1 = base_ntp + compact_timestamp_from_ns(10_000_000_000);
    let t2 = base_ntp + compact_timestamp_from_ns(10_052_000_000);
    let t3 = base_ntp + compact_timestamp_from_ns(10_053_000_000);
    let t4 = base_ntp + compact_timestamp_from_ns(10_005_000_000);

    let req_bytes = NtpTimingPacket::pack_request(0x0007, t1);
    let Some(resp_bytes) = pack_ntp_timing_response(&req_bytes, t2, t3) else {
        return;
    };

    group.bench_function("compute_ntp_sample", |b| {
        b.iter(|| {
            let sample =
                compute_ntp_sample(black_box(t1), black_box(t2), black_box(t3), black_box(t4));
            black_box(sample);
        });
    });

    group.throughput(Throughput::Bytes(NTP_TIMING_PACKET_LEN as u64));

    group.bench_function("pack_request_32", |b| {
        let mut seq = 0x0007u16;
        b.iter(|| {
            seq = seq.wrapping_add(1);
            let pkt = NtpTimingPacket::pack_request(black_box(seq), black_box(t1));
            black_box(pkt);
        });
    });

    group.bench_function("pack_response_32", |b| {
        b.iter(|| {
            let resp =
                pack_ntp_timing_response(black_box(&req_bytes), black_box(t2), black_box(t3));
            black_box(resp);
        });
    });

    group.bench_function("unpack_response_32", |b| {
        b.iter(|| {
            let parsed = NtpTimingPacket::unpack(black_box(&resp_bytes));
            let _ = black_box(parsed);
        });
    });

    group.bench_function("unpack_and_compute_sample_32", |b| {
        b.iter(|| {
            if let Ok(pkt) = NtpTimingPacket::unpack(black_box(&resp_bytes)) {
                let sample = compute_ntp_sample(
                    pkt.originate_ntp,
                    pkt.receive_ntp,
                    pkt.transmit_ntp,
                    black_box(t4),
                );
                black_box(sample);
            }
        });
    });

    group.finish();
}

fn bench_discovery_features_and_classification(c: &mut Criterion) {
    let mut group = c.benchmark_group("discovery_features_and_classification");

    let feature_inputs = [
        ("apple_tv_split_hex", "0x4A7FDFD5,0x3C177FDE"),
        ("homepod_split_hex", "0x445F8A00,0x1C340"),
        (
            "samsung_tv_padded_split",
            "0x000000004A7FDFD5, 0x000000000001C140",
        ),
        ("roku_tv_trailing_comma", "0x5A7FFFF7,"),
        ("single_u64_hex", "0x3c177fde4a7fdfd5"),
        ("decimal", "4330070159449382869"),
    ];

    for (label, raw) in feature_inputs {
        group.bench_with_input(
            BenchmarkId::new("airplay_features_parse", label),
            raw,
            |b, input| {
                b.iter(|| {
                    let parsed = AirPlayFeatures::parse(black_box(input));
                    let _ = black_box(parsed);
                });
            },
        );
    }

    let apple_tv = DiscoveredDevice::from_txt(
        "Living Room",
        Some("Living-Room.local."),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        7000,
        &[
            "deviceid=02:AA:BB:CC:DD:01".to_string(),
            "features=0x4A7FDFD5,0x3C177FDE".to_string(),
            "flags=0x644".to_string(),
            "model=AppleTV14,1".to_string(),
            "srcvers=1005.13.2".to_string(),
        ],
    );
    let homepod = DiscoveredDevice::from_txt(
        "Kitchen HomePod",
        Some("Kitchen-HomePod.local."),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
        7000,
        &[
            "deviceid=02:AA:BB:CC:DD:02".to_string(),
            "features=0x445F8A00,0x1C340".to_string(),
            "flags=0x4".to_string(),
            "model=AudioAccessory5,1".to_string(),
            "srcvers=366.0".to_string(),
        ],
    );
    let samsung_tv = DiscoveredDevice::from_txt(
        "Samsung Q90 TV",
        Some("Samsung-Q90.local."),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)),
        7000,
        &[
            "deviceid=02:AA:BB:CC:DD:03".to_string(),
            "features=0x000000004A7FDFD5, 0x000000000001C140".to_string(),
            "flags=0x44".to_string(),
            "model=Samsung".to_string(),
        ],
    );
    let roku_tv = DiscoveredDevice::from_txt(
        "Den Roku TV",
        Some("Den-Roku.local."),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 13)),
        7000,
        &[
            "deviceid=02:AA:BB:CC:DD:04".to_string(),
            "features=0x5A7FFFF7,0x1E".to_string(),
            "flags=0x44".to_string(),
            "model=Roku4640X".to_string(),
        ],
    );

    let devices = [
        ("apple_tv", &apple_tv),
        ("homepod", &homepod),
        ("samsung_tv", &samsung_tv),
        ("roku_tv", &roku_tv),
    ];

    for (label, device) in devices {
        group.bench_with_input(
            BenchmarkId::new("receiver_kind", label),
            device,
            |b, dev| {
                b.iter(|| {
                    let kind = black_box(dev).receiver_kind();
                    black_box(kind);
                });
            },
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_hap_chacha20_rtsp_framing,
    bench_video_encryption_and_avcc,
    bench_audio_alac_and_red_framing,
    bench_zero_copy_ring_buffer,
    bench_bplist_and_http,
    bench_adaptive_bitrate_controller,
    bench_ntp_timing_packets,
    bench_discovery_features_and_classification
);
criterion_main!(benches);
