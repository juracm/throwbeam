// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeMap;

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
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

criterion_group!(
    benches,
    bench_hap_chacha20_rtsp_framing,
    bench_video_encryption_and_avcc,
    bench_audio_alac_and_red_framing,
    bench_zero_copy_ring_buffer,
    bench_bplist_and_http
);
criterion_main!(benches);
