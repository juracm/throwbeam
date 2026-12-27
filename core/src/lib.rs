// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! ThrowBeam pure-Rust `sans-I/O` wireless display protocol engine (`throwbeam_core`).
//!
//! This crate implements a deterministic, socketless AirPlay 2 sender stack alongside zero-copy
//! lock-free ring buffers, clean-room `bplist00` encoding/decoding, RFC 6762 mDNS discovery, and
//! an optional Tokio async I/O driver (`runtime-tokio`).
//!
//! # Architecture
//!
//! - **Pure `sans-I/O` core (`--no-default-features`):** [`AirPlay2Session`] implements
//!   [`SansIoProtocol`], composing HomeKit HAP `Pair-Setup` ([`PairSetupMachine`]) / `Pair-Verify`
//!   ([`PairVerifyMachine`]), ChaCha20-Poly1305 encrypted RTSP signaling
//!   ([`RtspSignalingMachine`]), NTP/PTP clock synchronization ([`ClockSyncMachine`]), H.264 video
//!   framing/encryption ([`VideoChannelMachine`]), and ALAC/LPCM/RED audio transport
//!   ([`AudioFramer`]). All sockets, clocks, and entropy ([`RngSource`]) are injected externally.
//! - **Zero-copy media pipeline:** [`ZeroCopyRingBuffer`] and [`FramePoolRingBuffer`] pass encoded
//!   video/audio frames between capture/encoder threads and network transport without hot-path
//!   heap allocations.
//! - **Optional Tokio driver (`feature = "runtime-tokio"`):** `runtime_tokio::TokioAirPlay2Client`
//!   drives any [`SansIoProtocol`] over async TCP/UDP sockets with Wi-Fi WMM QoS tuning, and
//!   `demo_sink::DemoLoopbackReceiver` provides an in-process loopback receiver for testing.
//!
//! # Safety Policy
//!
//! This crate enforces `#![deny(unsafe_op_in_unsafe_fn)]`,
//! `#![deny(clippy::undocumented_unsafe_blocks)]`, and `#![deny(clippy::missing_safety_doc)]`.
//! Every `unsafe` block is isolated to the lock-free SPSC ring buffer (`ringbuf`) and Unix
//! `libc` socket/interface tuning calls, with explicit `// SAFETY:` invariants.
//!
//! # Quickstart (`sans-I/O`)
//!
//! ```rust
//! use std::net::{IpAddr, Ipv4Addr};
//! use throwbeam_core::{
//!     AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig, ChannelId, DiscoveredDevice,
//!     ProtocolOutput, SansIoProtocol,
//! };
//!
//! let txt = vec![
//!     "deviceid=02:AA:BB:CC:DD:01".to_string(),
//!     "features=0x4A7FDFD5,0x3C177FDE".to_string(),
//!     "model=AppleTV11,1".to_string(),
//! ];
//! let device = DiscoveredDevice::from_txt(
//!     "Living Room",
//!     Some("Living-Room.local."),
//!     IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
//!     7000,
//!     &txt,
//! );
//! let cfg = AirPlay2SessionConfig::new(device, AirPlay2Auth::TransientPin3939);
//! let mut session = AirPlay2Session::new(cfg);
//!
//! assert_eq!(
//!     session.poll_output(),
//!     Some(ProtocolOutput::ConnectTcp {
//!         channel: ChannelId::ControlTcp,
//!         port: 7000,
//!     })
//! );
//! ```

#![deny(clippy::unwrap_used)]
#![cfg_attr(not(test), deny(clippy::expect_used))]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::missing_safety_doc)]

pub mod adaptive_bitrate;
pub mod airplay2;
pub mod bplist;
#[cfg(feature = "runtime-tokio")]
pub mod demo_sink;
pub mod discovery;
pub mod error;
pub mod hex;
pub mod ringbuf;
#[cfg(feature = "runtime-tokio")]
pub mod runtime_tokio;
pub mod sans_io;
pub mod traits;

pub use adaptive_bitrate::{
    AdaptiveBitrateConfig, AdaptiveBitrateController, AdaptiveBitrateSample, AdaptiveBitrateState,
    CongestionLevel, ParseStreamQualityPresetError, StreamQualityPreset,
};
#[allow(deprecated)]
pub use airplay2::rtsp::RtspSessionManager;
#[allow(deprecated)]
pub use airplay2::srp::{PairSetupClient, PairSetupOutcome};
#[allow(deprecated)]
pub use airplay2::verify::PairVerifyClient;
pub use airplay2::{
    audio::{
        apply_tv_loudness_gain, audio_frame_duration_ns, decode_alac_apple_verbatim,
        decode_lpcm_s16be, decrypt_audio_packet, encode_alac_apple_verbatim, encode_lpcm_s16be,
        pack_rfc4585_nack, parse_red_prefix, AudioFramer, AudioFramerStats, AudioSenderStats,
        RealtimeAudioFormat, RedBlockHeader, RetransmitRingBuffer, RtpHeader,
        StereoTestToneGenerator, AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
        AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_24BIT_STEREO, AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
        AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_24BIT_STEREO, AIRPLAY_AUDIO_FORMAT_PCM_44KHZ_16BIT_STEREO,
        AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO, ALAC_APPLE_VERBATIM_BYTES, ALAC_CHANNELS,
        ALAC_FRAME_SAMPLES, ALAC_PCM_FRAME_BYTES, ALAC_SAMPLES_PER_FRAME, ALAC_SAMPLE_RATE,
        AUDIO_SAMPLE_RATE, AUDIO_SAMPLE_RATE_48K, RAW_PCM_FRAME_BYTES,
    },
    can_fallback_to_ptp,
    dmap::{
        decode_dmap_listing, encode_dmap_listing, sanitize_dmap_string, validate_artwork_payload,
        NowPlayingMetadata, PlaybackProgress, MAX_ARTWORK_BYTES, MAX_DMAP_CHILD_ATOMS,
        MAX_DMAP_STRING_CHARS, MAX_DMAP_WIRE_BYTES, MIME_DMAP_TAGGED, MIME_IMAGE_JPEG,
        MIME_IMAGE_PNG, MIME_TEXT_PARAMETERS,
    },
    hap::{derive_hap_control_keys, derive_hap_event_keys, hkdf_sha512_32, HapCodec, HapStream},
    http::{HttpByteDecoder, HttpMessage},
    is_handshake_timeout_error,
    ntp::{
        can_fallback_to_ntp, compute_ntp_sample, NtpClockSample, NtpTimingMachine, NtpTimingPacket,
        NtpTimingUdpLoop, TimingFallbackReason, TimingProtocol, NTP_TIMING_PROBE_INTERVAL_NS,
    },
    ptp::{
        compute_playout_lead_samples, pack_ntp_time_announce, pack_ntp_timing_request,
        pack_ntp_timing_response, pack_ptp_time_announce, unpack_ntp_time_announce,
        unpack_ptp_time_announce, ClockSyncMachine, NtpSyncPacket, NtpTimingResponder,
        PtpSyncPacket, PtpTimeAnnouncer, TimingClock, AUDIO_ONLY_PLAYOUT_LEAD_FLOOR_MS,
        AUDIO_ONLY_RENDER_LATENCY_MARGIN_MS, LOW_LATENCY_PLAYOUT_LEAD_SAMPLES,
        LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K, MAX_DYNAMIC_PLAYOUT_LEAD_MS,
        MIRROR_RENDER_LATENCY_MARGIN_MS, NTP_EPOCH_OFFSET_SECS, NTP_PAYLOAD_TYPE,
        NTP_SYNC_PACKET_LEN, NTP_TIMING_PACKET_LEN, NTP_TIMING_REQ_PAYLOAD_TYPE,
        NTP_TIMING_RESP_PAYLOAD_TYPE, PTP_PAYLOAD_TYPE, PTP_PROBE_TIMEOUT_NS,
        PTP_SYNC_FIRST_SEQ_WORD, PTP_SYNC_PACKET_LEN, PTP_SYNC_SEQ_WORD, SENDER_BOOT_OFFSET_SECS,
    },
    recommended_auth_strategy, recommended_auth_strategy_with_policy,
    rtsp::{
        clamp_airplay_volume_db, linear_volume_to_airplay_db, AudioSessionParams, RtspClient,
        RtspResponse, RtspSignalingMachine, RtspSignalingState, SansIoAudioParams,
        SessionStreamMode, VideoSessionParams, AIRPLAY_VOLUME_MAX_DB, AIRPLAY_VOLUME_MIN_DB,
        AIRPLAY_VOLUME_MUTED_DB, FEEDBACK_INTERVAL_NS, OPTIONS_PROBE_INTERVAL_NS,
        SLOW_TV_RTSP_HANDSHAKE_STEP_TIMEOUT_NS,
    },
    srp::{
        is_credential_rejected_error, is_identity_verification_mismatch_error,
        is_transient_pairing_rejected_error, CredentialVault, DeviceCredential, PairSetupEvent,
        PairSetupMachine, PairSetupMachineOutcome, PairSetupMachineState, PairSetupMode, SrpClient,
        MAX_CREDENTIAL_VAULT_BYTES, PAIR_SETUP_BACKOFF_NS, RFC5054_3072_PRIME_BYTES,
        TRANSIENT_PAIRING_PIN,
    },
    tlv8::{decode_tlv8, encode_tlv8, screen_capture_acl_opack, TlvItem},
    verify::{PairVerifyMachine, PairVerifyOutcome, PairVerifyState, VerifyResult},
    video::{
        build_avcc_record, build_synthetic_h264_test_frame, convert_annex_b_to_avcc,
        effective_video_ns, pack_avcc_access_unit, ApScreenProtocolHeader, MirrorCipherMode,
        SyntheticH264Frame, SyntheticPatternStyle, VideoChannelMachine, VideoChannelState,
        VideoEncryptor, VideoSender, CODEC_DATA_PAIRING_WINDOW_NS, VIDEO_CIPHER_PROBE_TIMEOUT_NS,
    },
    AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig, HandshakeTimeouts,
    CANCEL_CONNECTING_TEARDOWN_TIMEOUT, FALLBACK_STALLED_TEARDOWN_TIMEOUT,
    NTP_HANDSHAKE_STALL_FALLBACK_TIMEOUT, OUTER_CONNECTING_HANDSHAKE_TIMEOUT,
};
#[allow(deprecated)]
pub use airplay2::{AirPlay2Sink, AirPlay2SinkConfig};
pub use bplist::{encode_bplist, parse_bplist, BplistValue};
#[cfg(feature = "runtime-tokio")]
pub use demo_sink::{
    DemoLoopbackReceiver, DemoLoopbackStats, DemoLoopbackStatsSnapshot, DEMO_SINK_CLOCK_ID,
    DEMO_SINK_DEVICE_ID, DEMO_SINK_MODEL, DEMO_SINK_NAME, DEMO_SINK_REALTIME_AUDIO_FORMATS,
};
pub use discovery::{
    build_get_info_request, build_mdns_ptr_query, classify_direct_ip, discover_mdns_on_target,
    discover_receivers, is_macos_model, parse_get_info_http_message, parse_get_info_response,
    parse_mdns_response_packet, probe_direct_ip, probe_direct_ip_with_policy,
    retain_supported_receivers, sanitize_device_name, sanitize_untrusted_text,
    validate_direct_ip_target, AirPlayFeatures, AirPlayStatusFlags, DirectIpScope,
    DiscoveredDevice, DiscoverySource, MdnsRecordCache, ReceiverKind, DEFAULT_AIRPLAY_PORT,
    MAX_SANITIZED_DEVICE_NAME_CHARS, MDNS_MULTICAST_V4, MDNS_PORT,
};
pub use error::CoreError;
pub use hex::{decode_hex_exact, decode_hex_vec, encode_hex};
pub use ringbuf::{FramePoolRingBuffer, ZeroCopyFrameDescriptor, ZeroCopyRingBuffer};
#[cfg(feature = "runtime-tokio")]
pub use runtime_tokio::{
    best_effort_teardown, configure_tokio_control_tcp, configure_tokio_video_qos_tcp,
    configure_tokio_voice_qos_udp, consume_notify_permit, discover_mdns_on_target_async,
    discover_receivers_async, probe_direct_ip_async, probe_direct_ip_async_with_policy,
    ClientStepWake, HandshakeBudget, TokioAirPlay2Client, SOCKET_SNDBUF_BYTES,
    VIDEO_TCP_NOTSENT_LOWAT_BYTES, WMM_TOS_VIDEO_AC_VI, WMM_TOS_VOICE_AC_VO,
};
pub use sans_io::{
    ChannelId, DeterministicRng, OsRng, ProtocolInput, ProtocolOutput, RngSource, SansIoProtocol,
    SessionAuthMode, SessionEvent, TimestampNs, TimingMode, TimingProtocolPreference,
    THROWBEAM_TIMING_PROTOCOL_ENV,
};
pub use traits::{
    AudioFormat, AudioFrame, AudioIsolationTarget, AudioSource, CaptureTargetMode, CastSink,
    FrameSource, PixelFormat, SinkProtocol, SinkTransportStats, VideoFrame, ZeroCopyBufferHandle,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_airplay_features_split_hex_and_capabilities() {
        // Hardware-verified tvOS 27.2 split hex format: low32, high32
        let feat = AirPlayFeatures::parse("0x4A7FDFD5,0x3C177FDE").expect("parse split hex");
        assert_eq!(feat.bits(), 0x3C17_7FDE_4A7F_DFD5);
        assert!(feat.supports_screen_mirroring()); // Bit 7
        assert!(feat.supports_audio()); // Bit 9
        assert!(feat.supports_redundant_audio()); // Bit 11
        assert!(feat.supports_alac()); // Bit 18
        assert!(feat.supports_aac_eld()); // Bit 19
        assert!(feat.supports_coreutils_pairing()); // Bit 38
        assert!(feat.supports_ptp()); // Bit 41
        assert!(feat.supports_screen_multi_hevc()); // Bit 42

        // Single 64-bit hex and decimal formats
        let feat_single = AirPlayFeatures::parse("0x3c177fde4a7fdfd5").expect("parse single hex");
        assert_eq!(feat_single, feat);

        let feat_dec = AirPlayFeatures::parse("4330070159449382869").expect("parse decimal");
        assert_eq!(feat_dec, feat);
    }

    #[test]
    fn test_raop_instance_and_txt_parsing() {
        let txts = vec![
            "deviceid=02:AA:BB:CC:DD:01".to_string(),
            "features=0x4A7FDFD5,0x3C177FDE".to_string(),
            "flags=0x208".to_string(), // Bit 3 (PIN) + Bit 9 (OneTimePairing)
            "model=AppleTV11,1".to_string(),
            "pk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            "pi=11111111-2222-4333-8444-555555555555".to_string(),
            "srcvers=320.20".to_string(),
        ];

        let dev = DiscoveredDevice::from_txt(
            "02AABBCCDD01@Living\\ Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            7000,
            &txts,
        );

        assert_eq!(dev.id, "02:AA:BB:CC:DD:01");
        assert_eq!(dev.name, "Living Room");
        assert_eq!(dev.host_name, "Living-Room.local");
        assert_eq!(dev.model, "AppleTV11,1");
        assert!(dev.can_screen_mirror());
        assert!(dev.supports_coreutils_pairing());
        assert!(dev.requires_pairing());
        assert_eq!(
            dev.public_key_hex.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
    }

    #[test]
    fn test_lock_free_zero_copy_ring_buffer_multithreaded() {
        let pool = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let producer_pool = Arc::clone(&pool);
        let consumer_pool = Arc::clone(&pool);

        let total_frames = 500u64;

        let producer = thread::spawn(move || {
            for seq in 0..total_frames {
                let payload = vec![(seq & 0xFF) as u8; 512];
                loop {
                    match producer_pool.push_encoded_slice(
                        seq,
                        1920,
                        1080,
                        seq * 16_666_667,
                        seq % 60 == 0,
                        PixelFormat::H264Avcc,
                        &payload,
                    ) {
                        Ok(()) => break,
                        Err(CoreError::RingBufferFull { .. }) => thread::yield_now(),
                        Err(e) => panic!("unexpected push error: {e}"),
                    }
                }
            }
        });

        let consumer = thread::spawn(move || {
            let mut expected_seq = 0u64;
            while expected_seq < total_frames {
                if let Some((seq, len, first_byte, is_idr)) =
                    consumer_pool.pop_with_slice(|desc, slice| {
                        (desc.sequence, slice.len(), slice[0], desc.is_keyframe)
                    })
                {
                    assert_eq!(seq, expected_seq);
                    assert_eq!(len, 512);
                    assert_eq!(first_byte, (expected_seq & 0xFF) as u8);
                    assert_eq!(is_idr, expected_seq.is_multiple_of(60));
                    expected_seq += 1;
                } else {
                    thread::yield_now();
                }
            }
        });

        producer.join().expect("producer thread");
        consumer.join().expect("consumer thread");
        assert_eq!(pool.pushed_count(), total_frames);
        assert_eq!(pool.popped_count(), total_frames);
    }

    #[test]
    fn test_direct_ip_travel_mode_get_info_bplist_probe() {
        // Build a real bplist00 dictionary matching tvOS 27.2 GET /info response
        let mut root_map = BTreeMap::new();
        root_map.insert(
            "deviceID".to_string(),
            BplistValue::String("AA:BB:CC:11:22:33".to_string()),
        );
        root_map.insert(
            "name".to_string(),
            BplistValue::String("Conference Room Apple TV 4K".to_string()),
        );
        root_map.insert(
            "model".to_string(),
            BplistValue::String("AppleTV11,1".to_string()),
        );
        root_map.insert(
            "features".to_string(),
            BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
        );
        root_map.insert("statusFlags".to_string(), BplistValue::UInt(0x100644));
        root_map.insert(
            "sourceVersion".to_string(),
            BplistValue::String("1005.13.2".to_string()),
        );
        root_map.insert("pk".to_string(), BplistValue::Data(vec![0x77u8; 32]));

        let mut display_dict = BTreeMap::new();
        display_dict.insert("width".to_string(), BplistValue::UInt(1920));
        display_dict.insert("height".to_string(), BplistValue::UInt(1080));
        display_dict.insert("refreshRate".to_string(), BplistValue::UInt(60));
        root_map.insert(
            "displays".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(display_dict)]),
        );

        let bplist_bytes = encode_bplist(&BplistValue::Dict(root_map));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral mock Apple TV");
        let addr = listener.local_addr().expect("listener local_addr");

        let server_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut req_buf = [0u8; 1024];
            let n = stream.read(&mut req_buf).expect("read GET /info");
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.starts_with("GET /info RTSP/1.0"));

            let hdr = format!(
                "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                bplist_bytes.len()
            );
            stream
                .write_all(hdr.as_bytes())
                .expect("write response headers");
            stream
                .write_all(&bplist_bytes)
                .expect("write response body");
        });

        let dev = probe_direct_ip(&addr.to_string(), Duration::from_secs(2))
            .expect("probe_direct_ip succeeded");
        server_thread.join().expect("join mock server");

        assert_eq!(dev.id, "AA:BB:CC:11:22:33");
        assert_eq!(dev.name, "Conference Room Apple TV 4K");
        assert_eq!(dev.model, "AppleTV11,1");
        assert_eq!(dev.features.bits(), 0x3C17_7FDE_4A7F_DFD5);
        assert!(dev.can_screen_mirror());
        assert!(dev.supports_coreutils_pairing());
        assert_eq!(dev.max_display_mode, Some((1920, 1080, 60)));
        assert_eq!(dev.discovery_source, DiscoverySource::DirectIpGetInfo);
    }

    #[test]
    fn test_mdns_response_packet_parsing() {
        // Synthesize a valid RFC 6762 mDNS response with PTR + SRV + TXT + A records
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ID
        pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // Response + Authoritative
        pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT = 0
        pkt.extend_slice_be_u16(4); // ANCOUNT = 4
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

        // 1. PTR: _airplay._tcp.local -> LivingRoom._airplay._tcp.local
        discovery::encode_dns_name(&mut pkt, "_airplay._tcp.local");
        pkt.extend_slice_be_u16(12); // PTR
        pkt.extend_slice_be_u16(1); // IN
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut ptr_rdata = Vec::new();
        discovery::encode_dns_name(&mut ptr_rdata, "LivingRoom._airplay._tcp.local");
        pkt.extend_slice_be_u16(ptr_rdata.len() as u16);
        pkt.extend_from_slice(&ptr_rdata);

        // 2. SRV: LivingRoom._airplay._tcp.local -> port 7000, target LivingRoom.local
        discovery::encode_dns_name(&mut pkt, "LivingRoom._airplay._tcp.local");
        pkt.extend_slice_be_u16(33); // SRV
        pkt.extend_slice_be_u16(1);
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_slice_be_u16(0); // priority
        srv_rdata.extend_slice_be_u16(0); // weight
        srv_rdata.extend_slice_be_u16(7000); // port
        discovery::encode_dns_name(&mut srv_rdata, "LivingRoom.local");
        pkt.extend_slice_be_u16(srv_rdata.len() as u16);
        pkt.extend_from_slice(&srv_rdata);

        // 3. TXT: LivingRoom._airplay._tcp.local
        discovery::encode_dns_name(&mut pkt, "LivingRoom._airplay._tcp.local");
        pkt.extend_slice_be_u16(16); // TXT
        pkt.extend_slice_be_u16(1);
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut txt_rdata = Vec::new();
        for entry in [
            "deviceid=11:22:33:44:55:66",
            "features=0x4A7FDFD5,0x3C177FDE",
            "model=AppleTV11,1",
        ] {
            txt_rdata.push(entry.len() as u8);
            txt_rdata.extend_from_slice(entry.as_bytes());
        }
        pkt.extend_slice_be_u16(txt_rdata.len() as u16);
        pkt.extend_from_slice(&txt_rdata);

        // 4. A: LivingRoom.local -> 192.168.10.25
        discovery::encode_dns_name(&mut pkt, "LivingRoom.local");
        pkt.extend_slice_be_u16(1); // A
        pkt.extend_slice_be_u16(1);
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_slice_be_u16(4);
        pkt.extend_from_slice(&[192, 168, 10, 25]);

        let devices =
            parse_mdns_response_packet(&pkt, IpAddr::V4(Ipv4Addr::LOCALHOST)).expect("parse mDNS");
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.id, "11:22:33:44:55:66");
        assert_eq!(d.name, "LivingRoom");
        assert_eq!(d.ip, IpAddr::V4(Ipv4Addr::new(192, 168, 10, 25)));
        assert_eq!(d.port, 7000);
        assert!(d.can_screen_mirror());
    }

    trait VecBeExt {
        fn extend_slice_be_u16(&mut self, v: u16);
    }
    impl VecBeExt for Vec<u8> {
        fn extend_slice_be_u16(&mut self, v: u16) {
            self.extend_from_slice(&v.to_be_bytes());
        }
    }
}
