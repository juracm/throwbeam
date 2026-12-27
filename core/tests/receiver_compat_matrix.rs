// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! Headless loopback TCP/UDP AirPlay 2 receiver compatibility regression matrix.
//!
//! Exercises real wire handshakes, HAP CoreUtils SRP-6a / X25519 authentication, ChaCha20-Poly1305
//! encrypted multi-phase RTSP, NTP (`0xD2`/`0xD3`/`0xD4`) and PTP (`0xD7`) clock sync, ALAC/RED
//! audio (`streamType = 96`), H.264 screen mirroring (`streamType = 110`), live volume control,
//! and clean teardown against simulated profiles:
//!
//! 1. **Apple TV 4K** (`PTP` + Screen Mirror + 48 kHz ALAC + HAP CoreUtils Pair-Verify)
//! 2. **HomePod / AirPlay 2 Audio-Only Speaker** (no `SCREEN_MIRRORING`, `AudioOnly` session,
//!    ALAC streaming + live volume control, strictly zero `streamType = 110` video setup)
//! 3. **Roku / Samsung / LG / Sony Quirky TV Profiles** (NTP-only timing, non-Apple feature masks,
//!    minimal/quirky `/info` bplists, transient pairing with backoff, legacy audio & video ciphers,
//!    empty HTTP/RTSP reason phrases, `OPTIONS`/`RECORD` tolerances, slower SETUP/RECORD)
//! 4. **Automatic PTP -> NTP Fallback** when receiver lacks `SUPPORTS_PTP`, rejects PTP `SETUP`
//!    (`400`/`461`/`501`), downgrades PTP implicitly in `200 OK`, or local PTP sync fails.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use throwbeam_core::airplay2::ntp::{
    can_fallback_to_ntp, compute_ntp_sample, NtpTimingMachine, NtpTimingPacket,
};
use throwbeam_core::airplay2::ptp::{
    compact_timestamp_from_ns, pack_ntp_timing_response, TimingClock, NTP_EPOCH_OFFSET_SECS,
};
use throwbeam_core::airplay2::rtsp::{
    linear_volume_to_airplay_db, SessionStreamMode, AIRPLAY_VOLUME_MAX_DB, AIRPLAY_VOLUME_MUTED_DB,
};
use throwbeam_core::airplay2::srp::{
    is_credential_rejected_error, is_transient_pairing_rejected_error,
};
use throwbeam_core::airplay2::{recommended_auth_strategy, AirPlay2Auth, AirPlay2SessionConfig};
use throwbeam_core::bplist::{encode_bplist, BplistValue};
use throwbeam_core::discovery::{
    encode_dns_name, parse_get_info_response, probe_direct_ip, retain_supported_receivers,
    MdnsRecordCache, ReceiverKind,
};
use throwbeam_core::CoreError;

// ============================================================================
// Part 1: Discovery Classification, Deduplication & Quirky /info Matrix
//         (runs under both --no-default-features and --all-features)
// ============================================================================

fn build_dns_header(flags: u16, ancount: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(256);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&ancount.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt
}

fn append_ptr_rr(pkt: &mut Vec<u8>, service: &str, target: &str) {
    encode_dns_name(pkt, service);
    pkt.extend_from_slice(&12u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&120u32.to_be_bytes());
    let mut rdata = Vec::new();
    encode_dns_name(&mut rdata, target);
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
}

fn append_srv_rr(pkt: &mut Vec<u8>, instance: &str, port: u16, target: &str) {
    encode_dns_name(pkt, instance);
    pkt.extend_from_slice(&33u16.to_be_bytes());
    pkt.extend_from_slice(&0x8001u16.to_be_bytes());
    pkt.extend_from_slice(&120u32.to_be_bytes());
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&mut rdata, target);
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
}

fn append_txt_rr(pkt: &mut Vec<u8>, instance: &str, entries: &[&str]) {
    encode_dns_name(pkt, instance);
    pkt.extend_from_slice(&16u16.to_be_bytes());
    pkt.extend_from_slice(&0x8001u16.to_be_bytes());
    pkt.extend_from_slice(&120u32.to_be_bytes());
    let mut rdata = Vec::new();
    for entry in entries {
        rdata.push(entry.len() as u8);
        rdata.extend_from_slice(entry.as_bytes());
    }
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
}

fn append_a_rr(pkt: &mut Vec<u8>, host: &str, ip: Ipv4Addr) {
    encode_dns_name(pkt, host);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0x8001u16.to_be_bytes());
    pkt.extend_from_slice(&120u32.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&ip.octets());
}

#[test]
fn test_discovery_classification_and_deduplication_matrix() {
    let mut cache = MdnsRecordCache::new();
    let fallback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 1. Apple TV 4K (_airplay._tcp + _raop._tcp)
    let mut pkt_atv = build_dns_header(0x8400, 7);
    append_ptr_rr(
        &mut pkt_atv,
        "_airplay._tcp.local",
        "Living Room Apple TV._airplay._tcp.local",
    );
    append_srv_rr(
        &mut pkt_atv,
        "Living Room Apple TV._airplay._tcp.local",
        7000,
        "AppleTV-4K.local",
    );
    append_txt_rr(
        &mut pkt_atv,
        "Living Room Apple TV._airplay._tcp.local",
        &[
            "deviceid=02:AA:BB:CC:DD:01",
            "features=0x4A7FDFD5,0x3C177FDE",
            "flags=0x644",
            "model=AppleTV11,1",
            "srcvers=1005.13.2",
        ],
    );
    append_ptr_rr(
        &mut pkt_atv,
        "_raop._tcp.local",
        "02AABBCCDD01@Living Room Apple TV._raop._tcp.local",
    );
    append_srv_rr(
        &mut pkt_atv,
        "02AABBCCDD01@Living Room Apple TV._raop._tcp.local",
        7000,
        "AppleTV-4K.local",
    );
    append_txt_rr(
        &mut pkt_atv,
        "02AABBCCDD01@Living Room Apple TV._raop._tcp.local",
        &["am=AppleTV11,1", "ft=0x4A7FDFD5,0x3C177FDE"],
    );
    append_a_rr(
        &mut pkt_atv,
        "AppleTV-4K.local",
        Ipv4Addr::new(192, 0, 2, 10),
    );
    cache.ingest_packet(&pkt_atv, fallback).expect("ingest atv");

    // 2. HomePod mini (AudioOnly via both _airplay._tcp port 7000 & _raop._tcp port 5000)
    let mut pkt_hp = build_dns_header(0x8400, 7);
    append_ptr_rr(
        &mut pkt_hp,
        "_airplay._tcp.local",
        "Bedroom HomePod._airplay._tcp.local",
    );
    append_srv_rr(
        &mut pkt_hp,
        "Bedroom HomePod._airplay._tcp.local",
        7000,
        "Bedroom-HomePod.local",
    );
    append_txt_rr(
        &mut pkt_hp,
        "Bedroom HomePod._airplay._tcp.local",
        &[
            "deviceid=02-AA-BB-CC-DD-02",
            "features=0x445F8A00,0x1C340",
            "flags=0x4",
            "model=AudioAccessory5,1",
        ],
    );
    append_ptr_rr(
        &mut pkt_hp,
        "_raop._tcp.local",
        "02AABBCCDD02@Bedroom HomePod._raop._tcp.local",
    );
    append_srv_rr(
        &mut pkt_hp,
        "02AABBCCDD02@Bedroom HomePod._raop._tcp.local",
        5000,
        "Bedroom-HomePod.local",
    );
    append_txt_rr(
        &mut pkt_hp,
        "02AABBCCDD02@Bedroom HomePod._raop._tcp.local",
        &[
            "am=AudioAccessory5,1",
            "cn=0,1,2,3",
            "ft=0x445F8A00,0x1C340",
        ],
    );
    append_a_rr(
        &mut pkt_hp,
        "Bedroom-HomePod.local",
        Ipv4Addr::new(192, 0, 2, 11),
    );
    cache
        .ingest_packet(&pkt_hp, fallback)
        .expect("ingest homepod");

    // 3. Third-party _raop._tcp-only AirPlay speaker (no _airplay._tcp, no ft=, only cn=0,1)
    let mut pkt_spk = build_dns_header(0x8400, 4);
    append_ptr_rr(
        &mut pkt_spk,
        "_raop._tcp.local",
        "02AABBCCDD03@Office Speaker._raop._tcp.local",
    );
    append_srv_rr(
        &mut pkt_spk,
        "02AABBCCDD03@Office Speaker._raop._tcp.local",
        7000,
        "Office-Speaker.local",
    );
    append_txt_rr(
        &mut pkt_spk,
        "02AABBCCDD03@Office Speaker._raop._tcp.local",
        &["am=SonosOne", "cn=0,1", "ch=2", "sr=44100", "ss=16"],
    );
    append_a_rr(
        &mut pkt_spk,
        "Office-Speaker.local",
        Ipv4Addr::new(192, 0, 2, 12),
    );
    cache
        .ingest_packet(&pkt_spk, fallback)
        .expect("ingest speaker");

    // 4. Roku NTP-only TV (trailing comma feature mask, no SUPPORTS_PTP bit 41)
    let mut pkt_roku = build_dns_header(0x8400, 4);
    append_ptr_rr(
        &mut pkt_roku,
        "_airplay._tcp.local",
        "Den Roku TV._airplay._tcp.local",
    );
    append_srv_rr(
        &mut pkt_roku,
        "Den Roku TV._airplay._tcp.local",
        7000,
        "Den-Roku.local",
    );
    append_txt_rr(
        &mut pkt_roku,
        "Den Roku TV._airplay._tcp.local",
        &[
            "deviceid=02aabbccdd04",
            "features=0x5A7FFFF7,0x1E",
            "flags=0x44",
            "model=Roku4640X",
        ],
    );
    append_a_rr(
        &mut pkt_roku,
        "Den-Roku.local",
        Ipv4Addr::new(192, 0, 2, 13),
    );
    cache
        .ingest_packet(&pkt_roku, fallback)
        .expect("ingest roku");

    // 5. macOS MacBook AirPlay Receiver (must be classified Unsupported & excluded)
    let mut pkt_mac = build_dns_header(0x8400, 4);
    append_ptr_rr(
        &mut pkt_mac,
        "_airplay._tcp.local",
        "Studio MacBook._airplay._tcp.local",
    );
    append_srv_rr(
        &mut pkt_mac,
        "Studio MacBook._airplay._tcp.local",
        7000,
        "Studio-MacBook.local",
    );
    append_txt_rr(
        &mut pkt_mac,
        "Studio MacBook._airplay._tcp.local",
        &[
            "deviceid=02:AA:BB:CC:DD:05",
            "features=0x4A7FDFD5,0x3C177FDE",
            "model=Mac15,12",
        ],
    );
    append_a_rr(
        &mut pkt_mac,
        "Studio-MacBook.local",
        Ipv4Addr::new(192, 0, 2, 14),
    );
    cache.ingest_packet(&pkt_mac, fallback).expect("ingest mac");

    let mut devices = cache.materialize_devices();
    assert_eq!(devices.len(), 5, "all 5 distinct devices materialized");
    retain_supported_receivers(&mut devices);
    assert_eq!(
        devices.len(),
        4,
        "macOS excluded while DisplayAndAudio + AudioOnly receivers retained"
    );

    let atv = devices
        .iter()
        .find(|d| d.id == "02:AA:BB:CC:DD:01")
        .expect("Apple TV retained");
    assert_eq!(atv.receiver_kind(), ReceiverKind::DisplayAndAudio);
    assert!(atv.supports_video_mirroring());
    assert!(!atv.is_audio_only());
    assert_eq!(
        SessionStreamMode::for_device(atv),
        SessionStreamMode::VideoAndAudio
    );

    let hp = devices
        .iter()
        .find(|d| d.id == "02:AA:BB:CC:DD:02")
        .expect("HomePod retained");
    assert_eq!(hp.port, 7000);
    assert_eq!(hp.receiver_kind(), ReceiverKind::AudioOnly);
    assert!(hp.is_audio_only());
    assert!(!hp.supports_video_mirroring());
    assert!(!hp.is_supported_screen_receiver());
    assert!(hp.is_supported_audio_receiver());
    assert!(hp.is_supported_receiver());
    assert_eq!(
        SessionStreamMode::for_device(hp),
        SessionStreamMode::AudioOnly
    );
    assert!(matches!(
        recommended_auth_strategy(hp, None),
        AirPlay2Auth::TransientPin3939
    ));

    let spk = devices
        .iter()
        .find(|d| d.id == "02:AA:BB:CC:DD:03")
        .expect("RAOP-only speaker retained");
    assert_eq!(spk.receiver_kind(), ReceiverKind::AudioOnly);
    assert!(spk.is_audio_only());
    assert!(spk.features.supports_alac());

    let roku = devices
        .iter()
        .find(|d| d.id == "02:AA:BB:CC:DD:04")
        .expect("Roku TV retained");
    assert_eq!(roku.receiver_kind(), ReceiverKind::DisplayAndAudio);
    assert!(roku.supports_video_mirroring());
    assert!(!roku.features.supports_ptp());

    // Direct-IP close-delimited GET /info (no Content-Length header) + actionable 403 error
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind close-delimited mock");
    let addr = listener.local_addr().expect("addr");
    let srv = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        let mut req = [0u8; 512];
        let _ = s.read(&mut req).expect("read req");
        let body = encode_bplist(&BplistValue::Dict(BTreeMap::from([
            (
                "macAddress".to_string(),
                BplistValue::String("112233445566".to_string()),
            ),
            (
                "friendlyName".to_string(),
                BplistValue::String("Quirky Close-Delimited TV".to_string()),
            ),
            (
                "modelName".to_string(),
                BplistValue::String("LG webOS TV".to_string()),
            ),
            (
                "features".to_string(),
                BplistValue::String("0x5A7FFFF7,".to_string()),
            ),
        ])));
        s.write_all(b"HTTP/1.1 200 \r\nContent-Type: application/x-apple-binary-plist\r\n\r\n")
            .expect("write hdr");
        s.write_all(&body).expect("write body");
    });
    let probed = probe_direct_ip(&addr.to_string(), Duration::from_secs(2))
        .expect("close-delimited GET /info succeeds");
    srv.join().expect("join");
    assert_eq!(probed.id, "11:22:33:44:55:66");
    assert_eq!(probed.name, "Quirky Close-Delimited TV");
    assert_eq!(probed.model, "LG webOS TV");
    assert_eq!(probed.receiver_kind(), ReceiverKind::DisplayAndAudio);
    assert!(!probed.features.supports_ptp());

    // Actionable pairing/error classifiers
    assert!(is_transient_pairing_rejected_error(
        &CoreError::PairingFailed(
            "Pair-Setup M2 (transient) rejected with TLV error Authentication failed (0x02): 0x02"
                .to_string()
        )
    ));
    assert!(is_credential_rejected_error(&CoreError::PairingFailed(
        "Pair-Verify V2 rejected with TLV error Authentication failed (0x02): 0x02".to_string()
    )));
    assert_eq!(linear_volume_to_airplay_db(0.0), AIRPLAY_VOLUME_MUTED_DB);
    assert_eq!(linear_volume_to_airplay_db(1.0), AIRPLAY_VOLUME_MAX_DB);
    assert!((linear_volume_to_airplay_db(0.5) - (-15.0)).abs() < 0.01);

    // Pure-Rust NTP timing machine + sample math smoke check
    let clock = Arc::new(TimingClock::new(0, 0));
    clock.set_sender_master(true);
    let mut ntp = NtpTimingMachine::new(Arc::clone(&clock), 51_234);
    ntp.start(1_000_000_000);
    let (dst_port, req_bytes) = ntp.poll_datagram().expect("probe");
    assert_eq!(dst_port, 51_234);
    let req_pkt = NtpTimingPacket::unpack(&req_bytes).expect("unpack");
    let t2 = req_pkt
        .transmit_ntp
        .saturating_add(compact_timestamp_from_ns(3_000_000));
    let t3 = t2.saturating_add(compact_timestamp_from_ns(1_000_000));
    let resp_bytes = pack_ntp_timing_response(&req_bytes, t2, t3).expect("resp");
    let sample = ntp
        .handle_datagram(1_006_000_000, 51_234, &resp_bytes)
        .expect("handle 0xD3")
        .expect("sample");
    assert!(sample.rtt_ns.abs_diff(5_000_000) <= 500);
    let direct_sample = compute_ntp_sample(
        (NTP_EPOCH_OFFSET_SECS << 32) + compact_timestamp_from_ns(1_000_000_000),
        (NTP_EPOCH_OFFSET_SECS << 32) + compact_timestamp_from_ns(1_012_000_000),
        (NTP_EPOCH_OFFSET_SECS << 32) + compact_timestamp_from_ns(1_013_000_000),
        (NTP_EPOCH_OFFSET_SECS << 32) + compact_timestamp_from_ns(1_005_000_000),
    );
    assert!(direct_sample.rtt_ns.abs_diff(4_000_000) <= 100);
    assert!((direct_sample.offset_ns - 10_000_000).abs() <= 100);
    assert!(can_fallback_to_ntp(
        throwbeam_core::TimingProtocolPreference::PtpWithNtpFallback,
        false
    ));

    // Verify AudioOnly config helper disables ScreenCapture ACL
    let ao_cfg = AirPlay2SessionConfig::new_audio_only(hp.clone(), AirPlay2Auth::TransientPin3939);
    assert!(ao_cfg.stream_mode.is_audio_only());
    assert!(!ao_cfg.include_screen_capture_acl);

    // Ensure bplist parse handles HomePod audio-only /info without features bit 9 when audioFormats present
    let hp_info = encode_bplist(&BplistValue::Dict(BTreeMap::from([
        (
            "deviceID".to_string(),
            BplistValue::String("AA:11:22:33:44:55".to_string()),
        ),
        (
            "name".to_string(),
            BplistValue::String("Desk Speaker".to_string()),
        ),
        (
            "model".to_string(),
            BplistValue::String("AudioAccessory6,1".to_string()),
        ),
        (
            "audioFormats".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(96)),
                ("audioOutputFormats".to_string(), BplistValue::UInt(0x40000)),
            ]))]),
        ),
    ])));
    let parsed_hp = parse_get_info_response(&hp_info, fallback, 7000).expect("parse hp info");
    assert_eq!(parsed_hp.receiver_kind(), ReceiverKind::AudioOnly);
    assert!(parsed_hp.is_audio_only());
}

// ============================================================================
// Part 2: Full Headless Loopback TCP/UDP Receiver Compatibility Matrix
// ============================================================================

#[cfg(feature = "runtime-tokio")]
mod loopback_matrix {
    use super::*;

    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Mutex;

    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    use crypto_bigint::modular::FixedMontyForm;
    use crypto_bigint::U3072;
    use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
    use sha2::{Digest, Sha512};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{
        TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream, UdpSocket as AsyncUdpSocket,
    };
    use tokio::sync::watch;
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, timeout};
    use x25519_dalek::{PublicKey, StaticSecret};

    use throwbeam_core::airplay2::audio::{
        decode_alac_apple_verbatim, decrypt_audio_packet, parse_red_prefix, RealtimeAudioFormat,
        StereoTestToneGenerator, AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
        AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO, ALAC_SAMPLE_RATE, RTP_PAYLOAD_TYPE_AUDIO_RED,
    };
    use throwbeam_core::airplay2::hap::{
        derive_hap_control_keys, derive_hap_event_keys, hkdf_sha512_32, HapCodec,
    };
    use throwbeam_core::airplay2::http::{HttpByteDecoder, HttpMessage};
    use throwbeam_core::airplay2::ntp::{NtpTimingUdpLoop, TimingFallbackReason, TimingProtocol};
    use throwbeam_core::airplay2::ptp::{
        unpack_ntp_time_announce, unpack_ptp_time_announce, NTP_PAYLOAD_TYPE, NTP_SYNC_PACKET_LEN,
        PTP_PAYLOAD_TYPE, PTP_SYNC_PACKET_LEN,
    };
    use throwbeam_core::airplay2::rtsp::SLOW_TV_RTSP_HANDSHAKE_STEP_TIMEOUT_NS;
    use throwbeam_core::airplay2::srp::{
        srp_generator_g, srp_monty_params, srp_multiplier_k, u3072_from_be_bytes, u3072_to_pad384,
        DeviceCredential, RFC5054_3072_PRIME_BYTES, SRP_GENERATOR, SRP_USERNAME,
        TRANSIENT_PAIRING_PIN,
    };
    use throwbeam_core::airplay2::tlv8::{
        decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_ERROR, TLV_ERR_BACKOFF,
        TLV_IDENTIFIER, TLV_PROOF, TLV_PUBLIC_KEY, TLV_RETRY_DELAY, TLV_SALT, TLV_SIGNATURE,
        TLV_STATE,
    };
    use throwbeam_core::airplay2::video::{
        build_synthetic_h264_test_frame, ApScreenProtocolHeader, MirrorCipherMode,
        SyntheticPatternStyle, PAYLOAD_TYPE_VIDEO, VIDEO_HEADER_SIZE,
    };
    use throwbeam_core::airplay2::AirPlay2Session;
    #[allow(deprecated)]
    use throwbeam_core::airplay2::{AirPlay2Sink, AirPlay2SinkConfig};
    use throwbeam_core::bplist::parse_bplist;
    use throwbeam_core::discovery::{AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice};
    use throwbeam_core::hex::encode_hex;
    use throwbeam_core::runtime_tokio::{probe_direct_ip_async, TokioAirPlay2Client};
    use throwbeam_core::sans_io::{
        ChannelId, DeterministicRng, ProtocolInput, ProtocolOutput, SansIoProtocol, SessionEvent,
        TimingMode, TimingProtocolPreference,
    };
    use throwbeam_core::traits::{CastSink, PixelFormat, VideoFrame, ZeroCopyBufferHandle};

    #[derive(Clone, Copy)]
    enum TimingPolicy {
        AcceptPtpWithClockId(u64),
        AcceptPtpEmptyPeerList,
        RejectPtpRequireNtpProbe(u16),
        ImplicitNtpDowngradeIn200,
    }

    #[derive(Clone, Copy)]
    enum AudioPolicy {
        Feature59And48k,
        Legacy44kOnly,
        TopLevelPortsNoRedundant44k,
    }

    #[derive(Clone, Copy)]
    enum VideoPolicy {
        AcceptHapChaCha,
        RejectChaChaAcceptAesCtr16,
        RejectAllAudioOnly,
    }

    #[derive(Clone, Copy)]
    enum InfoStyle {
        AppleTv4K,
        HomePodMini,
        RokuMinimal,
        SamsungQuirky,
        LgWebOs,
        SonyBravia,
    }

    #[derive(Clone)]
    struct ReceiverProfile {
        device_id: &'static str,
        name: &'static str,
        model: &'static str,
        features: u64,
        info_style: InfoStyle,
        timing_policy: TimingPolicy,
        audio_policy: AudioPolicy,
        video_policy: VideoPolicy,
        options_status: u16,
        record_status: u16,
        empty_reason_phrase: bool,
        omit_cseq_on_feedback: bool,
        reject_feedback_bplist: bool,
        reject_live_volume_status: Option<u16>,
        transient_backoff_once: bool,
        step_delay: Duration,
    }

    impl ReceiverProfile {
        fn apple_tv_4k() -> Self {
            Self {
                device_id: "02:AA:BB:CC:01:01",
                name: "Living Room Apple TV 4K",
                model: "AppleTV14,1",
                features: 0x3C17_7FDE_4A7F_DFD5,
                info_style: InfoStyle::AppleTv4K,
                timing_policy: TimingPolicy::AcceptPtpWithClockId(0x0011_22FF_FE33_4455),
                audio_policy: AudioPolicy::Feature59And48k,
                video_policy: VideoPolicy::AcceptHapChaCha,
                options_status: 200,
                record_status: 200,
                empty_reason_phrase: false,
                omit_cseq_on_feedback: false,
                reject_feedback_bplist: false,
                reject_live_volume_status: None,
                transient_backoff_once: false,
                step_delay: Duration::ZERO,
            }
        }

        fn homepod_audio_only() -> Self {
            Self {
                device_id: "02:AA:BB:CC:02:02",
                name: "Kitchen HomePod mini",
                model: "AudioAccessory5,1",
                // AUDIO | AUDIO_REDUNDANT | AUDIO_ALAC | COREUTILS | BUFFERED_AUDIO | PTP | HK | TRANSIENT (NO SCREEN_MIRRORING bit 7!)
                features: 0x0001_C340_445F_8A00,
                info_style: InfoStyle::HomePodMini,
                timing_policy: TimingPolicy::AcceptPtpWithClockId(0x0022_33FF_FE44_5566),
                audio_policy: AudioPolicy::Feature59And48k,
                video_policy: VideoPolicy::RejectAllAudioOnly,
                options_status: 200,
                record_status: 200,
                empty_reason_phrase: false,
                omit_cseq_on_feedback: false,
                reject_feedback_bplist: false,
                reject_live_volume_status: None,
                transient_backoff_once: false,
                step_delay: Duration::ZERO,
            }
        }

        fn roku_ntp_only() -> Self {
            Self {
                device_id: "02:AA:BB:CC:03:03",
                name: "Den Roku 4K TV",
                model: "Roku4640X",
                // SCREEN_MIRRORING | AUDIO | ALAC | COREUTILS | TRANSIENT — NO SUPPORTS_PTP (bit 41)!
                features: 0x0001_0040_5A7F_FFF7,
                info_style: InfoStyle::RokuMinimal,
                timing_policy: TimingPolicy::RejectPtpRequireNtpProbe(461),
                audio_policy: AudioPolicy::Legacy44kOnly,
                video_policy: VideoPolicy::AcceptHapChaCha,
                options_status: 200,
                record_status: 200,
                empty_reason_phrase: false,
                omit_cseq_on_feedback: false,
                reject_feedback_bplist: false,
                reject_live_volume_status: None,
                transient_backoff_once: false,
                step_delay: Duration::ZERO,
            }
        }

        fn samsung_tizen_quirky() -> Self {
            Self {
                device_id: "02:AA:BB:CC:04:04",
                name: "Samsung Q90T",
                model: "Samsung",
                features: 0x0001_C140_4A7F_DFD5, // NO PTP bit 41
                info_style: InfoStyle::SamsungQuirky,
                timing_policy: TimingPolicy::RejectPtpRequireNtpProbe(461),
                audio_policy: AudioPolicy::TopLevelPortsNoRedundant44k,
                video_policy: VideoPolicy::AcceptHapChaCha,
                options_status: 405,
                record_status: 455,
                empty_reason_phrase: true,
                omit_cseq_on_feedback: true,
                reject_feedback_bplist: false,
                reject_live_volume_status: None,
                transient_backoff_once: true,
                step_delay: Duration::from_millis(15),
            }
        }

        fn lg_webos_implicit_ntp() -> Self {
            Self {
                device_id: "02:AA:BB:CC:05:05",
                name: "LG OLED C3",
                model: "OLED65C3PUA",
                features: 0x0001_C340_4A7F_DFD5, // advertises PTP, but downgrades to NTP in Phase 1 200 OK
                info_style: InfoStyle::LgWebOs,
                timing_policy: TimingPolicy::ImplicitNtpDowngradeIn200,
                audio_policy: AudioPolicy::Legacy44kOnly,
                video_policy: VideoPolicy::AcceptHapChaCha,
                options_status: 200,
                record_status: 200,
                empty_reason_phrase: false,
                omit_cseq_on_feedback: false,
                reject_feedback_bplist: false,
                reject_live_volume_status: Some(451),
                transient_backoff_once: false,
                step_delay: Duration::ZERO,
            }
        }

        fn sony_bravia_slow_aes_ctr() -> Self {
            Self {
                device_id: "02:AA:BB:CC:06:06",
                name: "Sony BRAVIA 4K",
                model: "BRAVIA 4K VH2",
                features: 0x0001_C140_4A7F_DFD5, // NTP-only
                info_style: InfoStyle::SonyBravia,
                timing_policy: TimingPolicy::RejectPtpRequireNtpProbe(501),
                audio_policy: AudioPolicy::Legacy44kOnly,
                video_policy: VideoPolicy::RejectChaChaAcceptAesCtr16,
                options_status: 200,
                record_status: 200,
                empty_reason_phrase: false,
                omit_cseq_on_feedback: false,
                reject_feedback_bplist: true,
                reject_live_volume_status: None,
                transient_backoff_once: false,
                step_delay: Duration::from_millis(60),
            }
        }
    }

    #[derive(Default)]
    struct MatrixStats {
        info_requests: AtomicU64,
        pair_verify_ok: AtomicU64,
        transient_pair_ok: AtomicU64,
        ptp_setup_attempts: AtomicU64,
        ntp_setup_attempts: AtomicU64,
        ntp_probes_answered: AtomicU64,
        audio_setup_requests: AtomicU64,
        video_setup_requests: AtomicU64,
        feedback_requests: AtomicU64,
        audio_packets_decrypted: AtomicU64,
        audio_packets_pt96: AtomicU64,
        audio_packets_pt97: AtomicU64,
        video_frames_received: AtomicU64,
        ptp_0xd7_received: AtomicU64,
        ntp_0xd4_received: AtomicU64,
        audio_retransmits_0xd6_received: AtomicU64,
        probe_nack_on_first_d4: AtomicBool,
        is_screen_mirroring_flags: Mutex<Vec<bool>>,
        using_screen_flags: Mutex<Vec<bool>>,
        volume_bodies: Mutex<Vec<String>>,
        teardown_stream_types: Mutex<Vec<u64>>,
    }

    struct SharedSimState {
        profile: ReceiverProfile,
        server_signing_key: SigningKey,
        client_verifying_key: VerifyingKey,
        client_uuid: String,
        event_port: u16,
        video_port: u16,
        audio_data_port: u16,
        audio_control_port: u16,
        ntp_timing_port: u16,
        stats: Arc<MatrixStats>,
        audio_key: Mutex<Option<[u8; 32]>>,
        session_secret: watch::Sender<Option<[u8; 32]>>,
        session_secret_rx: watch::Receiver<Option<[u8; 32]>>,
        video_conn_id: watch::Sender<Option<u64>>,
        video_conn_id_rx: watch::Receiver<Option<u64>>,
    }

    struct SimulatedReceiver {
        control_addr: SocketAddr,
        credential: DeviceCredential,
        stats: Arc<MatrixStats>,
        shutdown_tx: watch::Sender<bool>,
        shutdown_flag: Arc<AtomicBool>,
        tasks: Vec<JoinHandle<()>>,
    }

    impl SimulatedReceiver {
        async fn start(profile: ReceiverProfile) -> Self {
            let server_signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
            let server_verifying_key = server_signing_key.verifying_key();
            let client_signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
            let client_verifying_key = client_signing_key.verifying_key();
            let client_uuid = "11111111-2222-4333-8444-555555555555".to_string();

            let control_listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind control");
            let event_listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind event");
            let video_listener = AsyncTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind video");
            let audio_data_udp = AsyncUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind audio data");
            let audio_control_udp = AsyncUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind audio ctrl");
            let ntp_timing_udp = AsyncUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind ntp timing");

            let control_addr = control_listener.local_addr().expect("ctrl addr");
            let event_port = event_listener.local_addr().expect("ev addr").port();
            let video_port = video_listener.local_addr().expect("vid addr").port();
            let audio_data_port = audio_data_udp.local_addr().expect("ad addr").port();
            let audio_control_port = audio_control_udp.local_addr().expect("ac addr").port();
            let ntp_timing_port = ntp_timing_udp.local_addr().expect("ntp addr").port();

            let stats = Arc::new(MatrixStats::default());
            let shutdown_flag = Arc::new(AtomicBool::new(false));
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (session_secret, session_secret_rx) = watch::channel(None);
            let (video_conn_id, video_conn_id_rx) = watch::channel(None);

            let credential = DeviceCredential {
                device_id: profile.device_id.to_string(),
                device_name: profile.name.to_string(),
                client_uuid: client_uuid.clone(),
                client_ltsk_hex: encode_hex(&client_signing_key.to_bytes()),
                client_ltpk_hex: encode_hex(client_verifying_key.as_bytes()),
                device_ltpk_hex: encode_hex(server_verifying_key.as_bytes()),
                paired_at_unix: 0,
            };

            let shared = Arc::new(SharedSimState {
                profile,
                server_signing_key,
                client_verifying_key,
                client_uuid,
                event_port,
                video_port,
                audio_data_port,
                audio_control_port,
                ntp_timing_port,
                stats: Arc::clone(&stats),
                audio_key: Mutex::new(None),
                session_secret,
                session_secret_rx,
                video_conn_id,
                video_conn_id_rx,
            });

            let tasks = vec![
                tokio::spawn(sim_control_listener(
                    control_listener,
                    Arc::clone(&shared),
                    shutdown_rx.clone(),
                )),
                tokio::spawn(sim_event_listener(
                    event_listener,
                    Arc::clone(&shared),
                    shutdown_rx.clone(),
                )),
                tokio::spawn(sim_video_listener(
                    video_listener,
                    Arc::clone(&shared),
                    shutdown_rx.clone(),
                )),
                tokio::spawn(sim_audio_data_loop(
                    audio_data_udp,
                    Arc::clone(&shared),
                    shutdown_rx.clone(),
                )),
                tokio::spawn(sim_audio_control_loop(
                    audio_control_udp,
                    Arc::clone(&shared),
                    shutdown_rx.clone(),
                )),
                tokio::spawn(sim_ntp_timing_responder_loop(ntp_timing_udp, shutdown_rx)),
            ];

            Self {
                control_addr,
                credential,
                stats,
                shutdown_tx,
                shutdown_flag,
                tasks,
            }
        }

        async fn shutdown(mut self) {
            self.shutdown_flag.store(true, Ordering::Release);
            let _ = self.shutdown_tx.send(true);
            for t in self.tasks.drain(..) {
                let _ = timeout(Duration::from_secs(2), t).await;
            }
        }
    }

    impl Drop for SimulatedReceiver {
        fn drop(&mut self) {
            self.shutdown_flag.store(true, Ordering::Release);
            let _ = self.shutdown_tx.send(true);
            for t in &self.tasks {
                t.abort();
            }
        }
    }

    fn build_status_line(proto: &str, status: u16, empty_reason: bool) -> String {
        if empty_reason {
            format!("{proto} {status} \r\n")
        } else {
            let reason = match status {
                200 => "OK",
                400 => "Bad Request",
                405 => "Method Not Allowed",
                415 => "Unsupported Media Type",
                451 => "Parameter Not Understood",
                455 => "Method Not Valid in This State",
                461 => "Unsupported Transport",
                501 => "Not Implemented",
                _ => "Error",
            };
            format!("{proto} {status} {reason}\r\n")
        }
    }

    fn build_rtsp_resp(
        status: u16,
        cseq: Option<&str>,
        extra: &[(&str, &str)],
        body: &[u8],
        empty_reason: bool,
    ) -> Vec<u8> {
        let mut hdr = build_status_line("RTSP/1.0", status, empty_reason);
        if let Some(c) = cseq {
            hdr.push_str(&format!("CSeq: {c}\r\n"));
        }
        hdr.push_str("Server: AirTunes/320.20\r\n");
        for (k, v) in extra {
            hdr.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            hdr.push_str("Content-Type: application/x-apple-binary-plist\r\n");
        }
        hdr.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut out = hdr.into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn build_http_tlv_resp(body: &[u8], empty_reason: bool) -> Vec<u8> {
        let mut hdr = build_status_line("HTTP/1.1", 200, empty_reason);
        hdr.push_str(&format!(
            "Content-Type: application/pairing+tlv8\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ));
        let mut out = hdr.into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn build_profile_info_response(shared: &SharedSimState) -> Vec<u8> {
        let p = &shared.profile;
        let pk = shared
            .server_signing_key
            .verifying_key()
            .to_bytes()
            .to_vec();
        let mut root = BTreeMap::new();

        match p.info_style {
            InfoStyle::AppleTv4K => {
                root.insert("deviceID".into(), BplistValue::String(p.device_id.into()));
                root.insert("name".into(), BplistValue::String(p.name.into()));
                root.insert("model".into(), BplistValue::String(p.model.into()));
                root.insert("features".into(), BplistValue::UInt(p.features));
                root.insert("statusFlags".into(), BplistValue::UInt(0x100644));
                root.insert(
                    "sourceVersion".into(),
                    BplistValue::String("1005.13.2".into()),
                );
                root.insert("keepAliveSendStatsAsBody".into(), BplistValue::Bool(true));
                root.insert("pk".into(), BplistValue::Data(pk));
                root.insert(
                    "displays".into(),
                    BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                        ("width".into(), BplistValue::UInt(1920)),
                        ("height".into(), BplistValue::UInt(1080)),
                        ("refreshRate".into(), BplistValue::UInt(60)),
                    ]))]),
                );
                root.insert(
                    "audioFormats".into(),
                    BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                        ("type".into(), BplistValue::UInt(96)),
                        (
                            "audioOutputFormats".into(),
                            BplistValue::UInt(
                                AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO
                                    | AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
                            ),
                        ),
                    ]))]),
                );
            }
            InfoStyle::HomePodMini => {
                root.insert("deviceID".into(), BplistValue::String(p.device_id.into()));
                root.insert("name".into(), BplistValue::String(p.name.into()));
                root.insert("model".into(), BplistValue::String(p.model.into()));
                root.insert("features".into(), BplistValue::UInt(p.features));
                root.insert("statusFlags".into(), BplistValue::UInt(0x4));
                root.insert("sourceVersion".into(), BplistValue::String("366.0".into()));
                root.insert("pk".into(), BplistValue::Data(pk));
                root.insert(
                    "audioFormats".into(),
                    BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                        ("type".into(), BplistValue::UInt(96)),
                        (
                            "audioOutputFormats".into(),
                            BplistValue::UInt(
                                AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO
                                    | AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
                            ),
                        ),
                    ]))]),
                );
            }
            InfoStyle::RokuMinimal => {
                root.insert(
                    "macAddress".into(),
                    BplistValue::String(p.device_id.replace(':', "")),
                );
                root.insert("friendlyName".into(), BplistValue::String(p.name.into()));
                root.insert("model".into(), BplistValue::String(p.model.into()));
                root.insert(
                    "features".into(),
                    BplistValue::String("0x5A7FFFF7,0x10040".into()),
                );
                root.insert("sf".into(), BplistValue::String("0x44".into()));
            }
            InfoStyle::SamsungQuirky => {
                root.insert("macAddress".into(), BplistValue::String(p.device_id.into()));
                root.insert("deviceName".into(), BplistValue::String(p.name.into()));
                root.insert("manufacturer".into(), BplistValue::String("Samsung".into()));
                root.insert("features".into(), BplistValue::Int(p.features as i64));
                root.insert("flags".into(), BplistValue::String("0x44".into()));
                root.insert(
                    "displays".into(),
                    BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                        ("widthPixels".into(), BplistValue::UInt(3840)),
                        ("heightPixels".into(), BplistValue::UInt(2160)),
                        ("maxFPS".into(), BplistValue::Real(59.94)),
                    ]))]),
                );
            }
            InfoStyle::LgWebOs => {
                root.insert("deviceID".into(), BplistValue::String(p.device_id.into()));
                root.insert("name".into(), BplistValue::String(p.name.into()));
                root.insert("model".into(), BplistValue::String(p.model.into()));
                root.insert("features".into(), BplistValue::UInt(p.features));
                root.insert("statusFlags".into(), BplistValue::UInt(0x44));
                root.insert(
                    "displays".into(),
                    BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                        ("width".into(), BplistValue::UInt(3840)),
                        ("height".into(), BplistValue::UInt(2160)),
                        ("refreshRate".into(), BplistValue::Real(60.0)),
                    ]))]),
                );
            }
            InfoStyle::SonyBravia => {
                root.insert("deviceID".into(), BplistValue::String(p.device_id.into()));
                root.insert("name".into(), BplistValue::String(p.name.into()));
                root.insert("model".into(), BplistValue::String(p.model.into()));
                root.insert("features".into(), BplistValue::UInt(p.features));
                root.insert("keepAliveSendStatsAsBody".into(), BplistValue::Bool(true));
            }
        }

        let body = encode_bplist(&BplistValue::Dict(root));
        build_rtsp_resp(200, Some("1"), &[], &body, p.empty_reason_phrase)
    }

    struct SimSrpState {
        v: FixedMontyForm<{ U3072::LIMBS }>,
        b: U3072,
        pad_b: [u8; 384],
        salt: [u8; 16],
        sent_backoff: bool,
    }

    impl SimSrpState {
        fn new_transient() -> Self {
            let salt = [0x2Au8; 16];
            let params = srp_monty_params();
            let g = FixedMontyForm::new(&srp_generator_g(), params);
            let k = FixedMontyForm::new(&srp_multiplier_k(), params);
            let ip_hash =
                Sha512::digest(format!("{SRP_USERNAME}:{TRANSIENT_PAIRING_PIN}").as_bytes());
            let mut hx = Sha512::new();
            hx.update(salt);
            hx.update(ip_hash);
            let x = u3072_from_be_bytes(&hx.finalize()).expect("x");
            let v = g.pow_bounded_exp(&x, 512);
            let b = u3072_from_be_bytes(&[0x5Bu8; 32]).expect("b");
            let server_b = ((k * v) + g.pow_bounded_exp(&b, 256)).retrieve();
            let pad_b = u3072_to_pad384(&server_b);
            Self {
                v,
                b,
                pad_b,
                salt,
                sent_backoff: false,
            }
        }

        fn verify_m3(&self, tlv: &BTreeMap<u8, Vec<u8>>) -> ([u8; 64], [u8; 64]) {
            let pad_a = tlv.get(&TLV_PUBLIC_KEY).expect("M3 A");
            let client_m1 = tlv.get(&TLV_PROOF).expect("M3 M1");
            let params = srp_monty_params();

            let mut hu = Sha512::new();
            hu.update(pad_a);
            hu.update(self.pad_b);
            let u = u3072_from_be_bytes(&hu.finalize()).expect("u");

            let a_monty = FixedMontyForm::new(&u3072_from_be_bytes(pad_a).expect("pad_a"), params);
            let s = (a_monty * self.v.pow_bounded_exp(&u, 512))
                .pow_bounded_exp(&self.b, 256)
                .retrieve();
            let k_digest = Sha512::digest(u3072_to_pad384(&s));
            let mut session_k = [0u8; 64];
            session_k.copy_from_slice(&k_digest);

            let h_n = Sha512::digest(RFC5054_3072_PRIME_BYTES);
            let h_g = Sha512::digest([SRP_GENERATOR as u8]);
            let mut h_xor = [0u8; 64];
            for i in 0..64 {
                h_xor[i] = h_n[i] ^ h_g[i];
            }
            let mut hm1 = Sha512::new();
            hm1.update(h_xor);
            hm1.update(Sha512::digest(SRP_USERNAME.as_bytes()));
            hm1.update(self.salt);
            hm1.update(pad_a);
            hm1.update(self.pad_b);
            hm1.update(session_k);
            assert_eq!(
                hm1.finalize().as_slice(),
                client_m1.as_slice(),
                "SRP M1 must verify"
            );

            let mut hm2 = Sha512::new();
            hm2.update(pad_a);
            hm2.update(client_m1);
            hm2.update(session_k);
            let mut m2 = [0u8; 64];
            m2.copy_from_slice(&hm2.finalize());
            (session_k, m2)
        }
    }

    struct SimVerifyState {
        shared_secret: [u8; 32],
        verify_key: [u8; 32],
        client_pub: [u8; 32],
        server_pub: [u8; 32],
    }

    async fn sim_control_listener(
        listener: AsyncTcpListener,
        shared: Arc<SharedSimState>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let _ = stream.set_nodelay(true);
                    let s = Arc::clone(&shared);
                    let rx = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _ = sim_handle_control(stream, s, rx).await;
                    });
                }
            }
        }
    }

    async fn sim_handle_control(
        mut stream: AsyncTcpStream,
        shared: Arc<SharedSimState>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let mut decoder = HttpByteDecoder::new();
        let mut hap: Option<HapCodec> = None;
        let mut pending_verify: Option<SimVerifyState> = None;
        let mut pending_srp: Option<SimSrpState> = None;
        let mut buf = [0u8; 8192];

        loop {
            let n = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { return Ok(()); }
                    continue;
                }
                r = stream.read(&mut buf) => match r {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(n) => n,
                }
            };

            if let Some(codec) = hap.as_mut() {
                codec.feed_ciphertext(&buf[..n]);
                while let Some(pt) = codec.poll_plaintext()? {
                    decoder.feed(&pt);
                }
            } else {
                decoder.feed(&buf[..n]);
            }

            while let Some(msg) = decoder.next_message()? {
                let method = msg.method.as_deref().unwrap_or("");
                let uri = msg.uri.as_deref().unwrap_or("");

                if hap.is_none() {
                    match (method, uri) {
                        ("GET", "/info") => {
                            shared.stats.info_requests.fetch_add(1, Ordering::Relaxed);
                            let resp = build_profile_info_response(&shared);
                            stream.write_all(&resp).await?;
                        }
                        ("POST", "/pair-setup") => {
                            let tlv = decode_tlv8(&msg.body)?;
                            let st = tlv
                                .get(&TLV_STATE)
                                .and_then(|v| v.first().copied())
                                .unwrap_or(0);
                            if st == 1 {
                                let srp =
                                    pending_srp.get_or_insert_with(SimSrpState::new_transient);
                                if shared.profile.transient_backoff_once && !srp.sent_backoff {
                                    srp.sent_backoff = true;
                                    let backoff_body = encode_tlv8(&[
                                        TlvItem::byte(TLV_STATE, 2),
                                        TlvItem::byte(TLV_ERROR, TLV_ERR_BACKOFF),
                                        TlvItem::new(TLV_RETRY_DELAY, 1u16.to_le_bytes()),
                                    ]);
                                    stream
                                        .write_all(&build_http_tlv_resp(
                                            &backoff_body,
                                            shared.profile.empty_reason_phrase,
                                        ))
                                        .await?;
                                } else {
                                    let m2_body = encode_tlv8(&[
                                        TlvItem::byte(TLV_STATE, 2),
                                        TlvItem::new(TLV_SALT, srp.salt.to_vec()),
                                        TlvItem::new(TLV_PUBLIC_KEY, srp.pad_b.to_vec()),
                                    ]);
                                    stream
                                        .write_all(&build_http_tlv_resp(
                                            &m2_body,
                                            shared.profile.empty_reason_phrase,
                                        ))
                                        .await?;
                                }
                            } else if st == 3 {
                                let srp = pending_srp.take().expect("srp state");
                                let (session_k, m2) = srp.verify_m3(&tlv);
                                let m4_body = encode_tlv8(&[
                                    TlvItem::byte(TLV_STATE, 4),
                                    TlvItem::new(TLV_PROOF, m2.to_vec()),
                                ]);
                                stream
                                    .write_all(&build_http_tlv_resp(
                                        &m4_body,
                                        shared.profile.empty_reason_phrase,
                                    ))
                                    .await?;
                                let (c2s, s2c) = derive_hap_control_keys(&session_k)?;
                                let mut secret32 = [0u8; 32];
                                secret32.copy_from_slice(&session_k[..32]);
                                let _ = shared.session_secret.send(Some(secret32));
                                shared
                                    .stats
                                    .transient_pair_ok
                                    .fetch_add(1, Ordering::Relaxed);
                                let mut srv_codec = HapCodec::new(&s2c, &c2s);
                                let trailing = decoder.take_remaining();
                                if !trailing.is_empty() {
                                    srv_codec.feed_ciphertext(&trailing);
                                    while let Some(pt) = srv_codec.poll_plaintext()? {
                                        decoder.feed(&pt);
                                    }
                                }
                                hap = Some(srv_codec);
                            }
                        }
                        ("POST", "/pair-verify") => {
                            let (resp, upgrade) =
                                sim_handle_pair_verify(&msg, &shared, &mut pending_verify)?;
                            stream.write_all(&resp).await?;
                            if let Some((secret, mut srv_codec)) = upgrade {
                                let _ = shared.session_secret.send(Some(secret));
                                shared.stats.pair_verify_ok.fetch_add(1, Ordering::Relaxed);
                                let trailing = decoder.take_remaining();
                                if !trailing.is_empty() {
                                    srv_codec.feed_ciphertext(&trailing);
                                    while let Some(pt) = srv_codec.poll_plaintext()? {
                                        decoder.feed(&pt);
                                    }
                                }
                                hap = Some(srv_codec);
                            }
                        }
                        _ => {
                            let cseq = msg.header("cseq").unwrap_or("1");
                            let resp = build_rtsp_resp(
                                200,
                                Some(cseq),
                                &[],
                                &[],
                                shared.profile.empty_reason_phrase,
                            );
                            stream.write_all(&resp).await?;
                        }
                    }
                } else {
                    if !shared.profile.step_delay.is_zero() {
                        sleep(shared.profile.step_delay).await;
                    }
                    let resp_plain = sim_handle_rtsp(&msg, &shared).await?;
                    if let Some(codec) = hap.as_mut() {
                        let wire = codec.encrypt_bytes(&resp_plain)?;
                        stream.write_all(&wire).await?;
                    }
                }
            }
        }
    }

    type SimVerifyOut = (Vec<u8>, Option<([u8; 32], HapCodec)>);

    fn sim_handle_pair_verify(
        msg: &HttpMessage,
        shared: &SharedSimState,
        pending: &mut Option<SimVerifyState>,
    ) -> Result<SimVerifyOut, CoreError> {
        let tlv = decode_tlv8(&msg.body)?;
        let st = tlv
            .get(&TLV_STATE)
            .and_then(|v| v.first().copied())
            .unwrap_or(0);
        if st == 1 {
            let mut client_pub = [0u8; 32];
            client_pub.copy_from_slice(tlv.get(&TLV_PUBLIC_KEY).expect("V1 pk"));
            let srv_sec = StaticSecret::from([0x7Au8; 32]);
            let server_pub = PublicKey::from(&srv_sec).to_bytes();
            let shared_secret = srv_sec
                .diffie_hellman(&PublicKey::from(client_pub))
                .to_bytes();
            let verify_key = hkdf_sha512_32(
                &shared_secret,
                b"Pair-Verify-Encrypt-Salt",
                b"Pair-Verify-Encrypt-Info",
            )?;
            let mut sig_msg = Vec::new();
            sig_msg.extend_from_slice(&server_pub);
            sig_msg.extend_from_slice(shared.profile.device_id.as_bytes());
            sig_msg.extend_from_slice(&client_pub);
            let sig = shared.server_signing_key.sign(&sig_msg);
            let sub = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, shared.profile.device_id.as_bytes().to_vec()),
                TlvItem::new(TLV_SIGNATURE, sig.to_bytes().to_vec()),
            ]);
            let aead = ChaCha20Poly1305::new(Key::from_slice(&verify_key));
            let enc = aead
                .encrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                    Payload {
                        msg: &sub,
                        aad: &[],
                    },
                )
                .expect("v2 enc");
            let v2_body = encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 2),
                TlvItem::new(TLV_PUBLIC_KEY, server_pub.to_vec()),
                TlvItem::new(TLV_ENCRYPTED_DATA, enc),
            ]);
            *pending = Some(SimVerifyState {
                shared_secret,
                verify_key,
                client_pub,
                server_pub,
            });
            Ok((
                build_http_tlv_resp(&v2_body, shared.profile.empty_reason_phrase),
                None,
            ))
        } else {
            let s = pending.take().expect("pending verify");
            let aead = ChaCha20Poly1305::new(Key::from_slice(&s.verify_key));
            let plain = aead
                .decrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg03"),
                    Payload {
                        msg: tlv.get(&TLV_ENCRYPTED_DATA).expect("V3 enc"),
                        aad: &[],
                    },
                )
                .expect("v3 dec");
            let sub = decode_tlv8(&plain)?;
            let cid = sub.get(&TLV_IDENTIFIER).expect("V3 cid");
            assert_eq!(cid.as_slice(), shared.client_uuid.as_bytes());
            let mut sig_arr = [0u8; 64];
            sig_arr.copy_from_slice(sub.get(&TLV_SIGNATURE).expect("V3 sig"));
            let mut verify_msg = Vec::new();
            verify_msg.extend_from_slice(&s.client_pub);
            verify_msg.extend_from_slice(cid);
            verify_msg.extend_from_slice(&s.server_pub);
            shared
                .client_verifying_key
                .verify_strict(&verify_msg, &Signature::from_bytes(&sig_arr))
                .expect("V3 sig valid");
            let (c2s, s2c) = derive_hap_control_keys(&s.shared_secret)?;
            let v4 = encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]);
            Ok((
                build_http_tlv_resp(&v4, shared.profile.empty_reason_phrase),
                Some((s.shared_secret, HapCodec::new(&s2c, &c2s))),
            ))
        }
    }

    async fn probe_client_ntp_0xd2(client_timing_port: u16) -> bool {
        let Ok(sock) = AsyncUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
            return false;
        };
        let req = NtpTimingPacket::pack_request(0x0007, 0xE800_0001_1234_5678);
        if sock
            .send_to(
                &req,
                SocketAddr::from((Ipv4Addr::LOCALHOST, client_timing_port)),
            )
            .await
            .is_err()
        {
            return false;
        }
        let mut rx = [0u8; 64];
        match timeout(Duration::from_millis(500), sock.recv_from(&mut rx)).await {
            Ok(Ok((n, _))) => {
                if let Ok(pkt) = NtpTimingPacket::unpack(&rx[..n]) {
                    pkt.is_response()
                        && pkt.originate_ntp == 0xE800_0001_1234_5678
                        && pkt.transmit_ntp > pkt.receive_ntp
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    async fn sim_handle_rtsp(
        msg: &HttpMessage,
        shared: &SharedSimState,
    ) -> Result<Vec<u8>, CoreError> {
        let method = msg.method.as_deref().unwrap_or("");
        let uri = msg.uri.as_deref().unwrap_or("");
        let cseq = msg.header("cseq");
        let p = &shared.profile;
        let ts_hdrs = [
            ("X-Apple-RequestReceivedTimestamp", "1234567"),
            ("X-Apple-ProcessingTime", "1"),
        ];

        match method {
            "OPTIONS" => Ok(build_rtsp_resp(
                p.options_status,
                cseq,
                &ts_hdrs,
                &[],
                p.empty_reason_phrase,
            )),
            "RECORD" => Ok(build_rtsp_resp(
                p.record_status,
                cseq,
                &ts_hdrs,
                &[],
                p.empty_reason_phrase,
            )),
            "SET_PARAMETER" => {
                let body_str = String::from_utf8_lossy(&msg.body).trim().to_string();
                let count = {
                    let mut vols = shared.stats.volume_bodies.lock().expect("vols");
                    vols.push(body_str);
                    vols.len()
                };
                // First two SET_PARAMETERs are initial calibration; subsequent ones are live volume updates
                let status = if count > 2 {
                    p.reject_live_volume_status.unwrap_or(200)
                } else {
                    200
                };
                Ok(build_rtsp_resp(
                    status,
                    cseq,
                    &ts_hdrs,
                    &[],
                    p.empty_reason_phrase,
                ))
            }
            "POST" if uri == "/feedback" => {
                shared
                    .stats
                    .feedback_requests
                    .fetch_add(1, Ordering::Relaxed);
                let resp_cseq = if p.omit_cseq_on_feedback { None } else { cseq };
                if p.reject_feedback_bplist && !msg.body.is_empty() {
                    return Ok(build_rtsp_resp(
                        415,
                        resp_cseq,
                        &[],
                        &[],
                        p.empty_reason_phrase,
                    ));
                }
                Ok(build_rtsp_resp(
                    200,
                    resp_cseq,
                    &ts_hdrs,
                    &[],
                    p.empty_reason_phrase,
                ))
            }
            "TEARDOWN" => {
                if !msg.body.is_empty() {
                    if let Ok(pl) = parse_bplist(&msg.body) {
                        if let Some(streams) = pl
                            .as_dict()
                            .and_then(|d| d.get("streams"))
                            .and_then(BplistValue::as_array)
                        {
                            let mut guard = shared.stats.teardown_stream_types.lock().expect("td");
                            for s in streams {
                                if let Some(t) = s
                                    .as_dict()
                                    .and_then(|d| d.get("type"))
                                    .and_then(BplistValue::as_u64)
                                {
                                    guard.push(t);
                                }
                            }
                        }
                    }
                }
                Ok(build_rtsp_resp(200, cseq, &[], &[], p.empty_reason_phrase))
            }
            "SETUP" => {
                let parsed = parse_bplist(&msg.body)?;
                let dict = parsed.as_dict().expect("setup dict");
                let stream_type = dict
                    .get("streams")
                    .and_then(BplistValue::as_array)
                    .and_then(|a| a.first())
                    .and_then(BplistValue::as_dict)
                    .and_then(|s| s.get("type"))
                    .and_then(BplistValue::as_u64);

                match stream_type {
                    None => {
                        // Phase 1 Control SETUP
                        if let Some(sm) = dict
                            .get("isScreenMirroringSession")
                            .and_then(BplistValue::as_bool)
                        {
                            shared
                                .stats
                                .is_screen_mirroring_flags
                                .lock()
                                .expect("sm")
                                .push(sm);
                        }
                        let proto = dict
                            .get("timingProtocol")
                            .and_then(BplistValue::as_str)
                            .unwrap_or("PTP");
                        if proto == "PTP" {
                            shared
                                .stats
                                .ptp_setup_attempts
                                .fetch_add(1, Ordering::Relaxed);
                            match p.timing_policy {
                                TimingPolicy::RejectPtpRequireNtpProbe(reject_status) => {
                                    Ok(build_rtsp_resp(
                                        reject_status,
                                        cseq,
                                        &[],
                                        &[],
                                        p.empty_reason_phrase,
                                    ))
                                }
                                TimingPolicy::ImplicitNtpDowngradeIn200 => {
                                    let resp_body =
                                        encode_bplist(&BplistValue::Dict(BTreeMap::from([
                                            (
                                                "eventPort".into(),
                                                BplistValue::UInt(u64::from(shared.event_port)),
                                            ),
                                            (
                                                "timingProtocol".into(),
                                                BplistValue::String("NTP".into()),
                                            ),
                                            (
                                                "timingPort".into(),
                                                BplistValue::UInt(u64::from(
                                                    shared.ntp_timing_port,
                                                )),
                                            ),
                                        ])));
                                    Ok(build_rtsp_resp(
                                        200,
                                        cseq,
                                        &ts_hdrs,
                                        &resp_body,
                                        p.empty_reason_phrase,
                                    ))
                                }
                                TimingPolicy::AcceptPtpWithClockId(cid) => {
                                    let peer = BTreeMap::from([
                                        ("ClockID".into(), BplistValue::UInt(cid)),
                                        ("ID".into(), BplistValue::String(p.device_id.into())),
                                    ]);
                                    let resp_body =
                                        encode_bplist(&BplistValue::Dict(BTreeMap::from([
                                            (
                                                "eventPort".into(),
                                                BplistValue::UInt(u64::from(shared.event_port)),
                                            ),
                                            ("skipRecord".into(), BplistValue::Bool(false)),
                                            (
                                                "timingPeerInfo".into(),
                                                BplistValue::Dict(peer.clone()),
                                            ),
                                            (
                                                "timingPeerList".into(),
                                                BplistValue::Array(vec![BplistValue::Dict(peer)]),
                                            ),
                                        ])));
                                    Ok(build_rtsp_resp(
                                        200,
                                        cseq,
                                        &ts_hdrs,
                                        &resp_body,
                                        p.empty_reason_phrase,
                                    ))
                                }
                                TimingPolicy::AcceptPtpEmptyPeerList => {
                                    let resp_body =
                                        encode_bplist(&BplistValue::Dict(BTreeMap::from([
                                            (
                                                "eventPort".into(),
                                                BplistValue::UInt(u64::from(shared.event_port)),
                                            ),
                                            (
                                                "timingPeerList".into(),
                                                BplistValue::Array(Vec::new()),
                                            ),
                                        ])));
                                    Ok(build_rtsp_resp(
                                        200,
                                        cseq,
                                        &ts_hdrs,
                                        &resp_body,
                                        p.empty_reason_phrase,
                                    ))
                                }
                            }
                        } else {
                            // NTP Phase 1 SETUP
                            shared
                                .stats
                                .ntp_setup_attempts
                                .fetch_add(1, Ordering::Relaxed);
                            let client_tport = dict
                                .get("timingPort")
                                .and_then(BplistValue::as_u64)
                                .unwrap_or(0) as u16;
                            if client_tport == 0 {
                                return Ok(build_rtsp_resp(
                                    400,
                                    cseq,
                                    &[],
                                    &[],
                                    p.empty_reason_phrase,
                                ));
                            }
                            if probe_client_ntp_0xd2(client_tport).await {
                                shared
                                    .stats
                                    .ntp_probes_answered
                                    .fetch_add(1, Ordering::Relaxed);
                            } else {
                                return Ok(build_rtsp_resp(
                                    500,
                                    cseq,
                                    &[],
                                    &[],
                                    p.empty_reason_phrase,
                                ));
                            }
                            let resp_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([
                                (
                                    "eventPort".into(),
                                    BplistValue::UInt(u64::from(shared.event_port)),
                                ),
                                (
                                    "timingPort".into(),
                                    BplistValue::UInt(u64::from(shared.ntp_timing_port)),
                                ),
                                ("skipRecord".into(), BplistValue::Bool(false)),
                            ])));
                            Ok(build_rtsp_resp(
                                200,
                                cseq,
                                &ts_hdrs,
                                &resp_body,
                                p.empty_reason_phrase,
                            ))
                        }
                    }
                    Some(96) => {
                        shared
                            .stats
                            .audio_setup_requests
                            .fetch_add(1, Ordering::Relaxed);
                        let sd = dict
                            .get("streams")
                            .and_then(BplistValue::as_array)
                            .and_then(|a| a.first())
                            .and_then(BplistValue::as_dict)
                            .expect("audio stream dict");
                        if let Some(us) = sd.get("usingScreen").and_then(BplistValue::as_bool) {
                            shared.stats.using_screen_flags.lock().expect("us").push(us);
                        }
                        let has_f59 = sd.contains_key("streamConnections");
                        let has_redundant = sd.contains_key("redundantAudio");
                        let sr = sd.get("sr").and_then(BplistValue::as_u64).unwrap_or(44_100);

                        match p.audio_policy {
                            AudioPolicy::Feature59And48k => {}
                            AudioPolicy::Legacy44kOnly => {
                                if has_f59 || sr != u64::from(ALAC_SAMPLE_RATE) {
                                    return Ok(build_rtsp_resp(
                                        461,
                                        cseq,
                                        &[],
                                        &[],
                                        p.empty_reason_phrase,
                                    ));
                                }
                            }
                            AudioPolicy::TopLevelPortsNoRedundant44k => {
                                if has_f59 || has_redundant || sr != u64::from(ALAC_SAMPLE_RATE) {
                                    return Ok(build_rtsp_resp(
                                        400,
                                        cseq,
                                        &[],
                                        &[],
                                        p.empty_reason_phrase,
                                    ));
                                }
                            }
                        }

                        if let Some(shk) = sd.get("shk").and_then(BplistValue::as_bytes) {
                            if shk.len() == 32 {
                                let mut key = [0u8; 32];
                                key.copy_from_slice(shk);
                                *shared.audio_key.lock().expect("audio_key") = Some(key);
                            }
                        }

                        let resp_body = match p.audio_policy {
                            AudioPolicy::TopLevelPortsNoRedundant44k => {
                                // Quirky TV returning top-level dataPort/controlPort without `streams` array
                                encode_bplist(&BplistValue::Dict(BTreeMap::from([
                                    (
                                        "dataPort".into(),
                                        BplistValue::UInt(u64::from(shared.audio_data_port)),
                                    ),
                                    (
                                        "controlPort".into(),
                                        BplistValue::UInt(u64::from(shared.audio_control_port)),
                                    ),
                                ])))
                            }
                            _ => encode_bplist(&BplistValue::Dict(BTreeMap::from([(
                                "streams".into(),
                                BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                                    ("type".into(), BplistValue::UInt(96)),
                                    (
                                        "dataPort".into(),
                                        BplistValue::UInt(u64::from(shared.audio_data_port)),
                                    ),
                                    (
                                        "controlPort".into(),
                                        BplistValue::UInt(u64::from(shared.audio_control_port)),
                                    ),
                                ]))]),
                            )]))),
                        };
                        Ok(build_rtsp_resp(
                            200,
                            cseq,
                            &ts_hdrs,
                            &resp_body,
                            p.empty_reason_phrase,
                        ))
                    }
                    Some(110) => {
                        shared
                            .stats
                            .video_setup_requests
                            .fetch_add(1, Ordering::Relaxed);
                        if matches!(p.video_policy, VideoPolicy::RejectAllAudioOnly) {
                            return Ok(build_rtsp_resp(501, cseq, &[], &[], p.empty_reason_phrase));
                        }
                        let sd = dict
                            .get("streams")
                            .and_then(BplistValue::as_array)
                            .and_then(|a| a.first())
                            .and_then(BplistValue::as_dict)
                            .expect("video stream dict");
                        if let Some(cid) =
                            sd.get("streamConnectionID").and_then(BplistValue::as_u64)
                        {
                            let _ = shared.video_conn_id.send(Some(cid));
                        }
                        let resp_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
                            "streams".into(),
                            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                                ("type".into(), BplistValue::UInt(110)),
                                (
                                    "dataPort".into(),
                                    BplistValue::UInt(u64::from(shared.video_port)),
                                ),
                            ]))]),
                        )])));
                        Ok(build_rtsp_resp(
                            200,
                            cseq,
                            &ts_hdrs,
                            &resp_body,
                            p.empty_reason_phrase,
                        ))
                    }
                    _ => Ok(build_rtsp_resp(400, cseq, &[], &[], p.empty_reason_phrase)),
                }
            }
            _ => Ok(build_rtsp_resp(200, cseq, &[], &[], p.empty_reason_phrase)),
        }
    }

    async fn sim_event_listener(
        listener: AsyncTcpListener,
        shared: Arc<SharedSimState>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break; };
                    let secret_rx = shared.session_secret_rx.clone();
                    let mut srx = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _secret = *secret_rx.borrow();
                        if let Some(sec) = _secret {
                            let _ = derive_hap_event_keys(&sec);
                        }
                        let mut buf = [0u8; 512];
                        loop {
                            tokio::select! {
                                _ = srx.changed() => { if *srx.borrow() { break; } }
                                r = stream.read(&mut buf) => match r {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {}
                                }
                            }
                        }
                    });
                }
            }
        }
    }

    async fn sim_video_listener(
        listener: AsyncTcpListener,
        shared: Arc<SharedSimState>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut attempt_idx = 0usize;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break; };
                    attempt_idx += 1;
                    let cur_attempt = attempt_idx;
                    let s = Arc::clone(&shared);
                    let mut srx = shutdown_rx.clone();
                    tokio::spawn(async move {
                        // Simulate third-party TV closing attempt #1 (HapDataStreamChaCha)
                        // and accepting attempt #2 (Aes128CtrStreamKey16).
                        if matches!(s.profile.video_policy, VideoPolicy::RejectChaChaAcceptAesCtr16)
                            && cur_attempt == 1
                        {
                            let mut probe = [0u8; 256];
                            let _ = timeout(Duration::from_millis(200), stream.read(&mut probe)).await;
                            drop(stream);
                            return;
                        }

                        let mut hdr_buf = [0u8; VIDEO_HEADER_SIZE];
                        loop {
                            let read_res = tokio::select! {
                                _ = srx.changed() => { if *srx.borrow() { break; } continue; }
                                r = stream.read_exact(&mut hdr_buf) => r,
                            };
                            if read_res.is_err() {
                                break;
                            }
                            let Ok(hdr) = ApScreenProtocolHeader::unpack(&hdr_buf) else {
                                break;
                            };
                            let payload_len = hdr.payload_size as usize;
                            let mut payload = vec![0u8; payload_len];
                            if payload_len > 0 && stream.read_exact(&mut payload).await.is_err() {
                                break;
                            }
                            let _ = *s.video_conn_id_rx.borrow();
                            if hdr.payload_type == PAYLOAD_TYPE_VIDEO {
                                s.stats.video_frames_received.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    });
                }
            }
        }
    }

    async fn sim_audio_data_loop(
        udp: AsyncUdpSocket,
        shared: Arc<SharedSimState>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, _)) = res else { break; };
                    if n < 12 { continue; }
                    let key_opt = *shared.audio_key.lock().expect("audio key");
                    let Some(key) = key_opt else { continue; };
                    if let Ok((hdr, plain)) = decrypt_audio_packet(&buf[..n], &key) {
                        let primary = if hdr.payload_type == RTP_PAYLOAD_TYPE_AUDIO_RED {
                            let red_bytes: usize = parse_red_prefix(&buf[12..n])
                                .map(|(blocks, _)| blocks.iter().map(|b| b.length).sum())
                                .unwrap_or(0);
                            plain.get(red_bytes..).unwrap_or(&plain)
                        } else {
                            &plain
                        };
                        if decode_alac_apple_verbatim(primary).is_ok() {
                            shared
                                .stats
                                .audio_packets_decrypted
                                .fetch_add(1, Ordering::Relaxed);
                            if hdr.payload_type == RTP_PAYLOAD_TYPE_AUDIO_RED {
                                shared
                                    .stats
                                    .audio_packets_pt97
                                    .fetch_add(1, Ordering::Relaxed);
                            } else {
                                shared
                                    .stats
                                    .audio_packets_pt96
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        }
    }

    async fn sim_audio_control_loop(
        udp: AsyncUdpSocket,
        shared: Arc<SharedSimState>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut buf = [0u8; 512];
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, src)) = res else { break; };
                    if n >= PTP_SYNC_PACKET_LEN
                        && buf[1] == PTP_PAYLOAD_TYPE
                        && unpack_ptp_time_announce(&buf[..n]).is_ok()
                    {
                        shared.stats.ptp_0xd7_received.fetch_add(1, Ordering::Relaxed);
                    } else if n >= NTP_SYNC_PACKET_LEN
                        && buf[1] == NTP_PAYLOAD_TYPE
                        && unpack_ntp_time_announce(&buf[..n]).is_ok()
                    {
                        shared.stats.ntp_0xd4_received.fetch_add(1, Ordering::Relaxed);
                        if shared
                            .stats
                            .probe_nack_on_first_d4
                            .swap(false, Ordering::AcqRel)
                        {
                            // Send an AirPlay 2 0xD5 audio NACK for seq=1, count=1 back to sender's
                            // audioControlPort to verify NACK recovery stays alive after NTP fallback.
                            let nack = [0x80u8, 0xD5, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00];
                            let _ = udp.send_to(&nack, src).await;
                        }
                    } else if n >= 16 && buf[1] == 0xD6 {
                        shared
                            .stats
                            .audio_retransmits_0xd6_received
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    async fn sim_ntp_timing_responder_loop(
        udp: AsyncUdpSocket,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let clock = TimingClock::new(0, 0);
        clock.set_sender_master(true);
        let mut buf = [0u8; 256];
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, src)) = res else { break; };
                    let rx = clock.now_ntp_compact();
                    let tx = clock.now_ntp_compact().max(rx.saturating_add(1));
                    if let Some(reply) = pack_ntp_timing_response(&buf[..n], rx, tx) {
                        let _ = udp.send_to(&reply, src).await;
                    }
                }
            }
        }
    }

    async fn drive_session_to_ready(
        client: &mut TokioAirPlay2Client<AirPlay2Session>,
    ) -> SessionEvent {
        timeout(Duration::from_secs(6), client.drive_until_streaming_ready())
            .await
            .expect("handshake within 6s")
            .expect("handshake ok")
    }

    async fn clean_teardown(client: &mut TokioAirPlay2Client<AirPlay2Session>) {
        let _ = client.request_teardown().await;
        let _ = timeout(
            Duration::from_secs(2),
            client.drive_until_event(|e| matches!(e, SessionEvent::Torndown)),
        )
        .await;
    }

    #[tokio::test]
    async fn test_profile_1_apple_tv_4k_ptp_mirror_alac_hap_coreutils() {
        let sim = SimulatedReceiver::start(ReceiverProfile::apple_tv_4k()).await;
        let dev = probe_direct_ip_async(&sim.control_addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe Apple TV 4K");
        assert_eq!(dev.receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert!(dev.supports_video_mirroring());
        assert!(dev.features.supports_ptp());
        assert!(dev.supports_48khz_alac());

        let cfg = AirPlay2SessionConfig::new(
            dev.clone(),
            AirPlay2Auth::PairedCredential(sim.credential.clone()),
        )
        .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback);

        let mut client = TokioAirPlay2Client::new(dev.ip, AirPlay2Session::new(cfg));
        let ev = drive_session_to_ready(&mut client).await;
        match ev {
            SessionEvent::StreamingReady {
                video_cipher,
                video_data_port,
                audio_data_port,
                ..
            } => {
                assert_eq!(video_cipher, MirrorCipherMode::HapDataStreamChaCha);
                assert!(video_data_port > 0);
                assert!(audio_data_port > 0);
            }
            other => panic!("expected StreamingReady, got {other:?}"),
        }

        assert_eq!(
            client.protocol().active_timing_protocol(),
            Some(TimingProtocol::Ptp)
        );
        assert_eq!(
            client.protocol().timing_mode(),
            Some(TimingMode::PtpConfirmed)
        );
        assert_eq!(client.protocol().clock_id(), 0x0011_22FF_FE33_4455);
        assert_eq!(
            client.protocol().negotiated_audio_codec(),
            RealtimeAudioFormat::Alac48kHz16BitStereo
        );

        // Stream H.264 video + 48 kHz ALAC audio + live volume adjustment
        let frame =
            build_synthetic_h264_test_frame(320, 192, 0, SyntheticPatternStyle::CompactGrayI16x16);
        let now = client.now_ns();
        client
            .protocol_mut()
            .send_codec_data(now, &frame.avcc_record())
            .expect("codec data");
        client
            .send_video_frame(&frame.avcc_idr_au(), true, now, 320, 192)
            .await
            .expect("send IDR");

        let mut tone = StereoTestToneGenerator::with_sample_rate(48_000);
        for _ in 0..4 {
            let pcm = tone.next_frame().payload;
            client
                .send_audio_frame(&pcm, true)
                .await
                .expect("send audio");
        }

        let now = client.now_ns();
        client
            .protocol_mut()
            .set_volume_db(now, -9.5)
            .expect("set volume");
        client.flush_outputs().await.expect("flush volume");
        sleep(Duration::from_millis(60)).await;

        clean_teardown(&mut client).await;
        sleep(Duration::from_millis(40)).await;

        assert_eq!(sim.stats.pair_verify_ok.load(Ordering::Relaxed), 1);
        assert_eq!(sim.stats.ptp_setup_attempts.load(Ordering::Relaxed), 1);
        assert_eq!(sim.stats.ntp_setup_attempts.load(Ordering::Relaxed), 0);
        assert!(sim.stats.video_setup_requests.load(Ordering::Relaxed) >= 1);
        assert!(sim.stats.video_frames_received.load(Ordering::Relaxed) >= 1);
        assert!(sim.stats.audio_packets_decrypted.load(Ordering::Relaxed) >= 4);
        assert!(sim.stats.ptp_0xd7_received.load(Ordering::Relaxed) >= 1);
        assert!(sim
            .stats
            .volume_bodies
            .lock()
            .expect("vols")
            .iter()
            .any(|v| v == "volume: -9.500000"));
        let td = sim.stats.teardown_stream_types.lock().expect("td").clone();
        assert!(td.contains(&96) && td.contains(&110));

        sim.shutdown().await;
    }

    #[tokio::test]
    async fn test_profile_2_homepod_audio_only_speaker_alac_volume_zero_video_setup() {
        let sim = SimulatedReceiver::start(ReceiverProfile::homepod_audio_only()).await;
        let dev = probe_direct_ip_async(&sim.control_addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe HomePod");

        // Verify HomePod classification: AudioOnly, never dropped, no video mirroring
        assert_eq!(dev.receiver_kind(), ReceiverKind::AudioOnly);
        assert!(dev.is_audio_only());
        assert!(!dev.supports_video_mirroring());
        assert!(!dev.is_supported_screen_receiver());
        assert!(dev.is_supported_audio_receiver());
        assert!(dev.is_supported_receiver());

        let auth = recommended_auth_strategy(&dev, None);
        assert!(matches!(auth, AirPlay2Auth::TransientPin3939));

        let cfg = AirPlay2SessionConfig::new_audio_only(dev.clone(), auth)
            .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback);
        assert!(cfg.stream_mode.is_audio_only());
        assert!(!cfg.include_screen_capture_acl);

        let mut client = TokioAirPlay2Client::new(dev.ip, AirPlay2Session::new(cfg));
        let ev = drive_session_to_ready(&mut client).await;
        match ev {
            SessionEvent::StreamingReady {
                video_data_port,
                audio_data_port,
                audio_control_port,
                ..
            } => {
                assert_eq!(
                    video_data_port, 0,
                    "AudioOnly must have video_data_port == 0"
                );
                assert!(audio_data_port > 0);
                assert!(audio_control_port > 0);
            }
            other => panic!("expected StreamingReady, got {other:?}"),
        }

        assert!(client.protocol().is_audio_only());
        assert_eq!(
            client.protocol().stream_mode(),
            SessionStreamMode::AudioOnly
        );
        assert_eq!(client.protocol().negotiated_video_cipher(), None);
        assert_eq!(
            client.protocol().active_timing_protocol(),
            Some(TimingProtocol::Ptp)
        );

        // Sending video frames in AudioOnly mode must return a clear Unsupported error
        let dummy_video = client.send_video_frame(&[0u8; 16], true, 0, 320, 192).await;
        assert!(matches!(dummy_video, Err(CoreError::Unsupported(_))));

        // Stream ALAC audio frames (48 kHz negotiated from HomePod /info!)
        let mut tone = StereoTestToneGenerator::with_sample_rate(48_000);
        for _ in 0..5 {
            let pcm = tone.next_frame().payload;
            client
                .send_audio_frame(&pcm, true)
                .await
                .expect("send audio");
        }

        // Exercise live volume control: 50% (-15 dB), mute (-144 dB), 100% (0 dB)
        let now = client.now_ns();
        client
            .protocol_mut()
            .set_volume_linear(now, 0.5)
            .expect("vol 0.5");
        client
            .protocol_mut()
            .set_volume_db(now + 10_000_000, AIRPLAY_VOLUME_MUTED_DB)
            .expect("mute");
        client
            .protocol_mut()
            .set_volume_linear(now + 20_000_000, 1.0)
            .expect("vol 1.0");
        client.flush_outputs().await.expect("flush volumes");
        assert_eq!(client.protocol().volume_db(), 0.0);

        sleep(Duration::from_millis(60)).await;
        clean_teardown(&mut client).await;
        sleep(Duration::from_millis(40)).await;

        // Strictly verify ZERO streamType=110 video setup, frames, or teardown!
        assert_eq!(sim.stats.transient_pair_ok.load(Ordering::Relaxed), 1);
        assert_eq!(
            sim.stats.video_setup_requests.load(Ordering::Relaxed),
            0,
            "AudioOnly session MUST NEVER send streamType=110 video SETUP"
        );
        assert_eq!(sim.stats.video_frames_received.load(Ordering::Relaxed), 0);
        assert!(sim.stats.audio_packets_decrypted.load(Ordering::Relaxed) >= 5);
        assert!(sim.stats.ptp_0xd7_received.load(Ordering::Relaxed) >= 1);
        assert_eq!(
            *sim.stats.is_screen_mirroring_flags.lock().expect("sm"),
            vec![false],
            "Phase 1 Control SETUP must set isScreenMirroringSession=false in AudioOnly"
        );
        assert_eq!(
            *sim.stats.using_screen_flags.lock().expect("us"),
            vec![false],
            "Phase 2 Audio SETUP must set usingScreen=false in AudioOnly"
        );

        let vols = sim.stats.volume_bodies.lock().expect("vols").clone();
        assert!(vols.iter().any(|v| v == "volume: -15.000000"));
        assert!(vols.iter().any(|v| v == "volume: -144.000000"));

        let td = sim.stats.teardown_stream_types.lock().expect("td").clone();
        assert_eq!(
            td,
            vec![96],
            "AudioOnly TEARDOWN must only tear down streamType=96 (never 110)"
        );

        sim.shutdown().await;
    }

    #[tokio::test]
    async fn test_profile_3a_roku_tv_ntp_only_transient_legacy_audio() {
        let sim = SimulatedReceiver::start(ReceiverProfile::roku_ntp_only()).await;
        let dev = probe_direct_ip_async(&sim.control_addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe Roku");
        assert_eq!(dev.id, "02:AA:BB:CC:03:03");
        assert_eq!(dev.name, "Den Roku 4K TV");
        assert_eq!(dev.receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert!(!dev.features.supports_ptp());

        // Caller asks for PtpWithNtpFallback; receiver lacks SUPPORTS_PTP -> auto-selects NTP!
        let cfg = AirPlay2SessionConfig::new(dev.clone(), AirPlay2Auth::TransientPin3939)
            .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback);
        let mut client = TokioAirPlay2Client::new(dev.ip, AirPlay2Session::new(cfg));
        let ev = drive_session_to_ready(&mut client).await;
        assert!(matches!(ev, SessionEvent::StreamingReady { .. }));

        assert_eq!(
            client.protocol().active_timing_protocol(),
            Some(TimingProtocol::Ntp)
        );
        assert_eq!(client.protocol().timing_mode(), Some(TimingMode::Ntp));
        assert_eq!(
            client.protocol().timing_fallback_reason(),
            Some(TimingFallbackReason::ReceiverLacksPtp)
        );
        assert_eq!(
            client.protocol().negotiated_audio_codec(),
            RealtimeAudioFormat::Alac44kHz16BitStereo
        );

        let mut tone = StereoTestToneGenerator::new();
        for _ in 0..3 {
            let pcm = tone.next_frame().payload;
            client.send_audio_frame(&pcm, true).await.expect("audio");
        }
        sleep(Duration::from_millis(60)).await;
        clean_teardown(&mut client).await;

        assert_eq!(sim.stats.ptp_setup_attempts.load(Ordering::Relaxed), 0);
        assert_eq!(sim.stats.ntp_setup_attempts.load(Ordering::Relaxed), 1);
        assert!(sim.stats.ntp_probes_answered.load(Ordering::Relaxed) >= 1);
        assert!(sim.stats.ntp_0xd4_received.load(Ordering::Relaxed) >= 1);
        assert!(sim.stats.audio_packets_decrypted.load(Ordering::Relaxed) >= 3);
        // Feature 59 rejected -> legacy 44.1 kHz retry succeeded (2 audio SETUP attempts)
        assert_eq!(sim.stats.audio_setup_requests.load(Ordering::Relaxed), 2);

        sim.shutdown().await;
    }

    #[tokio::test]
    async fn test_profile_3b_samsung_tizen_quirky_info_backoff_and_rtsp_tolerances() {
        let sim = SimulatedReceiver::start(ReceiverProfile::samsung_tizen_quirky()).await;
        let dev = probe_direct_ip_async(&sim.control_addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe Samsung");
        assert_eq!(dev.name, "Samsung Q90T");
        assert_eq!(dev.model, "Samsung");
        assert_eq!(dev.max_display_mode, Some((3840, 2160, 60)));
        assert!(!dev.features.supports_ptp());

        let cfg = AirPlay2SessionConfig::new(dev.clone(), AirPlay2Auth::TransientPin3939)
            .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback)
            .with_rtsp_step_timeout_ns(SLOW_TV_RTSP_HANDSHAKE_STEP_TIMEOUT_NS);
        let mut client = TokioAirPlay2Client::new(dev.ip, AirPlay2Session::new(cfg));
        let ev = drive_session_to_ready(&mut client).await;
        assert!(matches!(ev, SessionEvent::StreamingReady { .. }));

        assert_eq!(
            client.protocol().active_timing_protocol(),
            Some(TimingProtocol::Ntp)
        );
        let mut tone = StereoTestToneGenerator::new();
        client
            .send_audio_frame(&tone.next_frame().payload, true)
            .await
            .expect("send samsung audio");
        sleep(Duration::from_millis(60)).await;
        clean_teardown(&mut client).await;

        assert_eq!(sim.stats.transient_pair_ok.load(Ordering::Relaxed), 1);
        // Attempt 1 (F59 44.1k + red) -> 400, Attempt 2 (legacy 44.1k + red) -> 400,
        // Attempt 3 (minimal legacy 44.1k without redundantAudio) -> 200 OK with top-level ports
        // and non-RED PT=96 audio framing!
        assert_eq!(sim.stats.audio_setup_requests.load(Ordering::Relaxed), 3);
        assert_eq!(
            client
                .protocol()
                .rtsp()
                .and_then(|r| r.audio_params())
                .map(|a| a.redundant_audio),
            Some(false)
        );
        assert!(sim.stats.audio_packets_decrypted.load(Ordering::Relaxed) >= 1);
        assert!(
            sim.stats.audio_packets_pt96.load(Ordering::Relaxed) >= 1,
            "Step 3 fallback omitting redundantAudio must emit PT=96 packets"
        );
        assert_eq!(
            sim.stats.audio_packets_pt97.load(Ordering::Relaxed),
            0,
            "Step 3 fallback omitting redundantAudio must not emit PT=97 RED packets"
        );

        sim.shutdown().await;
    }

    #[tokio::test]
    async fn test_profile_3c_lg_webos_implicit_ntp_and_sony_bravia_slow_aes_ctr() {
        // Part A: LG webOS implicit NTP downgrade in Phase 1 200 OK + fixed-volume 451 tolerance
        let lg = SimulatedReceiver::start(ReceiverProfile::lg_webos_implicit_ntp()).await;
        let lg_dev = probe_direct_ip_async(&lg.control_addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe LG");
        assert!(lg_dev.features.supports_ptp());
        assert_eq!(lg_dev.max_display_mode, Some((3840, 2160, 60)));

        let lg_cfg = AirPlay2SessionConfig::new(lg_dev.clone(), AirPlay2Auth::TransientPin3939)
            .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback);
        let mut lg_client = TokioAirPlay2Client::new(lg_dev.ip, AirPlay2Session::new(lg_cfg));
        let ev = drive_session_to_ready(&mut lg_client).await;
        assert!(matches!(ev, SessionEvent::StreamingReady { .. }));
        assert_eq!(
            lg_client.protocol().active_timing_protocol(),
            Some(TimingProtocol::Ntp)
        );
        assert_eq!(
            lg_client.protocol().timing_mode(),
            Some(TimingMode::NtpFallback)
        );
        assert_eq!(
            lg_client.protocol().timing_fallback_reason(),
            Some(TimingFallbackReason::ReceiverRejectedPtpSetup { status: 200 })
        );
        assert!(
            lg_client.protocol().local_timing_port() > 0,
            "implicit 200 OK NTP downgrade must bind TimingUdp and advertise timingPort via Phase 1 NTP re-SETUP"
        );

        // Live volume adjustment returns 451 on LG line-out; must NOT fail the session!
        let now = lg_client.now_ns();
        lg_client
            .protocol_mut()
            .set_volume_db(now, -6.0)
            .expect("queue vol");
        lg_client.flush_outputs().await.expect("flush vol");
        let _ = timeout(Duration::from_millis(120), lg_client.step()).await;
        assert!(lg_client.protocol().is_streaming_ready());

        clean_teardown(&mut lg_client).await;
        assert_eq!(lg.stats.ptp_setup_attempts.load(Ordering::Relaxed), 1);
        assert_eq!(
            lg.stats.ntp_setup_attempts.load(Ordering::Relaxed),
            1,
            "implicit 200 OK NTP downgrade must re-send Phase 1 NTP SETUP carrying local timingPort"
        );
        assert!(
            lg.stats.ntp_probes_answered.load(Ordering::Relaxed) >= 1,
            "receiver must receive our timingPort and complete 0xD2 -> 0xD3 calibration"
        );
        lg.shutdown().await;

        // Part B: Sony Bravia slower SETUP/RECORD + AES-128-CTR cipher probe fallback + 415 feedback tolerance
        let sony = SimulatedReceiver::start(ReceiverProfile::sony_bravia_slow_aes_ctr()).await;
        let sony_dev =
            probe_direct_ip_async(&sony.control_addr.to_string(), Duration::from_secs(2))
                .await
                .expect("probe Sony");
        assert!(sony_dev.keep_alive_send_stats_as_body);

        let sony_cfg = AirPlay2SessionConfig::new(sony_dev.clone(), AirPlay2Auth::TransientPin3939)
            .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback)
            .with_rtsp_step_timeout_ns(SLOW_TV_RTSP_HANDSHAKE_STEP_TIMEOUT_NS);
        let mut sony_client = TokioAirPlay2Client::new(sony_dev.ip, AirPlay2Session::new(sony_cfg));
        let ev = drive_session_to_ready(&mut sony_client).await;
        match ev {
            SessionEvent::StreamingReady { video_cipher, .. } => {
                assert_eq!(
                    video_cipher,
                    MirrorCipherMode::Aes128CtrStreamKey16,
                    "Sony rejecting HapDataStreamChaCha must auto-probe Aes128CtrStreamKey16"
                );
            }
            other => panic!("expected StreamingReady, got {other:?}"),
        }
        assert_eq!(
            sony_client.protocol().active_timing_protocol(),
            Some(TimingProtocol::Ntp)
        );

        clean_teardown(&mut sony_client).await;
        sony.shutdown().await;
    }

    #[tokio::test]
    async fn test_profile_4a_automatic_ptp_to_ntp_fallback_on_receiver_rejection() {
        for reject_status in [400u16, 461, 501] {
            let mut profile = ReceiverProfile::apple_tv_4k();
            profile.name = "PTP-Rejecting TV";
            profile.timing_policy = TimingPolicy::RejectPtpRequireNtpProbe(reject_status);
            let sim = SimulatedReceiver::start(profile).await;
            let dev = probe_direct_ip_async(&sim.control_addr.to_string(), Duration::from_secs(2))
                .await
                .expect("probe");
            assert!(dev.features.supports_ptp());

            let cfg = AirPlay2SessionConfig::new(
                dev.clone(),
                AirPlay2Auth::PairedCredential(sim.credential.clone()),
            )
            .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback);

            let mut client = TokioAirPlay2Client::new(dev.ip, AirPlay2Session::new(cfg));
            let ev = drive_session_to_ready(&mut client).await;
            assert!(matches!(ev, SessionEvent::StreamingReady { .. }));

            assert_eq!(
                client.protocol().active_timing_protocol(),
                Some(TimingProtocol::Ntp),
                "reject status {reject_status} must fall back to NTP"
            );
            assert_eq!(
                client.protocol().timing_mode(),
                Some(TimingMode::NtpFallback)
            );
            assert_eq!(
                client.protocol().timing_fallback_reason(),
                Some(TimingFallbackReason::ReceiverRejectedPtpSetup {
                    status: reject_status
                })
            );

            sleep(Duration::from_millis(40)).await;
            clean_teardown(&mut client).await;

            assert_eq!(sim.stats.ptp_setup_attempts.load(Ordering::Relaxed), 1);
            assert_eq!(sim.stats.ntp_setup_attempts.load(Ordering::Relaxed), 1);
            assert!(sim.stats.ntp_probes_answered.load(Ordering::Relaxed) >= 1);
            assert!(sim.stats.ntp_0xd4_received.load(Ordering::Relaxed) >= 1);
            assert_eq!(sim.stats.ptp_0xd7_received.load(Ordering::Relaxed), 0);

            sim.shutdown().await;
        }
    }

    #[tokio::test]
    async fn test_profile_4b_automatic_ptp_to_ntp_fallback_on_local_ptp_sync_failure() {
        // 1. Optional ptp_confirm_timeout_ns automatically falls back PTP -> NTP when ClockID stays 0
        let mut profile = ReceiverProfile::apple_tv_4k();
        profile.timing_policy = TimingPolicy::AcceptPtpEmptyPeerList;
        let sim = SimulatedReceiver::start(profile).await;
        let dev = probe_direct_ip_async(&sim.control_addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe");

        let cfg = AirPlay2SessionConfig::new(
            dev.clone(),
            AirPlay2Auth::PairedCredential(sim.credential.clone()),
        )
        .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback)
        .with_ptp_confirm_timeout_ns(150_000_000); // 150 ms confirmation deadline

        let mut client = TokioAirPlay2Client::new(dev.ip, AirPlay2Session::new(cfg));
        let ev = drive_session_to_ready(&mut client).await;
        assert!(matches!(ev, SessionEvent::StreamingReady { .. }));

        // Step past the 150 ms PTP confirmation deadline to trigger automatic LocalPtpSyncFailed -> NTP
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while client.protocol().active_timing_protocol() != Some(TimingProtocol::Ntp)
            && tokio::time::Instant::now() < deadline
        {
            let _ = timeout(Duration::from_millis(300), client.step()).await;
        }

        assert_eq!(
            client.protocol().active_timing_protocol(),
            Some(TimingProtocol::Ntp)
        );
        assert_eq!(
            client.protocol().timing_mode(),
            Some(TimingMode::NtpFallback)
        );
        assert_eq!(
            client.protocol().timing_fallback_reason(),
            Some(TimingFallbackReason::LocalPtpSyncFailed)
        );
        assert!(client.protocol().local_timing_port() > 0);
        sleep(Duration::from_millis(50)).await;
        assert!(sim.stats.ntp_0xd4_received.load(Ordering::Relaxed) >= 1);

        clean_teardown(&mut client).await;
        sim.shutdown().await;

        // 2. Pure-Rust NtpTimingUdpLoop direct UDP request/response loopback
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut ntp_loop =
            NtpTimingUdpLoop::bind_and_start(false, None, Arc::clone(&clock)).expect("start ntp");
        let probe_sock = AsyncUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind probe");
        let req = NtpTimingPacket::pack_request(0x0015, 0xE800_0005_AABB_CCDD);
        probe_sock
            .send_to(
                &req,
                SocketAddr::from((Ipv4Addr::LOCALHOST, ntp_loop.local_port())),
            )
            .await
            .expect("send 0xD2");
        let mut rx = [0u8; 64];
        let (n, _) = timeout(Duration::from_secs(1), probe_sock.recv_from(&mut rx))
            .await
            .expect("recv within 1s")
            .expect("recv ok");
        let parsed = NtpTimingPacket::unpack(&rx[..n]).expect("unpack 0xD3");
        assert!(parsed.is_response());
        assert_eq!(parsed.sequence, 0x0015);
        assert_eq!(parsed.originate_ntp, 0xE800_0005_AABB_CCDD);
        assert!(parsed.transmit_ntp > parsed.receive_ntp);
        ntp_loop.stop();
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn test_sync_airplay2_sink_audio_only_volume_and_fallback() {
        let sim = SimulatedReceiver::start(ReceiverProfile::homepod_audio_only()).await;
        sim.stats
            .probe_nack_on_first_d4
            .store(true, Ordering::Release);
        let stats_for_sink = Arc::clone(&sim.stats);
        let dev = probe_direct_ip_async(&sim.control_addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe HomePod");

        let sink_dev = dev.clone();
        let join = tokio::task::spawn_blocking(move || {
            let cfg = AirPlay2SinkConfig::new_audio_only(sink_dev, AirPlay2Auth::TransientPin3939)
                .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback);
            let mut sink = AirPlay2Sink::new(cfg);
            sink.connect().expect("sync AudioOnly connect");
            assert!(sink.is_audio_only());
            assert_eq!(sink.stream_mode(), SessionStreamMode::AudioOnly);
            assert_eq!(sink.active_timing_protocol(), Some(TimingProtocol::Ptp));

            // Video frame rejected cleanly in AudioOnly mode
            let bad_vid = VideoFrame {
                sequence: 0,
                width: 320,
                height: 192,
                pts_ns: 0,
                is_keyframe: true,
                format: PixelFormat::H264Avcc,
                handle: ZeroCopyBufferHandle::RingSlot {
                    slot_index: 0,
                    byte_len: 0,
                    stride: 0,
                },
                inline_payload: vec![0u8; 8],
            };
            assert!(matches!(
                sink.send_video_frame(&bad_vid),
                Err(CoreError::Unsupported(_))
            ));

            // Send realtime ALAC audio + live volume adjustment
            let mut tone = StereoTestToneGenerator::with_sample_rate(48_000);
            for _ in 0..3 {
                let af = tone.next_frame();
                sink.send_audio_frame(&af).expect("send audio");
            }
            sink.set_volume_linear(0.5).expect("set volume 0.5");
            assert!((sink.volume_db() - (-15.0)).abs() < 0.01);

            // Exercise explicit local PTP -> NTP fallback on AirPlay2Sink:
            // must restart PtpTimeAnnouncer in NTP mode (use_ptp = false), preserving both 0xD4
            // TimeAnnounce and 0xD5 -> 0xD6 audio NACK recovery on audioControlPort.
            assert!(sink.fallback_to_ntp(TimingFallbackReason::LocalPtpSyncFailed));
            assert_eq!(sink.active_timing_protocol(), Some(TimingProtocol::Ntp));
            assert_eq!(sink.timing_mode(), Some(TimingMode::NtpFallback));

            let wait_deadline = std::time::Instant::now() + Duration::from_secs(2);
            while (stats_for_sink.ntp_0xd4_received.load(Ordering::Relaxed) == 0
                || stats_for_sink
                    .audio_retransmits_0xd6_received
                    .load(Ordering::Relaxed)
                    == 0)
                && std::time::Instant::now() < wait_deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                sink.stats().audio_nacks_received >= 1,
                "restarted NTP announcer must receive 0xD5 audio NACKs"
            );
            assert!(
                sink.stats().audio_retransmits_sent >= 1,
                "restarted NTP announcer must transmit 0xD6 audio retransmits"
            );

            sink.teardown().expect("teardown");
        });

        join.await.expect("blocking sink task");
        sleep(Duration::from_millis(50)).await;

        assert_eq!(sim.stats.video_setup_requests.load(Ordering::Relaxed), 0);
        assert!(sim.stats.audio_packets_decrypted.load(Ordering::Relaxed) >= 3);
        assert!(
            sim.stats.ptp_0xd7_received.load(Ordering::Relaxed) >= 1,
            "initial PTP 0xD7 TimeAnnounce must have arrived before fallback"
        );
        assert!(
            sim.stats.ntp_0xd4_received.load(Ordering::Relaxed) >= 1,
            "NTP 0xD4 TimeAnnounce must resume after AirPlay2Sink::fallback_to_ntp"
        );
        assert!(
            sim.stats
                .audio_retransmits_0xd6_received
                .load(Ordering::Relaxed)
                >= 1,
            "0xD5 -> 0xD6 audio NACK recovery must remain active after AirPlay2Sink::fallback_to_ntp"
        );
        assert!(sim
            .stats
            .volume_bodies
            .lock()
            .expect("vols")
            .iter()
            .any(|v| v == "volume: -15.000000"));
        assert_eq!(
            *sim.stats.teardown_stream_types.lock().expect("td"),
            vec![96]
        );

        sim.shutdown().await;
    }

    #[test]
    fn test_sans_io_audio_only_explicit_fallback_to_ntp_binds_timing_udp() {
        let mut rng = DeterministicRng::new(9001);
        let dev = DiscoveredDevice {
            id: "02:AA:BB:CC:99:99".to_string(),
            name: "HomePod Desk".to_string(),
            host_name: "HomePod-Desk.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
            port: 7000,
            model: "AudioAccessory5,1".to_string(),
            features: AirPlayFeatures(0x0001_C340_445F_8A00),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("366.0".to_string()),
            max_display_mode: None,
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: throwbeam_core::DiscoverySource::MdnsMulticast,
        };
        let cfg = AirPlay2SessionConfig::new_audio_only(dev, AirPlay2Auth::TransientPin3939)
            .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback);
        let mut session = AirPlay2Session::new(cfg);
        assert!(session.is_audio_only());
        assert_eq!(
            session.poll_output(),
            Some(ProtocolOutput::ConnectTcp {
                channel: ChannelId::ControlTcp,
                port: 7000,
            })
        );
        session
            .handle_input(
                1_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("ctrl connected");
        assert!(session.fallback_to_ntp(2_000_000, TimingFallbackReason::LocalPtpSyncFailed));
        assert_eq!(
            session.timing_fallback_reason(),
            Some(TimingFallbackReason::LocalPtpSyncFailed)
        );
    }
}
