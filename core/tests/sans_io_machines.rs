// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! Standalone 100% socketless `sans-I/O` integration test suite for ThrowBeam (`throwbeam-core`).
//!
//! Exercises:
//! 1. [`PairSetupMachine`] full `M1`–`M6`, transient `3939` `M1`–`M4`, and `TLV_ERR_BACKOFF (0x03)`
//!    deterministic `PAIR_SETUP_BACKOFF_NS` (`1.5 s`) timer retry via `poll_timeout()` / `handle_timeout()`.
//! 2. [`PairVerifyMachine`] `V1`–`V4` with trailing HAP-encrypted bytes coalesced in the same TCP read buffer.
//! 3. [`ClockSyncMachine`] PTP (`0xD7`, 28 bytes) phase-lock tracker and NTP (`0xD4`, 20 bytes)
//!    modes (Case A: `supports_ptp = false` -> `TimingMode::Ntp`, Case B: `tvOS 27.2+` empty
//!    `timingPeerList` with `ClockID == 0` staying continuously on `28B` `0xD7` `TimingMode::Ptp`,
//!    Case C: Phase 1 `"PTP"` non-200 rejection -> `"NTP"` retry -> `TimingMode::NtpFallback`, and
//!    `EventTcp` `ClockID` promoting `TimingMode::Ptp -> TimingMode::PtpConfirmed`).
//! 4. [`AudioFramer`] 23-bit ALAC Apple verbatim framing, loudness gain on `-12 dB` signals,
//!    RFC 2198 RED (`PT = 97`) packetization, and `0xD5` / RFC 4585 `0xCD` NACK -> `0xD6` retransmit
//!    from the 512-slot [`RetransmitRingBuffer`].
//! 5. [`RtspSignalingMachine`] full Phase 1/2/3 + Feature 59 fallback to legacy `controlPort` +
//!    `EventTcp` `updateTimingPeerInfo` + `2.0 s` `POST /feedback` timeout + Dual `TEARDOWN`.

use std::collections::BTreeMap;
use std::sync::Arc;

use throwbeam_core::airplay2::audio::{
    apply_tv_loudness_gain, decrypt_audio_packet, encode_alac_apple_verbatim, pack_rfc4585_nack,
    parse_red_prefix, AudioFramer, StereoTestToneGenerator, ALAC_APPLE_VERBATIM_BYTES,
    ALAC_CHANNELS, ALAC_SAMPLES_PER_FRAME, ALAC_SAMPLE_RATE, INITIAL_RTP_SEQ,
    INITIAL_RTP_TIMESTAMP, MAX_AUDIO_UDP_MTU, RAW_PCM_FRAME_BYTES, RTP_HEADER_LEN,
    RTP_HISTORY_CAPACITY, RTP_PAYLOAD_TYPE_AUDIO, RTP_PAYLOAD_TYPE_AUDIO_RED,
    RTP_PAYLOAD_TYPE_NACK, RTP_PAYLOAD_TYPE_RESEND,
};
use throwbeam_core::airplay2::hap::{
    derive_hap_control_keys, derive_hap_event_keys, hkdf_sha512_32, HapCodec,
};
use throwbeam_core::airplay2::http::{HttpByteDecoder, HttpMessage};
use throwbeam_core::airplay2::ptp::{
    unpack_ntp_time_announce, unpack_ptp_time_announce, ClockSyncMachine, TimingClock,
    LOW_LATENCY_PLAYOUT_LEAD_SAMPLES, LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K, NTP_EPOCH_OFFSET_SECS,
    NTP_PAYLOAD_TYPE, NTP_SYNC_PACKET_LEN, NTP_TIMING_RESP_PAYLOAD_TYPE, PTP_PAYLOAD_TYPE,
    PTP_PROBE_TIMEOUT_NS, PTP_SYNC_FIRST_SEQ_WORD, PTP_SYNC_PACKET_LEN, PTP_SYNC_SEQ_WORD,
    SYNC_INTERVAL_NS,
};
use throwbeam_core::airplay2::rtsp::{
    RtspSignalingMachine, RtspSignalingState, FEEDBACK_INTERVAL_NS,
};
use throwbeam_core::airplay2::srp::{
    srp_generator_g, srp_monty_params, srp_multiplier_k, u3072_from_be_bytes, u3072_to_pad384,
    DeviceCredential, PairSetupEvent, PairSetupMachine, PairSetupMachineOutcome,
    PairSetupMachineState, PairSetupMode, PAIR_SETUP_BACKOFF_NS, SRP_USERNAME,
    TRANSIENT_PAIRING_PIN,
};
use throwbeam_core::airplay2::tlv8::{
    decode_tlv8, encode_tlv8, screen_capture_acl_opack, TlvItem, PAIRING_FLAG_TRANSIENT, TLV_ACL,
    TLV_ENCRYPTED_DATA, TLV_ERROR, TLV_ERR_BACKOFF, TLV_FLAGS, TLV_IDENTIFIER, TLV_METHOD,
    TLV_PROOF, TLV_PUBLIC_KEY, TLV_SALT, TLV_SIGNATURE, TLV_STATE,
};
use throwbeam_core::airplay2::verify::{PairVerifyMachine, PairVerifyState};
use throwbeam_core::bplist::{encode_bplist, parse_bplist, BplistValue};
use throwbeam_core::hex::encode_hex;
use throwbeam_core::sans_io::{
    ChannelId, DeterministicRng, ProtocolInput, ProtocolOutput, SansIoProtocol, SessionEvent,
    TimestampNs, TimingMode,
};
use throwbeam_core::traits::{AudioFormat, AudioFrame};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use crypto_bigint::modular::FixedMontyForm;
use crypto_bigint::U3072;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

// ============================================================================
// Socketless HTTP / TLV8 / SRP Test Helpers
// ============================================================================

fn parse_single_http_message(raw: &[u8]) -> HttpMessage {
    let mut dec = HttpByteDecoder::new();
    dec.feed(raw);
    let msg = dec
        .next_message()
        .expect("valid HTTP/RTSP framing")
        .expect("complete HTTP/RTSP message");
    assert!(
        dec.remaining().is_empty(),
        "unexpected trailing bytes after single HTTP message"
    );
    msg
}

fn build_http_tlv_200(tlv_body: &[u8]) -> Vec<u8> {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/pairing+tlv8\r\nContent-Length: {}\r\n\r\n",
        tlv_body.len()
    );
    let mut out = Vec::with_capacity(hdr.len() + tlv_body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(tlv_body);
    out
}

fn build_rtsp_bplist_200(
    cseq: u32,
    extra_headers: &[(&str, &str)],
    plist: Option<&BplistValue>,
) -> Vec<u8> {
    let body = plist.map(encode_bplist).unwrap_or_default();
    let mut hdr = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nServer: AirTunes/320.20\r\n");
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        hdr.push_str("Content-Type: application/x-apple-binary-plist\r\n");
    }
    hdr.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut out = hdr.into_bytes();
    out.extend_from_slice(&body);
    out
}

struct MockSrpServer {
    v: FixedMontyForm<{ U3072::LIMBS }>,
    b: U3072,
    pad_b: [u8; 384],
    salt: [u8; 16],
}

impl MockSrpServer {
    fn new(pin: &str, salt: [u8; 16], b_secret: [u8; 32]) -> Self {
        let params = srp_monty_params();
        let g = FixedMontyForm::new(&srp_generator_g(), params);
        let k = FixedMontyForm::new(&srp_multiplier_k(), params);
        let ip_hash = Sha512::digest(format!("{SRP_USERNAME}:{pin}").as_bytes());
        let mut hx = Sha512::new();
        hx.update(salt);
        hx.update(ip_hash);
        let x = u3072_from_be_bytes(&hx.finalize()).expect("x");
        let v = g.pow_bounded_exp(&x, 512);
        let b = u3072_from_be_bytes(&b_secret).expect("b");
        let server_b = ((k * v) + g.pow_bounded_exp(&b, 256)).retrieve();
        let pad_b = u3072_to_pad384(&server_b);
        Self { v, b, pad_b, salt }
    }

    fn build_m2_http(&self) -> Vec<u8> {
        build_http_tlv_200(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, self.salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, self.pad_b.to_vec()),
        ]))
    }

    fn verify_m3_and_build_m4(&self, m3_raw_http: &[u8]) -> ([u8; 64], Vec<u8>) {
        let m3_msg = parse_single_http_message(m3_raw_http);
        assert_eq!(m3_msg.method.as_deref(), Some("POST"));
        assert_eq!(m3_msg.uri.as_deref(), Some("/pair-setup"));

        let m3_tlv = decode_tlv8(&m3_msg.body).expect("decode M3 TLV8");
        assert_eq!(m3_tlv.get(&TLV_STATE).map(Vec::as_slice), Some(&[3u8][..]));
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("M3 client public key A");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("M3 client proof M1");
        assert_eq!(pad_a.len(), 384);
        assert_eq!(client_m1.len(), 64);

        let params = srp_monty_params();
        let mut hu = Sha512::new();
        hu.update(pad_a);
        hu.update(self.pad_b);
        let u = u3072_from_be_bytes(&hu.finalize()).expect("u");
        let client_a = FixedMontyForm::new(&u3072_from_be_bytes(pad_a).expect("pad_a"), params);
        let s_srv = (client_a * self.v.pow_bounded_exp(&u, 512))
            .pow_bounded_exp(&self.b, 256)
            .retrieve();
        let k_digest = Sha512::digest(u3072_to_pad384(&s_srv));
        let mut srv_k = [0u8; 64];
        srv_k.copy_from_slice(&k_digest);

        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(client_m1);
        hm2.update(srv_k);
        let server_m2 = hm2.finalize();

        let m4_http = build_http_tlv_200(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::new(TLV_PROOF, server_m2.to_vec()),
        ]));
        (srv_k, m4_http)
    }
}

// ============================================================================
// 1. PairSetupMachine: M1-M6, Transient 3939 M1-M4, and TLV_ERR_BACKOFF (1.5s)
// ============================================================================

#[test]
fn test_pair_setup_m1_m6_backoff_timer_retry_and_acl_policy() {
    let mut rng = DeterministicRng::new(0xC0FF_EE01_2345_6789);
    let pin = "7419";
    let atv_id = "AA:BB:CC:DD:EE:11";
    let atv_ed = SigningKey::from_bytes(&[0x41u8; 32]);
    let atv_pub = atv_ed.verifying_key().to_bytes();

    // --- Part A: InteractiveOnScreenPin (/pair-pin-start -> backoff retries -> M1..M6) ---
    let mut machine = PairSetupMachine::new(
        "192.0.2.55:7000",
        PairSetupMode::InteractiveOnScreenPin,
        true,
        1_760_100_000,
    );
    assert_eq!(machine.state(), &PairSetupMachineState::Init);

    machine
        .start(1_000_000, &mut rng)
        .expect("start interactive");
    assert_eq!(machine.state(), &PairSetupMachineState::WaitingPinStartHttp);

    let pin_start_req = parse_single_http_message(&machine.poll_tx().expect("pin-start tx"));
    assert_eq!(pin_start_req.method.as_deref(), Some("POST"));
    assert_eq!(pin_start_req.uri.as_deref(), Some("/pair-pin-start"));
    assert!(pin_start_req.body.is_empty());

    machine
        .handle_rx(2_000_000, &build_http_tlv_200(&[]), &mut rng)
        .expect("pin-start 200 OK");
    assert_eq!(machine.poll_event(), Some(PairSetupEvent::PinRequired));
    assert_eq!(machine.state(), &PairSetupMachineState::WaitingPinInput);

    machine
        .supply_pin(3_000_000, pin, &mut rng)
        .expect("supply 4-digit PIN");
    assert_eq!(
        machine.state(),
        &PairSetupMachineState::WaitingM2 { attempt: 0 }
    );
    let m1_first = parse_single_http_message(&machine.poll_tx().expect("M1 attempt 0"));
    let m1_first_tlv = decode_tlv8(&m1_first.body).expect("decode M1");
    assert_eq!(
        m1_first_tlv.get(&TLV_STATE).map(Vec::as_slice),
        Some(&[1u8][..])
    );
    assert_eq!(
        m1_first_tlv.get(&TLV_METHOD).map(Vec::as_slice),
        Some(&[0u8][..])
    );
    assert!(!m1_first_tlv.contains_key(&TLV_FLAGS));

    // Receiver responds with TLV_ERR_BACKOFF (0x03) on attempt 0 at t = 10_000_000 ns
    let backoff_http = build_http_tlv_200(&encode_tlv8(&[
        TlvItem::byte(TLV_STATE, 2),
        TlvItem::byte(TLV_ERROR, TLV_ERR_BACKOFF),
    ]));
    let t_backoff_1: TimestampNs = 10_000_000;
    machine
        .handle_rx(t_backoff_1, &backoff_http, &mut rng)
        .expect("handle first backoff");
    let deadline_1 = t_backoff_1 + PAIR_SETUP_BACKOFF_NS;
    assert_eq!(
        machine.state(),
        &PairSetupMachineState::BackoffUntil {
            deadline_ns: deadline_1,
            attempt: 1,
        }
    );
    assert_eq!(machine.poll_timeout(), Some(deadline_1));
    assert!(machine.poll_tx().is_none());

    // 1 ns before PAIR_SETUP_BACKOFF_NS (1.5 s) deadline: must not fire
    machine
        .handle_timeout(deadline_1 - 1, &mut rng)
        .expect("early timeout check");
    assert!(machine.poll_tx().is_none());
    assert_eq!(machine.poll_timeout(), Some(deadline_1));

    // Exact deadline: emits M1 retry #1 without thread::sleep
    machine
        .handle_timeout(deadline_1, &mut rng)
        .expect("deadline 1 reached");
    assert_eq!(machine.poll_timeout(), None);
    assert_eq!(
        machine.state(),
        &PairSetupMachineState::WaitingM2 { attempt: 1 }
    );
    let m1_retry_1 = machine.poll_tx().expect("M1 retry 1");
    assert_eq!(parse_single_http_message(&m1_retry_1).body, m1_first.body);

    // Receiver responds with a second TLV_ERR_BACKOFF (0x03) on attempt 1
    let t_backoff_2 = deadline_1 + 5_000_000;
    machine
        .handle_rx(t_backoff_2, &backoff_http, &mut rng)
        .expect("handle second backoff");
    let deadline_2 = t_backoff_2 + PAIR_SETUP_BACKOFF_NS;
    assert_eq!(machine.poll_timeout(), Some(deadline_2));
    machine
        .handle_timeout(deadline_2, &mut rng)
        .expect("deadline 2 reached");
    assert_eq!(
        machine.state(),
        &PairSetupMachineState::WaitingM2 { attempt: 2 }
    );
    let _m1_retry_2 = machine.poll_tx().expect("M1 retry 2");

    // Receiver now returns valid M2
    let srp_srv = MockSrpServer::new(pin, [0x24u8; 16], [0x67u8; 32]);
    machine
        .handle_rx(deadline_2 + 10_000_000, &srp_srv.build_m2_http(), &mut rng)
        .expect("valid M2");
    assert_eq!(machine.state(), &PairSetupMachineState::WaitingM4);

    let m3_raw = machine.poll_tx().expect("M3 tx");
    let (srv_k, m4_http) = srp_srv.verify_m3_and_build_m4(&m3_raw);
    machine
        .handle_rx(deadline_2 + 20_000_000, &m4_http, &mut rng)
        .expect("valid M4");
    assert_eq!(machine.state(), &PairSetupMachineState::WaitingM6);

    // Inspect M5: interactive /pair-pin-start mode omits Tag 0x12 (TLV_ACL) for tvOS 27.2 compatibility
    let m5_msg = parse_single_http_message(&machine.poll_tx().expect("M5 tx"));
    let m5_tlv = decode_tlv8(&m5_msg.body).expect("decode M5");
    assert_eq!(m5_tlv.get(&TLV_STATE).map(Vec::as_slice), Some(&[5u8][..]));

    let enc_key = hkdf_sha512_32(
        &srv_k,
        b"Pair-Setup-Encrypt-Salt",
        b"Pair-Setup-Encrypt-Info",
    )
    .expect("M5 encrypt key");
    let ctrl_sign_key = hkdf_sha512_32(
        &srv_k,
        b"Pair-Setup-Controller-Sign-Salt",
        b"Pair-Setup-Controller-Sign-Info",
    )
    .expect("M5 controller sign key");
    let acc_sign_key = hkdf_sha512_32(
        &srv_k,
        b"Pair-Setup-Accessory-Sign-Salt",
        b"Pair-Setup-Accessory-Sign-Info",
    )
    .expect("M6 accessory sign key");

    let aead = ChaCha20Poly1305::new(Key::from_slice(&enc_key));
    let m5_plain = aead
        .decrypt(
            Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg05"),
            Payload {
                msg: m5_tlv.get(&TLV_ENCRYPTED_DATA).expect("M5 ciphertext"),
                aad: &[],
            },
        )
        .expect("decrypt M5 sub-TLV");
    let m5_sub = decode_tlv8(&m5_plain).expect("decode M5 sub-TLV");
    assert!(
        !m5_sub.contains_key(&TLV_ACL),
        "InteractiveOnScreenPin must omit TLV_ACL (0x12) on M5"
    );

    // Verify client's Ed25519 signature in M5
    let cli_id = m5_sub.get(&TLV_IDENTIFIER).expect("M5 client UUID");
    let cli_pub = m5_sub.get(&TLV_PUBLIC_KEY).expect("M5 client LTPK");
    let cli_sig = m5_sub.get(&TLV_SIGNATURE).expect("M5 client signature");
    let cli_vk = VerifyingKey::from_bytes(cli_pub.as_slice().try_into().expect("32B pub"))
        .expect("valid client Ed25519 key");
    let mut expected_cli_sig_msg = Vec::new();
    expected_cli_sig_msg.extend_from_slice(&ctrl_sign_key);
    expected_cli_sig_msg.extend_from_slice(cli_id);
    expected_cli_sig_msg.extend_from_slice(cli_pub);
    cli_vk
        .verify_strict(
            &expected_cli_sig_msg,
            &Signature::from_bytes(cli_sig.as_slice().try_into().expect("64B sig")),
        )
        .expect("M5 client Ed25519 signature valid");

    // Build and feed M6
    let mut acc_sig_msg = Vec::new();
    acc_sig_msg.extend_from_slice(&acc_sign_key);
    acc_sig_msg.extend_from_slice(atv_id.as_bytes());
    acc_sig_msg.extend_from_slice(&atv_pub);
    let acc_sig = atv_ed.sign(&acc_sig_msg);
    let m6_sub = encode_tlv8(&[
        TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
        TlvItem::new(TLV_PUBLIC_KEY, atv_pub.to_vec()),
        TlvItem::new(TLV_SIGNATURE, acc_sig.to_bytes().to_vec()),
    ]);
    let m6_enc = aead
        .encrypt(
            Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg06"),
            Payload {
                msg: &m6_sub,
                aad: &[],
            },
        )
        .expect("encrypt M6");
    let m6_http = build_http_tlv_200(&encode_tlv8(&[
        TlvItem::byte(TLV_STATE, 6),
        TlvItem::new(TLV_ENCRYPTED_DATA, m6_enc),
    ]));
    machine
        .handle_rx(deadline_2 + 30_000_000, &m6_http, &mut rng)
        .expect("handle M6");
    assert_eq!(machine.state(), &PairSetupMachineState::Completed);

    match machine.poll_event().expect("completed event") {
        PairSetupEvent::Completed(PairSetupMachineOutcome::Paired(cred)) => {
            assert_eq!(cred.device_id, atv_id);
            assert_eq!(cred.client_ltpk_hex, encode_hex(cli_pub));
            assert_eq!(cred.device_ltpk_hex, encode_hex(&atv_pub));
            assert_eq!(cred.paired_at_unix, 1_760_100_000);
        }
        other => panic!("expected Paired outcome, got {other:?}"),
    }

    // --- Part B: ExplicitPin includes 26-byte Tag 0x12 OPACK com.apple.ScreenCapture ACL ---
    let mut machine_explicit = PairSetupMachine::new(
        "192.0.2.55:7000",
        PairSetupMode::ExplicitPin(pin.to_string()),
        true,
        1_760_200_000,
    );
    machine_explicit
        .start(0, &mut rng)
        .expect("start explicit PIN");
    let _m1 = machine_explicit.poll_tx().expect("M1");
    machine_explicit
        .handle_rx(100, &srp_srv.build_m2_http(), &mut rng)
        .expect("M2");
    let m3_exp = machine_explicit.poll_tx().expect("M3");
    let (srv_k_exp, m4_exp) = srp_srv.verify_m3_and_build_m4(&m3_exp);
    machine_explicit
        .handle_rx(200, &m4_exp, &mut rng)
        .expect("M4");
    let m5_exp_msg = parse_single_http_message(&machine_explicit.poll_tx().expect("M5"));
    let m5_exp_tlv = decode_tlv8(&m5_exp_msg.body).expect("M5 TLV");
    let enc_key_exp = hkdf_sha512_32(
        &srv_k_exp,
        b"Pair-Setup-Encrypt-Salt",
        b"Pair-Setup-Encrypt-Info",
    )
    .expect("enc key");
    let aead_exp = ChaCha20Poly1305::new(Key::from_slice(&enc_key_exp));
    let m5_exp_plain = aead_exp
        .decrypt(
            Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg05"),
            Payload {
                msg: m5_exp_tlv.get(&TLV_ENCRYPTED_DATA).expect("ct"),
                aad: &[],
            },
        )
        .expect("decrypt M5");
    let m5_exp_sub = decode_tlv8(&m5_exp_plain).expect("sub TLV");
    assert_eq!(
        m5_exp_sub.get(&TLV_ACL),
        Some(&screen_capture_acl_opack()),
        "ExplicitPin must include 26-byte OPACK com.apple.ScreenCapture ACL under Tag 0x12"
    );
}

#[test]
fn test_pair_setup_transient_3939_m1_m4_with_coalesced_hap_ciphertext() {
    let mut rng = DeterministicRng::new(0x4433_2211_8877_6655);
    let mut machine = PairSetupMachine::new(
        "192.0.2.55:7000",
        PairSetupMode::TransientPin3939,
        true,
        1_760_000_000,
    );
    machine.start(0, &mut rng).expect("start transient 3939");

    let m1_msg = parse_single_http_message(&machine.poll_tx().expect("M1"));
    let m1_tlv = decode_tlv8(&m1_msg.body).expect("M1 TLV");
    assert_eq!(m1_tlv.get(&TLV_STATE).map(Vec::as_slice), Some(&[1u8][..]));
    assert_eq!(
        m1_tlv.get(&TLV_FLAGS).map(Vec::as_slice),
        Some(&PAIRING_FLAG_TRANSIENT.to_le_bytes()[..])
    );

    let srp_srv = MockSrpServer::new(TRANSIENT_PAIRING_PIN, [0x91u8; 16], [0x37u8; 32]);
    // Feed M2 in 13-byte chunks to exercise incremental HTTP decoding
    let m2_http = srp_srv.build_m2_http();
    for chunk in m2_http.chunks(13) {
        machine
            .handle_rx(5_000_000, chunk, &mut rng)
            .expect("feed M2 chunk");
    }
    assert_eq!(machine.state(), &PairSetupMachineState::WaitingM4);

    let m3_raw = machine.poll_tx().expect("M3");
    let (srv_k, mut m4_with_hap) = srp_srv.verify_m3_and_build_m4(&m3_raw);

    // Coalesce an encrypted HAP control frame directly after the M4 HTTP body
    let (c2s, s2c) = derive_hap_control_keys(&srv_k).expect("control keys");
    let mut srv_hap = HapCodec::new(&s2c, &c2s);
    let coalesced_hap = srv_hap
        .encrypt_bytes(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n")
        .expect("encrypt HAP frame");
    m4_with_hap.extend_from_slice(&coalesced_hap);

    machine
        .handle_rx(10_000_000, &m4_with_hap, &mut rng)
        .expect("handle M4 + coalesced HAP");
    assert_eq!(machine.state(), &PairSetupMachineState::Completed);

    match machine.poll_event().expect("transient completed") {
        PairSetupEvent::Completed(PairSetupMachineOutcome::Transient {
            shared_secret,
            write_key,
            read_key,
            trailing_rx_bytes,
        }) => {
            assert_eq!(shared_secret.as_slice(), srv_k.as_slice());
            assert_eq!(write_key, c2s);
            assert_eq!(read_key, s2c);
            assert_eq!(trailing_rx_bytes, coalesced_hap);

            let mut cli_hap = HapCodec::new(&write_key, &read_key);
            cli_hap.feed_ciphertext(&trailing_rx_bytes);
            let plain = cli_hap
                .poll_plaintext()
                .expect("decrypt trailing HAP")
                .expect("some plaintext");
            assert_eq!(
                plain,
                b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n"
            );
        }
        other => panic!("expected Transient outcome, got {other:?}"),
    }
}

// ============================================================================
// 2. PairVerifyMachine: V1-V4 with Coalesced HAP-Encrypted Bytes
// ============================================================================

#[test]
fn test_pair_verify_v1_v4_with_coalesced_trailing_hap_frames() {
    let mut rng = DeterministicRng::new(0xFEED_FACE_CAFE_BEEF);
    let atv_ed = SigningKey::from_bytes(&[0x52u8; 32]);
    let cli_ed = SigningKey::from_bytes(&[0x73u8; 32]);
    let cred = DeviceCredential {
        device_id: "02:AA:BB:CC:DD:01".to_string(),
        device_name: "Living Room Apple TV".to_string(),
        client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
        client_ltsk_hex: encode_hex(&cli_ed.to_bytes()),
        client_ltpk_hex: encode_hex(cli_ed.verifying_key().as_bytes()),
        device_ltpk_hex: encode_hex(atv_ed.verifying_key().as_bytes()),
        paired_at_unix: 1_760_000_000,
    };

    let mut machine = PairVerifyMachine::new("192.0.2.55:7000", cred.clone());
    assert_eq!(machine.state(), &PairVerifyState::Init);
    machine.start(&mut rng).expect("start PairVerifyMachine");
    assert_eq!(machine.state(), &PairVerifyState::WaitingV2);

    // Decode V1 request
    let v1_msg = parse_single_http_message(&machine.poll_tx().expect("V1 tx"));
    assert_eq!(v1_msg.method.as_deref(), Some("POST"));
    assert_eq!(v1_msg.uri.as_deref(), Some("/pair-verify"));
    let v1_tlv = decode_tlv8(&v1_msg.body).expect("decode V1 TLV8");
    assert_eq!(v1_tlv.get(&TLV_STATE).map(Vec::as_slice), Some(&[1u8][..]));
    let cli_xpub: [u8; 32] = v1_tlv
        .get(&TLV_PUBLIC_KEY)
        .expect("V1 client X25519 pub")
        .as_slice()
        .try_into()
        .expect("32-byte X25519 key");

    // Mock receiver generates ephemeral X25519 keypair and signs V2
    let srv_xsec = StaticSecret::from([0xA5u8; 32]);
    let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
    let shared_secret = srv_xsec
        .diffie_hellman(&PublicKey::from(cli_xpub))
        .to_bytes();
    let verify_key = hkdf_sha512_32(
        &shared_secret,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    )
    .expect("derive Pair-Verify-Encrypt-Key");
    let vaead = ChaCha20Poly1305::new(Key::from_slice(&verify_key));

    let mut v2_signed = Vec::with_capacity(64 + cred.device_id.len());
    v2_signed.extend_from_slice(&srv_xpub);
    v2_signed.extend_from_slice(cred.device_id.as_bytes());
    v2_signed.extend_from_slice(&cli_xpub);
    let v2_sig = atv_ed.sign(&v2_signed);

    let v2_sub = encode_tlv8(&[
        TlvItem::new(TLV_IDENTIFIER, cred.device_id.as_bytes().to_vec()),
        TlvItem::new(TLV_SIGNATURE, v2_sig.to_bytes().to_vec()),
    ]);
    let v2_enc = vaead
        .encrypt(
            Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
            Payload {
                msg: &v2_sub,
                aad: &[],
            },
        )
        .expect("encrypt V2 sub-TLV");
    let v2_http = build_http_tlv_200(&encode_tlv8(&[
        TlvItem::byte(TLV_STATE, 2),
        TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
        TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
    ]));

    // Feed V2 in 11-byte fragmented reads
    for chunk in v2_http.chunks(11) {
        assert!(machine.handle_rx(chunk).expect("feed V2 chunk").is_none());
    }
    assert_eq!(machine.state(), &PairVerifyState::WaitingV4);

    // Inspect V3 request from client
    let v3_msg = parse_single_http_message(&machine.poll_tx().expect("V3 tx"));
    let v3_tlv = decode_tlv8(&v3_msg.body).expect("decode V3 TLV8");
    assert_eq!(v3_tlv.get(&TLV_STATE).map(Vec::as_slice), Some(&[3u8][..]));
    let v3_plain = vaead
        .decrypt(
            Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg03"),
            Payload {
                msg: v3_tlv.get(&TLV_ENCRYPTED_DATA).expect("V3 ciphertext"),
                aad: &[],
            },
        )
        .expect("decrypt V3 sub-TLV");
    let v3_sub = decode_tlv8(&v3_plain).expect("decode V3 sub-TLV");
    assert_eq!(
        v3_sub.get(&TLV_IDENTIFIER).map(Vec::as_slice),
        Some(cred.client_uuid.as_bytes())
    );
    let cli_sig_bytes: [u8; 64] = v3_sub
        .get(&TLV_SIGNATURE)
        .expect("V3 client sig")
        .as_slice()
        .try_into()
        .expect("64B sig");
    let mut expected_v3_msg = Vec::new();
    expected_v3_msg.extend_from_slice(&cli_xpub);
    expected_v3_msg.extend_from_slice(cred.client_uuid.as_bytes());
    expected_v3_msg.extend_from_slice(&srv_xpub);
    cli_ed
        .verifying_key()
        .verify_strict(&expected_v3_msg, &Signature::from_bytes(&cli_sig_bytes))
        .expect("V3 client Ed25519 signature valid");

    // Coalesce V4 HTTP response + 0-length HAP keepalive + HAP-encrypted RTSP frame in one TCP buffer
    let (c2s, s2c) = derive_hap_control_keys(&shared_secret).expect("control keys");
    let mut srv_hap = HapCodec::new(&s2c, &c2s);
    let keepalive_frame = srv_hap.encrypt_keepalive().expect("HAP keepalive");
    let rtsp_frame = srv_hap
        .encrypt_bytes(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, SETUP, RECORD\r\n\r\n")
        .expect("HAP RTSP frame");

    let mut coalesced_v4 = build_http_tlv_200(&encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]));
    let mut expected_trailing = Vec::new();
    expected_trailing.extend_from_slice(&keepalive_frame);
    expected_trailing.extend_from_slice(&rtsp_frame);
    coalesced_v4.extend_from_slice(&expected_trailing);

    let outcome = machine
        .handle_rx(&coalesced_v4)
        .expect("handle V4")
        .expect("V4 completed");
    assert_eq!(machine.state(), &PairVerifyState::Completed);
    assert_eq!(outcome.verify.shared_secret, shared_secret);
    assert_eq!(outcome.verify.write_key, c2s);
    assert_eq!(outcome.verify.read_key, s2c);
    assert_eq!(outcome.trailing_rx_bytes, expected_trailing);

    // Feed trailing bytes into client HapCodec: skips 0-length keepalive and yields RTSP frame
    let mut cli_hap = HapCodec::new(&outcome.verify.write_key, &outcome.verify.read_key);
    cli_hap.feed_ciphertext(&outcome.trailing_rx_bytes);
    let decrypted = cli_hap
        .poll_plaintext()
        .expect("HAP poll_plaintext")
        .expect("decrypted RTSP payload");
    assert_eq!(
        decrypted,
        b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, SETUP, RECORD\r\n\r\n"
    );
    assert_eq!(cli_hap.read_seq(), 2);
    assert_eq!(cli_hap.buffered_rx_len(), 0);
}

// ============================================================================
// 3. ClockSyncMachine: PTP (0xD7) Phase-Lock Deadband & All 3 NTP (0xD4) Fallbacks
// ============================================================================

#[test]
fn test_clock_sync_ptp_phase_lock_deadband_and_reanchor_boundaries() {
    let clock_id = 0x0211_2233_4455_0008;
    let clock = Arc::new(TimingClock::new(clock_id, 10_000_000_000));
    let mut sync = ClockSyncMachine::new(Arc::clone(&clock), true, clock_id);
    assert_eq!(sync.mode(), TimingMode::PtpConfirmed);

    // Initial packet at t = 1.0 s, rtp = 44,100 -> playhead = 44,100 - 4,410 = 39,690
    let t0: TimestampNs = 1_000_000_000;
    sync.start(t0, INITIAL_RTP_TIMESTAMP);
    let pkt0 = sync.poll_datagram().expect("initial PTP 0x90 0xD7");
    assert_eq!(pkt0.len(), PTP_SYNC_PACKET_LEN);
    let p0 = unpack_ptp_time_announce(&pkt0).expect("unpack p0");
    assert!(p0.is_first);
    assert_eq!(p0.payload_type, PTP_PAYLOAD_TYPE);
    assert_eq!(p0.timeline_id, clock_id);
    assert_eq!(
        p0.playhead_rtp,
        INITIAL_RTP_TIMESTAMP - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
    );

    // At t = 2.0 s (+1.0 s -> nominal expected_rtp = 88,200):
    // Pass transient PipeWire batch offset -3,167 samples -> α-β PI tracker suppresses jitter
    // so playhead step stays within 44,100 ± 15 samples (zero cliff jumps!).
    let t1 = t0 + SYNC_INTERVAL_NS;
    let expected_rtp_1 = INITIAL_RTP_TIMESTAMP + 44_100;
    assert_eq!(sync.poll_timeout(), Some(t1));
    assert!(!sync.handle_timeout(t1, expected_rtp_1 - 3_167));
    let pkt1 = sync.poll_datagram().expect("t1 PTP packet");
    let p1 = unpack_ptp_time_announce(&pkt1).expect("unpack p1");
    assert!(!p1.is_first);
    let step1 = p1.playhead_rtp.wrapping_sub(p0.playhead_rtp) as i32;
    assert!(
        (step1 - 44_100).abs() <= 15,
        "transient -3167-sample jitter must be smoothed to <= 15 samples/tick, got {step1}"
    );

    // At t = 3.0 s (+2.0 s -> nominal expected_rtp = 132,300):
    // Pass transient positive offset +4,409 samples -> again smoothed to <= 15 samples/tick!
    let t2 = t1 + SYNC_INTERVAL_NS;
    let expected_rtp_2 = INITIAL_RTP_TIMESTAMP + 2 * 44_100;
    assert!(!sync.handle_timeout(t2, expected_rtp_2 + 4_409));
    let pkt2 = sync.poll_datagram().expect("t2 PTP packet");
    let p2 = unpack_ptp_time_announce(&pkt2).expect("unpack p2");
    let step2 = p2.playhead_rtp.wrapping_sub(p1.playhead_rtp) as i32;
    assert!(
        (step2 - 44_100).abs() <= 15,
        "transient +4409-sample jitter must be smoothed to <= 15 samples/tick, got {step2}"
    );

    // Continuous +90 ppm crystal skew (~+3.97 samples/s) over 120 seconds MUST NEVER trigger a
    // cliff jump and must converge smoothly with every 1s step inside 44,100 ± 15 samples!
    let mut prev_playhead = p2.playhead_rtp;
    let mut t_cur = t2;
    for sec in 1..=120u64 {
        t_cur += SYNC_INTERVAL_NS;
        let skewed_rtp = expected_rtp_2 + ((sec * 44_103_969) / 1_000) as u32;
        assert!(!sync.handle_timeout(t_cur, skewed_rtp));
        let pkt = sync.poll_datagram().expect("skew tick ptp");
        let p = unpack_ptp_time_announce(&pkt).expect("unpack skew ptp");
        assert!(!p.is_first);
        let step = p.playhead_rtp.wrapping_sub(prev_playhead) as i32;
        assert!(
            (step - 44_100).abs() <= 15,
            "1s TimeAnnounce step exceeded ±15 samples at sec={sec}: {step}"
        );
        prev_playhead = p.playhead_rtp;
    }
    let final_skewed_rtp = expected_rtp_2 + ((120u64 * 44_103_969) / 1_000) as u32;
    let final_lead = final_skewed_rtp.wrapping_sub(prev_playhead) as i32;
    assert!(
        (final_lead - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES as i32).abs() <= 15,
        "tracker must lock onto +90 ppm skew with near-zero steady-state error, got lead={final_lead}"
    );

    // Unannounced > 22,050-sample (> 500 ms) external jump re-centers cleanly
    let t_jump = t_cur + SYNC_INTERVAL_NS;
    let jumped_rtp = final_skewed_rtp + 44_100 + 30_000;
    assert!(!sync.handle_timeout(t_jump, jumped_rtp));
    let pkt_j = sync.poll_datagram().expect("jump ptp");
    let pj = unpack_ptp_time_announce(&pkt_j).expect("unpack pj");
    assert_eq!(
        pj.playhead_rtp,
        jumped_rtp - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
    );
}

#[test]
fn test_clock_sync_all_three_automatic_ntp_fallback_cases() {
    // ------------------------------------------------------------------------
    // Case A: supports_ptp = false -> immediate TimingMode::Ntp (0xD4, 20 bytes)
    // ------------------------------------------------------------------------
    let clock_a = Arc::new(TimingClock::new(0, 0));
    let mut sync_a = ClockSyncMachine::new(clock_a, false, 0);
    assert_eq!(sync_a.mode(), TimingMode::Ntp);

    sync_a.start(500_000_000, INITIAL_RTP_TIMESTAMP);
    let ntp_a0 = sync_a
        .poll_datagram()
        .expect("Case A initial NTP 0x90 0xD4");
    assert_eq!(ntp_a0.len(), NTP_SYNC_PACKET_LEN);
    let parsed_a0 = unpack_ntp_time_announce(&ntp_a0).expect("unpack Case A NTP");
    assert!(parsed_a0.is_first);
    assert_eq!(parsed_a0.payload_type, NTP_PAYLOAD_TYPE);
    assert_eq!(
        parsed_a0.playhead_rtp,
        INITIAL_RTP_TIMESTAMP - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
    );
    // Next timeout is the 1.0 s periodic sync tick (no 1.5 s PTP probe deadline)
    assert_eq!(sync_a.poll_timeout(), Some(500_000_000 + SYNC_INTERVAL_NS));
    assert!(!sync_a.handle_timeout(
        500_000_000 + SYNC_INTERVAL_NS,
        INITIAL_RTP_TIMESTAMP + 44_100
    ));
    let ntp_a1 = sync_a
        .poll_datagram()
        .expect("Case A periodic NTP 0x80 0xD4");
    assert_eq!(ntp_a1.len(), NTP_SYNC_PACKET_LEN);
    assert!(
        !unpack_ntp_time_announce(&ntp_a1)
            .expect("unpack a1")
            .is_first
    );

    // ------------------------------------------------------------------------
    // Case B: tvOS 27.2+ empty clock list (clock_id == 0, ptp_clock_list_empty == true)
    // on a succeeded Phase 1 `"timingProtocol": "PTP"` SETUP MUST keep emitting 28-byte
    // `0x80 0xD7` PTP TimeAnnounce packets continuously past 1,500 ms (never switching to
    // 20-byte `0xD4`, which tvOS ignores on a PTP-configured session!).
    // ------------------------------------------------------------------------
    let mut rng = DeterministicRng::new(0x7788_99AA_BBCC_DDEE);
    let secret = [0x42u8; 32];
    let hap_ctrl = HapCodec::from_control_secret(&secret).expect("hap control");
    let (c2s, s2c) = derive_hap_control_keys(&secret).expect("control keys");
    let mut srv_hap = HapCodec::new(&s2c, &c2s);
    let mut srv_http = HttpByteDecoder::new();

    let clock_b = Arc::new(TimingClock::new(0, 1_000_000_000));
    let mut rtsp_b = RtspSignalingMachine::new(
        hap_ctrl,
        secret.to_vec(),
        "AA:BB:CC:DD:EE:27",
        "192.0.2.55:7000",
        true,
        Some([192, 0, 2, 10]),
        Arc::clone(&clock_b),
        &mut rng,
    )
    .expect("new RtspSignalingMachine");

    // Step 1: Connect ControlTcp -> sends OPTIONS *
    rtsp_b
        .handle_input(
            100_000_000,
            ProtocolInput::TcpConnected {
                channel: ChannelId::ControlTcp,
                local_ip: Some([192, 0, 2, 10]),
            },
            &mut rng,
        )
        .expect("connect ControlTcp");
    let Some(ProtocolOutput::SendTcp { bytes: opt_ct, .. }) = rtsp_b.poll_output() else {
        panic!("expected OPTIONS SendTcp");
    };
    srv_hap.feed_ciphertext(&opt_ct);
    srv_http.feed(&srv_hap.poll_plaintext().expect("decrypt").expect("opt"));
    let _opt_req = srv_http.next_message().expect("http").expect("opt msg");

    // Step 2: Reply 200 OK to OPTIONS -> sends Phase 1 SETUP
    let opt_resp = srv_hap
        .encrypt_bytes(&build_rtsp_bplist_200(1, &[], None))
        .expect("encrypt opt 200");
    rtsp_b
        .handle_input(
            110_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &opt_resp,
            },
            &mut rng,
        )
        .expect("handle opt 200");
    let Some(ProtocolOutput::SendTcp {
        bytes: setup1_ct, ..
    }) = rtsp_b.poll_output()
    else {
        panic!("expected Phase 1 SETUP SendTcp");
    };
    srv_hap.feed_ciphertext(&setup1_ct);
    srv_http.feed(&srv_hap.poll_plaintext().expect("decrypt").expect("setup1"));
    let _setup1_req = srv_http.next_message().expect("http").expect("setup1 msg");

    // Step 3: tvOS 27.2.1 replies to Phase 1 SETUP with empty timingPeerList and no ClockID
    let mut tvos27_dict = BTreeMap::new();
    tvos27_dict.insert("eventPort".to_string(), BplistValue::UInt(55123));
    tvos27_dict.insert("timingPeerList".to_string(), BplistValue::Array(Vec::new()));
    let setup1_resp = srv_hap
        .encrypt_bytes(&build_rtsp_bplist_200(
            2,
            &[
                ("X-Apple-RequestReceivedTimestamp", "750000"),
                ("X-Apple-ProcessingTime", "1"),
            ],
            Some(&BplistValue::Dict(tvos27_dict)),
        ))
        .expect("encrypt tvOS 27 setup1 200");
    rtsp_b
        .handle_input(
            120_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &setup1_resp,
            },
            &mut rng,
        )
        .expect("handle tvOS 27 setup1 200");

    let (negotiated_ptp, clock_id_b, ptp_clock_list_empty) = rtsp_b.ptp_negotiation_info();
    assert!(negotiated_ptp);
    assert_eq!(clock_id_b, 0);
    assert!(
        ptp_clock_list_empty,
        "tvOS 27 empty timingPeerList with ClockID == 0 must set ptp_clock_list_empty = true"
    );

    let t_start_b: TimestampNs = 1_000_000_000;
    let mut sync_b = ClockSyncMachine::new(Arc::clone(&clock_b), negotiated_ptp, clock_id_b);
    assert_eq!(sync_b.mode(), TimingMode::Ptp);
    sync_b.start(t_start_b, INITIAL_RTP_TIMESTAMP);

    // Initial packet is 28-byte PTP 0x90 0xD7 with timeline_id == 0
    let ptp_probe_0 = sync_b.poll_datagram().expect("initial PTP 0x90 0xD7");
    assert_eq!(ptp_probe_0.len(), PTP_SYNC_PACKET_LEN);
    assert_eq!(
        unpack_ptp_time_announce(&ptp_probe_0)
            .expect("unpack ptp 0")
            .timeline_id,
        0
    );

    // At +1000 ms, +1500 ms (`PTP_PROBE_TIMEOUT_NS`), +2000 ms, and +3000 ms:
    // stays in `TimingMode::Ptp` emitting 28-byte `0x80 0xD7` on the 1.0 s grid!
    assert_eq!(sync_b.poll_timeout(), Some(t_start_b + SYNC_INTERVAL_NS));
    assert!(!sync_b.handle_timeout(t_start_b + SYNC_INTERVAL_NS, INITIAL_RTP_TIMESTAMP + 44_100));
    assert_eq!(sync_b.mode(), TimingMode::Ptp);
    let ptp_b1 = sync_b.poll_datagram().expect("1s PTP 0x80 0xD7");
    assert_eq!(ptp_b1.len(), PTP_SYNC_PACKET_LEN);
    assert!(
        !unpack_ptp_time_announce(&ptp_b1)
            .expect("unpack b1")
            .is_first
    );

    assert_eq!(
        sync_b.poll_timeout(),
        Some(t_start_b + 2 * SYNC_INTERVAL_NS)
    );
    assert!(!sync_b.handle_timeout(
        t_start_b + PTP_PROBE_TIMEOUT_NS,
        INITIAL_RTP_TIMESTAMP + 66_150
    ));
    assert_eq!(sync_b.mode(), TimingMode::Ptp);
    assert!(sync_b.poll_datagram().is_none());

    assert!(!sync_b.handle_timeout(
        t_start_b + 2 * SYNC_INTERVAL_NS,
        INITIAL_RTP_TIMESTAMP + 88_200
    ));
    assert_eq!(sync_b.mode(), TimingMode::Ptp);
    let ptp_b2 = sync_b.poll_datagram().expect("2s PTP 0x80 0xD7");
    assert_eq!(ptp_b2.len(), PTP_SYNC_PACKET_LEN);
    assert_eq!(ptp_b2[1], PTP_PAYLOAD_TYPE);

    // ------------------------------------------------------------------------
    // Case C:
    //   C1: Receiver rejects Phase 1 `"timingProtocol": "PTP"` with non-200 and accepts
    //       `"timingProtocol": "NTP"` retry -> `force_ntp_fallback` -> `TimingMode::NtpFallback` (`0xD4`)
    //   C2: Non-zero `ClockID` arriving asynchronously (even past 1,500 ms) promotes
    //       `TimingMode::Ptp -> TimingMode::PtpConfirmed`
    // ------------------------------------------------------------------------
    let hap_ctrl_c1 = HapCodec::from_control_secret(&secret).expect("hap control c1");
    let mut srv_hap_c1 = HapCodec::new(&s2c, &c2s);
    let mut srv_http_c1 = HttpByteDecoder::new();
    let clock_c1 = Arc::new(TimingClock::new(0, 0));
    let mut rtsp_c1 = RtspSignalingMachine::new(
        hap_ctrl_c1,
        secret.to_vec(),
        "AA:BB:CC:DD:EE:28",
        "192.0.2.56:7000",
        true,
        Some([192, 0, 2, 10]),
        Arc::clone(&clock_c1),
        &mut rng,
    )
    .expect("new RtspSignalingMachine c1");
    rtsp_c1
        .handle_input(
            200_000_000,
            ProtocolInput::TcpConnected {
                channel: ChannelId::ControlTcp,
                local_ip: Some([192, 0, 2, 10]),
            },
            &mut rng,
        )
        .expect("connect c1");
    let Some(ProtocolOutput::SendTcp { bytes: c1_opt, .. }) = rtsp_c1.poll_output() else {
        panic!("expected c1 OPTIONS");
    };
    srv_hap_c1.feed_ciphertext(&c1_opt);
    srv_http_c1.feed(&srv_hap_c1.poll_plaintext().expect("dec").expect("c1 opt"));
    let _ = srv_http_c1
        .next_message()
        .expect("http")
        .expect("c1 opt msg");
    let c1_opt_ok = srv_hap_c1
        .encrypt_bytes(&build_rtsp_bplist_200(1, &[], None))
        .expect("enc c1 opt 200");
    rtsp_c1
        .handle_input(
            205_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &c1_opt_ok,
            },
            &mut rng,
        )
        .expect("c1 opt 200");
    let Some(ProtocolOutput::SendTcp {
        bytes: c1_s1_ptp, ..
    }) = rtsp_c1.poll_output()
    else {
        panic!("expected c1 Phase 1 PTP SETUP");
    };
    srv_hap_c1.feed_ciphertext(&c1_s1_ptp);
    srv_http_c1.feed(
        &srv_hap_c1
            .poll_plaintext()
            .expect("dec")
            .expect("c1 s1 ptp"),
    );
    let c1_ptp_msg = srv_http_c1
        .next_message()
        .expect("http")
        .expect("c1 s1 ptp msg");
    assert_eq!(
        throwbeam_core::bplist::parse_bplist(&c1_ptp_msg.body)
            .expect("bplist")
            .as_dict()
            .and_then(|d| d.get("timingProtocol"))
            .and_then(BplistValue::as_str),
        Some("PTP")
    );
    // Reject Phase 1 PTP SETUP with 461 -> RtspSignalingMachine pre-binds `ChannelId::TimingUdp`
    // and retries Phase 1 with `"timingProtocol": "NTP"` + `"timingPort": 54321`!
    let c1_reject = srv_hap_c1
        .encrypt_bytes(
            b"RTSP/1.0 461 Unsupported Transport\r\nCSeq: 2\r\nContent-Length: 0\r\n\r\n",
        )
        .expect("enc 461");
    rtsp_c1
        .handle_input(
            210_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &c1_reject,
            },
            &mut rng,
        )
        .expect("c1 461 retry");
    assert_eq!(
        rtsp_c1.poll_output(),
        Some(ProtocolOutput::BindUdp {
            channel: ChannelId::TimingUdp
        })
    );
    rtsp_c1
        .handle_input(
            211_000_000,
            ProtocolInput::UdpBound {
                channel: ChannelId::TimingUdp,
                local_port: 54321,
            },
            &mut rng,
        )
        .expect("c1 TimingUdp bound");
    let Some(ProtocolOutput::SendTcp {
        bytes: c1_s1_ntp, ..
    }) = rtsp_c1.poll_output()
    else {
        panic!("expected c1 Phase 1 NTP retry SETUP");
    };
    srv_hap_c1.feed_ciphertext(&c1_s1_ntp);
    srv_http_c1.feed(
        &srv_hap_c1
            .poll_plaintext()
            .expect("dec")
            .expect("c1 s1 ntp"),
    );
    let c1_ntp_msg = srv_http_c1
        .next_message()
        .expect("http")
        .expect("c1 s1 ntp msg");
    let c1_ntp_plist = throwbeam_core::bplist::parse_bplist(&c1_ntp_msg.body).expect("bplist");
    let c1_ntp_dict = c1_ntp_plist.as_dict().expect("ntp dict");
    assert_eq!(
        c1_ntp_dict
            .get("timingProtocol")
            .and_then(BplistValue::as_str),
        Some("NTP")
    );
    assert_eq!(
        c1_ntp_dict.get("timingPort").and_then(BplistValue::as_u64),
        Some(54321),
        "PTP->NTP fallback must bind TimingUdp and pass timingPort in Phase 1 SETUP"
    );
    assert!(!c1_ntp_dict.contains_key("timingPeerInfo"));
    assert!(!c1_ntp_dict.contains_key("timingPeerList"));
    let c1_ntp_ok = srv_hap_c1
        .encrypt_bytes(&build_rtsp_bplist_200(3, &[], None))
        .expect("enc c1 ntp 200");
    rtsp_c1
        .handle_input(
            215_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &c1_ntp_ok,
            },
            &mut rng,
        )
        .expect("c1 ntp 200");
    let (neg_ptp_c1, cid_c1, _) = rtsp_c1.ptp_negotiation_info();
    assert!(!neg_ptp_c1);
    assert_eq!(cid_c1, 0);
    let mut sync_c1 = ClockSyncMachine::new(clock_c1, neg_ptp_c1, cid_c1);
    sync_c1.force_ntp_fallback(2_000_000_000, INITIAL_RTP_TIMESTAMP);
    sync_c1.start(2_000_000_000, INITIAL_RTP_TIMESTAMP);
    assert_eq!(sync_c1.mode(), TimingMode::NtpFallback);
    let ntp_fallback_pkt = sync_c1
        .poll_datagram()
        .expect("Case C1 initial fallback NTP 0x90 0xD4");
    assert_eq!(ntp_fallback_pkt.len(), NTP_SYNC_PACKET_LEN);
    let parsed_fb = unpack_ntp_time_announce(&ntp_fallback_pkt).expect("unpack fallback NTP");
    assert!(parsed_fb.is_first);
    assert_eq!(parsed_fb.payload_type, NTP_PAYLOAD_TYPE);

    let clock_c2 = Arc::new(TimingClock::new(0, 0));
    let mut sync_c2 = ClockSyncMachine::new(clock_c2, true, 0);
    sync_c2.start(2_000_000_000, INITIAL_RTP_TIMESTAMP);
    let _ = sync_c2.poll_datagram();
    assert!(!sync_c2.handle_timeout(3_000_000_000, INITIAL_RTP_TIMESTAMP + 44_100));
    let _ = sync_c2.poll_datagram();
    assert!(!sync_c2.handle_timeout(4_000_000_000, INITIAL_RTP_TIMESTAMP + 88_200));
    let _ = sync_c2.poll_datagram();

    // Non-zero ClockID arrives at t = 4.4 s (2.4 s into the session, well past 1500 ms)
    let discovered_cid = 0x0011_2233_4455_6677;
    assert!(sync_c2.on_clock_id_updated(discovered_cid));
    assert_eq!(sync_c2.mode(), TimingMode::PtpConfirmed);
    assert_eq!(sync_c2.clock().timeline_id(), discovered_cid);
    assert_eq!(sync_c2.poll_timeout(), Some(5_000_000_000));

    assert!(!sync_c2.handle_timeout(5_000_000_000, INITIAL_RTP_TIMESTAMP + 132_300));
    assert_eq!(sync_c2.mode(), TimingMode::PtpConfirmed);
    let ptp_c2 = sync_c2.poll_datagram().expect("confirmed PTP packet");
    assert_eq!(ptp_c2.len(), PTP_SYNC_PACKET_LEN);
    let parsed_c2 = unpack_ptp_time_announce(&ptp_c2).expect("unpack confirmed PTP");
    assert_eq!(parsed_c2.payload_type, PTP_PAYLOAD_TYPE);
    assert_eq!(parsed_c2.timeline_id, discovered_cid);
}

// ============================================================================
// 4. AudioFramer: 23-Bit ALAC Verbatim, Loudness Gain, RFC 2198 RED, NACK Ring
// ============================================================================

#[test]
fn test_audio_framer_alac_verbatim_loudness_gain_red_and_512_slot_nack_ring() {
    // 1. Verify loudness gain on a -12 dB (0.25 FS ~= 8192) stereo PCM frame + soft-knee + i16::MIN
    let mut pcm_minus_12db = Vec::with_capacity(RAW_PCM_FRAME_BYTES);
    for i in 0..ALAC_SAMPLES_PER_FRAME as usize {
        let (l, r): (i16, i16) = match i {
            0 => (8_192, -8_192),      // -12 dB (linear 1.68x boost -> 13,762 / -13,762)
            1 => (20_000, -20_000),    // above 25,000 after 1.68x -> hyperbolic soft-knee limiter
            2 => (i16::MIN, i16::MAX), // extreme full-scale bounds without i16::MIN overflow
            _ => (4_096, -4_096),
        };
        pcm_minus_12db.extend_from_slice(&l.to_le_bytes());
        pcm_minus_12db.extend_from_slice(&r.to_le_bytes());
    }

    let gained_pcm = apply_tv_loudness_gain(&pcm_minus_12db);
    assert_eq!(gained_pcm.len(), RAW_PCM_FRAME_BYTES);
    let l0 = i16::from_le_bytes([gained_pcm[0], gained_pcm[1]]);
    let r0 = i16::from_le_bytes([gained_pcm[2], gained_pcm[3]]);
    assert_eq!(l0, (8_192 * 168 / 100) as i16);
    assert_eq!(r0, -((8_192 * 168 / 100) as i16));

    let l1 = i16::from_le_bytes([gained_pcm[4], gained_pcm[5]]);
    assert!(
        l1 > 25_000 && l1 < 32_700,
        "soft-knee limiter should compress 33,600 into (25000..32700), got {l1}"
    );
    let l2 = i16::from_le_bytes([gained_pcm[8], gained_pcm[9]]);
    let r2 = i16::from_le_bytes([gained_pcm[10], gained_pcm[11]]);
    assert!(l2 < -30_000);
    assert!(r2 > 30_000);

    // 2. Verify 23-bit ALAC Apple verbatim bitstream framing (1408B PCM -> 1416B ALAC)
    let alac_no_gain =
        encode_alac_apple_verbatim(&pcm_minus_12db, false).expect("ALAC verbatim without gain");
    let alac_with_gain =
        encode_alac_apple_verbatim(&pcm_minus_12db, true).expect("ALAC verbatim with gain");
    assert_eq!(alac_no_gain.len(), ALAC_APPLE_VERBATIM_BYTES);
    assert_eq!(alac_with_gain.len(), ALAC_APPLE_VERBATIM_BYTES);
    // 23-bit header (001_0000_000000000000_1_00_1) + 32-bit 352 (0x00000160) -> [0x20, 0x00, 0x12]
    assert_eq!(&alac_no_gain[..3], &[0x20, 0x00, 0x12]);
    assert_eq!(&alac_with_gain[..3], &[0x20, 0x00, 0x12]);
    assert_ne!(alac_no_gain, alac_with_gain);

    // Frame via AudioFramer with gain enabled vs disabled and verify MTU & decryption
    let audio_key = [0x6Bu8; 32];
    let mut framer_gain = AudioFramer::new(&audio_key, true);
    let pcm_frame = AudioFrame {
        sequence: 0,
        sample_rate: ALAC_SAMPLE_RATE,
        channels: ALAC_CHANNELS,
        samples_per_channel: ALAC_SAMPLES_PER_FRAME,
        pts_ns: 0,
        format: AudioFormat::PcmS16Le,
        payload: pcm_minus_12db,
    };
    let wire_verbatim = framer_gain
        .frame_audio(&pcm_frame)
        .expect("frame verbatim PCM");
    assert!(
        wire_verbatim.len() <= MAX_AUDIO_UDP_MTU,
        "UDP packet length {} exceeds {MAX_AUDIO_UDP_MTU}",
        wire_verbatim.len()
    );
    let (hdr_v, plain_v) =
        decrypt_audio_packet(&wire_verbatim, &audio_key).expect("decrypt verbatim packet");
    assert_eq!(hdr_v.payload_type, RTP_PAYLOAD_TYPE_AUDIO_RED);
    assert_eq!(hdr_v.seq, INITIAL_RTP_SEQ);
    assert_eq!(hdr_v.timestamp, INITIAL_RTP_TIMESTAMP);
    assert_eq!(plain_v, alac_with_gain);

    // Also test StereoTestToneGenerator produces valid 1408B 44.1kHz stereo frames
    let mut tone_gen = StereoTestToneGenerator::new();
    let tone_frame = tone_gen.next_frame();
    assert_eq!(tone_frame.payload.len(), RAW_PCM_FRAME_BYTES);
    let wire_tone = framer_gain.frame_audio(&tone_frame).expect("frame tone");
    assert!(wire_tone.len() <= MAX_AUDIO_UDP_MTU);

    // 3. RFC 2198 RED (PT = 97) multi-block packetization & 512-slot RetransmitRingBuffer wrap
    let mut framer = AudioFramer::new(&audio_key, false);
    let total_packets: u16 = (RTP_HISTORY_CAPACITY as u16) + 8; // 520 packets -> evicts seq 1..=8

    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(total_packets as usize);
    let mut third_red_packet = Vec::new();

    for idx in 0..total_packets {
        let seq = INITIAL_RTP_SEQ + idx;
        // 180-byte compact ALAC payload so 3 frames (R-2, R-1, Primary = 540B + 9B prefix) fit in 1436B RED budget
        let mut alac_small = vec![(idx & 0xFF) as u8; 180];
        alac_small[0..2].copy_from_slice(&seq.to_be_bytes());
        let pkt = framer
            .frame_alac_payload(&alac_small)
            .expect("frame compact ALAC");
        if seq == 3 {
            third_red_packet = pkt;
        }
        payloads.push(alac_small);
    }

    // Verify packet #3 contains 2 redundant blocks (seq 1 at -704, seq 2 at -352) + primary (seq 3)
    let (hdr3, plain3) =
        decrypt_audio_packet(&third_red_packet, &audio_key).expect("decrypt RED pkt 3");
    assert_eq!(hdr3.payload_type, RTP_PAYLOAD_TYPE_AUDIO_RED);
    assert_eq!(hdr3.seq, 3);
    assert_eq!(
        hdr3.timestamp,
        INITIAL_RTP_TIMESTAMP + 2 * ALAC_SAMPLES_PER_FRAME
    );
    let (red_blocks, prefix_len) =
        parse_red_prefix(&third_red_packet[RTP_HEADER_LEN..]).expect("parse RED prefix");
    assert_eq!(prefix_len, 9);
    assert_eq!(red_blocks.len(), 2);
    assert_eq!(red_blocks[0].payload_type, RTP_PAYLOAD_TYPE_AUDIO);
    assert_eq!(red_blocks[0].timestamp_offset, 704);
    assert_eq!(red_blocks[0].length, 180);
    assert_eq!(red_blocks[1].payload_type, RTP_PAYLOAD_TYPE_AUDIO);
    assert_eq!(red_blocks[1].timestamp_offset, 352);
    assert_eq!(red_blocks[1].length, 180);
    assert_eq!(plain3.len(), 540);
    assert_eq!(&plain3[0..180], payloads[0].as_slice());
    assert_eq!(&plain3[180..360], payloads[1].as_slice());
    assert_eq!(&plain3[360..540], payloads[2].as_slice());

    // 4. Verify 512-slot RetransmitRingBuffer eviction & NACK retransmission (0xD5 and 0xCD -> 0xD6)
    // Current newest seq in ring buffer is 520; capacity is 512 -> seq 1..=8 evicted, seq 9..=520 present
    assert!(framer.ring_buffer().get(8).is_none());
    assert!(framer.ring_buffer().get(9).is_some());
    assert!(framer.ring_buffer().get(520).is_some());

    // AirPlay 0xD5 NACK requesting seq 7..=10 (start=7, count=4) -> only seq 9 and 10 are in the 512-slot window
    let nack_d5 = [
        0x80u8,
        RTP_PAYLOAD_TYPE_NACK,
        0x00,
        0x07, // seq_start = 7
        0x00,
        0x04, // count = 4 (7, 8, 9, 10)
        0x00,
        0x00,
    ];
    let resends_d5 = framer.handle_nack_datagram(&nack_d5);
    assert_eq!(resends_d5.len(), 2);
    for (offset, resend) in resends_d5.iter().enumerate() {
        let expected_seq = 9u16 + (offset as u16);
        assert_eq!(
            &resend[..4],
            &[
                0x80,
                RTP_PAYLOAD_TYPE_RESEND,
                (expected_seq >> 8) as u8,
                (expected_seq & 0xFF) as u8
            ]
        );
        let (rhdr, rplain) =
            decrypt_audio_packet(&resend[4..], &audio_key).expect("decrypt 0xD6 resend");
        assert_eq!(rhdr.payload_type, RTP_PAYLOAD_TYPE_AUDIO);
        assert_eq!(rhdr.seq, expected_seq);
        assert_eq!(rplain, payloads[(expected_seq - 1) as usize]);
    }

    // RFC 4585 Generic NACK (PT = 0xCD) for PID = 515 and BLP = 0b0000_0000_0001_0101 (516, 518, 520)
    let nack_cd = pack_rfc4585_nack(0, 0, 515, 0b0000_0000_0001_0101);
    let resends_cd = framer.handle_nack_datagram(&nack_cd);
    let expected_cd_seqs = [515u16, 516, 518, 520];
    assert_eq!(resends_cd.len(), expected_cd_seqs.len());
    for (resend, &exp_seq) in resends_cd.iter().zip(expected_cd_seqs.iter()) {
        assert_eq!(resend[0], 0x80);
        assert_eq!(resend[1], RTP_PAYLOAD_TYPE_RESEND);
        assert_eq!(u16::from_be_bytes([resend[2], resend[3]]), exp_seq);
        let (rhdr, rplain) =
            decrypt_audio_packet(&resend[4..], &audio_key).expect("decrypt 0xCD->0xD6 resend");
        assert_eq!(rhdr.payload_type, RTP_PAYLOAD_TYPE_AUDIO);
        assert_eq!(rhdr.seq, exp_seq);
        assert_eq!(rplain, payloads[(exp_seq - 1) as usize]);
    }

    let stats = framer.stats();
    assert_eq!(stats.packets_sent, total_packets as u64);
    assert_eq!(stats.nacks_received, 2);
    assert_eq!(stats.retransmits_sent, 6);
}

// ============================================================================
// 5. RtspSignalingMachine: Phase 1/2/3 + Feature 59 Fallback + EventTcp +
//    2.0s /feedback Timeout + Dual TEARDOWN
// ============================================================================

struct MockHapEndpoint {
    hap: HapCodec,
    http: HttpByteDecoder,
}

impl MockHapEndpoint {
    fn new_control_server(shared_secret: &[u8]) -> Self {
        let (c2s, s2c) = derive_hap_control_keys(shared_secret).expect("derive control keys");
        Self {
            hap: HapCodec::new(&s2c, &c2s),
            http: HttpByteDecoder::new(),
        }
    }

    fn new_event_server(shared_secret: &[u8]) -> Self {
        let (c2s, s2c) = derive_hap_event_keys(shared_secret).expect("derive event keys");
        // For Events-Salt: derive_hap_event_keys returns (client_write_key, client_read_key),
        // so the server writes with client_read_key (s2c) and reads with client_write_key (c2s).
        Self {
            hap: HapCodec::new(&s2c, &c2s),
            http: HttpByteDecoder::new(),
        }
    }

    fn decode_inbound(&mut self, ciphertext: &[u8]) -> HttpMessage {
        self.hap.feed_ciphertext(ciphertext);
        while let Some(pt) = self.hap.poll_plaintext().expect("HAP server decrypt") {
            self.http.feed(&pt);
        }
        self.http
            .next_message()
            .expect("valid HTTP/RTSP syntax")
            .expect("complete HTTP/RTSP message")
    }

    fn encrypt_outbound(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.hap
            .encrypt_bytes(plaintext)
            .expect("HAP server encrypt")
    }
}

#[test]
fn test_rtsp_signaling_phases_1_2_3_feature59_fallback_event_channel_feedback_and_dual_teardown() {
    let mut rng = DeterministicRng::new(0x0102_0304_0506_0708);
    let shared_secret = [0x88u8; 32];
    let hap_control = HapCodec::from_control_secret(&shared_secret).expect("client control codec");
    let mut srv_ctrl = MockHapEndpoint::new_control_server(&shared_secret);
    let mut srv_event = MockHapEndpoint::new_event_server(&shared_secret);

    let clock = Arc::new(TimingClock::new(0, 0));
    let mut rtsp = RtspSignalingMachine::new(
        hap_control,
        shared_secret.to_vec(),
        "AA:BB:CC:11:22:33",
        "192.0.2.55:7000",
        true,
        None,
        Arc::clone(&clock),
        &mut rng,
    )
    .expect("create RtspSignalingMachine");
    assert_eq!(rtsp.state(), &RtspSignalingState::Init);

    // 1. TcpConnected on ControlTcp -> emits encrypted OPTIONS * RTSP/1.0 (CSeq: 1)
    let mut now_ns: TimestampNs = 100_000_000;
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpConnected {
            channel: ChannelId::ControlTcp,
            local_ip: Some([192, 0, 2, 42]),
        },
        &mut rng,
    )
    .expect("ControlTcp connected");
    assert_eq!(rtsp.state(), &RtspSignalingState::OptionsSent);

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: opt_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected OPTIONS * on ControlTcp");
    };
    let opt_msg = srv_ctrl.decode_inbound(&opt_wire);
    assert_eq!(opt_msg.method.as_deref(), Some("OPTIONS"));
    assert_eq!(opt_msg.uri.as_deref(), Some("*"));
    assert_eq!(opt_msg.header("cseq"), Some("1"));

    // 2. Reply 200 OK to OPTIONS -> emits Phase 1 Control SETUP (CSeq: 2)
    now_ns += 10_000_000;
    let opt_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(1, &[], None));
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &opt_resp,
        },
        &mut rng,
    )
    .expect("OPTIONS 200 OK");
    assert_eq!(
        rtsp.state(),
        &RtspSignalingState::SetupControlSent { protocol_ptp: true }
    );

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: setup1_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected Phase 1 Control SETUP on ControlTcp");
    };
    let setup1_msg = srv_ctrl.decode_inbound(&setup1_wire);
    assert_eq!(setup1_msg.method.as_deref(), Some("SETUP"));
    assert_eq!(setup1_msg.header("cseq"), Some("2"));
    let setup1_plist = parse_bplist(&setup1_msg.body).expect("parse Phase 1 SETUP bplist");
    let setup1_dict = setup1_plist.as_dict().expect("Phase 1 dict");
    assert_eq!(
        setup1_dict
            .get("timingProtocol")
            .and_then(BplistValue::as_str),
        Some("PTP")
    );
    assert_eq!(
        setup1_dict
            .get("isScreenMirroringSession")
            .and_then(BplistValue::as_bool),
        Some(true)
    );
    let peer_addrs = setup1_dict
        .get("timingPeerInfo")
        .and_then(BplistValue::as_dict)
        .and_then(|d| d.get("Addresses"))
        .and_then(BplistValue::as_array)
        .expect("timingPeerInfo.Addresses");
    assert_eq!(peer_addrs, &[BplistValue::String("192.0.2.42".to_string())]);

    // 3. Receiver replies 200 OK to Phase 1 SETUP with eventPort = 62000, skipRecord = false,
    //    and timing headers -> anchors TimingClock, requests ConnectTcp(EventTcp, 62000) & BindUdp(AudioControlUdp)
    now_ns += 10_000_000;
    let mut setup1_resp_dict = BTreeMap::new();
    setup1_resp_dict.insert("eventPort".to_string(), BplistValue::UInt(62_000));
    setup1_resp_dict.insert("skipRecord".to_string(), BplistValue::Bool(false));
    let mut tpi_resp = BTreeMap::new();
    tpi_resp.insert(
        "ClockID".to_string(),
        BplistValue::UInt(0x1111_2222_3333_4444),
    );
    setup1_resp_dict.insert("timingPeerInfo".to_string(), BplistValue::Dict(tpi_resp));

    let setup1_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(
        2,
        &[
            ("X-Apple-RequestReceivedTimestamp", "900000"),
            ("X-Apple-ProcessingTime", "3"),
        ],
        Some(&BplistValue::Dict(setup1_resp_dict)),
    ));
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &setup1_resp,
        },
        &mut rng,
    )
    .expect("Phase 1 SETUP 200 OK");
    assert!(clock.is_anchored());
    assert_eq!(clock.timeline_id(), 0x1111_2222_3333_4444);
    assert_eq!(rtsp.event_port(), 62_000);
    assert!(!rtsp.skip_record());
    assert_eq!(
        rtsp.state(),
        &RtspSignalingState::WaitingAudioControlUdpBind
    );

    assert_eq!(
        rtsp.poll_output(),
        Some(ProtocolOutput::ConnectTcp {
            channel: ChannelId::EventTcp,
            port: 62_000,
        })
    );
    assert_eq!(
        rtsp.poll_output(),
        Some(ProtocolOutput::BindUdp {
            channel: ChannelId::AudioControlUdp,
        })
    );

    // 4. EventTcp receives HAP-encrypted (Events-Salt) POST /command with updateTimingPeerInfo
    let new_clock_id: u64 = 0x0211_2233_4455_0008;
    let mut ev_val = BTreeMap::new();
    ev_val.insert("ClockID".to_string(), BplistValue::UInt(new_clock_id));
    let mut ev_root = BTreeMap::new();
    ev_root.insert(
        "type".to_string(),
        BplistValue::String("updateTimingPeerInfo".to_string()),
    );
    ev_root.insert("value".to_string(), BplistValue::Dict(ev_val));
    let ev_body = encode_bplist(&BplistValue::Dict(ev_root));
    let ev_req_hdr = format!(
        "POST /command RTSP/1.0\r\nCSeq: 42\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
        ev_body.len()
    );
    let mut ev_req_plain = ev_req_hdr.into_bytes();
    ev_req_plain.extend_from_slice(&ev_body);
    let ev_req_wire = srv_event.encrypt_outbound(&ev_req_plain);

    now_ns += 5_000_000;
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::EventTcp,
            data: &ev_req_wire,
        },
        &mut rng,
    )
    .expect("handle EventTcp updateTimingPeerInfo");
    assert_eq!(clock.timeline_id(), new_clock_id);
    assert_eq!(rtsp.take_updated_clock_id(), Some(new_clock_id));
    assert_eq!(rtsp.take_updated_clock_id(), None);

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::EventTcp,
        bytes: ev_reply_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected 200 OK reply on EventTcp");
    };
    let ev_reply_msg = srv_event.decode_inbound(&ev_reply_wire);
    assert_eq!(ev_reply_msg.status_code, Some(200));
    assert_eq!(ev_reply_msg.header("cseq"), Some("42"));

    // 5. Phase 2 Audio SETUP (type = 96): UdpBound triggers Feature 59 streamConnections request (CSeq: 3)
    now_ns += 5_000_000;
    rtsp.handle_input(
        now_ns,
        ProtocolInput::UdpBound {
            channel: ChannelId::AudioControlUdp,
            local_port: 54_321,
        },
        &mut rng,
    )
    .expect("AudioControlUdp bound");

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: setup2_f59_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected Phase 2 Audio SETUP (Feature 59)");
    };
    let setup2_f59_msg = srv_ctrl.decode_inbound(&setup2_f59_wire);
    assert_eq!(setup2_f59_msg.method.as_deref(), Some("SETUP"));
    assert_eq!(setup2_f59_msg.header("cseq"), Some("3"));
    let setup2_f59_plist = parse_bplist(&setup2_f59_msg.body).expect("parse Feature 59 bplist");
    let stream_f59 = setup2_f59_plist
        .as_dict()
        .and_then(|d| d.get("streams"))
        .and_then(BplistValue::as_array)
        .and_then(|a| a.first())
        .and_then(BplistValue::as_dict)
        .expect("Feature 59 stream dict");
    assert_eq!(
        stream_f59.get("type").and_then(BplistValue::as_u64),
        Some(96)
    );
    assert!(
        stream_f59.contains_key("streamConnections"),
        "primary Phase 2 SETUP must use Feature 59 streamConnections"
    );
    assert!(!stream_f59.contains_key("controlPort"));

    let f59_conn_id = stream_f59
        .get("streamConnectionID")
        .and_then(BplistValue::as_u64)
        .expect("Feature 59 streamConnectionID");
    assert_eq!(setup2_f59_msg.uri, setup1_msg.uri);

    // 6. Receiver rejects Feature 59 with 461 Unsupported Transport -> automatic fallback to legacy controlPort (CSeq: 4)
    let reject_f59 = srv_ctrl.encrypt_outbound(
        b"RTSP/1.0 461 Unsupported Transport\r\nCSeq: 3\r\nContent-Length: 0\r\n\r\n",
    );
    now_ns += 5_000_000;
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &reject_f59,
        },
        &mut rng,
    )
    .expect("handle Feature 59 461 fallback");

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: setup2_legacy_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected legacy Phase 2 Audio SETUP retry");
    };
    let setup2_legacy_msg = srv_ctrl.decode_inbound(&setup2_legacy_wire);
    assert_eq!(setup2_legacy_msg.method.as_deref(), Some("SETUP"));
    assert_eq!(setup2_legacy_msg.header("cseq"), Some("4"));
    assert_eq!(
        setup2_legacy_msg.uri, setup1_msg.uri,
        "Phase 2 retry must keep Phase 1 RTSP session URI intact"
    );
    let setup2_legacy_plist =
        parse_bplist(&setup2_legacy_msg.body).expect("parse legacy Audio SETUP bplist");
    let stream_legacy = setup2_legacy_plist
        .as_dict()
        .and_then(|d| d.get("streams"))
        .and_then(BplistValue::as_array)
        .and_then(|a| a.first())
        .and_then(BplistValue::as_dict)
        .expect("legacy stream dict");
    let legacy_conn_id = stream_legacy
        .get("streamConnectionID")
        .and_then(BplistValue::as_u64)
        .expect("legacy streamConnectionID");
    assert_ne!(
        legacy_conn_id, f59_conn_id,
        "Phase 2 retry must generate a fresh streamConnectionID"
    );
    assert!(!stream_legacy.contains_key("streamConnections"));
    assert_eq!(
        stream_legacy
            .get("controlPort")
            .and_then(BplistValue::as_u64),
        Some(54_321)
    );
    assert_eq!(
        stream_legacy
            .get("latencyMin")
            .and_then(BplistValue::as_u64),
        Some(11_025)
    );
    assert_eq!(
        stream_legacy
            .get("latencyMax")
            .and_then(BplistValue::as_u64),
        Some(88_200)
    );

    // Receiver accepts legacy Phase 2 Audio SETUP -> automatically emits Phase 3 Video SETUP (CSeq: 5)
    let mut audio_stream_resp = BTreeMap::new();
    audio_stream_resp.insert("type".to_string(), BplistValue::UInt(96));
    audio_stream_resp.insert("dataPort".to_string(), BplistValue::UInt(60_100));
    audio_stream_resp.insert("controlPort".to_string(), BplistValue::UInt(60_101));
    let mut setup2_resp_root = BTreeMap::new();
    setup2_resp_root.insert(
        "streams".to_string(),
        BplistValue::Array(vec![BplistValue::Dict(audio_stream_resp)]),
    );
    let setup2_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(
        4,
        &[],
        Some(&BplistValue::Dict(setup2_resp_root)),
    ));
    now_ns += 5_000_000;
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &setup2_resp,
        },
        &mut rng,
    )
    .expect("handle Phase 2 Audio SETUP 200 OK");

    let audio_params = rtsp.audio_params().expect("negotiated audio_params");
    assert_eq!(audio_params.data_port, 60_100);
    assert_eq!(audio_params.control_port, 60_101);
    assert_eq!(audio_params.local_control_port, 54_321);
    assert_eq!(
        rtsp.state(),
        &RtspSignalingState::SetupVideoSent {
            is_cipher_reprobe: false
        }
    );

    // 7. Phase 3 Video SETUP (type = 110, CSeq: 5)
    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: setup3_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected Phase 3 Video SETUP");
    };
    let setup3_msg = srv_ctrl.decode_inbound(&setup3_wire);
    assert_eq!(setup3_msg.method.as_deref(), Some("SETUP"));
    assert_eq!(setup3_msg.header("cseq"), Some("5"));
    let setup3_plist = parse_bplist(&setup3_msg.body).expect("parse Phase 3 Video SETUP bplist");
    let stream_video = setup3_plist
        .as_dict()
        .and_then(|d| d.get("streams"))
        .and_then(BplistValue::as_array)
        .and_then(|a| a.first())
        .and_then(BplistValue::as_dict)
        .expect("video stream dict");
    assert_eq!(
        stream_video.get("type").and_then(BplistValue::as_u64),
        Some(110)
    );
    assert_eq!(
        stream_video
            .get("shk")
            .and_then(BplistValue::as_bytes)
            .map(<[u8]>::len),
        Some(32)
    );
    assert_eq!(
        stream_video
            .get("shiv")
            .and_then(BplistValue::as_bytes)
            .map(<[u8]>::len),
        Some(16)
    );

    let mut video_stream_resp = BTreeMap::new();
    video_stream_resp.insert("type".to_string(), BplistValue::UInt(110));
    video_stream_resp.insert("dataPort".to_string(), BplistValue::UInt(61_110));
    let mut setup3_resp_root = BTreeMap::new();
    setup3_resp_root.insert(
        "streams".to_string(),
        BplistValue::Array(vec![BplistValue::Dict(video_stream_resp)]),
    );
    let setup3_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(
        5,
        &[],
        Some(&BplistValue::Dict(setup3_resp_root)),
    ));
    now_ns += 5_000_000;
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &setup3_resp,
        },
        &mut rng,
    )
    .expect("handle Phase 3 Video SETUP 200 OK");
    assert_eq!(rtsp.video_params().expect("video_params").data_port, 61_110);
    assert_eq!(rtsp.state(), &RtspSignalingState::RecordSent);

    // 8. RECORD (CSeq: 6) -> SET_PARAMETER #1 (CSeq: 7) -> SET_PARAMETER #2 (CSeq: 8) -> Streaming
    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: rec_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected RECORD");
    };
    let rec_msg = srv_ctrl.decode_inbound(&rec_wire);
    assert_eq!(rec_msg.method.as_deref(), Some("RECORD"));
    assert_eq!(rec_msg.header("cseq"), Some("6"));
    assert_eq!(rec_msg.header("range"), Some("npt=0-"));
    assert_eq!(rec_msg.header("rtp-info"), Some("seq=1;rtptime=44100"));

    let rec_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(6, &[], None));
    now_ns += 5_000_000;
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &rec_resp,
        },
        &mut rng,
    )
    .expect("handle RECORD 200 OK");
    assert_eq!(rtsp.state(), &RtspSignalingState::SetParamVol1Sent);

    for expected_cseq in [7u32, 8u32] {
        let Some(ProtocolOutput::SendTcp {
            channel: ChannelId::ControlTcp,
            bytes: sp_wire,
        }) = rtsp.poll_output()
        else {
            panic!("expected SET_PARAMETER CSeq {expected_cseq}");
        };
        let sp_msg = srv_ctrl.decode_inbound(&sp_wire);
        assert_eq!(sp_msg.method.as_deref(), Some("SET_PARAMETER"));
        assert_eq!(
            sp_msg.header("cseq"),
            Some(expected_cseq.to_string().as_str())
        );
        assert_eq!(sp_msg.body, b"volume: 0.000000\r\n");

        let sp_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(expected_cseq, &[], None));
        now_ns += 5_000_000;
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &sp_resp,
            },
            &mut rng,
        )
        .expect("handle SET_PARAMETER 200 OK");
    }

    assert!(rtsp.is_streaming());
    assert!(rtsp.take_video_setup_ready());
    assert!(!rtsp.take_video_setup_ready());

    // 9. 2.0 s (FEEDBACK_INTERVAL_NS) POST /feedback timeout
    let first_fb_deadline = now_ns + FEEDBACK_INTERVAL_NS;
    assert_eq!(rtsp.poll_timeout(), Some(first_fb_deadline));

    // Before deadline: no POST /feedback
    rtsp.handle_timeout(first_fb_deadline - 1, &mut rng)
        .expect("before feedback deadline");
    assert_eq!(rtsp.feedback_count(), 0);
    assert!(rtsp.poll_output().is_none());

    // At 2.0 s deadline: emits POST /feedback (CSeq: 9) and schedules next deadline at +2.0 s
    rtsp.handle_timeout(first_fb_deadline, &mut rng)
        .expect("at feedback deadline");
    assert_eq!(rtsp.feedback_count(), 1);
    assert_eq!(
        rtsp.poll_timeout(),
        Some(first_fb_deadline + FEEDBACK_INTERVAL_NS)
    );

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: fb_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected POST /feedback");
    };
    let fb_msg = srv_ctrl.decode_inbound(&fb_wire);
    assert_eq!(fb_msg.method.as_deref(), Some("POST"));
    assert_eq!(fb_msg.uri.as_deref(), Some("/feedback"));
    assert_eq!(fb_msg.header("cseq"), Some("9"));

    let fb_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(9, &[], None));
    rtsp.handle_input(
        first_fb_deadline + 1_000_000,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &fb_resp,
        },
        &mut rng,
    )
    .expect("handle POST /feedback 200 OK");

    // 10. Dual TEARDOWN (stream-level type=96/110 TEARDOWN + session-level {} TEARDOWN)
    let td_time = first_fb_deadline + 10_000_000;
    rtsp.handle_input(td_time, ProtocolInput::RequestTeardown, &mut rng)
        .expect("request teardown");
    assert_eq!(rtsp.state(), &RtspSignalingState::TeardownStreamsSent);

    // First TEARDOWN (CSeq: 10): stream-level type 96 & 110
    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: td1_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected stream-level TEARDOWN #1");
    };
    let td1_msg = srv_ctrl.decode_inbound(&td1_wire);
    assert_eq!(td1_msg.method.as_deref(), Some("TEARDOWN"));
    assert_eq!(td1_msg.header("cseq"), Some("10"));
    let td1_plist = parse_bplist(&td1_msg.body).expect("parse TEARDOWN #1 bplist");
    let td1_streams = td1_plist
        .as_dict()
        .and_then(|d| d.get("streams"))
        .and_then(BplistValue::as_array)
        .expect("TEARDOWN #1 streams array");
    assert_eq!(td1_streams.len(), 2);
    assert_eq!(td1_msg.uri, setup1_msg.uri);
    assert_eq!(
        td1_streams[0]
            .as_dict()
            .and_then(|d| d.get("type"))
            .and_then(BplistValue::as_u64),
        Some(96)
    );
    assert_eq!(
        td1_streams[0]
            .as_dict()
            .and_then(|d| d.get("streamConnectionID"))
            .and_then(BplistValue::as_u64),
        Some(legacy_conn_id)
    );
    assert_eq!(
        td1_streams[1]
            .as_dict()
            .and_then(|d| d.get("type"))
            .and_then(BplistValue::as_u64),
        Some(110)
    );

    let td1_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(10, &[], None));
    rtsp.handle_input(
        td_time + 2_000_000,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &td1_resp,
        },
        &mut rng,
    )
    .expect("handle TEARDOWN #1 200 OK");
    assert_eq!(rtsp.state(), &RtspSignalingState::TeardownSessionSent);

    // Second TEARDOWN (CSeq: 11): session-level empty dictionary {}
    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: td2_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected session-level TEARDOWN #2");
    };
    let td2_msg = srv_ctrl.decode_inbound(&td2_wire);
    assert_eq!(td2_msg.method.as_deref(), Some("TEARDOWN"));
    assert_eq!(td2_msg.header("cseq"), Some("11"));
    let td2_plist = parse_bplist(&td2_msg.body).expect("parse TEARDOWN #2 bplist");
    assert_eq!(td2_plist, BplistValue::Dict(BTreeMap::new()));

    let td2_resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(11, &[], None));
    rtsp.handle_input(
        td_time + 4_000_000,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &td2_resp,
        },
        &mut rng,
    )
    .expect("handle TEARDOWN #2 200 OK");
    assert!(rtsp.is_closed());
    assert_eq!(rtsp.state(), &RtspSignalingState::Closed);

    assert_eq!(
        rtsp.poll_output(),
        Some(ProtocolOutput::CloseChannel {
            channel: ChannelId::EventTcp,
        })
    );
    assert_eq!(
        rtsp.poll_output(),
        Some(ProtocolOutput::CloseChannel {
            channel: ChannelId::ControlTcp,
        })
    );
    assert_eq!(
        rtsp.poll_output(),
        Some(ProtocolOutput::Event(SessionEvent::Torndown))
    );
    assert!(rtsp.poll_output().is_none());
}

#[test]
fn test_get_info_keep_alive_send_stats_as_body_and_feedback_bplist() {
    use std::net::{IpAddr, Ipv4Addr};
    use throwbeam_core::{parse_get_info_http_message, HttpByteDecoder};

    let mut info_dict = BTreeMap::new();
    info_dict.insert(
        "deviceID".to_string(),
        BplistValue::String("02:AA:BB:CC:DD:01".to_string()),
    );
    info_dict.insert(
        "name".to_string(),
        BplistValue::String("Living Room".to_string()),
    );
    info_dict.insert(
        "model".to_string(),
        BplistValue::String("AppleTV11,1".to_string()),
    );
    info_dict.insert(
        "features".to_string(),
        BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
    );
    info_dict.insert(
        "keepAliveSendStatsAsBody".to_string(),
        BplistValue::Bool(true),
    );
    let body = encode_bplist(&BplistValue::Dict(info_dict));
    let mut raw = format!(
        "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(&body);

    let mut dec = HttpByteDecoder::new();
    dec.feed(&raw);
    let msg = dec
        .next_message()
        .expect("decode GET /info")
        .expect("complete message");
    let dev = parse_get_info_http_message(&msg, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)), 7000)
        .expect("parse GET /info");
    assert!(dev.keep_alive_send_stats_as_body);

    // Drive RtspSignalingMachine into Streaming with keep_alive_send_stats_as_body = true
    let shared_secret = [0x42u8; 32];
    let (ctrl_c2s, ctrl_s2c) = derive_hap_control_keys(&shared_secret).expect("ctrl keys");
    let mut srv_ctrl = MockHapEndpoint::new_control_server(&shared_secret);
    let clock = Arc::new(TimingClock::new(0, 0));
    let mut rng = DeterministicRng::new(0x00C0_FFEE_2026_1119);
    let mut rtsp = RtspSignalingMachine::new(
        HapCodec::new(&ctrl_c2s, &ctrl_s2c),
        shared_secret.to_vec(),
        dev.id.clone(),
        "192.0.2.55:7000",
        true,
        Some([192, 0, 2, 10]),
        Arc::clone(&clock),
        &mut rng,
    )
    .expect("create rtsp");
    rtsp.set_keep_alive_send_stats_as_body(true);
    rtsp.update_feedback_stats(360, 750);
    rtsp.start().expect("start");

    let mut now_ns = 1_000_000_000u64;
    // Complete OPTIONS -> Phase 1 SETUP -> Phase 2 SETUP -> Phase 3 SETUP -> RECORD -> 2x SET_PARAMETER
    // OPTIONS
    let Some(ProtocolOutput::SendTcp { bytes, .. }) = rtsp.poll_output() else {
        panic!("expected OPTIONS");
    };
    let req = srv_ctrl.decode_inbound(&bytes);
    assert_eq!(req.method.as_deref(), Some("OPTIONS"));
    let resp = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(1, &[], None));
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &resp,
        },
        &mut rng,
    )
    .expect("OPTIONS 200");

    // Phase 1 SETUP
    let Some(ProtocolOutput::SendTcp { bytes, .. }) = rtsp.poll_output() else {
        panic!("expected SETUP 1");
    };
    let _ = srv_ctrl.decode_inbound(&bytes);
    let mut s1 = BTreeMap::new();
    s1.insert("eventPort".to_string(), BplistValue::UInt(50001));
    s1.insert("timingPort".to_string(), BplistValue::UInt(0));
    s1.insert(
        "timingPeerInfo".to_string(),
        BplistValue::Dict(BTreeMap::from([(
            "ID".to_string(),
            BplistValue::String("0211223344550008".to_string()),
        )])),
    );
    let resp =
        srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(2, &[], Some(&BplistValue::Dict(s1))));
    rtsp.handle_input(
        now_ns,
        ProtocolInput::TcpBytes {
            channel: ChannelId::ControlTcp,
            data: &resp,
        },
        &mut rng,
    )
    .expect("SETUP 1 200");

    // Drain ConnectTcp(EventTcp) + BindUdp(AudioDataUdp) + BindUdp(AudioControlUdp)
    while let Some(out) = rtsp.poll_output() {
        match out {
            ProtocolOutput::ConnectTcp { channel, .. } => {
                rtsp.handle_input(
                    now_ns,
                    ProtocolInput::TcpConnected {
                        channel,
                        local_ip: Some([192, 0, 2, 10]),
                    },
                    &mut rng,
                )
                .expect("event connected");
            }
            ProtocolOutput::BindUdp { channel } => {
                let port = match channel {
                    ChannelId::AudioDataUdp => 60010,
                    _ => 60011,
                };
                rtsp.handle_input(
                    now_ns,
                    ProtocolInput::UdpBound {
                        channel,
                        local_port: port,
                    },
                    &mut rng,
                )
                .expect("udp bound");
            }
            ProtocolOutput::SendTcp {
                channel: ChannelId::ControlTcp,
                bytes,
            } => {
                let req = srv_ctrl.decode_inbound(&bytes);
                let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32 cseq");
                let reply = match req.method.as_deref() {
                    Some("SETUP") if cseq == 3 => {
                        let stream = BplistValue::Dict(BTreeMap::from([
                            ("type".to_string(), BplistValue::UInt(96)),
                            ("dataPort".to_string(), BplistValue::UInt(57002)),
                            ("controlPort".to_string(), BplistValue::UInt(53466)),
                        ]));
                        build_rtsp_bplist_200(
                            cseq,
                            &[],
                            Some(&BplistValue::Dict(BTreeMap::from([(
                                "streams".to_string(),
                                BplistValue::Array(vec![stream]),
                            )]))),
                        )
                    }
                    Some("SETUP") if cseq == 4 => {
                        let stream = BplistValue::Dict(BTreeMap::from([
                            ("type".to_string(), BplistValue::UInt(110)),
                            ("dataPort".to_string(), BplistValue::UInt(50015)),
                        ]));
                        build_rtsp_bplist_200(
                            cseq,
                            &[],
                            Some(&BplistValue::Dict(BTreeMap::from([(
                                "streams".to_string(),
                                BplistValue::Array(vec![stream]),
                            )]))),
                        )
                    }
                    _ => build_rtsp_bplist_200(cseq, &[], None),
                };
                let enc = srv_ctrl.encrypt_outbound(&reply);
                rtsp.handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &enc,
                    },
                    &mut rng,
                )
                .expect("handle rtsp resp");
            }
            _ => {}
        }
    }

    assert!(rtsp.is_streaming());
    now_ns += FEEDBACK_INTERVAL_NS;
    rtsp.handle_timeout(now_ns, &mut rng)
        .expect("feedback bplist timeout");
    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: fb_wire,
    }) = rtsp.poll_output()
    else {
        panic!("expected POST /feedback with bplist body");
    };
    let fb_msg = srv_ctrl.decode_inbound(&fb_wire);
    assert_eq!(fb_msg.method.as_deref(), Some("POST"));
    assert_eq!(fb_msg.uri.as_deref(), Some("/feedback"));
    assert_eq!(
        fb_msg.header("content-type"),
        Some("application/x-apple-binary-plist")
    );
    let plist = parse_bplist(&fb_msg.body).expect("parse feedback bplist");
    let streams = plist
        .as_dict()
        .expect("dict")
        .get("streams")
        .and_then(|v| match v {
            BplistValue::Array(a) => Some(a),
            _ => None,
        })
        .expect("streams array");
    assert_eq!(streams.len(), 2);
    assert_eq!(
        streams[0]
            .as_dict()
            .and_then(|d| d.get("framesSent"))
            .and_then(BplistValue::as_u64),
        Some(360)
    );
    assert_eq!(
        streams[1]
            .as_dict()
            .and_then(|d| d.get("packetsSent"))
            .and_then(BplistValue::as_u64),
        Some(750)
    );
}

#[test]
fn test_airplay2_session_audio_resync_forward_after_idle_and_hotswap_gap() {
    use std::net::{IpAddr, Ipv4Addr};
    use throwbeam_core::airplay2::audio::{RtpHeader, RAW_PCM_FRAME_BYTES};
    use throwbeam_core::airplay2::hap::hkdf_sha512_32;
    use throwbeam_core::airplay2::srp::DeviceCredential;
    use throwbeam_core::airplay2::tlv8::{
        decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
        TLV_SIGNATURE, TLV_STATE,
    };
    use throwbeam_core::airplay2::{AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig};
    use throwbeam_core::discovery::{
        AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
    };

    let dev = DiscoveredDevice {
        id: "02:AA:BB:CC:DD:01".to_string(),
        name: "Mock Apple TV".to_string(),
        host_name: "Apple-TV.local".to_string(),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
        port: 7000,
        model: "AppleTV11,1".to_string(),
        features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
        status_flags: AirPlayStatusFlags::default(),
        public_key_hex: None,
        pairing_id: None,
        source_version: None,
        max_display_mode: None,
        keep_alive_send_stats_as_body: false,
        realtime_audio_formats: 0,
        discovery_source: DiscoverySource::DirectIpGetInfo,
    };

    // Build a deterministic Pair-Verify credential + mock server responder
    let mut rng = DeterministicRng::new(0xA1B2_C3D4_E5F6_0123);
    let client_sk = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
    let server_sk = ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]);
    let cred = DeviceCredential {
        device_id: dev.id.clone(),
        device_name: dev.name.clone(),
        client_uuid: "throwbeam-test-client".to_string(),
        client_ltsk_hex: throwbeam_core::hex::encode_hex(&client_sk.to_bytes()),
        client_ltpk_hex: throwbeam_core::hex::encode_hex(&client_sk.verifying_key().to_bytes()),
        device_ltpk_hex: throwbeam_core::hex::encode_hex(&server_sk.verifying_key().to_bytes()),
        paired_at_unix: 1_700_000_000,
    };

    let mut cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
    cfg.timing_protocol = throwbeam_core::TimingProtocolPreference::PtpWithNtpFallback;
    let mut session = AirPlay2Session::new(cfg);
    assert!(matches!(
        session.poll_output(),
        Some(ProtocolOutput::ConnectTcp {
            channel: ChannelId::ControlTcp,
            ..
        })
    ));

    let mut now_ns: TimestampNs = 1_000_000_000;
    session
        .handle_input(
            now_ns,
            ProtocolInput::TcpConnected {
                channel: ChannelId::ControlTcp,
                local_ip: Some([192, 0, 2, 10]),
            },
            &mut rng,
        )
        .expect("connect control");

    // Complete Pair-Verify V1-V4 using mock server
    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: v1_wire,
    }) = session.poll_output()
    else {
        panic!("expected Pair-Verify V1");
    };
    let mut http_srv = HttpByteDecoder::new();
    http_srv.feed(&v1_wire);
    let v1_msg = http_srv.next_message().expect("v1 http").expect("v1 msg");
    let v1_tlv = decode_tlv8(&v1_msg.body).expect("v1 tlv");
    let client_eph_pub: [u8; 32] = v1_tlv
        .get(&TLV_PUBLIC_KEY)
        .expect("v1 pk")
        .as_slice()
        .try_into()
        .expect("32B");

    let srv_eph_sk = x25519_dalek::StaticSecret::from([0x33u8; 32]);
    let srv_eph_pub = x25519_dalek::PublicKey::from(&srv_eph_sk).to_bytes();
    let shared = srv_eph_sk
        .diffie_hellman(&x25519_dalek::PublicKey::from(client_eph_pub))
        .to_bytes();
    let verify_key = hkdf_sha512_32(
        &shared,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    )
    .expect("verify key");

    let mut srv_sig_msg = Vec::new();
    srv_sig_msg.extend_from_slice(&srv_eph_pub);
    srv_sig_msg.extend_from_slice(b"02:AA:BB:CC:DD:01");
    srv_sig_msg.extend_from_slice(&client_eph_pub);
    let srv_sig = ed25519_dalek::Signer::sign(&server_sk, &srv_sig_msg).to_bytes();
    let v2_plain = encode_tlv8(&[
        TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
        TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
    ]);
    let v2_aead =
        chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&verify_key));
    let v2_enc = chacha20poly1305::aead::Aead::encrypt(
        &v2_aead,
        chacha20poly1305::Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
        v2_plain.as_slice(),
    )
    .expect("encrypt v2");
    let v2_body = encode_tlv8(&[
        TlvItem::byte(TLV_STATE, 2),
        TlvItem::new(TLV_PUBLIC_KEY, srv_eph_pub.to_vec()),
        TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
    ]);
    let mut v2_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        v2_body.len()
    )
    .into_bytes();
    v2_http.extend_from_slice(&v2_body);
    session
        .handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &v2_http,
            },
            &mut rng,
        )
        .expect("v2");

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: v3_wire,
    }) = session.poll_output()
    else {
        panic!("expected Pair-Verify V3");
    };
    http_srv.feed(&v3_wire);
    let _v3_msg = http_srv.next_message().expect("v3 http").expect("v3 msg");
    let v4_body = encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]);
    let mut v4_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        v4_body.len()
    )
    .into_bytes();
    v4_http.extend_from_slice(&v4_body);
    session
        .handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &v4_http,
            },
            &mut rng,
        )
        .expect("v4");

    // Drive RTSP Phases 1-3 + RECORD + SET_PARAMETER + Video cipher probe
    let mut srv_ctrl = MockHapEndpoint::new_control_server(&shared);
    let mut streaming_ready = false;
    for _ in 0..64 {
        while let Some(out) = session.poll_output() {
            match out {
                ProtocolOutput::ConnectTcp { channel, .. } => {
                    session
                        .handle_input(
                            now_ns,
                            ProtocolInput::TcpConnected {
                                channel,
                                local_ip: Some([192, 0, 2, 10]),
                            },
                            &mut rng,
                        )
                        .expect("tcp connected");
                }
                ProtocolOutput::BindUdp { channel } => {
                    let port = match channel {
                        ChannelId::AudioDataUdp => 61010,
                        _ => 61011,
                    };
                    session
                        .handle_input(
                            now_ns,
                            ProtocolInput::UdpBound {
                                channel,
                                local_port: port,
                            },
                            &mut rng,
                        )
                        .expect("udp bound");
                }
                ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } => {
                    let req = srv_ctrl.decode_inbound(&bytes);
                    let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32 cseq");
                    let reply = match req.method.as_deref() {
                        Some("SETUP") if cseq == 2 => {
                            let mut s1 = BTreeMap::new();
                            s1.insert("eventPort".to_string(), BplistValue::UInt(50001));
                            s1.insert("timingPort".to_string(), BplistValue::UInt(0));
                            s1.insert(
                                "timingPeerInfo".to_string(),
                                BplistValue::Dict(BTreeMap::from([(
                                    "ClockID".to_string(),
                                    BplistValue::UInt(0x0211_2233_4455_0008),
                                )])),
                            );
                            build_rtsp_bplist_200(cseq, &[], Some(&BplistValue::Dict(s1)))
                        }
                        Some("SETUP") if cseq == 3 => {
                            let stream = BplistValue::Dict(BTreeMap::from([
                                ("type".to_string(), BplistValue::UInt(96)),
                                ("dataPort".to_string(), BplistValue::UInt(57002)),
                                ("controlPort".to_string(), BplistValue::UInt(53466)),
                            ]));
                            build_rtsp_bplist_200(
                                cseq,
                                &[],
                                Some(&BplistValue::Dict(BTreeMap::from([(
                                    "streams".to_string(),
                                    BplistValue::Array(vec![stream]),
                                )]))),
                            )
                        }
                        Some("SETUP") if cseq == 4 => {
                            let stream = BplistValue::Dict(BTreeMap::from([
                                ("type".to_string(), BplistValue::UInt(110)),
                                ("dataPort".to_string(), BplistValue::UInt(50015)),
                            ]));
                            build_rtsp_bplist_200(
                                cseq,
                                &[],
                                Some(&BplistValue::Dict(BTreeMap::from([(
                                    "streams".to_string(),
                                    BplistValue::Array(vec![stream]),
                                )]))),
                            )
                        }
                        _ => build_rtsp_bplist_200(cseq, &[], None),
                    };
                    let enc = srv_ctrl.encrypt_outbound(&reply);
                    session
                        .handle_input(
                            now_ns,
                            ProtocolInput::TcpBytes {
                                channel: ChannelId::ControlTcp,
                                data: &enc,
                            },
                            &mut rng,
                        )
                        .expect("rtsp resp");
                }
                ProtocolOutput::Event(SessionEvent::StreamingReady { .. }) => {
                    streaming_ready = true;
                }
                _ => {}
            }
        }
        if streaming_ready {
            break;
        }
        now_ns += 150_000_000;
        session
            .handle_timeout(now_ns, &mut rng)
            .expect("probe timeout");
    }
    assert!(streaming_ready, "session must reach StreamingReady");

    // Simulate 5.0 seconds of silent desktop mirroring before any audio plays (advancing 1s ticks)
    let mut last_playhead = 0u32;
    for _ in 0..5 {
        now_ns += 1_000_000_000;
        session.handle_timeout(now_ns, &mut rng).expect("idle tick");
        while let Some(out) = session.poll_output() {
            if let ProtocolOutput::SendUdp {
                channel: ChannelId::AudioControlUdp,
                bytes,
                ..
            } = out
            {
                let p = unpack_ptp_time_announce(&bytes).expect("ptp");
                assert!(
                    p.playhead_rtp >= last_playhead,
                    "playhead must advance monotonically during initial silence"
                );
                last_playhead = p.playhead_rtp;
            }
        }
    }

    // First audio packet arrives 5s late -> MUST snap forward to expected RTP (not stuck at 44,100!)
    let pcm = vec![0u8; RAW_PCM_FRAME_BYTES];
    session
        .handle_input(
            now_ns,
            ProtocolInput::EnqueueAudioFrame {
                payload: &pcm,
                is_pcm_s16le: true,
            },
            &mut rng,
        )
        .expect("enqueue first late audio frame");

    let mut first_rtp_ts = None;
    let mut first_resync_announce = None;
    while let Some(out) = session.poll_output() {
        match out {
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioDataUdp,
                bytes,
                ..
            } => {
                first_rtp_ts = Some(RtpHeader::unpack(&bytes).expect("rtp").timestamp);
            }
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioControlUdp,
                bytes,
                ..
            } => {
                first_resync_announce = Some(unpack_ptp_time_announce(&bytes).expect("ptp"));
            }
            _ => {}
        }
    }
    let first_rtp = first_rtp_ts.expect("first audio RTP packet");
    let first_ann = first_resync_announce.expect("initial audio resync 0x90 TimeAnnounce");
    assert!(
        first_rtp >= INITIAL_RTP_TIMESTAMP + 4 * 44_100,
        "late first audio RTP ({first_rtp}) must jump forward to active PTP timeline instead of staying at 44100"
    );
    assert!(
        first_ann.is_first,
        "resync TimeAnnounce must have 0x90 marker"
    );
    assert_eq!(
        first_ann.playhead_rtp,
        first_rtp - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
    );
    last_playhead = first_ann.playhead_rtp;

    // Now simulate a 4.0 second mid-stream audio pause / hot-swap gap
    for _ in 0..4 {
        now_ns += 1_000_000_000;
        session
            .handle_timeout(now_ns, &mut rng)
            .expect("pause gap tick");
        while let Some(out) = session.poll_output() {
            if let ProtocolOutput::SendUdp {
                channel: ChannelId::AudioControlUdp,
                bytes,
                ..
            } = out
            {
                let p = unpack_ptp_time_announce(&bytes).expect("ptp during pause");
                assert!(
                    p.playhead_rtp >= last_playhead,
                    "playhead must NEVER jump backwards during audio pause/hot-swap ({} < {last_playhead})",
                    p.playhead_rtp
                );
                last_playhead = p.playhead_rtp;
            }
        }
    }

    // Resume audio after the 4s pause -> RTP timestamp must jump forward by ~4 * 44,100 samples
    session
        .handle_input(
            now_ns,
            ProtocolInput::EnqueueAudioFrame {
                payload: &pcm,
                is_pcm_s16le: true,
            },
            &mut rng,
        )
        .expect("enqueue resumed audio frame");

    let mut resumed_rtp_ts = None;
    let mut resumed_announce = None;
    while let Some(out) = session.poll_output() {
        match out {
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioDataUdp,
                bytes,
                ..
            } => {
                resumed_rtp_ts = Some(RtpHeader::unpack(&bytes).expect("rtp").timestamp);
            }
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioControlUdp,
                bytes,
                ..
            } => {
                resumed_announce = Some(unpack_ptp_time_announce(&bytes).expect("ptp"));
            }
            _ => {}
        }
    }
    let resumed_rtp = resumed_rtp_ts.expect("resumed audio RTP packet");
    let resumed_ann = resumed_announce.expect("resumed 0x90 TimeAnnounce");
    assert!(
        resumed_rtp >= first_rtp + 3 * 44_100,
        "resumed RTP ({resumed_rtp}) must advance monotonically past the 4s pause (prev {first_rtp})"
    );
    assert!(resumed_ann.is_first);
    assert_eq!(
        resumed_ann.playhead_rtp,
        resumed_rtp - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
    );

    // Simulate a burst where 20 audio frames were pushed in < 1 ms (inflating AudioFramer's RTP
    // head ~160 ms ahead of real-time), followed by a 200 ms hot-swap gap: enqueue_audio must
    // pull the inflated RTP head back onto `expected_rtp` (> 50 ms positive drift guard) instead
    // of locking in cumulative audio delay!
    for _ in 0..20 {
        session
            .handle_input(
                now_ns,
                ProtocolInput::EnqueueAudioFrame {
                    payload: &pcm,
                    is_pcm_s16le: true,
                },
                &mut rng,
            )
            .expect("burst audio frame");
    }
    while session.poll_output().is_some() {}

    now_ns += 200_000_000;
    let expected_after_gap = resumed_rtp + 352 + (200 * 44_100) / 1_000;
    session
        .handle_input(
            now_ns,
            ProtocolInput::EnqueueAudioFrame {
                payload: &pcm,
                is_pcm_s16le: true,
            },
            &mut rng,
        )
        .expect("post-burst recovery frame");

    let mut recovered_rtp = None;
    let mut recovered_ann = None;
    while let Some(out) = session.poll_output() {
        match out {
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioDataUdp,
                bytes,
                ..
            } => {
                recovered_rtp = Some(RtpHeader::unpack(&bytes).expect("rtp").timestamp);
            }
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioControlUdp,
                bytes,
                ..
            } => {
                recovered_ann = Some(unpack_ptp_time_announce(&bytes).expect("ptp"));
            }
            _ => {}
        }
    }
    let rec_rtp = recovered_rtp.expect("recovered rtp");
    let rec_ann = recovered_ann.expect("recovered announce");
    let drift_samples = (rec_rtp as i64 - expected_after_gap as i64).abs();
    assert!(
        drift_samples <= 512,
        "inflated RTP head must snap back to monotonic expected_rtp ({expected_after_gap}), got {rec_rtp} (drift={drift_samples})"
    );
    assert_eq!(
        rec_ann.playhead_rtp,
        rec_rtp - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
    );

    // ------------------------------------------------------------------------
    // Part C: Upstream ring trim (`notify_audio_frames_dropped`) & continuous
    // `<= 150 ms` ±3,520-sample (±79.8 ms) drift safety rail
    // ------------------------------------------------------------------------
    // Send 2 contiguous compact ALAC frames (`64B <= 1023B` RFC 2198 block limit) so RED history
    // attaches a redundant block on the second packet (`169B` vs `101B` single-block RED).
    let compact_alac = [0x20u8; 64];
    for _ in 0..2 {
        now_ns += 7_981_859;
        session
            .handle_input(
                now_ns,
                ProtocolInput::EnqueueAudioFrame {
                    payload: &compact_alac,
                    is_pcm_s16le: false,
                },
                &mut rng,
            )
            .expect("enqueue steady audio");
    }
    let mut pre_trim_pkt = None;
    while let Some(out) = session.poll_output() {
        if let ProtocolOutput::SendUdp {
            channel: ChannelId::AudioDataUdp,
            bytes,
            ..
        } = out
        {
            pre_trim_pkt = Some(bytes);
        }
    }
    let pre_bytes = pre_trim_pkt.expect("pre-trim RTP packet");
    let pre_hdr = RtpHeader::unpack(&pre_bytes).expect("pre-trim RTP header");
    assert_eq!(
        pre_bytes.len(),
        12 + (4 + compact_alac.len()) + (1 + compact_alac.len()) + 16 + 8,
        "second steady packet must carry prior frame in RFC 2198 RED history"
    );

    // Simulate a 64 ms scheduling stall (< 150 ms, so `had_idle_gap == false`) where 6 frames were
    // dropped by `trim_oldest_keeping`: `notify_audio_frames_dropped(6)` must advance `rtp_ts` by
    // `6 * 352 = 2,112` samples AND clear RED history (`101B` primary-only RED packet).
    now_ns += 64_000_000;
    session.notify_audio_frames_dropped(6);
    session
        .handle_input(
            now_ns,
            ProtocolInput::EnqueueAudioFrame {
                payload: &compact_alac,
                is_pcm_s16le: false,
            },
            &mut rng,
        )
        .expect("enqueue post-trim audio");
    let mut post_trim_pkt = None;
    while let Some(out) = session.poll_output() {
        if let ProtocolOutput::SendUdp {
            channel: ChannelId::AudioDataUdp,
            bytes,
            ..
        } = out
        {
            post_trim_pkt = Some(bytes);
        }
    }
    let post_bytes = post_trim_pkt.expect("post-trim RTP packet");
    let post_hdr = RtpHeader::unpack(&post_bytes).expect("post-trim RTP header");
    assert_eq!(
        post_hdr.timestamp,
        pre_hdr.timestamp.wrapping_add(352 + 6 * 352),
        "trimmed audio frames must advance RTP timestamp by dropped * 352 samples"
    );
    assert_eq!(
        post_bytes.len(),
        12 + (1 + compact_alac.len()) + 16 + 8,
        "RED history must be cleared across trimmed frame discontinuity"
    );

    // Next, verify that while continuous (`<= 150 ms`) audio is flowing, `enqueue_audio` NEVER
    // corrupts `AudioFramer.rtp_ts` or emits a mid-stream `0x90` reset even if `rtp_ts` and the
    // initial uncalibrated PTP slope differ by > 3,520 samples! Every consecutive packet MUST
    // advance `rtp_ts` by exact `+352` samples while `ClockSyncMachine` tracks smoothly.
    let mut midstream_announces = 0usize;
    let mut prev_continuous_rtp = post_hdr.timestamp;
    for _ in 0..8 {
        now_ns += 90_000_000; // 90 ms <= 150 ms (`had_idle_gap == false`)
        session
            .handle_input(
                now_ns,
                ProtocolInput::EnqueueAudioFrame {
                    payload: &compact_alac,
                    is_pcm_s16le: false,
                },
                &mut rng,
            )
            .expect("enqueue continuous audio");
        while let Some(out) = session.poll_output() {
            match out {
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioDataUdp,
                    bytes,
                    ..
                } => {
                    let cur_rtp = RtpHeader::unpack(&bytes).expect("rtp").timestamp;
                    assert_eq!(
                        cur_rtp.wrapping_sub(prev_continuous_rtp),
                        352,
                        "continuous audio must advance RTP timestamp by exact +352 without snap"
                    );
                    prev_continuous_rtp = cur_rtp;
                }
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioControlUdp,
                    ..
                } => {
                    midstream_announces += 1;
                }
                _ => {}
            }
        }
    }
    assert_eq!(
        midstream_announces, 0,
        "continuous audio (gap <= 150 ms) must NEVER emit mid-stream 0x90 TimeAnnounce resets"
    );

    // Also verify incoming 32-byte 0xD2 NTP timing requests on AudioControlUdp are answered with 0xD3
    let mut ntp_req = [0u8; 32];
    ntp_req[0] = 0x80;
    ntp_req[1] = 0xD2;
    ntp_req[2] = 0x00;
    ntp_req[3] = 0x07;
    ntp_req[24..32].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
    session
        .handle_input(
            now_ns,
            ProtocolInput::UdpDatagram {
                channel: ChannelId::AudioControlUdp,
                src_port: 61999,
                data: &ntp_req,
            },
            &mut rng,
        )
        .expect("handle 0xD2");
    let mut got_0xd3 = false;
    while let Some(out) = session.poll_output() {
        if let ProtocolOutput::SendUdp {
            channel: ChannelId::AudioControlUdp,
            port,
            bytes,
        } = out
        {
            assert_eq!(port, 61999);
            assert_eq!(bytes.len(), 32);
            assert_eq!(bytes[1], 0xD3);
            assert_eq!(&bytes[8..16], &0x1122_3344_5566_7788u64.to_be_bytes());
            got_0xd3 = true;
        }
    }
    assert!(got_0xd3, "AudioControlUdp must answer 0xD2 with 32B 0xD3");
}

#[test]
fn test_airplay2_session_four_hour_crystal_skew_marathon_1_8m_packets() {
    use chacha20poly1305::KeyInit;
    use std::net::{IpAddr, Ipv4Addr};
    use throwbeam_core::airplay2::audio::RtpHeader;
    use throwbeam_core::airplay2::hap::hkdf_sha512_32;
    use throwbeam_core::airplay2::ptp::PtpSyncPacket;
    use throwbeam_core::airplay2::srp::DeviceCredential;
    use throwbeam_core::airplay2::tlv8::{
        decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
        TLV_SIGNATURE, TLV_STATE,
    };
    use throwbeam_core::airplay2::{AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig};
    use throwbeam_core::discovery::{
        AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
    };

    // Simulate the exact tvOS 27.2 marathon architecture over 4 CONTINUOUS HOURS
    // (14,400 seconds = 1,804,272 ALAC RTP packets, 7,200 POST /feedback heartbeats,
    // 14,400 0x80 0xD7 TimeAnnounce packets) with:
    // - Sender hardware audio oscillator at +100 ppm (+4.41 samples/s) vs sender CLOCK_MONOTONIC
    // - Apple TV (ClockID 0x0211223344550008) hardware clock at -100 ppm vs sender CLOCK_MONOTONIC
    //   (200 ppm combined audio-vs-receiver skew! Without Loop 1 + Loop 2 fixes, this caused
    //   15-minute 0x90/resync crackles AND constant underrun crackling after ~50-80 minutes!)
    // - Realistic ms-quantized X-Apple-RequestReceivedTimestamp + X-Apple-ProcessingTime headers,
    //   1-2 ms Wi-Fi jitter, and 80 ms asymmetric Wi-Fi retransmit spikes every 2 minutes!
    let clock_id: u64 = 0x0211_2233_4455_0008;
    let atv_epoch_ns: u128 = 800_000_000_000_000;
    let true_atv_ns = |mono_ns: u64| -> u64 {
        // Apple TV runs -100 ppm slower than sender CLOCK_MONOTONIC
        (atv_epoch_ns + ((mono_ns as u128) * 999_900_000) / 1_000_000_000) as u64
    };

    let dev = DiscoveredDevice {
        id: "02:AA:BB:CC:DD:01".to_string(),
        name: "Living Room".to_string(),
        host_name: "Living-Room.local".to_string(),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
        port: 7000,
        model: "AppleTV14,1".to_string(),
        features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
        status_flags: AirPlayStatusFlags::default(),
        public_key_hex: None,
        pairing_id: None,
        source_version: Some("835.12.4".to_string()),
        max_display_mode: None,
        keep_alive_send_stats_as_body: true,
        realtime_audio_formats: 0,
        discovery_source: DiscoverySource::DirectIpGetInfo,
    };

    let mut rng = DeterministicRng::new(0x2468_ACE0_1357_9BDF);
    let client_sk = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
    let server_sk = ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]);
    let cred = DeviceCredential {
        device_id: dev.id.clone(),
        device_name: dev.name.clone(),
        client_uuid: "throwbeam-marathon-client".to_string(),
        client_ltsk_hex: throwbeam_core::hex::encode_hex(&client_sk.to_bytes()),
        client_ltpk_hex: throwbeam_core::hex::encode_hex(&client_sk.verifying_key().to_bytes()),
        device_ltpk_hex: throwbeam_core::hex::encode_hex(&server_sk.verifying_key().to_bytes()),
        paired_at_unix: 1_700_000_000,
    };

    let mut cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
    cfg.timing_protocol = throwbeam_core::TimingProtocolPreference::PtpWithNtpFallback;
    let mut session = AirPlay2Session::new(cfg);
    let _ = session.poll_output();

    let mut now_ns: TimestampNs = 1_000_000_000;
    session
        .handle_input(
            now_ns,
            ProtocolInput::TcpConnected {
                channel: ChannelId::ControlTcp,
                local_ip: Some([192, 0, 2, 70]),
            },
            &mut rng,
        )
        .expect("connect control");

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: v1_wire,
    }) = session.poll_output()
    else {
        panic!("expected V1");
    };
    let mut http_srv = HttpByteDecoder::new();
    http_srv.feed(&v1_wire);
    let v1_msg = http_srv.next_message().expect("v1 http").expect("v1 msg");
    let v1_tlv = decode_tlv8(&v1_msg.body).expect("v1 tlv");
    let client_eph_pub: [u8; 32] = v1_tlv
        .get(&TLV_PUBLIC_KEY)
        .expect("v1 pk")
        .as_slice()
        .try_into()
        .expect("32B");

    let srv_eph_sk = x25519_dalek::StaticSecret::from([0x33u8; 32]);
    let srv_eph_pub = x25519_dalek::PublicKey::from(&srv_eph_sk).to_bytes();
    let shared = srv_eph_sk
        .diffie_hellman(&x25519_dalek::PublicKey::from(client_eph_pub))
        .to_bytes();
    let verify_key = hkdf_sha512_32(
        &shared,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    )
    .expect("verify key");

    let mut srv_sig_msg = Vec::new();
    srv_sig_msg.extend_from_slice(&srv_eph_pub);
    srv_sig_msg.extend_from_slice(b"02:AA:BB:CC:DD:01");
    srv_sig_msg.extend_from_slice(&client_eph_pub);
    let srv_sig = ed25519_dalek::Signer::sign(&server_sk, &srv_sig_msg).to_bytes();
    let v2_plain = encode_tlv8(&[
        TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
        TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
    ]);
    let v2_aead =
        chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&verify_key));
    let v2_enc = chacha20poly1305::aead::Aead::encrypt(
        &v2_aead,
        chacha20poly1305::Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
        v2_plain.as_slice(),
    )
    .expect("encrypt v2");
    let v2_body = encode_tlv8(&[
        TlvItem::byte(TLV_STATE, 2),
        TlvItem::new(TLV_PUBLIC_KEY, srv_eph_pub.to_vec()),
        TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
    ]);
    let mut v2_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        v2_body.len()
    )
    .into_bytes();
    v2_http.extend_from_slice(&v2_body);
    session
        .handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &v2_http,
            },
            &mut rng,
        )
        .expect("v2");

    let Some(ProtocolOutput::SendTcp {
        channel: ChannelId::ControlTcp,
        bytes: v3_wire,
    }) = session.poll_output()
    else {
        panic!("expected V3");
    };
    http_srv.feed(&v3_wire);
    let _ = http_srv.next_message().expect("v3 http").expect("v3 msg");
    let v4_body = encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]);
    let mut v4_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        v4_body.len()
    )
    .into_bytes();
    v4_http.extend_from_slice(&v4_body);
    session
        .handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &v4_http,
            },
            &mut rng,
        )
        .expect("v4");

    // Drive RTSP Phases 1-3 + RECORD + SET_PARAMETER with realistic 2 ms RTT & Apple TV headers
    let mut srv_ctrl = MockHapEndpoint::new_control_server(&shared);
    let mut streaming_ready = false;
    let mut latest_sync: Option<PtpSyncPacket> = None;
    for _ in 0..64 {
        while let Some(out) = session.poll_output() {
            match out {
                ProtocolOutput::ConnectTcp { channel, .. } => {
                    session
                        .handle_input(
                            now_ns,
                            ProtocolInput::TcpConnected {
                                channel,
                                local_ip: Some([192, 0, 2, 70]),
                            },
                            &mut rng,
                        )
                        .expect("tcp connected");
                }
                ProtocolOutput::BindUdp { channel } => {
                    let port = if channel == ChannelId::AudioDataUdp {
                        61010
                    } else {
                        61011
                    };
                    session
                        .handle_input(
                            now_ns,
                            ProtocolInput::UdpBound {
                                channel,
                                local_port: port,
                            },
                            &mut rng,
                        )
                        .expect("udp bound");
                }
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioControlUdp,
                    bytes,
                    ..
                } => {
                    latest_sync = Some(unpack_ptp_time_announce(&bytes).expect("ptp startup"));
                }
                ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } => {
                    let req = srv_ctrl.decode_inbound(&bytes);
                    let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                    let req_tx_ns = now_ns;
                    let recv_ms = (true_atv_ns(req_tx_ns + 1_000_000) / 1_000_000).to_string();
                    now_ns += 3_000_000; // 1 ms up + 1 ms proc + 1 ms down
                    let ts_hdrs = [
                        ("X-Apple-RequestReceivedTimestamp", recv_ms.as_str()),
                        ("X-Apple-ProcessingTime", "1"),
                    ];
                    let reply = match req.method.as_deref() {
                        Some("SETUP") if cseq == 2 => {
                            let mut s1 = BTreeMap::new();
                            s1.insert("eventPort".to_string(), BplistValue::UInt(50001));
                            s1.insert("timingPort".to_string(), BplistValue::UInt(0));
                            s1.insert(
                                "timingPeerInfo".to_string(),
                                BplistValue::Dict(BTreeMap::from([(
                                    "ClockID".to_string(),
                                    BplistValue::UInt(clock_id),
                                )])),
                            );
                            build_rtsp_bplist_200(cseq, &ts_hdrs, Some(&BplistValue::Dict(s1)))
                        }
                        Some("SETUP") if cseq == 3 => {
                            let stream = BplistValue::Dict(BTreeMap::from([
                                ("type".to_string(), BplistValue::UInt(96)),
                                ("dataPort".to_string(), BplistValue::UInt(57002)),
                                ("controlPort".to_string(), BplistValue::UInt(53466)),
                            ]));
                            build_rtsp_bplist_200(
                                cseq,
                                &ts_hdrs,
                                Some(&BplistValue::Dict(BTreeMap::from([(
                                    "streams".to_string(),
                                    BplistValue::Array(vec![stream]),
                                )]))),
                            )
                        }
                        Some("SETUP") if cseq == 4 => {
                            let stream = BplistValue::Dict(BTreeMap::from([
                                ("type".to_string(), BplistValue::UInt(110)),
                                ("dataPort".to_string(), BplistValue::UInt(50015)),
                            ]));
                            build_rtsp_bplist_200(
                                cseq,
                                &ts_hdrs,
                                Some(&BplistValue::Dict(BTreeMap::from([(
                                    "streams".to_string(),
                                    BplistValue::Array(vec![stream]),
                                )]))),
                            )
                        }
                        _ => build_rtsp_bplist_200(cseq, &ts_hdrs, None),
                    };
                    let enc = srv_ctrl.encrypt_outbound(&reply);
                    session
                        .handle_input(
                            now_ns,
                            ProtocolInput::TcpBytes {
                                channel: ChannelId::ControlTcp,
                                data: &enc,
                            },
                            &mut rng,
                        )
                        .expect("rtsp resp");
                }
                ProtocolOutput::Event(SessionEvent::StreamingReady { .. }) => {
                    streaming_ready = true;
                }
                _ => {}
            }
        }
        if streaming_ready {
            break;
        }
        now_ns += 150_000_000;
        session
            .handle_timeout(now_ns, &mut rng)
            .expect("probe timeout");
    }
    assert!(streaming_ready);

    // Compact silent ALAC frame (8 bytes) so all 1,804,000+ packets execute full ChaCha20-Poly1305
    // + RFC 2198 RED + RTP framing inside AirPlay2Session in ~1 second!
    let compact_alac = [0x20, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x07];

    // Audio hardware clock runs +100 ppm FAST relative to sender CLOCK_MONOTONIC:
    // f_aud = 44,104.41 Hz -> 352 samples every 352 * 10^9 / 44,104.41 ns.
    // Run 180 seconds (22,550+ full double-AEAD ChaCha20-Poly1305 packets) in this integration
    // test while `core/src/airplay2/mod.rs::tests::test_four_hour_1_8m_packets_crystal_skew_marathon_all_loops`
    // runs the full 14,400-second / 1,804,273-packet marathon!
    let audio_start_ns = now_ns;
    let total_duration_ns: u64 = 180u64 * 1_000_000_000u64;
    let end_ns = audio_start_ns + total_duration_ns + 10_000_000;

    let mut audio_pkt_idx: u64 = 0;
    let mut prev_rtp_ts: Option<u32> = None;
    let mut prev_rtp_seq: Option<u16> = None;
    let mut prev_sync_playhead: Option<u32> = None;
    let mut midstream_0x90_resets: u64 = 0;
    let mut periodic_0x80_count: u64 = 0;
    let mut feedback_replies: u64 = 0;
    let mut pending_fb_resp: Option<(TimestampNs, Vec<u8>)> = None;
    let mut min_cushion_ns: i128 = i128::MAX;
    let mut max_cushion_ns: i128 = i128::MIN;

    loop {
        // Exact sender monotonic timestamp when the next 352-sample quantum completes at +100 ppm
        let next_audio_ns = audio_start_ns
            + (((audio_pkt_idx as u128) * 352 * 1_000_000_000_000) / 44_104_410) as u64;
        if next_audio_ns > end_ns {
            break;
        }

        let next_proto_timeout = session.poll_timeout().unwrap_or(u64::MAX);
        let next_fb_rx = pending_fb_resp.as_ref().map_or(u64::MAX, |(rx, _)| *rx);
        let next_ev_ns = next_audio_ns.min(next_proto_timeout).min(next_fb_rx);
        now_ns = next_ev_ns;

        if now_ns >= next_fb_rx {
            if let Some((rx_ns, enc_resp)) = pending_fb_resp.take() {
                session
                    .handle_input(
                        rx_ns,
                        ProtocolInput::TcpBytes {
                            channel: ChannelId::ControlTcp,
                            data: &enc_resp,
                        },
                        &mut rng,
                    )
                    .expect("feedback response");
            }
        } else if now_ns >= next_proto_timeout {
            session
                .handle_timeout(now_ns, &mut rng)
                .expect("marathon timeout");
        } else {
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::EnqueueAudioFrame {
                        payload: &compact_alac,
                        is_pcm_s16le: false,
                    },
                    &mut rng,
                )
                .expect("enqueue marathon audio");
            audio_pkt_idx += 1;
        }

        while let Some(out) = session.poll_output() {
            match out {
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioControlUdp,
                    bytes,
                    ..
                } => {
                    let sync_pkt = unpack_ptp_time_announce(&bytes).expect("ptp announce");
                    if sync_pkt.is_first {
                        // Only the initial audio anchor at audio_pkt_idx == 1 may emit 0x90!
                        if audio_pkt_idx > 1 {
                            midstream_0x90_resets += 1;
                        }
                    } else {
                        periodic_0x80_count += 1;
                        if let Some(prev_ph) = prev_sync_playhead {
                            let step = sync_pkt.playhead_rtp.wrapping_sub(prev_ph) as i32;
                            assert!(
                                (step - 44_100).abs() <= 15,
                                "0x80 TimeAnnounce step exceeded +/-15 samples at pkt={audio_pkt_idx}: step={step}"
                            );
                        }
                    }
                    prev_sync_playhead = Some(sync_pkt.playhead_rtp);
                    latest_sync = Some(sync_pkt);
                }
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioDataUdp,
                    bytes,
                    ..
                } => {
                    let hdr = RtpHeader::unpack(&bytes).expect("audio rtp header");
                    if let Some(prev_ts) = prev_rtp_ts {
                        assert_eq!(
                            hdr.timestamp.wrapping_sub(prev_ts),
                            352,
                            "RTP timestamp discontinuity at pkt={audio_pkt_idx}: prev={prev_ts}, cur={}",
                            hdr.timestamp
                        );
                    }
                    if let Some(prev_sq) = prev_rtp_seq {
                        assert_eq!(
                            hdr.seq,
                            prev_sq.wrapping_add(1),
                            "RTP sequence discontinuity at pkt={audio_pkt_idx}"
                        );
                    }
                    prev_rtp_ts = Some(hdr.timestamp);
                    prev_rtp_seq = Some(hdr.seq);

                    // Check true receiver DAC playout cushion against Apple TV's real -100 ppm clock!
                    let sync_pkt = latest_sync.expect("active sync packet");
                    let rtp_lead =
                        (hdr.timestamp.wrapping_sub(sync_pkt.playhead_rtp) as i32) as i128;
                    let target_dac_atv_ns =
                        (sync_pkt.ptp_nanos as i128) + (rtp_lead * 1_000_000_000) / 44_100;
                    let actual_atv_ns = true_atv_ns(now_ns) as i128;
                    let cushion_ns = target_dac_atv_ns - actual_atv_ns;
                    min_cushion_ns = min_cushion_ns.min(cushion_ns);
                    max_cushion_ns = max_cushion_ns.max(cushion_ns);
                    assert!(
                        (95_000_000..=105_000_000).contains(&cushion_ns),
                        "receiver playout cushion drifted outside 100ms +/- 5ms at pkt={audio_pkt_idx} (t={:.1}s): {:.3} ms",
                        (now_ns - audio_start_ns) as f64 / 1e9,
                        cushion_ns as f64 / 1e6
                    );
                }
                ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } => {
                    let req = srv_ctrl.decode_inbound(&bytes);
                    assert_eq!(req.method.as_deref(), Some("POST"));
                    assert_eq!(req.uri.as_deref(), Some("/feedback"));
                    let cseq: u32 = req.header("cseq").expect("fb cseq").parse().expect("u32");
                    feedback_replies += 1;

                    // Realistic LAN RTT (1.0-1.8 ms each way) + 80 ms asymmetric Wi-Fi spike every 60th!
                    let up_ns = 1_000_000 + ((feedback_replies * 193_939) % 800_000);
                    let down_ns = if feedback_replies.is_multiple_of(60) {
                        80_000_000
                    } else {
                        1_000_000 + ((feedback_replies * 314_159) % 800_000)
                    };
                    let proc_ms = 1u64;
                    let recv_ms = (true_atv_ns(now_ns + up_ns) / 1_000_000).to_string();
                    let resp_plain = build_rtsp_bplist_200(
                        cseq,
                        &[
                            ("X-Apple-RequestReceivedTimestamp", recv_ms.as_str()),
                            ("X-Apple-ProcessingTime", "1"),
                        ],
                        None,
                    );
                    let enc_resp = srv_ctrl.encrypt_outbound(&resp_plain);
                    pending_fb_resp =
                        Some((now_ns + up_ns + proc_ms * 1_000_000 + down_ns, enc_resp));
                }
                _ => {}
            }
        }
    }

    assert!(
        audio_pkt_idx > 22_500,
        "full-AEAD convergence test must process > 22,500 audio packets, got {audio_pkt_idx}"
    );
    assert_eq!(
        midstream_0x90_resets, 0,
        "zero mid-stream 0x90 resets allowed"
    );
    assert!(periodic_0x80_count >= 180);
    assert!(feedback_replies >= 90);
    assert!(
        min_cushion_ns >= 95_000_000 && max_cushion_ns <= 105_000_000,
        "cushion bounds [{:.3} ms, {:.3} ms] must stay inside [95.0 ms, 105.0 ms]",
        min_cushion_ns as f64 / 1e6,
        max_cushion_ns as f64 / 1e6
    );
}

#[test]
fn test_sans_io_ntp_timing_0xd3_strict_monotonicity_nack_isolation_and_multi_hour_0xd4_session() {
    use ed25519_dalek::{Signer, SigningKey};
    use std::net::{IpAddr, Ipv4Addr};
    use throwbeam_core::airplay2::{AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig};
    use throwbeam_core::discovery::{
        AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
    };
    use x25519_dalek::{PublicKey, StaticSecret};

    let srv_ed = SigningKey::from_bytes(&[0x31u8; 32]);
    let cli_ed = SigningKey::from_bytes(&[0x32u8; 32]);
    let device_id = "02:AA:BB:CC:DD:01";
    let client_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let device = DiscoveredDevice {
        id: device_id.to_string(),
        name: "Living Room".to_string(),
        host_name: "Living-Room.local".to_string(),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
        port: 7000,
        model: "AppleTV11,1".to_string(),
        source_version: Some("1005.13.2".to_string()),
        features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
        status_flags: AirPlayStatusFlags(0),
        public_key_hex: Some(encode_hex(srv_ed.verifying_key().as_bytes())),
        pairing_id: None,
        max_display_mode: Some((1920, 1080, 60)),
        keep_alive_send_stats_as_body: true,
        realtime_audio_formats: throwbeam_core::AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
        discovery_source: DiscoverySource::DirectIpGetInfo,
    };
    let cred = DeviceCredential {
        device_id: device_id.to_string(),
        device_name: "Living Room".to_string(),
        client_uuid: client_uuid.to_string(),
        client_ltsk_hex: encode_hex(&[0x32u8; 32]),
        client_ltpk_hex: encode_hex(cli_ed.verifying_key().as_bytes()),
        device_ltpk_hex: encode_hex(srv_ed.verifying_key().as_bytes()),
        paired_at_unix: 0,
    };

    let cfg = AirPlay2SessionConfig::new(device, AirPlay2Auth::PairedCredential(cred))
        .with_timing_protocol(throwbeam_core::TimingProtocolPreference::NtpWithPtpFallback);
    let mut session = AirPlay2Session::new(cfg);
    let _ = session.poll_output(); // initial ConnectTcp(ControlTcp)
    let mut rng = DeterministicRng::new(0x2026_1201_00D4_00D3);
    let mut now_ns: TimestampNs = 100_000_000;
    let poll_non_event = |s: &mut AirPlay2Session| -> Option<ProtocolOutput> {
        while let Some(out) = s.poll_output() {
            if !matches!(out, ProtocolOutput::Event(_)) {
                return Some(out);
            }
        }
        None
    };

    // Pair-Verify V1 -> V4
    session
        .handle_input(
            now_ns,
            ProtocolInput::TcpConnected {
                channel: ChannelId::ControlTcp,
                local_ip: Some([192, 0, 2, 10]),
            },
            &mut rng,
        )
        .expect("connect control");
    let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = poll_non_event(&mut session) else {
        panic!("expected V1");
    };
    let mut dec = HttpByteDecoder::new();
    dec.feed(&v1_wire);
    let v1_msg = dec.next_message().expect("http").expect("v1");
    let v1_tlv = decode_tlv8(&v1_msg.body).expect("tlv");
    let mut cli_pub = [0u8; 32];
    cli_pub.copy_from_slice(v1_tlv.get(&TLV_PUBLIC_KEY).expect("cli pub"));
    let srv_sec = StaticSecret::from([0x79u8; 32]);
    let srv_pub = PublicKey::from(&srv_sec).to_bytes();
    let shared_secret = srv_sec.diffie_hellman(&PublicKey::from(cli_pub)).to_bytes();
    let vkey = hkdf_sha512_32(
        &shared_secret,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    )
    .expect("vkey");
    let mut sig_msg = Vec::new();
    sig_msg.extend_from_slice(&srv_pub);
    sig_msg.extend_from_slice(device_id.as_bytes());
    sig_msg.extend_from_slice(&cli_pub);
    let srv_sig = srv_ed.sign(&sig_msg);
    let sub_tlv = encode_tlv8(&[
        TlvItem::new(TLV_IDENTIFIER, device_id.as_bytes().to_vec()),
        TlvItem::new(TLV_SIGNATURE, srv_sig.to_bytes().to_vec()),
    ]);
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    let aead = ChaCha20Poly1305::new(Key::from_slice(&vkey));
    let v2_enc = aead
        .encrypt(
            Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
            Payload {
                msg: &sub_tlv,
                aad: &[],
            },
        )
        .expect("enc v2");
    let v2_body = encode_tlv8(&[
        TlvItem::byte(TLV_STATE, 2),
        TlvItem::new(TLV_PUBLIC_KEY, srv_pub.to_vec()),
        TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
    ]);
    let v2_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/pairing+tlv8\r\nContent-Length: {}\r\n\r\n",
        v2_body.len()
    );
    let mut v2_wire = v2_http.into_bytes();
    v2_wire.extend_from_slice(&v2_body);
    session
        .handle_input(
            now_ns + 2_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &v2_wire,
            },
            &mut rng,
        )
        .expect("v2");
    let _ = poll_non_event(&mut session).expect("v3");
    let v4_body = encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]);
    let mut v4_wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/pairing+tlv8\r\nContent-Length: {}\r\n\r\n",
        v4_body.len()
    )
    .into_bytes();
    v4_wire.extend_from_slice(&v4_body);
    session
        .handle_input(
            now_ns + 4_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &v4_wire,
            },
            &mut rng,
        )
        .expect("v4");

    let (c2s, s2c) = derive_hap_control_keys(&shared_secret).expect("hap keys");
    let mut srv_hap = HapCodec::new(&s2c, &c2s);
    let mut srv_dec = HttpByteDecoder::new();

    // OPTIONS -> BindUdp(TimingUdp) -> Phase 1 NTP SETUP
    let Some(ProtocolOutput::SendTcp { bytes: opt_ct, .. }) = poll_non_event(&mut session) else {
        panic!("expected OPTIONS");
    };
    srv_hap.feed_ciphertext(&opt_ct);
    srv_dec.feed(&srv_hap.poll_plaintext().expect("dec").expect("pt"));
    let _ = srv_dec.next_message().expect("http").expect("opt");
    let opt_200 = srv_hap
        .encrypt_bytes(&build_rtsp_bplist_200(1, &[], None))
        .expect("enc");
    session
        .handle_input(
            now_ns + 6_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &opt_200,
            },
            &mut rng,
        )
        .expect("opt 200");
    assert_eq!(
        poll_non_event(&mut session),
        Some(ProtocolOutput::BindUdp {
            channel: ChannelId::TimingUdp
        })
    );
    session
        .handle_input(
            now_ns + 7_000_000,
            ProtocolInput::UdpBound {
                channel: ChannelId::TimingUdp,
                local_port: 40272,
            },
            &mut rng,
        )
        .expect("bound TimingUdp");
    let Some(ProtocolOutput::SendTcp { bytes: s1_ct, .. }) = poll_non_event(&mut session) else {
        panic!("expected Phase 1 SETUP");
    };
    srv_hap.feed_ciphertext(&s1_ct);
    srv_dec.feed(&srv_hap.poll_plaintext().expect("dec").expect("pt"));
    let _ = srv_dec.next_message().expect("http").expect("s1");

    // Non-0xD2 packet on TimingUdp MUST NOT bump `last_ntp`!
    let pre_ntp_probe = session.clock().ntp_compact_for_pts(now_ns + 8_000_000);
    session
        .handle_input(
            now_ns + 8_000_000,
            ProtocolInput::UdpDatagram {
                channel: ChannelId::TimingUdp,
                src_port: 55001,
                data: &[0x80, 0xD5, 0, 1, 0, 1, 0, 1],
            },
            &mut rng,
        )
        .expect("ignore non-0xD2 on TimingUdp");
    assert!(session.poll_output().is_none());

    // Valid `0xD2` on TimingUdp at identical `now_ns + 8_000_000` -> `T2 == pre_ntp_probe`, `T3 == T2 + 1`!
    let mut d2_req = [0u8; 32];
    d2_req[0] = 0x80;
    d2_req[1] = 0xD2;
    d2_req[2..4].copy_from_slice(&7u16.to_be_bytes());
    d2_req[24..32].copy_from_slice(&0x83AA_7E80_1111_2222u64.to_be_bytes());
    session
        .handle_input(
            now_ns + 8_000_000,
            ProtocolInput::UdpDatagram {
                channel: ChannelId::TimingUdp,
                src_port: 55001,
                data: &d2_req,
            },
            &mut rng,
        )
        .expect("handle 0xD2 on TimingUdp");
    let Some(ProtocolOutput::SendUdp {
        channel: ChannelId::TimingUdp,
        port: 55001,
        bytes: d3_bytes,
    }) = poll_non_event(&mut session)
    else {
        panic!("expected 0xD3 reply on TimingUdp");
    };
    assert_eq!(d3_bytes.len(), 32);
    assert_eq!(d3_bytes[1], NTP_TIMING_RESP_PAYLOAD_TYPE);
    let t2_timing = u64::from_be_bytes(d3_bytes[16..24].try_into().expect("8B"));
    let t3_timing = u64::from_be_bytes(d3_bytes[24..32].try_into().expect("8B"));
    assert_eq!(t2_timing, pre_ntp_probe);
    assert_eq!(t3_timing, t2_timing + 1);

    // Complete Phase 1 -> EventTcp -> Phase 2 (48 kHz ALAC) -> Phase 3 -> RECORD -> StreamingReady
    let mut s1_dict = BTreeMap::new();
    s1_dict.insert("eventPort".to_string(), BplistValue::UInt(51000));
    s1_dict.insert("skipRecord".to_string(), BplistValue::Bool(true));
    let s1_200 = srv_hap
        .encrypt_bytes(&build_rtsp_bplist_200(
            2,
            &[],
            Some(&BplistValue::Dict(s1_dict)),
        ))
        .expect("enc s1");
    session
        .handle_input(
            now_ns + 10_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &s1_200,
            },
            &mut rng,
        )
        .expect("s1 200");
    while let Some(out) = session.poll_output() {
        match out {
            ProtocolOutput::ConnectTcp {
                channel: ChannelId::EventTcp,
                ..
            } => {
                session
                    .handle_input(
                        now_ns + 11_000_000,
                        ProtocolInput::TcpConnected {
                            channel: ChannelId::EventTcp,
                            local_ip: Some([192, 0, 2, 10]),
                        },
                        &mut rng,
                    )
                    .expect("event connected");
            }
            ProtocolOutput::BindUdp {
                channel: ChannelId::AudioControlUdp,
            } => {
                session
                    .handle_input(
                        now_ns + 12_000_000,
                        ProtocolInput::UdpBound {
                            channel: ChannelId::AudioControlUdp,
                            local_port: 49152,
                        },
                        &mut rng,
                    )
                    .expect("audio ctrl bound");
            }
            ProtocolOutput::SendTcp {
                channel: ChannelId::ControlTcp,
                bytes,
            } => {
                srv_hap.feed_ciphertext(&bytes);
                while let Some(pt) = srv_hap.poll_plaintext().expect("dec") {
                    srv_dec.feed(&pt);
                }
                while let Some(msg) = srv_dec.next_message().expect("http") {
                    let cseq: u32 = msg.header("cseq").expect("cseq").parse().expect("u32");
                    let method = msg.method.as_deref().unwrap_or("");
                    if method == "SETUP" {
                        let pl = parse_bplist(&msg.body).expect("bplist");
                        let st_type = pl
                            .as_dict()
                            .and_then(|d| d.get("streams"))
                            .and_then(BplistValue::as_array)
                            .and_then(|a| a.first())
                            .and_then(BplistValue::as_dict)
                            .and_then(|d| d.get("type"))
                            .and_then(BplistValue::as_u64);
                        let mut st = BTreeMap::new();
                        if st_type == Some(96) {
                            st.insert("type".to_string(), BplistValue::UInt(96));
                            st.insert("dataPort".to_string(), BplistValue::UInt(6000));
                            st.insert("controlPort".to_string(), BplistValue::UInt(6001));
                        } else {
                            st.insert("type".to_string(), BplistValue::UInt(110));
                            st.insert("dataPort".to_string(), BplistValue::UInt(7100));
                        }
                        let mut root = BTreeMap::new();
                        root.insert(
                            "streams".to_string(),
                            BplistValue::Array(vec![BplistValue::Dict(st)]),
                        );
                        let r = srv_hap
                            .encrypt_bytes(&build_rtsp_bplist_200(
                                cseq,
                                &[],
                                Some(&BplistValue::Dict(root)),
                            ))
                            .expect("enc");
                        session
                            .handle_input(
                                now_ns + 15_000_000,
                                ProtocolInput::TcpBytes {
                                    channel: ChannelId::ControlTcp,
                                    data: &r,
                                },
                                &mut rng,
                            )
                            .expect("setup 200");
                    } else {
                        let r = srv_hap
                            .encrypt_bytes(&build_rtsp_bplist_200(cseq, &[], None))
                            .expect("enc");
                        session
                            .handle_input(
                                now_ns + 16_000_000,
                                ProtocolInput::TcpBytes {
                                    channel: ChannelId::ControlTcp,
                                    data: &r,
                                },
                                &mut rng,
                            )
                            .expect("200");
                    }
                }
            }
            ProtocolOutput::BindUdp {
                channel: ChannelId::AudioDataUdp,
            } => {
                session
                    .handle_input(
                        now_ns + 17_000_000,
                        ProtocolInput::UdpBound {
                            channel: ChannelId::AudioDataUdp,
                            local_port: 49153,
                        },
                        &mut rng,
                    )
                    .expect("audio data bound");
            }
            ProtocolOutput::ConnectTcp {
                channel: ChannelId::VideoTcp,
                ..
            } => {
                session
                    .handle_input(
                        now_ns + 18_000_000,
                        ProtocolInput::TcpConnected {
                            channel: ChannelId::VideoTcp,
                            local_ip: Some([192, 0, 2, 10]),
                        },
                        &mut rng,
                    )
                    .expect("video connected");
            }
            _ => {}
        }
    }
    now_ns = 500_000_000;
    session
        .handle_timeout(now_ns, &mut rng)
        .expect("probe ready");
    while session.poll_output().is_some() {}
    assert!(session.is_streaming_ready());

    // Enqueue first 48 kHz audio frame -> emits `0x90 0xD4` with `[0x90, 0xD4, 0x00, 0x07]` and `lead = 4800`!
    session
        .handle_input(
            now_ns,
            ProtocolInput::EnqueueAudioFrame {
                payload: &[0u8; RAW_PCM_FRAME_BYTES],
                is_pcm_s16le: true,
            },
            &mut rng,
        )
        .expect("enqueue first audio");
    let mut got_first_d4 = false;
    while let Some(out) = session.poll_output() {
        if let ProtocolOutput::SendUdp {
            channel: ChannelId::AudioControlUdp,
            bytes,
            ..
        } = out
        {
            assert_eq!(&bytes[0..4], &[0x90, NTP_PAYLOAD_TYPE, 0x00, 0x07]);
            let d4 = unpack_ntp_time_announce(&bytes).expect("unpack 0x90 0xD4");
            assert!(d4.is_first);
            assert_eq!(d4.sequence, PTP_SYNC_FIRST_SEQ_WORD);
            assert_eq!(
                d4.next_rtp.wrapping_sub(d4.playhead_rtp),
                LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K
            );
            got_first_d4 = true;
        }
    }
    assert!(got_first_d4);

    // Non-0xD2 NACK packet on AudioControlUdp MUST NOT bump `last_ntp`, while `0x52` timing probe
    // on AudioControlUdp MUST return `T3 == T2 + 1`!
    let t_probe_ac = 600_000_000u64;
    let expected_ac_t2 = session.clock().ntp_compact_for_pts(t_probe_ac);
    session
        .handle_input(
            t_probe_ac,
            ProtocolInput::UdpDatagram {
                channel: ChannelId::AudioControlUdp,
                src_port: 6001,
                data: &[0x80, 0xD5, 0, 1, 0, 1, 0, 1],
            },
            &mut rng,
        )
        .expect("handle 0xD5 NACK without bumping last_ntp");
    while session.poll_output().is_some() {}

    let mut d52_req = [0u8; 32];
    d52_req[0] = 0x80;
    d52_req[1] = 0x52;
    d52_req[2..4].copy_from_slice(&99u16.to_be_bytes());
    d52_req[24..32].copy_from_slice(&0x83AA_7E80_3333_4444u64.to_be_bytes());
    session
        .handle_input(
            t_probe_ac,
            ProtocolInput::UdpDatagram {
                channel: ChannelId::AudioControlUdp,
                src_port: 6009,
                data: &d52_req,
            },
            &mut rng,
        )
        .expect("handle 0x52 on AudioControlUdp");
    let Some(ProtocolOutput::SendUdp {
        channel: ChannelId::AudioControlUdp,
        port: 6009,
        bytes: ac_d3,
    }) = poll_non_event(&mut session)
    else {
        panic!("expected 0xD3 on AudioControlUdp");
    };
    let ac_t2 = u64::from_be_bytes(ac_d3[16..24].try_into().expect("8B"));
    let ac_t3 = u64::from_be_bytes(ac_d3[24..32].try_into().expect("8B"));
    assert_eq!(ac_t2, expected_ac_t2);
    assert_eq!(ac_t3, ac_t2 + 1);
    assert_eq!(ac_t2 >> 32, NTP_EPOCH_OFFSET_SECS + 1_000);

    // Advance periodic 1.0 s `0x80 0xD4` ticks and verify `[0x80, 0xD4, 0x00, 0x04]` + `lead = 4800`
    for sec in 1..=5u64 {
        let tick_ns = 500_000_000 + sec * SYNC_INTERVAL_NS;
        session.handle_timeout(tick_ns, &mut rng).expect("tick");
        while let Some(out) = session.poll_output() {
            match out {
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioControlUdp,
                    bytes,
                    ..
                } => {
                    assert_eq!(&bytes[0..4], &[0x80, NTP_PAYLOAD_TYPE, 0x00, 0x04]);
                    let p = unpack_ntp_time_announce(&bytes).expect("unpack 0x80 0xD4");
                    assert!(!p.is_first);
                    assert_eq!(p.sequence, PTP_SYNC_SEQ_WORD);
                    assert_eq!(
                        p.next_rtp.wrapping_sub(p.playhead_rtp),
                        LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K
                    );
                }
                ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } => {
                    srv_hap.feed_ciphertext(&bytes);
                    while let Some(pt) = srv_hap.poll_plaintext().expect("dec") {
                        srv_dec.feed(&pt);
                    }
                    while let Some(msg) = srv_dec.next_message().expect("http") {
                        let cseq: u32 = msg.header("cseq").expect("cseq").parse().expect("u32");
                        let r = srv_hap
                            .encrypt_bytes(&build_rtsp_bplist_200(cseq, &[], None))
                            .expect("enc");
                        session
                            .handle_input(
                                tick_ns + 2_000_000,
                                ProtocolInput::TcpBytes {
                                    channel: ChannelId::ControlTcp,
                                    data: &r,
                                },
                                &mut rng,
                            )
                            .expect("fb 200");
                    }
                }
                _ => {}
            }
        }
    }
}

#[test]
fn test_phase1_ntp_timing_port_hole_punch_and_safe_0xd3_ignore_in_airplay2_session() {
    use std::net::{IpAddr, Ipv4Addr};
    use throwbeam_core::airplay2::ptp::{
        pack_ntp_timing_request, pack_ntp_timing_response, NTP_TIMING_PACKET_LEN,
        NTP_TIMING_REQ_PAYLOAD_TYPE,
    };
    use throwbeam_core::airplay2::{AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig};
    use throwbeam_core::discovery::{
        AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
    };

    let srv_ed = SigningKey::from_bytes(&[0x41u8; 32]);
    let cli_ed = SigningKey::from_bytes(&[0x42u8; 32]);
    let device_id = "02:AA:BB:CC:DD:07";
    let client_uuid = "11111111-2222-4333-8444-555555555507";
    let device = DiscoveredDevice {
        id: device_id.to_string(),
        name: "Living Room".to_string(),
        host_name: "Living-Room.local".to_string(),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
        port: 7000,
        model: "AppleTV14,1".to_string(),
        source_version: Some("1005.13.2".to_string()),
        features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
        status_flags: AirPlayStatusFlags(0),
        public_key_hex: Some(encode_hex(srv_ed.verifying_key().as_bytes())),
        pairing_id: None,
        max_display_mode: Some((1920, 1080, 60)),
        keep_alive_send_stats_as_body: true,
        realtime_audio_formats: throwbeam_core::AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
        discovery_source: DiscoverySource::DirectIpGetInfo,
    };
    let cred = DeviceCredential {
        device_id: device_id.to_string(),
        device_name: "Living Room".to_string(),
        client_uuid: client_uuid.to_string(),
        client_ltsk_hex: encode_hex(&[0x42u8; 32]),
        client_ltpk_hex: encode_hex(cli_ed.verifying_key().as_bytes()),
        device_ltpk_hex: encode_hex(srv_ed.verifying_key().as_bytes()),
        paired_at_unix: 0,
    };

    let mut session = AirPlay2Session::new(
        AirPlay2SessionConfig::new(device, AirPlay2Auth::PairedCredential(cred))
            .with_timing_protocol(throwbeam_core::TimingProtocolPreference::NtpWithPtpFallback),
    );
    let _ = session.poll_output(); // ConnectTcp(ControlTcp)
    let mut rng = DeterministicRng::new(0x00D2_00D3_0000_6023);
    let now_ns: TimestampNs = 200_000_000;

    // Pair-Verify V1 -> V4
    session
        .handle_input(
            now_ns,
            ProtocolInput::TcpConnected {
                channel: ChannelId::ControlTcp,
                local_ip: Some([192, 0, 2, 10]),
            },
            &mut rng,
        )
        .expect("connect control");
    let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = session.poll_output() else {
        panic!("expected V1");
    };
    let v1_msg = parse_single_http_message(&v1_wire);
    let v1_tlv = decode_tlv8(&v1_msg.body).expect("v1 tlv");
    let cli_pub: [u8; 32] = v1_tlv
        .get(&TLV_PUBLIC_KEY)
        .expect("cli pub")
        .as_slice()
        .try_into()
        .expect("32B pub");
    let srv_sec = StaticSecret::from([0x77u8; 32]);
    let srv_pub = PublicKey::from(&srv_sec).to_bytes();
    let shared_secret = srv_sec.diffie_hellman(&PublicKey::from(cli_pub)).to_bytes();
    let vkey = hkdf_sha512_32(
        &shared_secret,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    )
    .expect("vkey");
    let mut sig_msg = Vec::new();
    sig_msg.extend_from_slice(&srv_pub);
    sig_msg.extend_from_slice(device_id.as_bytes());
    sig_msg.extend_from_slice(&cli_pub);
    let srv_sig = srv_ed.sign(&sig_msg);
    let sub_tlv = encode_tlv8(&[
        TlvItem::new(TLV_IDENTIFIER, device_id.as_bytes().to_vec()),
        TlvItem::new(TLV_SIGNATURE, srv_sig.to_bytes().to_vec()),
    ]);
    let aead = ChaCha20Poly1305::new(Key::from_slice(&vkey));
    let v2_enc = aead
        .encrypt(
            Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
            Payload {
                msg: &sub_tlv,
                aad: &[],
            },
        )
        .expect("enc v2");
    let v2_wire = build_http_tlv_200(&encode_tlv8(&[
        TlvItem::byte(TLV_STATE, 2),
        TlvItem::new(TLV_PUBLIC_KEY, srv_pub.to_vec()),
        TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
    ]));
    session
        .handle_input(
            now_ns + 2_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &v2_wire,
            },
            &mut rng,
        )
        .expect("v2");
    let _ = session.poll_output().expect("v3");
    let v4_wire = build_http_tlv_200(&encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]));
    session
        .handle_input(
            now_ns + 4_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &v4_wire,
            },
            &mut rng,
        )
        .expect("v4");

    let mut srv_ctrl = MockHapEndpoint::new_control_server(&shared_secret);

    // Pair-Verify V4 completion emits AuthModeEstablished(VerifiedEd25519) before RTSP OPTIONS.
    assert_eq!(
        session.poll_output(),
        Some(ProtocolOutput::Event(
            throwbeam_core::SessionEvent::AuthModeEstablished(
                throwbeam_core::SessionAuthMode::VerifiedEd25519
            )
        ))
    );

    // OPTIONS -> 200 OK -> BindUdp(TimingUdp) -> Phase 1 NTP SETUP
    let Some(ProtocolOutput::SendTcp { bytes: opt_ct, .. }) = session.poll_output() else {
        panic!("expected OPTIONS");
    };
    let opt_req = srv_ctrl.decode_inbound(&opt_ct);
    assert_eq!(opt_req.method.as_deref(), Some("OPTIONS"));
    let opt_200 = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(1, &[], None));
    session
        .handle_input(
            now_ns + 6_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &opt_200,
            },
            &mut rng,
        )
        .expect("opt 200");
    assert_eq!(
        session.poll_output(),
        Some(ProtocolOutput::BindUdp {
            channel: ChannelId::TimingUdp,
        })
    );
    session
        .handle_input(
            now_ns + 7_000_000,
            ProtocolInput::UdpBound {
                channel: ChannelId::TimingUdp,
                local_port: 59581,
            },
            &mut rng,
        )
        .expect("TimingUdp bound");
    let Some(ProtocolOutput::SendTcp { bytes: s1_ct, .. }) = session.poll_output() else {
        panic!("expected Phase 1 SETUP");
    };
    let s1_req = srv_ctrl.decode_inbound(&s1_ct);
    assert_eq!(s1_req.method.as_deref(), Some("SETUP"));

    // Phase 1 NTP SETUP 200 OK carrying `"timingPort": 60237`
    let remote_timing_port: u16 = 60237;
    let s1_resp_dict = BTreeMap::from([
        ("eventPort".to_string(), BplistValue::UInt(53390)),
        (
            "timingPort".to_string(),
            BplistValue::UInt(u64::from(remote_timing_port)),
        ),
        ("skipRecord".to_string(), BplistValue::Bool(false)),
    ]);
    let s1_200 = srv_ctrl.encrypt_outbound(&build_rtsp_bplist_200(
        2,
        &[],
        Some(&BplistValue::Dict(s1_resp_dict)),
    ));
    session
        .handle_input(
            now_ns + 10_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &s1_200,
            },
            &mut rng,
        )
        .expect("Phase 1 SETUP 200 OK");

    assert_eq!(session.remote_timing_port(), remote_timing_port);
    assert_eq!(
        session.rtsp().expect("rtsp").remote_timing_port(),
        remote_timing_port
    );

    // Must IMMEDIATELY emit a valid 32-byte 0xD2 SendUdp on TimingUdp targeting port 60237!
    let mut punch_bytes = None;
    let mut saw_event_connect = false;
    let mut saw_audio_ctrl_bind = false;
    while let Some(out) = session.poll_output() {
        match out {
            ProtocolOutput::SendUdp {
                channel: ChannelId::TimingUdp,
                port,
                bytes,
            } => {
                assert_eq!(port, remote_timing_port);
                punch_bytes = Some(bytes);
            }
            ProtocolOutput::ConnectTcp {
                channel: ChannelId::EventTcp,
                port: 53390,
            } => {
                saw_event_connect = true;
            }
            ProtocolOutput::BindUdp {
                channel: ChannelId::AudioControlUdp,
            } => {
                saw_audio_ctrl_bind = true;
            }
            _ => {}
        }
    }
    let punch = punch_bytes.expect("must emit immediate 0xD2 hole-punch on TimingUdp");
    assert_eq!(punch.len(), NTP_TIMING_PACKET_LEN);
    assert_eq!(
        &punch[0..4],
        &[0x80, NTP_TIMING_REQ_PAYLOAD_TYPE, 0x00, 0x07]
    );
    assert!(punch[4..24].iter().all(|&b| b == 0));
    let punch_tx = u64::from_be_bytes(punch[24..32].try_into().expect("8B tx"));
    assert!(punch_tx >> 32 >= NTP_EPOCH_OFFSET_SECS);
    assert!(saw_event_connect);
    assert!(saw_audio_ctrl_bind);
    assert_eq!(session.ntp_timing_responses_sent(), 0);

    // Receiver replies to our 0xD2 hole-punch with a 32-byte 0xD3 -> MUST be safely ignored
    // (no error, no output, ntp_timing_responses_sent stays 0)!
    let d3_reply =
        pack_ntp_timing_response(&punch, punch_tx + 100, punch_tx + 101).expect("pack 0xD3");
    session
        .handle_input(
            now_ns + 12_000_000,
            ProtocolInput::UdpDatagram {
                channel: ChannelId::TimingUdp,
                src_port: remote_timing_port,
                data: &d3_reply,
            },
            &mut rng,
        )
        .expect("inbound 0xD3 on TimingUdp must not error");
    assert!(
        session.poll_output().is_none(),
        "inbound 0xD3 on TimingUdp must emit no reply"
    );
    assert_eq!(
        session.ntp_timing_responses_sent(),
        0,
        "inbound 0xD3 must not increment ntp_timing_responses_sent"
    );

    // Receiver now sends an inbound 0xD2 timing probe through the opened pinhole -> answered with 0xD3!
    let atv_t1: u64 = 0x83AA_7E80_5566_7788;
    let atv_probe = pack_ntp_timing_request(atv_t1);
    session
        .handle_input(
            now_ns + 15_000_000,
            ProtocolInput::UdpDatagram {
                channel: ChannelId::TimingUdp,
                src_port: remote_timing_port,
                data: &atv_probe,
            },
            &mut rng,
        )
        .expect("inbound 0xD2 must succeed");
    let Some(ProtocolOutput::SendUdp {
        channel: ChannelId::TimingUdp,
        port,
        bytes: d3_out,
    }) = session.poll_output()
    else {
        panic!("expected 0xD3 reply to inbound 0xD2 probe");
    };
    assert_eq!(port, remote_timing_port);
    assert_eq!(d3_out.len(), NTP_TIMING_PACKET_LEN);
    assert_eq!(d3_out[1], NTP_TIMING_RESP_PAYLOAD_TYPE);
    assert_eq!(&d3_out[2..4], &[0x00, 0x07]);
    assert_eq!(&d3_out[8..16], &atv_t1.to_be_bytes());
    assert_eq!(session.ntp_timing_responses_sent(), 1);
}

#[test]
fn test_rtsp_signaling_pre_streaming_handshake_step_timeout_all_states() {
    use throwbeam_core::airplay2::rtsp::RTSP_HANDSHAKE_STEP_TIMEOUT_NS;
    use throwbeam_core::CoreError;

    assert_eq!(RTSP_HANDSHAKE_STEP_TIMEOUT_NS, 6_000_000_000);

    let make_machine = |seed: u64| {
        let mut rng = DeterministicRng::new(seed);
        let secret = [0x66u8; 32];
        let hap = HapCodec::from_control_secret(&secret).expect("hap");
        let srv = MockHapEndpoint::new_control_server(&secret);
        let clock = Arc::new(TimingClock::new(0, 0));
        let mut rtsp = RtspSignalingMachine::new(
            hap,
            secret.to_vec(),
            "02:AA:BB:CC:DD:08",
            "192.0.2.55:7000",
            true,
            Some([192, 0, 2, 10]),
            clock,
            &mut rng,
        )
        .expect("rtsp");
        rtsp.set_timing_preference(throwbeam_core::TimingProtocolPreference::PtpOnly);
        (rtsp, srv, rng)
    };

    // Case 1: Timestamp-less `start()` followed by `handle_timeout` arms cleanly on first tick,
    // does not fire 1 ns before deadline, and fails with CoreError::Network at exact deadline.
    {
        let (mut rtsp, _srv, mut rng) = make_machine(1);
        rtsp.start().expect("start without timestamp");
        assert_eq!(rtsp.state(), &RtspSignalingState::OptionsSent);
        assert_eq!(rtsp.poll_timeout(), None);

        // First timeout observation at t = 1_000_000_000 arms deadline at +6.0 s
        rtsp.handle_timeout(1_000_000_000, &mut rng)
            .expect("arm OptionsSent deadline");
        let deadline = 1_000_000_000 + RTSP_HANDSHAKE_STEP_TIMEOUT_NS;
        assert_eq!(rtsp.poll_timeout(), Some(deadline));

        rtsp.handle_timeout(deadline - 1, &mut rng)
            .expect("1 ns before deadline must not time out");
        let err = rtsp
            .handle_timeout(deadline, &mut rng)
            .expect_err("OptionsSent must time out at exact deadline");
        assert!(
            matches!(err, CoreError::Network(ref m) if m.contains("RTSP handshake timed out")),
            "unexpected error: {err:?}"
        );
    }

    // Case 2: Advance through every pre-Streaming awaiting-response state and verify each step
    // arms a fresh 6.0 s deadline and times out when stalled (including now_ns = 0 start_at).
    for stall_step in 0..7usize {
        let (mut rtsp, mut srv, mut rng) = make_machine(100 + stall_step as u64);
        let mut now_ns: TimestampNs = 0;
        rtsp.start_at(now_ns).expect("start_at(0)");

        let check_stall_and_fail = |rtsp: &mut RtspSignalingMachine,
                                    rng: &mut DeterministicRng,
                                    sent_at: TimestampNs,
                                    label: &str| {
            let expected_deadline = sent_at + RTSP_HANDSHAKE_STEP_TIMEOUT_NS;
            assert_eq!(
                rtsp.poll_timeout(),
                Some(expected_deadline),
                "{label}: poll_timeout must equal sent_at + 6.0 s"
            );
            rtsp.handle_timeout(expected_deadline - 1, rng)
                .expect("1 ns before deadline must succeed");
            let err = rtsp
                .handle_timeout(expected_deadline, rng)
                .expect_err("stalled handshake step must fail at deadline");
            assert!(
                matches!(err, CoreError::Network(ref m) if m.contains("RTSP handshake timed out")),
                "{label}: unexpected timeout error {err:?}"
            );
        };

        // Step 0: OptionsSent
        let Some(ProtocolOutput::SendTcp { bytes: w1, .. }) = rtsp.poll_output() else {
            panic!("expected OPTIONS");
        };
        let _ = srv.decode_inbound(&w1);
        if stall_step == 0 {
            check_stall_and_fail(&mut rtsp, &mut rng, now_ns, "OptionsSent");
            continue;
        }
        now_ns += 10_000_000;
        let r1 = srv.encrypt_outbound(&build_rtsp_bplist_200(1, &[], None));
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &r1,
            },
            &mut rng,
        )
        .expect("opt 200");

        // Step 1: SetupControlSent
        let Some(ProtocolOutput::SendTcp { bytes: w2, .. }) = rtsp.poll_output() else {
            panic!("expected Phase 1 SETUP");
        };
        let _ = srv.decode_inbound(&w2);
        if stall_step == 1 {
            check_stall_and_fail(&mut rtsp, &mut rng, now_ns, "SetupControlSent");
            continue;
        }
        now_ns += 10_000_000;
        let s1 = BTreeMap::from([
            ("eventPort".to_string(), BplistValue::UInt(50001)),
            ("skipRecord".to_string(), BplistValue::Bool(false)),
        ]);
        let r2 = srv.encrypt_outbound(&build_rtsp_bplist_200(2, &[], Some(&BplistValue::Dict(s1))));
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &r2,
            },
            &mut rng,
        )
        .expect("s1 200");
        // WaitingAudioControlUdpBind has no receiver deadline
        assert_eq!(rtsp.poll_timeout(), None);
        let mut saw_audio_bind = false;
        while let Some(out) = rtsp.poll_output() {
            if let ProtocolOutput::BindUdp {
                channel: ChannelId::AudioControlUdp,
            } = out
            {
                saw_audio_bind = true;
                now_ns += 5_000_000;
                rtsp.handle_input(
                    now_ns,
                    ProtocolInput::UdpBound {
                        channel: ChannelId::AudioControlUdp,
                        local_port: 54321,
                    },
                    &mut rng,
                )
                .expect("audio ctrl bound");
                break;
            }
        }
        assert!(saw_audio_bind, "expected BindUdp(AudioControlUdp)");

        // Step 2: SetupAudioSent
        let Some(ProtocolOutput::SendTcp { bytes: w3, .. }) = rtsp.poll_output() else {
            panic!("expected Phase 2 Audio SETUP");
        };
        let _ = srv.decode_inbound(&w3);
        if stall_step == 2 {
            check_stall_and_fail(&mut rtsp, &mut rng, now_ns, "SetupAudioSent");
            continue;
        }
        now_ns += 10_000_000;
        let s2 = BTreeMap::from([(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(96)),
                ("dataPort".to_string(), BplistValue::UInt(60100)),
                ("controlPort".to_string(), BplistValue::UInt(60101)),
            ]))]),
        )]);
        let r3 = srv.encrypt_outbound(&build_rtsp_bplist_200(3, &[], Some(&BplistValue::Dict(s2))));
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &r3,
            },
            &mut rng,
        )
        .expect("s2 200");

        // Step 3: SetupVideoSent
        let Some(ProtocolOutput::SendTcp { bytes: w4, .. }) = rtsp.poll_output() else {
            panic!("expected Phase 3 Video SETUP");
        };
        let _ = srv.decode_inbound(&w4);
        if stall_step == 3 {
            check_stall_and_fail(&mut rtsp, &mut rng, now_ns, "SetupVideoSent");
            continue;
        }
        now_ns += 10_000_000;
        let s3 = BTreeMap::from([(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(110)),
                ("dataPort".to_string(), BplistValue::UInt(61110)),
            ]))]),
        )]);
        let r4 = srv.encrypt_outbound(&build_rtsp_bplist_200(4, &[], Some(&BplistValue::Dict(s3))));
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &r4,
            },
            &mut rng,
        )
        .expect("s3 200");

        // Step 4: RecordSent
        let Some(ProtocolOutput::SendTcp { bytes: w5, .. }) = rtsp.poll_output() else {
            panic!("expected RECORD");
        };
        let _ = srv.decode_inbound(&w5);
        if stall_step == 4 {
            check_stall_and_fail(&mut rtsp, &mut rng, now_ns, "RecordSent");
            continue;
        }
        now_ns += 10_000_000;
        let r5 = srv.encrypt_outbound(&build_rtsp_bplist_200(5, &[], None));
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &r5,
            },
            &mut rng,
        )
        .expect("record 200");

        // Step 5: SetParamVol1Sent
        let Some(ProtocolOutput::SendTcp { bytes: w6, .. }) = rtsp.poll_output() else {
            panic!("expected SET_PARAMETER #1");
        };
        let _ = srv.decode_inbound(&w6);
        if stall_step == 5 {
            check_stall_and_fail(&mut rtsp, &mut rng, now_ns, "SetParamVol1Sent");
            continue;
        }
        now_ns += 10_000_000;
        let r6 = srv.encrypt_outbound(&build_rtsp_bplist_200(6, &[], None));
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &r6,
            },
            &mut rng,
        )
        .expect("vol1 200");

        // Step 6: SetParamVol2Sent
        let Some(ProtocolOutput::SendTcp { bytes: w7, .. }) = rtsp.poll_output() else {
            panic!("expected SET_PARAMETER #2");
        };
        let _ = srv.decode_inbound(&w7);
        check_stall_and_fail(&mut rtsp, &mut rng, now_ns, "SetParamVol2Sent");
    }
}
